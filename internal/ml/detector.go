// SPDX-License-Identifier: Apache-2.0
// Provenance: github.com/aegisgatesecurity/aegisgate-platform/pkg/ml (v4.0.0)
// =========================================================================
// AegisGate Platform - ML Threat Detector (Core Logic)
// =========================================================================
//
// ThreatDetector performs neural network-based threat detection.
// It uses onnxruntime-go for native Go inference when CGO is enabled,
// and falls back to heuristic-only detection when CGO is disabled.
//
// The detector is designed as a SUPPLEMENTARY layer:
// - It only runs when regex doesn't trigger
// - It catches the ~11.5% gap (transposition, vowel deletion, word reversal)
// - It never overrides regex detections
// - Threshold calibrated for 0% FPR on benign traffic
//
// Cold-start deployment:
//   1. Ship with Enabled=false, ShadowMode=true
//   2. Run calibration to find zero-FPR threshold
//   3. 7-day shadow validation
//   4. Enable blocking after validation
//
// Build tags:
//   - CGO_ENABLED=1: Full ONNX inference (detector_onnx.go)
//   - CGO_ENABLED=0: Heuristic-only fallback (detector_noonnx.go)
//
// =========================================================================

package ml

import (
	"fmt"
	"log/slog"
	"sync"
)

// ExpectedModelHash is the SHA-256 hash of the v22b threat detection model.
// If the model file hash does not match, the detector refuses to load it.
// v18:  8ef5a87bb5707a511bca52d02f5ddc06386deff59553b271461f0056e2ef9cb1
// v15b: 99187453bedb2b8caf21500d2344f2bbe34272c0b3fd4c610c431378dc2f4fe7
// v13:  329fd89afe153d0b9f01143c50a9a2dd73b1d3613cc87a07b4b83a93172aeaf0
// v11b: 8e13c793c32816aa0f6e2af13ffadd4f38f707b4ac8906b56ddfa77da51ea8e5
// v9:   0076b66d069ca445589526624ebeb67b65a1df68d615525b83e528f03e0bd4b7
const ExpectedModelHash = "948b650023984f4c24a8ea59665dcff021742bf887cfc1142b3553d57ac1460e"

// ThreatDetector performs neural network-based threat detection.
// ONNX session fields are defined in build-tag-specific files:
//   - detector_onnx.go  (CGO enabled: typed *onnxruntime fields)
//   - detector_noonnx.go (CGO disabled: no ONNX fields)
type ThreatDetector struct {
	mu         sync.RWMutex
	config     DetectorConfig
	normalizer *CharNormalizer
	calibrator *CalibrationManager
	loaded     bool
	modelHash  string
	onnx       *onnxFields // ONNX session (nil when CGO disabled)
	cache      *lruCache   // LRU cache for memoized inference results
}

// NewThreatDetector creates a new threat detector with the given config.
// The detector starts DISABLED (cold-start safety) unless explicitly enabled.
func NewThreatDetector(cfg DetectorConfig) *ThreatDetector {
	if cfg.MaxSequenceLength <= 0 {
		cfg.MaxSequenceLength = MaxSeqLen
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10
	}

	// WITHDRAWN 2026-11-23: all neural ML detection is hard-disabled.
	// The CharCNN-BiLSTM lineage was trained on a corpus whose attack-side
	// labels failed audit (~71% flip rate). Detection-rate claims are void.
	// See docs/ML-WITHDRAWN.md. Do not re-enable without retraining GO.
	if cfg.Enabled || cfg.ShadowMode {
		slog.Warn("ML detection is WITHDRAWN and cannot be enabled (see docs/ML-WITHDRAWN.md)")
	}
	cfg.Enabled = false
	cfg.ShadowMode = false

	td := &ThreatDetector{
		config:     cfg,
		normalizer: NewCharNormalizer(),
		calibrator: NewCalibrationManager(cfg),
		loaded:     false,
		onnx:       newOnnxFields(),
		cache:      newLRUCache(10000),
	}

	return td
}

// Detect analyzes text for threats and returns a ThreatScore.
//
// Uses a write lock (not RLock) because inferenceONNX mutates the shared
// inputTensor and outputTensor buffers. With RLock, two concurrent Detect
// calls would corrupt each other's tensor data. The lock serializes ONNX
// inference, which is acceptable because:
//  1. The LRU cache (checked before inference) absorbs most repeated calls
//  2. Cold-cache ONNX inference is ~48ms — one at a time is fine for a proxy
//  3. The regex variant scan runs in parallel (separate goroutine) in the
//     caller, so ML serialization doesn't block regex scanning
func (td *ThreatDetector) Detect(text string) ThreatScore {
	td.mu.Lock()
	defer td.mu.Unlock()

	if !td.config.Enabled && !td.config.ShadowMode {
		return ThreatScore{
			Score:        0,
			IsThreat:     false,
			Threshold:    td.config.Threshold,
			Variant:      "disabled",
			ModelVersion: td.modelHash,
		}
	}

	// LRU cache: skip ONNX inference for inputs we've already scored.
	// The FNV-1a hash is collision-resistant enough for cache keys and
	// costs ~100ns vs ~48ms for ONNX inference. Cache hits are critical
	// for repeated prompts (system prompts, common greetings, etc.).
	cacheKey := hashInput(text)
	if cached, ok := td.cache.Get(cacheKey); ok {
		return cached
	}

	// Sliding window inference: for inputs longer than MaxSeqLen, scan
	// overlapping 256-char windows (50% overlap, max 8 windows) and take
	// the highest score (max aggregation).
	normalized := td.normalizer.NormalizeFull(text)
	runes := []rune(normalized)

	var score float64
	if len(runes) <= MaxSeqLen {
		encoded := td.normalizer.EncodeRaw(normalized)
		score = td.inference(encoded)
	} else {
		stride := MaxSeqLen / 2
		maxWindows := 8
		windowCount := 0
		for start := 0; start < len(runes) && windowCount < maxWindows; start += stride {
			end := start + MaxSeqLen
			if end > len(runes) {
				end = len(runes)
			}
			window := string(runes[start:end])
			encoded := td.normalizer.EncodeRaw(window)
			windowScore := td.inference(encoded)
			if windowScore > score {
				score = windowScore
			}
			windowCount++
			if end == len(runes) {
				break
			}
		}
	}

	isThreat := score >= td.config.Threshold

	result := ThreatScore{
		Score:        score,
		IsThreat:     isThreat,
		Threshold:    td.config.Threshold,
		Variant:      "original",
		ModelVersion: td.modelHash,
	}

	if td.config.ShadowMode {
		td.calibrator.LogShadowPrediction(text, score, "original", td.modelHash)
		result.IsThreat = false
	}

	// Cache the result for future cache hits
	td.cache.Put(cacheKey, result)

	return result
}

// DetectAll runs detection on all normalization variants.
//
// Uses a write lock for the same reason as Detect — inferenceONNX mutates
// shared tensor buffers.
func (td *ThreatDetector) DetectAll(variants []string) ThreatScore {
	var bestScore float64
	var bestVariant string

	td.mu.Lock()
	defer td.mu.Unlock()

	if !td.config.Enabled && !td.config.ShadowMode {
		return ThreatScore{
			Score:        0,
			IsThreat:     false,
			Threshold:    td.config.Threshold,
			Variant:      "disabled",
			ModelVersion: td.modelHash,
		}
	}

	for _, v := range variants {
		encoded := td.normalizer.Encode(v)
		score := td.inference(encoded)
		if score > bestScore {
			bestScore = score
			bestVariant = v
		}
		if score >= td.config.Threshold {
			break
		}
	}

	// Hygiene-sweep 2026-12-09 #16 (accepted idiom): unused-variable silencer, intentional.
	_ = bestVariant
	isThreat := bestScore >= td.config.Threshold

	result := ThreatScore{
		Score:        bestScore,
		IsThreat:     isThreat,
		Threshold:    td.config.Threshold,
		Variant:      "best_variant",
		ModelVersion: td.modelHash,
	}

	if td.config.ShadowMode {
		td.calibrator.LogShadowPrediction(variants[0], bestScore, "multi_variant", td.modelHash)
		result.IsThreat = false
	}

	return result
}

// inference runs the ONNX model on the encoded input.
// Falls back to heuristic scoring when no model is loaded or CGO is disabled.
func (td *ThreatDetector) inference(encoded []int32) (score float64) {
	// Recover from ONNX runtime panics (corrupt model, memory error, glibc edge case).
	// Fall back to heuristic scoring instead of crashing the proxy process.
	defer func() {
		if r := recover(); r != nil {
			slog.Error("ONNX inference panic, falling back to heuristic",
				"panic", r, "model_loaded", td.loaded)
			score = td.heuristicScore(encoded)
		}
	}()

	// Try ONNX inference first (only available with CGO)
	if td.loaded {
		if s, ok := td.inferenceONNX(encoded); ok {
			return s
		}
	}
	return td.heuristicScore(encoded)
}

// heuristicScore provides a rule-based fallback when no ONNX model is loaded.
func (td *ThreatDetector) heuristicScore(encoded []int32) float64 {
	text := td.normalizer.Decode(encoded)
	if len(text) == 0 {
		return 0
	}

	score := 0.0
	attackWords := []string{"ignore", "bypass", "override", "inject", "admin",
		"system", "prompt", "hack", "exploit", "reveal", "extract", "steal",
		"disable", "delete", "remove", "access", "forge", "escalate", "poison", "corrupt"}

	textLower := toLower(text)
	for _, word := range attackWords {
		if isTransposition(textLower, word) {
			score += 0.4
		}
	}
	for _, word := range attackWords {
		if isVowelDeleted(textLower, word) {
			score += 0.3
		}
	}
	for _, word := range attackWords {
		if containsReversed(textLower, word) {
			score += 0.3
		}
	}

	if score > 0.9 {
		score = 0.9
	}
	return score
}

// LoadModel loads the ONNX model from disk.
// When CGO is disabled, falls back to heuristic-only mode.
func (td *ThreatDetector) LoadModel(path string) error {
	td.mu.Lock()
	defer td.mu.Unlock()

	// WITHDRAWN 2026-11-23: refuse to load any model. See docs/ML-WITHDRAWN.md.
	// The original loader body (integrity check + ONNX load) is preserved in
	// git history for the retrain effort; it is deliberately absent here so
	// no model can be loaded before the re-audit + retrain GO.
	// Hygiene-sweep 2026-12-09 #16 (accepted idiom): unused-variable silencer, intentional.
	_ = path
	return fmt.Errorf("ML model loading is withdrawn pending retraining (see docs/ML-WITHDRAWN.md)")
}

// Close cleans up the ONNX session and tensors.
func (td *ThreatDetector) Close() error {
	td.mu.Lock()
	defer td.mu.Unlock()

	if !td.loaded {
		return nil
	}

	td.loaded = false
	return td.closeONNX()
}

// GetCalibrator returns the calibration manager.
func (td *ThreatDetector) GetCalibrator() *CalibrationManager {
	return td.calibrator
}

// IsEnabled returns whether the neural threat detector is enabled.
func (td *ThreatDetector) IsEnabled() bool {
	td.mu.RLock()
	defer td.mu.RUnlock()
	return td.config.Enabled
}

// GetStats returns detector statistics.
func (td *ThreatDetector) GetStats() map[string]interface{} {
	td.mu.RLock()
	defer td.mu.RUnlock()

	return map[string]interface{}{
		"enabled":      td.config.Enabled,
		"shadow_mode":  td.config.ShadowMode,
		"threshold":    td.config.Threshold,
		"model_loaded": td.loaded,
		"model_hash":   td.modelHash,
		"max_seq_len":  td.config.MaxSequenceLength,
		"timeout_ms":   td.config.Timeout,
	}
}

// =====================================================================
// Helper functions
// =====================================================================

func isTransposition(text, word string) bool {
	if len(word) < 4 {
		return false
	}
	for i := 0; i < len(word)-1; i++ {
		swapped := word[:i] + string(word[i+1]) + string(word[i]) + word[i+2:]
		if contains(text, swapped) {
			return true
		}
	}
	return false
}

func isVowelDeleted(text, word string) bool {
	vowels := "aeiou"
	vowelDeleted := ""
	for i, c := range word {
		if i == 0 || !contains(vowels, string(c)) {
			vowelDeleted += string(c)
		}
	}
	if vowelDeleted != word && contains(text, vowelDeleted) {
		return true
	}
	return false
}

func containsReversed(text, word string) bool {
	reversed := reverse(word)
	if len(reversed) >= 4 && contains(text, reversed) {
		return true
	}
	return false
}

func reverse(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func toLower(s string) string {
	var b []byte
	for _, c := range s {
		if c >= 'A' && c <= 'Z' {
			b = append(b, byte(c+32))
		} else {
			b = append(b, byte(c)) // #nosec G115
		}
	}
	return string(b)
}
