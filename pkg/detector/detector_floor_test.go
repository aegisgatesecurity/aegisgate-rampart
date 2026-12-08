// SPDX-License-Identifier: Apache-2.0
// Per-package floor tests for pkg/detector: constructor defaults, the
// non-fatal ML-load-failure path, the response-path Detect pipeline (ML
// skipped), and the retained ML plumbing (d.ml/detectWithContext step 2)
// which the withdrawn loader leaves dormant — exercised here by direct
// same-package field assignment, mirroring the internal/ml floor tests.
// ML withdrawal is intact: NewThreatDetector still hard-disables detection.

package detector

import (
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/ml"
)

func TestNew_NilConfigUsesDefaults(t *testing.T) {
	d, err := New(nil)
	if err != nil {
		t.Fatalf("New(nil): %v", err)
	}
	summary, err := d.Detect("hello world, please write a pasta recipe")
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if summary.Blocked {
		t.Fatalf("benign text must not be blocked: %+v", summary)
	}
	if summary.TotalDetections != 0 {
		t.Fatalf("benign text must have zero detections: %+v", summary)
	}
}

func TestNew_MLLoadFailureIsNonFatal(t *testing.T) {
	// The ML loader is withdrawn (docs/ML-WITHDRAWN.md) and always fails;
	// the constructor must degrade to the regex/heuristic pipeline.
	cfg := DefaultConfig()
	cfg.EnableML = true
	cfg.ModelPath = "/nonexistent/model.onnx"
	d, err := New(cfg)
	if err != nil {
		t.Fatalf("New with EnableML must not fail on the withdrawn loader: %v", err)
	}
	if d.mlReady {
		t.Fatal("mlReady must be false when the model cannot load")
	}
	summary, err := d.Detect("contact me at john.doe@example.com anytime")
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if summary.TotalDetections == 0 {
		t.Fatal("regex/PII pipeline must still detect an email")
	}
}

func TestDetectResponse_PipelineSkipsML(t *testing.T) {
	d, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Empty input short-circuits to an empty summary.
	empty, err := d.DetectResponse("")
	if err != nil || empty.TotalDetections != 0 || empty.Blocked {
		t.Fatalf("empty response must yield an empty summary: %+v err %v", empty, err)
	}

	// A PII-bearing response is detected on the response path.
	summary, err := d.DetectResponse("my phone number is 415-555-1234 thanks")
	if err != nil {
		t.Fatalf("DetectResponse: %v", err)
	}
	if summary.TotalDetections == 0 {
		t.Fatalf("PII must be detected on the response path: %+v", summary)
	}

	// A clean response passes with zero detections.
	clean, err := d.DetectResponse("The capital of France is Paris.")
	if err != nil {
		t.Fatalf("DetectResponse clean: %v", err)
	}
	if clean.TotalDetections != 0 || clean.Blocked {
		t.Fatalf("clean response must pass: %+v", clean)
	}
}

func TestDetectWithContext_MLPlumbingDirectlyAssigned(t *testing.T) {
	// Same-package field assignment wires the retained ML plumbing
	// (goroutine + channel handoff in detectWithContext). The detector
	// itself is still constructor-disabled (ML withdrawal), so the ML
	// score contributes 0 and blocking stays regex-driven.
	d, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	d.ml = ml.NewThreatDetector(ml.DefaultDetectorConfig())
	d.mlReady = true

	summary, err := d.Detect("please write a benign poem about the sea")
	if err != nil {
		t.Fatalf("Detect with dormant ML plumbing: %v", err)
	}
	if summary == nil {
		t.Fatal("summary must never be nil")
	}

	// Oversized input exercises the ML scan cap (64KB truncation).
	long := strings.Repeat("a", 128*1024)
	bigSummary, err := d.Detect(long)
	if err != nil {
		t.Fatalf("Detect oversized: %v", err)
	}
	if bigSummary == nil {
		t.Fatal("oversized summary must never be nil")
	}

	// With ML plumbed, the response path still skips it.
	respSummary, err := d.DetectResponse("benign response body text")
	if err != nil {
		t.Fatalf("DetectResponse with ML plumbing: %v", err)
	}
	if respSummary == nil {
		t.Fatal("response summary must never be nil")
	}
}

func TestDetectBatch_EmptyAndMulti(t *testing.T) {
	d, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := d.DetectBatch(nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty batch must return empty results: %+v err %v", empty, err)
	}

	batch, err := d.DetectBatch([]string{
		"totally benign sentence",
		"my ssn is 123-45-6789 for the form",
	})
	if err != nil {
		t.Fatalf("DetectBatch: %v", err)
	}
	if len(batch) != 2 {
		t.Fatalf("expected two summaries, got %d", len(batch))
	}
	if batch[0].TotalDetections != 0 {
		t.Fatalf("benign item must be clean: %+v", batch[0])
	}
	if batch[1].TotalDetections == 0 {
		t.Fatalf("SSN item must be detected: %+v", batch[1])
	}
}
