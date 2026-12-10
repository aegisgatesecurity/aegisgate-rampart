// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - Audit Logger
// =========================================================================
//
// Persists every detection event to a local JSONL file for compliance and
// forensics. Stats survive restart. Files are rotated by size.
//
// Privacy (12 non-negotiables):
//   - No prompt text is stored — only detection metadata
//   - No PII values stored — only category/rule/severity
//   - No credentials stored
//   - Air-gap compatible — writes locally, no network calls
//
// =========================================================================

package auditlog

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/logging"
	"github.com/aegisgatesecurity/aegisgate-rampart/internal/platform"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/detector"
)

// Durability failure surfacing (hygiene sweep MEDIUM #5-#8).
//
// Historically, audit-log durability failures — a failed f.Sync() after a
// write, a failed rotation, and the Close/Truncate errors inside rotate() —
// were swallowed with `_ = err`, so the "sync for durability" comment was a
// claim nothing verified and rotation could silently stop. The logger keeps
// its don't-block-detection design (these failures never change what Log
// returns), but every swallowed error is now surfaced here so the failures
// are visible instead of silent. Tests swap logDurabilityFailure to assert
// each surfaced path (see durability_test.go).
var logDurabilityFailure = func(err error) {
	logging.Record(logging.Event{
		Type:     "auditlog",
		Severity: logging.SeverityHigh,
		Message:  err.Error(),
	})
}

// syncWriter flushes the audit-log writer to stable storage. The default
// implementation syncs *os.File writers (the durability guarantee Log's
// comment claims); tests swap it to exercise the sync-failure path
// deterministically on every OS.
var syncWriter = func(w io.Writer) error {
	if f, ok := w.(*os.File); ok {
		return f.Sync()
	}
	return nil
}

// Filesystem seams for the durability tests. rotate() goes through these
// package-level vars so tests can exercise the rename-failure and
// truncate-failure branches deterministically on every OS: every real
// rename failure mode (target occupied by a directory, cross-device link)
// also breaks the copyFile fallback, so the truncate branch is unreachable
// through real filesystem state. Tests swap and restore them via t.Cleanup.
var (
	osRename   = os.Rename
	osTruncate = os.Truncate
)

// Entry represents a single detection audit event.
// Only metadata is stored — no prompt text, no PII values, no credentials.
type Entry struct {
	Timestamp     time.Time `json:"timestamp"`
	Direction     string    `json:"direction"`
	Host          string    `json:"host"`
	Path          string    `json:"path,omitempty"`
	TotalDets     int       `json:"total_detections"`
	Blocked       bool      `json:"blocked"`
	Redacted      bool      `json:"redacted"`
	PIICategories []string  `json:"pii_categories,omitempty"`
	SecretTypes   []string  `json:"secret_types,omitempty"`
	MLScore       float64   `json:"ml_score,omitempty"`
	Categories    []string  `json:"categories,omitempty"`
	Severities    []string  `json:"severities,omitempty"`
	Rules         []string  `json:"rules,omitempty"`
}

// RedactText returns a redacted version of a detection result's Text field.
// Secrets are fully redacted, PII is partially masked, and XSS/compliance
// text passes through unchanged since those are attack patterns, not sensitive data.
func RedactText(r detector.Result) string {
	text := r.Text
	if text == "" {
		return ""
	}

	cat := strings.ToLower(r.Category)

	// Secrets: full redaction
	if cat == "secrets" || strings.HasPrefix(cat, "secret_") {
		return "[REDACTED]"
	}

	// PII categories: partial masking (first 2 + *** + last 2)
	isPII := strings.HasPrefix(cat, "pii") || strings.HasPrefix(cat, "pii-") ||
		cat == "pii_us_core" || cat == "pii_us_extended" ||
		cat == "pii_financial" || cat == "pii_international"
	if isPII {
		if len(text) <= 4 { // LOW-5 FIX: ≤4 chars reveals everything; use [REDACTED]
			return "[REDACTED]"
		}
		return text[:2] + "***" + text[len(text)-2:]
	}

	// XSS and compliance: pass through unchanged (attack patterns, not sensitive data)
	return text
}

// Logger writes detection audit events to a JSONL file.
type Logger struct {
	mu      sync.Mutex
	file    *os.File
	path    string
	maxSize int64 // bytes
	writer  io.Writer

	// For testing
	nowFunc func() time.Time
}

// DefaultMaxSize is the default maximum log file size before rotation (10 MB).
const DefaultMaxSize = 10 * 1024 * 1024

// New creates a new audit logger writing to the data directory.
func New() (*Logger, error) {
	dir := platform.DataDir()
	return NewWithPath(filepath.Join(dir, "audit.log"), DefaultMaxSize)
}

// NewWithPath creates a logger writing to a specific path.
func NewWithPath(path string, maxSize int64) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, fmt.Errorf("create audit log dir: %w", err)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600) // MEDIUM-11 FIX: restrict to owner-only
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}

	return &Logger{
		file:    f,
		path:    path,
		maxSize: maxSize,
		writer:  f,
		nowFunc: time.Now,
	}, nil
}

// Log writes a detection event to the audit log.
// Only metadata is stored — the original text is never written.
func (l *Logger) Log(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Check rotation
	if l.file != nil {
		if info, err := l.file.Stat(); err == nil && info.Size() > l.maxSize {
			// MEDIUM-6: keep the don't-block-detection design (a rotation
			// failure never changes what Log returns), but surface the
			// failure so rotation cannot silently stop.
			if err := l.rotate(); err != nil {
				logDurabilityFailure(fmt.Errorf("audit log rotation failed, continuing with current file: %w", err))
			}
		}
	}

	e.Timestamp = l.nowFunc()

	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}

	line = append(line, '\n')

	if _, err := l.writer.Write(line); err != nil {
		return fmt.Errorf("write audit entry: %w", err)
	}

	// Flush to disk for durability. MEDIUM-5: the sync error is now
	// surfaced, not swallowed — the durability claim is real. Log still
	// returns nil: the entry was written, and failing the detection path
	// over a durability degradation would contradict don't-block-detection.
	if err := syncWriter(l.writer); err != nil {
		logDurabilityFailure(fmt.Errorf("audit log sync after write failed, entry may not be durable: %w", err))
	}

	return nil
}

// Close closes the audit log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

// rotate moves the current log to a timestamped backup and opens a new file.
func (l *Logger) rotate() error {
	if l.file != nil {
		if err := l.file.Close(); err != nil {
			// MEDIUM-7: rotation continues regardless (the file is
			// renamed/replaced either way), but surface the failure.
			logDurabilityFailure(fmt.Errorf("close audit log during rotation failed: %w", err))
		}
	}

	rotated := l.path + "." + l.nowFunc().Format("20060102-150405")
	if err := osRename(l.path, rotated); err != nil {
		// If rename fails (e.g., cross-device), try copy+delete
		if err := copyFile(l.path, rotated); err != nil {
			return fmt.Errorf("rotate audit log: %w", err)
		}
		if err := osTruncate(l.path, 0); err != nil {
			// MEDIUM-8: the copy fallback preserved the data, but the
			// original keeps its content — the next append may duplicate
			// entries. Surface the failure instead of swallowing it.
			logDurabilityFailure(fmt.Errorf("truncate audit log after copy-fallback rotation failed: %w", err))
		}
	}

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("reopen audit log after rotate: %w", err)
	}

	l.file = f
	l.writer = f
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}
