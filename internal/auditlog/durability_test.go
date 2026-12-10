// SPDX-License-Identifier: Apache-2.0
// Provenance: Forge durability sweep (hygiene sweep MEDIUM #5-#8). Every
// audit-log durability failure that used to be swallowed with `_ = err`
// (Sync after write, rotation, and the Close/Truncate errors inside
// rotate()) must now be surfaced through logDurabilityFailure. Each test
// swaps the relevant seam/hook and asserts the failure is observed exactly
// once, with the detection path's don't-block-detection contract intact.

package auditlog

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// captureDurability swaps logDurabilityFailure for a test-local recorder and
// returns the recorded errors. The default hook is restored via t.Cleanup so
// other tests keep production behavior.
func captureDurability(t *testing.T) *[]error {
	t.Helper()
	var errs []error
	orig := logDurabilityFailure
	logDurabilityFailure = func(err error) { errs = append(errs, err) }
	t.Cleanup(func() { logDurabilityFailure = orig })
	return &errs
}

// wantExactlyOneFailure asserts exactly one durability failure was surfaced
// and its message mentions wantSub (e.g. "sync", "rotation", "close",
// "truncate"). One failure per surfaced path — no duplicates, no extras.
func wantExactlyOneFailure(t *testing.T, errs []error, wantSub string) {
	t.Helper()
	if len(errs) != 1 {
		t.Fatalf("expected exactly 1 surfaced durability failure, got %d: %v", len(errs), errs)
	}
	if !strings.Contains(errs[0].Error(), wantSub) {
		t.Fatalf("surfaced failure %q must mention %q", errs[0], wantSub)
	}
}

// MEDIUM-5: a failed f.Sync() after a write used to be dropped with
// `_ = f.Sync()`. It must now be surfaced, while Log still returns nil —
// the entry was written; failing the detection path over a durability
// degradation would contradict don't-block-detection.
func TestLog_SyncFailureIsSurfaced(t *testing.T) {
	errs := captureDurability(t)
	origSync := syncWriter
	syncWriter = func(io.Writer) error { return errors.New("injected sync failure") }
	t.Cleanup(func() { syncWriter = origSync })

	dir := t.TempDir()
	l, err := NewWithPath(filepath.Join(dir, "audit.log"), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	if err := l.Log(Entry{Direction: "request", Host: "example.com"}); err != nil {
		t.Fatalf("Log must not fail the detection path on a durability degradation: %v", err)
	}
	wantExactlyOneFailure(t, *errs, "sync")

	// The entry itself still reached the log file — the degradation is
	// durability, not delivery.
	data, err := os.ReadFile(l.path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "example.com") {
		t.Fatalf("entry must be written even when sync fails, got %q", data)
	}
}

// MEDIUM-5 (encrypted path): same surfacing for EncryptedLogger.Log.
func TestEncryptedLog_SyncFailureIsSurfaced(t *testing.T) {
	errs := captureDurability(t)
	origSync := syncWriter
	syncWriter = func(io.Writer) error { return errors.New("injected sync failure") }
	t.Cleanup(func() { syncWriter = origSync })

	dir := t.TempDir()
	el, err := NewEncryptedLoggerWithPath(filepath.Join(dir, "audit.log"), "test-passphrase", 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = el.Close() })

	if err := el.Log(Entry{Direction: "request", Host: "example.com"}); err != nil {
		t.Fatalf("EncryptedLog.Log must not fail the detection path on a durability degradation: %v", err)
	}
	wantExactlyOneFailure(t, *errs, "sync")

	// The encrypted entry was still written to the log file.
	data, err := os.ReadFile(el.Path())
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("encrypted entry must be written even when sync fails")
	}
}

// MEDIUM-6: a failed rotation used to be dropped with `_ = l.rotate()` in
// both Log paths, so rotation could silently stop forever. It must now be
// surfaced exactly once per failed rotation, and the don't-block-detection
// contract is unchanged: the subsequent write to the file rotate() closed
// surfaces as a Log error (documented in TestLogger_RotationFailureIsNonFatal).
func TestLog_RotationFailureIsSurfaced(t *testing.T) {
	errs := captureDurability(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	l := &Logger{file: f, path: logPath, maxSize: 1, writer: f, nowFunc: func() time.Time { return fixed }}
	t.Cleanup(func() { _ = l.Close() })

	if err := l.Log(Entry{Direction: "request", Host: "h"}); err != nil {
		t.Fatalf("first Log: %v", err)
	}
	// Occupy the rotation target with a directory: rename AND the copyFile
	// fallback both fail on every OS (opening a directory for write always
	// errors), so rotate() returns an error deterministically.
	rotated := logPath + "." + fixed.Format("20060102-150405")
	if err := os.Mkdir(rotated, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(rotated) //nolint:errcheck

	if err := l.Log(Entry{Direction: "request", Host: "h2"}); err == nil {
		t.Fatal("Log must report the write failure after a failed rotation (file closed by rotate)")
	}
	wantExactlyOneFailure(t, *errs, "rotation")
}

// MEDIUM-6 (encrypted path): same surfacing for EncryptedLogger.Log.
func TestEncryptedLog_RotationFailureIsSurfaced(t *testing.T) {
	errs := captureDurability(t)
	dir := t.TempDir()
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	el, err := NewEncryptedLoggerWithPath(filepath.Join(dir, "audit.log"), "test-passphrase", 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = el.Close() })
	// Fixed clock: the rotation target path is deterministic, so the
	// failure can be produced cross-platform (same technique as
	// TestLogger_RotationFailureIsNonFatal).
	el.logger.nowFunc = func() time.Time { return fixed }

	if err := el.Log(Entry{Direction: "request", Host: "h"}); err != nil {
		t.Fatalf("first Log: %v", err)
	}
	rotated := el.Path() + "." + fixed.Format("20060102-150405")
	if err := os.Mkdir(rotated, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(rotated) //nolint:errcheck

	if err := el.Log(Entry{Direction: "request", Host: "h2"}); err == nil {
		t.Fatal("Log must report the write failure after a failed rotation (file closed by rotate)")
	}
	wantExactlyOneFailure(t, *errs, "rotation")
}

// MEDIUM-7: the Close error inside rotate() used to be dropped with
// `_ = l.file.Close()`. A double-closed file makes the second Close fail
// ("file already closed" — cross-platform on the unix/windows/js build
// tags of os.File.Close); rotate() must surface it and still complete.
func TestRotate_CloseFailureIsSurfaced(t *testing.T) {
	errs := captureDurability(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// Double close: the second Close always fails.
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	l := &Logger{file: f, path: logPath, maxSize: 1, writer: f, nowFunc: func() time.Time { return fixed }}

	if err := l.rotate(); err != nil {
		t.Fatalf("rotate must continue past a close failure: %v", err)
	}
	wantExactlyOneFailure(t, *errs, "close")

	// Rotation still completed: the backup exists and the logger holds a
	// fresh, open file.
	rotated := logPath + "." + fixed.Format("20060102-150405")
	if _, err := os.Stat(rotated); err != nil {
		t.Fatalf("rotated backup must exist after close-failed rotation: %v", err)
	}
	if l.file == f {
		t.Fatal("logger must hold a fresh file after rotation")
	}
	if err := l.file.Close(); err != nil {
		t.Fatalf("close fresh file: %v", err)
	}
}

// MEDIUM-8: the Truncate error after a copy-fallback rotation used to be
// dropped with `_ = os.Truncate(...)`. Every real rename-failure mode also
// breaks the copyFile fallback, so the truncate branch is unreachable
// through real filesystem state — the osRename/osTruncate seams exercise
// it deterministically on every OS. rotate() must surface the failure and
// still complete via the copy fallback.
func TestRotate_TruncateFailureIsSurfaced(t *testing.T) {
	errs := captureDurability(t)
	origRename, origTruncate := osRename, osTruncate
	osRename = func(string, string) error { return errors.New("injected rename failure") }
	osTruncate = func(string, int64) error { return errors.New("injected truncate failure") }
	t.Cleanup(func() { osRename, osTruncate = origRename, origTruncate })

	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	content := []byte("{\"direction\":\"request\"}\n")
	if err := os.WriteFile(logPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	l := &Logger{file: f, path: logPath, maxSize: 1, writer: f, nowFunc: func() time.Time { return fixed }}

	if err := l.rotate(); err != nil {
		t.Fatalf("rotate must complete via the copy fallback: %v", err)
	}
	wantExactlyOneFailure(t, *errs, "truncate")

	// The copy fallback preserved the data in the backup...
	rotated := logPath + "." + fixed.Format("20060102-150405")
	got, err := os.ReadFile(rotated)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("rotated backup must hold the original content, got %q", got)
	}
	// ...but the original keeps its content because the truncate failed —
	// the next append may duplicate entries. That is now visible, not silent.
	got, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("original must keep its content after a failed truncate, got %q", got)
	}
	if err := l.file.Close(); err != nil {
		t.Fatalf("close fresh file: %v", err)
	}
}

// The default logDurabilityFailure hook feeds the internal logging shim,
// which writes "[severity] type: message" to os.Stderr at call time. This
// pins the default wiring end-to-end (hook → shim → stderr).
func TestDefaultDurabilityHook_WritesToStderr(t *testing.T) {
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	t.Cleanup(func() {
		os.Stderr = orig
		_ = r.Close()
	})

	logDurabilityFailure(errors.New("probe durability failure"))
	_ = w.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, want := range []string{"auditlog", "high", "probe durability failure"} {
		if !strings.Contains(got, want) {
			t.Fatalf("stderr output %q must contain %q", got, want)
		}
	}
}
