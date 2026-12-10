// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests for the encrypted audit log: round trips through
// NewEncryptedLogger/Decryptor, rotation, and the full decryptor error matrix.

package auditlog

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewEncryptedLogger_EmptyPassphrase(t *testing.T) {
	if _, err := NewEncryptedLogger(""); err == nil {
		t.Fatal("empty passphrase must be rejected")
	}
	if _, err := NewEncryptedLoggerWithPath("/x/y", "", 1024); err == nil {
		t.Fatal("empty passphrase must be rejected (WithPath)")
	}
}

func TestEncryptedLogger_RoundTrip(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	pass := "audit-passphrase-123"
	el, err := NewEncryptedLogger(pass)
	if err != nil {
		t.Fatalf("NewEncryptedLogger: %v", err)
	}
	if !strings.HasSuffix(el.Path(), ".enc") {
		t.Fatalf("encrypted log path = %q, want .enc suffix", el.Path())
	}

	entry := Entry{
		Direction: "request",
		Host:      "api.openai.com",
		Path:      "/v1/chat",
		TotalDets: 2,
		Blocked:   true,
	}
	if err := el.Log(entry); err != nil {
		t.Fatalf("EncryptedLogger.Log: %v", err)
	}
	if err := el.Log(Entry{Direction: "response", Host: "api.anthropic.com"}); err != nil {
		t.Fatalf("second Log: %v", err)
	}
	if err := el.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// The on-disk file must not contain plaintext hostnames.
	raw, err := os.ReadFile(el.Path())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "api.openai.com") {
		t.Fatal("encrypted audit log must not contain plaintext hostnames")
	}

	// Decrypt with the right passphrase.
	dec := NewDecryptor(pass)
	out := filepath.Join(t.TempDir(), "decrypted.jsonl")
	if err := dec.DecryptFile(el.Path(), out); err != nil {
		t.Fatalf("DecryptFile: %v", err)
	}
	plain, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plain), "api.openai.com") {
		t.Fatalf("decrypted log must contain the hostname:\n%s", plain)
	}
	// Line count: two entries.
	if got := len(splitLines(plain)); got < 2 {
		t.Fatalf("expected at least 2 decrypted lines, got %d", got)
	}

	// DecryptEntry on the raw encrypted line must return the Entry.
	rawLines := splitLines(raw)
	if len(rawLines) == 0 {
		t.Fatal("no encrypted lines written")
	}
	parsed, err := dec.DecryptEntry(rawLines[0])
	if err != nil {
		t.Fatalf("DecryptEntry: %v", err)
	}
	if parsed.Host != "api.openai.com" || parsed.TotalDets != 2 {
		t.Fatalf("decrypted entry fields wrong: %+v", parsed)
	}

	// Wrong passphrase must fail.
	if err := NewDecryptor("wrong-passphrase").DecryptFile(el.Path(), filepath.Join(t.TempDir(), "x.jsonl")); err == nil {
		t.Fatal("DecryptFile with wrong passphrase must fail")
	}
}

func TestNewEncryptedLoggerWithPath_RotationAndErrors(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log.enc")
	el, err := NewEncryptedLoggerWithPath(logPath, "pass", 1) // maxSize 1 byte → rotate on 2nd log
	if err != nil {
		t.Fatalf("NewEncryptedLoggerWithPath: %v", err)
	}
	if el.Path() != logPath {
		t.Fatalf("Path = %q, want %q", el.Path(), logPath)
	}
	for i := 0; i < 3; i++ {
		if err := el.Log(Entry{Direction: "request", Host: "h.example.com"}); err != nil {
			t.Fatalf("Log %d: %v", i, err)
		}
	}
	// Rotation must have produced a timestamped backup.
	found := false
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		if strings.Contains(f.Name(), "audit.log.enc.") {
			found = true
		}
	}
	if !found {
		t.Fatal("rotation must create a timestamped backup file")
	}
	if err := el.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Unwritable path must fail constructor.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEncryptedLoggerWithPath(filepath.Join(blocker, "a", "b.enc"), "p", 100); err == nil {
		t.Fatal("constructor must fail when the log directory cannot be created")
	}
}

func TestDecryptFile_ErrorMatrix(t *testing.T) {
	dec := NewDecryptor("pass")
	dir := t.TempDir()

	if err := dec.DecryptFile(filepath.Join(dir, "missing.enc"), filepath.Join(dir, "out")); err == nil {
		t.Fatal("missing encrypted file must fail")
	}

	// Encrypted file exists, output path unwritable.
	enc := filepath.Join(dir, "e.enc")
	if err := os.WriteFile(enc, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dec.DecryptFile(enc, filepath.Join(blocker, "sub", "out")); err == nil {
		t.Fatal("unwritable output path must fail")
	}

	// Garbage line must fail parsing.
	garbage := filepath.Join(dir, "g.enc")
	if err := os.WriteFile(garbage, []byte("{not-json}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dec.DecryptFile(garbage, filepath.Join(dir, "out2")); err == nil {
		t.Fatal("garbage line must fail DecryptFile")
	}
}

func TestDecryptEntry_ErrorMatrix(t *testing.T) {
	dec := NewDecryptor("pass")
	if _, err := dec.DecryptEntry([]byte("not json")); err == nil {
		t.Fatal("invalid JSON must fail")
	}

	badVersion, _ := json.Marshal(EncryptedEntry{Version: 99, Algorithm: encryptionAlgorithm})
	if _, err := dec.DecryptEntry(badVersion); err == nil {
		t.Fatal("unsupported version must fail")
	}
	badAlgo, _ := json.Marshal(EncryptedEntry{Version: encryptionVersion, Algorithm: "rot13"})
	if _, err := dec.DecryptEntry(badAlgo); err == nil {
		t.Fatal("unsupported algorithm must fail")
	}
	badSalt, _ := json.Marshal(EncryptedEntry{Version: encryptionVersion, Algorithm: encryptionAlgorithm, Salt: "!!notbase64!!"})
	if _, err := dec.DecryptEntry(badSalt); err == nil {
		t.Fatal("invalid salt base64 must fail")
	}
	badNonce, _ := json.Marshal(EncryptedEntry{Version: encryptionVersion, Algorithm: encryptionAlgorithm,
		Salt: base64.StdEncoding.EncodeToString(make([]byte, 16)), Nonce: "!!!"})
	if _, err := dec.DecryptEntry(badNonce); err == nil {
		t.Fatal("invalid nonce base64 must fail")
	}
	badCipher, _ := json.Marshal(EncryptedEntry{Version: encryptionVersion, Algorithm: encryptionAlgorithm,
		Salt:   base64.StdEncoding.EncodeToString(make([]byte, 16)),
		Nonce:  base64.StdEncoding.EncodeToString(make([]byte, 24)),
		Cipher: "!!!"})
	if _, err := dec.DecryptEntry(badCipher); err == nil {
		t.Fatal("invalid ciphertext base64 must fail")
	}
}

func TestSplitLines_Floor(t *testing.T) {
	lines := splitLines([]byte("a\nb\nc"))
	if len(lines) != 3 || string(lines[0]) != "a" || string(lines[2]) != "c" {
		t.Fatalf("splitLines = %q", lines)
	}
	// No trailing newline: last partial line is kept.
	lines = splitLines([]byte("a\nb"))
	if len(lines) != 2 || string(lines[1]) != "b" {
		t.Fatalf("splitLines without trailing newline = %q", lines)
	}
	// Empty input.
	if got := splitLines(nil); len(got) != 0 {
		t.Fatalf("splitLines(nil) = %q", got)
	}
}

func TestGenerateRandomPassphrase_Floor(t *testing.T) {
	p1, err := GenerateRandomPassphrase()
	if err != nil {
		t.Fatalf("GenerateRandomPassphrase: %v", err)
	}
	p2, err := GenerateRandomPassphrase()
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 || len(p1) != 64 {
		t.Fatalf("passphrases must be 64 hex chars and unique: %q vs %q", p1, p2)
	}
}

func TestLogger_RotationFailureIsNonFatal(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// Fixed clock: the rotation target path is deterministic, so the failure
	// can be produced cross-platform. POSIX chmod(dir, 0555) cannot make a
	// rename fail on Windows (chmod is nearly a no-op there); a directory at
	// the rotation target fails BOTH rename and the copyFile fallback on
	// every OS (opening a directory for writing always errors).
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := &Logger{file: f, path: logPath, maxSize: 1, writer: f, nowFunc: func() time.Time { return fixed }}
	if err := l.Log(Entry{Direction: "request", Host: "h"}); err != nil {
		t.Fatalf("first Log: %v", err)
	}
	// Occupy the rotation target with a directory.
	rotated := logPath + "." + fixed.Format("20060102-150405")
	if err := os.Mkdir(rotated, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(rotated) //nolint:errcheck
	// Second Log exceeds maxSize → rotate fails (rename + copyFile both hit
	// the directory). The rotation error is surfaced via logDurabilityFailure
	// (hygiene sweep MEDIUM #6) and rotation continues; rotate() has
	// already closed the underlying file, so the subsequent write surfaces
	// an error. That is the documented behavior: Log reports the write
	// failure rather than panicking.
	if err := l.Log(Entry{Direction: "request", Host: "h2"}); err == nil {
		t.Fatal("Log must report the write failure after a failed rotation (file closed by rotate)")
	}
	_ = l.Close()
}

func TestCopyFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "dst")
	if err := copyFile(src, dst); err != nil {
		t.Fatalf("copyFile: %v", err)
	}
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "payload" {
		t.Fatalf("copyFile result = %q err=%v", data, err)
	}
	if err := copyFile(filepath.Join(dir, "missing"), dst); err == nil {
		t.Fatal("copyFile from a missing source must fail")
	}
}
