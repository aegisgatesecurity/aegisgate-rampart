// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests covering integrity's remaining branches:
// strict-mode record generation, error paths in save/load, and the full
// DetectChanges matrix (missing / modified / unchanged).

package integrity

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func writeCfg(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGenerateHashRecord_StrictModeErrors(t *testing.T) {
	v := NewVerifier(true) // strict
	if _, err := v.GenerateHashRecord([]string{"/nonexistent/config.yaml"}, "strict"); err == nil {
		t.Fatal("strict mode must fail on missing config files")
	}
	// Existing file generates fine.
	p := writeCfg(t, "proxy_port: 9090")
	rec, err := v.GenerateHashRecord([]string{p}, "strict-ok")
	if err != nil {
		t.Fatalf("strict record generation: %v", err)
	}
	if rec.Comment != "strict-ok" || len(rec.Configs) != 1 {
		t.Fatalf("record fields wrong: %+v", rec)
	}
	if rec.Algorithm != "sha256" || rec.Version != 1 {
		t.Fatalf("record algorithm/version wrong: %+v", rec)
	}
}

func TestGenerateHashRecord_NonStrictSkipsMissing(t *testing.T) {
	v := NewVerifier(false)
	p := writeCfg(t, "mode: monitor")
	rec, err := v.GenerateHashRecord([]string{"/nonexistent/a.yaml", p}, "mixed")
	if err != nil {
		t.Fatalf("non-strict generation must skip missing files: %v", err)
	}
	if len(rec.Configs) != 1 {
		t.Fatalf("expected exactly the existing file in the record, got %d", len(rec.Configs))
	}
	if rec.Configs[0].FilePath != p {
		t.Fatalf("recorded path = %q, want %q", rec.Configs[0].FilePath, p)
	}
	if rec.Configs[0].Hash == "" || rec.Configs[0].FileSize == 0 {
		t.Fatalf("recorded metadata incomplete: %+v", rec.Configs[0])
	}
}

func TestVerifyHash_AllBranches(t *testing.T) {
	v := NewVerifier(false)
	p := writeCfg(t, "initial")

	h, err := v.ComputeHash(p)
	if err != nil {
		t.Fatal(err)
	}
	res, err := v.VerifyHash(p, h)
	if err != nil {
		t.Fatalf("VerifyHash(valid): %v", err)
	}
	if !res.Valid || res.Metadata == nil || res.Metadata.FilePath != p {
		t.Fatalf("valid result fields wrong: %+v", res)
	}

	res, err = v.VerifyHash(p, "deadbeef")
	if err == nil {
		t.Fatal("mismatched hash must fail")
	}
	if res.Valid || res.ComputedSHA != h {
		t.Fatalf("mismatch result wrong: %+v", res)
	}

	if _, err := v.VerifyHash("/nonexistent", "x"); err == nil {
		t.Fatal("missing file must fail verification")
	}
}

func TestSaveHashRecord_DirectoryCreationFailure(t *testing.T) {
	v := NewVerifier(false)
	// Path under a regular file: MkdirAll fails.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &HashRecord{Version: 1, Algorithm: "sha256", Generated: time.Now()}
	if err := v.SaveHashRecord(rec, filepath.Join(blocker, "sub", "rec.json")); err == nil {
		t.Fatal("SaveHashRecord must fail when the parent path is a file")
	}
}

func TestLoadHashRecord_ErrorMatrix(t *testing.T) {
	v := NewVerifier(false)
	dir := t.TempDir()

	if _, err := v.LoadHashRecord(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("missing record file must fail")
	}
	garbage := filepath.Join(dir, "garbage.json")
	if err := os.WriteFile(garbage, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.LoadHashRecord(garbage); err == nil {
		t.Fatal("garbage JSON must fail")
	}
	badAlgo := filepath.Join(dir, "algo.json")
	if err := os.WriteFile(badAlgo, []byte(`{"version":1,"algorithm":"md5"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.LoadHashRecord(badAlgo); err == nil {
		t.Fatal("unsupported algorithm must fail")
	}
}

func TestDetectChanges_FullMatrix(t *testing.T) {
	v := NewVerifier(false)
	dir := t.TempDir()
	kept := filepath.Join(dir, "kept.yaml")
	changed := filepath.Join(dir, "changed.yaml")
	removed := filepath.Join(dir, "removed.yaml")
	for _, p := range []string{kept, changed, removed} {
		if err := os.WriteFile(p, []byte("initial: true"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rec, err := v.GenerateHashRecord([]string{kept, changed, removed}, "")
	if err != nil {
		t.Fatal(err)
	}

	// Modify one, delete one.
	if err := os.WriteFile(changed, []byte("modified: true"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(removed); err != nil {
		t.Fatal(err)
	}

	report, err := v.DetectChanges(rec)
	if err != nil {
		t.Fatalf("DetectChanges: %v", err)
	}
	if report.Summary.Unchanged != 1 || report.Summary.Modified != 1 || report.Summary.Missing != 1 {
		t.Fatalf("summary wrong: %+v", report.Summary)
	}
	for _, c := range report.Configs {
		switch c.Status {
		case ChangeUnchanged:
			if c.Detected == nil || c.Detected.Hash == "" {
				t.Fatalf("unchanged entry must carry detected metadata: %+v", c)
			}
		case ChangeModified:
			if c.Detected == nil || c.Detected.Hash == c.Expected.Hash {
				t.Fatalf("modified entry must carry the new hash: %+v", c)
			}
		case ChangeMissing:
			if c.Detected == nil || c.Detected.FilePath != removed {
				t.Fatalf("missing entry wrong: %+v", c)
			}
		default:
			t.Fatalf("unexpected change status %d for %+v", c.Status, c)
		}
	}
}

func TestComputeHash_ErrorReading(t *testing.T) {
	v := NewVerifier(false)
	if _, err := v.ComputeHash(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Fatal("ComputeHash on a missing file must fail")
	}
}

func TestComputeHash_DirectoryIsNotReadable(t *testing.T) {
	v := NewVerifier(false)
	// os.Open on a directory succeeds, but reading it for hashing fails.
	if _, err := v.ComputeHash(t.TempDir()); err == nil {
		t.Fatal("ComputeHash on a directory must fail (io.Copy read error)")
	}
}

func TestSaveHashRecord_ReadOnlyDirectory(t *testing.T) {
	v := NewVerifier(false)
	dir := t.TempDir()
	// The record path itself is a directory: os.WriteFile fails when the
	// target is a directory on every OS (EISDIR on Unix, access-denied via
	// CreateFile on Windows). POSIX chmod(dir, 0555) cannot make a create
	// fail on Windows, so the directory-target mechanism is the honest
	// cross-platform way to assert the same behavior.
	target := filepath.Join(dir, "rec.json")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	rec := &HashRecord{Version: 1, Algorithm: "sha256", Generated: time.Now()}
	if err := v.SaveHashRecord(rec, target); err == nil {
		t.Fatal("SaveHashRecord must fail when the output path is a directory")
	}
}

func TestDetectChanges_StatAndHashErrors(t *testing.T) {
	v := NewVerifier(false)
	dir := t.TempDir()
	// A DIRECTORY named like the config file: os.Stat succeeds but the
	// read fails on every OS (EISDIR on Unix, access-denied CreateFile on
	// Windows). POSIX chmod 0000 cannot make the file unreadable to its
	// owner on Windows, so the directory mechanism is the honest
	// cross-platform way to drive the ComputeHash error branch.
	unreadable := filepath.Join(dir, "unreadable.yaml")
	if err := os.Mkdir(unreadable, 0o755); err != nil {
		t.Fatal(err)
	}

	// A path whose ancestor component is a regular FILE: stat fails with
	// ENOTDIR (Unix) / invalid-name (Windows) — the stat error branch.
	// (The old mechanism chmod'd the parent 0000, which Windows ignores.)
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(blocker, "cfg.yaml")

	record := &HashRecord{
		Version:   1,
		Algorithm: "sha256",
		Generated: time.Now(),
		Configs: []ConfigMetadata{
			{FilePath: unreadable, Hash: "deadbeef"},
			{FilePath: blocked, Hash: "deadbeef"},
		},
	}
	report, err := v.DetectChanges(record)
	if err != nil {
		t.Fatalf("DetectChanges: %v", err)
	}
	// Real platform behavior: on Windows the file-ancestor path fails stat
	// with ERROR_FILE_NOT_FOUND (classified Missing), while the
	// directory-as-config read fails with access denied (Error). On Unix
	// both are ChangeError (EISDIR read, ENOTDIR stat).
	if runtime.GOOS == "windows" {
		if report.Summary.Errors != 1 || report.Summary.Missing != 1 {
			t.Fatalf("windows: expected 1 error + 1 missing, got %+v", report.Summary)
		}
	} else if report.Summary.Errors != 2 {
		t.Fatalf("expected 2 error entries (unreadable + blocked), got %+v", report.Summary)
	}
	if runtime.GOOS != "windows" {
		for _, c := range report.Configs {
			if c.Status != ChangeError || c.Error == nil {
				t.Fatalf("expected ChangeError entries, got %+v", c)
			}
		}
	}
}
