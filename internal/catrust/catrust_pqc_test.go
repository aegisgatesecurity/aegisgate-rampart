// SPDX-License-Identifier: Apache-2.0
// PQC Phase 4 catrust tests: multi-CA trust paths, per-file Linux
// destinations, and all/any aggregate semantics.
package catrust

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultPQCACertPath(t *testing.T) {
	p := DefaultPQCACertPath()
	if filepath.Base(p) != "ca-mldsa.crt" {
		t.Fatalf("PQ CA path base = %s, want ca-mldsa.crt", filepath.Base(p))
	}
	if filepath.Dir(p) != filepath.Dir(DefaultCACertPath()) {
		t.Fatal("PQ CA path must live beside the classical CA")
	}
}

func TestLinuxTrustDestFor_ClassicalKeepsLegacyDest(t *testing.T) {
	if got := linuxTrustDestFor(DefaultCACertPath()); got != linuxTrustStorePath {
		t.Fatalf("classical CA dest = %s, want legacy %s", got, linuxTrustStorePath)
	}
}

func TestLinuxTrustDestFor_PQGetsOwnDest(t *testing.T) {
	got := linuxTrustDestFor(DefaultPQCACertPath())
	if got == linuxTrustStorePath {
		t.Fatal("PQ CA would overwrite the classical trust-store entry")
	}
	if filepath.Base(got) != "aegisgate-rampart-ca-pqc.crt" {
		t.Fatalf("PQ CA dest base = %s", filepath.Base(got))
	}
	if filepath.Dir(got) != filepath.Dir(linuxTrustStorePath) {
		t.Fatal("PQ CA dest must live in the system trust store directory")
	}
}

func TestCheckTrustAll_EmptyPathListNotTrusted(t *testing.T) {
	_, allTrusted := CheckTrustAll(nil)
	if allTrusted {
		t.Fatal("empty path list must not report all-trusted")
	}
}

func TestSetupTrustAllWith_AggregatesAndFailsOnAnyMiss(t *testing.T) {
	calls := []string{}
	setup := func(p string) SetupResult {
		calls = append(calls, p)
		if filepath.Base(p) == "bad.crt" {
			return SetupResult{Success: false, Message: "boom"}
		}
		return SetupResult{Success: true, Message: "ok"}
	}
	results, allOK := setupTrustAllWith(setup, []string{"/x/a.crt", "/x/bad.crt"})
	if allOK {
		t.Fatal("one failed install must fail the aggregate")
	}
	if len(results) != 2 || !results[0].Success || results[1].Success {
		t.Fatalf("per-file results wrong: %+v", results)
	}
	if len(calls) != 2 {
		t.Fatalf("setup called %d times, want 2", len(calls))
	}

	_, allOK = setupTrustAllWith(setup, nil)
	if allOK {
		t.Fatal("empty path list must not report success")
	}
}

func TestCheckTrustAll_AggregatesEveryStatus(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.crt")
	statuses, allTrusted := CheckTrustAll([]string{missing})
	if len(statuses) != 1 {
		t.Fatalf("got %d statuses, want 1", len(statuses))
	}
	if allTrusted {
		t.Fatal("a missing cert must make the aggregate untrusted")
	}
	if statuses[0].CertPath != missing {
		t.Fatal("status does not carry the path")
	}
	if statuses[0].Trusted {
		t.Fatal("missing cert reported trusted")
	}
}

// ExistingCACertPaths returns only files that exist (read-only; environment
// dependent, so assert the structural contract, not a fixed count).
func TestExistingCACertPaths_ReturnsExistingFilesOnly(t *testing.T) {
	paths := ExistingCACertPaths()
	if len(paths) > 2 {
		t.Fatalf("got %d paths, want at most 2", len(paths))
	}
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] {
			t.Fatalf("duplicate path %s", p)
		}
		seen[p] = true
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("returned path %s does not exist: %v", p, err)
		}
	}
	if seen[DefaultPQCACertPath()] && !seen[DefaultCACertPath()] {
		// PQ CA cannot exist without the classical CA in a healthy install,
		// but tolerate the state rather than asserting machine config.
		t.Logf("note: PQ CA present without classical CA in %s", filepath.Dir(DefaultCACertPath()))
	}
}

// SetupTrustAll with a nonexistent path fails without invoking privileged
// commands (SetupTrust refuses before shelling out when the file is absent).
func TestSetupTrustAll_MissingPathFailsWithoutExec(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.crt")
	results, allOK := SetupTrustAll([]string{missing})
	if allOK {
		t.Fatal("missing cert must fail the aggregate")
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if results[0].Success {
		t.Fatal("missing cert reported setup success")
	}
}
