// SPDX-License-Identifier: Apache-2.0
//go:build windows

package catrust

import (
	"os"
	"path/filepath"
	"testing"
)

// These run only on real Windows and exercise the real dispatched trust
// path (execRunner → certutil). The platform matrix with fake runners is
// covered cross-OS by catrust_floor_test.go; here we verify the real
// entry points behave correctly on their native OS.

func TestCheckTrustWindows_NonExistent(t *testing.T) {
	status := CheckTrust(`C:\nonexistent\ca.crt`)
	if status.Trusted {
		t.Error("Should not be trusted with non-existent cert")
	}
	if status.Platform != "windows" {
		t.Errorf("Platform = %s, want windows", status.Platform)
	}
}

func TestCheckTrustWindows_WithCert(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "ca.crt")
	if err := os.WriteFile(certPath, []byte("dummy cert"), 0644); err != nil {
		t.Fatal(err)
	}

	status := checkTrustForOS("windows", execRunner, certPath)
	if status.Platform != "windows" {
		t.Errorf("Platform = %s, want windows", status.Platform)
	}
	t.Logf("checkTrust windows: trusted=%v, message=%s", status.Trusted, status.Message)
}

func TestSetupTrustWindows_NonExistent(t *testing.T) {
	result := SetupTrust(`C:\nonexistent\ca.crt`)
	if result.Success {
		t.Error("SetupTrust should fail for non-existent cert")
	}
}

func TestSetupTrustWindows_WithCert(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "ca.crt")
	if err := os.WriteFile(certPath, []byte("dummy cert"), 0644); err != nil {
		t.Fatal(err)
	}

	// Runs the real certutil install path; success depends on elevation,
	// so the assertion is on dispatch correctness, not store mutation.
	result := setupTrustForOS("windows", execRunner, certPath)
	if result.Message == "" {
		t.Error("SetupTrust must report a message")
	}
	t.Logf("setupTrust windows: success=%v, message=%s", result.Success, result.Message)
}
