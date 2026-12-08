// SPDX-License-Identifier: Apache-2.0
//go:build darwin

package catrust

import (
	"os"
	"path/filepath"
	"testing"
)

// These run only on real macOS and exercise the real dispatched trust
// path (execRunner → security). The platform matrix with fake runners is
// covered cross-OS by catrust_floor_test.go; here we verify the real
// entry points behave correctly on their native OS.

func TestCheckTrustDarwin_NonExistent(t *testing.T) {
	status := CheckTrust("/nonexistent/ca.crt")
	if status.Trusted {
		t.Error("Should not be trusted with non-existent cert")
	}
	if status.Platform != "darwin" {
		t.Errorf("Platform = %s, want darwin", status.Platform)
	}
}

func TestCheckTrustDarwin_WithCert(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "ca.crt")
	if err := os.WriteFile(certPath, []byte("dummy cert"), 0644); err != nil {
		t.Fatal(err)
	}

	status := checkTrustForOS("darwin", execRunner, certPath)
	if status.Platform != "darwin" {
		t.Errorf("Platform = %s, want darwin", status.Platform)
	}
	t.Logf("checkTrust darwin: trusted=%v, message=%s", status.Trusted, status.Message)
}

func TestSetupTrustDarwin_NonExistent(t *testing.T) {
	result := SetupTrust("/nonexistent/ca.crt")
	if result.Success {
		t.Error("SetupTrust should fail for non-existent cert")
	}
}

func TestSetupTrustDarwin_WithCert(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "ca.crt")
	if err := os.WriteFile(certPath, []byte("dummy cert"), 0644); err != nil {
		t.Fatal(err)
	}

	// Runs the real security(1) trust path; success depends on elevation,
	// so the assertion is on dispatch correctness, not store mutation.
	result := setupTrustForOS("darwin", execRunner, certPath)
	if result.Message == "" {
		t.Error("SetupTrust must report a message")
	}
	t.Logf("setupTrust darwin: success=%v, message=%s", result.Success, result.Message)
}
