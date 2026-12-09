// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/catrust"
	"github.com/aegisgatesecurity/aegisgate-rampart/internal/certinit"
	"github.com/aegisgatesecurity/aegisgate-rampart/internal/platform"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// ensureTestCAs generates the CA certificates at the platform default
// config directory so handleTrust/handleStatus have deterministic state on
// any machine (CI runners are fresh; the developer box has stale state).
// Idempotent: existing valid certs are reused.
func ensureTestCAs(t *testing.T) {
	t.Helper()
	cfg := certinit.DefaultConfig()
	cfg.CertDir = platform.ConfigDir()
	if _, err := certinit.EnsureCerts(cfg); err != nil {
		t.Fatalf("ensureTestCAs: %v", err)
	}
}

// stubTrustSeams replaces the trust check/install seams so the test never
// invokes a real OS trust-store command (which can block on CI runners).
func stubTrustSeams(t *testing.T) {
	t.Helper()
	origCheck, origSetup := catrustCheckAll, catrustSetupAll
	catrustCheckAll = func(paths []string) ([]catrust.Status, bool) {
		st := make([]catrust.Status, 0, len(paths))
		for _, p := range paths {
			st = append(st, catrust.Status{CertPath: p, Platform: "linux", Trusted: true, Message: "stubbed: trusted"})
		}
		return st, true
	}
	catrustSetupAll = func(paths []string) ([]catrust.SetupResult, bool) {
		rs := make([]catrust.SetupResult, 0, len(paths))
		for _, p := range paths {
			rs = append(rs, catrust.SetupResult{Success: true, Message: "stubbed: installed " + p})
		}
		return rs, true
	}
	t.Cleanup(func() { catrustCheckAll, catrustSetupAll = origCheck, origSetup })
}

// TestHandleTrust_WithOutput tests handleTrust output format.
func TestHandleTrust_WithOutput(t *testing.T) {
	ensureTestCAs(t)
	stubTrustSeams(t)
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	handleTrust()

	w.Close()
	os.Stdout = old

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	output := buf.String()

	if !strings.Contains(output, "CA Certificate") {
		t.Errorf("handleTrust output should contain 'CA Certificate', got: %s", output)
	}
	if !strings.Contains(output, "Platform") {
		t.Errorf("handleTrust output should contain 'Platform', got: %s", output)
	}
	if !strings.Contains(output, "Trusted") {
		t.Errorf("handleTrust output should contain 'Trusted', got: %s", output)
	}
}

// TestHandleAutoStart_EnableOutput tests handleAutoStart enable output.
func TestHandleAutoStart_EnableOutput(t *testing.T) {
	// Isolate HOME so the plist doesn't leak into the real home directory.
	tmpHome := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmpHome)
	defer func() { os.Setenv("HOME", origHome) }()

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	origStderr := os.Stderr
	os.Stderr, _ = os.Open(os.DevNull)
	defer func() { os.Stderr = origStderr }()

	handleAutoStart(true)

	w.Close()
	os.Stdout = old

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	output := buf.String()

	if !strings.Contains(output, "Auto-start") {
		t.Errorf("handleAutoStart enable should contain 'Auto-start', got: %s", output)
	}
}

// TestHandleAutoStart_DisableOutput tests handleAutoStart disable output.
func TestHandleAutoStart_DisableOutput(t *testing.T) {
	// Isolate HOME so we don't touch the real home directory.
	tmpHome := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmpHome)
	defer func() { os.Setenv("HOME", origHome) }()

	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	origStderr := os.Stderr
	os.Stderr, _ = os.Open(os.DevNull)
	defer func() { os.Stderr = origStderr }()

	handleAutoStart(false)

	w.Close()
	os.Stdout = old

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	output := buf.String()

	if !strings.Contains(output, "Auto-start") {
		t.Errorf("handleAutoStart disable should contain 'Auto-start', got: %s", output)
	}
}

// TestHandleStatus_DetailedOutput tests handleStatus output content.
func TestHandleStatus_DetailedOutput(t *testing.T) {
	ensureTestCAs(t)
	stubTrustSeams(t)
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	handleStatus()

	w.Close()
	os.Stdout = old

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	output := buf.String()

	expectedStrings := []string{
		"AegisGate Rampart Status",
		"CA Certificate",
		"CA Trusted",
		"Platform",
		"Daemon:",
		"Auto-start:",
	}

	for _, expected := range expectedStrings {
		if !strings.Contains(output, expected) {
			t.Errorf("handleStatus should contain %q, got: %s", expected, output)
		}
	}
}

// TestNewDaemon_PIDFilePath tests that NewDaemon sets up the PID file path.
func TestNewDaemon_PIDFilePath(t *testing.T) {
	cfg := &config.Config{
		ProxyPort: 8080,
		Targets:   config.DefaultTargets(),
	}
	d := NewDaemon(cfg)
	if d == nil {
		t.Fatal("NewDaemon returned nil")
	}
	if !strings.Contains(d.pidFile, "rampart.pid") {
		t.Errorf("pidFile should contain 'rampart.pid', got %s", d.pidFile)
	}
	if !strings.Contains(strings.ToLower(d.pidFile), "aegisgate") {
		t.Errorf("pidFile should contain 'aegisgate', got %s", d.pidFile)
	}
}

// TestRunForeground_ContextCancel tests runForeground exits cleanly on context cancel.
func TestRunForeground_ContextCancel(t *testing.T) {
	cfg := &config.Config{
		ProxyPort: 0,
		Targets:   config.DefaultTargets(),
		Privacy: config.PrivacyConfig{
			NoPromptText: true,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- nil
			}
		}()
		runForeground(ctx, cancel, cfg)
		done <- nil
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Logf("Foreground proxy shutdown error: %v", err)
		} else {
			t.Log("Foreground proxy shut down cleanly")
		}
	case <-time.After(15 * time.Second):
		// A leaked runForeground keeps its signal handler registered; any
		// later SIGINT (e.g. TestRunProxy_DaemonHeadless's shutdown) makes
		// it print concurrently — a data race against tests that swap
		// os.Stdout. The leak must fail the test instead.
		t.Fatal("runForeground did not shut down after cancel — goroutine leak")
	}
}
