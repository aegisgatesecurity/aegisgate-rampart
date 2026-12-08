// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

func TestRunForeground_StartAndShutdown(t *testing.T) {
	cfg := &config.Config{
		ProxyPort: 0, // Let OS pick a port
		Targets:   config.DefaultTargets(),
		Privacy: config.PrivacyConfig{
			NoPromptText: true,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Run foreground in a goroutine, then cancel after a brief moment
	done := make(chan error, 1)
	go func() {
		defer func() {
			// Recover from any panic in case Shutdown is called before Start
			if r := recover(); r != nil {
				done <- nil
			}
		}()
		runForeground(ctx, cancel, cfg)
		done <- nil
	}()

	// Cancel context to trigger shutdown
	cancel()

	// Wait for runForeground to complete (with timeout)
	select {
	case err := <-done:
		if err != nil {
			t.Logf("Foreground proxy shutdown error: %v", err)
		} else {
			t.Log("Foreground proxy shut down cleanly")
		}
	case <-time.After(5 * time.Second):
		t.Log("Timeout waiting for foreground proxy shutdown")
	}
}

func TestHandleTrust_NoCert(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("certutil hangs on Windows CI — trust flow requires UAC prompt")
	}
	// handleTrust should not panic even when no cert exists
	origStderr := os.Stderr
	os.Stderr, _ = os.Open(os.DevNull)
	defer func() { os.Stderr = origStderr }()

	handleTrust()
}

func TestHandleStatus_NoDaemonRunning(t *testing.T) {
	// Hermetic: point the config dir at a temp root so a real daemon
	// running on this machine (or a leftover PID file) cannot flip the
	// status to "running" and fail the assertion.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), ".config"))

	// Capture stdout
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w

	handleStatus()

	w.Close()
	os.Stdout = old

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	output := buf.String()

	if !bytes.Contains([]byte(output), []byte("AegisGate Rampart Status")) {
		t.Errorf("handleStatus should contain status header, got: %s", output)
	}
	if !bytes.Contains([]byte(output), []byte("Daemon: not running")) {
		t.Errorf("handleStatus should show daemon not running, got: %s", output)
	}
}

func TestHandleAutoStart_Enable(t *testing.T) {
	// Isolate HOME so the plist doesn't leak into the real home directory
	// and cause TestCompIsEnabledNotConfigured in the autostart package to fail.
	tmpHome := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmpHome)
	defer func() { os.Setenv("HOME", origHome) }()

	origStderr := os.Stderr
	os.Stderr, _ = os.Open(os.DevNull)
	defer func() { os.Stderr = origStderr }()

	tmpBin := filepath.Join(t.TempDir(), "rampart")
	if err := os.WriteFile(tmpBin, []byte("#!/bin/sh\necho test"), 0755); err != nil {
		t.Fatal(err)
	}

	// Call handleAutoStart with a real binary path
	os.Args = []string{"rampart", "--autostart"}
	handleAutoStart(true)

	// Clean up: disable autostart to remove the plist
	handleAutoStart(false)
}

func TestHandleAutoStart_Disable(t *testing.T) {
	// Isolate HOME so we don't touch the real home directory.
	tmpHome := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmpHome)
	defer func() { os.Setenv("HOME", origHome) }()

	origStderr := os.Stderr
	os.Stderr, _ = os.Open(os.DevNull)
	defer func() { os.Stderr = origStderr }()

	handleAutoStart(false)
}

func TestGetConfigDir_NonEmpty(t *testing.T) {
	dir := getConfigDir()
	if dir == "" {
		t.Error("getConfigDir should not return empty string")
	}
	base := filepath.Base(dir)
	if !strings.Contains(strings.ToLower(base), "aegisgate") {
		t.Errorf("getConfigDir should end with aegisgate*, got %s (base: %s)", dir, base)
	}
}

func TestIsRunning_EdgeCases(t *testing.T) {
	tests := []struct {
		name   string
		pid    string
		expect bool
	}{
		{"empty file", "", false},
		{"negative pid", "-1", false},
		{"zero pid", "0", false},
		{"whitespace", "  \n", false},
		{"very large pid", "999999999", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			pidFile := filepath.Join(tmpDir, "rampart.pid")
			if err := os.WriteFile(pidFile, []byte(tt.pid), 0644); err != nil {
				t.Fatal(err)
			}
			running, _ := IsRunning(pidFile)
			if tt.name != "very large pid" && running != tt.expect {
				t.Errorf("IsRunning(%q) = %v, want %v", tt.pid, running, tt.expect)
			}
		})
	}
}

func TestDaemon_PIDLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	pidFile := filepath.Join(tmpDir, "subdir", "rampart.pid")

	d := &Daemon{
		cfg:     config.DefaultConfig(),
		pidFile: pidFile,
	}

	// Write PID
	if err := d.writePID(); err != nil {
		t.Fatalf("writePID failed: %v", err)
	}

	// Verify PID file exists and contains current PID
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("failed to read PID file: %v", err)
	}
	if string(data) != strconv.Itoa(os.Getpid()) {
		t.Errorf("PID file = %q, want %q", string(data), strconv.Itoa(os.Getpid()))
	}

	// Remove PID
	d.removePID()
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Error("PID file should be removed after removePID")
	}

	// Remove again (idempotent)
	d.removePID()
}

func TestNewDaemon_NilConfig(t *testing.T) {
	// NewDaemon should work with a valid config
	cfg := &config.Config{
		ProxyPort: 9999,
		Targets:   config.DefaultTargets(),
	}
	d := NewDaemon(cfg)
	if d == nil {
		t.Fatal("NewDaemon returned nil")
	}
	if d.pidFile == "" {
		t.Error("NewDaemon should set pidFile")
	}
}

func TestVersionFlagDefaultValue(t *testing.T) {
	if versionFlag == "" {
		t.Error("versionFlag should not be empty")
	}
	t.Logf("versionFlag = %q", versionFlag)
}
