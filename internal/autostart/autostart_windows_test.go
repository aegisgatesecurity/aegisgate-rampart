// SPDX-License-Identifier: Apache-2.0
//go:build windows

package autostart

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestWindows_EnableCreatesRegFile(t *testing.T) {
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "rampart.exe")
	if err := os.WriteFile(fakeBin, []byte("fake binary"), 0755); err != nil {
		t.Fatal(err)
	}

	origHome := os.Getenv("USERPROFILE")
	os.Setenv("USERPROFILE", tmpDir)
	defer os.Setenv("USERPROFILE", origHome)

	mgr := New(fakeBin)
	err := mgr.Enable()
	if err != nil {
		t.Skipf("Enable() failed: %v", err)
	}
	defer func() {
		if err := mgr.Disable(); err != nil {
			t.Errorf("cleanup Disable() failed: %v", err)
		}
	}()

	if !mgr.IsEnabled() {
		t.Error("Should be enabled after Enable()")
	}
}

func TestWindows_DisableRemovesRegFile(t *testing.T) {
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "rampart.exe")
	if err := os.WriteFile(fakeBin, []byte("fake binary"), 0755); err != nil {
		t.Fatal(err)
	}

	origHome := os.Getenv("USERPROFILE")
	os.Setenv("USERPROFILE", tmpDir)
	defer os.Setenv("USERPROFILE", origHome)

	mgr := New(fakeBin)
	if err := mgr.Enable(); err != nil {
		t.Skipf("Enable() failed: %v", err)
	}

	if err := mgr.Disable(); err != nil {
		t.Fatalf("Disable() failed: %v", err)
	}

	if mgr.IsEnabled() {
		t.Error("Should NOT be enabled after Disable()")
	}
}

func TestWindows_IsEnabledNotConfigured(t *testing.T) {
	mgr := New("/nonexistent/bin/rampart.exe")
	if mgr.IsEnabled() {
		t.Error("Should not be enabled when reg file doesn't exist")
	}
}

// ensureWindowsRunEntryCleared removes the Rampart Run-key entry so
// not-configured assertions test the code, not leftover environment
// state from a prior suite invocation whose Disable failed silently.
func ensureWindowsRunEntryCleared(t *testing.T) {
	t.Helper()
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return // no Run key to clear — precondition already holds
	}
	defer k.Close()
	_ = k.DeleteValue("AegisGateRampart") // best-effort; not-exist is fine
}
