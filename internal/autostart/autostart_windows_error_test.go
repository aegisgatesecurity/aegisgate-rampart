// SPDX-License-Identifier: Apache-2.0
//go:build !windows

package autostart

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/platform"
)

// HIGH-FIX (hygiene #1): a failed registry Run-key removal must propagate —
// Disable() must never report success while autostart may remain enabled.
func TestDisableWindows_RegistryErrorPropagates(t *testing.T) {
	orig := disableWindowsRegistryFn
	defer func() { disableWindowsRegistryFn = orig }()

	injected := errors.New("access denied: registry Run key")
	disableWindowsRegistryFn = func() error { return injected }

	m := &Manager{}
	err := m.disableWindows()
	if err == nil {
		t.Fatalf("disableWindows() = nil, want error wrapping injected registry failure")
	}
	if !errors.Is(err, injected) {
		t.Errorf("disableWindows() error does not wrap injected cause: %v", err)
	}
	if !strings.Contains(err.Error(), "registry Run-key entry") {
		t.Errorf("error message lacks context about the registry removal: %v", err)
	}
}

// HIGH-FIX (hygiene #2): a failed .reg fallback-file removal must surface;
// an absent file remains fine.
func TestDisableWindows_RegFileRemovalErrorPropagates(t *testing.T) {
	regPath := filepath.Join(platform.ConfigDir(), "rampart-autostart.reg")
	if err := os.MkdirAll(platform.ConfigDir(), 0755); err != nil {
		t.Fatalf("preparing config dir: %v", err)
	}
	// A non-empty directory at the .reg path makes os.Remove fail (ENOTEMPTY).
	if err := os.Mkdir(regPath, 0755); err != nil {
		t.Fatalf("preparing blocking dir at %s: %v", regPath, err)
	}
	if err := os.WriteFile(filepath.Join(regPath, "blocking-entry"), []byte("x"), 0644); err != nil {
		t.Fatalf("making blocking dir non-empty: %v", err)
	}
	defer os.RemoveAll(regPath)

	m := &Manager{}
	err := m.disableWindows()
	if err == nil {
		t.Fatalf("disableWindows() = nil, want error for failed .reg-file removal")
	}
	if !strings.Contains(err.Error(), regPath) {
		t.Errorf("error message should name the .reg path: %v", err)
	}
}

// Control: with the registry stub succeeding and no .reg file present,
// disableWindows returns nil (absent file is not an error).
func TestDisableWindows_SuccessWhenAbsent(t *testing.T) {
	regPath := filepath.Join(platform.ConfigDir(), "rampart-autostart.reg")
	os.Remove(regPath) // best-effort cleanup of a prior test's blocking dir

	m := &Manager{}
	if err := m.disableWindows(); err != nil {
		t.Errorf("disableWindows() = %v, want nil with no leftover .reg file", err)
	}
}
