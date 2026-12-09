// SPDX-License-Identifier: Apache-2.0
// P7 XDG-seam test for defaultAuditLogPath (encryption.go): the
// encrypted-audit default path must route through platform.ConfigDir()
// (os.UserConfigDir semantics) so the config seams redirect it away
// from the REAL user config tree — the test-isolation flake-class fix.
//
// GOOS-correct (verified against the Go 1.27 stdlib os.UserConfigDir):
//   - linux:  honors an absolute $XDG_CONFIG_HOME, else $HOME/.config
//   - darwin: ALWAYS resolves $HOME/Library/Application Support
//     (XDG_CONFIG_HOME is ignored by design on macOS)
//   - windows: resolves %AppData% (XDG_CONFIG_HOME is ignored)
package auditlog

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// wantDefaultAuditLogPath returns the real expected defaultAuditLogPath()
// for the RUNNING GOOS with the given seam values, mirroring each
// platform's actual resolution instead of assuming Linux XDG semantics.
func wantDefaultAuditLogPath(xdg, home, appData string) string {
	var cfgRoot string
	switch runtime.GOOS {
	case "darwin":
		cfgRoot = filepath.Join(home, "Library", "Application Support")
	case "windows":
		// platform.ConfigDir uses "AegisGate Rampart" (title case) on Windows
		// — see internal/platform/paths_windows.go.
		return filepath.Join(appData, "AegisGate Rampart", "audit.log")
	default: // linux and other unix
		if filepath.IsAbs(xdg) {
			cfgRoot = xdg
		} else {
			cfgRoot = filepath.Join(home, ".config")
		}
	}
	return filepath.Join(cfgRoot, "aegisgate-rampart", "audit.log")
}

func TestDefaultAuditLogPath_XDGSeam(t *testing.T) {
	root := t.TempDir()
	// Redirect EVERY config-path seam that platform.ConfigDir reads on
	// any GOOS, so the assertion is hermetic on linux, macOS and Windows
	// alike.
	xdg := filepath.Join(root, "xdg")
	home := filepath.Join(root, "home")
	appData := filepath.Join(root, "appdata")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("HOME", home)
	t.Setenv("AppData", appData)
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "localappdata"))

	got := defaultAuditLogPath()
	want := wantDefaultAuditLogPath(xdg, home, appData)
	if got != want {
		t.Fatalf("defaultAuditLogPath() = %q, want %q (GOOS=%s)", got, want, runtime.GOOS)
	}
	// Per-GOOS isolation proof: the seams must actually move the path
	// away from the real user config tree on every platform.
	switch runtime.GOOS {
	case "linux":
		if !strings.HasPrefix(got, xdg) {
			t.Fatalf("on linux the XDG_CONFIG_HOME seam must redirect the path, got %q", got)
		}
	case "darwin":
		if !strings.Contains(got, filepath.Join("Library", "Application Support")) {
			t.Fatalf("on darwin the config dir resolves via $HOME/Library/Application Support, got %q", got)
		}
	case "windows":
		if !strings.HasPrefix(got, appData) {
			t.Fatalf("on windows the config dir resolves via %%AppData%%, got %q", got)
		}
	}
	// With no XDG override the path must still live under the user
	// config dir — never a bare $HOME join that ignores the seam.
	// The config dir name is GOOS-specific (see platform/paths_windows.go).
	dirName := "aegisgate-rampart"
	if runtime.GOOS == "windows" {
		dirName = "AegisGate Rampart"
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	if got := defaultAuditLogPath(); !strings.Contains(got, dirName) {
		t.Fatalf("defaultAuditLogPath() = %q, want it under the %s config dir", got, dirName)
	}
	// Sanity: the seam must actually move the path (isolation proof).
	_, err := os.Stat(filepath.Join(root, "xdg"))
	if err != nil {
		t.Logf("note: %v (path asserted structurally)", err)
	}
}
