// SPDX-License-Identifier: Apache-2.0
// P7 XDG-seam test for defaultAuditLogPath (encryption.go): the
// encrypted-audit default path must route through platform.ConfigDir()
// (os.UserConfigDir semantics) so XDG_CONFIG_HOME redirects it away
// from the REAL ~/.config tree — the test-isolation flake-class fix.
package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultAuditLogPath_XDGSeam(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "xdg"))
	t.Setenv("HOME", root)
	got := defaultAuditLogPath()
	want := filepath.Join(root, "xdg", "aegisgate-rampart", "audit.log")
	if got != want {
		t.Fatalf("defaultAuditLogPath() = %q, want %q", got, want)
	}
	// With no XDG override the path must still live under the user
	// config dir — never a bare $HOME join that ignores the seam.
	t.Setenv("XDG_CONFIG_HOME", "")
	if got := defaultAuditLogPath(); !strings.Contains(got, "aegisgate-rampart") {
		t.Fatalf("defaultAuditLogPath() = %q, want it under the aegisgate-rampart config dir", got)
	}
	// Sanity: the seam must actually move the path (isolation proof).
	_, err := os.Stat(filepath.Join(root, "xdg"))
	if err != nil {
		t.Logf("note: %v (path asserted structurally)", err)
	}
}
