// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests exercising the full auto-start platform matrix
// (darwin/linux/windows/unsupported) via the extracted enableForOS /
// disableForOS / isEnabledForOS dispatchers, with HOME/XDG redirected to
// temp directories so real files are written and verified.

//go:build !windows

package autostart

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/platform"
)

func newManagerWithTempHome(t *testing.T) *Manager {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	return New(filepath.Join(home, "bin", "rampart"))
}

func TestEnableForOS_LinuxWritesSystemdUnit(t *testing.T) {
	m := newManagerWithTempHome(t)
	if err := m.enableForOS("linux"); err != nil {
		t.Fatalf("enableForOS(linux): %v", err)
	}
	unit := m.unitPath()
	data, err := os.ReadFile(unit)
	if err != nil {
		t.Fatalf("expected systemd unit at %s: %v", unit, err)
	}
	if !strings.Contains(string(data), "[Unit]") || !strings.Contains(string(data), "ExecStart=") {
		t.Fatalf("unit file malformed:\n%s", data)
	}
	if !strings.Contains(string(data), "--daemon") {
		t.Fatalf("unit must launch rampart with --daemon:\n%s", data)
	}
	if !m.isEnabledForOS("linux") {
		t.Fatal("IsEnabled must be true after enable on linux")
	}
}

func TestEnableForOS_DarwinWritesLaunchdPlist(t *testing.T) {
	m := newManagerWithTempHome(t)
	if err := m.enableForOS("darwin"); err != nil {
		t.Fatalf("enableForOS(darwin): %v", err)
	}
	plist := m.plistPath()
	data, err := os.ReadFile(plist)
	if err != nil {
		t.Fatalf("expected launchd plist at %s: %v", plist, err)
	}
	for _, sub := range []string{"com.aegisgate.rampart", "RunAtLoad", "KeepAlive", "--daemon"} {
		if !strings.Contains(string(data), sub) {
			t.Fatalf("plist missing %q:\n%s", sub, data)
		}
	}
	if !m.isEnabledForOS("darwin") {
		t.Fatal("IsEnabled must be true after enable on darwin")
	}
}

func TestEnableForOS_Windows_RegistryStubShortCircuit(t *testing.T) {
	// On non-Windows hosts the registry stub succeeds, so enableWindows must
	// return without writing the .reg fallback file.
	m := newManagerWithTempHome(t)
	if err := m.enableWindows(); err != nil {
		t.Fatalf("enableWindows: %v", err)
	}
	regPath := filepath.Join(platform.ConfigDir(), "rampart-autostart.reg")
	if _, err := os.Stat(regPath); !os.IsNotExist(err) {
		t.Fatalf("registry stub success must skip the .reg fallback, stat err = %v", err)
	}
	if m.isEnabledForOS("windows") {
		t.Fatal("registry stub must report not enabled on non-Windows hosts")
	}
}

func TestDisableWindows_RegFallbackRemovalIsSafe(t *testing.T) {
	// Pre-create the fallback file; disableWindows must remove it and
	// succeed even though the registry stub is a no-op.
	m := newManagerWithTempHome(t)
	regPath := filepath.Join(platform.ConfigDir(), "rampart-autostart.reg")
	if err := os.MkdirAll(filepath.Dir(regPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(regPath, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.disableWindows(); err != nil {
		t.Fatalf("disableWindows: %v", err)
	}
	if _, err := os.Stat(regPath); !os.IsNotExist(err) {
		t.Fatalf(".reg file must be removed by disableWindows, stat err = %v", err)
	}
}

func TestEnableWindows_RegFallbackContent(t *testing.T) {
	// Drive the .reg fallback rendering directly so its content is asserted
	// on every host (reached on Windows when the direct registry write fails).
	m := newManagerWithTempHome(t)
	regContent := m.regFileContent()
	if !strings.Contains(regContent, "Windows Registry Editor Version 5.00") {
		t.Fatalf("reg content must start with the editor header:\n%s", regContent)
	}
	if !strings.Contains(regContent, `"AegisGateRampart"="`) {
		t.Fatalf("reg content must set the AegisGateRampart run key:\n%s", regContent)
	}
	if !strings.Contains(regContent, "--daemon") {
		t.Fatalf("reg content must launch with --daemon:\n%s", regContent)
	}
}

func TestDisableForOS_AllPlatforms(t *testing.T) {
	m := newManagerWithTempHome(t)
	for _, goos := range []string{"linux", "darwin", "windows"} {
		if err := m.enableForOS(goos); err != nil {
			t.Fatalf("enableForOS(%s): %v", goos, err)
		}
		if err := m.disableForOS(goos); err != nil {
			t.Fatalf("disableForOS(%s): %v", goos, err)
		}
		if m.isEnabledForOS(goos) {
			t.Fatalf("IsEnabled(%s) must be false after disable", goos)
		}
		// Disable must be idempotent (second call still succeeds).
		if err := m.disableForOS(goos); err != nil {
			t.Fatalf("disableForOS(%s) must be idempotent: %v", goos, err)
		}
	}
}

func TestEnableDisableForOS_UnsupportedPlatform(t *testing.T) {
	m := newManagerWithTempHome(t)
	if err := m.enableForOS("plan9"); err == nil || !strings.Contains(err.Error(), "unsupported platform") {
		t.Fatalf("enableForOS(plan9) must fail with unsupported platform, got %v", err)
	}
	if err := m.disableForOS("plan9"); err == nil || !strings.Contains(err.Error(), "unsupported platform") {
		t.Fatalf("disableForOS(plan9) must fail with unsupported platform, got %v", err)
	}
	if m.isEnabledForOS("plan9") {
		t.Fatal("isEnabledForOS(plan9) must be false")
	}
}

func TestDisableLinux_RealFileRemoval(t *testing.T) {
	m := newManagerWithTempHome(t)
	if err := m.enableForOS("linux"); err != nil {
		t.Fatal(err)
	}
	// Corrupt permissions would break removal; instead verify the real file
	// is gone after Disable. disableForOS("linux") pins the linux path so
	// the assertion holds on every host (plain Disable() dispatches by
	// runtime.GOOS and would run the launchd path on macOS).
	if err := m.disableForOS("linux"); err != nil {
		t.Fatalf("disableForOS(linux): %v", err)
	}
	if _, err := os.Stat(m.unitPath()); !os.IsNotExist(err) {
		t.Fatalf("unit file must be removed, stat err = %v", err)
	}
}

func TestEnableLinux_UnitDirCreationFailure(t *testing.T) {
	// Point HOME at a file (not a directory) so MkdirAll fails.
	f := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", f)
	m := New("/bin/rampart")
	if err := m.enableLinux(); err == nil {
		t.Fatal("enableLinux must fail when the unit directory cannot be created")
	}
}

func TestEnableDarwin_PlistDirCreationFailure(t *testing.T) {
	f := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", f)
	m := New("/bin/rampart")
	if err := m.enableDarwin(); err == nil {
		t.Fatal("enableDarwin must fail when LaunchAgents cannot be created")
	}
}

func TestIsEnabledDarwin_Absent(t *testing.T) {
	m := newManagerWithTempHome(t)
	if m.isEnabledDarwin() {
		t.Fatal("no plist written yet; IsEnabled(darwin) must be false")
	}
}

func TestRegistryStub_Surface(t *testing.T) {
	if err := enableWindowsRegistry("/bin/rampart --daemon"); err != nil {
		t.Fatalf("registry stub enable must be a no-op success, got %v", err)
	}
	if err := disableWindowsRegistry(); err != nil {
		t.Fatalf("registry stub disable must be a no-op success, got %v", err)
	}
	if isEnabledWindowsRegistry() {
		t.Fatal("registry stub must report not enabled")
	}
}

func TestWriteRegFallback(t *testing.T) {
	m := newManagerWithTempHome(t)
	if err := m.writeRegFallback(); err != nil {
		t.Fatalf("writeRegFallback: %v", err)
	}
	regPath := filepath.Join(platform.ConfigDir(), "rampart-autostart.reg")
	data, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatalf("expected .reg file: %v", err)
	}
	if !strings.Contains(string(data), "Windows Registry Editor Version 5.00") {
		t.Fatalf("reg fallback content malformed:\n%s", data)
	}
	if !m.isEnabledForOS("windows") {
		t.Fatal("IsEnabled(windows) must be true after the .reg fallback file exists")
	}
}

func TestDisableLinux_RemoveErrorPropagates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	m := New("/bin/rampart")
	if err := m.enableLinux(); err != nil {
		t.Fatal(err)
	}
	// Make the parent directory non-writable so os.Remove fails with a
	// real error (not IsNotExist).
	dir := filepath.Dir(m.unitPath())
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755) //nolint:errcheck
	if err := m.disableLinux(); err == nil {
		t.Fatal("disableLinux must propagate non-IsNotExist removal errors")
	}
}

func TestDisableDarwin_RemoveErrorPropagates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	m := New("/bin/rampart")
	if err := m.enableDarwin(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(m.plistPath())
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755) //nolint:errcheck
	if err := m.disableDarwin(); err == nil {
		t.Fatal("disableDarwin must propagate non-IsNotExist removal errors")
	}
}
