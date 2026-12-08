// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests for the platform path helpers, including the
// fallback branches (unreachable with a normal HOME) driven via env
// manipulation, and the extracted dataDirForOS platform switch.

//go:build !windows

package platform

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// wantConfigDir returns the REAL expected ConfigDir for the running OS with
// the given XDG_CONFIG_HOME: os.UserConfigDir honors XDG only on Linux —
// on macOS it always resolves $HOME/Library/Application Support (XDG is
// ignored by design there; that IS the platform behavior we assert).
func wantConfigDir(xdg, home string) string {
	if runtime.GOOS == "linux" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "aegisgate-rampart")
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "aegisgate-rampart")
	default: // linux fallback and other unix
		return filepath.Join(home, ".config", "aegisgate-rampart")
	}
}

func TestConfigDir_XDGOverride(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "/tmp/agr-cfg")
	if want := wantConfigDir("/tmp/agr-cfg", home); ConfigDir() != want {
		t.Fatalf("ConfigDir with XDG_CONFIG_HOME = %q, want %q", ConfigDir(), want)
	}
}

func TestConfigDir_RelativeXDGUsesHomeFallback(t *testing.T) {
	// A relative XDG_CONFIG_HOME makes os.UserConfigDir fail on Linux;
	// the code must fall back. On macOS XDG is ignored entirely and the
	// canonical Library path is returned regardless.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "relative/not-absolute")
	if want := wantConfigDir("relative/not-absolute", home); ConfigDir() != want {
		t.Fatalf("ConfigDir with relative XDG = %q, want %q", ConfigDir(), want)
	}
}

func TestConfigDir_HomeFallback(t *testing.T) {
	// XDG unset + HOME set: os.UserConfigDir succeeds via $HOME/.config.
	t.Setenv("XDG_CONFIG_HOME", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := ConfigDir()
	want := filepath.Join(home, ".config", "aegisgate-rampart")
	if runtime.GOOS == "linux" && dir != want {
		t.Fatalf("ConfigDir on linux = %q, want %q", dir, want)
	}
}

func TestConfigDir_NoHomeDotFallback(t *testing.T) {
	// No XDG and no HOME: every lookup fails, so the "." fallback must fire.
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	if dir := ConfigDir(); dir != "." {
		t.Fatalf("ConfigDir with no HOME should be \".\", got %q", dir)
	}
}

func TestDataDir_NoHomeFallsBackToConfigDir(t *testing.T) {
	t.Setenv("HOME", "")
	if got := DataDir(); got != ConfigDir() {
		t.Fatalf("DataDir with no HOME should equal ConfigDir(), got %q vs %q", got, ConfigDir())
	}
}

func TestCacheDir_XDGOverride(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", "/tmp/agr-cache")
	// os.UserCacheDir honors XDG only on Linux; on macOS it always
	// resolves $HOME/Library/Caches (real platform behavior).
	var want string
	switch runtime.GOOS {
	case "darwin":
		want = filepath.Join(home, "Library", "Caches", "aegisgate-rampart")
	default:
		want = filepath.Join("/tmp/agr-cache", "aegisgate-rampart")
	}
	if CacheDir() != want {
		t.Fatalf("CacheDir with XDG_CACHE_HOME = %q, want %q", CacheDir(), want)
	}
}

func TestCacheDir_HomeFallback(t *testing.T) {
	// Relative XDG_CACHE_HOME makes os.UserCacheDir fail on Linux →
	// $HOME/.cache fallback. On macOS XDG is ignored and the canonical
	// Library/Caches path is returned.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", "relative/not-abs")
	var want string
	switch runtime.GOOS {
	case "darwin":
		want = filepath.Join(home, "Library", "Caches", "aegisgate-rampart")
	default:
		want = filepath.Join(home, ".cache", "aegisgate-rampart")
	}
	if CacheDir() != want {
		t.Fatalf("CacheDir home fallback = %q, want %q", CacheDir(), want)
	}
}

func TestCacheDir_NoHomeDotFallback(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "")
	if dir := CacheDir(); dir != "." {
		t.Fatalf("CacheDir with no HOME should be \".\", got %q", dir)
	}
}

func TestDataDirForOS_Darwin(t *testing.T) {
	got := dataDirForOS("darwin", "/Users/tester")
	want := filepath.Join("/Users/tester", "Library", "Application Support", "aegisgate-rampart")
	if got != want {
		t.Fatalf("dataDirForOS(darwin) = %q, want %q", got, want)
	}
}

func TestDataDirForOS_Linux(t *testing.T) {
	got := dataDirForOS("linux", "/home/tester")
	want := filepath.Join("/home/tester", ".local", "share", "aegisgate-rampart")
	if got != want {
		t.Fatalf("dataDirForOS(linux) = %q, want %q", got, want)
	}
}

func TestDataDirForOS_UnknownOSUsesLinuxLayout(t *testing.T) {
	got := dataDirForOS("plan9", "/users/tester")
	want := filepath.Join("/users/tester", ".local", "share", "aegisgate-rampart")
	if got != want {
		t.Fatalf("dataDirForOS(unknown) should use the Linux layout, got %q, want %q", got, want)
	}
}

func TestDataDir_LinuxPath(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-specific path layout assertion; macOS is covered by TestDataDirForOS_Darwin")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	want := filepath.Join(home, ".local", "share", "aegisgate-rampart")
	if got := DataDir(); got != want {
		t.Fatalf("DataDir on linux = %q, want %q", got, want)
	}
}
