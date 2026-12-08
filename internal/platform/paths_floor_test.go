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

func TestConfigDir_XDGOverride(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/tmp/agr-cfg")
	dir := ConfigDir()
	if want := filepath.Join("/tmp/agr-cfg", "aegisgate-rampart"); dir != want {
		t.Fatalf("ConfigDir with XDG_CONFIG_HOME = %q, want %q", dir, want)
	}
}

func TestConfigDir_RelativeXDGUsesHomeFallback(t *testing.T) {
	// A relative XDG_CONFIG_HOME makes os.UserConfigDir fail; the code must
	// fall back to $HOME/.config/aegisgate-rampart.
	t.Setenv("XDG_CONFIG_HOME", "relative/not-absolute")
	home := t.TempDir()
	t.Setenv("HOME", home)
	want := filepath.Join(home, ".config", "aegisgate-rampart")
	if got := ConfigDir(); got != want {
		t.Fatalf("ConfigDir with relative XDG = %q, want %q", got, want)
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
	t.Setenv("XDG_CACHE_HOME", "/tmp/agr-cache")
	if want := filepath.Join("/tmp/agr-cache", "aegisgate-rampart"); CacheDir() != want {
		t.Fatalf("CacheDir with XDG_CACHE_HOME = %q, want %q", CacheDir(), want)
	}
}

func TestCacheDir_HomeFallback(t *testing.T) {
	// Relative XDG_CACHE_HOME makes os.UserCacheDir fail → $HOME/.cache fallback.
	t.Setenv("XDG_CACHE_HOME", "relative/not-abs")
	home := t.TempDir()
	t.Setenv("HOME", home)
	if want := filepath.Join(home, ".cache", "aegisgate-rampart"); CacheDir() != want {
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
