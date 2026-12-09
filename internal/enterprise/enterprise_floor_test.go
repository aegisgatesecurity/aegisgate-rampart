// SPDX-License-Identifier: Apache-2.0
// Per-package floor tests for internal/enterprise: config load/save failure
// paths, disconnect with a corrupted config path, home-dir fallback, and the
// full testConnection verdict matrix. Real assertions; no skips.

package enterprise

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadConfig_ErrorPaths(t *testing.T) {
	// A directory where the config file should be makes ReadFile fail
	// with something other than not-exist.
	dir := t.TempDir()
	g := &Gate{configPath: dir}
	if err := g.loadConfig(); err == nil {
		t.Fatal("loadConfig must fail when the config path is a directory")
	}

	// Corrupt JSON is an error, not a silent reset.
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	g2 := &Gate{configPath: bad}
	if err := g2.loadConfig(); err == nil {
		t.Fatal("loadConfig must fail on corrupt JSON")
	}

	// A valid config loads the URL/token but never auto-connects (HIGH-10).
	good := filepath.Join(t.TempDir(), "good.json")
	if err := os.WriteFile(good, []byte(`{"url":"https://platform.example","api_token":"tok"}`), 0600); err != nil {
		t.Fatal(err)
	}
	g3 := &Gate{configPath: good}
	if err := g3.loadConfig(); err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if g3.platformURL != "https://platform.example" || g3.apiToken != "tok" {
		t.Fatalf("config fields must load: %+v", g3)
	}
	if g3.isConnected {
		t.Fatal("loading a config must never auto-connect (HIGH-10 fix)")
	}
}

func TestSaveConfig_WritesAndRoundTrips(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cfg", "platform.json") // parent dir does not exist
	g := &Gate{configPath: p, platformURL: "https://platform.example", apiToken: "tok"}
	if err := g.saveConfig(); err != nil {
		t.Fatalf("saveConfig must create the parent directory: %v", err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "https://platform.example") {
		t.Fatalf("saved config must contain the URL: %s", data)
	}
}

func TestDisconnect_ConfigPathNotRemovable(t *testing.T) {
	// os.Remove on a non-empty directory fails with a non-NotExist error,
	// which Disconnect must surface instead of swallowing.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "keep"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	g := &Gate{configPath: dir, isConnected: true, platformURL: "u", apiToken: "t"}
	if err := g.Disconnect(); err == nil {
		t.Fatal("Disconnect must surface config-removal failures")
	}
	if g.isConnected || g.platformURL != "" || g.apiToken != "" {
		t.Fatalf("state must be cleared even when removal fails: %+v", g)
	}
}

func TestGetConfigPath_XDGSeam(t *testing.T) {
	// P7 isolation: getConfigPath must route through platform.ConfigDir()
	// (os.UserConfigDir semantics), so the config seams redirect it away
	// from the REAL user config tree — the flake-class fix. The seams are
	// GOOS-specific (verified against the Go 1.27 stdlib): linux reads an
	// absolute $XDG_CONFIG_HOME, macOS derives $HOME/Library/Application
	// Support (XDG ignored by design), Windows reads %AppData%. Redirect
	// EVERY seam and assert each platform's REAL resolution.
	root := t.TempDir()
	xdg := filepath.Join(root, "xdg")
	home := filepath.Join(root, "home")
	appData := filepath.Join(root, "appdata")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("HOME", home)
	t.Setenv("AppData", appData)
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "localappdata"))

	var want string
	switch runtime.GOOS {
	case "darwin":
		want = filepath.Join(home, "Library", "Application Support", "aegisgate-rampart", "aegisgate-platform.json")
	case "windows":
		want = filepath.Join(appData, "AegisGate Rampart", "aegisgate-platform.json")
	default: // linux
		want = filepath.Join(xdg, "aegisgate-rampart", "aegisgate-platform.json")
	}
	if got := getConfigPath(); got != want {
		t.Fatalf("expected %q, got %q (GOOS=%s)", want, got, runtime.GOOS)
	}
	// And the default path stays inside the user config dir (never CWD),
	// even when home is unavailable (UserConfigDir + UserHomeDir + the
	// Windows AppData/LOCALAPPDATA fallbacks all fail).
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Setenv("AppData", "")
	t.Setenv("LOCALAPPDATA", "")
	if got := getConfigPath(); filepath.IsAbs(got) {
		t.Fatalf("expected non-absolute fallback when home is unavailable, got %q", got)
	}
}

func TestTestConnection_VerdictMatrix(t *testing.T) {
	// Unreachable host: connectivity is REQUIRED (HIGH-9 fix) — no silent pass.
	if err := testConnection("http://127.0.0.1:1", "tok"); err == nil || !strings.Contains(err.Error(), "cannot reach") {
		t.Fatalf("unreachable platform must fail, got %v", err)
	}
	// Malformed URL fails at request creation.
	if err := testConnection("http://bad\nurl", "tok"); err == nil || !strings.Contains(err.Error(), "create request") {
		t.Fatalf("malformed URL must fail at request creation, got %v", err)
	}
	// 401 means the token is invalid.
	unauthorized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	defer unauthorized.Close()
	if err := testConnection(unauthorized.URL, "tok"); err == nil || !strings.Contains(err.Error(), "invalid API token") {
		t.Fatalf("401 must mean invalid token, got %v", err)
	}
	// Any other non-200 is a failed health check.
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer broken.Close()
	if err := testConnection(broken.URL, "tok"); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("non-200 must fail the health check, got %v", err)
	}
	// A healthy 200 passes.
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer healthy.Close()
	if err := testConnection(healthy.URL, "tok"); err != nil {
		t.Fatalf("healthy platform must pass, got %v", err)
	}
	// Trailing slash is trimmed before the health path is appended.
	if err := testConnection(healthy.URL+"/", "tok"); err != nil {
		t.Fatalf("trailing slash must be tolerated, got %v", err)
	}
}
