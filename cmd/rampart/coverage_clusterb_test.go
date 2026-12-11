// SPDX-License-Identifier: Apache-2.0
// AegisGate Rampart - Cluster B coverage tests (cmd/rampart).

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestClusterB_ProcessExistsUnknownPid(t *testing.T) {
	// 999999999 is far beyond any kernel pid_max, so the signal probe must fail.
	if processExists(999999999) {
		t.Fatal("processExists(999999999) = true, want false for a pid beyond pid_max")
	}
}

func TestClusterB_RunWebhookAddMissingRequiredFlags(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	err := runWebhookAdd([]string{})
	if err == nil || !strings.Contains(err.Error(), "-name and -url are required") {
		t.Fatalf("runWebhookAdd() error = %v, want '-name and -url are required'", err)
	}

	err = runWebhookAdd([]string{"-name", "only-name"})
	if err == nil || !strings.Contains(err.Error(), "-name and -url are required") {
		t.Fatalf("runWebhookAdd(-name only) error = %v, want '-name and -url are required'", err)
	}
}

func TestClusterB_RunWebhookRemoveMissingID(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	err := runWebhookRemove([]string{})
	if err == nil || !strings.Contains(err.Error(), "webhook ID required") {
		t.Fatalf("runWebhookRemove() error = %v, want 'webhook ID required'", err)
	}
}

func TestClusterB_RunWebhookRemoveSaveError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)

	dir := filepath.Join(tmp, "aegisgate-rampart")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	data, err := json.Marshal(map[string]any{
		"webhooks": []any{
			map[string]any{"id": "wh_x", "name": "n", "url": "https://example.com/hook", "enabled": true},
		},
	})
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "webhooks.json"), data, 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	// Make the config file read-only so saving the trimmed config fails.
	if err := os.Chmod(filepath.Join(dir, "webhooks.json"), 0o444); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "webhooks.json"), 0o644) })

	err = runWebhookRemove([]string{"wh_x"})
	if err == nil || !strings.Contains(err.Error(), "save config") {
		t.Fatalf("runWebhookRemove error = %v, want a save-config error", err)
	}
}

func TestClusterB_RunConfigVerifyMissingPath(t *testing.T) {
	err := runConfigVerify([]string{"-json"})
	if err == nil || !strings.Contains(err.Error(), "config file path required") {
		t.Fatalf("runConfigVerify(-json) error = %v, want 'config file path required'", err)
	}

	err = runConfigVerify([]string{})
	if err == nil || !strings.Contains(err.Error(), "config file path required") {
		t.Fatalf("runConfigVerify() error = %v, want 'config file path required'", err)
	}
}

func TestClusterB_RunConfigHashNoFiles(t *testing.T) {
	err := runConfigHash([]string{filepath.Join(t.TempDir(), "missing.conf")})
	if err == nil || !strings.Contains(err.Error(), "no config files processed") {
		t.Fatalf("runConfigHash(missing file) error = %v, want 'no config files processed'", err)
	}
}

func TestClusterB_HandleStatusRunningBranch(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)

	dir := filepath.Join(tmp, "aegisgate-rampart")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	pidData := []byte(strconv.Itoa(os.Getpid()))
	if err := os.WriteFile(filepath.Join(dir, "rampart.pid"), pidData, 0o644); err != nil {
		t.Fatalf("write pid file: %v", err)
	}

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	handleStatus()
	os.Stdout = old
	_ = w.Close()

	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read captured stdout: %v", err)
	}
	if !strings.Contains(string(out), "Daemon: running") {
		t.Fatalf("handleStatus output = %q, want it to report the daemon as running", string(out))
	}
}

func TestClusterB_RunProxyInvalidConfigError(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)

	dir := filepath.Join(tmp, "aegisgate-rampart")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatalf("write config fixture: %v", err)
	}

	err := runProxy()
	if err == nil || !strings.Contains(err.Error(), "loading config") {
		t.Fatalf("runProxy() error = %v, want a loading-config error", err)
	}
}

func TestClusterB_IsRunningBranches(t *testing.T) {
	tmp := t.TempDir()

	running, pid := IsRunning(filepath.Join(tmp, "missing.pid"))
	if running || pid != 0 {
		t.Fatalf("IsRunning(missing) = (%v, %d), want (false, 0)", running, pid)
	}

	garbage := filepath.Join(tmp, "garbage.pid")
	if err := os.WriteFile(garbage, []byte("not-a-pid"), 0o644); err != nil {
		t.Fatalf("write garbage pid file: %v", err)
	}
	running, pid = IsRunning(garbage)
	if running || pid != 0 {
		t.Fatalf("IsRunning(garbage) = (%v, %d), want (false, 0)", running, pid)
	}

	self := filepath.Join(tmp, "self.pid")
	if err := os.WriteFile(self, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		t.Fatalf("write self pid file: %v", err)
	}
	running, pid = IsRunning(self)
	if !running || pid != os.Getpid() {
		t.Fatalf("IsRunning(self) = (%v, %d), want (true, %d)", running, pid, os.Getpid())
	}
}
