// SPDX-License-Identifier: Apache-2.0
//go:build !windows

// Unix-only floor tests for cmd/rampart: SIGHUP hot-reload, the stub-cosign
// CLI double (a /bin/sh script), and permission-based failure paths that
// need Unix chmod semantics. Windows runs the remaining floor tests; the
// per-package coverage gate itself runs on the Linux CI leg.

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

func TestRunForeground_SIGHUPReload(t *testing.T) {
	redirectUserDirs(t)
	cfg := &config.Config{
		ProxyPort: findFreePort(t),
		Mode:      config.ModeMonitor,
		Targets:   config.DefaultTargets(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		runForeground(ctx, cancel, cfg)
		close(done)
	}()

	// Give the proxy a moment to come up, then trigger the hot-reload path.
	time.Sleep(500 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("SIGHUP: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("runForeground must shut down after cancel")
	}
}

// stubCosign installs a deterministic fake `cosign` executable on PATH —
// the same idea as httptest, but for an external CLI. It lets the cosign
// subcommands be exercised end-to-end identically on dev machines (where
// real cosign is installed) and CI hosts (where it is not).
func stubCosign(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
# Minimal deterministic cosign double.
if [ -n "$STUB_COSIGN_FAIL" ]; then
  echo "stub cosign failure" >&2
  exit 1
fi
case "$1" in
  verify-blob)
    # Args: --key K --signature S <blob> — always verifies.
    echo "Verified and filed against transparency log"
    exit 0
    ;;
  generate-key-pair)
    # Arg 2 is the output directory; create the expected key files.
    out="$2"
    [ -n "$out" ] || out=.
    echo "fake-pub" > "$out/cosign.pub"
    echo "fake-key" > "$out/cosign.key"
    exit 0
    ;;
  sign-blob)
    # Create the signature file passed via --output-signature.
    prev=""
    for a in "$@"; do
      if [ "$prev" = "--output-signature" ]; then echo "fake-sig" > "$a"; fi
      prev="$a"
    done
    exit 0
    ;;
  version)
    echo "v2.4.1-stub"
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
`
	path := filepath.Join(dir, "cosign")
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

func TestRunCosignCmd_WithStubCLI(t *testing.T) {
	stubCosign(t)
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "binary")
	if err := os.WriteFile(bin, []byte("payload"), 0755); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(tmp, "cosign.pub")
	sig := filepath.Join(tmp, "binary.sig")

	// verify: stub cosign accepts the signature → PASSED.
	if err := runCosignCmd([]string{"verify", "-key", key, "-signature", sig, bin}); err != nil {
		t.Fatalf("cosign verify with stub CLI must pass: %v", err)
	}
	// generate-key: stub writes both key files → success.
	if err := runCosignCmd([]string{"generate-key", "-output", tmp}); err != nil {
		t.Fatalf("cosign generate-key with stub CLI must pass: %v", err)
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatalf("stub cosign must have created the public key: %v", err)
	}
	// sign: stub writes the signature file → success.
	if err := runCosignCmd([]string{"sign", "-key", key, "-output", sig, bin}); err != nil {
		t.Fatalf("cosign sign with stub CLI must pass: %v", err)
	}
	if _, err := os.Stat(sig); err != nil {
		t.Fatalf("stub cosign must have created the signature: %v", err)
	}
	// version: stub reports a version → printed, no exit.
	if err := runCosignCmd([]string{"version"}); err != nil {
		t.Fatalf("cosign version with stub CLI must pass: %v", err)
	}
}

func TestRunCosignCmd_StubFailurePaths(t *testing.T) {
	stubCosign(t)
	// Flip the stub into failing mode via an env var the script honors.
	t.Setenv("STUB_COSIGN_FAIL", "1")
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "binary")
	if err := os.WriteFile(bin, []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := runCosignCmd([]string{"generate-key", "-output", tmp}); err == nil {
		t.Fatal("generate-key must surface the stub CLI failure")
	}
	if err := runCosignCmd([]string{"sign", "-key", "k", "-output", filepath.Join(tmp, "s.sig"), bin}); err == nil {
		t.Fatal("sign must surface the stub CLI failure")
	}
	if err := runCosignCmd([]string{"version"}); err == nil {
		t.Fatal("version must surface the stub CLI failure")
	}
}

func TestRunCosignGenerateKey_DefaultOutputDir(t *testing.T) {
	stubCosign(t)
	// No -output: keys land in the current directory (redirected to temp).
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWd) })
	if err := runCosignCmd([]string{"generate-key"}); err != nil {
		t.Fatalf("generate-key with default output dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "cosign.pub")); err != nil {
		t.Fatalf("keys must land in the working directory: %v", err)
	}
}

func TestRunAutoStart_ErrorPath(t *testing.T) {
	// A HOME whose .config parent cannot be created makes autostart
	// Enable/Disable fail; the error must be returned (not os.Exit).
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(blocker, "sub", "home"))
	if err := runAutoStart(true); err == nil {
		t.Fatal("autostart enable must fail with an unwritable HOME")
	}
	if err := runAutoStart(false); err == nil {
		t.Fatal("autostart disable must fail with an unwritable HOME")
	}
}

func TestDaemon_Run_ProxyInitFailure(t *testing.T) {
	cfgDir, _ := redirectUserDirs(t)
	// A read-only config directory makes certificate initialization fail,
	// which the daemon must surface as an error instead of exiting.
	if err := os.Chmod(cfgDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfgDir, 0700) })
	cfg := &config.Config{ProxyPort: findFreePort(t), Mode: "monitor", Targets: config.DefaultTargets()}
	d := NewDaemon(cfg)
	d.pidFile = filepath.Join(t.TempDir(), "rampart.pid")
	if err := d.Run(context.Background(), func() {}); err == nil || !strings.Contains(err.Error(), "initializing proxy") {
		t.Fatalf("proxy init failure must surface, got %v", err)
	}
}
