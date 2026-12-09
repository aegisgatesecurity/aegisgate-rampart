// SPDX-License-Identifier: Apache-2.0
package testconfig

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestIsolate_RedirectsEverySeam(t *testing.T) {
	root := Isolate()
	if root == "" {
		t.Fatal("Isolate returned empty root")
	}
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		t.Fatalf("isolated root %q missing or not a dir: %v", root, err)
	}
	for _, env := range []string{"XDG_CONFIG_HOME", "HOME", "AppData", "LOCALAPPDATA"} {
		if got := os.Getenv(env); got != root {
			t.Fatalf("seam %s = %q, want %q", env, got, root)
		}
	}
	// The seams must actually redirect os.UserConfigDir — and each GOOS
	// resolves its user config dir from a DIFFERENT seam (verified against
	// the Go 1.27 stdlib): linux reads an absolute $XDG_CONFIG_HOME, macOS
	// derives $HOME/Library/Application Support (XDG ignored by design),
	// Windows reads %AppData%. Isolate sets every seam to the same root,
	// so the per-platform resolution is:
	//   linux:   $XDG_CONFIG_HOME            == root
	//   windows: %AppData%                   == root
	//   darwin:  $HOME/Library/Application Support
	var want string
	switch runtime.GOOS {
	case "darwin":
		want = filepath.Join(root, "Library", "Application Support")
	default: // linux (XDG_CONFIG_HOME) and windows (AppData) are both == root
		want = root
	}
	if dir, err := os.UserConfigDir(); err != nil || dir != want {
		t.Fatalf("os.UserConfigDir() = %q, %v; want %q (GOOS=%s)", dir, err, want, runtime.GOOS)
	}
	// And a config write through the seam lands inside the isolated tree.
	target := filepath.Join(root, "aegisgate-rampart", "probe.json")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("probe write through isolated seam failed: %v", err)
	}
}

func TestIsolate_MkdirTempFailureLeavesSeamsAlone(t *testing.T) {
	// The "" error branch: when the temp tree cannot be created (e.g. a
	// full temp disk), Isolate must return "" and leave EVERY seam alone
	// rather than pointing seams at a nonexistent root. Driven through
	// the injected mkdirTemp seam so the failure is deterministic on
	// every GOOS (a poisoned TMPDIR would fall through to the real temp
	// dir on Windows).
	seams := []string{"XDG_CONFIG_HOME", "HOME", "AppData", "LOCALAPPDATA"}
	orig := make(map[string]string, len(seams))
	for _, s := range seams {
		orig[s] = os.Getenv(s)
	}
	got := isolateWith(func(dir, pattern string) (string, error) {
		return "", errors.New("simulated MkdirTemp failure")
	})
	if got != "" {
		t.Fatalf("isolateWith must return \"\" when the temp dir cannot be created, got %q", got)
	}
	for _, s := range seams {
		if v := os.Getenv(s); v != orig[s] {
			t.Fatalf("seam %s = %q after MkdirTemp failure, want unchanged %q", s, v, orig[s])
		}
	}
}

func TestIsolate_WithRealMkdirTempSucceeds(t *testing.T) {
	// The production wiring: Isolate delegates to os.MkdirTemp and
	// returns a real, freshly created absolute directory.
	got := isolateWith(os.MkdirTemp)
	if got == "" {
		t.Fatal("isolateWith(os.MkdirTemp) must succeed")
	}
	if !filepath.IsAbs(got) {
		t.Fatalf("isolated root must be absolute, got %q", got)
	}
	if fi, err := os.Stat(got); err != nil || !fi.IsDir() {
		t.Fatalf("isolated root %q must be a real dir: %v", got, err)
	}
}
