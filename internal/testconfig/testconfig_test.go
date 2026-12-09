// SPDX-License-Identifier: Apache-2.0
package testconfig

import (
	"os"
	"path/filepath"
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
	// The seams must actually redirect os.UserConfigDir (the seam every
	// config-path helper reads on Linux).
	if dir, err := os.UserConfigDir(); err != nil || dir != root {
		t.Fatalf("os.UserConfigDir() = %q, %v; want %q", dir, err, root)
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
