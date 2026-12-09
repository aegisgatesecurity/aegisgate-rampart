// SPDX-License-Identifier: Apache-2.0
// Rampart test-only config-dir isolation (P7 flake-class fix).
//
// The flake class: a test that touches a config path WITHOUT its own
// t.Setenv boots the operator's REAL user config tree — reading real
// config (nondeterministic results) or worse, writing to it.
//
// Isolate redirects every config-path environment seam (XDG_CONFIG_HOME, HOME,
// AppData/LOCALAPPDATA for Windows os.UserConfigDir) into a fresh
// process-wide temp tree. It is called from TestMain of the two
// highest-value packages (cmd/rampart, pkg/proxy) BEFORE m.Run(), so
// the default for every test is an isolated tree; a test that needs a
// specific location overrides with t.Setenv (restored automatically).
//
// This package is imported ONLY by _test files; it never ships in the
// rampart binary.
package testconfig

import "os"

// Isolate redirects all config-path environment seams into a fresh
// temp tree and returns the tree's root ("" on the (unreachable in
// practice) MkdirTemp failure, in which case seams are left alone).
func Isolate() string {
	return isolateWith(os.MkdirTemp)
}

// isolateWith is the testable core of Isolate: mkdirTemp is a seam so
// the MkdirTemp-failure branch (return "" with every seam left alone)
// can be exercised deterministically on any GOOS.
func isolateWith(mkdirTemp func(dir, pattern string) (string, error)) string {
	dir, err := mkdirTemp("", "rampart-test-cfg-")
	if err != nil {
		return ""
	}
	// Unix XDG seam (os.UserConfigDir reads XDG_CONFIG_HOME on Linux).
	_ = os.Setenv("XDG_CONFIG_HOME", dir)
	// Unix/macOS home seam (os.UserHomeDir, and macOS UserConfigDir
	// derives ~/Library/Application Support from it).
	_ = os.Setenv("HOME", dir)
	// Windows seams (os.UserConfigDir -> AppData; platform fallbacks).
	_ = os.Setenv("AppData", dir)
	_ = os.Setenv("LOCALAPPDATA", dir)
	return dir
}
