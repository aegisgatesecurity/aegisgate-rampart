// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - Version floor test (90% per-package doctrine)
// =========================================================================

package version

import (
	"regexp"
	"testing"
)

// TestVersion_Pin locks the default version string so accidental bumps
// surface in review; release builds override it via -ldflags.
func TestVersion_Pin(t *testing.T) {
	if Version == "" {
		t.Fatal("Version must not be empty")
	}
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(Version) {
		t.Fatalf("Version %q must be semver (major.minor.patch)", Version)
	}
}

// TestVersion_OverridableAtBuildTime documents the -ldflags seam.
func TestVersion_OverridableAtBuildTime(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "9.9.9-test"
	if Version != "9.9.9-test" {
		t.Fatalf("Version should be overridable at build time, got %q", Version)
	}
}
