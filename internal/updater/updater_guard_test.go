package updater

import (
	"context"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// TestCheckForUpdates_UnparseableVersionSilent (2026-12-19): the old
// string-fallback offered the latest GitHub tag over any unparseable local
// version ("dev" from a bare go build) — advertising a stale release, and
// sometimes a downgrade, as an update. The honest-version guard must return
// silence (nil, nil) WITHOUT touching the release seam.
func TestCheckForUpdates_UnparseableVersionSilent(t *testing.T) {
	cfg := &config.Config{}
	checker := New(cfg, "dev")

	// The seam must never run under the guard.
	seamRan := false
	origFetch := getLatestReleaseFn
	getLatestReleaseFn = func(*Checker, context.Context) (*GitHubRelease, error) {
		seamRan = true
		return &GitHubRelease{TagName: "v9.9.9"}, nil
	}
	t.Cleanup(func() { getLatestReleaseFn = origFetch })

	info, err := checker.CheckForUpdates(context.Background())
	if err != nil {
		t.Fatalf("guard must return nil error for unparseable version, got %v", err)
	}
	if info != nil {
		t.Errorf("guard must return nil info for unparseable version, got %+v", info)
	}
	if seamRan {
		t.Error("guard must not reach the release fetch for an unparseable version")
	}
	// And it must stay silent on repeated checks (rate-limited log, no panic).
	if _, err := checker.CheckForUpdates(context.Background()); err != nil {
		t.Fatalf("second guard check errored: %v", err)
	}
}

// TestCheckForUpdates_ParseableVersionStillWorks: the guard must not break
// the normal path — a parseable current version with a newer release
// returns the update info.
func TestCheckForUpdates_ParseableVersionStillWorks(t *testing.T) {
	cfg := &config.Config{}
	checker := New(cfg, "0.11.3")

	origFetch := getLatestReleaseFn
	getLatestReleaseFn = func(*Checker, context.Context) (*GitHubRelease, error) {
		return &GitHubRelease{TagName: "v0.12.1"}, nil
	}
	t.Cleanup(func() { getLatestReleaseFn = origFetch })

	info, err := checker.CheckForUpdates(context.Background())
	if err != nil {
		t.Fatalf("normal path errored: %v", err)
	}
	if info == nil {
		t.Fatal("expected update info for 0.11.3 -> 0.12.1, got nil")
	}
	if info.Version != "0.12.1" {
		t.Errorf("expected 0.12.1, got %s", info.Version)
	}
}
