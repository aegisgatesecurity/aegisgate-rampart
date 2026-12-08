// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests covering updater's semver parsing matrix,
// version comparison fallbacks, and the immediate-check shutdown path.

package updater

import (
	"context"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
	"runtime"
	"testing"
	"time"
)

func TestParseSemver_Matrix(t *testing.T) {
	ok := map[string][3]int{
		"1.2.3":        {1, 2, 3},
		"v1.2.3":       {1, 2, 3},
		"v0.10.4-beta": {0, 10, 4},
		"2.0.0+build5": {2, 0, 0},
	}
	for in, want := range ok {
		sv := parseSemver(in)
		if sv == nil {
			t.Fatalf("parseSemver(%q) = nil, want %+v", in, want)
		}
		if [3]int{sv.major, sv.minor, sv.patch} != want {
			t.Fatalf("parseSemver(%q) = %+v, want %+v", in, sv, want)
		}
	}
	for _, bad := range []string{"", "1.2", "1.2.3.4", "a.b.c", "x.2.3", "1.y.3", "1.2.z"} {
		if sv := parseSemver(bad); sv != nil {
			t.Fatalf("parseSemver(%q) must be nil, got %+v", bad, sv)
		}
	}
}

func TestIsNewerVersion_FallbackAndComparisons(t *testing.T) {
	cases := []struct {
		current, latest string
		want            bool
	}{
		{"1.0.0", "1.0.1", true},
		{"1.0.1", "1.0.0", false},
		{"1.0.0", "1.1.0", true},
		{"1.9.0", "1.10.0", true}, // numeric, not lexicographic
		{"2.0.0", "1.99.99", false},
		{"1.0.0", "1.0.0", false},
		{"garbage", "zzz-latest", true},  // both unparseable → string compare
		{"zzz-latest", "garbage", false}, // string compare: not newer
		{"1.0.0", "not-semver", true},    // latest unparseable, string compare
	}
	for _, tc := range cases {
		if got := isNewerVersion(tc.current, tc.latest); got != tc.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tc.current, tc.latest, got, tc.want)
		}
	}
}

func TestGetDownloadURL_PlatformMapping(t *testing.T) {
	url := GetDownloadURL(&GitHubRelease{TagName: "v1.2.3"}, "1.2.3")
	want := "https://github.com/aegisgatesecurity/aegisgate-rampart/releases/download/v1.2.3/rampart-"
	if platform := runtime.GOOS + "-" + runtime.GOARCH; platform == "windows-amd64" {
		want += "windows-amd64.exe"
	} else {
		want += platform
	}
	if url != want {
		t.Fatalf("GetDownloadURL = %q, want %q", url, want)
	}
}

func TestRun_ImmediateCheckAndShutdown(t *testing.T) {
	c := New(&config.Config{}, "0.0.1")
	c.SetCheckInterval(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not shut down after context cancellation")
	}
}
