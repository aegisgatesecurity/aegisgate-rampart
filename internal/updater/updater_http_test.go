package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// TestGetLatestRelease_HTTP (2026-12-19): the real HTTP path, exercised
// against an httptest server via the releasesAPIBase seam — deterministic,
// no network, no CI flake. Covers the 200-parse path and the non-200 error
// path that were previously only reached by a real (flaky) API call.
func TestGetLatestRelease_HTTP(t *testing.T) {
	// Success path: well-formed release JSON parses.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" || r.Header.Get("Accept") == "" {
			t.Error("request missing required headers")
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte(`{"tag_name":"v0.12.1","name":"0.12.1","html_url":"https://example.com/rel","body":"notes","prerelease":false}`)); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
	defer srv.Close()

	origBase := releasesAPIBase
	releasesAPIBase = srv.URL
	t.Cleanup(func() { releasesAPIBase = origBase })

	c := New(&config.Config{}, "0.11.3")
	rel, err := c.getLatestRelease(context.Background())
	if err != nil {
		t.Fatalf("getLatestRelease: %v", err)
	}
	if rel.TagName != "v0.12.1" || rel.HTMLURL != "https://example.com/rel" {
		t.Errorf("parsed release wrong: %+v", rel)
	}

	// Error path: non-200 status.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv2.Close()
	releasesAPIBase = srv2.URL

	if _, err := c.getLatestRelease(context.Background()); err == nil {
		t.Error("expected error on non-200 status")
	}
}
