// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests covering iocpull's remaining branches: 403 and
// unexpected-status pulls, malformed responses, healthz matrix, the pull
// loop lifecycle, and URL masking.

package iocpull

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPull_ForbiddenAndUnexpectedStatus(t *testing.T) {
	for _, tc := range []struct {
		code int
		want string
	}{
		{http.StatusForbidden, "forbidden (HTTP 403)"},
		{http.StatusNotFound, "unexpected status (HTTP 404)"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
		}))
		p := New(srv.URL)
		_, err := p.Pull()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("status %d: expected error containing %q, got %v", tc.code, tc.want, err)
		}
		srv.Close()
	}
}

func TestPull_MalformedJSON_Floor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("this is not json"))
	}))
	defer srv.Close()
	p := New(srv.URL)
	if _, err := p.Pull(); err == nil || !strings.Contains(err.Error(), "parse response") {
		t.Fatalf("malformed JSON must fail parsing, got %v", err)
	}
}

func TestPull_UpdatedAtFallback(t *testing.T) {
	// Server omits updated_at: the puller must fall back to wall-clock time.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"iocs":[{"id":"i-1","type":"ip","value":"1.2.3.4","severity":"high"}]}`))
	}))
	defer srv.Close()
	p := New(srv.URL)
	res, err := p.Pull()
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if res.FromCache || len(res.IOCs) != 1 {
		t.Fatalf("pull result wrong: %+v", res)
	}
	if p.lastUpdated == "" || !strings.Contains(p.lastUpdated, "GMT") {
		t.Fatalf("lastUpdated must default to wall-clock HTTP time, got %q", p.lastUpdated)
	}
}

func TestHealthz_Matrix_Floor(t *testing.T) {
	// Disabled puller.
	if err := New("").Healthz(); err == nil {
		t.Fatal("disabled puller Healthz must fail")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	p := New(srv.URL)
	if err := p.Healthz(); err != nil {
		t.Fatalf("Healthz on healthy server: %v", err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	if err := New(bad.URL).Healthz(); err == nil {
		t.Fatal("Healthz on 503 must fail")
	}
}

func TestStartPullLoop_Lifecycle_Floor(t *testing.T) {
	// Disabled puller: loop exits immediately without pulling.
	done := make(chan struct{})
	disabled := New("")
	go func() { disabled.StartPullLoop(context.Background(), 10*time.Millisecond); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("disabled pull loop must exit immediately")
	}

	// Enabled puller: initial pull + ticker pulls until cancellation.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"iocs":[{"id":"i-9","type":"domain","value":"evil.example","severity":"critical","updated_at":"Mon, 02 Jan 2006 15:04:05 GMT"}]}`))
	}))
	defer srv.Close()
	p := New(srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	p.StartPullLoop(ctx, 20*time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && p.CacheSize() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if p.CacheSize() == 0 {
		t.Fatal("pull loop must populate the cache on startup")
	}
	cancel()
	// Loop must stop (no panic; give it a moment to observe the cancel).
	time.Sleep(50 * time.Millisecond)
}

func TestMaskURL_Floor(t *testing.T) {
	cases := map[string]string{
		"https://platform.example.com/api/v1/ioc/latest?token=secret": "https://platform.example.com/...",
		"http://host.io":       "http://host.io/...",
		"https://host.io/path": "https://host.io/...",
		"notaurl":              "[invalid-url]",
	}
	for in, want := range cases {
		if got := maskURL(in); got != want {
			t.Errorf("maskURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewWithAPIKey_VersionDefaults_Floor(t *testing.T) {
	p := NewWithAPIKey("https://x.example.com/", "key", "")
	if p.version != "unknown" {
		t.Fatalf("empty version must default to unknown, got %q", p.version)
	}
	if p.url != "https://x.example.com" {
		t.Fatalf("trailing slash must be trimmed, got %q", p.url)
	}
}
