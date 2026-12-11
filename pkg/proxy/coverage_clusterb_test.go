// SPDX-License-Identifier: Apache-2.0
// AegisGate Rampart - Cluster B coverage tests (pkg/proxy).

package proxy

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/time/rate"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/notify"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/detector"
)

// clusterBFakeNotifier implements notify.Notifier for notifyDesktop tests.
type clusterBFakeNotifier struct {
	calls     int
	lastHost  string
	lastTotal int
	lastCats  []string
	err       error
	enabled   bool
}

func (f *clusterBFakeNotifier) Send(notify.Notification) error { return nil }

func (f *clusterBFakeNotifier) SendDetection(host string, totalDetections int, categories []string) error {
	f.calls++
	f.lastHost = host
	f.lastTotal = totalDetections
	f.lastCats = categories
	return f.err
}

func (f *clusterBFakeNotifier) SendBlocked(host string, reason string) error { return nil }

func (f *clusterBFakeNotifier) SendStartup(port int, targets int) error { return nil }

func (f *clusterBFakeNotifier) Enable()         { f.enabled = true }
func (f *clusterBFakeNotifier) Disable()        { f.enabled = false }
func (f *clusterBFakeNotifier) IsEnabled() bool { return f.enabled }

func TestClusterB_UpstreamClientTLSConfigKnob(t *testing.T) {
	modern := upstreamClientTLSConfig("")
	if modern.MinVersion != tls.VersionTLS13 {
		t.Fatalf("default knob: MinVersion = %#x, want %#x", modern.MinVersion, tls.VersionTLS13)
	}
	if modern.CipherSuites != nil {
		t.Fatalf("default knob: CipherSuites should stay nil for TLS 1.3, got %v", modern.CipherSuites)
	}

	legacy := upstreamClientTLSConfig(config.TLSMinVersion12)
	if legacy.MinVersion != tls.VersionTLS12 {
		t.Fatalf("1.2 knob: MinVersion = %#x, want %#x", legacy.MinVersion, tls.VersionTLS12)
	}
	if len(legacy.CipherSuites) == 0 {
		t.Fatal("1.2 knob: expected classical AEAD cipher allow-list, got none")
	}
}

func TestClusterB_BlockResponseStatusAndHeaders(t *testing.T) {
	newProxy := func(statusCode int) *Proxy {
		cfg := config.DefaultConfig()
		cfg.Block.StatusCode = statusCode
		return &Proxy{cfg: cfg, rateLimiter: rate.NewLimiter(rate.Limit(1000), 1000)}
	}

	p := newProxy(0)
	rec := httptest.NewRecorder()
	p.blockResponse(rec, "request", "evil.example", "/x", &detector.Summary{}, "test reason")

	if rec.Code != http.StatusForbidden {
		t.Fatalf("default block status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if got := rec.Header().Get("X-Rampart-Blocked"); got != "true" {
		t.Fatalf("X-Rampart-Blocked = %q, want %q", got, "true")
	}
	if got := rec.Header().Get("X-Rampart-Severity"); got != "low" {
		t.Fatalf("X-Rampart-Severity = %q, want %q for empty summary", got, "low")
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	var detail map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("block response body is not valid JSON: %v", err)
	}
	if got := detail["message"]; got != "Request blocked by AegisGate Rampart" {
		t.Fatalf("body message = %v, want default block message", got)
	}
	if p.stats.BlockedRequests != 1 {
		t.Fatalf("BlockedRequests = %d, want 1", p.stats.BlockedRequests)
	}

	p2 := newProxy(http.StatusTeapot)
	rec2 := httptest.NewRecorder()
	p2.blockResponse(rec2, "request", "evil.example", "/x", &detector.Summary{}, "test reason")
	if rec2.Code != http.StatusTeapot {
		t.Fatalf("custom block status = %d, want %d", rec2.Code, http.StatusTeapot)
	}
}

func TestClusterB_FormatBlockHTTPResponse(t *testing.T) {
	p := &Proxy{cfg: config.DefaultConfig()}
	body := p.formatBlockHTTPResponse("request", "host.example", "/path", &detector.Summary{}, "reason")
	if len(body) == 0 {
		t.Fatal("formatBlockHTTPResponse returned empty body")
	}
	var detail map[string]any
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatalf("formatBlockHTTPResponse produced invalid JSON: %v", err)
	}
}

func TestClusterB_GetAverageLatency(t *testing.T) {
	p := &Proxy{}
	if got := p.getAverageLatency(); got != 0 {
		t.Fatalf("average latency with zero samples = %v, want 0", got)
	}

	p.mu.Lock()
	p.stats.TotalLatencyMs = 200
	p.stats.LatencySamples = 4
	p.mu.Unlock()

	if got := p.getAverageLatency(); got != 50 {
		t.Fatalf("average latency = %v, want 50", got)
	}
}

func TestClusterB_HandleStatsAPILens(t *testing.T) {
	p := &Proxy{cfg: config.DefaultConfig(), rateLimiter: rate.NewLimiter(rate.Limit(1000), 1000)}
	p.stats.TotalLatencyMs = 200
	p.stats.LatencySamples = 4
	p.stats.TotalRequests = 7

	// OPTIONS preflight gets CORS headers and 200.
	rec := httptest.NewRecorder()
	p.HandleStatsAPILens(rec, httptest.NewRequest(http.MethodOptions, "/stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("OPTIONS status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want *", got)
	}

	// Non-GET methods are rejected.
	rec2 := httptest.NewRecorder()
	p.HandleStatsAPILens(rec2, httptest.NewRequest(http.MethodPost, "/stats", nil))
	if rec2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want %d", rec2.Code, http.StatusMethodNotAllowed)
	}

	// GET returns the extended stats JSON.
	rec3 := httptest.NewRecorder()
	p.HandleStatsAPILens(rec3, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d", rec3.Code, http.StatusOK)
	}
	if got := rec3.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	var stats map[string]any
	if err := json.Unmarshal(rec3.Body.Bytes(), &stats); err != nil {
		t.Fatalf("stats body is not valid JSON: %v", err)
	}
	if got := stats["avg_latency_ms"]; got != float64(50) {
		t.Fatalf("avg_latency_ms = %v, want 50", got)
	}
	if got := stats["total_requests"]; got != float64(7) {
		t.Fatalf("total_requests = %v, want 7", got)
	}
	if got := stats["mode"]; got != "monitor" {
		t.Fatalf("mode = %v, want monitor", got)
	}

	// Exhausted rate limiter yields 429.
	p2 := &Proxy{cfg: config.DefaultConfig(), rateLimiter: rate.NewLimiter(rate.Limit(0.0001), 0)}
	rec4 := httptest.NewRecorder()
	p2.HandleStatsAPILens(rec4, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if rec4.Code != http.StatusTooManyRequests {
		t.Fatalf("exhausted rate limiter status = %d, want %d", rec4.Code, http.StatusTooManyRequests)
	}
}

func TestClusterB_HandleStatsAPI(t *testing.T) {
	p := &Proxy{cfg: config.DefaultConfig(), rateLimiter: rate.NewLimiter(rate.Limit(1000), 1000)}
	rec := httptest.NewRecorder()
	p.HandleStatsAPI(rec, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /stats status = %d, want %d", rec.Code, http.StatusOK)
	}
	var stats map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("stats body is not valid JSON: %v", err)
	}
	if got := stats["mode"]; got != "monitor" {
		t.Fatalf("mode = %v, want monitor", got)
	}

	p2 := &Proxy{cfg: config.DefaultConfig(), rateLimiter: rate.NewLimiter(rate.Limit(0.0001), 0)}
	rec2 := httptest.NewRecorder()
	p2.HandleStatsAPI(rec2, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("exhausted rate limiter status = %d, want %d", rec2.Code, http.StatusTooManyRequests)
	}
}

func TestClusterB_HandleDetectAPI(t *testing.T) {
	det, err := detector.New(&detector.Config{EnableML: false, EnablePII: true, EnableSecrets: true})
	if err != nil {
		t.Fatalf("detector.New: %v", err)
	}
	p := &Proxy{cfg: config.DefaultConfig(), rateLimiter: rate.NewLimiter(rate.Limit(1000), 1000), detector: det}

	// GET is rejected.
	rec := httptest.NewRecorder()
	p.HandleDetectAPI(rec, httptest.NewRequest(http.MethodGet, "/detect", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /detect status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}

	// Malformed JSON body is rejected with 400.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/detect", strings.NewReader("not json"))
	p.HandleDetectAPI(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("malformed body status = %d, want %d", rec2.Code, http.StatusBadRequest)
	}

	// Valid detection request returns the summary and bumps stats.
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/detect",
		strings.NewReader(`{"text":"contact john.doe@example.com or use ssn 123-45-6789"}`))
	p.HandleDetectAPI(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("valid /detect status = %d, want %d", rec3.Code, http.StatusOK)
	}
	var summary map[string]any
	if err := json.Unmarshal(rec3.Body.Bytes(), &summary); err != nil {
		t.Fatalf("detect response is not valid JSON: %v", err)
	}
	if got, ok := summary["total_detections"].(float64); !ok || got < 1 {
		t.Fatalf("total_detections = %v, want >= 1 for PII-bearing text", summary["total_detections"])
	}
	if p.stats.Detections != 1 {
		t.Fatalf("stats.Detections = %d, want 1", p.stats.Detections)
	}

	// Exhausted rate limiter yields 429.
	p2 := &Proxy{cfg: config.DefaultConfig(), rateLimiter: rate.NewLimiter(rate.Limit(0.0001), 0), detector: det}
	rec4 := httptest.NewRecorder()
	p2.HandleDetectAPI(rec4, httptest.NewRequest(http.MethodPost, "/detect", strings.NewReader(`{"text":"hi"}`)))
	if rec4.Code != http.StatusTooManyRequests {
		t.Fatalf("exhausted rate limiter status = %d, want %d", rec4.Code, http.StatusTooManyRequests)
	}
}

func TestClusterB_RedactDetectionText(t *testing.T) {
	if got := redactDetectionText("ab"); got != "[REDACTED]" {
		t.Fatalf("redactDetectionText(%q) = %q, want [REDACTED]", "ab", got)
	}
	if got := redactDetectionText("abcd"); got != "[REDACTED]" {
		t.Fatalf("redactDetectionText(%q) = %q, want [REDACTED]", "abcd", got)
	}
	if got := redactDetectionText("abcdef"); got != "ab***ef" {
		t.Fatalf("redactDetectionText(%q) = %q, want ab***ef", "abcdef", got)
	}
}

func TestClusterB_NotifyDesktop(t *testing.T) {
	// Nil notifier falls back to logging without panicking.
	pNil := &Proxy{}
	pNil.notifyDesktop("request", "host.example", &detector.Summary{})

	fake := &clusterBFakeNotifier{}
	p := &Proxy{notifier: fake}
	summary := &detector.Summary{
		TotalDetections: 2,
		Results: []detector.Result{
			{Category: "pii"},
			{Category: "secret"},
		},
	}
	p.notifyDesktop("request", "evil.example", summary)
	if fake.calls != 1 {
		t.Fatalf("SendDetection calls = %d, want 1", fake.calls)
	}
	if fake.lastHost != "evil.example" {
		t.Fatalf("notified host = %q, want evil.example", fake.lastHost)
	}
	if fake.lastTotal != 2 {
		t.Fatalf("notified total = %d, want 2", fake.lastTotal)
	}
	if len(fake.lastCats) != 2 || fake.lastCats[0] != "pii" || fake.lastCats[1] != "secret" {
		t.Fatalf("notified categories = %v, want [pii secret]", fake.lastCats)
	}

	// A failing notifier is swallowed (best-effort) without disrupting flow.
	fake.err = errors.New("notification backend down")
	p.notifyDesktop("response", "evil.example", summary)
	if fake.calls != 2 {
		t.Fatalf("SendDetection calls after error = %d, want 2", fake.calls)
	}
}
