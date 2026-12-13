// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - Redact-and-forward response mode tests (task 12)
// =========================================================================
//
// BlockResponse "redact" (opt-in): when response detections would block,
// the Redactor is applied to the body and the REDACTED response is
// delivered (X-Rampart-Redacted: true, RedactedResponses stat).
// FAIL-CLOSED: malformed body or redaction error → block; unredacted
// content is never delivered.
// =========================================================================

package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// redactSecretBody is an AI-response-shaped body whose content contains an
// SSN (triggers critical-severity PII detection on the response path — the
// response guard flags SSN, not truncated example AWS keys).
const redactSecretBody = `{"id":"chatcmpl-1","choices":[{"index":0,"message":{"role":"assistant","content":"The customer on file has SSN 123-45-6789."}}]}`

// newRedactTestProxy starts a mock AI backend that replies with the given
// body and returns a Proxy in block mode configured for the given
// BlockResponse mode, with the backend host as the only target.
func newRedactTestProxy(t *testing.T, blockResponse string, backendBody []byte) (*Proxy, *httptest.Server) {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(backendBody)
	}))
	t.Cleanup(backend.Close)

	cfg := &config.Config{
		ProxyPort: findFreePort(t),
		Targets:   []config.TargetConfig{{Domain: "127.0.0.1", Paths: []string{"/v1/chat"}}},
		Mode:      config.ModeBlock,
		Block: config.BlockConfig{
			Threshold:     config.SeverityHigh,
			StatusCode:    403,
			BlockResponse: blockResponse,
		},
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	t.Cleanup(func() { p.Shutdown() })
	return p, backend
}

// redactTestRoundTrip drives one request through handleHTTP (plain-HTTP
// response path) against the mock backend.
func redactTestRoundTrip(t *testing.T, p *Proxy, backend *httptest.Server) *httptest.ResponseRecorder {
	t.Helper()
	reqBody := `{"model":"gpt-4","messages":[{"role":"user","content":"What is the weather?"}]}`
	req := httptest.NewRequest(http.MethodPost, backend.URL+"/v1/chat/completions", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	p.handleHTTP(rr, req)
	return rr
}

// ---------------------------------------------------------------------------
// Redaction applied + header present + stat incremented
// ---------------------------------------------------------------------------

func TestRedactMode_DeliversRedactedResponse(t *testing.T) {
	p, backend := newRedactTestProxy(t, config.BlockResponseRedact, []byte(redactSecretBody))

	rr := redactTestRoundTrip(t, p, backend)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 (redacted delivery), got %d: %s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("X-Rampart-Redacted"); got != "true" {
		t.Errorf("expected X-Rampart-Redacted: true header, got %q", got)
	}
	if got := rr.Header().Get("X-Rampart-Blocked"); got == "true" {
		t.Error("redacted delivery must not carry X-Rampart-Blocked: true")
	}
	body := rr.Body.String()
	if strings.Contains(body, "123-45-6789") {
		t.Error("delivered body must not contain the unredacted AWS key")
	}
	if !strings.Contains(body, "[REDACTED]") {
		t.Errorf("delivered body should contain the redaction placeholder, got: %s", body)
	}

	stats := p.GetStats()
	if stats.RedactedResponses != 1 {
		t.Errorf("expected RedactedResponses=1, got %d", stats.RedactedResponses)
	}
	if stats.BlockedRequests != 0 {
		t.Errorf("redacted delivery must not count as BlockedRequests, got %d", stats.BlockedRequests)
	}
}

// ---------------------------------------------------------------------------
// Fail-closed: malformed body → block (never pass unredacted)
// ---------------------------------------------------------------------------

func TestRedactMode_MalformedBody_Blocks(t *testing.T) {
	// Valid detection-bearing content followed by invalid UTF-8 bytes:
	// detection fires, but the body cannot be safely redacted.
	malformed := append([]byte(redactSecretBody), '\n', 0xff, 0xfe, 0xfd)
	p, backend := newRedactTestProxy(t, config.BlockResponseRedact, malformed)

	rr := redactTestRoundTrip(t, p, backend)

	if rr.Code != 403 {
		t.Fatalf("expected 403 (fail-closed block on malformed body), got %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("X-Rampart-Blocked") != "true" {
		t.Error("expected X-Rampart-Blocked: true header on fail-closed block")
	}
	if rr.Header().Get("X-Rampart-Redacted") == "true" {
		t.Error("malformed body must not be delivered as redacted")
	}
	stats := p.GetStats()
	if stats.RedactedResponses != 0 {
		t.Errorf("malformed body must not increment RedactedResponses, got %d", stats.RedactedResponses)
	}
	if stats.BlockedRequests != 1 {
		t.Errorf("expected BlockedRequests=1 on fail-closed block, got %d", stats.BlockedRequests)
	}
}

// ---------------------------------------------------------------------------
// Fail-closed: redaction error → block (never unredacted pass)
// ---------------------------------------------------------------------------

func TestRedactMode_RedactionError_Blocks(t *testing.T) {
	p, backend := newRedactTestProxy(t, config.BlockResponseRedact, []byte(redactSecretBody))

	// Inject an already-cancelled context via the package-level seam so the
	// redaction pass errors mid-flight (same pattern as newNotifier).
	orig := newRedactContext
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	newRedactContext = func() context.Context { return cancelled }
	t.Cleanup(func() { newRedactContext = orig })

	rr := redactTestRoundTrip(t, p, backend)

	if rr.Code != 403 {
		t.Fatalf("expected 403 (fail-closed block on redaction error), got %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("X-Rampart-Blocked") != "true" {
		t.Error("expected X-Rampart-Blocked: true header on fail-closed block")
	}
	if rr.Header().Get("X-Rampart-Redacted") == "true" {
		t.Error("redaction error must not deliver a redacted (or any upstream) response")
	}
	if body := rr.Body.String(); strings.Contains(body, "123-45-6789") {
		t.Error("fail-closed block must not leak the unredacted AWS key")
	}
	stats := p.GetStats()
	if stats.RedactedResponses != 0 {
		t.Errorf("redaction error must not increment RedactedResponses, got %d", stats.RedactedResponses)
	}
	if stats.BlockedRequests != 1 {
		t.Errorf("expected BlockedRequests=1 on fail-closed block, got %d", stats.BlockedRequests)
	}
}

// ---------------------------------------------------------------------------
// Existing block semantics unchanged when mode is the default
// ---------------------------------------------------------------------------

func TestRedactMode_DefaultBlockUnchanged(t *testing.T) {
	p, backend := newRedactTestProxy(t, config.BlockResponseBoth, []byte(redactSecretBody))

	rr := redactTestRoundTrip(t, p, backend)

	if rr.Code != 403 {
		t.Fatalf("expected 403 (default block semantics), got %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("X-Rampart-Blocked") != "true" {
		t.Error("expected X-Rampart-Blocked: true header under default mode")
	}
	if rr.Header().Get("X-Rampart-Redacted") != "" {
		t.Error("default mode must not add X-Rampart-Redacted")
	}
	stats := p.GetStats()
	if stats.RedactedResponses != 0 {
		t.Errorf("default mode must not increment RedactedResponses, got %d", stats.RedactedResponses)
	}
	if stats.BlockedRequests != 1 {
		t.Errorf("expected BlockedRequests=1 under default mode, got %d", stats.BlockedRequests)
	}
}

// ---------------------------------------------------------------------------
// redactResponseBody unit coverage
// ---------------------------------------------------------------------------

func TestRedactResponseBody(t *testing.T) {
	p, backend := newRedactTestProxy(t, config.BlockResponseRedact, []byte("ok"))
	_ = backend

	out, err := p.redactResponseBody(context.Background(), []byte("SSN: 123-45-6789"))
	if err != nil {
		t.Fatalf("redactResponseBody: %v", err)
	}
	if strings.Contains(string(out), "123-45-6789") {
		t.Error("SSN must be redacted")
	}

	if _, err := p.redactResponseBody(context.Background(), []byte{0xff, 0xfe}); err == nil {
		t.Error("invalid UTF-8 body must error (fail-closed)")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.redactResponseBody(cancelled, []byte("clean text")); err == nil {
		t.Error("cancelled context must error (fail-closed)")
	}
}
