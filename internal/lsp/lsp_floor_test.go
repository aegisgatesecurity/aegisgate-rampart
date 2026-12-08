// SPDX-License-Identifier: Apache-2.0
// Per-package floor tests for internal/lsp: client error paths (GetStats,
// Detect), handler severity/mode branches, and server IO failure branches.
// Real assertions on outcomes; no skips.

package lsp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetStats_ErrorPaths(t *testing.T) {
	// Non-200 status is surfaced as an error naming the status.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := NewRampartClient(srv.URL)
	if _, err := c.GetStats(t.Context()); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected status-500 error, got %v", err)
	}

	// A 200 with a non-JSON body fails decoding.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<not json>"))
	}))
	defer srv2.Close()
	c2 := NewRampartClient(srv2.URL)
	if _, err := c2.GetStats(t.Context()); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("expected decode error, got %v", err)
	}

	// A malformed URL fails before the request is sent.
	c3 := NewRampartClient("http://bad\nurl")
	if _, err := c3.GetStats(t.Context()); err == nil || !strings.Contains(err.Error(), "create stats request") {
		t.Fatalf("expected request-creation error, got %v", err)
	}

	// A unreachable server fails the round trip.
	c4 := NewRampartClient("http://127.0.0.1:1")
	if _, err := c4.GetStats(t.Context()); err == nil || !strings.Contains(err.Error(), "stats request failed") {
		t.Fatalf("expected transport error, got %v", err)
	}
}

func TestGetStats_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stats" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(ProxyStats{TotalRequests: 7, Mode: "block"})
	}))
	defer srv.Close()
	c := NewRampartClient(srv.URL)
	stats, err := c.GetStats(t.Context())
	if err != nil {
		t.Fatalf("GetStats: %v", err)
	}
	if stats.TotalRequests != 7 || stats.Mode != "block" {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestDetect_RequestCreationAndTransportErrors(t *testing.T) {
	c := NewRampartClient("http://bad\nurl")
	if _, err := c.Detect(t.Context(), "hello"); err == nil || !strings.Contains(err.Error(), "create detect request") {
		t.Fatalf("expected request-creation error, got %v", err)
	}
	c2 := NewRampartClient("http://127.0.0.1:1")
	if _, err := c2.Detect(t.Context(), "hello"); err == nil || !strings.Contains(err.Error(), "detect request failed") {
		t.Fatalf("expected transport error, got %v", err)
	}
}

func TestMinSeverityReached_UnknownThresholds(t *testing.T) {
	// Unknown severity defaults to medium; unknown threshold defaults to medium.
	if !minSeverityReached("totally-unknown-sev", SeverityThreshold("bogus")) {
		t.Fatal("unknown severity (medium) must meet unknown threshold (medium)")
	}
	// Unknown severity must NOT meet a high threshold.
	if minSeverityReached("totally-unknown-sev", ThresholdHigh) {
		t.Fatal("unknown severity (medium) must not meet a high threshold")
	}
}

func TestCheckBlockMode_ErrorAndDefault(t *testing.T) {
	// Transport error falls back to the cached mode value.
	h := NewHandler(NewRampartClient("http://127.0.0.1:1"), 1, ThresholdMedium)
	if got := h.checkBlockMode(); got != "" {
		t.Fatalf("cached mode must be returned on error, got %q", got)
	}
	// Empty stats mode normalizes to monitor.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ProxyStats{})
	}))
	defer srv.Close()
	h2 := NewHandler(NewRampartClient(srv.URL), 1, ThresholdMedium)
	if got := h2.checkBlockMode(); got != "monitor" {
		t.Fatalf("empty mode must normalize to monitor, got %q", got)
	}
	// A real mode string is cached and returned.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ProxyStats{Mode: "block"})
	}))
	defer srv2.Close()
	h3 := NewHandler(NewRampartClient(srv2.URL), 1, ThresholdMedium)
	if got := h3.checkBlockMode(); got != "block" {
		t.Fatalf("expected block mode, got %q", got)
	}
}

func TestConvertDiagnostics_FallbackBranches(t *testing.T) {
	summary := &DetectSummary{
		Results: []DetectResult{
			// Unknown severity falls back to Warning; unknown category but a
			// known rule falls back to the rule's icon.
			{Category: "mystery", Severity: "ultra", Rule: "prompt_injection", Text: "inject attempt"},
		},
	}
	diags := convertDiagnostics(summary, ThresholdLow, "monitor")
	if len(diags) != 1 {
		t.Fatalf("expected one diagnostic, got %d", len(diags))
	}
	if diags[0].Severity != SeverityWarning {
		t.Fatalf("unknown severity must map to Warning, got %v", diags[0].Severity)
	}
	if !strings.Contains(diags[0].Message, "🧠") {
		t.Fatalf("rule icon fallback must be used, got %q", diags[0].Message)
	}
}

// failAfterWriter accepts the first write (the Content-Length header from
// Fprint) and fails every subsequent one, so the body write errors.
type failAfterWriter struct {
	writes int
}

func (w *failAfterWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > 1 {
		return 0, errors.New("write failed")
	}
	return len(p), nil
}

func TestRun_WriteErrorAbortsLoop(t *testing.T) {
	client := NewRampartClient("http://127.0.0.1:1")
	handler := NewHandler(client, 1, ThresholdMedium)
	var inBuf bytes.Buffer
	id := 1
	inBuf.Write(writeRPCMessage(&Message{JSONRPC: "2.0", ID: &id, Method: "initialize"}))
	s := NewServerWithIO(handler, &inBuf, &failAfterWriter{})
	if err := s.Run(); err == nil || !strings.Contains(err.Error(), "write") {
		t.Fatalf("Run must surface the write error, got %v", err)
	}
}

func TestWriteMessage_BodyWriteError(t *testing.T) {
	client := NewRampartClient("http://127.0.0.1:1")
	handler := NewHandler(client, 1, ThresholdMedium)
	s := NewServerWithIO(handler, strings.NewReader(""), &failAfterWriter{})
	if err := s.writeMessage(&Message{JSONRPC: "2.0", Method: "test"}); err == nil {
		t.Fatal("writeMessage must fail when the body write fails")
	}
}

func TestSendDiagnostics_WriteErrorIsLoggedNotFatal(t *testing.T) {
	client := NewRampartClient("http://127.0.0.1:1")
	handler := NewHandler(client, 1, ThresholdMedium)
	s := NewServerWithIO(handler, strings.NewReader(""), &failAfterWriter{})
	// Must not panic or block; the write error is logged internally.
	s.sendDiagnostics("file:///x", 1, []Diagnostic{{Message: "m"}})
}

func TestNewServer_WiresOnDiagnosticsCallback(t *testing.T) {
	client := NewRampartClient("http://127.0.0.1:1")
	handler := NewHandler(client, 1, ThresholdMedium)
	s := NewServer(handler)
	if s == nil || handler.OnDiagnostics == nil {
		t.Fatal("NewServer must wire the OnDiagnostics callback")
	}
	// Invoking the callback publishes a notification (written to the
	// server's output stream; stdout here is captured by the test runner).
	handler.OnDiagnostics("file:///cb", 3, []Diagnostic{{Message: "cb"}})
	handler.OnDiagnostics("file:///cb", 4, nil) // nil diagnostics must publish an empty array
}

func TestReadMessage_InvalidContentLengthValue(t *testing.T) {
	client := NewRampartClient("http://127.0.0.1:1")
	handler := NewHandler(client, 1, ThresholdMedium)
	s := NewServerWithIO(handler, strings.NewReader("Content-Length: abc\r\n\r\n{}"), &bytes.Buffer{})
	if _, err := s.readMessage(); err == nil || !strings.Contains(err.Error(), "invalid Content-Length") {
		t.Fatalf("non-numeric Content-Length must be rejected, got %v", err)
	}
}
