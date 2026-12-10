// SPDX-License-Identifier: Apache-2.0
// Provenance: Forge hygiene sweep (queue task 6, MEDIUM #10). The metrics
// collector used to discard the injected send-func's error with `_ = err`
// and returned unconditionally, so the endpoint fallback was unreachable on
// the send-func path — metrics were silently lost. Now a failing send-func is
// surfaced through logMetricsSendFailure and the batch falls through to the
// real endpoint; a successful send-func still short-circuits (no double-send).

package metrics

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// captureSendFailures swaps logMetricsSendFailure for a test-local recorder
// and restores the default hook on cleanup.
func captureSendFailures(t *testing.T) *[]error {
	t.Helper()
	var errs []error
	orig := logMetricsSendFailure
	logMetricsSendFailure = func(err error) { errs = append(errs, err) }
	t.Cleanup(func() { logMetricsSendFailure = orig })
	return &errs
}

func TestSendFuncErrorFallsBackToEndpoint(t *testing.T) {
	errs := captureSendFailures(t)

	var (
		mu       sync.Mutex
		hits     int
		received = make(chan []AnonymizedMetric, 4)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		var batch []AnonymizedMetric
		if err := json.NewDecoder(r.Body).Decode(&batch); err == nil {
			select {
			case received <- batch:
			default:
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	c := NewCollector(true, srv.URL)
	t.Cleanup(func() { _ = c.Close() })

	// Inject a send-func that always fails: the failure must be surfaced and
	// the batch must still reach the endpoint via the fallback path.
	c.sendFunc = func([]AnonymizedMetric) error {
		return errors.New("injected send-func failure")
	}

	// Fill the queue to BatchSize: the last RecordDetection triggers
	// sendBatchLocked synchronously.
	for i := 0; i < BatchSize; i++ {
		c.RecordDetection("test.example.com", "pii", "low", false)
	}

	if len(*errs) != 1 {
		t.Fatalf("exactly one send-func failure must be surfaced, got %d", len(*errs))
	}
	for _, want := range []string{"injected send-func failure", "falling back to endpoint"} {
		if !strings.Contains((*errs)[0].Error(), want) {
			t.Errorf("surfaced failure must mention %q, got %q", want, (*errs)[0].Error())
		}
	}

	select {
	case batch := <-received:
		if len(batch) != BatchSize {
			t.Errorf("fallback delivered %d metrics, want %d", len(batch), BatchSize)
		}
		for _, m := range batch {
			if m.Category != "pii" || m.Severity != "low" {
				t.Errorf("fallback batch metric lost fields: %+v", m)
				break
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("endpoint fallback never received the batch")
	}

	mu.Lock()
	got := hits
	mu.Unlock()
	if got != 1 {
		t.Errorf("endpoint must receive exactly 1 POST on the fallback path, got %d", got)
	}
}

func TestSendFuncSuccessSkipsEndpoint(t *testing.T) {
	errs := captureSendFailures(t)

	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	c := NewCollector(true, srv.URL)
	t.Cleanup(func() { _ = c.Close() })

	c.sendFunc = func([]AnonymizedMetric) error { return nil }

	for i := 0; i < BatchSize; i++ {
		c.RecordDetection("test.example.com", "pii", "low", false)
	}

	if len(*errs) != 0 {
		t.Fatalf("a successful send-func must not surface a failure, got %v", *errs)
	}
	// Success short-circuits: the endpoint must NOT be hit (no double-send).
	mu.Lock()
	got := hits
	mu.Unlock()
	if got != 0 {
		t.Errorf("successful send-func path must not also hit the endpoint, got %d POSTs", got)
	}
}

func TestDefaultMetricsSendFailureHook_WritesToStderr(t *testing.T) {
	// The default logMetricsSendFailure hook feeds the internal logging shim,
	// which writes "[severity] type: message" to os.Stderr at call time.
	// This pins the default wiring end-to-end (hook → shim → stderr).
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	t.Cleanup(func() {
		os.Stderr = orig
		_ = r.Close()
	})

	logMetricsSendFailure(errors.New("probe send-func failure"))
	_ = w.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, want := range []string{"metrics", "medium", "probe send-func failure"} {
		if !strings.Contains(got, want) {
			t.Fatalf("stderr output %q must contain %q", got, want)
		}
	}
}
