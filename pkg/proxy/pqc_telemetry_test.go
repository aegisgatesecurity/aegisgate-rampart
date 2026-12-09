// SPDX-License-Identifier: Apache-2.0
// P7 PQ-verify-ratio telemetry tests (Phase 4 adaptive-mint counters).
//
// The getCert callback in interceptHTTPS counts every served MITM leaf
// by algorithm class via recordLeafMint; the counters surface in
// GetStats (and therefore the /stats API) as mldsa_leaf_mints /
// classical_leaf_mints. This is the queryable twin of the adaptive-mint
// log line — the signal gate G4 (flip the Rampart CA default to
// ML-DSA-only) is decided on.
package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

func TestRecordLeafMint_CountersFoldIntoGetStats(t *testing.T) {
	cfg := config.DefaultConfig()
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	s := p.GetStats()
	if s.LeafMintsMLDSA != 0 || s.LeafMintsClassical != 0 {
		t.Fatalf("fresh proxy must start at zero leaf counters, got mldsa=%d classical=%d",
			s.LeafMintsMLDSA, s.LeafMintsClassical)
	}
	p.recordLeafMint(true)
	p.recordLeafMint(true)
	p.recordLeafMint(false)
	s = p.GetStats()
	if s.LeafMintsMLDSA != 2 {
		t.Errorf("LeafMintsMLDSA = %d, want 2", s.LeafMintsMLDSA)
	}
	if s.LeafMintsClassical != 1 {
		t.Errorf("LeafMintsClassical = %d, want 1", s.LeafMintsClassical)
	}
}

func TestRecordLeafMint_ConcurrentHandshakes(t *testing.T) {
	// The getCert callback runs on TLS-handshake goroutines outside
	// p.mu; the counters must be race-free under concurrency
	// (also exercised by `go test -race` on this package).
	cfg := config.DefaultConfig()
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	const goroutines, perGoroutine = 8, 50
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(pq bool) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				p.recordLeafMint(pq)
			}
		}(g%2 == 0)
	}
	wg.Wait()
	s := p.GetStats()
	if want := int64(goroutines / 2 * perGoroutine); s.LeafMintsMLDSA != want || s.LeafMintsClassical != want {
		t.Fatalf("concurrent counts = mldsa %d / classical %d, want %d / %d",
			s.LeafMintsMLDSA, s.LeafMintsClassical, want, want)
	}
}

func TestHandleStatsAPI_ServesLeafMintCounters(t *testing.T) {
	// The queryable surface: /stats must carry the leaf-class counters
	// in its JSON contract so the PQ-verify ratio is observable.
	cfg := config.DefaultConfig()
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	p.recordLeafMint(true)
	p.recordLeafMint(false)

	w := httptest.NewRecorder()
	p.HandleStatsAPI(w, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/stats status = %d, want 200", w.Code)
	}
	var body struct {
		LeafMintsMLDSA     int64 `json:"mldsa_leaf_mints"`
		LeafMintsClassical int64 `json:"classical_leaf_mints"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /stats body: %v", err)
	}
	if body.LeafMintsMLDSA != 1 || body.LeafMintsClassical != 1 {
		t.Fatalf("/stats leaf counters = mldsa %d / classical %d, want 1 / 1",
			body.LeafMintsMLDSA, body.LeafMintsClassical)
	}
}
