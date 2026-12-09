//go:build !race

// SPDX-License-Identifier: Apache-2.0
// PQC Phase 4 perf test (design doc §5): ML-DSA-65 vs ECDSA P-256 MITM
// certificate generation latency on this hardware class, with a generous
// ceiling (real regressions are catastrophic by orders of magnitude; a tight
// budget false-fails on a loaded runner). Tagged !race: wall-clock budgets
// are meaningless under race instrumentation (CI runs -race on the same
// package; correctness lives in the !race-tagged siblings' plain tests).
package certificate

import (
	"crypto/x509"
	"testing"
	"time"
)

// TestPerf_MLDSAvsECDSALeafGenerationLatency measures the doc-required
// comparison: per-leaf cost of minting an ML-DSA-65 leaf (keygen + CA
// signing + parse) vs a classical ECDSA P-256 leaf. Actual numbers are
// logged — assert only a generous ceiling, never a regression-tight bound.
func TestPerf_MLDSAvsECDSALeafGenerationLatency(t *testing.T) {
	m, _, _ := newDualCAManager(t)

	const samples = 25
	// Generous ceilings: measured ~8ms ML-DSA / ~1ms ECDSA per mint on this
	// hardware class (see probe + logs). 250ms still catches any superlinear
	// blowup (algorithmic regression, repeated keygen) while never
	// false-failing a loaded CI runner.
	const generousCeiling = 250 * time.Millisecond

	var mldsaTotal, ecTotal time.Duration
	for i := 0; i < samples; i++ {
		// Clear only leaf entries between samples (the CA objects survive:
		// ClearCache resets the map, not the CA fields) so every iteration
		// measures a real mint, not a cache hit.
		m.ClearCache()
		start := time.Now()
		leaf, err := m.GenerateProxyCertificateForClient("perf.example.com", true)
		mldsaTotal += time.Since(start)
		if err != nil {
			t.Fatalf("ML-DSA mint %d: %v", i, err)
		}
		if leaf.Certificate.PublicKeyAlgorithm != x509.MLDSA {
			t.Fatalf("mint %d not ML-DSA", i)
		}

		start = time.Now()
		leaf, err = m.GenerateProxyCertificateForClient("perf-classical.example.com", false)
		ecTotal += time.Since(start)
		if err != nil {
			t.Fatalf("ECDSA mint %d: %v", i, err)
		}
		if leaf.Certificate.PublicKeyAlgorithm != x509.ECDSA {
			t.Fatalf("mint %d not ECDSA", i)
		}
	}

	mldsaMean := mldsaTotal / samples
	ecMean := ecTotal / samples
	t.Logf("perf: ML-DSA-65 leaf mint mean=%s over %d samples (total %s)", mldsaMean, samples, mldsaTotal)
	t.Logf("perf: ECDSA-P256 leaf mint mean=%s over %d samples (total %s)", ecMean, samples, ecTotal)
	t.Logf("perf: ratio ML-DSA/ECDSA = %.1fx", float64(mldsaMean)/float64(ecMean))

	if mldsaMean > generousCeiling {
		t.Fatalf("ML-DSA leaf mint mean %s exceeds generous ceiling %s", mldsaMean, generousCeiling)
	}
	if ecMean > generousCeiling {
		t.Fatalf("ECDSA leaf mint mean %s exceeds generous ceiling %s", ecMean, generousCeiling)
	}
}
