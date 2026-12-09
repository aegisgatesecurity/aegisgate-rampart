// SPDX-License-Identifier: Apache-2.0
// PQC Phase 4 certinit tests: ML-DSA-65 CA generation alongside the
// classical CA (fresh + existing installs), ecdsa-only escape hatch, and
// fail-closed regeneration of an invalid PQ CA file.
package certinit

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func pqPaths(t *testing.T, dir string) (string, string) {
	t.Helper()
	return filepath.Join(dir, "ca-mldsa.crt"), filepath.Join(dir, "ca-mldsa.key")
}

func parseCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	cert, err := parseCertificateFile(path)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return cert
}

// Fresh install: EnsureCerts generates BOTH the classical CA and the
// ML-DSA-65 CA (dual-CA transition posture, doc §5).
func TestEnsureCerts_FreshGeneratesPQCA(t *testing.T) {
	dir := t.TempDir()
	result, err := EnsureCerts(Config{
		CertDir:      dir,
		AutoGenerate: true,
		Hostnames:    []string{"localhost"},
		CertFile:     "server.crt",
		KeyFile:      "server.key",
		CACertFile:   "ca.crt",
		CAKeyFile:    "ca.key",
	})
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	if !result.Generated {
		t.Fatal("expected fresh generation")
	}
	if !result.PQCAGenerated {
		t.Fatal("expected PQ CA generation")
	}
	if result.PQCAExisting {
		t.Fatal("PQCAExisting must be false on fresh install")
	}
	pqCertPath, pqKeyPath := pqPaths(t, dir)
	if result.PQCACertPath != pqCertPath || result.PQCAKeyPath != pqKeyPath {
		t.Fatalf("PQ paths = %s/%s, want %s/%s", result.PQCACertPath, result.PQCAKeyPath, pqCertPath, pqKeyPath)
	}
	if _, err := os.Stat(pqCertPath); err != nil {
		t.Fatalf("PQ CA cert not written: %v", err)
	}
	if _, err := os.Stat(pqKeyPath); err != nil {
		t.Fatalf("PQ CA key not written: %v", err)
	}
	cert := parseCert(t, pqCertPath)
	if cert.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("PQ CA is %s, want ML-DSA", cert.PublicKeyAlgorithm)
	}
	if cert.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("PQ CA signed with %v, want ML-DSA-65", cert.SignatureAlgorithm)
	}
	if !cert.IsCA {
		t.Fatal("PQ CA lacks IsCA")
	}
	// The classical CA files must exist too and remain ECDSA.
	classical := parseCert(t, filepath.Join(dir, "ca.crt"))
	if classical.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("classical CA became %s; compat path broken", classical.PublicKeyAlgorithm)
	}
}

// Existing (pre-PQC) install: the classical CA is untouched, and the PQ CA
// is added alongside it.
func TestEnsureCerts_ExistingInstallGainsPQCA(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		CertDir:      dir,
		AutoGenerate: true,
		Hostnames:    []string{"localhost"},
		CertFile:     "server.crt",
		KeyFile:      "server.key",
		CACertFile:   "ca.crt",
		CAKeyFile:    "ca.key",
	}
	// Simulate a pre-PQC (old Rampart) install: classical files only.
	pre := cfg
	pre.CAAlgorithm = CAAlgorithmECDSA
	if _, err := EnsureCerts(pre); err != nil {
		t.Fatalf("pre-PQC run: %v", err)
	}
	classicalBefore := parseCert(t, filepath.Join(dir, "ca.crt"))
	// Upgrade run: default (dual-CA) posture.
	second, err := EnsureCerts(cfg)
	if err != nil {
		t.Fatalf("upgrade run: %v", err)
	}
	if !second.Existing {
		t.Fatal("upgrade run should reuse existing certs")
	}
	if !second.PQCAGenerated {
		t.Fatal("upgrade run should generate the PQ CA")
	}
	classicalAfter := parseCert(t, filepath.Join(dir, "ca.crt"))
	if !classicalAfter.Equal(classicalBefore) {
		t.Fatal("classical CA was regenerated on upgrade — operator trust broken")
	}
}

// Second run on a fully-populated install: PQ CA is reused, not regenerated.
func TestEnsureCerts_PQCAIdempotent(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		CertDir:      dir,
		AutoGenerate: true,
		Hostnames:    []string{"localhost"},
		CertFile:     "server.crt",
		KeyFile:      "server.key",
		CACertFile:   "ca.crt",
		CAKeyFile:    "ca.key",
	}
	if _, err := EnsureCerts(cfg); err != nil {
		t.Fatalf("first run: %v", err)
	}
	pqCertPath, _ := pqPaths(t, dir)
	before := parseCert(t, pqCertPath)
	second, err := EnsureCerts(cfg)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if !second.PQCAExisting || second.PQCAGenerated {
		t.Fatalf("second run: PQCAExisting=%v PQCAGenerated=%v, want true/false", second.PQCAExisting, second.PQCAGenerated)
	}
	if after := parseCert(t, pqCertPath); !after.Equal(before) {
		t.Fatal("PQ CA regenerated on idempotent re-run")
	}
}

// ca_algorithm "ecdsa": legacy posture — no PQ files, no PQ paths.
func TestEnsureCerts_ECDSAKnobSkipsPQ(t *testing.T) {
	dir := t.TempDir()
	result, err := EnsureCerts(Config{
		CertDir:      dir,
		AutoGenerate: true,
		Hostnames:    []string{"localhost"},
		CertFile:     "server.crt",
		KeyFile:      "server.key",
		CACertFile:   "ca.crt",
		CAKeyFile:    "ca.key",
		CAAlgorithm:  CAAlgorithmECDSA,
	})
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	if result.PQCACertPath != "" || result.PQCAKeyPath != "" {
		t.Fatal("ecdsa knob must not produce PQ paths")
	}
	if result.PQCAGenerated || result.PQCAExisting {
		t.Fatal("ecdsa knob must not generate or reuse a PQ CA")
	}
	if _, err := os.Stat(filepath.Join(dir, "ca-mldsa.crt")); err == nil {
		t.Fatal("ecdsa knob wrote a PQ CA file")
	}
}

// Unknown knob value fails closed to the modern (dual-CA) default.
func TestEnsureCerts_UnknownKnobFailsClosedToDefault(t *testing.T) {
	dir := t.TempDir()
	result, err := EnsureCerts(Config{
		CertDir:      dir,
		AutoGenerate: true,
		Hostnames:    []string{"localhost"},
		CertFile:     "server.crt",
		KeyFile:      "server.key",
		CACertFile:   "ca.crt",
		CAKeyFile:    "ca.key",
		CAAlgorithm:  "typo-value",
	})
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	if !result.PQCAGenerated {
		t.Fatal("unknown knob must fail closed to PQ generation, not to skipping it")
	}
}

// A corrupted PQ cert file must NOT be trusted: it is regenerated and a
// warning is recorded (fail closed to a known-good ML-DSA-65 CA).
func TestEnsureCerts_InvalidPQCAFileRegenerated(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		CertDir:      dir,
		AutoGenerate: true,
		Hostnames:    []string{"localhost"},
		CertFile:     "server.crt",
		KeyFile:      "server.key",
		CACertFile:   "ca.crt",
		CAKeyFile:    "ca.key",
	}
	if _, err := EnsureCerts(cfg); err != nil {
		t.Fatalf("first run: %v", err)
	}
	pqCertPath, _ := pqPaths(t, dir)
	if err := os.WriteFile(pqCertPath, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := EnsureCerts(cfg)
	if err != nil {
		t.Fatalf("corrupted-PQ run: %v", err)
	}
	if !second.PQCAGenerated || second.PQCAExisting {
		t.Fatal("corrupted PQ CA must be regenerated, not reused")
	}
	cert := parseCert(t, pqCertPath)
	if cert.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("regenerated PQ CA is %s", cert.PublicKeyAlgorithm)
	}
	foundWarning := false
	for _, w := range second.Warnings {
		if len(w) > 0 && w != "" {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatal("corrupted PQ CA regeneration must record a warning")
	}
}

// Default config carries the PQ filenames.
func TestDefaultConfig_PQFiles(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.PQCACertFile != "ca-mldsa.crt" || cfg.PQCAKeyFile != "ca-mldsa.key" {
		t.Fatalf("default PQ files = %s/%s", cfg.PQCACertFile, cfg.PQCAKeyFile)
	}
}
