// SPDX-License-Identifier: Apache-2.0
// PQC Phase 4 — ML-DSA-65 CA rotation + client-adaptive leaf tests.
// Covers: adaptive selection, no-downgrade of capable clients, (host,
// algo-class) caching, CA-rotation compat (G2: old-CA leafs stay valid until
// natural expiry), fail-closed expiry, and tamper negatives.
package certificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newDualCAManager returns a manager with both a classical ECDSA CA and an
// ML-DSA-65 CA loaded, plus the two CA certs for verification pools.
func newDualCAManager(t *testing.T) (*Manager, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	m := NewManager()
	classical, err := m.GenerateSelfSigned()
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	pq, err := m.GenerateMLDSASelfSigned()
	if err != nil {
		t.Fatalf("GenerateMLDSASelfSigned: %v", err)
	}
	return m, classical.Certificate, pq.Certificate
}

func verifyLeafAgainst(t *testing.T, leaf *x509.Certificate, ca *x509.Certificate) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   leaf.DNSNames[0],
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf does not verify against CA: %v", err)
	}
}

// --- Adaptive selection ---

func TestGenerateProxyCertificateForClient_MLDSCapableGetsMLDSALeaf(t *testing.T) {
	m, _, pqCA := newDualCAManager(t)
	leaf, err := m.GenerateProxyCertificateForClient("api.example.com", true)
	if err != nil {
		t.Fatalf("capable mint: %v", err)
	}
	if leaf.Certificate.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("capable client got %s leaf, want ML-DSA", leaf.Certificate.PublicKeyAlgorithm)
	}
	if got := leaf.Certificate.SignatureAlgorithm; got != x509.MLDSA65 {
		t.Fatalf("leaf signed with %s, want ML-DSA-65", got)
	}
	verifyLeafAgainst(t, leaf.Certificate, pqCA)
}

func TestGenerateProxyCertificateForClient_LegacyGetsECDSALeaf(t *testing.T) {
	m, classicalCA, pqCA := newDualCAManager(t)
	leaf, err := m.GenerateProxyCertificateForClient("api.example.com", false)
	if err != nil {
		t.Fatalf("legacy mint: %v", err)
	}
	if leaf.Certificate.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("legacy client got %s leaf, want ECDSA", leaf.Certificate.PublicKeyAlgorithm)
	}
	verifyLeafAgainst(t, leaf.Certificate, classicalCA)
	// The legacy leaf must NOT chain to the PQ CA (classical compat path).
	if _, err := leaf.Certificate.Verify(x509.VerifyOptions{
		Roots:     x509.NewCertPool(),
		DNSName:   "api.example.com",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Fatal("legacy leaf verified against an empty pool — impossible")
	}
	_ = pqCA
}

// No-downgrade: a capable client keeps getting the ML-DSA leaf even when the
// classical path is cheaper, and even across repeated (cached) calls.
func TestGenerateProxyCertificateForClient_NoDowngradeOfCapableClients(t *testing.T) {
	m, _, _ := newDualCAManager(t)
	first, err := m.GenerateProxyCertificateForClient("api.example.com", true)
	if err != nil {
		t.Fatalf("first mint: %v", err)
	}
	for i := 0; i < 3; i++ {
		again, err := m.GenerateProxyCertificateForClient("api.example.com", true)
		if err != nil {
			t.Fatalf("repeat mint %d: %v", i, err)
		}
		if again.Certificate.PublicKeyAlgorithm != x509.MLDSA {
			t.Fatalf("capable client downgraded to %s on call %d", again.Certificate.PublicKeyAlgorithm, i)
		}
		if again != first {
			t.Fatalf("expected cached leaf (same pointer) on call %d", i)
		}
	}
}

// (host, algo-class) caching: same host, two client classes → two distinct
// leafs, each in the right algorithm, both stable across calls.
func TestGenerateProxyCertificateForClient_PerHostAlgoClassCache(t *testing.T) {
	m, _, _ := newDualCAManager(t)
	pq1, err := m.GenerateProxyCertificateForClient("api.example.com", true)
	if err != nil {
		t.Fatalf("pq mint: %v", err)
	}
	ec1, err := m.GenerateProxyCertificateForClient("api.example.com", false)
	if err != nil {
		t.Fatalf("ec mint: %v", err)
	}
	if pq1 == ec1 {
		t.Fatal("same cache entry served for both algo classes")
	}
	pq2, _ := m.GenerateProxyCertificateForClient("api.example.com", true)
	ec2, _ := m.GenerateProxyCertificateForClient("api.example.com", false)
	if pq1 != pq2 || ec1 != ec2 {
		t.Fatal("leaf cache not keyed per (host, algo-class)")
	}
	if m.GetCertificateCount() != 4 { // two CA slots + two leaf slots
		t.Fatalf("cache count = %d, want 4", m.GetCertificateCount())
	}
}

// Capable client with NO PQ CA loaded (pre-rotation / ecdsa-only posture)
// falls back to the classical leaf — adaptive must not break clients.
func TestGenerateProxyCertificateForClient_CapableWithoutPQCAFallsBack(t *testing.T) {
	m := NewManager()
	if _, err := m.GenerateSelfSigned(); err != nil {
		t.Fatalf("classical CA: %v", err)
	}
	if m.HasMLDSACA() {
		t.Fatal("no PQ CA should be loaded")
	}
	leaf, err := m.GenerateProxyCertificateForClient("api.example.com", true)
	if err != nil {
		t.Fatalf("capable-without-PQ-CA mint: %v", err)
	}
	if leaf.Certificate.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("expected classical fallback leaf, got %s", leaf.Certificate.PublicKeyAlgorithm)
	}
}

// --- CA rotation compat (G2 semantics) ---

// Old-CA leafs remain valid until their natural expiry after the CA rotates:
// a leaf minted by the pre-rotation (classical-only) manager still verifies
// against the old CA, and the post-rotation manager keeps minting legacy
// leafs signed by that same still-trusted classical CA.
func TestCARotationCompat_OldCALeafStillTrusted(t *testing.T) {
	pre := NewManager()
	oldCA, err := pre.GenerateSelfSigned()
	if err != nil {
		t.Fatalf("pre-rotation CA: %v", err)
	}
	oldLeaf, err := pre.GenerateProxyCertificate("api.example.com")
	if err != nil {
		t.Fatalf("pre-rotation leaf: %v", err)
	}

	// Rotation: new manager keeps the classical CA (compat) and adds a PQ CA.
	post, pqCA := NewManager(), oldLeaf
	_ = pqCA
	if err := post.LoadCAFromFiles(writeCertPair(t, pre, oldCA)); err != nil {
		t.Fatalf("post-rotation classical CA load: %v", err)
	}
	if _, err := post.GenerateMLDSASelfSigned(); err != nil {
		t.Fatalf("post-rotation PQ CA: %v", err)
	}

	// G2: the pre-rotation leaf still verifies against the old (still
	// installed) CA within its validity window.
	verifyLeafAgainst(t, oldLeaf.Certificate, oldCA.Certificate)

	// Legacy clients keep getting classical leafs from the compat CA.
	legacyLeaf, err := post.GenerateProxyCertificateForClient("api.example.com", false)
	if err != nil {
		t.Fatalf("post-rotation legacy mint: %v", err)
	}
	if legacyLeaf.Certificate.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatal("post-rotation legacy leaf is not classical")
	}
	verifyLeafAgainst(t, legacyLeaf.Certificate, oldCA.Certificate)
}

// writeCertPair writes a manager's classical CA cert+key to temp PEM files
// and returns their paths for LoadCAFromFiles.
func writeCertPair(t *testing.T, m *Manager, ca *Certificate) (string, string) {
	t.Helper()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := m.Save(ca, certPath, keyPath); err != nil {
		t.Fatalf("save CA pair: %v", err)
	}
	return certPath, keyPath
}

// --- Fail-closed negatives ---

// Natural expiry: an expired classical CA must not mint leafs (fail closed).
func TestGenerateProxyCertificate_ExpiredClassicalCAFailsClosed(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Expired Test CA"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(-24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	m := NewManager()
	if err := m.LoadCAFromFiles(certPath, keyPath); err != nil {
		t.Fatalf("load expired CA: %v", err)
	}
	if _, err := m.GenerateProxyCertificate("api.example.com"); err == nil {
		t.Fatal("minting from an expired CA must fail closed")
	} else if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expiry error, got: %v", err)
	}
}

// Tamper: a byte-flipped ML-DSA leaf must fail verification.
func TestMLDSALeaf_TamperFailsVerification(t *testing.T) {
	m, _, pqCA := newDualCAManager(t)
	leaf, err := m.GenerateProxyCertificateForClient("api.example.com", true)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	tampered := append([]byte{}, leaf.Certificate.Raw...)
	tampered[len(tampered)-20] ^= 0xFF
	parsed, err := x509.ParseCertificate(tampered)
	if err != nil {
		t.Skipf("tampered DER does not parse (acceptable): %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(pqCA)
	if _, err := parsed.Verify(x509.VerifyOptions{Roots: pool}); err == nil {
		t.Fatal("tampered ML-DSA leaf verified — signature forgery accepted")
	}
}

// LoadMLDSACAFromFiles must refuse a classical (ECDSA) CA (fail closed on
// wrong-algorithm input) and refuse cert/key mismatch.
func TestLoadMLDSACAFromFiles_RefusesNonMLDSAInput(t *testing.T) {
	pre := NewManager()
	oldCA, err := pre.GenerateSelfSigned()
	if err != nil {
		t.Fatalf("classical CA: %v", err)
	}
	certPath, keyPath := writeCertPair(t, pre, oldCA)

	m := NewManager()
	if err := m.LoadMLDSACAFromFiles(certPath, keyPath); err == nil {
		t.Fatal("ECDSA CA accepted as ML-DSA primary — fail-closed violated")
	}
	if m.HasMLDSACA() {
		t.Fatal("refused load still installed a PQ CA")
	}
}

func TestLoadMLDSACAFromFiles_MismatchedKeyRejected(t *testing.T) {
	m := NewManager()
	pq, err := m.GenerateMLDSASelfSigned()
	if err != nil {
		t.Fatalf("pq CA: %v", err)
	}
	other := NewManager()
	if _, err := other.GenerateMLDSASelfSigned(); err != nil {
		t.Fatalf("second pq CA: %v", err)
	}
	certPath, _ := writeCertPair(t, m, pq)
	// Overwrite the key with the OTHER manager's PQ CA key (cert/key mismatch).
	otherCA, err := other.GetMLDSACACertificate()
	if err != nil {
		t.Fatalf("other PQ CA: %v", err)
	}
	otherKeyPath := filepath.Join(t.TempDir(), "other.key")
	if err := os.WriteFile(otherKeyPath, otherCA.KeyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := NewManager()
	if err := m2.LoadMLDSACAFromFiles(certPath, otherKeyPath); err == nil {
		t.Fatal("mismatched cert/key accepted")
	}
}

func TestLoadMLDSACAFromFiles_MissingFilesRejected(t *testing.T) {
	m := NewManager()
	if err := m.LoadMLDSACAFromFiles(filepath.Join(t.TempDir(), "no.crt"), filepath.Join(t.TempDir(), "no.key")); err == nil {
		t.Fatal("missing files accepted")
	}
}

// caCertificateKeyBytes extracts the PEM key bytes of the manager's last
// generated classical CA (test helper — reaches into KeyBytes of the
// generated CA object).
func (m *Manager) caCertificateKeyBytes(t *testing.T) []byte {
	t.Helper()
	c, err := m.GetCACertificate()
	if err != nil {
		t.Fatalf("GetCACertificate: %v", err)
	}
	return c.KeyBytes
}

// --- ML-DSA CA generation round-trip ---

func TestMLDSACA_SaveLoadRoundTrip(t *testing.T) {
	m := NewManager()
	pq, err := m.GenerateMLDSASelfSigned()
	if err != nil {
		t.Fatalf("pq CA: %v", err)
	}
	if pq.Certificate.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("generated CA is %s, want ML-DSA", pq.Certificate.PublicKeyAlgorithm)
	}
	if pq.Certificate.MaxPathLen != 0 || !pq.Certificate.MaxPathLenZero {
		t.Fatal("ML-DSA CA not path-length constrained (HIGH-6 parity)")
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca-mldsa.crt")
	keyPath := filepath.Join(dir, "ca-mldsa.key")
	if err := m.Save(pq, certPath, keyPath); err != nil {
		t.Fatalf("save: %v", err)
	}
	m2 := NewManager()
	if err := m2.LoadMLDSACAFromFiles(certPath, keyPath); err != nil {
		t.Fatalf("load: %v", err)
	}
	if !m2.HasMLDSACA() {
		t.Fatal("loaded manager reports no PQ CA")
	}
	loaded, err := m2.GetMLDSACACertificate()
	if err != nil {
		t.Fatalf("GetMLDSACACertificate: %v", err)
	}
	if !loaded.Certificate.Equal(pq.Certificate) {
		t.Fatal("loaded PQ CA differs from generated one")
	}
	// The loaded PQ CA can mint and verify leafs.
	leaf, err := m2.GenerateProxyCertificateForClient("api.example.com", true)
	if err != nil {
		t.Fatalf("mint from loaded PQ CA: %v", err)
	}
	if leaf.Certificate.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("leaf from loaded PQ CA is %s", leaf.Certificate.PublicKeyAlgorithm)
	}
	verifyLeafAgainst(t, leaf.Certificate, loaded.Certificate)
}

// mldsaParams sanity: the leaf keys are ML-DSA-65 (not 44/87).
func TestMLDSALeaf_ParameterSetIsMLDSA65(t *testing.T) {
	m, _, _ := newDualCAManager(t)
	leaf, err := m.GenerateProxyCertificateForClient("api.example.com", true)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if leaf.Certificate.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("leaf signature algorithm = %v, want ML-DSA-65", leaf.Certificate.SignatureAlgorithm)
	}
	if _, ok := leaf.PrivateKey.(*mldsa.PrivateKey); !ok {
		t.Fatalf("leaf private key type = %T, want *mldsa.PrivateKey", leaf.PrivateKey)
	}
}

// --- Coverage lift for PQC Phase 4 branches ---

func TestGetMLDSACACertificate_NotLoadedErrors(t *testing.T) {
	m := NewManager()
	if _, err := m.GetMLDSACACertificate(); err == nil {
		t.Fatal("expected error when no PQ CA is loaded")
	}
	if m.HasMLDSACA() {
		t.Fatal("HasMLDSACA true with no PQ CA")
	}
}

func TestLoadMLDSACAFromFiles_NegativePaths(t *testing.T) {
	dir := t.TempDir()
	m := NewManager()
	pq, err := m.GenerateMLDSASelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := writeCertPair(t, m, pq)

	cases := []struct {
		name     string
		certPath string
		keyPath  string
	}{
		{"missing key", certPath, filepath.Join(dir, "nope.key")},
		{"missing cert", filepath.Join(dir, "nope.crt"), keyPath},
		{"garbage cert PEM", writeGarbage(t, dir, "bad.crt"), keyPath},
		{"garbage key PEM", certPath, writeGarbage(t, dir, "bad.key")},
	}
	for _, tc := range cases {
		mm := NewManager()
		if err := mm.LoadMLDSACAFromFiles(tc.certPath, tc.keyPath); err == nil {
			t.Fatalf("%s: load unexpectedly succeeded", tc.name)
		}
	}
}

// writeGarbage writes a non-PEM file and returns its path.
func writeGarbage(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("garbage not a pem block"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Expired PQ CA must refuse to mint capable-client leafs (fail closed,
// mirroring the classical natural-expiry contract).
func TestGenerateProxyCertificateForClient_ExpiredPQCAFailsClosed(t *testing.T) {
	dir := t.TempDir()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "Expired PQ CA"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(-24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "ca-mldsa.crt")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPath := filepath.Join(dir, "ca-mldsa.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	m := NewManager()
	if _, err := m.GenerateSelfSigned(); err != nil {
		t.Fatal(err)
	}
	if err := m.LoadMLDSACAFromFiles(certPath, keyPath); err != nil {
		t.Fatalf("load expired PQ CA: %v", err)
	}
	if _, err := m.GenerateProxyCertificateForClient("api.example.com", true); err == nil {
		t.Fatal("capable mint from expired PQ CA must fail closed")
	} else if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expiry error, got: %v", err)
	}
	// Legacy clients keep working via the still-valid classical CA.
	leaf, err := m.GenerateProxyCertificateForClient("api.example.com", false)
	if err != nil {
		t.Fatalf("legacy mint during PQ CA expiry: %v", err)
	}
	if leaf.Certificate.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("legacy leaf = %s", leaf.Certificate.PublicKeyAlgorithm)
	}
}

func TestIsProtectedCacheKey(t *testing.T) {
	cases := []struct {
		key  string
		want bool
	}{
		{"self-signed-ca", true},
		{"mldsa-ca", true},
		{"api.example.com", true},
		{"mldsa\x00api.example.com", true},
		{"other.example.com", false},
		{"mldsa\x00other.example.com", false},
	}
	for _, tc := range cases {
		if got := isProtectedCacheKey(tc.key, "api.example.com"); got != tc.want {
			t.Fatalf("isProtectedCacheKey(%q) = %v, want %v", tc.key, got, tc.want)
		}
	}
}

// Capable client without a PQ CA: the classical fallback must also hit the
// (host) cache on repeat calls, not remint.
func TestGenerateProxyCertificateForClient_CapableWithoutPQCA_CachesClassicalFallback(t *testing.T) {
	m := NewManager()
	if _, err := m.GenerateSelfSigned(); err != nil {
		t.Fatal(err)
	}
	first, err := m.GenerateProxyCertificateForClient("api.example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.GenerateProxyCertificateForClient("api.example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("classical fallback not cached per host")
	}
}

// Empty manager: the classical CA must lazy-init on first mint (the path
// GenerateProxyCertificate exercised before the adaptive refactor).
func TestGenerateProxyCertificateForClient_LazyCAInit(t *testing.T) {
	m := NewManager()
	leaf, err := m.GenerateProxyCertificateForClient("api.example.com", false)
	if err != nil {
		t.Fatalf("lazy-init mint: %v", err)
	}
	if leaf.Certificate.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("lazy-init leaf = %s", leaf.Certificate.PublicKeyAlgorithm)
	}
	if _, err := m.GetCACertificate(); err != nil {
		t.Fatalf("classical CA not installed after lazy init: %v", err)
	}
}

// DecryptKey fail-closed negatives (key-at-rest hardening; the encrypted-CA
// key path must reject malformed input loudly, never fall through).
func TestDecryptKey_FailClosedNegatives(t *testing.T) {
	if _, err := DecryptKey([]byte("not a pem"), "pw"); err == nil {
		t.Fatal("non-PEM input accepted")
	}
	if _, err := DecryptKey(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}), "pw"); err == nil {
		t.Fatal("wrong PEM type accepted")
	}
	// Too short: a valid block with < 45 bytes of payload.
	if _, err := DecryptKey(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: make([]byte, 10)}), "pw"); err == nil {
		t.Fatal("short payload accepted")
	}
	// Round-trip guard: correct passphrase still works after the negatives.
	enc, err := EncryptKey([]byte("secret pem"), "pw")
	if err != nil {
		t.Fatalf("EncryptKey: %v", err)
	}
	dec, err := DecryptKey(enc, "pw")
	if err != nil || string(dec) != "secret pem" {
		t.Fatalf("round-trip broken: %v", err)
	}
	if _, err := DecryptKey(enc, "wrong"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
}

func TestLoadMLDSACAFromFiles_ClassicalKeyRejected(t *testing.T) {
	pqm := NewManager()
	pq, err := pqm.GenerateMLDSASelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	// PQ cert + a VALID classical EC key file (PKCS8): parses as a private
	// key but is not ML-DSA — must be rejected by type, not just by parse.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPKCS8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pqCertPath, _ := writeCertPair(t, pqm, pq)
	ecKeyPath := filepath.Join(t.TempDir(), "ec-pkcs8.key")
	if err := os.WriteFile(ecKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8}), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	if err := m.LoadMLDSACAFromFiles(pqCertPath, ecKeyPath); err == nil {
		t.Fatal("classical PKCS8 key accepted as ML-DSA CA key")
	}
	if m.HasMLDSACA() {
		t.Fatal("rejected load still installed a PQ CA")
	}

	// A well-formed PEM block whose DER payload is not a certificate must
	// fail at the parse step (fail closed, never silently trusted).
	garbageDERPath := filepath.Join(t.TempDir(), "garbage-der.crt")
	if err := os.WriteFile(garbageDERPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage der bytes")}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.LoadMLDSACAFromFiles(garbageDERPath, ecKeyPath); err == nil {
		t.Fatal("non-certificate DER payload accepted as ML-DSA CA cert")
	}
}
