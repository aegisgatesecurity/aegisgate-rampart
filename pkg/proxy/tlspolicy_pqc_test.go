// SPDX-License-Identifier: Apache-2.0
// PQC Phase 4 proxy tests: ClientHello capability detection and adaptive
// ML-DSA/ECDSA leaf selection through the real MITM TLS config helper.
package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/certificate"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// --- Capability detection truth table ---

func TestClientMLDSACapable_TruthTable(t *testing.T) {
	cases := []struct {
		name    string
		schemes []tls.SignatureScheme
		want    bool
	}{
		{"mldsa65 only", []tls.SignatureScheme{tls.MLDSA65}, true},
		{"mldsa44", []tls.SignatureScheme{tls.MLDSA44}, true},
		{"mldsa87", []tls.SignatureScheme{tls.MLDSA87}, true},
		{"mixed capable", []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.MLDSA65, tls.PKCS1WithSHA256}, true},
		{"classical only (Chrome<150-class, TLS1.3)", []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.Ed25519}, false},
		{"empty", nil, false},
		{"rsa only", []tls.SignatureScheme{tls.PKCS1WithSHA256}, false},
	}
	for _, tc := range cases {
		if got := clientMLDSACapable(tc.schemes); got != tc.want {
			t.Fatalf("%s: clientMLDSACapable = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// --- Live adaptive handshake through the real config helper ---

// startAdaptiveMITMServer builds the production MITM TLS config (knob "1.2"
// so both client classes can negotiate) over a dual-CA certificate manager,
// serving leafs adaptively per ClientHello.
func startAdaptiveMITMServer(t *testing.T, m *certificate.Manager) net.Addr {
	t.Helper()
	cfg := mitmAdaptiveServerTLSConfig(config.TLSMinVersion12, func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		leaf, err := m.GenerateProxyCertificateForClient("api.example.com", clientMLDSACapable(chi.SignatureSchemes))
		if err != nil {
			return nil, err
		}
		return &tls.Certificate{
			Certificate: [][]byte{leaf.Certificate.Raw},
			PrivateKey:  leaf.PrivateKey,
		}, nil
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 64)
				_, _ = c.Read(buf)
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr()
}

func newTestManager(t *testing.T) *certificate.Manager {
	t.Helper()
	m := certificate.NewManager()
	if _, err := m.GenerateSelfSigned(); err != nil {
		t.Fatalf("classical CA: %v", err)
	}
	if _, err := m.GenerateMLDSASelfSigned(); err != nil {
		t.Fatalf("PQ CA: %v", err)
	}
	return m
}

func dialAndReadPeerCert(t *testing.T, addr net.Addr, clientCfg *tls.Config) *x509.Certificate {
	t.Helper()
	c, err := tls.Dial("tcp", addr.String(), clientCfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		t.Fatal("no peer certificates")
	}
	return certs[0]
}

// A default Go 1.27 TLS client advertises ML-DSA in signature_algorithms:
// it must be served the ML-DSA leaf, verified against the PQ CA. This is the
// no-downgrade leg (the same client also accepts ECDSA).
func TestMITMAdaptive_CapableClientGetsMLDSALeaf(t *testing.T) {
	m := newTestManager(t)
	addr := startAdaptiveMITMServer(t, m)

	pqCA, err := m.GetMLDSACACertificate()
	if err != nil {
		t.Fatalf("PQ CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(pqCA.Certificate)

	leaf := dialAndReadPeerCert(t, addr, &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: "api.example.com",
	})
	if leaf.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("capable client served %s leaf, want ML-DSA", leaf.PublicKeyAlgorithm)
	}
	if leaf.SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("leaf signed with %v, want ML-DSA-65", leaf.SignatureAlgorithm)
	}
}

// A TLS 1.2-only client cannot advertise ML-DSA (codepoints are TLS 1.3
// only): it must be served the classical ECDSA leaf, verified against the
// compat CA — the no-client-breakage leg of the adaptive design.
func TestMITMAdaptive_LegacyTLS12ClientGetsECDSALeaf(t *testing.T) {
	m := newTestManager(t)
	addr := startAdaptiveMITMServer(t, m)

	classicalCA, err := m.GetCACertificate()
	if err != nil {
		t.Fatalf("classical CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(classicalCA.Certificate)

	leaf := dialAndReadPeerCert(t, addr, &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: "api.example.com",
	})
	if leaf.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("legacy client served %s leaf, want ECDSA", leaf.PublicKeyAlgorithm)
	}
}

// Same host, both client classes: two leafs, both alive in the cache —
// the (host, algo-class) cache contract from design doc §5.
func TestMITMAdaptive_BothClassesServedSameHost(t *testing.T) {
	m := newTestManager(t)
	addr := startAdaptiveMITMServer(t, m)

	pqCA, err := m.GetMLDSACACertificate()
	if err != nil {
		t.Fatal(err)
	}
	classicalCA, err := m.GetCACertificate()
	if err != nil {
		t.Fatal(err)
	}
	pqPool := x509.NewCertPool()
	pqPool.AddCert(pqCA.Certificate)
	ecPool := x509.NewCertPool()
	ecPool.AddCert(classicalCA.Certificate)

	capableLeaf := dialAndReadPeerCert(t, addr, &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pqPool, ServerName: "api.example.com",
	})
	legacyLeaf := dialAndReadPeerCert(t, addr, &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, RootCAs: ecPool, ServerName: "api.example.com",
	})
	if capableLeaf.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("capable leaf = %s", capableLeaf.PublicKeyAlgorithm)
	}
	if legacyLeaf.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("legacy leaf = %s", legacyLeaf.PublicKeyAlgorithm)
	}
	if capableLeaf.Equal(legacyLeaf) {
		t.Fatal("same leaf served to both client classes")
	}
}

// Fail-closed: a leaf-mint failure inside the callback must fail the
// handshake (connection error), never silently pass through.
func TestMITMAdaptive_MintFailureFailsHandshake(t *testing.T) {
	cfg := mitmAdaptiveServerTLSConfig(config.TLSMinVersion13, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errTestMintFailure
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.Close() }()
		}
	}()

	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // #nosec G402 -- test; handshake must fail before verification matters
	})
	if err == nil {
		_ = c.Close()
		t.Fatal("handshake succeeded despite leaf-mint failure — fail-closed violated")
	}
}

// errTestMintFailure is the sentinel error for the fail-closed test.
var errTestMintFailure = x509IncompatibleError{}

type x509IncompatibleError struct{}

func (x509IncompatibleError) Error() string { return "test: simulated leaf mint failure" }

// The adaptive config preserves the PQC Phase B knob semantics: default
// knob = TLS 1.3 minimum; "1.2" escape hatch = 1.2 minimum + AEAD allow-list.
func TestMITMAdaptive_TLSPolicyKnobsPreserved(t *testing.T) {
	def := mitmAdaptiveServerTLSConfig("", func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil })
	if def.MinVersion != tls.VersionTLS13 {
		t.Fatalf("default adaptive MinVersion = 0x%04x, want TLS 1.3", def.MinVersion)
	}
	if len(def.CipherSuites) != 0 {
		t.Fatal("default adaptive config must not pin classical suites")
	}
	legacy := mitmAdaptiveServerTLSConfig(config.TLSMinVersion12, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil })
	if legacy.MinVersion != tls.VersionTLS12 {
		t.Fatalf("escape-hatch MinVersion = 0x%04x, want TLS 1.2", legacy.MinVersion)
	}
	if len(legacy.CipherSuites) != len(classicalAEADSuites) {
		t.Fatal("escape hatch must carry the AEAD allow-list")
	}
	// Both configs must route through GetCertificate.
	if def.GetCertificate == nil || legacy.GetCertificate == nil {
		t.Fatal("adaptive config lacks GetCertificate callback")
	}
}
