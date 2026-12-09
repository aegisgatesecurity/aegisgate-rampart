// SPDX-License-Identifier: Apache-2.0
// PQC Phase B regression guard (per the Phase A inventory report):
// asserts that Rampart's production TLS configs negotiate the post-quantum
// hybrid key exchange X25519MLKEM768 by default, and that the documented
// tls_min_version: "1.2" escape hatch still serves TLS 1.2 legacy clients.

package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// selfSignedLeaf generates a throwaway ECDSA P-256 leaf certificate for
// spinning a TLS server in tests (mirrors the MITM leaf shape: ECDSA).
func selfSignedLeaf(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqc-test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"pqc-test.local", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// probeHandshake dials the listener with the given client config and
// returns the negotiated protocol version and key-exchange group.
func probeHandshake(t *testing.T, ln net.Listener, clientCfg *tls.Config) (uint16, tls.CurveID) {
	t.Helper()
	go func() {
		// Serve connections: complete the server-side TLS handshake, then close.
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if tlsConn, ok := conn.(*tls.Conn); ok {
				_ = tlsConn.Handshake()
			}
			_ = conn.Close()
		}
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	return cs.Version, cs.CurveID
}

// PQC-1: default production MITM server config negotiates the hybrid
// X25519MLKEM768 key exchange with an MLKEM768-only TLS 1.3 client.
func TestMITMServerLegNegotiatesX25519MLKEM768ByDefault(t *testing.T) {
	leaf := selfSignedLeaf(t)
	// Production config: default knob ("1.3").
	serverCfg := mitmServerTLSConfig(config.DefaultConfig().TLSMinVersion, leaf)
	if serverCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("default MITM server MinVersion = %#x, want TLS 1.3", serverCfg.MinVersion)
	}
	if serverCfg.CipherSuites != nil {
		t.Fatalf("default TLS 1.3 leg must NOT pin classical CipherSuites (latent hybrid-downgrade trap); got %v", serverCfg.CipherSuites)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	version, group := probeHandshake(t, ln, &tls.Config{
		// Phase A probe pattern: offer ONLY the hybrid group.
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // test-only, throwaway cert
	})
	if version != tls.VersionTLS13 {
		t.Fatalf("negotiated version = %#x, want TLS 1.3", version)
	}
	if group != tls.X25519MLKEM768 {
		t.Fatalf("negotiated group = %v, want X25519MLKEM768 (post-quantum hybrid)", group)
	}
}

// PQC-2: default production upstream client config offers the hybrid group
// first (and would negotiate X25519MLKEM768 against a hybrid-capable server).
func TestUpstreamClientLegOffersX25519MLKEM768ByDefault(t *testing.T) {
	leaf := selfSignedLeaf(t)
	// Hybrid-capable "upstream" server with default group preferences.
	upstream, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer upstream.Close()

	clientCfg := upstreamClientTLSConfig(config.DefaultConfig().TLSMinVersion)
	if clientCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("default upstream MinVersion = %#x, want TLS 1.3", clientCfg.MinVersion)
	}
	if clientCfg.CipherSuites != nil {
		t.Fatalf("default TLS 1.3 leg must NOT pin classical CipherSuites; got %v", clientCfg.CipherSuites)
	}
	clientCfg.InsecureSkipVerify = true //nolint:gosec // test-only, throwaway cert

	version, group := probeHandshake(t, upstream, clientCfg)
	if version != tls.VersionTLS13 {
		t.Fatalf("negotiated version = %#x, want TLS 1.3", version)
	}
	if group != tls.X25519MLKEM768 {
		t.Fatalf("negotiated group = %v, want X25519MLKEM768", group)
	}
}

// Interop: the tls_min_version: "1.2" escape hatch still serves legacy
// TLS 1.2 clients on the MITM server leg (documented product tradeoff —
// Rampart fronts local AI coding tools that may not speak TLS 1.3 yet).
func TestMITMServerLegEscapeHatchServesTLS12(t *testing.T) {
	leaf := selfSignedLeaf(t)
	serverCfg := mitmServerTLSConfig(config.TLSMinVersion12, leaf)
	if serverCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("escape-hatch MinVersion = %#x, want TLS 1.2", serverCfg.MinVersion)
	}
	if len(serverCfg.CipherSuites) == 0 {
		t.Fatal("escape hatch must keep the classical AEAD allow-list on the 1.2 leg (HIGH-5)")
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	version, _ := probeHandshake(t, ln, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12, // legacy client: cannot do TLS 1.3
		InsecureSkipVerify: true,             //nolint:gosec // test-only, throwaway cert
	})
	if version != tls.VersionTLS12 {
		t.Fatalf("escape hatch negotiated %#x, want TLS 1.2 for legacy client", version)
	}
}

// Interop: a TLS 1.2-only legacy client FAILS against the default config —
// the escape hatch is opt-in, not silent.
func TestMITMServerLegDefaultRejectsTLS12Only(t *testing.T) {
	leaf := selfSignedLeaf(t)
	serverCfg := mitmServerTLSConfig(config.DefaultConfig().TLSMinVersion, leaf)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // test-only, throwaway cert
	})
	if err == nil {
		conn.Close()
		t.Fatal("TLS 1.2-only client unexpectedly succeeded against default (TLS 1.3-only) config")
	}
}

// Config plumbing: default is 1.3; the knob resolves as documented.
func TestTLSMinVersionKnobResolution(t *testing.T) {
	if got := config.DefaultConfig().TLSMinVersion; got != config.TLSMinVersion13 {
		t.Fatalf("DefaultConfig().TLSMinVersion = %q, want %q", got, config.TLSMinVersion13)
	}
	cases := map[string]uint16{
		"":                     tls.VersionTLS13, // unset → modern default
		config.TLSMinVersion13: tls.VersionTLS13,
		config.TLSMinVersion12: tls.VersionTLS12,
		"bogus":                tls.VersionTLS13, // unknown → fail closed to modern default
	}
	for knob, want := range cases {
		if got := tlsMinVersionFromKnob(knob); got != want {
			t.Errorf("tlsMinVersionFromKnob(%q) = %#x, want %#x", knob, got, want)
		}
	}
}
