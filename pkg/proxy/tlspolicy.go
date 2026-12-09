// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart — TLS policy for both MITM legs (PQC Phase B)
// =========================================================================
//
// Both legs (client-facing TLS server, upstream TLS client) default to
// TLS 1.3 so the post-quantum hybrid key exchange X25519MLKEM768 is
// negotiated by default (Go 1.24+ enables it for TLS 1.3 on both sides).
//
// The tls_min_version config knob ("tls_min_version": "1.2") is a documented
// escape hatch for deployments with older local AI coding tools that cannot
// speak TLS 1.3. On that fallback leg ONLY, the explicit classical
// AEAD-only cipher allow-list is applied to keep the HIGH-5 fix (no
// non-AEAD ciphers) on the TLS 1.2 path. On the default TLS 1.3 leg the
// allow-list is NOT set: TLS 1.3 suites are AEAD by construction and the
// field would be ignored anyway — leaving it unset avoids the latent trap
// of a future CurvePreferences/MaxVersion edit silently downgrading hybrid.
//
// =========================================================================

package proxy

import (
	"crypto/tls"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// classicalAEADSuites is the explicit allow-list applied ONLY on the
// TLS 1.2 fallback leg (tls_min_version: "1.2"). AEAD-only (HIGH-5).
// TLS 1.3 cipher suites are AEAD by construction and are not configurable
// via this field, so no list is needed (or used) on the default 1.3 leg.
var classicalAEADSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// tlsMinVersionFromKnob resolves the tls_min_version config knob to a
// crypto/tls version. Default (unset or unknown): TLS 1.3 — the PQC-hybrid
// posture. Explicit "1.2": the legacy-client escape hatch.
func tlsMinVersionFromKnob(knob string) uint16 {
	switch knob {
	case config.TLSMinVersion12:
		return tls.VersionTLS12
	default: // "", "1.3", or anything else — fail closed to the modern default
		return tls.VersionTLS13
	}
}

// mitmServerTLSConfig builds the TLS server config for the client-facing
// MITM leg (Rampart terminates the client's TLS with a leaf cert signed by
// its CA). Default: TLS 1.3 minimum with default (hybrid-capable) group
// preferences. Escape hatch: TLS 1.2 + classical AEAD allow-list.
func mitmServerTLSConfig(knob string, leaf tls.Certificate) *tls.Config {
	minVersion := tlsMinVersionFromKnob(knob)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   minVersion,
	}
	if minVersion == tls.VersionTLS12 {
		// HIGH-5 fix applies only on the legacy fallback leg.
		cfg.CipherSuites = classicalAEADSuites
	}
	return cfg
}

// clientMLDSACapable reports whether a client's TLS ClientHello
// signature_algorithms list advertises any ML-DSA scheme (PQC Phase 4,
// design doc §5). TLS 1.3 advertises supported signature algorithms before
// the certificate is sent, so this is deterministic. Clients that only
// offer classical schemes (or TLS 1.2-only clients, where the ML-DSA
// codepoints are not defined) get the classical ECDSA leaf — adaptive means
// no client breakage.
func clientMLDSACapable(schemes []tls.SignatureScheme) bool {
	for _, s := range schemes {
		switch s {
		case tls.MLDSA44, tls.MLDSA65, tls.MLDSA87:
			return true
		}
	}
	return false
}

// mitmAdaptiveServerTLSConfig builds the client-facing MITM TLS config with
// a GetCertificate callback: the leaf is minted per connection from the
// client's actual ClientHello, selecting ML-DSA-65 for capable clients and
// the classical ECDSA leaf otherwise. The leaf cache inside the certificate
// manager is keyed per (host, algo-class), so signing cost is per-host-visit.
func mitmAdaptiveServerTLSConfig(knob string, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	minVersion := tlsMinVersionFromKnob(knob)
	cfg := &tls.Config{
		MinVersion:     minVersion,
		GetCertificate: getCert,
	}
	if minVersion == tls.VersionTLS12 {
		// HIGH-5 fix applies only on the legacy fallback leg.
		cfg.CipherSuites = classicalAEADSuites
	}
	return cfg
}

// upstreamClientTLSConfig builds the TLS client config for the upstream
// (AI provider) leg. Default: TLS 1.3 minimum, default group preferences
// (hybrid X25519MLKEM768 offered first). Escape hatch: TLS 1.2 + classical
// AEAD allow-list.
func upstreamClientTLSConfig(knob string) *tls.Config {
	minVersion := tlsMinVersionFromKnob(knob)
	cfg := &tls.Config{
		MinVersion: minVersion,
	}
	if minVersion == tls.VersionTLS12 {
		cfg.CipherSuites = classicalAEADSuites
	}
	return cfg
}
