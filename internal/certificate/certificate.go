// SPDX-License-Identifier: Apache-2.0
// Provenance: github.com/aegisgatesecurity/aegisgate-platform/upstream/aegisgate/pkg/certificate (v4.0.0)
// =========================================================================
// =========================================================================
//
// =========================================================================

package certificate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"golang.org/x/crypto/hkdf"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

// HIGH-4: maximum cert cache size (LRU eviction when exceeded)
const maxCertCacheSize = 1000

// Certificate represents a certificate with its key
type Certificate struct {
	Certificate *x509.Certificate
	PrivateKey  interface{}
	CertBytes   []byte
	KeyBytes    []byte
}

// Manager handles certificate generation and management
type Manager struct {
	mu            sync.RWMutex
	certCache     map[string]*Certificate
	autoGenerate  bool
	caCertificate *Certificate
	caPrivateKey  interface{}
	// PQC Phase 4: post-quantum CA (ML-DSA-65). During the rotation the
	// classical ECDSA CA above remains the compatibility CA: clients that
	// do not advertise ML-DSA in their TLS ClientHello keep getting ECDSA
	// leafs signed by it (G2 semantics: old-CA leafs are served until the
	// compat CA's natural expiry). Capable clients get ML-DSA leafs signed
	// by the PQ CA. See pqc-signature-rotation-design.md §5.
	pqCACertificate *Certificate
	pqCAPrivateKey  *mldsa.PrivateKey
}

// NewManager creates a new certificate manager
func NewManager() *Manager {
	return &Manager{
		certCache:    make(map[string]*Certificate),
		autoGenerate: true,
	}
}

// GenerateSelfSigned generates a self-signed CA certificate
func (m *Manager) GenerateSelfSigned() (*Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.generateSelfSignedLocked()
}

// generateSelfSignedLocked implements self-signed CA generation without
// taking the lock, so it can be called from other locked sections
// (GenerateProxyCertificate). Fixes a self-deadlock when the CA had not
// been generated yet and a proxy certificate was requested first.
func (m *Manager) generateSelfSignedLocked() (*Certificate, error) {

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	// MEDIUM-1 FIX: use cryptographically random serial number
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "AegisGate CA",
			Organization: []string{"AegisGate"},
			Country:      []string{"US"},
			Province:     []string{"California"},
			Locality:     []string{"San Francisco"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		// HIGH-6 FIX: restrict CA to only sign end-entity certs, not subordinate CAs
		MaxPathLen:     0,
		MaxPathLenZero: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certObj := &Certificate{
		Certificate: cert,
		PrivateKey:  key,
		CertBytes:   certPEM,
		KeyBytes:    keyPEM,
	}
	m.certCache["self-signed-ca"] = certObj
	m.caCertificate = certObj
	m.caPrivateKey = key

	return certObj, nil
}

// GenerateMLDSASelfSigned generates a self-signed ML-DSA-65 CA certificate
// (PQC Phase 4). The CA is the post-quantum primary: ML-DSA-capable clients
// receive leafs signed by it. Returns the same Certificate shape as
// GenerateSelfSigned so Save/GetCACertificate callers work unchanged.
func (m *Manager) GenerateMLDSASelfSigned() (*Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.generateMLDSASelfSignedLocked()
}

// generateMLDSASelfSignedLocked implements ML-DSA CA generation without taking
// the lock (mirrors generateSelfSignedLocked).
func (m *Manager) generateMLDSASelfSignedLocked() (*Certificate, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("failed to generate ML-DSA-65 private key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	// Same subject family as the classical CA so existing trust-store
	// tooling (e.g. keychain lookups on "AegisGate CA") still matches; the
	// OU distinguishes the parameter set for operators browsing the store.
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:         "AegisGate CA",
			Organization:       []string{"AegisGate"},
			OrganizationalUnit: []string{"ML-DSA-65"},
			Country:            []string{"US"},
			Province:           []string{"California"},
			Locality:           []string{"San Francisco"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		// HIGH-6 FIX parity: restrict CA to only sign end-entity certs
		MaxPathLen:     0,
		MaxPathLenZero: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("failed to create ML-DSA CA certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ML-DSA CA certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal ML-DSA private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	certObj := &Certificate{
		Certificate: cert,
		PrivateKey:  key,
		CertBytes:   certPEM,
		KeyBytes:    keyPEM,
	}
	// PQ CA gets its own cache slot so HIGH-4 eviction never drops it.
	m.certCache["mldsa-ca"] = certObj
	m.pqCACertificate = certObj
	m.pqCAPrivateKey = key

	return certObj, nil
}

// HasMLDSACA reports whether a post-quantum (ML-DSA) CA is loaded.
func (m *Manager) HasMLDSACA() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.pqCACertificate != nil
}

// GetMLDSACACertificate returns the ML-DSA CA certificate.
func (m *Manager) GetMLDSACACertificate() (*Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.pqCACertificate == nil {
		return nil, fmt.Errorf("ML-DSA CA certificate not loaded")
	}
	return m.pqCACertificate, nil
}

// LoadMLDSACAFromFiles loads an ML-DSA CA certificate and private key from
// PEM files (PKCS8 "PRIVATE KEY" key file). Fails closed on anything that is
// not an ML-DSA CA — a classical or malformed CA must never silently become
// the PQ primary.
func (m *Manager) LoadMLDSACAFromFiles(certPath, keyPath string) error {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read ML-DSA CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read ML-DSA CA key: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return fmt.Errorf("failed to decode ML-DSA CA cert PEM")
	}
	parsedCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse ML-DSA CA cert: %w", err)
	}
	if parsedCert.PublicKeyAlgorithm != x509.MLDSA {
		return fmt.Errorf("CA certificate at %s is %s, not ML-DSA", certPath, parsedCert.PublicKeyAlgorithm)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("failed to decode ML-DSA CA key PEM")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse ML-DSA CA private key: %w", err)
	}
	mldsaKey, ok := parsedKey.(*mldsa.PrivateKey)
	if !ok {
		return fmt.Errorf("CA key at %s is %T, not ML-DSA", keyPath, parsedKey)
	}
	if !mldsaKey.PublicKey().Equal(parsedCert.PublicKey) {
		return fmt.Errorf("ML-DSA CA cert and key do not match")
	}

	certObj := &Certificate{
		Certificate: parsedCert,
		PrivateKey:  mldsaKey,
		CertBytes:   certPEM,
		KeyBytes:    keyPEM,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.certCache["mldsa-ca"] = certObj
	m.pqCACertificate = certObj
	m.pqCAPrivateKey = mldsaKey
	return nil
}

// GenerateProxyCertificate generates a proxy certificate for MITM
func (m *Manager) GenerateProxyCertificate(hostname string) (*Certificate, error) {
	return m.GenerateProxyCertificateForClient(hostname, false)
}

// GenerateProxyCertificateForClient mints a MITM leaf for hostname, adaptive
// to the client's PQ capability (PQC Phase 4, design doc §5):
//   - mldsaCapable && ML-DSA CA loaded → ML-DSA-65 leaf signed by the PQ CA
//   - otherwise → classical ECDSA P-256 leaf signed by the classical CA
//
// Adaptive selection only ever upgrades: a capable client with no PQ CA
// loaded gets the classical leaf (no client breakage), never an error. A
// legacy client keeps getting classical leafs until the classical CA's
// natural expiry (G2 semantics); after expiry minting fails closed.
// Leafs are cached per (host, client-algo-class) so signing cost is
// per-host-visit, not per-connection.
func (m *Manager) GenerateProxyCertificateForClient(hostname string, mldsaCapable bool) (*Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.caCertificate == nil {
		if _, err := m.generateSelfSignedLocked(); err != nil {
			return nil, err
		}
	}

	cacheKey := hostname
	useMLDSA := mldsaCapable && m.pqCACertificate != nil
	if useMLDSA {
		cacheKey = "mldsa\x00" + hostname
	}

	if cached, exists := m.certCache[cacheKey]; exists {
		return cached, nil
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   hostname,
			Organization: []string{"AegisGate"},
			Country:      []string{"US"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// LOW-1 FIX: use IP SAN for IP addresses, DNS SAN for hostnames
	if ip := net.ParseIP(hostname); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{hostname}
	}

	var certDER []byte
	var keyPEM []byte
	var privateKey interface{}
	if useMLDSA {
		if time.Now().After(m.pqCACertificate.Certificate.NotAfter) {
			return nil, fmt.Errorf("ML-DSA CA certificate expired — refuse to mint leafs (fail closed)")
		}
		leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, fmt.Errorf("failed to generate ML-DSA-65 leaf key: %w", err)
		}
		// ML-DSA keys are signature-only; KeyEncipherment is a key-exchange
		// (RSA-era) usage that does not apply.
		template.KeyUsage = x509.KeyUsageDigitalSignature
		certDER, err = x509.CreateCertificate(rand.Reader, &template, m.pqCACertificate.Certificate, leafKey.PublicKey(), m.pqCAPrivateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to create ML-DSA certificate: %w", err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal ML-DSA leaf key: %w", err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		privateKey = leafKey
	} else {
		if time.Now().After(m.caCertificate.Certificate.NotAfter) {
			return nil, fmt.Errorf("classical CA certificate expired — refuse to mint leafs (fail closed, natural expiry reached)")
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("failed to generate private key: %w", err)
		}
		certDER, err = x509.CreateCertificate(rand.Reader, &template, m.caCertificate.Certificate, &key.PublicKey, m.caPrivateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to create certificate: %w", err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal private key: %w", err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		privateKey = key
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	certObj := &Certificate{
		Certificate: cert,
		PrivateKey:  privateKey,
		CertBytes:   certPEM,
		KeyBytes:    keyPEM,
	}
	m.certCache[cacheKey] = certObj

	// HIGH-4 FIX: evict oldest entries when cache exceeds max size
	if len(m.certCache) > maxCertCacheSize {
		// Simple eviction: remove one random entry (not truly LRU, but bounded)
		for k := range m.certCache {
			if !isProtectedCacheKey(k, hostname) {
				delete(m.certCache, k)
				break
			}
		}
	}

	return certObj, nil
}

// isProtectedCacheKey reports whether a cache entry must survive HIGH-4
// eviction: the CA slots and the entry just inserted for hostname (in either
// algo class).
func isProtectedCacheKey(key, hostname string) bool {
	if key == "self-signed-ca" || key == "mldsa-ca" {
		return true
	}
	return key == hostname || key == "mldsa\x00"+hostname
}

// LoadCAFromFiles loads a CA certificate and private key from PEM files.
// CRITICAL-2 FIX: allows the file-based CA (installed by user) to be used
// for signing MITM certificates, instead of generating a separate CA.
func (m *Manager) LoadCAFromFiles(certPath, keyPath string) error {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read CA cert: %w", err)
	}

	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read CA key: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return fmt.Errorf("failed to decode CA cert PEM")
	}

	parsedCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA cert: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("failed to decode CA key PEM")
	}

	var privateKey interface{}
	switch keyBlock.Type {
	case "EC PRIVATE KEY":
		privateKey, err = x509.ParseECPrivateKey(keyBlock.Bytes)
	case "RSA PRIVATE KEY":
		privateKey, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	case "PRIVATE KEY":
		privateKey, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	default:
		return fmt.Errorf("unsupported CA key type %q", keyBlock.Type)
	}
	if err != nil {
		return fmt.Errorf("parse CA private key: %w", err)
	}

	certObj := &Certificate{
		Certificate: parsedCert,
		PrivateKey:  privateKey,
		CertBytes:   certPEM,
		KeyBytes:    keyPEM,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.certCache["self-signed-ca"] = certObj
	m.caCertificate = certObj
	m.caPrivateKey = privateKey

	return nil
}

// Save saves a certificate to file
func (m *Manager) Save(cert *Certificate, certPath, keyPath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.WriteFile(certPath, cert.CertBytes, 0600); err != nil {
		return fmt.Errorf("failed to write certificate: %w", err)
	}
	if err := os.WriteFile(keyPath, cert.KeyBytes, 0600); err != nil {
		return fmt.Errorf("failed to write key: %w", err)
	}

	return nil
}

// GetCACertificate returns the CA certificate
func (m *Manager) GetCACertificate() (*Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.caCertificate == nil {
		return nil, fmt.Errorf("CA certificate not generated yet")
	}
	return m.caCertificate, nil
}

// CacheCertificate caches a certificate
func (m *Manager) CacheCertificate(hostname string, cert *Certificate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.certCache[hostname] = cert
	return nil
}

// GetCertificate retrieves a cached certificate
func (m *Manager) GetCertificate(hostname string) (*Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cert, exists := m.certCache[hostname]
	if !exists {
		return nil, fmt.Errorf("certificate not found for %s", hostname)
	}
	return cert, nil
}

// EnableAutoGenerate enables automatic certificate generation
func (m *Manager) EnableAutoGenerate() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.autoGenerate = true
}

// DisableAutoGenerate disables automatic certificate generation
func (m *Manager) DisableAutoGenerate() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.autoGenerate = false
}

// IsAutoGenerateEnabled checks if auto-generation is enabled
func (m *Manager) IsAutoGenerateEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.autoGenerate
}

// GetCertificateCount returns the number of cached certificates
func (m *Manager) GetCertificateCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.certCache)
}

// ClearCache clears all cached certificates
func (m *Manager) ClearCache() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.certCache = make(map[string]*Certificate)
}

// EncryptKey encrypts PEM-encoded key bytes using a passphrase-derived AES-256-GCM key.
// The encrypted output is a PEM block of type "ENCRYPTED PRIVATE KEY" containing:
// salt (32 bytes) + nonce (12 bytes) + ciphertext + GCM authentication tag.
// A random 32-byte salt is generated for each encryption call.
// The passphrase is NOT stored — if lost, the key cannot be recovered.
func EncryptKey(keyPEM []byte, passphrase string) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("passphrase must not be empty")
	}

	// Generate random salt (32 bytes) and nonce (12 bytes)
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	// Derive a 32-byte AES key using HKDF-SHA256
	pseudorandomKey := hkdf.Extract(sha256.New, []byte(passphrase), salt)
	aesKeyReader := hkdf.Expand(sha256.New, pseudorandomKey, []byte("aegisgate-rampart-ca-key"))
	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(aesKeyReader, aesKey); err != nil {
		return nil, fmt.Errorf("failed to derive key: %w", err)
	}

	// Encrypt with AES-256-GCM
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	// ciphertext includes the GCM auth tag appended
	ciphertext := aead.Seal(nil, nonce, keyPEM, nil)

	// Combine: salt (32) + nonce (12) + ciphertext + tag
	combined := make([]byte, 0, len(salt)+len(nonce)+len(ciphertext))
	combined = append(combined, salt...)
	combined = append(combined, nonce...)
	combined = append(combined, ciphertext...)

	// Encode as PEM block
	pemBlock := &pem.Block{
		Type:  "ENCRYPTED PRIVATE KEY",
		Bytes: combined,
	}
	return pem.EncodeToMemory(pemBlock), nil
}

// DecryptKey decrypts an "ENCRYPTED PRIVATE KEY" PEM block using a passphrase.
// It reverses EncryptKey: extracts salt and nonce, re-derives the AES key,
// and decrypts to recover the original PEM-encoded key bytes.
func DecryptKey(encryptedPEM []byte, passphrase string) ([]byte, error) {
	block, _ := pem.Decode(encryptedPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	if block.Type != "ENCRYPTED PRIVATE KEY" {
		return nil, fmt.Errorf("expected PEM type 'ENCRYPTED PRIVATE KEY', got %q", block.Type)
	}

	data := block.Bytes
	if len(data) < 32+12+1 {
		return nil, fmt.Errorf("encrypted data too short")
	}

	// Extract salt (32 bytes), nonce (12 bytes), and ciphertext+tag
	salt := data[:32]
	nonce := data[32:44]
	ciphertext := data[44:]

	// Derive the same AES key using HKDF-SHA256
	pseudorandomKey := hkdf.Extract(sha256.New, []byte(passphrase), salt)
	aesKeyReader := hkdf.Expand(sha256.New, pseudorandomKey, []byte("aegisgate-rampart-ca-key"))
	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(aesKeyReader, aesKey); err != nil {
		return nil, fmt.Errorf("failed to derive key: %w", err)
	}

	// Decrypt with AES-256-GCM
	block2, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block2)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: wrong passphrase or corrupted data")
	}

	return plaintext, nil
}

// SaveEncrypted works like Save but encrypts the private key with a passphrase
// before writing to disk. The certificate (.crt/.pem) is NOT encrypted (it's public).
// File permissions for the encrypted key are still 0600.
func (m *Manager) SaveEncrypted(cert *Certificate, certPath, keyPath string, passphrase string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Write the certificate as-is (public, not encrypted)
	if err := os.WriteFile(certPath, cert.CertBytes, 0600); err != nil {
		return fmt.Errorf("failed to write certificate: %w", err)
	}

	// Encrypt and write the private key
	encryptedKey, err := EncryptKey(cert.KeyBytes, passphrase)
	if err != nil {
		return fmt.Errorf("failed to encrypt key: %w", err)
	}
	if err := os.WriteFile(keyPath, encryptedKey, 0600); err != nil {
		return fmt.Errorf("failed to write encrypted key: %w", err)
	}

	return nil
}

// LoadEncrypted loads an encrypted key file given a passphrase, returning a usable
// TLS certificate. The certificate file (.crt) is read as plaintext; the key
// file is decrypted using the passphrase.
func LoadEncrypted(certPath, keyPath string, passphrase string) (*Certificate, error) {
	// Read the certificate (public, not encrypted)
	certPEM, err := os.ReadFile(certPath) // #nosec G304 -- cert path from config
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("failed to decode certificate PEM block")
	}

	parsedCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Read and decrypt the private key
	encryptedKeyPEM, err := os.ReadFile(keyPath) // #nosec G304 -- key path from config
	if err != nil {
		return nil, fmt.Errorf("failed to read encrypted key: %w", err)
	}

	keyPEM, err := DecryptKey(encryptedKeyPEM, passphrase)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt key: %w", err)
	}

	// Parse the decrypted key
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("failed to decode decrypted key PEM block")
	}

	var privateKey interface{}
	switch keyBlock.Type {
	case "EC PRIVATE KEY":
		privateKey, err = x509.ParseECPrivateKey(keyBlock.Bytes)
	case "RSA PRIVATE KEY":
		privateKey, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	case "PRIVATE KEY":
		privateKey, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	default:
		return nil, fmt.Errorf("unsupported key type %q", keyBlock.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	return &Certificate{
		Certificate: parsedCert,
		PrivateKey:  privateKey,
		CertBytes:   certPEM,
		KeyBytes:    keyPEM,
	}, nil
}
