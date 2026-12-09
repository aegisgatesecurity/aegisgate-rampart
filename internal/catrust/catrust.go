// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - CA Trust Setup
// =========================================================================
//
// Guided CA certificate trust setup for HTTPS interception.
// Walks the user through installing the Rampart CA certificate
// into their OS/browser trust store so that MITM interception
// of AI API traffic works without certificate errors.
//
// Platform support:
//   - macOS:   security add-trusted-cert (Keychain)
//   - Linux:   cp to /usr/local/share/ca-certificates/ + update-ca-certificates
//   - Windows: certutil -addstore (Trusted Root CAs)
//
// The OS command shells are separated from the decision logic via the
// runner seam (check/setup *With functions) so every platform path is
// unit-testable on any host.
//
// =========================================================================

package catrust

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/platform"
)

// Status represents the trust status of the CA certificate.
type Status struct {
	Trusted  bool   `json:"trusted"`
	Platform string `json:"platform"`
	CertPath string `json:"cert_path"`
	Message  string `json:"message"`
}

// SetupResult contains the result of a trust setup operation.
type SetupResult struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Command string `json:"command,omitempty"`
}

// runner executes an OS command and returns combined output. Extracted so
// platform shells are testable with fakes.
type runner func(name string, args ...string) (output string, err error)

// execRunner is the production runner.
func execRunner(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// linuxTrustStorePath is where the Linux system trust store expects our CA.
const linuxTrustStorePath = "/usr/local/share/ca-certificates/aegisgate-rampart-ca.crt"

// CheckTrust checks if the CA certificate is trusted by the system.
func CheckTrust(certPath string) Status {
	return checkTrustForOS(runtime.GOOS, execRunner, certPath)
}

// checkTrustForOS dispatches trust checking for an explicit platform.
func checkTrustForOS(goos string, run runner, certPath string) Status {
	status := Status{
		Platform: goos,
		CertPath: certPath,
	}

	if _, err := os.Stat(certPath); err != nil {
		status.Message = "CA certificate not found. Run rampart first to generate it."
		return status
	}

	switch goos {
	case "darwin":
		return checkTrustDarwinWith(run, certPath)
	case "linux":
		return checkTrustLinuxWith(certPath)
	case "windows":
		return checkTrustWindowsWith(run, certPath)
	default:
		status.Message = fmt.Sprintf("Unsupported platform: %s", goos)
		return status
	}
}

// SetupTrust installs the CA certificate into the system trust store.
// Requires elevated privileges on most platforms.
func SetupTrust(certPath string) SetupResult {
	return setupTrustForOS(runtime.GOOS, execRunner, certPath)
}

// setupTrustForOS dispatches trust installation for an explicit platform.
func setupTrustForOS(goos string, run runner, certPath string) SetupResult {
	if _, err := os.Stat(certPath); err != nil {
		return SetupResult{
			Success: false,
			Message: fmt.Sprintf("CA certificate not found at %s", certPath),
		}
	}

	switch goos {
	case "darwin":
		return setupTrustDarwinWith(run, certPath)
	case "linux":
		return setupTrustLinuxWith(run, certPath)
	case "windows":
		return setupTrustWindowsWith(run, certPath)
	default:
		return SetupResult{
			Success: false,
			Message: fmt.Sprintf("Unsupported platform: %s", goos),
		}
	}
}

// GetInstructions returns human-readable instructions for manual trust setup.
func GetInstructions(certPath string) string {
	return GetInstructionsForOS(runtime.GOOS, certPath)
}

// GetInstructionsForOS renders instructions for an explicit platform so all
// platform branches are unit-testable on any host.
func GetInstructionsForOS(goos, certPath string) string {
	var sb strings.Builder
	sb.WriteString("=== AegisGate Rampart — CA Certificate Trust Setup ===\n\n")
	sb.WriteString(fmt.Sprintf("CA certificate: %s\n\n", certPath))

	switch goos {
	case "darwin":
		sb.WriteString("macOS — Automatic setup (requires sudo):\n")
		sb.WriteString(fmt.Sprintf("  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain %s\n\n", certPath))
		sb.WriteString("macOS — Manual setup:\n")
		sb.WriteString("  1. Double-click the certificate file\n")
		sb.WriteString("  2. Open Keychain Access\n")
		sb.WriteString("  3. Find 'AegisGate CA' in the System keychain\n")
		sb.WriteString("  4. Double-click it, expand 'Trust', set to 'Always Trust'\n")

	case "linux":
		dest := linuxTrustStorePath
		sb.WriteString("Linux — Automatic setup (requires sudo):\n")
		sb.WriteString(fmt.Sprintf("  sudo cp %s %s\n", certPath, dest))
		sb.WriteString("  sudo update-ca-certificates\n\n")
		sb.WriteString("Firefox — Manual setup:\n")
		sb.WriteString("  1. Open Settings → Privacy & Security → Certificates\n")
		sb.WriteString("  2. Click 'View Certificates' → Authorities → Import\n")
		sb.WriteString(fmt.Sprintf("  3. Select %s\n", certPath))
		sb.WriteString("  4. Check 'Trust this CA to identify websites'\n")

	case "windows":
		sb.WriteString("Windows — Automatic setup (requires admin):\n")
		sb.WriteString(fmt.Sprintf("  certutil -addstore -user Root %s\n\n", certPath))
		sb.WriteString("Windows — Manual setup:\n")
		sb.WriteString("  1. Double-click the certificate file\n")
		sb.WriteString("  2. Click 'Install Certificate' → 'Local Machine'\n")
		sb.WriteString("  3. Select 'Trusted Root Certification Authorities'\n")
		sb.WriteString("  4. Complete the wizard\n")
	}

	sb.WriteString("\n⚠️  After trusting the CA certificate, restart your browser for changes to take effect.\n")
	return sb.String()
}

// --- macOS ---

func checkTrustDarwinWith(run runner, certPath string) Status {
	status := Status{Trusted: false, Platform: "darwin", CertPath: certPath}
	// If the cert file doesn't exist, it can't be trusted
	if _, err := os.Stat(certPath); err != nil {
		status.Message = fmt.Sprintf("CA certificate not found: %s", certPath)
		return status
	}
	// Check if cert is in the System keychain
	if _, err := run("security", "find-certificate", "-c", "AegisGate CA", "/Library/Keychains/System.keychain"); err == nil {
		status.Trusted = true
		status.Message = "CA certificate is trusted (System keychain)"
	} else {
		status.Message = "CA certificate is NOT trusted. Run 'rampart trust' to install it."
	}
	return status
}

func setupTrustDarwinWith(run runner, certPath string) SetupResult {
	args := []string{"security", "add-trusted-cert", "-d", "-r", "trustRoot",
		"-k", "/Library/Keychains/System.keychain", certPath}
	output, err := run("sudo", args...)
	if err != nil {
		return SetupResult{
			Success: false,
			Message: fmt.Sprintf("Failed to install CA certificate: %s\n%s", err, output),
			Command: "sudo " + strings.Join(args, " "),
		}
	}
	return SetupResult{
		Success: true,
		Message: "CA certificate installed and trusted in macOS System keychain",
		Command: "sudo " + strings.Join(args, " "),
	}
}

// --- Linux ---

func checkTrustLinuxWith(certPath string) Status {
	status := Status{Trusted: false, Platform: "linux", CertPath: certPath}
	// Check if cert exists in the system trust store
	if _, err := os.Stat(linuxTrustDestFor(certPath)); err == nil {
		status.Trusted = true
		status.Message = "CA certificate is trusted (system trust store)"
	} else {
		status.Message = "CA certificate is NOT trusted. Run 'rampart trust' to install it."
	}
	return status
}

func setupTrustLinuxWith(run runner, certPath string) SetupResult {
	dest := linuxTrustDestFor(certPath)
	if output, err := run("sudo", "cp", certPath, dest); err != nil {
		return SetupResult{
			Success: false,
			Message: fmt.Sprintf("Failed to copy certificate: %s\n%s", err, output),
			Command: fmt.Sprintf("sudo cp %s %s", certPath, dest),
		}
	}
	if output, err := run("sudo", "update-ca-certificates"); err != nil {
		return SetupResult{
			Success: false,
			Message: fmt.Sprintf("Failed to update CA certificates: %s\n%s", err, output),
			Command: "sudo update-ca-certificates",
		}
	}
	return SetupResult{
		Success: true,
		Message: "CA certificate installed and trusted in Linux system trust store",
		Command: fmt.Sprintf("sudo cp %s %s && sudo update-ca-certificates", certPath, dest),
	}
}

// --- Windows ---

func checkTrustWindowsWith(run runner, certPath string) Status {
	status := Status{Trusted: false, Platform: "windows", CertPath: certPath}
	// If the cert file doesn't exist, it can't be trusted
	if _, err := os.Stat(certPath); err != nil {
		status.Message = fmt.Sprintf("CA certificate not found: %s", certPath)
		return status
	}
	if _, err := run("certutil", "-store", "-user", "Root", "AegisGate CA"); err == nil {
		status.Trusted = true
		status.Message = "CA certificate is trusted (Windows certificate store)"
	} else {
		status.Message = "CA certificate is NOT trusted. Run 'rampart trust' to install it."
	}
	return status
}

func setupTrustWindowsWith(run runner, certPath string) SetupResult {
	args := []string{"-addstore", "-user", "Root", certPath}
	output, err := run("certutil", args...)
	if err != nil {
		return SetupResult{
			Success: false,
			Message: fmt.Sprintf("Failed to install CA certificate: %s\n%s", err, output),
			Command: "certutil " + strings.Join(args, " "),
		}
	}
	return SetupResult{
		Success: true,
		Message: "CA certificate installed and trusted in Windows certificate store",
		Command: "certutil " + strings.Join(args, " "),
	}
}

// DefaultCACertPath returns the default CA certificate path for the current platform.
func DefaultCACertPath() string {
	return filepath.Join(platform.ConfigDir(), "ca.crt")
}

// DefaultPQCACertPath returns the default post-quantum (ML-DSA-65) CA
// certificate path for the current platform (PQC Phase 4). The file is
// generated alongside the classical CA by certinit; it may not exist on
// legacy-only installs (ca_algorithm: "ecdsa") — callers must os.Stat it.
func DefaultPQCACertPath() string {
	return filepath.Join(platform.ConfigDir(), "ca-mldsa.crt")
}

// ExistingCACertPaths returns every Rampart CA certificate that currently
// exists on disk, classical first, post-quantum second. When no CA exists
// yet the slice is empty (a fresh install that has not run the proxy).
func ExistingCACertPaths() []string {
	candidates := []string{DefaultCACertPath(), DefaultPQCACertPath()}
	var paths []string
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, p)
		}
	}
	return paths
}

// CheckTrustAll checks trust status for every path and reports whether ALL
// of them are trusted. An empty path list is not trusted (nothing to trust).
func CheckTrustAll(certPaths []string) ([]Status, bool) {
	statuses := make([]Status, 0, len(certPaths))
	allTrusted := len(certPaths) > 0
	for _, p := range certPaths {
		st := CheckTrust(p)
		statuses = append(statuses, st)
		if !st.Trusted {
			allTrusted = false
		}
	}
	return statuses, allTrusted
}

// SetupTrustAll installs every given CA certificate into the system trust
// store and reports whether ALL of them succeeded.
func SetupTrustAll(certPaths []string) ([]SetupResult, bool) {
	return setupTrustAllWith(SetupTrust, certPaths)
}

// setupTrustAllWith is the testable core of SetupTrustAll (seam for the
// per-file setup function).
func setupTrustAllWith(setup func(string) SetupResult, certPaths []string) ([]SetupResult, bool) {
	results := make([]SetupResult, 0, len(certPaths))
	allOK := len(certPaths) > 0
	for _, p := range certPaths {
		res := setup(p)
		results = append(results, res)
		if !res.Success {
			allOK = false
		}
	}
	return results, allOK
}

// linuxTrustDestFor maps a CA certificate source path to its destination in
// the Linux system trust store. The classical CA keeps its historical
// destination; the post-quantum CA gets its own file so installing one does
// not overwrite the other (PQC Phase 4 dual-CA installs).
func linuxTrustDestFor(certPath string) string {
	if certPath == DefaultCACertPath() {
		return linuxTrustStorePath
	}
	return filepath.Join(filepath.Dir(linuxTrustStorePath), "aegisgate-rampart-ca-pqc.crt")
}
