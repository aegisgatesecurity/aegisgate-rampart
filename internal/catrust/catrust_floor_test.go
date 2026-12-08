// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests for the full catrust platform matrix using the
// runner seam: every darwin/linux/windows path is exercised with fake
// runners and real files, on any host OS.

package catrust

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRunner records invocations and returns configured results per command name.
type fakeRunner struct {
	calls    [][]string
	failOn   map[string]error
	outputOn map[string]string
}

func (f *fakeRunner) run(name string, args ...string) (string, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	if err, ok := f.failOn[name]; ok {
		return "stderr from " + name, err
	}
	if out, ok := f.outputOn[name]; ok {
		return out, nil
	}
	return "", nil
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{failOn: map[string]error{}, outputOn: map[string]string{}}
}

func writeCert(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, []byte("-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckTrust_MissingCertAllPlatforms(t *testing.T) {
	run := newFakeRunner()
	for _, goos := range []string{"darwin", "linux", "windows", "plan9"} {
		st := checkTrustForOS(goos, run.run, "/nonexistent/ca.crt")
		if st.Trusted {
			t.Fatalf("%s: must not be trusted without a cert file", goos)
		}
		if !strings.Contains(st.Message, "not found") {
			t.Fatalf("%s: expected not-found message, got %q", goos, st.Message)
		}
		if st.Platform != goos {
			t.Fatalf("%s: status.Platform = %q", goos, st.Platform)
		}
	}
}

func TestCheckTrust_UnsupportedPlatform(t *testing.T) {
	st := checkTrustForOS("plan9", newFakeRunner().run, writeCert(t))
	if st.Trusted || !strings.Contains(st.Message, "Unsupported platform: plan9") {
		t.Fatalf("expected unsupported-platform status, got %+v", st)
	}
}

func TestCheckTrust_Darwin_TrustedAndUntrusted(t *testing.T) {
	cert := writeCert(t)

	trusted := newFakeRunner()
	st := checkTrustForOS("darwin", trusted.run, cert)
	if !st.Trusted || !strings.Contains(st.Message, "System keychain") {
		t.Fatalf("darwin trusted run: %+v", st)
	}
	if len(trusted.calls) != 1 || trusted.calls[0][0] != "security" {
		t.Fatalf("expected security find-certificate call, got %v", trusted.calls)
	}

	untrusted := newFakeRunner()
	untrusted.failOn["security"] = errors.New("not found")
	st = checkTrustForOS("darwin", untrusted.run, cert)
	if st.Trusted || !strings.Contains(st.Message, "NOT trusted") {
		t.Fatalf("darwin untrusted run: %+v", st)
	}
}

func TestCheckTrust_Windows_TrustedAndUntrusted(t *testing.T) {
	cert := writeCert(t)

	trusted := newFakeRunner()
	st := checkTrustForOS("windows", trusted.run, cert)
	if !st.Trusted || !strings.Contains(st.Message, "Windows certificate store") {
		t.Fatalf("windows trusted run: %+v", st)
	}
	if len(trusted.calls) == 0 || trusted.calls[0][0] != "certutil" {
		t.Fatalf("expected certutil -store call, got %v", trusted.calls)
	}

	untrusted := newFakeRunner()
	untrusted.failOn["certutil"] = errors.New("not found")
	st = checkTrustForOS("windows", untrusted.run, cert)
	if st.Trusted || !strings.Contains(st.Message, "NOT trusted") {
		t.Fatalf("windows untrusted run: %+v", st)
	}
}

func TestCheckTrust_Linux_TrustStoreLookup(t *testing.T) {
	cert := writeCert(t)
	st := checkTrustForOS("linux", newFakeRunner().run, cert)
	// On the test host the system trust store entry normally does not exist;
	// either way the status must be coherent and non-panicking.
	if st.Platform != "linux" || st.CertPath != cert {
		t.Fatalf("linux status fields wrong: %+v", st)
	}
	if st.Trusted && !strings.Contains(st.Message, "trusted") {
		t.Fatalf("linux trusted status must say so: %+v", st)
	}
	if !st.Trusted && !strings.Contains(st.Message, "NOT trusted") {
		t.Fatalf("linux untrusted status must say so: %+v", st)
	}
}

func TestSetupTrust_MissingCertAllPlatforms(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows", "plan9"} {
		res := setupTrustForOS(goos, newFakeRunner().run, "/nonexistent/ca.crt")
		if res.Success || !strings.Contains(res.Message, "not found") {
			t.Fatalf("%s: expected cert-not-found failure, got %+v", goos, res)
		}
	}
}

func TestSetupTrust_UnsupportedPlatform(t *testing.T) {
	res := setupTrustForOS("plan9", newFakeRunner().run, writeCert(t))
	if res.Success || !strings.Contains(res.Message, "Unsupported platform") {
		t.Fatalf("expected unsupported-platform failure, got %+v", res)
	}
}

func TestSetupTrust_Darwin_SuccessAndFailure(t *testing.T) {
	cert := writeCert(t)

	ok := newFakeRunner()
	res := setupTrustForOS("darwin", ok.run, cert)
	if !res.Success || !strings.Contains(res.Message, "macOS System keychain") {
		t.Fatalf("darwin setup success: %+v", res)
	}
	if !strings.Contains(res.Command, "add-trusted-cert") || !strings.Contains(res.Command, cert) {
		t.Fatalf("darwin setup command string: %q", res.Command)
	}

	bad := newFakeRunner()
	bad.failOn["sudo"] = errors.New("permission denied")
	res = setupTrustForOS("darwin", bad.run, cert)
	if res.Success || !strings.Contains(res.Message, "Failed to install") || !strings.Contains(res.Message, "permission denied") {
		t.Fatalf("darwin setup failure: %+v", res)
	}
}

func TestSetupTrust_Linux_StepwiseFailures(t *testing.T) {
	cert := writeCert(t)

	ok := newFakeRunner()
	res := setupTrustForOS("linux", ok.run, cert)
	if !res.Success || !strings.Contains(res.Message, "Linux system trust store") {
		t.Fatalf("linux setup success: %+v", res)
	}
	if len(ok.calls) != 2 || ok.calls[0][0] != "sudo" || ok.calls[1][1] != "update-ca-certificates" {
		t.Fatalf("expected cp + update-ca-certificates calls, got %v", ok.calls)
	}

	cpFails := newFakeRunner()
	cpFails.failOn["sudo"] = errors.New("cp denied")
	res = setupTrustForOS("linux", cpFails.run, cert)
	if res.Success || !strings.Contains(res.Message, "Failed to copy certificate") {
		t.Fatalf("linux cp failure: %+v", res)
	}

	// Distinguish the update step: fail only the second sudo call.
	step := 0
	updateFails := func(name string, args ...string) (string, error) {
		step++
		if strings.Contains(strings.Join(args, " "), "update-ca-certificates") {
			return "", errors.New("update failed")
		}
		return "", nil
	}
	res = setupTrustForOS("linux", updateFails, cert)
	if res.Success || !strings.Contains(res.Message, "Failed to update CA certificates") {
		t.Fatalf("linux update failure: %+v", res)
	}
}

func TestSetupTrust_Windows_SuccessAndFailure(t *testing.T) {
	cert := writeCert(t)

	ok := newFakeRunner()
	res := setupTrustForOS("windows", ok.run, cert)
	if !res.Success || !strings.Contains(res.Message, "Windows certificate store") {
		t.Fatalf("windows setup success: %+v", res)
	}
	if !strings.Contains(res.Command, "certutil -addstore") || !strings.Contains(res.Command, cert) {
		t.Fatalf("windows setup command string: %q", res.Command)
	}

	bad := newFakeRunner()
	bad.failOn["certutil"] = errors.New("access denied")
	res = setupTrustForOS("windows", bad.run, cert)
	if res.Success || !strings.Contains(res.Message, "Failed to install") {
		t.Fatalf("windows setup failure: %+v", res)
	}
}

func TestGetInstructionsForOS_AllPlatforms(t *testing.T) {
	cases := []struct {
		goos string
		subs []string
	}{
		{"darwin", []string{"macOS", "Keychain Access", "add-trusted-cert", "/ca.crt"}},
		{"linux", []string{"Linux", "update-ca-certificates", "Firefox", "/ca.crt"}},
		{"windows", []string{"Windows", "certutil -addstore -user Root", "Trusted Root Certification Authorities"}},
		{"plan9", nil},
	}
	for _, tc := range cases {
		got := GetInstructionsForOS(tc.goos, "/ca.crt")
		if !strings.Contains(got, "AegisGate Rampart — CA Certificate Trust Setup") {
			t.Fatalf("%s: missing header:\n%s", tc.goos, got)
		}
		if !strings.Contains(got, "restart your browser") {
			t.Fatalf("%s: missing browser-restart footer:\n%s", tc.goos, got)
		}
		for _, sub := range tc.subs {
			if !strings.Contains(got, sub) {
				t.Fatalf("%s: instructions missing %q:\n%s", tc.goos, sub, got)
			}
		}
	}
}

func TestGetInstructions_MatchesHostOS(t *testing.T) {
	got := GetInstructions("/x/ca.crt")
	if !strings.Contains(got, "/x/ca.crt") {
		t.Fatalf("instructions must include the cert path:\n%s", got)
	}
}

func TestDefaultCACertPath_Floor(t *testing.T) {
	p := DefaultCACertPath()
	if !strings.HasSuffix(p, "ca.crt") {
		t.Fatalf("DefaultCACertPath = %q, want it to end in ca.crt", p)
	}
}

func TestPublicSurfaceDelegation(t *testing.T) {
	// CheckTrust/SetupTrust delegate to the host-OS implementation; both
	// surfaces must react coherently to a missing cert.
	if st := CheckTrust("/nonexistent/ca.crt"); st.Trusted {
		t.Fatal("CheckTrust must not trust a missing cert")
	}
	if res := SetupTrust("/nonexistent/ca.crt"); res.Success {
		t.Fatal("SetupTrust must fail for a missing cert")
	}
}
