package main

// Manual lane. Real APIs — both handlers have extracted testable cores:
//   runDecryptAuditCommand(args []string) error
//   parseAndGeneratePassphrase(args []string) error
// The handle* wrappers only add fmt/os.Exit and are deliberately not
// exercised (os.Exit traps, no seam). The decrypt SUCCESS path needs a real
// encrypted-audit fixture (full crypto setup, beyond this drain's scope) —
// covered here: usage error, passphrase-parsing forms via the delegation
// error, and passphrase flag parsing errors.

import (
	"strings"
	"testing"
)

func TestDrainDecryptAuditUsageError(t *testing.T) {
	err := runDecryptAuditCommand([]string{})
	if err == nil || !strings.Contains(err.Error(), "input and output file required") {
		t.Fatalf("runDecryptAuditCommand(empty) = %v, want usage error", err)
	}
	err = runDecryptAuditCommand([]string{"only-one"})
	if err == nil || !strings.Contains(err.Error(), "input and output file required") {
		t.Fatalf("runDecryptAuditCommand(1 arg) = %v, want usage error", err)
	}
}

func TestDrainDecryptAuditMissingInputFile(t *testing.T) {
	// Both passphrase forms parse and delegate to runDecryptAudit, which
	// fails on the nonexistent input file — no os.Exit involved.
	err := runDecryptAuditCommand([]string{
		"--audit-key-passphrase", "secret",
		"/nonexistent/does-not-exist.log.enc", "/tmp/out-drain.log",
	})
	if err == nil {
		t.Fatal("runDecryptAuditCommand(missing input) = nil, want open error")
	}
	if strings.Contains(err.Error(), "input and output file required") {
		t.Fatalf("usage error fired after valid args — passphrase form 1 not parsed: %v", err)
	}

	err = runDecryptAuditCommand([]string{
		"--audit-key-passphrase=secret",
		"/nonexistent/does-not-exist.log.enc", "/tmp/out-drain.log",
	})
	if err == nil {
		t.Fatal("runDecryptAuditCommand(=form, missing input) = nil, want open error")
	}
}

func TestDrainGeneratePassphraseDefaultAndCustom(t *testing.T) {
	// Default length 32 — delegation must succeed.
	if err := parseAndGeneratePassphrase([]string{}); err != nil {
		t.Fatalf("parseAndGeneratePassphrase(default) = %v, want nil", err)
	}
	// Custom valid length.
	if err := parseAndGeneratePassphrase([]string{"-length", "64"}); err != nil {
		t.Fatalf("parseAndGeneratePassphrase(-length 64) = %v, want nil", err)
	}
}

func TestDrainGeneratePassphraseFlagParseError(t *testing.T) {
	// Invalid flag value — ContinueOnError flag set, so this returns an
	// error instead of exiting.
	err := parseAndGeneratePassphrase([]string{"-length", "not-a-number"})
	if err == nil || !strings.Contains(err.Error(), "parsing flags") {
		t.Fatalf("parseAndGeneratePassphrase(bad length) = %v, want parsing flags error", err)
	}
}
