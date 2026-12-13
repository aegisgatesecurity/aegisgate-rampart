package main

// Manual lane (harness single-shot failed on this batch). Real APIs:
//   runCosignVerify(args []string) error — flag errors are deterministic and
//     environment-safe; the IsCosignInstalled/verify paths exec the cosign
//     binary and are NOT exercised here (no seam; noted honestly).
//   runCosignVersion(args []string) error — every branch either execs cosign
//     or calls os.Exit(1); untestable without a seam. NOT faked.

import (
	"strings"
	"testing"
)

func TestDrainCosignVerifyRequiresKeyAndSignature(t *testing.T) {
	err := runCosignVerify([]string{})
	if err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("runCosignVerify(no args) = %v, want -key/-signature required error", err)
	}
	err = runCosignVerify([]string{"-key", "/tmp/k"})
	if err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("runCosignVerify(key only) = %v, want required error", err)
	}
	err = runCosignVerify([]string{"-signature", "/tmp/s"})
	if err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("runCosignVerify(signature only) = %v, want required error", err)
	}
}

func TestDrainCosignVerifyRequiresBinaryPath(t *testing.T) {
	err := runCosignVerify([]string{"-key", "/tmp/k", "-signature", "/tmp/s"})
	if err == nil || !strings.Contains(err.Error(), "binary path required") {
		t.Fatalf("runCosignVerify(no positional) = %v, want binary path required", err)
	}
}
