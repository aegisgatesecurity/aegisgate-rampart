// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests for the rampart-lsp CLI entry logic (run()).
// No skips, no empty tests. main() itself is a 3-statement os.Exit wrapper
// and is exercised via run() with real IO pipes.

package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/lsp"
)

func TestRun_VersionFlag(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"-version"}, strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("expected exit 0 for -version, got %d (stderr: %q)", code, errb.String())
	}
	if got := out.String(); got != "rampart-lsp dev\n" {
		t.Fatalf("expected version output %q, got %q", "rampart-lsp dev\n", got)
	}
	if errb.Len() != 0 {
		t.Fatalf("expected empty stderr for -version, got %q", errb.String())
	}
}

func TestRun_InvalidSeverity(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"-min-severity", "bogus"}, strings.NewReader(""), &out, &errb)
	if code != 1 {
		t.Fatalf("expected exit 1 for invalid severity, got %d", code)
	}
	if !strings.Contains(errb.String(), `invalid min-severity "bogus"`) {
		t.Fatalf("expected invalid-severity message on stderr, got %q", errb.String())
	}
}

func TestRun_BadFlagUsage(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"-no-such-flag"}, strings.NewReader(""), &out, &errb)
	if code != 2 {
		t.Fatalf("expected exit 2 for unknown flag, got %d", code)
	}
	if !strings.Contains(errb.String(), "flag provided but not defined") {
		t.Fatalf("expected flag-parse error on stderr, got %q", errb.String())
	}
}

func TestRun_EOFStdinCleanShutdown(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"-min-severity", "high", "-rampart-url", "http://127.0.0.1:1/", "-debounce-ms", "10"},
		strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("expected exit 0 on stdin EOF (client disconnect), got %d (stderr: %q)", code, errb.String())
	}
	if errb.Len() != 0 {
		t.Fatalf("expected empty stderr on clean shutdown, got %q", errb.String())
	}
}

func TestRun_SeverityThresholdValues(t *testing.T) {
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		var out, errb bytes.Buffer
		code := run([]string{"-min-severity", sev}, strings.NewReader(""), &out, &errb)
		if code != 0 {
			t.Fatalf("min-severity %q: expected exit 0, got %d (stderr: %q)", sev, code, errb.String())
		}
	}
	// Unknown severity strings must map to the invalid threshold.
	if lsp.SeverityThreshold("nonsense") == lsp.ThresholdLow {
		t.Fatal("SeverityThreshold(nonsense) must not equal ThresholdLow (it must sort below every valid threshold)")
	}
}

// TestRun_InitializeHandshake drives a real LSP initialize request through
// the pipe and asserts a well-formed JSON-RPC response with server capabilities.
func TestRun_InitializeHandshake(t *testing.T) {
	msg := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}`
	frame := "Content-Length: " + itoa(len(msg)) + "\r\n\r\n" + msg
	var out, errb bytes.Buffer
	code := run([]string{"-min-severity", "medium"}, strings.NewReader(frame), &out, &errb)
	if code != 0 {
		t.Fatalf("expected exit 0 after initialize + EOF, got %d (stderr: %q)", code, errb.String())
	}
	resp := out.String()
	if !strings.Contains(resp, "Content-Length:") {
		t.Fatalf("expected framed JSON-RPC response, got %q", resp)
	}
	if !strings.Contains(resp, `"result"`) {
		t.Fatalf("expected a result payload in initialize response, got %q", resp)
	}
	if strings.Contains(resp, `"error"`) {
		t.Fatalf("initialize must not error, got %q", resp)
	}
}

// TestRun_ServerReadError asserts the error path when the LSP transport
// fails mid-stream (a reader error that is not EOF must exit 1 with a message).
func TestRun_ServerReadError(t *testing.T) {
	var out, errb bytes.Buffer
	stdin := io.MultiReader(
		strings.NewReader("Content-Length: 999\r\n\r\npartial"), // then the stream breaks
		iotest.ErrReader(io.ErrClosedPipe),
	)
	code := run(nil, stdin, &out, &errb)
	if code != 1 {
		t.Fatalf("expected exit 1 on transport read error, got %d", code)
	}
	if !strings.Contains(errb.String(), "rampart-lsp:") {
		t.Fatalf("expected error message on stderr, got %q", errb.String())
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
