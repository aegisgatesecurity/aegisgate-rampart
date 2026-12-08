// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart — LSP Server Entry Point
// =========================================================================
// CLI entry point for the Rampart LSP server.
// Communicates over stdio using JSON-RPC 2.0.
//
// The real entry logic lives in run(), which takes explicit args and IO
// streams so it is unit-testable in-process. main() is a thin wrapper.
// =========================================================================

package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/lsp"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run executes the rampart-lsp CLI against explicit args and IO streams
// and returns the process exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rampart-lsp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rampartURL := fs.String("rampart-url", "http://localhost:9090", "URL of the Rampart /detect endpoint")
	debounceMs := fs.Int("debounce-ms", 300, "Milliseconds to debounce before calling /detect after text changes")
	minSeverity := fs.String("min-severity", "medium", "Minimum severity to report (critical, high, medium, low)")
	showVersion := fs.Bool("version", false, "Print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		_, _ = fmt.Fprintln(stdout, "rampart-lsp dev")
		return 0
	}

	// Validate min-severity
	threshold := lsp.SeverityThreshold(*minSeverity)
	switch threshold {
	case lsp.ThresholdCritical, lsp.ThresholdHigh, lsp.ThresholdMedium, lsp.ThresholdLow:
		// Valid
	default:
		_, _ = fmt.Fprintf(stderr, "rampart-lsp: invalid min-severity %q (must be critical, high, medium, or low)\n", *minSeverity)
		return 1
	}

	client := lsp.NewRampartClient(*rampartURL)
	handler := lsp.NewHandler(client, *debounceMs, threshold)
	server := lsp.NewServerWithIO(handler, stdin, stdout)

	if err := server.Run(); err != nil {
		_, _ = fmt.Fprintf(stderr, "rampart-lsp: %v\n", err)
		return 1
	}
	return 0
}
