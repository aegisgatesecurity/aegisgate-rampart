// SPDX-License-Identifier: Apache-2.0
package response

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestScanWithTimeout_CancelledContextReturnsContextError pins the contract of
// ScanWithTimeout after the dead errChan select branch was removed (hygiene
// sweep finding #12): with an already-cancelled context the only error path is
// context cancellation, and it must surface as context.Canceled with no
// matches — the call must never hang on a channel that nothing writes to.
func TestScanWithTimeout_CancelledContextReturnsContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel before the call so ctx.Done() is already closed.

	// Large input keeps the scanner goroutine busy (it compiles 11 regex
	// patterns and scans the text) while the cancelled context is ready, so
	// the ctx.Done() branch is the one that can fire.
	text := "SSN: 123-45-6789 " + strings.Repeat("benign payload ", 20000)

	matches, err := ScanWithTimeout(ctx, text, 5*time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanWithTimeout with cancelled context: got err=%v, want context.Canceled", err)
	}
	if matches != nil {
		t.Errorf("ScanWithTimeout with cancelled context: got %d matches, want nil", len(matches))
	}
}

// TestScanWithTimeout_ReturnsSSNMatches asserts the success path of
// ScanWithTimeout returns concrete, expected PII matches (not merely a
// non-empty slice) when the context allows the scan to complete.
func TestScanWithTimeout_ReturnsSSNMatches(t *testing.T) {
	input := "Contact John via email john.doe@example.com or SSN 123-45-6789."

	matches, err := ScanWithTimeout(context.Background(), input, 5*time.Second)
	if err != nil {
		t.Fatalf("ScanWithTimeout failed: %v", err)
	}

	var foundSSN, foundEmail bool
	for _, m := range matches {
		switch m.Category {
		case PII_SSN:
			if m.Value != "123-45-6789" {
				t.Errorf("SSN match value = %q, want %q", m.Value, "123-45-6789")
			}
			foundSSN = true
		case PII_EMAIL:
			if m.Value != "john.doe@example.com" {
				t.Errorf("email match value = %q, want %q", m.Value, "john.doe@example.com")
			}
			foundEmail = true
		}
	}
	if !foundSSN {
		t.Errorf("expected an SSN match for %q among %d matches", "123-45-6789", len(matches))
	}
	if !foundEmail {
		t.Errorf("expected an email match for %q among %d matches", "john.doe@example.com", len(matches))
	}
}
