package main

// Manual lane: harness single-shot failed 4x on this file (fantasy outputRaw
// signature, then repeated). Written against the real API:
//   outputJSON(result *auditlog.SearchResult) error  — MarshalIndent + stdout
//   outputRaw(result *auditlog.SearchResult) error    — one JSON line per entry
// NOTE: auditlog.Entry is fully JSON-marshalable (time/strings/ints/bools/
// slices only), so the MarshalIndent/Marshal error branches in both functions
// are unreachable with real data — noted here honestly rather than faked with
// a fabricated unmarshalable type.

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/auditlog"
)

// captureStdout swaps os.Stdout for a pipe, runs fn, returns captured output.
func captureDrainStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	if err := w.Close(); err != nil {
		t.Fatalf("close pipe: %v", err)
	}
	var sb strings.Builder
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		sb.WriteString(sc.Text())
		sb.WriteByte('\n')
	}
	return sb.String()
}

func TestDrainAuditOutputJSONValid(t *testing.T) {
	res := &auditlog.SearchResult{
		Entries: []auditlog.Entry{
			{Direction: "inbound", Host: "example.com", Blocked: true},
			{Direction: "outbound", Host: "other.test"},
		},
		Total: 2, Offset: 0, Limit: 10, HasMore: false,
	}
	out := captureDrainStdout(t, func() {
		if err := outputJSON(res); err != nil {
			t.Fatalf("outputJSON unexpected error: %v", err)
		}
	})
	var roundTrip auditlog.SearchResult
	if err := json.Unmarshal([]byte(out), &roundTrip); err != nil {
		t.Fatalf("outputJSON did not emit valid JSON (%q): %v", out, err)
	}
	if roundTrip.Total != 2 || len(roundTrip.Entries) != 2 {
		t.Fatalf("round-trip lost data: Total=%d Entries=%d", roundTrip.Total, len(roundTrip.Entries))
	}
	if roundTrip.Entries[0].Host != "example.com" || !roundTrip.Entries[0].Blocked {
		t.Fatalf("entry 0 corrupted: %+v", roundTrip.Entries[0])
	}
	// Indented output is part of the format contract.
	if !strings.Contains(out, "\t\"Total\": 2") && !strings.Contains(out, `"Total": 2`) {
		t.Fatalf("outputJSON not indented: %q", out)
	}
}

func TestDrainAuditOutputJSONEmpty(t *testing.T) {
	out := captureDrainStdout(t, func() {
		if err := outputJSON(&auditlog.SearchResult{}); err != nil {
			t.Fatalf("outputJSON(empty) unexpected error: %v", err)
		}
	})
	var roundTrip auditlog.SearchResult
	if err := json.Unmarshal([]byte(out), &roundTrip); err != nil {
		t.Fatalf("empty output not valid JSON: %q", out)
	}
	if roundTrip.Total != 0 {
		t.Fatalf("empty result Total = %d, want 0", roundTrip.Total)
	}
}

func TestDrainAuditOutputRaw(t *testing.T) {
	res := &auditlog.SearchResult{
		Entries: []auditlog.Entry{
			{Direction: "inbound", Host: "a.test"},
			{Direction: "inbound", Host: "b.test"},
			{Direction: "outbound", Host: "c.test"},
		},
		Total: 3,
	}
	out := captureDrainStdout(t, func() {
		if err := outputRaw(res); err != nil {
			t.Fatalf("outputRaw unexpected error: %v", err)
		}
	})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		t.Fatalf("outputRaw = %d lines, want 3 (one per entry): %q", len(lines), out)
	}
	for i, ln := range lines {
		var e auditlog.Entry
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("line %d not valid JSON: %q: %v", i, ln, err)
		}
		if e.Host == "" {
			t.Fatalf("line %d lost its Host: %q", i, ln)
		}
	}
	if !strings.Contains(lines[0], `"host":"a.test"`) {
		t.Fatalf("line 0 wrong host: %q", lines[0])
	}
}

func TestDrainAuditOutputRawEmpty(t *testing.T) {
	out := captureDrainStdout(t, func() {
		if err := outputRaw(&auditlog.SearchResult{}); err != nil {
			t.Fatalf("outputRaw(empty) unexpected error: %v", err)
		}
	})
	if strings.TrimSpace(out) != "" {
		t.Fatalf("outputRaw(empty) emitted %q, want no output", out)
	}
}
