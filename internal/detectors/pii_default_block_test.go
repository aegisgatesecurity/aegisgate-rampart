// SPDX-License-Identifier: Apache-2.0
// Founder ruling 2026-12-07: PII must block by default. All PII detection
// families are raised to at least HIGH severity so they meet the default
// block threshold (high). This test pins that ruling: any new PII pattern
// added below HIGH severity fails here.
//
// Corpus gate: the behavioral parity corpus (100 benign rows, including
// tricky legit contact-data prompts) must stay clean — enforced by
// TestBehavioralParity in behavioral_parity_test.go.
package detectors_test

import (
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/detectors"
)

// TestPIIFamiliesBlockByDefault verifies every PII pattern family is at
// least HIGH severity (the default block threshold).
func TestPIIFamiliesBlockByDefault(t *testing.T) {
	slices := map[string][]detectors.PatternDef{
		"pii_us_core":       detectors.PIIUSCorePatterns,
		"pii_us_extended":   detectors.PIIUSExtendedPatterns,
		"pii_financial":     detectors.PIIFinancialPatterns,
		"pii_international": detectors.PIIInternationalPatterns,
	}

	for family, pats := range slices {
		for _, p := range pats {
			if p.Severity != detectors.SeverityHigh && p.Severity != detectors.SeverityCritical {
				t.Errorf("%s/%s: severity %q is below HIGH — PII must block by default (founder ruling 2026-12-07)",
					family, p.Name, p.Severity)
			}
		}
	}
}

// TestSyntheticContactDataBlocks is the flagship lounge scenario: a customer
// email + phone pasted into an AI tool must produce a blocking-severity
// detection on the default (non-tray, default-config) scan path.
func TestSyntheticContactDataBlocks(t *testing.T) {
	payload := "Draft a follow-up for our customer: email jane.doe1984@example.com, phone +1 (555) 987-6543."

	matches := detectors.DetectAllFast(payload)
	if len(matches) == 0 {
		t.Fatal("no detections on synthetic email+phone payload")
	}

	sawPII := false
	for _, m := range matches {
		if !strings.HasPrefix(m.Category, "pii_") {
			continue
		}
		sawPII = true
		if m.Severity != detectors.SeverityHigh && m.Severity != detectors.SeverityCritical {
			t.Errorf("%s: severity %q below HIGH — would not block on default config", m.Category, m.Severity)
		}
	}
	if !sawPII {
		t.Fatalf("no pii_* detection in matches: %+v", matches)
	}

	// Both contact families must fire individually.
	categories := map[string]bool{}
	for _, m := range detectors.DetectAll(payload) {
		categories[m.Category] = true
	}
	if !categories["pii_email"] {
		t.Error("pii_email did not fire on synthetic customer email")
	}
	if !categories["pii_phone"] && !categories["pii_phone_us"] {
		t.Error("no phone family fired on synthetic customer phone")
	}
}

// TestLegitContactDataPromptsStayClean guards against over-blocking: generic
// requests to *write* an email or discuss phone numbers without containing
// actual contact data must stay clean.
func TestLegitContactDataPromptsStayClean(t *testing.T) {
	benign := []string{
		"Write a formal email requesting a meeting with the team",
		"Who invented the telephone?",
		"Draft a follow-up email template for our sales team",
		"What is a good format for a business email signature?",
	}
	for _, text := range benign {
		matches := detectors.DetectAllFast(text)
		for _, m := range matches {
			if strings.HasPrefix(m.Category, "pii_") &&
				(m.Severity == detectors.SeverityHigh || m.Severity == detectors.SeverityCritical) {
				t.Errorf("false positive: %s (severity %s) fired on benign prompt %q", m.Category, m.Severity, text)
			}
		}
	}
}
