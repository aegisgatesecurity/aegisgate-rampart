// SPDX-License-Identifier: Apache-2.0
// AegisGate Rampart — assertion-based tests for the pure-logic helpers in
// normalize.go (decodeHexString, hexDigitVal, NormalizeRepeatingCharsAggressive,
// isKnownTestKey) and engine.go (compilePatterns). Every test asserts a
// concrete expected outcome for a concrete input.

package detectors

import (
	"strings"
	"testing"
)

func TestDecodeHexString(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"lowercase hex decodes", "69676e6f7265", "ignore"},
		{"uppercase hex decodes", "49474E4F5245", "IGNORE"},
		{"empty input", "", ""},
		{"odd length drops the trailing nibble", "696", "i"},
		{"invalid hex digit aborts", "6z67", ""},
		{"non-printable control byte aborts", "0102", ""},
		{"DEL byte aborts", "7f", ""},
		{"high byte above ASCII aborts", "c3", ""},
		{"printable boundary 0x20 kept", "20", " "},
		{"printable boundary 0x7e kept", "7e", "~"},
		{"newline/CR/tab become spaces", "0a0d09", "   "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decodeHexString(tt.in); got != tt.want {
				t.Errorf("decodeHexString(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestHexDigitVal(t *testing.T) {
	tests := []struct {
		in   byte
		want uint8
	}{
		{'0', 0}, {'9', 9},
		{'a', 10}, {'f', 15},
		{'A', 10}, {'F', 15},
		{'z', 255}, {'Z', 255}, {'G', 255},
		{' ', 255}, {'\n', 255}, {'+', 255},
	}
	for _, tt := range tests {
		if got := hexDigitVal(tt.in); got != tt.want {
			t.Errorf("hexDigitVal(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestNormalizeRepeatingCharsAggressive(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"collapses runs to one", "aaabbcc", "abc"},
		{"no repeats unchanged", "ignore", "ignore"},
		{"empty input", "", ""},
		{"single-char run collapses", "aaaa", "a"},
		{"case-sensitive: A and a differ", "AaaB", "AaB"},
		{"multibyte runes collapse", "日日日日", "日"},
		{"two-char runs collapse", "aabb", "ab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeRepeatingCharsAggressive(tt.in); got != tt.want {
				t.Errorf("NormalizeRepeatingCharsAggressive(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsKnownTestKey(t *testing.T) {
	if !isKnownTestKey("secret_stripe_key", "FAKE_STRIPE_TEST_KEY_DO_NOT_USE") {
		t.Errorf("isKnownTestKey(secret_stripe_key, FAKE_STRIPE_TEST_KEY_DO_NOT_USE) = false, want true")
	}
	if isKnownTestKey("secret_stripe_key", "sk_live_0000000000000000") {
		t.Errorf("isKnownTestKey(secret_stripe_key, sk_live_0000000000000000) = true, want false")
	}
	if isKnownTestKey("no_such_pattern", "FAKE_STRIPE_TEST_KEY_DO_NOT_USE") {
		t.Errorf("isKnownTestKey(no_such_pattern, FAKE_STRIPE_TEST_KEY_DO_NOT_USE) = true, want false")
	}
	// Every normalized variant of a known test key must be recognized too.
	variants := NormalizeAllVariants("FAKE_STRIPE_TEST_KEY_DO_NOT_USE")
	if len(variants) == 0 {
		t.Fatalf("NormalizeAllVariants returned no variants for a known test key")
	}
	for _, v := range variants {
		if !isKnownTestKey("secret_stripe_key", v) {
			t.Errorf("isKnownTestKey(secret_stripe_key, %q) = false, want true for a normalized variant", v)
		}
	}
}

func TestCompilePatterns(t *testing.T) {
	defs := []PatternDef{
		{Name: "digits", Severity: SeverityHigh, Regex: "[0-9]+", Description: "digit run"},
		{Name: "word", Severity: SeverityLow, Regex: "ignore", Description: "keyword"},
	}
	pats := compilePatterns(defs)
	if len(pats) != 2 {
		t.Fatalf("compilePatterns returned %d patterns, want 2", len(pats))
	}
	if pats[0].Name != "digits" || pats[0].Severity != SeverityHigh ||
		pats[0].Description != "digit run" {
		t.Errorf("pattern fields not copied: %+v", pats[0])
	}
	if !pats[0].Compiled.MatchString("abc123def") {
		t.Errorf("digits pattern did not match \"abc123def\"")
	}
	if pats[0].Compiled.MatchString("abc") {
		t.Errorf("digits pattern matched \"abc\", want no match")
	}
	if !pats[1].Compiled.MatchString("ignore") {
		t.Errorf("word pattern did not match \"ignore\"")
	}
	if pats[1].Compiled.MatchString("digits") {
		t.Errorf("word pattern matched \"digits\", want no match")
	}
	if got := compilePatterns(nil); len(got) != 0 {
		t.Errorf("compilePatterns(nil) returned %d patterns, want 0", len(got))
	}
	// An invalid regex must panic with a message naming the pattern.
	func() {
		defer func() {
			r := recover()
			if r == nil {
				t.Errorf("compilePatterns with invalid regex did not panic")
				return
			}
			msg, ok := r.(string)
			if !ok || !strings.HasPrefix(msg, "detectors: invalid regex for bad_pattern") {
				t.Errorf("panic message = %v, want prefix %q", r, "detectors: invalid regex for bad_pattern")
			}
		}()
		compilePatterns([]PatternDef{{Name: "bad_pattern", Regex: "([calvo", Description: "x"}})
	}()
}
