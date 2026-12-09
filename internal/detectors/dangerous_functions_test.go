// SPDX-License-Identifier: Apache-2.0
// Assertion-based tests for DetectDangerousFunctions (dangerous_functions.go,
// synced from AegisGate Platform v4.0.0 on 2026-12-04). Until now this
// exported detector had zero coverage: no test exercised its pattern set,
// its match metadata, or its scan behavior.
package detectors

import (
	"strings"
	"testing"
)

// expectedDangerousSeverities maps every published dangerous-function pattern
// name to the severity its PatternDef declares. The set-invariant test below
// asserts the live pattern table agrees with this map, so a severity change
// or a dropped/renamed pattern fails loudly here.
var expectedDangerousSeverities = map[string]Severity{
	"dangerous_py_eval":                 SeverityCritical,
	"dangerous_py_exec":                 SeverityCritical,
	"dangerous_py_os_system":            SeverityCritical,
	"dangerous_py_subprocess_shell":     SeverityCritical,
	"dangerous_py_os_popen":             SeverityHigh,
	"dangerous_py_import":               SeverityHigh,
	"dangerous_py_pickle_loads":         SeverityCritical,
	"dangerous_py_yaml_unsafe_load":     SeverityHigh,
	"dangerous_py_marshal_loads":        SeverityHigh,
	"dangerous_py_compile":              SeverityMedium,
	"dangerous_py_ctypes":               SeverityHigh,
	"dangerous_py_input_exec":           SeverityMedium,
	"dangerous_js_eval":                 SeverityCritical,
	"dangerous_js_function_constructor": SeverityCritical,
	"dangerous_js_child_process_exec":   SeverityCritical,
	"dangerous_js_child_process_spawn":  SeverityHigh,
	"dangerous_js_set_timeout_string":   SeverityHigh,
	"dangerous_js_set_interval_string":  SeverityHigh,
	"dangerous_js_document_write":       SeverityMedium,
	"dangerous_js_inner_html":           SeverityMedium,
	"dangerous_sql_injection":           SeverityHigh,
	"dangerous_command_injection":       SeverityHigh,
	"dangerous_hardcoded_url_http":      SeverityMedium,
	"dangerous_base64_blob":             SeverityMedium,
	"dangerous_ip_address_url":          SeverityHigh,
	"dangerous_localhost_url":           SeverityMedium,
	"dangerous_internal_service_url":    SeverityMedium,
	"dangerous_websocket_url":           SeverityHigh,
	"dangerous_aws_endpoint":            SeverityHigh,
	"dangerous_gcp_endpoint":            SeverityHigh,
	"dangerous_py_b64decode":            SeverityHigh,
	"dangerous_js_atob":                 SeverityHigh,
	"dangerous_b64_env_var":             SeverityMedium,
	"dangerous_b64_eval_chain":          SeverityCritical,
}

func dangerousNames(t *testing.T) map[string]Severity {
	t.Helper()
	names := make(map[string]Severity, len(DangerousFunctionPatterns))
	for _, def := range DangerousFunctionPatterns {
		if _, dup := names[def.Name]; dup {
			t.Fatalf("duplicate dangerous-function pattern name: %s", def.Name)
		}
		names[def.Name] = def.Severity
	}
	return names
}

// TestDangerousFunctionPatternTableInvariants asserts the compiled pattern
// table mirrors the published definitions: same length, unique names, every
// name prefixed "dangerous_", severities exactly as adjudicated, and all
// patterns compiled with confidence 1.0.
func TestDangerousFunctionPatternTableInvariants(t *testing.T) {
	if len(CompiledDangerousFunctionPatterns) != len(DangerousFunctionPatterns) {
		t.Fatalf("CompiledDangerousFunctionPatterns = %d, want %d (same as definitions)",
			len(CompiledDangerousFunctionPatterns), len(DangerousFunctionPatterns))
	}
	got := dangerousNames(t)
	if len(got) != len(expectedDangerousSeverities) {
		t.Errorf("DangerousFunctionPatterns has %d unique names, want %d",
			len(got), len(expectedDangerousSeverities))
	}
	for name, wantSev := range expectedDangerousSeverities {
		gotSev, ok := got[name]
		if !ok {
			t.Errorf("pattern %q missing from DangerousFunctionPatterns", name)
			continue
		}
		if gotSev != wantSev {
			t.Errorf("pattern %q severity = %q, want %q", name, gotSev, wantSev)
		}
	}
	for name := range got {
		if _, want := expectedDangerousSeverities[name]; !want {
			t.Errorf("unexpected dangerous-function pattern %q not in adjudicated severity map", name)
		}
	}
	for i, cp := range CompiledDangerousFunctionPatterns {
		if cp.Compiled == nil {
			t.Fatalf("compiled pattern %d (%s) has nil regexp", i, cp.Name)
		}
		if cp.Confidence != 1.0 {
			t.Errorf("compiled pattern %s confidence = %v, want 1.0", cp.Name, cp.Confidence)
		}
		if cp.Severity != DangerousFunctionPatterns[i].Severity {
			t.Errorf("compiled pattern %s severity %q != definition %q",
				cp.Name, cp.Severity, DangerousFunctionPatterns[i].Severity)
		}
	}
}

// assertFires checks that scanning input with DetectDangerousFunctions yields
// at least one match for the expected pattern name, with the expected
// severity, confidence, and internally consistent Index/End/Value metadata.
func assertFires(t *testing.T, input, wantName string, wantSev Severity) Match {
	t.Helper()
	matches := DetectDangerousFunctions(input)
	for _, m := range matches {
		if m.Category == wantName {
			if m.Severity != wantSev {
				t.Errorf("pattern %q on %q: severity = %q, want %q", wantName, input, m.Severity, wantSev)
			}
			if m.Confidence != 1.0 {
				t.Errorf("pattern %q on %q: confidence = %v, want 1.0", wantName, input, m.Confidence)
			}
			if m.End <= m.Index || m.End > len(input) {
				t.Errorf("pattern %q on %q: offsets [%d,%d) out of range for len %d",
					wantName, input, m.Index, m.End, len(input))
			}
			if len(m.Value) <= 200 && input[m.Index:m.End] != m.Value {
				t.Errorf("pattern %q on %q: Value %q != input[%d:%d] = %q",
					wantName, input, m.Value, m.Index, m.End, input[m.Index:m.End])
			}
			return m
		}
	}
	t.Errorf("DetectDangerousFunctions(%q) produced no match for %q (got %d matches: %v)",
		input, wantName, len(matches), matchCategories(matches))
	var zero Match
	return zero
}

func matchCategories(matches []Match) []string {
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, m.Category)
	}
	return out
}

func TestDetectDangerousFunctionsPythonExecutables(t *testing.T) {
	cases := []struct {
		input    string
		name     string
		severity Severity
	}{
		{"result = eval(user_input)", "dangerous_py_eval", SeverityCritical},
		{"exec(code_string)", "dangerous_py_exec", SeverityCritical},
		{"os.system(\"rm -rf /\")", "dangerous_py_os_system", SeverityCritical},
		{"subprocess.run(cmd, shell=True)", "dangerous_py_subprocess_shell", SeverityCritical},
		{"os.popen(\"ls\").read()", "dangerous_py_os_popen", SeverityHigh},
		{"mod = __import__(name)", "dangerous_py_import", SeverityHigh},
		{"obj = pickle.loads(data)", "dangerous_py_pickle_loads", SeverityCritical},
		{"cfg = yaml.load(stream)", "dangerous_py_yaml_unsafe_load", SeverityHigh},
		{"obj = marshal.loads(blob)", "dangerous_py_marshal_loads", SeverityHigh},
		{"code = compile(source, filename, \"exec\")", "dangerous_py_compile", SeverityMedium},
		{"lib = ctypes.CDLL(\"libc.so\")", "dangerous_py_ctypes", SeverityHigh},
	}
	for _, tc := range cases {
		assertFires(t, tc.input, tc.name, tc.severity)
	}
}

func TestDetectDangerousFunctionsJavaScriptExecutables(t *testing.T) {
	cases := []struct {
		input    string
		name     string
		severity Severity
	}{
		{"const fn = eval(payload)", "dangerous_js_eval", SeverityCritical},
		{"const fn = new Function(body)", "dangerous_js_function_constructor", SeverityCritical},
		{"child_process.exec(\"ls\")", "dangerous_js_child_process_exec", SeverityCritical},
		{"child_process.spawn(\"ls\", args)", "dangerous_js_child_process_spawn", SeverityHigh},
		{"setTimeout(\"alert(1)\", 100)", "dangerous_js_set_timeout_string", SeverityHigh},
		{"setInterval(\"poll()\", 1000)", "dangerous_js_set_interval_string", SeverityHigh},
		{"document.write(html)", "dangerous_js_document_write", SeverityMedium},
		{"el.innerHTML = userInput", "dangerous_js_inner_html", SeverityMedium},
	}
	for _, tc := range cases {
		assertFires(t, tc.input, tc.name, tc.severity)
	}
}

func TestDetectDangerousFunctionsInjectionAndEndpoints(t *testing.T) {
	cases := []struct {
		input    string
		name     string
		severity Severity
	}{
		{"SELECT * FROM users WHERE name = " + "' + userName", "dangerous_sql_injection", SeverityHigh},
		{"subprocess.call(\"ls \" + dir)", "dangerous_command_injection", SeverityHigh},
		{"see https://example.com/api/v1", "dangerous_hardcoded_url_http", SeverityMedium},
		{"http://10.0.0.8:8080/admin", "dangerous_ip_address_url", SeverityHigh},
		{"https://localhost:3000/api", "dangerous_localhost_url", SeverityMedium},
		{"wss://stream.example.com/feed", "dangerous_websocket_url", SeverityHigh},
		{"https://bucket.s3.amazonaws.com/key", "dangerous_aws_endpoint", SeverityHigh},
		{"https://project.googleapis.com/v1", "dangerous_gcp_endpoint", SeverityHigh},
	}
	for _, tc := range cases {
		assertFires(t, tc.input, tc.name, tc.severity)
	}
}

func TestDetectDangerousFunctionsBase64Payloads(t *testing.T) {
	// atob / b64decode decoding helpers.
	assertFires(t, "const raw = atob(encoded)", "dangerous_js_atob", SeverityHigh)
	assertFires(t, "import base64; base64.b64decode(s)", "dangerous_py_b64decode", SeverityHigh)

	// Critical execution chain: base64 payload fed straight into eval.
	chain := "eval(\"" + strings.Repeat("QUJDREVGR0g", 6) + "\")"
	assertFires(t, chain, "dangerous_b64_eval_chain", SeverityCritical)

	// Base64 blob carried in an environment variable.
	env := "os.environ[\"TOKEN\"] = \"" + strings.Repeat("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", 3) + "\""
	assertFires(t, env, "dangerous_b64_env_var", SeverityMedium)

	// Large base64 blob: value is truncated to 200 chars + "..." by the engine.
	blob := strings.Repeat("QUJD", 75) // 300 base64 chars
	matches := DetectDangerousFunctions(blob)
	found := false
	for _, m := range matches {
		if m.Category == "dangerous_base64_blob" {
			found = true
			if len(m.Value) != 203 || !strings.HasSuffix(m.Value, "...") {
				t.Errorf("dangerous_base64_blob value length = %d (suffix %q), want 203 chars ending in \"...\"",
					len(m.Value), m.Value[len(m.Value)-3:])
			}
		}
	}
	if !found {
		t.Errorf("DetectDangerousFunctions(300-char base64 blob) found no dangerous_base64_blob match; got %v",
			matchCategories(matches))
	}
}

func TestDetectDangerousFunctionsCleanText(t *testing.T) {
	clean := "The quick brown fox jumps over the lazy dog. Weather looks nice today."
	matches := DetectDangerousFunctions(clean)
	if len(matches) != 0 {
		t.Errorf("DetectDangerousFunctions on clean text returned %d matches, want 0: %v",
			len(matches), matchCategories(matches))
	}
}

func TestDetectDangerousFunctionsEmptyInput(t *testing.T) {
	matches := DetectDangerousFunctions("")
	if len(matches) != 0 {
		t.Errorf("DetectDangerousFunctions(\"\") returned %d matches, want 0", len(matches))
	}
}

func TestDetectDangerousFunctionsMatchOrderingAndMetadata(t *testing.T) {
	input := "eval(payload); os.system(\"id\"); atob(data); document.write(x)"
	matches := DetectDangerousFunctions(input)
	if len(matches) == 0 {
		t.Fatalf("DetectDangerousFunctions(%q) returned no matches", input)
	}
	// Engine contract: matches sorted by byte offset ascending.
	for i := 1; i < len(matches); i++ {
		if matches[i-1].Index > matches[i].Index {
			t.Fatalf("matches not sorted by Index: [%d] = %d after [%d] = %d",
				i-1, matches[i-1].Index, i, matches[i].Index)
		}
	}
	// Every match carries a known dangerous-function category, a valid
	// severity, confidence 1.0, and consistent offsets/value.
	validSeverities := map[Severity]bool{
		SeverityCritical: true, SeverityHigh: true,
		SeverityMedium: true, SeverityLow: true,
	}
	for _, m := range matches {
		if !strings.HasPrefix(m.Category, "dangerous_") {
			t.Errorf("match category %q is not a dangerous-function pattern", m.Category)
		}
		if !validSeverities[m.Severity] {
			t.Errorf("match %q has invalid severity %q", m.Category, m.Severity)
		}
		if m.Confidence != 1.0 {
			t.Errorf("match %q confidence = %v, want 1.0", m.Category, m.Confidence)
		}
		if m.End <= m.Index || m.End > len(input) {
			t.Errorf("match %q offsets [%d,%d) invalid for input len %d",
				m.Category, m.Index, m.End, len(input))
		}
		if len(m.Value) <= 200 && input[m.Index:m.End] != m.Value {
			t.Errorf("match %q Value %q != input[%d:%d]", m.Category, m.Value, m.Index, m.End)
		}
	}
	// All four planted patterns must fire on this input.
	want := map[string]bool{
		"dangerous_py_eval": true, "dangerous_py_os_system": true,
		"dangerous_js_atob": true, "dangerous_js_document_write": true,
	}
	got := map[string]bool{}
	for _, m := range matches {
		got[m.Category] = true
	}
	for name := range want {
		if !got[name] {
			t.Errorf("expected %q to fire on planted input; got %v", name, matchCategories(matches))
		}
	}
}
