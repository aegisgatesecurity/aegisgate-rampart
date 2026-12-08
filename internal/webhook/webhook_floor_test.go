// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests covering webhook's remaining branches: SSRF
// URL validation matrix, HMAC signing, failure status handling, config
// load/save error paths, and manager CRUD.

package webhook

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidateWebhookURL_Matrix(t *testing.T) {
	bad := map[string]string{
		"":                        "URL is empty",
		"ftp://example.com/hook":  "unsupported scheme",
		"file:///etc/passwd":      "unsupported scheme",
		"http://":                 "no host",
		"http://10.0.0.1/hook":    "private/internal",
		"http://169.254.169.254/": "private/internal",
		"http://0.0.0.0/hook":     "private/internal",
	}
	for in, want := range bad {
		err := validateWebhookURL(in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("validateWebhookURL(%q) = %v, want error containing %q", in, err, want)
		}
	}
	good := []string{"https://example.com/hook", "http://127.0.0.1:9090/hook", "https://hooks.example.com"}
	for _, in := range good {
		if err := validateWebhookURL(in); err != nil {
			t.Errorf("validateWebhookURL(%q) must pass, got %v", in, err)
		}
	}
}

func TestSend_SignatureHeadersAndFailures(t *testing.T) {
	var gotSig, gotCustom, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Custom") != "" {
			gotCustom = r.Header.Get("X-Custom")
		}
		if r.Header.Get("X-AegisGate-Signature") != "" {
			gotSig = r.Header.Get("X-AegisGate-Signature")
		}
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	m := NewManager(Config{})
	m.AddWebhook(WebhookConfig{
		ID: "wh-1", URL: srv.URL, Enabled: true,
		Secret: "hmac-secret", Headers: map[string]string{"X-Custom": "yes"},
		Timeout: 5 * time.Second,
	})
	if err := m.Send(context.Background(), Event{EventType: "detection", Message: "hello"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if !strings.HasPrefix(gotSig, "sha256=") || len(gotSig) != len("sha256=")+64 {
		t.Fatalf("HMAC signature header malformed: %q", gotSig)
	}
	if gotCustom != "yes" {
		t.Fatalf("custom header missing: %q", gotCustom)
	}
	if !strings.Contains(gotBody, "hello") {
		t.Fatalf("payload must carry the event: %q", gotBody)
	}

	// Failing webhook (500) must surface the status and response body.
	fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer fail.Close()
	m2 := NewManager(Config{})
	m2.AddWebhook(WebhookConfig{ID: "wh-2", URL: fail.URL, Enabled: true, Timeout: 5 * time.Second})
	err := m2.Send(context.Background(), Event{EventType: "detection"})
	if err == nil || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("webhook 500 must surface status and body, got %v", err)
	}
}

func TestSend_DisabledAndSSRFAndUnreachable(t *testing.T) {
	m := NewManager(Config{})
	// Disabled webhook is skipped entirely.
	m.AddWebhook(WebhookConfig{ID: "d", URL: "http://127.0.0.1:1/nope", Enabled: false})
	if err := m.Send(context.Background(), Event{}); err != nil {
		t.Fatalf("disabled webhook must be skipped, got %v", err)
	}
	// SSRF-blocked URL fails validation.
	m.AddWebhook(WebhookConfig{ID: "s", URL: "http://10.0.0.9/hook", Enabled: true})
	err := m.Send(context.Background(), Event{})
	if err == nil || !strings.Contains(err.Error(), "validation") {
		t.Fatalf("private-IP webhook must fail SSRF validation, got %v", err)
	}
	// Unreachable endpoint surfaces a send error.
	m3 := NewManager(Config{})
	m3.AddWebhook(WebhookConfig{ID: "u", URL: "http://127.0.0.1:1/unreachable", Enabled: true, Timeout: 2 * time.Second})
	if err := m3.Send(context.Background(), Event{}); err == nil {
		t.Fatal("unreachable webhook must error")
	}
}

func TestLoadConfig_ErrorPaths(t *testing.T) {
	dir := t.TempDir()
	// Missing file returns zero config, no error.
	cfg, err := LoadConfig(filepath.Join(dir, "missing.json"))
	if err != nil || len(cfg.Webhooks) != 0 {
		t.Fatalf("missing config file must yield empty config, got %+v err=%v", cfg, err)
	}
	// Garbage JSON fails.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(bad); err == nil {
		t.Fatal("garbage JSON must fail LoadConfig")
	}
	// Valid file loads.
	good := filepath.Join(dir, "good.json")
	payload := `{"webhooks":[{"id":"a","url":"https://example.com","enabled":true}]}`
	if err := os.WriteFile(good, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(good)
	if err != nil || len(cfg.Webhooks) != 1 || cfg.Webhooks[0].ID != "a" {
		t.Fatalf("valid config load wrong: %+v err=%v", cfg, err)
	}
}

func TestManager_CRUDAndSave(t *testing.T) {
	m := NewManager(Config{})
	m.AddWebhook(WebhookConfig{ID: "a", URL: "https://a.example.com"})
	whs := m.ListWebhooks()
	if len(whs) != 1 || whs[0].Method != "POST" || whs[0].Timeout != 30*time.Second {
		t.Fatalf("AddWebhook defaults wrong: %+v", whs[0])
	}
	if !m.RemoveWebhook("a") {
		t.Fatal("RemoveWebhook must find the webhook by ID")
	}
	if m.RemoveWebhook("a") {
		t.Fatal("removing twice must return false")
	}
	if len(m.ListWebhooks()) != 0 {
		t.Fatal("webhook list must be empty after removal")
	}

	// SaveConfig then reload.
	m.AddWebhook(WebhookConfig{ID: "b", URL: "https://b.example.com", Enabled: true})
	path := filepath.Join(t.TempDir(), "webhooks.json")
	if err := m.SaveConfig(path); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("SaveConfig stat: %v", err)
	}
	// POSIX owner-only permission (0600) exists only on Unix; on Windows
	// os.Chmod can only toggle the read-only bit and Mode().Perm() reports
	// 0666 for writable files (real platform behavior, documented).
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("config file must be 0600, got %v", info.Mode().Perm())
	}
	reloaded, err := LoadConfig(path)
	if err != nil || len(reloaded.Webhooks) != 1 || reloaded.Webhooks[0].ID != "b" {
		t.Fatalf("reload after save wrong: %+v err=%v", reloaded, err)
	}
	// SaveConfig to an unwritable path must fail.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveConfig(filepath.Join(blocker, "sub", "w.json")); err == nil {
		t.Fatal("SaveConfig must fail on an unwritable path")
	}
}
