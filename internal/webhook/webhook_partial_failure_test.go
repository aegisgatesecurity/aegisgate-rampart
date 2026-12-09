// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// HIGH-FIX (hygiene #3): partial delivery failure must never be hidden —
// one webhook succeeding must not mask another failing.
func TestSend_PartialFailureIsAggregated(t *testing.T) {
	orig := sendToWebhookFn
	defer func() { sendToWebhookFn = orig }()

	failA := errors.New("connection refused")
	failC := errors.New("tls handshake timeout")
	sendToWebhookFn = func(m *Manager, ctx context.Context, wh WebhookConfig, event Event) error {
		switch wh.Name {
		case "A":
			return failA
		case "B":
			return nil // succeeds — must NOT hide A and C failing
		case "C":
			return failC
		}
		t.Fatalf("unexpected webhook delivered: %s", wh.Name)
		return nil
	}

	m := NewManager(Config{Webhooks: []WebhookConfig{
		{Name: "A", URL: "https://a.example/hook", Enabled: true},
		{Name: "B", URL: "https://b.example/hook", Enabled: true},
		{Name: "C", URL: "https://c.example/hook", Enabled: true},
	}})

	err := m.Send(context.Background(), Event{})
	if err == nil {
		t.Fatalf("Send() = nil, want aggregated error: webhook B succeeded but A and C failed")
	}
	if !errors.Is(err, failA) || !errors.Is(err, failC) {
		t.Errorf("Send() error must wrap BOTH failures via errors.Join: %v", err)
	}
	if !strings.Contains(err.Error(), "https://a.example/hook") || !strings.Contains(err.Error(), "https://c.example/hook") {
		t.Errorf("aggregated error should identify the failing webhook URLs: %v", err)
	}
}

// Control: all-enabled-success returns nil; disabled webhooks are skipped.
func TestSend_AllDeliveredAndDisabledSkipped(t *testing.T) {
	orig := sendToWebhookFn
	defer func() { sendToWebhookFn = orig }()

	delivered := []string{}
	sendToWebhookFn = func(m *Manager, ctx context.Context, wh WebhookConfig, event Event) error {
		delivered = append(delivered, wh.Name)
		return nil
	}

	m := NewManager(Config{Webhooks: []WebhookConfig{
		{Name: "A", URL: "https://a.example/hook", Enabled: true},
		{Name: "off", URL: "https://off.example/hook", Enabled: false},
	}})

	if err := m.Send(context.Background(), Event{}); err != nil {
		t.Errorf("Send() = %v, want nil when all enabled webhooks deliver", err)
	}
	if len(delivered) != 1 || delivered[0] != "A" {
		t.Errorf("delivered = %v, want only enabled webhook [A]", delivered)
	}
}
