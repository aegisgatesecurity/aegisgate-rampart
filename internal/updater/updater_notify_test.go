// SPDX-License-Identifier: Apache-2.0
// Provenance: Forge hygiene sweep (queue task 8a, LOW #13). sendNotification
// used to discard the result of n.Send with `_ =`, so a failing desktop
// notification was invisible. Drops must now be surfaced through
// logNotificationDrop (debug level). Each test swaps the notifier seam and
// asserts the concrete outcome. No test may reach a real OS notification
// surface (D-Bus, toast, AppleScript).

package updater

import (
	"errors"
	"strings"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/notify"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// fakeNotifier is a deterministic notify.Notifier whose Send outcome is set by
// the test; it records every notification it receives.
type fakeNotifier struct {
	sendErr error
	sent    []notify.Notification
}

func (f *fakeNotifier) Send(notif notify.Notification) error {
	f.sent = append(f.sent, notif)
	return f.sendErr
}
func (f *fakeNotifier) SendDetection(host string, totalDetections int, categories []string) error {
	return nil
}
func (f *fakeNotifier) SendBlocked(host string, reason string) error { return nil }
func (f *fakeNotifier) SendStartup(port int, targets int) error      { return nil }
func (f *fakeNotifier) Enable()                                      {}
func (f *fakeNotifier) Disable()                                     {}
func (f *fakeNotifier) IsEnabled() bool                              { return true }

// captureNotificationDrops swaps logNotificationDrop for a test-local recorder
// and restores the default hook on cleanup.
func captureNotificationDrops(t *testing.T) *[]error {
	t.Helper()
	var errs []error
	orig := logNotificationDrop
	logNotificationDrop = func(err error) { errs = append(errs, err) }
	t.Cleanup(func() { logNotificationDrop = orig })
	return &errs
}

// stubNotifierFn swaps newNotifierFn for a test-local constructor.
func stubNotifierFn(t *testing.T, n notify.Notifier) {
	t.Helper()
	orig := newNotifierFn
	newNotifierFn = func(string) notify.Notifier { return n }
	t.Cleanup(func() { newNotifierFn = orig })
}

func TestSendNotification_SurfacesDroppedNotification(t *testing.T) {
	drops := captureNotificationDrops(t)
	sentinel := errors.New("notify-send failed: exit status 1")
	fake := &fakeNotifier{sendErr: sentinel}
	stubNotifierFn(t, fake)

	c := New(&config.Config{}, "0.5.0")
	c.sendNotification(&UpdateInfo{Version: "1.2.3", Current: "1.2.2", URL: "https://example.invalid/dl"})

	if len(*drops) != 1 {
		t.Fatalf("expected exactly 1 surfaced drop, got %d", len(*drops))
	}
	if !errors.Is((*drops)[0], sentinel) {
		t.Errorf("surfaced drop error = %v, want it to carry %v", (*drops)[0], sentinel)
	}
	// The notification handed to the notifier must carry the update info.
	if len(fake.sent) != 1 {
		t.Fatalf("expected 1 notification attempt, got %d", len(fake.sent))
	}
	got := fake.sent[0]
	if got.Title != "AegisGate Rampart Update Available" {
		t.Errorf("Title = %q, want %q", got.Title, "AegisGate Rampart Update Available")
	}
	if !strings.Contains(got.Body, "1.2.3") || !strings.Contains(got.Body, "1.2.2") {
		t.Errorf("Body = %q, want it to mention version 1.2.3 and current 1.2.2", got.Body)
	}
}

func TestSendNotification_SuccessLogsNothing(t *testing.T) {
	drops := captureNotificationDrops(t)
	fake := &fakeNotifier{sendErr: nil}
	stubNotifierFn(t, fake)

	c := New(&config.Config{}, "0.5.0")
	c.sendNotification(&UpdateInfo{Version: "1.2.3", Current: "1.2.2", URL: "https://example.invalid/dl"})

	if len(*drops) != 0 {
		t.Errorf("expected no surfaced drops on successful Send, got %d", len(*drops))
	}
	if len(fake.sent) != 1 {
		t.Fatalf("expected 1 notification attempt, got %d", len(fake.sent))
	}
}
