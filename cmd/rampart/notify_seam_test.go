// SPDX-License-Identifier: Apache-2.0
// Notifier-seam guard: every test in cmd/rampart runs with a fake desktop
// notifier so no test can fire a real OS notification (D-Bus / toast /
// AppleScript). Founder ruling 2026-12-07: NO test may reach real D-Bus.
package main

import (
	"os"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/notify"
	"github.com/aegisgatesecurity/aegisgate-rampart/internal/testconfig"
)

// fakeNotifier records the notifications Rampart would have delivered.
type fakeNotifier struct {
	startups  int
	detection int
	blocked   int
	sent      int
}

func (f *fakeNotifier) Send(notify.Notification) error            { f.sent++; return nil }
func (f *fakeNotifier) SendDetection(string, int, []string) error { f.detection++; return nil }
func (f *fakeNotifier) SendBlocked(string, string) error          { f.blocked++; return nil }
func (f *fakeNotifier) SendStartup(int, int) error                { f.startups++; return nil }
func (f *fakeNotifier) Enable()                                   {}
func (f *fakeNotifier) Disable()                                  {}
func (f *fakeNotifier) IsEnabled() bool                           { return true }

func TestMain(m *testing.M) {
	newNotifier = func(string) notify.Notifier { return &fakeNotifier{} }
	// P7 config-dir isolation (flake class: tests booting the REAL
	// ~/.config): redirect every config-path seam (XDG_CONFIG_HOME /
	// AppData / HOME) into a fresh process-wide temp tree BEFORE any
	// test runs, so a test that forgets its own t.Setenv can never
	// read or write the operator's real config. Tests that need
	// specific values override with t.Setenv (per-test, restored).
	testconfig.Isolate()
	os.Exit(m.Run())
}
