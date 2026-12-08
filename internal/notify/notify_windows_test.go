// SPDX-License-Identifier: Apache-2.0
//go:build windows

package notify

import "testing"

// Windows tests capture the beeep toast seam — no real Win32 notification
// is ever shown from a test.

func TestNotifyWindows_Send(t *testing.T) {
	fb := &fakeBeeep{}
	restore := installBeeepFake(fb)
	defer restore()

	n, fr := newCapturing("")
	if err := n.Send(Notification{Title: "Test", Body: "Windows notification"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(fb.titles) == 0 || fb.titles[0] != "Test" {
		t.Errorf("captured titles = %v, want [Test]", fb.titles)
	}
	if len(fb.bodies) == 0 || fb.bodies[0] != "Windows notification" {
		t.Errorf("captured bodies = %v, want [Windows notification]", fb.bodies)
	}
	if fr.count() != 0 {
		t.Errorf("windows branch must not run a shell command, got %v", fr.last())
	}
}

func TestNotifyWindows_Disabled(t *testing.T) {
	fb := &fakeBeeep{}
	restore := installBeeepFake(fb)
	defer restore()

	n, _ := newCapturing("")
	n.Disable()
	if err := n.Send(Notification{Title: "Test", Body: "Disabled"}); err != nil {
		t.Errorf("Send while disabled should be no-op, got: %v", err)
	}
	if len(fb.titles) != 0 {
		t.Errorf("disabled notifier must not toast, got %v", fb.titles)
	}
}
