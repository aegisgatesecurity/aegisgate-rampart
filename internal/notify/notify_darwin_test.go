// SPDX-License-Identifier: Apache-2.0
//go:build darwin

package notify

import (
	"strings"
	"testing"
)

// macOS tests run the real dispatch path through the fake command runner —
// osascript is never executed, so no real AppleScript notification fires.

func TestNotifyDarwin_Send(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.Send(Notification{Title: "Test", Body: "Darwin notification"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	c := fr.last()
	if c.Name != "osascript" {
		t.Fatalf("command = %q, want osascript", c.Name)
	}
	if len(c.Args) < 2 || c.Args[0] != "-e" {
		t.Fatalf("args = %v, want -e <script>", c.Args)
	}
	script := c.Args[1]
	if !strings.Contains(script, "Darwin notification") || !strings.Contains(script, "display notification") {
		t.Errorf("script = %q, want a display-notification with the body", script)
	}
}

func TestNotifyDarwin_Escaping(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.notifyDarwin(Notification{
		Title: `Test "with" quotes`,
		Body:  `Line "one" and 'two'`,
	}); err != nil {
		t.Fatalf("notifyDarwin: %v", err)
	}
	c := fr.last()
	script := strings.Join(c.Args, " ")
	if !strings.Contains(script, `\"with\"`) || !strings.Contains(script, `\"one\"`) {
		t.Errorf("script = %q, want quotes escaped", script)
	}
}

func TestNotifyDarwin_Disabled(t *testing.T) {
	n, fr := newCapturing("")
	n.Disable()
	if err := n.Send(Notification{Title: "Test", Body: "Disabled"}); err != nil {
		t.Fatalf("Send while disabled should be no-op, got: %v", err)
	}
	if fr.count() != 0 {
		t.Errorf("disabled notifier must not dispatch, got %d calls", fr.count())
	}
}
