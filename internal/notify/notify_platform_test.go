// SPDX-License-Identifier: Apache-2.0
//go:build linux

package notify

import (
	"os"
	"strings"
	"testing"
)

// These tests exercise the real Linux dispatch path (Send -> sendForOS ->
// notifyLinux) but through the fake command runner — no invocation of
// notify-send ever happens, so no test reaches a real D-Bus session.

func TestSend_EnabledOnLinux(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.Send(Notification{Title: "Test", Body: "Hello"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	c := fr.last()
	if c.Name != "notify-send" {
		t.Fatalf("command = %q, want notify-send", c.Name)
	}
	if len(c.Args) < 2 || c.Args[len(c.Args)-2] != "Test" || c.Args[len(c.Args)-1] != "Hello" {
		t.Fatalf("args = %v, want trailing [Test Hello]", c.Args)
	}
}

func TestSend_EnabledOnLinuxWithIcon(t *testing.T) {
	// An icon that doesn't exist on disk falls back to the embedded
	// default, which does exist — so -i must be passed.
	n, fr := newCapturing("")
	if err := n.Send(Notification{Title: "Test", Body: "With icon"}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	c := fr.last()
	if c.Name != "notify-send" {
		t.Fatalf("command = %q, want notify-send", c.Name)
	}
	hasIconFlag := false
	for i, a := range c.Args {
		if a == "-i" && i+1 < len(c.Args) {
			hasIconFlag = true
		}
	}
	if !hasIconFlag {
		t.Errorf("expected -i icon flag in args: %v", c.Args)
	}
}

func TestSend_EnabledOnLinuxWithNotificationIcon(t *testing.T) {
	dir := t.TempDir()
	perNotif := dir + "/override-icon.png"
	if err := os.WriteFile(perNotif, []byte("png"), 0o644); err != nil {
		t.Fatal(err)
	}
	n, fr := newCapturing("")
	if err := n.Send(Notification{Title: "Test", Body: "With custom icon", Icon: perNotif}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	c := fr.last()
	found := false
	for i, a := range c.Args {
		if a == "-i" && i+1 < len(c.Args) && c.Args[i+1] == perNotif {
			found = true
		}
	}
	if !found {
		t.Errorf("per-notification icon %q not passed to notify-send: %v", perNotif, c.Args)
	}
}

func TestSendDetection_EnabledOnLinux(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.SendDetection("api.openai.com", 5, []string{"pii", "secret"}); err != nil {
		t.Fatalf("SendDetection: %v", err)
	}
	c := fr.last()
	if c.Name != "notify-send" {
		t.Fatalf("command = %q, want notify-send", c.Name)
	}
	joined := strings.Join(c.Args, " ")
	if !strings.Contains(joined, "api.openai.com") || !strings.Contains(joined, "pii, secret") {
		t.Errorf("notification body missing host/categories: %v", c.Args)
	}
}

func TestSendBlocked_EnabledOnLinux(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.SendBlocked("api.openai.com", "SSN detected"); err != nil {
		t.Fatalf("SendBlocked: %v", err)
	}
	c := fr.last()
	joined := strings.Join(c.Args, " ")
	if !strings.Contains(joined, "SSN detected") {
		t.Errorf("blocked notification body missing reason: %v", c.Args)
	}
}

func TestSendStartup_EnabledOnLinux(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.SendStartup(8080, 27); err != nil {
		t.Fatalf("SendStartup: %v", err)
	}
	c := fr.last()
	joined := strings.Join(c.Args, " ")
	if !strings.Contains(joined, "8080") || !strings.Contains(joined, "27") {
		t.Errorf("startup notification missing port/targets: %v", c.Args)
	}
}

func TestSend_EnabledOnLinuxWithActions(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.Send(Notification{
		Title:   "Test",
		Body:    "With actions",
		Actions: []string{"open", "dismiss"},
	}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if fr.count() == 0 {
		t.Fatal("Send with actions must still dispatch a notification")
	}
}

func TestNotifyLinux_EmptyIcon(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.notifyLinux(Notification{Title: "Test", Body: "No icon"}, ""); err != nil {
		t.Fatalf("notifyLinux: %v", err)
	}
	c := fr.last()
	for _, a := range c.Args {
		if a == "-i" {
			t.Errorf("empty icon must not add -i flag: %v", c.Args)
		}
	}
	if len(c.Args) != 2 || c.Args[0] != "Test" || c.Args[1] != "No icon" {
		t.Errorf("args = %v, want exactly [Test No icon]", c.Args)
	}
}
