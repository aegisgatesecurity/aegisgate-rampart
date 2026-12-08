// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests for notify: the platform dispatch matrix via
// sendForOS, the AppleScript escaping security fix, icon resolution, and
// the O_EXCL default-icon cache behavior with redirected cache dirs.

package notify

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSend_DisabledIsNoOp_Floor(t *testing.T) {
	n, _ := newCapturing("")
	n.Disable()
	if n.IsEnabled() {
		t.Fatal("Disable must clear the enabled flag")
	}
	if err := n.Send(Notification{Title: "t", Body: "b"}); err != nil {
		t.Fatalf("disabled Send must be a no-op success, got %v", err)
	}
	n.Enable()
	if !n.IsEnabled() {
		t.Fatal("Enable must set the enabled flag")
	}
}

func TestSendForOS_PlatformMatrix(t *testing.T) {
	fb := &fakeBeeep{}
	restore := installBeeepFake(fb)
	defer restore()

	n, fr := newCapturing("")
	notif := Notification{Title: "hello", Body: "world"}
	// Every platform must dispatch through the fake — no real command or
	// toast is ever executed.
	cases := []struct {
		goos string
		want string // expected command name, or "beeep" for the toast path
	}{
		{"linux", "notify-send"},
		{"darwin", "osascript"},
		{"windows", "beeep"},
		{"plan9", "beeep"},
	}
	for _, tc := range cases {
		beforeCmd := fr.count()
		beforeBeeep := len(fb.titles)
		if err := n.sendForOS(tc.goos, notif, ""); err != nil {
			t.Fatalf("sendForOS(%s): %v", tc.goos, err)
		}
		switch tc.want {
		case "beeep":
			if len(fb.titles) == beforeBeeep {
				t.Errorf("%s: expected a beeep toast, got none", tc.goos)
			}
		default:
			if fr.count() != beforeCmd+1 || fr.last().Name != tc.want {
				t.Errorf("%s: expected command %q, got %+v", tc.goos, tc.want, fr.last())
			}
		}
	}
}

func TestNotifyLinux_UsesNotifySend(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.notifyLinux(Notification{Title: "t", Body: "b"}, "/icon.png"); err != nil {
		t.Fatalf("notifyLinux: %v", err)
	}
	c := fr.last()
	if c.Name != "notify-send" {
		t.Fatalf("command = %q, want notify-send", c.Name)
	}
	if len(c.Args) < 3 || c.Args[0] != "-i" || c.Args[1] != "/icon.png" {
		t.Errorf("icon args = %v, want -i /icon.png leading", c.Args)
	}

	// Icon argument must only be added when non-empty.
	n2, fr2 := newCapturing("")
	if err := n2.notifyLinux(Notification{Title: "t", Body: "b"}, ""); err != nil {
		t.Fatalf("notifyLinux empty icon: %v", err)
	}
	c2 := fr2.last()
	if len(c2.Args) != 2 || c2.Args[0] != "t" || c2.Args[1] != "b" {
		t.Errorf("args = %v, want exactly [t b]", c2.Args)
	}
}

// TestNotifyDarwin_Escaping_Floor asserts the AppleScript escaping on every
// host via the fake runner — osascript is never executed.
func TestNotifyDarwin_Escaping_Floor(t *testing.T) {
	n, fr := newCapturing("")
	if err := n.notifyDarwin(Notification{Title: `say "hi"`, Body: `do shell script "rm -rf /"`}); err != nil {
		t.Fatalf("notifyDarwin: %v", err)
	}
	c := fr.last()
	if c.Name != "osascript" {
		t.Fatalf("command = %q, want osascript", c.Name)
	}
	if len(c.Args) < 2 || !strings.Contains(c.Args[1], `\"rm -rf /\"`) {
		t.Errorf("script = %v, want escaped quotes", c.Args)
	}
}

func TestEscapeAppleScriptString_C1Fix(t *testing.T) {
	cases := map[string]string{
		`plain`:                  `plain`,
		`say "hi"`:               `say \"hi\"`,
		`back\slash`:             `back\\slash`,
		`" + do shell script "x`: `\" + do shell script \"x`,
		`mixed \" quote and \ d`: `mixed \\\" quote and \\ d`,
	}
	for in, want := range cases {
		if got := escapeAppleScriptString(in); got != want {
			t.Errorf("escapeAppleScriptString(%q) = %q, want %q", in, got, want)
		}
	}
	// The order matters: backslashes must be escaped BEFORE quotes, or the
	// quote-escape backslash gets doubled.
	in := `\"`
	want := `\\\"`
	if got := escapeAppleScriptString(in); got != want {
		t.Fatalf("ordering bug: escape(%q) = %q, want %q", in, got, want)
	}
}

func TestResolveIcon_PriorityOrder(t *testing.T) {
	dir := t.TempDir()
	notifIcon := filepath.Join(dir, "notif.png")
	defaultIcon := filepath.Join(dir, "default.png")
	for _, p := range []string{notifIcon, defaultIcon} {
		if err := os.WriteFile(p, []byte("png"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	n, _ := newCapturing(defaultIcon)

	// 1. Per-notification icon wins.
	if got := n.resolveIcon(notifIcon); got != notifIcon {
		t.Fatalf("per-notification icon should win, got %q", got)
	}
	// 2. Notifier default next.
	if got := n.resolveIcon(""); got != defaultIcon {
		t.Fatalf("notifier default should be next, got %q", got)
	}
	// 3. Non-existent per-notification icon falls through to default.
	if got := n.resolveIcon(filepath.Join(dir, "missing.png")); got != defaultIcon {
		t.Fatalf("missing per-notification icon should fall back to default, got %q", got)
	}
}

func TestResolveIcon_EmbeddedFallback(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	n, _ := newCapturing("/nonexistent/icon.png")
	got := n.resolveIcon("")
	if !strings.HasSuffix(got, "rampart-shield-64.png") {
		t.Fatalf("expected embedded default icon path, got %q", got)
	}
	if _, err := os.Stat(got); err != nil {
		t.Fatalf("embedded icon must exist on disk: %v", err)
	}
	data, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 || data[0] != 0x89 {
		t.Fatal("embedded icon must be a PNG")
	}
}

func TestEnsureDefaultIcon_IdempotentAndFailure(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)
	n, _ := newCapturing("")
	first := n.ensureDefaultIcon()
	if first == "" {
		t.Fatal("first call must write and return the icon path")
	}
	second := n.ensureDefaultIcon()
	if second != first {
		t.Fatalf("second call must reuse the existing file: %q vs %q", second, first)
	}

	// MkdirAll failure: cache dir path occupied by a regular file.
	// XDG_CACHE_HOME is only honored on Linux — on darwin/windows
	// os.UserCacheDir uses the OS cache location, so the blocker file
	// cannot force the MkdirAll failure there.
	if runtime.GOOS == "linux" {
		blocker := filepath.Join(t.TempDir(), "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("XDG_CACHE_HOME", blocker)
		if got := newWithRunner("", realCommandRunner).ensureDefaultIcon(); got != "" {
			t.Fatalf("MkdirAll failure must yield empty icon path, got %q", got)
		}
	}
}

func TestSendDetectionAndBlockedAndStartup(t *testing.T) {
	n, _ := newCapturing("")
	n.Disable() // no-op success on all hosts
	if err := n.SendDetection("api.openai.com", 3, []string{"jailbreak", "injection"}); err != nil {
		t.Fatalf("SendDetection: %v", err)
	}
	if err := n.SendBlocked("evil.com", "policy"); err != nil {
		t.Fatalf("SendBlocked: %v", err)
	}
	if err := n.SendStartup(9090, 4); err != nil {
		t.Fatalf("SendStartup: %v", err)
	}
}
