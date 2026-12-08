// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - Desktop Notifications
// =========================================================================
//
// Cross-platform desktop notification support:
//   - Linux:   notify-send (libnotify)
//   - macOS:   osascript (AppleScript)
//   - Windows: beeep (Win32 toast)
//
// Air-gap ready: notifications are local only, no network required.
//
// =========================================================================

package notify

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	beeep "github.com/gen2brain/beeep"
)

// beeepNotify is the Win32-toast / fallback notification entry point.
// Package-level seam so tests can capture the call instead of reaching a
// real OS notification surface (D-Bus, toast).
var beeepNotify = beeep.Notify

//go:embed rampart-shield-64.png
var defaultIconData []byte

// Notification represents a desktop notification.
type Notification struct {
	Title   string
	Body    string
	Icon    string   // Path to icon file (optional)
	Actions []string // Actions for Linux notify-send (optional)
}

// Notifier is the desktop-notification seam. Production callers use the
// notify-send / osascript / beeep implementation returned by New; tests
// substitute a fake and assert on the calls it receives — NO test may
// reach a real OS notification surface (D-Bus, toast, AppleScript).
type Notifier interface {
	// Send delivers a desktop notification.
	Send(notif Notification) error
	// SendDetection sends a notification for a detection event.
	SendDetection(host string, totalDetections int, categories []string) error
	// SendBlocked sends a notification for a blocked request.
	SendBlocked(host string, reason string) error
	// SendStartup sends a notification that Rampart has started.
	SendStartup(port int, targets int) error
	// Enable enables notifications.
	Enable()
	// Disable disables notifications.
	Disable()
	// IsEnabled returns whether notifications are enabled.
	IsEnabled() bool
}

// commandRunner executes an OS notification command (notify-send,
// osascript). It is a per-notifier seam so tests can capture invocations
// without spawning real desktop notifications.
type commandRunner func(name string, args ...string) error

// realCommandRunner runs a real OS command — the production path.
func realCommandRunner(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

// desktopNotifier is the real cross-platform implementation behind the
// Notifier seam.
type desktopNotifier struct {
	enabled  bool
	icon     string // Explicitly provided icon path (highest priority)
	iconPath string // Resolved icon file path (written from embedded data)
	run      commandRunner
}

// New creates a new desktop notifier.
// iconPath is the path to the tray icon for notifications.
// If iconPath is empty, the embedded default icon is used.
func New(iconPath string) Notifier {
	return newWithRunner(iconPath, realCommandRunner)
}

// newWithRunner builds a notifier with an injected command runner.
// Test seam: pass a capturing fake; production passes realCommandRunner.
func newWithRunner(iconPath string, run commandRunner) *desktopNotifier {
	n := &desktopNotifier{
		enabled: true,
		icon:    iconPath,
		run:     run,
	}
	// Resolve icon: if no path provided, use embedded default
	if iconPath == "" {
		n.iconPath = n.ensureDefaultIcon()
	} else {
		n.iconPath = iconPath
	}
	return n
}

// ensureDefaultIcon writes the embedded icon to a user-specific cache dir and returns its path.
// MEDIUM-11 FIX: use user cache dir instead of shared /tmp, and O_EXCL to prevent symlink attacks.
func (n *desktopNotifier) ensureDefaultIcon() string {
	// Use user-specific cache directory instead of shared /tmp
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		cacheDir = os.TempDir()
	}
	iconDir := filepath.Join(cacheDir, "aegisgate-rampart")
	iconFile := filepath.Join(iconDir, "rampart-shield-64.png")

	// Try to create the file exclusively (O_EXCL prevents symlink/TOCTOU attacks)
	if err := os.MkdirAll(iconDir, 0755); err != nil {
		return ""
	}
	fh, err := os.OpenFile(iconFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		if os.IsExist(err) {
			// File already exists — return it (no TOCTOU risk with O_EXCL)
			return iconFile
		}
		return ""
	}
	defer fh.Close()
	if _, err := fh.Write(defaultIconData); err != nil {
		return ""
	}
	return iconFile
}

// resolveIcon picks the best available icon:
// 1. Per-notification icon (if the file exists on disk)
// 2. Notifier default icon (if the file exists on disk)
// 3. Embedded default icon (written to disk)
// 4. Empty string (no icon — let the OS decide)
func (n *desktopNotifier) resolveIcon(notifIcon string) string {
	// Prefer per-notification icon if it resolves to a real file
	if notifIcon != "" {
		if abs, err := filepath.Abs(notifIcon); err == nil {
			if _, err := os.Stat(abs); err == nil {
				return abs
			}
		}
	}
	// Fall back to notifier default icon
	if n.iconPath != "" {
		if abs, err := filepath.Abs(n.iconPath); err == nil {
			if _, err := os.Stat(abs); err == nil {
				return abs
			}
		}
	}
	// Last resort: ensure embedded default is written to disk
	return n.ensureDefaultIcon()
}

// Send delivers a desktop notification.
func (n *desktopNotifier) Send(notif Notification) error {
	if !n.enabled {
		return nil
	}

	icon := n.resolveIcon(notif.Icon)

	return n.sendForOS(runtime.GOOS, notif, icon)
}

// sendForOS delivers a notification for an explicit platform so every
// platform branch is unit-testable on any host.
func (n *desktopNotifier) sendForOS(goos string, notif Notification, icon string) error {
	switch goos {
	case "linux":
		return n.notifyLinux(notif, icon)
	case "darwin":
		return n.notifyDarwin(notif)
	case "windows":
		return n.notifyWindows(notif, icon)
	default:
		// Fallback: try beeep
		return beeepNotify(notif.Title, notif.Body, icon)
	}
}

// SendDetection sends a notification for a detection event.
func (n *desktopNotifier) SendDetection(host string, totalDetections int, categories []string) error {
	title := "⚠️ AegisGate Rampart"
	body := fmt.Sprintf("%d threat(s) detected on %s", totalDetections, host)
	if len(categories) > 0 {
		body += fmt.Sprintf("\nCategories: %s", strings.Join(categories, ", "))
	}
	return n.Send(Notification{
		Title: title,
		Body:  body,
	})
}

// SendBlocked sends a notification for a blocked request.
func (n *desktopNotifier) SendBlocked(host string, reason string) error {
	return n.Send(Notification{
		Title: "🚫 AegisGate Rampart — Request Blocked",
		Body:  fmt.Sprintf("Request to %s blocked: %s", host, reason),
	})
}

// SendStartup sends a notification that Rampart has started.
func (n *desktopNotifier) SendStartup(port int, targets int) error {
	return n.Send(Notification{
		Title: "🛡️ AegisGate Rampart — Active",
		Body:  fmt.Sprintf("Monitoring %d AI API endpoints on port %d", targets, port),
	})
}

// Enable enables notifications.
func (n *desktopNotifier) Enable() { n.enabled = true }

// Disable disables notifications.
func (n *desktopNotifier) Disable() { n.enabled = false }

// IsEnabled returns whether notifications are enabled.
func (n *desktopNotifier) IsEnabled() bool { return n.enabled }

// notifyLinux uses notify-send (libnotify) for Linux desktop notifications.
func (n *desktopNotifier) notifyLinux(notif Notification, icon string) error {
	args := []string{}

	if icon != "" {
		args = append(args, "-i", icon)
	}

	args = append(args, notif.Title, notif.Body)

	return n.run("notify-send", args...)
}

// escapeAppleScriptString neutralizes backslashes FIRST, then double quotes.
// Without escaping backslashes, an attacker who controls notification
// content can break out of the AppleScript string context and execute
// arbitrary commands via `do shell script` (CRITICAL FIX C1).
func escapeAppleScriptString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

// notifyDarwin uses osascript for macOS desktop notifications.
func (n *desktopNotifier) notifyDarwin(notif Notification) error {
	body := escapeAppleScriptString(notif.Body)
	title := escapeAppleScriptString(notif.Title)

	script := fmt.Sprintf(`display notification "%s" with title "%s"`, body, title)
	return n.run("osascript", "-e", script)
}

// notifyWindows uses beeep for Windows toast notifications.
func (n *desktopNotifier) notifyWindows(notif Notification, icon string) error {
	return beeepNotify(notif.Title, notif.Body, icon)
}
