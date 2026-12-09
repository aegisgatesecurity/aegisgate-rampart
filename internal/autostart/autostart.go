// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - Auto-Start
// =========================================================================
//
// Manages auto-start on boot across platforms:
//   - macOS: launchd plist in ~/Library/LaunchAgents/
//   - Linux: systemd unit in ~/.config/systemd/user/
//   - Windows: Registry Run key (HKCU\Software\Microsoft\Windows\CurrentVersion\Run)
//
// =========================================================================

package autostart

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/platform"
)

const (
	plistName  = "com.aegisgate.rampart"
	unitName   = "rampart.service"
	regKeyName = "AegisGateRampart"
	regKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
)

// Manager handles auto-start configuration.
type Manager struct {
	binPath string
}

// New creates a new auto-start manager.
// binPath is the path to the rampart binary.
func New(binPath string) *Manager {
	return &Manager{binPath: binPath}
}

// Enable configures auto-start for the current platform.
func (m *Manager) Enable() error { return m.enableForOS(runtime.GOOS) }

// enableForOS dispatches auto-start enablement for an explicit OS so the
// full platform matrix is unit-testable on any host.
func (m *Manager) enableForOS(goos string) error {
	switch goos {
	case "darwin":
		return m.enableDarwin()
	case "linux":
		return m.enableLinux()
	case "windows":
		return m.enableWindows()
	default:
		return fmt.Errorf("unsupported platform: %s", goos)
	}
}

// Disable removes auto-start configuration.
func (m *Manager) Disable() error { return m.disableForOS(runtime.GOOS) }

// disableForOS dispatches auto-start removal for an explicit OS.
func (m *Manager) disableForOS(goos string) error {
	switch goos {
	case "darwin":
		return m.disableDarwin()
	case "linux":
		return m.disableLinux()
	case "windows":
		return m.disableWindows()
	default:
		return fmt.Errorf("unsupported platform: %s", goos)
	}
}

// IsEnabled returns whether auto-start is configured.
func (m *Manager) IsEnabled() bool { return m.isEnabledForOS(runtime.GOOS) }

// isEnabledForOS reports auto-start state for an explicit OS.
func (m *Manager) isEnabledForOS(goos string) bool {
	switch goos {
	case "darwin":
		return m.isEnabledDarwin()
	case "linux":
		return m.isEnabledLinux()
	case "windows":
		return m.isEnabledWindows()
	default:
		return false
	}
}

// --- macOS (launchd) ---

func (m *Manager) plistPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", plistName+".plist")
}

func (m *Manager) enableDarwin() error {
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
        <string>--daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>%s/rampart.log</string>
    <key>StandardErrorPath</key>
    <string>%s/rampart.log</string>
</dict>
</plist>`, plistName, m.binPath, platform.ConfigDir(), platform.ConfigDir())

	// Ensure the LaunchAgents directory exists (HOME may be a temp dir in tests).
	plistDir := filepath.Dir(m.plistPath())
	if err := os.MkdirAll(plistDir, 0755); err != nil {
		return fmt.Errorf("create LaunchAgents directory: %w", err)
	}
	return os.WriteFile(m.plistPath(), []byte(plist), 0644)
}

func (m *Manager) disableDarwin() error {
	// Idempotent: removing a non-existent plist is not an error.
	// The desired state (plist absent) is already achieved.
	if err := os.Remove(m.plistPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (m *Manager) isEnabledDarwin() bool {
	_, err := os.Stat(m.plistPath())
	return err == nil
}

// --- Linux (systemd) ---

func (m *Manager) unitPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "systemd", "user", unitName)
}

func (m *Manager) enableLinux() error {
	unitDir := filepath.Dir(m.unitPath())
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		return err
	}

	unit := fmt.Sprintf(`[Unit]
Description=AegisGate Rampart - AI Security Proxy
After=network.target

[Service]
ExecStart=%s --daemon
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`, m.binPath)

	return os.WriteFile(m.unitPath(), []byte(unit), 0644)
}

func (m *Manager) disableLinux() error {
	// Idempotent: removing a non-existent unit file is not an error.
	if err := os.Remove(m.unitPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (m *Manager) isEnabledLinux() bool {
	_, err := os.Stat(m.unitPath())
	return err == nil
}

// --- Windows (Registry) ---

// regFileContent renders the .reg fallback payload used when a direct
// registry write is not possible. Extracted for testability.
func (m *Manager) regFileContent() string {
	return fmt.Sprintf(`Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run]
"%s"="%s --daemon"
`, regKeyName, m.binPath)
}

func (m *Manager) enableWindows() error {
	// Try direct registry write first (seamless, no user action needed)
	if err := enableWindowsRegistry(m.binPath + " --daemon"); err == nil {
		return nil
	}
	// Fallback: generate .reg file for manual import
	return m.writeRegFallback()
}

// writeRegFallback writes the .reg file for manual import. Extracted so the
// fallback rendering is unit-testable on non-Windows hosts.
func (m *Manager) writeRegFallback() error {
	regContent := m.regFileContent()
	regPath := filepath.Join(platform.ConfigDir(), "rampart-autostart.reg")
	if err := os.MkdirAll(filepath.Dir(regPath), 0755); err != nil {
		return err
	}
	return os.WriteFile(regPath, []byte(regContent), 0644)
}

// disableWindowsRegistryFn is a seam so tests can inject registry-removal
// failures; production always uses disableWindowsRegistry.
var disableWindowsRegistryFn = disableWindowsRegistry

func (m *Manager) disableWindows() error {
	// HIGH-FIX (hygiene #1): propagate registry-removal failure so Disable()
	// never reports success while autostart remains enabled.
	if err := disableWindowsRegistryFn(); err != nil {
		return fmt.Errorf("removing registry Run-key entry: %w", err)
	}
	// Also remove .reg fallback file if it exists; an absent file is fine.
	regPath := filepath.Join(platform.ConfigDir(), "rampart-autostart.reg")
	// HIGH-FIX (hygiene #2): a failed .reg-file removal must surface too.
	if err := os.Remove(regPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing %s: %w", regPath, err)
	}
	return nil
}

func (m *Manager) isEnabledWindows() bool {
	// Check registry first, then fall back to .reg file
	if isEnabledWindowsRegistry() {
		return true
	}
	regPath := filepath.Join(platform.ConfigDir(), "rampart-autostart.reg")
	_, err := os.Stat(regPath)
	return err == nil
}
