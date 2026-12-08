// SPDX-License-Identifier: Apache-2.0
//go:build tray

// =========================================================================
// AegisGate Rampart - System Tray (systray backend)
// =========================================================================
// Native systray shell. Built only with -tags tray so the default build
// (CI, servers) contains no display-server code paths; all state logic
// lives in tray.go behind the menuUI/backend interfaces.
// =========================================================================

package tray

import (
	"fmt"

	"fyne.io/systray"
)

// systrayBackend implements backend using fyne.io/systray.
type systrayBackend struct {
	menu     *systrayMenu
	actCh    chan action
	menuOnce bool
}

// systrayMenu implements menuUI over real systray menu items.
type systrayMenu struct {
	status     *systray.MenuItem
	detections *systray.MenuItem
	start      *systray.MenuItem
	stop       *systray.MenuItem
}

func (m *systrayMenu) setStatusTitle(title string)     { m.status.SetTitle(title) }
func (m *systrayMenu) setDetectionsTitle(title string) { m.detections.SetTitle(title) }
func (m *systrayMenu) setStartEnabled(enabled bool) {
	if enabled {
		m.start.Enable()
	} else {
		m.start.Disable()
	}
}
func (m *systrayMenu) setStopEnabled(enabled bool) {
	if enabled {
		m.stop.Enable()
	} else {
		m.stop.Disable()
	}
}

func newBackend() backend {
	return &systrayBackend{actCh: make(chan action, 16)}
}

func (b *systrayBackend) run(onReady, onExit func()) error {
	systray.Run(func() {
		b.menuOnce = true
		onReady()
	}, onExit)
	return nil
}

func (b *systrayBackend) quit() { systray.Quit() }

func (b *systrayBackend) buildMenu(port, targets int) menuUI {
	// Set tray icon — use a built-in 16x16 shield icon
	systray.SetTitle("🛡️")
	systray.SetTooltip("AegisGate Rampart — AI Security Proxy")

	m := &systrayMenu{}

	// Status section
	m.status = systray.AddMenuItem("Rampart: Starting...", "Current status")
	m.status.Disable()

	m.detections = systray.AddMenuItem("Detections: 0", "Total threats detected")
	m.detections.Disable()

	systray.AddSeparator()

	// Control section
	mStart := systray.AddMenuItem("Start", "Start the proxy")
	mStop := systray.AddMenuItem("Stop", "Stop the proxy")
	mRestart := systray.AddMenuItem("Restart", "Restart the proxy")
	m.start = mStart
	m.stop = mStop

	systray.AddSeparator()

	// Info section
	portInfo := systray.AddMenuItem(fmt.Sprintf("Port: %d", port), "Proxy port")
	portInfo.Disable()
	targetInfo := systray.AddMenuItem(fmt.Sprintf("Targets: %d", targets), "Monitored AI API endpoints")
	targetInfo.Disable()

	systray.AddSeparator()

	// Quit
	mQuit := systray.AddMenuItem("Quit", "Quit AegisGate Rampart")

	// Forward native clicks onto the action channel.
	go func() {
		for {
			select {
			case <-mStart.ClickedCh:
				b.actCh <- actionStart
			case <-mStop.ClickedCh:
				b.actCh <- actionStop
			case <-mRestart.ClickedCh:
				b.actCh <- actionRestart
			case <-mQuit.ClickedCh:
				b.actCh <- actionQuit
			}
		}
	}()

	return m
}

func (b *systrayBackend) actions() <-chan action { return b.actCh }

func (b *systrayBackend) setIcon(data []byte) { systray.SetIcon(data) }

// SetIconFromBytes sets the native tray icon from raw bytes.
func SetIconFromBytes(data []byte) { systray.SetIcon(data) }
