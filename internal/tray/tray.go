// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - System Tray (core logic)
// =========================================================================
//
// Cross-platform system tray state machine. The systray-backed OS shell
// lives in tray_systray.go (built with -tags tray); a headless-safe stub
// backend lives in tray_stub.go. All state logic, menu-action dispatch and
// UI updates live here behind the menuUI/backend interfaces so they are
// unit-testable without a display server (fake backends in tests).
//
// Provides:
//   - Status display (running, stopped)
//   - Detection count
//   - Start/Stop/Restart controls
//   - Quit
//
// Air-gap ready: no network requests, purely local UI.
//
// =========================================================================

package tray

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"os"
)

// ErrTrayUnavailable is returned by the headless stub backend (default build,
// no -tags tray) when the native systray event loop is not compiled in.
// Tray.Run treats it as "continue headless": the daemon keeps running
// without a tray instead of exiting (founder ruling 2026-12-07 — the default
// build exited in daemon mode because the stub returned immediately).
var ErrTrayUnavailable = errors.New("system tray support not compiled in (rebuild with -tags tray)")

//go:embed rampart-shield-16.png
var defaultIconData []byte

// action enumerates the tray menu actions the user can trigger.
type action int

const (
	actionStart action = iota
	actionStop
	actionRestart
	actionQuit
)

// menuUI abstracts the systray-backed menu operations so the tray state
// logic is unit-testable without a display server.
type menuUI interface {
	setStatusTitle(title string)
	setDetectionsTitle(title string)
	setStartEnabled(enabled bool)
	setStopEnabled(enabled bool)
}

// backend abstracts the OS tray runtime: the real systray implementation
// (build tag `tray`) or the headless-safe stub.
type backend interface {
	// run starts the native event loop, invoking onReady once the menu can
	// be built, and blocks until the tray exits.
	run(onReady, onExit func()) error
	// quit terminates the native event loop.
	quit()
	// buildMenu constructs the menu and returns the controls used to
	// update it. Only called from onReady (i.e. inside run).
	buildMenu(port, targets int) menuUI
	// actions delivers user menu clicks.
	actions() <-chan action
	// setIcon pushes raw icon bytes to the native tray.
	setIcon(data []byte)
}

// Tray represents the system tray interface.
type Tray struct {
	port    int
	targets int
	ctx     context.Context
	cancel  context.CancelFunc

	ui menuUI
	bk backend

	// State
	detectionCount int64
	running        bool
}

// Config holds tray configuration.
type Config struct {
	Port    int
	Targets int
}

// New creates a new system tray instance.
func New(cfg Config) *Tray {
	return &Tray{
		port:    cfg.Port,
		targets: cfg.Targets,
		bk:      newBackend(),
	}
}

// setBackend overrides the tray backend. Test-only hook.
func (t *Tray) setBackend(b backend) { t.bk = b }

// Run starts the system tray event loop.
// This blocks until the tray is closed or the context is cancelled.
// When the backend is the headless stub (default build), the error is
// logged and Run blocks on ctx.Done() instead — the daemon continues
// headless rather than exiting.
func (t *Tray) Run(ctx context.Context, cancel context.CancelFunc) error {
	t.ctx = ctx
	t.cancel = cancel
	err := t.bk.run(t.onReady, t.onExit)
	if errors.Is(err, ErrTrayUnavailable) {
		log.Printf("rampart: %v — continuing headless (no tray UI)", err)
		<-ctx.Done()
		return nil
	}
	return err
}

// onReady wires the menu UI, sets the initial state and starts the
// menu-action loop. Invoked by the backend once the native menu exists.
func (t *Tray) onReady() {
	t.ui = t.bk.buildMenu(t.port, t.targets)
	t.SetRunning(true)
	go t.handleMenu()
}

// onExit is called when the system tray is exiting.
func (t *Tray) onExit() {
	log.Printf("rampart: System tray exiting")
}

// handleMenu processes menu item clicks until quit or context cancellation.
func (t *Tray) handleMenu() {
	for {
		select {
		case a := <-t.bk.actions():
			if t.applyAction(a) {
				return
			}
		case <-t.ctx.Done():
			t.bk.quit()
			return
		}
	}
}

// applyAction applies a menu action to the tray state. It returns true when
// the action terminates the menu loop (Quit).
func (t *Tray) applyAction(a action) bool {
	switch a {
	case actionStart:
		t.SetRunning(true)
		log.Printf("rampart: Proxy started via tray")
	case actionStop:
		t.SetRunning(false)
		log.Printf("rampart: Proxy stopped via tray")
	case actionRestart:
		t.SetRunning(false)
		t.SetRunning(true)
		log.Printf("rampart: Proxy restarted via tray")
	case actionQuit:
		log.Printf("rampart: Quit requested via tray")
		t.bk.quit()
		t.cancel()
		return true
	}
	return false
}

// SetRunning updates the tray status to running or stopped.
func (t *Tray) SetRunning(running bool) {
	t.running = running
	if t.ui == nil {
		return
	}
	if running {
		t.ui.setStatusTitle("🛡️ Rampart: Active")
		t.ui.setStartEnabled(false)
		t.ui.setStopEnabled(true)
	} else {
		t.ui.setStatusTitle("⏸️ Rampart: Stopped")
		t.ui.setStartEnabled(true)
		t.ui.setStopEnabled(false)
	}
}

// UpdateDetections updates the detection count in the tray.
func (t *Tray) UpdateDetections(count int64) {
	t.detectionCount = count
	if t.ui != nil {
		t.ui.setDetectionsTitle(fmt.Sprintf("Detections: %d", count))
	}
}

// IncrementDetections increments the detection counter.
func (t *Tray) IncrementDetections() {
	t.detectionCount++
	if t.ui != nil {
		t.ui.setDetectionsTitle(fmt.Sprintf("Detections: %d", t.detectionCount))
	}
}

// IsRunning returns whether the proxy is currently running.
func (t *Tray) IsRunning() bool {
	return t.running
}

// SetIconFromBytes sets the tray icon from file data.
func (t *Tray) SetIconFromBytes(data []byte) {
	t.bk.setIcon(data)
}

// GetDefaultIconBytes returns a proper 16x16 green shield icon as PNG bytes.
// This avoids needing external icon files for initial startup.
func GetDefaultIconBytes() []byte {
	return defaultIconData
}

// EnsureRunning is a no-op placeholder for build systems
// that need to reference the tray package even without CGO.
func EnsureRunning() {}

// Exit calls os.Exit(0) for clean daemon shutdown.
func Exit() {
	os.Exit(0)
}
