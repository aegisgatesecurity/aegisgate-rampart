// SPDX-License-Identifier: Apache-2.0
// Real assertion-based tests for the tray core state machine using a fake
// backend and fake menu UI — no display server required.

package tray

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeMenu records every UI mutation for assertion.
type fakeMenu struct {
	mu           sync.Mutex
	statusTitles []string
	detectTitles []string
	startEnabled []bool
	stopEnabled  []bool
}

func (m *fakeMenu) setStatusTitle(s string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusTitles = append(m.statusTitles, s)
}
func (m *fakeMenu) setDetectionsTitle(s string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.detectTitles = append(m.detectTitles, s)
}
func (m *fakeMenu) setStartEnabled(b bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.startEnabled = append(m.startEnabled, b)
}
func (m *fakeMenu) setStopEnabled(b bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopEnabled = append(m.stopEnabled, b)
}

// fakeBackend drives the core like the systray backend would.
type fakeBackend struct {
	menu       *fakeMenu
	actCh      chan action
	quitCalled bool
	runErr     error
	onReadyFn  func()
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{menu: &fakeMenu{}, actCh: make(chan action, 8)}
}

func (b *fakeBackend) run(onReady, onExit func()) error {
	if b.onReadyFn != nil {
		b.onReadyFn()
	}
	if b.runErr == nil {
		onReady()
	}
	onExit()
	return b.runErr
}
func (b *fakeBackend) quit()                              { b.quitCalled = true }
func (b *fakeBackend) buildMenu(port, targets int) menuUI { return b.menu }
func (b *fakeBackend) actions() <-chan action             { return b.actCh }
func (b *fakeBackend) setIcon(data []byte)                {}

func newTestTray(b *fakeBackend) *Tray {
	t := New(Config{Port: 9090, Targets: 3})
	t.setBackend(b)
	return t
}

func TestTray_OnReadyInitializesRunning(t *testing.T) {
	b := newFakeBackend()
	tr := newTestTray(b)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := tr.Run(ctx, cancel); err != nil {
		t.Fatalf("Run with fake backend: %v", err)
	}
	if !tr.IsRunning() {
		t.Fatal("onReady must set the tray to running")
	}
	b.menu.mu.Lock()
	defer b.menu.mu.Unlock()
	if len(b.menu.statusTitles) == 0 || b.menu.statusTitles[len(b.menu.statusTitles)-1] != "🛡️ Rampart: Active" {
		t.Fatalf("expected active status title, got %v", b.menu.statusTitles)
	}
	if len(b.menu.startEnabled) == 0 || b.menu.startEnabled[len(b.menu.startEnabled)-1] {
		t.Fatal("Start must be disabled while running")
	}
	if len(b.menu.stopEnabled) == 0 || !b.menu.stopEnabled[len(b.menu.stopEnabled)-1] {
		t.Fatal("Stop must be enabled while running")
	}
}

func TestTray_RunBackendError(t *testing.T) {
	b := newFakeBackend()
	b.runErr = errors.New("no display")
	tr := newTestTray(b)
	err := tr.Run(context.Background(), func() {})
	if err == nil || err.Error() != "no display" {
		t.Fatalf("Run must propagate backend error, got %v", err)
	}
	// onReady must not have run, so the tray is not running.
	if tr.IsRunning() {
		t.Fatal("tray must not be running when the backend fails to start")
	}
}

func TestTray_StubBackendContinuesHeadless(t *testing.T) {
	tr := New(Config{Port: 1, Targets: 1})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Run(ctx, cancel) }()

	// The stub backend cannot start a native event loop; Run must NOT
	// return early — that killed headless daemons (founder bug 2026-12-07).
	select {
	case err := <-done:
		t.Fatalf("stub Run returned early with %v — daemon would exit headless", err)
	case <-time.After(250 * time.Millisecond):
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run must return nil after headless continuation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after context cancellation")
	}

	// The sentinel stays exported so callers can detect the headless stub.
	if want := "system tray support not compiled in"; !contains(ErrTrayUnavailable.Error(), want) {
		t.Fatalf("stub error = %q, want it to mention %q", ErrTrayUnavailable.Error(), want)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestTray_ApplyActions(t *testing.T) {
	for _, tc := range []struct {
		name       string
		a          action
		running    bool
		wantRun    bool
		wantQuit   bool
		wantCancel bool
	}{
		{name: "start", a: actionStart, running: false, wantRun: true},
		{name: "stop", a: actionStop, running: true, wantRun: false},
		{name: "restart while running", a: actionRestart, running: true, wantRun: true},
		{name: "quit", a: actionQuit, running: true, wantRun: true, wantQuit: true, wantCancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeBackend()
			tr := newTestTray(b)
			tr.ui = b.menu // wire UI without the loop
			tr.running = tc.running
			_ = context.Background()
			tr.ctx, tr.cancel = context.WithCancel(context.Background())
			quit := tr.applyAction(tc.a)
			if quit != tc.wantQuit {
				t.Fatalf("applyAction(%v) quit = %v, want %v", tc.a, quit, tc.wantQuit)
			}
			if tr.IsRunning() != tc.wantRun {
				t.Fatalf("after applyAction(%v): running = %v, want %v", tc.a, tr.IsRunning(), tc.wantRun)
			}
			if tc.wantCancel {
				select {
				case <-tr.ctx.Done():
				default:
					t.Fatal("cancel func must be invoked on quit action")
				}
			}
			if tc.wantQuit != b.quitCalled {
				t.Fatalf("backend quit called = %v, want %v", b.quitCalled, tc.wantQuit)
			}
		})
	}
}

func TestTray_ApplyQuitCancelsContext(t *testing.T) {
	b := newFakeBackend()
	tr := newTestTray(b)
	tr.ui = b.menu
	ctx, cancel := context.WithCancel(context.Background())
	tr.ctx = ctx
	tr.cancel = cancel
	if quit := tr.applyAction(actionQuit); !quit {
		t.Fatal("quit action must terminate the menu loop")
	}
	select {
	case <-ctx.Done():
		// expected: daemon context cancelled on tray quit
	default:
		t.Fatal("cancel func must be invoked on quit action")
	}
}

func TestTray_HandleMenuLoop(t *testing.T) {
	b := newFakeBackend()
	tr := newTestTray(b)
	ctx, cancel := context.WithCancel(context.Background())
	tr.ctx = ctx
	tr.cancel = cancel
	tr.ui = b.menu
	done := make(chan struct{})
	go func() { tr.handleMenu(); close(done) }()

	b.actCh <- actionStop
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && tr.IsRunning() {
		time.Sleep(time.Millisecond)
	}
	if tr.IsRunning() {
		t.Fatal("stop action via handleMenu loop must stop the tray")
	}

	// Context cancellation must end the loop.
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleMenu did not exit on context cancellation")
	}
}

func TestTray_Detections(t *testing.T) {
	b := newFakeBackend()
	tr := newTestTray(b)
	tr.ui = b.menu

	tr.UpdateDetections(7)
	if tr.detectionCount != 7 {
		t.Fatalf("detectionCount = %d, want 7", tr.detectionCount)
	}
	tr.IncrementDetections()
	if tr.detectionCount != 8 {
		t.Fatalf("after increment detectionCount = %d, want 8", tr.detectionCount)
	}
	b.menu.mu.Lock()
	defer b.menu.mu.Unlock()
	if len(b.menu.detectTitles) != 2 {
		t.Fatalf("expected 2 detection title updates, got %v", b.menu.detectTitles)
	}
	if b.menu.detectTitles[0] != "Detections: 7" || b.menu.detectTitles[1] != "Detections: 8" {
		t.Fatalf("detection titles = %v", b.menu.detectTitles)
	}
}

func TestTray_UINilSafeBeforeReady(t *testing.T) {
	tr := New(Config{})
	// No UI wired yet: state methods must not panic.
	tr.SetRunning(true)
	tr.UpdateDetections(5)
	tr.IncrementDetections()
	if !tr.IsRunning() || tr.detectionCount != 6 {
		t.Fatalf("state must update even without UI: running=%v count=%d", tr.IsRunning(), tr.detectionCount)
	}
}

func TestTray_SetIconFromBytes(t *testing.T) {
	b := newFakeBackend()
	tr := newTestTray(b)
	tr.SetIconFromBytes([]byte{1, 2, 3}) // fake backend accepts without panic
}

func TestTray_PackageSetIconFromBytes(t *testing.T) {
	// Default (stub) build: no-op; must not panic.
	SetIconFromBytes([]byte{0x89})
}

func TestTray_EnsureRunning(t *testing.T) {
	EnsureRunning() // no-op by contract; exists for build systems
}

func TestTray_StubBackendSurface(t *testing.T) {
	b := newBackend() // stub backend in default builds
	if m := b.buildMenu(9090, 3); m != nil {
		t.Fatal("stub buildMenu must return a nil menuUI (no native menu exists)")
	}
	if ch := b.actions(); ch == nil {
		t.Fatal("stub actions channel must still be non-nil for select safety")
	}
	b.setIcon([]byte{0x1}) // no-op; must not panic
	b.quit()               // no-op; must not panic
}

func TestTray_HandleMenuLoopQuitsOnQuitAction(t *testing.T) {
	b := newFakeBackend()
	tr := newTestTray(b)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr.ctx, tr.cancel = ctx, cancel
	tr.ui = b.menu
	done := make(chan struct{})
	go func() { tr.handleMenu(); close(done) }()
	b.actCh <- actionQuit
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleMenu must exit after a Quit action")
	}
	select {
	case <-ctx.Done():
	default:
		t.Fatal("quit action must cancel the daemon context")
	}
	if !b.quitCalled {
		t.Fatal("quit action must call backend quit")
	}
}
