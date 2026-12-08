// SPDX-License-Identifier: Apache-2.0
//go:build !tray

// =========================================================================
// AegisGate Rampart - System Tray (headless-safe stub backend)
// =========================================================================
// Default backend used when the binary is built without -tags tray
// (CI, servers, headless environments). Run returns a clear error that the
// daemon logs and continues past — identical observable behavior to a
// headless machine where the native systray event loop cannot start.
// =========================================================================

package tray

import "errors"

// errTrayUnavailable is returned by the stub backend's Run.
var errTrayUnavailable = errors.New("system tray support not compiled in (rebuild with -tags tray)")

// stubBackend implements backend as a no-op.
type stubBackend struct {
	actCh chan action
}

func newBackend() backend {
	return &stubBackend{actCh: make(chan action)}
}

func (b *stubBackend) run(onReady, onExit func()) error { return errTrayUnavailable }
func (b *stubBackend) quit()                            {}
func (b *stubBackend) buildMenu(port, targets int) menuUI {
	return nil
}
func (b *stubBackend) actions() <-chan action { return b.actCh }
func (b *stubBackend) setIcon(data []byte)    {}

// SetIconFromBytes is a no-op without the tray build tag.
func SetIconFromBytes(data []byte) {}
