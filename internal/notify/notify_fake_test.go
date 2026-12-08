// SPDX-License-Identifier: Apache-2.0
// Shared fake for the Notifier seam. Founder ruling 2026-12-07: NO test may
// reach a real OS notification surface (D-Bus via notify-send, AppleScript,
// Win32 toast). Tests inject a fakeRunner / fakeBeeep and assert on the
// calls they capture — the real command paths are never executed in tests.
package notify

import "sync"

// fakeCall is a single captured OS-command invocation.
type fakeCall struct {
	Name string
	Args []string
}

// fakeRunner captures command invocations instead of executing them.
type fakeRunner struct {
	mu    sync.Mutex
	calls []fakeCall
	err   error
}

func (f *fakeRunner) run(name string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fakeCall{Name: name, Args: append([]string{}, args...)})
	return f.err
}

func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeRunner) last() fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return fakeCall{}
	}
	return f.calls[len(f.calls)-1]
}

// fakeBeeep captures beeep (Windows toast / fallback) notifications.
type fakeBeeep struct {
	mu      sync.Mutex
	titles  []string
	bodies  []string
	icons   []any
	err     error
	capture func(title, body string, icon any) error
}

func (f *fakeBeeep) notify(title, body string, icon any) error {
	f.mu.Lock()
	f.titles = append(f.titles, title)
	f.bodies = append(f.bodies, body)
	f.icons = append(f.icons, icon)
	capture := f.capture
	err := f.err
	f.mu.Unlock()
	if capture != nil {
		return capture(title, body, icon)
	}
	return err
}

// installBeeepFake swaps the package beeepNotify seam for the test's
// duration. Always defer the returned restore.
func installBeeepFake(fb *fakeBeeep) (restore func()) {
	saved := beeepNotify
	beeepNotify = fb.notify
	return func() { beeepNotify = saved }
}

// newCapturing builds an enabled notifier whose OS commands are captured by
// the returned fake runner — Send on it can never reach a real desktop.
func newCapturing(icon string) (*desktopNotifier, *fakeRunner) {
	fr := &fakeRunner{}
	return newWithRunner(icon, fr.run), fr
}
