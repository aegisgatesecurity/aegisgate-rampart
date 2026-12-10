// SPDX-License-Identifier: Apache-2.0
// Provenance: Forge hygiene sweep (queue task 6, MEDIUM #9). The updater's
// Run loop used to discard every CheckForUpdates error with `_, _ =`, so a
// permanently broken updater failed silently and forever. Failures must now be
// surfaced through logUpdateCheckFailure, rate-limited so the loop cannot spam
// the log. Each test swaps the relevant seam and asserts the concrete outcome.

package updater

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// captureUpdateCheckFailures swaps logUpdateCheckFailure for a test-local
// recorder and restores the default hook on cleanup.
func captureUpdateCheckFailures(t *testing.T) *[]error {
	t.Helper()
	var errs []error
	orig := logUpdateCheckFailure
	logUpdateCheckFailure = func(err error) { errs = append(errs, err) }
	t.Cleanup(func() { logUpdateCheckFailure = orig })
	return &errs
}

func TestNoteCheckFailure_RateLimited(t *testing.T) {
	errs := captureUpdateCheckFailures(t)

	c := New(&config.Config{}, "0.5.0")
	if defaultFailureLogInterval <= 0 {
		t.Fatalf("defaultFailureLogInterval must be positive, got %v", defaultFailureLogInterval)
	}

	// The first failure is always surfaced; repeats inside the rate-limit
	// window are suppressed.
	for i := 0; i < 5; i++ {
		c.noteCheckFailure(errors.New("github unreachable"))
	}
	if len(*errs) != 1 {
		t.Fatalf("rate limiting must surface exactly 1 of 5 failures, got %d", len(*errs))
	}
	if !strings.Contains((*errs)[0].Error(), "github unreachable") {
		t.Errorf("surfaced failure must carry the cause, got %q", (*errs)[0].Error())
	}

	// Once the window has elapsed, the next failure is surfaced again.
	c.lastFailureLog = time.Now().Add(-2 * defaultFailureLogInterval)
	c.noteCheckFailure(errors.New("github api changed"))
	if len(*errs) != 2 {
		t.Fatalf("failure after the window elapsed must be surfaced again, got %d total", len(*errs))
	}
	if !strings.Contains((*errs)[1].Error(), "github api changed") {
		t.Errorf("second surfaced failure must carry its own cause, got %q", (*errs)[1].Error())
	}
}

func TestRun_SurfacesCheckForUpdatesFailures(t *testing.T) {
	errs := captureUpdateCheckFailures(t)

	// Make every update check fail deterministically, without network access.
	origFetch := getLatestReleaseFn
	getLatestReleaseFn = func(*Checker, context.Context) (*GitHubRelease, error) {
		return nil, errors.New("github releases endpoint unreachable")
	}
	t.Cleanup(func() { getLatestReleaseFn = origFetch })

	c := New(&config.Config{}, "0.5.0")
	c.SetCheckInterval(20 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()

	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not shut down after context cancellation")
	}

	if len(*errs) == 0 {
		t.Fatal("Run must surface CheckForUpdates failures; none were logged")
	}
	// The default rate-limit window suppresses repeats within the run.
	if len(*errs) != 1 {
		t.Fatalf("expected exactly 1 rate-limited failure log, got %d", len(*errs))
	}
	if !strings.Contains((*errs)[0].Error(), "github releases endpoint unreachable") {
		t.Errorf("surfaced failure must carry the cause, got %q", (*errs)[0].Error())
	}
}

func TestRun_SuccessfulCheckDoesNotLogFailure(t *testing.T) {
	errs := captureUpdateCheckFailures(t)

	// Every check succeeds deterministically, without network access.
	origFetch := getLatestReleaseFn
	getLatestReleaseFn = func(*Checker, context.Context) (*GitHubRelease, error) {
		return &GitHubRelease{TagName: "v9.9.9"}, nil
	}
	t.Cleanup(func() { getLatestReleaseFn = origFetch })

	c := New(&config.Config{}, "0.5.0")
	c.SetNotifyEnabled(false)
	c.SetCheckInterval(20 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not shut down after context cancellation")
	}

	if len(*errs) != 0 {
		t.Fatalf("successful checks must not surface failures, got %v", *errs)
	}
}

func TestDefaultUpdateCheckFailureHook_WritesToStderr(t *testing.T) {
	// The default logUpdateCheckFailure hook feeds the internal logging shim,
	// which writes "[severity] type: message" to os.Stderr at call time.
	// This pins the default wiring end-to-end (hook → shim → stderr).
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	t.Cleanup(func() {
		os.Stderr = orig
		_ = r.Close()
	})

	logUpdateCheckFailure(errors.New("probe update-check failure"))
	_ = w.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	for _, want := range []string{"updater", "medium", "probe update-check failure"} {
		if !strings.Contains(got, want) {
			t.Fatalf("stderr output %q must contain %q", got, want)
		}
	}
}
