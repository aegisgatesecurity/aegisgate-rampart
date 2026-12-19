// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - Daemon Mode
// =========================================================================
//
// Handles daemon lifecycle: PID file, signal handling, and graceful
// startup/shutdown for background mode (--daemon flag).
//
// =========================================================================

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/notify"
	"github.com/aegisgatesecurity/aegisgate-rampart/internal/tray"
	"github.com/aegisgatesecurity/aegisgate-rampart/internal/updater"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/proxy"
)

// Daemon manages the background proxy service.
type Daemon struct {
	cfg     *config.Config
	proxy   *proxy.Proxy
	notify  notify.Notifier
	tray    *tray.Tray
	updater *updater.Checker
	pidFile string
}

// newNotifier constructs the desktop notifier. Package-level seam: tests
// substitute a fake so no test ever reaches a real OS notification surface.
var newNotifier = notify.New

// newUpdater constructs the update checker. Package-level seam: tests
// substitute a fake (or nil to disable) so no test reaches the network.
// Wired 2026-12-19: the updater package previously had no production call
// site — local builds from the pre-wiring era carried the old notification
// path, which offered a stale GitHub release over newer local trees.
var newUpdater = func(cfg *config.Config, version string) *updater.Checker {
	return updater.New(cfg, version)
}

// NewDaemon creates a new daemon instance.
func NewDaemon(cfg *config.Config) *Daemon {
	pidDir := getConfigDir()
	return &Daemon{
		cfg:     cfg,
		pidFile: filepath.Join(pidDir, "rampart.pid"),
		notify:  newNotifier(""),
		tray:    tray.New(tray.Config{Port: cfg.ProxyPort, Targets: len(cfg.Targets)}),
		updater: newUpdater(cfg, versionFlag),
	}
}

// Run starts the daemon: PID file, proxy, tray, notifications.
func (d *Daemon) Run(ctx context.Context, cancel context.CancelFunc) error {
	// Write PID file
	if err := d.writePID(); err != nil {
		return fmt.Errorf("writing PID file: %w", err)
	}
	defer d.removePID()

	// Start proxy
	p, err := proxy.New(d.cfg)
	if err != nil {
		return fmt.Errorf("initializing proxy: %w", err)
	}
	d.proxy = p

	// Start proxy in background
	go func() {
		if err := p.Start(ctx); err != nil {
			log.Printf("rampart: Proxy error: %v", err)
		}
	}()

	// Send startup notification
	_ = d.notify.SendStartup(d.cfg.ProxyPort, len(d.cfg.Targets))

	// Hook detection events into tray/notifications
	go d.watchDetections(ctx)

	// Update checker: silent unless a genuinely newer release exists. The
	// honest-version guard inside the checker silences "dev" builds, so a
	// bare go build never nags; Makefile-injected versions notify properly.
	if d.updater != nil {
		go func() {
			if _, err := d.updater.CheckForUpdates(ctx); err != nil {
				log.Printf("rampart: initial update check failed: %v", err)
			}
			d.updater.Run(ctx)
		}()
	}

	// Start system tray (blocks until quit)
	log.Printf("rampart: Starting system tray...")
	if err := d.tray.Run(ctx, cancel); err != nil {
		log.Printf("rampart: Tray error: %v", err)
	}

	return nil
}

// watchDetections polls proxy stats and sends notifications for new detections.
func (d *Daemon) watchDetections(ctx context.Context) {
	var lastCount int64
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if d.proxy == nil {
				continue
			}
			stats := d.proxy.GetStats()
			if stats.Detections > lastCount {
				newDetections := stats.Detections - lastCount
				if newDetections > 0 {
					_ = d.notify.SendDetection("AI API", int(newDetections), nil)
					d.tray.UpdateDetections(stats.Detections)
				}
				lastCount = stats.Detections
			}
		}
	}
}

// writePID writes the current process ID to the PID file.
func (d *Daemon) writePID() error {
	dir := filepath.Dir(d.pidFile)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return os.WriteFile(d.pidFile, []byte(strconv.Itoa(os.Getpid())), 0644)
}

// removePID removes the PID file.
func (d *Daemon) removePID() {
	_ = os.Remove(d.pidFile)
}

// IsRunning checks if a daemon is already running by reading the PID file.
func IsRunning(pidFile string) (bool, int) {
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return false, 0
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil {
		return false, 0
	}
	if processExists(pid) {
		return true, pid
	}
	return false, 0
}
