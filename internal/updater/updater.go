// SPDX-License-Identifier: Apache-2.0
// =========================================================================
// AegisGate Rampart - Auto-Update Checker
// =========================================================================
//
// Checks GitHub Releases for new versions and notifies users.
// Runs periodically in daemon mode.
//
// =========================================================================

package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/logging"
	"github.com/aegisgatesecurity/aegisgate-rampart/internal/notify"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
)

// logUpdateCheckFailure surfaces update-check failures (hygiene sweep MEDIUM #9).
// The Run loop used to discard every CheckForUpdates error with `_, _ =`, so a
// permanently broken updater (network outage, GitHub API change, parse errors)
// failed silently and forever without anyone noticing. Failures are now routed
// through the internal logging shim, rate-limited so the loop cannot spam.
// Tests swap this seam to assert failures are surfaced.
var logUpdateCheckFailure = func(err error) {
	logging.Record(logging.Event{
		Type:     "updater",
		Severity: logging.SeverityMedium,
		Message:  err.Error(),
	})
}

// logNotificationDrop surfaces dropped desktop notifications (hygiene sweep
// 2026-12-09 LOW #13, queue task 8a). Desktop notification failure is
// best-effort by design — the available update is still discoverable through
// other channels — so drops are logged at debug level, not medium. Tests swap
// this seam to assert a dropped notification is surfaced, not silently discarded.
var logNotificationDrop = func(err error) {
	logging.Record(logging.Event{
		Type:     "updater",
		Severity: logging.SeverityDebug,
		Message:  fmt.Sprintf("desktop notification dropped: %v", err),
	})
}

// newNotifierFn builds the desktop notifier used by sendNotification. Seam so
// tests can inject a fake notifier without touching a real OS notification
// surface (notify.Notifier contract: no test may reach D-Bus/toast/AppleScript).
var newNotifierFn = notify.New

// defaultFailureLogInterval rate-limits surfaced update-check failures: at most
// one log entry per window, no matter how short the check interval is.
const defaultFailureLogInterval = time.Hour

// getLatestReleaseFn fetches the latest release. Method-expression seam so
// tests can exercise CheckForUpdates failure paths deterministically without
// network access.
var getLatestReleaseFn = (*Checker).getLatestRelease

// GitHubRelease represents a GitHub release response
type GitHubRelease struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	PublishedAt string `json:"published_at"`
	HTMLURL     string `json:"html_url"`
	Body        string `json:"body"`
	Prerelease  bool   `json:"prerelease"`
}

// Checker checks for new releases
type Checker struct {
	cfg            *config.Config
	currentVersion string
	notifyEnabled  bool
	checkInterval  time.Duration
	lastCheck      time.Time
	lastVersion    string
	lastFailureLog time.Time
}

// New creates a new update checker
func New(cfg *config.Config, version string) *Checker {
	return &Checker{
		cfg:            cfg,
		currentVersion: version,
		notifyEnabled:  true, // Enabled by default
		checkInterval:  24 * time.Hour,
	}
}

// CheckForUpdates checks GitHub for new releases
func (c *Checker) CheckForUpdates(ctx context.Context) (*UpdateInfo, error) {
	// Honest-version guard (2026-12-19): an unparseable or placeholder
	// current version ("dev" from a bare go build) cannot be compared. The
	// old string-fallback offered the latest GitHub tag over ANY unparseable
	// local version — a stale release advertised as an update, sometimes a
	// downgrade. Silence, with a log, is the honest answer.
	if parseSemver(c.currentVersion) == nil {
		if c.lastFailureLog.IsZero() || time.Since(c.lastFailureLog) > defaultFailureLogInterval {
			log.Printf("updater: current version %q is not semver — update check disabled (build with -X main.versionFlag or the Makefile)", c.currentVersion)
			c.lastFailureLog = time.Now()
		}
		return nil, nil
	}

	// Rate limit checks
	if time.Since(c.lastCheck) < c.checkInterval {
		return nil, nil // Too soon
	}

	// Get latest release from GitHub
	release, err := getLatestReleaseFn(c, ctx)
	if err != nil {
		return nil, fmt.Errorf("checking for updates: %w", err)
	}

	c.lastCheck = time.Now()
	// A successful fetch clears the failure rate-limit window so the next
	// failure is surfaced immediately again.
	c.lastFailureLog = time.Time{}

	// Parse version
	latestVersion := strings.TrimPrefix(release.TagName, "v")
	if !isNewerVersion(c.currentVersion, latestVersion) {
		return nil, nil // Already up to date
	}

	c.lastVersion = latestVersion

	// Create update info
	info := &UpdateInfo{
		Version:     latestVersion,
		Current:     c.currentVersion,
		PublishedAt: release.PublishedAt,
		URL:         release.HTMLURL,
		Notes:       release.Body,
		Prerelease:  release.Prerelease,
	}

	// Send notification if enabled
	if c.notifyEnabled {
		c.sendNotification(info)
	}

	return info, nil
}

// releasesAPIBase is the GitHub API base URL. Seam so tests can point the
// real HTTP path at an httptest server — deterministic, no network
// (2026-12-19: the real call was only covered by accident, via a network
// call in a test that flaked on slow CI runners).
var releasesAPIBase = "https://api.github.com"

// getLatestRelease fetches the latest release from GitHub
func (c *Checker) getLatestRelease(ctx context.Context) (*GitHubRelease, error) {
	url := releasesAPIBase + "/repos/aegisgatesecurity/aegisgate-rampart/releases/latest"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	// GitHub API requires User-Agent
	req.Header.Set("User-Agent", "AegisGate-Rampart/"+c.currentVersion)
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned status %d", resp.StatusCode)
	}

	// MEDIUM-19 FIX: limit response body to prevent OOM
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB max
	if err != nil {
		return nil, err
	}

	var release GitHubRelease
	if err := json.Unmarshal(body, &release); err != nil {
		return nil, err
	}

	return &release, nil
}

// isNewerVersion checks if latest is newer than current using semver comparison.
// Both versions should be in "vX.Y.Z" or "X.Y.Z" format.
func isNewerVersion(current, latest string) bool {
	c := parseSemver(current)
	l := parseSemver(latest)
	if c == nil || l == nil {
		// Fallback to string comparison if parsing fails
		return latest > current
	}
	if l.major != c.major {
		return l.major > c.major
	}
	if l.minor != c.minor {
		return l.minor > c.minor
	}
	return l.patch > c.patch
}

// semver represents a parsed semantic version.
type semver struct {
	major, minor, patch int
}

// parseSemver extracts major.minor.patch from version strings like
// "v0.6.0", "0.6.0", "v1.2.3-beta", etc.
func parseSemver(v string) *semver {
	v = strings.TrimPrefix(v, "v")
	// Strip pre-release suffix
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil
	}
	sv := &semver{}
	var err error
	if sv.major, err = strconv.Atoi(parts[0]); err != nil {
		return nil
	}
	if sv.minor, err = strconv.Atoi(parts[1]); err != nil {
		return nil
	}
	if sv.patch, err = strconv.Atoi(parts[2]); err != nil {
		return nil
	}
	return sv
}

// sendNotification sends a system notification about the update
func (c *Checker) sendNotification(info *UpdateInfo) {
	title := "AegisGate Rampart Update Available"
	message := fmt.Sprintf("Version %s is available (you have %s)\nClick to download", info.Version, info.Current)

	// Use system notification
	n := newNotifierFn("")
	if err := n.Send(notify.Notification{
		Title:   title,
		Body:    message,
		Actions: []string{"Download: " + info.URL},
	}); err != nil {
		logNotificationDrop(err)
	}
}

// UpdateInfo contains information about an available update
type UpdateInfo struct {
	Version     string `json:"version"`
	Current     string `json:"current"`
	PublishedAt string `json:"published_at"`
	URL         string `json:"url"`
	Notes       string `json:"notes"`
	Prerelease  bool   `json:"prerelease"`
}

// Run starts the periodic update checker
func (c *Checker) Run(ctx context.Context) {
	ticker := time.NewTicker(c.checkInterval)
	defer ticker.Stop()

	// Check immediately on start
	c.checkAndUpdate(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.checkAndUpdate(ctx)
		}
	}
}

// checkAndUpdate performs one update check, surfacing failures through the
// rate-limited failure logger instead of silently discarding them (MEDIUM #9).
// A check that fails because the context was cancelled is not surfaced: that
// is normal shutdown, not a broken updater.
func (c *Checker) checkAndUpdate(ctx context.Context) {
	if _, err := c.CheckForUpdates(ctx); err != nil {
		if ctx.Err() != nil {
			return
		}
		c.noteCheckFailure(err)
	}
}

// noteCheckFailure logs an update-check failure, but at most once per
// defaultFailureLogInterval window, so a permanently broken updater (no
// network, GitHub API change) does not spam the log on every tick.
func (c *Checker) noteCheckFailure(err error) {
	now := time.Now()
	if !c.lastFailureLog.IsZero() && now.Sub(c.lastFailureLog) < defaultFailureLogInterval {
		return
	}
	c.lastFailureLog = now
	logUpdateCheckFailure(err)
}

// SetNotifyEnabled enables or disables notifications
func (c *Checker) SetNotifyEnabled(enabled bool) {
	c.notifyEnabled = enabled
}

// SetCheckInterval sets the check interval
func (c *Checker) SetCheckInterval(d time.Duration) {
	c.checkInterval = d
}

// GetLastCheck returns the last check time
func (c *Checker) GetLastCheck() time.Time {
	return c.lastCheck
}

// GetLastVersion returns the last found version
func (c *Checker) GetLastVersion() string {
	return c.lastVersion
}

// GetPlatform returns the current platform string for download URLs
func GetPlatform() string {
	os := runtime.GOOS
	arch := runtime.GOARCH
	return fmt.Sprintf("%s-%s", os, arch)
}

// GetDownloadURL returns the download URL for the current platform
func GetDownloadURL(release *GitHubRelease, version string) string {
	platform := GetPlatform()
	baseURL := "https://github.com/aegisgatesecurity/aegisgate-rampart/releases/download"

	// Map platform to asset name
	assetName := fmt.Sprintf("rampart-%s", platform)
	if platform == "windows-amd64" {
		assetName += ".exe"
	}

	return fmt.Sprintf("%s/v%s/%s", baseURL, version, assetName)
}
