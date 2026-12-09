// SPDX-License-Identifier: Apache-2.0
// AegisGate Rampart — Enterprise Feature Gating
//
// Gates enterprise features behind Platform connection.
// Free users get core power-user features.
// Platform users get enterprise capabilities.

package enterprise

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/platform"
)

// Gate controls access to enterprise features.
type Gate struct {
	mu          sync.RWMutex
	platformURL string
	apiToken    string
	isConnected bool
	configPath  string
}

// Global gate instance.
var defaultGate *Gate

func init() {
	defaultGate = &Gate{
		configPath: getConfigPath(),
	}
	// Load existing connection config.
	// HIGH-FIX (hygiene #4): a corrupt/unreadable config must never be
	// silently treated as "not connected" — surface the load failure.
	if err := defaultGate.loadConfig(); err != nil {
		log.Printf("enterprise gate: loading connection config %s failed: %v — treating as not connected", defaultGate.configPath, err)
	}
}

// PlatformConfig holds Platform connection settings.
type PlatformConfig struct {
	URL      string `json:"url"`
	APIToken string `json:"api_token"`
}

// IsEnabled checks if an enterprise feature is available.
func IsEnabled(feature string) bool {
	return defaultGate.IsEnabled(feature)
}

// IsEnabled checks if an enterprise feature is available.
func (g *Gate) IsEnabled(feature string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()

	// Core features always enabled
	coreFeatures := map[string]bool{
		"lsp":        true,
		"proxy":      true,
		"webhooks":   true,
		"ml":         true,
		"audit_tail": true,
		"llm":        true,
		"scan":       true,
	}

	if coreFeatures[feature] {
		return true
	}

	// Enterprise features require Platform connection
	if !g.isConnected {
		return false
	}

	// Connected to Platform, enterprise features enabled
	enterpriseFeatures := map[string]bool{
		"audit_search":   true,
		"cosign":         true,
		"memory_zeroing": true,
		"encryption":     true,
		"compliance":     true,
		"siem":           true,
		"sso":            true,
	}

	return enterpriseFeatures[feature]
}

// Connect establishes connection to Platform.
func Connect(url, token string) error {
	return defaultGate.Connect(url, token)
}

// Connect establishes connection to Platform.
func (g *Gate) Connect(url, token string) error {
	// Test connection first
	if err := testConnection(url, token); err != nil {
		return fmt.Errorf("connection test failed: %w", err)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	g.platformURL = url
	g.apiToken = token
	g.isConnected = true

	// Save config
	return g.saveConfig()
}

// Disconnect removes Platform connection.
func Disconnect() error {
	return defaultGate.Disconnect()
}

// Disconnect removes Platform connection.
func (g *Gate) Disconnect() error {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.platformURL = ""
	g.apiToken = ""
	g.isConnected = false

	// Remove config
	if err := os.Remove(g.configPath); err != nil && !os.IsNotExist(err) {
		return err
	}

	return nil
}

// Status returns connection status.
func Status() (bool, string) {
	return defaultGate.Status()
}

// Status returns connection status.
func (g *Gate) Status() (bool, string) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	if g.isConnected {
		return true, g.platformURL
	}
	return false, ""
}

// GetConfigPath returns the config file path.
func GetConfigPath() string {
	return defaultGate.configPath
}

func (g *Gate) loadConfig() error {
	data, err := os.ReadFile(g.configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // No config yet, not connected
		}
		return err
	}

	var cfg PlatformConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}

	g.platformURL = cfg.URL
	g.apiToken = cfg.APIToken
	// HIGH-10 FIX: don't auto-enable on file load — require explicit Connect()
	// to validate. Mark as pending so features check connectivity.
	g.isConnected = false

	return nil
}

func (g *Gate) saveConfig() error {
	cfg := PlatformConfig{
		URL:      g.platformURL,
		APIToken: g.apiToken,
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}

	// Ensure directory exists
	dir := filepath.Dir(g.configPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	return os.WriteFile(g.configPath, data, 0600)
}

func getConfigPath() string {
	// P7 test-isolation fix: platform.ConfigDir() honors XDG_CONFIG_HOME
	// (os.UserConfigDir); the raw os.UserHomeDir()+".config" join below
	// ignored the seam and booted the REAL ~/.config tree in tests.
	return filepath.Join(platform.ConfigDir(), "aegisgate-platform.json")
}

func testConnection(url, token string) error {
	if url == "" {
		return fmt.Errorf("url is required")
	}
	if token == "" {
		return fmt.Errorf("api token is required")
	}

	// HIGH-9/HIGH-10 FIX: require successful 200 response, not just non-401.
	// Previously, network errors returned nil (success) and any non-401
	// status was accepted — both enabled enterprise features without
	// a valid Platform connection.
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("GET", strings.TrimRight(url, "/")+"/api/v1/health", nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		// Network unreachable — do NOT accept. Require actual connectivity.
		return fmt.Errorf("cannot reach Platform at %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("invalid API token")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("platform health check failed: HTTP %d", resp.StatusCode)
	}
	return nil
}
