package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"

	"github.com/aegisgatesecurity/aegisgate-rampart/internal/autostart"
	"github.com/aegisgatesecurity/aegisgate-rampart/internal/catrust"
	"github.com/aegisgatesecurity/aegisgate-rampart/internal/platform"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/config"
	"github.com/aegisgatesecurity/aegisgate-rampart/pkg/proxy"
)

var (
	versionFlag            = "dev"
	daemonFlag             = flag.Bool("daemon", false, "Run as background daemon with system tray notifications")
	portFlag               = flag.Int("port", 8080, "Local proxy port")
	bindFlag               = flag.String("bind", "", "Bind address (default: 127.0.0.1, use 0.0.0.0 for Docker)")
	configDirFlag          = flag.String("config", "", "Configuration directory path")
	platformFlag           = flag.String("platform-url", "", "Optional Platform backend URL for telemetry")
	platformKeyFlag        = flag.String("platform-api-key", "", "API key for Platform authentication")
	verboseFlag            = flag.Bool("v", false, "Verbose output")
	trustFlag              = flag.Bool("trust", false, "Install CA certificate into system trust store")
	autostartFlag          = flag.Bool("autostart", false, "Configure auto-start on boot")
	noAutostartFlag        = flag.Bool("no-autostart", false, "Remove auto-start configuration")
	statusFlag             = flag.Bool("status", false, "Show current status and exit")
	rateLimitFlag          = flag.Int("rate-limit", 0, "Rate limit (requests/second, 0=default)")
	blockFlag              = flag.Bool("block", false, "Enable block mode (actively block detected threats)")
	modeFlag               = flag.String("mode", "", "Operating mode: monitor (log only) or block (active blocking)")
	pprofFlag              = flag.String("pprof", "", "Enable pprof debug server (e.g., 'localhost:6060'), empty = disabled")
	caKeyPassphraseFlag    = flag.String("ca-key-passphrase", "", "Passphrase for encrypting the CA private key at rest")
	auditKeyPassphraseFlag = flag.String("audit-key-passphrase", "", "Passphrase for encrypting audit logs at rest")
	anonymizedMetricsFlag  = flag.Bool("anonymized-metrics", false, "Enable privacy-preserving anonymized metrics (opt-in)")
	metricsEndpointFlag    = flag.String("metrics-endpoint", "", "Custom endpoint for anonymized metrics (default: https://rampart.aegisgatesecurity.io/metrics)")
)

func main() {
	flag.Parse()

	if flag.Arg(0) == "version" {
		fmt.Printf("aegisgate-rampart %s\n", versionFlag)
		os.Exit(0)
	}

	// Handle one-shot commands before starting proxy
	if handleOneShotFlags() {
		return
	}

	// Handle subcommands
	if len(flag.Args()) > 0 {
		if err := runSubcommand(flag.Arg(0), flag.Args()[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if err := runProxy(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// handleOneShotFlags runs the flag-driven one-shot commands (--trust,
// --autostart, --no-autostart, --status). Returns true when one ran and
// the process should exit. Extracted from main so the wiring is
// unit-testable.
func handleOneShotFlags() bool {
	if *trustFlag {
		handleTrust()
		return true
	}
	if *autostartFlag {
		handleAutoStart(true)
		return true
	}
	if *noAutostartFlag {
		handleAutoStart(false)
		return true
	}
	if *statusFlag {
		handleStatus()
		return true
	}
	return false
}

// runProxy loads the config, applies the CLI flags, and starts the proxy
// (foreground or daemon). Extracted from main so the config assembly and
// mode selection are unit-testable.
func runProxy() error {
	cfg, err := config.Load(*configDirFlag)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	if err := applyFlagsToConfig(cfg); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if *daemonFlag {
		runDaemon(ctx, cancel, cfg)
	} else {
		runForeground(ctx, cancel, cfg)
	}
	return nil
}

// runSubcommand dispatches a named CLI subcommand. Extracted from main so
// the full dispatch table is unit-testable without os.Exit.
func runSubcommand(name string, args []string) error {
	switch name {
	case "decrypt-audit":
		handleDecryptAudit(args)
		return nil
	case "generate-passphrase":
		handleGeneratePassphrase(args)
		return nil
	case "verify":
		return runVerify(args)
	case "config-hash":
		return runConfigHash(args)
	case "config-verify":
		return runConfigVerify(args)
	case "config-check":
		return runConfigCheck(args)
	case "webhook":
		return runWebhookCmd(args)
	case "llm":
		return runLLMList(args)
	case "scan":
		return runScan(args)
	case "cosign":
		return runCosignCmd(args)
	case "audit":
		return runAuditCmd(args)
	default:
		return fmt.Errorf("unknown subcommand: %s", name)
	}
}

// applyFlagsToConfig overlays command-line flags onto the loaded config.
// Extracted from main so flag-to-config wiring is unit-testable; the mode
// validation returns an error instead of calling os.Exit.
func applyFlagsToConfig(cfg *config.Config) error {
	if *portFlag != 0 {
		cfg.ProxyPort = *portFlag
	}
	if *bindFlag != "" {
		cfg.BindAddr = *bindFlag
	}
	if *platformFlag != "" {
		cfg.PlatformURL = *platformFlag
	}
	if *platformKeyFlag != "" {
		cfg.PlatformKey = *platformKeyFlag
	}
	if *rateLimitFlag > 0 {
		cfg.RateLimitRPS = *rateLimitFlag
	}
	if *daemonFlag {
		cfg.DaemonMode = true
	}
	if *verboseFlag {
		cfg.Verbose = true
	}

	// Block mode: --block is a shorthand for --mode=block
	if *blockFlag {
		cfg.Mode = config.ModeBlock
	}
	if *modeFlag != "" {
		cfg.Mode = *modeFlag
	}
	// Validate mode
	if cfg.Mode != config.ModeMonitor && cfg.Mode != config.ModeBlock {
		return fmt.Errorf("invalid mode %q (use \"monitor\" or \"block\")", cfg.Mode)
	}

	// Configure pprof debug server if requested
	if *pprofFlag != "" {
		cfg.PprofAddr = *pprofFlag
	}

	// CA key passphrase: encrypt the CA private key at rest
	if *caKeyPassphraseFlag != "" {
		cfg.CAKeyPassphrase = *caKeyPassphraseFlag
	}

	// Audit log encryption: encrypt audit logs at rest
	if *auditKeyPassphraseFlag != "" {
		cfg.AuditKeyPassphrase = *auditKeyPassphraseFlag
	}

	// Anonymized metrics: opt-in privacy-preserving telemetry
	if *anonymizedMetricsFlag {
		cfg.AnonymizedMetrics = true
		if *metricsEndpointFlag != "" {
			cfg.MetricsEndpoint = *metricsEndpointFlag
		}
	}
	return nil
}

// runForeground runs the proxy in foreground mode (terminal output).
func runForeground(ctx context.Context, cancel context.CancelFunc, cfg *config.Config) {
	p, err := proxy.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error initializing proxy: %v\n", err)
		os.Exit(1)
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, shutdownSignals()...)

	// SIGHUP: hot-reload configuration
	reloadSig := reloadSignal()
	reloadChan := make(chan os.Signal, 1)
	if reloadSig != nil {
		signal.Notify(reloadChan, reloadSig)
	}

	go func() {
		defer func() {
			signal.Stop(sigChan)
			if reloadSig != nil {
				signal.Stop(reloadChan)
			}
		}()
		for {
			select {
			case <-sigChan:
				fmt.Println("\nShutting down...")
				cancel()
				p.Shutdown()
				return
			case <-reloadChan:
				fmt.Println("SIGHUP received, reloading configuration...")
				configPath := config.ConfigPath()
				newCfg, err := config.Load(configPath)
				if err != nil {
					log.Printf("rampart: reload failed: %v", err)
					continue
				}
				p.ReloadConfig(newCfg)
			case <-ctx.Done():
				// Stop watching when the run context is cancelled: a leaked
				// watcher would keep receiving process signals (and printing
				// to stdout) long after runForeground returned.
				return
			}
		}
	}()

	fmt.Printf("aegisgate-rampart starting on :%d\n", cfg.ProxyPort)
	modeLabel := "MONITOR"
	if cfg.Mode == config.ModeBlock {
		modeLabel = "BLOCK"
	}
	fmt.Printf("Mode: %s (detections %s)\n", modeLabel, map[bool]string{true: "will be blocked", false: "logged only"}[cfg.Mode == config.ModeBlock])
	if cfg.CAKeyPassphrase == "" {
		fmt.Fprintln(os.Stderr, "WARNING: CA private key stored unencrypted on disk. Use --ca-key-passphrase for enhanced security.")
	}
	if cfg.AuditKeyPassphrase == "" {
		fmt.Fprintln(os.Stderr, "WARNING: Audit logs stored unencrypted. Use --audit-key-passphrase for enhanced security.")
	} else {
		fmt.Println("Audit logs: encrypted at rest (ChaCha20-Poly1305)")
	}
	if cfg.AnonymizedMetrics {
		fmt.Println("Anonymized metrics: enabled (privacy-preserving telemetry)")
	}
	fmt.Println("Press Ctrl+C to stop")

	if err := p.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "proxy error: %v\n", err)
		os.Exit(1)
	}
}

// runDaemon runs the proxy in daemon mode (system tray + notifications).
func runDaemon(ctx context.Context, cancel context.CancelFunc, cfg *config.Config) {
	pidFile := filepath.Join(getConfigDir(), "rampart.pid")

	// Check if already running
	if running, pid := IsRunning(pidFile); running {
		fmt.Fprintf(os.Stderr, "rampart: already running (PID %d)\n", pid)
		fmt.Fprintf(os.Stderr, "Use 'kill %d' or 'rampart --no-autostart' to stop it.\n", pid)
		os.Exit(1)
	}

	d := NewDaemon(cfg)

	go func() {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, shutdownSignals()...)
		<-sigChan
		log.Printf("rampart: Received shutdown signal")
		cancel()
	}()

	log.Printf("aegisgate-rampart starting in daemon mode on :%d", cfg.ProxyPort)

	if err := d.Run(ctx, cancel); err != nil {
		log.Fatalf("daemon error: %v", err)
	}
}

// getConfigDir returns the operator-selected configuration directory path,
// honoring the --config flag; falls back to the platform default when unset.
// (Found by the Cluster B coverage climb: webhook/status commands previously
// ignored the flag entirely, silently operating on the platform default.)
func getConfigDir() string {
	if *configDirFlag != "" {
		return *configDirFlag
	}
	return platform.ConfigDir()
}

// handleTrust handles the --trust flag: install CA cert into system trust store.
// PQC Phase 4: installs every existing Rampart CA (classical + ML-DSA-65) so
// both capable and legacy clients can verify MITM leafs.
// Trust-operation seams: unit tests stub these to avoid touching the real
// OS trust store (on CI runners, certutil/trust-store commands can block
// indefinitely — the Windows leg hung for its full 10m timeout through the
// real path). Production always uses the catrust functions.
var (
	catrustCheckAll = catrust.CheckTrustAll
	catrustSetupAll = catrust.SetupTrustAll
)

func handleTrust() {
	paths := catrust.ExistingCACertPaths()
	if len(paths) == 0 {
		fmt.Printf("No CA certificates found at %s — run rampart first to generate them.\n", catrust.DefaultCACertPath())
		return
	}

	statuses, allTrusted := catrustCheckAll(paths)
	for _, status := range statuses {
		fmt.Printf("CA Certificate: %s\n", status.CertPath)
		fmt.Printf("Platform: %s\n", status.Platform)
		fmt.Printf("Trusted: %v\n", status.Trusted)
		fmt.Printf("Status: %s\n\n", status.Message)
	}

	if allTrusted {
		fmt.Println("✅ All CA certificates are already trusted. No action needed.")
		return
	}

	results, _ := catrustSetupAll(paths)
	for _, result := range results {
		if result.Success {
			fmt.Printf("✅ %s\n", result.Message)
		} else {
			fmt.Printf("❌ %s\n", result.Message)
			fmt.Printf("\n%s", catrust.GetInstructions(catrust.DefaultCACertPath()))
		}
	}
}

// handleAutoStart handles the --autostart and --no-autostart flags.
func handleAutoStart(enable bool) {
	if err := runAutoStart(enable); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// runAutoStart configures or removes auto-start. Extracted from
// handleAutoStart so error paths are unit-testable without os.Exit.
func runAutoStart(enable bool) error {
	execPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("could not determine executable path: %w", err)
	}
	mgr := autostart.New(execPath)
	if enable {
		if err := mgr.Enable(); err != nil {
			return err
		}
		fmt.Printf("✅ Auto-start enabled on %s\n", runtime.GOOS)
		if runtime.GOOS == "windows" {
			fmt.Printf("   Registry entry created at HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n")
		}
	} else {
		if err := mgr.Disable(); err != nil {
			return err
		}
		fmt.Printf("✅ Auto-start disabled on %s\n", runtime.GOOS)
	}
	return nil
}

// handleStatus handles the --status flag: show proxy status and trust status.
func handleStatus() {
	paths := catrust.ExistingCACertPaths()
	statuses, allTrusted := catrustCheckAll(paths)

	fmt.Printf("AegisGate Rampart Status\n")
	fmt.Printf("========================\n")
	if len(paths) == 0 {
		fmt.Printf("CA Certificate: none found (run rampart to generate)\n")
	} else {
		for i, trustStatus := range statuses {
			fmt.Printf("CA Certificate [%d]: %s\n", i+1, trustStatus.CertPath)
			fmt.Printf("CA Trusted [%d]: %v\n", i+1, trustStatus.Trusted)
			fmt.Printf("Platform: %s\n", trustStatus.Platform)
		}
		if !allTrusted {
			fmt.Printf("Trust incomplete — run 'rampart --trust' to install all CA certificates.\n")
		}
	}

	pidFile := filepath.Join(getConfigDir(), "rampart.pid")
	if running, pid := IsRunning(pidFile); running {
		fmt.Printf("Daemon: running (PID %d)\n", pid)
	} else {
		fmt.Printf("Daemon: not running\n")
	}

	execPath, _ := os.Executable()
	mgr := autostart.New(execPath)
	fmt.Printf("Auto-start: %v\n", mgr.IsEnabled())
}
