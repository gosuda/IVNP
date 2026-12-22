// Command ivnpd starts an embedded IVNP router daemon.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/state"
)

var version = "dev"

func resolvedVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		return versionFromBuildInfo(version, info.Main.Version)
	}
	return version
}

func versionFromBuildInfo(override, modVersion string) string {
	if override != "" && override != "dev" {
		return override
	}
	if modVersion != "" && modVersion != "(devel)" {
		return modVersion
	}
	return override
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ivnpd", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "ivnp.conf", "operating configuration path")
	webUIEnabled := flags.Bool("webui", true, "enable the embedded WebUI")
	webUIListen := flags.String("webui-listen", defaultWebUIListenAddress, "WebUI listen address")
	webUIAuth := flags.Bool("webui-auth", true, "require authentication for non-loopback or proxied WebUI access")
	webUIToken := flags.String("webui-token", "", "WebUI bearer token (overrides IVNPD_WEBUI_TOKEN)")
	webUIAllowedHosts := flags.String("webui-allowed-hosts", "", "comma-separated public Host names allowed for reverse-proxied WebUI access")
	webUIRemoteWrite := flags.Bool("webui-remote-write", false, "allow WebUI configuration writes and restarts from non-loopback or proxied clients")
	webUIShowPeers := flags.Bool("webui-show-peers", false, "expose peer router identities for non-loopback or proxied WebUI clients")
	httpProxyEnabled := flags.Bool("http-proxy", true, "override [http_proxy] enabled (default :4444)")
	socks5Enabled := flags.Bool("socks5", false, "override [socks5] enabled (default :4447)")
	dataDir := flags.String("data-dir", "", "override data directory")
	logLevel := flags.String("log-level", "", "override log level (debug, info, warn, error)")
	logFormat := flags.String("log-format", "", "override log format (text, json)")
	testConfig := flags.Bool("test-config", false, "validate configuration and exit")
	memoryMode := flags.Bool("memory", false, "run entirely in memory without writing or reading disk state")
	pidFile := flags.String("pidfile", "", "path to write process ID file")
	gracefulShutdown := flags.Duration("graceful-shutdown", 0, "override [router] graceful_shutdown_timeout (0..15m) to drain participating transit tunnels before exit")
	healthCheckURL := flags.String("healthcheck", "", "query health endpoint URL and exit 0 (HTTP 200) or 1")
	showVersion := flags.Bool("version", false, "print version and exit")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "ivnpd: unexpected positional arguments")
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, resolvedVersion())
		return 0
	}
	if *healthCheckURL != "" {
		return runHealthCheck(*healthCheckURL)
	}
	gracefulSet := false
	httpProxySet := false
	socks5Set := false
	configSpecified := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "graceful-shutdown":
			gracefulSet = true
		case "http-proxy":
			httpProxySet = true
		case "socks5":
			socks5Set = true
		case "config":
			configSpecified = true
		}
	})
	if *gracefulShutdown < 0 || *gracefulShutdown > 15*time.Minute {
		fmt.Fprintf(stderr, "ivnpd: invalid -graceful-shutdown %v: must be between 0s and 15m\n", *gracefulShutdown)
		return 2
	}
	allowedWebUIHosts, hostErr := parseWebUIAllowedHosts(*webUIAllowedHosts)
	if hostErr != nil {
		fmt.Fprintf(stderr, "ivnpd: invalid -webui-allowed-hosts: %v\n", hostErr)
		return 2
	}
	overrideConfig := func(target *state.ConfigurationOperating) {
		applyHTTP := httpProxySet || (*memoryMode && !configSpecified) || !iniDefinesKey(*configPath, "http_proxy", "enabled")
		applyConfigOverrides(target, *dataDir, *logLevel, *logFormat, applyHTTP, *httpProxyEnabled, socks5Set, *socks5Enabled)
		if gracefulSet {
			target.Router.GracefulShutdownTimeout = *gracefulShutdown
		}
		if *memoryMode {
			clearStoragePaths(target)
		}
	}
	var cfg state.ConfigurationOperating
	var err error
	if *memoryMode {
		if configSpecified {
			cfg, err = state.ConfigurationLoadOperating(*configPath)
			if err != nil {
				fmt.Fprintln(stderr, "ivnpd: configuration error:", err)
				return 1
			}
		} else {
			cfg = state.ConfigurationDefaultOperating()
		}
	} else if *testConfig {
		cfg, err = state.ConfigurationLoadOperating(*configPath)
		if err != nil {
			fmt.Fprintln(stderr, "ivnpd: configuration error:", err)
			return 1
		}
	} else {
		cfg, err = state.ConfigurationLoadOrCreateOperating(*configPath)
		if err != nil {
			fmt.Fprintln(stderr, "ivnpd: configuration error:", err)
			return 1
		}
	}
	overrideConfig(&cfg)
	if *testConfig {
		fmt.Fprintln(stdout, "ivnpd: configuration is valid")
		return 0
	}

	if *pidFile != "" {
		if err := os.WriteFile(*pidFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
			fmt.Fprintf(stderr, "ivnpd: cannot write pidfile: %v\n", err)
			return 1
		}
		defer func() { _ = os.Remove(*pidFile) }()
	}

	logger, level := newLogger(cfg.Log, stderr)

	d, err := node.NewSubsystem(cfg, node.Options{Logger: logger, Embedded: *memoryMode})
	if err != nil {
		logger.Error("daemon initialization failed", "error", err)
		return 1
	}
	defer func() {
		if d != nil {
			if closeErr := d.Close(); closeErr != nil {
				logger.Error("daemon cleanup failed", "error", closeErr)
			}
		}
	}()
	ctx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	if err := d.Start(ctx); err != nil {
		logger.Error("daemon startup failed", "error", err)
		return 1
	}
	var (
		webUI           *WebUIServer
		restartRequests chan struct{}
	)
	if *webUIEnabled {
		token := webUIBearerToken(*webUIToken, os.Getenv)
		webUIConfigPath := *configPath
		if *memoryMode {
			webUIConfigPath = ""
		}
		var webErr error
		webUI, webErr = NewWebUIServer(WebUIConfig{
			ListenAddress:    *webUIListen,
			BearerToken:      token,
			DisableAuth:      !*webUIAuth,
			AllowedHosts:     allowedWebUIHosts,
			ConfigPath:       webUIConfigPath,
			AllowRemoteWrite: *webUIRemoteWrite,
			ShowPeers:        *webUIShowPeers,
			ConfigOverrides:  overrideConfig,
		}, d, logger, level)
		if webErr != nil {
			logger.Error("WebUI configuration failed", "error", webErr)
			return 1
		}
		if !*memoryMode {
			restartRequests = make(chan struct{}, 1)
			webUI.SetRestartHook(func() error {
				select {
				case restartRequests <- struct{}{}:
					return nil
				default:
					return errRestartInProgress
				}
			})
		}
		if webErr = webUI.Start(ctx); webErr != nil {
			logger.Error("WebUI startup failed", "error", webErr)
			return 1
		}
		defer func() {
			if closeErr := webUI.Close(); closeErr != nil {
				logger.Error("WebUI cleanup failed", "error", closeErr)
			}
		}()
	}
	if !*memoryMode {
		var configMu *sync.Mutex
		if webUI != nil {
			configMu = &webUI.configMu
		}
		registerConfigReloadSignal(ctx, *configPath, level, logger, overrideConfig, configMu)
	}
	waitCurrent := func(current *node.Subsystem) <-chan error {
		done := make(chan error, 1)
		go func() {
			done <- current.Wait()
		}()
		return done
	}
	waitDone := waitCurrent(d)
	for {
		select {
		case sig := <-sigCh:
			logger.Info("shutdown signal received", "signal", sig.String(), "graceful_shutdown_timeout", cfg.Router.GracefulShutdownTimeout)
			drainBeforeShutdown(sigCh, d, cfg.Router.GracefulShutdownTimeout, logger)
			cancelRun()
			if webUI != nil {
				webUI.detachNode()
			}
			_ = d.Close()
			if err := <-waitDone; err != nil {
				logger.Error("daemon stopped with error", "error", err)
				return 1
			}
			return 0
		case err := <-waitDone:
			if webUI != nil {
				webUI.detachNode()
			}
			if err != nil {
				logger.Error("daemon stopped with error", "error", err)
				return 1
			}
			return 0
		case <-restartRequests:
			webUI.detachNode()
			if closeErr := d.Close(); closeErr != nil {
				logger.Error("daemon close during restart failed", "error", closeErr)
			}
			<-waitDone
			d = nil
			if ctx.Err() != nil {
				return 0
			}
			nextCfg, loadErr := state.ConfigurationLoadOperating(*configPath)
			if loadErr != nil {
				logger.Error("daemon restart configuration error", "error", loadErr)
				return 1
			}
			overrideConfig(&nextCfg)
			cfg = nextCfg
			setLoggerLevel(level, nextCfg.Log.Level)
			nextNode, initErr := node.NewSubsystem(nextCfg, node.Options{Logger: logger, Embedded: *memoryMode})
			if initErr != nil {
				logger.Error("daemon restart initialization failed", "error", initErr)
				return 1
			}
			if startErr := nextNode.Start(ctx); startErr != nil {
				_ = nextNode.Close()
				logger.Error("daemon restart startup failed", "error", startErr)
				return 1
			}
			d = nextNode
			waitDone = waitCurrent(d)
			webUI.attachNode(d)
			logger.Info("daemon restarted")
		}
	}
}

func runHealthCheck(url string) int {
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func drainBeforeShutdown(sigCh <-chan os.Signal, sub interface{ Drain(context.Context) error }, timeout time.Duration, logger *slog.Logger) {
	if sub == nil || timeout <= 0 {
		return
	}
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), timeout)
	defer cancelDrain()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case sig := <-sigCh:
			if logger != nil {
				logger.Warn("second shutdown signal received; aborting graceful transit drain", "signal", sig.String())
			}
			cancelDrain()
		case <-done:
		}
	}()
	_ = sub.Drain(drainCtx)
}

func applyConfigOverrides(cfg *state.ConfigurationOperating, dataDir, logLevel, logFormat string, httpProxySet, httpProxy, socks5Set, socks5 bool) {
	if dataDir != "" {
		cfg.DataDir = dataDir
		cfg.StateDir = filepath.Join(dataDir, "state")
		cfg.StatePath = filepath.Join(cfg.StateDir, "router.state")
		cfg.KeyPath = filepath.Join(cfg.StateDir, "router.keys")
		if cfg.AddressBook.StatePath != "" {
			cfg.AddressBook.StatePath = filepath.Join(cfg.StateDir, "addressbook.json")
		}
	}
	if logLevel != "" {
		cfg.Log.Level = strings.ToLower(logLevel)
	}
	if logFormat != "" {
		cfg.Log.Format = strings.ToLower(logFormat)
	}
	if httpProxySet {
		cfg.HTTPProxy.Enabled = httpProxy
	}
	if socks5Set {
		cfg.SOCKS5.Enabled = socks5
	}
}

func iniDefinesKey(path, section, key string) bool {
	if path == "" {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	currentSection := ""
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}
		if trimmed[0] == '[' {
			if end := strings.IndexByte(trimmed, ']'); end > 0 {
				currentSection = strings.ToLower(strings.TrimSpace(trimmed[1:end]))
			}
			continue
		}
		if currentSection != section {
			continue
		}
		if eq := strings.IndexByte(trimmed, '='); eq > 0 {
			if strings.ToLower(strings.TrimSpace(trimmed[:eq])) == key {
				return true
			}
		}
	}
	return false
}

func clearStoragePaths(cfg *state.ConfigurationOperating) {
	cfg.DataDir = ""
	cfg.StateDir = ""
	cfg.StatePath = ""
	cfg.KeyPath = ""
	cfg.AddressBook.PrivateHostsPath = ""
	cfg.AddressBook.UserHostsPath = ""
	cfg.AddressBook.HostsPath = ""
	cfg.AddressBook.StatePath = ""
	cfg.NetDB.BootstrapRouterInfoPaths = nil
}

func setLoggerLevel(level *slog.LevelVar, levelName string) {
	switch strings.ToLower(levelName) {
	case "debug":
		level.Set(slog.LevelDebug)
	case "warn":
		level.Set(slog.LevelWarn)
	case "error":
		level.Set(slog.LevelError)
	default:
		level.Set(slog.LevelInfo)
	}
}

func newLogger(cfg state.ConfigurationLog, output io.Writer) (*slog.Logger, *slog.LevelVar) {
	level := new(slog.LevelVar)
	setLoggerLevel(level, cfg.Level)
	options := &slog.HandlerOptions{Level: level}
	var logger *slog.Logger
	if cfg.Format == "json" {
		logger = slog.New(slog.NewJSONHandler(output, options))
	} else {
		logger = slog.New(slog.NewTextHandler(output, options))
	}
	return logger, level
}

// webUIBearerToken returns the -webui-token flag value, or IVNPD_WEBUI_TOKEN
// when the flag is empty. The environment token applies to every bind
// address, including loopback, so an operator can require it locally too.
func webUIBearerToken(flagToken string, getenv func(string) string) string {
	if flagToken != "" {
		return flagToken
	}
	return getenv("IVNPD_WEBUI_TOKEN")
}
