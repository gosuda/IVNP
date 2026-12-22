package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/netaddr"
	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/state"
)

//go:embed all:webui/build
var webUIStaticFS embed.FS

const (
	defaultWebUIListenAddress = "127.0.0.1:7070"
	webUISSEWriteTimeout      = 15 * time.Second
	defaultWebUICSPPrefix     = "default-src 'self'; base-uri 'none'; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; script-src 'self'"
	defaultWebUICSPSuffix     = "; style-src 'self'"
	defaultWebUICSP           = defaultWebUICSPPrefix + defaultWebUICSPSuffix
)

var (
	errWebUINodeRequired      = errors.New("webui: node is required")
	errWebUITokenRequired     = errors.New("webui: non-loopback bind or allowed hosts require IVNPD_WEBUI_TOKEN with at least 16 bytes")
	errWebUIStarted           = errors.New("webui: already started")
	errReseedNotStarted       = errors.New("reseed attempt did not start; an attempt may be backed off or unnecessary")
	errUnterminatedScriptTag  = errors.New("unterminated script opening tag")
	errUnterminatedScriptBody = errors.New("unterminated script body")
	errWebUIEmptyAllowedHost  = errors.New("webui: empty entry in allowed hosts")
	errWebUIInvalidHost       = errors.New("webui: allowed host must be an exact hostname or IP without scheme, port, or wildcard")
)

// WebUIConfig defines the ivnpd-owned WebUI listener.
type WebUIConfig struct {
	ListenAddress string
	BearerToken   string
	ConfigPath    string
	DisableAuth   bool
	// AllowedHosts lists exact public Host names accepted when the WebUI is
	// reached through a local reverse proxy.
	AllowedHosts []string
	// AllowRemoteWrite permits configuration writes and restarts from
	// non-loopback or reverse-proxied clients.
	AllowRemoteWrite bool
	// ShowPeers exposes peer router identities for non-loopback or
	// reverse-proxied clients.
	ShowPeers bool
	// ConfigOverrides applies the command-line overrides that main applies to
	// the file configuration, so pending changes compare effective values.
	ConfigOverrides func(*state.ConfigurationOperating)
}

type webUIAccessPolicy struct {
	loopback        bool
	externalAllowed bool
	listenHost      string
	requireAuth     bool
	allowedHosts    map[string]struct{}
}

type trafficSample struct {
	at          time.Time
	received    uint64
	sent        uint64
	inRate      uint64
	outRate     uint64
	peakRate    uint64
	initialized bool
}

// WebUIServer hosts the static SvelteKit application and its administrative API.
type WebUIServer struct {
	config WebUIConfig
	policy webUIAccessPolicy
	logger *slog.Logger
	// +checklocks:configMu
	logLevel      *slog.LevelVar
	started       time.Time
	triggerReseed func(context.Context) (<-chan struct{}, error)
	restartHook   func() error

	// Lock hierarchy:
	//   nodeMu -> configMu -> actions.mu
	//   nodeMu -> lifecycleMu
	//   nodeMu -> trafficMu / history.mu
	//   subscribersMu is independent and never held across nodeMu, configMu, lifecycleMu, or trafficMu.
	//
	// nodeMu guards node. API handlers hold the read lock for their whole
	// duration, so detachNode returns only after in-flight node calls finish.
	// +checklocks:nodeMu
	node *node.Subsystem

	// +checklocks:lifecycleMu
	server *http.Server
	// +checklocks:lifecycleMu
	listener net.Listener
	// +checklocks:lifecycleMu
	ctx context.Context
	// +checklocks:lifecycleMu
	cancel context.CancelFunc

	cspHeader string

	// +checklocks:trafficMu
	traffic trafficSample

	// +checklocks:subscribersMu
	subscribers map[chan []byte]struct{}

	actions actionLog

	// Pointer-free fields follow all pointer-bearing fields so GC scanning
	// terminates before the 57.6 KiB historyRing.
	restarting      atomic.Bool
	subscriberCount atomic.Int32
	// +checklocks:lifecycleMu
	starting bool
	// +checklocks:lifecycleMu
	closed      bool
	tokenHash   [32]byte
	nodeMu      sync.RWMutex
	lifecycleMu sync.Mutex
	// configMu serializes reads and writes of ConfigPath and its backup file.
	configMu      sync.Mutex
	trafficMu     sync.RWMutex
	subscribersMu sync.Mutex
	wg            sync.WaitGroup
	history       historyRing
}

type webUINodeContextKey struct{}

// NewWebUIServer validates the listener policy before any socket is opened.
func NewWebUIServer(cfg WebUIConfig, node *node.Subsystem, logger *slog.Logger, level *slog.LevelVar) (*WebUIServer, error) {
	if node == nil {
		return nil, errWebUINodeRequired
	}
	if cfg.ListenAddress == "" {
		cfg.ListenAddress = defaultWebUIListenAddress
	}
	if logger == nil {
		logger = slog.Default()
	}
	allowedHosts, err := normalizeWebUIAllowedHosts(cfg.AllowedHosts)
	if err != nil {
		return nil, err
	}
	// Validate the listen host before generating or logging a random bearer token.
	if _, err := buildWebUIAccessPolicy(cfg.ListenAddress, cfg.BearerToken, true, allowedHosts); err != nil {
		return nil, err
	}
	host, _, splitErr := net.SplitHostPort(cfg.ListenAddress)
	needsRemoteAuth := (splitErr == nil && !isLoopbackHost(host)) || hasExternalAllowedHost(allowedHosts)
	if !cfg.DisableAuth && cfg.BearerToken == "" && needsRemoteAuth {
		tokenBytes := make([]byte, 16)
		if _, err := rand.Read(tokenBytes); err == nil {
			cfg.BearerToken = hex.EncodeToString(tokenBytes)
			logger.Info("WebUI authentication token generated", "token", cfg.BearerToken)
		}
	}
	policy, err := buildWebUIAccessPolicy(cfg.ListenAddress, cfg.BearerToken, cfg.DisableAuth, allowedHosts)
	if err != nil {
		return nil, err
	}
	return &WebUIServer{
		config:      cfg,
		policy:      policy,
		node:        node,
		logger:      logger,
		logLevel:    level,
		started:     time.Now(),
		cspHeader:   defaultWebUICSP,
		tokenHash:   sha256.Sum256([]byte(cfg.BearerToken)),
		subscribers: make(map[chan []byte]struct{}),
	}, nil
}

// SetRestartHook installs the function that asks main to restart the node.
// It must be called before Start; a nil hook disables the restart action.
func (s *WebUIServer) SetRestartHook(hook func() error) {
	s.restartHook = hook
}

// Addr returns the bound listener address, or nil if the server has not started.
func (s *WebUIServer) Addr() net.Addr {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func (s *WebUIServer) lifecycleContext() context.Context {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	return s.ctx
}

// detachNode stops API access to the current node and waits for in-flight
// node calls to finish. The caller owns closing the detached node.
//
// +checklocksexclude:s.configMu
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.trafficMu
// +checklocksexclude:s.subscribersMu
func (s *WebUIServer) detachNode() {
	s.restarting.Store(true)
	s.nodeMu.Lock()
	s.node = nil
	s.nodeMu.Unlock()
}

// attachNode serves a started node and ends the restarting state.
//
// +checklocksexclude:s.configMu
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.trafficMu
// +checklocksexclude:s.subscribersMu
func (s *WebUIServer) attachNode(next *node.Subsystem) {
	s.nodeMu.Lock()
	s.node = next
	s.nodeMu.Unlock()
	s.restarting.Store(false)
}

// withNode rejects requests while the node is detached and otherwise runs
// next with the node pinned in the request context.
func (s *WebUIServer) withNode(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.nodeMu.RLock()
		defer s.nodeMu.RUnlock()
		if s.node == nil {
			writeRestarting(w)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), webUINodeContextKey{}, s.node)))
	}
}

// requestNode returns the node pinned by withNode.
func (s *WebUIServer) requestNode(r *http.Request) *node.Subsystem {
	pinned, _ := r.Context().Value(webUINodeContextKey{}).(*node.Subsystem)
	return pinned
}

// sampleNode runs sample with the current node held, skipping it while the
// node is detached.
func (s *WebUIServer) sampleNode(sample func(*node.Subsystem)) {
	s.nodeMu.RLock()
	defer s.nodeMu.RUnlock()
	if s.node != nil {
		sample(s.node)
	}
}

func writeRestarting(w http.ResponseWriter) {
	writeJSONResponse(w, http.StatusServiceUnavailable, struct {
		Error      string `json:"error"`
		Restarting bool   `json:"restarting"`
	}{Error: "router restarting", Restarting: true})
}

func parseWebUIAccessPolicy(listenAddress, bearerToken string, disableAuth bool, allowedHosts ...[]string) (webUIAccessPolicy, error) {
	var rawAllowed []string
	if len(allowedHosts) > 0 {
		rawAllowed = allowedHosts[0]
	}
	normalizedAllowed, err := normalizeWebUIAllowedHosts(rawAllowed)
	if err != nil {
		return webUIAccessPolicy{}, err
	}
	return buildWebUIAccessPolicy(listenAddress, bearerToken, disableAuth, normalizedAllowed)
}

func buildWebUIAccessPolicy(listenAddress, bearerToken string, disableAuth bool, normalizedAllowed map[string]struct{}) (webUIAccessPolicy, error) {
	host, _, err := net.SplitHostPort(listenAddress)
	if err != nil {
		return webUIAccessPolicy{}, fmt.Errorf("webui: listen address must include host and port: %w", err)
	}
	externalAllowed := hasExternalAllowedHost(normalizedAllowed)
	trimmedHost := strings.TrimSuffix(host, ".")
	if ascii.EqualFold(trimmedHost, "localhost") {
		if externalAllowed && !disableAuth && len(bearerToken) < 16 {
			return webUIAccessPolicy{}, errWebUITokenRequired
		}
		requireAuth := !disableAuth && (bearerToken != "" || externalAllowed)
		return webUIAccessPolicy{
			loopback:        true,
			externalAllowed: externalAllowed,
			listenHost:      "localhost",
			requireAuth:     requireAuth,
			allowedHosts:    normalizedAllowed,
		}, nil
	}
	ip, validIP := netaddr.Parse(host)
	if validIP && ip.IsLoopback() {
		if externalAllowed && !disableAuth && len(bearerToken) < 16 {
			return webUIAccessPolicy{}, errWebUITokenRequired
		}
		requireAuth := !disableAuth && (bearerToken != "" || externalAllowed)
		return webUIAccessPolicy{
			loopback:        true,
			externalAllowed: externalAllowed,
			listenHost:      host,
			requireAuth:     requireAuth,
			allowedHosts:    normalizedAllowed,
		}, nil
	}
	if !validIP && host != "" {
		return webUIAccessPolicy{}, fmt.Errorf("webui: listen host %q must be an IP literal, \"localhost\", or empty", host)
	}
	if disableAuth {
		return webUIAccessPolicy{
			loopback:        false,
			externalAllowed: externalAllowed,
			listenHost:      host,
			requireAuth:     false,
			allowedHosts:    normalizedAllowed,
		}, nil
	}
	if len(bearerToken) < 16 {
		return webUIAccessPolicy{}, errWebUITokenRequired
	}
	return webUIAccessPolicy{
		loopback:        false,
		externalAllowed: externalAllowed,
		listenHost:      host,
		requireAuth:     true,
		allowedHosts:    normalizedAllowed,
	}, nil
}

func parseWebUIAllowedHosts(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	hosts := make([]string, 0, len(parts))
	for _, part := range parts {
		normalized, err := normalizeWebUIAllowedHost(part)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, normalized)
	}
	return hosts, nil
}

func normalizeWebUIAllowedHosts(entries []string) (map[string]struct{}, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	allowed := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		normalized, err := normalizeWebUIAllowedHost(entry)
		if err != nil {
			return nil, err
		}
		allowed[normalized] = struct{}{}
	}
	return allowed, nil
}

func normalizeWebUIAllowedHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "", errWebUIEmptyAllowedHost
	}
	if strings.ContainsAny(host, " \t\r\n/*?#@\\") {
		return "", fmt.Errorf("%w: %q", errWebUIInvalidHost, raw)
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		inner := host[1 : len(host)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || !validAllowedHostIP(addr) {
			return "", fmt.Errorf("%w: %q", errWebUIInvalidHost, raw)
		}
		return addr.Unmap().String(), nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !validAllowedHostIP(addr) {
			return "", fmt.Errorf("%w: %q", errWebUIInvalidHost, raw)
		}
		return addr.Unmap().String(), nil
	}
	if strings.Contains(host, ":") {
		return "", fmt.Errorf("%w: %q", errWebUIInvalidHost, raw)
	}
	host, ok := ascii.LowerStrict(strings.TrimSuffix(host, "."))
	if !ok || host == "" || len(host) > 255 {
		return "", fmt.Errorf("%w: %q", errWebUIInvalidHost, raw)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: %q", errWebUIInvalidHost, raw)
		}
		for i := range len(label) {
			c := label[i]
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
			if !valid {
				return "", fmt.Errorf("%w: %q", errWebUIInvalidHost, raw)
			}
		}
	}
	return host, nil
}

func validAllowedHostIP(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsUnspecified() && !addr.IsMulticast()
}

func hasExternalAllowedHost(allowed map[string]struct{}) bool {
	for host := range allowed {
		if !isLoopbackHost(host) {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	if ascii.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	return netaddr.IsLoopbackHost(host)
}

func normalizedRequestHost(hostPort string) string {
	host := ascii.TrimSpace(hostPort)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		norm, ok := netaddr.Normalize(addr)
		if !ok {
			return ""
		}
		return norm.String()
	}
	lower, ok := ascii.LowerStrict(strings.TrimSuffix(host, "."))
	if !ok {
		return ""
	}
	return lower
}

// requestIsLocalLoopback reports whether r arrived directly from a loopback
// peer targeting a loopback Host without reverse-proxy forwarding headers.
func requestIsLocalLoopback(r *http.Request) bool {
	if !remoteIsLoopback(r.RemoteAddr) {
		return false
	}
	if !isLoopbackHost(normalizedRequestHost(r.Host)) {
		return false
	}
	return !hasForwardingHeaders(r)
}

func hasForwardingHeaders(r *http.Request) bool {
	return r.Header.Get("Forwarded") != "" ||
		r.Header.Get("X-Forwarded-For") != "" ||
		r.Header.Get("X-Forwarded-Host") != "" ||
		r.Header.Get("X-Forwarded-Proto") != ""
}

// Start opens the listener and starts the telemetry stream.
func (s *WebUIServer) Start(parent context.Context) error {
	if parent == nil {
		parent = context.Background()
	}

	s.lifecycleMu.Lock()
	if s.closed {
		s.lifecycleMu.Unlock()
		return net.ErrClosed
	}
	if s.server != nil || s.starting {
		s.lifecycleMu.Unlock()
		return errWebUIStarted
	}
	s.starting = true
	s.lifecycleMu.Unlock()

	clearStarting := true
	defer func() {
		if clearStarting {
			s.lifecycleMu.Lock()
			s.starting = false
			s.lifecycleMu.Unlock()
		}
	}()

	ctx, cancel := context.WithCancel(parent)
	lc := net.ListenConfig{KeepAlive: -1}
	lc.SetMultipathTCP(false)
	listener, err := lc.Listen(ctx, "tcp", s.config.ListenAddress)
	if err != nil {
		cancel()
		return fmt.Errorf("webui: listen %s: %w", s.config.ListenAddress, err)
	}

	staticFS, err := fs.Sub(webUIStaticFS, "webui/build")
	if err != nil {
		_ = listener.Close()
		cancel()
		return fmt.Errorf("webui: static assets: %w", err)
	}
	indexDocument, err := fs.ReadFile(staticFS, "index.html")
	if err != nil {
		_ = listener.Close()
		cancel()
		return fmt.Errorf("webui: read static bootstrap: %w", err)
	}
	scriptSources, err := inlineScriptCSPHashes(indexDocument)
	if err != nil {
		_ = listener.Close()
		cancel()
		return fmt.Errorf("webui: secure static bootstrap: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/livez", s.handleHealth)
	mux.HandleFunc("/readyz", s.handleReady)
	mux.HandleFunc("/varz", s.handleVarz)
	mux.HandleFunc("/api/status", s.withNode(s.handleStatus))
	mux.HandleFunc("/api/metrics", s.withNode(s.handleMetrics))
	mux.HandleFunc("/api/tunnels", s.withNode(s.handleTunnels))
	mux.HandleFunc("/api/netdb", s.withNode(s.handleNetDB))
	mux.HandleFunc("/api/peers", s.withNode(s.handlePeers))
	mux.HandleFunc("/api/peers/import", s.handlePeerImport)
	mux.HandleFunc("/api/router-info", s.handleRouterInfo)
	mux.HandleFunc("/api/destinations", s.withNode(s.handleDestinations))
	mux.HandleFunc("/api/config", s.handleConfig)
	mux.HandleFunc("/api/config/rollback", s.handleConfigRollback)
	mux.HandleFunc("/api/history", s.handleHistory)
	mux.HandleFunc("/api/actions/log", s.handleActionsLog)
	mux.HandleFunc("/api/actions/reseed", s.withNode(s.handleActionReseed))
	mux.HandleFunc("/api/actions/tunnel-probe", s.withNode(s.handleActionTunnelProbe))
	mux.HandleFunc("/api/actions/restart", s.handleActionRestart)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.Handle("/", s.staticHandler(staticFS))

	srv := &http.Server{
		Handler:           s.wrapMiddleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	s.lifecycleMu.Lock()
	s.starting = false
	clearStarting = false
	if s.closed {
		s.lifecycleMu.Unlock()
		_ = listener.Close()
		cancel()
		return net.ErrClosed
	}
	s.cspHeader = buildContentSecurityPolicy(scriptSources)
	s.ctx, s.cancel = ctx, cancel
	s.listener = listener
	s.server = srv
	s.wg.Add(2)
	s.lifecycleMu.Unlock()

	s.sampleNode(func(current *node.Subsystem) {
		now := time.Now()
		snapshot := current.RegistrySnapshot()
		s.sampleTraffic(now, snapshot)
		s.recordHistory(now, snapshot)
	})
	go func() {
		defer s.wg.Done()
		if serveErr := srv.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			s.logger.Error("webui server stopped", "error", serveErr)
		}
	}()
	go s.broadcastLoop(ctx)

	s.logger.Info("WebUI active", "listen", listener.Addr().String(), "loopback_only", s.policy.loopback, "authenticated", s.policy.requireAuth)
	return nil
}

func (s *WebUIServer) staticHandler(staticFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(staticFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := cmp.Or(strings.TrimPrefix(r.URL.Path, "/"), "index.html")
		if _, err := fs.Stat(staticFS, path); errors.Is(err, fs.ErrNotExist) {
			request := r.Clone(r.Context())
			request.URL.Path = "/"
			fileServer.ServeHTTP(w, request)
			return
		}
		if strings.HasPrefix(path, "_app/immutable/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		fileServer.ServeHTTP(w, r)
	})
}

func (s *WebUIServer) startReseedAction(current *node.Subsystem) error {
	s.lifecycleMu.Lock()
	if s.closed {
		s.lifecycleMu.Unlock()
		return net.ErrClosed
	}
	parent := s.ctx
	s.lifecycleMu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	timeout := current.Config().Reseed.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	trigger := s.triggerReseed
	if trigger == nil {
		trigger = current.TriggerReseed
	}
	actionContext, cancel := context.WithTimeout(parent, timeout)
	done, err := trigger(actionContext)
	if err != nil {
		cancel()
		return err
	}
	if done == nil {
		cancel()
		return errReseedNotStarted
	}
	s.lifecycleMu.Lock()
	if s.closed {
		s.lifecycleMu.Unlock()
		cancel()
		return net.ErrClosed
	}
	s.wg.Add(1)
	s.lifecycleMu.Unlock()
	go func() {
		defer s.wg.Done()
		defer cancel()
		select {
		case <-done:
		case <-actionContext.Done():
		}
	}()
	return nil
}

// Close gracefully terminates the server and every telemetry subscriber.
func (s *WebUIServer) Close() error {
	if s == nil {
		return nil
	}
	s.lifecycleMu.Lock()
	s.closed = true
	cancel := s.cancel
	srv := s.server
	s.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
	var result error
	if srv != nil {
		ctx, cancelShutdown := context.WithTimeout(context.Background(), 3*time.Second)
		graceful := srv.Shutdown(ctx)
		cancelShutdown()
		if graceful != nil {
			// Shutdown can miss a keep-alive connection racing from active to
			// idle and block for the whole grace window. Force-close finishes
			// the job, so only a force-close failure is a close failure.
			result = srv.Close()
			if result != nil {
				result = errors.Join(graceful, result)
			}
		}
	}
	s.subscribersMu.Lock()
	for subscriber := range s.subscribers {
		close(subscriber)
		delete(s.subscribers, subscriber)
	}
	s.subscriberCount.Store(0)
	s.subscribersMu.Unlock()
	s.wg.Wait()
	return result
}

// requiresWebUIToken reports whether path needs the bearer token when the
// listener requires one. Only the /healthz, /livez, and /readyz probes skip
// the token; /varz carries the same telemetry as /api/metrics.
func requiresWebUIToken(path string) bool {
	return strings.HasPrefix(path, "/api/") || path == "/varz"
}

func (s *WebUIServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	running := false
	s.sampleNode(func(current *node.Subsystem) {
		running = current.Status().Running
	})
	if running {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte("{\"status\":\"unavailable\"}\n"))
}

func (s *WebUIServer) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	ready := false
	s.sampleNode(func(current *node.Subsystem) {
		clientStatus, _ := current.ClientStatus(r.Context())
		ready = clientStatus.Ready
	})
	if ready {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte("{\"status\":\"unavailable\"}\n"))
}

func (s *WebUIServer) handleVarz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	s.withNode(func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, s.metricsResponse(s.requestNode(r)))
	})(w, r)
}

func (s *WebUIServer) wrapMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.setSecurityHeaders(w)
		if s.policy.loopback && !remoteIsLoopback(r.RemoteAddr) {
			http.Error(w, "loopback clients only", http.StatusForbidden)
			return
		}
		if !s.policy.allowsHost(r.Host) {
			http.Error(w, "host mismatch", http.StatusForbidden)
			return
		}
		if requestChangesState(r.Method) && !sameOriginRequest(r) {
			http.Error(w, "origin mismatch", http.StatusForbidden)
			return
		}
		protected := requiresWebUIToken(r.URL.Path)
		if protected && s.policy.requireAuth && !s.isAuthorized(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ivnp-webui"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if protected {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func buildContentSecurityPolicy(scriptSources string) string {
	if scriptSources == "" {
		return defaultWebUICSP
	}
	return defaultWebUICSPPrefix + " " + scriptSources + defaultWebUICSPSuffix
}

func (s *WebUIServer) setSecurityHeaders(w http.ResponseWriter) {
	headers := w.Header()
	headers.Set("Content-Security-Policy", cmp.Or(s.cspHeader, defaultWebUICSP))
	headers.Set("Cross-Origin-Opener-Policy", "same-origin")
	headers.Set("Referrer-Policy", "no-referrer")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("X-Frame-Options", "DENY")
}

func inlineScriptCSPHashes(document []byte) (string, error) {
	lowerDocument := bytes.ToLower(document)
	const closingTag = "</script>"
	var sources []string
	for offset := 0; offset < len(document); {
		relativeStart := bytes.Index(lowerDocument[offset:], []byte("<script"))
		if relativeStart < 0 {
			break
		}
		tagStart := offset + relativeStart
		relativeTagEnd := bytes.IndexByte(lowerDocument[tagStart:], '>')
		if relativeTagEnd < 0 {
			return "", errUnterminatedScriptTag
		}
		bodyStart := tagStart + relativeTagEnd + 1
		relativeBodyEnd := bytes.Index(lowerDocument[bodyStart:], []byte(closingTag))
		if relativeBodyEnd < 0 {
			return "", errUnterminatedScriptBody
		}
		bodyEnd := bodyStart + relativeBodyEnd
		openingTag := lowerDocument[tagStart:bodyStart]
		if !bytes.Contains(openingTag, []byte("src=")) {
			digest := sha256.Sum256(document[bodyStart:bodyEnd])
			sources = append(sources, "'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'")
		}
		offset = bodyEnd + len(closingTag)
	}
	return strings.Join(sources, " "), nil
}

func remoteIsLoopback(remoteAddress string) bool {
	return netaddr.IsLoopbackRemote(remoteAddress)
}

// allowsHost applies the DNS-rebinding Host allowlist. Loopback names are
// always accepted. When explicit allowed hosts are configured, non-loopback
// Host headers must match an entry exactly. Otherwise, a loopback-bound
// listener rejects non-loopback hosts, an unauthenticated non-loopback
// listener accepts IP literals only, and an authenticated non-loopback
// listener lifts the allowlist.
func (p webUIAccessPolicy) allowsHost(hostPort string) bool {
	host := normalizedRequestHost(hostPort)
	if host == "" {
		return false
	}
	if isLoopbackHost(host) {
		return true
	}
	if len(p.allowedHosts) > 0 {
		_, ok := p.allowedHosts[host]
		return ok
	}
	_, ipErr := netip.ParseAddr(host)
	switch {
	case p.loopback:
		return false
	case p.requireAuth:
		return true
	default:
		return ipErr == nil
	}
}

func requestChangesState(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func sameOriginRequest(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	var defaultPort string
	switch ascii.Lower(parsed.Scheme) {
	case "http":
		defaultPort = "80"
	case "https":
		defaultPort = "443"
	default:
		return false
	}
	originHost, originPort, ok := canonicalHostPort(parsed.Host, defaultPort)
	if !ok {
		return false
	}
	reqHost, reqPort, ok := canonicalHostPort(r.Host, defaultPort)
	if !ok {
		return false
	}
	return originHost == reqHost && originPort == reqPort
}

func canonicalHostPort(hostPort, defaultPort string) (string, string, bool) {
	trimmed := ascii.TrimSpace(hostPort)
	if trimmed == "" {
		return "", "", false
	}
	var rawHost, port string
	switch {
	case strings.HasPrefix(trimmed, "["):
		if h, p, err := net.SplitHostPort(trimmed); err == nil {
			rawHost, port = h, p
		} else if strings.HasSuffix(trimmed, "]") {
			rawHost = trimmed[1 : len(trimmed)-1]
			port = defaultPort
		} else {
			return "", "", false
		}
	case strings.Count(trimmed, ":") == 1:
		h, p, err := net.SplitHostPort(trimmed)
		if err != nil {
			return "", "", false
		}
		rawHost, port = h, p
	case strings.Contains(trimmed, ":"):
		return "", "", false
	default:
		rawHost = trimmed
		port = defaultPort
	}
	if rawHost == "" || port == "" {
		return "", "", false
	}
	portNum, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNum == 0 {
		return "", "", false
	}
	canonicalPort := strconv.FormatUint(portNum, 10)
	if addr, addrErr := netip.ParseAddr(rawHost); addrErr == nil {
		norm, ok := netaddr.Normalize(addr)
		if !ok {
			return "", "", false
		}
		return norm.String(), canonicalPort, true
	}
	host, ok := ascii.LowerStrict(strings.TrimSuffix(rawHost, "."))
	if !ok || host == "" {
		return "", "", false
	}
	return host, canonicalPort, true
}

func (s *WebUIServer) isAuthorized(r *http.Request) bool {
	authorization := r.Header.Get("Authorization")
	kind, token, ok := strings.Cut(authorization, " ")
	if ok && ascii.EqualFold(kind, "Bearer") && s.tokenMatches(token) {
		return true
	}
	return r.URL.Path == "/api/events" && s.tokenMatches(r.URL.Query().Get("token"))
}

func (s *WebUIServer) tokenMatches(token string) bool {
	if token == "" {
		return false
	}
	provided := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(provided[:], s.tokenHash[:]) == 1
}

func (s *WebUIServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming unavailable", http.StatusInternalServerError)
		return
	}
	var initialMetrics metricsResponse
	attached := false
	s.sampleNode(func(current *node.Subsystem) {
		initialMetrics, attached = s.metricsResponse(current), true
	})
	if !attached {
		writeRestarting(w)
		return
	}
	rc := http.NewResponseController(w)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")

	messages := make(chan []byte, 4)
	s.subscribersMu.Lock()
	s.subscribers[messages] = struct{}{}
	s.subscriberCount.Store(int32(len(s.subscribers)))
	s.subscribersMu.Unlock()
	defer func() {
		s.subscribersMu.Lock()
		delete(s.subscribers, messages)
		s.subscriberCount.Store(int32(len(s.subscribers)))
		s.subscribersMu.Unlock()
	}()

	initial, err := json.Marshal(struct {
		Type    string          `json:"type"`
		Metrics metricsResponse `json:"metrics"`
	}{Type: "metrics", Metrics: initialMetrics})
	if err != nil {
		http.Error(w, "telemetry unavailable", http.StatusInternalServerError)
		return
	}
	if err = writeSSEMetricsFrame(w, rc, initial); err != nil {
		return
	}

	var serverDone <-chan struct{}
	if serverCtx := s.lifecycleContext(); serverCtx != nil {
		serverDone = serverCtx.Done()
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-serverDone:
			return
		case message, open := <-messages:
			if !open {
				return
			}
			if err = writeSSEMetricsFrame(w, rc, message); err != nil {
				return
			}
		}
	}
}

// writeSSEMetricsFrame writes and flushes one SSE frame under a bounded write
// deadline, then clears the deadline so the stream stays open while idle.
func writeSSEMetricsFrame(w http.ResponseWriter, rc *http.ResponseController, payload []byte) error {
	_ = rc.SetWriteDeadline(time.Now().Add(webUISSEWriteTimeout))
	if _, err := fmt.Fprintf(w, "event: metrics\ndata: %s\n\n", payload); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil {
		return err
	}
	_ = rc.SetWriteDeadline(time.Time{})
	return nil
}

func (s *WebUIServer) broadcastLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	historyEvery := max(1, int(historyInterval/time.Second))
	tickCount := 0
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			tickCount++
			recordHistory := tickCount%historyEvery == 0
			hasSubscribers := s.subscriberCount.Load() > 0
			var payload []byte
			s.sampleNode(func(current *node.Subsystem) {
				if !hasSubscribers && !recordHistory {
					received, sent := current.Registry().TransportBytes()
					s.sampleTrafficBytes(now, received, sent)
					return
				}
				snapshot := current.RegistrySnapshot()
				s.sampleTraffic(now, snapshot)
				if recordHistory {
					s.recordHistory(now, snapshot)
				}
				if hasSubscribers {
					payload, _ = json.Marshal(struct {
						Type    string          `json:"type"`
						Metrics metricsResponse `json:"metrics"`
					}{Type: "metrics", Metrics: s.metricsFromSnapshot(current.Config(), snapshot)})
				}
			})
			if payload != nil {
				s.broadcast(payload)
			}
		}
	}
}

// +checklocksexclude:s.nodeMu
// +checklocksexclude:s.configMu
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.trafficMu
func (s *WebUIServer) broadcast(payload []byte) {
	s.subscribersMu.Lock()
	defer s.subscribersMu.Unlock()
	for subscriber := range s.subscribers {
		select {
		case subscriber <- payload:
		default:
		}
	}
}

// +checklocksexclude:s.configMu
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.subscribersMu
func (s *WebUIServer) sampleTraffic(now time.Time, snapshot ivnpObservabilitySnapshot) {
	s.sampleTrafficBytes(now, snapshot.Transport.ReceivedBytes, snapshot.Transport.SentBytes)
}

// +checklocksexclude:s.configMu
// +checklocksexclude:s.lifecycleMu
// +checklocksexclude:s.subscribersMu
func (s *WebUIServer) sampleTrafficBytes(now time.Time, received, sent uint64) {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	if !s.traffic.initialized {
		s.traffic = trafficSample{initialized: true, at: now, received: received, sent: sent}
		return
	}
	elapsed := now.Sub(s.traffic.at)
	if elapsed <= 0 {
		return
	}
	seconds := elapsed.Seconds()
	inRate := counterRate(received, s.traffic.received, seconds)
	outRate := counterRate(sent, s.traffic.sent, seconds)
	s.traffic.at = now
	s.traffic.received = received
	s.traffic.sent = sent
	s.traffic.inRate = inRate
	s.traffic.outRate = outRate
	s.traffic.peakRate = max(s.traffic.peakRate, inRate, outRate)
}

func counterRate(current, previous uint64, seconds float64) uint64 {
	if current < previous || seconds <= 0 {
		return 0
	}
	return uint64(float64(current-previous) / seconds)
}

func methodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func writeJSONResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
