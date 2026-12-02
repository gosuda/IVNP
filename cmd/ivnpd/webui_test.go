package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/observability"
	"gosuda.org/ivnp/state"
)

func createTestNode(t *testing.T) (*node.Subsystem, string, *slog.LevelVar) {
	t.Helper()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "ivnp.conf")
	configText := "[paths]\ndata_dir = data\n\n[network]\nid = 2\n\n[router]\nfloodfill = false\n\n[log]\nlevel = info\n"
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}
	config, err := state.ConfigurationLoadOperating(configPath)
	if err != nil {
		t.Fatalf("load test config: %v", err)
	}
	level := new(slog.LevelVar)
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: level}))
	node, err := node.NewSubsystem(config, node.Options{Logger: logger})
	if err != nil {
		t.Fatalf("create test node: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := node.Close(); closeErr != nil {
			t.Errorf("close test node: %v", closeErr)
		}
	})
	return node, configPath, level
}

func newTestWebUIServer(t *testing.T, config WebUIConfig) *WebUIServer {
	t.Helper()
	node, configPath, level := createTestNode(t)
	if config.ConfigPath == "" {
		config.ConfigPath = configPath
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: level}))
	server, err := NewWebUIServer(config, node, logger, level)
	if err != nil {
		t.Fatalf("create WebUI server: %v", err)
	}
	return server
}

func startTestWebUIServer(t *testing.T, server *WebUIServer) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := server.Start(ctx); err != nil {
		t.Fatalf("start WebUI: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := server.Close(); closeErr != nil {
			t.Errorf("close WebUI: %v", closeErr)
		}
	})
	return "http://" + server.Addr().String()
}

func TestWebUIAccessPolicy(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		address         string
		token           string
		disableAuth     bool
		allowedHosts    []string
		wantLoopback    bool
		wantExternal    bool
		wantRequireAuth bool
		wantError       bool
	}{
		{name: "localhost", address: "localhost:7070", wantLoopback: true},
		{name: "127 slash 8", address: "127.44.2.9:7070", wantLoopback: true},
		{name: "IPv6 loopback", address: "[::1]:7070", wantLoopback: true},
		{name: "loopback with disableAuth", address: "127.0.0.1:7070", disableAuth: true, wantLoopback: true},
		{name: "localhost with disableAuth", address: "localhost:7070", disableAuth: true, wantLoopback: true},
		{name: "loopback with loopback allowed host", address: "127.0.0.1:7070", allowedHosts: []string{"127.0.0.1"}, wantLoopback: true, wantExternal: false, wantRequireAuth: false},
		{name: "loopback with allowed host requires token", address: "127.0.0.1:7070", allowedHosts: []string{"webui.example.com"}, wantError: true},
		{name: "loopback with allowed host and token", address: "127.0.0.1:7070", token: "0123456789abcdef", allowedHosts: []string{"webui.example.com"}, wantLoopback: true, wantExternal: true, wantRequireAuth: true},
		{name: "loopback with allowed host and disableAuth", address: "127.0.0.1:7070", disableAuth: true, allowedHosts: []string{"webui.example.com"}, wantLoopback: true, wantExternal: true, wantRequireAuth: false},
		{name: "loopback with invalid allowed host", address: "127.0.0.1:7070", token: "0123456789abcdef", allowedHosts: []string{"*.proxy.example.com"}, wantError: true},
		{name: "explicit wildcard with token", address: "0.0.0.0:7070", token: "0123456789abcdef", wantLoopback: false, wantRequireAuth: true},
		{name: "wildcard without token", address: "0.0.0.0:7070", wantError: true},
		{name: "wildcard with disableAuth", address: "0.0.0.0:7070", disableAuth: true, wantLoopback: false},
		{name: "specific LAN address with token", address: "192.168.1.20:7070", token: "0123456789abcdef", wantLoopback: false, wantRequireAuth: true},
		{name: "specific LAN address with disableAuth", address: "192.168.1.20:7070", disableAuth: true, wantLoopback: false},
		{name: "IPv6 wildcard with token", address: "[::]:7070", token: "0123456789abcdef", wantLoopback: false, wantRequireAuth: true},
		{name: "missing port", address: "127.0.0.1", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			policy, err := parseWebUIAccessPolicy(test.address, test.token, test.disableAuth, test.allowedHosts)
			if (err != nil) != test.wantError {
				t.Fatalf("parseWebUIAccessPolicy(%q) error = %v, wantError %v", test.address, err, test.wantError)
			}
			if err == nil && policy.loopback != test.wantLoopback {
				t.Fatalf("parseWebUIAccessPolicy(%q) loopback = %v, want %v", test.address, policy.loopback, test.wantLoopback)
			}
			if err == nil && policy.externalAllowed != test.wantExternal {
				t.Fatalf("parseWebUIAccessPolicy(%q) externalAllowed = %v, want %v", test.address, policy.externalAllowed, test.wantExternal)
			}
			if err == nil && policy.requireAuth != test.wantRequireAuth {
				t.Fatalf("parseWebUIAccessPolicy(%q) requireAuth = %v, want %v", test.address, policy.requireAuth, test.wantRequireAuth)
			}
		})
	}
}

func TestReseedActionOutlivesRequest(t *testing.T) {
	server := newTestWebUIServer(t, WebUIConfig{ListenAddress: "127.0.0.1:0"})
	synctest.Test(t, func(t *testing.T) {
		reseedDone := make(chan struct{})
		reseedContext := make(chan context.Context, 1)
		server.triggerReseed = func(ctx context.Context) (<-chan struct{}, error) {
			reseedContext <- ctx
			return reseedDone, nil
		}
		parent, cancel := context.WithCancel(context.Background())
		server.lifecycleMu.Lock()
		server.ctx, server.cancel = parent, cancel
		server.lifecycleMu.Unlock()
		defer func() {
			cancel()
			server.wg.Wait()
		}()

		requestCtx, requestCancel := context.WithCancel(context.Background())
		request := httptest.NewRequestWithContext(requestCtx, http.MethodPost, "http://localhost:7070/api/actions/reseed", nil)
		request.RemoteAddr = "127.0.0.1:42000"
		request.Host = "localhost:7070"
		record := httptest.NewRecorder()
		server.wrapMiddleware(server.withNode(server.handleActionReseed)).ServeHTTP(record, request)
		requestCancel()
		if record.Code != http.StatusAccepted {
			t.Fatalf("POST reseed status = %d", record.Code)
		}
		actionContext := <-reseedContext
		synctest.Wait()
		if err := actionContext.Err(); err != nil {
			t.Fatalf("reseed context canceled when HTTP request completed: %v", err)
		}
		close(reseedDone)
		synctest.Wait()
		if err := actionContext.Err(); err == nil {
			t.Fatal("reseed context not released after work completed")
		}
	})
}

func TestWebUILoopbackMiddlewareRejectsRemoteHostAndOrigin(t *testing.T) {
	t.Parallel()
	server := newTestWebUIServer(t, WebUIConfig{ListenAddress: "127.0.0.1:7070"})
	handler := server.wrapMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	tests := []struct {
		name       string
		remoteAddr string
		host       string
		method     string
		origin     string
		wantStatus int
	}{
		{name: "loopback request", remoteAddr: "127.8.4.2:42000", host: "localhost:7070", method: http.MethodGet, wantStatus: http.StatusNoContent},
		{name: "remote client", remoteAddr: "192.168.1.9:42000", host: "localhost:7070", method: http.MethodGet, wantStatus: http.StatusForbidden},
		{name: "DNS rebinding host", remoteAddr: "127.0.0.1:42000", host: "attacker.example", method: http.MethodGet, wantStatus: http.StatusForbidden},
		{name: "cross origin mutation", remoteAddr: "127.0.0.1:42000", host: "localhost:7070", method: http.MethodPost, origin: "https://attacker.example", wantStatus: http.StatusForbidden},
		{name: "same origin mutation", remoteAddr: "127.0.0.1:42000", host: "localhost:7070", method: http.MethodPost, origin: "http://localhost:7070", wantStatus: http.StatusNoContent},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			record := httptest.NewRecorder()
			request := httptest.NewRequest(test.method, "http://"+test.host+"/", nil)
			request.RemoteAddr = test.remoteAddr
			request.Host = test.host
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			handler.ServeHTTP(record, request)
			if record.Code != test.wantStatus {
				t.Fatalf("middleware status = %d, want %d; body %q", record.Code, test.wantStatus, record.Body.String())
			}
		})
	}
}

func TestWebUIDisabledAuthKeepsHostAllowlist(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		listen     string
		remoteAddr string
		host       string
		method     string
		origin     string
		wantStatus int
	}{
		{name: "loopback bind localhost", listen: "127.0.0.1:7070", remoteAddr: "127.0.0.1:42000", host: "localhost:7070", method: http.MethodGet, wantStatus: http.StatusNoContent},
		{name: "loopback bind rebinding read", listen: "127.0.0.1:7070", remoteAddr: "127.0.0.1:42000", host: "attacker.example:7070", method: http.MethodGet, wantStatus: http.StatusForbidden},
		{name: "loopback bind rebinding write", listen: "127.0.0.1:7070", remoteAddr: "127.0.0.1:42000", host: "attacker.example:7070", method: http.MethodPatch, origin: "http://attacker.example:7070", wantStatus: http.StatusForbidden},
		{name: "loopback bind remote client", listen: "127.0.0.1:7070", remoteAddr: "192.168.1.9:42000", host: "127.0.0.1:7070", method: http.MethodGet, wantStatus: http.StatusForbidden},
		{name: "wildcard bind IP literal", listen: "0.0.0.0:7070", remoteAddr: "192.168.1.9:42000", host: "192.168.1.20:7070", method: http.MethodGet, wantStatus: http.StatusNoContent},
		{name: "wildcard bind localhost", listen: "0.0.0.0:7070", remoteAddr: "127.0.0.1:42000", host: "localhost:7070", method: http.MethodPatch, origin: "http://localhost:7070", wantStatus: http.StatusNoContent},
		{name: "wildcard bind rebinding to loopback", listen: "0.0.0.0:7070", remoteAddr: "127.0.0.1:42000", host: "attacker.example:7070", method: http.MethodPatch, origin: "http://attacker.example:7070", wantStatus: http.StatusForbidden},
		{name: "wildcard bind rebinding to LAN", listen: "0.0.0.0:7070", remoteAddr: "192.168.1.9:42000", host: "attacker.example:7070", method: http.MethodGet, wantStatus: http.StatusForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			server := newTestWebUIServer(t, WebUIConfig{ListenAddress: test.listen, DisableAuth: true})
			handler := server.wrapMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequest(test.method, "http://"+test.host+"/api/config", nil)
			request.RemoteAddr = test.remoteAddr
			request.Host = test.host
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			record := httptest.NewRecorder()
			handler.ServeHTTP(record, request)
			if record.Code != test.wantStatus {
				t.Fatalf("middleware status = %d, want %d; body %q", record.Code, test.wantStatus, record.Body.String())
			}
		})
	}
}

func TestWebUIProbePathsKeepAccessPolicy(t *testing.T) {
	t.Parallel()
	const token = "secret-token-123456"
	tests := []struct {
		name       string
		listen     string
		token      string
		path       string
		host       string
		auth       string
		wantStatus int
	}{
		{name: "loopback varz", listen: "127.0.0.1:7070", path: "/varz", host: "127.0.0.1:7070", wantStatus: http.StatusNoContent},
		{name: "loopback varz rebinding", listen: "127.0.0.1:7070", path: "/varz", host: "attacker.example:7070", wantStatus: http.StatusForbidden},
		{name: "loopback healthz rebinding", listen: "127.0.0.1:7070", path: "/healthz", host: "attacker.example:7070", wantStatus: http.StatusForbidden},
		{name: "loopback readyz rebinding", listen: "127.0.0.1:7070", path: "/readyz", host: "attacker.example:7070", wantStatus: http.StatusForbidden},
		{name: "token varz without token", listen: "127.0.0.1:7070", token: token, path: "/varz", host: "127.0.0.1:7070", wantStatus: http.StatusUnauthorized},
		{name: "token varz with token", listen: "127.0.0.1:7070", token: token, path: "/varz", host: "127.0.0.1:7070", auth: "Bearer " + token, wantStatus: http.StatusNoContent},
		{name: "token healthz without token", listen: "127.0.0.1:7070", token: token, path: "/healthz", host: "127.0.0.1:7070", wantStatus: http.StatusNoContent},
		{name: "wildcard varz without token", listen: "0.0.0.0:7070", token: token, path: "/varz", host: "router.example:7070", wantStatus: http.StatusUnauthorized},
		{name: "wildcard livez without token", listen: "0.0.0.0:7070", token: token, path: "/livez", host: "router.example:7070", wantStatus: http.StatusNoContent},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			server := newTestWebUIServer(t, WebUIConfig{ListenAddress: test.listen, BearerToken: test.token})
			handler := server.wrapMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+test.path, nil)
			request.RemoteAddr = "127.0.0.1:42000"
			request.Host = test.host
			if test.auth != "" {
				request.Header.Set("Authorization", test.auth)
			}
			record := httptest.NewRecorder()
			handler.ServeHTTP(record, request)
			if record.Code != test.wantStatus {
				t.Fatalf("%s status = %d, want %d; body %q", test.path, record.Code, test.wantStatus, record.Body.String())
			}
		})
	}
}

func TestWebUIBearerAuthenticationProtectsAPIOnly(t *testing.T) {
	t.Parallel()
	const token = "secret-token-123456"
	server := newTestWebUIServer(t, WebUIConfig{ListenAddress: "0.0.0.0:7070", BearerToken: token})
	handler := server.wrapMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	request := httptest.NewRequest(http.MethodGet, "http://router.example/", nil)
	record := httptest.NewRecorder()
	handler.ServeHTTP(record, request)
	if record.Code != http.StatusNoContent {
		t.Fatalf("static request status = %d, want %d", record.Code, http.StatusNoContent)
	}

	request = httptest.NewRequest(http.MethodGet, "http://router.example/api/status?token="+token, nil)
	record = httptest.NewRecorder()
	handler.ServeHTTP(record, request)
	if record.Code != http.StatusUnauthorized {
		t.Fatalf("non-SSE query token status = %d, want %d", record.Code, http.StatusUnauthorized)
	}

	request = httptest.NewRequest(http.MethodGet, "http://router.example/api/status", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	record = httptest.NewRecorder()
	handler.ServeHTTP(record, request)
	if record.Code != http.StatusNoContent {
		t.Fatalf("bearer request status = %d, want %d", record.Code, http.StatusNoContent)
	}

	request = httptest.NewRequest(http.MethodGet, "http://router.example/api/events?token="+token, nil)
	record = httptest.NewRecorder()
	handler.ServeHTTP(record, request)
	if record.Code != http.StatusNoContent {
		t.Fatalf("SSE query token status = %d, want %d", record.Code, http.StatusNoContent)
	}
}

func TestTrafficSamplerUsesCounterDeltas(t *testing.T) {
	t.Parallel()
	server := new(WebUIServer)
	start := time.Unix(100, 0)
	server.sampleTraffic(start, observability.Snapshot{Transport: observability.TransportSnapshot{ReceivedBytes: 1000, SentBytes: 800}})
	server.sampleTraffic(start.Add(2*time.Second), observability.Snapshot{Transport: observability.TransportSnapshot{ReceivedBytes: 5000, SentBytes: 2800}})
	server.trafficMu.RLock()
	sample := server.traffic
	server.trafficMu.RUnlock()
	if sample.inRate != 2000 || sample.outRate != 1000 || sample.peakRate != 2000 {
		t.Fatalf("traffic sample = in %d, out %d, peak %d; want 2000, 1000, 2000", sample.inRate, sample.outRate, sample.peakRate)
	}
}

func TestUpdateINIPreservesCommentsAndAddsKeys(t *testing.T) {
	t.Parallel()
	input := "# operator note\n[router]\nfamily = old # retained syntax replaced\nobsolete = remove-me\n\n[log]\nlevel = info\n"
	updates := []iniUpdate{
		{section: "router", key: "family", value: "new"},
		{section: "router", key: "floodfill", value: "true"},
		{section: "tunnel", key: "hops", value: "4"},
		{section: "router", key: "obsolete", remove: true},
	}
	got := updateINI(input, updates)
	for _, wanted := range []string{"# operator note", "family = new", "floodfill = true", "[tunnel]", "hops = 4", "[log]", "level = info"} {
		if !strings.Contains(got, wanted) {
			t.Fatalf("updateINI output missing %q:\n%s", wanted, got)
		}
	}
	if strings.Contains(got, "obsolete") {
		t.Fatalf("updateINI retained removed key:\n%s", got)
	}
}

func TestWebUIConfigViewMarshalsEmptyLists(t *testing.T) {
	t.Parallel()
	empty := state.ConfigurationOperating{}
	payload, err := json.Marshal(configFieldViews(&empty, &empty, &empty))
	if err != nil {
		t.Fatalf("marshal empty config view: %v", err)
	}
	for _, field := range []string{`"key":"reseed.endpoints"`, `"key":"addressbook.subscriptions"`, `"value":[]`, `"running":[]`} {
		if !bytes.Contains(payload, []byte(field)) {
			t.Fatalf("empty config JSON missing %s: %s", field, payload)
		}
	}
}

func TestWritePrivateFileAtomicSucceeds(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "ivnp.conf")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatalf("write initial file: %v", err)
	}
	if err := writePrivateFileAtomic(path, []byte("new\n")); err != nil {
		t.Fatalf("writePrivateFileAtomic: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read replaced file: %v", err)
	}
	if string(content) != "new\n" {
		t.Fatalf("replaced content = %q, want %q", content, "new\\n")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat replaced file: %v", err)
	}
	if permissions := info.Mode().Perm(); permissions != 0o600 {
		t.Fatalf("replaced permissions = %o, want 600", permissions)
	}
}

func TestWebUIServerRoutesAndMetricsEvents(t *testing.T) {
	server := newTestWebUIServer(t, WebUIConfig{ListenAddress: "127.0.0.1:0"})
	baseURL := startTestWebUIServer(t, server)
	client := &http.Client{Timeout: 3 * time.Second}

	for _, path := range []string{"/", "/api/status", "/api/metrics", "/api/tunnels", "/api/netdb?limit=5", "/api/destinations", "/api/config"} {
		response, requestErr := client.Get(baseURL + path)
		if requestErr != nil {
			t.Fatalf("GET %s: %v", path, requestErr)
		}
		body, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil {
			t.Fatalf("read GET %s: %v; close: %v", path, readErr, closeErr)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, body %s", path, response.StatusCode, body)
		}
	}

	eventsResponse, err := client.Get(baseURL + "/api/events")
	if err != nil {
		t.Fatalf("GET events: %v", err)
	}
	eventsReader := bufio.NewReader(eventsResponse.Body)
	eventLine, err := eventsReader.ReadString('\n')
	if err != nil {
		t.Fatalf("read SSE event name: %v", err)
	}
	dataLine, err := eventsReader.ReadString('\n')
	if err != nil {
		t.Fatalf("read SSE event data: %v", err)
	}
	if err = eventsResponse.Body.Close(); err != nil {
		t.Fatalf("close events response: %v", err)
	}
	if eventLine != "event: metrics\n" || !strings.HasPrefix(dataLine, "data: ") {
		t.Fatalf("SSE event = %q %q", eventLine, dataLine)
	}
	var envelope struct {
		Type    string          `json:"type"`
		Metrics metricsResponse `json:"metrics"`
	}
	if err = json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(dataLine, "data: "))), &envelope); err != nil {
		t.Fatalf("decode SSE metrics: %v", err)
	}
	if envelope.Type != "metrics" || envelope.Metrics.SampledAt <= 0 {
		t.Fatalf("SSE metrics envelope = %#v", envelope)
	}
}

func TestWebUIBootstrapEnforcesScriptCSP(t *testing.T) {
	server := newTestWebUIServer(t, WebUIConfig{ListenAddress: "127.0.0.1:0"})
	baseURL := startTestWebUIServer(t, server)
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("GET bootstrap: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read bootstrap: %v; close: %v", readErr, closeErr)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET bootstrap status = %d, body %s", response.StatusCode, body)
	}
	scriptSources, err := inlineScriptCSPHashes(body)
	if err != nil || scriptSources == "" {
		t.Fatalf("bootstrap CSP hashes = %q, error %v", scriptSources, err)
	}
	policy := response.Header.Get("Content-Security-Policy")
	if !strings.Contains(policy, "script-src 'self' "+scriptSources) || strings.Contains(policy, "'unsafe-inline'") {
		t.Fatalf("bootstrap CSP = %q", policy)
	}
}

func TestWebUIConfigUpdatePersistsAndReportsApplyMode(t *testing.T) {
	node, configPath, level := createTestNode(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: level}))
	server, err := NewWebUIServer(WebUIConfig{ListenAddress: "127.0.0.1:0", ConfigPath: configPath}, node, logger, level)
	if err != nil {
		t.Fatalf("create WebUI: %v", err)
	}
	baseURL := startTestWebUIServer(t, server)
	client := &http.Client{Timeout: 3 * time.Second}

	response, err := client.Get(baseURL + "/api/config")
	if err != nil {
		t.Fatalf("GET config: %v", err)
	}
	var view configView
	if err = json.NewDecoder(response.Body).Decode(&view); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if err = response.Body.Close(); err != nil {
		t.Fatalf("close config response: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET config status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	payload, err := json.Marshal(map[string]any{
		"revision": view.Revision,
		"changes": map[string]any{
			"log.level":   "debug",
			"tunnel.hops": 4,
		},
	})
	if err != nil {
		t.Fatalf("marshal config update: %v", err)
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPatch, baseURL+"/api/config", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("build PATCH config: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err = client.Do(request)
	if err != nil {
		t.Fatalf("PATCH config: %v", err)
	}
	updateBody, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read update result: %v", err)
	}
	if err = response.Body.Close(); err != nil {
		t.Fatalf("close update response: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("PATCH config status = %d, body %s", response.StatusCode, updateBody)
	}
	var result configUpdateResult
	if err = json.Unmarshal(updateBody, &result); err != nil {
		t.Fatalf("decode update result: %v", err)
	}
	if result.Status != "saved" {
		t.Errorf("update status = %q, want saved", result.Status)
	}
	if level.Level() != slog.LevelDebug {
		t.Fatalf("live log level = %v, want debug", level.Level())
	}
	if !slices.Contains(result.Applied, "log.level") || !slices.Contains(result.RestartRequired, "tunnel.hops") {
		t.Fatalf("update result = %#v", result)
	}
	if slices.Contains(result.Applied, "tunnel.hops") || slices.Contains(result.RestartRequired, "log.level") {
		t.Errorf("update reports incorrect apply mode: %#v", result)
	}
	persisted, err := state.ConfigurationLoadOperating(configPath)
	if err != nil {
		t.Fatalf("load persisted config: %v", err)
	}
	if persisted.Log.Level != "debug" || persisted.Tunnel.Hops != 4 || !persisted.Router.Transit {
		t.Fatalf("persisted config = log %q, hops %d, transit %v", persisted.Log.Level, persisted.Tunnel.Hops, persisted.Router.Transit)
	}
}

func TestWebUIProbeEndpoints(t *testing.T) {
	server := newTestWebUIServer(t, WebUIConfig{
		ListenAddress: "127.0.0.1:0",
		BearerToken:   "0123456789abcdef",
	})
	baseURL := startTestWebUIServer(t, server)

	// Node is not running yet in test harness, so healthz and readyz return 503 unavailable
	for _, probe := range []string{"/healthz", "/livez", "/readyz"} {
		response, err := http.Get(baseURL + probe)
		if err != nil {
			t.Fatalf("GET %s error = %v", probe, err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("GET %s status = %d, want 503, body %s", probe, response.StatusCode, body)
		}
		if !strings.Contains(string(body), "unavailable") {
			t.Fatalf("GET %s expected unavailable, got %s", probe, body)
		}
	}

	// Varz serves the /api/metrics telemetry, so it needs the bearer token.
	response, err := http.Get(baseURL + "/varz")
	if err != nil {
		t.Fatalf("GET /varz error = %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /varz without token status = %d, want 401", response.StatusCode)
	}
	request, err := http.NewRequest(http.MethodGet, baseURL+"/varz", nil)
	if err != nil {
		t.Fatalf("new /varz request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer 0123456789abcdef")
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("GET /varz error = %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET /varz status = %d, want 200, body %s", response.StatusCode, body)
	}
	if !strings.Contains(string(body), "bandwidth") {
		t.Fatalf("GET /varz expected bandwidth metrics, got %s", body)
	}
}

func TestWebUIConfigInMemoryConflict(t *testing.T) {
	node, _, level := createTestNode(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: level}))
	server, err := NewWebUIServer(WebUIConfig{
		ListenAddress: "127.0.0.1:0",
		ConfigPath:    "",
	}, node, logger, level)
	if err != nil {
		t.Fatalf("create WebUI server: %v", err)
	}
	baseURL := startTestWebUIServer(t, server)

	response, err := http.Get(baseURL + "/api/config")
	if err != nil {
		t.Fatalf("GET /api/config: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/config status = %d, want 200", response.StatusCode)
	}

	payload := `{"revision":"","changes":{"log.level":"debug"}}`
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPatch, baseURL+"/api/config", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("build PATCH /api/config: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("PATCH /api/config: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("PATCH /api/config status = %d, want 409, body: %s", response.StatusCode, body)
	}
}

func TestParseWebUIAllowedHosts(t *testing.T) {
	t.Parallel()
	valid, err := parseWebUIAllowedHosts("WebUI.proxy.example.com., 203.0.113.10, [2001:db8::1]")
	if err != nil {
		t.Fatalf("parseWebUIAllowedHosts valid error = %v", err)
	}
	want := []string{"webui.proxy.example.com", "203.0.113.10", "2001:db8::1"}
	if !slices.Equal(valid, want) {
		t.Fatalf("parseWebUIAllowedHosts = %v, want %v", valid, want)
	}
	empty, err := parseWebUIAllowedHosts("   ")
	if err != nil || len(empty) != 0 {
		t.Fatalf("parseWebUIAllowedHosts empty = %v, %v", empty, err)
	}
	for _, invalid := range []string{
		"*.proxy.example.com",
		"https://webui.example.com",
		"webui.example.com:443",
		"webui.example.com/path",
		"webui.example.com,",
		",webui.example.com",
		"-bad.example.com",
		"bad-.example.com",
		"bad..example.com",
		"bad host.example.com",
		"fe80::1%eth0",
		"[fe80::1%eth0]",
		"0.0.0.0",
		"::",
		"[::]",
		"::ffff:0.0.0.0",
		"224.0.0.1",
		"[ff02::1]",
	} {
		if _, err := parseWebUIAllowedHosts(invalid); err == nil {
			t.Errorf("parseWebUIAllowedHosts(%q) succeeded, want error", invalid)
		}
	}
}

func TestWebUIAllowedHostsReverseProxyIsolation(t *testing.T) {
	t.Parallel()
	const (
		token       = "secret-token-123456"
		allowedHost = "webui.example.com"
		otherHost   = "other-tenant.example.com"
	)

	// Auto-generates bearer token when AllowedHosts is set on loopback without explicit token.
	autoServer := newTestWebUIServer(t, WebUIConfig{
		ListenAddress: "127.0.0.1:7070",
		AllowedHosts:  []string{allowedHost},
	})
	if !autoServer.policy.requireAuth || len(autoServer.config.BearerToken) < 16 {
		t.Fatalf("auto-generated auth policy = requireAuth:%v tokenLen:%d", autoServer.policy.requireAuth, len(autoServer.config.BearerToken))
	}

	server := newTestWebUIServer(t, WebUIConfig{
		ListenAddress: "127.0.0.1:7070",
		BearerToken:   token,
		AllowedHosts:  []string{allowedHost},
	})
	passHandler := server.wrapMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, map[string]bool{
			"write_allowed": server.remoteWriteAllowed(r),
			"show_peers":    server.peerIdentitiesVisible(r),
		})
	}))

	newReq := func(method, path, host, remoteAddr string, headers map[string]string) *http.Request {
		req := httptest.NewRequest(method, "http://"+host+path, nil)
		req.Host = host
		req.RemoteAddr = remoteAddr
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return req
	}

	// 1. Unlisted host on the same proxy domain is rejected (DNS rebinding / cross-tenant guard).
	rec := httptest.NewRecorder()
	passHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", otherHost, "127.0.0.1:50000", map[string]string{
		"Authorization": "Bearer " + token,
	}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unlisted host status = %d, want 403", rec.Code)
	}

	// 2. Non-loopback socket client is still rejected even for an allowed host.
	rec = httptest.NewRecorder()
	passHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", allowedHost, "192.168.1.50:50000", map[string]string{
		"Authorization": "Bearer " + token,
	}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback remote addr status = %d, want 403", rec.Code)
	}

	// 3. Allowed host without bearer token gets 401 on /api/* and 200 on static /.
	rec = httptest.NewRecorder()
	passHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", allowedHost, "127.0.0.1:50000", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer token on /api/status = %d, want 401", rec.Code)
	}
	rec = httptest.NewRecorder()
	passHandler.ServeHTTP(rec, newReq(http.MethodGet, "/", allowedHost, "127.0.0.1:50000", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("static / on allowed host = %d, want 200", rec.Code)
	}

	// 4. Proxied request on allowed host is classified as remote: writes blocked and peers hidden.
	rec = httptest.NewRecorder()
	passHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", allowedHost, "127.0.0.1:50000", map[string]string{
		"Authorization": "Bearer " + token,
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("authorized allowed host status = %d, want 200", rec.Code)
	}
	var proxiedFlags map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &proxiedFlags); err != nil {
		t.Fatalf("decode proxied flags: %v", err)
	}
	if proxiedFlags["write_allowed"] || proxiedFlags["show_peers"] {
		t.Fatalf("proxied request inherited local loopback privileges: %+v", proxiedFlags)
	}

	// 5. Loopback Host with X-Forwarded-For is treated as remote.
	rec = httptest.NewRecorder()
	passHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", "127.0.0.1:7070", "127.0.0.1:50000", map[string]string{
		"Authorization":   "Bearer " + token,
		"X-Forwarded-For": "203.0.113.99",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("forwarded loopback status = %d, want 200", rec.Code)
	}
	var forwardedFlags map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &forwardedFlags); err != nil {
		t.Fatalf("decode forwarded flags: %v", err)
	}
	if forwardedFlags["write_allowed"] || forwardedFlags["show_peers"] {
		t.Fatalf("forwarded request inherited local loopback privileges: %+v", forwardedFlags)
	}

	// 6. Listener with external AllowedHosts fails closed even when Host is 127.0.0.1:7070
	// without forwarding headers, preventing privilege escalation through local TLS/TCP proxies.
	rec = httptest.NewRecorder()
	passHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", "127.0.0.1:7070", "127.0.0.1:50000", map[string]string{
		"Authorization": "Bearer " + token,
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback host on proxied listener status = %d, want 200", rec.Code)
	}
	var spoofedFlags map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &spoofedFlags); err != nil {
		t.Fatalf("decode spoofed loopback flags: %v", err)
	}
	if spoofedFlags["write_allowed"] || spoofedFlags["show_peers"] {
		t.Fatalf("listener with external AllowedHosts granted local privileges on loopback Host: %+v", spoofedFlags)
	}

	// 6b. Pure loopback listener without external AllowedHosts retains direct local privileges
	// while still isolating requests carrying forwarding headers.
	localOnly := newTestWebUIServer(t, WebUIConfig{ListenAddress: "127.0.0.1:7070"})
	localOnlyHandler := localOnly.wrapMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, map[string]bool{
			"write_allowed": localOnly.remoteWriteAllowed(r),
			"show_peers":    localOnly.peerIdentitiesVisible(r),
		})
	}))
	rec = httptest.NewRecorder()
	localOnlyHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", "127.0.0.1:7070", "127.0.0.1:50000", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("local-only direct status = %d, want 200", rec.Code)
	}
	var localFlags map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &localFlags); err != nil {
		t.Fatalf("decode local flags: %v", err)
	}
	if !localFlags["write_allowed"] || !localFlags["show_peers"] {
		t.Fatalf("local-only direct request lost loopback privileges: %+v", localFlags)
	}
	rec = httptest.NewRecorder()
	localOnlyHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", "127.0.0.1:7070", "127.0.0.1:50000", map[string]string{
		"X-Forwarded-For": "203.0.113.99",
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("local-only forwarded status = %d, want 200", rec.Code)
	}
	var localForwardedFlags map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &localForwardedFlags); err != nil {
		t.Fatalf("decode local forwarded flags: %v", err)
	}
	if localForwardedFlags["write_allowed"] || localForwardedFlags["show_peers"] {
		t.Fatalf("local-only forwarded request kept loopback privileges: %+v", localForwardedFlags)
	}

	// 7. Same-origin HTTPS mutation passes Origin check (including default port :443 and trailing dot);
	// cross-origin, cross-port, and malformed Origin mutations are blocked.
	writeServer := newTestWebUIServer(t, WebUIConfig{
		ListenAddress:    "127.0.0.1:7070",
		BearerToken:      token,
		AllowedHosts:     []string{allowedHost},
		AllowRemoteWrite: true,
		ShowPeers:        true,
	})
	writeHandler := writeServer.wrapMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONResponse(w, http.StatusOK, map[string]bool{
			"write_allowed": writeServer.remoteWriteAllowed(r),
			"show_peers":    writeServer.peerIdentitiesVisible(r),
		})
	}))
	rec = httptest.NewRecorder()
	writeHandler.ServeHTTP(rec, newReq(http.MethodPatch, "/api/config", allowedHost, "127.0.0.1:50000", map[string]string{
		"Authorization": "Bearer " + token,
		"Origin":        "https://" + allowedHost,
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("same-origin HTTPS PATCH status = %d, want 200, body %q", rec.Code, rec.Body.String())
	}
	var optInFlags map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &optInFlags); err != nil {
		t.Fatalf("decode opt-in flags: %v", err)
	}
	if !optInFlags["write_allowed"] || !optInFlags["show_peers"] {
		t.Fatalf("opt-in remote flags not respected: %+v", optInFlags)
	}
	for _, tc := range []struct {
		name       string
		host       string
		origin     string
		wantStatus int
	}{
		{name: "https default port 443 on Host", host: allowedHost + ":443", origin: "https://" + allowedHost, wantStatus: http.StatusOK},
		{name: "https default port and trailing dot", host: "WEBUI.EXAMPLE.COM.:443", origin: "https://" + allowedHost, wantStatus: http.StatusOK},
		{name: "http default port 80 on Host", host: "localhost:80", origin: "http://localhost", wantStatus: http.StatusOK},
		{name: "http origin vs https port 443 Host", host: allowedHost + ":443", origin: "http://" + allowedHost, wantStatus: http.StatusForbidden},
		{name: "cross-port localhost origin", host: "localhost:7070", origin: "http://localhost:8080", wantStatus: http.StatusForbidden},
		{name: "cross-origin mutation", host: allowedHost, origin: "https://attacker.example", wantStatus: http.StatusForbidden},
		{name: "origin with path rejected", host: allowedHost, origin: "https://" + allowedHost + "/evil", wantStatus: http.StatusForbidden},
	} {
		rec = httptest.NewRecorder()
		writeHandler.ServeHTTP(rec, newReq(http.MethodPatch, "/api/config", tc.host, "127.0.0.1:50000", map[string]string{
			"Authorization": "Bearer " + token,
			"Origin":        tc.origin,
		}))
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s status = %d, want %d, body %q", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
		}
	}

	// 8. Delegated auth (-webui-auth=false) with AllowedHosts drops only token, keeps Host guard.
	delegated := newTestWebUIServer(t, WebUIConfig{
		ListenAddress: "127.0.0.1:7070",
		DisableAuth:   true,
		AllowedHosts:  []string{allowedHost},
	})
	delegatedHandler := delegated.wrapMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	rec = httptest.NewRecorder()
	delegatedHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", allowedHost, "127.0.0.1:50000", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delegated auth allowed host status = %d, want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	delegatedHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", otherHost, "127.0.0.1:50000", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("delegated auth unlisted host status = %d, want 403", rec.Code)
	}

	// 9. Non-loopback listener with AllowedHosts enforces the exact allowlist
	// even for IP literals (both with and without token authentication).
	for _, disableAuth := range []bool{false, true} {
		nonLoopback := newTestWebUIServer(t, WebUIConfig{
			ListenAddress: "0.0.0.0:7070",
			BearerToken:   token,
			DisableAuth:   disableAuth,
			AllowedHosts:  []string{allowedHost},
		})
		nlHandler := nonLoopback.wrapMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		headers := map[string]string{}
		if !disableAuth {
			headers["Authorization"] = "Bearer " + token
		}
		for _, tc := range []struct {
			host       string
			wantStatus int
		}{
			{host: allowedHost, wantStatus: http.StatusNoContent},
			{host: "127.0.0.1:7070", wantStatus: http.StatusNoContent},
			{host: "192.168.1.20:7070", wantStatus: http.StatusForbidden},
			{host: otherHost, wantStatus: http.StatusForbidden},
		} {
			rec = httptest.NewRecorder()
			nlHandler.ServeHTTP(rec, newReq(http.MethodGet, "/api/status", tc.host, "192.168.1.50:50000", headers))
			if rec.Code != tc.wantStatus {
				t.Fatalf("non-loopback disableAuth=%v host=%q status = %d, want %d", disableAuth, tc.host, rec.Code, tc.wantStatus)
			}
		}
	}
}

type deadlineRecordingWriter struct {
	httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *deadlineRecordingWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func TestWebUISSEOutlivesServerWriteTimeout(t *testing.T) {
	t.Parallel()
	server := newTestWebUIServer(t, WebUIConfig{ListenAddress: "127.0.0.1:0"})

	// Unit-check deadline bracketing: bounded deadline before write, cleared after flush.
	rec := &deadlineRecordingWriter{ResponseRecorder: *httptest.NewRecorder()}
	if err := writeSSEMetricsFrame(rec, http.NewResponseController(rec), []byte(`{"type":"metrics"}`)); err != nil {
		t.Fatalf("writeSSEMetricsFrame: %v", err)
	}
	if len(rec.deadlines) != 2 || rec.deadlines[0].IsZero() || !rec.deadlines[1].IsZero() {
		t.Fatalf("SSE write deadlines = %v, want [non-zero, zero]", rec.deadlines)
	}

	// Integration-check against a real HTTP server with a short WriteTimeout.
	ts := httptest.NewUnstartedServer(http.HandlerFunc(server.handleEvents))
	ts.Config.WriteTimeout = 50 * time.Millisecond
	ts.Start()
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/events", nil)
	if err != nil {
		t.Fatalf("new SSE request: %v", err)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /api/events: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/events status = %d, want 200", resp.StatusCode)
	}

	reader := bufio.NewReader(resp.Body)
	readFrame := func() string {
		t.Helper()
		eventLine, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatalf("read SSE event line: %v", readErr)
		}
		dataLine, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatalf("read SSE data line: %v", readErr)
		}
		if _, readErr = reader.ReadString('\n'); readErr != nil {
			t.Fatalf("read SSE terminator line: %v", readErr)
		}
		if eventLine != "event: metrics\n" {
			t.Fatalf("SSE event line = %q, want event: metrics", eventLine)
		}
		return dataLine
	}

	first := readFrame()
	if !strings.HasPrefix(first, "data: ") {
		t.Fatalf("initial SSE frame = %q", first)
	}

	// Wait longer than WriteTimeout, then broadcast a second frame.
	timer := time.NewTimer(80 * time.Millisecond)
	<-timer.C
	server.broadcast([]byte(`{"type":"metrics","metrics":{"sampled_at":42}}`))

	second := readFrame()
	if !strings.Contains(second, `"sampled_at":42`) {
		t.Fatalf("second SSE frame = %q, want sampled_at:42", second)
	}
}

func TestWebUICloseRejectsNewReseedAction(t *testing.T) {
	t.Parallel()
	server := newTestWebUIServer(t, WebUIConfig{ListenAddress: "127.0.0.1:0"})
	if err := server.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	var gotErr error
	server.sampleNode(func(current *node.Subsystem) {
		gotErr = server.startReseedAction(current)
	})
	if !errors.Is(gotErr, net.ErrClosed) {
		t.Fatalf("startReseedAction after Close = %v, want %v", gotErr, net.ErrClosed)
	}
}

func TestWebUIStatusVeilOnlyReachabilityAndTransports(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "ivnp.conf")
	configText := strings.Join([]string{
		"[paths]",
		"data_dir = data",
		"",
		"[network]",
		"id = 105",
		"profile = dedicated",
		"",
		"[ntcp2]",
		"enabled = false",
		"",
		"[ssu2]",
		"enabled = false",
		"",
		"[vtls]",
		"enabled = true",
		"bind_host = 127.0.0.1",
		"bind_port = 14443",
		"",
		"[vquic]",
		"enabled = true",
		"bind_host = 127.0.0.1",
		"bind_port = 14444",
		"",
		"[log]",
		"level = info",
		"",
	}, "\n")
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatalf("write veil-only config: %v", err)
	}
	cfg, err := state.ConfigurationLoadOperating(configPath)
	if err != nil {
		t.Fatalf("load veil-only config: %v", err)
	}
	level := new(slog.LevelVar)
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: level}))
	sub, err := node.NewSubsystem(cfg, node.Options{Logger: logger})
	if err != nil {
		t.Fatalf("create veil-only node: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := sub.Close(); closeErr != nil {
			t.Errorf("close veil-only node: %v", closeErr)
		}
	})
	metrics := sub.Registry()
	metrics.SetTransportVTLSSessions(4)
	metrics.SetTransportVQUICSessions(9)

	server, err := NewWebUIServer(WebUIConfig{ListenAddress: "127.0.0.1:0", ConfigPath: configPath}, sub, logger, level)
	if err != nil {
		t.Fatalf("create WebUI server: %v", err)
	}
	queryStatus := func() statusResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://localhost:7070/api/status", nil)
		req.RemoteAddr = "127.0.0.1:42000"
		req.Host = "localhost:7070"
		server.wrapMiddleware(server.withNode(server.handleStatus)).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/status = %d, body=%s", rec.Code, rec.Body.String())
		}
		var resp statusResponse
		if decErr := json.Unmarshal(rec.Body.Bytes(), &resp); decErr != nil {
			t.Fatalf("decode /api/status: %v", decErr)
		}
		return resp
	}

	before := queryStatus()
	if before.Reachability != "testing" {
		t.Fatalf("veil-only reachability before probe = %q, want testing (not disabled)", before.Reachability)
	}
	if !before.Transports.VTLS.Enabled || before.Transports.VTLS.ActiveSessions != 4 {
		t.Fatalf("vtls status = %+v, want enabled=true active_sessions=4", before.Transports.VTLS)
	}
	if !before.Transports.VQUIC.Enabled || before.Transports.VQUIC.ActiveSessions != 9 {
		t.Fatalf("vquic status = %+v, want enabled=true active_sessions=9", before.Transports.VQUIC)
	}
	if before.Transports.NTCP2.Enabled || before.Transports.SSU2.Enabled {
		t.Fatalf("classic transports unexpectedly enabled: ntcp2=%+v ssu2=%+v", before.Transports.NTCP2, before.Transports.SSU2)
	}
}
