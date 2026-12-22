package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"gosuda.org/ivnp/state"
)

func TestRunPrintsVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(-version) code = %d, want 0", code)
	}
	if got, want := stdout.String(), resolvedVersion()+"\n"; got != want {
		t.Fatalf("run(-version) stdout = %q, want %q", got, want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("run(-version) stderr = %q, want empty", stderr.String())
	}
	for _, tc := range []struct {
		override string
		modVer   string
		want     string
	}{
		{"dev", "v0.8.1", "v0.8.1"},
		{"dev", "(devel)", "dev"},
		{"dev", "", "dev"},
		{"v0.9.0-custom", "v0.8.1", "v0.9.0-custom"},
	} {
		if got := versionFromBuildInfo(tc.override, tc.modVer); got != tc.want {
			t.Errorf("versionFromBuildInfo(%q, %q) = %q, want %q", tc.override, tc.modVer, got, tc.want)
		}
	}
}

func TestRunRejectsInvalidArguments(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{name: "unknown flag", args: []string{"-unknown"}, wantStderr: "flag provided but not defined"},
		{name: "positional argument", args: []string{"unexpected"}, wantStderr: "ivnpd: unexpected positional arguments"},
		{name: "invalid allowed host wildcard", args: []string{"-webui-allowed-hosts", "*.proxy.example.com"}, wantStderr: "invalid -webui-allowed-hosts"},
		{name: "invalid allowed host scheme", args: []string{"-webui-allowed-hosts", "https://webui.example.com"}, wantStderr: "invalid -webui-allowed-hosts"},
		{name: "invalid allowed host port", args: []string{"-webui-allowed-hosts", "webui.example.com:443"}, wantStderr: "invalid -webui-allowed-hosts"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(test.args, &stdout, &stderr); code != 2 {
				t.Fatalf("run(%q) code = %d, want 2", test.args, code)
			}
			if stdout.Len() != 0 {
				t.Fatalf("run(%q) stdout = %q, want empty", test.args, stdout.String())
			}
			if !strings.Contains(stderr.String(), test.wantStderr) {
				t.Fatalf("run(%q) stderr = %q, want substring %q", test.args, stderr.String(), test.wantStderr)
			}
		})
	}
}

func TestRunTestConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "ivnp.conf")
	if err := os.WriteFile(configPath, []byte("[router]\nfloodfill = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"-test-config", "-config", configPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run(-test-config) code = %d, want 0, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "configuration is valid") {
		t.Fatalf("run(-test-config) stdout = %q, want valid message", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	missingPath := filepath.Join(dir, "nonexistent.conf")
	code = run([]string{"-test-config", "-config", missingPath}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("run(-test-config with missing file) code = %d, want 1", code)
	}
}

func TestApplyConfigOverrides(t *testing.T) {
	cfg := state.ConfigurationDefaultOperating()
	applyConfigOverrides(&cfg, "/tmp/custom-data", "DEBUG", "JSON", true, true, true, true)
	if cfg.DataDir != "/tmp/custom-data" {
		t.Errorf("DataDir = %q, want /tmp/custom-data", cfg.DataDir)
	}
	if cfg.Log.Level != "debug" {
		t.Errorf("Log.Level = %q, want debug", cfg.Log.Level)
	}
	if cfg.Log.Format != "json" {
		t.Errorf("Log.Format = %q, want json", cfg.Log.Format)
	}
	if !cfg.HTTPProxy.Enabled {
		t.Errorf("HTTPProxy.Enabled = false, want true")
	}
	if !cfg.SOCKS5.Enabled {
		t.Errorf("SOCKS5.Enabled = false, want true")
	}
	// Explicit false flags must override enabled config values, while unset flags preserve config.
	applyConfigOverrides(&cfg, "", "", "", false, false, false, false)
	if !cfg.HTTPProxy.Enabled || !cfg.SOCKS5.Enabled {
		t.Errorf("unset proxy flags altered enabled config: http=%v socks5=%v", cfg.HTTPProxy.Enabled, cfg.SOCKS5.Enabled)
	}
	applyConfigOverrides(&cfg, "", "", "", true, false, true, false)
	if cfg.HTTPProxy.Enabled || cfg.SOCKS5.Enabled {
		t.Errorf("explicit false proxy flags did not disable proxies: http=%v socks5=%v", cfg.HTTPProxy.Enabled, cfg.SOCKS5.Enabled)
	}
}

func TestINIDefinesKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	emptyPath := filepath.Join(dir, "empty.conf")
	if err := os.WriteFile(emptyPath, []byte("# comment\n[router]\nfloodfill = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if iniDefinesKey(emptyPath, "http_proxy", "enabled") {
		t.Fatal("empty.conf unexpectedly reported [http_proxy] enabled")
	}
	disabledPath := filepath.Join(dir, "disabled.conf")
	if err := os.WriteFile(disabledPath, []byte("[http_proxy] # inline comment\nenabled = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !iniDefinesKey(disabledPath, "http_proxy", "enabled") {
		t.Fatal("disabled.conf did not detect [http_proxy] enabled with inline section comment")
	}

	// Verify WebUI PATCH persists disabling http_proxy.enabled on a fresh/empty
	// ivnp.conf where [http_proxy] enabled is omitted (daemon default is true).
	server := newTestWebUIServer(t, WebUIConfig{
		ListenAddress: "127.0.0.1:0",
		ConfigPath:    emptyPath,
	})
	rawEmpty, err := os.ReadFile(emptyPath)
	if err != nil {
		t.Fatal(err)
	}
	reply := server.applyConfigPatch("127.0.0.1:50000", configPatchRequest{
		Revision: configRevision(rawEmpty),
		Changes:  map[string]json.RawMessage{"http_proxy.enabled": json.RawMessage("false")},
	})
	if reply.status != http.StatusOK {
		t.Fatalf("PATCH http_proxy.enabled=false status = %d, want 200 (body=%+v)", reply.status, reply.body)
	}
	res, ok := reply.body.(configUpdateResult)
	if !ok || res.Status != configStatusSaved {
		t.Fatalf("PATCH http_proxy.enabled=false result = %+v, want status=%q", reply.body, configStatusSaved)
	}
	if !iniDefinesKey(emptyPath, "http_proxy", "enabled") {
		t.Fatal("PATCH http_proxy.enabled=false did not write [http_proxy] enabled to config file")
	}
	parsedAfter, err := parseOperatingWithDaemonDefaults(func() string {
		b, readErr := os.ReadFile(emptyPath)
		if readErr != nil {
			t.Fatal(readErr)
		}
		return string(b)
	}(), emptyPath)
	if err != nil {
		t.Fatal(err)
	}
	if parsedAfter.HTTPProxy.Enabled {
		t.Fatal("HTTPProxy.Enabled remained true after PATCH disabling it")
	}
}

func TestRunTestConfigMemory(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-memory", "-test-config"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run(-memory -test-config) code = %d, want 0, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "configuration is valid") {
		t.Fatalf("run(-memory -test-config) stdout = %q, want valid message", stdout.String())
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "custom.conf")
	if err := os.WriteFile(configPath, []byte("[router]\nfloodfill = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"-memory", "-config", configPath, "-test-config"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run(-memory -config ... -test-config) code = %d, want 0, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "configuration is valid") {
		t.Fatalf("run(-memory -config ... -test-config) stdout = %q, want valid message", stdout.String())
	}
}

func TestClearStoragePaths(t *testing.T) {
	cfg := state.ConfigurationDefaultOperating()
	cfg.NetDB.BootstrapRouterInfoPaths = []string{"/tmp/routerinfo"}
	clearStoragePaths(&cfg)
	if cfg.DataDir != "" || cfg.StateDir != "" || cfg.StatePath != "" || cfg.KeyPath != "" {
		t.Errorf("clearStoragePaths did not clear node state paths: %+v", cfg)
	}
	if cfg.AddressBook.PrivateHostsPath != "" || cfg.AddressBook.UserHostsPath != "" ||
		cfg.AddressBook.HostsPath != "" || cfg.AddressBook.StatePath != "" {
		t.Errorf("clearStoragePaths did not clear addressbook paths: %+v", cfg.AddressBook)
	}
	if len(cfg.NetDB.BootstrapRouterInfoPaths) != 0 {
		t.Errorf("clearStoragePaths did not clear bootstrap router info paths: %+v", cfg.NetDB.BootstrapRouterInfoPaths)
	}
}

func TestWebUIBearerTokenHonorsEnvironment(t *testing.T) {
	t.Parallel()
	const envToken, flagToken = "environment-token-123", "flag-token-1234567"
	getenv := func(name string) string {
		if name == "IVNPD_WEBUI_TOKEN" {
			return envToken
		}
		return ""
	}
	if got := webUIBearerToken("", getenv); got != envToken {
		t.Fatalf("webUIBearerToken without flag = %q, want the environment token", got)
	}
	if got := webUIBearerToken(flagToken, getenv); got != flagToken {
		t.Fatalf("webUIBearerToken with flag = %q, want the flag token", got)
	}
	for _, listen := range []string{"127.0.0.1:7070", "localhost:7070", "[::1]:7070", "0.0.0.0:7070"} {
		t.Run(listen, func(t *testing.T) {
			t.Parallel()
			server := newTestWebUIServer(t, WebUIConfig{ListenAddress: listen, BearerToken: webUIBearerToken("", getenv)})
			if !server.policy.requireAuth || server.config.BearerToken != envToken {
				t.Fatalf("listener %s ignored IVNPD_WEBUI_TOKEN: requireAuth=%v", listen, server.policy.requireAuth)
			}
		})
	}
}

func TestRunHealthCheckFlag(t *testing.T) {
	t.Parallel()
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-healthcheck", okSrv.URL}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(-healthcheck ok) = %d, want 0", code)
	}
	if code := run([]string{"-healthcheck", failSrv.URL}, &stdout, &stderr); code != 1 {
		t.Fatalf("run(-healthcheck 503) = %d, want 1", code)
	}
}

type blockingDrainer struct {
	started chan struct{}
	aborted bool
}

func (b *blockingDrainer) Drain(ctx context.Context) error {
	close(b.started)
	<-ctx.Done()
	b.aborted = true
	return ctx.Err()
}

func TestDrainBeforeShutdownAbortsOnSecondSignal(t *testing.T) {
	t.Parallel()
	sigCh := make(chan os.Signal, 2)
	drainer := &blockingDrainer{started: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		drainBeforeShutdown(sigCh, drainer, 5*time.Minute, nil)
		close(done)
	}()
	<-drainer.started
	sigCh <- syscall.SIGTERM
	select {
	case <-done:
		if !drainer.aborted {
			t.Fatal("drainBeforeShutdown returned without cancelling drain context")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second signal did not abort graceful drain promptly")
	}
}
