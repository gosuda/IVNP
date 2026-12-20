package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/state"
)

func startTestInMemoryNode(t *testing.T, netID uint32) *node.Subsystem {
	t.Helper()
	cfg := state.ConfigurationDefaultOperating()
	clearStoragePaths(&cfg)
	cfg.Network.ID = netID
	cfg.Network.Profile = state.ConfigurationNetworkProfileDedicated
	cfg.NTCP2.Enabled = true
	cfg.NTCP2.Bind = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
	cfg.NTCP2.Advertised = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
	cfg.SSU2.Enabled = false
	cfg.Reseed.Endpoints = nil
	cfg.Reseed.PriorityEndpoints = nil
	cfg.HTTPProxy.Enabled = false
	cfg.SOCKS5.Enabled = false
	cfg.SAM.Enabled = false
	cfg.Control.Enabled = false
	cfg.Metrics.Enabled = false
	cfg.AddressBook.Enabled = false
	cfg.Tunnel.DisableIPRestriction = true
	cfg.NetDB.DisableBucketSubnetQuota = true

	sub, err := node.NewSubsystem(cfg, node.Options{
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Embedded: true,
	})
	if err != nil {
		t.Fatalf("node.NewSubsystem: %v", err)
	}
	if err := sub.Start(t.Context()); err != nil {
		_ = sub.Close()
		t.Fatalf("node.Start: %v", err)
	}
	t.Cleanup(func() { _ = sub.Close() })
	return sub
}

func TestWebUIRouterInfoExportAndManualPeerImport(t *testing.T) {
	nodeA := startTestInMemoryNode(t, 105)
	nodeB := startTestInMemoryNode(t, 105)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srvA, err := NewWebUIServer(WebUIConfig{ListenAddress: "127.0.0.1:0"}, nodeA, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srvA.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvA.Close() })

	srvB, err := NewWebUIServer(WebUIConfig{ListenAddress: "127.0.0.1:0"}, nodeB, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srvB.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvB.Close() })

	client := &http.Client{}
	urlA := "http://" + srvA.Addr().String()
	urlB := "http://" + srvB.Addr().String()

	// 1. Export nodeA's RouterInfo as raw .dat and JSON.
	resp, err := client.Get(urlA + "/api/router-info")
	if err != nil {
		t.Fatal(err)
	}
	rawA, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(rawA) == 0 {
		t.Fatalf("GET /api/router-info raw status=%d len=%d", resp.StatusCode, len(rawA))
	}

	resp, err = client.Get(urlA + "/api/router-info?format=json")
	if err != nil {
		t.Fatal(err)
	}
	var jsonA webUIRouterInfoResponse
	if err := json.NewDecoder(resp.Body).Decode(&jsonA); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || jsonA.NetworkID != 105 {
		t.Fatalf("GET /api/router-info?format=json = %+v (status %d)", jsonA, resp.StatusCode)
	}
	decodedA, err := base64.StdEncoding.DecodeString(jsonA.RouterInfoBase64)
	if err != nil || !bytes.Equal(decodedA, rawA) {
		t.Fatalf("JSON RouterInfo mismatch: err=%v", err)
	}

	// 2. Import nodeA into nodeB via POST /api/peers/import (raw binary).
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, urlB+"/api/peers/import", bytes.NewReader(rawA))
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var importResp webUIImportPeersResponse
	if err := json.NewDecoder(resp.Body).Decode(&importResp); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	hashA := nodeA.Hash()
	wantHashA := foundation.EncodeI2PBase64(hashA[:])
	if resp.StatusCode != http.StatusOK || importResp.Count != 1 || importResp.Imported[0].Hash != wantHashA {
		t.Fatalf("POST /api/peers/import = %+v (status %d), want hash %s", importResp, resp.StatusCode, wantHashA)
	}

	// 3. Export nodeA's RouterInfo back out of nodeB's NetDB by hash.
	resp, err = client.Get(urlB + "/api/router-info?hash=" + foundation.B32(hashA))
	if err != nil {
		t.Fatal(err)
	}
	gotFromB, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotFromB, rawA) {
		t.Fatalf("GET nodeB /api/router-info?hash=nodeA status=%d match=%t", resp.StatusCode, bytes.Equal(gotFromB, rawA))
	}

	// 4. Reject a RouterInfo from a different netId (netId=2 into netId=105 node).
	nodePub := startTestInMemoryNode(t, 2)
	rawPub, err := nodePub.ExportLocalRouterInfo()
	if err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, urlB+"/api/peers/import", bytes.NewReader(rawPub))
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-netId import status = %d, want 400", resp.StatusCode)
	}
}

func TestWebUIRouterHashAndHostRejectUnicodeFolding(t *testing.T) {
	for _, bad := range []string{
		strings.Repeat("a", 51) + "\u017f.b32.i2p",
		strings.Repeat("a", 51) + "\u0131.b32.i2p",
		"short.b32.i2p",
	} {
		if _, err := parseWebUIRouterHash(bad); err == nil {
			t.Fatalf("parseWebUIRouterHash(%q) succeeded, want error", bad)
		}
	}
	if _, _, ok := canonicalHostPort("bank.\u212a", "80"); ok {
		t.Fatal("canonicalHostPort accepted U+212A")
	}
	if remoteIsLoopback("") || remoteIsLoopback("127.0.0.1") || remoteIsLoopback("localhost:8080") {
		t.Fatal("remoteIsLoopback accepted empty, bare, or hostname address")
	}
	if !remoteIsLoopback("[::ffff:127.0.0.1]:8080") {
		t.Fatal("remoteIsLoopback rejected mapped loopback host:port")
	}
}
