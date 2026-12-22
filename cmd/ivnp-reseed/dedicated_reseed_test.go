package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

func buildSignedTestRouterInfo(t *testing.T, netID uint8, transport, host string, port uint16, extraOpts map[string]string) (foundation.NetworkDatabaseRouterInfo, []byte) {
	t.Helper()
	owner, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	id, err := owner.Identity()
	if err != nil {
		t.Fatal(err)
	}
	_, priv := owner.SigningKeyPair()
	raw := append([]byte(nil), id.Bytes()...)
	raw = binary.BigEndian.AppendUint64(raw, uint64(time.Now().UnixMilli()))
	raw = append(raw, 1) // 1 address
	raw = append(raw, 4) // cost
	raw = binary.BigEndian.AppendUint64(raw, 0)
	raw = append(raw, byte(len(transport)))
	raw = append(raw, transport...)

	addrEntries := []foundation.MappingEntry{
		{Key: []byte("host"), Value: []byte(host)},
		{Key: []byte("port"), Value: []byte(strconv.Itoa(int(port)))},
	}
	for k, v := range extraOpts {
		addrEntries = append(addrEntries, foundation.MappingEntry{Key: []byte(k), Value: []byte(v)})
	}
	sort.Slice(addrEntries, func(i, j int) bool { return bytes.Compare(addrEntries[i].Key, addrEntries[j].Key) < 0 })
	addrMapLen, err := foundation.MappingEncodedLen(addrEntries)
	if err != nil {
		t.Fatal(err)
	}
	addrMap := make([]byte, addrMapLen)
	if _, err := foundation.MarshalMappingTo(addrMap, addrEntries); err != nil {
		t.Fatal(err)
	}
	raw = append(raw, addrMap...)
	raw = append(raw, 0) // peers

	riEntries := []foundation.MappingEntry{
		{Key: []byte("caps"), Value: []byte("LRf")},
		{Key: []byte("netId"), Value: []byte(strconv.Itoa(int(netID)))},
		{Key: []byte("router.version"), Value: []byte("0.9.67")},
	}
	sort.Slice(riEntries, func(i, j int) bool { return bytes.Compare(riEntries[i].Key, riEntries[j].Key) < 0 })
	riMapLen, err := foundation.MappingEncodedLen(riEntries)
	if err != nil {
		t.Fatal(err)
	}
	riMap := make([]byte, riMapLen)
	if _, err := foundation.MarshalMappingTo(riMap, riEntries); err != nil {
		t.Fatal(err)
	}
	raw = append(raw, riMap...)
	raw = append(raw, ed25519.Sign(priv, raw)...)
	ri, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ri, raw
}

func TestDedicatedReseedIsolationAndMultiNetworkServing(t *testing.T) {
	// 1. Validate parseDedicatedNetIDs rejects public netId=2, primary, and invalid values.
	if _, err := parseDedicatedNetIDs("2", 2); err == nil {
		t.Fatal("expected parseDedicatedNetIDs to reject netId=2")
	}
	if _, err := parseDedicatedNetIDs("77,2", 2); err == nil {
		t.Fatal("expected parseDedicatedNetIDs to reject netId=2 in list")
	}
	ids, err := parseDedicatedNetIDs("106, 105, 105", 2)
	if err != nil || len(ids) != 2 || ids[0] != 105 || ids[1] != 106 {
		t.Fatalf("parseDedicatedNetIDs = %v, err=%v", ids, err)
	}

	// 2. Public netId=2 PeerStore strictly rejects netId=105 peers AND netId=2 peers with VTLS/VQUIC addresses.
	pubStore := NewPeerStoreForNetwork(2)
	pubValidRI, pubValidRaw := buildSignedTestRouterInfo(t, 2, "NTCP2", "198.51.100.10", 12345, map[string]string{
		"s": foundation.EncodeI2PBase64(make([]byte, 32)),
		"i": foundation.EncodeI2PBase64(make([]byte, 16)),
		"v": "2",
	})
	if _, added := pubStore.AddOrUpdate(pubValidRI, pubValidRaw); !added {
		t.Fatal("expected valid netId=2 NTCP2 peer to be admitted to public store")
	}
	pubSpoofedVeilRI, pubSpoofedVeilRaw := buildSignedTestRouterInfo(t, 2, "VTLS", "198.51.100.11", 443, map[string]string{
		"pk":  foundation.EncodeI2PBase64(make([]byte, 32)),
		"sni": "swcdn.apple.com",
		"v":   "2",
	})
	if _, added := pubStore.AddOrUpdate(pubSpoofedVeilRI, pubSpoofedVeilRaw); added {
		t.Fatal("public netId=2 store must reject RouterInfo carrying VTLS address")
	}
	dedVTLS, dedVTLSRaw := buildSignedTestRouterInfo(t, 105, "VTLS", "203.0.113.10", 443, map[string]string{
		"dv":  "1",
		"pk":  foundation.EncodeI2PBase64(make([]byte, 32)),
		"sb":  "0f",
		"sc":  "1",
		"sid": "deadbeef11223344",
		"sni": "swcdn.apple.com",
		"v":   "2",
	})
	if _, added := pubStore.AddOrUpdate(dedVTLS, dedVTLSRaw); added {
		t.Fatal("public netId=2 store must reject netId=105 peer")
	}
	dedVQUIC, dedVQUICRaw := buildSignedTestRouterInfo(t, 105, "VQUIC", "203.0.113.20", 443, map[string]string{
		"dv":  "1",
		"pk":  foundation.EncodeI2PBase64(make([]byte, 32)),
		"sb":  "0018",
		"sc":  "4",
		"sid": "deadbeef11223344",
		"sni": "secret-dedicated-vquic.example",
		"v":   "2",
	})

	// 3. Build dedicated SU3 archive from seed directory (ignoring stray netId=2 and corrupt files).
	seedRoot := t.TempDir()
	net105Dir := filepath.Join(seedRoot, "net-105")
	if err := os.MkdirAll(net105Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(net105Dir, "vtls.dat"), dedVTLSRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(net105Dir, "vquic.dat"), dedVQUICRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Plant a foreign netId=2 file and garbage file to ensure they are filtered out.
	if err := os.WriteFile(filepath.Join(net105Dir, "wrong-net.dat"), pubValidRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(net105Dir, "corrupt.dat"), []byte("not-a-router-info"), 0o600); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	privKey, err := initSigningKey("test-dedicated-reseed-seed-phrase", seedKDFHKDF, "reseed@ivnp.test", logger)
	if err != nil {
		t.Fatal(err)
	}

	pubSU3, err := BuildSU3([]PeerRecord{{Hash: pubValidRI.Hash(), Raw: pubValidRaw, IsFloodfill: true, HasNTCP2: true}}, "reseed@ivnp.test", privKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dedPkg, err := BuildDedicatedPackageFromDir(seedRoot, 105, "reseed@ivnp.test", privKey, time.Now())
	if err != nil {
		t.Fatalf("BuildDedicatedPackageFromDir: %v", err)
	}
	if dedPkg.PeerCount != 2 {
		t.Fatalf("dedicated package PeerCount = %d, want 2 (VTLS + VQUIC, excluding netId=2 and corrupt)", dedPkg.PeerCount)
	}
	if peersInZip, _, inspectErr := InspectSU3Archive(dedPkg.SU3Data); inspectErr != nil || peersInZip != 2 {
		t.Fatalf("InspectSU3Archive(dedicated) = %d, err=%v", peersInZip, inspectErr)
	}

	// 4. Mount both public and dedicated packages on ReseedServer and verify routing + zero public leakage.
	srv := NewReseedServer(ServerConfig{NetworkID: 2, SignerID: "reseed@ivnp.test", CacheDuration: time.Minute}, pubStore)
	srv.UpdatePackage(ReseedPackage{
		GeneratedAt:    time.Now(),
		PeerCount:      1,
		FloodfillCount: 1,
		SU3Data:        pubSU3,
		ETag:           `"pub-etag"`,
	})
	if err := srv.RegisterDedicatedPackage(2, dedPkg); err == nil {
		t.Fatal("RegisterDedicatedPackage must reject netId=2")
	}
	if err := srv.RegisterDedicatedPackage(105, dedPkg); err != nil {
		t.Fatalf("RegisterDedicatedPackage(105): %v", err)
	}

	// Public endpoint serves ONLY public SU3.
	recPub := httptest.NewRecorder()
	srv.ServeHTTP(recPub, httptest.NewRequest(http.MethodGet, "/i2pseeds.su3?netid=2", nil))
	if recPub.Code != http.StatusOK || !bytes.Equal(recPub.Body.Bytes(), pubSU3) {
		t.Fatalf("GET /i2pseeds.su3?netid=2 status=%d match=%t", recPub.Code, bytes.Equal(recPub.Body.Bytes(), pubSU3))
	}

	// Dedicated query endpoint serves dedicated SU3 with Cache-Control: private.
	recDedQuery := httptest.NewRecorder()
	srv.ServeHTTP(recDedQuery, httptest.NewRequest(http.MethodGet, "/i2pseeds.su3?netid=105", nil))
	if recDedQuery.Code != http.StatusOK || !bytes.Equal(recDedQuery.Body.Bytes(), dedPkg.SU3Data) {
		t.Fatalf("GET /i2pseeds.su3?netid=105 status=%d match=%t", recDedQuery.Code, bytes.Equal(recDedQuery.Body.Bytes(), dedPkg.SU3Data))
	}
	if !strings.HasPrefix(recDedQuery.Header().Get("Cache-Control"), "private") {
		t.Fatalf("dedicated Cache-Control = %q, want private", recDedQuery.Header().Get("Cache-Control"))
	}

	// Dedicated path endpoint (/net/105/i2pseeds.su3) also serves identical dedicated SU3.
	recDedPath := httptest.NewRecorder()
	srv.ServeHTTP(recDedPath, httptest.NewRequest(http.MethodGet, "/net/105/i2pseeds.su3", nil))
	if recDedPath.Code != http.StatusOK || !bytes.Equal(recDedPath.Body.Bytes(), dedPkg.SU3Data) {
		t.Fatalf("GET /net/105/i2pseeds.su3 status=%d match=%t", recDedPath.Code, bytes.Equal(recDedPath.Body.Bytes(), dedPkg.SU3Data))
	}

	// Unregistered dedicated netId returns 400.
	recUnknown := httptest.NewRecorder()
	srv.ServeHTTP(recUnknown, httptest.NewRequest(http.MethodGet, "/i2pseeds.su3?netid=99", nil))
	if recUnknown.Code != http.StatusBadRequest {
		t.Fatalf("GET /i2pseeds.su3?netid=99 status = %d, want 400", recUnknown.Code)
	}

	// Aggregate dedicated network stats appear in /stats and /stats?netid=105,
	// while public netId=2 top-level counts stay uncontaminated and ZERO peer-level
	// secrets (IPs, hashes, SNIs, ShortIDs) ever leak on any public endpoint.
	recStats := httptest.NewRecorder()
	srv.ServeHTTP(recStats, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if recStats.Code != http.StatusOK {
		t.Fatalf("GET /stats status = %d", recStats.Code)
	}
	var allStats DetailedStatsResponse
	if err := json.Unmarshal(recStats.Body.Bytes(), &allStats); err != nil {
		t.Fatalf("decode /stats: %v", err)
	}
	if allStats.NetworkID != 2 || allStats.TotalIndexed != 1 || allStats.PublishedPeers != 1 {
		t.Fatalf("public top-level stats contaminated: net=%d indexed=%d published=%d",
			allStats.NetworkID, allStats.TotalIndexed, allStats.PublishedPeers)
	}
	if len(allStats.DedicatedNetworks) != 1 || allStats.DedicatedNetworks[0].NetworkID != 105 || allStats.DedicatedNetworks[0].PublishedPeers != 2 {
		t.Fatalf("dedicated_networks = %+v, want 1 entry for netId=105 with 2 published peers", allStats.DedicatedNetworks)
	}

	// Dedicated query endpoint /stats?netid=105 returns that dedicated network's aggregate stats directly.
	recDedStats := httptest.NewRecorder()
	srv.ServeHTTP(recDedStats, httptest.NewRequest(http.MethodGet, "/stats?netid=105", nil))
	if recDedStats.Code != http.StatusOK {
		t.Fatalf("GET /stats?netid=105 status = %d", recDedStats.Code)
	}
	var dedOnlyStats DedicatedNetworkStats
	if err := json.Unmarshal(recDedStats.Body.Bytes(), &dedOnlyStats); err != nil {
		t.Fatalf("decode /stats?netid=105: %v", err)
	}
	if dedOnlyStats.NetworkID != 105 || dedOnlyStats.PublishedPeers != 2 || dedOnlyStats.ArchivePath != "/i2pseeds.su3?netid=105" {
		t.Fatalf("GET /stats?netid=105 = %+v", dedOnlyStats)
	}

	// Unknown or invalid /stats?netid returns 400.
	for _, bad := range []string{"/stats?netid=99", "/stats?netid=0", "/stats?netid=abc"} {
		recBad := httptest.NewRecorder()
		srv.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, bad, nil))
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("GET %s status = %d, want 400", bad, recBad.Code)
		}
	}

	// Zero secret/peer-level leakage audit on /, /stats, /stats?netid=105, and /health!
	h1 := dedVTLS.Hash()
	h2 := dedVQUIC.Hash()
	dedHash1 := foundation.EncodeI2PBase64(h1[:])
	dedHash2 := foundation.EncodeI2PBase64(h2[:])
	for _, endpoint := range []string{"/", "/stats", "/stats?netid=105", "/health"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, endpoint, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", endpoint, rec.Code)
		}
		body := rec.Body.String()
		for _, forbidden := range []string{"deadbeef11223344", "swcdn.apple.com", "secret-dedicated-vquic.example", "203.0.113.", dedHash1, dedHash2} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("endpoint %s leaked dedicated peer/veil secret %q", endpoint, forbidden)
			}
		}
	}
}

func TestDedicatedReseedLiveCrawlerAndAdminAPI(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	privKey, err := initSigningKey("test-dedicated-crawler-admin-phrase", seedKDFHKDF, "reseed@ivnp.test", logger)
	if err != nil {
		t.Fatal(err)
	}

	// Non-loopback admin listener MUST reject missing or short bearer token.
	if _, _, err := validateReseedAdminPolicy("0.0.0.0:8081", "short"); err == nil {
		t.Fatal("expected non-loopback admin listener with short token to be rejected")
	}
	if _, reqAuth, err := validateReseedAdminPolicy("0.0.0.0:8081", "0123456789abcdef"); err != nil || !reqAuth {
		t.Fatalf("valid non-loopback admin policy = reqAuth:%t err:%v", reqAuth, err)
	}

	dataDir := t.TempDir()
	seedDir := filepath.Join(dataDir, "dedicated-seeds")
	pubStore := NewPeerStoreForNetwork(2)
	srv := NewReseedServer(ServerConfig{NetworkID: 2, SignerID: "reseed@ivnp.test", CacheDuration: time.Minute}, pubStore)

	sharedMux := dataplane.RouterNewSharedPortMux(nil)
	runner, err := NewDedicatedNetworkRunner(DedicatedRunnerConfig{
		NetID:          105,
		DataDir:        dataDir,
		TempDir:        t.TempDir(),
		SeedDir:        seedDir,
		SignerID:       "reseed@ivnp.test",
		PrivKey:        privKey,
		Server:         srv,
		Logger:         logger,
		CrawlEnabled:   true,
		RouterPort:     0,
		SocketRuntime:  sharedMux,
		SharePortGroup: sharedReseedPortGroup,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Start(t.Context()); err != nil {
		t.Fatalf("DedicatedNetworkRunner.Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Close() })

	admin, err := NewReseedAdminServer(ReseedAdminConfig{
		ListenAddress: "127.0.0.1:0",
		BearerToken:   "admin-secret-token-12345",
		PrimaryNetID:  2,
		PrimaryStore:  pubStore,
		Dedicated:     map[uint8]*DedicatedNetworkRunner{105: runner},
	})
	if err != nil {
		t.Fatal(err)
	}

	newLoopbackAdminReq := func(method, target string, body io.Reader) *http.Request {
		req := httptest.NewRequest(method, target, body)
		req.RemoteAddr = "127.0.0.1:44444"
		return req
	}

	// 1a. Non-loopback client on loopback-bound admin server is rejected with 403.
	recRemote := httptest.NewRecorder()
	admin.ServeHTTP(recRemote, httptest.NewRequest(http.MethodGet, "/admin/router-info?netid=105", nil))
	if recRemote.Code != http.StatusForbidden {
		t.Fatalf("non-loopback client on loopback admin status = %d, want 403", recRemote.Code)
	}

	// 1b. Unauthenticated loopback request when token is configured is rejected with 401.
	recUnauth := httptest.NewRecorder()
	admin.ServeHTTP(recUnauth, newLoopbackAdminReq(http.MethodGet, "/admin/router-info?netid=105", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated admin status = %d, want 401", recUnauth.Code)
	}

	// 2. Export the live dedicated crawler's own signed netId=105 RouterInfo.
	reqExport := newLoopbackAdminReq(http.MethodGet, "/admin/router-info?netid=105", nil)
	reqExport.Header.Set("Authorization", "Bearer admin-secret-token-12345")
	recExport := httptest.NewRecorder()
	admin.ServeHTTP(recExport, reqExport)
	if recExport.Code != http.StatusOK || len(recExport.Body.Bytes()) == 0 {
		t.Fatalf("GET /admin/router-info?netid=105 status=%d len=%d", recExport.Code, len(recExport.Body.Bytes()))
	}
	exportedRI, err := foundation.NetworkDatabaseParseRouterInfo(recExport.Body.Bytes())
	if err != nil {
		t.Fatalf("parse exported dedicated RouterInfo: %v", err)
	}
	if netID, ok := routerInfoNetID(exportedRI); !ok || netID != 105 {
		t.Fatalf("exported RouterInfo netId = %d (ok=%t), want 105", netID, ok)
	}

	// 3. Manually register a verified netId=105 peer via POST /admin/peers/import (auto-routed by netId).
	dedPeer, dedPeerRaw := buildSignedTestRouterInfo(t, 105, "VTLS", "203.0.113.55", 443, map[string]string{
		"dv":  "1",
		"pk":  foundation.EncodeI2PBase64(make([]byte, 32)),
		"sb":  "0f",
		"sc":  "1",
		"sid": "cafebabe00112233",
		"sni": "swcdn.apple.com",
		"v":   "2",
	})
	reqImport := newLoopbackAdminReq(http.MethodPost, "/admin/peers/import", bytes.NewReader(dedPeerRaw))
	reqImport.Header.Set("Authorization", "Bearer admin-secret-token-12345")
	reqImport.Header.Set("Content-Type", "application/octet-stream")
	recImport := httptest.NewRecorder()
	admin.ServeHTTP(recImport, reqImport)
	if recImport.Code != http.StatusOK {
		t.Fatalf("POST /admin/peers/import status=%d body=%s", recImport.Code, recImport.Body.String())
	}
	var importResp adminImportResponse
	if err := json.NewDecoder(recImport.Body).Decode(&importResp); err != nil {
		t.Fatal(err)
	}
	if importResp.Count != 1 || importResp.Imported[0].NetworkID != 105 {
		t.Fatalf("admin import response = %+v", importResp)
	}

	// 4. Verify the dedicated SU3 archive was immediately packaged and served on /i2pseeds.su3?netid=105.
	recSU3 := httptest.NewRecorder()
	srv.ServeHTTP(recSU3, httptest.NewRequest(http.MethodGet, "/i2pseeds.su3?netid=105", nil))
	if recSU3.Code != http.StatusOK {
		t.Fatalf("GET /i2pseeds.su3?netid=105 after admin import status=%d", recSU3.Code)
	}
	peersInArchive, _, inspectErr := InspectSU3Archive(recSU3.Body.Bytes())
	if inspectErr != nil || peersInArchive < 1 {
		t.Fatalf("InspectSU3Archive(net 105) = %d, err=%v", peersInArchive, inspectErr)
	}

	// 5. Verify GET /admin/peers?netid=105 lists the imported peer and JSON export by hash returns its bytes.
	reqList := newLoopbackAdminReq(http.MethodGet, "/admin/peers?netid=105", nil)
	reqList.Header.Set("Authorization", "Bearer admin-secret-token-12345")
	recList := httptest.NewRecorder()
	admin.ServeHTTP(recList, reqList)
	var listResp adminPeersResponse
	if err := json.NewDecoder(recList.Body).Decode(&listResp); err != nil {
		t.Fatal(err)
	}
	if recList.Code != http.StatusOK || listResp.Count != 1 {
		t.Fatalf("GET /admin/peers?netid=105 = %+v (status %d)", listResp, recList.Code)
	}

	peerHash := dedPeer.Hash()
	reqPeerJSON := newLoopbackAdminReq(http.MethodGet, "/admin/router-info?netid=105&format=json&hash="+foundation.B32(peerHash), nil)
	reqPeerJSON.Header.Set("Authorization", "Bearer admin-secret-token-12345")
	recPeerJSON := httptest.NewRecorder()
	admin.ServeHTTP(recPeerJSON, reqPeerJSON)
	var peerJSON adminRouterInfoResponse
	if err := json.NewDecoder(recPeerJSON.Body).Decode(&peerJSON); err != nil {
		t.Fatal(err)
	}
	decodedPeer, err := base64.StdEncoding.DecodeString(peerJSON.RouterInfoBase64)
	if err != nil || !bytes.Equal(decodedPeer, dedPeerRaw) {
		t.Fatalf("admin peer JSON export mismatch: status=%d err=%v", recPeerJSON.Code, err)
	}

	if err := srv.RegisterDedicatedRunner(105, runner); err != nil {
		t.Fatalf("RegisterDedicatedRunner(105): %v", err)
	}

	// 6. Verify /stats and /stats?netid=105 expose live dedicated crawler aggregate stats with zero peer-secret leakage.
	recStats := httptest.NewRecorder()
	srv.ServeHTTP(recStats, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if strings.Contains(recStats.Body.String(), "cafebabe00112233") || strings.Contains(recStats.Body.String(), "203.0.113.55") || strings.Contains(recStats.Body.String(), "swcdn.apple.com") {
		t.Fatalf("public /stats leaked dedicated admin-imported peer secret")
	}
	var liveStats DetailedStatsResponse
	if err := json.Unmarshal(recStats.Body.Bytes(), &liveStats); err != nil {
		t.Fatalf("decode live /stats: %v", err)
	}
	if len(liveStats.DedicatedNetworks) != 1 || !liveStats.DedicatedNetworks[0].Crawler.Running || liveStats.DedicatedNetworks[0].Transports.VTLS < 1 {
		t.Fatalf("unexpected live dedicated stats: %+v", liveStats.DedicatedNetworks)
	}
}

func TestConfigureDedicatedCrawlerRouterProfileTransitAndIPv6(t *testing.T) {
	base := configureDedicatedCrawlerRouter(DedicatedRunnerConfig{
		NetID:          105,
		DataDir:        t.TempDir(),
		RouterPort:     14443,
		AdvertisedHost: "198.51.100.10",
		AdvertisedPort: 14443,
		SharePortGroup: sharedReseedPortGroup,
	})
	if !base.Router.Floodfill || base.Router.Transit {
		t.Fatalf("default dedicated crawler Floodfill=%t Transit=%t, want true/false", base.Router.Floodfill, base.Router.Transit)
	}
	if base.Router.MaxTransitTunnels != 0 || base.Router.MaxTransitBandwidthBytesPerSecond != 0 {
		t.Fatalf("non-transit dedicated crawler limits = (%d, %d), want (0, 0)", base.Router.MaxTransitTunnels, base.Router.MaxTransitBandwidthBytesPerSecond)
	}
	if !base.Network.IPv4 || base.Network.IPv6 || base.NTCP2.Bind.Host != "0.0.0.0" {
		t.Fatalf("IPv4-only dedicated config = ipv4:%t ipv6:%t bind:%s", base.Network.IPv4, base.Network.IPv6, base.NTCP2.Bind.Host)
	}
	if base.NTCP2.MaxSessions != defaultDedicatedMaxSessions || base.VQUIC.MaxSessions != defaultDedicatedMaxSessions {
		t.Fatalf("dedicated MaxSessions = (%d, %d), want %d", base.NTCP2.MaxSessions, base.VQUIC.MaxSessions, defaultDedicatedMaxSessions)
	}
	if base.Reseed.Enabled || !base.Tunnel.DisableBandwidthLimit {
		t.Fatalf("dedicated crawler reseed=%t disableBW=%t, want false/true", base.Reseed.Enabled, base.Tunnel.DisableBandwidthLimit)
	}
	if base.NetDB.MinRouters != 1 || base.NetDB.RouterInfoFloodfillK != 5 || base.NetDB.LeaseSetFloodfillK != 4 {
		t.Fatalf("dedicated NetDB floodfill = minRouters:%d riK:%d lsK:%d, want 1/5/4",
			base.NetDB.MinRouters, base.NetDB.RouterInfoFloodfillK, base.NetDB.LeaseSetFloodfillK)
	}
	if base.NetDB.BucketSubnetQuota != 2 || base.NetDB.DisableBucketSubnetQuota {
		t.Fatalf("dedicated NetDB subnet quota = %d disabled=%t, want 2/false",
			base.NetDB.BucketSubnetQuota, base.NetDB.DisableBucketSubnetQuota)
	}
	if base.Tunnel.IPRestriction != 2 || base.Tunnel.DisableIPRestriction {
		t.Fatalf("dedicated tunnel IP restriction = %d disabled=%t, want 2/false",
			base.Tunnel.IPRestriction, base.Tunnel.DisableIPRestriction)
	}

	dual := configureDedicatedCrawlerRouter(DedicatedRunnerConfig{
		NetID:             105,
		DataDir:           t.TempDir(),
		Transit:           true,
		MaxTransitTunnels: 256,
		MaxTransitBPS:     4 << 20,
		MaxSessions:       48,
		IPv6:              true,
		RouterPort:        14443,
		AdvertisedHost:    "198.51.100.10",
		AdvertisedPort:    14443,
		SharePortGroup:    sharedReseedPortGroup,
	})
	if !dual.Router.Transit || dual.Router.MaxTransitTunnels != 256 || dual.Router.MaxTransitBandwidthBytesPerSecond != 4<<20 {
		t.Fatalf("transit dedicated config = transit:%t tunnels:%d bps:%d", dual.Router.Transit, dual.Router.MaxTransitTunnels, dual.Router.MaxTransitBandwidthBytesPerSecond)
	}
	if !dual.Network.IPv4 || !dual.Network.IPv6 {
		t.Fatalf("dual-stack network flags = ipv4:%t ipv6:%t, want true/true", dual.Network.IPv4, dual.Network.IPv6)
	}
	for _, tr := range []struct {
		name string
		bind string
		max  int
	}{
		{"NTCP2", dual.NTCP2.Bind.Host, dual.NTCP2.MaxSessions},
		{"SSU2", dual.SSU2.Bind.Host, dual.SSU2.MaxSessions},
		{"VTLS", dual.VTLS.Bind.Host, dual.VTLS.MaxSessions},
		{"VQUIC", dual.VQUIC.Bind.Host, dual.VQUIC.MaxSessions},
	} {
		if tr.bind != "::" || tr.max != 48 {
			t.Fatalf("%s bind=%q max=%d, want :: / 48", tr.name, tr.bind, tr.max)
		}
	}
}

func TestDedicatedPackageFiltersUnroutableStaleAndFailedPeers(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	privKey, err := initSigningKey("test-dedicated-filter-phrase", seedKDFHKDF, "reseed@ivnp.test", logger)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	validRI, validRaw := buildSignedTestRouterInfo(t, 105, "VTLS", "203.0.113.10", 443, map[string]string{
		"pk": foundation.EncodeI2PBase64(make([]byte, 32)),
		"v":  "2",
	})
	validRec := peerRecordFromRouterInfo(validRI, validRaw)

	// Hostless firewalled peer (transports=[]): must be rejected from SU3.
	hostlessRI, hostlessRaw := buildSignedTestRouterInfo(t, 105, "NTCP2", "", 0, map[string]string{"v": "2"})
	hostlessRec := peerRecordFromRouterInfo(hostlessRI, hostlessRaw)
	if hostlessRec.Stats.IsReachable {
		t.Fatal("hostless peer record must not default to IsReachable=true")
	}

	// Stale peer (> 24h old PublishedAt): must be rejected from SU3.
	staleRI, staleRaw := buildSignedTestRouterInfo(t, 105, "VTLS", "203.0.113.20", 443, map[string]string{
		"pk": foundation.EncodeI2PBase64(make([]byte, 32)),
		"v":  "2",
	})
	staleRec := peerRecordFromRouterInfo(staleRI, staleRaw)
	staleRec.PublishedAt = now.Add(-(dedicatedMaxPeerInfoAge + time.Hour))

	// Repeatedly unreachable peer (ConsecutiveFails >= dedicatedMaxConsecutiveFails): must be excluded.
	deadRI, deadRaw := buildSignedTestRouterInfo(t, 105, "VTLS", "203.0.113.30", 443, map[string]string{
		"pk": foundation.EncodeI2PBase64(make([]byte, 32)),
		"v":  "2",
	})
	deadRec := peerRecordFromRouterInfo(deadRI, deadRaw)
	deadRec.Stats.ConsecutiveFails = dedicatedMaxConsecutiveFails
	deadRec.Stats.IsReachable = false

	// Legacy Veil v=1 peer (without NTCP2/SSU2): must be excluded from v2 SU3 bundle.
	legacyV1RI, legacyV1Raw := buildSignedTestRouterInfo(t, 105, "VTLS", "203.0.113.40", 443, map[string]string{
		"pk": foundation.EncodeI2PBase64(make([]byte, 32)),
		"v":  "1",
	})
	legacyV1Rec := peerRecordFromRouterInfo(legacyV1RI, legacyV1Raw)
	if legacyV1Rec.HasVTLS || legacyV1Rec.HasVQUIC {
		t.Fatal("legacy v=1 Veil peer must not set HasVTLS or HasVQUIC")
	}

	byHash := map[foundation.Hash]PeerRecord{
		validRec.Hash:    validRec,
		hostlessRec.Hash: hostlessRec,
		staleRec.Hash:    staleRec,
		deadRec.Hash:     deadRec,
		legacyV1Rec.Hash: legacyV1Rec,
	}
	pkg, err := packageDedicatedPeerMap(byHash, "reseed@ivnp.test", privKey, now)
	if err != nil {
		t.Fatalf("packageDedicatedPeerMap: %v", err)
	}
	if pkg.PeerCount != 1 {
		t.Fatalf("packageDedicatedPeerMap PeerCount = %d, want 1 (only fresh routable reachable peer)", pkg.PeerCount)
	}
}

func TestDedicatedStatsEdgeCasesConcurrencyAndSecretIsolation(t *testing.T) {
	// 1. Nil receiver and nil context must not panic.
	var nilRunner *DedicatedNetworkRunner
	if st := nilRunner.StatsSnapshot(t.Context()); st.NetworkID != 0 {
		t.Fatalf("nil StatsSnapshot = %+v, want zero", st)
	}

	// 2. Static-only dedicated runner (CrawlEnabled: false) zeroes transit/session/transports
	// even if Transit is set in config, and returns 503 (not 400) before its first archive builds.
	pubStore := NewPeerStoreForNetwork(2)
	srv := NewReseedServer(ServerConfig{NetworkID: 2, SignerID: "reseed@ivnp.test", CacheDuration: time.Minute}, pubStore)

	staticRunner, err := NewDedicatedNetworkRunner(DedicatedRunnerConfig{
		NetID:             105,
		CrawlEnabled:      false,
		Transit:           true,
		MaxTransitTunnels: 4096,
		MaxTransitBPS:     12500000,
		MaxSessions:       256,
		Server:            srv,
		TransportPolicy: NetworkTransportPolicy{
			VTLSSNIs:      []string{"secret-vtls-sni.example"},
			VTLSFallback:  "198.51.100.77:443",
			VQUICSNIs:     []string{"secret-vquic-sni.example"},
			VQUICFallback: "198.51.100.78:443",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.RegisterDedicatedRunner(105, staticRunner); err != nil {
		t.Fatalf("RegisterDedicatedRunner(105): %v", err)
	}

	// Configured dedicated network with no SU3 yet returns 503 Service Unavailable.
	for _, su3Path := range []string{"/i2pseeds.su3?netid=105", "/net/105/i2pseeds.su3"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, su3Path, nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s before build status = %d, want 503", su3Path, rec.Code)
		}
	}

	// /stats?netid=105 reports static-only runner with transit disabled and zero secret leakage.
	recStatic := httptest.NewRecorder()
	srv.ServeHTTP(recStatic, httptest.NewRequest(http.MethodGet, "/stats?netid=105", nil))
	if recStatic.Code != http.StatusOK {
		t.Fatalf("GET /stats?netid=105 status = %d", recStatic.Code)
	}
	body := recStatic.Body.String()
	for _, secret := range []string{"secret-vtls-sni.example", "secret-vquic-sni.example", "198.51.100.77", "198.51.100.78"} {
		if strings.Contains(body, secret) {
			t.Fatalf("/stats?netid=105 leaked secret %q", secret)
		}
	}
	var st DedicatedNetworkStats
	if err := json.Unmarshal(recStatic.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode /stats?netid=105: %v", err)
	}
	if st.Crawler.Enabled || st.Crawler.Running || st.Crawler.Transit {
		t.Fatalf("static-only runner reported active crawler flags: %+v", st.Crawler)
	}
	if st.Crawler.MaxTransitTunnels != 0 || st.Crawler.MaxTransitBPS != 0 || st.Crawler.MaxSessions != 0 || len(st.EnabledTransports) != 0 {
		t.Fatalf("static-only runner reported non-zero crawler limits: %+v (transports=%v)", st.Crawler, st.EnabledTransports)
	}

	// /stats?netid=2 returns primary DetailedStatsResponse.
	recPrimary := httptest.NewRecorder()
	srv.ServeHTTP(recPrimary, httptest.NewRequest(http.MethodGet, "/stats?netid=2", nil))
	if recPrimary.Code != http.StatusOK {
		t.Fatalf("GET /stats?netid=2 status = %d", recPrimary.Code)
	}
	var primaryResp DetailedStatsResponse
	if err := json.Unmarshal(recPrimary.Body.Bytes(), &primaryResp); err != nil || primaryResp.NetworkID != 2 || len(primaryResp.DedicatedNetworks) != 1 {
		t.Fatalf("GET /stats?netid=2 = %+v, err=%v", primaryResp, err)
	}

	// 3. Concurrent reads and writes across /stats, /, StatsSnapshot, and RegisterDedicatedPackage under -race.
	done := make(chan struct{})
	errCh := make(chan error, 8)
	for range 4 {
		go func() {
			for {
				select {
				case <-done:
					return
				default:
					r1 := httptest.NewRecorder()
					srv.ServeHTTP(r1, httptest.NewRequest(http.MethodGet, "/stats", nil))
					r2 := httptest.NewRecorder()
					srv.ServeHTTP(r2, httptest.NewRequest(http.MethodGet, "/", nil))
					_ = staticRunner.StatsSnapshot(t.Context())
				}
			}
		}()
	}
	for i := range 20 {
		if err := srv.RegisterDedicatedPackage(105, ReseedPackage{
			GeneratedAt:    time.Now(),
			PeerCount:      1 + (i % 3),
			FloodfillCount: 1,
			SU3Data:        []byte("concurrent-su3"),
			ETag:           `"c` + strconv.Itoa(i) + `"`,
		}); err != nil {
			errCh <- err
			break
		}
	}
	close(done)
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}
