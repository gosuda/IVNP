package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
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
		"v":   "1",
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
		"v":   "1",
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
		"v":   "1",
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

	// Zero Public Leakage audit on /, /stats, and /health!
	h1 := dedVTLS.Hash()
	h2 := dedVQUIC.Hash()
	dedHash1 := foundation.EncodeI2PBase64(h1[:])
	dedHash2 := foundation.EncodeI2PBase64(h2[:])
	for _, endpoint := range []string{"/", "/stats", "/health"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, endpoint, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", endpoint, rec.Code)
		}
		body := rec.Body.String()
		for _, forbidden := range []string{"VTLS", "VQUIC", "deadbeef11223344", "swcdn.apple.com", "secret-dedicated-vquic.example", "203.0.113.", dedHash1, dedHash2, `"network_id":105`} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("public endpoint %s leaked dedicated token %q", endpoint, forbidden)
			}
		}
	}
}
