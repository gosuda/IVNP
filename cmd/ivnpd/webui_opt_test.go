package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/foundation"
)

func buildWebUITestRouterRef(t *testing.T, seed byte, lastSeen uint64, version, caps string, addrs []struct {
	style string
	host  string
	port  string
}) controlplane.NetworkDatabaseRouterRef {
	t.Helper()
	seedBytes := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	public, private, err := ed25519.GenerateKey(bytes.NewReader(seedBytes))
	if err != nil {
		t.Fatal(err)
	}
	identity := make([]byte, foundation.IdentityBaseLength+7)
	copy(identity[352:384], public)
	identity[384] = byte(foundation.CertificateKey)
	identity[385], identity[386] = 0, 4
	identity[387], identity[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	identity[389], identity[390] = 0, byte(foundation.CryptoElGamal)

	var addrWire []byte
	for _, a := range addrs {
		var entries []foundation.MappingEntry
		if a.host != "" {
			entries = append(entries, foundation.MappingEntry{Key: []byte("host"), Value: []byte(a.host)})
		}
		if a.port != "" {
			entries = append(entries, foundation.MappingEntry{Key: []byte("port"), Value: []byte(a.port)})
		}
		optBuf := make([]byte, 256)
		optLen, err := foundation.MarshalMappingTo(optBuf, entries)
		if err != nil {
			t.Fatal(err)
		}
		addrWire = append(addrWire, 4)
		addrWire = append(addrWire, make([]byte, 8)...)
		addrWire = append(addrWire, byte(len(a.style)))
		addrWire = append(addrWire, a.style...)
		addrWire = append(addrWire, optBuf[:optLen]...)
	}

	optEntries := []foundation.MappingEntry{
		{Key: []byte("caps"), Value: []byte(caps)},
		{Key: []byte("netId"), Value: []byte("2")},
		{Key: []byte("router.version"), Value: []byte(version)},
	}
	optBuf := make([]byte, 256)
	optLen, err := foundation.MarshalMappingTo(optBuf, optEntries)
	if err != nil {
		t.Fatal(err)
	}

	unsigned := append(identity, make([]byte, 8)...)
	binary.BigEndian.PutUint64(unsigned[len(identity):], lastSeen)
	unsigned = append(unsigned, byte(len(addrs)))
	unsigned = append(unsigned, addrWire...)
	unsigned = append(unsigned, 0)
	unsigned = append(unsigned, optBuf[:optLen]...)
	wire := append(unsigned, ed25519.Sign(private, unsigned)...)

	info, err := foundation.NetworkDatabaseParseRouterInfo(wire)
	if err != nil {
		t.Fatal(err)
	}
	return controlplane.NetworkDatabaseRouterRef{
		Hash:      info.Hash(),
		Info:      info,
		Floodfill: foundation.NetworkDatabaseIsFloodfill(info),
		LastSeen:  lastSeen,
	}
}

func TestNetDBRouterRefMatchesEquivalence(t *testing.T) {
	t.Parallel()
	ref := buildWebUITestRouterRef(t, 42, 1_700_000_000_000, "0.9.65-Beta", "XRfU", []struct {
		style string
		host  string
		port  string
	}{
		{style: "NTCP2", host: "198.51.100.42", port: "12345"},
		{style: "SSU2", host: "2001:db8::42", port: "23456"},
		{style: "NTCP2", host: "203.0.113.9"},
		{style: "SSU2"},
	})
	now := uint64(1_700_000_050_000)
	view := netDBRouterView(ref, now)

	queries := []string{
		strings.ToLower(view.Hash[:8]),
		strings.ToLower(view.Hash[10:20]),
		view.B32[:12],
		".b32.i2p",
		"0.9.65",
		"beta",
		"xrfu",
		"rf",
		"ntcp2 198.51.100.42:12345",
		"ssu2 [2001:db8::42]:23456",
		"ntcp2 203.0.113.9",
		"ssu2",
		"not-present-anywhere",
		"198.51.100.99",
		"0.9.64",
		"non-ascii-\u00e9",
	}
	for _, query := range queries {
		qBytes := []byte(query)
		got := netDBRouterRefMatches(ref, query, qBytes, isASCIIBytes(qBytes))
		want := netDBRouterMatchesOracle(view, query)
		if got != want {
			t.Errorf("query=%q: netDBRouterRefMatches=%v, want %v (view=%+v)", query, got, want, view)
		}
	}
}

func netDBRouterMatchesOracle(item netDBRouterItem, query string) bool {
	if strings.Contains(strings.ToLower(item.Hash), query) || strings.Contains(item.B32, query) ||
		strings.Contains(strings.ToLower(item.Version), query) || strings.Contains(strings.ToLower(item.Caps), query) {
		return true
	}
	for _, value := range item.Addresses {
		if strings.Contains(strings.ToLower(value), query) {
			return true
		}
	}
	return false
}

func TestPushTopRouterRefBoundedHeap(t *testing.T) {
	t.Parallel()
	const (
		total = 500
		limit = 50
	)
	all := make([]controlplane.NetworkDatabaseRouterRef, total)
	for i := range total {
		var h foundation.Hash
		binary.BigEndian.PutUint64(h[0:8], uint64(i*2654435761))
		all[i] = controlplane.NetworkDatabaseRouterRef{
			Hash:     h,
			LastSeen: uint64((i * 37) % 120), // deliberate ties on LastSeen
		}
	}

	top := make([]controlplane.NetworkDatabaseRouterRef, 0, limit)
	for _, ref := range all {
		top = pushTopRouterRef(top, limit, ref)
	}
	slices.SortFunc(top, compareRouterRefs)

	expected := slices.Clone(all)
	slices.SortFunc(expected, compareRouterRefs)
	expected = expected[:limit]

	if len(top) != len(expected) {
		t.Fatalf("len(top) = %d, want %d", len(top), len(expected))
	}
	for i := range expected {
		if top[i].Hash != expected[i].Hash || top[i].LastSeen != expected[i].LastSeen {
			t.Fatalf("mismatch at %d: got (%x, %d), want (%x, %d)",
				i, top[i].Hash[:4], top[i].LastSeen, expected[i].Hash[:4], expected[i].LastSeen)
		}
	}
}

func TestHistoryRingRecentBuildsInPlace(t *testing.T) {
	t.Parallel()
	var ring historyRing
	now := int64(10_000_000)
	if w, s, f := ring.recentBuilds(now, 10, 2); w != 0 || s != 0 || f != 0 {
		t.Fatalf("empty ring recentBuilds = (%d, %d, %d), want (0, 0, 0)", w, s, f)
	}

	// Fill past capacity to exercise ring wrap-around plus a node restart counter reset.
	total := historyCapacity + 40
	for i := range total {
		ts := now - int64((total-i)*5000)
		succ := uint64(i * 4)
		fail := uint64(i * 2)
		if i >= total-5 {
			// Simulate node restart resetting counters to small values.
			succ = uint64((i - (total - 5)) * 3)
			fail = uint64(i - (total - 5))
		}
		ring.add(historySample{T: ts, BuildSuccesses: succ, BuildFailures: fail})
	}

	// Compute reference using h.since.
	curSucc, curFail := uint64(25), uint64(9)
	samples := ring.since(now - int64(recentBuildWindow/time.Millisecond))
	wantSucc, wantFail := uint64(0), uint64(0)
	prevS, prevF := samples[0].BuildSuccesses, samples[0].BuildFailures
	for _, s := range samples[1:] {
		wantSucc += counterGrowth(s.BuildSuccesses, prevS)
		wantFail += counterGrowth(s.BuildFailures, prevF)
		prevS, prevF = s.BuildSuccesses, s.BuildFailures
	}
	wantSucc += counterGrowth(curSucc, prevS)
	wantFail += counterGrowth(curFail, prevF)
	wantWin := int(max(0, now-samples[0].T) / millisecondsPerSecond)

	gotWin, gotSucc, gotFail := ring.recentBuilds(now, curSucc, curFail)
	if gotWin != wantWin || gotSucc != wantSucc || gotFail != wantFail {
		t.Fatalf("recentBuilds = (%d, %d, %d), want (%d, %d, %d)",
			gotWin, gotSucc, gotFail, wantWin, wantSucc, wantFail)
	}
}

func TestWebUIServerHistoryAtEnd(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeOf(WebUIServer{})
	last := typ.Field(typ.NumField() - 1)
	if last.Name != "history" {
		t.Fatalf("last field of WebUIServer = %q, want %q", last.Name, "history")
	}
	if last.Offset > 4096 {
		t.Fatalf("history offset = %d, want <= 4096 so GC ptrSpan stays compact", last.Offset)
	}
}

func TestWebUIHandleNetDBAndPeersWithVisit(t *testing.T) {
	nodeA := startTestInMemoryNode(t, 105)
	nodeB := startTestInMemoryNode(t, 105)
	rawB, err := nodeB.ExportLocalRouterInfo()
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo: %v", err)
	}
	hashB, err := nodeA.ImportRouterInfo(t.Context(), rawB)
	if err != nil {
		t.Fatalf("ImportRouterInfo: %v", err)
	}

	srv, err := NewWebUIServer(WebUIConfig{ListenAddress: "127.0.0.1:0"}, nodeA, nil, nil)
	if err != nil {
		t.Fatalf("NewWebUIServer: %v", err)
	}

	b32B := foundation.B32(hashB)
	// Non-loopback client without -webui-show-peers must see aggregate counts only.
	remoteReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/netdb?limit=10&q="+b32B[:16], nil)
	remoteRec := httptest.NewRecorder()
	srv.withNode(srv.handleNetDB)(remoteRec, remoteReq)
	if remoteRec.Code != http.StatusOK {
		t.Fatalf("remote GET /api/netdb status = %d, body = %s", remoteRec.Code, remoteRec.Body.String())
	}
	var hiddenResp netDBResponse
	if err := json.Unmarshal(remoteRec.Body.Bytes(), &hiddenResp); err != nil {
		t.Fatalf("decode hidden netdb response: %v", err)
	}
	if hiddenResp.TotalRouters != 1 || hiddenResp.Matched != 0 || len(hiddenResp.Routers) != 0 {
		t.Fatalf("remote netdb response = %+v, want TotalRouters=1 with hidden peer identities", hiddenResp)
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/netdb?limit=10&q="+b32B[:16], nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "127.0.0.1:7070"
	rec := httptest.NewRecorder()
	srv.withNode(srv.handleNetDB)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/netdb status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var netdbResp netDBResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &netdbResp); err != nil {
		t.Fatalf("decode netdb response: %v", err)
	}
	if netdbResp.Matched != 1 || len(netdbResp.Routers) != 1 || netdbResp.Routers[0].B32 != b32B {
		t.Fatalf("netdb response = %+v, want single match %s", netdbResp, b32B)
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070/api/peers?b32="+b32B, nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "127.0.0.1:7070"
	rec = httptest.NewRecorder()
	srv.withNode(srv.handlePeers)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/peers status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var peersResp peersResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &peersResp); err != nil {
		t.Fatalf("decode peers response: %v", err)
	}
	if len(peersResp.Peers) != 1 || peersResp.Peers[0].B32 != b32B || len(peersResp.Missing) != 0 {
		t.Fatalf("peers response = %+v, want peer %s", peersResp, b32B)
	}
}
