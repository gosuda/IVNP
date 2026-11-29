package frontend

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

type stubRouterPeerManager struct {
	localRaw []byte
	peers    map[foundation.Hash][]byte
	imported [][]byte
	failErr  error
}

func (s *stubRouterPeerManager) ExportLocalRouterInfo() ([]byte, error) {
	if s.failErr != nil {
		return nil, s.failErr
	}
	return append([]byte(nil), s.localRaw...), nil
}

func (s *stubRouterPeerManager) ExportPeerRouterInfo(hash foundation.Hash) ([]byte, bool) {
	raw, ok := s.peers[hash]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), raw...), true
}

var errTestInvalidRouterInfoSig = errors.New("invalid signature")

func (s *stubRouterPeerManager) ImportRouterInfo(_ context.Context, wire []byte) (foundation.Hash, error) {
	if s.failErr != nil {
		return foundation.Hash{}, s.failErr
	}
	info, err := foundation.NetworkDatabaseParseRouterInfo(wire)
	if err != nil {
		return foundation.Hash{}, err
	}
	valid, err := info.Verify()
	if err != nil || !valid {
		return foundation.Hash{}, errTestInvalidRouterInfoSig
	}
	h := info.Hash()
	if s.peers == nil {
		s.peers = make(map[foundation.Hash][]byte)
	}
	s.peers[h] = append([]byte(nil), wire...)
	s.imported = append(s.imported, append([]byte(nil), wire...))
	return h, nil
}

func makeSignedControlTestRouterInfo(t *testing.T, netID uint32) (foundation.Hash, []byte) {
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
	raw = append(raw, 0) // 0 addresses
	raw = append(raw, 0) // 0 peers
	entries := []foundation.MappingEntry{
		{Key: []byte("caps"), Value: []byte("LR")},
		{Key: []byte("netId"), Value: []byte(strconv.FormatUint(uint64(netID), 10))},
		{Key: []byte("router.version"), Value: []byte("0.9.67")},
	}
	sort.Slice(entries, func(i, j int) bool { return bytes.Compare(entries[i].Key, entries[j].Key) < 0 })
	mapLen, err := foundation.MappingEncodedLen(entries)
	if err != nil {
		t.Fatal(err)
	}
	mapping := make([]byte, mapLen)
	if _, err := foundation.MarshalMappingTo(mapping, entries); err != nil {
		t.Fatal(err)
	}
	raw = append(raw, mapping...)
	raw = append(raw, ed25519.Sign(priv, raw)...)
	ri, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ri.Hash(), raw
}

func TestControlRouterInfoExportAndManualPeerImport(t *testing.T) {
	localHash, localRaw := makeSignedControlTestRouterInfo(t, 105)
	peerHash, peerRaw := makeSignedControlTestRouterInfo(t, 105)
	peerHash2, peerRaw2 := makeSignedControlTestRouterInfo(t, 105)

	mgr := &stubRouterPeerManager{localRaw: localRaw, peers: make(map[foundation.Hash][]byte)}
	control, err := NewControl(ControlConfig{
		ListenAddress: "127.0.0.1:0",
		BearerToken:   "control-secret-token",
		RouterPeers:   mgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := control.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = control.Close(); _ = control.Wait() }()

	baseURL := "http://" + control.Addr().String()
	client := &http.Client{}

	// 1. Export local RouterInfo as raw .dat bytes.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/router-info", nil)
	req.Header.Set("Authorization", "Bearer control-secret-token")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	gotRaw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotRaw, localRaw) {
		t.Fatalf("GET /router-info raw: status=%d len=%d want=%d", resp.StatusCode, len(gotRaw), len(localRaw))
	}

	// 2. Export local RouterInfo as JSON.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/router-info?format=json", nil)
	req.Header.Set("Authorization", "Bearer control-secret-token")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var exported exportedRouterInfoResponse
	if err := json.NewDecoder(resp.Body).Decode(&exported); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || exported.NetworkID != 105 || exported.Hash != foundation.EncodeI2PBase64(localHash[:]) {
		t.Fatalf("GET /router-info?format=json = %+v (status %d)", exported, resp.StatusCode)
	}
	decodedExported, err := base64.StdEncoding.DecodeString(exported.RouterInfoBase64)
	if err != nil || !bytes.Equal(decodedExported, localRaw) {
		t.Fatalf("exported JSON base64 mismatch: err=%v", err)
	}

	// 3. Import raw .dat peer via POST /peers/import.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/peers/import", bytes.NewReader(peerRaw))
	req.Header.Set("Authorization", "Bearer control-secret-token")
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var importResp importPeersResponse
	if err := json.NewDecoder(resp.Body).Decode(&importResp); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || importResp.Count != 1 || importResp.Imported[0].Hash != foundation.EncodeI2PBase64(peerHash[:]) {
		t.Fatalf("POST /peers/import raw = %+v (status %d)", importResp, resp.StatusCode)
	}

	// 4. Import JSON batch via POST /router-info alias.
	jsonBody, _ := json.Marshal(importPeersJSONRequest{
		RouterInfosBase64: []string{base64.StdEncoding.EncodeToString(peerRaw2)},
	})
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/router-info", bytes.NewReader(jsonBody))
	req.Header.Set("Authorization", "Bearer control-secret-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var batchResp importPeersResponse
	if err := json.NewDecoder(resp.Body).Decode(&batchResp); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || batchResp.Count != 1 || batchResp.Imported[0].Hash != foundation.EncodeI2PBase64(peerHash2[:]) {
		t.Fatalf("POST /router-info JSON = %+v (status %d)", batchResp, resp.StatusCode)
	}

	// 5. Export imported peer by hex hash and .b32.i2p address.
	for _, query := range []string{hex.EncodeToString(peerHash[:]), foundation.B32(peerHash)} {
		req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/router-info?hash="+query, nil)
		req.Header.Set("Authorization", "Bearer control-secret-token")
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		gotPeerRaw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !bytes.Equal(gotPeerRaw, peerRaw) {
			t.Fatalf("GET /router-info?hash=%s status=%d match=%t", query, resp.StatusCode, bytes.Equal(gotPeerRaw, peerRaw))
		}
	}

	// 6. Reject corrupt payload.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/peers/import", bytes.NewReader([]byte("corrupt-router-info")))
	req.Header.Set("Authorization", "Bearer control-secret-token")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("corrupt import status = %d, want 400", resp.StatusCode)
	}
}
