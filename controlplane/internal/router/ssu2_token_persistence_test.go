package router

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

type memorySSU2TokenCache struct {
	tokens []dataplane.RouterSSU2TokenSnapshot
}

func (c *memorySSU2TokenCache) ExportTokens(now time.Time) []dataplane.RouterSSU2TokenSnapshot {
	out := make([]dataplane.RouterSSU2TokenSnapshot, 0, len(c.tokens))
	for _, tok := range c.tokens {
		if time.Unix(tok.ExpiresAt, 0).After(now) {
			out = append(out, tok)
		}
	}
	return out
}

func (c *memorySSU2TokenCache) ImportTokens(tokens []dataplane.RouterSSU2TokenSnapshot, now time.Time) int {
	c.tokens = nil
	for _, tok := range tokens {
		if time.Unix(tok.ExpiresAt, 0).After(now) {
			c.tokens = append(c.tokens, tok)
		}
	}
	return len(c.tokens)
}

func TestSSU2TokenStoreRoundTripExpiryAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ssu2.tokens")
	local := foundation.Hash{1, 2, 3}
	peer1 := foundation.Hash{10, 20, 30}
	peer2 := foundation.Hash{40, 50, 60}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	src := &memorySSU2TokenCache{
		tokens: []dataplane.RouterSSU2TokenSnapshot{
			{Peer: peer1, Endpoint: "127.0.0.1:9001", DestinationID: 111, Token: 222, ExpiresAt: now.Add(5 * time.Minute).Unix()},
			{Peer: peer2, Endpoint: "127.0.0.1:9002", DestinationID: 333, Token: 444, ExpiresAt: now.Add(30 * time.Second).Unix()},
			{Peer: foundation.Hash{99}, Endpoint: "127.0.0.1:9003", DestinationID: 555, Token: 666, ExpiresAt: now.Add(-time.Second).Unix()},
		},
	}

	store, err := NewSSU2TokenStore(SSU2TokenStoreConfig{
		Path: path, Cache: src, Local: local, NetworkID: 42, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat saved tokens: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("ssu2.tokens mode = %o, want 0600", perm)
	}

	// Reload 1 minute later: peer2 expired, only peer1 restored.
	later := now.Add(time.Minute)
	dst := &memorySSU2TokenCache{}
	reloadStore, err := NewSSU2TokenStore(SSU2TokenStoreConfig{
		Path: path, Cache: dst, Local: local, NetworkID: 42, Now: func() time.Time { return later },
	})
	if err != nil {
		t.Fatal(err)
	}
	peers, err := reloadStore.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(peers) != 1 || peers[0] != peer1 || len(dst.tokens) != 1 || dst.tokens[0].Token != 222 {
		t.Fatalf("reloaded peers=%v tokens=%+v, want only peer1/222", peers, dst.tokens)
	}

	// Cross-network and cross-router snapshots must be rejected.
	wrongNetStore, err := NewSSU2TokenStore(SSU2TokenStoreConfig{
		Path: path, Cache: &memorySSU2TokenCache{}, Local: local, NetworkID: 99, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongNetStore.Load(); !errors.Is(err, ErrSSU2TokenSnapshot) {
		t.Fatalf("wrong network Load error = %v, want ErrSSU2TokenSnapshot", err)
	}
	wrongLocalStore, err := NewSSU2TokenStore(SSU2TokenStoreConfig{
		Path: path, Cache: &memorySSU2TokenCache{}, Local: foundation.Hash{9, 9, 9}, NetworkID: 42, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongLocalStore.Load(); !errors.Is(err, ErrSSU2TokenSnapshot) {
		t.Fatalf("wrong local hash Load error = %v, want ErrSSU2TokenSnapshot", err)
	}

	// Corrupted checksum must be rejected.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reloadStore.Load(); !errors.Is(err, ErrSSU2TokenSnapshot) {
		t.Fatalf("corrupted Load error = %v, want ErrSSU2TokenSnapshot", err)
	}
}
