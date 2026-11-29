package netdb

import (
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func signedPersistenceRouter(t *testing.T, published uint64) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	public, private, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := make([]byte, foundation.IdentityBaseLength+7)
	copy(identity[352:384], public)
	identity[384] = byte(foundation.CertificateKey)
	identity[385], identity[386] = 0, 4
	identity[387], identity[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	identity[389], identity[390] = 0, byte(foundation.CryptoElGamal)
	unsigned := append(identity, make([]byte, 12)...)
	binary.BigEndian.PutUint64(unsigned[len(identity):len(identity)+8], published)
	info, err := foundation.NetworkDatabaseParseRouterInfo(append(unsigned, ed25519.Sign(private, unsigned)...))
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestRouterInfoStoreRestoresVerifiedSnapshotAndRejectsCorruption(t *testing.T) {
	const now = uint64(1_000_000)
	path := filepath.Join(t.TempDir(), "netdb.routers")
	first := NewDatabase(foundation.Hash{}, 2)
	info := signedPersistenceRouter(t, now)
	if err := first.AdmitRouterInfo(info, false, now); err != nil {
		t.Fatal(err)
	}
	writer, err := NewRouterInfoStore(RouterInfoStoreConfig{Path: path, Database: first, NetworkID: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Save(); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot permissions = %o, want 0600", stat.Mode().Perm())
	}

	restored := NewDatabase(foundation.Hash{}, 2)
	reader, err := NewRouterInfoStore(RouterInfoStoreConfig{Path: path, Database: restored, NetworkID: 2})
	if err != nil {
		t.Fatal(err)
	}
	result, err := reader.Load(now)
	if err != nil || result.Loaded != 1 || restored.Routers().Len() != 1 {
		t.Fatalf("Load() = %#v, %v; routers = %d", result, err, restored.Routers().Len())
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0x80
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	corrupt := NewDatabase(foundation.Hash{}, 2)
	corruptStore, err := NewRouterInfoStore(RouterInfoStoreConfig{Path: path, Database: corrupt, NetworkID: 2})
	if err != nil {
		t.Fatal(err)
	}
	result, err = corruptStore.Load(now)
	if err != nil || result.Loaded != 0 || result.Rejected != 1 || corrupt.Routers().Len() != 0 {
		t.Fatalf("corrupt Load() = %#v, %v; routers = %d", result, err, corrupt.Routers().Len())
	}
}

func TestRouterInfoStoreDoesNotPersistUnsolicitedRouterInfos(t *testing.T) {
	const now = uint64(1_000_000)
	path := filepath.Join(t.TempDir(), "netdb.routers")
	first := NewDatabase(foundation.Hash{}, 2)
	trusted := signedPersistenceRouter(t, now)
	if err := first.AdmitRouterInfo(trusted, false, now); err != nil {
		t.Fatal(err)
	}
	pushed := signedPersistenceRouter(t, now)
	if err := first.AdmitUnsolicitedRouterInfo(pushed, now); err != nil {
		t.Fatal(err)
	}
	writer, err := NewRouterInfoStore(RouterInfoStoreConfig{Path: path, Database: first, NetworkID: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Save(); err != nil {
		t.Fatal(err)
	}
	restored := NewDatabase(foundation.Hash{}, 2)
	reader, err := NewRouterInfoStore(RouterInfoStoreConfig{Path: path, Database: restored, NetworkID: 2})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := reader.Load(now); err != nil || result.Loaded != 1 {
		t.Fatalf("Load() = %#v, %v", result, err)
	}
	if _, ok := restored.Routers().Get(trusted.Hash()); !ok {
		t.Fatal("trusted RouterInfo was not persisted")
	}
	if _, ok := restored.Routers().Get(pushed.Hash()); ok {
		t.Fatal("unsolicited RouterInfo survived a snapshot round trip")
	}
}

func TestRouterInfoStoreParallelLoadPreservesReseedFreshAndRejectsExpired(t *testing.T) {
	const now = ReseedRouterInfoMaxAgeMillis + 10_000_000
	path := filepath.Join(t.TempDir(), "netdb.routers")
	first := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)

	fresh := signedPersistenceRouter(t, now-1_000)
	if err := first.AdmitRouterInfo(fresh, false, now); err != nil {
		t.Fatal(err)
	}
	reseedFresh := signedPersistenceRouter(t, now-ReseedRouterInfoMaxAgeMillis/2)
	if err := first.AdmitReseedRouterInfo(reseedFresh, now); err != nil {
		t.Fatal(err)
	}
	// Published 25h before now, saved with seenAt 23h before now: seenAt is
	// within 24h of now and Published is within 24h of seenAt, but total age
	// exceeds 24h and must be rejected on warm Load.
	staleCumulative := signedPersistenceRouter(t, now-ReseedRouterInfoMaxAgeMillis-60*60*1000)
	if err := first.AdmitReseedRouterInfo(staleCumulative, now-ReseedRouterInfoMaxAgeMillis+60*60*1000); err != nil {
		t.Fatal(err)
	}
	expired := signedPersistenceRouter(t, now-ReseedRouterInfoMaxAgeMillis-60_000)
	if err := first.AdmitRouterInfo(expired, false, now-ReseedRouterInfoMaxAgeMillis-60_000); err != nil {
		t.Fatal(err)
	}

	writer, err := NewRouterInfoStore(RouterInfoStoreConfig{Path: path, Database: first, NetworkID: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Save(); err != nil {
		t.Fatal(err)
	}

	restored := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	reader, err := NewRouterInfoStore(RouterInfoStoreConfig{Path: path, Database: restored, NetworkID: 2})
	if err != nil {
		t.Fatal(err)
	}
	result, err := reader.Load(now)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if result.Loaded != 2 || result.Rejected != 2 {
		t.Fatalf("Load() = %#v, want Loaded=2 Rejected=2", result)
	}
	if _, ok := restored.Routers().Get(fresh.Hash()); !ok {
		t.Fatal("fresh RouterInfo missing after Load")
	}
	if _, ok := restored.Routers().Get(reseedFresh.Hash()); !ok {
		t.Fatal("reseed-fresh RouterInfo dropped on warm Load")
	}
	if _, ok := restored.Routers().Get(staleCumulative.Hash()); ok {
		t.Fatal("cumulatively >24h stale RouterInfo restored on Load")
	}
	if _, ok := restored.Routers().Get(expired.Hash()); ok {
		t.Fatal("expired RouterInfo restored on Load")
	}
}

func BenchmarkRouterInfoStoreLoad(b *testing.B) {
	const now = uint64(1_000_000)
	path := filepath.Join(b.TempDir(), "netdb.routers")
	source := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	for range 200 {
		public, private, err := ed25519.GenerateKey(cryptorand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		identity := make([]byte, foundation.IdentityBaseLength+7)
		copy(identity[352:384], public)
		identity[384] = byte(foundation.CertificateKey)
		identity[385], identity[386] = 0, 4
		identity[387], identity[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
		identity[389], identity[390] = 0, byte(foundation.CryptoElGamal)
		unsigned := append(identity, make([]byte, 12)...)
		binary.BigEndian.PutUint64(unsigned[len(identity):len(identity)+8], now)
		info, err := foundation.NetworkDatabaseParseRouterInfo(append(unsigned, ed25519.Sign(private, unsigned)...))
		if err != nil {
			b.Fatal(err)
		}
		if err := source.AdmitRouterInfo(info, false, now); err != nil {
			b.Fatal(err)
		}
	}
	writer, err := NewRouterInfoStore(RouterInfoStoreConfig{Path: path, Database: source, NetworkID: 2})
	if err != nil {
		b.Fatal(err)
	}
	if err := writer.Save(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		target := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
		reader, err := NewRouterInfoStore(RouterInfoStoreConfig{Path: path, Database: target, NetworkID: 2})
		if err != nil {
			b.Fatal(err)
		}
		result, err := reader.Load(now)
		if err != nil || result.Loaded != 200 {
			b.Fatalf("Load() = %#v, %v", result, err)
		}
	}
}
