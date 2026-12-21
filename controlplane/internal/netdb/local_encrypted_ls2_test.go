package netdb

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

type elsFailReader struct {
	remaining int
	err       error
}

func (r *elsFailReader) Read(dst []byte) (int, error) {
	if r.remaining == 0 {
		return 0, r.err
	}
	n := min(len(dst), r.remaining)
	for index := range n {
		dst[index] = byte(index + 1)
	}
	r.remaining -= n
	if n != len(dst) {
		return n, r.err
	}
	return n, nil
}
func encryptedTestSet(t *testing.T, auth EncryptedLeaseSetAuthorization) (*foundation.LocalDestination, foundation.Identity, *LocalEncryptedLeaseSet, uint64) {
	t.Helper()
	destination, err := foundation.GenerateEncryptedLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	local, err := NewLocalLeaseSet2(destination)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(1_750_000_000_000)
	if err = local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 3_600_000}}); err != nil {
		t.Fatal(err)
	}
	encrypted, err := NewLocalEncryptedLeaseSet(destination, local, auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(encrypted.ReleaseSensitive)
	return destination, identity, encrypted, now
}

func TestEncryptedLeaseSetRoundTripAndTampering(t *testing.T) {
	destination, identity, encrypted, now := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer destination.ReleaseSensitive()
	payload := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := encrypted.MarshalTo(payload, now)
	if err != nil {
		t.Fatal(err)
	}
	set, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(payload[:n])
	if err != nil {
		t.Fatal(err)
	}
	if set.SigningType != foundation.SigningRedDSASHA512Ed25519 || set.Flags != 0 {
		t.Fatalf("outer header = %#v", set)
	}
	if ok, err := set.Verify(); err != nil || !ok {
		t.Fatalf("outer signature = %t, %v", ok, err)
	}
	inner, err := DecryptEncryptedLeaseSet(set, identity, nil, ELSClientAuthorization{}, now+1_000)
	if err != nil {
		t.Fatal(err)
	}
	if inner.Hash() != identity.Hash() || inner.Header.Published != set.Published || inner.Header.Expires != set.Expires {
		t.Fatalf("inner/outer mismatch: %#v %#v", inner.Header, set)
	}
	tampered := append([]byte(nil), payload[:n]...)
	tampered[len(tampered)-1] ^= 1
	bad, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecryptEncryptedLeaseSet(bad, identity, nil, ELSClientAuthorization{}, now+1_000); err == nil {
		t.Fatal("tampered ELS2 decrypted")
	}
	wrong, err := foundation.GenerateEncryptedLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.ReleaseSensitive()
	wrongIdentity, _ := wrong.Identity()
	if _, err = DecryptEncryptedLeaseSet(set, wrongIdentity, nil, ELSClientAuthorization{}, now+1_000); err == nil {
		t.Fatal("wrong destination decrypted ELS2")
	}
	if _, err = DecryptEncryptedLeaseSet(set, identity, nil, ELSClientAuthorization{}, now+3_700_000); err == nil {
		t.Fatal("expired ELS2 decrypted")
	}
}

func TestEncryptedLeaseSetClientAuthorization(t *testing.T) {
	client, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var clientPublic [32]byte
	copy(clientPublic[:], client.PublicKey().Bytes())
	destination, identity, encrypted, now := encryptedTestSet(t, EncryptedLeaseSetAuthorization{DHClients: [][32]byte{clientPublic}})
	defer destination.ReleaseSensitive()
	payload := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := encrypted.MarshalTo(payload, now)
	if err != nil {
		t.Fatal(err)
	}
	set, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(payload[:n])
	if err != nil {
		t.Fatal(err)
	}
	var clientPrivate [32]byte
	copy(clientPrivate[:], client.Bytes())
	if _, err = DecryptEncryptedLeaseSet(set, identity, nil, ELSClientAuthorization{UseDH: true, DHPrivate: clientPrivate, DHPublic: clientPublic}, now+1); err != nil {
		t.Fatal(err)
	}
	if _, err = DecryptEncryptedLeaseSet(set, identity, nil, ELSClientAuthorization{}, now+1); err == nil {
		t.Fatal("unauthorized DH client decrypted ELS2")
	}

	var psk [32]byte
	if _, err = rand.Read(psk[:]); err != nil {
		t.Fatal(err)
	}
	pskDestination, pskIdentity, pskEncrypted, pskNow := encryptedTestSet(t, EncryptedLeaseSetAuthorization{PSKClients: [][32]byte{psk}})
	defer pskDestination.ReleaseSensitive()
	n, err = pskEncrypted.MarshalTo(payload, pskNow)
	if err != nil {
		t.Fatal(err)
	}
	set, err = foundation.NetworkDatabaseParseEncryptedLeaseSet(payload[:n])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecryptEncryptedLeaseSet(set, pskIdentity, nil, ELSClientAuthorization{UsePSK: true, PSK: psk}, pskNow+1); err != nil {
		t.Fatal(err)
	}
	psk[0] ^= 1
	if _, err = DecryptEncryptedLeaseSet(set, pskIdentity, nil, ELSClientAuthorization{UsePSK: true, PSK: psk}, pskNow+1); err == nil {
		t.Fatal("wrong PSK decrypted ELS2")
	}
}

// +checklocksignore
func TestLocalEncryptedLeaseSetWriterDoesNotApplyReaderCap(t *testing.T) {
	const clientCount = 101
	clients := make([][32]byte, clientCount)
	for index := range clients {
		clients[index][0] = byte(index)
	}
	destination, _, encrypted, now := encryptedTestSet(t, EncryptedLeaseSetAuthorization{PSKClients: clients})
	defer destination.ReleaseSensitive()
	encrypted.random = bytes.NewReader(bytes.Repeat([]byte{0x42}, 128))
	payload := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := encrypted.MarshalTo(payload, now)
	if err != nil {
		t.Fatal(err)
	}
	const encryptedLengthOffset = 2 + 32 + 4 + 2 + 2
	encryptedLength := int(binary.BigEndian.Uint16(payload[encryptedLengthOffset : encryptedLengthOffset+2]))
	if encryptedLength <= foundation.NetworkDatabaseMaxEncryptedLeaseSetDataBytes {
		t.Fatalf("Java-compatible writer encrypted data = %d bytes, want over reader cap %d", encryptedLength, foundation.NetworkDatabaseMaxEncryptedLeaseSetDataBytes)
	}
	if _, err = foundation.NetworkDatabaseParseEncryptedLeaseSet(payload[:n]); !errors.Is(err, foundation.NetworkDatabaseErrMalformed) {
		t.Fatalf("reader accepted writer output above Java reader cap: %v", err)
	}
}

// +checklocksignore
func TestLocalEncryptedLeaseSetFailureCleanupAndRelease(t *testing.T) {
	client, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var public [32]byte
	copy(public[:], client.PublicKey().Bytes())
	destination, _, encrypted, now := encryptedTestSet(t, EncryptedLeaseSetAuthorization{DHClients: [][32]byte{public}})
	defer destination.ReleaseSensitive()
	encrypted.secret = append(encrypted.secret, []byte("secret")...)
	injected := errors.New("injected ELS randomness failure")
	encrypted.random = &elsFailReader{remaining: 32, err: injected}
	dst := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	for index := range dst {
		dst[index] = 0xa5
	}
	if _, err = encrypted.MarshalTo(dst, now); !errors.Is(err, injected) {
		t.Fatalf("MarshalTo injected error = %v", err)
	}
	for _, value := range dst {
		if value != 0 {
			t.Fatal("MarshalTo error retained partial output")
		}
	}
	secret := encrypted.secret
	clients := encrypted.dhClients
	encrypted.random = rand.Reader
	short := bytes.Repeat([]byte{0xa5}, 63)
	if _, err = encrypted.MarshalTo(short, now); !errors.Is(err, foundation.ErrDestinationSmall) {
		t.Fatalf("MarshalTo short outer destination = %v", err)
	}
	for _, value := range short {
		if value != 0 {
			t.Fatal("finishOuter error retained partial signed output")
		}
	}
	encrypted.ReleaseSensitive()
	encrypted.ReleaseSensitive()
	for _, value := range secret {
		if value != 0 {
			t.Fatal("ELS blinding secret remained after release")
		}
	}
	for index := range clients {
		if clients[index] != ([32]byte{}) {
			t.Fatal("ELS DH client remained after release")
		}
	}
	localEncryptedLeaseSetFailureCleanupAndReleaseRejected := !encrypted.released || encrypted.destination != nil || encrypted.inner != nil || encrypted.random != nil || encrypted.secret != nil
	if !localEncryptedLeaseSetFailureCleanupAndReleaseRejected {
		localEncryptedLeaseSetFailureCleanupAndReleaseRejected = encrypted.dhClients != nil
	}
	if localEncryptedLeaseSetFailureCleanupAndReleaseRejected {
		t.Fatal("ELS owner retained references after release")
	}
	if _, err = encrypted.MarshalTo(dst, now); !errors.Is(err, ErrEncryptedLeaseSet) {
		t.Fatalf("MarshalTo after release = %v", err)
	}
}

// +checklocksignore
func TestLeaseSetPublisherCloseReleasesSensitiveOwners(t *testing.T) {
	destination, _, encrypted, now := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer destination.ReleaseSensitive()
	encrypted.secret = append(encrypted.secret, []byte("publisher-secret")...)
	secret := encrypted.secret
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Encrypted: encrypted, Database: NewDatabase(foundation.Hash{}, DefaultBucketCapacity),
		InboundLeases: InboundLeaseSourceFunc(func(uint64) []foundation.NetworkDatabaseLease { return nil }),
		Sender:        LeaseSetPublishSenderFunc(func(context.Context, RouterRef, foundation.I2NPMessage) error { return nil }),
		Now:           func() uint64 { return now }, Random: func() uint32 { return 1 }, FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	publisher.encryptionKey = []byte("legacy-encryption")
	publisher.signingKey = []byte("legacy-signing")
	encryptionKey, signingKey := publisher.encryptionKey, publisher.signingKey
	publisher.Close()
	publisher.Close()
	if !publisher.closed || publisher.encrypted != nil || publisher.encryptionKey != nil || publisher.signingKey != nil || !encrypted.released {
		t.Fatal("publisher retained a sensitive owner after close")
	}
	for _, data := range [][]byte{secret, encryptionKey, signingKey} {
		for _, value := range data {
			if value != 0 {
				t.Fatal("publisher close retained copied key bytes")
			}
		}
	}
}

func TestEncryptedLeaseSetPublisherUsesConfirmedStoreType(t *testing.T) {
	destination, _, encrypted, now := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer destination.ReleaseSensitive()
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Encrypted: encrypted,
		Database:  database,
		InboundLeases: InboundLeaseSourceFunc(func(uint64) []foundation.NetworkDatabaseLease {
			return []foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 10*60_000}}
		}),
		Sender:         LeaseSetPublishSenderFunc(func(_ context.Context, _ RouterRef, _ foundation.I2NPMessage) error { return nil }),
		Now:            func() uint64 { return now },
		Random:         func() uint32 { return 1 },
		FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = publisher.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	hash, err := encrypted.Hash(time.UnixMilli(int64(now)))
	if err != nil {
		t.Fatal(err)
	}
	if stored, ok := database.EncryptedLeaseSet(hash); !ok || stored.SigningType != foundation.SigningRedDSASHA512Ed25519 {
		t.Fatal("encrypted publication was not stored under blinded key")
	}
}

func TestEncryptedLeaseSetPublisherAdvancesPublishedWithinSameSecond(t *testing.T) {
	destination, identity, encrypted, now := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer destination.ReleaseSensitive()
	localDB := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
	floodfillDB := NewDatabase(foundation.Hash{2}, DefaultBucketCapacity)
	addRequestTestFloodfill(localDB, requestTestHash(3))
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 10*60_000},
	}}
	sender := new(publisherSender)
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Encrypted: encrypted, Database: localDB, InboundLeases: source, Sender: sender,
		Now: func() uint64 { return now }, Random: func() uint32 { return 1 }, FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()

	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("gen1 Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	store1, err := foundation.I2NPParseDatabaseStore(sender.published[0].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := floodfillDB.HandleDatabaseStore(store1, true, now); err != nil {
		t.Fatalf("floodfill gen1 store: %v", err)
	}

	// Replace leases 10ms later within the exact same Unix second.
	now += 10
	source.leases = []foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 10*60_000},
		{Gateway: foundation.Hash{2}, TunnelID: 8, EndDate: now + 10*60_000},
	}
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("gen2 Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	if len(sender.published) != 2 {
		t.Fatalf("published count = %d, want 2", len(sender.published))
	}
	store2, err := foundation.I2NPParseDatabaseStore(sender.published[1].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := floodfillDB.HandleDatabaseStore(store2, true, now); err != nil {
		t.Fatalf("floodfill gen2 store: %v", err)
	}
	if !floodfillDB.StoreMatchesCurrent(store2) {
		t.Fatal("floodfill silently discarded same-second EncryptedLeaseSet update")
	}

	hash, err := encrypted.Hash(time.UnixMilli(int64(now)))
	if err != nil {
		t.Fatal(err)
	}
	wantPublished := uint32(now/1000) + 1
	localELS, ok := localDB.EncryptedLeaseSet(hash)
	if !ok {
		t.Fatal("local DB missing EncryptedLeaseSet")
	}
	pubType, pubRaw, ok := floodfillDB.StoredPublishedLeaseSet(hash, now)
	if !ok || pubType != foundation.I2NPStoreEncryptedLeaseSet || !bytes.Equal(pubRaw, store2.Data) {
		t.Fatal("floodfill StoredPublishedLeaseSet missing updated EncryptedLeaseSet")
	}
	floodfillELS, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	for name, els := range map[string]foundation.NetworkDatabaseEncryptedLeaseSet{"local": localELS, "floodfill": floodfillELS} {
		if els.Published != wantPublished {
			t.Fatalf("%s Published = %d, want %d", name, els.Published, wantPublished)
		}
		// Immediate decryption at now (while now/1000 < els.Published) must succeed within clock skew.
		inner, err := DecryptEncryptedLeaseSet(els, identity, nil, ELSClientAuthorization{}, now)
		if err != nil {
			t.Fatalf("%s DecryptEncryptedLeaseSet at now failed: %v", name, err)
		}
		if inner.Header.Published != els.Published {
			t.Fatalf("%s inner Published = %d, outer = %d", name, inner.Header.Published, els.Published)
		}
		if ids := collectLease2IDs(t, inner); len(ids) != 2 || ids[0] != 7 || ids[1] != 8 {
			t.Fatalf("%s decrypted leases = %v, want [7 8]", name, ids)
		}
	}

	// Closing removes localLeases immediately while preserving monotonic high-water Published.
	publisher.Close()
	if _, _, stillLocal := localDB.StoredLocalLeaseSet(hash); stillLocal {
		t.Fatal("Close() left orphaned EncryptedLeaseSet in localLeases")
	}

	// Restarted EncryptedLeaseSet publisher sharing localDB in the same second must
	// also advance Published past the stored EncryptedLeaseSet entry.
	innerRestart, err := NewLocalLeaseSet2(destination)
	if err != nil {
		t.Fatal(err)
	}
	encryptedRestart, err := NewLocalEncryptedLeaseSet(destination, innerRestart, EncryptedLeaseSetAuthorization{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer encryptedRestart.ReleaseSensitive()
	source.leases = []foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{3}, TunnelID: 9, EndDate: now + 10*60_000},
	}
	restarted, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Encrypted: encryptedRestart, Database: localDB, InboundLeases: source, Sender: sender,
		Now: func() uint64 { return now }, Random: func() uint32 { return 2 }, FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if sent, err := restarted.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("restarted ELS Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	elsRestart, ok := localDB.EncryptedLeaseSet(hash)
	if !ok || elsRestart.Published != wantPublished+1 {
		t.Fatalf("restarted ELS Published = %d (ok=%t), want %d", elsRestart.Published, ok, wantPublished+1)
	}
	inner, err := DecryptEncryptedLeaseSet(elsRestart, identity, nil, ELSClientAuthorization{}, now)
	if err != nil {
		t.Fatalf("restarted ELS decrypt: %v", err)
	}
	if ids := collectLease2IDs(t, inner); len(ids) != 1 || ids[0] != 9 {
		t.Fatalf("restarted ELS leases = %v, want [9]", ids)
	}
}

func TestEncryptedLeaseSetPublisherDefersAcrossUTCMidnightBoundary(t *testing.T) {
	destination, identity, encrypted, _ := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer destination.ReleaseSensitive()
	db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
	addRequestTestFloodfill(db, requestTestHash(3))
	// 23:59:59.000 UTC: advancing Published by +1s would cross into tomorrow's blinding day.
	midnight := uint64(time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC).UnixMilli())
	now := midnight - 1_000
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 10*60_000},
	}}
	sender := new(publisherSender)
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Encrypted: encrypted, Database: db, InboundLeases: source, Sender: sender,
		Now: func() uint64 { return now }, Random: func() uint32 { return 1 }, FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()

	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("pre-midnight Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	day1Hash, err := encrypted.Hash(time.UnixMilli(int64(now)))
	if err != nil {
		t.Fatal(err)
	}

	// Same-second update at 23:59:59.100 UTC must defer rather than mismatching blinding day.
	now += 100
	source.leases = []foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{2}, TunnelID: 9, EndDate: now + 10*60_000},
	}
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
		t.Fatalf("midnight-boundary Maintain() = (%d, %v), want (0, nil)", sent, err)
	}
	if els, ok := db.EncryptedLeaseSet(day1Hash); !ok || els.Published != uint32((midnight-1_000)/1000) {
		t.Fatalf("day1 ELS mutated unexpectedly: ok=%t published=%d", ok, els.Published)
	}

	// Crossing 00:00:00.000 UTC rotates blinding key and publishes the deferred leases immediately.
	now = midnight
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("post-midnight Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	day2Hash, err := encrypted.Hash(time.UnixMilli(int64(now)))
	if err != nil {
		t.Fatal(err)
	}
	if day2Hash == day1Hash {
		t.Fatal("day2 blinded hash did not rotate")
	}
	if _, _, ok := db.StoredLocalLeaseSet(day1Hash); ok {
		t.Fatal("prior UTC day blinded hash remained in localLeases after midnight rotation")
	}
	els2, ok := db.EncryptedLeaseSet(day2Hash)
	if !ok || els2.Published != uint32(midnight/1000) {
		t.Fatalf("day2 ELS = (ok=%t, published=%d), want (true, %d)", ok, els2.Published, midnight/1000)
	}
	inner, err := DecryptEncryptedLeaseSet(els2, identity, nil, ELSClientAuthorization{}, now)
	if err != nil {
		t.Fatalf("day2 decrypt: %v", err)
	}
	if ids := collectLease2IDs(t, inner); len(ids) != 1 || ids[0] != 9 {
		t.Fatalf("day2 leases = %v, want [9]", ids)
	}

	// Clock step-back across UTC midnight rotates hash back to day1 where day1Hash is
	// already at 23:59:59; unconfirmed Publish(ctx) must defer cleanly with (0, nil)
	// rather than marshaling an empty storePayload.
	now = midnight - 500
	if sent, err := publisher.Publish(t.Context()); err != nil || sent != 0 {
		t.Fatalf("step-back midnight Publish() = (%d, %v), want (0, nil)", sent, err)
	}
	if publisher.HasLocalLeaseSet() {
		t.Fatal("HasLocalLeaseSet() = true after deferred day-hash rotation")
	}
}

func TestDecryptEncryptedLeaseSetClockSkewBounds(t *testing.T) {
	destination, identity, encrypted, base := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer destination.ReleaseSensitive()
	payload := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := encrypted.MarshalTo(payload, base)
	if err != nil {
		t.Fatal(err)
	}
	set, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(payload[:n])
	if err != nil {
		t.Fatal(err)
	}
	// Peer clock behind by exactly LeaseSetClockFudgeMillis (60s) must succeed.
	if _, err := DecryptEncryptedLeaseSet(set, identity, nil, ELSClientAuthorization{}, base-LeaseSetClockFudgeMillis); err != nil {
		t.Fatalf("DecryptEncryptedLeaseSet at -60s skew = %v, want nil", err)
	}
	// 1 millisecond beyond 60s truncates to (base/1000)-61s and must reject.
	if _, err := DecryptEncryptedLeaseSet(set, identity, nil, ELSClientAuthorization{}, base-LeaseSetClockFudgeMillis-1); !errors.Is(err, foundation.NetworkDatabaseErrELSExpired) {
		t.Fatalf("DecryptEncryptedLeaseSet at -60.001s skew = %v, want ErrELSExpired", err)
	}
	// Peer clock behind by 61s (beyond LeaseSetClockFudgeMillis) must reject.
	if _, err := DecryptEncryptedLeaseSet(set, identity, nil, ELSClientAuthorization{}, base-LeaseSetClockFudgeMillis-1_000); !errors.Is(err, foundation.NetworkDatabaseErrELSExpired) {
		t.Fatalf("DecryptEncryptedLeaseSet at -61s skew = %v, want ErrELSExpired", err)
	}
	// Self-signed wrong-identity ELS2 with future Published must return ErrEncryptedLeaseSet
	// (blinded key mismatch) rather than leaking local clock via ErrELSExpired.
	otherDest, err := foundation.GenerateEncryptedLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer otherDest.ReleaseSensitive()
	otherID, err := otherDest.Identity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptEncryptedLeaseSet(set, otherID, nil, ELSClientAuthorization{}, base-LeaseSetClockFudgeMillis-10_000); !errors.Is(err, ErrEncryptedLeaseSet) {
		t.Fatalf("wrong-identity future ELS2 err = %v, want ErrEncryptedLeaseSet", err)
	}
}

func TestDecryptEncryptedLeaseSetStaggeredInnerLeases(t *testing.T) {
	destination, err := foundation.GenerateEncryptedLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()
	identity, err := destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	local, err := NewLocalLeaseSet2(destination)
	if err != nil {
		t.Fatal(err)
	}
	base := uint64(1_750_000_000_000)
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 10, EndDate: base + 120_000}, // expires at +2m
		{Gateway: foundation.Hash{2}, TunnelID: 20, EndDate: base + 600_000}, // expires at +10m
	}); err != nil {
		t.Fatal(err)
	}
	encrypted, err := NewLocalEncryptedLeaseSet(destination, local, EncryptedLeaseSetAuthorization{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer encrypted.ReleaseSensitive()
	payload := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := encrypted.MarshalTo(payload, base)
	if err != nil {
		t.Fatal(err)
	}
	set, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(payload[:n])
	if err != nil {
		t.Fatal(err)
	}
	// At +3m: first lease expired, second lease has 7m remaining -> must still decrypt.
	inner, err := DecryptEncryptedLeaseSet(set, identity, nil, ELSClientAuthorization{}, base+180_000)
	if err != nil {
		t.Fatalf("staggered ELS2 decrypt with one live lease failed: %v", err)
	}
	if ids := collectLease2IDs(t, inner); len(ids) != 2 || ids[0] != 10 || ids[1] != 20 {
		t.Fatalf("staggered decrypted leases = %v, want [10 20]", ids)
	}

	// Build a valid signed ELS2 whose outer and inner Header.Expires (900s) outlive
	// every inner lease (+120s, +600s) so decrypting at +600s passes the outer expiry
	// check and exercises the inner !hasLiveLease check non-vacuously.
	innerBuf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	innerLen, err := local.MarshalTo(innerBuf, base, destination.Sign)
	if err != nil {
		t.Fatal(err)
	}
	const extendedExpires uint16 = 900
	expOff := len(identity.Bytes()) + 4
	binary.BigEndian.PutUint16(innerBuf[expOff:expOff+2], extendedExpires)
	sigLen, _ := identity.SigningKeyType().SignatureLen()
	innerSigned := append([]byte{byte(foundation.I2NPStoreLeaseSet2)}, innerBuf[:innerLen-sigLen]...)
	innerSig, err := destination.Sign(innerSigned)
	if err != nil {
		t.Fatal(err)
	}
	copy(innerBuf[innerLen-sigLen:innerLen], innerSig)

	published := uint32(base / 1000)
	priv, blinded, err := destination.EncryptedLeaseSetBlinding(time.Unix(int64(published), 0).UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv[:])
	subcred, err := foundation.EncryptedLeaseSetSubcredential(identity.SigningKeyType(), destination.SigningPublic(), blinded[:])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(subcred[:])
	innerPlain := append([]byte{byte(foundation.I2NPStoreLeaseSet2)}, innerBuf[:innerLen]...)
	ts := make([]byte, 4)
	binary.BigEndian.PutUint32(ts, published)
	layer2, err := elsEncrypt(innerPlain, append(append([]byte(nil), subcred[:]...), ts...), "ELS2_L2K")
	if err != nil {
		t.Fatal(err)
	}
	layer1 := append([]byte{elsAuthNone}, layer2...)
	outerCipher, err := elsEncrypt(layer1, append(append([]byte(nil), subcred[:]...), ts...), "ELS2_L1K")
	if err != nil {
		t.Fatal(err)
	}
	extBuf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	encrypted.mu.RLock()
	extLen, err := encrypted.finishOuter(extBuf, blinded, &priv, published, extendedExpires, outerCipher)
	encrypted.mu.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	extSet, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(extBuf[:extLen])
	if err != nil {
		t.Fatal(err)
	}
	// Self-proving positive check at +599s (1s before second lease expires).
	if _, err := DecryptEncryptedLeaseSet(extSet, identity, nil, ELSClientAuthorization{}, base+599_000); err != nil {
		t.Fatalf("outer-live ELS2 at +599s failed: %v", err)
	}
	// Outer header is unexpired at +600s (Expires=900s), so only !hasLiveLease rejects.
	if _, err := DecryptEncryptedLeaseSet(extSet, identity, nil, ELSClientAuthorization{}, base+600_000); !errors.Is(err, foundation.NetworkDatabaseErrELSExpired) {
		t.Fatalf("outer-live all-inner-expired ELS2 err = %v, want ErrELSExpired", err)
	}
}

func TestDecryptEncryptedLeaseSetOuterOfflineSignature(t *testing.T) {
	destination, identity, encrypted, base := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer destination.ReleaseSensitive()
	payload := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := encrypted.MarshalTo(payload, base)
	if err != nil {
		t.Fatal(err)
	}
	plainSet, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(payload[:n])
	if err != nil {
		t.Fatal(err)
	}
	// Build an outer offline-signed EncryptedLeaseSet authorized by the daily blinded Red25519 key.
	// Pin offlineExpires == published + plainSet.Expires so expiry boundaries are non-vacuous.
	published := plainSet.Published
	offlineExpires := published + uint32(plainSet.Expires)
	priv, blinded, err := destination.EncryptedLeaseSetBlinding(time.Unix(int64(published), 0).UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv[:])
	transientPub, transientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(transientPriv)
	buildOuterOffline := func(exp uint32) []byte {
		t.Helper()
		offline := foundation.OfflineSignature{
			Expires:   exp,
			Type:      foundation.SigningEdDSASHA512Ed25519,
			PublicKey: transientPub,
		}
		var authContent [6 + ed25519.PublicKeySize]byte
		authLen, authErr := offline.MarshalSignedContentTo(authContent[:])
		if authErr != nil {
			t.Fatal(authErr)
		}
		var signErr error
		offline.Signature, signErr = foundation.Red25519Sign(priv, authContent[:authLen])
		if signErr != nil {
			t.Fatal(signErr)
		}
		var raw []byte
		raw = binary.BigEndian.AppendUint16(raw, uint16(foundation.SigningRedDSASHA512Ed25519))
		raw = append(raw, blinded[:]...)
		raw = binary.BigEndian.AppendUint32(raw, published)
		raw = binary.BigEndian.AppendUint16(raw, plainSet.Expires)
		raw = binary.BigEndian.AppendUint16(raw, foundation.NetworkDatabaseLeaseSetOfflineFlag)
		raw = binary.BigEndian.AppendUint32(raw, offline.Expires)
		raw = binary.BigEndian.AppendUint16(raw, uint16(offline.Type))
		raw = append(raw, offline.PublicKey...)
		raw = append(raw, offline.Signature...)
		raw = binary.BigEndian.AppendUint16(raw, uint16(len(plainSet.EncryptedData)))
		raw = append(raw, plainSet.EncryptedData...)
		signed := append([]byte{byte(foundation.I2NPStoreEncryptedLeaseSet)}, raw...)
		return append(raw, ed25519.Sign(transientPriv, signed)...)
	}
	out := buildOuterOffline(offlineExpires)

	offlineSet, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(out)
	if err != nil {
		t.Fatalf("ParseEncryptedLeaseSet(outer offline): %v", err)
	}
	// Still valid 1 second before offlineExpires == published + plainSet.Expires.
	inner, err := DecryptEncryptedLeaseSet(offlineSet, identity, nil, ELSClientAuthorization{}, uint64(offlineExpires-1)*1000)
	if err != nil {
		t.Fatalf("DecryptEncryptedLeaseSet(outer offline at offlineExpires-1s): %v", err)
	}
	if inner.Header.Published != published {
		t.Fatalf("inner Published = %d, want %d", inner.Header.Published, published)
	}
	// Proposal 123 FLAG_UNPUBLISHED (0x0002) and reserved flag bits (e.g. 0x0004) must be rejected.
	for _, flag := range []uint16{0x0002, 0x0004} {
		badFlags := offlineSet
		badFlags.Flags |= flag
		if _, err := DecryptEncryptedLeaseSet(badFlags, identity, nil, ELSClientAuthorization{}, base+1_000); !errors.Is(err, ErrEncryptedLeaseSet) {
			t.Fatalf("unexpected outer flag %#x ELS2 err = %v, want ErrEncryptedLeaseSet", flag, err)
		}
	}
	// Offline flag cleared while Offline section present must reject.
	missingFlag := offlineSet
	missingFlag.Flags = 0
	if _, err := DecryptEncryptedLeaseSet(missingFlag, identity, nil, ELSClientAuthorization{}, base+1_000); !errors.Is(err, ErrEncryptedLeaseSet) {
		t.Fatalf("flag/offline mismatch ELS2 err = %v, want ErrEncryptedLeaseSet", err)
	}
	// Tampered outer signature must fail verification.
	tampered := append([]byte(nil), out...)
	tampered[len(tampered)-1] ^= 1
	tamperedSet, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptEncryptedLeaseSet(tamperedSet, identity, nil, ELSClientAuthorization{}, base+1_000); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered outer offline ELS2 err = %v, want ErrInvalidSignature", err)
	}
	// Offline key expiring before Published + Expires must fail outer verification.
	shortOfflineSet, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(buildOuterOffline(offlineExpires - 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptEncryptedLeaseSet(shortOfflineSet, identity, nil, ELSClientAuthorization{}, base+1_000); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("short outer offline key ELS2 err = %v, want ErrInvalidSignature", err)
	}
	// Expired outer offline key (now == offlineExpires) must reject with ErrELSExpired.
	if _, err := DecryptEncryptedLeaseSet(offlineSet, identity, nil, ELSClientAuthorization{}, uint64(offlineExpires)*1000); !errors.Is(err, foundation.NetworkDatabaseErrELSExpired) {
		t.Fatalf("expired outer offline ELS2 err = %v, want ErrELSExpired", err)
	}
}

func TestLocalEncryptedLeaseSetInnerSetsUnpublishedAndBlindedFlags(t *testing.T) {
	destination, identity, encrypted, now := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
	defer destination.ReleaseSensitive()
	if err := encrypted.innerLeaseSet().ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := encrypted.MarshalTo(wire, now)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(wire[:n])
	if err != nil {
		t.Fatal(err)
	}
	if outer.Flags != 0 {
		t.Fatalf("outer ELS2 Flags = %#x, want 0", outer.Flags)
	}
	inner, err := DecryptEncryptedLeaseSet(outer, identity, nil, ELSClientAuthorization{}, now+1_000)
	if err != nil {
		t.Fatalf("DecryptEncryptedLeaseSet: %v", err)
	}
	const wantInnerFlags = leaseSetUnpublishedFlag | leaseSetBlindedFlag
	if inner.Header.Flags&wantInnerFlags != wantInnerFlags {
		t.Fatalf("inner LS2 Flags = %#x, want FLAG_UNPUBLISHED|FLAG_BLINDED (%#x)", inner.Header.Flags, wantInnerFlags)
	}
	// An authorized client trying to republish the decrypted inner LS2 to a
	// floodfill MUST be rejected with ErrLeaseSetUnpublished.
	ffDB := NewDatabase(foundation.Hash{9}, DefaultBucketCapacity)
	if err := ffDB.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
		Key:  destination.Hash(),
		Type: foundation.I2NPStoreLeaseSet2,
		Data: inner.Bytes(),
	}, true, now); !errors.Is(err, ErrLeaseSetUnpublished) {
		t.Fatalf("floodfill admission of decrypted ELS2 inner LS2 = %v, want ErrLeaseSetUnpublished", err)
	}
}
