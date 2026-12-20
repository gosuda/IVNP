package netdb

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestLocalRouterInfoPublishesVerifiedOwnedAdvertisement(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	var peer foundation.Hash
	peer[0] = 0xa5
	config := LocalRouterInfoConfig{
		Local: local,
		Contacts: RouterInfoContacts{
			Addresses: []LocalRouterAddress{{
				Cost:           5,
				Expiration:     999,
				TransportStyle: []byte("NTCP2"),
				Options: []foundation.MappingEntry{
					{Key: []byte("host"), Value: []byte("127.0.0.1")},
					{Key: []byte("port"), Value: []byte("12345")},
					{Key: []byte("s"), Value: []byte("test-static-key")},
				},
			}},
			Peers: []foundation.Hash{peer},
			Options: []foundation.MappingEntry{
				{Key: []byte("caps"), Value: []byte("R")},
				{Key: []byte("netId"), Value: []byte("2")},
			},
		},
	}
	owner, err := NewLocalRouterInfo(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := owner.Snapshot(); ok {
		t.Fatal("Snapshot succeeded before Publish")
	}

	info, err := owner.Publish(123456789)
	if err != nil {
		t.Fatal(err)
	}
	if info.Hash() != local.Hash || info.Published != 123456789 || info.PeerCount() != 1 {
		t.Fatalf("published RouterInfo = hash %x published %d peers %d", info.Hash(), info.Published, info.PeerCount())
	}
	if valid, err := info.Verify(); err != nil || !valid {
		t.Fatalf("published RouterInfo signature = %t, %v", valid, err)
	}
	iterator := info.Addresses()
	address, ok, err := iterator.Next()
	if err != nil || !ok {
		t.Fatalf("published address = %#v, %t, %v", address, ok, err)
	}
	if address.Cost != 5 || address.Expiration != 999 || !bytes.Equal(address.TransportStyle, []byte("NTCP2")) {
		t.Fatalf("published address header = %#v", address)
	}
	if got := address.Options.Bytes(); !bytes.Contains(got, []byte("host")) || !bytes.Contains(got, []byte("port")) {
		t.Fatalf("published address options = %x", got)
	}
	if owner.Hash() != local.Hash || owner.Published() != info.Published || owner.Version() != 1 {
		t.Fatalf("owner state = hash %x published %d version %d", owner.Hash(), owner.Published(), owner.Version())
	}

	snapshot, ok := owner.Snapshot()
	if !ok {
		t.Fatal("Snapshot failed after Publish")
	}
	snapshot.Bytes()[0] ^= 0xff
	again, ok := owner.Snapshot()
	if !ok {
		t.Fatal("second Snapshot failed")
	}
	if valid, err := again.Verify(); err != nil || !valid {
		t.Fatalf("retained RouterInfo was mutated through Snapshot: %t, %v", valid, err)
	}
}

// +checklocksignore
func TestLocalRouterInfoSnapshotRejectsCorruptedRetainedBytes(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{Local: local})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Publish(1); err != nil {
		t.Fatal(err)
	}
	owner.raw = []byte{0xff}
	if snapshot, ok := owner.Snapshot(); ok || snapshot.Bytes() != nil {
		t.Fatalf("corrupted snapshot = %#v, %t", snapshot, ok)
	}
}

func TestLocalRouterInfoPublishesModernRouterIdentity(t *testing.T) {
	local, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{Local: local})
	if err != nil {
		t.Fatal(err)
	}
	info, err := owner.Publish(123456789)
	if err != nil {
		t.Fatal(err)
	}
	if info.Hash() != local.Hash || info.Identity.CryptoKeyType() != foundation.CryptoX25519 {
		t.Fatalf("RouterInfo identity = hash %x type %d", info.Hash(), info.Identity.CryptoKeyType())
	}
	crypto, rest := info.Identity.CryptoKeyParts()
	if len(rest) != 0 || !bytes.Equal(crypto, local.X25519Public[:]) {
		t.Fatal("published RouterInfo omitted the local X25519 public key")
	}
	if valid, err := info.Verify(); err != nil || !valid {
		t.Fatalf("published RouterInfo signature = %t, %v", valid, err)
	}
	message := []byte("modern router signature")
	if !ed25519.Verify(local.SigningPublic, message, owner.Sign(message)) {
		t.Fatal("owner signature does not verify with the RouterIdentity signing key")
	}
}

func TestLocalRouterInfoCopiesContactsAndInvalidatesOldAdvertisement(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	contacts := RouterInfoContacts{
		Addresses: []LocalRouterAddress{{
			TransportStyle: []byte("NTCP2"),
			Options:        []foundation.MappingEntry{{Key: []byte("host"), Value: []byte("old")}},
		}},
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{Local: local, Contacts: contacts})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Publish(1); err != nil {
		t.Fatal(err)
	}
	contacts.Addresses[0].TransportStyle[0] = 'X'
	contacts.Addresses[0].Options[0].Value[0] = 'X'

	if err = owner.ReplaceContacts(RouterInfoContacts{Addresses: []LocalRouterAddress{{
		TransportStyle: []byte("SSU2"),
		Options:        []foundation.MappingEntry{{Key: []byte("host"), Value: []byte("new")}},
	}}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := owner.Snapshot(); ok {
		t.Fatal("Snapshot retained obsolete contact advertisement")
	}
	info, err := owner.Publish(2)
	if err != nil {
		t.Fatal(err)
	}
	iterator := info.Addresses()
	address, ok, err := iterator.Next()
	if err != nil || !ok || !bytes.Equal(address.TransportStyle, []byte("SSU2")) {
		t.Fatalf("republished address = %#v, %t, %v", address, ok, err)
	}
	if owner.Version() != 3 {
		t.Fatalf("version = %d, want 3", owner.Version())
	}
}

func TestLocalRouterInfoRejectsInvalidIdentityAndContacts(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	local.SigningPrivate[0] ^= 1
	if _, err := NewLocalRouterInfo(LocalRouterInfoConfig{Local: local}); !errors.Is(err, ErrLocalRouterIdentity) {
		t.Fatalf("invalid signing key error = %v, want ErrLocalRouterIdentity", err)
	}

	local, err = foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewLocalRouterInfo(LocalRouterInfoConfig{
		Local: local,
		Contacts: RouterInfoContacts{Addresses: []LocalRouterAddress{{
			TransportStyle: nil,
		}}},
	}); !errors.Is(err, foundation.NetworkDatabaseErrMalformed) {
		t.Fatalf("empty style error = %v, want ErrMalformed", err)
	}
	if _, err := NewLocalRouterInfo(LocalRouterInfoConfig{
		Local: local,
		Contacts: RouterInfoContacts{Options: []foundation.MappingEntry{
			{Key: []byte("z"), Value: nil},
			{Key: []byte("a"), Value: nil},
		}},
	}); !errors.Is(err, foundation.ErrUnsortedMapping) {
		t.Fatalf("unsorted options error = %v, want ivnp.ErrUnsortedMapping", err)
	}
}

func TestLocalRouterInfoRejectsSignAndPublishAfterReleaseSensitive(t *testing.T) {
	local, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{Local: local})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Publish(100); err != nil {
		t.Fatal(err)
	}
	if sig := owner.Sign([]byte("before release")); len(sig) == 0 {
		t.Fatal("Sign before release returned empty signature")
	}

	owner.ReleaseSensitive()

	if sig := owner.Sign([]byte("after release")); sig != nil {
		t.Fatalf("Sign after ReleaseSensitive returned %d bytes, want nil", len(sig))
	}
	if _, err = owner.Publish(200); !errors.Is(err, ErrLocalRouterReleased) {
		t.Fatalf("Publish after ReleaseSensitive = %v, want ErrLocalRouterReleased", err)
	}
	if err = owner.ReplaceContacts(RouterInfoContacts{}); !errors.Is(err, ErrLocalRouterReleased) {
		t.Fatalf("ReplaceContacts after ReleaseSensitive = %v, want ErrLocalRouterReleased", err)
	}
	if _, err = owner.ReplaceContactsAndPublish(RouterInfoContacts{}, 300); !errors.Is(err, ErrLocalRouterReleased) {
		t.Fatalf("ReplaceContactsAndPublish after ReleaseSensitive = %v, want ErrLocalRouterReleased", err)
	}
}

func TestLocalRouterInfoStageDoesNotMutateUntilCommit(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{Local: local})
	if err != nil {
		t.Fatal(err)
	}
	staged, err := owner.StageContactsAndSign(RouterInfoContacts{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if staged.Info().Published != 1000 {
		t.Fatalf("staged Published = %d, want 1000", staged.Info().Published)
	}
	if _, ok := owner.Snapshot(); ok {
		t.Fatal("StageContactsAndSign exposed snapshot before CommitStaged")
	}
	if err = owner.CommitStaged(staged); err != nil {
		t.Fatal(err)
	}
	snap, ok := owner.Snapshot()
	if !ok || snap.Published != 1000 {
		t.Fatalf("Snapshot after CommitStaged = (%d, %t), want (1000, true)", snap.Published, ok)
	}
	staged2, err := owner.StagePublish(2000)
	if err != nil {
		t.Fatal(err)
	}
	if snap, ok = owner.Snapshot(); !ok || snap.Published != 1000 {
		t.Fatalf("StagePublish mutated snapshot to (%d, %t), want (1000, true)", snap.Published, ok)
	}
	if err = owner.CommitStaged(staged2); err != nil {
		t.Fatal(err)
	}
	if snap, ok = owner.Snapshot(); !ok || snap.Published != 2000 {
		t.Fatalf("Snapshot after second CommitStaged = (%d, %t), want (2000, true)", snap.Published, ok)
	}
	// Reject zero-value, foreign-owner, and stale staged snapshots.
	if err = owner.CommitStaged(StagedRouterInfo{}); !errors.Is(err, ErrLocalRouterStale) {
		t.Fatalf("CommitStaged(zero) = %v, want ErrLocalRouterStale", err)
	}
	otherLocal, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewLocalRouterInfo(LocalRouterInfoConfig{Local: otherLocal})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.StagePublish(3000)
	if err != nil {
		t.Fatal(err)
	}
	if err = owner.CommitStaged(foreign); !errors.Is(err, ErrLocalRouterStale) {
		t.Fatalf("CommitStaged(foreign) = %v, want ErrLocalRouterStale", err)
	}
	if err = owner.CommitStaged(staged2); !errors.Is(err, ErrLocalRouterStale) {
		t.Fatalf("CommitStaged(stale) = %v, want ErrLocalRouterStale", err)
	}
}
