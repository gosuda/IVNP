package netdb

import (
	"errors"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestLocalLeaseSet2BuildsVerifiedECIESAdvertisement(t *testing.T) {
	destination, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()
	local, err := NewLocalLeaseSet2(destination)
	if err != nil {
		t.Fatal(err)
	}
	const now = uint64(1_000_000)
	var gateway foundation.Hash
	gateway[0] = 1
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: gateway, TunnelID: 7, EndDate: now + 120_000}}); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(payload, now, func(message []byte) ([]byte, error) {
		return destination.Sign(message)
	})
	if err != nil {
		t.Fatal(err)
	}
	set, err := foundation.NetworkDatabaseParseLeaseSet2(payload[:n])
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := set.Verify(); err != nil || !ok {
		t.Fatalf("verified LS2 = %t, %v", ok, err)
	}
	if set.KeyCount() != 2 {
		t.Fatalf("advertised key count = %d, want 2 ({6, 4})", set.KeyCount())
	}
	keys := set.Keys()
	firstKey, ok, err := keys.Next()
	if err != nil || !ok || firstKey.Type != foundation.CryptoMLKEM768X25519 {
		t.Fatalf("first default key = %+v, %t, %v; want MLKEM768", firstKey, ok, err)
	}
	secondKey, ok, err := keys.Next()
	if err != nil || !ok || secondKey.Type != foundation.CryptoX25519 {
		t.Fatalf("second default key = %+v, %t, %v; want X25519", secondKey, ok, err)
	}
	key, err := set.SelectEncryptionKey(foundation.CryptoX25519)
	if err != nil || key.Type != foundation.CryptoX25519 {
		t.Fatalf("default interoperable key = %+v, %v", key, err)
	}
	leases := set.Leases()
	lease, ok, err := leases.Next()
	if err != nil || !ok || lease.TunnelID != 7 || lease.EndDate != uint32((now+120_000)/1000) {
		t.Fatalf("lease = %+v, %t, %v", lease, ok, err)
	}
}

func TestLocalLeaseSet2UsesLegacyDestinationWithModernEncryptionKey(t *testing.T) {
	destination, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()
	local, err := NewLocalLeaseSet2WithTypes(destination, []foundation.CryptoKeyType{foundation.CryptoX25519})
	if err != nil {
		t.Fatal(err)
	}
	if local.identity.CryptoKeyType() != foundation.CryptoElGamal {
		t.Fatalf("Destination crypto type = %d, want ElGamal", local.identity.CryptoKeyType())
	}
	key, err := destination.CryptoPublic(foundation.CryptoX25519)
	if err != nil || key == ([32]byte{}) {
		t.Fatalf("LS2 X25519 key = %x, %v", key, err)
	}
}

func TestLocalLeaseSet2PreservesConfiguredCryptoTypeOrder(t *testing.T) {
	destination, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()
	local, err := NewLocalLeaseSet2WithTypes(destination, []foundation.CryptoKeyType{foundation.CryptoX25519, foundation.CryptoMLKEM1024X25519})
	if err != nil {
		t.Fatal(err)
	}
	const now = uint64(1_000_000)
	if err = local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 120_000}}); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(payload, now, destination.Sign)
	if err != nil {
		t.Fatal(err)
	}
	set, err := foundation.NetworkDatabaseParseLeaseSet2(payload[:n])
	if err != nil {
		t.Fatal(err)
	}
	keys := set.Keys()
	first, ok, err := keys.Next()
	if err != nil || !ok || first.Type != foundation.CryptoX25519 {
		t.Fatalf("first configured key = %+v, %t, %v", first, ok, err)
	}
	second, ok, err := keys.Next()
	if err != nil || !ok || second.Type != foundation.CryptoMLKEM1024X25519 {
		t.Fatalf("second configured key = %+v, %t, %v", second, ok, err)
	}
	if _, ok, err = keys.Next(); err != nil || ok {
		t.Fatalf("unexpected configured key tail: %t, %v", ok, err)
	}
}

func TestLeaseSet2RejectsLocalType5AndParsesRemoteType5(t *testing.T) {
	destination, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()
	if local, err := NewLocalLeaseSet2WithTypes(destination, []foundation.CryptoKeyType{foundation.CryptoMLKEM512X25519}); err == nil || local != nil {
		t.Fatalf("NewLocalLeaseSet2WithTypes(type 5) = %#v, %v", local, err)
	}
	local, err := NewLocalLeaseSet2WithTypes(destination, []foundation.CryptoKeyType{foundation.CryptoX25519})
	if err != nil {
		t.Fatal(err)
	}
	const now = uint64(1_000_000)
	if err = local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 120_000}}); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(payload, now, destination.Sign)
	if err != nil {
		t.Fatal(err)
	}
	set, err := foundation.NetworkDatabaseParseLeaseSet2(payload[:n])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = set.SelectEncryptionKey(foundation.CryptoMLKEM512X25519); !errors.Is(err, foundation.NetworkDatabaseErrNoSupportedEncryptionKey) {
		t.Fatalf("SelectEncryptionKey(type 5) = %v", err)
	}
	keyOffset := set.Header.Destination.EncodedLen() + 8 + set.Options.EncodedLen() + 1
	payload[keyOffset], payload[keyOffset+1] = 0, 5
	parsedType5, err := foundation.NetworkDatabaseParseLeaseSet2(payload[:n])
	if err != nil {
		t.Fatalf("ParseLeaseSet2(type 5) = %v, want nil", err)
	}
	if _, err = parsedType5.SelectEncryptionKey(foundation.CryptoMLKEM768X25519, foundation.CryptoMLKEM1024X25519, foundation.CryptoX25519); !errors.Is(err, foundation.NetworkDatabaseErrNoSupportedEncryptionKey) {
		t.Fatalf("SelectEncryptionKey(supported on type-5-only LS2) = %v, want ErrNoSupportedEncryptionKey", err)
	}
}

func TestLeaseSetPublisherPublishesLocalLeaseSet2(t *testing.T) {
	destination, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	local, err := NewLocalLeaseSet2(destination)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	if err := database.AdmitRouterInfo(publisherFloodfill(t), true, 1); err != nil {
		t.Fatal(err)
	}
	now := uint64(1_000)
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 9, EndDate: now + 60_000}}}
	sender := &publisherSender{}
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local, Database: database, InboundLeases: source, Sender: sender,
		Sign: destination.Sign, Now: func() uint64 { return now }, Random: func() uint32 { return 1 },
		FloodfillLimit: 1, RepublishBefore: 1_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := publisher.Publish(t.Context()); err != nil || sent != 1 {
		t.Fatalf("Publish() = %d, %v", sent, err)
	}
	store, err := foundation.I2NPParseDatabaseStore(sender.published[0].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if store.Key != destination.Hash() || store.Type != foundation.I2NPStoreLeaseSet2 {
		t.Fatalf("store = %#v", store)
	}
	if set, err := foundation.NetworkDatabaseParseLeaseSet2(store.Data); err != nil {
		t.Fatal(err)
	} else if ok, err := set.Verify(); err != nil || !ok {
		t.Fatalf("published LS2 verification = %t, %v", ok, err)
	}
}

func TestLocalLeaseSet2PublishesAndVerifiesP384Destination(t *testing.T) {
	destination, err := foundation.GenerateP384LocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()

	local, err := NewLocalLeaseSet2WithTypes(destination, []foundation.CryptoKeyType{
		foundation.CryptoMLKEM1024X25519,
		foundation.CryptoX25519,
	})
	if err != nil {
		t.Fatalf("NewLocalLeaseSet2WithTypes(P-384): %v", err)
	}
	now := uint64(10_000)
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{5}, TunnelID: 11, EndDate: now + 60_000},
	}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(buf, now, destination.Sign)
	if err != nil {
		t.Fatalf("MarshalTo(P-384 LS2): %v", err)
	}
	set, err := foundation.NetworkDatabaseParseLeaseSet2(buf[:n])
	if err != nil {
		t.Fatalf("ParseLeaseSet2: %v", err)
	}
	if valid, verifyErr := set.Verify(); verifyErr != nil || !valid {
		t.Fatalf("P-384 LS2 Verify = %t, %v", valid, verifyErr)
	}
	if set.Header.Destination.SigningKeyType() != foundation.SigningECDSASHA384P384 {
		t.Fatalf("LS2 signing type = %d, want %d", set.Header.Destination.SigningKeyType(), foundation.SigningECDSASHA384P384)
	}
}
