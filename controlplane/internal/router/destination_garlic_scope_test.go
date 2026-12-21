package router

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

func scopeSignedRouterInfoStoreData(t *testing.T, now uint64) ([]byte, foundation.Hash) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var info bytes.Buffer
	crypto := make([]byte, 256)
	if _, err = rand.Read(crypto[:32]); err != nil {
		t.Fatal(err)
	}
	info.Write(crypto)
	signing := make([]byte, 128)
	copy(signing[96:], public)
	info.Write(signing)
	info.Write([]byte{5, 0, 4, 0, 7, 0, 4})
	key := foundation.Sum(info.Bytes())
	info.Write(binary.BigEndian.AppendUint64(nil, now))
	info.Write([]byte{0, 0, 0, 0})
	info.Write(ed25519.Sign(private, info.Bytes()))
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err = writer.Write(info.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes(), key
}

func scopeEncryptedLeaseSet(t *testing.T, now uint64) ([]byte, foundation.Hash) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := make([]byte, 2+len(public)+4+2+2+2+foundation.NetworkDatabaseMinEncryptedLeaseSetDataBytes)
	binary.BigEndian.PutUint16(unsigned[:2], uint16(foundation.SigningRedDSASHA512Ed25519))
	copy(unsigned[2:], public)
	binary.BigEndian.PutUint32(unsigned[2+len(public):2+len(public)+4], uint32(now/1000))
	binary.BigEndian.PutUint16(unsigned[2+len(public)+4:2+len(public)+6], 600)
	offset := 2 + len(public) + 4 + 2 + 2
	binary.BigEndian.PutUint16(unsigned[offset:offset+2], foundation.NetworkDatabaseMinEncryptedLeaseSetDataBytes)
	unsigned[offset+2] = 7
	signed := append([]byte{byte(foundation.I2NPStoreEncryptedLeaseSet)}, unsigned...)
	leaseSet := append(unsigned, ed25519.Sign(private, signed)...)
	parsed, err := foundation.NetworkDatabaseParseEncryptedLeaseSet(leaseSet)
	if err != nil {
		t.Fatal(err)
	}
	return leaseSet, parsed.Hash()
}

func appendScopeLocalClove(dst []byte, id uint32, expiration uint64, payload []byte) []byte {
	body := []byte{0, byte(foundation.I2NPDatabaseStore)}
	body = binary.BigEndian.AppendUint32(body, id)
	body = binary.BigEndian.AppendUint32(body, uint32(expiration/1000))
	body = append(body, payload...)
	dst = append(dst, 11, byte(len(body)>>8), byte(len(body)))
	return append(dst, body...)
}

// A peer holding only a hosted Destination's public encryption key must not
// be able to store router records, publish LeaseSets, or make the hosting
// router reply directly to a router of its choice.
func TestDestinationGarlicCannotDriveRouterNetDB(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	var localRouter foundation.Hash
	localRouter[0] = 9
	database := controlplanenetdb.NewDatabaseForNetwork(localRouter, controlplanenetdb.DefaultBucketCapacity, 2)
	var replies []foundation.Hash
	service, queue := newControlServiceForTest(t, database, ControlSinks{
		DatabaseStoreReply: func(_ context.Context, gateway foundation.Hash, _ uint32, _ foundation.I2NPDeliveryStatusMessage) error {
			replies = append(replies, gateway)
			return nil
		},
	})
	destination, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(destination.ReleaseSensitive)
	attacker, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(attacker.ReleaseSensitive)
	destinationRatchet, err := dataplane.GarlicNewRatchetManager(destination, dataplane.GarlicRatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(destinationRatchet.ReleaseSensitive)
	attackerRatchet, err := dataplane.GarlicNewRatchetManager(attacker, dataplane.GarlicRatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(attackerRatchet.ReleaseSensitive)
	receiver, err := dataplane.RouterNewGarlicReceiver(dataplane.RouterGarlicReceiverConfig{
		Service: service, ReplyKeys: dataplane.GarlicNewReplyKeyRegistry(1), Now: func() uint64 { return now },
		Destinations: map[foundation.Hash]dataplane.RouterGarlicDestination{destination.Hash(): {
			Ratchet: destinationRatchet,
			ReserveRatchetReply: func(foundation.Hash) (dataplane.RouterRatchetReplyReservation, error) {
				return scopeNoopReplyReservation{}, nil
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.ReleaseSensitive)

	attackerRouter := foundation.Sum([]byte("attacker router"))
	routerInfo, routerKey := scopeSignedRouterInfoStoreData(t, now)
	routerStore, err := foundation.NetworkDatabaseMarshalDatabaseStore(routerKey, foundation.I2NPStoreRouterInfo, routerInfo, 0xdeadbeef, attackerRouter, 0)
	if err != nil {
		t.Fatal(err)
	}
	replyingLeaseSet, replyingKey := scopeEncryptedLeaseSet(t, now)
	replyingStore, err := foundation.NetworkDatabaseMarshalDatabaseStore(replyingKey, foundation.I2NPStoreEncryptedLeaseSet, replyingLeaseSet, 0xfeedface, attackerRouter, 0)
	if err != nil {
		t.Fatal(err)
	}
	bundledLeaseSet, bundledKey := scopeEncryptedLeaseSet(t, now)
	bundledStore, err := foundation.NetworkDatabaseMarshalDatabaseStore(bundledKey, foundation.I2NPStoreEncryptedLeaseSet, bundledLeaseSet, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	expires := now + 30_000
	payload := appendScopeLocalClove(nil, 101, expires, routerStore)
	payload = appendScopeLocalClove(payload, 102, expires, replyingStore)
	payload = appendScopeLocalClove(payload, 103, expires, bundledStore)
	public := destination.X25519Public()
	packet, err := attackerRatchet.EncryptUnbound(make([]byte, foundation.I2NPI2PDMaxPayload-4), public[:], uint16(foundation.CryptoX25519), payload, now)
	if err != nil {
		t.Fatal(err)
	}
	wire := binary.BigEndian.AppendUint32(nil, uint32(len(packet)))
	wire = append(wire, packet...)
	_ = receiver.HandleGarlic(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 1, Expiration: expires}, Payload: wire})
	if err = queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}

	if len(replies) != 0 {
		t.Fatalf("destination garlic made the router reply directly to %x", replies)
	}
	if _, stored := database.Routers().Get(routerKey); stored {
		t.Fatal("destination garlic stored a RouterInfo in the router NetDB")
	}
	if _, stored := database.EncryptedLeaseSet(replyingKey); stored {
		t.Fatal("destination garlic stored a reply-requesting LeaseSet")
	}
	// Unauthenticated unbound NewSession must NOT inject any bundled LeaseSet
	// (preventing zero-timing-window canary injection into private SubDBs).
	if _, stored := database.EncryptedLeaseSetFor(destination.Hash(), bundledKey); stored {
		t.Fatal("unbound destination garlic injected a bundled LeaseSet into destination SubDB")
	}
	if _, _, published := database.StoredPublishedLeaseSet(bundledKey, now); published {
		t.Fatal("bundled LeaseSet from destination garlic was exposed as a floodfill publication")
	}

	// A bound NewSession carrying the authenticated sender's own LS2 MUST be
	// retained strictly inside destination's private SubDB (invisible to
	// co-located destinations and publishedLeases), while a third-party LS2
	// bundled in the same packet is rejected.
	attackerLS2, err := controlplanenetdb.NewLocalLeaseSet2(attacker)
	if err != nil {
		t.Fatal(err)
	}
	if err := attackerLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{3}, TunnelID: 9, EndDate: now + 600_000}}); err != nil {
		t.Fatal(err)
	}
	rawAttackerLS2 := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	attackerN, err := attackerLS2.MarshalTo(rawAttackerLS2, now, attacker.Sign)
	if err != nil {
		t.Fatal(err)
	}
	attackerStore, err := foundation.NetworkDatabaseMarshalDatabaseStore(attacker.Hash(), foundation.I2NPStoreLeaseSet2, rawAttackerLS2[:attackerN], 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	thirdParty, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(thirdParty.ReleaseSensitive)
	thirdLS2, err := controlplanenetdb.NewLocalLeaseSet2(thirdParty)
	if err != nil {
		t.Fatal(err)
	}
	if err := thirdLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{4}, TunnelID: 10, EndDate: now + 600_000}}); err != nil {
		t.Fatal(err)
	}
	rawThirdLS2 := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	thirdN, err := thirdLS2.MarshalTo(rawThirdLS2, now, thirdParty.Sign)
	if err != nil {
		t.Fatal(err)
	}
	thirdStore, err := foundation.NetworkDatabaseMarshalDatabaseStore(thirdParty.Hash(), foundation.I2NPStoreLeaseSet2, rawThirdLS2[:thirdN], 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	boundPayload := appendScopeLocalClove(nil, 201, expires, attackerStore)
	boundPayload = appendScopeLocalClove(boundPayload, 202, expires, thirdStore)
	boundPacket, err := attackerRatchet.Encrypt(make([]byte, foundation.I2NPI2PDMaxPayload-4), destination.Hash(), public[:], uint16(foundation.CryptoX25519), boundPayload, now)
	if err != nil {
		t.Fatal(err)
	}
	boundWire := binary.BigEndian.AppendUint32(nil, uint32(len(boundPacket)))
	boundWire = append(boundWire, boundPacket...)
	_ = receiver.HandleGarlic(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 2, Expiration: expires}, Payload: boundWire})
	if err = queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, stored := database.LeaseSet2For(destination.Hash(), attacker.Hash()); !stored {
		t.Fatal("bound sender LS2 was not retained in receiving destination SubDB")
	}
	if _, stored := database.LeaseSet2For(foundation.Hash{77}, attacker.Hash()); stored {
		t.Fatal("bound sender LS2 leaked across co-located destination SubDBs")
	}
	if _, _, published := database.StoredPublishedLeaseSet(attacker.Hash(), now); published {
		t.Fatal("bound sender LS2 leaked into publishedLeases")
	}
	if _, stored := database.LeaseSet2For(destination.Hash(), thirdParty.Hash()); stored {
		t.Fatal("third-party canary LS2 bundled in bound NewSession entered destination SubDB")
	}
}

type scopeNoopReplyReservation struct{}

func (scopeNoopReplyReservation) Activate() error                               { return nil }
func (scopeNoopReplyReservation) Send(context.Context, []byte) error            { return nil }
func (scopeNoopReplyReservation) SendEstablished(context.Context, []byte) error { return nil }
func (scopeNoopReplyReservation) Release()                                      {}

func TestOneTimeReplyKeyStrictProvenanceAndFlowBinding(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	expires := now + 60_000
	destA := foundation.Hash{0xA1}
	destB := foundation.Hash{0xB2}

	target1, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(target1.ReleaseSensitive)
	target2, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(target2.ReleaseSensitive)

	marshalLS2Store := func(dest *foundation.LocalDestination, replyToken uint32) []byte {
		t.Helper()
		ls2, err := controlplanenetdb.NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		if err := ls2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{5}, TunnelID: 11, EndDate: now + 600_000}}); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n, err := ls2.MarshalTo(raw, now, dest.Sign)
		if err != nil {
			t.Fatal(err)
		}
		store, err := foundation.NetworkDatabaseMarshalDatabaseStore(dest.Hash(), foundation.I2NPStoreLeaseSet2, raw[:n], replyToken, foundation.Hash{7}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	sealOneTimeGarlic := func(key [32]byte, tag [8]byte, inner foundation.I2NPMessage, outerID uint32) foundation.I2NPMessage {
		t.Helper()
		sealed, err := dataplane.GarlicECIESSealOneTimeReplyExistingSession(make([]byte, 4096), key, tag, inner, nil)
		if err != nil {
			t.Fatal(err)
		}
		wire := binary.BigEndian.AppendUint32(nil, uint32(len(sealed)))
		wire = append(wire, sealed...)
		return foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: outerID, Expiration: expires}, Payload: wire}
	}

	db := controlplanenetdb.NewDatabase(foundation.Hash{1}, controlplanenetdb.DefaultBucketCapacity)
	registry := dataplane.GarlicNewReplyKeyRegistry(8)
	service, queue := newControlServiceForTest(t, db, ControlSinks{
		DatabaseStoreReply: func(context.Context, foundation.Hash, uint32, foundation.I2NPDeliveryStatusMessage) error {
			return nil
		},
	})
	receiver, err := dataplane.RouterNewGarlicReceiver(dataplane.RouterGarlicReceiverConfig{
		Service: service, ReplyKeys: registry, Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.ReleaseSensitive)
	service.SetGarlicSink(receiver.HandleGarlicFrom)

	// 1. OBEP tunnel-build key substitution attack: sealing a reply-free
	// DatabaseStore under a ReplyKeyTunnelBuild key MUST be rejected even on
	// the owning destination's inbound tunnel.
	buildKey := [32]byte{1, 2, 3}
	buildTag := [8]byte{0x10, 0x20, 0x30, 0x40}
	if err := registry.RegisterGarlicReplyKey(dataplane.GarlicReplyKey{
		Key: buildKey, Tag: buildTag, ExpiresAt: expires,
		Kind: dataplane.GarlicReplyKeyTunnelBuild, Owner: destA,
	}); err != nil {
		t.Fatal(err)
	}
	obepAttack := sealOneTimeGarlic(buildKey, buildTag, foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 101, Expiration: expires},
		Payload: marshalLS2Store(target1, 0),
	}, 1001)
	if err := service.HandleDestinationInboundI2NP(destA, obepAttack, now, false); !errors.Is(err, dataplane.RouterErrUnhandledI2NP) {
		t.Fatalf("OBEP DatabaseStore under TunnelBuild reply key = %v, want RouterErrUnhandledI2NP", err)
	}
	if registry.Len() != 0 {
		t.Fatal("consumed TunnelBuild reply key was not removed after rejected payload")
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.LeaseSet2For(destA, target1.Hash()); ok {
		t.Fatal("OBEP TunnelBuild reply key injected canary LeaseSet into destA private SubDB")
	}

	// 2. Wrong-source probes (Direct, Transit, cross-destination destB) MUST
	// fail WITHOUT burning destA's LeaseSetLookup reply tag.
	lookupKey := [32]byte{4, 5, 6}
	lookupTag := [8]byte{0x55, 0x66, 0x77, 0x88}
	if err := registry.RegisterGarlicReplyKey(dataplane.GarlicReplyKey{
		Key: lookupKey, Tag: lookupTag, ExpiresAt: expires,
		Kind: dataplane.GarlicReplyKeyLeaseSetLookup, Owner: destA, LookupKey: target1.Hash(),
	}); err != nil {
		t.Fatal(err)
	}
	legitStoreMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 102, Expiration: expires},
		Payload: marshalLS2Store(target1, 0),
	}
	_ = service.HandleI2NPFrom(foundation.Hash{9}, sealOneTimeGarlic(lookupKey, lookupTag, legitStoreMsg, 1002), now, false)
	_ = service.HandleTransitI2NP(sealOneTimeGarlic(lookupKey, lookupTag, legitStoreMsg, 1003), now, false)
	_ = service.HandleDestinationInboundI2NP(destB, sealOneTimeGarlic(lookupKey, lookupTag, legitStoreMsg, 1004), now, false)
	if registry.Len() != 1 {
		t.Fatalf("wrong-source probes burned destA lookup reply key: len=%d, want 1", registry.Len())
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.LeaseSet2For(destB, target1.Hash()); ok {
		t.Fatal("cross-destination one-time reply leaked into destB SubDB")
	}
	if _, ok := db.LeaseSet2(target1.Hash()); ok {
		t.Fatal("direct/transit one-time reply leaked into default privateLeases")
	}

	// 3. Legitimate matching reply on destA's inbound tunnel succeeds and
	// admits strictly into privateSubDBs[destA].
	if err := service.HandleDestinationInboundI2NP(destA, sealOneTimeGarlic(lookupKey, lookupTag, legitStoreMsg, 1005), now, false); err != nil {
		t.Fatalf("legitimate encrypted LeaseSetLookup reply = %v", err)
	}
	if registry.Len() != 0 {
		t.Fatal("legitimate lookup reply tag was not consumed")
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.LeaseSet2For(destA, target1.Hash()); !ok {
		t.Fatal("legitimate encrypted lookup reply missing from destA SubDB")
	}
	if _, ok := db.LeaseSet2For(destB, target1.Hash()); ok {
		t.Fatal("destA encrypted lookup reply leaked to destB SubDB")
	}
	if _, _, ok := db.StoredPublishedLeaseSet(target1.Hash(), now); ok {
		t.Fatal("destA encrypted lookup reply leaked to publishedLeases")
	}

	// 4. Queried floodfill substituting unrelated key (target2 != target1),
	// RouterInfo, or ReplyToken != 0 under target1's lookup key MUST fail.
	routerInfo, routerKey := scopeSignedRouterInfoStoreData(t, now)
	riStore, err := foundation.NetworkDatabaseMarshalDatabaseStore(routerKey, foundation.I2NPStoreRouterInfo, routerInfo, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	substitutions := []struct {
		name    string
		payload []byte
		tagByte byte
	}{
		{"wrong-key", marshalLS2Store(target2, 0), 0xA1},
		{"router-info", riStore, 0xA2},
		{"nonzero-reply-token", marshalLS2Store(target1, 777), 0xA3},
	}
	for i, tc := range substitutions {
		tag := [8]byte{tc.tagByte, 1, 2, 3}
		if err := registry.RegisterGarlicReplyKey(dataplane.GarlicReplyKey{
			Key: lookupKey, Tag: tag, ExpiresAt: expires,
			Kind: dataplane.GarlicReplyKeyLeaseSetLookup, Owner: destA, LookupKey: target1.Hash(),
		}); err != nil {
			t.Fatal(err)
		}
		bad := sealOneTimeGarlic(lookupKey, tag, foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: uint32(200 + i), Expiration: expires},
			Payload: tc.payload,
		}, uint32(2000+i))
		if err := service.HandleDestinationInboundI2NP(destA, bad, now, false); !errors.Is(err, dataplane.RouterErrUnhandledI2NP) {
			t.Fatalf("substitution %s = %v, want RouterErrUnhandledI2NP", tc.name, err)
		}
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.LeaseSet2For(destA, target2.Hash()); ok {
		t.Fatal("wrong-key LeaseSet substitution entered destA SubDB")
	}
	if _, ok := db.Routers().Get(routerKey); ok {
		t.Fatal("RouterInfo substitution under LeaseSetLookup key entered router table")
	}

	// 5. DatabaseSearchReply under GarlicReplyKeyLeaseSetLookup accepts only
	// matching reply.Key == key.LookupKey and rejects mismatched keys.
	var searchKeys []foundation.Hash
	dsrService, dsrQueue := newControlServiceForTest(t, db, ControlSinks{
		DatabaseSearchReplyFor: func(_ context.Context, owner foundation.Hash, reply foundation.I2NPDatabaseSearchReplyMessage) error {
			if owner == destA {
				searchKeys = append(searchKeys, reply.Key)
			}
			return nil
		},
	})
	dsrRegistry := dataplane.GarlicNewReplyKeyRegistry(8)
	dsrReceiver, err := dataplane.RouterNewGarlicReceiver(dataplane.RouterGarlicReceiverConfig{
		Service: dsrService, ReplyKeys: dsrRegistry, Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dsrReceiver.ReleaseSensitive)
	dsrService.SetGarlicSink(dsrReceiver.HandleGarlicFrom)

	makeDSR := func(k foundation.Hash, id uint32) foundation.I2NPMessage {
		p := make([]byte, 32+1+32)
		copy(p[:32], k[:])
		p[32] = 0
		p[33] = 7
		return foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: id, Expiration: expires}, Payload: p}
	}
	tagBadDSR := [8]byte{0xB1, 1, 2, 3}
	if err := dsrRegistry.RegisterGarlicReplyKey(dataplane.GarlicReplyKey{
		Key: lookupKey, Tag: tagBadDSR, ExpiresAt: expires,
		Kind: dataplane.GarlicReplyKeyLeaseSetLookup, Owner: destA, LookupKey: target1.Hash(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := dsrService.HandleDestinationInboundI2NP(destA, sealOneTimeGarlic(lookupKey, tagBadDSR, makeDSR(target2.Hash(), 301), 3001), now, false); !errors.Is(err, dataplane.RouterErrUnhandledI2NP) {
		t.Fatalf("mismatched DatabaseSearchReply under LeaseSetLookup key = %v, want RouterErrUnhandledI2NP", err)
	}
	tagGoodDSR := [8]byte{0xB2, 1, 2, 3}
	if err := dsrRegistry.RegisterGarlicReplyKey(dataplane.GarlicReplyKey{
		Key: lookupKey, Tag: tagGoodDSR, ExpiresAt: expires,
		Kind: dataplane.GarlicReplyKeyLeaseSetLookup, Owner: destA, LookupKey: target1.Hash(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := dsrService.HandleDestinationInboundI2NP(destA, sealOneTimeGarlic(lookupKey, tagGoodDSR, makeDSR(target1.Hash(), 302), 3002), now, false); err != nil {
		t.Fatalf("matching DatabaseSearchReply under LeaseSetLookup key = %v", err)
	}
	// 6. Expired tag cleanup in ConsumeGarlicReplyKeyMatching deletes expired tags.
	tagExpired := [8]byte{0xB3, 1, 2, 3}
	if err := dsrRegistry.RegisterGarlicReplyKey(dataplane.GarlicReplyKey{
		Key: lookupKey, Tag: tagExpired, ExpiresAt: now,
		Kind: dataplane.GarlicReplyKeyLeaseSetLookup, Owner: destA, LookupKey: target1.Hash(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := dsrRegistry.ConsumeGarlicReplyKeyMatching(tagExpired, now, func(dataplane.GarlicReplyKey) bool { return true }); ok || dsrRegistry.Len() != 0 {
		t.Fatalf("expired tag was not deleted on ConsumeGarlicReplyKeyMatching: ok=%t len=%d", ok, dsrRegistry.Len())
	}
	// 7. Unspecified legacy reply keys fail closed: Direct ingress preserves
	// Source.Direct (so even an active DatabaseStoreExpected cannot escalate
	// to PrivateStore) and routes into publishedLeases rather than privateLeases.
	unspecDB := controlplanenetdb.NewDatabase(foundation.Hash{1}, controlplanenetdb.DefaultBucketCapacity)
	unspecSvc, unspecQueue := newControlServiceForTest(t, unspecDB, ControlSinks{
		DatabaseStoreExpected: func(foundation.I2NPDatabaseStoreMessage) bool { return true },
	})
	unspecReg := dataplane.GarlicNewReplyKeyRegistry(2)
	unspecRcv, err := dataplane.RouterNewGarlicReceiver(dataplane.RouterGarlicReceiverConfig{
		Service: unspecSvc, ReplyKeys: unspecReg, Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unspecRcv.ReleaseSensitive)
	unspecSvc.SetGarlicSink(unspecRcv.HandleGarlicFrom)
	tagUnspec := [8]byte{0xB4, 1, 2, 3}
	if err := unspecReg.RegisterGarlicReplyKey(dataplane.GarlicReplyKey{Key: lookupKey, Tag: tagUnspec, ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	if err := unspecSvc.HandleI2NPFrom(foundation.Hash{9}, sealOneTimeGarlic(lookupKey, tagUnspec, foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 303, Expiration: expires},
		Payload: marshalLS2Store(target2, 0),
	}, 3003), now, false); err != nil {
		t.Fatalf("unspecified legacy one-time reply = %v", err)
	}
	if err := unspecQueue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := unspecDB.LeaseSet2(target2.Hash()); ok {
		t.Fatal("unspecified direct one-time reply escalated to privateLeases")
	}
	if _, _, ok := unspecDB.StoredPublishedLeaseSet(target2.Hash(), now); !ok {
		t.Fatal("unspecified direct one-time reply was not admitted to publishedLeases")
	}
	if err := dsrQueue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(searchKeys) != 1 || searchKeys[0] != target1.Hash() {
		t.Fatalf("DatabaseSearchReply keys = %v, want [target1]", searchKeys)
	}
}

func TestGarlicReceiverStrictProvenanceIsolation(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	expires := now + 60_000

	destA, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(destA.ReleaseSensitive)
	destB, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(destB.ReleaseSensitive)
	sender, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sender.ReleaseSensitive)

	ratchetA, err := dataplane.GarlicNewRatchetManager(destA, dataplane.GarlicRatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ratchetA.ReleaseSensitive)
	ratchetB, err := dataplane.GarlicNewRatchetManager(destB, dataplane.GarlicRatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ratchetB.ReleaseSensitive)
	senderRatchet, err := dataplane.GarlicNewRatchetManager(sender, dataplane.GarlicRatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(senderRatchet.ReleaseSensitive)

	routerStatic, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var deliveredTo []foundation.Hash
	routerLookups := 0
	service, queue := newControlServiceForTest(t, nil, ControlSinks{
		DatabaseLookup: func(foundation.I2NPDatabaseLookupMessage) error {
			routerLookups++
			return nil
		},
	})
	service.SetDestinationSink(func(_ foundation.Hash, to foundation.Hash, _ foundation.I2NPMessage) error {
		deliveredTo = append(deliveredTo, to)
		return nil
	})
	receiver, err := dataplane.RouterNewGarlicReceiver(dataplane.RouterGarlicReceiverConfig{
		Service: service, ReplyKeys: dataplane.GarlicNewReplyKeyRegistry(2), Now: func() uint64 { return now },
		StaticPrivate: routerStatic.Bytes(),
		Destinations: map[foundation.Hash]dataplane.RouterGarlicDestination{
			destA.Hash(): {Ratchet: ratchetA},
			destB.Hash(): {Ratchet: ratchetB},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.ReleaseSensitive)
	service.SetGarlicSink(receiver.HandleGarlicFrom)

	// Craft an unbound ECIES NewSession carrying Data addressed to destB.
	dataMsg := make([]byte, 4+4)
	binary.BigEndian.PutUint32(dataMsg[:4], 4)
	copy(dataMsg[4:], []byte("ping"))
	cloves := appendScopeLocalClove(nil, 701, expires, dataMsg)
	// Block header is [11, lenHi, lenLo], body[0]=deliveryFlags(0), body[1]=I2NPType.
	cloves[4] = byte(foundation.I2NPData)
	pubB := destB.X25519Public()
	packetToB, err := senderRatchet.EncryptUnbound(make([]byte, foundation.I2NPI2PDMaxPayload-4), pubB[:], uint16(foundation.CryptoX25519), cloves, now)
	if err != nil {
		t.Fatal(err)
	}
	wireToB := binary.BigEndian.AppendUint32(nil, uint32(len(packetToB)))
	wireToB = append(wireToB, packetToB...)

	// Cross-destination (destA inbound), Direct, Transit, and Exploratory MUST
	// refuse to decrypt destB's Garlic.
	if err := service.HandleDestinationInboundI2NP(destA.Hash(), foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 1, Expiration: expires}, Payload: wireToB}, now, false); !errors.Is(err, dataplane.RouterErrGarlicDestination) {
		t.Fatalf("destB Garlic on destA inbound tunnel = %v, want RouterErrGarlicDestination", err)
	}
	if err := service.HandleI2NPFrom(foundation.Hash{9}, foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 2, Expiration: expires}, Payload: wireToB}, now, false); !errors.Is(err, dataplane.RouterErrGarlicDestination) {
		t.Fatalf("destB Garlic on Direct transport = %v, want RouterErrGarlicDestination", err)
	}
	if err := service.HandleTransitI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 3, Expiration: expires}, Payload: wireToB}, now, false); !errors.Is(err, dataplane.RouterErrGarlicDestination) {
		t.Fatalf("destB Garlic on Transit OBEP = %v, want RouterErrGarlicDestination", err)
	}
	if err := service.HandleExploratoryInboundI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 4, Expiration: expires}, Payload: wireToB}, now, false); !errors.Is(err, dataplane.RouterErrGarlicDestination) {
		t.Fatalf("destB Garlic on Exploratory inbound = %v, want RouterErrGarlicDestination", err)
	}

	// Router Noise-N Garlic addressed to routerStatic MUST NOT decrypt on
	// client inbound tunnel (destA) or Exploratory inbound tunnel.
	lookupPayload := make([]byte, 32+32+1+2)
	lookupPayload[0] = 0xEE
	lookupPayload[32] = 0xDD
	innerLookup := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseLookup, ID: 901, Expiration: expires}, Payload: lookupPayload}
	sealedRouter, err := dataplane.GarlicECIESSealRouterMessage(make([]byte, 4096), routerStatic.PublicKey().Bytes(), innerLookup, now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	routerWire := binary.BigEndian.AppendUint32(nil, uint32(len(sealedRouter)))
	routerWire = append(routerWire, sealedRouter...)
	if err := service.HandleDestinationInboundI2NP(destA.Hash(), foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 5, Expiration: expires}, Payload: routerWire}, now, false); !errors.Is(err, dataplane.RouterErrGarlicDestination) {
		t.Fatalf("router Noise-N Garlic on destA inbound tunnel = %v, want RouterErrGarlicDestination", err)
	}
	if err := service.HandleExploratoryInboundI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 6, Expiration: expires}, Payload: routerWire}, now, false); !errors.Is(err, dataplane.RouterErrGarlicDestination) {
		t.Fatalf("router Noise-N Garlic on Exploratory inbound tunnel = %v, want RouterErrGarlicDestination", err)
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if routerLookups != 0 || len(deliveredTo) != 0 {
		t.Fatalf("leaked decryption: routerLookups=%d deliveredTo=%v", routerLookups, deliveredTo)
	}

	// Legitimate delivery on destB's own inbound tunnel succeeds.
	if err := service.HandleDestinationInboundI2NP(destB.Hash(), foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 7, Expiration: expires}, Payload: wireToB}, now, false); err != nil {
		t.Fatalf("legitimate destB Garlic on destB inbound tunnel = %v", err)
	}
	if len(deliveredTo) != 1 || deliveredTo[0] != destB.Hash() {
		t.Fatalf("legitimate destB deliveries = %v, want [destB]", deliveredTo)
	}
}
