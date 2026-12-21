package router

import (
	"crypto/ecdh"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"testing"

	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanegarlicecies "gosuda.org/ivnp/dataplane/internal/garlic/ecies"
	"gosuda.org/ivnp/foundation"
)

func TestServiceValidatesExpiryAndReplay(t *testing.T) {
	service := NewService(Sinks{TunnelData: func(foundation.I2NPMessage) error { return nil }})
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 7, Expiration: 100}, Payload: testTunnelDataPayload()}
	if err := service.HandleI2NP(message, 99, false); err != nil {
		t.Fatal(err)
	}
	if err := service.HandleI2NP(message, 99, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate = %v", err)
	}
	message.Header.ID++
	if err := service.HandleI2NP(message, 100+i2npMessageClockSkewMillis+1, false); !errors.Is(err, ErrExpired) {
		t.Fatalf("expiry = %v", err)
	}
}

func TestServiceAcceptsI2NPExpirationSkewBoundaries(t *testing.T) {
	service := NewService(Sinks{TunnelData: func(foundation.I2NPMessage) error { return nil }})
	now := uint64(1_000_000)

	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 1, Expiration: now - i2npMessageClockSkewMillis},
		Payload: testTunnelDataPayload(),
	}
	if err := service.HandleI2NP(message, now, false); err != nil {
		t.Fatalf("expiration at past skew boundary = %v", err)
	}

	message.Header.ID++
	message.Header.Expiration = now - i2npMessageClockSkewMillis - 1
	if err := service.HandleI2NP(message, now, false); !errors.Is(err, ErrExpired) {
		t.Fatalf("expiration beyond past skew = %v, want ErrExpired", err)
	}

	message.Header.ID++
	message.Header.Expiration = now + i2npMessageMaxFutureMillis
	if err := service.HandleI2NP(message, now, false); err != nil {
		t.Fatalf("expiration at future boundary = %v", err)
	}

	message.Header.ID++
	message.Header.Expiration = now + i2npMessageMaxFutureMillis + 1
	if err := service.HandleI2NP(message, now, false); !errors.Is(err, ErrFutureExpiration) {
		t.Fatalf("expiration beyond future boundary = %v, want ErrFutureExpiration", err)
	}

	message.Header.ID++
	message.Header.Expiration = ^uint64(0)
	if err := service.HandleI2NP(message, now, false); !errors.Is(err, ErrFutureExpiration) {
		t.Fatalf("maximum expiration = %v, want ErrFutureExpiration", err)
	}

	message.Header.ID++
	message.Header.Expiration = ^uint64(0)
	nearMaximumNow := message.Header.Expiration - i2npMessageMaxFutureMillis
	if err := service.HandleI2NP(message, nearMaximumNow, false); err != nil {
		t.Fatalf("future boundary near uint64 maximum = %v", err)
	}
}

func TestServiceReplayFilterSurvivesIdentifierChurn(t *testing.T) {
	service := NewService(Sinks{TunnelData: func(foundation.I2NPMessage) error { return nil }})
	now := uint64(1_000_000)
	first := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 1, Expiration: now + i2npMessageMaxFutureMillis},
		Payload: testTunnelDataPayload(),
	}
	if err := service.HandleI2NP(first, now, false); err != nil {
		t.Fatalf("initial message = %v", err)
	}
	for id := uint32(2); id <= 4097; id++ {
		message := first
		message.Header.ID = id
		if err := service.HandleI2NP(message, now, false); err != nil {
			t.Fatalf("churn message %d = %v", id, err)
		}
	}
	if err := service.HandleI2NP(first, now, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("replayed message after churn = %v, want ErrDuplicate", err)
	}
}

func TestServiceReplayIdentityIncludesExpiration(t *testing.T) {
	service := NewService(Sinks{TunnelData: func(foundation.I2NPMessage) error { return nil }})
	now := uint64(1_000_000)
	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 7, Expiration: now},
		Payload: testTunnelDataPayload(),
	}
	if err := service.HandleI2NP(message, now, false); err != nil {
		t.Fatalf("first expiration = %v", err)
	}
	message.Header.Expiration++
	if err := service.HandleI2NP(message, now, false); err != nil {
		t.Fatalf("same ID with new expiration = %v", err)
	}
	if err := service.HandleI2NP(message, now, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("same ID and expiration = %v, want ErrDuplicate", err)
	}
}

func TestServiceRejectsUnhandledI2NP(t *testing.T) {
	service := NewService(Sinks{})
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 7, Expiration: 100}, Payload: testTunnelDataPayload()}
	if err := service.HandleI2NP(message, 99, false); !errors.Is(err, ErrUnhandledI2NP) {
		t.Fatalf("unhandled message = %v, want ErrUnhandledI2NP", err)
	}
}

func TestServiceDoesNotReplayRejectPayloadOrRouteFailures(t *testing.T) {
	calls := 0
	service := NewService(Sinks{TunnelData: func(foundation.I2NPMessage) error {
		calls++
		return nil
	}})
	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 1, Expiration: 100},
		Payload: make([]byte, foundation.I2NPTunnelDataMessageLen-1),
	}
	if err := service.HandleI2NP(message, 1, false); !errors.Is(err, foundation.I2NPErrMalformed) {
		t.Fatalf("invalid payload = %v, want malformed payload", err)
	}
	message.Payload = testTunnelDataPayload()
	if err := service.HandleI2NP(message, 1, false); err != nil {
		t.Fatalf("valid message after invalid payload = %v", err)
	}
	if calls != 1 {
		t.Fatalf("tunnel data calls = %d, want 1", calls)
	}

	unrouted := NewService(Sinks{})
	if err := unrouted.HandleI2NP(message, 1, false); !errors.Is(err, ErrUnhandledI2NP) {
		t.Fatalf("unrouted message = %v, want ErrUnhandledI2NP", err)
	}
	if err := unrouted.HandleI2NP(message, 1, false); !errors.Is(err, ErrUnhandledI2NP) {
		t.Fatalf("repeated unrouted message = %v, want ErrUnhandledI2NP", err)
	}
}

func testTunnelDataPayload() []byte {
	payload := make([]byte, foundation.I2NPTunnelDataMessageLen)
	payload[3] = 1
	return payload
}

func TestServiceHighThroughputTunnelDataZeroFalsePositivesAndControlIsolation(t *testing.T) {
	controlCount := 0
	tunnelCount := 0
	service := NewServiceWithConfig(Sinks{
		TunnelData: func(foundation.I2NPMessage) error {
			tunnelCount++
			return nil
		},
		Control: testControlIngress(func(ControlMessage) error {
			controlCount++
			return nil
		}),
	}, ServiceConfig{ControlReplayEntries: 8192, BulkReplayEntries: 65536})

	now := uint64(1_000_000)
	controlPayload := make([]byte, 12)
	controlMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 999, Expiration: now + 60_000},
		Payload: controlPayload,
	}
	if err := service.HandleI2NP(controlMsg, now, false); err != nil {
		t.Fatalf("initial control message: %v", err)
	}

	// Send 150,000 unique TunnelData messages (150 MiB equivalent) in the same
	// timestamp bucket: must produce zero false-positive ErrDuplicate and must
	// not evict the control replay entry.
	payload := testTunnelDataPayload()
	for i := uint32(1); i <= 150_000; i++ {
		payload[4] = byte(i)
		payload[5] = byte(i >> 8)
		payload[6] = byte(i >> 16)
		payload[7] = byte(i >> 24)
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: i, Expiration: now + 60_000},
			Payload: payload,
		}
		if err := service.HandleI2NP(msg, now, false); err != nil {
			t.Fatalf("TunnelData %d rejected: %v", i, err)
		}
	}
	if tunnelCount != 150_000 {
		t.Fatalf("tunnelCount = %d, want 150000", tunnelCount)
	}
	// Replaying the very last TunnelData message must still be caught.
	lastMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 150_000, Expiration: now + 60_000},
		Payload: payload,
	}
	if err := service.HandleI2NP(lastMsg, now, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("replayed recent TunnelData = %v, want ErrDuplicate", err)
	}
	// Replaying the initial control message after 150k bulk packets must still be caught!
	if err := service.HandleI2NP(controlMsg, now, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("replayed control message after bulk churn = %v, want ErrDuplicate", err)
	}
	if controlCount != 1 {
		t.Fatalf("controlCount = %d, want 1", controlCount)
	}
}

type testControlIngress func(ControlMessage) error

func (f testControlIngress) Accepts(foundation.I2NPMessage) bool { return true }
func (f testControlIngress) Enqueue(msg ControlMessage) error    { return f(msg) }

func TestServiceReplayIsolatesAnonymityDomainsAndMessageTypes(t *testing.T) {
	const now = uint64(1_000_000)
	var garlicCalls, gatewayCalls, controlCalls, destCalls int
	service := NewService(Sinks{
		Garlic: func(I2NPSource, foundation.I2NPMessage) error {
			garlicCalls++
			return nil
		},
		TunnelGateway: func(uint32, foundation.I2NPMessage) error {
			gatewayCalls++
			return nil
		},
		Control: testControlIngress(func(ControlMessage) error {
			controlCalls++
			return nil
		}),
		Destination: func(foundation.Hash, foundation.Hash, foundation.I2NPMessage) error {
			destCalls++
			return nil
		},
	})

	destA := foundation.Hash{0x11}
	destB := foundation.Hash{0x22}
	peer := foundation.Hash{0x33}
	exp := now + 60_000

	// 1. Direct dummy I2NPGarlic(ID=77, Exp=exp) must not suppress I2NPGarlic
	// with the same (ID, Exp) delivered to destA or destB, nor collide with
	// direct I2NPTunnelGateway(ID=77, Exp=exp).
	garlicMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 77, Expiration: exp},
		Payload: make([]byte, 4),
	}
	if err := service.HandleI2NPFrom(peer, garlicMsg, now, false); err != nil {
		t.Fatalf("direct I2NPGarlic: %v", err)
	}
	if err := service.HandleDestinationInboundI2NP(destA, garlicMsg, now, false); err != nil {
		t.Fatalf("destA I2NPGarlic blocked by direct probe: %v", err)
	}
	if err := service.HandleDestinationInboundI2NP(destB, garlicMsg, now, false); err != nil {
		t.Fatalf("destB I2NPGarlic blocked by destA/direct probe: %v", err)
	}
	if err := service.HandleDestinationInboundI2NP(destA, garlicMsg, now, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("same-domain destA replay = %v, want ErrDuplicate", err)
	}
	embedded := make([]byte, foundation.I2NPStandardHeaderLen+12)
	embedded[0] = byte(foundation.I2NPDeliveryStatus)
	binary.BigEndian.PutUint16(embedded[13:15], 12)
	gatewayPayload := make([]byte, foundation.I2NPTunnelGatewayHeaderLen+len(embedded))
	binary.BigEndian.PutUint32(gatewayPayload[:4], 9)
	binary.BigEndian.PutUint16(gatewayPayload[4:6], uint16(len(embedded)))
	copy(gatewayPayload[6:], embedded)
	gatewayMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway, ID: 77, Expiration: exp},
		Payload: gatewayPayload,
	}
	if err := service.HandleI2NPFrom(peer, gatewayMsg, now, false); err != nil {
		t.Fatalf("direct TunnelGateway blocked by direct Garlic with same ID: %v", err)
	}
	if garlicCalls != 3 || gatewayCalls != 1 {
		t.Fatalf("calls = garlic %d gateway %d, want 3 and 1", garlicCalls, gatewayCalls)
	}

	// 2. Inbound DeliveryStatus(ID=88) to destA must not suppress direct
	// DeliveryStatus(ID=88) or direct ShortTunnelBuild(ID=88).
	statusMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 88, Expiration: exp},
		Payload: make([]byte, 12),
	}
	if err := service.HandleDestinationInboundI2NP(destA, statusMsg, now, false); err != nil {
		t.Fatalf("destA DeliveryStatus: %v", err)
	}
	if err := service.HandleI2NPFrom(peer, statusMsg, now, false); err != nil {
		t.Fatalf("direct DeliveryStatus blocked by destA DeliveryStatus: %v", err)
	}
	stbm := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: 88, Expiration: exp},
		Payload: append([]byte{1}, make([]byte, foundation.I2NPShortBuildRecordLen)...),
	}
	if err := service.HandleI2NPFrom(peer, stbm, now, false); err != nil {
		t.Fatalf("direct ShortTunnelBuild blocked by same-ID DeliveryStatus: %v", err)
	}
	if err := service.HandleDestinationInboundI2NP(destA, statusMsg, now, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("replayed destA DeliveryStatus = %v, want ErrDuplicate", err)
	}
	if controlCalls != 3 {
		t.Fatalf("controlCalls = %d, want 3", controlCalls)
	}

	// 3. Destination Garlic clove replay is isolated per destination hash.
	dataMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 99, Expiration: exp},
		Payload: []byte{0, 0, 0, 1, 0xaa},
	}
	delivery := dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}
	if err := service.dispatchDestinationClove(destA, peer, delivery, dataMsg, now); err != nil {
		t.Fatalf("destA Garlic Data clove: %v", err)
	}
	if err := service.dispatchDestinationClove(destB, peer, delivery, dataMsg, now); err != nil {
		t.Fatalf("destB Garlic Data clove blocked by destA clove: %v", err)
	}
	if err := service.dispatchDestinationClove(destA, peer, delivery, dataMsg, now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("replayed destA Garlic Data clove = %v, want ErrDuplicate", err)
	}
	if destCalls != 2 {
		t.Fatalf("destCalls = %d, want 2", destCalls)
	}

	// 4. Exploratory and Transit domains are isolated from Direct and from each other.
	if err := service.HandleExploratoryInboundI2NP(statusMsg, now, false); err != nil {
		t.Fatalf("exploratory DeliveryStatus blocked by direct/client domain: %v", err)
	}
	if err := service.HandleTransitI2NP(statusMsg, now, false); err != nil {
		t.Fatalf("transit DeliveryStatus blocked by other domains: %v", err)
	}
	if err := service.HandleExploratoryInboundI2NP(statusMsg, now, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("replayed exploratory DeliveryStatus = %v, want ErrDuplicate", err)
	}

	// 5. Zero-value &Service{} initializes lazily and enforces replay safely.
	var zeroService Service
	zeroService.SetControlIngress(testControlIngress(func(ControlMessage) error { return nil }))
	if err := zeroService.HandleI2NPFrom(peer, statusMsg, now, false); err != nil {
		t.Fatalf("zero-value Service first message = %v", err)
	}
	if err := zeroService.HandleI2NPFrom(peer, statusMsg, now, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("zero-value Service replay = %v, want ErrDuplicate", err)
	}

	// 6. SipHash-2-4-128 TunnelData hashing covers tunnelID, ivLo, and ivHi:
	// crafting 16 dummy frames with matching (id, exp) and equal (tunnelID^ivLo)
	// but distinct ivHi must neither collide with nor deterministically evict
	// the original TunnelData cell.
	var tdCalls int
	tdService := NewService(Sinks{TunnelData: func(foundation.I2NPMessage) error {
		tdCalls++
		return nil
	}})
	origPayload := testTunnelDataPayload()
	binary.BigEndian.PutUint32(origPayload[0:4], 100)
	binary.BigEndian.PutUint64(origPayload[4:12], 0x1122334455667788)
	binary.BigEndian.PutUint64(origPayload[12:20], 0x8877665544332211)
	origTD := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 500, Expiration: exp},
		Payload: origPayload,
	}
	if err := tdService.HandleI2NPFrom(peer, origTD, now, false); err != nil {
		t.Fatalf("initial TunnelData = %v", err)
	}
	for k := uint64(1); k <= 16; k++ {
		dummy := testTunnelDataPayload()
		altTID := uint32(100 ^ k)
		altIVLo := uint64(0x1122334455667788) ^ uint64(100) ^ uint64(altTID)
		binary.BigEndian.PutUint32(dummy[0:4], altTID)
		binary.BigEndian.PutUint64(dummy[4:12], altIVLo)
		binary.BigEndian.PutUint64(dummy[12:20], 0x8877665544332211^k)
		if err := tdService.HandleI2NPFrom(peer, foundation.I2NPMessage{
			Header:  origTD.Header,
			Payload: dummy,
		}, now, false); err != nil {
			t.Fatalf("distinct dummy TunnelData %d rejected: %v", k, err)
		}
	}
	if err := tdService.HandleI2NPFrom(peer, origTD, now, false); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("replayed TunnelData evicted after 16 XOR-canceling dummies: %v, want ErrDuplicate", err)
	}
	if tdCalls != 17 {
		t.Fatalf("tdCalls = %d, want 17", tdCalls)
	}

	// 7. Recursive Noise-N Router Garlic is bounded to depth 1: a second
	// nested Noise-N layer must not be decrypted or dispatched.
	priv, err := ecdh.X25519().GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nestedDelivered := 0
	recvService := NewService(Sinks{
		Control: testControlIngress(func(ControlMessage) error {
			nestedDelivered++
			return nil
		}),
	})
	receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
		Service:       recvService,
		ReplyKeys:     dataplanegarlic.NewReplyKeyRegistry(1),
		StaticPrivate: priv.Bytes(),
		Now:           func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.ReleaseSensitive()
	recvService.SetGarlicSink(receiver.HandleGarlicFrom)

	sealRouterGarlic := func(id uint32, inner foundation.I2NPMessage) foundation.I2NPMessage {
		t.Helper()
		buf := make([]byte, 32+7+3+10+inner.EncodedLen()+16)
		sealed, sealErr := dataplanegarlicecies.SealRouterMessage(buf, priv.PublicKey().Bytes(), inner, now, cryptorand.Reader)
		if sealErr != nil {
			t.Fatal(sealErr)
		}
		payload := make([]byte, 4+len(sealed))
		binary.BigEndian.PutUint32(payload[:4], uint32(len(sealed)))
		copy(payload[4:], sealed)
		return foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: id, Expiration: exp},
			Payload: payload,
		}
	}
	leafStatus := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 700, Expiration: exp},
		Payload: make([]byte, 12),
	}
	// Positive control: single-layer Noise-N Router Garlic decrypts and delivers.
	singleGarlic := sealRouterGarlic(701, leafStatus)
	if err := recvService.HandleI2NPFrom(peer, singleGarlic, now, false); err != nil {
		t.Fatalf("single-layer Noise-N Router Garlic = %v, want nil", err)
	}
	if nestedDelivered != 1 {
		t.Fatalf("single-layer Noise-N Router Garlic delivered %d, want 1", nestedDelivered)
	}
	// Double-nested Noise-N Router Garlic must stop at depth 1.
	nestedLeaf := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 702, Expiration: exp},
		Payload: make([]byte, 12),
	}
	middleGarlic := sealRouterGarlic(703, nestedLeaf)
	outerGarlic := sealRouterGarlic(704, middleGarlic)
	if err := recvService.HandleI2NPFrom(peer, outerGarlic, now, false); !errors.Is(err, ErrGarlicDestination) {
		t.Fatalf("double-nested Noise-N Router Garlic = %v, want ErrGarlicDestination", err)
	}
	if nestedDelivered != 1 {
		t.Fatalf("double-nested Noise-N Router Garlic delivered %d total, want 1", nestedDelivered)
	}
}

func TestGarlicOneTimeLookupReplyPropagatesOwnerGeneration(t *testing.T) {
	const (
		now      uint64 = 1_700_000_000_000
		exp      uint64 = now + 60_000
		ownerGen uint64 = 42
	)
	destOwner := foundation.Hash{0x33}
	lookupKey := foundation.Hash{0x44}
	var got []ControlMessage
	svc := NewService(Sinks{
		Control: testControlIngress(func(msg ControlMessage) error {
			got = append(got, msg)
			return nil
		}),
	})
	replyKeys := dataplanegarlic.NewReplyKeyRegistry(4)
	receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
		Service:   svc,
		ReplyKeys: replyKeys,
		Now:       func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.ReleaseSensitive()
	svc.SetGarlicSink(receiver.HandleGarlicFrom)

	deliverWrapped := func(tagByte byte, inner foundation.I2NPMessage) {
		t.Helper()
		var key [32]byte
		var tag [8]byte
		key[0], tag[0] = tagByte, tagByte
		if err := replyKeys.RegisterGarlicReplyKeyAt(dataplanegarlic.GarlicReplyKey{
			Key:             key,
			Tag:             tag,
			ExpiresAt:       exp,
			OwnerGeneration: ownerGen,
			Kind:            dataplanegarlic.ReplyKeyLeaseSetLookup,
			Owner:           destOwner,
			LookupKey:       lookupKey,
		}, now); err != nil {
			t.Fatal(err)
		}
		dst := make([]byte, 8+16+3+10+len(inner.Payload)+32)
		wrapped, err := dataplanegarlicecies.SealOneTimeReplyExistingSession(dst, key, tag, inner, nil)
		if err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, 4+len(wrapped))
		binary.BigEndian.PutUint32(payload[:4], uint32(len(wrapped)))
		copy(payload[4:], wrapped)
		garlicMsg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: uint32(tagByte) + 800, Expiration: exp},
			Payload: payload,
		}
		if err := svc.HandleDestinationInboundI2NP(destOwner, garlicMsg, now, false); err != nil {
			t.Fatalf("HandleDestinationInboundI2NP(tag=%d) = %v", tagByte, err)
		}
	}

	storePayload := make([]byte, 32+1+4+3)
	copy(storePayload[:32], lookupKey[:])
	storePayload[32] = byte(foundation.I2NPStoreLeaseSet2)
	copy(storePayload[37:], []byte{1, 2, 3})
	deliverWrapped(1, foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 810, Expiration: exp},
		Payload: storePayload,
	})

	var searchPayload [32 + 1 + 32]byte
	fromHash := foundation.Hash{0x77}
	copy(searchPayload[:32], lookupKey[:])
	copy(searchPayload[33:], fromHash[:])
	deliverWrapped(2, foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 811, Expiration: exp},
		Payload: searchPayload[:],
	})

	if len(got) != 2 {
		t.Fatalf("delivered %d control messages, want 2", len(got))
	}
	for i, msg := range got {
		if msg.OwnerGeneration != ownerGen {
			t.Fatalf("control[%d].OwnerGeneration = %d, want %d", i, msg.OwnerGeneration, ownerGen)
		}
		if msg.Source.InboundOwner != destOwner || !msg.AuthenticatedLookupReply {
			t.Fatalf("control[%d] provenance mismatch: source=%#v auth=%v", i, msg.Source, msg.AuthenticatedLookupReply)
		}
	}
}
