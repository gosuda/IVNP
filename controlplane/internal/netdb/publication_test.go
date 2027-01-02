package netdb

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

var errPublicationPayloadChanged = errors.New("publication payload changed before Send returned")

type publisherLeaseSource struct {
	leases []foundation.NetworkDatabaseLease
}

func (s *publisherLeaseSource) CurrentInboundLeases(uint64) []foundation.NetworkDatabaseLease {
	return append([]foundation.NetworkDatabaseLease(nil), s.leases...)
}

type publishedLeaseSet struct {
	peer    foundation.Hash
	message foundation.I2NPMessage
}

type publisherSender struct {
	mu        sync.Mutex
	published []publishedLeaseSet
}

func (s *publisherSender) Send(_ context.Context, peer RouterRef, message foundation.I2NPMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.published = append(s.published, publishedLeaseSet{
		peer: peer.Hash,
		message: foundation.I2NPMessage{
			Header:  message.Header,
			Payload: append([]byte(nil), message.Payload...),
		},
	})
	return nil
}

func TestLeaseSetPublisherSerializesAndRepublishes(t *testing.T) {
	identity, private := ed25519Identity(t)
	local, err := NewLocalLeaseSet(identity)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	for range 3 {
		if err := database.AdmitRouterInfo(publisherFloodfill(t), true, 1); err != nil {
			t.Fatal(err)
		}
	}
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 7, EndDate: 600_000}}}
	sender := &publisherSender{}
	now := uint64(1_000)
	signCalls := 0
	signingKey, rest := identity.SigningKeyParts()
	if len(rest) != 0 {
		t.Fatalf("identity signing key remainder = %x", rest)
	}
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local:           local,
		Database:        database,
		InboundLeases:   source,
		Sender:          sender,
		EncryptionKey:   make([]byte, 256),
		SigningKey:      signingKey,
		Sign:            func(unsigned []byte) ([]byte, error) { signCalls++; return ed25519.Sign(private, unsigned), nil },
		Now:             func() uint64 { return now },
		Random:          func() uint32 { return 19 },
		FloodfillLimit:  2,
		RepublishBefore: 1_000,
	})
	if err != nil {
		t.Fatal(err)
	}

	if sent, err := publisher.Publish(context.Background()); err != nil || sent != 2 {
		t.Fatalf("Publish() = %d, %v", sent, err)
	}
	if signCalls != 1 || len(sender.published) != 2 {
		t.Fatalf("sign calls/publishes = %d/%d, want 1/2", signCalls, len(sender.published))
	}
	first := sender.published[0].message
	if first.Header.Type != foundation.I2NPDatabaseStore || first.Header.ID != 19 || first.Header.Expiration != now+leaseSetPublicationEnvelopeLifetime {
		t.Fatalf("DatabaseStore header = %#v", first.Header)
	}
	if sender.published[1].message.Header != first.Header || string(sender.published[1].message.Payload) != string(first.Payload) {
		t.Fatal("floodfill sends did not share one canonical store")
	}
	store, err := foundation.I2NPParseDatabaseStore(first.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if store.Key != local.Hash() || store.Type != foundation.I2NPStoreLeaseSet || store.RawType != byte(foundation.I2NPStoreLeaseSet) || store.ReplyToken != 0 {
		t.Fatalf("DatabaseStore = %#v", store)
	}
	leaseSet, err := foundation.NetworkDatabaseParseLeaseSet(store.Data)
	if err != nil {
		t.Fatal(err)
	}
	if valid, err := leaseSet.Verify(); err != nil || !valid {
		t.Fatalf("published LeaseSet verification = %t, %v", valid, err)
	}
	frame := make([]byte, first.EncodedLen())
	if _, err := first.MarshalTo(frame); err != nil {
		t.Fatal(err)
	}
	if parsed, _, err := foundation.I2NPParse(frame); err != nil || parsed.Header != first.Header || string(parsed.Payload) != string(first.Payload) {
		t.Fatalf("canonical I2NP frame = %#v, %v", parsed, err)
	}

	now = 598_000
	if sent, err := publisher.Maintain(context.Background()); err != nil || sent != 0 {
		t.Fatalf("early Maintain() = %d, %v", sent, err)
	}
	now = 599_000
	if sent, err := publisher.Maintain(context.Background()); err != nil || sent != 2 {
		t.Fatalf("renewal Maintain() = %d, %v", sent, err)
	}
	if signCalls != 1 || len(sender.published) != 4 {
		t.Fatalf("unchanged republish signed/published = %d/%d, want 1/4", signCalls, len(sender.published))
	}

	source.leases = []foundation.NetworkDatabaseLease{{TunnelID: 8, EndDate: 620_000}}
	now = 599_100
	if sent, err := publisher.Maintain(context.Background()); err != nil || sent != 2 {
		t.Fatalf("changed Maintain() = %d, %v", sent, err)
	}
	if signCalls != 2 || len(sender.published) != 6 {
		t.Fatalf("changed publication signed/published = %d/%d, want 2/6", signCalls, len(sender.published))
	}
}

func TestLeaseSetPublisherRetriesWhenNoFloodfillWasAvailable(t *testing.T) {
	identity, private := ed25519Identity(t)
	local, err := NewLocalLeaseSet(identity)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 7, EndDate: 10_000}}}
	sender := &publisherSender{}
	now := uint64(1_000)
	signCalls := 0
	signingKey, _ := identity.SigningKeyParts()
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local:           local,
		Database:        database,
		InboundLeases:   source,
		Sender:          sender,
		EncryptionKey:   make([]byte, 256),
		SigningKey:      signingKey,
		Sign:            func(unsigned []byte) ([]byte, error) { signCalls++; return ed25519.Sign(private, unsigned), nil },
		Now:             func() uint64 { return now },
		Random:          func() uint32 { return 1 },
		FloodfillLimit:  1,
		RepublishBefore: 1_000,
	})
	if err != nil {
		t.Fatal(err)
	}

	if sent, err := publisher.Maintain(context.Background()); err != nil || sent != 0 {
		t.Fatalf("initial Maintain() = %d, %v", sent, err)
	}
	if err := database.AdmitRouterInfo(publisherFloodfill(t), true, 1); err != nil {
		t.Fatal(err)
	}
	now = 1_999
	if sent, err := publisher.Maintain(context.Background()); err != nil || sent != 0 {
		t.Fatalf("early retry Maintain() = %d, %v", sent, err)
	}
	now = 2_000
	if sent, err := publisher.Maintain(context.Background()); err != nil || sent != 1 {
		t.Fatalf("retry Maintain() = %d, %v", sent, err)
	}
	if signCalls != 1 || len(sender.published) != 1 {
		t.Fatalf("retry re-signed/published = %d/%d, want 1/1", signCalls, len(sender.published))
	}
}

func TestLeaseSetPublisherRetriesAfterAllSendsFail(t *testing.T) {
	identity, private := ed25519Identity(t)
	local, err := NewLocalLeaseSet(identity)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	if err := database.AdmitRouterInfo(publisherFloodfill(t), true, 1); err != nil {
		t.Fatal(err)
	}
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 7, EndDate: 10_000}}}
	now := uint64(1_000)
	signCalls := 0
	sendCalls := 0
	fail := true
	sendErr := errors.New("send failed")
	signingKey, _ := identity.SigningKeyParts()
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local:         local,
		Database:      database,
		InboundLeases: source,
		Sender: LeaseSetPublishSenderFunc(func(context.Context, RouterRef, foundation.I2NPMessage) error {
			sendCalls++
			if fail {
				return sendErr
			}
			return nil
		}),
		EncryptionKey:   make([]byte, 256),
		SigningKey:      signingKey,
		Sign:            func(unsigned []byte) ([]byte, error) { signCalls++; return ed25519.Sign(private, unsigned), nil },
		Now:             func() uint64 { return now },
		Random:          func() uint32 { return 1 },
		FloodfillLimit:  1,
		RepublishBefore: 1_000,
	})
	if err != nil {
		t.Fatal(err)
	}

	if sent, err := publisher.Maintain(context.Background()); sent != 0 || !errors.Is(err, sendErr) {
		t.Fatalf("failing Maintain() = %d, %v", sent, err)
	}
	now = 1_999
	if sent, err := publisher.Maintain(context.Background()); err != nil || sent != 0 {
		t.Fatalf("early retry Maintain() = %d, %v", sent, err)
	}
	fail = false
	now = 2_000
	if sent, err := publisher.Maintain(context.Background()); err != nil || sent != 1 {
		t.Fatalf("retry Maintain() = %d, %v", sent, err)
	}
	if signCalls != 1 || sendCalls != 2 {
		t.Fatalf("retry re-signed/send calls = %d/%d, want 1/2", signCalls, sendCalls)
	}
}

func TestLeaseSetPublicationEnvelopeExpirationSaturates(t *testing.T) {
	if got := saturatingAdd(^uint64(0)-5, leaseSetPublicationEnvelopeLifetime); got != ^uint64(0) {
		t.Fatalf("saturatingAdd() = %d, want %d", got, ^uint64(0))
	}
}

func TestLeaseSetPublisherExpiresStaleInboundLeases(t *testing.T) {
	identity, private := ed25519Identity(t)
	local, err := NewLocalLeaseSet(identity)
	if err != nil {
		t.Fatal(err)
	}
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 3, EndDate: 100}}}
	sender := &publisherSender{}
	now := uint64(101)
	signingKey, _ := identity.SigningKeyParts()
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local:          local,
		Database:       NewDatabase(foundation.Hash{}, DefaultBucketCapacity),
		InboundLeases:  source,
		Sender:         sender,
		EncryptionKey:  make([]byte, 256),
		SigningKey:     signingKey,
		Sign:           func(unsigned []byte) ([]byte, error) { return ed25519.Sign(private, unsigned), nil },
		Now:            func() uint64 { return now },
		Random:         func() uint32 { return 1 },
		FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := publisher.Publish(context.Background()); err != nil || sent != 0 {
		t.Fatalf("Publish() stale lease = %d, %v", sent, err)
	}
	if snapshot, ok := local.Snapshot(now); !ok || len(snapshot.Leases) != 0 || snapshot.ExpiresAt != 0 {
		t.Fatalf("stale local snapshot = %#v", snapshot)
	}
	if len(sender.published) != 0 {
		t.Fatalf("stale lease publication count = %d", len(sender.published))
	}
}

func publisherFloodfill(t *testing.T) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := make([]byte, foundation.IdentityBaseLength+7)
	copy(identity[352:384], public)
	identity[384] = byte(foundation.CertificateKey)
	identity[385], identity[386] = 0, 4
	identity[387], identity[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	identity[389], identity[390] = 0, byte(foundation.CryptoElGamal)
	options := make([]byte, 16)
	optionLen, err := foundation.MarshalMappingTo(options, []foundation.MappingEntry{{Key: []byte("caps"), Value: []byte("f")}})
	if err != nil {
		t.Fatal(err)
	}
	unsigned := append(identity, make([]byte, 10)...)
	unsigned = append(unsigned, options[:optionLen]...)
	info, err := foundation.NetworkDatabaseParseRouterInfo(append(unsigned, ed25519.Sign(private, unsigned)...))
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestLeaseSetPublisherDoesNotRepublishWhileDiscoveryPending(t *testing.T) {
	identity, private := ed25519Identity(t)
	local, err := NewLocalLeaseSet(identity)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	floodfill := publisherFloodfill(t)
	if err = database.AdmitRouterInfo(floodfill, true, 1); err != nil {
		t.Fatal(err)
	}
	now := uint64(1_000)
	lookupSender := new(requestTestSender)
	discovery, err := NewRequestManager(database, lookupSender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer discovery.Close()
	signingKey, _ := identity.SigningKeyParts()
	publishSender := new(publisherSender)
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local: local, Database: database, InboundLeases: &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 7, EndDate: 600_000}}},
		Sender: publishSender, Discovery: discovery, EncryptionKey: make([]byte, 256), SigningKey: signingKey,
		Sign: func(unsigned []byte) ([]byte, error) { return ed25519.Sign(private, unsigned), nil },
		Now:  func() uint64 { return now }, Random: func() uint32 { return 19 }, FloodfillLimit: 1, RepublishBefore: 1_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := publisher.Publish(context.Background()); err != nil || sent != 1 {
		t.Fatalf("initial Publish() = %d, %v", sent, err)
	}
	discovery.active.Wait()
	if len(lookupSender.snapshot()) != 1 {
		t.Fatal("publication did not start routing-key discovery")
	}
	lookup, err := foundation.I2NPParseDatabaseLookup(lookupSender.snapshot()[0].Payload)
	if err != nil || LookupType(lookup.LookupType()) != LeaseSetLookup {
		t.Fatalf("publication discovery lookup = %#v, %v; want LeaseSet lookup", lookup, err)
	}
	now++
	if sent, err := publisher.Maintain(context.Background()); err != nil || sent != 0 {
		t.Fatalf("pending-discovery Maintain() = %d, %v", sent, err)
	}
	if len(publishSender.published) != 1 {
		t.Fatalf("pending discovery published %d stores, want 1", len(publishSender.published))
	}
}

func TestLeaseSetPublisherConfirmsBeforeReplicationDrains(t *testing.T) {
	for _, operation := range []string{"Maintain", "Publish"} {
		t.Run(operation, func(t *testing.T) {
			identity, private := ed25519Identity(t)
			local, err := NewLocalLeaseSet(identity)
			if err != nil {
				t.Fatal(err)
			}
			database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
			for _, value := range []byte{3, 4, 5} {
				addRequestTestFloodfill(database, requestTestHash(value))
			}
			messages := make(chan foundation.I2NPMessage, PublicationFloodfillK)
			release := make(chan struct{})
			releaseSends := sync.OnceFunc(func() { close(release) })
			var completedSends atomic.Int32
			var workers sync.WaitGroup
			defer func() {
				releaseSends()
				workers.Wait()
			}()
			signingKey, _ := identity.SigningKeyParts()
			publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
				Local: local, Database: database,
				InboundLeases: &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 7, EndDate: 600_000}}},
				Sender: LeaseSetPublishSenderFunc(func(_ context.Context, peer RouterRef, message foundation.I2NPMessage) error {
					defer completedSends.Add(1)
					payload := bytes.Clone(message.Payload)
					messages <- message
					if peer.Hash != requestTestHash(3) {
						<-release
					}
					if !bytes.Equal(message.Payload, payload) {
						return errPublicationPayloadChanged
					}
					return nil
				}),
				EncryptionKey: bytes.Repeat([]byte{1}, 256), SigningKey: signingKey,
				Sign: func(unsigned []byte) ([]byte, error) { return ed25519.Sign(private, unsigned), nil },
				Now:  func() uint64 { return 1_000 }, Random: func() uint32 { return 19 }, FloodfillLimit: 3,
				ReplyPath: publicationTestRoute{gateway: requestTestHash(8)},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(publisher.Close)
			encryptionKey := publisher.encryptionKey
			finished := make(chan struct{})
			workers.Go(func() {
				defer close(finished)
				publish := publisher.Maintain
				if operation == "Publish" {
					publish = publisher.Publish
				}
				if sent, err := publish(t.Context()); err != nil || sent != PublicationFloodfillK {
					t.Errorf("%s() = %d, %v", operation, sent, err)
				}
			})
			var first foundation.I2NPMessage
			for range PublicationFloodfillK {
				select {
				case first = <-messages:
				case <-time.After(5 * time.Second):
					t.Fatal("publication did not start all replication sends")
				}
			}
			store, err := foundation.I2NPParseDatabaseStore(first.Payload)
			if err != nil {
				t.Fatal(err)
			}
			ready := make(chan bool, 1)
			workers.Go(func() {
				accepted := publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: store.ReplyToken, Timestamp: 1_000})
				ready <- accepted && publisher.Confirmed()
			})
			select {
			case confirmed := <-ready:
				if !confirmed {
					t.Fatal("first current-generation ACK did not make publication ready")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("readiness blocked on sibling network sends")
			}
			select {
			case <-finished:
				t.Fatal("publication returned before sibling sends drained")
			default:
			}
			closing := make(chan struct{})
			workers.Go(func() {
				close(closing)
				publisher.Close()
				if got := completedSends.Load(); got != PublicationFloodfillK {
					t.Errorf("Close returned with %d/%d sends completed", got, PublicationFloodfillK)
				}
			})
			<-closing
			if !bytes.Equal(encryptionKey, bytes.Repeat([]byte{1}, 256)) {
				t.Fatal("Close wiped encryption material while publication was active")
			}
			releaseSends()
			workers.Wait()
			if publisher.Confirmed() {
				t.Error("closed publisher remained ready")
			}
			if !bytes.Equal(encryptionKey, make([]byte, 256)) {
				t.Error("Close retained copied encryption key")
			}
		})
	}
}

func TestEncryptedLeaseSetPublisherRejectsReplacedGenerationAcknowledgements(t *testing.T) {
	for _, advance := range []time.Duration{time.Second, 24 * time.Hour} {
		t.Run(advance.String(), func(t *testing.T) {
			destination, _, encrypted, now := encryptedTestSet(t, EncryptedLeaseSetAuthorization{})
			defer destination.ReleaseSensitive()
			database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
			for _, value := range []byte{3, 4, 5} {
				addRequestTestFloodfill(database, requestTestHash(value))
			}
			sender := &publisherSender{}
			registry := NewPublicationTokenRegistry(func() uint64 { return now }, func() uint32 { return 19 })
			defer registry.Close()
			publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
				Encrypted: encrypted, Database: database, Sender: sender,
				InboundLeases: InboundLeaseSourceFunc(func(uint64) []foundation.NetworkDatabaseLease {
					return []foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 600_000}}
				}),
				Now: func() uint64 { return now }, Random: func() uint32 { return 23 }, FloodfillLimit: 3,
				Registry: registry, ReplyPath: publicationTestRoute{gateway: requestTestHash(8)},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer publisher.Close()
			if sent, err := publisher.Publish(t.Context()); err != nil || sent != PublicationFloodfillK {
				t.Fatalf("initial Publish() = %d, %v", sent, err)
			}
			acknowledged, err := foundation.I2NPParseDatabaseStore(sender.published[0].message.Payload)
			if err != nil {
				t.Fatal(err)
			}
			if !publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: acknowledged.ReplyToken, Timestamp: now}) || !publisher.Confirmed() {
				t.Fatal("initial generation did not become ready")
			}
			pending, err := foundation.I2NPParseDatabaseStore(sender.published[1].message.Payload)
			if err != nil {
				t.Fatal(err)
			}
			stale := foundation.I2NPDeliveryStatusMessage{MessageID: pending.ReplyToken, Timestamp: now}
			now += uint64(advance / time.Millisecond)
			if sent, err := publisher.Maintain(t.Context()); err != nil || sent != PublicationFloodfillK {
				t.Fatalf("replacement Maintain() = %d, %v", sent, err)
			}
			if registry.HandleDeliveryStatus(stale) || publisher.HandleDeliveryStatus(stale) {
				t.Fatal("replaced generation accepted a pending ACK")
			}
			if publisher.Confirmed() {
				t.Fatal("replacement inherited readiness from its previous generation")
			}
			current, err := foundation.I2NPParseDatabaseStore(sender.published[PublicationFloodfillK].message.Payload)
			if err != nil {
				t.Fatal(err)
			}
			if (current.Key != pending.Key) != (advance == 24*time.Hour) {
				t.Fatal("publication key rotation did not match the day boundary")
			}
			if !publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: current.ReplyToken, Timestamp: now}) || !publisher.Confirmed() {
				t.Fatal("current-generation ACK did not restore readiness")
			}
		})
	}
}

func TestLeaseSetPublisherRecoversAfterEmptyFloodfillSnapshot(t *testing.T) {
	localDestination, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer localDestination.ReleaseSensitive()
	local, err := NewLocalLeaseSet2(localDestination)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	sender := new(publisherSender)
	now := uint64(1_000)
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local, Database: database, Sender: sender,
		InboundLeases: &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 7, EndDate: 600_000}}},
		Sign:          localDestination.Sign, Now: func() uint64 { return now }, Random: func() uint32 { return 19 },
		FloodfillLimit: 1, ReplyPath: publicationTestRoute{gateway: requestTestHash(8)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
		t.Fatalf("publication without floodfills = %d, %v", sent, err)
	}
	addRequestTestFloodfill(database, requestTestHash(3))
	now++
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("publication after floodfill discovery = %d, %v; want one send", sent, err)
	}
	store, err := foundation.I2NPParseDatabaseStore(sender.published[0].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: store.ReplyToken, Timestamp: now}) || !publisher.Confirmed() {
		t.Fatal("discovered floodfill could not confirm the unchanged LeaseSet")
	}
}

func TestLeaseSetPublisherUsesLocalAcknowledgementDeadline(t *testing.T) {
	for _, tc := range []struct {
		name         string
		arrival      uint64
		receiveDelay uint64
		confirmed    bool
	}{
		{name: "Java randomized timestamp", arrival: 8_000, receiveDelay: 10, confirmed: true},
		{name: "floodfill clock ahead", arrival: 41_000, receiveDelay: 10, confirmed: true},
		{name: "local deadline expired", arrival: 10_010, receiveDelay: PublicationConfirmTimeout, confirmed: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			localDestination, err := foundation.GenerateLocalDestination()
			if err != nil {
				t.Fatal(err)
			}
			defer localDestination.ReleaseSensitive()
			local, err := NewLocalLeaseSet2(localDestination)
			if err != nil {
				t.Fatal(err)
			}
			database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
			addRequestTestFloodfill(database, requestTestHash(3))
			sender := new(publisherSender)
			now := uint64(10_000)
			publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
				Local2: local, Database: database, Sender: sender,
				InboundLeases: &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 7, EndDate: 600_000}}},
				Sign:          localDestination.Sign, Now: func() uint64 { return now }, Random: func() uint32 { return 19 },
				FloodfillLimit: 1, ReplyPath: publicationTestRoute{gateway: requestTestHash(8)},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer publisher.Close()
			if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
				t.Fatalf("publication = %d, %v; want one send", sent, err)
			}
			store, err := foundation.I2NPParseDatabaseStore(sender.published[0].message.Payload)
			if err != nil {
				t.Fatal(err)
			}
			now += tc.receiveDelay
			ack := foundation.I2NPDeliveryStatusMessage{MessageID: store.ReplyToken, Timestamp: tc.arrival}
			if got := publisher.HandleDeliveryStatus(ack); got != tc.confirmed {
				t.Fatalf("ACK accepted = %t, want %t", got, tc.confirmed)
			}
			if got := publisher.Confirmed(); got != tc.confirmed {
				t.Fatalf("publication ready = %t, want %t", got, tc.confirmed)
			}
			if tc.confirmed && publisher.HandleDeliveryStatus(ack) {
				t.Fatal("duplicate ACK accepted")
			}
		})
	}
}

func TestLeaseSetPublisherInvokesOnConfirmedCallback(t *testing.T) {
	localDestination, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer localDestination.ReleaseSensitive()
	local, err := NewLocalLeaseSet2(localDestination)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(3))
	sender := new(publisherSender)
	now := uint64(10_000)
	registry := NewPublicationTokenRegistry(func() uint64 { return now }, func() uint32 { return 19 })
	confirmedCalls := 0
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local, Database: database, Sender: sender,
		InboundLeases: &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 7, EndDate: 600_000}}},
		Sign:          localDestination.Sign, Now: func() uint64 { return now }, Random: func() uint32 { return 19 },
		FloodfillLimit: 1, Registry: registry, ReplyPath: publicationTestRoute{gateway: requestTestHash(8)},
		OnConfirmed: func() { confirmedCalls++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()
	if !publisher.NeedsInitialConfirmation() {
		t.Fatal("NeedsInitialConfirmation() = false before first confirmation, want true")
	}
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("publication = %d, %v; want one send", sent, err)
	}
	store, err := foundation.I2NPParseDatabaseStore(sender.published[0].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	ack := foundation.I2NPDeliveryStatusMessage{MessageID: store.ReplyToken, Timestamp: now}
	if !registry.HandleDeliveryStatus(ack) {
		t.Fatal("shared token registry did not accept LeaseSet confirmation")
	}
	if confirmedCalls != 1 {
		t.Fatalf("OnConfirmed calls = %d, want 1", confirmedCalls)
	}
	if publisher.NeedsInitialConfirmation() {
		t.Fatal("NeedsInitialConfirmation() = true after confirmation, want false")
	}
	// Rotating leases replaces the confirmed generation, but initial confirmation
	// must stay satisfied so steady-state rotations remain debounced.
	now += 1_000
	if err := publisher.local2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{TunnelID: 8, EndDate: 610_000}}); err != nil {
		t.Fatal(err)
	}
	if _, err := publisher.Maintain(t.Context()); err != nil {
		t.Fatalf("second maintain = %v", err)
	}
	if publisher.NeedsInitialConfirmation() {
		t.Fatal("NeedsInitialConfirmation() = true after steady-state rotation, want false")
	}
}

func TestLeaseSetPublisherHandleDeliveryStatusReentrantAndCrossPublisher(t *testing.T) {
	firstDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer firstDest.ReleaseSensitive()
	secondDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer secondDest.ReleaseSensitive()

	firstLocal, err := NewLocalLeaseSet2(firstDest)
	if err != nil {
		t.Fatal(err)
	}
	secondLocal, err := NewLocalLeaseSet2(secondDest)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(3))
	now := uint64(10_000)
	var tokenSeq atomic.Uint32
	tokenSeq.Store(100)
	nextToken := func() uint32 { return tokenSeq.Add(1) }
	registry := NewPublicationTokenRegistry(func() uint64 { return now }, nextToken)

	firstSender := new(publisherSender)
	secondSender := new(publisherSender)
	var firstPub, secondPub *LeaseSetPublisher
	var reentrantConfirmed, crossConfirmed bool

	firstPub, err = NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: firstLocal, Database: database, Sender: firstSender,
		InboundLeases: &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 7, EndDate: 600_000}}},
		Sign:          firstDest.Sign, Now: func() uint64 { return now }, Random: nextToken,
		FloodfillLimit: 1, Registry: registry, ReplyPath: publicationTestRoute{gateway: requestTestHash(8)},
		OnConfirmed: func() {
			reentrantConfirmed = firstPub.Confirmed() && !firstPub.NeedsInitialConfirmation()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer firstPub.Close()

	secondPub, err = NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: secondLocal, Database: database, Sender: secondSender,
		InboundLeases: &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{{TunnelID: 8, EndDate: 600_000}}},
		Sign:          secondDest.Sign, Now: func() uint64 { return now }, Random: nextToken,
		FloodfillLimit: 1, Registry: registry, ReplyPath: publicationTestRoute{gateway: requestTestHash(8)},
		OnConfirmed: func() {
			crossConfirmed = secondPub.Confirmed()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer secondPub.Close()

	if sent, err := firstPub.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("first Maintain() = %d, %v", sent, err)
	}
	if sent, err := secondPub.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("second Maintain() = %d, %v", sent, err)
	}
	firstStore, err := foundation.I2NPParseDatabaseStore(firstSender.published[0].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	secondStore, err := foundation.I2NPParseDatabaseStore(secondSender.published[0].message.Payload)
	if err != nil {
		t.Fatal(err)
	}

	// Delivering each ACK via its own LeaseSetPublisher.HandleDeliveryStatus
	// must not deadlock, and cross-publisher delivery via another publisher MUST
	// be rejected without confirming or retiring the second publisher's token.
	if !firstPub.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: firstStore.ReplyToken, Timestamp: now}) {
		t.Fatal("first publisher did not accept its own confirmation")
	}
	if !reentrantConfirmed {
		t.Fatal("reentrant OnConfirmed callback did not observe confirmed state")
	}
	if firstPub.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: secondStore.ReplyToken, Timestamp: now}) {
		t.Fatal("first publisher accepted second publisher's token across shared registry")
	}
	if crossConfirmed || secondPub.Confirmed() {
		t.Fatal("second publisher was confirmed via first publisher")
	}
	if !secondPub.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: secondStore.ReplyToken, Timestamp: now}) {
		t.Fatal("second publisher did not accept its own confirmation after rejected cross-publisher probe")
	}
	if !crossConfirmed {
		t.Fatal("second publisher OnConfirmed callback did not observe confirmed state")
	}
}

type localRouterInfoSourceAdapter struct {
	local *LocalRouterInfo
}

func (a localRouterInfoSourceAdapter) Hash() foundation.Hash {
	return a.local.Hash()
}

func (a localRouterInfoSourceAdapter) Snapshot() foundation.NetworkDatabaseRouterInfo {
	info, _ := a.local.Snapshot()
	return info
}

func TestRouterInfoPublisherConcurrentPublishAndMaintain(t *testing.T) {
	localAddr, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	localInfo, err := NewLocalRouterInfo(LocalRouterInfoConfig{Local: localAddr})
	if err != nil {
		t.Fatal(err)
	}
	defer localInfo.ReleaseSensitive()
	if _, err := localInfo.Publish(10_000); err != nil {
		t.Fatal(err)
	}

	database := NewDatabase(localAddr.Hash, DefaultBucketCapacity)
	for _, value := range []byte{3, 4, 5, 6} {
		addRequestTestFloodfill(database, requestTestHash(value))
	}
	var seq atomic.Uint32
	seq.Store(1)
	publisher, err := NewRouterInfoPublisher(RouterInfoPublisherConfig{
		Local: localRouterInfoSourceAdapter{local: localInfo}, Database: database,
		Sender:    LeaseSetPublishSenderFunc(func(context.Context, RouterRef, foundation.I2NPMessage) error { return nil }),
		ReplyPath: publicationTestRoute{gateway: requestTestHash(9)},
		Now:       func() uint64 { return 10_000 },
		Random:    func() uint32 { return seq.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.confirmed.close()

	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for step := range 8 {
				if step%2 == 0 {
					_, _ = localInfo.Publish(uint64(10_000 + id*100 + step))
				}
				if id%2 == 0 {
					_, _ = publisher.Publish(t.Context())
				} else {
					_, _ = publisher.Maintain(t.Context())
				}
			}
		}(worker)
	}
	wg.Wait()
}

func TestLeaseSet2PublisherFiltersSubSecondExpiringLeases(t *testing.T) {
	dest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	local2, err := NewLocalLeaseSet2(dest)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(3))
	// now is 881ms into the second; subSecondLease expires 100ms later in the same Unix second.
	now := uint64(1_796_205_068_881)
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(5), TunnelID: 11, EndDate: now + 100},
	}}
	sender := new(publisherSender)
	var seq atomic.Uint32
	seq.Store(1)
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local2, Database: database, Sender: sender,
		InboundLeases:  source,
		Sign:           dest.Sign,
		Now:            func() uint64 { return now },
		Random:         func() uint32 { return seq.Add(1) },
		FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()

	// Case 1: Only a sub-second lease exists -> must not return ErrLocalLeaseSet2.
	sent, err := publisher.Maintain(t.Context())
	if err != nil || sent != 0 {
		t.Fatalf("Maintain(sub-second lease only) = (%d, %v), want (0, nil)", sent, err)
	}
	if publisher.HasLocalLeaseSet() {
		t.Fatal("HasLocalLeaseSet() = true when only sub-second lease remained")
	}

	// Case 2: Mixed sub-second and live leases -> drops sub-second lease and publishes cleanly.
	source.leases = []foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(5), TunnelID: 11, EndDate: now + 100},
		{Gateway: requestTestHash(6), TunnelID: 22, EndDate: now + 300_000},
	}
	sent, err = publisher.Maintain(t.Context())
	if err != nil || sent != 1 {
		t.Fatalf("Maintain(mixed leases) = (%d, %v), want (1, nil)", sent, err)
	}
	if !publisher.HasLocalLeaseSet() {
		t.Fatal("HasLocalLeaseSet() = false after publishing valid lease")
	}
}

func collectLease2IDs(t *testing.T, set foundation.NetworkDatabaseLeaseSet2) []uint32 {
	t.Helper()
	leases := set.Leases()
	var ids []uint32
	for {
		lease, ok, err := leases.Next()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return ids
		}
		ids = append(ids, lease.TunnelID)
	}
}

func TestLeaseSet2PublisherAdvancesPublishedWithinSameSecond(t *testing.T) {
	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	local2, err := NewLocalLeaseSet2(dest)
	if err != nil {
		t.Fatal(err)
	}
	localDB := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
	floodfillDB := NewDatabase(foundation.Hash{2}, DefaultBucketCapacity)
	addRequestTestFloodfill(localDB, requestTestHash(3))
	now := uint64(946_684_847_000)
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(10), TunnelID: 1559476136, EndDate: now + 600_000},
	}}
	sender := new(publisherSender)
	var seq atomic.Uint32
	seq.Store(1)
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local2, Database: localDB, Sender: sender,
		InboundLeases: source, Sign: dest.Sign,
		Now:            func() uint64 { return now },
		Random:         func() uint32 { return seq.Add(1) },
		FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()

	// Generation 1 at T=946684847.000s (single dead lease).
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

	// Generation 2 at T=946684847.010s (10ms later, identical Unix second) adds healthy leases.
	now += 10
	source.leases = []foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(10), TunnelID: 1559476136, EndDate: now + 600_000},
		{Gateway: requestTestHash(11), TunnelID: 1465847193, EndDate: now + 600_000},
		{Gateway: requestTestHash(12), TunnelID: 1231874745, EndDate: now + 600_000},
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
		t.Fatal("floodfill silently discarded same-second LeaseSet2 update")
	}

	wantPublished := uint32(946_684_848)
	localLS2, ok := localDB.LeaseSet2(dest.Hash())
	if !ok {
		t.Fatal("local DB missing LeaseSet2")
	}
	pubType, pubRaw, ok := floodfillDB.StoredPublishedLeaseSet(dest.Hash(), now)
	if !ok || pubType != foundation.I2NPStoreLeaseSet2 || !bytes.Equal(pubRaw, store2.Data) {
		t.Fatal("StoredPublishedLeaseSet did not serve same-second updated LeaseSet2")
	}
	floodfillLS2, err := foundation.NetworkDatabaseParseLeaseSet2(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	for name, ls2 := range map[string]foundation.NetworkDatabaseLeaseSet2{"local": localLS2, "floodfill": floodfillLS2} {
		if ls2.Header.Published != wantPublished {
			t.Fatalf("%s Published = %d, want %d", name, ls2.Header.Published, wantPublished)
		}
		ids := collectLease2IDs(t, ls2)
		if len(ids) != 3 || ids[0] != 1559476136 || ids[1] != 1465847193 || ids[2] != 1231874745 {
			t.Fatalf("%s retained stale leases = %v, want 3 leases including healthy tunnels", name, ids)
		}
	}

	// Closing publisher must remove localLeases immediately while preserving monotonic
	// high-water Published across a same-second restart sharing the same DB.
	publisher.Close()
	if _, _, stillLocal := localDB.StoredLocalLeaseSet(dest.Hash()); stillLocal {
		t.Fatal("Close() left orphaned localLeases entry")
	}
	local2Restart, err := NewLocalLeaseSet2(dest)
	if err != nil {
		t.Fatal(err)
	}
	source.leases = []foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(12), TunnelID: 1231874745, EndDate: now + 600_000},
	}
	restarted, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local2Restart, Database: localDB, Sender: sender,
		InboundLeases: source, Sign: dest.Sign,
		Now:            func() uint64 { return now },
		Random:         func() uint32 { return seq.Add(1) },
		FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if sent, err := restarted.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("restarted Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	ls2, ok := localDB.LeaseSet2(dest.Hash())
	if !ok || ls2.Header.Published != wantPublished+1 {
		t.Fatalf("restarted localDB Published = %d (ok=%t), want %d", ls2.Header.Published, ok, wantPublished+1)
	}
	if ids := collectLease2IDs(t, ls2); len(ids) != 1 || ids[0] != 1231874745 {
		t.Fatalf("restarted leases = %v, want [1231874745]", ids)
	}
}

func TestLeaseSet2PublisherMonotonicBoundariesAndShortLivedPruning(t *testing.T) {
	t.Run("advance cap defers until clock catches up", func(t *testing.T) {
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		addRequestTestFloodfill(db, requestTestHash(3))
		now := uint64(1_750_000_000_000)
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: now + 600_000},
		}}
		sender := new(publisherSender)
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, Sender: sender,
			InboundLeases: source, Sign: dest.Sign,
			Now:            func() uint64 { return now },
			Random:         func() uint32 { return 7 },
			FloodfillLimit: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()

		// Initial publish (nowSec) + 15 monotonic bumps (+1..+15).
		const maxAdvanceSec = uint64((LeaseSetClockFudgeMillis / 1000) / 4)
		for step := range maxAdvanceSec + 1 {
			source.leases = []foundation.NetworkDatabaseLease{
				{Gateway: requestTestHash(4), TunnelID: uint32(step + 1), EndDate: now + 600_000},
			}
			if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
				t.Fatalf("step %d Maintain() = (%d, %v), want (1, nil)", step, sent, err)
			}
		}
		ls2, ok := db.LeaseSet2(dest.Hash())
		if !ok || ls2.Header.Published != uint32(now/1000+maxAdvanceSec) {
			t.Fatalf("capped Published = %d (ok=%t), want %d", ls2.Header.Published, ok, now/1000+maxAdvanceSec)
		}

		// Next change within the same second exceeds advance cap -> deferred cleanly.
		source.leases = []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 999, EndDate: now + 600_000},
		}
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
			t.Fatalf("deferred Maintain() = (%d, %v), want (0, nil)", sent, err)
		}
		ls2, _ = db.LeaseSet2(dest.Hash())
		if ids := collectLease2IDs(t, ls2); len(ids) != 1 || ids[0] == 999 {
			t.Fatalf("deferred change unexpectedly published: %v", ids)
		}

		// Advancing clock by 1 second frees 1 second of advance budget -> deferred update publishes immediately.
		now += 1_000
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("recovery Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		ls2, _ = db.LeaseSet2(dest.Hash())
		if ls2.Header.Published != uint32(now/1000+maxAdvanceSec) {
			t.Fatalf("recovered Published = %d, want %d", ls2.Header.Published, now/1000+maxAdvanceSec)
		}
		if ids := collectLease2IDs(t, ls2); len(ids) != 1 || ids[0] != 999 {
			t.Fatalf("recovered leases = %v, want [999]", ids)
		}
	})

	t.Run("short-lived leases pruned without cascading bumps", func(t *testing.T) {
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		addRequestTestFloodfill(db, requestTestHash(3))
		now := uint64(1_750_000_000_000)
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: now + 1_000}, // expires at nowSec+1
			{Gateway: requestTestHash(5), TunnelID: 2, EndDate: now + 2_000}, // expires at nowSec+2
		}}
		signCalls := 0
		sender := new(publisherSender)
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, Sender: sender,
			InboundLeases: source,
			Sign: func(msg []byte) ([]byte, error) {
				signCalls++
				return dest.Sign(msg)
			},
			Now:            func() uint64 { return now },
			Random:         func() uint32 { return 7 },
			FloodfillLimit: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()

		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("initial Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		// Add a third long-lived lease 100ms later; monotonic publishSec=nowSec+1 must prune lease 1 cleanly.
		now += 100
		source.leases = append(source.leases, foundation.NetworkDatabaseLease{
			Gateway: requestTestHash(6), TunnelID: 3, EndDate: now + 600_000,
		})
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("same-second update Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		ls2, _ := db.LeaseSet2(dest.Hash())
		if ids := collectLease2IDs(t, ls2); len(ids) != 2 || ids[0] != 2 || ids[1] != 3 {
			t.Fatalf("pruned leases = %v, want [2 3]", ids)
		}
		if signCalls != 2 {
			t.Fatalf("signCalls = %d, want 2", signCalls)
		}

		// Subsequent unchanged ticks in the same second must NOT re-sign or cascade-prune lease 2.
		for range 5 {
			now += 10
			if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
				t.Fatalf("unchanged tick Maintain() = (%d, %v), want (0, nil)", sent, err)
			}
		}
		if signCalls != 2 {
			t.Fatalf("unchanged ticks triggered spurious re-signs: signCalls = %d, want 2", signCalls)
		}
		ls2, _ = db.LeaseSet2(dest.Hash())
		if ids := collectLease2IDs(t, ls2); len(ids) != 2 || ids[0] != 2 || ids[1] != 3 {
			t.Fatalf("leases after unchanged ticks = %v, want [2 3]", ids)
		}

		// Adding only a short-lived lease expiring at publishSec (nowSec+2) when all
		// existing leases outlive publishSec leaves effective leases equal to p.leases
		// after pruning -> must skip re-signing and bump.
		source.leases = []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(5), TunnelID: 2, EndDate: now + 10_000},
			{Gateway: requestTestHash(6), TunnelID: 3, EndDate: now + 600_000},
		}
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("refresh Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		ls2, _ = db.LeaseSet2(dest.Hash())
		signCallsBeforeNoop := signCalls
		source.leases = append(source.leases, foundation.NetworkDatabaseLease{
			Gateway: requestTestHash(7), TunnelID: 4, EndDate: uint64(ls2.Header.Published+1) * 1000,
		})
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
			t.Fatalf("short-lived-only addition Maintain() = (%d, %v), want (0, nil)", sent, err)
		}
		if signCalls != signCallsBeforeNoop {
			t.Fatalf("short-lived-only addition re-signed: signCalls = %d, want %d", signCalls, signCallsBeforeNoop)
		}
		ls2After, _ := db.LeaseSet2(dest.Hash())
		if ls2After.Header.Published != ls2.Header.Published {
			t.Fatalf("short-lived-only addition bumped Published from %d to %d", ls2.Header.Published, ls2After.Header.Published)
		}
	})

	t.Run("offline-signed LS2 defers instead of erroring at offline expiry", func(t *testing.T) {
		offlineExpires := uint32(4_000_000_000)
		dest := offlineTestDestination(t, offlineExpires)
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		addRequestTestFloodfill(db, requestTestHash(3))
		now := uint64(offlineExpires-1)*1000 + 100
		// Use realistic 10-minute tunnel leases extending past offlineExpires so
		// filterLiveLeaseSet2LeasesAtSec passes and canAdvanceLeaseSet2PublishSec's
		// OfflineExpires guard is the binding check.
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: uint64(offlineExpires)*1000 + 600_000},
		}}
		sender := new(publisherSender)
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, Sender: sender,
			InboundLeases: source, Sign: dest.Sign,
			Now:            func() uint64 { return now },
			Random:         func() uint32 { return 7 },
			FloodfillLimit: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()

		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("initial offline Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		now += 100
		source.leases = []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(5), TunnelID: 2, EndDate: uint64(offlineExpires)*1000 + 600_000},
		}
		// Bumping to offlineExpires would violate Published < offline.Expires; must defer cleanly.
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
			t.Fatalf("offline-boundary Maintain() = (%d, %v), want (0, nil)", sent, err)
		}
		ls2, ok := db.LeaseSet2(dest.Hash())
		if !ok || ls2.Header.Published != offlineExpires-1 {
			t.Fatalf("after deferral LS2 = (ok=%t, published=%d), want (true, %d)", ok, ls2.Header.Published, offlineExpires-1)
		}
		if ids := collectLease2IDs(t, ls2); len(ids) != 1 || ids[0] != 1 {
			t.Fatalf("after deferral leases = %v, want [1]", ids)
		}
		// Once wall clock reaches offlineExpires, leaseSet2ExpiresAt caps expiry and withdraws cleanly.
		now = uint64(offlineExpires) * 1000
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
			t.Fatalf("at-offline-expiry Maintain() = (%d, %v), want (0, nil)", sent, err)
		}
		if publisher.HasLocalLeaseSet() {
			t.Fatal("HasLocalLeaseSet() = true at offline expiry, want false")
		}
	})

	t.Run("epoch zero second still advances monotonically via hasLastPublished", func(t *testing.T) {
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		addRequestTestFloodfill(db, requestTestHash(3))
		now := uint64(0)
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: 600_000},
		}}
		sender := new(publisherSender)
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, Sender: sender,
			InboundLeases: source, Sign: dest.Sign,
			Now:            func() uint64 { return now },
			Random:         func() uint32 { return 7 },
			FloodfillLimit: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()

		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("epoch-0 gen1 Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		ls2, ok := db.LeaseSet2(dest.Hash())
		if !ok || ls2.Header.Published != 0 {
			t.Fatalf("epoch-0 gen1 Published = %d (ok=%t), want 0", ls2.Header.Published, ok)
		}
		// Remove gen1 and clear localLastPublished so hasLastPublished (and not DB
		// fallback) is strictly the binding guard.
		db.RemoveLocalLeaseSet(dest.Hash())
		db.leasesMu.Lock()
		delete(db.localLastPublished, dest.Hash())
		db.leasesMu.Unlock()
		now = 250
		source.leases = []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(5), TunnelID: 2, EndDate: 600_000},
		}
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("epoch-0 gen2 Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		ls2, ok = db.LeaseSet2(dest.Hash())
		if !ok || ls2.Header.Published != 1 {
			t.Fatalf("epoch-0 gen2 Published = %d (ok=%t), want 1", ls2.Header.Published, ok)
		}
		if ids := collectLease2IDs(t, ls2); len(ids) != 1 || ids[0] != 2 {
			t.Fatalf("epoch-0 gen2 leases = %v, want [2]", ids)
		}
	})

	t.Run("uint32 max Published boundary defers cleanly", func(t *testing.T) {
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		addRequestTestFloodfill(db, requestTestHash(3))
		maxSec := uint64(^uint32(0))
		now := (maxSec-1)*1000 + 100
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: maxSec * 1000},
		}}
		sender := new(publisherSender)
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, Sender: sender,
			InboundLeases: source, Sign: dest.Sign,
			Now:            func() uint64 { return now },
			Random:         func() uint32 { return 7 },
			FloodfillLimit: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()

		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("maxSec-1 gen1 Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		now += 100
		source.leases = []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(5), TunnelID: 2, EndDate: (maxSec + 600) * 1000},
		}
		// Bumping to ^uint32(0) leaves no valid uint32 lease EndDate > Published -> defer cleanly.
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
			t.Fatalf("uint32-max Maintain() = (%d, %v), want (0, nil)", sent, err)
		}
	})
}

func TestLeaseSet2PublisherLocalEvictionReAdmitsWithoutReSignOrFloodfillPush(t *testing.T) {
	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	local2, err := NewLocalLeaseSet2(dest)
	if err != nil {
		t.Fatal(err)
	}
	db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
	addRequestTestFloodfill(db, requestTestHash(3))
	now := uint64(1_750_000_000_000)
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(4), TunnelID: 11, EndDate: now + 600_000},
	}}
	signCalls := 0
	sender := new(publisherSender)
	var seq atomic.Uint32
	seq.Store(1)
	registry := NewPublicationTokenRegistry(func() uint64 { return now }, func() uint32 { return seq.Add(1) })
	defer registry.Close()
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local2, Database: db, Sender: sender,
		InboundLeases: source,
		Sign: func(msg []byte) ([]byte, error) {
			signCalls++
			return dest.Sign(msg)
		},
		Now:            func() uint64 { return now },
		Random:         func() uint32 { return seq.Add(1) },
		FloodfillLimit: 1,
		Registry:       registry,
		ReplyPath:      publicationTestRoute{gateway: requestTestHash(8)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()

	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("initial Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	store1, err := foundation.I2NPParseDatabaseStore(sender.published[0].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: store1.ReplyToken, Timestamp: now}) || !publisher.Confirmed() {
		t.Fatal("initial generation did not confirm")
	}
	_, origWire, ok := db.StoredLeaseSet(dest.Hash())
	if !ok {
		t.Fatal("initial LeaseSet2 missing from local DB")
	}

	// Simulate clearing local SubDB entry directly; next tick with unchanged leases must
	// restore the exact cached payload locally with zero re-signs, zero Published bump,
	// zero remote floodfill push, and preserved confirmation.
	db.RemoveLocalLeaseSet(dest.Hash())
	if _, _, exists := db.StoredLeaseSet(dest.Hash()); exists {
		t.Fatal("failed to remove LeaseSet2 from local SubDB")
	}

	now += 10
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
		t.Fatalf("post-eviction Maintain() = (%d, %v), want (0, nil)", sent, err)
	}
	if signCalls != 1 {
		t.Fatalf("local eviction triggered re-sign: signCalls = %d, want 1", signCalls)
	}
	if len(sender.published) != 1 {
		t.Fatalf("local eviction triggered remote floodfill push: sends = %d, want 1", len(sender.published))
	}
	if !publisher.Confirmed() {
		t.Fatal("local eviction cleared active floodfill confirmation")
	}
	_, restoredWire, ok := db.StoredLeaseSet(dest.Hash())
	if !ok || !bytes.Equal(restoredWire, origWire) {
		t.Fatal("local eviction did not restore identical cached LeaseSet2 wire bytes")
	}
	// Local admission and re-admission stay in localLeases and must never leak into
	// StoredPublishedLeaseSet (preventing lookup leaks and eviction-reappearance oracles).
	if _, _, leaked := db.StoredPublishedLeaseSet(dest.Hash(), now); leaked {
		t.Fatal("local LeaseSet2 admission leaked to StoredPublishedLeaseSet")
	}

	// Publish gen2 (newer Published), then verify an attacker pushing stale gen1 into the
	// public SubDB neither promotes gen2 nor disturbs local SubDB gen2.
	now += 10
	source.leases = []foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(5), TunnelID: 22, EndDate: now + 600_000},
	}
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("gen2 Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	store2, err := foundation.I2NPParseDatabaseStore(sender.published[1].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: store2.ReplyToken, Timestamp: now}) || !publisher.Confirmed() {
		t.Fatal("gen2 did not confirm")
	}
	_, gen2Wire, ok := db.StoredLeaseSet(dest.Hash())
	if !ok {
		t.Fatal("gen2 missing from local DB")
	}
	staleReplay := foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: origWire}
	if err := db.HandleDatabaseStore(staleReplay, true, now); err != nil {
		t.Fatalf("stale replay store: %v", err)
	}
	// Public SubDB serves only gen1 (never promoting local gen2), and local SubDB stays gen2.
	if _, pubWire, ok := db.StoredPublishedLeaseSet(dest.Hash(), now); !ok || !bytes.Equal(pubWire, origWire) {
		t.Fatal("stale public store promoted local gen2 or failed to store gen1")
	}
	signCallsBeforeReplay := signCalls
	sendsBeforeReplay := len(sender.published)
	now += 10
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
		t.Fatalf("post-stale-replay Maintain() = (%d, %v), want (0, nil)", sent, err)
	}
	if signCalls != signCallsBeforeReplay || len(sender.published) != sendsBeforeReplay {
		t.Fatalf("stale replay triggered re-sign (%d!=%d) or push (%d!=%d)", signCalls, signCallsBeforeReplay, len(sender.published), sendsBeforeReplay)
	}
	_, afterReplayWire, ok := db.StoredLeaseSet(dest.Hash())
	if !ok || !bytes.Equal(afterReplayWire, gen2Wire) {
		t.Fatal("local SubDB gen2 was disturbed by stale public replay")
	}
	// Public SubDB must STILL serve gen1 (no vanishing side channel).
	if _, pubWire, ok := db.StoredPublishedLeaseSet(dest.Hash(), now); !ok || !bytes.Equal(pubWire, origWire) {
		t.Fatal("Maintain caused public SubDB gen1 to vanish")
	}

	// Clearing local SubDB coinciding with a short-lived-only addition must restore gen2
	// locally with zero re-signs, zero Published bump, and zero remote pushes.
	db.RemoveLocalLeaseSet(dest.Hash())
	ls2Gen2, _ := foundation.NetworkDatabaseParseLeaseSet2(gen2Wire)
	source.leases = append(source.leases, foundation.NetworkDatabaseLease{
		Gateway: requestTestHash(6), TunnelID: 33, EndDate: uint64(ls2Gen2.Header.Published+1) * 1000,
	})
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
		t.Fatalf("eviction+short-lived Maintain() = (%d, %v), want (0, nil)", sent, err)
	}
	if signCalls != signCallsBeforeReplay || len(sender.published) != sendsBeforeReplay {
		t.Fatalf("eviction+short-lived triggered re-sign (%d!=%d) or push (%d!=%d)", signCalls, signCallsBeforeReplay, len(sender.published), sendsBeforeReplay)
	}
	if !publisher.HasLocalLeaseSet() || !publisher.Confirmed() {
		t.Fatalf("eviction+short-lived cleared localStored (%t) or Confirmed (%t)", publisher.HasLocalLeaseSet(), publisher.Confirmed())
	}
	if _, restoredAfterShort, ok := db.StoredLeaseSet(dest.Hash()); !ok || !bytes.Equal(restoredAfterShort, gen2Wire) {
		t.Fatal("eviction+short-lived did not restore gen2 locally")
	}
}

func TestLeaseSet2PublisherConfirmedAndLocalOnlyMonotonicBehavior(t *testing.T) {
	t.Run("confirmed mode retires prior tokens on bump and preserves confirmation on deferral", func(t *testing.T) {
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		addRequestTestFloodfill(db, requestTestHash(3))
		now := uint64(1_750_000_000_000)
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: now + 600_000},
		}}
		sender := new(publisherSender)
		var seq atomic.Uint32
		seq.Store(10)
		registry := NewPublicationTokenRegistry(func() uint64 { return now }, func() uint32 { return seq.Add(1) })
		defer registry.Close()
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, Sender: sender,
			InboundLeases: source, Sign: dest.Sign,
			Now:            func() uint64 { return now },
			Random:         func() uint32 { return seq.Add(1) },
			FloodfillLimit: 1,
			Registry:       registry,
			ReplyPath:      publicationTestRoute{gateway: requestTestHash(8)},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()

		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("gen1 Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		gen1Store, err := foundation.I2NPParseDatabaseStore(sender.published[0].message.Payload)
		if err != nil {
			t.Fatal(err)
		}

		// Same-second replacement must retire gen1's pending token and dispatch gen2.
		now += 10
		source.leases = []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(5), TunnelID: 2, EndDate: now + 600_000},
		}
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("gen2 Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		if registry.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: gen1Store.ReplyToken, Timestamp: now}) {
			t.Fatal("retired gen1 token accepted after same-second replacement")
		}
		if publisher.Confirmed() {
			t.Fatal("publisher reported Confirmed() before gen2 ACK")
		}
		gen2Store, err := foundation.I2NPParseDatabaseStore(sender.published[1].message.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if !registry.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: gen2Store.ReplyToken, Timestamp: now}) || !publisher.Confirmed() {
			t.Fatal("gen2 ACK did not confirm publication")
		}

		// Exhaust remaining advance budget and confirm the capped generation.
		const maxAdvanceSec = uint64((LeaseSetClockFudgeMillis / 1000) / 4)
		for step := uint64(2); step <= maxAdvanceSec; step++ {
			source.leases = []foundation.NetworkDatabaseLease{
				{Gateway: requestTestHash(5), TunnelID: uint32(step + 1), EndDate: now + 600_000},
			}
			if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
				t.Fatalf("cap step %d Maintain() = (%d, %v), want (1, nil)", step, sent, err)
			}
		}
		cappedStore, err := foundation.I2NPParseDatabaseStore(sender.published[len(sender.published)-1].message.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if !registry.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: cappedStore.ReplyToken, Timestamp: now}) || !publisher.Confirmed() {
			t.Fatal("capped generation did not confirm")
		}
		sendsBeforeDefer := len(sender.published)

		// Deferral past cap coinciding with local SubDB removal must restore the prior
		// cached payload locally and preserve both HasLocalLeaseSet() and Confirmed().
		_, cappedWire, ok := db.StoredLeaseSet(dest.Hash())
		if !ok {
			t.Fatal("capped generation missing from local DB")
		}
		db.RemoveLocalLeaseSet(dest.Hash())
		source.leases = []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(6), TunnelID: 999, EndDate: now + 600_000},
		}
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
			t.Fatalf("deferred confirmed Maintain() = (%d, %v), want (0, nil)", sent, err)
		}
		if !publisher.Confirmed() || !publisher.HasLocalLeaseSet() || len(sender.published) != sendsBeforeDefer {
			t.Fatalf("deferral altered confirmed (%t), localStored (%t), or sends (%d != %d)", publisher.Confirmed(), publisher.HasLocalLeaseSet(), len(sender.published), sendsBeforeDefer)
		}
		if _, restoredWire, ok := db.StoredLeaseSet(dest.Hash()); !ok || !bytes.Equal(restoredWire, cappedWire) {
			t.Fatal("eviction+deferral did not restore cached LeaseSet2 locally")
		}
	})

	t.Run("LocalOnly deferral does not invoke OnConfirmed", func(t *testing.T) {
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		now := uint64(1_750_000_000_000)
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: now + 600_000},
		}}
		confirmedCalls := 0
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, InboundLeases: source, Sign: dest.Sign,
			Now:       func() uint64 { return now },
			Random:    func() uint32 { return 7 },
			LocalOnly: true,
			OnConfirmed: func() {
				confirmedCalls++
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()

		const maxAdvanceSec = uint64((LeaseSetClockFudgeMillis / 1000) / 4)
		for step := range maxAdvanceSec + 1 {
			source.leases = []foundation.NetworkDatabaseLease{
				{Gateway: requestTestHash(4), TunnelID: uint32(step + 1), EndDate: now + 600_000},
			}
			if _, err := publisher.Maintain(t.Context()); err != nil {
				t.Fatalf("LocalOnly step %d Maintain() = %v", step, err)
			}
		}
		wantCalls := int(maxAdvanceSec + 1)
		if confirmedCalls != wantCalls {
			t.Fatalf("OnConfirmed calls = %d, want %d", confirmedCalls, wantCalls)
		}
		// Next change past cap defers -> must NOT invoke OnConfirmed.
		source.leases = []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 999, EndDate: now + 600_000},
		}
		if _, err := publisher.Maintain(t.Context()); err != nil {
			t.Fatalf("LocalOnly deferred Maintain() = %v", err)
		}
		if confirmedCalls != wantCalls {
			t.Fatalf("LocalOnly deferral invoked OnConfirmed: got %d, want %d", confirmedCalls, wantCalls)
		}
	})

	t.Run("LocalOnly OnConfirmed can re-enter Maintain without deadlocking opGate", func(t *testing.T) {
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		now := uint64(1_750_000_000_000)
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: now + 600_000},
		}}
		var publisher *LeaseSetPublisher
		reentered := false
		publisher, err = NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, InboundLeases: source, Sign: dest.Sign,
			Now:       func() uint64 { return now },
			Random:    func() uint32 { return 7 },
			LocalOnly: true,
			OnConfirmed: func() {
				if reentered {
					return
				}
				reentered = true
				if _, err := publisher.Maintain(t.Context()); err != nil {
					t.Errorf("reentrant Maintain() = %v", err)
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()
		if _, err := publisher.Maintain(t.Context()); err != nil {
			t.Fatalf("Maintain() = %v", err)
		}
		if !reentered {
			t.Fatal("OnConfirmed callback did not execute")
		}
	})

	t.Run("legacy LocalLeaseSet adding shorter-lived lease does not spin re-signs", func(t *testing.T) {
		identity, private := ed25519Identity(t)
		local, err := NewLocalLeaseSet(identity)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		addRequestTestFloodfill(db, requestTestHash(3))
		now := uint64(1_750_000_000_000)
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: now + 600_000},
		}}
		signCalls := 0
		sender := new(publisherSender)
		signingKey, _ := identity.SigningKeyParts()
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local: local, Database: db, InboundLeases: source, Sender: sender,
			EncryptionKey: make([]byte, 256), SigningKey: signingKey,
			Sign: func(unsigned []byte) ([]byte, error) {
				signCalls++
				return ed25519.Sign(private, unsigned), nil
			},
			Now: func() uint64 { return now }, Random: func() uint32 { return 1 },
			FloodfillLimit: 1, RepublishBefore: 1_000,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()

		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("gen1 Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		// Add a shorter-lived lease (lower earliest EndDate); local SubDB admits authoritatively
		// so subsequent unchanged ticks must not enter an infinite re-sign/push loop.
		now += 100
		source.leases = append(source.leases, foundation.NetworkDatabaseLease{
			Gateway: requestTestHash(5), TunnelID: 2, EndDate: now + 300_000,
		})
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("gen2 Maintain() = (%d, %v), want (1, nil)", sent, err)
		}
		if signCalls != 2 || len(sender.published) != 2 {
			t.Fatalf("after gen2: signCalls=%d sends=%d, want 2/2", signCalls, len(sender.published))
		}
		for range 5 {
			now += 100
			if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
				t.Fatalf("unchanged legacy tick Maintain() = (%d, %v), want (0, nil)", sent, err)
			}
		}
		if signCalls != 2 || len(sender.published) != 2 {
			t.Fatalf("legacy shorter-lived lease spun re-signs: signCalls=%d sends=%d, want 2/2", signCalls, len(sender.published))
		}
	})

	t.Run("remote future-Published LS2 in publishedLeases cannot steer or stall local Published", func(t *testing.T) {
		dest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
		addRequestTestFloodfill(db, requestTestHash(3))
		now := uint64(1_750_000_000_000)

		// Attacker injects a valid signed LS2 for dest with Published = now + 40s
		// (e.g., from a multi-homed peer with skew) into publishedLeases.
		foreignLS2, err := NewLocalLeaseSet2(dest)
		if err != nil {
			t.Fatal(err)
		}
		if err := foreignLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(9), TunnelID: 99, EndDate: now + 600_000},
		}); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n, err := foreignLS2.MarshalTo(raw, now+40_000, dest.Sign)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
			Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n],
		}, true, now); err != nil {
			t.Fatalf("inject publishedLeases record: %v", err)
		}

		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: now + 600_000},
		}}
		sender := new(publisherSender)
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, Sender: sender,
			InboundLeases: source, Sign: dest.Sign,
			Now: func() uint64 { return now }, Random: func() uint32 { return 7 },
			FloodfillLimit: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()

		// Local publisher must ignore publishedLeases and publish immediately at now/1000
		// (neither jumping to now+41s nor stalling on the 15s advance cap).
		if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
			t.Fatalf("Maintain() with future publishedLeases = (%d, %v), want (1, nil)", sent, err)
		}
		_, localWire, ok := db.StoredLocalLeaseSet(dest.Hash())
		if !ok {
			t.Fatal("missing local SubDB LeaseSet2")
		}
		parsed, err := foundation.NetworkDatabaseParseLeaseSet2(localWire)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Header.Published != uint32(now/1000) {
			t.Fatalf("local Published = %d, want %d (must not be steered by publishedLeases)", parsed.Header.Published, now/1000)
		}
	})
}

func TestLeaseSetPublisherPublishToLocalFloodfillOptIn(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	runCase := func(t *testing.T, localOnly, publishToLocalFF bool) (inLocal, inPublished bool) {
		t.Helper()
		db := NewDatabase(requestTestHash(1), DefaultBucketCapacity)
		addRequestTestFloodfill(db, requestTestHash(2))
		dest, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer dest.ReleaseSensitive()
		local2, err := NewLocalLeaseSet2WithTypes(dest, nil)
		if err != nil {
			t.Fatal(err)
		}
		source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(4), TunnelID: 1, EndDate: now + 600_000},
		}}
		sender := new(publisherSender)
		publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
			Local2: local2, Database: db, Sender: sender,
			InboundLeases: source, Sign: dest.Sign,
			Now: func() uint64 { return now }, Random: func() uint32 { return 7 },
			FloodfillLimit:          1,
			LocalOnly:               localOnly,
			PublishToLocalFloodfill: publishToLocalFF,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer publisher.Close()
		if _, err := publisher.Maintain(t.Context()); err != nil {
			t.Fatalf("Maintain() = %v", err)
		}
		_, _, inLocal = db.StoredLocalLeaseSet(dest.Hash())
		_, _, inPublished = db.StoredPublishedLeaseSet(dest.Hash(), now)
		return inLocal, inPublished
	}

	if inLocal, inPub := runCase(t, false, false); !inLocal || inPub {
		t.Fatalf("default opt-out: inLocal=%t inPublished=%t, want true/false", inLocal, inPub)
	}
	if inLocal, inPub := runCase(t, false, true); !inLocal || !inPub {
		t.Fatalf("opt-in PublishToLocalFloodfill: inLocal=%t inPublished=%t, want true/true", inLocal, inPub)
	}
	if inLocal, inPub := runCase(t, true, true); !inLocal || inPub {
		t.Fatalf("LocalOnly must override PublishToLocalFloodfill: inLocal=%t inPublished=%t, want true/false", inLocal, inPub)
	}

	// Verify matchesCurrentDB detects eviction from publishedLeases when
	// PublishToLocalFloodfill is enabled and restores publishedLeases without
	// re-signing or bumping Published.
	db := NewDatabase(requestTestHash(1), DefaultBucketCapacity)
	addRequestTestFloodfill(db, requestTestHash(2))
	dest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	local2, err := NewLocalLeaseSet2WithTypes(dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	source := &publisherLeaseSource{leases: []foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(4), TunnelID: 1, EndDate: now + 600_000},
	}}
	signCount := 0
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local2, Database: db, Sender: new(publisherSender),
		InboundLeases: source,
		Sign: func(data []byte) ([]byte, error) {
			signCount++
			return dest.Sign(data)
		},
		Now: func() uint64 { return now }, Random: func() uint32 { return 7 },
		FloodfillLimit:          1,
		PublishToLocalFloodfill: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()
	if _, err := publisher.Maintain(t.Context()); err != nil {
		t.Fatalf("initial Maintain() = %v", err)
	}
	if signCount != 1 {
		t.Fatalf("initial signCount = %d, want 1", signCount)
	}
	// Evict only publishedLeases entry while keeping localLeases intact.
	db.leasesMu.Lock()
	if slot, ok := db.publishedLeases.leases[dest.Hash()]; ok {
		db.publishedLeases.removeSlotLocked(slot)
	}
	db.leasesMu.Unlock()
	if _, _, ok := db.StoredPublishedLeaseSet(dest.Hash(), now); ok {
		t.Fatal("failed to evict publishedLeases entry for test")
	}
	if _, err := publisher.Maintain(t.Context()); err != nil {
		t.Fatalf("restore Maintain() = %v", err)
	}
	if signCount != 1 {
		t.Fatalf("restore Maintain() re-signed payload: signCount=%d, want 1", signCount)
	}
	if _, _, ok := db.StoredPublishedLeaseSet(dest.Hash(), now); !ok {
		t.Fatal("restore Maintain() did not re-mirror evicted publishedLeases entry")
	}

	// Verify PublishedLeaseSetCurrent also detects a stale older generation
	// pushed into publishedLeases after eviction and re-mirrors the current
	// local generation without re-signing.
	staleNow := now - 5_000
	staleLocal, err := NewLocalLeaseSet2WithTypes(dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := staleLocal.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(4), TunnelID: 99, EndDate: staleNow + 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	staleRaw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	staleN, err := staleLocal.MarshalTo(staleRaw, staleNow, dest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	db.leasesMu.Lock()
	if slot, ok := db.publishedLeases.leases[dest.Hash()]; ok {
		db.publishedLeases.removeSlotLocked(slot)
	}
	db.leasesMu.Unlock()
	if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{Key: dest.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: staleRaw[:staleN]}, true, now); err != nil {
		t.Fatalf("seed stale gen1 into publishedLeases: %v", err)
	}
	if _, err := publisher.Maintain(t.Context()); err != nil {
		t.Fatalf("stale-restore Maintain() = %v", err)
	}
	if signCount != 1 {
		t.Fatalf("stale-restore Maintain() re-signed payload: signCount=%d, want 1", signCount)
	}
	_, pubWire, ok := db.StoredPublishedLeaseSet(dest.Hash(), now)
	if !ok {
		t.Fatal("missing publishedLeases entry after stale-restore Maintain()")
	}
	pubParsed, err := foundation.NetworkDatabaseParseLeaseSet2(pubWire)
	if err != nil {
		t.Fatal(err)
	}
	if pubParsed.Header.Published != uint32(now/1000) {
		t.Fatalf("publishedLeases Published = %d, want current %d", pubParsed.Header.Published, now/1000)
	}
}

type lockOrderProbingSender struct {
	eligible func(RouterRef) bool
	sent     []foundation.I2NPMessage
}

func (s *lockOrderProbingSender) Send(_ context.Context, _ RouterRef, msg foundation.I2NPMessage) error {
	s.sent = append(s.sent, msg)
	return nil
}

func (s *lockOrderProbingSender) Eligible(ref RouterRef) bool {
	if s.eligible != nil {
		return s.eligible(ref)
	}
	return true
}

func TestLeaseSetPublisherLockOrderFreedom(t *testing.T) {
	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	local2, err := NewLocalLeaseSet2WithTypes(dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	db := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
	addRequestTestFloodfill(db, requestTestHash(3))
	now := uint64(1_750_000_000_000)
	var seq atomic.Uint32
	seq.Store(1)

	var publisher *LeaseSetPublisher
	eligibleCalls := 0
	sender := &lockOrderProbingSender{
		eligible: func(RouterRef) bool {
			eligibleCalls++
			// Calling Confirmed() acquires LeaseSetPublisher.mu -> confirmedPublication.mu.
			// If snapshotTargets still held confirmedPublication.mu, this would deadlock.
			_ = publisher.Confirmed()
			return true
		},
	}
	publisher, err = NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local2, Database: db, Sender: sender,
		InboundLeases: InboundLeaseSourceFunc(func(uint64) []foundation.NetworkDatabaseLease {
			return []foundation.NetworkDatabaseLease{{Gateway: requestTestHash(5), TunnelID: 11, EndDate: now + 600_000}}
		}),
		Sign:           dest.Sign,
		ReplyPath:      publicationTestRoute{gateway: requestTestHash(9)},
		Now:            func() uint64 { return now },
		Random:         func() uint32 { return seq.Add(1) },
		FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// NeedsInitialConfirmation must remain lock-free so callers holding
	// PairedPoolMaintainer.lifecycleMu never nest LeaseSetPublisher.mu.
	publisher.mu.Lock()
	needsBefore := publisher.NeedsInitialConfirmation()
	publisher.mu.Unlock()
	if !needsBefore {
		t.Fatal("NeedsInitialConfirmation() = false before first confirmation, want true")
	}

	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	if eligibleCalls == 0 {
		t.Fatal("snapshotTargets did not invoke sender.Eligible")
	}
	store, err := foundation.I2NPParseDatabaseStore(sender.sent[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: store.ReplyToken, Timestamp: now}) {
		t.Fatal("HandleDeliveryStatus did not confirm publication")
	}
	publisher.mu.Lock()
	needsAfter := publisher.NeedsInitialConfirmation()
	publisher.mu.Unlock()
	if needsAfter {
		t.Fatal("NeedsInitialConfirmation() = true after confirmation, want false")
	}

	publisher.Close()
	publisher.mu.Lock()
	needsClosed := publisher.NeedsInitialConfirmation()
	publisher.mu.Unlock()
	if needsClosed {
		t.Fatal("NeedsInitialConfirmation() = true after Close, want false")
	}

	// Nil receiver guards on HandleDeliveryStatus and confirmedPublication.handle.
	var nilPublisher *LeaseSetPublisher
	if nilPublisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: 1}) {
		t.Fatal("nil LeaseSetPublisher.HandleDeliveryStatus returned true")
	}
	var nilConfirmed *confirmedPublication
	if nilConfirmed.handle(foundation.I2NPDeliveryStatusMessage{MessageID: 1}) {
		t.Fatal("nil confirmedPublication.handle returned true")
	}

	// LocalOnly publisher: lock-free NeedsInitialConfirmation before store, after
	// store, and after Close while holding publisher.mu.
	localDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer localDest.ReleaseSensitive()
	localOnlyLS2, err := NewLocalLeaseSet2WithTypes(localDest, nil)
	if err != nil {
		t.Fatal(err)
	}
	localOnlyPub, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: localOnlyLS2, Database: db, LocalOnly: true,
		InboundLeases: InboundLeaseSourceFunc(func(uint64) []foundation.NetworkDatabaseLease {
			return []foundation.NetworkDatabaseLease{{Gateway: requestTestHash(6), TunnelID: 12, EndDate: now + 600_000}}
		}),
		Sign:   localDest.Sign,
		Now:    func() uint64 { return now },
		Random: func() uint32 { return seq.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	localOnlyPub.mu.Lock()
	localBefore := localOnlyPub.NeedsInitialConfirmation()
	localOnlyPub.mu.Unlock()
	if !localBefore {
		t.Fatal("LocalOnly NeedsInitialConfirmation() = false before Maintain, want true")
	}
	if _, err := localOnlyPub.Maintain(t.Context()); err != nil {
		t.Fatalf("LocalOnly Maintain() = %v", err)
	}
	localOnlyPub.mu.Lock()
	localAfter := localOnlyPub.NeedsInitialConfirmation()
	localOnlyPub.mu.Unlock()
	if localAfter {
		t.Fatal("LocalOnly NeedsInitialConfirmation() = true after Maintain, want false")
	}
	localOnlyPub.Close()
	localOnlyPub.mu.Lock()
	localClosed := localOnlyPub.NeedsInitialConfirmation()
	localOnlyPub.mu.Unlock()
	if localClosed {
		t.Fatal("LocalOnly NeedsInitialConfirmation() = true after Close, want false")
	}

	// Concurrent confirm() during unlocked snapshotTargets: filterUnconfirmedTargets
	// must exclude the newly confirmed target so Maintain never re-sends to it.
	dbConc := NewDatabase(foundation.Hash{2}, DefaultBucketCapacity)
	ffA := requestTestHash(10)
	ffB := requestTestHash(11)
	addRequestTestFloodfill(dbConc, ffA)
	addRequestTestFloodfill(dbConc, ffB)
	var concPub *confirmedPublication
	var injectOnce sync.Once
	concSender := &lockOrderProbingSender{
		eligible: func(ref RouterRef) bool {
			if ref.Hash == ffA {
				injectOnce.Do(func() {
					// Simulate target ffA confirming while snapshotTargets runs unlocked.
					concPub.mu.Lock()
					concPub.confirmedTargets[ffA] = struct{}{}
					concPub.confirmed++
					concPub.mu.Unlock()
				})
			}
			return true
		},
	}
	concPub = newConfirmedPublication(dbConc, concSender, publicationTestRoute{gateway: requestTestHash(9)}, nil, func() uint64 { return now }, func() uint32 { return seq.Add(1) }, dest.Hash(), foundation.I2NPStoreLeaseSet2, []foundation.Hash{ffA}, 2, nil)
	defer concPub.close()
	concPub.replace([]byte{1, 2, 3})
	// Snapshot with unlocked Eligible mutating confirmedTargets[ffA]; ffA is
	// deterministically preferred[0] before filtering, so installed targets must
	// contain only ffB and maintain() must not re-send to ffA.
	if sent, err := concPub.maintain(t.Context(), true); err != nil || sent != 1 {
		t.Fatalf("concurrent-confirm maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	concPub.mu.Lock()
	if len(concPub.targets) != 1 || concPub.targets[0].Hash != ffB {
		got := concPub.targets
		concPub.mu.Unlock()
		t.Fatalf("post-filter targets = %+v, want only ffB", got)
	}
	for _, attempt := range concPub.attempts {
		if attempt.target.Hash == ffA {
			concPub.mu.Unlock()
			t.Fatal("maintain() dispatched duplicate send to target confirmed during unlocked snapshotTargets")
		}
	}
	concPub.mu.Unlock()

	// Concurrent replace() during unlocked snapshotTargets bumps generation so
	// installSnapshotTargets discards the stale snapshot.
	staleSnap := newConfirmedPublication(dbConc, concSender, publicationTestRoute{gateway: requestTestHash(9)}, nil, func() uint64 { return now }, func() uint32 { return seq.Add(1) }, dest.Hash(), foundation.I2NPStoreLeaseSet2, nil, 2, nil)
	defer staleSnap.close()
	staleSnap.replace([]byte{4, 5, 6})
	staleSnap.mu.Lock()
	oldGen := staleSnap.generation
	staleSnap.mu.Unlock()
	staleSnap.replace([]byte{7, 8, 9})
	staleSnap.installSnapshotTargets(oldGen, nil)
	staleSnap.mu.Lock()
	installedStale := staleSnap.targets != nil
	staleSnap.mu.Unlock()
	if installedStale {
		t.Fatal("installSnapshotTargets installed targets from stale generation after replace()")
	}

	// Initial !ok replyPath must reset the snapshot so PreferredTargets[0] is
	// never skipped when the reply tunnel becomes ready, and a mid-batch !ok
	// must restore the unattempted target and stop without re-entering the loop.
	var routeReady atomic.Bool
	var midBatchCalls atomic.Int32
	dynamicRoute := replyPathFunc(func() (foundation.Hash, uint32, bool) {
		if !routeReady.Load() {
			return foundation.Hash{}, 0, false
		}
		if midBatchCalls.Load() > 0 {
			if midBatchCalls.Add(-1) == 0 {
				return foundation.Hash{}, 0, false
			}
		}
		return requestTestHash(9), 42, true
	})
	var sentOrder []foundation.Hash
	orderSender := LeaseSetPublishSenderFunc(func(_ context.Context, ref RouterRef, _ foundation.I2NPMessage) error {
		sentOrder = append(sentOrder, ref.Hash)
		return nil
	})
	rpPub := newConfirmedPublication(dbConc, orderSender, dynamicRoute, nil, func() uint64 { return now }, func() uint32 { return seq.Add(1) }, dest.Hash(), foundation.I2NPStoreLeaseSet2, []foundation.Hash{ffA}, 2, nil)
	defer rpPub.close()
	rpPub.replace([]byte{1, 2, 3})
	for range 3 {
		if sent, err := rpPub.maintain(t.Context(), false); !errors.Is(err, ErrInvalidReplyRoute) || sent != 0 {
			t.Fatalf("unavailable replyPath maintain() = (%d, %v), want (0, ErrInvalidReplyRoute)", sent, err)
		}
	}
	// Once reply path becomes ready (allowing 1 target then failing mid-batch),
	// ffA (PreferredTargets[0]) must be sent first, ffB restored at nextTarget=1,
	// and maintain() must stop cleanly after sending 1 without skipping ffB.
	routeReady.Store(true)
	midBatchCalls.Store(2) // 1st call succeeds (ffA), 2nd call returns !ok (ffB)
	if sent, err := rpPub.maintain(t.Context(), false); !errors.Is(err, ErrInvalidReplyRoute) || sent != 1 {
		t.Fatalf("mid-batch !ok maintain() = (%d, %v), want (1, ErrInvalidReplyRoute)", sent, err)
	}
	if len(sentOrder) != 1 || sentOrder[0] != ffA {
		t.Fatalf("sentOrder after initial !ok = %v, want [%x]", sentOrder, ffA[:4])
	}
	// Next pass with healthy route dispatches the restored ffB without skipping it.
	midBatchCalls.Store(0)
	if sent, err := rpPub.maintain(t.Context(), true); err != nil || sent != 1 {
		t.Fatalf("follow-up maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	if len(sentOrder) != 2 || sentOrder[1] != ffB {
		t.Fatalf("sentOrder after recovery = %v, want [%x %x]", sentOrder, ffA[:4], ffB[:4])
	}
}

type replyPathFunc func() (foundation.Hash, uint32, bool)

func (f replyPathFunc) NetDBReplyPath() (foundation.Hash, uint32, bool) { return f() }

func TestLeaseSetPublisherConfirmedChecksExpiryInvalidateAndOnLocalStored(t *testing.T) {
	db := NewDatabase(requestTestHash(1), DefaultBucketCapacity)
	addRequestTestFloodfill(db, requestTestHash(2))
	dest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer dest.ReleaseSensitive()
	local2, err := NewLocalLeaseSet2WithTypes(dest, nil)
	if err != nil {
		t.Fatal(err)
	}

	var now atomic.Uint64
	now.Store(1_750_000_000_000)
	leaseEnd := now.Load() + 60_000
	leaseID := uint32(11)
	var beforeReadyCalls atomic.Int32
	var localStoredCalls atomic.Int32
	var beforeReadySawLocal atomic.Bool
	var localStoredSawLocal atomic.Bool
	var beforeReadySawConfirmed atomic.Bool
	var localStoredSawConfirmed atomic.Bool
	var confirmedSawLocal atomic.Bool
	var publisher *LeaseSetPublisher
	var seq atomic.Uint32
	seq.Store(16)

	sender := new(publisherSender)
	publisher, err = NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: local2, Database: db, Sender: sender,
		InboundLeases: InboundLeaseSourceFunc(func(uint64) []foundation.NetworkDatabaseLease {
			return []foundation.NetworkDatabaseLease{{Gateway: requestTestHash(4), TunnelID: leaseID, EndDate: leaseEnd}}
		}),
		Sign:           dest.Sign,
		ReplyPath:      publicationTestRoute{gateway: requestTestHash(9)},
		Now:            now.Load,
		Random:         func() uint32 { return seq.Add(1) },
		FloodfillLimit: 1,
		BeforeLocalReady: func() {
			beforeReadyCalls.Add(1)
			if publisher != nil {
				beforeReadySawLocal.Store(publisher.HasLocalLeaseSet())
				beforeReadySawConfirmed.Store(publisher.Confirmed())
			}
		},
		OnLocalStored: func() {
			localStoredCalls.Add(1)
			if publisher != nil {
				localStoredSawLocal.Store(publisher.HasLocalLeaseSet())
				localStoredSawConfirmed.Store(publisher.Confirmed())
			}
		},
		OnConfirmed: func() {
			confirmedSawLocal.Store(localStoredCalls.Load() > 0)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.Close()

	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	if beforeReadyCalls.Load() != 1 || localStoredCalls.Load() != 1 {
		t.Fatalf("callbacks = (before=%d, stored=%d), want (1, 1)", beforeReadyCalls.Load(), localStoredCalls.Load())
	}
	if beforeReadySawLocal.Load() {
		t.Fatal("BeforeLocalReady observed HasLocalLeaseSet() == true before local readiness was published")
	}
	if !localStoredSawLocal.Load() {
		t.Fatal("OnLocalStored observed HasLocalLeaseSet() == false")
	}
	storeMsg, err := foundation.I2NPParseDatabaseStore(sender.published[0].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: storeMsg.ReplyToken, Timestamp: now.Load()}) {
		t.Fatal("HandleDeliveryStatus did not confirm publication")
	}
	if !confirmedSawLocal.Load() {
		t.Fatal("OnConfirmed fired before OnLocalStored")
	}
	if !publisher.Confirmed() {
		t.Fatal("Confirmed() = false immediately after confirmation")
	}

	// Advancing past lease expiry must report Confirmed() == false and
	// HasLocalLeaseSet() == false, and storing a fresh LeaseSet must replace
	// confirmed BEFORE advancing expiresAtAtomic so Confirmed() never flashes
	// true before an ACK for the new generation arrives.
	now.Store(leaseEnd + 1_000)
	if publisher.Confirmed() {
		t.Fatal("Confirmed() = true after LeaseSet expired")
	}
	if publisher.HasLocalLeaseSet() {
		t.Fatal("HasLocalLeaseSet() = true after LeaseSet expired")
	}
	leaseID = 12
	leaseEnd = now.Load() + 60_000
	beforeReadySawConfirmed.Store(false)
	localStoredSawConfirmed.Store(false)
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("post-expiry Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	if beforeReadySawConfirmed.Load() || localStoredSawConfirmed.Load() || publisher.Confirmed() {
		t.Fatalf("Confirmed() flashed true before new generation ACK: before=%t stored=%t now=%t",
			beforeReadySawConfirmed.Load(), localStoredSawConfirmed.Load(), publisher.Confirmed())
	}
	storeMsg2, err := foundation.I2NPParseDatabaseStore(sender.published[1].message.Payload)
	if err != nil {
		t.Fatal(err)
	}

	// InvalidateConfirmation before ACK must advance generation and clear data:
	// the stale pre-invalidation DeliveryStatus must be rejected, and Maintain
	// on unchanged stale leases must not re-publish them.
	publisher.InvalidateConfirmation()
	if publisher.Confirmed() {
		t.Fatal("Confirmed() = true after InvalidateConfirmation")
	}
	if !publisher.NeedsInitialConfirmation() {
		t.Fatal("NeedsInitialConfirmation() = false after InvalidateConfirmation")
	}
	if publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: storeMsg2.ReplyToken, Timestamp: now.Load()}) {
		t.Fatal("stale pre-invalidation DeliveryStatus unexpectedly confirmed")
	}
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 0 {
		t.Fatalf("Maintain() on unchanged stale leases after InvalidateConfirmation = (%d, %v), want (0, nil)", sent, err)
	}
	if len(sender.published) != 2 {
		t.Fatalf("published count after stale Maintain = %d, want 2", len(sender.published))
	}

	// Once replacement inbound leases arrive, Maintain publishes and confirms.
	leaseID = 13
	leaseEnd = now.Load() + 120_000
	if sent, err := publisher.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("replacement Maintain() = (%d, %v), want (1, nil)", sent, err)
	}
	storeMsg3, err := foundation.I2NPParseDatabaseStore(sender.published[2].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !publisher.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: storeMsg3.ReplyToken, Timestamp: now.Load()}) {
		t.Fatal("replacement DeliveryStatus did not confirm")
	}
	if !publisher.Confirmed() {
		t.Fatal("Confirmed() = false after replacement confirmation")
	}

	// LocalOnly (DialOnly) InvalidateConfirmation must clear Confirmed() and
	// re-arm NeedsInitialConfirmation() until leases actually change.
	localOnlyDest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer localOnlyDest.ReleaseSensitive()
	localOnlyLS2, err := NewLocalLeaseSet2WithTypes(localOnlyDest, nil)
	if err != nil {
		t.Fatal(err)
	}
	localOnlyLeaseID := uint32(21)
	localOnlyPub, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: localOnlyLS2, Database: db,
		InboundLeases: InboundLeaseSourceFunc(func(uint64) []foundation.NetworkDatabaseLease {
			return []foundation.NetworkDatabaseLease{{Gateway: requestTestHash(5), TunnelID: localOnlyLeaseID, EndDate: now.Load() + 60_000}}
		}),
		Sign:      localOnlyDest.Sign,
		Now:       now.Load,
		Random:    func() uint32 { return seq.Add(1) },
		LocalOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer localOnlyPub.Close()
	if _, err := localOnlyPub.Maintain(t.Context()); err != nil {
		t.Fatalf("LocalOnly Maintain: %v", err)
	}
	if !localOnlyPub.Confirmed() || localOnlyPub.NeedsInitialConfirmation() {
		t.Fatalf("LocalOnly initial state = (confirmed=%t, needsInit=%t), want (true, false)", localOnlyPub.Confirmed(), localOnlyPub.NeedsInitialConfirmation())
	}
	localOnlyPub.InvalidateConfirmation()
	if localOnlyPub.Confirmed() || !localOnlyPub.NeedsInitialConfirmation() {
		t.Fatalf("LocalOnly invalidated state = (confirmed=%t, needsInit=%t), want (false, true)", localOnlyPub.Confirmed(), localOnlyPub.NeedsInitialConfirmation())
	}
	if _, err := localOnlyPub.Maintain(t.Context()); err != nil {
		t.Fatalf("LocalOnly unchanged Maintain: %v", err)
	}
	if localOnlyPub.Confirmed() || !localOnlyPub.NeedsInitialConfirmation() {
		t.Fatal("LocalOnly unchanged Maintain prematurely cleared invalidation")
	}
	localOnlyLeaseID = 22
	if _, err := localOnlyPub.Maintain(t.Context()); err != nil {
		t.Fatalf("LocalOnly replacement Maintain: %v", err)
	}
	if !localOnlyPub.Confirmed() || localOnlyPub.NeedsInitialConfirmation() {
		t.Fatalf("LocalOnly post-replacement state = (confirmed=%t, needsInit=%t), want (true, false)", localOnlyPub.Confirmed(), localOnlyPub.NeedsInitialConfirmation())
	}

	// Freshness-aware source: after InvalidateConfirmation, a stale-subset
	// lease change with HasFreshInboundLease==false must not clear invalidation
	// or overwrite confirmed, and a concurrent InvalidateConfirmation during
	// storeUpdatedLeaseSet (BeforeLocalReady) must win over the in-flight store.
	roamDest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer roamDest.ReleaseSensitive()
	roamLS2, err := NewLocalLeaseSet2WithTypes(roamDest, nil)
	if err != nil {
		t.Fatal(err)
	}
	roamSource := &freshnessTestLeaseSource{
		leases: []foundation.NetworkDatabaseLease{
			{Gateway: requestTestHash(6), TunnelID: 31, EndDate: now.Load() + 60_000},
			{Gateway: requestTestHash(7), TunnelID: 32, EndDate: now.Load() + 60_000},
		},
		fresh: true,
	}
	var triggerRace atomic.Bool
	var roamPub *LeaseSetPublisher
	roamSender := new(publisherSender)
	roamPub, err = NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2: roamLS2, Database: db, Sender: roamSender,
		InboundLeases:  roamSource,
		Sign:           roamDest.Sign,
		ReplyPath:      publicationTestRoute{gateway: requestTestHash(9)},
		Now:            now.Load,
		Random:         func() uint32 { return seq.Add(1) },
		FloodfillLimit: 1,
		BeforeLocalReady: func() {
			if triggerRace.CompareAndSwap(true, false) {
				roamPub.InvalidateConfirmation()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer roamPub.Close()
	if sent, err := roamPub.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("roam initial Maintain = (%d, %v), want (1, nil)", sent, err)
	}
	roamStore1, err := foundation.I2NPParseDatabaseStore(roamSender.published[0].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !roamPub.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: roamStore1.ReplyToken, Timestamp: now.Load()}) {
		t.Fatal("roam initial DeliveryStatus did not confirm")
	}

	// Simulate roam: mark relayed inbound stale (fresh=false) and invalidate.
	// Dropping one stale tunnel changes the lease subset, yet Maintain must not
	// publish stale leases until a fresh inbound tunnel exists.
	roamSource.fresh = false
	roamPub.InvalidateConfirmation()
	roamSource.leases = roamSource.leases[:1]
	if sent, err := roamPub.Maintain(t.Context()); err != nil || sent != 0 {
		t.Fatalf("stale-subset Maintain = (%d, %v), want (0, nil)", sent, err)
	}
	if roamPub.Confirmed() || !roamPub.NeedsInitialConfirmation() {
		t.Fatal("stale-subset Maintain cleared invalidation")
	}

	// Now a fresh tunnel appears, but a second InvalidateConfirmation races inside
	// BeforeLocalReady: storeUpdatedLeaseSet must abort without publishing.
	roamSource.fresh = true
	roamSource.leases = []foundation.NetworkDatabaseLease{
		{Gateway: requestTestHash(8), TunnelID: 33, EndDate: now.Load() + 120_000},
	}
	triggerRace.Store(true)
	if sent, err := roamPub.Maintain(t.Context()); err != nil || sent != 0 {
		t.Fatalf("raced InvalidateConfirmation Maintain = (%d, %v), want (0, nil)", sent, err)
	}
	if roamPub.Confirmed() || !roamPub.NeedsInitialConfirmation() {
		t.Fatal("raced storeUpdatedLeaseSet overwrote concurrent InvalidateConfirmation")
	}
	// Next Maintain with fresh lease and no concurrent invalidation publishes cleanly.
	if sent, err := roamPub.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("post-race fresh Maintain = (%d, %v), want (1, nil)", sent, err)
	}
	roamStore2, err := foundation.I2NPParseDatabaseStore(roamSender.published[1].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !roamPub.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: roamStore2.ReplyToken, Timestamp: now.Load()}) {
		t.Fatal("post-race DeliveryStatus did not confirm")
	}

	// If a fresh inbound tunnel already published before InvalidateConfirmation
	// runs (unlocked gap between ForceReplaceRelayedByDirection and
	// InvalidateConfirmation), the next Maintain with HasFreshInboundLease==true
	// must re-arm confirmation on the existing fresh payload rather than stalling.
	roamPub.InvalidateConfirmation()
	if roamPub.Confirmed() || !roamPub.NeedsInitialConfirmation() {
		t.Fatal("InvalidateConfirmation on already-fresh lease did not clear confirmation")
	}
	if sent, err := roamPub.Maintain(t.Context()); err != nil || sent != 1 {
		t.Fatalf("re-arm fresh Maintain with unchanged leases = (%d, %v), want (1, nil)", sent, err)
	}
	roamStore3, err := foundation.I2NPParseDatabaseStore(roamSender.published[2].message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !roamPub.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: roamStore3.ReplyToken, Timestamp: now.Load()}) {
		t.Fatal("re-armed fresh DeliveryStatus did not confirm")
	}
	if !roamPub.Confirmed() {
		t.Fatal("Confirmed() = false after re-armed fresh confirmation")
	}
}

type freshnessTestLeaseSource struct {
	leases []foundation.NetworkDatabaseLease
	fresh  bool
}

func (s *freshnessTestLeaseSource) CurrentInboundLeases(uint64) []foundation.NetworkDatabaseLease {
	return s.leases
}

func (s *freshnessTestLeaseSource) HasFreshInboundLease(uint64) bool {
	return s.fresh
}
