package router

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

var errControlHandlerWithoutDeadline = errors.New("control handler has no deadline")

func newControlServiceForTest(t *testing.T, database *controlplanenetdb.Database, sinks ControlSinks) (*dataplane.RouterService, *ControlDispatcher) {
	t.Helper()
	queue, err := NewControlDispatcher(database, sinks, ControlDispatcherConfig{QueueLimits: dataplane.RouterDefaultControlQueueLimits()})
	if err != nil {
		t.Fatal(err)
	}
	if err = queue.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := queue.Close(); err != nil {
			t.Error(err)
		}
	})
	return dataplane.RouterNewService(dataplane.RouterSinks{Control: queue}), queue
}

func TestServiceAcknowledgesSuccessfulDatabaseStoreOnce(t *testing.T) {
	const now = uint64(1_000)
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	payload, key := testEncryptedDatabaseStore(t, 77, 9)
	replies := 0
	service, queue := newControlServiceForTest(t, database, ControlSinks{DatabaseStoreReply: func(_ context.Context, gateway foundation.Hash, tunnelID uint32, status foundation.I2NPDeliveryStatusMessage) error {
		replies++
		if gateway[0] != 1 || tunnelID != 9 {
			t.Errorf("reply route = %x/%d, want gateway 1/tunnel 9", gateway, tunnelID)
		}
		if status.MessageID != 77 || status.Timestamp != now {
			t.Errorf("reply status = %#v, want token 77 at %d", status, now)
		}
		if _, _, found := database.StoredPublishedLeaseSet(key, now); !found {
			t.Error("reply was sent before DatabaseStore admission")
		}
		return nil
	}})
	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 1, Expiration: now},
		Payload: payload,
	}
	if err := service.HandleI2NP(message, now, false); err != nil {
		t.Fatal(err)
	}
	if err := service.HandleI2NP(message, now, false); !errors.Is(err, dataplane.RouterErrDuplicate) {
		t.Fatalf("replayed database store = %v, want ErrDuplicate", err)
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if replies != 1 {
		t.Fatalf("database store replies = %d, want 1", replies)
	}
}

func TestServiceRejectsInvalidDatabaseStoreWithoutAcknowledging(t *testing.T) {
	const now = uint64(1_000)
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	payload, key := testEncryptedDatabaseStore(t, 78, 9)
	payload[len(payload)-1] ^= 1
	replies, floods := 0, 0
	service, queue := newControlServiceForTest(t, database, ControlSinks{
		DatabaseStoreFlood: func(dataplane.RouterI2NPSource, foundation.I2NPDatabaseStoreMessage) error {
			floods++
			return nil
		},
		DatabaseStoreReply: func(context.Context, foundation.Hash, uint32, foundation.I2NPDeliveryStatusMessage) error {
			replies++
			return nil
		},
	})
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 3, Expiration: now}, Payload: payload}
	if err := service.HandleI2NP(message, now, false); err != nil {
		t.Fatal(err)
	}
	if err := queue.WaitIdle(t.Context()); !errors.Is(err, controlplanenetdb.ErrInvalidSignature) {
		t.Fatalf("invalid store result = %v", err)
	}
	if replies != 0 || floods != 0 {
		t.Fatalf("invalid store replies/floods = %d/%d, want 0/0", replies, floods)
	}
	if _, found := database.EncryptedLeaseSet(key); found {
		t.Fatal("invalid store entered NetDB")
	}
}

func TestServiceClassifiesLookupLeaseSetAsUnpublished(t *testing.T) {
	const now = uint64(2_000)
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	rawPayload, key := testEncryptedDatabaseStore(t, 79, 9)
	parsedStore, err := foundation.I2NPParseDatabaseStore(rawPayload)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := foundation.NetworkDatabaseMarshalDatabaseStore(key, parsedStore.Type, parsedStore.Data, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	service, queue := newControlServiceForTest(t, database, ControlSinks{
		DatabaseStoreExpected: func(foundation.I2NPDatabaseStoreMessage) bool { return true },
		DatabaseStoreReply:    func(context.Context, foundation.Hash, uint32, foundation.I2NPDeliveryStatusMessage) error { return nil },
	})
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 4, Expiration: now}, Payload: payload}
	if err := service.HandleI2NP(message, now, false); err != nil {
		t.Fatal(err)
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, published := database.StoredPublishedLeaseSet(key, now); published {
		t.Fatal("lookup-derived LeaseSet was exposed as a floodfill publication")
	}
	if _, retained := database.EncryptedLeaseSet(key); !retained {
		t.Fatal("lookup-derived LeaseSet was not retained for local routing")
	}
}

func TestServiceFloodsAdmittedReplyRequestBeforeAcknowledgement(t *testing.T) {
	const now = uint64(2_000)
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	payload, key := testEncryptedDatabaseStore(t, 81, 12)
	peer := foundation.Hash{7}
	order := make([]string, 0, 2)
	service, queue := newControlServiceForTest(t, database, ControlSinks{
		DatabaseStoreFlood: func(source dataplane.RouterI2NPSource, store foundation.I2NPDatabaseStoreMessage) error {
			if source != (dataplane.RouterI2NPSource{Peer: peer, Direct: true}) || store.Key != key || store.ReplyToken != 81 {
				t.Errorf("flood source/store = %#v / %#v", source, store)
			}
			if _, _, found := database.StoredPublishedLeaseSet(key, now); !found {
				t.Error("store was flooded before admission")
			}
			order = append(order, "flood")
			return nil
		},
		DatabaseStoreReply: func(context.Context, foundation.Hash, uint32, foundation.I2NPDeliveryStatusMessage) error {
			order = append(order, "ack")
			return nil
		},
	})
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 2, Expiration: now}, Payload: payload}
	if err := service.HandleI2NPFrom(peer, message, now, false); err != nil {
		t.Fatal(err)
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "flood" || order[1] != "ack" {
		t.Fatalf("store handling order = %v", order)
	}
}

func TestFloodfillServiceAcceptsJavaLeaseSet2Corpus(t *testing.T) {
	corpus, err := os.ReadFile("../../../foundation/internal/netdb/testdata/java-fda1ced/database-store-ls2-over-4k.corpus")
	if err != nil {
		t.Fatal(err)
	}
	if len(corpus) < 4 {
		t.Fatal("Java LeaseSet2 corpus is truncated")
	}
	length := int(binary.BigEndian.Uint32(corpus[:4]))
	if length > len(corpus)-4 {
		t.Fatal("Java LeaseSet2 corpus record is truncated")
	}
	message, used, err := foundation.I2NPParse(corpus[4 : 4+length])
	if err != nil || used != length {
		t.Fatalf("parse Java DatabaseStore frame = %d/%d, %v", used, length, err)
	}
	store, err := foundation.I2NPParseDatabaseStore(message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	leaseSet, err := foundation.NetworkDatabaseParseLeaseSet2(store.Data)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(leaseSet.Header.Published)*1000 + 1_000
	payload, err := foundation.NetworkDatabaseMarshalDatabaseStore(store.Key, store.Type, store.Data, 77, foundation.Hash{1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	message.Header.ID = 99
	message.Header.Expiration = now + 60_000
	message.Payload = payload
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	flooded := false
	service, queue := newControlServiceForTest(t, database, ControlSinks{
		DatabaseStoreFlood: func(dataplane.RouterI2NPSource, foundation.I2NPDatabaseStoreMessage) error {
			flooded = true
			return nil
		},
		DatabaseStoreReply: func(context.Context, foundation.Hash, uint32, foundation.I2NPDeliveryStatusMessage) error { return nil },
	})
	if err = service.HandleI2NPFrom(foundation.Hash{2}, message, now, false); err != nil {
		t.Fatal(err)
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, found := database.StoredPublishedLeaseSet(store.Key, now); !found || !flooded {
		t.Fatalf("Java LeaseSet2 admission/flood = %t/%t", found, flooded)
	}
}

func testEncryptedDatabaseStore(t *testing.T, replyToken, replyTunnelID uint32) ([]byte, foundation.Hash) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := make([]byte, 2+len(public)+4+2+2+2+foundation.NetworkDatabaseMinEncryptedLeaseSetDataBytes)
	binary.BigEndian.PutUint16(unsigned[:2], uint16(foundation.SigningRedDSASHA512Ed25519))
	copy(unsigned[2:], public)
	binary.BigEndian.PutUint32(unsigned[2+len(public):2+len(public)+4], 1)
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
	key := parsed.Hash()
	payload := make([]byte, 37+36+len(leaseSet))
	copy(payload[:32], key[:])
	payload[32] = byte(foundation.I2NPStoreEncryptedLeaseSet)
	binary.BigEndian.PutUint32(payload[33:37], replyToken)
	binary.BigEndian.PutUint32(payload[37:41], replyTunnelID)
	payload[41] = 1
	copy(payload[73:], leaseSet)
	return payload, key
}

func TestServiceRoutesGarlicUnwrappedOutboundBuildReplyOnly(t *testing.T) {
	const now = uint64(1_000_000)
	reply := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPOutboundTunnelBuildReply, ID: 7, Expiration: now + 1},
		Payload: make([]byte, 1+foundation.I2NPShortBuildRecordLen),
	}
	reply.Payload[0] = 1
	calls := 0
	service, queue := newControlServiceForTest(t, nil, ControlSinks{OutboundTunnelBuildReply: func(message foundation.I2NPMessage) error {
		calls++
		if message.Header.Type != reply.Header.Type || message.Header.ID != reply.Header.ID || len(message.Payload) != len(reply.Payload) {
			t.Errorf("routed reply = %#v", message)
		}
		return nil
	}})
	if err := service.HandleI2NP(reply, now, false); !errors.Is(err, dataplane.RouterErrUnhandledI2NP) {
		t.Fatalf("direct reply error = %v, want ErrUnhandledI2NP", err)
	}
	cloves := []dataplane.GarlicClove{{
		Delivery:   dataplane.GarlicDelivery{Type: dataplane.GarlicDeliveryLocal},
		Message:    reply,
		ID:         8,
		Expiration: now + 1,
	}}
	size, err := dataplane.GarlicCloveSetEncodedLen(cloves)
	if err != nil {
		t.Fatal(err)
	}
	encoded := make([]byte, size)
	if _, err = dataplane.GarlicMarshalCloveSetTo(encoded, cloves, 9, now+1); err != nil {
		t.Fatal(err)
	}
	set, err := dataplane.GarlicParseCloveSet(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if err = service.HandleGarlicCloveSet(set, now, false); err != nil {
		t.Fatal(err)
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("garlic reply calls = %d, want 1", calls)
	}
}

func TestServiceQueuesAuthenticatedShortBuild(t *testing.T) {
	const now = uint64(1_000_000)
	message := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: 9, Expiration: now + 1},
		Payload: append([]byte{1}, make([]byte, foundation.I2NPShortBuildRecordLen)...),
	}
	calls := 0
	peer := foundation.Hash{7}
	service, queue := newControlServiceForTest(t, nil, ControlSinks{TunnelBuild: func(_ context.Context, source dataplane.RouterI2NPSource, records foundation.I2NPBuildRecords, got foundation.I2NPMessage) error {
		calls++
		if source != (dataplane.RouterI2NPSource{Peer: peer, Direct: true}) || records.Count != 1 || got.Header != message.Header {
			t.Errorf("short build hand-off = %#v, %#v, %#v", source, records, got)
		}
		return nil
	}})
	if err := service.HandleI2NPFrom(peer, message, now, false); err != nil {
		t.Fatal(err)
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("short build calls = %d, want 1", calls)
	}
}

func TestServiceRejectsMissingStoreAcknowledgementRouteBeforeReplay(t *testing.T) {
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	service, queue := newControlServiceForTest(t, database, ControlSinks{})
	payload, _ := testEncryptedDatabaseStore(t, 77, 9)
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 1, Expiration: 1_000}, Payload: payload}
	for attempt := 0; attempt < 2; attempt++ {
		if err := service.HandleI2NP(message, 1_000, false); !errors.Is(err, dataplane.RouterErrUnhandledI2NP) {
			t.Fatalf("unroutable store attempt %d = %v", attempt, err)
		}
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

type privacyTestNetwork struct {
	replies chan foundation.I2NPMessage
}

func (*privacyTestNetwork) Send(context.Context, controlplanenetdb.RouterRef, foundation.I2NPMessage) error {
	return nil
}
func (*privacyTestNetwork) DatabaseLookupReplyRoute() (foundation.Hash, uint32, bool) {
	return foundation.Hash{9}, 0, false
}
func (n *privacyTestNetwork) SendNetDBReply(_ context.Context, _ foundation.Hash, _ uint32, message foundation.I2NPMessage) error {
	message.Payload = append([]byte(nil), message.Payload...)
	n.replies <- message
	return nil
}

func TestQueuedLookupStoreRemainsPrivateAfterRequestExpiry(t *testing.T) {
	const now, deadline = uint64(2_000), uint64(2_100)
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	if err := database.AdmitRouterInfo(dataPlaneFloodfill(t), true, now); err != nil {
		t.Fatal(err)
	}
	network := &privacyTestNetwork{replies: make(chan foundation.I2NPMessage, 1)}
	requests, err := controlplanenetdb.NewRequestManager(database, network, network, controlplanenetdb.RequestManagerConfig{
		Capacity: 1, MaxCandidates: 1, TimeoutMillis: deadline - now, Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := requests.Close(); err != nil {
			t.Error(err)
		}
	})
	payload, key := testEncryptedDatabaseStore(t, 77, 9)
	store, err := foundation.I2NPParseDatabaseStore(payload)
	if err != nil {
		t.Fatal(err)
	}
	payload, err = foundation.NetworkDatabaseMarshalDatabaseStore(key, store.Type, store.Data, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	store, err = foundation.I2NPParseDatabaseStore(payload)
	if err != nil {
		t.Fatal(err)
	}
	result, err := requests.LookupLeaseSet(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if !requests.ExpectsDatabaseStore(store) {
		t.Fatal("lookup did not remain pending")
	}
	blocked, release := make(chan struct{}), make(chan struct{})
	service, control := newControlServiceForTest(t, database, ControlSinks{
		DatabaseStoreExpected:  requests.ExpectsDatabaseStore,
		DatabaseStoreCompleted: requests.HandleDatabaseStore,
		TunnelBuild: func(ctx context.Context, _ dataplane.RouterI2NPSource, _ foundation.I2NPBuildRecords, _ foundation.I2NPMessage) error {
			close(blocked)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	build := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: 1, Expiration: now},
		Payload: append([]byte{1}, make([]byte, foundation.I2NPShortBuildRecordLen)...),
	}
	if err = service.HandleI2NP(build, now, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("control queue did not block")
	}
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 2, Expiration: now}, Payload: payload}
	if err = service.HandleI2NP(message, now, true); err != nil {
		t.Fatal(err)
	}
	if removed := requests.Expire(deadline); removed != 1 {
		t.Fatalf("expired requests = %d", removed)
	}
	if outcome := <-result; !errors.Is(outcome.Err, controlplanenetdb.ErrRequestExpired) {
		t.Fatalf("lookup outcome = %v", outcome.Err)
	}
	if requests.ExpectsDatabaseStore(store) {
		t.Fatal("expired lookup still classified as pending")
	}
	close(release)
	if err = control.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, found := database.EncryptedLeaseSet(key); !found {
		t.Fatal("verified reply was not retained for private routing")
	}
	if _, _, published := database.StoredPublishedLeaseSet(key, deadline); published {
		t.Fatal("queued private reply became a public LeaseSet after request expiry")
	}
	responder, err := controlplanenetdb.NewLookupResponder(controlplanenetdb.LookupResponderConfig{
		Database: database, Sender: network, Local: foundation.Hash{8},
		Now: func() uint64 { return deadline }, Random: func() uint32 { return 3 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = responder.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := responder.Close(); err != nil {
			t.Error(err)
		}
	})
	if err = responder.Enqueue(foundation.I2NPDatabaseLookupMessage{Key: key, From: foundation.Hash{9}, Flags: uint8(controlplanenetdb.LeaseSetLookup) << 2}); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-network.replies:
		if reply.Header.Type != foundation.I2NPDatabaseSearchReply {
			t.Fatalf("lookup responder exposed private Store as type %d", reply.Header.Type)
		}
		search, err := foundation.I2NPParseDatabaseSearchReply(reply.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if search.Key != key {
			t.Fatalf("search reply key = %x, want %x", search.Key, key)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lookup responder did not answer")
	}
}

func TestControlHandlerDeadlineAllowsFollowingWorkToComplete(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured time.Duration
		want       time.Duration
	}{
		{name: "default", want: 30 * time.Second},
		{name: "configured", configured: 17 * time.Second, want: 17 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				remaining := make(chan time.Duration, 2)
				expired, following := make(chan error, 1), make(chan error, 1)
				control, err := NewControlDispatcher(nil, ControlSinks{TunnelBuild: func(ctx context.Context, _ dataplane.RouterI2NPSource, _ foundation.I2NPBuildRecords, message foundation.I2NPMessage) error {
					deadline, ok := ctx.Deadline()
					if !ok {
						remaining <- 0
						return errControlHandlerWithoutDeadline
					}
					remaining <- time.Until(deadline)
					if message.Header.ID == 1 {
						<-ctx.Done()
						expired <- ctx.Err()
						return ctx.Err()
					}
					following <- ctx.Err()
					return nil
				}}, ControlDispatcherConfig{QueueLimits: dataplane.RouterDefaultControlQueueLimits(), HandlerTimeout: tc.configured})
				if err != nil {
					t.Fatal(err)
				}
				if err = control.Start(t.Context()); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := control.Close(); err != nil {
						t.Error(err)
					}
				})
				message := dataplane.RouterControlMessage{Message: foundation.I2NPMessage{
					Header:  foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: 1, Expiration: 1_000},
					Payload: append([]byte{1}, make([]byte, foundation.I2NPShortBuildRecordLen)...),
				}}
				if err = control.Enqueue(message); err != nil {
					t.Fatal(err)
				}
				message.Message.Header.ID = 2
				if err = control.Enqueue(message); err != nil {
					t.Fatal(err)
				}
				if got := <-remaining; got != tc.want {
					t.Fatalf("handler deadline in %s, want %s", got, tc.want)
				}
				if err := <-expired; !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("handler timeout = %v", err)
				}
				if got := <-remaining; got != tc.want {
					t.Fatalf("following handler deadline in %s, want full %s", got, tc.want)
				}
				if err := <-following; err != nil {
					t.Fatalf("following work inherited canceled context: %v", err)
				}
				if err := control.Barrier(t.Context()); err != nil {
					t.Fatalf("timed-out handler blocked barrier: %v", err)
				}
			})
		})
	}
}

func TestControlDispatcherRejectsNegativeHandlerTimeout(t *testing.T) {
	if control, err := NewControlDispatcher(nil, ControlSinks{}, ControlDispatcherConfig{QueueLimits: dataplane.RouterDefaultControlQueueLimits(), HandlerTimeout: -time.Second}); err == nil {
		if closeErr := control.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal("negative control handler timeout was accepted")
	}
}

func TestControlDispatcherPublishedLeaseSetDoesNotCompletePendingClientLookup(t *testing.T) {
	const now = uint64(2_000)
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	rawPayload, key := testEncryptedDatabaseStore(t, 77, 9)
	parsedStore, err := foundation.I2NPParseDatabaseStore(rawPayload)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := foundation.NetworkDatabaseMarshalDatabaseStore(key, parsedStore.Type, parsedStore.Data, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	completed := 0
	dispatcher, err := NewControlDispatcher(database, ControlSinks{
		DatabaseStoreExpected: func(foundation.I2NPDatabaseStoreMessage) bool { return false },
		DatabaseStoreCompleted: func(context.Context, foundation.I2NPDatabaseStoreMessage) {
			completed++
		},
	}, ControlDispatcherConfig{QueueLimits: dataplane.RouterDefaultControlQueueLimits()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := dispatcher.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()

	// 1. Unsolicited floodfill LeaseSet store (private == false) admits to
	// publishedLeases only and must NOT invoke DatabaseStoreCompleted.
	msg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 10, Expiration: now + 60_000}, Payload: payload}
	if err := dispatcher.HandleControl(t.Context(), dataplane.RouterControlMessage{Message: msg, NowMillis: now}); err != nil {
		t.Fatalf("HandleControl(published LS) = %v", err)
	}
	if completed != 0 {
		t.Fatalf("DatabaseStoreCompleted called %d times for unsolicited published LeaseSet, want 0", completed)
	}
	if _, _, ok := database.StoredPublishedLeaseSet(key, now); !ok {
		t.Fatal("published LeaseSet missing from publishedLeases")
	}
	if _, ok := database.EncryptedLeaseSet(key); ok {
		t.Fatal("unsolicited published LeaseSet leaked into client SubDB")
	}

	// 2. Private LeaseSet store (PrivateStore == true) admits to privateLeases
	// and MUST invoke DatabaseStoreCompleted so pending client lookups wake.
	if err := dispatcher.HandleControl(t.Context(), dataplane.RouterControlMessage{Message: msg, NowMillis: now, PrivateStore: true}); err != nil {
		t.Fatalf("HandleControl(private LS) = %v", err)
	}
	if completed != 1 {
		t.Fatalf("DatabaseStoreCompleted called %d times after private LeaseSet, want 1", completed)
	}
	if _, ok := database.EncryptedLeaseSet(key); !ok {
		t.Fatal("private LeaseSet missing from client SubDB")
	}

	// 3. Unsolicited RouterInfo stores (private == false) populate the shared
	// router table without waking client RequestManagers (blocking the direct
	// RouterInfo wakeup oracle); expected RouterInfo lookup replies (private == true)
	// wake the owning domain.
	localAddr, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2, Local: localAddr})
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	riSnap := owner.Snapshot()
	riCompressed, err := foundation.NetworkDatabaseCompressRouterInfo(riSnap.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	riPayload, err := foundation.NetworkDatabaseMarshalDatabaseStore(riSnap.Hash(), foundation.I2NPStoreRouterInfo, riCompressed, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	riMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 11, Expiration: riSnap.Published + 60_000}, Payload: riPayload}
	if err := dispatcher.HandleControl(t.Context(), dataplane.RouterControlMessage{
		Source:    dataplane.RouterI2NPSource{Peer: foundation.Hash{55}, Direct: true},
		Message:   riMsg,
		NowMillis: riSnap.Published,
	}); err != nil {
		t.Fatalf("HandleControl(unsolicited RouterInfo) = %v", err)
	}
	if completed != 1 {
		t.Fatalf("DatabaseStoreCompleted called %d times after unsolicited RouterInfo store, want 1", completed)
	}
	if _, stored := database.Routers().Get(riSnap.Hash()); !stored {
		t.Fatal("unsolicited RouterInfo store was not admitted to router table")
	}
	if err := dispatcher.HandleControl(t.Context(), dataplane.RouterControlMessage{
		Message:      riMsg,
		NowMillis:    riSnap.Published,
		PrivateStore: true,
	}); err != nil {
		t.Fatalf("HandleControl(expected RouterInfo) = %v", err)
	}
	if completed != 2 {
		t.Fatalf("DatabaseStoreCompleted called %d times after expected RouterInfo store, want 2", completed)
	}

	// 4. Floodfill publication (ReplyToken != 0) arriving while a client lookup
	// is pending (DatabaseStoreExpected returns true) must NOT be classified as
	// private: it admits into publishedLeases, floods, sends DeliveryStatus ACK,
	// and neither populates privateLeases nor wakes DatabaseStoreCompleted.
	pubDB := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	pubRawPayload, pubKey := testEncryptedDatabaseStore(t, 88, 9)
	pubParsed, err := foundation.I2NPParseDatabaseStore(pubRawPayload)
	if err != nil {
		t.Fatal(err)
	}
	pubCompleted, pubFlooded, pubReplied := 0, 0, 0
	pubDispatcher, err := NewControlDispatcher(pubDB, ControlSinks{
		DatabaseStoreExpected: func(foundation.I2NPDatabaseStoreMessage) bool { return true },
		DatabaseStoreCompleted: func(context.Context, foundation.I2NPDatabaseStoreMessage) {
			pubCompleted++
		},
		DatabaseStoreFlood: func(_ dataplane.RouterI2NPSource, store foundation.I2NPDatabaseStoreMessage) error {
			if pubDB.StoreMatchesCurrent(store) {
				pubFlooded++
			}
			return nil
		},
		DatabaseStoreReply: func(context.Context, foundation.Hash, uint32, foundation.I2NPDeliveryStatusMessage) error {
			pubReplied++
			return nil
		},
	}, ControlDispatcherConfig{QueueLimits: dataplane.RouterDefaultControlQueueLimits()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := pubDispatcher.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if err := pubDispatcher.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	pubMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 12, Expiration: now + 60_000}, Payload: pubRawPayload}
	if err := pubDispatcher.Enqueue(dataplane.RouterControlMessage{Message: pubMsg, NowMillis: now, Source: dataplane.RouterI2NPSource{Peer: foundation.Hash{9}, Direct: true}}); err != nil {
		t.Fatalf("Enqueue(ReplyToken!=0 LS) = %v", err)
	}
	if err := pubDispatcher.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if pubCompleted != 0 || pubFlooded != 1 || pubReplied != 1 {
		t.Fatalf("ReplyToken!=0 during pending lookup: completed=%d flooded=%d replied=%d, want 0/1/1", pubCompleted, pubFlooded, pubReplied)
	}
	if _, _, ok := pubDB.StoredPublishedLeaseSet(pubKey, now); !ok {
		t.Fatal("ReplyToken!=0 LeaseSet missing from publishedLeases")
	}
	if _, ok := pubDB.EncryptedLeaseSet(pubKey); ok {
		t.Fatal("ReplyToken!=0 LeaseSet leaked into privateLeases")
	}

	// 5. Direct transport peer push (ReplyToken == 0, Source.Direct == true)
	// arriving during a pending tunneled client LeaseSet lookup must NOT be
	// classified as private or complete the client lookup (canary defense).
	directPayload, err := foundation.NetworkDatabaseMarshalDatabaseStore(pubKey, pubParsed.Type, pubParsed.Data, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	directDB := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	directCompleted := 0
	directDispatcher, err := NewControlDispatcher(directDB, ControlSinks{
		DatabaseStoreExpected: func(foundation.I2NPDatabaseStoreMessage) bool { return true },
		DatabaseStoreCompleted: func(context.Context, foundation.I2NPDatabaseStoreMessage) {
			directCompleted++
		},
	}, ControlDispatcherConfig{QueueLimits: dataplane.RouterDefaultControlQueueLimits()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := directDispatcher.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if err := directDispatcher.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	directMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 13, Expiration: now + 60_000}, Payload: directPayload}
	if err := directDispatcher.Enqueue(dataplane.RouterControlMessage{Message: directMsg, NowMillis: now, Source: dataplane.RouterI2NPSource{Peer: foundation.Hash{10}, Direct: true}}); err != nil {
		t.Fatalf("Enqueue(direct peer push LS) = %v", err)
	}
	if err := directDispatcher.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if directCompleted != 0 {
		t.Fatalf("direct peer push completed client lookup (%d), want 0", directCompleted)
	}
	if _, ok := directDB.EncryptedLeaseSet(pubKey); ok {
		t.Fatal("direct peer push leaked into privateLeases")
	}
	if _, _, ok := directDB.StoredPublishedLeaseSet(pubKey, now); !ok {
		t.Fatal("direct peer push missing from publishedLeases")
	}

	// 6. RequestManager.ExpectsDatabaseStore must reject ReplyToken != 0 directly.
	if err := directDB.AdmitRouterInfo(dataPlaneFloodfill(t), true, now); err != nil {
		t.Fatal(err)
	}
	reqNet := &privacyTestNetwork{replies: make(chan foundation.I2NPMessage, 1)}
	reqs, err := controlplanenetdb.NewRequestManager(directDB, reqNet, reqNet, controlplanenetdb.RequestManagerConfig{
		Capacity: 4, MaxCandidates: 4, TimeoutMillis: 10_000, Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := reqs.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if _, err := reqs.LookupLeaseSet(t.Context(), pubKey); err != nil {
		t.Fatal(err)
	}
	if reqs.ExpectsDatabaseStore(pubParsed) {
		t.Fatal("ExpectsDatabaseStore returned true for ReplyToken != 0 store")
	}
	replyFree := pubParsed
	replyFree.ReplyToken = 0
	if !reqs.ExpectsDatabaseStore(replyFree) {
		t.Fatal("ExpectsDatabaseStore returned false for ReplyToken == 0 matching lookup")
	}

	// 7. Participating OBEP transit tunnel (Source.Transit == true) LeaseSet
	// push during an active client lookup must NEVER be classified as private
	// or wake client lookups: it admits deterministically into publishedLeases.
	transitDB := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	transitCompleted := 0
	transitDispatcher, err := NewControlDispatcher(transitDB, ControlSinks{
		DatabaseStoreExpected: func(foundation.I2NPDatabaseStoreMessage) bool { return true },
		DatabaseStoreCompleted: func(context.Context, foundation.I2NPDatabaseStoreMessage) {
			transitCompleted++
		},
	}, ControlDispatcherConfig{QueueLimits: dataplane.RouterDefaultControlQueueLimits()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := transitDispatcher.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if err := transitDispatcher.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	transitMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 14, Expiration: now + 60_000}, Payload: directPayload}
	if err := transitDispatcher.Enqueue(dataplane.RouterControlMessage{Message: transitMsg, NowMillis: now, Source: dataplane.RouterI2NPSource{Transit: true}}); err != nil {
		t.Fatalf("Enqueue(transit OBEP LS) = %v", err)
	}
	if err := transitDispatcher.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if transitCompleted != 0 {
		t.Fatalf("participating OBEP transit store completed client lookup (%d), want 0", transitCompleted)
	}
	if _, ok := transitDB.EncryptedLeaseSet(pubKey); ok {
		t.Fatal("participating OBEP transit store leaked into privateLeases")
	}
	if _, _, ok := transitDB.StoredPublishedLeaseSet(pubKey, now); !ok {
		t.Fatal("participating OBEP transit store missing from publishedLeases")
	}

	// 8. Per-destination inbound-tunnel provenance isolation:
	// - Unexpected store arriving on public destination destA's inbound tunnel
	//   while co-located destB is looking up pubKey MUST be dropped (neither
	//   entering publishedLeases nor privateSubDBs[destA]/[destB] nor waking destB).
	// - Expected store arriving on destB's inbound tunnel admits strictly into
	//   privateSubDBs[destB] and wakes ONLY destB.
	destA := foundation.Hash{0xA1}
	destB := foundation.Hash{0xB2}
	scopedDB := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	var completedOwners []foundation.Hash
	scopedDispatcher, err := NewControlDispatcher(scopedDB, ControlSinks{
		DatabaseStoreExpectedFor: func(owner foundation.Hash, store foundation.I2NPDatabaseStoreMessage) bool {
			return owner == destB && store.Key == pubKey && store.ReplyToken == 0
		},
		DatabaseStoreCompletedFor: func(_ context.Context, owner foundation.Hash, _ foundation.I2NPDatabaseStoreMessage) {
			completedOwners = append(completedOwners, owner)
		},
	}, ControlDispatcherConfig{QueueLimits: dataplane.RouterDefaultControlQueueLimits()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := scopedDispatcher.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if err := scopedDispatcher.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	destAMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 15, Expiration: now + 60_000}, Payload: directPayload}
	if err := scopedDispatcher.Enqueue(dataplane.RouterControlMessage{Message: destAMsg, NowMillis: now, Source: dataplane.RouterI2NPSource{InboundOwner: destA}}); err != nil {
		t.Fatalf("Enqueue(destA unexpected LS) = %v", err)
	}
	if err := scopedDispatcher.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(completedOwners) != 0 {
		t.Fatalf("unexpected store on destA inbound tunnel woke %v, want none", completedOwners)
	}
	if _, _, ok := scopedDB.StoredPublishedLeaseSet(pubKey, now); ok {
		t.Fatal("unexpected store on destA inbound tunnel leaked into publishedLeases")
	}
	if _, ok := scopedDB.EncryptedLeaseSetFor(destA, pubKey); ok {
		t.Fatal("unexpected store on destA inbound tunnel entered destA private SubDB")
	}
	if _, ok := scopedDB.EncryptedLeaseSetFor(destB, pubKey); ok {
		t.Fatal("unexpected store on destA inbound tunnel entered destB private SubDB")
	}

	destBMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 16, Expiration: now + 60_000}, Payload: directPayload}
	// Unencrypted outer DatabaseStore on a client inbound tunnel must be dropped
	// even when destB expects pubKey (client lookups require Proposal 154 ECIES
	// encrypted replies or sender-bound Garlic-bundled LeaseSets).
	if err := scopedDispatcher.Enqueue(dataplane.RouterControlMessage{Message: destBMsg, NowMillis: now, Source: dataplane.RouterI2NPSource{InboundOwner: destB}}); err != nil {
		t.Fatalf("Enqueue(destB unencrypted LS) = %v", err)
	}
	if err := scopedDispatcher.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(completedOwners) != 0 {
		t.Fatalf("unencrypted outer DatabaseStore on destB inbound tunnel woke %v, want none", completedOwners)
	}
	// Authenticated Garlic/ECIES private store routes strictly into destB's SubDB.
	if err := scopedDispatcher.Enqueue(dataplane.RouterControlMessage{Message: destBMsg, NowMillis: now, Source: dataplane.RouterI2NPSource{InboundOwner: destB}, PrivateStore: true, AuthenticatedLookupReply: true}); err != nil {
		t.Fatalf("Enqueue(destB authenticated LS) = %v", err)
	}
	if err := scopedDispatcher.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(completedOwners) != 1 || completedOwners[0] != destB {
		t.Fatalf("authenticated reply on destB inbound tunnel woke %v, want [%x]", completedOwners, destB[:4])
	}
	if _, ok := scopedDB.EncryptedLeaseSetFor(destB, pubKey); !ok {
		t.Fatal("authenticated reply on destB inbound tunnel missing from destB private SubDB")
	}
	if _, ok := scopedDB.EncryptedLeaseSetFor(destA, pubKey); ok {
		t.Fatal("destB private SubDB entry leaked into destA private SubDB")
	}
	if _, _, ok := scopedDB.StoredPublishedLeaseSet(pubKey, now); ok {
		t.Fatal("destB private SubDB entry leaked into publishedLeases")
	}

	// Inactive/removed private SubDB owner: HandleControl intercepts
	// ErrPrivateSubDBInactive cleanly without waking RequestManager or erroring.
	scopedDB.RegisterPrivateSubDB(destB)
	scopedDB.RemovePrivateSubDB(destB)
	if err := scopedDispatcher.HandleControl(t.Context(), dataplane.RouterControlMessage{Message: destBMsg, NowMillis: now, Source: dataplane.RouterI2NPSource{InboundOwner: destB}, PrivateStore: true, AuthenticatedLookupReply: true}); err != nil {
		t.Fatalf("HandleControl(inactive owner) = %v, want nil", err)
	}
	if len(completedOwners) != 1 {
		t.Fatalf("inactive private SubDB store falsely woke RequestManager: %v", completedOwners)
	}
}

func TestControlDispatcherInboundTunnelConfinementAndScopedRouting(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	destA := foundation.Hash{0xA1}
	destB := foundation.Hash{0xB2}
	key := foundation.Hash{0xCC}

	lookups := 0
	transitBuilds := 0
	var searchOwners []foundation.Hash
	var replyOwners []foundation.Hash
	var tunnelTests []dataplane.RouterI2NPSource
	tunnelDataCalls := 0
	tunnelGatewayCalls := 0

	var destAStatus, destBStatus, routerPubStatus, exploratoryHealthStatus int
	statusMux := NewDeliveryStatusMux()
	statusMux.RegisterScoped(DeliveryStatusScopeDirectOnly, foundation.Hash{}, deliveryStatusFunc(func(status foundation.I2NPDeliveryStatusMessage) bool {
		if status.MessageID == 1001 {
			routerPubStatus++
			return true
		}
		return false
	}))
	statusMux.RegisterScoped(DeliveryStatusScopeExploratory, foundation.Hash{}, deliveryStatusFunc(func(status foundation.I2NPDeliveryStatusMessage) bool {
		if status.MessageID == 1002 {
			exploratoryHealthStatus++
			return true
		}
		return false
	}))
	statusMux.RegisterScoped(DeliveryStatusScopeClient, destA, deliveryStatusFunc(func(status foundation.I2NPDeliveryStatusMessage) bool {
		if status.MessageID == 2001 {
			destAStatus++
			return true
		}
		return false
	}))
	statusMux.RegisterScoped(DeliveryStatusScopeClient, destB, deliveryStatusFunc(func(status foundation.I2NPDeliveryStatusMessage) bool {
		if status.MessageID == 2002 {
			destBStatus++
			return true
		}
		return false
	}))

	db := controlplanenetdb.NewDatabase(foundation.Hash{1}, controlplanenetdb.DefaultBucketCapacity)
	storeFloods := 0
	storeReplies := 0
	service, queue := newControlServiceForTest(t, db, ControlSinks{
		DatabaseLookup: func(foundation.I2NPDatabaseLookupMessage) error {
			lookups++
			return nil
		},
		DatabaseSearchReplyFor: func(_ context.Context, owner foundation.Hash, _ foundation.I2NPDatabaseSearchReplyMessage) error {
			searchOwners = append(searchOwners, owner)
			return nil
		},
		DatabaseStoreFlood: func(dataplane.RouterI2NPSource, foundation.I2NPDatabaseStoreMessage) error {
			storeFloods++
			return nil
		},
		DatabaseStoreReply: func(context.Context, foundation.Hash, uint32, foundation.I2NPDeliveryStatusMessage) error {
			storeReplies++
			return nil
		},
		DeliveryStatusFrom: statusMux.SinkFrom,
		TunnelBuild: func(_ context.Context, _ dataplane.RouterI2NPSource, _ foundation.I2NPBuildRecords, _ foundation.I2NPMessage) error {
			transitBuilds++
			return nil
		},
		OutboundTunnelBuildReplyFor: func(owner foundation.Hash, _ foundation.I2NPMessage) error {
			replyOwners = append(replyOwners, owner)
			return nil
		},
		TunnelTestFrom: func(source dataplane.RouterI2NPSource, _ foundation.I2NPDeliveryStatusMessage) error {
			tunnelTests = append(tunnelTests, source)
			return nil
		},
	})
	service.SetTunnelDataSink(func(foundation.I2NPMessage) error {
		tunnelDataCalls++
		return nil
	})
	service.SetTunnelGatewaySink(func(uint32, foundation.I2NPMessage) error {
		tunnelGatewayCalls++
		return nil
	})

	// 1. Client inbound tunnel (InboundOwner: destA) and exploratory inbound
	// tunnel (Exploratory: true) MUST drop DatabaseLookup, ShortTunnelBuild,
	// TunnelData, and TunnelGateway (blocking hosting-router deanonymization).
	lookupPayload := make([]byte, 32+32+1+2)
	copy(lookupPayload[:32], key[:])
	lookupPayload[32] = 9
	lookupMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseLookup, ID: 1, Expiration: now + 60_000}, Payload: lookupPayload}
	if err := service.HandleDestinationInboundI2NP(destA, lookupMsg, now, false); err != nil {
		t.Fatalf("HandleDestinationInboundI2NP(DatabaseLookup) = %v", err)
	}
	if err := service.HandleExploratoryInboundI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseLookup, ID: 2, Expiration: now + 60_000}, Payload: lookupPayload}, now, false); err != nil {
		t.Fatalf("HandleExploratoryInboundI2NP(DatabaseLookup) = %v", err)
	}
	shortBuildPayload := make([]byte, 1+218)
	shortBuildPayload[0] = 1
	if err := service.HandleDestinationInboundI2NP(destA, foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: 3, Expiration: now + 60_000}, Payload: shortBuildPayload}, now, false); err != nil {
		t.Fatalf("HandleDestinationInboundI2NP(ShortTunnelBuild) = %v", err)
	}
	if err := service.HandleExploratoryInboundI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: 4, Expiration: now + 60_000}, Payload: shortBuildPayload}, now, false); err != nil {
		t.Fatalf("HandleExploratoryInboundI2NP(ShortTunnelBuild) = %v", err)
	}
	tunnelDataPayload := make([]byte, foundation.I2NPTunnelDataMessageLen)
	binary.BigEndian.PutUint32(tunnelDataPayload[:4], 77)
	if err := service.HandleDestinationInboundI2NP(destA, foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelData, ID: 5, Expiration: now + 60_000}, Payload: tunnelDataPayload}, now, false); err != nil {
		t.Fatalf("HandleDestinationInboundI2NP(TunnelData) = %v", err)
	}
	embeddedDS := make([]byte, 12)
	binary.BigEndian.PutUint32(embeddedDS[:4], 1)
	binary.BigEndian.PutUint64(embeddedDS[4:], now)
	embeddedMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 6, Expiration: now + 60_000}, Payload: embeddedDS}
	embeddedWire := make([]byte, embeddedMsg.EncodedLen())
	if _, err := embeddedMsg.MarshalTo(embeddedWire); err != nil {
		t.Fatal(err)
	}
	gwPayload := make([]byte, foundation.I2NPTunnelGatewayHeaderLen+len(embeddedWire))
	binary.BigEndian.PutUint32(gwPayload[:4], 88)
	binary.BigEndian.PutUint16(gwPayload[4:6], uint16(len(embeddedWire)))
	copy(gwPayload[6:], embeddedWire)
	if err := service.HandleDestinationInboundI2NP(destA, foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelGateway, ID: 7, Expiration: now + 60_000}, Payload: gwPayload}, now, false); err != nil {
		t.Fatalf("HandleDestinationInboundI2NP(TunnelGateway) = %v", err)
	}
	// Defense-in-depth: direct HandleControl on client inbound also drops DatabaseLookup & ShortTunnelBuild.
	if err := queue.HandleControl(t.Context(), dataplane.RouterControlMessage{Source: dataplane.RouterI2NPSource{InboundOwner: destA}, Message: lookupMsg, NowMillis: now}); err != nil {
		t.Fatalf("HandleControl(client DatabaseLookup) = %v", err)
	}
	if err := queue.HandleControl(t.Context(), dataplane.RouterControlMessage{Source: dataplane.RouterI2NPSource{InboundOwner: destA}, Message: foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPShortTunnelBuild, ID: 8, Expiration: now + 60_000}, Payload: shortBuildPayload}, NowMillis: now}); err != nil {
		t.Fatalf("HandleControl(client ShortTunnelBuild) = %v", err)
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if lookups != 0 || transitBuilds != 0 || tunnelDataCalls != 0 || tunnelGatewayCalls != 0 {
		t.Fatalf("inbound tunnel exposed router authority: lookups=%d transitBuilds=%d tunnelData=%d tunnelGateway=%d", lookups, transitBuilds, tunnelDataCalls, tunnelGatewayCalls)
	}

	// 2. Exploratory inbound tunnels MUST drop unexpected (ReplyToken == 0) and
	// reply-requesting (ReplyToken != 0) DatabaseStores without admitting into
	// publishedLeases, flooding, or emitting DatabaseStoreReply ACKs.
	expPayload, expKey := testEncryptedDatabaseStore(t, 44, 7)
	expParsed, err := foundation.I2NPParseDatabaseStore(expPayload)
	if err != nil {
		t.Fatal(err)
	}
	expUnpubPayload, err := foundation.NetworkDatabaseMarshalDatabaseStore(expKey, expParsed.Type, expParsed.Data, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = service.HandleExploratoryInboundI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 18, Expiration: now + 60_000}, Payload: expPayload}, now, false)
	_ = service.HandleExploratoryInboundI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 19, Expiration: now + 60_000}, Payload: expUnpubPayload}, now, false)
	_ = queue.HandleControl(t.Context(), dataplane.RouterControlMessage{Source: dataplane.RouterI2NPSource{Exploratory: true}, Message: foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 190, Expiration: now + 60_000}, Payload: expPayload}, NowMillis: now})
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := db.StoredPublishedLeaseSet(expKey, now); ok || storeFloods != 0 || storeReplies != 0 {
		t.Fatalf("exploratory inbound DatabaseStore leaked: published=%t floods=%d replies=%d", ok, storeFloods, storeReplies)
	}

	// 3. DatabaseSearchReply scopes strictly to InboundOwner, drops Transit,
	// rejects forged reply.From != Source.Peer on Direct ingress, and never
	// delivers direct router replies to client destinations.
	dsrPeer := foundation.Hash{5}
	dsrPayload := make([]byte, 32+1+32)
	copy(dsrPayload[:32], key[:])
	dsrPayload[32] = 0
	copy(dsrPayload[33:], dsrPeer[:])
	if err := service.HandleTransitI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 20, Expiration: now + 60_000}, Payload: dsrPayload}, now, false); err != nil {
		t.Fatalf("HandleTransitI2NP(DSR) = %v", err)
	}
	// Direct peer != reply.From MUST be dropped.
	if err := service.HandleI2NPFrom(foundation.Hash{9}, foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 21, Expiration: now + 60_000}, Payload: dsrPayload}, now, false); err != nil {
		t.Fatalf("HandleI2NPFrom(spoofed DSR) = %v", err)
	}
	// Direct peer == reply.From reaches router exploratory domain (Hash{}).
	if err := service.HandleI2NPFrom(dsrPeer, foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 210, Expiration: now + 60_000}, Payload: dsrPayload}, now, false); err != nil {
		t.Fatalf("HandleI2NPFrom(matching DSR) = %v", err)
	}
	// Unencrypted outer DatabaseSearchReply on client inbound tunnel is dropped
	// (client lookups require Proposal 154 ECIES AuthenticatedLookupReply).
	if err := service.HandleDestinationInboundI2NP(destA, foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 22, Expiration: now + 60_000}, Payload: dsrPayload}, now, false); err != nil {
		t.Fatalf("HandleDestinationInboundI2NP(unencrypted DSR) = %v", err)
	}
	if err := queue.Enqueue(dataplane.RouterControlMessage{Source: dataplane.RouterI2NPSource{InboundOwner: destA}, Message: foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 23, Expiration: now + 60_000}, Payload: dsrPayload}, NowMillis: now, AuthenticatedLookupReply: true}); err != nil {
		t.Fatalf("Enqueue(authenticated destA DSR) = %v", err)
	}
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(searchOwners) != 2 || searchOwners[0] != (foundation.Hash{}) || searchOwners[1] != destA {
		t.Fatalf("DatabaseSearchReply owners = %v, want [Hash{} destA]", searchOwners)
	}

	// 4. DeliveryStatus provenance scoping: client tokens reject Direct,
	// Transit, Exploratory, and cross-destination inbound; routerPublisher
	// accepts DirectOnly (rejecting Exploratory and Client); exploratory health
	// accepts Exploratory only (rejecting Direct, Transit, and Client).
	makeDS := func(id, msgID uint32) foundation.I2NPMessage {
		p := make([]byte, 12)
		binary.BigEndian.PutUint32(p[:4], id)
		binary.BigEndian.PutUint64(p[4:], now)
		return foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: msgID, Expiration: now + 60_000}, Payload: p}
	}
	// Cross-destination and direct/transit/exploratory probes for destA's token 2001 MUST fail.
	_ = service.HandleI2NPFrom(foundation.Hash{9}, makeDS(2001, 30), now, false)
	_ = service.HandleTransitI2NP(makeDS(2001, 31), now, false)
	_ = service.HandleDestinationInboundI2NP(destB, makeDS(2001, 32), now, false)
	_ = service.HandleExploratoryInboundI2NP(makeDS(2001, 33), now, false)
	// Direct/transit probes for exploratory health token 1002 MUST fail.
	_ = service.HandleI2NPFrom(foundation.Hash{9}, makeDS(1002, 34), now, false)
	_ = service.HandleTransitI2NP(makeDS(1002, 35), now, false)
	// Client inbound and Exploratory probes for routerPublisher DirectOnly token 1001 MUST fail.
	_ = service.HandleDestinationInboundI2NP(destA, makeDS(1001, 36), now, false)
	_ = service.HandleExploratoryInboundI2NP(makeDS(1001, 360), now, false)
	// Legitimate deliveries MUST succeed.
	_ = service.HandleI2NPFrom(foundation.Hash{9}, makeDS(1001, 37), now, false)
	_ = service.HandleExploratoryInboundI2NP(makeDS(1002, 38), now, false)
	_ = service.HandleDestinationInboundI2NP(destA, makeDS(2001, 39), now, false)
	_ = service.HandleDestinationInboundI2NP(destB, makeDS(2002, 40), now, false)
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if routerPubStatus != 1 || exploratoryHealthStatus != 1 || destAStatus != 1 || destBStatus != 1 {
		t.Fatalf("DeliveryStatus counts routerPub=%d expHealth=%d destA=%d destB=%d, want 1/1/1/1", routerPubStatus, exploratoryHealthStatus, destAStatus, destBStatus)
	}

	// 5. OutboundTunnelBuildReply and TunnelTest reject Direct, Transit, and
	// (for TunnelTest) client InboundOwner.
	obReplyPayload := make([]byte, 1+218)
	obReplyPayload[0] = 1
	obReplyMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPOutboundTunnelBuildReply, ID: 50, Expiration: now + 60_000}, Payload: obReplyPayload}
	_ = queue.HandleControl(t.Context(), dataplane.RouterControlMessage{Source: dataplane.RouterI2NPSource{Direct: true}, Message: obReplyMsg, NowMillis: now})
	_ = queue.HandleControl(t.Context(), dataplane.RouterControlMessage{Source: dataplane.RouterI2NPSource{Transit: true}, Message: obReplyMsg, NowMillis: now})
	_ = queue.HandleControl(t.Context(), dataplane.RouterControlMessage{Source: dataplane.RouterI2NPSource{InboundOwner: destA}, Message: obReplyMsg, NowMillis: now})
	if len(replyOwners) != 1 || replyOwners[0] != destA {
		t.Fatalf("OutboundTunnelBuildReply owners = %v, want [destA]", replyOwners)
	}
	ttMsg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelTest, ID: 51, Expiration: now + 60_000}, Payload: makeDS(99, 51).Payload}
	_ = service.HandleI2NPFrom(foundation.Hash{9}, ttMsg, now, false)
	_ = service.HandleTransitI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelTest, ID: 52, Expiration: now + 60_000}, Payload: ttMsg.Payload}, now, false)
	_ = service.HandleDestinationInboundI2NP(destA, foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelTest, ID: 520, Expiration: now + 60_000}, Payload: ttMsg.Payload}, now, false)
	_ = service.HandleExploratoryInboundI2NP(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPTunnelTest, ID: 53, Expiration: now + 60_000}, Payload: ttMsg.Payload}, now, false)
	if err := queue.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(tunnelTests) != 1 || !tunnelTests[0].Exploratory {
		t.Fatalf("TunnelTest sources = %+v, want 1 Exploratory", tunnelTests)
	}
}

func TestSharedPublicationTokenRegistryEnforcesDeliveryStatusOwnership(t *testing.T) {
	localRouterAddr, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	localRouterInfo, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2, Local: localRouterAddr})
	if err != nil {
		t.Fatal(err)
	}
	if err := localRouterInfo.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	now := localRouterInfo.Snapshot().Published
	db := controlplanenetdb.NewDatabase(localRouterInfo.Snapshot().Hash(), controlplanenetdb.DefaultBucketCapacity)
	ffAddr, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	ffInfo, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 2, Local: ffAddr, Floodfill: true, Reachability: ReachabilityReachable})
	if err != nil {
		t.Fatal(err)
	}
	if err := ffInfo.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	ffParsed, err := foundation.NetworkDatabaseParseRouterInfo(ffInfo.Snapshot().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AdmitRouterInfo(ffParsed, true, now); err != nil {
		t.Fatal(err)
	}

	var nextToken uint32 = 100
	nextID := func() uint32 {
		nextToken += 2
		return nextToken
	}
	registry := controlplanenetdb.NewPublicationTokenRegistry(func() uint64 { return now }, nextID)
	defer registry.Close()

	var routerToken, destAToken, destBToken uint32
	captureToken := func(dst *uint32) controlplanenetdb.LeaseSetPublishSenderFunc {
		return func(_ context.Context, _ controlplanenetdb.RouterRef, msg foundation.I2NPMessage) error {
			store, parseErr := foundation.I2NPParseDatabaseStore(msg.Payload)
			if parseErr != nil {
				return parseErr
			}
			*dst = store.ReplyToken
			return nil
		}
	}

	routerPub, err := controlplanenetdb.NewRouterInfoPublisher(controlplanenetdb.RouterInfoPublisherConfig{
		Local: localRouterInfo, Database: db, Sender: captureToken(&routerToken),
		ReplyPath: testReplyPathFunc(func() (foundation.Hash, uint32, bool) {
			return localRouterInfo.Snapshot().Hash(), 0, true
		}),
		Registry: registry, Now: func() uint64 { return now }, Random: nextID, FloodfillLimit: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	makeClientPub := func(tokenDst *uint32, tunnelID uint32) (foundation.Hash, *controlplanenetdb.LeaseSetPublisher) {
		t.Helper()
		dest, genErr := foundation.GenerateLocalDestination()
		if genErr != nil {
			t.Fatal(genErr)
		}
		t.Cleanup(dest.ReleaseSensitive)
		ls2, lsErr := controlplanenetdb.NewLocalLeaseSet2(dest)
		if lsErr != nil {
			t.Fatal(lsErr)
		}
		pub, pubErr := controlplanenetdb.NewLeaseSetPublisher(controlplanenetdb.LeaseSetPublisherConfig{
			Local2: ls2, Database: db, Sender: captureToken(tokenDst),
			InboundLeases: controlplanenetdb.InboundLeaseSourceFunc(func(uint64) []foundation.NetworkDatabaseLease {
				return []foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{8}, TunnelID: tunnelID, EndDate: now + 600_000}}
			}),
			ReplyPath: testReplyPathFunc(func() (foundation.Hash, uint32, bool) {
				return foundation.Hash{8}, tunnelID, true
			}),
			Registry: registry, Sign: dest.Sign, Now: func() uint64 { return now }, Random: nextID, FloodfillLimit: 1,
		})
		if pubErr != nil {
			t.Fatal(pubErr)
		}
		t.Cleanup(pub.Close)
		return dest.Hash(), pub
	}

	destA, pubA := makeClientPub(&destAToken, 701)
	destB, pubB := makeClientPub(&destBToken, 702)

	if sent, err := routerPub.Maintain(t.Context()); err != nil || sent != 1 || routerToken == 0 {
		t.Fatalf("routerPub.Maintain = (%d, %v), token=%d", sent, err, routerToken)
	}
	if sent, err := pubA.Maintain(t.Context()); err != nil || sent != 1 || destAToken == 0 {
		t.Fatalf("pubA.Maintain = (%d, %v), token=%d", sent, err, destAToken)
	}
	if sent, err := pubB.Maintain(t.Context()); err != nil || sent != 1 || destBToken == 0 {
		t.Fatalf("pubB.Maintain = (%d, %v), token=%d", sent, err, destBToken)
	}

	statusMux := NewDeliveryStatusMux()
	statusMux.RegisterScoped(DeliveryStatusScopeDirectOnly, foundation.Hash{}, routerPub)
	statusMux.RegisterScoped(DeliveryStatusScopeClient, destA, pubA)
	statusMux.RegisterScoped(DeliveryStatusScopeClient, destB, pubB)

	// Cross-domain attacks MUST fail without confirming or retiring tokens:
	// 1. Direct peer sending destA's token MUST NOT confirm via routerPub.
	if statusMux.HandleDeliveryStatusFrom(dataplane.RouterI2NPSource{Peer: foundation.Hash{9}, Direct: true}, foundation.I2NPDeliveryStatusMessage{MessageID: destAToken, Timestamp: now}) {
		t.Fatal("direct peer confirmed destA LeaseSet token through shared PublicationTokenRegistry")
	}
	// 2. Exploratory inbound sending routerToken or destAToken MUST fail.
	if statusMux.HandleDeliveryStatusFrom(dataplane.RouterI2NPSource{Exploratory: true}, foundation.I2NPDeliveryStatusMessage{MessageID: routerToken, Timestamp: now}) {
		t.Fatal("exploratory inbound confirmed routerPub DirectOnly token")
	}
	if statusMux.HandleDeliveryStatusFrom(dataplane.RouterI2NPSource{Exploratory: true}, foundation.I2NPDeliveryStatusMessage{MessageID: destAToken, Timestamp: now}) {
		t.Fatal("exploratory inbound confirmed destA client token")
	}
	// 3. Co-located destB inbound sending destA's or routerPub's token MUST fail.
	if statusMux.HandleDeliveryStatusFrom(dataplane.RouterI2NPSource{InboundOwner: destB}, foundation.I2NPDeliveryStatusMessage{MessageID: destAToken, Timestamp: now}) {
		t.Fatal("destB inbound confirmed destA LeaseSet token through shared PublicationTokenRegistry")
	}
	if statusMux.HandleDeliveryStatusFrom(dataplane.RouterI2NPSource{InboundOwner: destB}, foundation.I2NPDeliveryStatusMessage{MessageID: routerToken, Timestamp: now}) {
		t.Fatal("destB inbound confirmed routerPub token through shared PublicationTokenRegistry")
	}
	if pubA.Confirmed() || pubB.Confirmed() {
		t.Fatal("client publishers confirmed despite only cross-domain probes")
	}

	// Legitimate provenance deliveries MUST still confirm (proving failed probes did not burn tokens).
	if !statusMux.HandleDeliveryStatusFrom(dataplane.RouterI2NPSource{Peer: foundation.Hash{9}, Direct: true}, foundation.I2NPDeliveryStatusMessage{MessageID: routerToken, Timestamp: now}) {
		t.Fatal("legitimate direct DeliveryStatus failed to confirm routerPub")
	}
	if !statusMux.HandleDeliveryStatusFrom(dataplane.RouterI2NPSource{InboundOwner: destA}, foundation.I2NPDeliveryStatusMessage{MessageID: destAToken, Timestamp: now}) || !pubA.Confirmed() {
		t.Fatal("legitimate destA inbound DeliveryStatus failed to confirm pubA")
	}
	if !statusMux.HandleDeliveryStatusFrom(dataplane.RouterI2NPSource{InboundOwner: destB}, foundation.I2NPDeliveryStatusMessage{MessageID: destBToken, Timestamp: now}) || !pubB.Confirmed() {
		t.Fatal("legitimate destB inbound DeliveryStatus failed to confirm pubB")
	}
}

type deliveryStatusFunc func(foundation.I2NPDeliveryStatusMessage) bool

func (f deliveryStatusFunc) HandleDeliveryStatus(status foundation.I2NPDeliveryStatusMessage) bool {
	return f(status)
}

type testReplyPathFunc func() (foundation.Hash, uint32, bool)

func (f testReplyPathFunc) NetDBReplyPath() (foundation.Hash, uint32, bool) { return f() }

func TestControlDispatcherDropsQueuedPrivateRepliesAcrossDestinationRestart(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	destA := foundation.Hash{0xA9}

	buildSignedLS2Msg := func(id uint32) (foundation.Hash, foundation.I2NPMessage) {
		t.Helper()
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(local.ReleaseSensitive)
		ls2, err := controlplanenetdb.NewLocalLeaseSet2(local)
		if err != nil {
			t.Fatal(err)
		}
		if err := ls2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{
			Gateway:  foundation.Hash{byte(id)},
			TunnelID: id,
			EndDate:  now + 600_000,
		}}); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n, err := ls2.MarshalTo(buf, now, local.Sign)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := foundation.NetworkDatabaseMarshalDatabaseStore(local.Hash(), foundation.I2NPStoreLeaseSet2, buf[:n], 0, foundation.Hash{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return local.Hash(), foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: id, Expiration: now + 60_000},
			Payload: payload,
		}
	}

	targetKey1, storeMsg1 := buildSignedLS2Msg(101)
	targetKey2, storeMsg2 := buildSignedLS2Msg(102)

	var searchPayload [32 + 1 + 32]byte
	fromHash := foundation.Hash{0xFE}
	copy(searchPayload[:32], targetKey1[:])
	copy(searchPayload[33:], fromHash[:])
	searchMsg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 103, Expiration: now + 60_000},
		Payload: searchPayload[:],
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var completedKeys []foundation.Hash
	var searchOwners []foundation.Hash

	db := controlplanenetdb.NewDatabase(foundation.Hash{1}, controlplanenetdb.DefaultBucketCapacity)
	gen1 := db.RegisterPrivateSubDB(destA)

	limits := dataplane.RouterDefaultControlQueueLimits()
	limits.Workers = 1
	dispatcher, err := NewControlDispatcher(db, ControlSinks{
		DeliveryStatusFrom: func(_ dataplane.RouterI2NPSource, status foundation.I2NPDeliveryStatusMessage) error {
			if status.MessageID == 999 {
				close(started)
				<-release
			}
			return nil
		},
		DatabaseStoreCompletedFor: func(_ context.Context, owner foundation.Hash, store foundation.I2NPDatabaseStoreMessage) {
			if owner == destA {
				completedKeys = append(completedKeys, store.Key)
			}
		},
		DatabaseSearchReplyFor: func(_ context.Context, owner foundation.Hash, _ foundation.I2NPDatabaseSearchReplyMessage) error {
			searchOwners = append(searchOwners, owner)
			return nil
		},
	}, ControlDispatcherConfig{QueueLimits: limits})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := dispatcher.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if err := dispatcher.Start(t.Context()); err != nil {
		t.Fatal(err)
	}

	// Pin the single worker goroutine so subsequent replies stay queued in ControlQueue.
	var blockerPayload [12]byte
	binary.BigEndian.PutUint32(blockerPayload[:4], 999)
	binary.BigEndian.PutUint64(blockerPayload[4:], now)
	if err := dispatcher.Enqueue(dataplane.RouterControlMessage{
		Source:    dataplane.RouterI2NPSource{Peer: foundation.Hash{7}, Direct: true},
		Message:   foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: 999, Expiration: now + 60_000}, Payload: blockerPayload[:]},
		NowMillis: now,
	}); err != nil {
		t.Fatal(err)
	}
	<-started

	// Queue private replies belonging to destA generation 1:
	// - storeMsg1 relies on Enqueue capturing gen1 automatically.
	// - storeMsg2 carries gen1 pre-stamped by GarlicReceiver / ReplyKeyRegistry.
	// - searchMsg relies on Enqueue capturing gen1 automatically.
	if err := dispatcher.Enqueue(dataplane.RouterControlMessage{
		Source:                   dataplane.RouterI2NPSource{InboundOwner: destA},
		Message:                  storeMsg1,
		NowMillis:                now,
		PrivateStore:             true,
		AuthenticatedLookupReply: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Enqueue(dataplane.RouterControlMessage{
		Source:                   dataplane.RouterI2NPSource{InboundOwner: destA},
		OwnerGeneration:          gen1,
		Message:                  storeMsg2,
		NowMillis:                now,
		PrivateStore:             true,
		AuthenticatedLookupReply: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Enqueue(dataplane.RouterControlMessage{
		Source:                   dataplane.RouterI2NPSource{InboundOwner: destA},
		Message:                  searchMsg,
		NowMillis:                now,
		AuthenticatedLookupReply: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Destination closes and restarts under the exact same identity while the
	// old replies are still queued in ControlQueue.
	db.RemovePrivateSubDB(destA)
	gen2 := db.RegisterPrivateSubDB(destA)
	if gen2 <= gen1 {
		t.Fatalf("restarted generation = %d, want > %d", gen2, gen1)
	}

	// Late pre-stamped gen1 reply arriving after restart must be dropped at Enqueue.
	if err := dispatcher.Enqueue(dataplane.RouterControlMessage{
		Source:                   dataplane.RouterI2NPSource{InboundOwner: destA},
		OwnerGeneration:          gen1,
		Message:                  storeMsg2,
		NowMillis:                now,
		PrivateStore:             true,
		AuthenticatedLookupReply: true,
	}); err != nil {
		t.Fatal(err)
	}

	close(release)
	if err := dispatcher.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}

	if _, ok := db.LeaseSet2For(destA, targetKey1); ok {
		t.Fatal("queued gen1 LeaseSet2 survived destination restart into gen2 cache")
	}
	if _, ok := db.LeaseSet2For(destA, targetKey2); ok {
		t.Fatal("pre-stamped gen1 LeaseSet2 survived destination restart into gen2 cache")
	}
	if len(completedKeys) != 0 {
		t.Fatalf("queued gen1 DatabaseStore completed gen2 lookups: %v", completedKeys)
	}
	if len(searchOwners) != 0 {
		t.Fatalf("queued gen1 DatabaseSearchReply delivered to gen2 RequestManager: %v", searchOwners)
	}

	// Fresh gen2 replies must be admitted and delivered normally.
	if err := dispatcher.Enqueue(dataplane.RouterControlMessage{
		Source:                   dataplane.RouterI2NPSource{InboundOwner: destA},
		OwnerGeneration:          gen2,
		Message:                  storeMsg1,
		NowMillis:                now,
		PrivateStore:             true,
		AuthenticatedLookupReply: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Enqueue(dataplane.RouterControlMessage{
		Source:                   dataplane.RouterI2NPSource{InboundOwner: destA},
		Message:                  searchMsg,
		NowMillis:                now,
		AuthenticatedLookupReply: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.LeaseSet2For(destA, targetKey1); !ok {
		t.Fatal("fresh gen2 LeaseSet2 was not admitted into gen2 cache")
	}
	if len(completedKeys) != 1 || completedKeys[0] != targetKey1 {
		t.Fatalf("gen2 completedKeys = %v, want [%x]", completedKeys, targetKey1[:4])
	}
	if len(searchOwners) != 1 || searchOwners[0] != destA {
		t.Fatalf("gen2 searchOwners = %v, want [%x]", searchOwners, destA[:4])
	}
}
