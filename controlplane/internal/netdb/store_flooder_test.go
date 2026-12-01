package netdb

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/foundation"
)

type storeFloodCapture struct {
	mu sync.Mutex
	// +checklocks:mu
	targets []foundation.Hash
	// +checklocks:mu
	stores []foundation.I2NPDatabaseStoreMessage
}

func (s *storeFloodCapture) Send(_ context.Context, target RouterRef, message foundation.I2NPMessage) error {
	store, err := foundation.I2NPParseDatabaseStore(message.Payload)
	if err != nil {
		return err
	}
	store.Data = append([]byte(nil), store.Data...)
	s.mu.Lock()
	s.targets = append(s.targets, target.Hash)
	s.stores = append(s.stores, store)
	s.mu.Unlock()
	return nil
}

func (s *storeFloodCapture) snapshot() ([]foundation.Hash, []foundation.I2NPDatabaseStoreMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]foundation.Hash(nil), s.targets...), append([]foundation.I2NPDatabaseStoreMessage(nil), s.stores...)
}

func TestStoreFlooderPropagatesNewReplyRequestOnce(t *testing.T) {
	local, source, key := requestTestHash(1), requestTestHash(2), requestTestHash(99)
	database := NewDatabase(local, DefaultBucketCapacity)
	for value := byte(2); value <= 8; value++ {
		addRequestTestFloodfill(database, requestTestHash(value))
	}
	now := uint64(1_000)
	capture := new(storeFloodCapture)
	flooder, err := NewStoreFlooder(StoreFlooderConfig{
		Database: database, Sender: capture, Local: local,
		Now: func() uint64 { return now }, Random: func() uint32 { return 7 },
	})
	if err != nil {
		t.Fatal(err)
	}
	job := storeFloodJob{source: source, store: foundation.I2NPDatabaseStoreMessage{
		Key: key, Type: foundation.I2NPStoreLeaseSet2, Data: []byte{1, 2, 3},
		ReplyToken: 9, ReplyGateway: requestTestHash(10), ReplyTunnelID: 11,
	}}
	flooder.flood(context.Background(), &job)
	targets, stores := capture.snapshot()
	if len(targets) != storeFlooderTargets || len(stores) != storeFlooderTargets {
		t.Fatalf("flooded targets/stores = %d/%d, want %d", len(targets), len(stores), storeFlooderTargets)
	}
	seen := make(map[foundation.Hash]struct{}, len(targets))
	for index, target := range targets {
		if target == local || target == source {
			t.Fatalf("store flooded to excluded peer %x", target)
		}
		if _, duplicate := seen[target]; duplicate {
			t.Fatalf("duplicate flood target %x", target)
		}
		seen[target] = struct{}{}
		store := stores[index]
		storeMismatch := store.Key != key || store.Type != foundation.I2NPStoreLeaseSet2 || string(store.Data) != string(job.store.Data)
		replyRouteRetained := store.ReplyToken != 0 || store.ReplyTunnelID != 0 || store.ReplyGateway != (foundation.Hash{})
		if storeMismatch || replyRouteRetained {
			t.Fatalf("flooded store = %#v", store)
		}
	}
	flooder.flood(context.Background(), &job)
	if targets, _ = capture.snapshot(); len(targets) != storeFlooderTargets {
		t.Fatalf("duplicate store flooded %d messages", len(targets))
	}
	job.store.Data = []byte{1, 2, 4}
	flooder.flood(context.Background(), &job)
	if targets, _ = capture.snapshot(); len(targets) != 2*storeFlooderTargets {
		t.Fatalf("new store generation total messages = %d", len(targets))
	}
	job.store.Data = []byte{1, 2, 5}
	flooder.flood(context.Background(), &job)
	if targets, _ = capture.snapshot(); len(targets) != 3*storeFlooderTargets {
		t.Fatalf("third store generation total messages = %d", len(targets))
	}
	job.store.Data = []byte{1, 2, 6}
	flooder.flood(context.Background(), &job)
	if targets, _ = capture.snapshot(); len(targets) != 3*storeFlooderTargets {
		t.Fatalf("fourth store generation bypassed Java flood throttle: %d messages", len(targets))
	}
	now += storeFlooderThrottleWindow
	job.store.Data = []byte{1, 2, 7}
	flooder.flood(context.Background(), &job)
	if targets, _ = capture.snapshot(); len(targets) != 4*storeFlooderTargets {
		t.Fatalf("post-window store generation total messages = %d", len(targets))
	}
}

func TestStoreFlooderNextRoutingKeyWindowMatchesJava(t *testing.T) {
	now := uint64(time.Date(2030, time.January, 2, 23, 55, 0, 0, time.UTC).UnixMilli())
	destination, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()
	local, err := NewLocalLeaseSet2(destination)
	if err != nil {
		t.Fatal(err)
	}
	if err = local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: requestTestHash(1), TunnelID: 2, EndDate: now + 10*60_000}}); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(wire, now, destination.Sign)
	if err != nil {
		t.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: destination.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: wire[:n]}
	if !storeNeedsNextRoutingKey(store, now) {
		t.Fatal("LeaseSet spanning UTC midnight omitted next-day routing key")
	}
	noon := uint64(time.Date(2030, time.January, 2, 12, 0, 0, 0, time.UTC).UnixMilli())
	if storeNeedsNextRoutingKey(store, noon) {
		t.Fatal("midday LeaseSet requested next-day routing key")
	}
	if !storeNeedsNextRoutingKey(foundation.I2NPDatabaseStoreMessage{Type: foundation.I2NPStoreRouterInfo}, now-20*60_000) {
		t.Fatal("RouterInfo inside Java 45-minute window omitted next-day routing key")
	}
}

func TestStoreFlooderEnqueueSkipsPropagationTrafficAndOwnsPayload(t *testing.T) {
	now := uint64(1_700_000_000_000)
	local := requestTestHash(1)
	database := NewDatabase(local, DefaultBucketCapacity)
	destination, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer destination.ReleaseSensitive()
	localLeaseSet, err := NewLocalLeaseSet2(destination)
	if err != nil {
		t.Fatal(err)
	}
	if err = localLeaseSet.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{Gateway: requestTestHash(4), TunnelID: 5, EndDate: now + 10*60_000}}); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := localLeaseSet.MarshalTo(wire, now, destination.Sign)
	if err != nil {
		t.Fatal(err)
	}
	current := foundation.I2NPDatabaseStoreMessage{Key: destination.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: wire[:n]}
	if err = database.HandleDatabaseStore(current, false, now); err != nil {
		t.Fatal(err)
	}
	flooder, err := NewStoreFlooder(StoreFlooderConfig{
		Database: database, Sender: new(storeFloodCapture), Local: local,
		Now: func() uint64 { return now }, Random: func() uint32 { return 1 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = flooder.Enqueue(requestTestHash(2), current); err != nil || len(flooder.jobs) != 0 {
		t.Fatalf("propagation store enqueue = %v, queue=%d", err, len(flooder.jobs))
	}
	payload := append([]byte(nil), current.Data...)
	store := current
	store.Data, store.ReplyToken = payload, 1
	if err = flooder.Enqueue(requestTestHash(2), store); err != nil {
		t.Fatal(err)
	}
	clear(payload)
	job := <-flooder.jobs
	if !bytes.Equal(job.store.Data, current.Data) || job.store.ReplyToken != 0 {
		t.Fatalf("owned queued store = %#v", job.store)
	}
	clear(job.store.Data)
	stale := store
	stale.Data = append([]byte(nil), current.Data...)
	stale.Data[len(stale.Data)-1] ^= 1
	if err = flooder.Enqueue(requestTestHash(2), stale); err != nil || len(flooder.jobs) != 0 {
		t.Fatalf("stale store enqueue = %v, queue=%d", err, len(flooder.jobs))
	}
	if err = flooder.Close(); err != nil {
		t.Fatal(err)
	}
	store.Data = current.Data
	if err = flooder.Enqueue(requestTestHash(2), store); !errors.Is(err, ErrStoreFlooderClosed) {
		t.Fatalf("closed enqueue error = %v", err)
	}
}

func TestStoreFlooderThrottleCountSaturatesWithoutWrap(t *testing.T) {
	local, key := requestTestHash(1), requestTestHash(99)
	flooder, err := NewStoreFlooder(StoreFlooderConfig{
		Database: NewDatabase(local, DefaultBucketCapacity),
		Sender:   new(storeFloodCapture),
		Local:    local,
		Now:      func() uint64 { return 1_000 },
		Random:   func() uint32 { return 7 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer flooder.Close()

	allowed := 0
	for i := range 270 {
		data := []byte{byte(i), byte(i >> 8), 0xaa}
		store := foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2, Data: data}
		if flooder.markNew(store, 1_000) {
			allowed++
		}
	}
	if allowed != storeFlooderMaxFloodsPerKey {
		t.Fatalf("allowed floods = %d, want %d (uint8 counter wrapped)", allowed, storeFlooderMaxFloodsPerKey)
	}
}

type blockingFloodSender struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *blockingFloodSender) Send(_ context.Context, _ RouterRef, _ foundation.I2NPMessage) error {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return nil
}

func TestStoreFlooderCloseUnstartedDrainsAndConcurrentCloseWaits(t *testing.T) {
	local := requestTestHash(1)
	database := NewDatabase(local, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(3))

	unstarted, err := NewStoreFlooder(StoreFlooderConfig{
		Database: database, Sender: new(storeFloodCapture), Local: local,
		Now: func() uint64 { return 1_000 }, Random: func() uint32 { return 1 },
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte{0xde, 0xad, 0xbe, 0xef}
	unstarted.jobs <- storeFloodJob{store: foundation.I2NPDatabaseStoreMessage{Key: requestTestHash(9), Data: payload}}
	if err = unstarted.Close(); err != nil {
		t.Fatal(err)
	}
	if len(unstarted.jobs) != 0 {
		t.Fatalf("unstarted Close left %d jobs queued", len(unstarted.jobs))
	}
	for i, b := range payload {
		if b != 0 {
			t.Fatalf("unstarted Close left payload[%d] = %x non-zero", i, b)
		}
	}

	synctest.Test(t, func(t *testing.T) {
		sender := &blockingFloodSender{started: make(chan struct{}), release: make(chan struct{})}
		started, err := NewStoreFlooder(StoreFlooderConfig{
			Database: database, Sender: sender, Local: local,
			Now: func() uint64 { return 1_000 }, Random: func() uint32 { return 1 },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = started.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		started.jobs <- storeFloodJob{store: foundation.I2NPDatabaseStoreMessage{Key: requestTestHash(9), Type: foundation.I2NPStoreLeaseSet2, Data: []byte{1, 2, 3}}}
		<-sender.started

		close1Done := make(chan struct{})
		close2Done := make(chan struct{})
		go func() { _ = started.Close(); close(close1Done) }()
		go func() { _ = started.Close(); close(close2Done) }()
		synctest.Wait()

		select {
		case <-close1Done:
			t.Fatal("first Close returned before worker exited")
		case <-close2Done:
			t.Fatal("second Close returned before worker exited")
		default:
		}

		close(sender.release)
		<-close1Done
		<-close2Done
	})
}
