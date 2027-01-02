package netdb

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/foundation"
)

var (
	errRequestTestTransportUnavailable = errors.New("transport unavailable")
	errFixedReaderExhausted            = errors.New("fixed reader exhausted")
)

type requestTestRoute struct {
	gateway   foundation.Hash
	tunnel    uint32
	viaTunnel bool
}

func (r requestTestRoute) DatabaseLookupReplyRoute() (foundation.Hash, uint32, bool) {
	return r.gateway, r.tunnel, r.viaTunnel
}

type requestTestSender struct {
	mu       sync.Mutex
	messages []foundation.I2NPMessage
	peers    []foundation.Hash
	contexts []error
	err      error
}

func (s *requestTestSender) Send(ctx context.Context, peer RouterRef, message foundation.I2NPMessage) error {
	s.mu.Lock()
	message.Payload = append([]byte(nil), message.Payload...)
	s.messages = append(s.messages, message)
	s.peers = append(s.peers, peer.Hash)
	s.contexts = append(s.contexts, ctx.Err())
	s.mu.Unlock()
	return s.err
}

func (s *requestTestSender) snapshot() []foundation.I2NPMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]foundation.I2NPMessage(nil), s.messages...)
}

func (s *requestTestSender) peersSnapshot() []foundation.Hash {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]foundation.Hash(nil), s.peers...)
}

func (s *requestTestSender) contextErrors() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.contexts...)
}

type failFirstRequestSender struct {
	mu sync.Mutex
	// +checklocks:mu
	failures int
	// +checklocks:mu
	attempted int
}

func (s *failFirstRequestSender) Send(context.Context, RouterRef, foundation.I2NPMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempted++
	if s.attempted <= s.failures {
		return errRequestTestTransportUnavailable
	}
	return nil
}

func (s *failFirstRequestSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempted
}

type interleavingRequestTestSender struct {
	requestTestSender
	blockPeer foundation.Hash
	entered   chan struct{}
	release   chan struct{}
	once      sync.Once
}

func (s *interleavingRequestTestSender) Send(ctx context.Context, peer RouterRef, message foundation.I2NPMessage) error {
	err := s.requestTestSender.Send(ctx, peer, message)
	if peer.Hash == s.blockPeer {
		s.once.Do(func() {
			close(s.entered)
			<-s.release
		})
	}
	return err
}

type blockingReferralRefreshSender struct {
	requestTestSender
	parentKey      foundation.Hash
	refreshKey     foundation.Hash
	parentSent     chan struct{}
	refreshEntered chan struct{}
	releaseRefresh chan struct{}
	parentCalls    int
	parentOnce     sync.Once
	refreshOnce    sync.Once
}

func (s *blockingReferralRefreshSender) Send(ctx context.Context, peer RouterRef, message foundation.I2NPMessage) error {
	err := s.requestTestSender.Send(ctx, peer, message)
	lookup, parseErr := foundation.I2NPParseDatabaseLookup(message.Payload)
	if parseErr != nil {
		return parseErr
	}
	switch lookup.Key {
	case s.parentKey:
		s.requestTestSender.mu.Lock()
		s.parentCalls++
		parentCalls := s.parentCalls
		s.requestTestSender.mu.Unlock()
		if parentCalls == 2 {
			s.parentOnce.Do(func() { close(s.parentSent) })
		}
	case s.refreshKey:
		s.refreshOnce.Do(func() { close(s.refreshEntered) })
		select {
		case <-s.releaseRefresh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

type cancelingRequestTestSender struct {
	entered chan struct{}
	once    sync.Once
}

func (s *cancelingRequestTestSender) Send(ctx context.Context, _ RouterRef, _ foundation.I2NPMessage) error {
	s.once.Do(func() { close(s.entered) })
	<-ctx.Done()
	return ctx.Err()
}

type cancelingRetryRequestTestSender struct {
	requestTestSender
	entered  chan struct{}
	canceled chan struct{}
}

func (s *cancelingRetryRequestTestSender) Send(ctx context.Context, peer RouterRef, message foundation.I2NPMessage) error {
	err := s.requestTestSender.Send(ctx, peer, message)
	if len(s.snapshot()) == 1 {
		return err
	}
	close(s.entered)
	<-ctx.Done()
	close(s.canceled)
	return ctx.Err()
}

func requestTestHash(value byte) foundation.Hash {
	var hash foundation.Hash
	hash[0] = value
	return hash
}

func addRequestTestFloodfill(database *Database, hash foundation.Hash) {
	database.Routers().putSyntheticForTest(hash, 0, true)
}

func TestBuildDatabaseLookupPayloads(t *testing.T) {
	key := requestTestHash(1)
	gateway := requestTestHash(2)
	exclusion := requestTestHash(3)

	routerPayload, err := BuildDatabaseLookup(key, RouterInfoLookup, requestTestRoute{gateway: gateway}, []foundation.Hash{exclusion})
	if err != nil {
		t.Fatal(err)
	}
	routerLookup, err := foundation.I2NPParseDatabaseLookup(routerPayload)
	if err != nil {
		t.Fatal(err)
	}
	if routerLookup.Key != key || routerLookup.From != gateway || routerLookup.Flags != 8 || routerLookup.ExcludedCount() != 1 {
		t.Fatalf("router lookup = %#v", routerLookup)
	}

	leasePayload, err := BuildDatabaseLookup(key, LeaseSetLookup, requestTestRoute{gateway: gateway, tunnel: 7, viaTunnel: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaseLookup, err := foundation.I2NPParseDatabaseLookup(leasePayload)
	if err != nil {
		t.Fatal(err)
	}
	if leaseLookup.Flags != 5 || leaseLookup.LookupType() != uint8(LeaseSetLookup) || leaseLookup.ReplyTunnelID != 7 || leaseLookup.ExcludedCount() != 0 {
		t.Fatalf("lease lookup = %#v", leaseLookup)
	}
}

func TestRequestManagerCoalescesFollowsSearchReplyAndCompletesStore(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	first, second, key := requestTestHash(1), requestTestHash(2), requestTestHash(9)
	addRequestTestFloodfill(database, first)
	addRequestTestFloodfill(database, second)
	sender := &requestTestSender{}
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8), tunnel: 4, viaTunnel: true}, RequestManagerConfig{
		Capacity: 2, MaxCandidates: 4, TimeoutMillis: 100, Now: func() uint64 { return now }, Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	firstWaiter, err := manager.LookupRouterInfo(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	secondWaiter, err := manager.LookupRouterInfo(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	messages := sender.snapshot()
	if len(messages) != 1 || messages[0].Header.ID != 1 || messages[0].Header.Expiration != 100+databaseLookupEnvelopeLifetime {
		t.Fatalf("initial sends = %#v", messages)
	}
	initial, err := foundation.I2NPParseDatabaseLookup(messages[0].Payload)
	if err != nil || initial.ExcludedCount() != 1 || initial.ReplyTunnelID != 4 {
		t.Fatalf("initial lookup = %#v, %v", initial, err)
	}

	peers := make([]byte, foundation.HashLength)
	copy(peers, second[:])
	manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: first, Peers: peers})
	manager.active.Wait()
	messages = sender.snapshot()
	if len(messages) != 2 || messages[1].Header.ID != 2 {
		t.Fatalf("follow-up sends = %#v", messages)
	}
	followUp, err := foundation.I2NPParseDatabaseLookup(messages[1].Payload)
	if err != nil || followUp.ExcludedCount() != 2 {
		t.Fatalf("follow-up lookup = %#v, %v", followUp, err)
	}
	if ref, _ := database.Routers().Get(first); !ref.Trusted {
		t.Fatal("queried floodfill that answered was not marked trusted")
	}
	if ref, _ := database.Routers().Get(second); ref.Trusted {
		t.Fatal("referred floodfill was marked trusted before answering")
	}

	manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreRouterInfo})
	for _, waiter := range []<-chan LookupResult{firstWaiter, secondWaiter} {
		result, ok := <-waiter
		if !ok || result.Err != nil || result.Key != key || result.Type != RouterInfoLookup {
			t.Fatalf("completion = %#v, open=%v", result, ok)
		}
	}
	if manager.Pending() != 0 {
		t.Fatalf("pending = %d", manager.Pending())
	}
}

func TestRequestManagerQueriesKnownLeaseSetReferralWithoutRefresh(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	first, referred, key := requestTestHash(1), requestTestHash(2), requestTestHash(9)
	addRequestTestFloodfill(database, first)
	addRequestTestFloodfill(database, referred)
	sender := new(requestTestSender)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 2, MaxCandidates: 4, TimeoutMillis: 10_000, Now: func() uint64 { return 100 },
		Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if _, err = manager.LookupLeaseSet(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	peers := make([]byte, foundation.HashLength)
	copy(peers, referred[:])
	manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: first, Peers: peers})
	manager.active.Wait()
	messages := sender.snapshot()
	if len(messages) != 2 {
		t.Fatalf("known LeaseSet referral sends = %d, want 2", len(messages))
	}
	followUp, err := foundation.I2NPParseDatabaseLookup(messages[1].Payload)
	if err != nil || followUp.ExcludedCount() != 2 {
		t.Fatalf("known LeaseSet referral lookup = %#v, %v", followUp, err)
	}
}

func TestRequestManagerDispatchesKnownParentBeforeBlockingUnknownReferralRefresh(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	first, second, unknown, key := requestTestHash(1), requestTestHash(2), requestTestHash(3), requestTestHash(9)
	addRequestTestFloodfill(database, first)
	addRequestTestFloodfill(database, second)
	sender := &blockingReferralRefreshSender{
		parentKey: key, refreshKey: unknown, parentSent: make(chan struct{}),
		refreshEntered: make(chan struct{}), releaseRefresh: make(chan struct{}),
	}
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 3, MaxCandidates: 4, TimeoutMillis: 10_000, Now: func() uint64 { return 100 },
		Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	defer close(sender.releaseRefresh)
	if _, err = manager.LookupLeaseSet(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	manager.mu.Lock()
	request := manager.pending[requestKey{key: key}]
	var initial foundation.Hash
	for _, candidate := range request.candidates {
		if candidate.sent {
			initial = candidate.hash
		}
	}
	manager.mu.Unlock()
	if initial == (foundation.Hash{}) {
		t.Fatal("initial LeaseSet lookup did not send")
	}
	peers := make([]byte, foundation.HashLength)
	copy(peers, unknown[:])
	replyDone := make(chan struct{})
	go func() {
		manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: initial, Peers: peers})
		close(replyDone)
	}()
	select {
	case <-sender.parentSent:
	case <-time.After(time.Second):
		t.Fatal("known parent candidate was blocked behind unknown referral refresh")
	}
	select {
	case <-sender.refreshEntered:
	case <-time.After(time.Second):
		t.Fatal("unknown referral refresh was not dispatched")
	}
	select {
	case <-replyDone:
	case <-time.After(time.Second):
		t.Fatal("search-reply handler waited for blocking referral refresh")
	}
}

func TestRequestManagerResponseHandlersDoNotWaitForSend(t *testing.T) {
	for _, response := range []string{"search_reply", "router_info_store"} {
		t.Run(response, func(t *testing.T) {
			database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
			source, referred, key := requestTestHash(1), requestTestHash(2), requestTestHash(9)
			addRequestTestFloodfill(database, source)
			sender := &interleavingRequestTestSender{
				blockPeer: referred, entered: make(chan struct{}), release: make(chan struct{}),
			}
			manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
				Capacity: 2, MaxCandidates: 4, TimeoutMillis: 10_000, Now: func() uint64 { return 100 },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer manager.Close()
			defer close(sender.release)
			if _, err = manager.LookupLeaseSet(t.Context(), key); err != nil {
				t.Fatal(err)
			}
			manager.active.Wait()
			reply := foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: source, Peers: referred[:]}
			if response == "router_info_store" {
				manager.HandleDatabaseSearchReply(context.Background(), reply)
				manager.active.Wait()
			}
			addRequestTestFloodfill(database, referred)
			returned := make(chan struct{})
			go func() {
				if response == "search_reply" {
					manager.HandleDatabaseSearchReply(context.Background(), reply)
				} else {
					manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{Key: referred, Type: foundation.I2NPStoreRouterInfo})
				}
				close(returned)
			}()
			t.Cleanup(func() { <-returned })
			select {
			case <-sender.entered:
			case <-time.After(time.Second):
				t.Fatal("response did not schedule the referred peer lookup")
			}
			select {
			case <-returned:
			case <-time.After(time.Second):
				t.Fatal("response handler blocked on the referred peer send")
			}
		})
	}
}

func TestRequestManagerRejectsUnsolicitedSearchReplyAndExpires(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	peer, key := requestTestHash(1), requestTestHash(9)
	addRequestTestFloodfill(database, peer)
	sender := &requestTestSender{}
	now := uint64(10)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, TimeoutMillis: 10, Now: func() uint64 { return now }, Rand: &fixedReader{bytes: []byte{0, 0, 0, 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	waiter, err := manager.LookupLeaseSet(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: requestTestHash(7)})
	if len(sender.snapshot()) != 1 {
		t.Fatal("unsolicited search reply triggered a send")
	}
	if removed := manager.Expire(20); removed != 1 {
		t.Fatalf("expired %d requests", removed)
	}
	result := <-waiter
	if !errors.Is(result.Err, ErrRequestExpired) {
		t.Fatalf("expiry result = %v", result.Err)
	}
}

func TestRequestManagerRetriesAllInitialCandidatesAfterTransportFailures(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	for value := byte(1); value <= 4; value++ {
		addRequestTestFloodfill(database, requestTestHash(value))
	}
	sender := &failFirstRequestSender{failures: 3}
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 4, TimeoutMillis: 50_000, Now: func() uint64 { return 100 },
		Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = manager.LookupLeaseSet(context.Background(), requestTestHash(9)); err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	if got := sender.count(); got != 4 {
		t.Fatalf("send attempts = %d, want all 4 candidates", got)
	}
	if err = manager.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestRequestManagerReservesCandidateCapacityForSearchReplyReferrals(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	for value := byte(1); value <= 8; value++ {
		addRequestTestFloodfill(database, requestTestHash(value))
	}
	manager, err := NewRequestManager(database, new(requestTestSender), requestTestRoute{gateway: requestTestHash(20)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 8, TimeoutMillis: 50_000, Now: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	key := requestTestHash(21)
	if _, err = manager.LookupLeaseSet(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	req := manager.pending[requestKey{key: key}]
	if len(req.candidates) != javaIterativeSearchInitialPeers || len(req.fallbacks) != 3 {
		t.Fatalf("initial candidates = %d, fallbacks = %d", len(req.candidates), len(req.fallbacks))
	}
	var responder foundation.Hash
	for _, candidate := range req.candidates {
		if candidate.sent {
			responder = candidate.hash
		}
	}
	manager.mu.Unlock()

	peers := make([]byte, 3*foundation.HashLength)
	for index, value := range []byte{9, 10, 11} {
		peer := requestTestHash(value)
		addRequestTestFloodfill(database, peer)
		copy(peers[index*foundation.HashLength:], peer[:])
	}
	manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: responder, Peers: peers})
	manager.mu.Lock()
	req = manager.pending[requestKey{key: key}]
	candidates := len(req.candidates)
	manager.mu.Unlock()
	if candidates != 8 {
		t.Fatalf("candidates after referrals = %d, want 8", candidates)
	}
	if err = manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRequestManagerPrefersProvenResponder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
		for value := byte(1); value <= 4; value++ {
			addRequestTestFloodfill(database, requestTestHash(value))
		}
		preferred := signedResponderRouter(t, 4, 100, true)
		if err := database.AdmitRouterInfo(preferred, false, 100); err != nil {
			t.Fatal(err)
		}
		responders := NewResponderProfiles(ResponderProfilesConfig{MaxPeers: 4, Now: func() uint64 { return 100 }})
		responders.Record(preferred.Hash())
		sender := new(requestTestSender)
		manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
			Capacity: 1, MaxCandidates: 4, TimeoutMillis: 50_000, Now: func() uint64 { return 100 }, Responders: responders,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer manager.Close()
		if _, err = manager.LookupLeaseSet(context.Background(), requestTestHash(9)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		sender.mu.Lock()
		defer sender.mu.Unlock()
		if len(sender.peers) != 1 || sender.peers[0] != preferred.Hash() {
			t.Fatalf("lookup peers = %v, want proven responder first", sender.peers)
		}
	})
}

func TestResponderProfilesEvictsOldestPeer(t *testing.T) {
	profiles := NewResponderProfiles(ResponderProfilesConfig{MaxPeers: 2, Now: func() uint64 { return 100 }})
	first, second, third := requestTestHash(1), requestTestHash(2), requestTestHash(3)
	profiles.Record(first)
	profiles.Record(second)
	profiles.Record(first)
	profiles.Record(third)
	if !profiles.Responsive(first) || profiles.Responsive(second) || !profiles.Responsive(third) {
		t.Fatal("responder profile recency eviction is incorrect")
	}
}

func TestRequestManagerTransportFailuresDoNotConsumeJavaQueryBudget(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	for value := byte(1); value <= 8; value++ {
		addRequestTestFloodfill(database, requestTestHash(value))
	}
	sender := &failFirstRequestSender{failures: 6}
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(9)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 8, TimeoutMillis: 50_000, Now: func() uint64 { return 100 },
		Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.LookupLeaseSet(context.Background(), requestTestHash(10))
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	if got := sender.count(); got != 7 {
		t.Fatalf("send attempts = %d, want six local failures followed by one query", got)
	}
	manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{Key: requestTestHash(10), Type: foundation.I2NPStoreLeaseSet2})
	if outcome := <-result; outcome.Err != nil {
		t.Fatalf("lookup result = %#v", outcome)
	}
	if err = manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRequestManagerUsesJavaFiveQueryBudget(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	for value := byte(1); value <= 8; value++ {
		addRequestTestFloodfill(database, requestTestHash(value))
	}
	sender := new(requestTestSender)
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(9)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 8, TimeoutMillis: 50_000, Now: func() uint64 { return now },
		Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.LookupLeaseSet(context.Background(), requestTestHash(10))
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	for range javaIterativeSearchLimit {
		now += databaseLookupAttemptTimeout
		manager.Expire(now)
		manager.active.Wait()
	}
	if outcome := <-result; !errors.Is(outcome.Err, ErrRequestExpired) {
		t.Fatalf("lookup result = %#v, want Java query limit expiry", outcome)
	}
	if got := len(sender.snapshot()); got != javaIterativeSearchLimit {
		t.Fatalf("queries = %d, want %d", got, javaIterativeSearchLimit)
	}
	if err = manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRequestManagerRetriesSilentFloodfill(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	first, second, key := requestTestHash(1), requestTestHash(2), requestTestHash(9)
	addRequestTestFloodfill(database, first)
	addRequestTestFloodfill(database, second)
	sender := new(requestTestSender)
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 2, TimeoutMillis: 50_000, Now: func() uint64 { return now },
		Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	waiter, err := manager.LookupLeaseSet(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	if removed := manager.Expire(now + databaseLookupAttemptTimeout - 1); removed != 0 || len(sender.snapshot()) != 1 {
		t.Fatalf("premature retry removed=%d sends=%d", removed, len(sender.snapshot()))
	}
	now += databaseLookupAttemptTimeout
	if removed := manager.Expire(now); removed != 0 {
		t.Fatalf("retry removed %d requests", removed)
	}
	manager.active.Wait()
	messages := sender.snapshot()
	if len(messages) != 2 {
		t.Fatalf("silent floodfill sends = %d, want 2", len(messages))
	}
	retry, err := foundation.I2NPParseDatabaseLookup(messages[1].Payload)
	if err != nil || retry.ExcludedCount() != 2 {
		t.Fatalf("retry lookup = %#v, %v", retry, err)
	}
	manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2})
	if result := <-waiter; result.Err != nil {
		t.Fatalf("retry completion = %v", result.Err)
	}
}

func TestRequestManagerExpireDoesNotWaitAndCancelsExpiredSend(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(1))
	addRequestTestFloodfill(database, requestTestHash(2))
	sender := &cancelingRetryRequestTestSender{entered: make(chan struct{}), canceled: make(chan struct{})}
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, TimeoutMillis: 10_000, Now: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	waiter, err := manager.LookupLeaseSet(t.Context(), requestTestHash(9))
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	returned := make(chan struct{})
	go func() {
		manager.Expire(100 + databaseLookupAttemptTimeout)
		close(returned)
	}()
	t.Cleanup(func() { <-returned })
	select {
	case <-sender.entered:
	case <-time.After(time.Second):
		t.Fatal("expiry did not schedule the retry")
	}
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("expiry scheduler blocked on the retry send")
	}
	if removed := manager.Expire(10_100); removed != 1 {
		t.Fatalf("expired requests = %d, want 1", removed)
	}
	select {
	case <-sender.canceled:
	case <-time.After(time.Second):
		t.Fatal("request expiry did not cancel its blocked sender")
	}
	if result := <-waiter; !errors.Is(result.Err, ErrRequestExpired) {
		t.Fatalf("lookup result = %v, want ErrRequestExpired", result.Err)
	}
}

func TestRequestManagerRetryOutlivesCanceledFirstWaiter(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	first, second, key := requestTestHash(1), requestTestHash(2), requestTestHash(9)
	addRequestTestFloodfill(database, first)
	addRequestTestFloodfill(database, second)
	sender := new(requestTestSender)
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 2, TimeoutMillis: 50_000, Now: func() uint64 { return now },
		Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	firstCtx, cancelFirst := context.WithCancel(context.Background())
	if _, err = manager.LookupLeaseSet(firstCtx, key); err != nil {
		t.Fatal(err)
	}
	liveWaiter, err := manager.LookupLeaseSet(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	cancelFirst()
	now += databaseLookupAttemptTimeout
	if removed := manager.Expire(now); removed != 0 {
		t.Fatalf("retry removed %d requests", removed)
	}
	manager.active.Wait()
	contextErrors := sender.contextErrors()
	if len(contextErrors) != 2 || contextErrors[1] != nil {
		t.Fatalf("retry contexts = %#v", contextErrors)
	}
	manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2})
	if result := <-liveWaiter; result.Err != nil {
		t.Fatalf("live waiter completion = %v", result.Err)
	}
}

func TestRequestManagerCompletesLeaseSetStore(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	peer, key := requestTestHash(1), requestTestHash(9)
	addRequestTestFloodfill(database, peer)
	manager, err := NewRequestManager(database, &requestTestSender{}, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, TimeoutMillis: 10, Now: func() uint64 { return 1 }, Rand: &fixedReader{bytes: []byte{0, 0, 0, 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	waiter, err := manager.LookupLeaseSet(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2})
	result := <-waiter
	if result.Err != nil || result.Type != LeaseSetLookup {
		t.Fatalf("lease completion = %#v", result)
	}
}

func TestRequestManagerBoundsDistinctRequests(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(1))
	manager, err := NewRequestManager(database, &requestTestSender{}, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, TimeoutMillis: 10, Now: func() uint64 { return 1 }, Rand: &fixedReader{bytes: []byte{0, 0, 0, 1}},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := manager.LookupRouterInfo(context.Background(), requestTestHash(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.LookupRouterInfo(context.Background(), requestTestHash(3)); !errors.Is(err, ErrRequestManagerFull) {
		t.Fatalf("capacity error = %v", err)
	}
}
func TestRequestManagerClassifiesExpectedDatabaseStore(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(1))
	manager, err := NewRequestManager(database, new(requestTestSender), requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 4, TimeoutMillis: 10_000, Now: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	key := requestTestHash(9)
	if _, err = manager.LookupLeaseSet(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2}
	if !manager.ExpectsDatabaseStore(store) {
		t.Fatal("live LeaseSet lookup did not classify its DatabaseStore reply")
	}
	manager.HandleDatabaseStore(context.Background(), store)
	if manager.ExpectsDatabaseStore(store) {
		t.Fatal("completed lookup continued classifying DatabaseStore replies")
	}
	manager.Close()
}

func TestRequestManagerFetchesUnknownCandidatesAndWakesDuringSend(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	source, firstDiscovered, secondDiscovered, next, key := requestTestHash(1), requestTestHash(2), requestTestHash(3), requestTestHash(4), requestTestHash(9)
	addRequestTestFloodfill(database, source)
	sender := &interleavingRequestTestSender{
		blockPeer: next,
		entered:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 3, MaxCandidates: 4, TimeoutMillis: 1_000, Now: func() uint64 { return now },
		Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.LookupRouterInfo(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()

	discoveredPeers := make([]byte, 2*foundation.HashLength)
	copy(discoveredPeers, firstDiscovered[:])
	copy(discoveredPeers[foundation.HashLength:], secondDiscovered[:])
	manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: source, Peers: discoveredPeers})
	manager.active.Wait()
	messages := sender.snapshot()
	if len(messages) != 3 {
		t.Fatalf("sends after unknown candidates = %#v", messages)
	}
	discovered := make(map[foundation.Hash]bool, 2)
	for _, message := range messages[1:] {
		lookup, err := foundation.I2NPParseDatabaseLookup(message.Payload)
		if err != nil {
			t.Fatal(err)
		}
		discovered[lookup.Key] = true
	}
	for _, expected := range []foundation.Hash{firstDiscovered, secondDiscovered} {
		if !discovered[expected] {
			t.Fatalf("RouterInfo refresh missing for %x", expected)
		}
	}

	addRequestTestFloodfill(database, next)
	nextPeers := make([]byte, foundation.HashLength)
	copy(nextPeers, next[:])
	replyDone := make(chan struct{})
	go func() {
		manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: source, Peers: nextPeers})
		close(replyDone)
	}()
	select {
	case <-sender.entered:
	case <-time.After(time.Second):
		t.Fatal("candidate lookup did not enter Send")
	}

	addRequestTestFloodfill(database, firstDiscovered)
	addRequestTestFloodfill(database, secondDiscovered)
	manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{Key: firstDiscovered, Type: foundation.I2NPStoreRouterInfo})
	manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{Key: secondDiscovered, Type: foundation.I2NPStoreRouterInfo})
	close(sender.release)
	select {
	case <-replyDone:
	case <-time.After(time.Second):
		t.Fatal("candidate wakeups did not dispatch after Send returned")
	}

	manager.active.Wait()
	messages = sender.snapshot()
	if len(messages) != 6 {
		t.Fatalf("sends after candidate admission = %#v", messages)
	}
	if first, err := foundation.I2NPParseDatabaseLookup(messages[0].Payload); err != nil || first.Key != key {
		t.Fatalf("initial lookup = %#v, %v", first, err)
	}
	for index := 3; index < len(messages); index++ {
		lookup, err := foundation.I2NPParseDatabaseLookup(messages[index].Payload)
		if err != nil || lookup.Key != key {
			t.Fatalf("parent send %d lookup = %#v, %v", index, lookup, err)
		}
	}
	final, err := foundation.I2NPParseDatabaseLookup(messages[5].Payload)
	if err != nil || final.ExcludedCount() != 4 {
		t.Fatalf("woken candidate lookup = %#v, %v", final, err)
	}
}

func TestRequestManagerBoundsWireExpirationSeparately(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	first, second, key := requestTestHash(1), requestTestHash(2), requestTestHash(9)
	addRequestTestFloodfill(database, first)
	sender := &requestTestSender{}
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 2, TimeoutMillis: databaseLookupEnvelopeLifetime * 10,
		Now: func() uint64 { return now }, Rand: &fixedReader{bytes: []byte{0, 0, 0, 1, 0, 0, 0, 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if _, err := manager.LookupRouterInfo(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	messages := sender.snapshot()
	if len(messages) != 1 || messages[0].Header.Expiration != 100+databaseLookupEnvelopeLifetime {
		t.Fatalf("first wire expiration = %#v", messages)
	}

	now = 500
	addRequestTestFloodfill(database, second)
	peers := make([]byte, foundation.HashLength)
	copy(peers, second[:])
	manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: first, Peers: peers})
	manager.active.Wait()
	messages = sender.snapshot()
	if len(messages) != 2 || messages[1].Header.Expiration != 500+databaseLookupEnvelopeLifetime {
		t.Fatalf("follow-up wire expiration = %#v", messages)
	}
}

func TestRequestManagerLookupReturnsBeforeSendAndCloseCancels(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	peer, key := requestTestHash(1), requestTestHash(9)
	addRequestTestFloodfill(database, peer)
	sender := &cancelingRequestTestSender{entered: make(chan struct{})}
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, TimeoutMillis: 60_000, Now: func() uint64 { return 1 },
		Rand: &fixedReader{bytes: []byte{0, 0, 0, 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	type lookupReturn struct {
		waiter <-chan LookupResult
		err    error
	}
	returned := make(chan lookupReturn, 1)
	go func() {
		waiter, lookupErr := manager.LookupRouterInfo(context.Background(), key)
		returned <- lookupReturn{waiter: waiter, err: lookupErr}
	}()
	select {
	case <-sender.entered:
	case <-time.After(time.Second):
		t.Fatal("lookup sender did not enter")
	}
	var lookup lookupReturn
	select {
	case lookup = <-returned:
	case <-time.After(time.Second):
		t.Fatal("initial lookup blocked on its sender")
	}
	if err = manager.Close(); err != nil {
		t.Fatal(err)
	}
	if lookup.err != nil {
		t.Fatal(lookup.err)
	}
	result, ok := <-lookup.waiter
	if !ok || !errors.Is(result.Err, ErrRequestManagerClosed) {
		t.Fatalf("close result = %#v, open=%v", result, ok)
	}
	if manager.Pending() != 0 {
		t.Fatalf("pending after close = %d", manager.Pending())
	}
	if _, err = manager.LookupRouterInfo(context.Background(), requestTestHash(7)); !errors.Is(err, ErrRequestManagerClosed) {
		t.Fatalf("lookup after close = %v", err)
	}
}

type fixedReader struct {
	bytes []byte
	off   int
}

func (r *fixedReader) Read(dst []byte) (int, error) {
	if len(r.bytes)-r.off < len(dst) {
		return 0, errFixedReaderExhausted
	}
	copy(dst, r.bytes[r.off:r.off+len(dst)])
	r.off += len(dst)
	return len(dst), nil
}

func TestExplorationCompletesAfterClosestFloodfillConverges(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	peer, key := requestTestHash(1), requestTestHash(9)
	addRequestTestFloodfill(database, peer)
	sender := new(requestTestSender)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 1, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.Explore(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: peer})
	if outcome := <-result; outcome.Err != nil || outcome.Type != ExplorationLookup {
		t.Fatalf("exploration outcome = %#v", outcome)
	}
}

type deadlineRequestSender struct {
	initial        foundation.Hash
	holdInitial    bool
	initialStarted chan struct{}
	releaseInitial chan struct{}
	deadlines      chan time.Time
	stopped        chan error
}

func (s *deadlineRequestSender) Send(ctx context.Context, peer RouterRef, _ foundation.I2NPMessage) error {
	if peer.Hash == s.initial {
		s.initialStarted <- struct{}{}
		if s.holdInitial {
			select {
			case <-s.releaseInitial:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	deadline, _ := ctx.Deadline()
	s.deadlines <- deadline
	<-ctx.Done()
	s.stopped <- ctx.Err()
	return ctx.Err()
}

func TestSearchReplyFollowupOwnsHandlerDeadline(t *testing.T) {
	testRequestFollowupDeadline(t, "search_reply")
}

func TestRouterInfoStoreFollowupOwnsHandlerDeadline(t *testing.T) {
	testRequestFollowupDeadline(t, "router_info_store")
}

func TestInflightWakeupOwnsHandlerDeadline(t *testing.T) {
	testRequestFollowupDeadline(t, "inflight_wakeup")
}

func testRequestFollowupDeadline(t *testing.T, route string) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
		initial, referred, key := requestTestHash(1), requestTestHash(2), requestTestHash(9)
		addRequestTestFloodfill(database, initial)
		sender := &deadlineRequestSender{
			initial: initial, holdInitial: route == "inflight_wakeup",
			initialStarted: make(chan struct{}, 4), releaseInitial: make(chan struct{}),
			deadlines: make(chan time.Time, 1), stopped: make(chan error, 1),
		}
		manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
			Capacity: 2, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := manager.Close(); err != nil {
				t.Error(err)
			}
		})
		result, err := manager.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		<-sender.initialStarted
		if !sender.holdInitial {
			manager.active.Wait()
		}
		reply := foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: initial, Peers: referred[:]}
		if route == "router_info_store" {
			manager.HandleDatabaseSearchReply(t.Context(), reply)
			manager.active.Wait()
		}
		addRequestTestFloodfill(database, referred)
		handlerCtx, cancel := context.WithTimeout(t.Context(), 17*time.Second)
		defer cancel()
		wantDeadline, _ := handlerCtx.Deadline()
		if route == "router_info_store" {
			manager.HandleDatabaseStore(handlerCtx, foundation.I2NPDatabaseStoreMessage{Key: referred, Type: foundation.I2NPStoreRouterInfo})
		} else {
			manager.HandleDatabaseSearchReply(handlerCtx, reply)
		}
		cancel()
		if sender.holdInitial {
			close(sender.releaseInitial)
		}
		if got := <-sender.deadlines; !got.Equal(wantDeadline) {
			t.Fatalf("follow-up deadline = %v, want %v", got, wantDeadline)
		}
		if err := <-sender.stopped; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("follow-up send canceled as %v", err)
		}
		if outcome := <-result; !errors.Is(outcome.Err, context.DeadlineExceeded) {
			t.Fatalf("lookup deadline result = %v", outcome.Err)
		}
	})
}

func TestRequestManagerPreservesFifthQueryResponseWindowAfterWakeup(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	initial := requestTestHash(1)
	addRequestTestFloodfill(database, initial)
	fifth := requestTestHash(5)
	key := requestTestHash(99)
	sender := &interleavingRequestTestSender{
		blockPeer: fifth,
		entered:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 8, MaxCandidates: 8, TimeoutMillis: 50_000, Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupLeaseSet(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()

	for step := byte(2); step <= 4; step++ {
		next := requestTestHash(step)
		addRequestTestFloodfill(database, next)
		prev := requestTestHash(step - 1)
		manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{
			Key: key, From: prev, Peers: next[:],
		})
		manager.active.Wait()
	}

	unknown := requestTestHash(6)
	addRequestTestFloodfill(database, fifth)
	peers := make([]byte, 2*foundation.HashLength)
	copy(peers[:foundation.HashLength], fifth[:])
	copy(peers[foundation.HashLength:], unknown[:])
	replyDone := make(chan struct{})
	go func() {
		manager.HandleDatabaseSearchReply(context.Background(), foundation.I2NPDatabaseSearchReplyMessage{
			Key: key, From: requestTestHash(4), Peers: peers,
		})
		close(replyDone)
	}()
	select {
	case <-sender.entered:
	case <-time.After(time.Second):
		t.Fatal("fifth query did not enter Send")
	}
	addRequestTestFloodfill(database, unknown)
	manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{
		Key: unknown, Type: foundation.I2NPStoreRouterInfo,
	})
	close(sender.release)
	<-replyDone
	manager.active.Wait()

	store := foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2}
	if !manager.ExpectsDatabaseStore(store) {
		t.Fatal("fifth query prematurely expired on wakeup before its response window elapsed")
	}
	manager.HandleDatabaseStore(context.Background(), store)
	if outcome := <-waiter; outcome.Err != nil {
		t.Fatalf("fifth query store completion = %#v", outcome)
	}
}

type inspectSendCtxSender struct {
	entered chan struct{}
	release chan struct{}
	sendCtx chan context.Context
}

func (s *inspectSendCtxSender) Send(ctx context.Context, _ RouterRef, _ foundation.I2NPMessage) error {
	s.sendCtx <- ctx
	close(s.entered)
	<-s.release
	return nil
}

func TestRequestManagerStoreCompletionDoesNotCancelInFlightSendContext(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	peer, key := requestTestHash(1), requestTestHash(9)
	addRequestTestFloodfill(database, peer)
	sender := &inspectSendCtxSender{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		sendCtx: make(chan context.Context, 1),
	}
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 2, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupLeaseSet(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	<-sender.entered
	sendCtx := <-sender.sendCtx

	// Simulate a fast loopback/LAN reply arriving and completing the lookup
	// before Send returns on the worker goroutine.
	manager.HandleDatabaseStore(context.Background(), foundation.I2NPDatabaseStoreMessage{
		Key:  key,
		Type: foundation.I2NPStoreLeaseSet2,
	})
	if outcome := <-waiter; outcome.Err != nil {
		t.Fatalf("lookup completion = %#v", outcome)
	}
	if err := sendCtx.Err(); err != nil {
		t.Fatalf("successful lookup canceled in-flight Send context: %v", err)
	}

	close(sender.release)
	manager.active.Wait()
	if !errors.Is(sendCtx.Err(), context.Canceled) {
		t.Fatalf("request context after worker returned = %v, want context.Canceled", sendCtx.Err())
	}
}

func TestRequestManagerSkipsNonFloodfillReferralsAndPromotesFallbackFloodfill(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	ff1 := requestTestHash(0x10)
	nonFF := requestTestHash(0x11) // closer to key than ff2, but NOT a floodfill
	ff2 := requestTestHash(0x20)
	key := requestTestHash(0x12)

	addRequestTestFloodfill(database, ff1)
	addRequestTestFloodfill(database, ff2)
	// Store nonFF with Floodfill=false so it is known as a regular relay.
	database.Routers().putSyntheticForTest(nonFF, 0, false)

	sender := new(requestTestSender)
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(0x90)}, RequestManagerConfig{
		Capacity:      4,
		MaxCandidates: 4,
		TimeoutMillis: 60_000,
		Now:           func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupLeaseSet(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()

	// ff1 responds with a DSR referring only to nonFF (not a floodfill).
	// RequestManager must skip nonFF and query ff2 (fallback floodfill) next.
	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key:   key,
		From:  ff1,
		Peers: nonFF[:],
	})
	manager.active.Wait()

	sender.mu.Lock()
	sentPeers := append([]foundation.Hash(nil), sender.peers...)
	sender.mu.Unlock()
	for _, peer := range sentPeers {
		if peer == nonFF {
			t.Fatalf("DatabaseLookup sent to non-floodfill referral %x; peers=%v", nonFF[:4], sentPeers)
		}
	}
	foundFF2 := false
	for _, peer := range sentPeers {
		if peer == ff2 {
			foundFF2 = true
		}
	}
	if !foundFF2 {
		t.Fatalf("fallback floodfill ff2 was not queried; peers=%v", sentPeers)
	}

	// Complete lookup cleanly.
	manager.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2})
	if outcome := <-waiter; outcome.Err != nil {
		t.Fatalf("lookup completion = %#v", outcome)
	}
}

func TestRequestManagerCompletesLeaseSetLookupOnNegativeSearchReplyAndSkipsLocalReferral(t *testing.T) {
	local := requestTestHash(0xaa)
	database := NewDatabase(local, DefaultBucketCapacity)
	ff := requestTestHash(1)
	key := requestTestHash(9)
	addRequestTestFloodfill(database, ff)
	sender := new(requestTestSender)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
		Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupLeaseSet(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()

	// The sole floodfill responds with a DSR referring only to the local router hash.
	// RequestManager must ignore the self-referral and complete immediately rather than
	// stranding the lookup until TimeoutMillis.
	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key:   key,
		From:  ff,
		Peers: local[:],
	})
	select {
	case outcome := <-waiter:
		if !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("negative search reply outcome = %#v, want ErrRequestExpired", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("LeaseSet lookup did not complete immediately after exhausting all floodfills")
	}
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 1 {
		t.Fatalf("sent lookups = %d, want 1 (no self RouterInfo refresh)", got)
	}
	if pending := manager.Pending(); pending != 0 {
		t.Fatalf("pending lookups = %d, want 0", pending)
	}
}

func TestRequestManagerCompletesExhaustedLookupWhenFastSearchReplyArrivesInFlight(t *testing.T) {
	local := requestTestHash(0xab)
	database := NewDatabase(local, DefaultBucketCapacity)
	ff := requestTestHash(1)
	key := requestTestHash(9)
	addRequestTestFloodfill(database, ff)
	sender := &interleavingRequestTestSender{
		blockPeer: ff,
		entered:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
		Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupLeaseSet(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-sender.entered:
	case <-time.After(time.Second):
		t.Fatal("lookup did not enter Send")
	}

	// Deliver negative DSR before Send returns (fast loopback interleaving).
	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key:  key,
		From: ff,
	})
	close(sender.release)
	select {
	case outcome := <-waiter:
		if !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("in-flight negative search reply outcome = %#v, want ErrRequestExpired", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("LeaseSet lookup did not complete after in-flight negative search reply")
	}
	if pending := manager.Pending(); pending != 0 {
		t.Fatalf("pending lookups = %d, want 0", pending)
	}
}

func TestRequestManagerCompletesLookupWhenUnknownReferralRefreshIsNonFloodfill(t *testing.T) {
	database := NewDatabase(requestTestHash(0xac), DefaultBucketCapacity)
	ff := requestTestHash(1)
	referred := requestTestHash(2)
	key := requestTestHash(9)
	addRequestTestFloodfill(database, ff)
	sender := new(requestTestSender)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(0xac)}, RequestManagerConfig{
		Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupLeaseSet(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()

	// Unknown referral keeps the parent lookup alive while RouterInfoLookup runs.
	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key:   key,
		From:  ff,
		Peers: referred[:],
	})
	manager.active.Wait()
	select {
	case outcome := <-waiter:
		t.Fatalf("lookup completed prematurely while referral refresh pending: %#v", outcome)
	default:
	}

	// Admitting referred as a non-floodfill exhausts all candidates and completes immediately.
	database.Routers().putSyntheticForTest(referred, 100, false)
	manager.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{
		Key:  referred,
		Type: foundation.I2NPStoreRouterInfo,
	})
	select {
	case outcome := <-waiter:
		if !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("post-refresh exhausted outcome = %#v, want ErrRequestExpired", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("LeaseSet lookup did not complete after referral resolved as non-floodfill")
	}
}

func TestRequestManagerSkipsSelfKeyReferralInRouterInfoLookup(t *testing.T) {
	local := requestTestHash(0xad)
	database := NewDatabase(local, DefaultBucketCapacity)
	ff := requestTestHash(1)
	target := requestTestHash(9)
	addRequestTestFloodfill(database, ff)
	sender := new(requestTestSender)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
		Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupRouterInfo(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()

	// Floodfill refers the target key itself; lookup must not coalesce onto itself and hang.
	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key:   target,
		From:  ff,
		Peers: target[:],
	})
	select {
	case outcome := <-waiter:
		if !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("self-key referral outcome = %#v, want ErrRequestExpired", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("RouterInfo lookup wedged on self-key search referral")
	}
	if pending := manager.Pending(); pending != 0 {
		t.Fatalf("pending = %d, want 0", pending)
	}
}

func TestRequestManagerMarksIneligibleSeedAttemptedAndCompletesWhenExhausted(t *testing.T) {
	local := requestTestHash(0xae)
	database := NewDatabase(local, DefaultBucketCapacity)
	staleSeed := signedResponderRouter(t, 4, 100, true)
	if err := database.AdmitRouterInfo(staleSeed, false, 100); err != nil {
		t.Fatal(err)
	}
	eligibleFF := requestTestHash(2)
	key := requestTestHash(9)
	database.Routers().putSyntheticForTest(eligibleFF, 100, true)

	now := uint64(100)
	responders := NewResponderProfiles(ResponderProfilesConfig{MaxPeers: 4, Now: func() uint64 { return now }})
	responders.Record(staleSeed.Hash())

	// Use refreshedRequestSender which rejects Published==0; staleSeed is responder-eligible
	// at lookup start, then expires past responderRefEligible before selection if clock advances,
	// or becomes ineligible when its Published timestamp fails TargetEligible.
	sender := new(refreshedRequestSender)
	// Make staleSeed ineligible for sender while still in responders by overwriting with Published=0.
	database.Routers().putSyntheticForTest(staleSeed.Hash(), 0, true)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
		Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return now }, Responders: responders,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupLeaseSet(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()

	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key:  key,
		From: eligibleFF,
	})
	select {
	case outcome := <-waiter:
		if !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("ineligible seed exhausted outcome = %#v, want ErrRequestExpired", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("LeaseSet lookup stalled on non-refreshing ineligible seed candidate")
	}
}

func TestRequestManagerCompletesExhaustedParentImmediatelyWhenChildRefreshFails(t *testing.T) {
	local := requestTestHash(0xaf)
	database := NewDatabase(local, DefaultBucketCapacity)
	ff := requestTestHash(1)
	referred := requestTestHash(2)
	key := requestTestHash(9)
	addRequestTestFloodfill(database, ff)
	sender := new(requestTestSender)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
		Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupLeaseSet(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()

	// Sole floodfill refers unknown peer -> spawns child RouterInfoLookup(referred).
	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key:   key,
		From:  ff,
		Peers: referred[:],
	})
	manager.active.Wait()
	if pending := manager.Pending(); pending != 2 {
		t.Fatalf("pending with child refresh = %d, want 2", pending)
	}

	// Child RouterInfoLookup receives negative DSR -> fails immediately and must
	// cascade completion to the exhausted parent LeaseSetLookup without waiting for Expire.
	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key:  referred,
		From: ff,
	})
	select {
	case outcome := <-waiter:
		if !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("cascaded parent outcome = %#v, want ErrRequestExpired", outcome)
		}
	case <-time.After(time.Second):
		t.Fatal("exhausted parent lookup did not complete immediately when child RouterInfoLookup failed")
	}
	if pending := manager.Pending(); pending != 0 {
		t.Fatalf("pending after cascade = %d, want 0", pending)
	}
}

func TestRequestManagerHedgeDisabledRemainsAlphaOne(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(1))
	addRequestTestFloodfill(database, requestTestHash(2))
	sender := new(requestTestSender)
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 2, MaxCandidates: 4, TimeoutMillis: 10_000, Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	if _, err := manager.LookupLeaseSet(t.Context(), requestTestHash(9)); err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 1 {
		t.Fatalf("initial sends = %d, want 1", got)
	}
	next, ok := manager.NextDeadlineMillis()
	if !ok || next != 100+databaseLookupAttemptTimeout {
		t.Fatalf("NextDeadlineMillis = (%d, %t), want (%d, true)", next, ok, 100+databaseLookupAttemptTimeout)
	}
	now = 1_300
	manager.Expire(now)
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 1 {
		t.Fatalf("sends at 1.2s with hedging disabled = %d, want 1", got)
	}
	now = 100 + databaseLookupAttemptTimeout
	manager.Expire(now)
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 2 {
		t.Fatalf("sends at attempt timeout = %d, want 2", got)
	}
}

func TestRequestManagerHedgeLaunchesSecondCandidateAndCapsAlphaAtTwo(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(1))
	addRequestTestFloodfill(database, requestTestHash(2))
	addRequestTestFloodfill(database, requestTestHash(3))
	sender := new(requestTestSender)
	now := uint64(100)
	var deadlineChanges atomic.Int32
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 2, MaxCandidates: 4, TimeoutMillis: 10_000, HedgeTimeoutMillis: 1_200,
		Now:              func() uint64 { return now },
		OnDeadlineChange: func() { deadlineChanges.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	key := requestTestHash(9)
	waiter, err := manager.LookupLeaseSet(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	if deadlineChanges.Load() == 0 {
		t.Fatal("OnDeadlineChange did not fire on lookup start")
	}
	if next, ok := manager.NextDeadlineMillis(); !ok || next != 1_300 {
		t.Fatalf("NextDeadlineMillis before hedge = (%d, %t), want (1300, true)", next, ok)
	}
	now = 1_299
	manager.Expire(now)
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 1 {
		t.Fatalf("sends before hedge deadline = %d, want 1", got)
	}

	now = 1_300
	manager.Expire(now)
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 2 {
		t.Fatalf("sends after hedge deadline = %d, want 2", got)
	}
	if next, ok := manager.NextDeadlineMillis(); !ok || next <= now {
		t.Fatalf("NextDeadlineMillis after hedge = (%d, %t), want > %d (no spin)", next, ok, now)
	}
	// Repeating Expire at the same timestamp must not exceed alpha=2.
	manager.Expire(now)
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 2 {
		t.Fatalf("sends on repeated expire = %d, want 2 (alpha <= 2)", got)
	}

	manager.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2})
	if outcome := <-waiter; outcome.Err != nil {
		t.Fatalf("hedged lookup completion = %#v", outcome)
	}
}

func TestRequestManagerHedgeReferralRearmsWindow(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	first, second, third := requestTestHash(1), requestTestHash(2), requestTestHash(3)
	addRequestTestFloodfill(database, first)
	addRequestTestFloodfill(database, third)
	sender := new(requestTestSender)
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 2, MaxCandidates: 4, TimeoutMillis: 10_000, HedgeTimeoutMillis: 1_200,
		Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	key := requestTestHash(9)
	if _, err := manager.LookupLeaseSet(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	msgs := sender.snapshot()
	if len(msgs) != 1 {
		t.Fatalf("initial sends = %d, want 1", len(msgs))
	}
	firstQueried := sender.peersSnapshot()[0]

	now = 500
	addRequestTestFloodfill(database, second)
	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key: key, From: firstQueried, Peers: second[:],
	})
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 2 {
		t.Fatalf("sends after healthy referral = %d, want 2", got)
	}
	// Re-armed hedge deadline must be 500 + 1200 = 1700, not stale 1300.
	if next, ok := manager.NextDeadlineMillis(); !ok || next != 1_700 {
		t.Fatalf("NextDeadlineMillis after referral = (%d, %t), want (1700, true)", next, ok)
	}
	now = 1_300
	manager.Expire(now)
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 2 {
		t.Fatalf("sends at old hedge deadline = %d, want 2", got)
	}
	now = 1_700
	manager.Expire(now)
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 3 {
		t.Fatalf("sends at re-armed hedge deadline = %d, want 3", got)
	}
}

type failPeerRequestSender struct {
	mu      sync.Mutex
	failSet map[foundation.Hash]error
	peers   []foundation.Hash
}

func (s *failPeerRequestSender) Send(_ context.Context, peer RouterRef, _ foundation.I2NPMessage) error {
	s.mu.Lock()
	s.peers = append(s.peers, peer.Hash)
	err := s.failSet[peer.Hash]
	s.mu.Unlock()
	return err
}

func TestRequestManagerHedgePartialSendFailurePreservesActiveCandidate(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	ff1, ff2 := requestTestHash(1), requestTestHash(2)
	addRequestTestFloodfill(database, ff1)
	addRequestTestFloodfill(database, ff2)
	now := uint64(100)
	key := requestTestHash(9)
	// Determine which candidate is picked second and fail only its Send().
	rk := RoutingKey(key, now)
	failTarget := ff2
	if distanceLess(rk, ff2, ff1) {
		failTarget = ff1
	}
	sender := &failPeerRequestSender{failSet: map[foundation.Hash]error{failTarget: errors.New("boom")}}
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 2, MaxCandidates: 4, TimeoutMillis: 10_000, HedgeTimeoutMillis: 1_200,
		Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	waiter, err := manager.LookupLeaseSet(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()

	now = 1_300
	manager.Expire(now)
	manager.active.Wait()

	// Candidate 2's send error must not terminate the lookup while Candidate 1 is unsettled.
	select {
	case outcome := <-waiter:
		t.Fatalf("partial hedge failure prematurely completed lookup: %#v", outcome)
	default:
	}
	if pending := manager.Pending(); pending != 1 {
		t.Fatalf("pending after partial hedge failure = %d, want 1", pending)
	}
	manager.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2})
	if outcome := <-waiter; outcome.Err != nil {
		t.Fatalf("store completion after partial hedge failure = %#v", outcome)
	}
}

type multiInFlightSendSender struct {
	entered chan foundation.Hash
	ctxs    chan context.Context
	release map[foundation.Hash]chan struct{}
}

func (s *multiInFlightSendSender) Send(ctx context.Context, peer RouterRef, _ foundation.I2NPMessage) error {
	s.ctxs <- ctx
	s.entered <- peer.Hash
	<-s.release[peer.Hash]
	return nil
}

func TestRequestManagerHedgeStoreCompletionDefersCancelUntilAllInFlightReturn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
		ff1, ff2 := requestTestHash(1), requestTestHash(2)
		addRequestTestFloodfill(database, ff1)
		addRequestTestFloodfill(database, ff2)
		now := uint64(100)
		sender := &multiInFlightSendSender{
			entered: make(chan foundation.Hash, 2),
			ctxs:    make(chan context.Context, 2),
			release: map[foundation.Hash]chan struct{}{
				ff1: make(chan struct{}),
				ff2: make(chan struct{}),
			},
		}
		manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
			Capacity: 2, MaxCandidates: 4, TimeoutMillis: 10_000, HedgeTimeoutMillis: 1_200,
			Now: func() uint64 { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer manager.Close()

		key := requestTestHash(9)
		waiter, err := manager.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		firstPeer := <-sender.entered
		ctx1 := <-sender.ctxs

		// Hedge fires while Candidate 1 is still blocked in Send.
		now = 1_300
		manager.Expire(now)
		secondPeer := <-sender.entered
		ctx2 := <-sender.ctxs

		manager.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{Key: key, Type: foundation.I2NPStoreLeaseSet2})
		if outcome := <-waiter; outcome.Err != nil {
			t.Fatalf("store completion = %#v", outcome)
		}
		if ctx1.Err() != nil || ctx2.Err() != nil {
			t.Fatalf("in-flight contexts canceled early: ctx1=%v ctx2=%v", ctx1.Err(), ctx2.Err())
		}

		// Releasing only the first must still keep the second's context uncanceled.
		close(sender.release[firstPeer])
		synctest.Wait()
		if ctx2.Err() != nil {
			t.Fatalf("second in-flight context canceled while still active: %v", ctx2.Err())
		}

		// Once the final in-flight send returns, the shared request context is canceled.
		close(sender.release[secondPeer])
		manager.active.Wait()
		if ctx1.Err() == nil || ctx2.Err() == nil {
			t.Fatalf("shared request context not canceled after all sends finished: ctx1=%v ctx2=%v", ctx1.Err(), ctx2.Err())
		}
	})
}

func TestRequestManagerHedgePausesDuringUnknownRefreshAndRearmsOnDeferredWakeup(t *testing.T) {
	// Part 1: When Candidate 1 replies with unknown referrals (activeCount == 0),
	// hedgeDeadline must pause instead of consuming the hedge state before Candidate 2 starts.
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	ff1, ff2, ff3 := requestTestHash(1), requestTestHash(2), requestTestHash(3)
	addRequestTestFloodfill(database, ff1)
	sender := new(requestTestSender)
	now := uint64(100)
	manager, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(8)}, RequestManagerConfig{
		Capacity: 4, MaxCandidates: 4, TimeoutMillis: 10_000, HedgeTimeoutMillis: 1_200,
		Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	key := requestTestHash(9)
	if _, err := manager.LookupLeaseSet(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	manager.active.Wait()
	if got := len(sender.snapshot()); got != 1 {
		t.Fatalf("initial sends = %d, want 1", got)
	}

	// Candidate 1 answers at t=500 referring unknown ff2 and ff3.
	now = 500
	referred := append(append([]byte(nil), ff2[:]...), ff3[:]...)
	manager.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
		Key: key, From: ff1, Peers: referred,
	})
	manager.active.Wait()

	// Advance past old hedgeDeadline (1300): must NOT mark parent hedged while activeCount == 0.
	now = 1_300
	manager.Expire(now)
	manager.active.Wait()

	// At t=1500, ff2's RouterInfo arrives -> parent dispatches ff2 with a fresh hedge window [1500, 2700].
	now = 1_500
	addRequestTestFloodfill(database, ff2)
	manager.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{Key: ff2, Type: foundation.I2NPStoreRouterInfo})
	manager.active.Wait()
	countAfterFF2 := len(sender.snapshot())

	// At t=1501, ff3's RouterInfo arrives -> must NOT dispatch ff3 immediately (not yet hedged!).
	now = 1_501
	addRequestTestFloodfill(database, ff3)
	manager.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{Key: ff3, Type: foundation.I2NPStoreRouterInfo})
	manager.active.Wait()
	if got := len(sender.snapshot()); got != countAfterFF2 {
		t.Fatalf("ff3 dispatched 1ms after ff2 before hedge timeout: sends=%d, want %d", got, countAfterFF2)
	}

	// At t=2700 (1500 + 1200), hedge fires cleanly and dispatches ff3.
	now = 2_700
	manager.Expire(now)
	manager.active.Wait()
	if got := len(sender.snapshot()); got != countAfterFF2+1 {
		t.Fatalf("ff3 not hedged at 2700ms: sends=%d, want %d", got, countAfterFF2+1)
	}

	// Part 2: Deferred DSR wakeup (DSR arrives while Candidate 1 is still in Send)
	// must re-arm hedgeDeadline at Candidate 2 dispatch time, not leave stale Candidate 1 deadline.
	db2 := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	a1, a2, a3 := requestTestHash(11), requestTestHash(12), requestTestHash(13)
	addRequestTestFloodfill(db2, a1)
	addRequestTestFloodfill(db2, a2)
	addRequestTestFloodfill(db2, a3)
	var now2 atomic.Uint64
	now2.Store(100)
	key2 := requestTestHash(19)
	rk2 := RoutingKey(key2, 100)
	// Find which peer is picked first so we hold only that peer in Send().
	firstA := a1
	if distanceLess(rk2, a2, firstA) {
		firstA = a2
	}
	if distanceLess(rk2, a3, firstA) {
		firstA = a3
	}
	interleave := &interleavingRequestTestSender{
		blockPeer: firstA,
		entered:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	mgr2, err := NewRequestManager(db2, interleave, requestTestRoute{gateway: requestTestHash(18)}, RequestManagerConfig{
		Capacity: 4, MaxCandidates: 4, TimeoutMillis: 10_000, HedgeTimeoutMillis: 1_200,
		Now: now2.Load,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Close()

	if _, err := mgr2.LookupLeaseSet(t.Context(), key2); err != nil {
		t.Fatal(err)
	}
	<-interleave.entered

	// Fast DSR arrives at t=1250 while firstA is still blocked inside Send().
	now2.Store(1_250)
	mgr2.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key2, From: firstA})
	now2.Store(1_251)
	close(interleave.release)
	mgr2.active.Wait()

	// NextDeadlineMillis must reflect freshly re-armed 1251 + 1200 = 2451, NOT stale 1300!
	if next, ok := mgr2.NextDeadlineMillis(); !ok || next != 2_451 {
		t.Fatalf("NextDeadlineMillis after deferred DSR wakeup = (%d, %t), want (2451, true)", next, ok)
	}
}

func TestRequestManagerNegativeSearchReplyReturnsLookupNotFoundAndMatchesExpired(t *testing.T) {
	if errors.Is(ErrRequestExpired, ErrLookupNotFound) {
		t.Fatal("ErrRequestExpired must not match ErrLookupNotFound")
	}
	if !errors.Is(ErrLookupNotFound, ErrRequestExpired) {
		t.Fatal("ErrLookupNotFound must match ErrRequestExpired for backward compatibility")
	}

	t.Run("sole_floodfill_negative_dsr", func(t *testing.T) {
		local := requestTestHash(0xb0)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff := requestTestHash(1)
		key := requestTestHash(9)
		addRequestTestFloodfill(db, ff)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()

		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: ff})
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrLookupNotFound) || !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("sole negative DSR err = %v, want ErrLookupNotFound matching ErrRequestExpired", outcome.Err)
		}
	})

	t.Run("iterative_search_limit_all_negative_dsr", func(t *testing.T) {
		local := requestTestHash(0xb1)
		db := NewDatabase(local, DefaultBucketCapacity)
		for i := byte(1); i <= 7; i++ {
			addRequestTestFloodfill(db, requestTestHash(i))
		}
		key := requestTestHash(99)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 8, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		for range javaIterativeSearchLimit {
			mgr.active.Wait()
			peers := sender.peersSnapshot()
			last := peers[len(peers)-1]
			mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: last})
		}
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrLookupNotFound) || !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("limit-exhausted negative DSR err = %v, want ErrLookupNotFound matching ErrRequestExpired", outcome.Err)
		}
	})

	t.Run("cascaded_negative_child_refresh", func(t *testing.T) {
		local := requestTestHash(0xb2)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff := requestTestHash(1)
		referred := requestTestHash(2)
		key := requestTestHash(9)
		addRequestTestFloodfill(db, ff)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: ff, Peers: referred[:]})
		mgr.active.Wait()
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: referred, From: ff})

		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrLookupNotFound) || !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("cascaded negative refresh err = %v, want ErrLookupNotFound", outcome.Err)
		}
	})
}

func TestRequestManagerSilentTimeoutReturnsExpiredNotLookupNotFound(t *testing.T) {
	t.Run("attempt_timeout_on_sole_floodfill", func(t *testing.T) {
		local := requestTestHash(0xb3)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff := requestTestHash(1)
		key := requestTestHash(9)
		addRequestTestFloodfill(db, ff)
		sender := new(requestTestSender)
		var now atomic.Uint64
		now.Store(100)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: now.Load,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()

		now.Store(100 + databaseLookupAttemptTimeout)
		mgr.Expire(now.Load())
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) {
			t.Fatalf("silent attempt timeout err = %v, want ErrRequestExpired", outcome.Err)
		}
		if errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("silent attempt timeout err = %v must not match ErrLookupNotFound", outcome.Err)
		}
	})

	t.Run("mixed_negative_dsr_and_silent_timeout", func(t *testing.T) {
		local := requestTestHash(0xb4)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff1, ff2 := requestTestHash(1), requestTestHash(2)
		key := requestTestHash(9)
		addRequestTestFloodfill(db, ff1)
		addRequestTestFloodfill(db, ff2)
		sender := new(requestTestSender)
		var now atomic.Uint64
		now.Store(100)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: now.Load,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		first := sender.peersSnapshot()[0]
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: first})
		mgr.active.Wait()

		now.Store(100 + databaseLookupAttemptTimeout)
		mgr.Expire(now.Load())
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("mixed negative+timeout err = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})

	t.Run("child_refresh_silent_timeout_keeps_expired", func(t *testing.T) {
		local := requestTestHash(0xb5)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff := requestTestHash(1)
		referred := requestTestHash(2)
		key := requestTestHash(9)
		addRequestTestFloodfill(db, ff)
		sender := new(requestTestSender)
		var now atomic.Uint64
		now.Store(100)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: now.Load,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: ff, Peers: referred[:]})
		mgr.active.Wait()

		// Child RouterInfoLookup times out silently at attempt timeout.
		now.Store(100 + databaseLookupAttemptTimeout)
		mgr.Expire(now.Load())
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("cascaded silent child timeout err = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})

	t.Run("late_negative_dsr_after_attempt_timeout_stays_expired", func(t *testing.T) {
		local := requestTestHash(0xb6)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff1, ff2 := requestTestHash(1), requestTestHash(2)
		key := requestTestHash(9)
		addRequestTestFloodfill(db, ff1)
		addRequestTestFloodfill(db, ff2)
		sender := new(requestTestSender)
		var now atomic.Uint64
		now.Store(100)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: now.Load,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		first := sender.peersSnapshot()[0]

		// First floodfill's attempt times out, dispatching the second floodfill.
		now.Store(100 + databaseLookupAttemptTimeout)
		mgr.Expire(now.Load())
		mgr.active.Wait()
		second := sender.peersSnapshot()[1]

		// Even if first floodfill's slow negative DSR arrives later, an attempt
		// timed out so exhaustion must report ErrRequestExpired (not ErrLookupNotFound).
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: first})
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: second})
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("late negative DSR after timeout err = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})

	t.Run("truncated_referral_after_duplicate_peer_returns_expired", func(t *testing.T) {
		local := requestTestHash(0xbc)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff1, ff2, ff3 := requestTestHash(1), requestTestHash(2), requestTestHash(3)
		key := requestTestHash(9)
		addRequestTestFloodfill(db, ff1)
		addRequestTestFloodfill(db, ff2)
		addRequestTestFloodfill(db, ff3)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 2, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		first := sender.peersSnapshot()[0]
		// Determine which floodfill is NOT in the 2-slot candidate list.
		mgr.mu.Lock()
		req := mgr.pending[requestKey{key: key}]
		var unqueued foundation.Hash
		for _, ff := range []foundation.Hash{ff1, ff2, ff3} {
			if req.candidateIndex(ff) < 0 {
				unqueued = ff
				break
			}
		}
		mgr.mu.Unlock()

		// Referral lists an already-known candidate first, then an unqueued
		// floodfill; maxCandidates=2 drops unqueued and must keep ErrRequestExpired.
		peersPayload := append(append([]byte(nil), first[:]...), unqueued[:]...)
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
			Key:   key,
			From:  first,
			Peers: peersPayload,
		})
		mgr.active.Wait()
		second := sender.peersSnapshot()[1]
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: second})
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("truncated referral after duplicate err = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})

	t.Run("unpromoted_eligible_fallback_at_max_candidates_returns_expired", func(t *testing.T) {
		local := requestTestHash(0xbd)
		db := NewDatabase(local, DefaultBucketCapacity)
		for i := byte(1); i <= 6; i++ {
			addRequestTestFloodfill(db, requestTestHash(i))
		}
		referred := requestTestHash(0x70)
		key := requestTestHash(9)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 6, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		first := sender.peersSnapshot()[0]
		// Demote the other 4 initial candidates to non-floodfill so only 1 query
		// runs while the 6th eligible floodfill sits in req.fallbacks.
		mgr.mu.Lock()
		req := mgr.pending[requestKey{key: key}]
		var otherCandidates []foundation.Hash
		for _, c := range req.candidates {
			if c.hash != first {
				otherCandidates = append(otherCandidates, c.hash)
			}
		}
		fallbackCount := len(req.fallbacks)
		mgr.mu.Unlock()
		if fallbackCount != 1 {
			t.Fatalf("fallbackCount = %d, want 1", fallbackCount)
		}
		for _, peer := range otherCandidates {
			db.Routers().putSyntheticForTest(peer, 100, false)
		}

		// Referral fills slot 6 (== MaxCandidates) as unknown, triggering refresh.
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
			Key:   key,
			From:  first,
			Peers: referred[:],
		})
		mgr.active.Wait()
		// Resolving referred as non-floodfill exhausts candidates at capacity 6
		// while the 6th eligible floodfill remains stranded in req.fallbacks.
		db.Routers().putSyntheticForTest(referred, 100, false)
		mgr.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{
			Key:  referred,
			Type: foundation.I2NPStoreRouterInfo,
		})
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("unpromoted eligible fallback err = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})

	t.Run("send_failure_then_negative_dsr_returns_expired_not_found", func(t *testing.T) {
		local := requestTestHash(0xb7)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff1, ff2 := requestTestHash(1), requestTestHash(2)
		key := requestTestHash(9)
		addRequestTestFloodfill(db, ff1)
		addRequestTestFloodfill(db, ff2)
		sender := &failFirstRequestSender{failures: 1}
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		// Find whichever floodfill actually succeeded (the one still marked sent).
		mgr.mu.Lock()
		req := mgr.pending[requestKey{key: key}]
		var sentPeer foundation.Hash
		for _, c := range req.candidates {
			if c.sent {
				sentPeer = c.hash
				break
			}
		}
		mgr.mu.Unlock()
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: sentPeer})
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("send failure + negative DSR err = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})

	t.Run("clear_failed_refreshes_on_capacity_full_keeps_expired", func(t *testing.T) {
		local := requestTestHash(0xb8)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff := requestTestHash(1)
		referred := requestTestHash(2)
		key := requestTestHash(9)
		addRequestTestFloodfill(db, ff)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 1, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		// Capacity=1 prevents child RouterInfoLookup(referred), triggering clearFailedRefreshes.
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: ff, Peers: referred[:]})
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("capacity-blocked refresh err = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})

	t.Run("ineligible_referred_floodfill_returns_expired_not_found", func(t *testing.T) {
		local := requestTestHash(0xb9)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff := requestTestHash(1)
		referred := requestTestHash(2)
		key := requestTestHash(9)
		db.Routers().putSyntheticForTest(ff, 100, true)
		sender := new(refreshedRequestSender) // rejects Published == 0
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: ff, Peers: referred[:]})
		mgr.active.Wait()

		// Referred peer resolves as a floodfill, but Published=0 makes it ineligible for sender.
		db.Routers().putSyntheticForTest(referred, 0, true)
		mgr.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{Key: referred, Type: foundation.I2NPStoreRouterInfo})
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("ineligible floodfill referral err = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})

	t.Run("exploration_negative_dsr_returns_nil_and_unrelated_store_preserves_alpha1", func(t *testing.T) {
		local := requestTestHash(0xba)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff1, ff2 := requestTestHash(1), requestTestHash(2)
		addRequestTestFloodfill(db, ff1)
		addRequestTestFloodfill(db, ff2)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		// 1. Unrelated RouterInfo store for a non-refreshing candidate must not violate alpha=1.
		key := requestTestHash(9)
		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		if got := len(sender.snapshot()); got != 1 {
			t.Fatalf("initial sends = %d, want 1", got)
		}
		mgr.HandleDatabaseStore(t.Context(), foundation.I2NPDatabaseStoreMessage{Key: ff2, Type: foundation.I2NPStoreRouterInfo})
		mgr.active.Wait()
		if got := len(sender.snapshot()); got != 1 {
			t.Fatalf("unrelated store fired extra concurrent query in alpha=1 mode: sends=%d", got)
		}
		first := sender.peersSnapshot()[0]
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: first})
		mgr.active.Wait()
		second := sender.peersSnapshot()[1]
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: second})
		if outcome := <-waiter; !errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("alpha=1 negative completion err = %v, want ErrLookupNotFound", outcome.Err)
		}

		// 2. ExplorationLookup with all negative DSRs completes with nil.
		expWaiter, err := mgr.Explore(t.Context(), requestTestHash(0xbb))
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			mgr.active.Wait()
			peers := sender.peersSnapshot()
			mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: requestTestHash(0xbb), From: peers[len(peers)-1]})
		}
		if outcome := <-expWaiter; outcome.Err != nil {
			t.Fatalf("ExplorationLookup negative DSR err = %v, want nil", outcome.Err)
		}
	})

	t.Run("exploration_final_floodfill_launches_unknown_referrals", func(t *testing.T) {
		local := requestTestHash(0xbe)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff := requestTestHash(1)
		referred := requestTestHash(0x71)
		addRequestTestFloodfill(db, ff)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		expKey := requestTestHash(0xbf)
		waiter, err := mgr.Explore(t.Context(), expKey)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		// Sole floodfill completes ExplorationLookup with nil AND must still
		// dispatch a background RouterInfoLookup for the referred unknown peer.
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
			Key:   expKey,
			From:  ff,
			Peers: referred[:],
		})
		mgr.active.Wait()
		if outcome := <-waiter; outcome.Err != nil {
			t.Fatalf("ExplorationLookup err = %v, want nil", outcome.Err)
		}
		if got := len(sender.snapshot()); got != 2 {
			t.Fatalf("sends after 1-floodfill ExplorationLookup referral = %d, want 2 (exploration + referral RI refresh)", got)
		}
	})

	t.Run("fifth_query_unseen_referral_at_max_candidates_keeps_not_found", func(t *testing.T) {
		local := requestTestHash(0xc0)
		db := NewDatabase(local, DefaultBucketCapacity)
		for i := byte(1); i <= 5; i++ {
			addRequestTestFloodfill(db, requestTestHash(i))
		}
		unseen := requestTestHash(0x72)
		key := requestTestHash(9)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 5, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 5 {
			mgr.active.Wait()
			peers := sender.peersSnapshot()
			var referral []byte
			if i == 4 {
				// 5th (final) floodfill refers an unseen peer after sentCount==5.
				referral = unseen[:]
			}
			mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
				Key:   key,
				From:  peers[len(peers)-1],
				Peers: referral,
			})
		}
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("5/5 negative DSR with final referral err = %v, want ErrLookupNotFound", outcome.Err)
		}
	})

	t.Run("known_ineligible_floodfill_child_not_found_returns_expired", func(t *testing.T) {
		local := requestTestHash(0xc1)
		db := NewDatabase(local, DefaultBucketCapacity)
		ff := requestTestHash(1)
		knownIneligible := requestTestHash(2)
		key := requestTestHash(9)
		db.Routers().putSyntheticForTest(ff, 100, true)
		db.Routers().putSyntheticForTest(knownIneligible, 0, true) // known floodfill, fails refreshedRequestSender
		sender := new(refreshedRequestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 4, MaxCandidates: 4, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
			Key:   key,
			From:  ff,
			Peers: knownIneligible[:],
		})
		mgr.active.Wait()
		// Child RouterInfoLookup for knownIneligible fails with ErrLookupNotFound.
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
			Key:  knownIneligible,
			From: ff,
		})
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("known ineligible floodfill refresh ErrLookupNotFound err = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})

	t.Run("failed_referral_refresh_preserves_alpha1_while_next_query_unsettled", func(t *testing.T) {
		local := requestTestHash(0xc2)
		db := NewDatabase(local, DefaultBucketCapacity)
		for i := byte(1); i <= 3; i++ {
			addRequestTestFloodfill(db, requestTestHash(i))
		}
		unknownRef := requestTestHash(0x73)
		key := requestTestHash(9)
		sender := new(requestTestSender)
		mgr, err := NewRequestManager(db, sender, requestTestRoute{gateway: local}, RequestManagerConfig{
			Capacity: 1, MaxCandidates: 6, TimeoutMillis: 60_000, Now: func() uint64 { return 100 },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()

		waiter, err := mgr.LookupLeaseSet(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		mgr.active.Wait()
		first := sender.peersSnapshot()[0]

		// Capacity=1 makes the referral RouterInfoLookup(unknownRef) fail with
		// ErrRequestManagerFull right after ff2 is dispatched. clearFailedRefreshes
		// must NOT fire ff3 in parallel with ff2 in alpha=1 mode.
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{
			Key:   key,
			From:  first,
			Peers: unknownRef[:],
		})
		mgr.active.Wait()
		if got := len(sender.snapshot()); got != 2 {
			t.Fatalf("sends after failed referral refresh in alpha=1 = %d, want 2 (ff1 + ff2 only)", got)
		}
		second := sender.peersSnapshot()[1]
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: second})
		mgr.active.Wait()
		third := sender.peersSnapshot()[2]
		mgr.HandleDatabaseSearchReply(t.Context(), foundation.I2NPDatabaseSearchReplyMessage{Key: key, From: third})
		outcome := <-waiter
		if !errors.Is(outcome.Err, ErrRequestExpired) || errors.Is(outcome.Err, ErrLookupNotFound) {
			t.Fatalf("alpha=1 failed referral outcome = %v, want ErrRequestExpired (not ErrLookupNotFound)", outcome.Err)
		}
	})
}
