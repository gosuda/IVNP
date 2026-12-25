package router

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/observability"
)

var errReverseDialUnavailable = errors.New("reverse dial unavailable")

type blockingTestTransport struct {
	dataplane.RouterTransportManager
	ensureStarted chan struct{}
	ensureErr     error
	ensureResult  chan error
	disconnected  atomic.Int32
	ensureCalls   atomic.Int32
}

func (b *blockingTestTransport) Start(context.Context, dataplane.RouterTransportBindings) error {
	return nil
}
func (b *blockingTestTransport) Close() error { return nil }
func (b *blockingTestTransport) Wait() error  { return nil }
func (b *blockingTestTransport) Status() dataplane.RouterTransportStatus {
	return dataplane.RouterTransportStatus{Running: true}
}
func (b *blockingTestTransport) Send(context.Context, foundation.Hash, foundation.I2NPMessage) error {
	return nil
}
func (b *blockingTestTransport) HasSession(foundation.Hash) bool    { return false }
func (b *blockingTestTransport) DropSession(foundation.Hash) bool   { return false }
func (b *blockingTestTransport) SessionViable(foundation.Hash) bool { return false }
func (b *blockingTestTransport) PeerReachable(foundation.NetworkDatabaseRouterInfo) bool {
	return true
}
func (b *blockingTestTransport) PeerCapable(foundation.NetworkDatabaseRouterInfo, uint64) bool {
	return true
}
func (b *blockingTestTransport) DisconnectPeer(foundation.Hash) int {
	b.disconnected.Add(1)
	return 1
}
func (b *blockingTestTransport) EnsureSession(ctx context.Context, _ foundation.Hash) error {
	b.ensureCalls.Add(1)
	if b.ensureStarted != nil {
		select {
		case b.ensureStarted <- struct{}{}:
		default:
		}
	}
	if b.ensureErr != nil {
		return b.ensureErr
	}
	if b.ensureResult != nil {
		select {
		case err := <-b.ensureResult:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestTransportMuxDisconnectCancelsWithoutRetryAndDenyFailsFast(t *testing.T) {
	db, peerHash := muxTestVeilPeer(t, 77, true, true, false, false)

	// 1. Outbound ErrPeerDenied on primary transport must fail fast without
	// falling back to alternate transport.
	primaryDeny := &blockingTestTransport{ensureErr: dataplane.RouterErrPeerDenied}
	altTransport := &blockingTestTransport{ensureErr: errors.New("alt should not be dialed")}
	muxDeny, err := NewTransportMux(TransportMuxConfig{
		Database: db,
		VQUIC:    primaryDeny,
		VTLS:     altTransport,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer muxDeny.Close()
	if _, err := muxDeny.PrepareSession(t.Context(), peerHash); !errors.Is(err, dataplane.RouterErrPeerDenied) {
		t.Fatalf("PrepareSession(ErrPeerDenied) err = %v, want RouterErrPeerDenied", err)
	}
	if altTransport.ensureCalls.Load() != 0 {
		t.Fatalf("alt transport EnsureSession calls = %d, want 0 (must not fallback on ErrPeerDenied)", altTransport.ensureCalls.Load())
	}
	if IsRetryableTransportError(errors.Join(dataplane.RouterErrVQUICPeer, dataplane.RouterErrPeerDenied)) {
		t.Fatal("IsRetryableTransportError must return false when any joined error is RouterErrPeerDenied")
	}

	// 2. DisconnectPeer cancels an in-flight multi-transport setup attempt and
	// causes awaitSetupAttempt to return ErrPeerDenied without retrying.
	started := make(chan struct{}, 2)
	primaryBlock := &blockingTestTransport{ensureStarted: started}
	altBlock := &blockingTestTransport{}
	mux, err := NewTransportMux(TransportMuxConfig{
		Database: db,
		VQUIC:    primaryBlock,
		VTLS:     altBlock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()

	errCh := make(chan error, 1)
	go func() {
		_, prepErr := mux.PrepareSession(t.Context(), peerHash)
		errCh <- prepErr
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for PrepareSession to enter primary EnsureSession")
	}

	mux.DisconnectPeer(peerHash)
	select {
	case prepErr := <-errCh:
		if !errors.Is(prepErr, dataplane.RouterErrPeerDenied) {
			t.Fatalf("PrepareSession after DisconnectPeer err = %v, want RouterErrPeerDenied", prepErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for disconnected PrepareSession to exit")
	}
	if primaryBlock.ensureCalls.Load() != 1 {
		t.Fatalf("primary EnsureSession calls = %d, want 1 (must not retry after DisconnectPeer)", primaryBlock.ensureCalls.Load())
	}
}

func TestTransportMuxAlternateDenyKeepsPrimaryWaiting(t *testing.T) {
	peer := foundation.Hash{9}
	primaryStarted := make(chan struct{}, 1)
	alternateStarted := make(chan struct{}, 1)
	primaryResult := make(chan error, 1)
	alternateResult := make(chan error, 1)
	primary := &blockingTestTransport{ensureStarted: primaryStarted, ensureResult: primaryResult}
	alternate := &blockingTestTransport{ensureStarted: alternateStarted, ensureResult: alternateResult}
	mux := &TransportMux{}
	type fallbackResult struct {
		manager dataplane.RouterTransportManager
		err     error
	}
	done := make(chan fallbackResult, 1)
	go func() {
		manager, err := mux.establishSessionWithFallback(t.Context(), peer, primary, alternate, 20*time.Millisecond)
		done <- fallbackResult{manager: manager, err: err}
	}()

	for _, started := range []chan struct{}{primaryStarted, alternateStarted} {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for both fallback transports to start")
		}
	}
	alternateResult <- dataplane.RouterErrPeerDenied
	select {
	case result := <-done:
		t.Fatalf("alternate denial finished fallback before the primary: manager=%v err=%v", result.manager, result.err)
	case <-time.After(50 * time.Millisecond):
	}

	primaryResult <- nil
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatalf("fallback err = %v, want nil", result.err)
		}
		if result.manager != primary {
			t.Fatal("fallback did not keep the allowed primary transport")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the allowed primary transport")
	}
}

func TestDirectPunchCancelPeerAndCooldownOnUnreachableNAT(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	vquicMgr, err := dataplane.RouterNewVQUICManager(dataplane.RouterVQUICManagerConfig{
		NetworkID:     77,
		StaticPrivate: make([]byte, 32),
		OutboundOnly:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = vquicMgr.Close()
		_ = vquicMgr.Wait()
	}()
	reverseDialStarted := make(chan struct{}, 1)
	reverseDialRelease := make(chan struct{})
	coord := NewDirectPunchCoordinator(DirectPunchCoordinatorConfig{
		LocalRouter: foundation.Hash{1},
		NetworkID:   77,
		VQUIC:       vquicMgr,
		EnsureSession: func(ctx context.Context, _ foundation.Hash) error {
			select {
			case reverseDialStarted <- struct{}{}:
			default:
			}
			select {
			case <-reverseDialRelease:
				return errReverseDialUnavailable
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		Clock: func() time.Time { return now },
	})
	defer func() {
		coord.Close()
		coord.Wait()
	}()

	localDest := foundation.Hash{2}
	remoteDest := foundation.Hash{3}
	peerGW := foundation.Hash{4}
	entryCtx, entryCancel := context.WithCancel(t.Context())
	defer entryCancel()
	offerCtx, offerCancel := context.WithCancel(entryCtx)
	offer := &directPunchOfferState{
		state:         punchStateDialing,
		remoteGateway: peerGW,
		ctx:           offerCtx,
		cancel:        offerCancel,
		done:          make(chan struct{}),
	}
	key := directPunchPairKey{localDest: localDest, remoteDest: remoteDest}
	coord.mu.Lock()
	coord.activeOffers[key] = offer
	coord.pendingResponder = append(coord.pendingResponder, &directPunchResponderEntry{
		peerRouter: peerGW,
		localDest:  localDest,
		remoteDest: remoteDest,
		expiresAt:  now.Add(5 * time.Second),
	})
	coord.pendingResponderCount.Store(1)
	coord.mu.Unlock()

	// CancelPeer must cancel the offer's context, close done, and remove pendingResponder.
	coord.CancelPeer(peerGW)
	select {
	case <-offer.done:
	default:
		t.Fatal("expected CancelPeer to close offer.done")
	}
	if offer.ctx.Err() == nil {
		t.Fatal("expected CancelPeer to cancel offer.ctx")
	}
	if coord.pendingResponderCount.Load() != 0 {
		t.Fatalf("pendingResponderCount = %d, want 0", coord.pendingResponderCount.Load())
	}

	// Verify MaybeStartPunch records cooldown when !isReachable && !hasEIM.
	db, _ := muxTestVeilPeer(t, 77, true, false, false, false)
	punchEntry := &directPunchDestEntry{
		localDest: localDest,
		sender:    &StreamingTunnelSender{database: db, now: func() uint64 { return uint64(now.UnixMilli()) }},
		ctx:       entryCtx,
		cancel:    entryCancel,
	}
	coord.mu.Lock()
	coord.destinations[localDest] = punchEntry
	coord.mu.Unlock()
	_ = netip.AddrPort{}
	coord.MaybeStartPunch(localDest, remoteDest)
	coord.mu.Lock()
	until, hasCooldown := coord.directPromoteCooldowns[key]
	coord.mu.Unlock()
	if !hasCooldown || !until.After(now) {
		t.Fatalf("expected cooldown after !isReachable && !hasEIM miss, got has=%t until=%v", hasCooldown, until)
	}

	// A failed direct-session fast-path probe sends no offer and must not suppress
	// the reverse-connect path when the reachable peer initiates one.
	reverseWire, reverseGateway := signedDirectPunchRouterInfo(t, 77)
	coord.handleReverseConnectOffer(punchEntry, remoteDest, reverseGateway, key, directPunchWireMessage{routerInfo: reverseWire}, 0)
	select {
	case <-reverseDialStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("reverse-connect offer did not start its dial")
	}
	coord.mu.Lock()
	_, reverseAccepted := coord.activeOffers[key]
	coord.mu.Unlock()
	if !reverseAccepted {
		close(reverseDialRelease)
		t.Fatal("reverse-connect offer was suppressed by a local direct-promotion miss")
	}
	close(reverseDialRelease)
	coord.mu.Lock()
	delete(coord.destinations, localDest)
	coord.mu.Unlock()
	waitDirectPunchEntry(t, punchEntry)

	// Verify CancelPeer cancels and waits for an in-flight promotion op, and
	// marks peer canceled for any offer created before CancelPeer.
	beforeSeq := coord.currentCancelSeq()
	coord.mu.Lock()
	op := coord.beginPromoteOpLocked(entryCtx, peerGW, beforeSeq)
	coord.mu.Unlock()
	if op == nil {
		t.Fatal("expected beginPromoteOpLocked to return non-nil op")
	}
	cancelDone := make(chan struct{})
	go func() {
		coord.CancelPeer(peerGW)
		close(cancelDone)
	}()
	select {
	case <-op.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("expected CancelPeer to cancel in-flight promote op ctx")
	}
	select {
	case <-cancelDone:
		t.Fatal("CancelPeer returned before in-flight promote op finished")
	case <-time.After(30 * time.Millisecond):
	}
	coord.finishPromoteOp(peerGW, op)
	select {
	case <-cancelDone:
	case <-time.After(2 * time.Second):
		t.Fatal("CancelPeer did not unblock after finishPromoteOp")
	}
	coord.mu.Lock()
	stillAllowed := coord.beginPromoteOpLocked(entryCtx, peerGW, beforeSeq)
	coord.mu.Unlock()
	if stillAllowed != nil {
		t.Fatal("expected beginPromoteOpLocked with pre-cancel sequence to return nil after CancelPeer")
	}

	// Verify CancelPeer past the 1024-entry pruning threshold preserves both the
	// just-canceled peer and any concurrent pre-prune startSeq lookups without
	// leaving peerCancelSeq unbounded or falsely blocking post-prune peers.
	inFlightStartSeq := coord.currentCancelSeq()
	var lastPeer foundation.Hash
	for i := range 1030 {
		var p foundation.Hash
		p[0] = byte(i >> 8)
		p[1] = byte(i)
		p[2] = 0xaa
		lastPeer = p
		coord.CancelPeer(p)
	}
	postPruneSeq := coord.currentCancelSeq()
	coord.mu.Lock()
	mapLen := len(coord.peerCancelSeq)
	lastCanceled := coord.isPeerCanceledLocked(lastPeer, inFlightStartSeq)
	earlyPeer := foundation.Hash{0, 1, 0xaa}
	earlyCanceled := coord.isPeerCanceledLocked(earlyPeer, inFlightStartSeq)
	freshUncanceled := coord.isPeerCanceledLocked(foundation.Hash{0xff, 0xff}, postPruneSeq)
	coord.mu.Unlock()
	if mapLen > 1024 {
		t.Fatalf("peerCancelSeq len = %d after 1030 revocations, want <= 1024", mapLen)
	}
	if !lastCanceled || !earlyCanceled {
		t.Fatalf("post-prune cancel checks = (last=%t, early=%t), want (true, true)", lastCanceled, earlyCanceled)
	}
	if freshUncanceled {
		t.Fatal("post-prune startSeq for an uncanceled peer was falsely treated as canceled")
	}
}

var errDirectPunchTestDial = errors.New("dial failed")

type directPunchTestSubscription struct{}

func (directPunchTestSubscription) Receive(ctx context.Context) (*destination.ReceivedMessage, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (directPunchTestSubscription) Close() error { return nil }

func signedDirectPunchRouterInfo(t *testing.T, networkID uint32) ([]byte, foundation.Hash) {
	t.Helper()
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: networkID, Local: local, RouterVersion: "direct-punch-test"})
	if err != nil {
		t.Fatal(err)
	}
	pk := foundation.EncodeI2PBase64(make([]byte, 32))
	if err = owner.ReplaceAddresses([]PublishedAddress{{Transport: "VQUIC", Cost: 3, Options: []MappingOption{
		{Key: "host", Value: "127.0.0.1"},
		{Key: "pk", Value: pk},
		{Key: "port", Value: "14443"},
		{Key: "v", Value: "2"},
	}}}); err != nil {
		t.Fatal(err)
	}
	owner.SetReachability(ReachabilityReachable)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), owner.Snapshot().Bytes()...), owner.Hash()
}

func waitDirectPunchEntry(t *testing.T, entry *directPunchDestEntry) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		entry.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("direct punch attempt did not finish")
	}
}

func TestDirectPunchReverseDialFailureCountsMetric(t *testing.T) {
	wire, gateway := signedDirectPunchRouterInfo(t, 77)
	metrics := observability.NewRegistry()
	coord := NewDirectPunchCoordinator(DirectPunchCoordinatorConfig{
		LocalRouter: foundation.Hash{1},
		NetworkID:   77,
		EnsureSession: func(context.Context, foundation.Hash) error {
			return errDirectPunchTestDial
		},
		Metrics: metrics,
	})
	defer func() {
		coord.Close()
		coord.Wait()
	}()
	entryCtx, entryCancel := context.WithCancel(context.Background())
	defer entryCancel()
	localDest := foundation.Hash{2}
	remoteDest := foundation.Hash{3}
	entry := &directPunchDestEntry{localDest: localDest, sub: directPunchTestSubscription{}, ctx: entryCtx, cancel: entryCancel}
	coord.mu.Lock()
	coord.destinations[localDest] = entry
	coord.mu.Unlock()
	key := directPunchPairKey{localDest: localDest, remoteDest: remoteDest}

	coord.handleReverseConnectOffer(entry, remoteDest, gateway, key, directPunchWireMessage{routerInfo: wire}, 0)
	waitDirectPunchEntry(t, entry)
	snapshot := metrics.Snapshot()
	if snapshot.Transport.VQUICDirectPunchFailures != 1 {
		t.Fatalf("direct punch failures = %d, want 1", snapshot.Transport.VQUICDirectPunchFailures)
	}
}

func TestDirectPunchAcceptDialFailureCountsMetric(t *testing.T) {
	wire, gateway := signedDirectPunchRouterInfo(t, 77)
	metrics := observability.NewRegistry()
	vquicMgr, err := dataplane.RouterNewVQUICManager(dataplane.RouterVQUICManagerConfig{
		NetworkID:     77,
		StaticPrivate: make([]byte, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = vquicMgr.Close()
		_ = vquicMgr.Wait()
	}()
	coord := NewDirectPunchCoordinator(DirectPunchCoordinatorConfig{
		LocalRouter: foundation.Hash{1},
		NetworkID:   77,
		VQUIC:       vquicMgr,
		Metrics:     metrics,
	})
	defer func() {
		coord.Close()
		coord.Wait()
	}()
	entryCtx, entryCancel := context.WithCancel(context.Background())
	defer entryCancel()
	localDest := foundation.Hash{2}
	remoteDest := foundation.Hash{3}
	entry := &directPunchDestEntry{localDest: localDest, sub: directPunchTestSubscription{}, ctx: entryCtx, cancel: entryCancel}
	key := directPunchPairKey{localDest: localDest, remoteDest: remoteDest}
	offerCtx, offerCancel := context.WithCancel(entryCtx)
	defer offerCancel()
	coord.mu.Lock()
	coord.destinations[localDest] = entry
	coord.activeOffers[key] = &directPunchOfferState{
		state:         punchStateOfferSent,
		remoteGateway: gateway,
		ctx:           offerCtx,
		cancel:        offerCancel,
		done:          make(chan struct{}),
	}
	coord.mu.Unlock()

	coord.handleAccept(entry, remoteDest, directPunchWireMessage{
		routerInfo: wire,
		extAddr:    netip.MustParseAddrPort("127.0.0.1:14443"),
	})
	waitDirectPunchEntry(t, entry)
	snapshot := metrics.Snapshot()
	if snapshot.Transport.VQUICDirectPunchFailures != 1 {
		t.Fatalf("direct punch failures = %d, want 1", snapshot.Transport.VQUICDirectPunchFailures)
	}
}
