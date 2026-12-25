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
)

type blockingTestTransport struct {
	dataplane.RouterTransportManager
	ensureStarted chan struct{}
	ensureErr     error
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
	coord := NewDirectPunchCoordinator(DirectPunchCoordinatorConfig{
		LocalRouter: foundation.Hash{1},
		NetworkID:   77,
		VQUIC:       vquicMgr,
		Clock:       func() time.Time { return now },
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
	coord.mu.Lock()
	coord.destinations[localDest] = &directPunchDestEntry{
		localDest: localDest,
		sender:    &StreamingTunnelSender{database: db, now: func() uint64 { return uint64(now.UnixMilli()) }},
		ctx:       entryCtx,
		cancel:    entryCancel,
	}
	coord.mu.Unlock()
	_ = netip.AddrPort{}
	coord.MaybeStartPunch(localDest, remoteDest)
	coord.mu.Lock()
	until, hasCooldown := coord.cooldowns[key]
	delete(coord.destinations, localDest)
	coord.mu.Unlock()
	if !hasCooldown || !until.After(now) {
		t.Fatalf("expected cooldown after !isReachable && !hasEIM miss, got has=%t until=%v", hasCooldown, until)
	}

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
