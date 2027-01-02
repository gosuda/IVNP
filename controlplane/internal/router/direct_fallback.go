package router

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"time"

	controlplanetunnel "gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

const (
	defaultDirectFallbackDelay = 250 * time.Millisecond
	defaultDirectFailureTTL    = 2 * time.Minute
)

// probeHandshakeFeedback pins one Happy Eyeballs dial leg to its transient
// probe route. Transport session setup runs lazily on the first SendTunnel so
// a NAT-blocked direct leg never blocks launching the relayed fallback leg.
type probeHandshakeFeedback struct {
	sender     *StreamingTunnelSender
	receipt    dataplane.RouterPreparedRouteReceipt
	outbound   controlplanetunnel.Entry
	targetPeer foundation.Hash
	direct     bool

	prepMu sync.Mutex
	// +checklocks:prepMu
	prepared bool
}

func (f *probeHandshakeFeedback) ensurePrepared(ctx context.Context) error {
	f.prepMu.Lock()
	if f.prepared {
		f.prepMu.Unlock()
		return nil
	}
	f.prepMu.Unlock()

	s := f.sender
	if s.prepareTunnel != nil && f.targetPeer != (foundation.Hash{}) && f.targetPeer != s.localRouter {
		if err := s.prepareTunnel(ctx, f.targetPeer); err != nil {
			return err
		}
	}
	if !f.direct {
		s.seedLeaseGateway(ctx, f.outbound, f.receipt.Gateway)
	}

	f.prepMu.Lock()
	f.prepared = true
	f.prepMu.Unlock()
	return nil
}

func (f *probeHandshakeFeedback) SendTunnel(ctx context.Context, delivery dataplane.StreamingTunnelDelivery) error {
	s := f.sender
	prepCtx, cancel := s.prepareContext(ctx)
	defer cancel()
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return dataplane.RouterErrDataPlaneConfig
	}
	if err := f.ensurePrepared(prepCtx); err != nil {
		return err
	}
	if err := s.waitForRatchetReply(prepCtx, delivery.To); err != nil {
		return err
	}
	return s.execution.SendTunnelOnRoute(prepCtx, delivery, f.receipt)
}

func (f *probeHandshakeFeedback) Established() {
	s := f.sender
	s.lifecycleMu.RLock()
	if s.released {
		s.lifecycleMu.RUnlock()
		return
	}
	var notifyRelayed foundation.Hash
	var notifyRoute foundation.Hash
	if promoted, ok := s.execution.PromoteProbeRoute(f.receipt); ok {
		s.clearPathEvidence(promoted.Remote, promoted.Gateway, promoted.TunnelID, promoted.Direct)
		s.notifyPreparedRoute(promoted.Remote)
		notifyRoute = promoted.Remote
		if !promoted.Direct && s.pathPolicy.Mode == destination.PathDirectFirst {
			notifyRelayed = promoted.Remote
		}
		s.lifecycleMu.RUnlock()
		if notifyRoute != (foundation.Hash{}) {
			s.maybeNotifyPeerRouteChanged(notifyRoute)
		}
		if notifyRelayed != (foundation.Hash{}) && s.onRelayedEstablished != nil {
			s.onRelayedEstablished(notifyRelayed)
		}
		return
	}
	s.execution.RetireProbeRoute(f.receipt)
	s.lifecycleMu.RUnlock()
}

func (f *probeHandshakeFeedback) NoResponse() {
	s := f.sender
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	s.execution.RetireProbeRoute(f.receipt)
	if f.direct {
		s.recordDirectFailure(f.receipt.Remote)
		return
	}
	s.remoteMu.Lock()
	s.recordFailedRouteLocked(f.receipt, f.receipt.Expires)
	s.recordFailedLeaseLocked(f.receipt)
	s.remoteMu.Unlock()
}

func (f *probeHandshakeFeedback) Cancel() {
	s := f.sender
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return
	}
	s.execution.RetireProbeRoute(f.receipt)
}

func (f *probeHandshakeFeedback) ConnectionPath() destination.ConnectionPath {
	if f.direct {
		return destination.ConnectionPathDirect
	}
	return destination.ConnectionPathRelayed
}

func (s *StreamingTunnelSender) directFallbackDelay() time.Duration {
	return cmp.Or(s.pathPolicy.FallbackDelay, defaultDirectFallbackDelay)
}

func (s *StreamingTunnelSender) directFailureTTLMillis() uint64 {
	ttl := cmp.Or(s.pathPolicy.FailureTTL, defaultDirectFailureTTL)
	return uint64(ttl.Milliseconds())
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) isDirectFailed(remote foundation.Hash, now uint64) bool {
	s.remoteMu.RLock()
	until := s.directFailed[remote]
	s.remoteMu.RUnlock()
	return until > now
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) recordDirectFailure(remote foundation.Hash) {
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	s.recordDirectFailureLocked(remote)
}

// +checklocks:s.remoteMu
func (s *StreamingTunnelSender) recordDirectFailureLocked(remote foundation.Hash) {
	now := s.now()
	expires := routeDeadline(now, s.directFailureTTLMillis())
	var oldest foundation.Hash
	var earliest uint64
	for peer, until := range s.directFailed {
		if until <= now {
			delete(s.directFailed, peer)
			continue
		}
		if earliest == 0 || until < earliest {
			oldest, earliest = peer, until
		}
	}
	if len(s.directFailed) >= s.failedRouteCapacity {
		delete(s.directFailed, oldest)
	}
	s.directFailed[remote] = expires
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) clearPathEvidence(remote, gateway foundation.Hash, tunnelID uint32, direct bool) {
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	s.clearPathEvidenceLocked(remote, gateway, tunnelID, direct)
}

// +checklocks:s.remoteMu
func (s *StreamingTunnelSender) clearPathEvidenceLocked(remote, gateway foundation.Hash, tunnelID uint32, direct bool) {
	if direct {
		delete(s.directFailed, remote)
	}
	leasePath := failedLeasePath{remote: remote, gateway: gateway, tunnelID: tunnelID}
	delete(s.failedLeases, leasePath)
	for path := range s.failedRoutes {
		if path.remote == remote && path.gateway == gateway && path.tunnelID == tunnelID {
			delete(s.failedRoutes, path)
		}
	}
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) clearPromotedPathEvidence(remote, gateway foundation.Hash, tunnelID uint32, receipt dataplane.RouterPreparedRouteReceipt) error {
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	current, ok := s.execution.RouteReceipt(remote)
	if !ok || !current.Confirmed() || !current.Direct || receipt.Installation() == 0 || current.Installation() != receipt.Installation() {
		return dataplane.RouterErrPreparedRouteMissing
	}
	s.clearPathEvidenceLocked(remote, gateway, tunnelID, true)
	return nil
}

type resolvedLeaseSet2Snapshot struct {
	keyType            foundation.CryptoKeyType
	keyData            []byte
	unboundKeyData     [32]byte
	hasUnboundX25519   bool
	expires            uint64
	pathExpires        uint64
	leases             []foundation.NetworkDatabaseLease
	localLeaseSet      []byte
	localLS2           bool
	generation         uint64
	initialEvictionSeq uint64
}

func (snap *resolvedLeaseSet2Snapshot) releaseSensitive() {
	clear(snap.keyData)
	clear(snap.unboundKeyData[:])
	clear(snap.localLeaseSet)
	snap.keyData = nil
	snap.hasUnboundX25519 = false
	snap.localLeaseSet = nil
}

func collectUsableLeases2(set foundation.NetworkDatabaseLeaseSet2, now uint64) ([]foundation.NetworkDatabaseLease, error) {
	return collectUsableLeases2Into(make([]foundation.NetworkDatabaseLease, 0, set.LeaseCount()), set, now)
}

func collectUsableLeases2Into(dst []foundation.NetworkDatabaseLease, set foundation.NetworkDatabaseLeaseSet2, now uint64) ([]foundation.NetworkDatabaseLease, error) {
	iter := set.Leases()
	leases := dst[:0]
	for {
		lease, ok, err := iter.Next()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		end := uint64(lease.EndDate) * 1000
		if end > now {
			leases = append(leases, foundation.NetworkDatabaseLease{
				Gateway:  lease.Gateway,
				TunnelID: lease.TunnelID,
				EndDate:  end,
			})
		}
	}
	if len(leases) == 0 {
		return nil, dataplane.RouterErrLeaseSetExpired
	}
	return leases, nil
}

// +checklocksread:s.lifecycleMu
func (s *StreamingTunnelSender) resolveDirectFallbackSnapshot(ctx context.Context, remote foundation.Hash) (resolvedLeaseSet2Snapshot, bool, error) {
	s.remoteMu.RLock()
	generation := s.generation
	initialEvictionSeq := s.evictionSeq
	policy, encrypted := s.remoteELS[remote]
	if encrypted {
		policy.Secret = append([]byte(nil), policy.Secret...)
	}
	s.remoteMu.RUnlock()
	defer func() {
		clear(policy.Secret)
		clear(policy.Authorization.DHPrivate[:])
		clear(policy.Authorization.PSK[:])
	}()

	var set2 *foundation.NetworkDatabaseLeaseSet2
	var encryptedExpires uint64
	var err error
	if encrypted {
		set2, encryptedExpires, err = s.resolveEncryptedLeaseSet(ctx, policy)
	} else {
		var legacy *foundation.NetworkDatabaseLeaseSet
		set2, legacy, err = s.resolveLeaseSet(ctx, remote)
		if err == nil && set2 == nil && legacy != nil {
			return resolvedLeaseSet2Snapshot{}, false, nil
		}
	}
	if err != nil {
		return resolvedLeaseSet2Snapshot{}, false, err
	}
	if encrypted {
		defer clear(set2.Bytes())
	}
	now := s.now()
	key, err := set2.SelectUsableEncryptionKey(now, s.outboundCryptoTypes...)
	if err != nil {
		return resolvedLeaseSet2Snapshot{}, false, err
	}
	var unboundKeyData [32]byte
	defer clear(unboundKeyData[:])
	hasUnboundX25519 := false
	if key.Type != foundation.CryptoX25519 && s.allowsOutboundX25519() {
		if xKey, xErr := set2.SelectEncryptionKey(foundation.CryptoX25519); xErr == nil && len(xKey.Data) == 32 {
			copy(unboundKeyData[:], xKey.Data)
			hasUnboundX25519 = true
		}
	}
	leases, err := collectUsableLeases2(*set2, now)
	if err != nil {
		return resolvedLeaseSet2Snapshot{}, false, err
	}
	expires := leaseSet2Deadline(*set2)
	if encrypted {
		expires = min(expires, encryptedExpires)
	}
	snap := resolvedLeaseSet2Snapshot{
		keyType:            key.Type,
		keyData:            append([]byte(nil), key.Data...),
		unboundKeyData:     unboundKeyData,
		hasUnboundX25519:   hasUnboundX25519,
		expires:            expires,
		pathExpires:        expires,
		leases:             leases,
		generation:         generation,
		initialEvictionSeq: initialEvictionSeq,
	}
	if storeType, stored, ok := s.database.StoredLocalLeaseSet(s.owner); ok && storeType == foundation.I2NPStoreLeaseSet2 {
		localExpires, deadlineErr := localLeaseSetDeadline(storeType, stored, now)
		if deadlineErr != nil {
			snap.releaseSensitive()
			return resolvedLeaseSet2Snapshot{}, false, deadlineErr
		}
		snap.expires = min(snap.expires, localExpires)
		snap.localLeaseSet, err = foundation.NetworkDatabaseMarshalDatabaseStore(s.owner, storeType, stored, 0, foundation.Hash{}, 0)
		if err != nil {
			snap.releaseSensitive()
			return resolvedLeaseSet2Snapshot{}, false, err
		}
		snap.localLS2 = true
	}
	if snap.expires <= now {
		snap.releaseSensitive()
		return resolvedLeaseSet2Snapshot{}, false, dataplane.RouterErrLeaseSetExpired
	}
	return snap, true, nil
}

// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) installAtSnapshotBoundary(
	ctx context.Context,
	snap resolvedLeaseSet2Snapshot,
	gateway foundation.Hash,
	install func() error,
) error {
	for {
		s.evictionMu.Lock()
		s.remoteMu.Lock()
		stale := s.generation != snap.generation || s.evictionSeq-snap.initialEvictionSeq > gatewayEvictionHistory
		if !stale {
			for seq := snap.initialEvictionSeq; seq < s.evictionSeq; seq++ {
				if s.evictedGateways[seq%gatewayEvictionHistory] == gateway {
					stale = true
					break
				}
			}
		}
		if stale {
			s.remoteMu.Unlock()
			s.evictionMu.Unlock()
			return dataplane.RouterErrRouteGeneration
		}
		drain := s.drainingGateways[gateway]
		if drain == nil {
			s.remoteMu.Unlock()
			err := install()
			s.evictionMu.Unlock()
			return err
		}
		s.remoteMu.Unlock()
		s.evictionMu.Unlock()
		select {
		case <-drain.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *StreamingTunnelSender) installProbeRouteAtSnapshotBoundary(ctx context.Context, route dataplane.RouterPreparedRoute, snap resolvedLeaseSet2Snapshot) (dataplane.RouterPreparedRouteReceipt, error) {
	var receipt dataplane.RouterPreparedRouteReceipt
	err := s.installAtSnapshotBoundary(ctx, snap, route.Gateway, func() error {
		var installErr error
		receipt, installErr = s.execution.InstallProbeRoute(route)
		return installErr
	})
	return receipt, err
}

func (s *StreamingTunnelSender) installRouteWithReceiptAtSnapshotBoundary(ctx context.Context, route dataplane.RouterPreparedRoute, snap resolvedLeaseSet2Snapshot) (dataplane.RouterPreparedRouteReceipt, error) {
	var receipt dataplane.RouterPreparedRouteReceipt
	var retirePrevious func()
	err := s.installAtSnapshotBoundary(ctx, snap, route.Gateway, func() error {
		var installErr error
		receipt, retirePrevious, installErr = s.execution.InstallRouteWithReceiptDeferred(route)
		return installErr
	})
	if retirePrevious != nil {
		retirePrevious()
	}
	return receipt, err
}

func (s *StreamingTunnelSender) installConfirmedRouteAtSnapshotBoundary(ctx context.Context, route dataplane.RouterPreparedRoute, snap resolvedLeaseSet2Snapshot) (dataplane.RouterPreparedRouteReceipt, error) {
	var receipt dataplane.RouterPreparedRouteReceipt
	var retirePrevious func()
	err := s.installAtSnapshotBoundary(ctx, snap, route.Gateway, func() error {
		var installErr error
		receipt, retirePrevious, installErr = s.execution.InstallConfirmedRouteWithReceiptDeferred(route)
		return installErr
	})
	if retirePrevious != nil {
		retirePrevious()
	}
	return receipt, err
}

func (s *StreamingTunnelSender) buildRouteFromSnapshot(
	remote foundation.Hash,
	snap resolvedLeaseSet2Snapshot,
	lease foundation.NetworkDatabaseLease,
	outbound controlplanetunnel.Entry,
	circuit dataplane.TunnelCircuitInfo,
	direct bool,
) (dataplane.RouterPreparedRoute, error) {
	now := s.now()
	expires := min(snap.expires, lease.EndDate, outbound.Expires)
	pathExpires := min(snap.pathExpires, lease.EndDate, outbound.Expires)
	if circuit.ExpiresAt != 0 {
		expires = min(expires, circuit.ExpiresAt)
		pathExpires = min(pathExpires, circuit.ExpiresAt)
	}
	if expires <= now {
		return dataplane.RouterPreparedRoute{}, dataplane.RouterErrLeaseSetExpired
	}
	return dataplane.RouterPreparedRoute{
		Owner:            s.owner,
		Remote:           remote,
		Generation:       snap.generation,
		KeyType:          snap.keyType,
		KeyData:          snap.keyData,
		UnboundKeyData:   snap.unboundKeyData,
		HasUnboundX25519: snap.hasUnboundX25519,
		Gateway:          lease.Gateway,
		TunnelID:         lease.TunnelID,
		Circuit:          outbound.Circuit,
		Expires:          expires,
		PathExpires:      pathExpires,
		LocalLeaseSet:    snap.localLeaseSet,
		LocalLeaseSet2:   snap.localLS2,
		Direct:           direct,
	}, nil
}

func (s *StreamingTunnelSender) selectRelayedProbeCandidate(
	remote foundation.Hash,
	leases []foundation.NetworkDatabaseLease,
	excludeGateway foundation.Hash,
	entries []controlplanetunnel.Entry,
	now uint64,
) (foundation.NetworkDatabaseLease, controlplanetunnel.Entry, dataplane.TunnelCircuitInfo, bool) {
	pick := s.leaseNext.Add(1) - 1
	// Prefer leases with a gateway distinct from the direct candidate so a
	// NAT-blocked Lease[0] falls back to a relayed gateway in Lease[1..].
	var distinctBuf [16]foundation.NetworkDatabaseLease
	distinct := distinctBuf[:0]
	for _, lease := range leases {
		if excludeGateway == (foundation.Hash{}) || lease.Gateway != excludeGateway {
			distinct = append(distinct, lease)
		}
	}
	candidates := distinct
	if len(candidates) == 0 {
		candidates = leases
	}
	var outboundBuf [16]outboundRouteCandidate
	outbounds := s.prepareOutboundCandidates(outboundBuf[:0], remote, entries, now)
	if len(outbounds) == 0 {
		return foundation.NetworkDatabaseLease{}, controlplanetunnel.Entry{}, dataplane.TunnelCircuitInfo{}, false
	}
	var (
		incompatLease    foundation.NetworkDatabaseLease
		incompatOutbound controlplanetunnel.Entry
		incompatCircuit  dataplane.TunnelCircuitInfo
		incompatFound    bool
	)
	for offset := range len(candidates) {
		lease := candidates[(int(pick)+offset)%len(candidates)]
		outbound, circuit, found, leaseExhausted, _, fbOut, fbCirc, fbFound := s.selectOutboundFromCandidates(remote, lease, outbounds, now)
		if fbFound && !incompatFound {
			incompatLease, incompatOutbound, incompatCircuit, incompatFound = lease, fbOut, fbCirc, true
		}
		if leaseExhausted {
			continue
		}
		if found {
			return lease, outbound, circuit, true
		}
	}
	if incompatFound {
		return incompatLease, incompatOutbound, incompatCircuit, true
	}
	return foundation.NetworkDatabaseLease{}, controlplanetunnel.Entry{}, dataplane.TunnelCircuitInfo{}, false
}

// PrepareDirectFallback implements dataplane.StreamingTunnelDirectFallbackDialer.
// For PathRelayed destinations it delegates to PrepareHandshake. For
// PathDirectFirst and PathDirectOutbound destinations it builds a two-leg
// Happy Eyeballs plan (0-hop direct probe vs relayed fallback probe) unless a
// confirmed direct route is already active or direct dialing is within
// FailureTTL cooldown.
func (s *StreamingTunnelSender) PrepareDirectFallback(ctx context.Context, remote foundation.Hash) (dataplane.StreamingTunnelDirectFallbackPlan, error) {
	if s.pathPolicy.Mode == destination.PathRelayed || s.directOutbound == nil {
		feedback, err := s.PrepareHandshake(ctx, remote)
		if err != nil {
			return dataplane.StreamingTunnelDirectFallbackPlan{}, err
		}
		return dataplane.StreamingTunnelDirectFallbackPlan{Primary: feedback}, nil
	}
	prepCtx, cancel := s.prepareContext(ctx)
	defer cancel()
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return dataplane.StreamingTunnelDirectFallbackPlan{}, dataplane.RouterErrDataPlaneConfig
	}
	now := s.now()
	coolingDown := s.isDirectFailed(remote, now)
	if receipt, ok := s.execution.RouteReceipt(remote); ok && receipt.Confirmed() && s.routeStillUsable(receipt) {
		if receipt.Direct || coolingDown {
			return dataplane.StreamingTunnelDirectFallbackPlan{
				Primary: &streamingHandshakeFeedback{sender: s, receipt: receipt},
			}, nil
		}
	}
	for range 3 {
		plan, retry, err := s.prepareDirectFallbackOnce(prepCtx, remote, coolingDown)
		if err == nil {
			return plan, nil
		}
		if !retry {
			return dataplane.StreamingTunnelDirectFallbackPlan{}, err
		}
	}
	return dataplane.StreamingTunnelDirectFallbackPlan{}, dataplane.RouterErrRouteGeneration
}

// +checklocksread:s.lifecycleMu
func (s *StreamingTunnelSender) prepareDirectFallbackOnce(
	ctx context.Context,
	remote foundation.Hash,
	coolingDown bool,
) (dataplane.StreamingTunnelDirectFallbackPlan, bool, error) {
	snap, isLS2, err := s.resolveDirectFallbackSnapshot(ctx, remote)
	if err != nil {
		return dataplane.StreamingTunnelDirectFallbackPlan{}, false, err
	}
	if !isLS2 {
		feedback, fbErr := s.prepareSingleHandshakeLocked(ctx, remote)
		if fbErr != nil {
			return dataplane.StreamingTunnelDirectFallbackPlan{}, false, fbErr
		}
		return dataplane.StreamingTunnelDirectFallbackPlan{Primary: feedback}, false, nil
	}
	defer snap.releaseSensitive()

	now := s.now()
	entries := s.pool.SelectableOutbound(now)
	directLease := snap.leases[0]

	if coolingDown {
		relayedLease, outbound, circuit, found := s.selectRelayedProbeCandidate(remote, snap.leases, directLease.Gateway, entries, now)
		if found {
			feedback, retry, fbErr := s.installRelayedProbe(ctx, remote, snap, relayedLease, outbound, circuit)
			if fbErr != nil {
				return dataplane.StreamingTunnelDirectFallbackPlan{}, retry, fbErr
			}
			return dataplane.StreamingTunnelDirectFallbackPlan{Primary: feedback}, false, nil
		}
		feedback, fbErr := s.prepareSingleHandshakeLocked(ctx, remote)
		if fbErr != nil {
			return dataplane.StreamingTunnelDirectFallbackPlan{}, false, fbErr
		}
		return dataplane.StreamingTunnelDirectFallbackPlan{Primary: feedback}, false, nil
	}

	directOutbound, hasDirect := s.directOutbound(now)
	var directCircuit dataplane.TunnelCircuitInfo
	if hasDirect {
		info, ok := s.tunnels.InspectCircuit(directOutbound.ID)
		hasDirect = ok && info.Token == directOutbound.Circuit && info.Owner == s.owner && (info.ExpiresAt == 0 || info.ExpiresAt > now)
		directCircuit = info
	}
	relayedLease, relayedOutbound, relayedCircuit, hasRelayed := s.selectRelayedProbeCandidate(remote, snap.leases, directLease.Gateway, entries, now)

	// If both legs would target the exact same gateway via 0-hop outbound
	// (no distinct remote gateway and no relayed local outbound), run a single leg.
	sameDirectPath := hasDirect && hasRelayed && relayedLease.Gateway == directLease.Gateway && relayedCircuit.FirstHop == (foundation.Hash{})
	if sameDirectPath {
		hasRelayed = false
	}

	// If no live session exists to Lease[0] and the transport mux reports no
	// directly dialable address for that gateway, start the relayed probe
	// immediately instead of stalling FallbackDelay and poisoning directFailed.
	directDialBlocked := s.canDialDirect != nil && (s.hasSession == nil || !s.hasSession(directLease.Gateway)) && !s.canDialDirect(directLease.Gateway)
	if !hasDirect || (directDialBlocked && hasRelayed) {
		if !hasRelayed {
			feedback, fbErr := s.prepareSingleHandshakeLocked(ctx, remote)
			if fbErr != nil {
				return dataplane.StreamingTunnelDirectFallbackPlan{}, false, fbErr
			}
			return dataplane.StreamingTunnelDirectFallbackPlan{Primary: feedback}, false, nil
		}
		feedback, retry, fbErr := s.installRelayedProbe(ctx, remote, snap, relayedLease, relayedOutbound, relayedCircuit)
		if fbErr != nil {
			return dataplane.StreamingTunnelDirectFallbackPlan{}, retry, fbErr
		}
		return dataplane.StreamingTunnelDirectFallbackPlan{Primary: feedback}, false, nil
	}

	primaryRoute, err := s.buildRouteFromSnapshot(remote, snap, directLease, directOutbound, directCircuit, true)
	if err != nil {
		return dataplane.StreamingTunnelDirectFallbackPlan{}, false, err
	}
	primaryReceipt, err := s.installProbeRouteAtSnapshotBoundary(ctx, primaryRoute, snap)
	clear(primaryRoute.UnboundKeyData[:])
	if err != nil {
		return dataplane.StreamingTunnelDirectFallbackPlan{}, errors.Is(err, dataplane.RouterErrRouteGeneration), err
	}
	primaryFeedback := &probeHandshakeFeedback{
		sender:     s,
		receipt:    primaryReceipt,
		outbound:   directOutbound,
		targetPeer: directLease.Gateway,
		direct:     true,
	}

	// If an active direct transport session to Lease[0] already exists and no
	// fallback is needed, skip creating a fallback probe.
	if !hasRelayed {
		return dataplane.StreamingTunnelDirectFallbackPlan{Primary: primaryFeedback}, false, nil
	}

	fallbackFeedback, retry, fbErr := s.installRelayedProbe(ctx, remote, snap, relayedLease, relayedOutbound, relayedCircuit)
	if fbErr != nil {
		s.execution.RetireProbeRoute(primaryReceipt)
		return dataplane.StreamingTunnelDirectFallbackPlan{}, retry, fbErr
	}
	return dataplane.StreamingTunnelDirectFallbackPlan{
		Primary:       primaryFeedback,
		Fallback:      fallbackFeedback,
		FallbackDelay: s.directFallbackDelay(),
	}, false, nil
}

func (s *StreamingTunnelSender) installRelayedProbe(
	ctx context.Context,
	remote foundation.Hash,
	snap resolvedLeaseSet2Snapshot,
	lease foundation.NetworkDatabaseLease,
	outbound controlplanetunnel.Entry,
	circuit dataplane.TunnelCircuitInfo,
) (*probeHandshakeFeedback, bool, error) {
	route, err := s.buildRouteFromSnapshot(remote, snap, lease, outbound, circuit, false)
	if err != nil {
		return nil, false, err
	}
	receipt, err := s.installProbeRouteAtSnapshotBoundary(ctx, route, snap)
	clear(route.UnboundKeyData[:])
	if err != nil {
		return nil, errors.Is(err, dataplane.RouterErrRouteGeneration), err
	}
	targetPeer := circuit.FirstHop
	if targetPeer == (foundation.Hash{}) {
		targetPeer = lease.Gateway
	}
	return &probeHandshakeFeedback{
		sender:     s,
		receipt:    receipt,
		outbound:   outbound,
		targetPeer: targetPeer,
		direct:     false,
	}, false, nil
}

// +checklocksread:s.lifecycleMu
// +checklocksexclude:s.remoteMu
func (s *StreamingTunnelSender) prepareSingleHandshakeLocked(ctx context.Context, remote foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error) {
	feedback := &streamingHandshakeFeedback{sender: s}
	s.beginRouteUse(remote, feedback)
	defer s.endRouteUse(remote)
	defer s.finishHandshake(remote, feedback)
	receipt, err := s.prepareCurrentGeneration(ctx, remote)
	if err != nil {
		return nil, err
	}
	feedback.mu.Lock()
	feedback.receipt = receipt
	feedback.mu.Unlock()
	return feedback, nil
}

// installConnectedDirectReplyRoute installs a 0-hop direct reply route when
// this destination runs a direct path policy and already holds a live session
// to the peer's Lease[0] gateway. Keeping ratchet replies on the same direct
// transport as the subsequent SYN-ACK prevents a 1-hop SYN-ACK from overtaking
// a 2-hop relayed NewSessionReply.
// +checklocksexclude:s.lifecycleMu
func (s *StreamingTunnelSender) installConnectedDirectReplyRoute(ctx context.Context, remote foundation.Hash) bool {
	s.lifecycleMu.RLock()
	if s.released {
		s.lifecycleMu.RUnlock()
		return false
	}
	_, ok := s.tryPrepareConnectedDirectReplyReceipt(ctx, remote)
	s.lifecycleMu.RUnlock()
	if ok {
		s.maybeNotifyPeerRouteChanged(remote)
	}
	return ok
}

// tryPrepareConnectedDirectReplyReceipt installs (or reuses) a 0-hop direct
// reply route for an incoming SYN when this destination runs PathDirectFirst or
// PathDirectOutbound and already holds a live transport session to the peer's
// Lease[0] gateway.
// +checklocksread:s.lifecycleMu
func (s *StreamingTunnelSender) tryPrepareConnectedDirectReplyReceipt(ctx context.Context, remote foundation.Hash) (dataplane.RouterPreparedRouteReceipt, bool) {
	if s.pathPolicy.Mode == destination.PathRelayed || s.directOutbound == nil || s.hasSession == nil {
		return dataplane.RouterPreparedRouteReceipt{}, false
	}
	now := s.now()
	if s.isDirectFailed(remote, now) {
		return dataplane.RouterPreparedRouteReceipt{}, false
	}
	snap, isLS2, err := s.resolveDirectFallbackSnapshot(ctx, remote)
	if err != nil || !isLS2 {
		return dataplane.RouterPreparedRouteReceipt{}, false
	}
	defer snap.releaseSensitive()

	directLease := snap.leases[0]
	if directLease.Gateway == (foundation.Hash{}) || !s.hasSession(directLease.Gateway) {
		return dataplane.RouterPreparedRouteReceipt{}, false
	}
	// Reuse a live usable direct installation for the same (generation, gateway,
	// tunnelID) so concurrent direct handshakes converge on one receipt instead
	// of mutually evicting each other.
	if existing, ok := s.execution.RouteReceipt(remote); ok && existing.Direct {
		sameDirectTarget := existing.Generation == snap.generation && existing.Gateway == directLease.Gateway && existing.TunnelID == directLease.TunnelID
		if sameDirectTarget && s.routeStillUsable(existing) {
			return existing, true
		}
	}
	directOutbound, ok := s.directOutbound(now)
	if !ok {
		return dataplane.RouterPreparedRouteReceipt{}, false
	}
	directCircuit, ok := s.tunnels.InspectCircuit(directOutbound.ID)
	if !ok || directCircuit.Token != directOutbound.Circuit || directCircuit.Owner != s.owner {
		return dataplane.RouterPreparedRouteReceipt{}, false
	}
	route, err := s.buildRouteFromSnapshot(remote, snap, directLease, directOutbound, directCircuit, true)
	if err != nil {
		return dataplane.RouterPreparedRouteReceipt{}, false
	}
	receipt, err := s.installRouteWithReceiptAtSnapshotBoundary(ctx, route, snap)
	clear(route.UnboundKeyData[:])
	if err != nil {
		return dataplane.RouterPreparedRouteReceipt{}, false
	}
	s.notifyPreparedRoute(remote)
	return receipt, true
}

func (s *StreamingTunnelSender) shouldDeferDirectLease0(set foundation.NetworkDatabaseLeaseSet2, remote foundation.Hash, now uint64, leaseCount int) bool {
	if s.pathPolicy.Mode == destination.PathRelayed || leaseCount < 2 {
		return false
	}
	if s.isDirectFailed(remote, now) {
		return true
	}
	if s.hasSession == nil {
		return false
	}
	first, err := selectLease2(set, now, 0)
	return err == nil && !s.hasSession(first.Gateway)
}

// CachedLease0Gateway returns the remote destination's primary LeaseSet2
// gateway router hash from local caches without blocking on NetDB lookups.
func (s *StreamingTunnelSender) CachedLease0Gateway(remote foundation.Hash) (foundation.Hash, bool) {
	if s == nil || remote == (foundation.Hash{}) {
		return foundation.Hash{}, false
	}
	return s.cachedLease0Gateway(remote)
}

func (s *StreamingTunnelSender) cachedLease0Gateway(remote foundation.Hash) (foundation.Hash, bool) {
	s.remoteMu.RLock()
	policy, encrypted := s.remoteELS[remote]
	if encrypted {
		policy.Secret = append([]byte(nil), policy.Secret...)
	}
	s.remoteMu.RUnlock()
	defer func() {
		clear(policy.Secret)
		clear(policy.Authorization.DHPrivate[:])
		clear(policy.Authorization.PSK[:])
	}()
	now := s.now()
	if encrypted {
		key, err := encryptedLeaseSetDHTKey(policy.Identity, policy.Secret, now)
		if err != nil {
			return foundation.Hash{}, false
		}
		set2, _, err := s.decryptCachedEncryptedLeaseSet(key, policy)
		if err != nil || set2 == nil {
			return foundation.Hash{}, false
		}
		defer clear(set2.Bytes())
		leases, err := collectUsableLeases2(*set2, now)
		if err != nil || len(leases) == 0 {
			return foundation.Hash{}, false
		}
		return leases[0].Gateway, true
	}
	set2, ok := s.database.LeaseSet2For(s.owner, remote)
	if !ok {
		return foundation.Hash{}, false
	}
	leases, err := collectUsableLeases2(set2, now)
	if err != nil || len(leases) == 0 {
		return foundation.Hash{}, false
	}
	return leases[0].Gateway, true
}

// ResolveLease0Gateway resolves the remote destination's primary LeaseSet2
// gateway router hash, checking local NetDB/ELS caches first, draining any
// pending ControlQueue bundled LeaseSet2 ingestion via awaitControl on a miss,
// and falling back to one bounded NetDB lookup.
//
// +checklocksexclude:s.lifecycleMu
func (s *StreamingTunnelSender) ResolveLease0Gateway(ctx context.Context, remote foundation.Hash) (foundation.Hash, error) {
	if s == nil || remote == (foundation.Hash{}) {
		return foundation.Hash{}, dataplane.RouterErrDataPlaneConfig
	}
	if gw, ok := s.cachedLease0Gateway(remote); ok {
		return gw, nil
	}
	lookupCtx, cancel := s.prepareContext(ctx)
	defer cancel()
	if s.awaitControl != nil {
		if err := s.awaitControl(lookupCtx); err != nil {
			return foundation.Hash{}, err
		}
		if gw, ok := s.cachedLease0Gateway(remote); ok {
			return gw, nil
		}
	}
	netdbCtx, netdbCancel := context.WithTimeout(lookupCtx, directPunchLookupTimeout)
	defer netdbCancel()
	s.lifecycleMu.RLock()
	if s.released {
		s.lifecycleMu.RUnlock()
		return foundation.Hash{}, dataplane.RouterErrDataPlaneConfig
	}
	snap, isLS2, err := s.resolveDirectFallbackSnapshot(netdbCtx, remote)
	s.lifecycleMu.RUnlock()
	if err != nil {
		return foundation.Hash{}, err
	}
	if !isLS2 || len(snap.leases) == 0 {
		snap.releaseSensitive()
		return foundation.Hash{}, dataplane.RouterErrLeaseSetUnavailable
	}
	gw := snap.leases[0].Gateway
	snap.releaseSensitive()
	return gw, nil
}

// PromoteDirectRoute atomically promotes remote onto a confirmed 0-hop direct
// route after an authenticated transport session to peerRouter is established,
// verifying that a fresh LeaseSet2 lease matches peerRouter before installing
// the confirmed route, clearing prior direct-failure cooldowns, and notifying
// live streaming connections of the path upgrade.
//
// +checklocksexclude:s.lifecycleMu
func (s *StreamingTunnelSender) PromoteDirectRoute(ctx context.Context, remote, peerRouter foundation.Hash) error {
	if s == nil || s.pathPolicy.Mode != destination.PathDirectFirst || s.directOutbound == nil || remote == (foundation.Hash{}) || peerRouter == (foundation.Hash{}) {
		return dataplane.RouterErrDataPlaneConfig
	}
	if s.hasSession == nil || !s.hasSession(peerRouter) {
		return dataplane.RouterErrSessionUnavailable
	}
	prepCtx, cancel := s.prepareContext(ctx)
	defer cancel()
	if s.awaitControl != nil {
		if err := s.awaitControl(prepCtx); err != nil {
			return err
		}
	}
	for range 3 {
		retry, err := s.promoteDirectRouteOnce(prepCtx, remote, peerRouter)
		if err == nil {
			s.notifyPathMigrated(remote, destination.ConnectionPathDirect)
			s.maybeNotifyPeerRouteChanged(remote)
			return nil
		}
		if !retry {
			return err
		}
	}
	return dataplane.RouterErrRouteGeneration
}

// +checklocksexclude:s.lifecycleMu
func (s *StreamingTunnelSender) promoteDirectRouteOnce(ctx context.Context, remote, peerRouter foundation.Hash) (bool, error) {
	s.lifecycleMu.RLock()
	defer s.lifecycleMu.RUnlock()
	if s.released {
		return false, dataplane.RouterErrDataPlaneConfig
	}
	if s.hasSession == nil || !s.hasSession(peerRouter) {
		return false, dataplane.RouterErrSessionUnavailable
	}
	snap, isLS2, err := s.resolveDirectFallbackSnapshot(ctx, remote)
	if err != nil {
		return false, err
	}
	if !isLS2 {
		snap.releaseSensitive()
		return false, dataplane.RouterErrLeaseSetUnavailable
	}
	defer snap.releaseSensitive()

	var matchedLease foundation.NetworkDatabaseLease
	found := false
	for _, lease := range snap.leases {
		if lease.Gateway == peerRouter {
			matchedLease = lease
			found = true
			break
		}
	}
	if !found {
		return false, dataplane.RouterErrLeaseSetUnavailable
	}
	now := s.now()
	directOutbound, ok := s.directOutbound(now)
	if !ok {
		return false, dataplane.TunnelErrCircuitNotFound
	}
	directCircuit, ok := s.tunnels.InspectCircuit(directOutbound.ID)
	validCircuit := ok && directCircuit.Token == directOutbound.Circuit && directCircuit.Owner == s.owner
	if !validCircuit || (directCircuit.ExpiresAt != 0 && directCircuit.ExpiresAt <= now) {
		return false, dataplane.TunnelErrCircuitNotFound
	}
	route, err := s.buildRouteFromSnapshot(remote, snap, matchedLease, directOutbound, directCircuit, true)
	if err != nil {
		return false, err
	}
	if s.hasSession == nil || !s.hasSession(peerRouter) {
		clear(route.UnboundKeyData[:])
		return false, dataplane.RouterErrSessionUnavailable
	}
	receipt, installErr := s.installConfirmedRouteAtSnapshotBoundary(ctx, route, snap)
	clear(route.UnboundKeyData[:])
	if installErr != nil {
		return errors.Is(installErr, dataplane.RouterErrRouteGeneration), installErr
	}
	if err := s.clearPromotedPathEvidence(remote, matchedLease.Gateway, matchedLease.TunnelID, receipt); err != nil {
		return false, err
	}
	s.notifyPreparedRoute(remote)
	return false, nil
}

// SendRelayed transmits a single control delivery over a relayed outbound
// tunnel without modifying or retiring any active direct prepared route for
// delivery.To. Falls back to SendTunnel when the current route is already
// relayed or when no separate relayed path is available.
//
// +checklocksexclude:s.lifecycleMu
func (s *StreamingTunnelSender) SendRelayed(ctx context.Context, delivery dataplane.StreamingTunnelDelivery) error {
	if s == nil || delivery.Protocol == 0 {
		return dataplane.StreamingTunnelErrTunnelProtocol
	}
	if delivery.From != s.owner {
		return dataplane.RouterErrGarlicDestination
	}
	if receipt, ok := s.execution.RouteReceipt(delivery.To); ok && !receipt.Direct {
		return s.SendTunnel(ctx, delivery)
	}
	prepCtx, cancel := s.prepareContext(ctx)
	defer cancel()
	s.lifecycleMu.RLock()
	if s.released {
		s.lifecycleMu.RUnlock()
		return dataplane.RouterErrDataPlaneConfig
	}
	snap, isLS2, err := s.resolveDirectFallbackSnapshot(prepCtx, delivery.To)
	if err != nil || !isLS2 || len(snap.leases) == 0 {
		if isLS2 {
			snap.releaseSensitive()
		}
		s.lifecycleMu.RUnlock()
		return s.SendTunnel(ctx, delivery)
	}
	now := s.now()
	entries := s.pool.SelectableOutbound(now)
	relayedLease, relayedOutbound, relayedCircuit, hasRelayed := s.selectRelayedProbeCandidate(delivery.To, snap.leases, snap.leases[0].Gateway, entries, now)
	if !hasRelayed {
		snap.releaseSensitive()
		s.lifecycleMu.RUnlock()
		return s.SendTunnel(ctx, delivery)
	}
	fb, _, probeErr := s.installRelayedProbe(prepCtx, delivery.To, snap, relayedLease, relayedOutbound, relayedCircuit)
	snap.releaseSensitive()
	s.lifecycleMu.RUnlock()
	if probeErr != nil {
		return s.SendTunnel(ctx, delivery)
	}
	defer fb.Cancel()
	return fb.SendTunnel(prepCtx, delivery)
}

var (
	_ dataplane.StreamingTunnelDirectFallbackDialer        = (*StreamingTunnelSender)(nil)
	_ dataplane.StreamingTunnelHandshakePathProvider       = (*streamingHandshakeFeedback)(nil)
	_ dataplane.StreamingTunnelHandshakePathProvider       = (*probeHandshakeFeedback)(nil)
	_ dataplane.StreamingTunnelCancelableHandshakeFeedback = (*probeHandshakeFeedback)(nil)
)
