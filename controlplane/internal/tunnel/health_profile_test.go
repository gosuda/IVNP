package tunnel

import (
	"context"
	"errors"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

func TestPeerProfilesBoundHistoryAndScoreDeterministically(t *testing.T) {
	profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: 2, Window: 2})
	var peer foundation.Hash
	peer[0] = 1
	profiles.RecordSuccess(peer, 30)
	profiles.RecordFailure(peer)
	profiles.RecordSuccess(peer, 10)
	profile, ok := profiles.Snapshot(peer)
	if !ok || profile.Samples != 2 || profile.Successes != 1 || profile.Failures != 1 || profile.MeanLatency != 10 {
		t.Fatalf("profile = %#v, %t", profile, ok)
	}
	if !profiles.EligibleAt(peer, 1) || profiles.Score(peer) != -10_010 {
		t.Fatalf("eligibility=%t score=%d", profiles.EligibleAt(peer, 1), profiles.Score(peer))
	}
	profiles.RecordFailure(peer)
	profiles.RecordFailure(peer)
	if !profiles.EligibleAt(peer, 1) {
		t.Fatal("ambiguous delivery failures quarantined a tunnel peer")
	}
}

func TestPeerProfilesRequireAuthenticatedBuildSamplesAndCooldown(t *testing.T) {
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 8})
	peer := foundation.Hash{1}
	now := uint64(1_000)
	profiles.Record(peer, Observation{Kind: BuildObservation, Success: true, AtMillis: now})
	for range 4 {
		profiles.Record(peer, Observation{Kind: DeliveryObservation, AtMillis: now})
	}
	if !profiles.EligibleAt(peer, now) {
		t.Fatal("delivery loss over a multi-peer path overrode authenticated build compatibility")
	}
	profiles.Record(peer, Observation{Kind: BuildObservation, AtMillis: now + 1})
	if !profiles.EligibleAt(peer, now+1) {
		t.Fatal("one build failure excluded a peer before minimum sample count")
	}
	profiles.Record(peer, Observation{Kind: BuildObservation, AtMillis: now + 2})
	if profiles.EligibleAt(peer, now+2) {
		t.Fatal("failure-majority authenticated build history remained eligible")
	}
	if !profiles.EligibleAt(peer, now+2+profileBuildCooldown) {
		t.Fatal("build quarantine did not permit a cooldown recovery probe")
	}
}

func TestPeerProfilesKeepTransportCooldownSeparate(t *testing.T) {
	profiles := NewPeerProfiles(PeerProfilesConfig{})
	peer := foundation.Hash{2}
	now := uint64(10_000)
	profiles.RecordTransportFailure(peer, now)
	if profiles.EligibleAt(peer, now) {
		t.Fatal("recent transport failure remained immediately eligible")
	}
	if _, ok := profiles.Snapshot(peer); ok {
		t.Fatal("transport failure created tunnel build history")
	}
	if !profiles.EligibleAt(peer, now+profileTransportBaseDelay) {
		t.Fatal("transport cooldown did not expire")
	}
	profiles.RecordTransportSuccess(peer, now+1)
	if !profiles.EligibleAt(peer, now+1) {
		t.Fatal("transport success did not clear cooldown")
	}
}

func TestTransportSuccessEvictsOldestBoundedHistory(t *testing.T) {
	profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: 2})
	oldest, recent, connected := foundation.Hash{1}, foundation.Hash{2}, foundation.Hash{3}
	profiles.RecordTransportFailure(oldest, 100)
	profiles.RecordTransportFailure(recent, 101)
	profiles.RecordTransportSuccess(connected, 102)
	if !profiles.EligibleAt(oldest, 102) {
		t.Fatal("new transport success did not evict the oldest bounded history entry")
	}
	if profiles.EligibleAt(recent, 102) {
		t.Fatal("new transport success removed the more recent failure cooldown")
	}
	profiles.RecordTransportSuccess(connected, 103)
	if profiles.EligibleAt(recent, 103) {
		t.Fatal("refreshing an existing success evicted unrelated history")
	}
}

func TestPeerProfilesDeriveJavaSelectionTiersFromHistory(t *testing.T) {
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 8})
	fast := foundation.Hash{3}
	if tier := profiles.selectionTier(fast, true, false); tier != 1 {
		t.Fatalf("unobserved advertised high-capacity tier = %d, want 1", tier)
	}
	for range profileBuildMinimumSamples {
		profiles.RecordSuccess(fast, 10)
	}
	if tier := profiles.selectionTier(fast, false, false); tier != 0 {
		t.Fatalf("observed fast tier = %d, want 0", tier)
	}

	failing := foundation.Hash{4}
	profiles.RecordSuccess(failing, 10)
	profiles.RecordFailure(failing)
	profiles.RecordFailure(failing)
	if tier := profiles.selectionTier(failing, true, true); tier != 2 {
		t.Fatalf("failure-majority exploratory tier = %d, want 2", tier)
	}
}

func TestHealthProbeCorrelatesStatusAndExpiresFailures(t *testing.T) {
	now := uint64(1_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(2)
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, FirstHop: foundation.Hash{9}, NextTunnelID: 2, ExpiresAt: now + 1_000}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Direction: Outbound, Expires: now + 1_000}, now); err != nil {
		t.Fatal(err)
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(builder.ReleaseSensitive)
	source := &rotationSource{err: errRotationSource}
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: source, Now: func() uint64 { return now }, Target: 1})
	if err != nil {
		t.Fatal(err)
	}
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	health, err := NewHealth(HealthConfig{Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: profiles, Now: func() uint64 { return now }, Timeout: 10, MaxPending: 2, FailureThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	peer := foundation.Hash{7}
	pair := CircuitPair{OutboundID: 1, InboundID: 3, ReplyRouter: foundation.Hash{8}}
	id, err := health.Probe(context.Background(), pair, peer)
	if err != nil || id == 0 || health.Pending() != 1 {
		t.Fatalf("Probe() = %d, %v; pending=%d", id, err, health.Pending())
	}
	if sent := sender.take(); len(sent) != 1 || sent[0].message.Header.Type != foundation.I2NPTunnelData {
		t.Fatalf("probe delivery = %#v", sent)
	}
	now += 4
	if !health.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: id, Timestamp: 1_000}) || health.Pending() != 0 {
		t.Fatalf("matching status rejected; pending=%d", health.Pending())
	}
	if profile, ok := profiles.Snapshot(peer); !ok || profile.Successes != 1 || profile.MeanLatency != 4 {
		t.Fatalf("success profile = %#v, %t", profile, ok)
	}
	if _, err = health.Probe(context.Background(), pair, peer); err != nil {
		t.Fatal(err)
	}
	now += 10
	if expired, expireErr := health.Expire(context.Background()); expired != 1 || !errors.Is(expireErr, errRotationSource) {
		t.Fatalf("Expire() = %d, %v", expired, expireErr)
	}
	if _, ok := pool.Get(1, now); !ok || source.calls != 1 {
		t.Fatalf("failed replacement retained tunnel=%t replacement calls=%d", ok, source.calls)
	}
	if owner, ok := runtime.CircuitOwner(1); !ok || owner != (foundation.Hash{}) {
		t.Fatalf("failed replacement removed runtime circuit: owner=%x present=%t", owner, ok)
	}
	if profile, ok := profiles.Snapshot(peer); !ok || profile.Failures != 1 {
		t.Fatalf("failure profile = %#v, %t", profile, ok)
	}
	if err = health.Close(); err != nil {
		t.Fatal(err)
	}
	if health.Pending() != 0 {
		t.Fatalf("pending after Close = %d", health.Pending())
	}
	if _, err = health.Probe(context.Background(), pair, peer); !errors.Is(err, ErrHealthClosed) {
		t.Fatalf("Probe after Close = %v", err)
	}
	if health.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: id, Timestamp: 1_000}) {
		t.Fatal("closed health checker accepted status")
	}
}

func TestHealthExpiryIgnoresUnrelatedBidirectionalTraffic(t *testing.T) {
	now := uint64(1_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	owner := foundation.Hash{1}
	pool := NewOwnedPool(owner, 2)
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, Owner: owner, FirstHop: foundation.Hash{9}, NextTunnelID: 3, ExpiresAt: now + 1_000}); err != nil {
		t.Fatal(err)
	}
	delivered := 0
	if _, err := runtime.RegisterInbound(dataplane.TunnelInboundCircuit{
		ID: 3, Owner: owner, Endpoint: dataplane.TunnelNewEndpoint(8, 4096), ExpiresAt: now + 1_000,
		Local: func(foundation.I2NPMessage) error {
			delivered++
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Owner: owner, Direction: Outbound, Expires: now + 1_000}, now); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 3), ID: 3, Owner: owner, Direction: Inbound, Expires: now + 1_000, Gateway: foundation.Hash{8}, GatewayTunnelID: 700}, now); err != nil {
		t.Fatal(err)
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(builder.ReleaseSensitive)
	source := &rotationSource{err: errRotationSource}
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: source, Now: func() uint64 { return now }, Target: 1})
	if err != nil {
		t.Fatal(err)
	}
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	health, err := NewHealth(HealthConfig{
		Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: profiles,
		Now: func() uint64 { return now }, Timeout: 10, MaxPending: 2, FailureThreshold: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = health.Close() })

	pair := CircuitPair{OutboundID: 1, InboundID: 700, InboundLocalID: 3, ReplyRouter: foundation.Hash{8}}
	if _, err = health.Probe(context.Background(), pair, foundation.Hash{7}); !errors.Is(err, ErrProbeNotReady) {
		t.Fatalf("Probe before traffic = %v, want %v", err, ErrProbeNotReady)
	}
	sendTraffic := func(messageID uint32) {
		t.Helper()
		if sendErr := runtime.SendBlock(context.Background(), 1, dataplane.TunnelBlock{Delivery: dataplane.TunnelDeliveryLocal, Last: true, Data: buildStatusFrame(t, messageID)}); sendErr != nil {
			t.Fatal(sendErr)
		}
		sent := sender.take()
		if len(sent) != 1 {
			t.Fatalf("application messages = %d, want 1", len(sent))
		}
		if handleErr := runtime.Handle(sent[0].message); handleErr != nil {
			t.Fatal(handleErr)
		}
	}
	sendTraffic(98)
	if _, err = health.Probe(context.Background(), pair, foundation.Hash{7}); err != nil {
		t.Fatal(err)
	}
	if sent := sender.take(); len(sent) != 1 {
		t.Fatalf("health probe messages = %d, want 1", len(sent))
	}
	sendTraffic(99)
	if delivered != 2 {
		t.Fatalf("locally delivered messages = %d, want 2", delivered)
	}

	now += 10
	if expired, expireErr := health.Expire(context.Background()); expired != 1 || !errors.Is(expireErr, errRotationSource) {
		t.Fatalf("Expire() = %d, %v", expired, expireErr)
	}
	if source.calls != 1 {
		t.Fatalf("replacement builds = %d, want 1", source.calls)
	}
	if profile, ok := profiles.Snapshot(foundation.Hash{7}); !ok || profile.Failures != 1 {
		t.Fatalf("failure profile = %#v, %t", profile, ok)
	}
}

func TestHealthExpiryPreservesCircuitWithCorrelatedDelivery(t *testing.T) {
	now := uint64(1_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	owner := foundation.Hash{1}
	pool := NewOwnedPool(owner, 4)
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, Owner: owner, FirstHop: foundation.Hash{9}, NextTunnelID: 3, ExpiresAt: now + 1_000}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Owner: owner, Direction: Outbound, Expires: now + 1_000}, now); err != nil {
		t.Fatal(err)
	}
	registerInbound := func(id uint32) {
		t.Helper()
		if _, err := runtime.RegisterInbound(dataplane.TunnelInboundCircuit{
			ID: id, Owner: owner, Endpoint: dataplane.TunnelNewEndpoint(8, 4096), ExpiresAt: now + 1_000,
			Local: func(foundation.I2NPMessage) error { return nil },
		}); err != nil {
			t.Fatal(err)
		}
	}
	registerInbound(3)
	inboundEntry := Entry{Circuit: buildCircuitToken(t, runtime, 3), ID: 3, Owner: owner, Direction: Inbound, Expires: now + 1_000, Gateway: foundation.Hash{8}, GatewayTunnelID: 700}
	if err := pool.Add(inboundEntry, now); err != nil {
		t.Fatal(err)
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(builder.ReleaseSensitive)
	source := &rotationSource{err: errRotationSource}
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: source, Now: func() uint64 { return now }, Target: 1})
	if err != nil {
		t.Fatal(err)
	}
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	health, err := NewHealth(HealthConfig{
		Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: profiles,
		Now: func() uint64 { return now }, Timeout: 10, MaxPending: 2, FailureThreshold: 1, ProbeBeforeActivity: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = health.Close() })

	peer := foundation.Hash{7}
	pair := CircuitPair{OutboundID: 1, InboundID: 700, InboundLocalID: 3, ReplyRouter: foundation.Hash{8}}
	probeID, err := health.Probe(t.Context(), pair, peer)
	if err != nil {
		t.Fatal(err)
	}
	if sent := sender.take(); len(sent) != 1 {
		t.Fatalf("health probe messages = %d, want 1", len(sent))
	}
	if !health.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: probeID, Timestamp: now}) {
		t.Fatal("matching response was ignored")
	}
	now += 10
	if expired, expireErr := health.Expire(context.Background()); expired != 0 || expireErr != nil {
		t.Fatalf("Expire() = %d, %v", expired, expireErr)
	}
	if source.calls != 0 {
		t.Fatalf("replacement builds = %d, want 0", source.calls)
	}
	if _, ok := pool.Get(1, now); !ok {
		t.Fatal("correlated delivery did not preserve the outbound circuit")
	}
	if _, ok := pool.Get(3, now); !ok {
		t.Fatal("correlated delivery did not preserve the inbound circuit")
	}
	if profile, ok := profiles.Snapshot(peer); !ok || profile.Successes != 1 || profile.Failures != 0 {
		t.Fatalf("profile = %#v, %t", profile, ok)
	}

	if _, err = health.Probe(context.Background(), pair, peer); err != nil {
		t.Fatal(err)
	}
	if sent := sender.take(); len(sent) != 1 {
		t.Fatalf("health probe messages = %d, want 1", len(sent))
	}
	if health.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: probeID, Timestamp: now - 10}) {
		t.Fatal("repeated response was accepted")
	}
	if health.Pending() != 1 {
		t.Fatalf("pending = %d, want 1", health.Pending())
	}
	registerInbound(4)
	replacement := Entry{Circuit: buildCircuitToken(t, runtime, 4), ID: 3, Owner: owner, Direction: Inbound, Expires: now + 1_000, ProbeSuccesses: 7, Gateway: foundation.Hash{8}, GatewayTunnelID: 700}
	if !pool.Remove(inboundEntry) {
		t.Fatal("failed to detach replaced inbound entry")
	}
	if err := pool.Add(replacement, now); err != nil {
		t.Fatal(err)
	}
	now += 10
	if expired, expireErr := health.Expire(context.Background()); expired != 1 || !errors.Is(expireErr, errRotationSource) {
		t.Fatalf("Expire() = %d, %v", expired, expireErr)
	}
	if source.calls != 1 {
		t.Fatalf("replacement builds = %d, want 1", source.calls)
	}
	if entry, ok := pool.Get(3, now); !ok || entry.Circuit != replacement.Circuit {
		t.Fatal("stale probe failure removed the renewed inbound entry")
	}
}

func TestHealthFailureIgnoresReplacedInboundCircuit(t *testing.T) {
	now := uint64(1_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(4)
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, FirstHop: foundation.Hash{9}, NextTunnelID: 2, ExpiresAt: now + 1_000}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Direction: Outbound, Expires: now + 1_000}, now); err != nil {
		t.Fatal(err)
	}
	registerInbound := func(id uint32) {
		t.Helper()
		if _, err := runtime.RegisterInbound(dataplane.TunnelInboundCircuit{
			ID: id, Endpoint: dataplane.TunnelNewEndpoint(8, 4096), ExpiresAt: now + 1_000,
			Local: func(foundation.I2NPMessage) error { return nil },
		}); err != nil {
			t.Fatal(err)
		}
	}
	registerInbound(3)
	original := Entry{Circuit: buildCircuitToken(t, runtime, 3), ID: 3, Direction: Inbound, Expires: now + 1_000, Gateway: foundation.Hash{8}, GatewayTunnelID: 700}
	if err := pool.Add(original, now); err != nil {
		t.Fatal(err)
	}
	// A second inbound entry keeps the direction populated so a wrong removal
	// is not hidden by the maintain-error re-add path.
	registerInbound(5)
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 5), ID: 5, Direction: Inbound, Expires: now + 1_000}, now); err != nil {
		t.Fatal(err)
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(builder.ReleaseSensitive)
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: &rotationSource{err: errRotationSource}, Now: func() uint64 { return now }, Target: 1})
	if err != nil {
		t.Fatal(err)
	}
	health, err := NewHealth(HealthConfig{
		Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: NewPeerProfiles(PeerProfilesConfig{Window: 4}),
		Now: func() uint64 { return now }, Timeout: 10, MaxPending: 2, FailureThreshold: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = health.Close() })
	pair := CircuitPair{OutboundID: 1, InboundID: 700, InboundLocalID: 3, ReplyRouter: foundation.Hash{8}}
	if _, err = health.Probe(context.Background(), pair, foundation.Hash{7}); err != nil {
		t.Fatal(err)
	}
	// Renewal replaced the inbound entry under the same local ID while the
	// probe was in flight; the stale failure must not retire the replacement.
	registerInbound(4)
	replacement := Entry{Circuit: buildCircuitToken(t, runtime, 4), ID: 3, Direction: Inbound, Expires: now + 1_000, Gateway: foundation.Hash{8}, GatewayTunnelID: 700}
	if !pool.Remove(original) {
		t.Fatal("failed to detach replaced inbound entry")
	}
	if err := pool.Add(replacement, now); err != nil {
		t.Fatal(err)
	}
	now += 10
	if _, expireErr := health.Expire(context.Background()); !errors.Is(expireErr, errRotationSource) {
		t.Fatalf("Expire() = %v, want %v", expireErr, errRotationSource)
	}
	if entry, ok := pool.Get(3, now); !ok || entry.Circuit != replacement.Circuit {
		t.Fatal("stale probe failure removed the renewed inbound entry")
	}
	if _, ok := runtime.CircuitOwner(4); !ok {
		t.Fatal("stale probe failure removed the renewed runtime circuit")
	}
}

func TestHealthCloseCancelsAndJoinsActiveProbe(t *testing.T) {
	const now = uint64(1_000)
	sender := &cancelingBuildSender{entered: make(chan struct{})}
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(2)
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, FirstHop: foundation.Hash{9}, NextTunnelID: 2, ExpiresAt: now + 1_000}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Direction: Outbound, Expires: now + 1_000}, now); err != nil {
		t.Fatal(err)
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.ReleaseSensitive()
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: &rotationSource{err: errRotationSource}, Now: func() uint64 { return now }, Target: 1})
	if err != nil {
		t.Fatal(err)
	}
	health, err := NewHealth(HealthConfig{
		Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: NewPeerProfiles(PeerProfilesConfig{}),
		Now: func() uint64 { return now }, Timeout: 100, MaxPending: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	probed := make(chan error, 1)
	go func() {
		_, probeErr := health.Probe(context.Background(), CircuitPair{OutboundID: 1, InboundID: 3, ReplyRouter: foundation.Hash{8}}, foundation.Hash{7})
		probed <- probeErr
	}()
	select {
	case <-sender.entered:
	case <-time.After(time.Second):
		t.Fatal("probe sender did not enter")
	}
	if err = health.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-probed:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("active probe result = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not join active probe")
	}
	if health.Pending() != 0 {
		t.Fatalf("pending probes after Close = %d", health.Pending())
	}
}

func TestDestinationHealthStateAndRotationAreIndependent(t *testing.T) {
	now := uint64(2_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	type healthOwner struct {
		pool     *Pool
		profiles *PeerProfiles
		health   *Health
		source   *rotationSource
	}
	newOwner := func(owner foundation.Hash, circuitID uint32) healthOwner {
		pool := NewOwnedPool(owner, 2)
		if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: circuitID, Owner: owner, FirstHop: foundation.Hash{9}, NextTunnelID: circuitID + 10, ExpiresAt: now + 1_000}); err != nil {
			t.Fatal(err)
		}
		if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, circuitID), ID: circuitID, Owner: owner, Direction: Outbound, Expires: now + 1_000}, now); err != nil {
			t.Fatal(err)
		}
		builder, err := NewBuildManager(BuildManagerConfig{
			Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
			Schedule: func(time.Duration, func()) func() { return func() {} },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(builder.ReleaseSensitive)
		source := &rotationSource{err: errRotationSource}
		rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: source, Now: func() uint64 { return now }, Target: 1})
		if err != nil {
			t.Fatal(err)
		}
		profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
		health, err := NewHealth(HealthConfig{Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: profiles, Now: func() uint64 { return now }, Timeout: 10, MaxPending: 2, FailureThreshold: 1, ProbeBeforeActivity: true})
		if err != nil {
			t.Fatal(err)
		}
		return healthOwner{pool: pool, profiles: profiles, health: health, source: source}
	}
	first := newOwner(foundation.Hash{1}, 1)
	second := newOwner(foundation.Hash{2}, 2)
	firstPeer, secondPeer := foundation.Hash{11}, foundation.Hash{12}
	firstID, err := first.health.Probe(context.Background(), CircuitPair{OutboundID: 1, InboundID: 21, ReplyRouter: foundation.Hash{31}}, firstPeer)
	if err != nil {
		t.Fatal(err)
	}
	secondID, err := second.health.Probe(context.Background(), CircuitPair{OutboundID: 2, InboundID: 22, ReplyRouter: foundation.Hash{32}}, secondPeer)
	if err != nil {
		t.Fatal(err)
	}
	if firstID == secondID {
		t.Fatalf("destination probes shared correlation ID %d", firstID)
	}
	now += 4
	status := foundation.I2NPDeliveryStatusMessage{MessageID: firstID, Timestamp: 2_000}
	if !first.health.HandleDeliveryStatus(status) || second.health.HandleDeliveryStatus(status) {
		t.Fatal("one destination's delivery result changed its sibling")
	}
	if profile, ok := first.profiles.Snapshot(firstPeer); !ok || profile.Successes != 1 || profile.MeanLatency != 4 {
		t.Fatalf("first profile = %#v, %t", profile, ok)
	}
	if _, ok := second.profiles.Snapshot(firstPeer); ok {
		t.Fatal("first destination peer leaked into sibling profiles")
	}
	now += 6
	if expired, expireErr := second.health.Expire(context.Background()); expired != 1 || !errors.Is(expireErr, errRotationSource) {
		t.Fatalf("second expiration = %d, %v", expired, expireErr)
	}
	if _, ok := first.pool.Get(1, now); !ok || first.source.calls != 0 {
		t.Fatal("second destination rotation touched first destination pool")
	}
	if _, ok := second.pool.Get(2, now); !ok || second.source.calls != 1 {
		t.Fatal("failed destination replacement did not retain its last circuit")
	}
	if owner, ok := runtime.CircuitOwner(2); !ok || owner != (foundation.Hash{2}) {
		t.Fatal("failed destination replacement removed its runtime circuit")
	}
	if profile, ok := second.profiles.Snapshot(secondPeer); !ok || profile.Failures != 1 {
		t.Fatalf("second failure profile = %#v, %t", profile, ok)
	}
}

func TestHealthMinProbeIntervalThrottlesHealthyCircuitAndClearsOnFailure(t *testing.T) {
	now := uint64(10_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(4)
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, FirstHop: foundation.Hash{1}, NextTunnelID: 10, ExpiresAt: now + 100_000}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Direction: Outbound, Expires: now + 100_000}, now); err != nil {
		t.Fatal(err)
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(builder.ReleaseSensitive)
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: &rotationSource{err: errRotationSource}, Now: func() uint64 { return now }, Target: 1})
	if err != nil {
		t.Fatal(err)
	}
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	health, err := NewHealth(HealthConfig{
		Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: profiles,
		Now: func() uint64 { return now }, Timeout: 100, MinProbeInterval: 1_000, MaxPending: 4, FailureThreshold: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	pair := CircuitPair{OutboundID: 1, InboundID: 21, ReplyRouter: foundation.Hash{31}}
	peer := foundation.Hash{11}

	probeID, err := health.Probe(context.Background(), pair, peer)
	if err != nil {
		t.Fatalf("first probe: %v", err)
	}
	now += 10
	if !health.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: probeID, Timestamp: 10_000}) {
		t.Fatal("first probe reply was not accepted")
	}
	now += 500
	if _, err := health.Probe(context.Background(), pair, peer); !errors.Is(err, ErrProbePending) {
		t.Fatalf("probe inside cooldown = %v, want %v", err, ErrProbePending)
	}
	now += 600
	probeID2, err := health.Probe(context.Background(), pair, peer)
	if err != nil || probeID2 == 0 {
		t.Fatalf("probe after cooldown = %d, %v", probeID2, err)
	}
	// Let probe 2 expire (1st failure of threshold 2): cooldown must clear so confirmation runs promptly.
	now += 100
	if expired, err := health.Expire(context.Background()); expired != 1 || err != nil {
		t.Fatalf("expire probe 2 = %d, %v", expired, err)
	}
	if _, err := health.Probe(context.Background(), pair, peer); err != nil {
		t.Fatalf("confirming probe after failure was blocked by cooldown: %v", err)
	}
}

func TestPeerProfilesTransportSuccessWithEarlierTimestampDoesNotUnderflow(t *testing.T) {
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	peer := foundation.Hash{42}

	profiles.RecordTransportFailure(peer, 1_000)
	if profiles.EligibleAt(peer, 1_000) {
		t.Fatal("peer remained eligible immediately after transport failure")
	}

	// Recording a transport success with an earlier timestamp clears failures to 0;
	// eligibleAt must not underflow uint8(failures-1) when lastFailure > lastSuccess.
	profiles.RecordTransportSuccess(peer, 900)
	if !profiles.EligibleAt(peer, 1_000) {
		t.Fatal("peer remained penalized after RecordTransportSuccess cleared failures")
	}

	// Monotonic lastSuccess: a later call with an older timestamp must not regress it.
	profiles.RecordTransportSuccess(peer, 800)
	profiles.mu.RLock()
	lastSuccess := profiles.transport[peer].lastSuccess
	profiles.mu.RUnlock()
	if lastSuccess != 900 {
		t.Fatalf("lastSuccess regressed to %d, want 900", lastSuccess)
	}
}

func TestHealthExpireProcessesAllFailedProbesAndJoinsErrors(t *testing.T) {
	now := uint64(5_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewPool(4)
	for _, id := range []uint32{1, 2} {
		if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{
			ID: id, FirstHop: foundation.Hash{byte(id)}, NextTunnelID: id + 10, ExpiresAt: now + 10_000,
		}); err != nil {
			t.Fatal(err)
		}
		if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, id), ID: id, Direction: Outbound, Expires: now + 10_000}, now); err != nil {
			t.Fatal(err)
		}
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.ReleaseSensitive()
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: &rotationSource{err: errRotationSource}, Now: func() uint64 { return now }, Target: 2})
	if err != nil {
		t.Fatal(err)
	}
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	health, err := NewHealth(HealthConfig{
		Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: profiles,
		Now: func() uint64 { return now }, Timeout: 10, MaxPending: 4, FailureThreshold: 1, ProbeBeforeActivity: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = health.Close() })

	peer1, peer2 := foundation.Hash{11}, foundation.Hash{12}
	if _, err = health.Probe(t.Context(), CircuitPair{OutboundID: 1, InboundID: 21, ReplyRouter: foundation.Hash{31}}, peer1); err != nil {
		t.Fatal(err)
	}
	if _, err = health.Probe(t.Context(), CircuitPair{OutboundID: 2, InboundID: 22, ReplyRouter: foundation.Hash{32}}, peer2); err != nil {
		t.Fatal(err)
	}

	now += 10
	expired, expireErr := health.Expire(t.Context())
	if expired != 2 {
		t.Fatalf("Expire() expired = %d, want 2 (returned early on first failure)", expired)
	}
	if !errors.Is(expireErr, errRotationSource) {
		t.Fatalf("Expire() error = %v, want %v", expireErr, errRotationSource)
	}
	if p1, ok := profiles.Snapshot(peer1); !ok || p1.Failures != 1 {
		t.Fatalf("peer1 profile = %#v, %t; want 1 failure", p1, ok)
	}
	if p2, ok := profiles.Snapshot(peer2); !ok || p2.Failures != 1 {
		t.Fatalf("peer2 profile = %#v, %t; want 1 failure", p2, ok)
	}
}

type stubHealthMaintainer struct {
	started int
	err     error
	calls   int
}

func (m *stubHealthMaintainer) Maintain(context.Context) (int, error) {
	m.calls++
	return m.started, m.err
}

type errBuildTunnelSender struct{ err error }

func (s errBuildTunnelSender) Send(context.Context, foundation.Hash, foundation.I2NPMessage) error {
	return s.err
}

func TestHealthFailExplicitDoesNotReAddWhenReplacementStartedOrPending(t *testing.T) {
	for _, tc := range []struct {
		name     string
		started  int
		err      error
		wantKept bool
	}{
		{name: "replacement started despite partial err", started: 1, err: errRotationSource, wantKept: false},
		{name: "replacement already pending", started: 0, err: ErrBuildPending, wantKept: false},
		{name: "hard failure with zero builds keeps last circuit", started: 0, err: errRotationSource, wantKept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := uint64(5_000)
			runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: new(buildCaptureSender), Now: func() uint64 { return now }})
			pool := NewPool(4)
			if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{
				ID: 1, FirstHop: foundation.Hash{9}, NextTunnelID: 2, ExpiresAt: now + 10_000,
			}); err != nil {
				t.Fatal(err)
			}
			entry := Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Direction: Outbound, Expires: now + 10_000}
			if err := pool.Add(entry, now); err != nil {
				t.Fatal(err)
			}
			builder, err := NewBuildManager(BuildManagerConfig{
				Runtime: runtime, Pool: pool, Sender: new(buildCaptureSender), ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
				Schedule: func(time.Duration, func()) func() { return func() {} },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer builder.ReleaseSensitive()
			rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: &rotationSource{err: errRotationSource}, Now: func() uint64 { return now }, Target: 1})
			if err != nil {
				t.Fatal(err)
			}
			maint := &stubHealthMaintainer{started: tc.started, err: tc.err}
			health, err := NewHealth(HealthConfig{
				Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: NewPeerProfiles(PeerProfilesConfig{Window: 4}),
				Now: func() uint64 { return now }, Timeout: 10, MaxPending: 2, FailureThreshold: 1, ProbeBeforeActivity: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = health.Close() })
			health.maintainer = maint

			_ = health.failExplicit(t.Context(), pendingProbe{outboundID: 1, circuit: entry.Circuit}, 1, 0)
			_, present := pool.Get(1, now)
			if present != tc.wantKept {
				t.Fatalf("dead outbound present in pool = %v, want %v", present, tc.wantKept)
			}
		})
	}
}

func TestHealthProbeSendFailurePenalizesOnlyOutboundCircuit(t *testing.T) {
	now := uint64(5_000)
	sendErr := errors.New("first hop refused")
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: errBuildTunnelSender{err: sendErr}, Now: func() uint64 { return now }})
	pool := NewPool(4)
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 1, FirstHop: foundation.Hash{9}, NextTunnelID: 2, ExpiresAt: now + 10_000,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterInbound(dataplane.TunnelInboundCircuit{
		ID: 3, Endpoint: dataplane.TunnelNewEndpoint(8, 4096), ExpiresAt: now + 10_000,
		Local: func(foundation.I2NPMessage) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Direction: Outbound, Expires: now + 10_000}, now); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 3), ID: 3, Direction: Inbound, Expires: now + 10_000, Gateway: foundation.Hash{8}, GatewayTunnelID: 700}, now); err != nil {
		t.Fatal(err)
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: new(buildCaptureSender), ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.ReleaseSensitive()
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: &rotationSource{err: errRotationSource}, Now: func() uint64 { return now }, Target: 1})
	if err != nil {
		t.Fatal(err)
	}
	health, err := NewHealth(HealthConfig{
		Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: NewPeerProfiles(PeerProfilesConfig{Window: 4}),
		Now: func() uint64 { return now }, Timeout: 10, MaxPending: 2, FailureThreshold: 1, ProbeBeforeActivity: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = health.Close() })
	health.maintainer = &stubHealthMaintainer{started: 1}

	pair := CircuitPair{OutboundID: 1, InboundID: 700, InboundLocalID: 3, ReplyRouter: foundation.Hash{8}}
	if _, err := health.Probe(t.Context(), pair, foundation.Hash{7}); !errors.Is(err, sendErr) {
		t.Fatalf("Probe() err = %v, want %v", err, sendErr)
	}
	if _, ok := pool.Get(1, now); ok {
		t.Fatal("broken outbound circuit was not removed after send failure")
	}
	if _, ok := pool.Get(3, now); !ok {
		t.Fatal("innocent inbound circuit was falsely removed when outbound send failed")
	}
}

func TestHealthPairActiveAllowsUnidirectionalActivity(t *testing.T) {
	now := uint64(5_000)
	owner := foundation.Hash{5}
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	pool := NewOwnedPool(owner, 4)
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 1, Owner: owner, FirstHop: foundation.Hash{9}, NextTunnelID: 2, ExpiresAt: now + 10_000,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterInbound(dataplane.TunnelInboundCircuit{
		ID: 3, Owner: owner, Endpoint: dataplane.TunnelNewEndpoint(8, 4096), ExpiresAt: now + 10_000,
		Local: func(foundation.I2NPMessage) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Owner: owner, Direction: Outbound, Expires: now + 10_000}, now); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 3), ID: 3, Owner: owner, Direction: Inbound, Expires: now + 10_000, Gateway: foundation.Hash{8}, GatewayTunnelID: 700}, now); err != nil {
		t.Fatal(err)
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.ReleaseSensitive()
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: &rotationSource{err: errRotationSource}, Now: func() uint64 { return now }, Target: 1})
	if err != nil {
		t.Fatal(err)
	}
	health, err := NewHealth(HealthConfig{
		Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: NewPeerProfiles(PeerProfilesConfig{Window: 4}),
		Now: func() uint64 { return now }, Timeout: 10, MaxPending: 2, FailureThreshold: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = health.Close() })

	pair := CircuitPair{OutboundID: 1, InboundID: 700, InboundLocalID: 3, ReplyRouter: foundation.Hash{8}}
	// Before any traffic at all, probe is deferred (zero idle chatter).
	if _, err := health.Probe(t.Context(), pair, foundation.Hash{7}); !errors.Is(err, ErrProbeNotReady) {
		t.Fatalf("Probe before any traffic = %v, want ErrProbeNotReady", err)
	}
	// Sending unidirectional outbound traffic (e.g. unanswered SYN on a broken tunnel)
	// must allow probing even while inbound activity remains 0.
	if err := runtime.SendBlock(t.Context(), 1, dataplane.TunnelBlock{Delivery: dataplane.TunnelDeliveryLocal, Last: true, Data: buildStatusFrame(t, 1)}); err != nil {
		t.Fatal(err)
	}
	sender.take()
	if _, err := health.Probe(t.Context(), pair, foundation.Hash{7}); err != nil {
		t.Fatalf("Probe after unidirectional outbound activity = %v, want nil", err)
	}
}

func TestHealthProbeBeforeActivityRejectsUnavailableReplyCircuit(t *testing.T) {
	now := uint64(10_000)
	sender := new(buildCaptureSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	owner := foundation.Hash{1}
	pool := NewOwnedPool(owner, 4)
	if _, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, Owner: owner, FirstHop: foundation.Hash{9}, NextTunnelID: 2, ExpiresAt: now + 100_000}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(Entry{Circuit: buildCircuitToken(t, runtime, 1), ID: 1, Owner: owner, Direction: Outbound, Expires: now + 100_000}, now); err != nil {
		t.Fatal(err)
	}
	builder, err := NewBuildManager(BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender, ReplyKeys: newBuildReplyRegistry(), Now: func() uint64 { return now }, Random: new(buildCounterReader),
		Schedule: func(time.Duration, func()) func() { return func() {} },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(builder.ReleaseSensitive)
	source := &rotationSource{err: errRotationSource}
	rotator, err := NewRotator(RotatorConfig{Pool: pool, Runtime: runtime, Builder: builder, Source: source, Now: func() uint64 { return now }, Target: 1})
	if err != nil {
		t.Fatal(err)
	}
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	health, err := NewHealth(HealthConfig{
		Runtime: runtime, Pool: pool, Maintainer: rotator, Profiles: profiles,
		Now: func() uint64 { return now }, Timeout: 10, MinProbeInterval: 60_000, MaxPending: 4, FailureThreshold: 1, ProbeBeforeActivity: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = health.Close() })
	peer := foundation.Hash{7}
	pair := CircuitPair{OutboundID: 1, InboundID: 700, InboundLocalID: 3, ReplyRouter: foundation.Hash{8}}
	installInbound := func(runtimeExpires, poolExpires uint64) {
		t.Helper()
		if info, ok := runtime.InspectCircuit(3); ok && !runtime.RemoveCircuit(info.Token) {
			t.Fatal("failed to retire previous inbound installation")
		}
		if entry, _ := pool.Get(3, now); entry.ID != 0 && !pool.Remove(entry) {
			t.Fatal("failed to retire previous inbound pool entry")
		}
		token, err := runtime.RegisterInbound(dataplane.TunnelInboundCircuit{
			ID: 3, Owner: owner, Endpoint: dataplane.TunnelNewEndpoint(8, 4096), ExpiresAt: runtimeExpires,
			Local: func(foundation.I2NPMessage) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := pool.Add(Entry{Circuit: token, ID: 3, Owner: owner, Direction: Inbound, Expires: poolExpires, Gateway: foundation.Hash{8}, GatewayTunnelID: 700}, now); err != nil {
			t.Fatal(err)
		}
	}
	reject := func(candidate CircuitPair, why string) {
		t.Helper()
		if _, err := health.Probe(t.Context(), candidate, peer); !errors.Is(err, ErrHealthConfig) {
			t.Fatalf("%s: Probe() err = %v, want %v", why, err, ErrHealthConfig)
		}
		if health.Pending() != 0 {
			t.Fatalf("%s: pending = %d, want 0", why, health.Pending())
		}
		if sent := sender.take(); len(sent) != 0 {
			t.Fatalf("%s: sent %d probes, want 0", why, len(sent))
		}
		if _, ok := pool.Get(1, now); !ok {
			t.Fatalf("%s: live outbound removed", why)
		}
	}
	installInbound(now+100_000, now+100_000)
	missing := pair
	missing.InboundLocalID = 99
	reject(missing, "missing reply circuit")
	if info, ok := runtime.InspectCircuit(3); !ok || !runtime.RemoveCircuit(info.Token) {
		t.Fatal("failed to retire inbound installation for replacement")
	}
	if _, err := runtime.RegisterInbound(dataplane.TunnelInboundCircuit{
		ID: 3, Owner: owner, Endpoint: dataplane.TunnelNewEndpoint(8, 4096), ExpiresAt: now + 100_000,
		Local: func(foundation.I2NPMessage) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	reject(pair, "stale pool token after runtime replacement")
	installInbound(10_500, now+100_000)
	now = 10_500
	reject(pair, "reply circuit at runtime expiry")
	installInbound(now+100_000, now)
	reject(pair, "reply circuit at pool expiry")
	if _, ok := profiles.Snapshot(peer); ok {
		t.Fatal("rejected probes recorded a peer observation")
	}
	installInbound(now+100_000, now+100_000)
	mismatchGateway := pair
	mismatchGateway.ReplyRouter = foundation.Hash{9}
	reject(mismatchGateway, "reply gateway mismatch")
	mismatchTunnel := pair
	mismatchTunnel.InboundID = 701
	reject(mismatchTunnel, "reply tunnel mismatch")
	probeID, err := health.Probe(t.Context(), pair, peer)
	if err != nil {
		t.Fatalf("valid replacement probe = %v, want nil", err)
	}
	if sent := sender.take(); len(sent) != 1 {
		t.Fatalf("valid replacement sent %d probes, want 1", len(sent))
	}
	if !health.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: probeID, Timestamp: now}) {
		t.Fatal("matching response to replacement probe rejected")
	}
	external := pair
	external.InboundLocalID = 0
	health.ResetCooldowns()
	externalID, err := health.Probe(t.Context(), external, peer)
	if err != nil {
		t.Fatalf("external reply probe = %v, want nil", err)
	}
	if sent := sender.take(); len(sent) != 1 {
		t.Fatalf("external reply sent %d probes, want 1", len(sent))
	}
	if !health.HandleDeliveryStatus(foundation.I2NPDeliveryStatusMessage{MessageID: externalID, Timestamp: now}) {
		t.Fatal("matching external response rejected")
	}
	now += 11
	if expired, err := health.Expire(t.Context()); expired != 0 || err != nil {
		t.Fatalf("Expire() = %d, %v, want 0, nil", expired, err)
	}
	if source.calls != 0 {
		t.Fatalf("replacement builds = %d, want 0", source.calls)
	}
	if _, ok := pool.Get(1, now); !ok {
		t.Fatal("live outbound removed")
	}
	if _, ok := pool.Get(3, now); !ok {
		t.Fatal("valid inbound removed")
	}
	if profile, ok := profiles.Snapshot(peer); !ok || profile.Successes != 2 || profile.Failures != 0 {
		t.Fatalf("profile = %#v, %t, want 2 successes and 0 failures", profile, ok)
	}
}
