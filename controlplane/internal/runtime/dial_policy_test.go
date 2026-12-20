package noderuntime

import (
	"context"
	"errors"
	"testing"

	"gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/state"
)

type replyDialRecorder struct {
	sessions map[foundation.Hash]bool
	sent     []foundation.Hash
	ensured  []foundation.Hash
}

func (r *replyDialRecorder) Send(_ context.Context, peer foundation.Hash, _ foundation.I2NPMessage) error {
	r.sent = append(r.sent, peer)
	return nil
}

func (r *replyDialRecorder) HasSession(peer foundation.Hash) bool { return r.sessions[peer] }

func (r *replyDialRecorder) EnsureSession(_ context.Context, peer foundation.Hash) error {
	r.ensured = append(r.ensured, peer)
	return nil
}

func TestDirectNetDBRepliesNeverDialSenderChosenRouters(t *testing.T) {
	recorder := &replyDialRecorder{sessions: map[foundation.Hash]bool{}}
	sender := daemonReplySender{sender: recorder, now: func() uint64 { return 1_000 }}
	gateway := foundation.Hash{7}
	status := foundation.I2NPDeliveryStatusMessage{MessageID: 9, Timestamp: 1_000}

	err := sender.SendStatus(t.Context(), gateway, 0, status)
	if !errors.Is(err, dataplane.RouterErrSessionUnavailable) {
		t.Fatalf("direct ack without session error = %v, want %v", err, dataplane.RouterErrSessionUnavailable)
	}
	lookupReply := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 1, Expiration: 2_000}}
	if err := sender.SendNetDBReply(t.Context(), gateway, 0, lookupReply); !errors.Is(err, dataplane.RouterErrSessionUnavailable) {
		t.Fatalf("direct lookup reply without session error = %v, want %v", err, dataplane.RouterErrSessionUnavailable)
	}
	if len(recorder.sent) != 0 {
		t.Fatalf("direct replies reached the dialing transport for %d routers without a session", len(recorder.sent))
	}

	recorder.sessions[gateway] = true
	if err := sender.SendStatus(t.Context(), gateway, 0, status); err != nil {
		t.Fatalf("direct ack over established session: %v", err)
	}
	if len(recorder.sent) != 1 || recorder.sent[0] != gateway {
		t.Fatalf("established-session ack sent to %v, want [%v]", recorder.sent, gateway)
	}
}

func TestDirectNetDBRepliesRequireSessionAwareTransport(t *testing.T) {
	sender := daemonReplySender{sender: replySendOnly{}, now: func() uint64 { return 1_000 }}
	err := sender.SendStatus(t.Context(), foundation.Hash{7}, 0, foundation.I2NPDeliveryStatusMessage{MessageID: 9})
	if !errors.Is(err, dataplane.RouterErrSessionUnavailable) {
		t.Fatalf("direct ack through session-unaware transport error = %v, want %v", err, dataplane.RouterErrSessionUnavailable)
	}
}

var errTestDirectReplySessionUnaware = errors.New("session-unaware transport must not be used for direct replies")

type replySendOnly struct{}

func (replySendOnly) Send(context.Context, foundation.Hash, foundation.I2NPMessage) error {
	return errTestDirectReplySessionUnaware
}

func TestZeroHopNetDBRepliesNeverDialSenderChosenRouters(t *testing.T) {
	recorder := &replyDialRecorder{sessions: map[foundation.Hash]bool{}}
	now := func() uint64 { return 1_000 }
	rt := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: recorder, Now: now})
	token, err := rt.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID:        101,
		ZeroHop:   true,
		ExpiresAt: 60_000,
	})
	if err != nil {
		t.Fatalf("register zero-hop outbound circuit: %v", err)
	}
	pool := tunnel.NewPool(2)
	if err := pool.Add(tunnel.Entry{
		Circuit:   token,
		ID:        101,
		Direction: tunnel.Outbound,
		Expires:   60_000,
		HopCount:  0,
	}, now()); err != nil {
		t.Fatalf("add zero-hop outbound entry: %v", err)
	}
	sender := daemonReplySender{
		local:   foundation.Hash{1},
		sender:  recorder,
		tunnels: rt,
		pool:    pool,
		now:     now,
	}
	gateway := foundation.Hash{9}
	msg := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseSearchReply, ID: 5, Expiration: 2_000}}

	err = sender.SendNetDBReply(t.Context(), gateway, 42, msg)
	if !errors.Is(err, dataplane.RouterErrSessionUnavailable) {
		t.Fatalf("zero-hop reply without session error = %v, want %v", err, dataplane.RouterErrSessionUnavailable)
	}
	if len(recorder.ensured) != 0 || len(recorder.sent) != 0 {
		t.Fatalf("zero-hop reply dialed or sent without session: ensured=%d sent=%d", len(recorder.ensured), len(recorder.sent))
	}

	recorder.sessions[gateway] = true
	if err := sender.SendNetDBReply(t.Context(), gateway, 42, msg); err != nil {
		t.Fatalf("zero-hop reply with established session: %v", err)
	}
	if len(recorder.ensured) != 0 {
		t.Fatalf("zero-hop reply unexpectedly called EnsureSession: %d", len(recorder.ensured))
	}
	if len(recorder.sent) != 1 || recorder.sent[0] != gateway {
		t.Fatalf("zero-hop reply sent to %v, want [%v]", recorder.sent, gateway)
	}
}

func TestPeerAddressPolicyFollowsNetworkProfileAndID(t *testing.T) {
	tests := []struct {
		network state.ConfigurationNetwork
		public  bool
	}{
		{state.ConfigurationNetwork{ID: 2, Profile: state.ConfigurationNetworkProfilePublic}, true},
		{state.ConfigurationNetwork{ID: 2, Profile: ""}, true},
		{state.ConfigurationNetwork{ID: 2, Profile: state.ConfigurationNetworkProfileDedicated}, true},
		{state.ConfigurationNetwork{ID: 2, Profile: state.ConfigurationNetworkProfileDirect}, true},
		{state.ConfigurationNetwork{ID: 2, Profile: state.ConfigurationNetworkProfileClient}, true},
		{state.ConfigurationNetwork{ID: 42, Profile: state.ConfigurationNetworkProfilePublic}, true},
		{state.ConfigurationNetwork{ID: 42, Profile: ""}, true},
		{state.ConfigurationNetwork{ID: 42, Profile: state.ConfigurationNetworkProfileDedicated}, false},
		{state.ConfigurationNetwork{ID: 42, Profile: state.ConfigurationNetworkProfileDirect}, false},
		{state.ConfigurationNetwork{ID: 42, Profile: state.ConfigurationNetworkProfileClient}, false},
		// Explicit PeerAddressPolicy overrides profile and netId defaults in both directions.
		{state.ConfigurationNetwork{ID: 2, Profile: state.ConfigurationNetworkProfilePublic, PeerAddressPolicy: state.ConfigurationPeerAddressPolicyAny}, false},
		{state.ConfigurationNetwork{ID: 42, Profile: state.ConfigurationNetworkProfilePublic, PeerAddressPolicy: state.ConfigurationPeerAddressPolicyAny}, false},
		{state.ConfigurationNetwork{ID: 105, Profile: state.ConfigurationNetworkProfileDedicated, PeerAddressPolicy: state.ConfigurationPeerAddressPolicyPublicOnly}, true},
		{state.ConfigurationNetwork{ID: 42, Profile: state.ConfigurationNetworkProfileDirect, PeerAddressPolicy: state.ConfigurationPeerAddressPolicyPublicOnly}, true},
	}
	for _, test := range tests {
		if got := requirePublicPeerAddresses(test.network); got != test.public {
			t.Errorf("requirePublicPeerAddresses(%+v) = %t, want %t", test.network, got, test.public)
		}
	}

	// Enabling public-only peer address SSRF filtering on a dedicated overlay must
	// not downgrade its dedicated throughput profile.
	hardenedDedicated := state.ConfigurationNetwork{
		ID:                105,
		Profile:           state.ConfigurationNetworkProfileDedicated,
		PeerAddressPolicy: state.ConfigurationPeerAddressPolicyPublicOnly,
	}
	if !useDedicatedThroughputProfile(hardenedDedicated) {
		t.Fatal("PeerAddressPolicyPublicOnly unexpectedly disabled dedicated throughput profile")
	}
	if useDedicatedThroughputProfile(state.ConfigurationNetwork{
		ID:                2,
		Profile:           state.ConfigurationNetworkProfilePublic,
		PeerAddressPolicy: state.ConfigurationPeerAddressPolicyAny,
	}) {
		t.Fatal("PeerAddressPolicyAny unexpectedly enabled dedicated throughput profile on public netId=2")
	}
}

func TestNetDBHedgeTimeoutPolicy(t *testing.T) {
	oneHop := destination.TunnelPoolConfig{
		Inbound:  destination.TunnelDirectionConfig{Hops: 1},
		Outbound: destination.TunnelDirectionConfig{Hops: 1},
	}
	zeroHop := destination.TunnelPoolConfig{
		Inbound:  destination.TunnelDirectionConfig{ZeroHop: true},
		Outbound: destination.TunnelDirectionConfig{ZeroHop: true},
	}
	twoHop := destination.TunnelPoolConfig{
		Inbound:  destination.TunnelDirectionConfig{Hops: 2},
		Outbound: destination.TunnelDirectionConfig{Hops: 1},
	}
	publicNet := state.ConfigurationNetwork{ID: 2, Profile: state.ConfigurationNetworkProfilePublic}
	dedicatedNet2 := state.ConfigurationNetwork{ID: 2, Profile: state.ConfigurationNetworkProfileDedicated}
	dedicated105 := state.ConfigurationNetwork{ID: 105, Profile: state.ConfigurationNetworkProfileDedicated}

	if got := netdbHedgeTimeoutMillis(publicNet, zeroHop); got != 0 {
		t.Fatalf("public netId=2 zero-hop hedge = %d, want 0", got)
	}
	if got := netdbHedgeTimeoutMillis(dedicatedNet2, zeroHop); got != 0 {
		t.Fatalf("netId=2 dedicated override hedge = %d, want 0", got)
	}
	if got := netdbHedgeTimeoutMillis(dedicated105, twoHop); got != 0 {
		t.Fatalf("dedicated 2-hop hedge = %d, want 0", got)
	}
	if got := netdbHedgeTimeoutMillis(dedicated105, oneHop); got != daemonNetDBDedicatedHedgeTimeoutMillis {
		t.Fatalf("dedicated 1-hop hedge = %d, want %d", got, daemonNetDBDedicatedHedgeTimeoutMillis)
	}
	if got := netdbHedgeTimeoutMillis(dedicated105, zeroHop); got != daemonNetDBDedicatedHedgeTimeoutMillis {
		t.Fatalf("dedicated 0-hop hedge = %d, want %d", got, daemonNetDBDedicatedHedgeTimeoutMillis)
	}
}
