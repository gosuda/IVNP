package ivnp

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

func TestNetworkPlanI2PRouterConfig(t *testing.T) {
	networks, def, err := networkPlan(I2PRouterConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(networks) != 1 || networks[0].NetworkID != 2 || networks[0].Name != networkNativeName {
		t.Fatalf("networks = %+v", networks)
	}
	if def != networkNativeName {
		t.Fatalf("default = %q", def)
	}
}

func TestNetworkPlanRejectsEmptyNetworks(t *testing.T) {
	if _, _, err := networkPlan(RouterConfig{Limits: defaultRouterLimits()}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty Networks err = %v, want ErrInvalidConfig", err)
	}
}

func TestNetworkPlanEntryRules(t *testing.T) {
	// An entry with an empty name is rejected.
	bad := I2PNetwork()
	bad.Name = ""
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with an empty name was accepted")
	}

	// A name outside [a-zA-Z0-9_] collides with the protocol suffix grammar.
	bad = I2PNetwork()
	bad.Name = "corp-net"
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with a hyphenated name was accepted")
	}

	// Non-ASCII digits must not be accepted under [a-zA-Z0-9_].
	bad = I2PNetwork()
	bad.Name = "corp\u0663" // Arabic-Indic digit 3
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with non-ASCII digit was accepted")
	}

	// A custom public-network name is valid.
	custom := I2PNetwork()
	custom.Name = "main"
	networks, def, err := networkPlan(RouterConfig{Networks: []NetworkConfig{custom}})
	if err != nil || def != "main" || networks[0].Name != "main" {
		t.Fatalf("custom named entry failed: %v def=%q", err, def)
	}

	// A zero or out-of-range network id.
	bad = I2PNetwork()
	bad.NetworkID = 0
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with netId 0 was accepted")
	}
	bad = I2PNetwork()
	bad.NetworkID = 256
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with netId 256 was accepted")
	}

	// Duplicate network ids.
	two := I2PNetwork()
	two.Name = "other"
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{I2PNetwork(), two}}); err == nil {
		t.Fatal("duplicate netIds were accepted")
	}

	// No enabled transport.
	bad = I2PNetwork()
	bad.NTCP2, bad.SSU2 = TransportConfig{}, TransportConfig{}
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry without transports was accepted")
	}

	// An out-of-range participation value.
	bad = I2PNetwork()
	bad.Participation = Participation(99)
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with an invalid participation was accepted")
	}

	// A dedicated network without the public context is valid: netId 2 is a
	// field value, not a requirement.
	dedicated := NewNetwork("corp", 77)
	networks, def, err = networkPlan(RouterConfig{Networks: []NetworkConfig{dedicated}})
	if err != nil {
		t.Fatal(err)
	}
	if def != "corp" || len(networks) != 1 || networks[0].NetworkID != 77 {
		t.Fatalf("dedicated plan: def=%q networks=%+v", def, networks)
	}
}

func TestNetworkSpecsMapParticipationToOperatingRoles(t *testing.T) {
	for _, test := range []struct {
		participation Participation
		transit       bool
		floodfill     bool
		disableRIPub  bool
		maxTunnels    int
		maxBandwidth  int64
	}{
		{ParticipationOnDemand, false, false, false, 0, 0},
		{ParticipationWarm, true, false, false, 0, 0},
		{ParticipationContributor, true, true, false, 0, 0},
		{ParticipationClient, false, false, true, 0, 0},
		{ParticipationLight, true, false, false, 8, 128 << 10},
	} {
		cfg := NewRouterConfig(I2PNetwork(WithParticipation(test.participation)))
		specs, _, err := networkSpecs(cfg)
		if err != nil {
			t.Fatalf("participation %d settings error = %v", test.participation, err)
		}
		operating := specs[0].Operating
		roleMismatch := operating.Router.Transit != test.transit ||
			operating.Router.Floodfill != test.floodfill ||
			operating.Router.DisableRouterInfoPublish != test.disableRIPub
		limitMismatch := operating.Router.MaxTransitTunnels != test.maxTunnels ||
			operating.Router.MaxTransitBandwidthBytesPerSecond != test.maxBandwidth
		if roleMismatch || limitMismatch {
			t.Fatalf("participation %d mapped router=%+v, want transit=%t floodfill=%t disableRIPub=%t maxTunnels=%d maxBW=%d",
				test.participation, operating.Router, test.transit, test.floodfill, test.disableRIPub, test.maxTunnels, test.maxBandwidth)
		}
	}
}

func TestNetworkSpecsScopeEachContextToItsNetID(t *testing.T) {
	cfg := NewRouterConfig(I2PNetwork(), NewNetwork("corp", 77))
	specs, def, err := networkSpecs(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if def != networkNativeName {
		t.Fatalf("default = %q", def)
	}
	if len(specs) != 2 || specs[0].Name != networkNativeName || specs[1].Name != "corp" {
		t.Fatalf("specs = %+v", specs)
	}
	if specs[0].Operating.Network.ID != 2 || specs[1].Operating.Network.ID != 77 {
		t.Fatalf("netIds = %d, %d", specs[0].Operating.Network.ID, specs[1].Operating.Network.ID)
	}
}

func TestNetworkSpecsIsolationPerPersistenceDirectory(t *testing.T) {
	dir := t.TempDir()
	cfg := NewRouterConfig(I2PNetwork(), NewNetwork("corp", 77))
	cfg.Persistence = DefaultPersistenceConfig(dir)
	specs, _, err := networkSpecs(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if specs[0].Operating.StatePath != filepath.Join(dir, "i2p", "router.state") {
		t.Fatalf("i2p state path = %q", specs[0].Operating.StatePath)
	}
	if specs[1].Operating.StatePath != filepath.Join(dir, "corp", "router.state") {
		t.Fatalf("corp state path = %q", specs[1].Operating.StatePath)
	}
}

func TestPeerAdmissionHelpers(t *testing.T) {
	var alice, bob Hash
	alice[0], bob[0] = 1, 2
	request := func(peer Hash) PeerAdmission {
		return PeerAdmission{Peer: peer, Transport: PeerTransportNTCP2, Inbound: true}
	}

	admit := AdmitPeers(alice)
	if err := admit(context.Background(), request(alice)); err != nil {
		t.Fatalf("allowlisted peer denied: %v", err)
	}
	if err := admit(context.Background(), request(bob)); !errors.Is(err, ErrPeerDenied) {
		t.Fatalf("unlisted peer error = %v, want %v", err, ErrPeerDenied)
	}

	reject := RejectPeers(bob)
	if err := reject(context.Background(), request(alice)); err != nil {
		t.Fatalf("non-denylisted peer denied: %v", err)
	}
	if err := reject(context.Background(), request(bob)); !errors.Is(err, ErrPeerDenied) {
		t.Fatalf("denylisted peer error = %v, want %v", err, ErrPeerDenied)
	}

	// A chain admits only when every check does, and the first denial wins.
	var sentinel = errors.New("sentinel denial")
	chain := ChainAdmission(nil, AdmitPeers(alice), func(context.Context, PeerAdmission) error { return sentinel })
	if err := chain(context.Background(), request(alice)); !errors.Is(err, sentinel) {
		t.Fatalf("chain denial = %v, want %v", err, sentinel)
	}
	if err := ChainAdmission(AdmitPeers(alice))(context.Background(), request(bob)); !errors.Is(err, ErrPeerDenied) {
		t.Fatalf("chain allowlist miss = %v, want %v", err, ErrPeerDenied)
	}
	if err := ChainAdmission(RejectPeers(bob))(context.Background(), request(alice)); err != nil {
		t.Fatalf("chain admit error = %v", err)
	}
}

func TestNetworkSpecsCarryPeerAdmissionPerContext(t *testing.T) {
	corp := NewNetwork("corp", 77, WithPeerAdmission(AdmitPeers()))
	cfg := NewRouterConfig(I2PNetwork(), corp)
	specs, _, err := networkSpecs(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if specs[0].Options.PeerAdmission != nil {
		t.Fatal("public context inherited a peer admission callback")
	}
	if specs[1].Options.PeerAdmission == nil {
		t.Fatal("dedicated context lost the configured admission callback")
	}
}

func TestValidateBootstrapReportsPriorityIndex(t *testing.T) {
	b := BootstrapConfig{
		ReseedTimeout:         time.Second,
		PriorityReseedTimeout: time.Second,
		ReseedURLs:            []string{"https://reseed1.example.com/?netid=77"},
		PriorityReseedURLs:    []string{"https://priority0.example.com/?netid=77", "https://priority1.example.com/?netid=99"},
	}
	err := validateBootstrap("Networks[0].Bootstrap", b, 77)
	if err == nil {
		t.Fatal("incompatible priority netid accepted")
	}
	want := "Networks[0].Bootstrap.PriorityReseedURLs[1]"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want to contain %q", err, want)
	}
}

func TestWithAutoNATAndRouterPresetOptions(t *testing.T) {
	defSpecs, _, err := networkSpecs(IVNPRouterConfig())
	if err != nil {
		t.Fatalf("IVNPRouterConfig: %v", err)
	}
	if defSpecs[0].Options.AutoNAT || defSpecs[1].Options.AutoNAT {
		t.Fatalf("AutoNAT should default to false: ivnp=%t i2p=%t", defSpecs[0].Options.AutoNAT, defSpecs[1].Options.AutoNAT)
	}
	if defSpecs[0].Operating.Router.Transit || defSpecs[0].Operating.Router.Floodfill {
		t.Fatalf("IVNPNetwork must default to client-safe ParticipationOnDemand, got router=%+v", defSpecs[0].Operating.Router)
	}
	if defSpecs[1].Operating.Router.Transit || defSpecs[1].Operating.Router.Floodfill {
		t.Fatalf("IVNPRouterConfig must default i2p to client-safe ParticipationOnDemand, got router=%+v", defSpecs[1].Operating.Router)
	}

	autoSpecs, _, err := networkSpecs(IVNPRouterConfig(
		WithAllNetworks(WithAutoNAT(), WithParticipation(ParticipationContributor)),
	))
	if err != nil {
		t.Fatalf("IVNPRouterConfig(WithAllNetworks): %v", err)
	}
	if !autoSpecs[0].Options.AutoNAT || !autoSpecs[1].Options.AutoNAT {
		t.Fatalf("WithAllNetworks(WithAutoNAT) did not propagate: ivnp=%t i2p=%t", autoSpecs[0].Options.AutoNAT, autoSpecs[1].Options.AutoNAT)
	}
	if !autoSpecs[0].Operating.Router.Floodfill || !autoSpecs[1].Operating.Router.Floodfill {
		t.Fatalf("WithAllNetworks(WithParticipation(Contributor)) did not propagate: ivnp=%+v i2p=%+v", autoSpecs[0].Operating.Router, autoSpecs[1].Operating.Router)
	}

	pubClient := I2PNetwork(WithOutboundOnly(), WithParticipation(ParticipationClient), WithDisableReseed())
	pubSpecs, _, err := networkSpecs(NewRouterConfig(pubClient))
	if err != nil {
		t.Fatalf("I2PNetwork(opts): %v", err)
	}
	if !pubSpecs[0].Operating.NTCP2.OutboundOnly || !pubSpecs[0].Operating.Router.DisableRouterInfoPublish || pubSpecs[0].Operating.Reseed.Enabled {
		t.Fatalf("I2PNetwork options not applied: %+v", pubSpecs[0].Operating)
	}
}

func TestResolveDefaultNetwork(t *testing.T) {
	native := I2PNetwork()
	corp := NewNetwork("corp", 77)

	// Without explicit DefaultNetwork, Networks[0] wins neutrally (no netId=2 privilege).
	def, err := resolveDefaultNetwork(RouterConfig{}, []NetworkConfig{corp, native})
	if err != nil || def != "corp" {
		t.Fatalf("order-preserving default = %q, err = %v; want corp", def, err)
	}
	def, err = resolveDefaultNetwork(RouterConfig{}, []NetworkConfig{native, corp})
	if err != nil || def != "i2p" {
		t.Fatalf("order-preserving default = %q, err = %v; want i2p", def, err)
	}

	// Single network defaults to itself.
	def, err = resolveDefaultNetwork(RouterConfig{}, []NetworkConfig{corp})
	if err != nil || def != "corp" {
		t.Fatalf("dedicated default = %q, err = %v", def, err)
	}

	// An explicit DefaultNetwork names an existing entry.
	def, err = resolveDefaultNetwork(RouterConfig{DefaultNetwork: "corp"}, []NetworkConfig{native, corp})
	if err != nil || def != "corp" {
		t.Fatalf("explicit default = %q, err = %v", def, err)
	}

	// An unknown DefaultNetwork fails.
	if _, err = resolveDefaultNetwork(RouterConfig{DefaultNetwork: "ghost"}, []NetworkConfig{native, corp}); err == nil {
		t.Fatal("unknown DefaultNetwork was accepted")
	}
}

func TestDialPolicyInheritanceAndResolve(t *testing.T) {
	dest := &Destination{
		dialPolicy: DialPolicy{
			Strategy: DialParallel,
			Networks: []string{"corp"},
		},
	}

	// 1. Inherit from Destination when Dialer.Policy is nil
	dialer := &Dialer{Destination: dest}
	resolved := dialer.resolvePolicy()
	if resolved.Strategy != DialParallel || len(resolved.Networks) != 1 || resolved.Networks[0] != "corp" {
		t.Fatalf("expected inherited policy, got %+v", resolved)
	}

	// 2. Override when Dialer.Policy is explicitly provided
	custom := &DialPolicy{
		Strategy:      DialHappyEyeballs,
		FallbackDelay: 500 * time.Millisecond,
		Networks:      []string{"i2p"},
	}
	dialer.Policy = custom
	resolved = dialer.resolvePolicy()
	if resolved.Strategy != DialHappyEyeballs || resolved.FallbackDelay != 500*time.Millisecond || len(resolved.Networks) != 1 || resolved.Networks[0] != "i2p" {
		t.Fatalf("expected overridden policy, got %+v", resolved)
	}

	// 3. Fallback to default DialHappyEyeballs when both are nil
	nilDialer := &Dialer{}
	resolved = nilDialer.resolvePolicy()
	if resolved.Strategy != DialHappyEyeballs || resolved.FallbackDelay != DefaultHappyEyeballsDelay {
		t.Fatalf("expected default HappyEyeballs policy, got %+v", resolved)
	}
}

func TestConnInfo(t *testing.T) {
	var localHash, remoteHash Hash
	localHash[0], remoteHash[0] = 1, 2
	c1 := &streamConn{
		netName: "corp-mesh",
		local:   Addr{Hash: localHash, Port: 4000},
		remote:  Addr{Hash: remoteHash, Port: 8080},
	}
	info, ok := ConnInfo(c1)
	if !ok {
		t.Fatal("ConnInfo(streamConn) ok = false, want true")
	}
	if info.Network != "corp-mesh" || info.Path != ConnectionPathUnknown || info.LocalAddr != c1.local || info.RemoteAddr != c1.remote {
		t.Fatalf("ConnInfo = %+v", info)
	}
	if err := c1.CloseWrite(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("CloseWrite on nil underlying conn = %v, want net.ErrClosed", err)
	}

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	if info, ok := ConnInfo(pipeA); ok || info.Network != "" {
		t.Fatalf("ConnInfo(plain net.Conn) = %+v, %t; want zero, false", info, ok)
	}
	wrappedPipe := &streamConn{Conn: pipeA, netName: "pipe"}
	if err := wrappedPipe.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CloseWrite on non-half-close conn = %v, want errors.ErrUnsupported", err)
	}
}

var (
	errMockStreamNotImplemented = errors.New("not implemented")
	errMockStreamDialFailed     = errors.New("mock dial failed")
)

type mockStreamEndpoint struct {
	destination.DestinationEndpoint
	dialFn func(ctx context.Context, target string, localPort uint16) (net.Conn, error)
}

func (m *mockStreamEndpoint) DialStream(ctx context.Context, target string, localPort uint16) (net.Conn, error) {
	if m.dialFn != nil {
		return m.dialFn(ctx, target, localPort)
	}
	return nil, errMockStreamNotImplemented
}

func (m *mockStreamEndpoint) ListenStream(ctx context.Context, addr string) (net.Listener, error) {
	return nil, errMockStreamNotImplemented
}

func TestDialEndpointsParallel(t *testing.T) {
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	startedA := make(chan struct{})
	startedB := make(chan struct{})

	epA := &mockStreamEndpoint{
		dialFn: func(ctx context.Context, target string, localPort uint16) (net.Conn, error) {
			close(startedA)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	epB := &mockStreamEndpoint{
		dialFn: func(ctx context.Context, target string, localPort uint16) (net.Conn, error) {
			close(startedB)
			return pipeA, nil
		},
	}

	eps := []namedEndpoint{
		{name: "netA", ep: epA},
		{name: "netB", ep: epB},
	}

	policy := DialPolicy{Strategy: DialParallel}
	conn, winNet, err := dialEndpoints(context.Background(), eps, policy, "target.b32.i2p:80", 0)
	if err != nil {
		t.Fatalf("dialEndpoints failed: %v", err)
	}
	if winNet != "netB" {
		t.Fatalf("winning net = %q, want netB", winNet)
	}
	if conn == nil {
		t.Fatal("expected non-nil connection")
	}

	// Verify that both legs started simultaneously
	select {
	case <-startedA:
	case <-time.After(time.Second):
		t.Fatal("leg A did not start")
	}
	select {
	case <-startedB:
	case <-time.After(time.Second):
		t.Fatal("leg B did not start")
	}
}

func TestDialEndpointsSequential(t *testing.T) {
	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	var order []string
	epA := &mockStreamEndpoint{
		dialFn: func(ctx context.Context, target string, localPort uint16) (net.Conn, error) {
			order = append(order, "netA")
			return nil, errMockStreamDialFailed
		},
	}
	epB := &mockStreamEndpoint{
		dialFn: func(ctx context.Context, target string, localPort uint16) (net.Conn, error) {
			order = append(order, "netB")
			return pipeA, nil
		},
	}

	eps := []namedEndpoint{
		{name: "netA", ep: epA},
		{name: "netB", ep: epB},
	}

	policy := DialPolicy{Strategy: DialSequential}
	conn, winNet, err := dialEndpoints(context.Background(), eps, policy, "target.b32.i2p:80", 0)
	if err != nil {
		t.Fatalf("dialEndpoints failed: %v", err)
	}
	if winNet != "netB" {
		t.Fatalf("winning net = %q, want netB", winNet)
	}
	if conn == nil {
		t.Fatal("expected non-nil connection")
	}
	if len(order) != 2 || order[0] != "netA" || order[1] != "netB" {
		t.Fatalf("execution order = %v, want [netA netB]", order)
	}
}

func TestStreamEndpointsFiltering(t *testing.T) {
	epA := &mockStreamEndpoint{}
	epB := &mockStreamEndpoint{}
	epC := &mockStreamEndpoint{}

	dest := &Destination{
		nets: []string{"netA", "netB", "netC"},
		endpoints: map[string]destination.DestinationEndpoint{
			"netA": epA,
			"netB": epB,
			"netC": epC,
		},
	}

	// 1. Unfiltered (empty policy.Networks) -> all endpoints
	eps, err := dest.streamEndpoints("tcp", DialPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 3 {
		t.Fatalf("expected 3 endpoints, got %d", len(eps))
	}

	// 2. Filtered with policy.Networks = ["netC", "netA"] -> exactly 2 in specified order
	eps, err = dest.streamEndpoints("tcp", DialPolicy{Networks: []string{"netC", "netA"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 2 || eps[0].name != "netC" || eps[1].name != "netA" {
		t.Fatalf("unexpected filtered endpoints: %+v", eps)
	}

	// 3. Filtered with non-matching network -> ErrUnsupportedNetwork
	_, err = dest.streamEndpoints("tcp", DialPolicy{Networks: []string{"unknown"}})
	if !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("expected ErrUnsupportedNetwork, got %v", err)
	}

	// 4. Exact bound network name beats generic alias even when named "ivnp" or "stream".
	ivnpEp := &mockStreamEndpoint{}
	otherEp := &mockStreamEndpoint{}
	namedDest := &Destination{
		nets: []string{"ivnp", "other"},
		endpoints: map[string]destination.DestinationEndpoint{
			"ivnp":  ivnpEp,
			"other": otherEp,
		},
	}
	eps, err = namedDest.streamEndpoints("ivnp", DialPolicy{})
	if err != nil || len(eps) != 1 || eps[0].name != "ivnp" {
		t.Fatalf("exact network name 'ivnp' was hijacked: eps=%+v err=%v", eps, err)
	}
	// Unqualified "" (used by DialStream/ListenStream) still selects all bound networks.
	eps, err = namedDest.streamEndpoints("", DialPolicy{})
	if err != nil || len(eps) != 2 {
		t.Fatalf("all-networks '' returned eps=%+v err=%v, want 2", eps, err)
	}
}

func TestNetworkPresetsAndOptions(t *testing.T) {
	bind := netip.MustParseAddrPort("127.0.0.1:19100")
	adv := netip.MustParseAddrPort("192.0.2.50:19100")
	dedicated := NewDedicatedNetwork(
		"dedicated",
		42,
		WithListen(bind),
		WithAdvertise(adv),
		WithPeerSeeds([]byte{1, 2, 3}),
		WithNetDBConfig(NetDBConfig{MinRouters: 3}),
		WithTunnelTiming(3*time.Second, 2*time.Second, 3),
		WithIPRestriction(1),
	)
	direct := NewDirectNetwork("direct", 88)

	cfg := NewRouterConfig(dedicated, direct)
	specs, def, err := networkSpecs(cfg)
	if err != nil {
		t.Fatalf("networkSpecs failed: %v", err)
	}
	if def != "dedicated" || len(specs) != 2 {
		t.Fatalf("def=%q len=%d", def, len(specs))
	}

	dedicatedOp := specs[0].Operating
	if dedicatedOp.Network.Profile != NetworkProfileDedicated || dedicatedOp.NetDB.MinRouters != 3 || dedicatedOp.NetDB.BucketSubnetQuota != 16 {
		t.Fatalf("unexpected dedicated operating NetDB: %+v", dedicatedOp.NetDB)
	}
	if dedicatedOp.Tunnel.IPRestriction != 1 || dedicatedOp.Tunnel.DisableIPRestriction || dedicatedOp.Tunnel.MaintenanceInterval != 3*time.Second || dedicatedOp.Tunnel.ProbeTimeout != 2*time.Second || dedicatedOp.Tunnel.ProbeFailureThreshold != 3 {
		t.Fatalf("unexpected dedicated operating Tunnel: %+v", dedicatedOp.Tunnel)
	}
	if !dedicatedOp.Router.Floodfill || !dedicatedOp.Router.Transit {
		t.Fatalf("expected contributor participation on dedicated network: %+v", dedicatedOp.Router)
	}

	directOp := specs[1].Operating
	if directOp.Network.Profile != NetworkProfileDirect {
		t.Fatalf("unexpected direct profile: %q", directOp.Network.Profile)
	}
	if !directOp.NetDB.DisableBucketSubnetQuota || directOp.NetDB.BucketSubnetQuota != 0 || !directOp.Reseed.DisableBucketSubnetQuota {
		t.Fatalf("expected direct subnet quota disabled: netdb=%+v reseed=%+v", directOp.NetDB, directOp.Reseed)
	}
	if !directOp.Tunnel.DisableIPRestriction || directOp.Tunnel.IPRestriction != 0 || directOp.Tunnel.MaintenanceInterval != 3*time.Second || directOp.Tunnel.ProbeTimeout != 5*time.Second || directOp.Tunnel.ProbeFailureThreshold != 2 {
		t.Fatalf("unexpected direct operating Tunnel: %+v", directOp.Tunnel)
	}

	dedicatedDest := DedicatedDestinationConfig()
	if dedicatedDest.Tunnels.Inbound.Hops != 1 || dedicatedDest.Tunnels.Inbound.Count != 2 {
		t.Fatalf("unexpected DedicatedDestinationConfig: %+v", dedicatedDest.Tunnels)
	}
	directDest := DirectDestinationConfig()
	if !directDest.Tunnels.Inbound.ZeroHop || directDest.Tunnels.Inbound.Hops != 0 || directDest.Tunnels.Inbound.Count != 1 || directDest.Tunnels.Inbound.Backup != 1 {
		t.Fatalf("unexpected DirectDestinationConfig: %+v", directDest.Tunnels)
	}
}

func TestNewRouterConfigAndLoopbackAdvertisedByProfile(t *testing.T) {
	loopback := netip.MustParseAddrPort("127.0.0.1:41000")

	// NewRouterConfig avoids legacy top-level field conflicts.
	cfg := NewRouterConfig(
		NewDirectNetwork("lan", 77,
			WithListen(loopback),
			WithAdvertise(loopback),
			WithBucketSubnetQuota(0),
		),
		NewDedicatedNetwork("corp", 78,
			WithListen(loopback),
			WithAdvertise(loopback),
			WithBucketSubnetQuota(12),
		),
	)
	specs, def, err := networkSpecs(cfg)
	if err != nil {
		t.Fatalf("direct/dedicated loopback advertised failed: %v", err)
	}
	if def != "lan" || len(specs) != 2 {
		t.Fatalf("unexpected networkSpecs result: def=%q len=%d", def, len(specs))
	}
	if !specs[0].Operating.NetDB.DisableBucketSubnetQuota || specs[0].Operating.NetDB.BucketSubnetQuota != 0 {
		t.Fatalf("WithBucketSubnetQuota(0) did not disable quota: %+v", specs[0].Operating.NetDB)
	}
	if specs[1].Operating.NetDB.DisableBucketSubnetQuota || specs[1].Operating.NetDB.BucketSubnetQuota != 12 {
		t.Fatalf("WithBucketSubnetQuota(12) = %+v", specs[1].Operating.NetDB)
	}

	// I2PRouterConfig produces a valid public i2p router config.
	if _, defPublic, err := networkSpecs(I2PRouterConfig()); err != nil || defPublic != "i2p" {
		t.Fatalf("I2PRouterConfig() = def %q err %v", defPublic, err)
	}

	// Public profile must continue rejecting loopback Advertised addresses.
	pub := I2PNetwork()
	pub.NTCP2.Advertised = loopback
	if _, _, err := networkSpecs(NewRouterConfig(pub)); err == nil {
		t.Fatal("public profile accepted loopback Advertised address")
	}
}

func TestIdentityHelpersRoundTrip(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.ReleaseSensitive()
	raw, err := ExportIdentity(id)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := ImportIdentity(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.ReleaseSensitive()
	if restored.Hash() != id.Hash() {
		t.Fatalf("restored identity hash = %x, want %x", restored.Hash(), id.Hash())
	}

	enc, err := GenerateEncryptedIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer enc.ReleaseSensitive()
	encRaw, err := ExportIdentity(enc)
	if err != nil {
		t.Fatal(err)
	}
	encRestored, err := ImportIdentity(encRaw)
	if err != nil {
		t.Fatal(err)
	}
	defer encRestored.ReleaseSensitive()
	if encRestored.Hash() != enc.Hash() {
		t.Fatalf("restored encrypted identity hash = %x, want %x", encRestored.Hash(), enc.Hash())
	}

	if _, err := ExportIdentity(nil); !errors.Is(err, ErrUnsupportedIdentity) {
		t.Fatalf("ExportIdentity(nil) = %v, want %v", err, ErrUnsupportedIdentity)
	}
}

func TestAuditHardeningConfigGuards(t *testing.T) {
	loopback := netip.MustParseAddrPort("127.0.0.1:41001")

	// Client network on official netId=2 must reject 0-hop outbound unless explicitly allowed.
	if _, _, err := networkSpecs(NewRouterConfig(NewClientNetwork("i2p", NetworkIDPublicI2P))); err == nil {
		t.Fatal("NewClientNetwork on netId=2 accepted zero-hop outbound without WithAllowZeroHop")
	}
	if _, _, err := networkSpecs(NewRouterConfig(NewClientNetwork("i2p", NetworkIDPublicI2P, WithAllowZeroHop()))); err != nil {
		t.Fatalf("NewClientNetwork on netId=2 with WithAllowZeroHop failed: %v", err)
	}

	// WithListen must clear OutboundOnly set by NewClientNetwork.
	specs, _, err := networkSpecs(NewRouterConfig(NewClientNetwork("lan", 77, WithListen(loopback))))
	if err != nil {
		t.Fatalf("NewClientNetwork with WithListen failed: %v", err)
	}
	if specs[0].Operating.NTCP2.OutboundOnly || specs[0].Operating.SSU2.OutboundOnly {
		t.Fatalf("WithListen left OutboundOnly set: ntcp2=%+v ssu2=%+v", specs[0].Operating.NTCP2, specs[0].Operating.SSU2)
	}

	// NewClientNetwork + WithVTLS/WithVQUIC must preserve client NAT keepalive defaults
	// and must not leak client keepalive defaults when the same option is reused on a relay.
	sharedVTLSOpt := WithVTLS(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, OutboundOnly: true}})
	sharedVQUICOpt := WithVQUIC(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true, OutboundOnly: true}})
	clientVeilSpecs, _, err := networkSpecs(NewRouterConfig(NewClientNetwork("edge_veil", 79, sharedVTLSOpt, sharedVQUICOpt)))
	if err != nil {
		t.Fatalf("NewClientNetwork with VTLS/VQUIC failed: %v", err)
	}
	if clientVeilSpecs[0].Operating.VTLS.Keepalive != 45*time.Second || clientVeilSpecs[0].Operating.VQUIC.Keepalive != 22*time.Second {
		t.Fatalf("NewClientNetwork Veil keepalives = vtls:%v vquic:%v, want 45s / 22s",
			clientVeilSpecs[0].Operating.VTLS.Keepalive, clientVeilSpecs[0].Operating.VQUIC.Keepalive)
	}
	relayReuseSpecs, _, err := networkSpecs(NewRouterConfig(NewDedicatedNetwork("relay_veil", 80, sharedVTLSOpt, sharedVQUICOpt)))
	if err != nil {
		t.Fatalf("NewDedicatedNetwork reusing WithVTLS/WithVQUIC failed: %v", err)
	}
	if relayReuseSpecs[0].Operating.VTLS.Keepalive != 0 || relayReuseSpecs[0].Operating.VQUIC.Keepalive != 0 {
		t.Fatalf("reused WithVTLS/WithVQUIC leaked client keepalives into relay: vtls=%v vquic=%v",
			relayReuseSpecs[0].Operating.VTLS.Keepalive, relayReuseSpecs[0].Operating.VQUIC.Keepalive)
	}

	// SharedPort must propagate WithListen onto VTLS/VQUIC regardless of option order.
	privVeil := NewDedicatedNetwork("corp", 77,
		WithListen(loopback),
		WithSharedPort(),
		WithVTLS(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true}}),
		WithVQUIC(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true}}),
	)
	privSpecs, _, err := networkSpecs(NewRouterConfig(privVeil))
	if err != nil {
		t.Fatalf("dedicated network with VTLS/VQUIC + SharedPort failed: %v", err)
	}
	if privSpecs[0].Operating.VTLS.Bind.Port != loopback.Port() || privSpecs[0].Operating.VQUIC.Bind.Port != loopback.Port() {
		t.Fatalf("order-independent SharePort bind propagation failed: vtls=%+v vquic=%+v", privSpecs[0].Operating.VTLS.Bind, privSpecs[0].Operating.VQUIC.Bind)
	}
	// Order-reversed: WithSharedPort AFTER WithListen and WithVTLS must produce the same result.
	revVeil := NewDedicatedNetwork("corp2", 78,
		WithListen(loopback),
		WithAdvertise(loopback),
		WithVTLS(VeilTransportConfig{TransportConfig: TransportConfig{Enabled: true}}),
		WithSharedPort(),
	)
	revSpecs, _, err := networkSpecs(NewRouterConfig(revVeil))
	if err != nil {
		t.Fatalf("reversed SharePort order failed: %v", err)
	}
	if revSpecs[0].Operating.VTLS.Bind.Port != loopback.Port() || revSpecs[0].Operating.VTLS.Advertised.Port != loopback.Port() {
		t.Fatalf("reversed SharePort failed to propagate bind/adv: bind=%+v adv=%+v", revSpecs[0].Operating.VTLS.Bind, revSpecs[0].Operating.VTLS.Advertised)
	}

	// WithDisableVTLS / WithDisableVQUIC turn off Veil transports cleanly on IVNPNetwork.
	noVeil := IVNPNetwork(WithDisableVTLS(), WithDisableVQUIC(), WithDisableReseed())
	noVeilSpecs, _, err := networkSpecs(NewRouterConfig(noVeil))
	if err != nil {
		t.Fatalf("IVNPNetwork with disabled Veil failed: %v", err)
	}
	if noVeilSpecs[0].Operating.VTLS.Enabled || noVeilSpecs[0].Operating.VQUIC.Enabled {
		t.Fatalf("WithDisableVTLS/VQUIC did not disable Veil: vtls=%t vquic=%t", noVeilSpecs[0].Operating.VTLS.Enabled, noVeilSpecs[0].Operating.VQUIC.Enabled)
	}

	// WithReseedURLs / WithPriorityReseedURLs after WithDisableReseed auto-populate timeouts.
	reseeded := IVNPNetwork(
		WithDisableReseed(),
		WithReseedURLs("https://reseed.example.test/i2pseeds.su3?netid=105"),
		WithPriorityReseedURLs("https://fast.example.test/i2pseeds.su3?netid=105"),
	)
	if _, _, err := networkSpecs(NewRouterConfig(reseeded)); err != nil {
		t.Fatalf("WithReseedURLs after WithDisableReseed failed: %v", err)
	}

	// RouterOption ergonomics (WithAllNetworks, WithNetwork) and With() immutability.
	baseRouter := NewRouterConfig(IVNPNetwork(WithDisableReseed()), I2PNetwork(WithDisableReseed()))
	customRouter := baseRouter.With(
		WithPersistence(t.TempDir()),
		WithSharedPorts(),
		WithDefaultNetwork(NetworkNamePublicI2P),
		WithAllNetworks(WithAutoNAT()),
		WithNetwork(NetworkNameIVNP, WithDisableVTLS()),
		WithLimits(RouterLimits{MaxDestinations: 16, PacketQueueBytes: 8 << 20, MaxPendingPacketWrites: 16}),
	)
	if baseRouter.Persistence != nil || baseRouter.SharedPorts || baseRouter.DefaultNetwork != "" {
		t.Fatalf("RouterConfig.With mutated original top-level fields: %+v", baseRouter)
	}
	if baseRouter.Networks[0].AutoNAT || !baseRouter.Networks[0].VTLS.Enabled {
		t.Fatalf("RouterConfig.With mutated original Networks[0]: %+v", baseRouter.Networks[0])
	}
	if customRouter.Persistence == nil || !customRouter.SharedPorts || customRouter.DefaultNetwork != NetworkNamePublicI2P || customRouter.Limits.MaxDestinations != 16 {
		t.Fatalf("RouterOptions did not apply top-level fields: %+v", customRouter)
	}
	if !customRouter.Networks[0].AutoNAT || !customRouter.Networks[1].AutoNAT || customRouter.Networks[0].VTLS.Enabled {
		t.Fatalf("WithAllNetworks/WithNetwork did not apply: %+v", customRouter.Networks)
	}

	// Explicit Bind combined with OutboundOnly must be rejected.
	badClient := NewClientNetwork("lan", 77)
	badClient.NTCP2.Bind = loopback
	if _, _, err := networkSpecs(NewRouterConfig(badClient)); err == nil {
		t.Fatal("OutboundOnly transport with non-zero Bind was accepted")
	}

	// DialOnly combined with Encrypted LeaseSet policy must be rejected.
	if _, err := destinationSpec(DestinationConfig{
		DialOnly: true,
		Policy:   DestinationPolicy{Kind: DestinationEncryptedNone},
	}); err == nil {
		t.Fatal("DialOnly with encrypted LeaseSet policy was accepted")
	}
}

type mockReadyEndpoint struct {
	destination.DestinationEndpoint
	waitFn func(context.Context) error
}

func (m *mockReadyEndpoint) WaitReady(ctx context.Context) error {
	if m.waitFn != nil {
		return m.waitFn(ctx)
	}
	return nil
}

func TestWaitDestinationReadinessModes(t *testing.T) {
	var r Router
	nets := []string{"corp", "i2p"}

	t.Run("ReadyBlockingWaitsForAllBoundNetworks", func(t *testing.T) {
		releaseCorp := make(chan struct{})
		corpStarted := make(chan struct{})
		i2pDone := make(chan struct{})
		endpoints := map[string]destination.DestinationEndpoint{
			"corp": &mockReadyEndpoint{
				waitFn: func(ctx context.Context) error {
					close(corpStarted)
					select {
					case <-releaseCorp:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				},
			},
			"i2p": &mockReadyEndpoint{
				waitFn: func(context.Context) error {
					close(i2pDone)
					return nil
				},
			},
		}

		done := make(chan error, 1)
		go func() {
			done <- r.waitDestinationReadiness(t.Context(), nets, endpoints, ReadyBlocking)
		}()

		<-corpStarted
		<-i2pDone
		select {
		case err := <-done:
			t.Fatalf("ReadyBlocking returned before slow network converged: %v", err)
		default:
		}

		close(releaseCorp)
		if err := <-done; err != nil {
			t.Fatalf("ReadyBlocking failed after all networks converged: %v", err)
		}
	})

	t.Run("ReadyBlockingCancelsSiblingsOnError", func(t *testing.T) {
		wantErr := errors.New("corp readiness failed")
		i2pCanceled := make(chan struct{})
		endpoints := map[string]destination.DestinationEndpoint{
			"corp": &mockReadyEndpoint{
				waitFn: func(context.Context) error {
					return wantErr
				},
			},
			"i2p": &mockReadyEndpoint{
				waitFn: func(ctx context.Context) error {
					<-ctx.Done()
					close(i2pCanceled)
					return ctx.Err()
				},
			},
		}

		err := r.waitDestinationReadiness(t.Context(), nets, endpoints, ReadyBlocking)
		if !errors.Is(err, wantErr) {
			t.Fatalf("ReadyBlocking error = %v, want %v", err, wantErr)
		}
		<-i2pCanceled
	})

	t.Run("ReadyAnyNetworkReturnsOnFastest", func(t *testing.T) {
		corpCanceled := make(chan struct{})
		endpoints := map[string]destination.DestinationEndpoint{
			"corp": &mockReadyEndpoint{
				waitFn: func(ctx context.Context) error {
					<-ctx.Done()
					close(corpCanceled)
					return ctx.Err()
				},
			},
			"i2p": &mockReadyEndpoint{
				waitFn: func(context.Context) error {
					return nil
				},
			},
		}

		if err := r.waitDestinationReadiness(t.Context(), nets, endpoints, ReadyAnyNetwork); err != nil {
			t.Fatalf("ReadyAnyNetwork failed: %v", err)
		}
		<-corpCanceled
	})

	t.Run("DestinationWaitReadyNetworkPrimaryAndCloseSync", func(t *testing.T) {
		enteredI2P := make(chan struct{})
		releaseI2P := make(chan struct{})
		ctxDest, cancelDest := context.WithCancel(t.Context())
		dest := &Destination{
			owner: &Router{defaultNetwork: "i2p"},
			nets:  []string{"corp", "i2p"},
			endpoints: map[string]destination.DestinationEndpoint{
				"corp": &mockReadyEndpoint{waitFn: func(context.Context) error { return nil }},
				"i2p": &mockReadyEndpoint{
					waitFn: func(ctx context.Context) error {
						close(enteredI2P)
						select {
						case <-releaseI2P:
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					},
				},
			},
			ctx:    ctxDest,
			cancel: cancelDest,
		}

		// Empty network selects owner's DefaultNetwork ("i2p") even when "corp" is first in nets.
		done := make(chan error, 1)
		go func() {
			done <- dest.WaitReadyNetwork(t.Context(), "")
		}()
		<-enteredI2P

		// Named network "corp" succeeds without waiting on "i2p".
		if err := dest.WaitReadyNetwork(nil, "corp"); err != nil {
			t.Fatalf("WaitReadyNetwork(nil, corp) = %v, want nil", err)
		}

		// Closing the destination unblocks WaitReadyNetwork with net.ErrClosed.
		dest.mu.Lock()
		dest.closed = true
		dest.mu.Unlock()
		cancelDest()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("WaitReadyNetwork after destination cancel = %v, want net.ErrClosed", err)
		}
		close(releaseI2P)
	})

	t.Run("DestinationWaitReadyConcurrentAndEmptyNets", func(t *testing.T) {
		ctxDest, cancelDest := context.WithCancel(t.Context())
		defer cancelDest()
		emptyDest := &Destination{owner: &Router{}, ctx: ctxDest, cancel: cancelDest}
		if err := emptyDest.WaitReady(nil); !errors.Is(err, ErrUnsupportedNetwork) {
			t.Fatalf("empty Destination.WaitReady = %v, want ErrUnsupportedNetwork", err)
		}

		wantErr := errors.New("i2p readiness failed")
		corpCanceled := make(chan struct{})
		dest := &Destination{
			owner: &Router{defaultNetwork: "corp"},
			nets:  []string{"corp", "i2p"},
			endpoints: map[string]destination.DestinationEndpoint{
				"corp": &mockReadyEndpoint{
					waitFn: func(ctx context.Context) error {
						<-ctx.Done()
						close(corpCanceled)
						return ctx.Err()
					},
				},
				"i2p": &mockReadyEndpoint{
					waitFn: func(context.Context) error { return wantErr },
				},
			},
			ctx:    ctxDest,
			cancel: cancelDest,
		}
		if err := dest.WaitReady(t.Context()); !errors.Is(err, wantErr) {
			t.Fatalf("Destination.WaitReady concurrent error = %v, want %v", err, wantErr)
		}
		<-corpCanceled

		// Closing a multi-network Destination during WaitReady returns net.ErrClosed
		// without duplicating net.ErrClosed in the joined error string.
		closeCtx, closeCancel := context.WithCancel(t.Context())
		entered := make(chan struct{}, 2)
		closingDest := &Destination{
			owner: &Router{defaultNetwork: "corp"},
			nets:  []string{"corp", "i2p"},
			endpoints: map[string]destination.DestinationEndpoint{
				"corp": &mockReadyEndpoint{waitFn: func(ctx context.Context) error {
					entered <- struct{}{}
					<-ctx.Done()
					return ctx.Err()
				}},
				"i2p": &mockReadyEndpoint{waitFn: func(ctx context.Context) error {
					entered <- struct{}{}
					<-ctx.Done()
					return ctx.Err()
				}},
			},
			ctx:    closeCtx,
			cancel: closeCancel,
		}
		waitErrCh := make(chan error, 1)
		go func() {
			waitErrCh <- closingDest.WaitReady(t.Context())
		}()
		<-entered
		<-entered
		closingDest.mu.Lock()
		closingDest.closed = true
		closingDest.mu.Unlock()
		closeCancel()
		closeErr := <-waitErrCh
		if !errors.Is(closeErr, net.ErrClosed) {
			t.Fatalf("Destination.WaitReady after close = %v, want net.ErrClosed", closeErr)
		}
		if count := strings.Count(closeErr.Error(), net.ErrClosed.Error()); count != 1 {
			t.Fatalf("Destination.WaitReady after close duplicated net.ErrClosed (%d times): %q", count, closeErr.Error())
		}

		// Endpoint returning net.ErrClosed directly during Destination.Close must
		// also preserve a single net.ErrClosed without duplicate joining.
		directCloseCtx, directCloseCancel := context.WithCancel(t.Context())
		directCloseCancel()
		singleCloseDest := &Destination{
			owner: &Router{defaultNetwork: "corp"},
			nets:  []string{"corp"},
			endpoints: map[string]destination.DestinationEndpoint{
				"corp": &mockReadyEndpoint{waitFn: func(context.Context) error { return net.ErrClosed }},
			},
			ctx:    directCloseCtx,
			cancel: directCloseCancel,
		}
		if err := singleCloseDest.waitReadyEndpoint(t.Context(), directCloseCtx, singleCloseDest.endpoints["corp"]); !errors.Is(err, net.ErrClosed) || strings.Count(err.Error(), net.ErrClosed.Error()) != 1 {
			t.Fatalf("waitReadyEndpoint(net.ErrClosed) = %q, want single net.ErrClosed", err)
		}
	})
}

func TestBandwidthLimitConfigAndLowering(t *testing.T) {
	specs, _, err := networkSpecs(IVNPRouterConfig())
	if err != nil {
		t.Fatalf("networkSpecs(IVNPRouterConfig): %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("specs len = %d, want 2", len(specs))
	}
	if !specs[0].Operating.Tunnel.DisableBandwidthLimit || specs[0].Operating.Tunnel.BandwidthRateBytesPerSecond != 0 {
		t.Fatalf("ivnp_net bandwidth = %+v, want unlimited", specs[0].Operating.Tunnel)
	}
	if specs[1].Operating.Tunnel.DisableBandwidthLimit || specs[1].Operating.Tunnel.BandwidthRateBytesPerSecond != 1<<20 {
		t.Fatalf("public i2p bandwidth = %+v, want 1 MiB/s", specs[1].Operating.Tunnel)
	}

	cappedSpecs, _, err := networkSpecs(NewRouterConfig(IVNPNetwork(WithDefaultBandwidth(BandwidthLimit{RateBytesPerSecond: 8 << 20}))))
	if err != nil {
		t.Fatalf("WithDefaultBandwidth failed: %v", err)
	}
	if cappedSpecs[0].Operating.Tunnel.DisableBandwidthLimit || cappedSpecs[0].Operating.Tunnel.BandwidthRateBytesPerSecond != 8<<20 || cappedSpecs[0].Operating.Tunnel.BandwidthBurstBytes != 16<<20 {
		t.Fatalf("capped ivnp_net bandwidth = %+v", cappedSpecs[0].Operating.Tunnel)
	}

	if _, _, err := networkSpecs(NewRouterConfig(IVNPNetwork(func(c *NetworkConfig) {
		c.Bandwidth = BandwidthLimit{Unlimited: true, RateBytesPerSecond: 1 << 20}
	}))); err == nil {
		t.Fatal("accepted contradictory BandwidthLimit{Unlimited: true, Rate > 0}")
	}

	destSpec, err := destinationSpec(DestinationConfig{
		Bandwidth: &BandwidthLimit{RateBytesPerSecond: 4 << 20},
	})
	if err != nil || destSpec.Bandwidth == nil || destSpec.Bandwidth.RateBytesPerSecond != 4<<20 {
		t.Fatalf("destinationSpec Bandwidth = %+v, err=%v", destSpec.Bandwidth, err)
	}
	if _, err := destinationSpec(DestinationConfig{
		Bandwidth: &BandwidthLimit{RateBytesPerSecond: 128},
	}); err == nil {
		t.Fatal("accepted sub-1KiB destination BandwidthLimit")
	}
}

func TestConfigurableNetworkPolicies(t *testing.T) {
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	vtlsCfg := VeilTransportConfig{
		TransportConfig: TransportConfig{Enabled: true, Bind: loopback, Advertised: loopback},
	}
	vquicCfg := VeilTransportConfig{
		TransportConfig: TransportConfig{Enabled: true, Bind: loopback, Advertised: loopback},
	}

	// 1. Public profile + netId=2 opting into Veil, 0-hop, private/loopback peers, and unlimited bandwidth.
	pubLab := NewNetwork("i2p_lab", NetworkIDPublicI2P,
		WithListen(loopback),
		WithAdvertise(loopback),
		WithPeerAddressPolicy(PeerAddressPolicyAny),
		WithAllowVeil(),
		WithVTLS(vtlsCfg),
		WithVQUIC(vquicCfg),
		WithAllowZeroHop(),
		WithDefaultBandwidth(BandwidthLimit{Unlimited: true}),
	)
	pubLab.Bootstrap = BootstrapConfig{}
	pubLabSpecs, _, err := networkSpecs(NewRouterConfig(pubLab))
	if err != nil {
		t.Fatalf("networkSpecs(public netId=2 opt-ins) unexpected error: %v", err)
	}
	if pubLabSpecs[0].Operating.Network.RequirePublicPeerAddresses() {
		t.Fatal("PeerAddressPolicyAny did not disable RequirePublicPeerAddresses")
	}
	if !pubLabSpecs[0].Operating.Network.VeilAllowed() || !pubLabSpecs[0].Operating.VTLS.Enabled || !pubLabSpecs[0].Operating.VQUIC.Enabled {
		t.Fatalf("WithAllowVeil did not enable Veil on netId=2: %+v", pubLabSpecs[0].Operating.Network)
	}
	if !pubLabSpecs[0].Operating.Tunnel.ZeroHopAllowed(pubLabSpecs[0].Operating.Network) {
		t.Fatal("WithAllowZeroHop did not enable zero-hop on netId=2")
	}
	if !pubLabSpecs[0].Operating.Tunnel.DisableBandwidthLimit {
		t.Fatal("WithDefaultBandwidth(Unlimited) did not remove bandwidth cap on netId=2")
	}

	// Booting that opt-in public/netId=2 router must start VTLS+VQUIC and publish both in RouterInfo.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	pubRouter, err := NewRouter(ctx, NewRouterConfig(pubLab), WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatalf("NewRouter(netId=2 with WithAllowVeil + PeerAddressPolicyAny): %v", err)
	}
	defer func() { _ = pubRouter.Close() }()
	rawRI, err := pubRouter.ExportLocalRouterInfo("i2p_lab")
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(i2p_lab): %v", err)
	}
	parsedRI, err := foundation.NetworkDatabaseParseRouterInfo(rawRI)
	if err != nil {
		t.Fatalf("ParseRouterInfo(i2p_lab): %v", err)
	}
	var hasVTLS, hasVQUIC bool
	addrs := parsedRI.Addresses()
	for {
		addr, ok, nextErr := addrs.Next()
		if nextErr != nil {
			t.Fatalf("parsedRI.Addresses().Next(): %v", nextErr)
		}
		if !ok {
			break
		}
		switch string(addr.TransportStyle) {
		case "VTLS":
			hasVTLS = true
		case "VQUIC":
			hasVQUIC = true
		}
	}
	if !hasVTLS || !hasVQUIC {
		t.Fatalf("opt-in AllowVeil netId=2 RouterInfo missing Veil addresses: vtls=%t vquic=%t", hasVTLS, hasVQUIC)
	}

	// 2. Official IVNPNetwork enforces PeerAddressPolicyPublicOnly by default
	// (SSRF defense on the public internet overlay), respects WithPeerAddressPolicy(PeerAddressPolicyAny),
	// and keeps NewDedicatedNetwork/NewDirectNetwork defaulting to Any.
	ivnpDefaultSpecs, _, err := networkSpecs(NewRouterConfig(IVNPNetwork(WithDisableReseed())))
	if err != nil {
		t.Fatalf("networkSpecs(IVNPNetwork): %v", err)
	}
	if !ivnpDefaultSpecs[0].Operating.Network.RequirePublicPeerAddresses() {
		t.Fatal("IVNPNetwork() did not enforce RequirePublicPeerAddresses by default")
	}
	if _, _, err := networkSpecs(NewRouterConfig(IVNPNetwork(
		WithListen(loopback),
		WithAdvertise(loopback),
		WithDisableReseed(),
	))); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("IVNPNetwork + loopback advertise without PeerAddressPolicyAny err = %v, want ErrInvalidConfig", err)
	}
	ivnpAnySpecs, _, err := networkSpecs(NewRouterConfig(IVNPNetwork(
		WithListen(loopback),
		WithAdvertise(loopback),
		WithPeerAddressPolicy(PeerAddressPolicyAny),
		WithDisableReseed(),
	)))
	if err != nil {
		t.Fatalf("networkSpecs(IVNPNetwork + PeerAddressPolicyAny): %v", err)
	}
	if ivnpAnySpecs[0].Operating.Network.RequirePublicPeerAddresses() {
		t.Fatal("IVNPNetwork(WithPeerAddressPolicy(PeerAddressPolicyAny)) still enforced RequirePublicPeerAddresses")
	}
	dedDefaultSpecs, _, err := networkSpecs(NewRouterConfig(NewDedicatedNetwork("priv_ded", 76, WithListen(loopback), WithAdvertise(loopback))))
	if err != nil {
		t.Fatalf("networkSpecs(NewDedicatedNetwork): %v", err)
	}
	if dedDefaultSpecs[0].Operating.Network.RequirePublicPeerAddresses() {
		t.Fatal("NewDedicatedNetwork unexpectedly enforced RequirePublicPeerAddresses")
	}
	dirDefaultSpecs, _, err := networkSpecs(NewRouterConfig(NewDirectNetwork("priv_dir", 75, WithListen(loopback), WithAdvertise(loopback))))
	if err != nil {
		t.Fatalf("networkSpecs(NewDirectNetwork): %v", err)
	}
	if dirDefaultSpecs[0].Operating.Network.RequirePublicPeerAddresses() {
		t.Fatal("NewDirectNetwork unexpectedly enforced RequirePublicPeerAddresses")
	}

	// 3. Dedicated network hardened with PublicOnly, DisallowVeil, DisallowZeroHop, and bandwidth cap.
	if _, _, err := networkSpecs(NewRouterConfig(NewDedicatedNetwork("strict_loop", 77,
		WithListen(loopback),
		WithAdvertise(loopback),
		WithPeerAddressPolicy(PeerAddressPolicyPublicOnly),
	))); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Dedicated + PeerAddressPolicyPublicOnly + loopback advertise err = %v, want ErrInvalidConfig", err)
	}
	if _, _, err := networkSpecs(NewRouterConfig(IVNPNetwork(
		WithDisableReseed(),
		WithDisallowVeil(),
	))); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("IVNPNetwork + WithDisallowVeil (with VTLS/VQUIC enabled) err = %v, want ErrInvalidConfig", err)
	}
	hardened := NewDedicatedNetwork("strict_corp", 77,
		WithListen(loopback),
		WithPeerAddressPolicy(PeerAddressPolicyPublicOnly),
		WithDisallowVeil(),
		WithDisallowZeroHop(),
		WithDefaultBandwidth(BandwidthLimit{RateBytesPerSecond: 2 << 20, BurstBytes: 4 << 20}),
	)
	hardenedRouter, err := NewRouter(ctx, NewRouterConfig(hardened), WithLogger(slog.New(slog.DiscardHandler)))
	if err != nil {
		t.Fatalf("NewRouter(hardened dedicated): %v", err)
	}
	defer func() { _ = hardenedRouter.Close() }()
	// Zero-hop and WithDirectFirst destinations must be rejected when WithDisallowZeroHop is active.
	if _, err := hardenedRouter.NewDestination(ctx, DedicatedDestinationConfig(
		WithReadyMode(ReadyAsync),
		WithHops(1, 0),
	)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewDestination(WithHops(1,0) on DisallowZeroHop dedicated) err = %v, want ErrInvalidConfig", err)
	}
	if _, err := hardenedRouter.NewDestination(ctx, DedicatedDestinationConfig(
		WithReadyMode(ReadyAsync),
		WithDirectFirst(),
	)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewDestination(WithDirectFirst on DisallowZeroHop dedicated) err = %v, want ErrInvalidConfig", err)
	}
	if _, err := hardenedRouter.NewDestination(ctx, DedicatedDestinationConfig(
		WithReadyMode(ReadyAsync),
		WithDirectOutbound(),
	)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewDestination(WithDirectOutbound on DisallowZeroHop dedicated) err = %v, want ErrInvalidConfig", err)
	}
}

func TestDestinationInheritsRouterNetworksAndDefaultOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	zero := netip.MustParseAddrPort("127.0.0.1:0")

	// Multi-network router [lan (direct), i2p (public)] with DefaultNetwork overridden to i2p:
	// DefaultDestinationConfig() must inherit BOTH networks (with DefaultNetwork first) and
	// each network's own profile tunnel pool (3-hop on i2p, 0-hop on lan) automatically!
	cfg := NewRouterConfig(
		NewDirectNetwork("lan", 88, WithDisableSSU2(), WithListenTCP(zero)),
		I2PNetwork(WithDisableSSU2(), WithListenTCP(zero), WithDisableReseed()),
	).With(
		WithDefaultNetwork(NetworkNamePublicI2P),
		WithLogger(slog.New(slog.DiscardHandler)),
	)
	r, err := NewRouter(ctx, cfg)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	dest, err := r.NewDestination(ctx, DefaultDestinationConfig(WithReadyMode(ReadyAsync)))
	if err != nil {
		t.Fatalf("NewDestination(DefaultDestinationConfig) failed: %v", err)
	}
	defer func() { _ = dest.Close() }()
	if got := dest.Networks(); len(got) != 2 || got[0] != NetworkNamePublicI2P || got[1] != "lan" {
		t.Fatalf("inherited destination networks = %v, want [%s lan]", got, NetworkNamePublicI2P)
	}

	// Explicit WithNetworks binds only the requested subset.
	lanOnly, err := r.NewDestination(ctx, DefaultDestinationConfig(WithNetworks("lan"), WithReadyMode(ReadyAsync)))
	if err != nil {
		t.Fatalf("NewDestination(WithNetworks(lan)) failed: %v", err)
	}
	defer func() { _ = lanOnly.Close() }()
	if got := lanOnly.Networks(); len(got) != 1 || got[0] != "lan" {
		t.Fatalf("subset destination networks = %v, want [lan]", got)
	}
}

func TestConfigRejectsPrivateAdvertisedOnPublicProfile(t *testing.T) {
	privateAddrs := []struct {
		bind string
		adv  string
	}{
		{"0.0.0.0:41000", "10.0.0.1:41000"},
		{"0.0.0.0:41000", "172.16.0.1:41000"},
		{"0.0.0.0:41000", "192.168.1.1:41000"},
		{"[::]:41000", "[fd00::1]:41000"},
	}
	for _, tc := range privateAddrs {
		bind := netip.MustParseAddrPort(tc.bind)
		adv := netip.MustParseAddrPort(tc.adv)

		pub := I2PNetwork(WithDisableSSU2(), WithListenTCP(bind), WithAdvertiseTCP(adv))
		if _, _, err := networkSpecs(NewRouterConfig(pub)); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("public profile accepted private Advertised %s: err=%v", tc.adv, err)
		}

		ded := NewDedicatedNetwork("corp", 77, WithDisableSSU2(), WithListenTCP(bind), WithAdvertiseTCP(adv))
		if _, _, err := networkSpecs(NewRouterConfig(ded)); err != nil {
			t.Fatalf("dedicated profile rejected private Advertised %s: %v", tc.adv, err)
		}
	}
}

func TestConfigWithAndWithDialPolicyPreventSliceAliasing(t *testing.T) {
	seed1 := []byte("seed-one")
	seed2 := []byte("seed-two")
	seed3 := []byte("seed-three")
	baseNet := NewDedicatedNetwork("corp", 77, WithDisableReseed(), WithPeerSeeds(seed1))
	baseNet.Bootstrap.RouterInfos = append(make([][]byte, 0, 4), []byte("seed-one"))
	base := NewRouterConfig(baseNet)

	derivedA := base.With(WithNetwork("corp", WithPeerSeeds(seed2)))
	derivedB := base.With(WithNetwork("corp", WithPeerSeeds(seed3)))
	if len(base.Networks[0].Bootstrap.RouterInfos) != 1 {
		t.Fatalf("base RouterInfos mutated: %v", base.Networks[0].Bootstrap.RouterInfos)
	}
	if string(derivedA.Networks[0].Bootstrap.RouterInfos[1]) != "seed-two" {
		t.Fatalf("derivedA RouterInfos[1] = %q, want seed-two", derivedA.Networks[0].Bootstrap.RouterInfos[1])
	}
	if string(derivedB.Networks[0].Bootstrap.RouterInfos[1]) != "seed-three" {
		t.Fatalf("derivedB RouterInfos[1] = %q, want seed-three", derivedB.Networks[0].Bootstrap.RouterInfos[1])
	}

	// Mutating caller slices after WithDialPolicy must not affect the config.
	nets := []string{"lan", "i2p"}
	legs := []DialLeg{{Network: "lan", After: 0}, {Network: "i2p", After: time.Second}}
	opt := WithDialPolicy(DialPolicy{Networks: nets, Legs: legs})
	nets[0] = "mutated"
	legs[0].Network = "mutated"
	cfg1 := DefaultDestinationConfig(opt)
	cfg2 := DefaultDestinationConfig(opt)
	cfg1.DialPolicy.Networks[0] = "changed-in-cfg1"
	cfg1.DialPolicy.Legs[0].Network = "changed-in-cfg1"
	if cfg2.DialPolicy.Networks[0] != "lan" || cfg2.DialPolicy.Legs[0].Network != "lan" {
		t.Fatalf("WithDialPolicy aliased slices across configs: %+v", cfg2.DialPolicy)
	}
}

func TestDedicatedPresetsDefaultLeaseSetEncTypesAndOverrides(t *testing.T) {
	wantPQ := []CryptoKeyType{CryptoMLKEM1024X25519, CryptoMLKEM768X25519}
	assertTypes := func(t *testing.T, label string, got, want []CryptoKeyType) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s LeaseSetEncTypes = %v, want %v", label, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s LeaseSetEncTypes = %v, want %v", label, got, want)
			}
		}
	}

	for _, tc := range []struct {
		name string
		net  NetworkConfig
	}{
		{name: "IVNPNetwork", net: IVNPNetwork()},
		{name: "NewDedicatedNetwork", net: NewDedicatedNetwork("corp", 77)},
		{name: "NewDirectNetwork", net: NewDirectNetwork("lan", 88)},
		{name: "NewClientNetwork", net: NewClientNetwork("edge", 99)},
		{name: "WithNetworkProfile(dedicated)", net: NewNetwork("ded", 78, WithNetworkProfile(NetworkProfileDedicated))},
		{name: "WithNetworkProfile(direct)", net: NewNetwork("dir", 79, WithNetworkProfile(NetworkProfileDirect))},
		{name: "WithNetworkProfile(client)", net: NewNetwork("cli", 80, WithNetworkProfile(NetworkProfileClient))},
	} {
		assertTypes(t, tc.name, tc.net.LeaseSetEncTypes, wantPQ)
		specs, _, err := networkSpecs(NewRouterConfig(tc.net))
		if err != nil {
			t.Fatalf("networkSpecs(%s): %v", tc.name, err)
		}
		gotOp := specs[0].Operating.Router.LeaseSetEncTypes
		if len(gotOp) != 2 || gotOp[0] != 7 || gotOp[1] != 6 {
			t.Fatalf("%s operating LeaseSetEncTypes = %v, want [7 6]", tc.name, gotOp)
		}
	}

	// Public presets keep nil (deferring to public default {6, 4}).
	for _, tc := range []struct {
		name string
		net  NetworkConfig
	}{
		{name: "I2PNetwork", net: I2PNetwork()},
		{name: "NewNetwork(public)", net: NewNetwork("pub", 2)},
	} {
		if len(tc.net.LeaseSetEncTypes) != 0 {
			t.Fatalf("%s LeaseSetEncTypes = %v, want empty", tc.name, tc.net.LeaseSetEncTypes)
		}
		specs, _, err := networkSpecs(NewRouterConfig(tc.net))
		if err != nil {
			t.Fatalf("networkSpecs(%s): %v", tc.name, err)
		}
		if len(specs[0].Operating.Router.LeaseSetEncTypes) != 0 {
			t.Fatalf("%s operating LeaseSetEncTypes = %v, want empty", tc.name, specs[0].Operating.Router.LeaseSetEncTypes)
		}
	}

	// Explicit WithLeaseSetEncTypes overrides preset defaults and survives WithNetworkProfile.
	override := []CryptoKeyType{CryptoMLKEM768X25519, CryptoX25519}
	overridden := IVNPNetwork(WithLeaseSetEncTypes(override...))
	override[0] = CryptoMLKEM1024X25519 // mutating caller slice must not affect config
	assertTypes(t, "IVNPNetwork(WithLeaseSetEncTypes)", overridden.LeaseSetEncTypes, []CryptoKeyType{CryptoMLKEM768X25519, CryptoX25519})
	specs, _, err := networkSpecs(NewRouterConfig(overridden))
	if err != nil {
		t.Fatalf("networkSpecs(overridden): %v", err)
	}
	if got := specs[0].Operating.Router.LeaseSetEncTypes; len(got) != 2 || got[0] != 6 || got[1] != 4 {
		t.Fatalf("overridden operating LeaseSetEncTypes = %v, want [6 4]", got)
	}

	preserved := NewNetwork("ded2", 81, WithLeaseSetEncTypes(CryptoMLKEM768X25519, CryptoX25519), WithNetworkProfile(NetworkProfileDedicated))
	assertTypes(t, "WithLeaseSetEncTypes+WithNetworkProfile", preserved.LeaseSetEncTypes, []CryptoKeyType{CryptoMLKEM768X25519, CryptoX25519})

	// Switching a dedicated preset back to public resets implicit [7, 6] to empty ({6, 4} public default),
	// while an explicit WithLeaseSetEncTypes override is preserved across WithNetworkProfile(NetworkProfilePublic).
	resetPublic := IVNPNetwork(WithNetworkProfile(NetworkProfilePublic))
	if len(resetPublic.LeaseSetEncTypes) != 0 {
		t.Fatalf("IVNPNetwork(WithNetworkProfile(NetworkProfilePublic)) LeaseSetEncTypes = %v, want empty", resetPublic.LeaseSetEncTypes)
	}
	WithDisableVTLS()(&resetPublic)
	WithDisableVQUIC()(&resetPublic)
	specs, _, err = networkSpecs(NewRouterConfig(resetPublic))
	if err != nil {
		t.Fatalf("networkSpecs(resetPublic): %v", err)
	}
	if len(specs[0].Operating.Router.LeaseSetEncTypes) != 0 {
		t.Fatalf("resetPublic operating LeaseSetEncTypes = %v, want empty", specs[0].Operating.Router.LeaseSetEncTypes)
	}

	explicitPublic := NewNetwork("x", 2, WithLeaseSetEncTypes(CryptoMLKEM1024X25519), WithNetworkProfile(NetworkProfilePublic))
	assertTypes(t, "WithLeaseSetEncTypes+WithNetworkProfile(public)", explicitPublic.LeaseSetEncTypes, []CryptoKeyType{CryptoMLKEM1024X25519})
	specs, _, err = networkSpecs(NewRouterConfig(explicitPublic))
	if err != nil {
		t.Fatalf("networkSpecs(explicitPublic): %v", err)
	}
	if got := specs[0].Operating.Router.LeaseSetEncTypes; len(got) != 1 || got[0] != 7 {
		t.Fatalf("explicitPublic operating LeaseSetEncTypes = %v, want [7]", got)
	}

	// Empty WithLeaseSetEncTypes clears explicit override and defers to profile default.
	cleared := IVNPNetwork(WithLeaseSetEncTypes())
	if len(cleared.LeaseSetEncTypes) != 0 {
		t.Fatalf("IVNPNetwork(WithLeaseSetEncTypes()) = %v, want empty", cleared.LeaseSetEncTypes)
	}
	specs, _, err = networkSpecs(NewRouterConfig(cleared))
	if err != nil {
		t.Fatalf("networkSpecs(cleared): %v", err)
	}
	if got := specs[0].Operating.Router.LeaseSetEncTypes; len(got) != 2 || got[0] != 7 || got[1] != 6 {
		t.Fatalf("cleared dedicated operating LeaseSetEncTypes = %v, want [7 6]", got)
	}

	// RouterConfig.With must deep-copy LeaseSetEncTypes without aliasing.
	baseCfg := NewRouterConfig(IVNPNetwork())
	derivedCfg := baseCfg.With(WithNetwork(NetworkNameIVNP, WithLeaseSetEncTypes(CryptoMLKEM768X25519, CryptoX25519)))
	assertTypes(t, "baseCfg", baseCfg.Networks[0].LeaseSetEncTypes, wantPQ)
	assertTypes(t, "derivedCfg", derivedCfg.Networks[0].LeaseSetEncTypes, []CryptoKeyType{CryptoMLKEM768X25519, CryptoX25519})

	// Dual-homed IVNPRouterConfig splits ivnp_net [7, 6] vs i2p empty (public {6, 4}).
	dual := IVNPRouterConfig()
	assertTypes(t, "IVNPRouterConfig.ivnp_net", dual.Networks[0].LeaseSetEncTypes, wantPQ)
	if len(dual.Networks[1].LeaseSetEncTypes) != 0 {
		t.Fatalf("IVNPRouterConfig.i2p LeaseSetEncTypes = %v, want empty", dual.Networks[1].LeaseSetEncTypes)
	}

	// Validation rejects duplicates, unsupported types, and >3 entries.
	for _, bad := range [][]CryptoKeyType{
		{CryptoMLKEM1024X25519, CryptoMLKEM1024X25519},
		{CryptoKeyType(5)},
		{CryptoMLKEM1024X25519, CryptoMLKEM768X25519, CryptoX25519, CryptoMLKEM1024X25519},
	} {
		badNet := IVNPNetwork(WithLeaseSetEncTypes(bad...))
		if _, _, err := networkSpecs(NewRouterConfig(badNet)); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("networkSpecs(bad=%v) err = %v, want ErrInvalidConfig", bad, err)
		}
	}
}
