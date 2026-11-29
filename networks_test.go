package ivnp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/interfaces/destination"
)

func TestNetworkPlanLegacyDefaults(t *testing.T) {
	networks, def, err := networkPlan(DefaultRouterConfig())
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

func TestNetworkPlanRejectsLegacyMixing(t *testing.T) {
	cfg := RouterConfig{
		NetworkID: 2, // legacy field set alongside Networks
		Networks:  []NetworkConfig{DefaultI2PNetwork()},
		Limits:    DefaultRouterConfig().Limits,
	}
	if _, _, err := networkPlan(cfg); err == nil {
		t.Fatal("legacy fields combined with Networks were accepted")
	}
}

func TestNetworkPlanEntryRules(t *testing.T) {
	// An entry with an empty name is rejected.
	bad := DefaultI2PNetwork()
	bad.Name = ""
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with an empty name was accepted")
	}

	// A name outside [a-zA-Z0-9_] collides with the protocol suffix grammar.
	bad = DefaultI2PNetwork()
	bad.Name = "corp-net"
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with a hyphenated name was accepted")
	}

	// Non-ASCII digits must not be accepted under [a-zA-Z0-9_].
	bad = DefaultI2PNetwork()
	bad.Name = "corp\u0663" // Arabic-Indic digit 3
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with non-ASCII digit was accepted")
	}

	// A custom public-network name is valid.
	custom := DefaultI2PNetwork()
	custom.Name = "main"
	networks, def, err := networkPlan(RouterConfig{Networks: []NetworkConfig{custom}})
	if err != nil || def != "main" || networks[0].Name != "main" {
		t.Fatalf("custom named entry failed: %v def=%q", err, def)
	}

	// A zero or out-of-range network id.
	bad = DefaultI2PNetwork()
	bad.NetworkID = 0
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with netId 0 was accepted")
	}
	bad = DefaultI2PNetwork()
	bad.NetworkID = 256
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry with netId 256 was accepted")
	}

	// Duplicate network ids.
	two := DefaultI2PNetwork()
	two.Name = "other"
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{DefaultI2PNetwork(), two}}); err == nil {
		t.Fatal("duplicate netIds were accepted")
	}

	// No enabled transport.
	bad = DefaultI2PNetwork()
	bad.NTCP2, bad.SSU2 = TransportConfig{}, TransportConfig{}
	if _, _, err := networkPlan(RouterConfig{Networks: []NetworkConfig{bad}}); err == nil {
		t.Fatal("entry without transports was accepted")
	}

	// An out-of-range participation value.
	bad = DefaultI2PNetwork()
	bad.Participation = PublicParticipation(99)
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
		participation PublicParticipation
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
		cfg := DefaultRouterConfig()
		cfg.NetworkID, cfg.NTCP2, cfg.SSU2 = 0, TransportConfig{}, TransportConfig{}
		cfg.Bootstrap, cfg.Exploratory = BootstrapConfig{}, TunnelPoolConfig{}
		native := DefaultI2PNetwork()
		native.Participation = test.participation
		cfg.Networks = []NetworkConfig{native}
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
	cfg := DefaultRouterConfig()
	cfg.SetNetworks(DefaultI2PNetwork(), NewNetwork("corp", 77))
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
	cfg := DefaultRouterConfig()
	dir := t.TempDir()
	cfg.Persistence = DefaultPersistenceConfig(dir)
	cfg.SetNetworks(DefaultI2PNetwork(), NewNetwork("corp", 77))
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
	cfg := DefaultRouterConfig()
	corp := NewNetwork("corp", 77)
	corp.AdmitPeer = AdmitPeers()
	cfg.SetNetworks(DefaultI2PNetwork(), corp)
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

func TestBootstrapEmpty(t *testing.T) {
	if !bootstrapEmpty(BootstrapConfig{}) {
		t.Fatal("zero bootstrap reported non-empty")
	}
	b := BootstrapConfig{RouterInfos: [][]byte{{1}}}
	if bootstrapEmpty(b) {
		t.Fatal("RouterInfos-only bootstrap reported empty")
	}
	b = BootstrapConfig{ReseedTimeout: time.Second}
	if bootstrapEmpty(b) {
		t.Fatal("ReseedTimeout-only bootstrap reported empty")
	}
}

func TestResolveDefaultNetwork(t *testing.T) {
	native := DefaultI2PNetwork()
	corp := NewNetwork("corp", 77)

	// The public context is preferred when present.
	def, err := resolveDefaultNetwork(RouterConfig{}, []NetworkConfig{corp, native})
	if err != nil || def != "i2p" {
		t.Fatalf("dual-stack default = %q, err = %v", def, err)
	}

	// Without a netId-2 entry the first entry wins.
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

func TestConnectionNetwork(t *testing.T) {
	c1 := &streamConn{netName: "corp-mesh"}
	if got := ConnectionNetwork(c1); got != "corp-mesh" {
		t.Fatalf("ConnectionNetwork = %q, want corp-mesh", got)
	}

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()
	if got := ConnectionNetwork(pipeA); got != "" {
		t.Fatalf("ConnectionNetwork on plain net.Conn = %q, want empty", got)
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
}

func TestNetworkPresetsAndOptions(t *testing.T) {
	bind := netip.MustParseAddrPort("127.0.0.1:19100")
	adv := netip.MustParseAddrPort("192.0.2.50:19100")
	dedicated := NewDedicatedNetwork(
		"dedicated",
		42,
		WithListenAddress(bind, bind),
		WithAdvertisedAddress(adv, adv),
		WithPeerSeeds([]byte{1, 2, 3}),
		WithNetDBConfig(NetDBConfig{MinRouters: 3}),
		WithTunnelTiming(3*time.Second, 2*time.Second, 3),
		WithIPRestriction(1),
	)
	direct := NewDirectNetwork("direct", 88)

	cfg := DefaultRouterConfig()
	cfg.SetNetworks(dedicated, direct)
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
			WithListenAddress(loopback, loopback),
			WithAdvertisedAddress(loopback, loopback),
			WithBucketSubnetQuota(0),
		),
		NewDedicatedNetwork("corp", 78,
			WithListenAddress(loopback, loopback),
			WithAdvertisedAddress(loopback, loopback),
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

	// Default NewRouterConfig() with no args produces a valid public i2p router config.
	if _, defPublic, err := networkSpecs(NewRouterConfig()); err != nil || defPublic != "i2p" {
		t.Fatalf("NewRouterConfig() = def %q err %v", defPublic, err)
	}

	// Public profile must continue rejecting loopback Advertised addresses.
	pub := DefaultI2PNetwork()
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
		t.Fatal("NewClientNetwork on netId=2 accepted zero-hop outbound without WithAllowZeroHopOnPublic")
	}
	if _, _, err := networkSpecs(NewRouterConfig(NewClientNetwork("i2p", NetworkIDPublicI2P, WithAllowZeroHopOnPublic()))); err != nil {
		t.Fatalf("NewClientNetwork on netId=2 with WithAllowZeroHopOnPublic failed: %v", err)
	}

	// WithListenAddress must clear OutboundOnly set by NewClientNetwork.
	specs, _, err := networkSpecs(NewRouterConfig(NewClientNetwork("lan", 77, WithListenAddress(loopback, loopback))))
	if err != nil {
		t.Fatalf("NewClientNetwork with WithListenAddress failed: %v", err)
	}
	if specs[0].Operating.NTCP2.OutboundOnly || specs[0].Operating.SSU2.OutboundOnly {
		t.Fatalf("WithListenAddress left OutboundOnly set: ntcp2=%+v ssu2=%+v", specs[0].Operating.NTCP2, specs[0].Operating.SSU2)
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
}

func TestBandwidthLimitConfigAndLowering(t *testing.T) {
	specs, _, err := networkSpecs(DefaultIVNPRouterConfig())
	if err != nil {
		t.Fatalf("networkSpecs(DefaultIVNPRouterConfig): %v", err)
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

	cappedSpecs, _, err := networkSpecs(NewRouterConfig(DefaultIVNPNetwork(WithDestinationBandwidth(8<<20, 0))))
	if err != nil {
		t.Fatalf("WithDestinationBandwidth failed: %v", err)
	}
	if cappedSpecs[0].Operating.Tunnel.DisableBandwidthLimit || cappedSpecs[0].Operating.Tunnel.BandwidthRateBytesPerSecond != 8<<20 || cappedSpecs[0].Operating.Tunnel.BandwidthBurstBytes != 16<<20 {
		t.Fatalf("capped ivnp_net bandwidth = %+v", cappedSpecs[0].Operating.Tunnel)
	}

	if _, _, err := networkSpecs(NewRouterConfig(DefaultIVNPNetwork(func(c *NetworkConfig) {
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
