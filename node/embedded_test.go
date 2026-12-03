package node

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/simnet"
	"gosuda.org/ivnp/state"
)

type embeddedSocketRuntime struct {
	host *simnet.Host
}

func (s *embeddedSocketRuntime) ListenStream(_ context.Context, endpoint dataplane.RouterEndpoint) (net.Listener, error) {
	addr, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		return nil, err
	}
	return s.host.ListenTCP(netip.AddrPortFrom(s.host.Addr(), addr.Port()))
}

func (s *embeddedSocketRuntime) DialStream(ctx context.Context, endpoint dataplane.RouterEndpoint) (net.Conn, error) {
	addr, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		return nil, err
	}
	return s.host.DialTCP(ctx, addr)
}

func (s *embeddedSocketRuntime) ListenUDP(_ context.Context, endpoint dataplane.RouterEndpoint) (dataplane.RouterUDPSocket, error) {
	addr, err := netip.ParseAddrPort(endpoint.Address)
	if err != nil {
		return nil, err
	}
	return s.host.ListenUDP(netip.AddrPortFrom(s.host.Addr(), addr.Port()))
}

func newSimNetwork(t *testing.T) *simnet.Network {
	t.Helper()
	network := simnet.NewNetwork(simnet.Config{})
	t.Cleanup(func() { _ = network.Close() })
	return network
}

func embeddedTestConfiguration(t *testing.T, network *simnet.Network, name string) (state.ConfigurationOperating, controlplane.ControllerOptions) {
	t.Helper()
	host := network.Host(name)
	if host == nil {
		t.Fatal("simnet host allocation failed")
	}
	cfg := state.ConfigurationDefaultOperating()
	cfg.DataDir, cfg.StateDir, cfg.StatePath, cfg.KeyPath = "", "", "", ""
	cfg.NTCP2.Enabled, cfg.SSU2.Enabled, cfg.Reseed.Enabled = true, false, false
	endpoint := state.ConfigurationEndpoint{Host: host.Addr().String(), Port: 32768}
	cfg.NTCP2.Bind = endpoint
	cfg.NTCP2.Advertised = endpoint
	cfg.SAM.Enabled, cfg.AddressBook.Enabled = false, false
	return cfg, controlplane.ControllerOptions{SocketRuntime: &embeddedSocketRuntime{host: host}}
}

func TestEmbeddedRouterConstructionContextDoesNotOwnLifetime(t *testing.T) {
	network := newSimNetwork(t)
	cfg, options := embeddedTestConfiguration(t, network, "router")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	router, err := NewEmbeddedRouter(ctx, cfg, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })
	cancel()
	if status := router.Default().Status(); !status.Running {
		t.Fatalf("constructor cancellation stopped router: %+v", status)
	}
	if destinations, err := router.Default().ListDestinations(t.Context()); err != nil || len(destinations) != 0 {
		t.Fatalf("implicit destinations = %v, %v", destinations, err)
	}
	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
	if err := router.WaitReady(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("readiness after Close = %v", err)
	}
}

func TestEmbeddedRouterPersistentIdentityAndExclusiveOwnership(t *testing.T) {
	network := newSimNetwork(t)
	cfg, options := embeddedTestConfiguration(t, network, "router")
	cfg.StateDir = t.TempDir()
	cfg.StatePath = filepath.Join(cfg.StateDir, "router.state")
	cfg.KeyPath = filepath.Join(cfg.StateDir, "router.keys")
	first, err := NewEmbeddedRouter(t.Context(), cfg, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	hash := first.Hash()
	if _, err := NewEmbeddedRouter(t.Context(), cfg, options); !errors.Is(err, controlplane.ErrStateConflict) {
		t.Fatalf("concurrent persistent owner = %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := NewEmbeddedRouter(t.Context(), cfg, options)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if second.Hash() != hash {
		t.Fatal("persistent restart changed router identity")
	}
}

func TestEmbeddedRouterRejectsNamedStateWithoutChangingIdentity(t *testing.T) {
	network := newSimNetwork(t)
	cfg, options := embeddedTestConfiguration(t, network, "router")
	cfg.StateDir = t.TempDir()
	cfg.StatePath = filepath.Join(cfg.StateDir, "router.state")
	cfg.KeyPath = filepath.Join(cfg.StateDir, "router.keys")
	store, err := state.SecureStateNewStore(cfg.StatePath, cfg.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	bundle, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.ReleaseSensitive()
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	private := make([]byte, local.PrivateEncodedLen())
	n, err := local.MarshalPrivateTo(private)
	if err != nil {
		t.Fatal(err)
	}
	bundle.DestinationPrivate["service"] = private[:n]
	if err := store.Save(bundle); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEmbeddedRouter(t.Context(), cfg, options); !errors.Is(err, controlplane.ErrStateConflict) {
		t.Fatalf("named state admission = %v", err)
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.ReleaseSensitive()
	if loaded.Router.Hash != bundle.Router.Hash || len(loaded.DestinationPrivate) != 1 {
		t.Fatal("rejected open changed named state")
	}
}

func TestEmbeddedRouterExportAndImportRouterInfo(t *testing.T) {
	ctx := t.Context()
	network := newSimNetwork(t)
	cfgA, optionsA := embeddedTestConfiguration(t, network, "a")
	routerA, err := NewEmbeddedRouter(ctx, cfgA, optionsA)
	if err != nil {
		t.Fatal(err)
	}
	defer routerA.Close()

	cfgB, optionsB := embeddedTestConfiguration(t, network, "b")
	routerB, err := NewEmbeddedRouter(ctx, cfgB, optionsB)
	if err != nil {
		t.Fatal(err)
	}
	defer routerB.Close()

	rawA, err := routerA.ExportLocalRouterInfo("")
	if err != nil || len(rawA) == 0 {
		t.Fatalf("ExportLocalRouterInfo failed: %v", err)
	}

	hashA, err := routerB.ImportRouterInfo(ctx, "", rawA)
	if err != nil {
		t.Fatalf("ImportRouterInfo failed: %v", err)
	}
	if hashA != routerA.Hash() {
		t.Fatalf("imported hash = %v, want %v", hashA, routerA.Hash())
	}

	peerWire, ok := routerB.ExportPeerRouterInfo("", hashA)
	if !ok || len(peerWire) == 0 {
		t.Fatal("ExportPeerRouterInfo could not find newly imported peer")
	}
}

// TestExampleExportAndImportRouterInfoPeering demonstrates how two nodes in a private
// network exchange signed RouterInfo wire bytes without public reseed servers.
func TestExampleExportAndImportRouterInfoPeering(t *testing.T) {
	t.Skip("Demonstrative example showing manual peer exchange across private networks without reseed")

	ctx := context.Background()

	// 1. Node A boots on a dedicated private network (e.g. netId 77) without reseed endpoints.
	var routerA *EmbeddedRouter
	// routerA, _ = NewEmbeddedRouter(ctx, privateNetConfig, options)
	// defer routerA.Close()

	// 2. Node A exports its self-signed RouterInfo wire bytes.
	exportedRouterInfo, err := routerA.ExportLocalRouterInfo("corp-mesh")
	if err != nil {
		t.Fatalf("failed to export local router info: %v", err)
	}

	// 3. Node A publishes exportedRouterInfo to an out-of-band discovery service
	// (such as etcd, Consul, Kubernetes ConfigMap, or a management RPC).
	// outOfBandStore.Put("peers/node-a", exportedRouterInfo)

	// 4. Node B boots on the same private network (netId 77).
	var routerB *EmbeddedRouter
	// routerB, _ = NewEmbeddedRouter(ctx, privateNetConfig, options)
	// defer routerB.Close()

	// 5. Node B fetches Node A's wire bytes from the discovery service and imports it.
	// nodeABytes := outOfBandStore.Get("peers/node-a")
	peerHash, err := routerB.ImportRouterInfo(ctx, "corp-mesh", exportedRouterInfo)
	if err != nil {
		t.Fatalf("failed to import peer router info: %v", err)
	}

	// 6. Node B now has Node A in its NetDB, allowing outbound dials to Node A's destinations.
	t.Logf("Successfully imported peer into corp-mesh NetDB with router hash: %s", peerHash)
}

func TestEmbeddedRouterConcurrentNewDestinationDomainAsyncAndClose(t *testing.T) {
	ctx := t.Context()
	for range 4 {
		network := newSimNetwork(t)
		cfgA, optsA := embeddedTestConfiguration(t, network, "domA")
		cfgA.Network.ID = 101
		cfgA.Network.Profile = state.ConfigurationNetworkProfileDirect
		cfgB, optsB := embeddedTestConfiguration(t, network, "domB")
		cfgB.Network.ID = 102
		cfgB.Network.Profile = state.ConfigurationNetworkProfileDirect

		router, err := NewEmbeddedRouterNetworks(ctx, []NetworkSpec{
			{Name: "netA", Operating: cfgA, Options: optsA},
			{Name: "netB", Operating: cfgB, Options: optsB},
		}, "netA")
		if err != nil {
			t.Fatalf("NewEmbeddedRouterNetworks: %v", err)
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 3 {
			wg.Go(func() {
				local, genErr := foundation.GenerateLegacyLocalDestination()
				if genErr != nil {
					return
				}
				defer local.ReleaseSensitive()
				<-start
				ep, createErr := router.NewDestinationDomainAsync(
					ctx,
					"mesh",
					[]string{"netA", "netB"},
					map[string]destination.DestinationSpec{"netA": {}, "netB": {}},
					local,
					nil,
				)
				if createErr == nil && ep != nil {
					_ = ep.Close()
				}
			})
		}
		wg.Go(func() {
			<-start
			if closeErr := router.Close(); closeErr != nil {
				t.Errorf("router.Close: %v", closeErr)
			}
		})
		close(start)
		wg.Wait()

		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		_, err = router.NewDestinationDomainAsync(
			ctx,
			"mesh-after-close",
			[]string{"netA", "netB"},
			map[string]destination.DestinationSpec{"netA": {}, "netB": {}},
			local,
			nil,
		)
		local.ReleaseSensitive()
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("NewDestinationDomainAsync after Close err = %v, want net.ErrClosed", err)
		}
	}
}

func TestEmbeddedRouterUnknownNetworkWrapsErrUnknownNetwork(t *testing.T) {
	ctx := t.Context()
	network := newSimNetwork(t)
	cfg, options := embeddedTestConfiguration(t, network, "unknown-net")
	router, err := NewEmbeddedRouter(ctx, cfg, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	if _, err := router.ExportLocalRouterInfo("missing"); !errors.Is(err, ErrUnknownNetwork) {
		t.Fatalf("ExportLocalRouterInfo(missing) err = %v, want ErrUnknownNetwork", err)
	}
	if _, err := router.ImportRouterInfo(ctx, "missing", nil); !errors.Is(err, ErrUnknownNetwork) {
		t.Fatalf("ImportRouterInfo(missing) err = %v, want ErrUnknownNetwork", err)
	}
	if _, err := router.MetricsSnapshot("missing"); !errors.Is(err, ErrUnknownNetwork) {
		t.Fatalf("MetricsSnapshot(missing) err = %v, want ErrUnknownNetwork", err)
	}
	if err := router.WaitReadyNetwork(ctx, "missing"); !errors.Is(err, ErrUnknownNetwork) {
		t.Fatalf("WaitReadyNetwork(missing) err = %v, want ErrUnknownNetwork", err)
	}
	if _, err := router.NewDestinationAsyncOn(ctx, "missing", destination.DestinationSpec{}); !errors.Is(err, ErrUnknownNetwork) {
		t.Fatalf("NewDestinationAsyncOn(missing) err = %v, want ErrUnknownNetwork", err)
	}
}

type nonComparableSocketRuntime struct {
	hook func()
}

func (nonComparableSocketRuntime) ListenStream(context.Context, dataplane.RouterEndpoint) (net.Listener, error) {
	return nil, net.ErrClosed
}
func (nonComparableSocketRuntime) DialStream(context.Context, dataplane.RouterEndpoint) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (nonComparableSocketRuntime) ListenUDP(context.Context, dataplane.RouterEndpoint) (dataplane.RouterUDPSocket, error) {
	return nil, net.ErrClosed
}

func TestPrepareSharedPortSpecsNonComparableSocketRuntime(t *testing.T) {
	op := state.ConfigurationDefaultOperating()
	op.NTCP2.Enabled = true
	op.NTCP2.SharePort = true
	op.NTCP2.ShareGroup = "shared-tcp"
	rt := nonComparableSocketRuntime{hook: func() {}}
	specs := []NetworkSpec{
		{Name: "netA", Operating: op, Options: controlplane.ControllerOptions{SocketRuntime: rt}},
		{Name: "netB", Operating: op, Options: controlplane.ControllerOptions{SocketRuntime: rt}},
	}
	out := prepareSharedPortSpecs(specs)
	if len(out) != 2 {
		t.Fatalf("prepareSharedPortSpecs len = %d, want 2", len(out))
	}
}

func TestSeedSharedVeilControllersPerNodeEntropyAndMixedDualStack(t *testing.T) {
	makeVeilSpec := func(name string, netID uint32, withVQUIC bool, mux dataplane.RouterSocketRuntime) NetworkSpec {
		op := state.ConfigurationDefaultOperating()
		op.DataDir, op.StateDir, op.StatePath, op.KeyPath = "", "", "", ""
		op.Network.ID = netID
		op.Network.Profile = state.ConfigurationNetworkProfileDedicated
		op.Reseed.Enabled = false
		op.SAM.Enabled, op.AddressBook.Enabled = false, false
		op.NTCP2.Enabled = false
		op.SSU2.Enabled = false
		op.VTLS.Enabled = true
		op.VTLS.Bind = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
		op.VTLS.Advertised = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
		op.VQUIC.Enabled = withVQUIC
		if withVQUIC {
			op.VQUIC.Bind = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
			op.VQUIC.Advertised = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
		}
		return NetworkSpec{
			Name:      name,
			Operating: op,
			Options:   controlplane.ControllerOptions{SocketRuntime: mux},
		}
	}

	// Pre-injected SharedPortMux without SharePort=true must still unify seeds
	// and set VeilPreferDualStack across mixed VTLS+VQUIC and VTLS-only siblings.
	runPair := func() ([32]byte, [32]byte) {
		mux := dataplane.RouterNewSharedPortMux(nil)
		specs := []NetworkSpec{
			makeVeilSpec("ivnp_net", 105, true, mux),
			makeVeilSpec("ivnp_tcp", 106, false, mux),
		}
		effective := prepareSharedPortSpecs(specs)
		controllers := make([]*controlplane.Controller, len(effective))
		errs := make([]error, len(effective))
		if err := seedSharedVeilControllers(effective, controllers, errs); err != nil {
			t.Fatalf("seedSharedVeilControllers: %v", err)
		}
		defer func() {
			for _, c := range controllers {
				if c != nil {
					_ = c.Close()
				}
			}
		}()
		if !effective[0].Options.VeilPreferDualStack || !effective[1].Options.VeilPreferDualStack {
			t.Fatalf("VeilPreferDualStack not set on mixed VTLS+VQUIC/VTLS-only shared mux: %t, %t",
				effective[0].Options.VeilPreferDualStack, effective[1].Options.VeilPreferDualStack)
		}
		if effective[0].Options.VeilNodeSeed == ([32]byte{}) || effective[0].Options.VeilNodeSeed != effective[1].Options.VeilNodeSeed {
			t.Fatalf("shared VeilNodeSeed mismatch: %x vs %x",
				effective[0].Options.VeilNodeSeed, effective[1].Options.VeilNodeSeed)
		}
		return effective[0].Options.VeilNodeSeed, controllers[0].VeilNodeSeed()
	}

	seedA, primarySeedA := runPair()
	seedB, _ := runPair()
	if seedA != primarySeedA {
		t.Fatalf("shared seed %x != primary controller seed %x", seedA, primarySeedA)
	}
	if seedA == seedB {
		t.Fatalf("two independent routers collided on identical VeilNodeSeed %x", seedA)
	}
}
