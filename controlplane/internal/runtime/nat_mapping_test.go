package noderuntime

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/controlplane/internal/nat/natpmp"
	"gosuda.org/ivnp/controlplane/internal/nat/upnp"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/state"
)

type fakeNATPMPClient struct {
	mu sync.Mutex
	// +checklocks:mu
	gateway netip.Addr
	// +checklocks:mu
	public netip.Addr
	// +checklocks:mu
	publicErr error
	// +checklocks:mu
	mapErr error
	// +checklocks:mu
	external uint16
	// +checklocks:mu
	lifetime time.Duration
	// +checklocks:mu
	requests []natpmp.MappingRequest
	// +checklocks:mu
	unmapCalls int
	// +checklocks:mu
	publicCalls chan int
	// +checklocks:mu
	publicCallsCount int
	// +checklocks:mu
	events *[]string
}

func (f *fakeNATPMPClient) PublicAddress(context.Context) (natpmp.PublicAddress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.events != nil {
		*f.events = append(*f.events, "natpmp-public")
	}
	f.publicCallsCount++
	if f.publicCalls != nil {
		select {
		case f.publicCalls <- f.publicCallsCount:
		default:
		}
	}
	return natpmp.PublicAddress{Address: f.public}, f.publicErr
}

func (f *fakeNATPMPClient) Map(_ context.Context, request natpmp.MappingRequest) (natpmp.Mapping, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.events != nil {
		*f.events = append(*f.events, "natpmp-map")
	}
	f.requests = append(f.requests, request)
	if f.mapErr != nil {
		return natpmp.Mapping{}, f.mapErr
	}
	external := f.external

	external = cmp.Or(external, request.ExternalPort)

	return natpmp.Mapping{Gateway: f.gateway, Protocol: request.Protocol, InternalPort: request.InternalPort, ExternalPort: external, Lifetime: f.lifetime}, nil
}

func (f *fakeNATPMPClient) Unmap(context.Context, natpmp.Mapping) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unmapCalls++
	return nil
}

type fakeUPnPClient struct {
	events            *[]string
	discoverErr       error
	responses         []upnp.DiscoveryResponse
	gateway           upnp.Gateway
	public            netip.Addr
	mapping           upnp.PortMapping
	addCalls          int
	deleteCalls       int
	discoverCalls     int
	describedLocation *url.URL
}

func (f *fakeUPnPClient) Discover(context.Context) ([]upnp.DiscoveryResponse, error) {
	f.discoverCalls++
	if f.events != nil {
		*f.events = append(*f.events, "upnp-discover")
	}
	return f.responses, f.discoverErr
}
func (f *fakeUPnPClient) Describe(_ context.Context, location *url.URL) (upnp.Gateway, error) {
	f.describedLocation = location
	return f.gateway, nil
}
func (f *fakeUPnPClient) ExternalAddress(context.Context, upnp.Gateway) (netip.Addr, error) {
	return f.public, nil
}
func (f *fakeUPnPClient) AddPortMapping(_ context.Context, _ upnp.Gateway, mapping upnp.PortMapping) error {
	f.mapping = mapping
	f.addCalls++
	return nil
}
func (f *fakeUPnPClient) DeletePortMapping(context.Context, upnp.Gateway, string, uint16, string) error {
	f.deleteCalls++
	return nil
}

func TestDaemonRemainsRunningWhenInitialMappingFailsAndRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := daemonTestConfig(t)
		cfg.NTCP2 = state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "0.0.0.0"}, MaxSessions: 4}
		cfg.NAT.NATPMPEndpoint = netip.MustParseAddrPort("10.2.0.1:5351")
		calls := make(chan int, 4)
		natClient := &fakeNATPMPClient{publicErr: errors.New("NAT-PMP unavailable"), publicCalls: calls}
		upnpClient := &fakeUPnPClient{discoverErr: errors.New("UPnP unavailable")}
		waited := make(chan time.Duration, 2)
		var waitMu sync.Mutex
		waitCalls := 0
		virtualWait := func(ctx context.Context, delay time.Duration) bool {
			waited <- delay
			waitMu.Lock()
			waitCalls++
			first := waitCalls == 1
			waitMu.Unlock()
			if first {
				return true
			}
			<-ctx.Done()
			return false
		}
		d, err := NewController(cfg, ControllerOptions{
			SocketRuntime: newSimSocketRuntime(t),
			Logger:        discardNATLogger(),
			NAT: testNATRuntime{
				newNATPMP: func(netip.AddrPort) natPMPClient { return natClient },
				upnp:      upnpClient,
				prefixes: func() ([]netip.Prefix, error) {
					return []netip.Prefix{netip.MustParsePrefix("10.2.0.2/32")}, nil
				},
				route: func(context.Context, string, uint16) (netip.Addr, error) {
					return netip.MustParseAddr("10.2.0.2"), nil
				},
				wait: virtualWait,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = d.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !d.Status().Running {
			t.Fatal("daemon stopped after both automatic mappers failed")
		}
		synctest.Wait()
		for want := 1; want <= 2; want++ {
			select {
			case got := <-calls:
				if got != want {
					t.Fatalf("NAT-PMP attempt = %d, want %d", got, want)
				}
			default:
				t.Fatalf("NAT-PMP attempt %d was not observed", want)
			}
		}
		for range 2 {
			select {
			case delay := <-waited:
				if delay != 30*time.Second {
					t.Fatalf("mapping retry delay = %s, want 30s", delay)
				}
			default:
				t.Fatal("default 30-second retry was not scheduled")
			}
		}
		if upnpClient.addCalls != 0 {
			t.Fatal("UPnP mapping was added despite discovery failure")
		}
		if err = d.Close(); err != nil {
			t.Fatal(err)
		}
		if err = d.Wait(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAutomaticMappingUsesNATPMPFirstAndObservedLease(t *testing.T) {
	local := newNATMappingTestLocal(t)
	base := staticAddressPublisher{{Transport: "NTCP2", Options: []router.MappingOption{{Key: "v", Value: "2"}}}}
	publisher := newNATMappingPublisher(base, autoTransportConfig{enabled: true, automatic: true}, autoTransportConfig{}, netip.AddrPort{}, "", local, discardNATLogger()).(*natMappingPublisher)
	client := &fakeNATPMPClient{gateway: netip.MustParseAddr("10.2.0.1"), public: netip.MustParseAddr("198.51.100.20"), external: 42832, lifetime: time.Minute}
	fallback := &fakeUPnPClient{discoverErr: errors.New("UPnP must not run after NAT-PMP succeeds")}
	publisher.prefixes = func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("10.2.0.2/32")}, nil }
	publisher.route = func(context.Context, string, uint16) (netip.Addr, error) { return netip.MustParseAddr("10.2.0.2"), nil }
	publisher.newNATPMP = func(endpoint netip.AddrPort) natPMPClient {
		if endpoint != netip.MustParseAddrPort("10.2.0.1:5351") {
			t.Fatalf("first NAT-PMP endpoint = %s", endpoint)
		}
		return client
	}
	publisher.upnp = fallback

	listener, err := newSimSocketRuntime(t).ListenStream(t.Context(), dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addresses, err := publisher.AddressesForSockets(context.Background(), listener, nil)
	if err != nil {
		t.Fatal(err)
	}
	options := addressOptions(addresses[0])
	if options["host"] != "198.51.100.20" || options["port"] != "42832" {
		t.Fatalf("mapped address options = %#v", options)
	}
	client.mu.Lock()
	request := client.requests[0]
	client.lifetime = 30 * time.Second
	client.mu.Unlock()
	if request.ExternalPort != 0 || request.InternalPort == 0 || request.Lifetime != 2*time.Minute || request.Protocol != natpmp.TCP {
		t.Fatalf("initial NAT-PMP request = %#v", request)
	}
	publisher.mu.Lock()
	active := publisher.active[0]
	publisher.mu.Unlock()
	renewed, err := publisher.renew(context.Background(), active)
	if err != nil {
		t.Fatal(err)
	}
	if renewed.lifetime != 30*time.Second || adaptiveRenewDelay(renewed.lifetime) != 20*time.Second {
		t.Fatalf("observed renewal lease = %s, delay = %s", renewed.lifetime, adaptiveRenewDelay(renewed.lifetime))
	}
	if fallback.addCalls != 0 {
		t.Fatal("UPnP ran despite successful NAT-PMP mapping")
	}
	if err = publisher.Close(); err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	unmaps := client.unmapCalls
	client.mu.Unlock()
	if unmaps != 1 {
		t.Fatalf("NAT-PMP unmap calls = %d", unmaps)
	}
}

func TestAutomaticMappingFallsBackToUPnP(t *testing.T) {
	local := newNATMappingTestLocal(t)
	base := staticAddressPublisher{{Transport: "NTCP2"}}
	publisher := newNATMappingPublisher(base, autoTransportConfig{enabled: true, automatic: true}, autoTransportConfig{}, netip.AddrPort{}, "", local, discardNATLogger()).(*natMappingPublisher)
	events := make([]string, 0, 2)
	natClient := &fakeNATPMPClient{publicErr: errors.New("no NAT-PMP response"), events: &events}
	location, _ := url.Parse("http://192.168.1.1/igd.xml")
	control, _ := url.Parse("http://192.168.1.1/control")
	upnpClient := &fakeUPnPClient{
		events: &events, responses: []upnp.DiscoveryResponse{{Location: location}},
		gateway: upnp.Gateway{ControlURL: control, ServiceType: "urn:schemas-upnp-org:service:WANIPConnection:2"},
		public:  netip.MustParseAddr("198.51.100.30"),
	}
	publisher.prefixes = func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("10.2.0.2/32")}, nil }
	publisher.route = func(_ context.Context, host string, _ uint16) (netip.Addr, error) {
		if host == "10.2.0.1" {
			return netip.MustParseAddr("10.2.0.2"), nil
		}
		return netip.MustParseAddr("192.168.1.20"), nil
	}
	publisher.newNATPMP = func(netip.AddrPort) natPMPClient { return natClient }
	publisher.upnp = upnpClient

	listener, err := newSimSocketRuntime(t).ListenStream(t.Context(), dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addresses, err := publisher.AddressesForSockets(context.Background(), listener, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 || events[0] != "natpmp-public" || events[1] != "upnp-discover" {
		t.Fatalf("mapping attempt order = %#v", events)
	}
	options := addressOptions(addresses[0])
	if options["host"] != "198.51.100.30" || options["port"] == "" || upnpClient.addCalls != 1 {
		t.Fatalf("UPnP mapping = options %#v, calls %d", options, upnpClient.addCalls)
	}
	if upnpClient.mapping.ExternalPort != upnpClient.mapping.InternalPort || upnpClient.mapping.LeaseDuration != 120 {
		t.Fatalf("UPnP mapping request = %#v", upnpClient.mapping)
	}
	if err = publisher.Close(); err != nil {
		t.Fatal(err)
	}
	if upnpClient.deleteCalls != 1 {
		t.Fatalf("UPnP delete calls = %d", upnpClient.deleteCalls)
	}
}

func TestExplicitNATPMPEndpointBypassesGatewayDiscovery(t *testing.T) {
	local := newNATMappingTestLocal(t)
	endpoint := netip.MustParseAddrPort("10.9.0.1:6000")
	publisher := newNATMappingPublisher(
		staticAddressPublisher{{Transport: "NTCP2"}},
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{},
		endpoint,
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)
	publisher.prefixes = func() ([]netip.Prefix, error) {
		t.Fatal("interface discovery ran for an explicit NAT-PMP endpoint")
		return nil, nil
	}
	publisher.route = func(_ context.Context, host string, port uint16) (netip.Addr, error) {
		if host != "10.9.0.1" || port != 6000 {
			t.Fatalf("routed explicit endpoint = %s:%d", host, port)
		}
		return netip.MustParseAddr("10.9.0.2"), nil
	}
	client := &fakeNATPMPClient{
		gateway: netip.MustParseAddr("10.9.0.1"), public: netip.MustParseAddr("198.51.100.50"),
		external: 45000, lifetime: time.Minute,
	}
	publisher.newNATPMP = func(got netip.AddrPort) natPMPClient {
		if got != endpoint {
			t.Fatalf("NAT-PMP factory endpoint = %s", got)
		}
		return client
	}
	mapping, err := publisher.attemptNATPMP(context.Background(), natMappingSpec{
		transport: "NTCP2", protocol: "TCP", internalPort: 44000,
		boundAddress: netip.IPv4Unspecified(),
	}, 0)
	if err != nil || mapping.externalPort != 45000 {
		t.Fatalf("explicit NAT-PMP mapping = %#v, %v", mapping, err)
	}
}

func TestExplicitUPnPEndpointBypassesSSDPDiscovery(t *testing.T) {
	local := newNATMappingTestLocal(t)
	const location = "http://192.168.0.1/rootDesc.xml"
	publisher := newNATMappingPublisher(
		staticAddressPublisher{{Transport: "NTCP2"}},
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{},
		netip.AddrPort{},
		location,
		local,
		discardNATLogger(),
	).(*natMappingPublisher)
	control, _ := url.Parse("http://192.168.0.1/control")
	client := &fakeUPnPClient{gateway: upnp.Gateway{ControlURL: control, ServiceType: "urn:schemas-upnp-org:service:WANIPConnection:2"}}
	publisher.upnp = client
	gateway, err := publisher.upnpGateway(context.Background())
	if err != nil || gateway.ControlURL.String() != control.String() {
		t.Fatalf("explicit UPnP gateway = %#v, %v", gateway, err)
	}
	if client.discoverCalls != 0 || client.describedLocation == nil || client.describedLocation.String() != location {
		t.Fatalf("UPnP explicit discovery calls=%d location=%v", client.discoverCalls, client.describedLocation)
	}
}

func TestUnavailableUPnPDiscoveryIsNotRepeated(t *testing.T) {
	local := newNATMappingTestLocal(t)
	publisher := newNATMappingPublisher(
		staticAddressPublisher{{Transport: "NTCP2"}},
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{},
		netip.AddrPort{},
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)
	client := new(fakeUPnPClient)
	publisher.upnp = client
	for range 2 {
		if _, err := publisher.upnpGateway(context.Background()); !errors.Is(err, errUPnPDiscoveryUnavailable) {
			t.Fatalf("unavailable discovery error = %v", err)
		}
	}
	if client.discoverCalls != 1 {
		t.Fatalf("UPnP discovery calls = %d, want one definitive probe", client.discoverCalls)
	}
}

func TestGatewayCandidatesPrioritizePointToPointPeer(t *testing.T) {
	candidates := gatewayCandidates([]netip.Prefix{
		netip.MustParsePrefix("192.168.1.25/24"),
		netip.MustParsePrefix("10.2.0.2/32"),
	})
	if len(candidates) < 2 || candidates[0] != netip.MustParseAddr("10.2.0.1") {
		t.Fatalf("gateway candidates = %v", candidates)
	}
	foundLAN := false
	for _, candidate := range candidates {
		foundLAN = foundLAN || candidate == netip.MustParseAddr("192.168.1.1")
	}
	if !foundLAN {
		t.Fatalf("LAN gateway missing from %v", candidates)
	}
}

func TestAdaptiveRenewDelayUsesGrantedLifetime(t *testing.T) {
	for granted, want := range map[time.Duration]time.Duration{
		60 * time.Second:       40 * time.Second,
		2 * time.Minute:        80 * time.Second,
		500 * time.Millisecond: 250 * time.Millisecond,
		0:                      natRetryInterval,
	} {
		if got := adaptiveRenewDelay(granted); got != want {
			t.Errorf("adaptiveRenewDelay(%s) = %s, want %s", granted, got, want)
		}
	}
}

func TestMappingChangeRepublishesRouterInfo(t *testing.T) {
	local := newNATMappingTestLocal(t)
	base := staticAddressPublisher{{Transport: "NTCP2", Options: []router.MappingOption{{Key: "v", Value: "2"}}}}
	if err := local.ReplaceAddresses([]router.PublishedAddress(base)); err != nil {
		t.Fatal(err)
	}
	local.SetReachability(router.ReachabilityFirewalled)
	if err := local.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := string(local.Snapshot().Bytes())
	publisher := newNATMappingPublisher(base, autoTransportConfig{enabled: true, automatic: true}, autoTransportConfig{}, netip.AddrPort{}, "", local, discardNATLogger()).(*natMappingPublisher)
	publisher.setActive(context.Background(), &activeNATMapping{
		spec:   natMappingSpec{addressIndex: 0, transport: "NTCP2"},
		public: netip.MustParseAddr("198.51.100.40"), externalPort: 42424,
	})
	snapshot := local.Snapshot()
	valid, err := snapshot.Verify()
	if err != nil || !valid {
		t.Fatalf("republished RouterInfo verification = %t, %v", valid, err)
	}
	if string(snapshot.Bytes()) == before {
		t.Fatal("mapping change did not republish RouterInfo")
	}
	options := snapshotTransportOptions(t, snapshot, "NTCP2")
	if options["host"] != "198.51.100.40" || options["port"] != "42424" {
		t.Fatalf("republished options = %#v", options)
	}
}

func snapshotTransportOptions(t *testing.T, info foundation.NetworkDatabaseRouterInfo, transport string) map[string]string {
	t.Helper()
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Fatalf("RouterInfo has no %s address", transport)
		}
		if string(address.TransportStyle) != transport {
			continue
		}
		options := make(map[string]string)
		iterator := address.Options.Iterator()
		for {
			key, value, ok, err := iterator.Next()
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				return options
			}
			options[string(key)] = string(value)
		}
	}
}

func newNATMappingTestLocal(t *testing.T) *router.LocalRouterInfo {
	t.Helper()
	identity, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	local, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{NetworkID: 2, Local: identity, RouterVersion: "nat-mapping-test"})
	if err != nil {
		t.Fatal(err)
	}
	return local
}

func discardNATLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func addressOptions(address router.PublishedAddress) map[string]string {
	options := make(map[string]string, len(address.Options))
	for _, option := range address.Options {
		options[option.Key] = option.Value
	}
	return options
}

type testNATRuntime struct {
	newNATPMP func(netip.AddrPort) natPMPClient
	upnp      upnpClient
	prefixes  func() ([]netip.Prefix, error)
	route     func(context.Context, string, uint16) (netip.Addr, error)
	retry     time.Duration
	wait      func(context.Context, time.Duration) bool
}

func (r testNATRuntime) NewNATPMP(endpoint netip.AddrPort) natPMPClient { return r.newNATPMP(endpoint) }
func (r testNATRuntime) UPnP() upnpClient                               { return r.upnp }
func (r testNATRuntime) Prefixes() ([]netip.Prefix, error)              { return r.prefixes() }
func (r testNATRuntime) Route(ctx context.Context, network string, port uint16) (netip.Addr, error) {
	return r.route(ctx, network, port)
}
func (r testNATRuntime) RetryInterval() time.Duration { return r.retry }
func (r testNATRuntime) Wait(ctx context.Context, delay time.Duration) bool {
	return r.wait(ctx, delay)
}

type blockingNATPMPClient struct {
	fakeNATPMPClient
	blockOnCtx bool
	probed     chan struct{}
}

func (b *blockingNATPMPClient) PublicAddress(ctx context.Context) (natpmp.PublicAddress, error) {
	if b.probed != nil {
		select {
		case b.probed <- struct{}{}:
		default:
		}
	}
	if b.blockOnCtx {
		<-ctx.Done()
		return natpmp.PublicAddress{}, ctx.Err()
	}
	return b.fakeNATPMPClient.PublicAddress(ctx)
}

func TestParallelNATPMPProbingFindsResponsiveGatewayAndCachesFailureAcrossSpecs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := newNATMappingTestLocal(t)
		base := staticAddressPublisher{
			{Transport: "NTCP2", Options: []router.MappingOption{{Key: "v", Value: "2"}}},
			{Transport: "SSU", Options: []router.MappingOption{{Key: "v", Value: "2"}}},
		}
		publisher := newNATMappingPublisher(
			base,
			autoTransportConfig{enabled: true, automatic: true},
			autoTransportConfig{enabled: true, automatic: true},
			netip.AddrPort{},
			"",
			local,
			discardNATLogger(),
		).(*natMappingPublisher)
		publisher.prefixes = func() ([]netip.Prefix, error) {
			return []netip.Prefix{
				netip.MustParsePrefix("10.10.0.2/32"),
				netip.MustParsePrefix("192.168.50.20/24"),
			}, nil
		}
		publisher.route = func(context.Context, string, uint16) (netip.Addr, error) {
			return netip.MustParseAddr("192.168.50.20"), nil
		}
		goodGateway := netip.MustParseAddr("192.168.50.1")
		responsive := &blockingNATPMPClient{
			fakeNATPMPClient: fakeNATPMPClient{
				gateway:  goodGateway,
				public:   netip.MustParseAddr("198.51.100.88"),
				external: 44444,
				lifetime: time.Minute,
			},
		}
		publisher.newNATPMP = func(ep netip.AddrPort) natPMPClient {
			if ep.Addr() == goodGateway {
				return responsive
			}
			return &blockingNATPMPClient{blockOnCtx: true}
		}
		spec := natMappingSpec{transport: "NTCP2", protocol: "TCP", internalPort: 44000, boundAddress: netip.IPv4Unspecified()}
		mapping, err := publisher.attemptNATPMP(context.Background(), spec, 0)
		if err != nil {
			t.Fatalf("parallel attemptNATPMP() error = %v", err)
		}
		if mapping.externalPort != 44444 || mapping.public != netip.MustParseAddr("198.51.100.88") {
			t.Fatalf("unexpected mapping = %#v", mapping)
		}

		// Verify negative NAT-PMP cache avoids re-probing across a second transport
		// spec on the same bound address.
		failing := newNATMappingPublisher(
			base,
			autoTransportConfig{enabled: true, automatic: true},
			autoTransportConfig{enabled: true, automatic: true},
			netip.MustParseAddrPort("10.2.0.1:5351"),
			"",
			local,
			discardNATLogger(),
		).(*natMappingPublisher)
		failing.route = func(context.Context, string, uint16) (netip.Addr, error) {
			return netip.MustParseAddr("10.2.0.2"), nil
		}
		probeClient := &fakeNATPMPClient{publicErr: errors.New("no response")}
		failing.newNATPMP = func(netip.AddrPort) natPMPClient { return probeClient }
		if _, err := failing.attemptNATPMP(context.Background(), spec, 0); err == nil {
			t.Fatal("first failing attemptNATPMP() unexpectedly succeeded")
		}
		specUDP := natMappingSpec{transport: "SSU", protocol: "UDP", internalPort: 44001, boundAddress: netip.IPv4Unspecified()}
		if _, err := failing.attemptNATPMP(context.Background(), specUDP, 0); !errors.Is(err, errNATPMPUnavailable) {
			t.Fatalf("second attemptNATPMP() error = %v, want errNATPMPUnavailable", err)
		}
		probeClient.mu.Lock()
		calls := probeClient.publicCallsCount
		probeClient.mu.Unlock()
		if calls != 1 {
			t.Fatalf("NAT-PMP public probes = %d, want 1 (negative cached for second spec)", calls)
		}

		// Verify a positive PublicAddress probe followed by a per-protocol TCP
		// Map failure does NOT poison the negative cache for the UDP spec.
		partial := newNATMappingPublisher(
			base,
			autoTransportConfig{enabled: true, automatic: true},
			autoTransportConfig{enabled: true, automatic: true},
			netip.MustParseAddrPort("10.2.0.1:5351"),
			"",
			local,
			discardNATLogger(),
		).(*natMappingPublisher)
		partial.route = func(context.Context, string, uint16) (netip.Addr, error) {
			return netip.MustParseAddr("10.2.0.2"), nil
		}
		mapFailClient := &fakeNATPMPClient{
			gateway:  netip.MustParseAddr("10.2.0.1"),
			public:   netip.MustParseAddr("198.51.100.77"),
			mapErr:   errors.New("tcp port refused"),
			external: 44445,
			lifetime: time.Minute,
		}
		partial.newNATPMP = func(netip.AddrPort) natPMPClient { return mapFailClient }
		if _, err := partial.attemptNATPMP(context.Background(), spec, 0); err == nil {
			t.Fatal("first TCP map failure unexpectedly succeeded")
		}
		mapFailClient.mu.Lock()
		mapFailClient.mapErr = nil
		mapFailClient.mu.Unlock()
		udpMapping, err := partial.attemptNATPMP(context.Background(), specUDP, 0)
		if err != nil || udpMapping.externalPort != 44445 {
			t.Fatalf("UDP mapping after TCP Map error = %#v, %v; want port 44445", udpMapping, err)
		}
	})
}

func publishedOptionMap(options []router.MappingOption) map[string]string {
	out := make(map[string]string, len(options))
	for _, option := range options {
		out[option.Key] = option.Value
	}
	return out
}

func TestStaticAddressPublisherPublishesCanonicalSSU2AndUnpublishedCaps(t *testing.T) {
	ntcpKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ssuKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle := state.SecureStateBundle{
		NTCP2StaticPrivate: ntcpKey.Bytes(),
		NTCP2StaticIV:      make([]byte, 16),
		SSU2StaticPrivate:  ssuKey.Bytes(),
		SSU2IntroKey:       make([]byte, 32),
	}

	cases := []struct {
		name      string
		cfg       state.ConfigurationOperating
		wantCaps  string
		wantHost  string
		wantPort  string
		wantStyle string
	}{
		{
			name: "default ipv4 unpublished",
			cfg: state.ConfigurationOperating{
				Network: state.ConfigurationNetwork{IPv4: true},
				NTCP2:   state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "0.0.0.0"}},
				SSU2:    state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "0.0.0.0"}},
			},
			wantCaps:  "4",
			wantStyle: "SSU2",
		},
		{
			name: "dual-stack outbound-only client",
			cfg: state.ConfigurationOperating{
				Network: state.ConfigurationNetwork{IPv4: true, IPv6: true},
				NTCP2:   state.ConfigurationTransport{Enabled: true, OutboundOnly: true},
				SSU2:    state.ConfigurationTransport{Enabled: true, OutboundOnly: true},
			},
			wantCaps:  "46",
			wantStyle: "SSU2",
		},
		{
			name: "ipv6-only unpublished",
			cfg: state.ConfigurationOperating{
				Network: state.ConfigurationNetwork{IPv6: true},
				NTCP2:   state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "::"}},
				SSU2:    state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "::"}},
			},
			wantCaps:  "6",
			wantStyle: "SSU2",
		},
		{
			name: "ipv4 bind restricts dual-stack network to 4",
			cfg: state.ConfigurationOperating{
				Network: state.ConfigurationNetwork{IPv4: true, IPv6: true},
				NTCP2:   state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "0.0.0.0"}},
				SSU2:    state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "0.0.0.0"}},
			},
			wantCaps:  "4",
			wantStyle: "SSU2",
		},
		{
			name: "statically advertised omits family caps",
			cfg: state.ConfigurationOperating{
				Network: state.ConfigurationNetwork{IPv4: true},
				NTCP2: state.ConfigurationTransport{
					Enabled:    true,
					Bind:       state.ConfigurationEndpoint{Host: "0.0.0.0", Port: 9101},
					Advertised: state.ConfigurationEndpoint{Host: "203.0.113.10", Port: 9101},
				},
				SSU2: state.ConfigurationTransport{
					Enabled:    true,
					Bind:       state.ConfigurationEndpoint{Host: "0.0.0.0", Port: 9102},
					Advertised: state.ConfigurationEndpoint{Host: "203.0.113.10", Port: 9102},
				},
			},
			wantHost:  "203.0.113.10",
			wantPort:  "9102",
			wantStyle: "SSU2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := newStaticAddressPublisher(tc.cfg, bundle)
			if err != nil {
				t.Fatalf("newStaticAddressPublisher() error = %v", err)
			}
			addrs, err := pub.Addresses(t.Context())
			if err != nil || len(addrs) != 2 {
				t.Fatalf("Addresses() = %#v, %v; want 2 addresses", addrs, err)
			}
			if addrs[0].Transport != "NTCP2" || addrs[1].Transport != tc.wantStyle {
				t.Fatalf("transports = %q/%q, want NTCP2/%q", addrs[0].Transport, addrs[1].Transport, tc.wantStyle)
			}
			ntcpOpts := publishedOptionMap(addrs[0].Options)
			ssuOpts := publishedOptionMap(addrs[1].Options)
			if ntcpOpts["caps"] != tc.wantCaps || ssuOpts["caps"] != tc.wantCaps {
				t.Fatalf("caps = NTCP2:%q SSU2:%q, want %q", ntcpOpts["caps"], ssuOpts["caps"], tc.wantCaps)
			}
			if ssuOpts["host"] != tc.wantHost || ssuOpts["port"] != tc.wantPort {
				t.Fatalf("SSU2 host/port = %q:%q, want %q:%q", ssuOpts["host"], ssuOpts["port"], tc.wantHost, tc.wantPort)
			}
		})
	}
}

func TestNATMappingPublisherStripsAndRestoresAddressFamilyCaps(t *testing.T) {
	local := newNATMappingTestLocal(t)
	base := staticAddressPublisher{
		{Transport: "NTCP2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
		{Transport: "SSU2", Options: []router.MappingOption{{Key: "caps", Value: "B4"}, {Key: "v", Value: "2"}}},
	}
	publisher := newNATMappingPublisher(
		base,
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{enabled: true, automatic: true},
		netip.AddrPort{},
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)

	// Unmapped: unpublished family caps remain intact.
	addrs, err := publisher.Addresses(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := publishedOptionMap(addrs[0].Options)["caps"]; got != "4" {
		t.Fatalf("unmapped NTCP2 caps = %q, want 4", got)
	}
	if got := publishedOptionMap(addrs[1].Options)["caps"]; got != "B4" {
		t.Fatalf("unmapped SSU2 caps = %q, want B4", got)
	}

	// Mapped: family caps ("4"/"6") are stripped while non-family caps ("B") stay.
	ntcpMapping := &activeNATMapping{
		spec:         natMappingSpec{addressIndex: 0, transport: "NTCP2"},
		public:       netip.MustParseAddr("203.0.113.20"),
		externalPort: 44001,
	}
	ssuMapping := &activeNATMapping{
		spec:         natMappingSpec{addressIndex: 1, transport: "SSU2"},
		public:       netip.MustParseAddr("203.0.113.20"),
		externalPort: 44002,
	}
	publisher.setActive(t.Context(), ntcpMapping)
	publisher.setActive(t.Context(), ssuMapping)

	addrs, err = publisher.Addresses(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ntcpOpts := publishedOptionMap(addrs[0].Options)
	if _, hasCaps := ntcpOpts["caps"]; hasCaps || ntcpOpts["host"] != "203.0.113.20" || ntcpOpts["port"] != "44001" {
		t.Fatalf("mapped NTCP2 opts = %#v, want no caps and host/port", ntcpOpts)
	}
	ssuOpts := publishedOptionMap(addrs[1].Options)
	if ssuOpts["caps"] != "B" || ssuOpts["host"] != "203.0.113.20" || ssuOpts["port"] != "44002" {
		t.Fatalf("mapped SSU2 opts = %#v, want caps=B and host/port", ssuOpts)
	}

	// Cleared: unpublished family caps are restored.
	publisher.clearActive(t.Context(), 0, ntcpMapping)
	publisher.clearActive(t.Context(), 1, ssuMapping)
	addrs, err = publisher.Addresses(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := publishedOptionMap(addrs[0].Options); got["caps"] != "4" || got["host"] != "" {
		t.Fatalf("restored NTCP2 opts = %#v, want caps=4 without host", got)
	}
	if got := publishedOptionMap(addrs[1].Options); got["caps"] != "B4" || got["host"] != "" {
		t.Fatalf("restored SSU2 opts = %#v, want caps=B4 without host", got)
	}
}

type closeOnMapNATPMPClient struct {
	*fakeNATPMPClient
	onMap func()
}

func (c *closeOnMapNATPMPClient) Map(ctx context.Context, req natpmp.MappingRequest) (natpmp.Mapping, error) {
	mapping, err := c.fakeNATPMPClient.Map(ctx, req)
	if c.onMap != nil {
		c.onMap()
	}
	return mapping, err
}

func TestNATMappingCloseDuringAddressesForAllSocketsCleansUpWithoutPanic(t *testing.T) {
	local := newNATMappingTestLocal(t)
	base := staticAddressPublisher{{Transport: "NTCP2", Options: []router.MappingOption{{Key: "v", Value: "2"}}}}
	publisher := newNATMappingPublisher(
		base,
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{},
		netip.AddrPort{},
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)

	inner := &fakeNATPMPClient{
		gateway:  netip.MustParseAddr("10.2.0.1"),
		public:   netip.MustParseAddr("198.51.100.20"),
		external: 42832,
		lifetime: time.Minute,
	}
	var closeErr error
	var closeOnce sync.Once
	client := &closeOnMapNATPMPClient{
		fakeNATPMPClient: inner,
		onMap: func() {
			closeOnce.Do(func() {
				closeErr = publisher.Close()
			})
		},
	}
	publisher.prefixes = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("10.2.0.2/32")}, nil
	}
	publisher.route = func(context.Context, string, uint16) (netip.Addr, error) {
		return netip.MustParseAddr("10.2.0.2"), nil
	}
	publisher.newNATPMP = func(netip.AddrPort) natPMPClient { return client }

	listener, err := newSimSocketRuntime(t).ListenStream(t.Context(), dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	_, err = publisher.AddressesForSockets(t.Context(), listener, nil)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("AddressesForSockets() after concurrent Close = %v, want net.ErrClosed", err)
	}
	if closeErr != nil {
		t.Fatalf("Close() = %v", closeErr)
	}
	inner.mu.Lock()
	unmaps := inner.unmapCalls
	inner.mu.Unlock()
	if unmaps != 1 {
		t.Fatalf("unmap calls = %d, want 1 (acquired mapping leaked on close race)", unmaps)
	}
}

func TestNATPMPRenewalPortAndPublicIPRotationRepublishesWithoutSelfUnmap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := newNATMappingTestLocal(t)
		base := staticAddressPublisher{{Transport: "NTCP2", Options: []router.MappingOption{{Key: "v", Value: "2"}}}}
		if err := local.ReplaceAddresses([]router.PublishedAddress(base)); err != nil {
			t.Fatal(err)
		}
		if err := local.Publish(t.Context()); err != nil {
			t.Fatal(err)
		}

		publisher := newNATMappingPublisher(
			base,
			autoTransportConfig{enabled: true, automatic: true},
			autoTransportConfig{},
			netip.MustParseAddrPort("10.2.0.1:5351"),
			"",
			local,
			discardNATLogger(),
		).(*natMappingPublisher)

		client := &fakeNATPMPClient{
			gateway:  netip.MustParseAddr("10.2.0.1"),
			public:   netip.MustParseAddr("198.51.100.20"),
			external: 42832,
			lifetime: time.Minute,
		}
		publisher.route = func(context.Context, string, uint16) (netip.Addr, error) {
			return netip.MustParseAddr("10.2.0.2"), nil
		}
		publisher.newNATPMP = func(netip.AddrPort) natPMPClient { return client }

		renewGate := make(chan struct{})
		renewDone := make(chan struct{}, 2)
		var waitMu sync.Mutex
		waitCalls := 0
		publisher.wait = func(ctx context.Context, _ time.Duration) bool {
			waitMu.Lock()
			waitCalls++
			call := waitCalls
			waitMu.Unlock()
			if call == 1 {
				select {
				case <-renewGate:
					return true
				case <-ctx.Done():
					return false
				}
			}
			select {
			case renewDone <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return false
		}

		listener, err := newSimSocketRuntime(t).ListenStream(t.Context(), dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		addresses, err := publisher.AddressesForSockets(t.Context(), listener, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := local.ReplaceAddresses(addresses); err != nil {
			t.Fatal(err)
		}
		if err := local.Publish(t.Context()); err != nil {
			t.Fatal(err)
		}
		initialOpts := snapshotTransportOptions(t, local.Snapshot(), "NTCP2")
		if initialOpts["host"] != "198.51.100.20" || initialOpts["port"] != "42832" {
			t.Fatalf("initial RouterInfo options = %#v", initialOpts)
		}

		// Simulate VPN NAT-PMP rotating both external port and public IPv4 before renewal.
		client.mu.Lock()
		client.public = netip.MustParseAddr("203.0.113.77")
		client.external = 51999
		client.mu.Unlock()

		close(renewGate)
		synctest.Wait()
		select {
		case <-renewDone:
		default:
			t.Fatal("renewal loop did not complete")
		}

		// Active NAT-PMP rotation must NEVER send Unmap(old), because RFC 6886
		// deletes by (protocol, internal port) and would destroy the new mapping.
		client.mu.Lock()
		unmapsWhileActive := client.unmapCalls
		client.mu.Unlock()
		if unmapsWhileActive != 0 {
			t.Fatalf("NAT-PMP unmap calls during port rotation = %d, want 0", unmapsWhileActive)
		}

		snapshot := local.Snapshot()
		valid, err := snapshot.Verify()
		if err != nil || !valid {
			t.Fatalf("republished RouterInfo verify = %t, %v", valid, err)
		}
		rotatedOpts := snapshotTransportOptions(t, snapshot, "NTCP2")
		if rotatedOpts["host"] != "203.0.113.77" || rotatedOpts["port"] != "51999" {
			t.Fatalf("republished RouterInfo options = %#v, want 203.0.113.77:51999", rotatedOpts)
		}

		// Retry on a subsequent epoch with cachedClient must also refresh public IPv4.
		client.mu.Lock()
		client.public = netip.MustParseAddr("198.51.100.99")
		client.external = 54321
		client.mu.Unlock()
		retryMapping, err := publisher.attemptNATPMPEpoch(t.Context(), natMappingSpec{
			addressIndex: 0,
			transport:    "NTCP2",
			protocol:     "TCP",
			internalPort: 14443,
			boundAddress: netip.IPv4Unspecified(),
		}, 0, 1)
		if err != nil {
			t.Fatalf("attemptNATPMPEpoch(epoch=1) error = %v", err)
		}
		if retryMapping.public != netip.MustParseAddr("198.51.100.99") || retryMapping.externalPort != 54321 {
			t.Fatalf("retry mapping = %s:%d, want 198.51.100.99:54321", retryMapping.public, retryMapping.externalPort)
		}

		if err := publisher.Close(); err != nil {
			t.Fatal(err)
		}
		client.mu.Lock()
		unmapsAfterClose := client.unmapCalls
		client.mu.Unlock()
		if unmapsAfterClose != 1 {
			t.Fatalf("NAT-PMP unmap calls after Close = %d, want 1", unmapsAfterClose)
		}
	})
}

func TestUPnPRenewalRefreshesExternalPublicIP(t *testing.T) {
	local := newNATMappingTestLocal(t)
	base := staticAddressPublisher{{Transport: "NTCP2", Options: []router.MappingOption{{Key: "v", Value: "2"}}}}
	publisher := newNATMappingPublisher(
		base,
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{},
		netip.AddrPort{},
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)

	control, _ := url.Parse("http://192.168.1.1/control")
	gateway := upnp.Gateway{ControlURL: control, ServiceType: "urn:schemas-upnp-org:service:WANIPConnection:2"}
	client := &fakeUPnPClient{
		gateway: gateway,
		public:  netip.MustParseAddr("203.0.113.88"),
	}
	current := &activeNATMapping{
		spec:         natMappingSpec{addressIndex: 0, transport: "NTCP2", protocol: "TCP", internalPort: 14443},
		method:       "upnp",
		public:       netip.MustParseAddr("198.51.100.30"),
		externalPort: 14443,
		upnpClient:   client,
		upnpGateway:  gateway,
		internalIP:   netip.MustParseAddr("192.168.1.20"),
	}

	renewed, err := publisher.renew(t.Context(), current)
	if err != nil {
		t.Fatalf("UPnP renew() error = %v", err)
	}
	if renewed.public != netip.MustParseAddr("203.0.113.88") {
		t.Fatalf("renewed UPnP public = %s, want 203.0.113.88", renewed.public)
	}
}

func TestValidPublicIPv4RejectsCGNATAndThisNetwork(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{addr: "198.51.100.20", want: true},
		{addr: "100.63.255.254", want: true},
		{addr: "100.128.0.1", want: true},
		{addr: "::ffff:198.51.100.20", want: true},
		{addr: "100.64.0.1", want: false},
		{addr: "100.100.50.10", want: false},
		{addr: "100.127.255.254", want: false},
		{addr: "::ffff:100.64.0.1", want: false},
		{addr: "0.0.0.0", want: false},
		{addr: "0.1.2.3", want: false},
		{addr: "10.0.0.1", want: false},
		{addr: "192.168.1.1", want: false},
		{addr: "127.0.0.1", want: false},
		{addr: "169.254.169.254", want: false},
		{addr: "fe80::1%eth0", want: false},
		{addr: "2001:db8::1", want: false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		if got := validPublicIPv4(addr); got != tc.want {
			t.Errorf("validPublicIPv4(%q) = %t, want %t", tc.addr, got, tc.want)
		}
	}
	if validPublicIPv4(netip.Addr{}) {
		t.Error("validPublicIPv4(invalid) = true, want false")
	}
}

func TestAutoNATRejectsCGNATExternalAddressAndStaysFirewalled(t *testing.T) {
	local := newNATMappingTestLocal(t)
	base := staticAddressPublisher{
		{Transport: "NTCP2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
	}
	publisher := newNATMappingPublisher(
		base,
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{},
		netip.MustParseAddrPort("10.2.0.1:5351"),
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)
	t.Cleanup(func() { _ = publisher.Close() })

	// Both NAT-PMP and UPnP return an RFC 6598 CGNAT WAN address.
	natClient := &fakeNATPMPClient{
		gateway:  netip.MustParseAddr("10.2.0.1"),
		public:   netip.MustParseAddr("100.64.12.34"),
		external: 42832,
		lifetime: time.Minute,
	}
	location, _ := url.Parse("http://192.168.1.1/igd.xml")
	control, _ := url.Parse("http://192.168.1.1/control")
	upnpClient := &fakeUPnPClient{
		responses: []upnp.DiscoveryResponse{{Location: location}},
		gateway:   upnp.Gateway{ControlURL: control, ServiceType: "urn:schemas-upnp-org:service:WANIPConnection:2"},
		public:    netip.MustParseAddr("100.100.0.1"),
	}
	publisher.prefixes = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("10.2.0.2/32")}, nil
	}
	publisher.route = func(context.Context, string, uint16) (netip.Addr, error) {
		return netip.MustParseAddr("10.2.0.2"), nil
	}
	publisher.newNATPMP = func(netip.AddrPort) natPMPClient { return natClient }
	publisher.upnp = upnpClient

	listener, err := newSimSocketRuntime(t).ListenStream(t.Context(), dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	addresses, err := publisher.AddressesForSockets(t.Context(), listener, nil)
	if err != nil {
		t.Fatalf("AddressesForSockets: %v", err)
	}
	options := addressOptions(addresses[0])
	if options["host"] != "" || options["port"] != "" {
		t.Fatalf("CGNAT external IP was published into RouterInfo: %#v", options)
	}
	if got := local.Reachability(); got != router.ReachabilityFirewalled {
		t.Fatalf("Reachability after CGNAT rejection = %v, want ReachabilityFirewalled", got)
	}
	if upnpClient.addCalls != 0 {
		t.Fatalf("UPnP AddPortMapping calls = %d, want 0 for CGNAT external IP", upnpClient.addCalls)
	}
}

func TestAutoNATWithSSU2DefersReachabilityToPeerTestAndPreservesVerdict(t *testing.T) {
	ctx := t.Context()
	identity, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	local, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{
		NetworkID:     105,
		Local:         identity,
		RouterVersion: "nat-reachability-test",
		Floodfill:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(local.ReleaseSensitive)
	base := staticAddressPublisher{
		{Transport: "NTCP2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
		{Transport: "SSU2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
	}
	if err := local.ReplaceAddresses(base); err != nil {
		t.Fatal(err)
	}
	if err := local.Publish(ctx); err != nil {
		t.Fatal(err)
	}

	publisher := newNATMappingPublisher(
		base,
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{enabled: true, automatic: true},
		netip.MustParseAddrPort("10.2.0.1:5351"),
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)
	t.Cleanup(func() { _ = publisher.Close() })

	client := &fakeNATPMPClient{
		gateway:  netip.MustParseAddr("10.2.0.1"),
		public:   netip.MustParseAddr("198.51.100.44"),
		external: 44444,
		lifetime: time.Minute,
	}
	publisher.prefixes = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("10.2.0.2/32")}, nil
	}
	publisher.route = func(context.Context, string, uint16) (netip.Addr, error) {
		return netip.MustParseAddr("10.2.0.2"), nil
	}
	publisher.newNATPMP = func(netip.AddrPort) natPMPClient { return client }

	sim := newSimSocketRuntime(t)
	listener, err := sim.ListenStream(ctx, dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	packetConn, err := sim.ListenUDP(ctx, dataplane.RouterEndpoint{Network: "udp4", Address: "0.0.0.0:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()

	// 1. Initial AutoNAT mapping with SSU2 enabled publishes host:port without
	// optimistically asserting ReachabilityReachable before SSU2 Peer Test runs.
	addresses, err := publisher.AddressesForSockets(ctx, listener, packetConn)
	if err != nil {
		t.Fatalf("AddressesForSockets: %v", err)
	}
	if err := local.ReplaceAddresses(addresses); err != nil {
		t.Fatal(err)
	}
	if err := local.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	if got := local.Reachability(); got != router.ReachabilityUnknown {
		t.Fatalf("initial AutoNAT Reachability with SSU2 enabled = %v, want ReachabilityUnknown", got)
	}
	if foundation.NetworkDatabaseIsFloodfill(local.Snapshot()) {
		t.Fatal("unverified AutoNAT router advertised floodfill capability before Peer Test")
	}

	// 2. SSU2 Peer Test reports Firewalled; a later NAT publish (e.g. renewal or
	// another transport mapping) MUST preserve ReachabilityFirewalled and keep
	// floodfill suppressed.
	if err := router.PublishPeerTestResult(ctx, local, dataplane.RouterPeerTestResult{
		Outcome: dataplane.RouterPeerTestFirewalled,
	}); err != nil {
		t.Fatalf("PublishPeerTestResult(Firewalled): %v", err)
	}
	if got := local.Reachability(); got != router.ReachabilityFirewalled {
		t.Fatalf("Reachability after Peer Test Firewalled = %v, want ReachabilityFirewalled", got)
	}
	publisher.setActive(ctx, &activeNATMapping{
		spec:         natMappingSpec{addressIndex: 0, transport: "NTCP2"},
		public:       netip.MustParseAddr("198.51.100.45"),
		externalPort: 44445,
	})
	if got := local.Reachability(); got != router.ReachabilityFirewalled {
		t.Fatalf("Reachability after subsequent NAT publish = %v, want ReachabilityFirewalled (clobbered)", got)
	}
	if foundation.NetworkDatabaseIsFloodfill(local.Snapshot()) {
		t.Fatal("firewalled AutoNAT router advertised floodfill after NAT refresh")
	}

	// 3. SSU2 Peer Test reports OK; reachability becomes Reachable (and advertises
	// floodfill), and a later NAT publish preserves ReachabilityReachable.
	if err := router.PublishPeerTestResult(ctx, local, dataplane.RouterPeerTestResult{
		Outcome: dataplane.RouterPeerTestOK,
	}); err != nil {
		t.Fatalf("PublishPeerTestResult(OK): %v", err)
	}
	if got := local.Reachability(); got != router.ReachabilityReachable {
		t.Fatalf("Reachability after Peer Test OK = %v, want ReachabilityReachable", got)
	}
	if !foundation.NetworkDatabaseIsFloodfill(local.Snapshot()) {
		t.Fatal("verified reachable floodfill router did not advertise floodfill")
	}
	publisher.publish(ctx)
	if got := local.Reachability(); got != router.ReachabilityReachable {
		t.Fatalf("Reachability after NAT publish following Peer Test OK = %v, want ReachabilityReachable", got)
	}

	// 4. Clearing all active AutoNAT mappings transitions to Firewalled and drops floodfill.
	publisher.mu.Lock()
	ntcpActive := publisher.active[0]
	ssuActive := publisher.active[1]
	publisher.mu.Unlock()
	publisher.clearActive(ctx, 0, ntcpActive)
	publisher.clearActive(ctx, 1, ssuActive)
	if got := local.Reachability(); got != router.ReachabilityFirewalled {
		t.Fatalf("Reachability after clearing all mappings = %v, want ReachabilityFirewalled", got)
	}
	if foundation.NetworkDatabaseIsFloodfill(local.Snapshot()) {
		t.Fatal("router with zero active mappings still advertised floodfill")
	}
}

func TestNATPMPRenewalAndCachedRetryRejectCGNATFailover(t *testing.T) {
	ctx := t.Context()
	local := newNATMappingTestLocal(t)
	base := staticAddressPublisher{{Transport: "NTCP2", Options: []router.MappingOption{{Key: "v", Value: "2"}}}}
	publisher := newNATMappingPublisher(
		base,
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{},
		netip.MustParseAddrPort("10.2.0.1:5351"),
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)
	t.Cleanup(func() { _ = publisher.Close() })

	client := &fakeNATPMPClient{
		gateway:  netip.MustParseAddr("10.2.0.1"),
		public:   netip.MustParseAddr("198.51.100.20"),
		external: 42832,
		lifetime: time.Minute,
	}
	publisher.route = func(context.Context, string, uint16) (netip.Addr, error) {
		return netip.MustParseAddr("10.2.0.2"), nil
	}
	publisher.newNATPMP = func(netip.AddrPort) natPMPClient { return client }

	spec := natMappingSpec{addressIndex: 0, transport: "NTCP2", protocol: "TCP", internalPort: 14443, boundAddress: netip.IPv4Unspecified()}
	initial, err := publisher.attemptNATPMPEpoch(ctx, spec, 0, 0)
	if err != nil || initial.public != netip.MustParseAddr("198.51.100.20") {
		t.Fatalf("initial attemptNATPMPEpoch = %#v, %v", initial, err)
	}

	// Transient RPC error during renewal preserves current.public.
	client.mu.Lock()
	client.publicErr = errors.New("temporary UDP timeout")
	client.mu.Unlock()
	transient, err := publisher.renew(ctx, initial)
	if err != nil || transient.public != netip.MustParseAddr("198.51.100.20") {
		t.Fatalf("transient RPC error renew = %#v, %v; want stale-safe fallback 198.51.100.20", transient, err)
	}

	// Authoritative gateway failover to RFC 6598 CGNAT must fail renewal, clear
	// cached gateway state, and prevent post-expiry retry from resurrecting the old IP.
	client.mu.Lock()
	client.publicErr = nil
	client.public = netip.MustParseAddr("100.64.5.5")
	client.mu.Unlock()
	if _, err := publisher.renew(ctx, initial); !errors.Is(err, errNATPMPPublicIPv4Unavailable) {
		t.Fatalf("CGNAT renew error = %v, want errNATPMPPublicIPv4Unavailable", err)
	}
	publisher.mu.Lock()
	cachedAfterFailover := publisher.cachedNAT
	cachedPublicAfterFailover := publisher.cachedPublic
	publisher.mu.Unlock()
	if cachedAfterFailover != nil || cachedPublicAfterFailover.IsValid() {
		t.Fatalf("cached NAT-PMP state not cleared on CGNAT failover: client=%v public=%v", cachedAfterFailover, cachedPublicAfterFailover)
	}
	if _, err := publisher.attemptNATPMPEpoch(ctx, spec, 0, 1); err == nil {
		t.Fatal("cached retry after CGNAT failover resurrected stale public IPv4")
	}
}

func TestUPnPRenewalRejectsCGNATFailover(t *testing.T) {
	ctx := t.Context()
	local := newNATMappingTestLocal(t)
	base := staticAddressPublisher{{Transport: "NTCP2", Options: []router.MappingOption{{Key: "v", Value: "2"}}}}
	publisher := newNATMappingPublisher(
		base,
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{},
		netip.AddrPort{},
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)
	t.Cleanup(func() { _ = publisher.Close() })

	control, _ := url.Parse("http://192.168.1.1/control")
	gateway := upnp.Gateway{ControlURL: control, ServiceType: "urn:schemas-upnp-org:service:WANIPConnection:2"}
	for _, badIP := range []string{"100.64.9.9", "0.1.2.3", "10.0.0.1"} {
		client := &fakeUPnPClient{gateway: gateway, public: netip.MustParseAddr(badIP)}
		current := &activeNATMapping{
			spec:         natMappingSpec{addressIndex: 0, transport: "NTCP2", protocol: "TCP", internalPort: 14443},
			method:       "upnp",
			public:       netip.MustParseAddr("198.51.100.30"),
			externalPort: 14443,
			upnpClient:   client,
			upnpGateway:  gateway,
			internalIP:   netip.MustParseAddr("192.168.1.20"),
		}
		if _, err := publisher.renew(ctx, current); !errors.Is(err, errUPnPPublicIPv4Unavailable) {
			t.Fatalf("UPnP renew(%s) error = %v, want errUPnPPublicIPv4Unavailable", badIP, err)
		}
		if client.addCalls != 0 {
			t.Fatalf("UPnP renew(%s) called AddPortMapping %d times, want 0", badIP, client.addCalls)
		}
	}
}

func TestAutoNATReachabilityWhenSSU2PeerTestUnavailable(t *testing.T) {
	ctx := t.Context()

	t.Run("ssu2 enabled non-automatic with ntcp2 auto-mapped", func(t *testing.T) {
		local := newNATMappingTestLocal(t)
		base := staticAddressPublisher{
			{Transport: "NTCP2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
			{Transport: "SSU2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
		}
		pub := newNATMappingPublisherAll(
			base,
			configTransports{
				ntcp2: autoTransportConfig{enabled: true, automatic: true},
				ssu2:  autoTransportConfig{enabled: true, automatic: false},
			},
			netip.MustParseAddrPort("10.2.0.1:5351"), "", local, discardNATLogger(),
		).(*natMappingPublisher)
		t.Cleanup(func() { _ = pub.Close() })
		pub.route = func(context.Context, string, uint16) (netip.Addr, error) { return netip.MustParseAddr("10.2.0.2"), nil }
		pub.newNATPMP = func(netip.AddrPort) natPMPClient {
			return &fakeNATPMPClient{gateway: netip.MustParseAddr("10.2.0.1"), public: netip.MustParseAddr("198.51.100.61"), external: 41001, lifetime: time.Minute}
		}
		listener, err := newSimSocketRuntime(t).ListenStream(ctx, dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		if _, err := pub.AddressesForSockets(ctx, listener, nil); err != nil {
			t.Fatal(err)
		}
		if got := local.Reachability(); got != router.ReachabilityReachable {
			t.Fatalf("Reachability = %v, want ReachabilityReachable", got)
		}
	})

	t.Run("ntcp2 mapped while ssu2 udp mapping fails", func(t *testing.T) {
		local := newNATMappingTestLocal(t)
		base := staticAddressPublisher{
			{Transport: "NTCP2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
			{Transport: "SSU2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
		}
		pub := newNATMappingPublisherAll(
			base,
			configTransports{
				ntcp2: autoTransportConfig{enabled: true, automatic: true},
				ssu2:  autoTransportConfig{enabled: true, automatic: true},
			},
			netip.MustParseAddrPort("10.2.0.1:5351"), "", local, discardNATLogger(),
		).(*natMappingPublisher)
		t.Cleanup(func() { _ = pub.Close() })
		pub.route = func(context.Context, string, uint16) (netip.Addr, error) { return netip.MustParseAddr("10.2.0.2"), nil }
		pub.upnp = &fakeUPnPClient{discoverErr: errors.New("no upnp")}
		pub.newNATPMP = func(netip.AddrPort) natPMPClient {
			return &protocolFilteredNATPMPClient{
				fakeNATPMPClient: fakeNATPMPClient{gateway: netip.MustParseAddr("10.2.0.1"), public: netip.MustParseAddr("198.51.100.62"), external: 41002, lifetime: time.Minute},
				failProtocol:     natpmp.UDP,
			}
		}
		sim := newSimSocketRuntime(t)
		listener, err := sim.ListenStream(ctx, dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		udpSock, err := sim.ListenUDP(ctx, dataplane.RouterEndpoint{Network: "udp4", Address: "0.0.0.0:0"})
		if err != nil {
			t.Fatal(err)
		}
		defer udpSock.Close()
		if _, err := pub.AddressesForSockets(ctx, listener, udpSock); err != nil {
			t.Fatal(err)
		}
		if got := local.Reachability(); got != router.ReachabilityReachable {
			t.Fatalf("Reachability with TCP mapped and UDP unmapped = %v, want ReachabilityReachable", got)
		}
	})

	t.Run("ssu2 outbound-only with ntcp2 auto-mapped", func(t *testing.T) {
		local := newNATMappingTestLocal(t)
		base := staticAddressPublisher{
			{Transport: "NTCP2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
			{Transport: "SSU2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
		}
		pub := newNATMappingPublisherAll(
			base,
			configTransports{
				ntcp2: autoTransportConfig{enabled: true, automatic: true},
				ssu2:  autoTransportConfig{enabled: true, outboundOnly: true, automatic: false},
			},
			netip.MustParseAddrPort("10.2.0.1:5351"), "", local, discardNATLogger(),
		).(*natMappingPublisher)
		t.Cleanup(func() { _ = pub.Close() })
		pub.route = func(context.Context, string, uint16) (netip.Addr, error) { return netip.MustParseAddr("10.2.0.2"), nil }
		pub.newNATPMP = func(netip.AddrPort) natPMPClient {
			return &fakeNATPMPClient{gateway: netip.MustParseAddr("10.2.0.1"), public: netip.MustParseAddr("198.51.100.63"), external: 41003, lifetime: time.Minute}
		}
		listener, err := newSimSocketRuntime(t).ListenStream(ctx, dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		if _, err := pub.AddressesForSockets(ctx, listener, nil); err != nil {
			t.Fatal(err)
		}
		if got := local.Reachability(); got != router.ReachabilityReachable {
			t.Fatalf("Reachability with outbound-only SSU2 = %v, want ReachabilityReachable", got)
		}
	})

	t.Run("veil-first ivnp_net defers reachability to VQUIC peer test and preserves verdict", func(t *testing.T) {
		identity, err := foundation.GenerateLocalRouterAddress()
		if err != nil {
			t.Fatal(err)
		}
		local, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{
			NetworkID: 105, Local: identity, RouterVersion: "veil-autonat-test", Floodfill: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(local.ReleaseSensitive)
		base := staticAddressPublisher{
			{Transport: "NTCP2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
			{Transport: "SSU2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
			{Transport: "VTLS", Options: []router.MappingOption{{Key: "caps", Value: "4"}}},
			{Transport: "VQUIC", Options: []router.MappingOption{{Key: "caps", Value: "4"}}},
		}
		if err := local.ReplaceAddresses(base); err != nil {
			t.Fatal(err)
		}
		if err := local.Publish(ctx); err != nil {
			t.Fatal(err)
		}
		pub := newNATMappingPublisherAll(
			base,
			configTransports{
				ntcp2: autoTransportConfig{enabled: true, automatic: true},
				ssu2:  autoTransportConfig{enabled: true, automatic: true},
				vtls:  autoTransportConfig{enabled: true, automatic: true},
				vquic: autoTransportConfig{enabled: true, automatic: true},
			},
			netip.MustParseAddrPort("10.2.0.1:5351"), "", local, discardNATLogger(),
		).(*natMappingPublisher)
		t.Cleanup(func() { _ = pub.Close() })
		var vquicReadyCalls atomic.Int32
		pub.onVQUICMappingReady = func() { vquicReadyCalls.Add(1) }
		pub.route = func(context.Context, string, uint16) (netip.Addr, error) { return netip.MustParseAddr("10.2.0.2"), nil }
		pub.newNATPMP = func(netip.AddrPort) natPMPClient {
			return &fakeNATPMPClient{gateway: netip.MustParseAddr("10.2.0.1"), public: netip.MustParseAddr("198.51.100.64"), external: 41004, lifetime: time.Minute}
		}
		sim := newSimSocketRuntime(t)
		tcpSock, err := sim.ListenStream(ctx, dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
		if err != nil {
			t.Fatal(err)
		}
		defer tcpSock.Close()
		udpSock, err := sim.ListenUDP(ctx, dataplane.RouterEndpoint{Network: "udp4", Address: "0.0.0.0:0"})
		if err != nil {
			t.Fatal(err)
		}
		defer udpSock.Close()
		addrs, err := pub.AddressesForAllSockets(ctx, tcpSock, tcpSock, udpSock, udpSock)
		if err != nil {
			t.Fatal(err)
		}
		if err := local.ReplaceAddresses(addrs); err != nil {
			t.Fatal(err)
		}
		if err := local.Publish(ctx); err != nil {
			t.Fatal(err)
		}
		// Active VQUIC mapping holds Unknown until 3-party VQUIC Peer Test verifies reachability.
		if got := local.Reachability(); got != router.ReachabilityUnknown {
			t.Fatalf("initial Veil+VQUIC AutoNAT Reachability = %v, want ReachabilityUnknown", got)
		}
		if foundation.NetworkDatabaseIsFloodfill(local.Snapshot()) {
			t.Fatal("unverified Veil+VQUIC AutoNAT router advertised floodfill before Peer Test")
		}
		// Peer Test OK promotes to Reachable and enables floodfill.
		if err := router.PublishPeerTestResult(ctx, local, dataplane.RouterPeerTestResult{Outcome: dataplane.RouterPeerTestOK}); err != nil {
			t.Fatal(err)
		}
		if got := local.Reachability(); got != router.ReachabilityReachable {
			t.Fatalf("Veil+VQUIC Reachability after Peer Test OK = %v, want ReachabilityReachable", got)
		}
		if !foundation.NetworkDatabaseIsFloodfill(local.Snapshot()) {
			t.Fatal("Veil+VQUIC AutoNAT floodfill did not advertise floodfill after Peer Test OK")
		}
		// If Peer Test later reports Firewalled, subsequent NAT refreshes must NOT clobber it,
		// while a VQUIC mapping endpoint change fires onVQUICMappingReady.
		if err := router.PublishPeerTestResult(ctx, local, dataplane.RouterPeerTestResult{Outcome: dataplane.RouterPeerTestFirewalled}); err != nil {
			t.Fatal(err)
		}
		pub.setActive(ctx, &activeNATMapping{
			spec: natMappingSpec{addressIndex: 2, transport: "VTLS"}, public: netip.MustParseAddr("198.51.100.65"), externalPort: 41005,
		})
		if got := local.Reachability(); got != router.ReachabilityFirewalled {
			t.Fatalf("Veil+VQUIC Reachability after Peer Test Firewalled + VTLS refresh = %v, want ReachabilityFirewalled", got)
		}
		pub.setActive(ctx, &activeNATMapping{
			spec: natMappingSpec{addressIndex: 3, transport: "VQUIC"}, public: netip.MustParseAddr("198.51.100.65"), externalPort: 41006,
		})
		if got := local.Reachability(); got != router.ReachabilityFirewalled {
			t.Fatalf("Veil+VQUIC Reachability after VQUIC refresh = %v, want ReachabilityFirewalled", got)
		}
		if vquicReadyCalls.Load() != 1 {
			t.Fatalf("onVQUICMappingReady calls = %d, want 1", vquicReadyCalls.Load())
		}

		// Clearing VQUIC mapping fires onVQUICMappingCleared and blocks stale PeerTestOK promotion.
		var vquicClearedCalls atomic.Int32
		pub.onVQUICMappingCleared = func() { vquicClearedCalls.Add(1) }
		pub.mu.Lock()
		vquicActive := pub.activeAtLocked(3)
		pub.mu.Unlock()
		pub.clearActive(ctx, 3, vquicActive)
		if vquicClearedCalls.Load() != 1 {
			t.Fatalf("onVQUICMappingCleared calls = %d, want 1", vquicClearedCalls.Load())
		}
		if err := pub.PublishVQUICPeerTestResult(ctx, dataplane.RouterPeerTestResult{Outcome: dataplane.RouterPeerTestOK}); err != nil {
			t.Fatal(err)
		}
		if got := local.Reachability(); got != router.ReachabilityFirewalled {
			t.Fatalf("stale PeerTestOK promoted cleared VQUIC mapping: got %v, want ReachabilityFirewalled", got)
		}

		// Explicit endpoint overrides protect Reachable from later PeerTestFirewalled verdicts.
		if _, err := pub.SetEndpointOverrides(ctx, map[string]netip.AddrPort{
			"VQUIC": netip.MustParseAddrPort("198.51.100.70:443"),
		}); err != nil {
			t.Fatal(err)
		}
		if !pub.HasExplicitEndpoint() {
			t.Fatal("HasExplicitEndpoint() = false after SetEndpointOverrides")
		}
		if err := pub.PublishVQUICPeerTestResult(ctx, dataplane.RouterPeerTestResult{Outcome: dataplane.RouterPeerTestFirewalled}); err != nil {
			t.Fatal(err)
		}
		if got := local.Reachability(); got != router.ReachabilityReachable {
			t.Fatalf("PeerTestFirewalled downgraded explicit endpoint override: got %v, want ReachabilityReachable", got)
		}
	})

	t.Run("veil-first VTLS-only with outbound-only VQUIC converges to reachable", func(t *testing.T) {
		identity, err := foundation.GenerateLocalRouterAddress()
		if err != nil {
			t.Fatal(err)
		}
		local, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{
			NetworkID: 105, Local: identity, RouterVersion: "veil-vtls-only-test", Floodfill: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(local.ReleaseSensitive)
		base := staticAddressPublisher{
			{Transport: "VTLS", Options: []router.MappingOption{{Key: "caps", Value: "4"}}},
		}
		if err := local.ReplaceAddresses(base); err != nil {
			t.Fatal(err)
		}
		if err := local.Publish(ctx); err != nil {
			t.Fatal(err)
		}
		pub := newNATMappingPublisherAll(
			base,
			configTransports{
				vtls:  autoTransportConfig{enabled: true, automatic: true},
				vquic: autoTransportConfig{enabled: true, outboundOnly: true},
			},
			netip.MustParseAddrPort("10.2.0.1:5351"), "", local, discardNATLogger(),
		).(*natMappingPublisher)
		t.Cleanup(func() { _ = pub.Close() })
		pub.route = func(context.Context, string, uint16) (netip.Addr, error) { return netip.MustParseAddr("10.2.0.2"), nil }
		pub.newNATPMP = func(netip.AddrPort) natPMPClient {
			return &fakeNATPMPClient{gateway: netip.MustParseAddr("10.2.0.1"), public: netip.MustParseAddr("198.51.100.66"), external: 41007, lifetime: time.Minute}
		}
		sim := newSimSocketRuntime(t)
		tcpSock, err := sim.ListenStream(ctx, dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
		if err != nil {
			t.Fatal(err)
		}
		defer tcpSock.Close()
		addrs, err := pub.AddressesForAllSockets(ctx, nil, tcpSock, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := local.ReplaceAddresses(addrs); err != nil {
			t.Fatal(err)
		}
		if err := local.Publish(ctx); err != nil {
			t.Fatal(err)
		}
		if got := local.Reachability(); got != router.ReachabilityReachable {
			t.Fatalf("VTLS-only Veil AutoNAT Reachability = %v, want ReachabilityReachable", got)
		}
		if !foundation.NetworkDatabaseIsFloodfill(local.Snapshot()) {
			t.Fatal("VTLS-only Veil AutoNAT floodfill did not advertise floodfill")
		}
	})
}

var errTestProtocolRefused = errors.New("protocol refused")

type protocolFilteredNATPMPClient struct {
	fakeNATPMPClient
	failProtocol natpmp.Protocol
}

func (c *protocolFilteredNATPMPClient) Map(ctx context.Context, req natpmp.MappingRequest) (natpmp.Mapping, error) {
	if req.Protocol == c.failProtocol {
		return natpmp.Mapping{}, errTestProtocolRefused
	}
	return c.fakeNATPMPClient.Map(ctx, req)
}

func TestAutoNATStartupFailureRecoveryResetsFirewalledAndTriggersPeerTest(t *testing.T) {
	ctx := t.Context()
	identity, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	local, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{
		NetworkID: 2, Local: identity, RouterVersion: "autonat-recovery-test", Floodfill: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(local.ReleaseSensitive)

	base := staticAddressPublisher{
		{Transport: "NTCP2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
		{Transport: "SSU2", Options: []router.MappingOption{{Key: "caps", Value: "4"}, {Key: "v", Value: "2"}}},
	}
	if err := local.ReplaceAddresses(base); err != nil {
		t.Fatal(err)
	}
	if err := local.Publish(ctx); err != nil {
		t.Fatal(err)
	}

	pub := newNATMappingPublisher(
		base,
		autoTransportConfig{enabled: true, automatic: true},
		autoTransportConfig{enabled: true, automatic: true},
		netip.MustParseAddrPort("10.2.0.1:5351"),
		"",
		local,
		discardNATLogger(),
	).(*natMappingPublisher)
	t.Cleanup(func() { _ = pub.Close() })

	var peerTestTriggers int
	pub.onSSU2MappingReady = func() { peerTestTriggers++ }
	pub.route = func(context.Context, string, uint16) (netip.Addr, error) { return netip.MustParseAddr("10.2.0.2"), nil }
	pub.newNATPMP = func(netip.AddrPort) natPMPClient { return &fakeNATPMPClient{publicErr: errors.New("gateway booting")} }
	pub.upnp = &fakeUPnPClient{discoverErr: errors.New("gateway booting")}
	pub.wait = func(waitCtx context.Context, _ time.Duration) bool {
		<-waitCtx.Done()
		return false
	}

	sim := newSimSocketRuntime(t)
	tcpSock, err := sim.ListenStream(ctx, dataplane.RouterEndpoint{Network: "tcp4", Address: "0.0.0.0:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpSock.Close()
	udpSock, err := sim.ListenUDP(ctx, dataplane.RouterEndpoint{Network: "udp4", Address: "0.0.0.0:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()

	// 1. Initial startup fails to obtain any mapping -> AutoNAT sets Firewalled.
	if _, err := pub.AddressesForSockets(ctx, tcpSock, udpSock); err != nil {
		t.Fatal(err)
	}
	if got := local.Reachability(); got != router.ReachabilityFirewalled {
		t.Fatalf("initial failed AutoNAT Reachability = %v, want ReachabilityFirewalled", got)
	}

	// 2. Later retry establishes SSU2 mapping -> resets AutoNAT-induced Firewalled
	// to Unknown (not stuck Firewalled) and triggers Peer Test re-evaluation.
	pub.setActive(ctx, &activeNATMapping{
		spec:         natMappingSpec{addressIndex: 1, transport: "SSU2"},
		public:       netip.MustParseAddr("198.51.100.70"),
		externalPort: 42000,
	})
	if got := local.Reachability(); got != router.ReachabilityUnknown {
		t.Fatalf("Reachability after SSU2 AutoNAT recovery = %v, want ReachabilityUnknown", got)
	}
	if peerTestTriggers != 1 {
		t.Fatalf("onSSU2MappingReady triggers = %d, want 1", peerTestTriggers)
	}

	// 3. Peer Test confirms OK -> Reachable + floodfill advertised.
	if err := router.PublishPeerTestResult(ctx, local, dataplane.RouterPeerTestResult{Outcome: dataplane.RouterPeerTestOK}); err != nil {
		t.Fatal(err)
	}
	if got := local.Reachability(); got != router.ReachabilityReachable {
		t.Fatalf("Reachability after Peer Test OK = %v, want ReachabilityReachable", got)
	}
	if !foundation.NetworkDatabaseIsFloodfill(local.Snapshot()) {
		t.Fatal("verified reachable floodfill did not advertise floodfill after AutoNAT recovery")
	}
}
