package noderuntime

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gosuda.org/ivnp/controlplane/internal/nat/natpmp"
	"gosuda.org/ivnp/controlplane/internal/nat/upnp"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/dataplane"
)

const (
	natRequestedLifetime = 2 * time.Minute
	natRetryInterval     = 30 * time.Second
	natRequestTimeout    = 5 * time.Second
	natPMPProbeTimeout   = 500 * time.Millisecond
)

var (
	errUPnPDiscoveryUnavailable = errors.New("daemon: no UPnP Internet Gateway Device found")
	errNATPMPUnavailable        = errors.New("daemon: NAT-PMP gateway did not respond")
)

var (
	errLoopbackMappingListener     = errors.New("daemon: automatic mapping requires a non-loopback transport listener")
	errMappingSocketUnavailable    = errors.New("daemon: mapping socket is unavailable")
	errMappingSocketUnassignedPort = errors.New("daemon: mapping socket has no assigned port")
	errNoNATPMPGatewayCandidates   = errors.New("daemon: no NAT-PMP gateway candidates")
	errEmptyNATPMPMapping          = errors.New("daemon: NAT-PMP returned an empty mapping")
	errNATPMPPublicIPv4Unavailable = errors.New("daemon: NAT-PMP gateway did not report a public IPv4 address")
	errUPnPPublicIPv4Unavailable   = errors.New("daemon: UPnP gateway did not report a public IPv4 address")
	errUPnPInternalAddressRejected = errors.New("daemon: transport listener does not accept the UPnP internal address")
	errMappingInterfaceUnavailable = errors.New("daemon: cannot determine mapping interface")
	errMappingInterfaceNotIPv4     = errors.New("daemon: mapping interface is not IPv4")
)

type natPMPClient interface {
	PublicAddress(context.Context) (natpmp.PublicAddress, error)
	Map(context.Context, natpmp.MappingRequest) (natpmp.Mapping, error)
	Unmap(context.Context, natpmp.Mapping) error
}

type upnpClient interface {
	Discover(context.Context) ([]upnp.DiscoveryResponse, error)
	Describe(context.Context, *url.URL) (upnp.Gateway, error)
	ExternalAddress(context.Context, upnp.Gateway) (netip.Addr, error)
	AddPortMapping(context.Context, upnp.Gateway, upnp.PortMapping) error
	DeletePortMapping(context.Context, upnp.Gateway, string, uint16, string) error
}

type natMappingSpec struct {
	addressIndex int
	transport    string
	protocol     string
	internalPort uint16
	boundAddress netip.Addr
	publicHint   netip.Addr
}

type activeNATMapping struct {
	spec         natMappingSpec
	method       string
	public       netip.Addr
	externalPort uint16
	lifetime     time.Duration
	expiresAt    time.Time
	natClient    natPMPClient
	natMapping   natpmp.Mapping
	upnpClient   upnpClient
	upnpGateway  upnp.Gateway
	internalIP   netip.Addr
}

type natMappingPublisher struct {
	base         []router.PublishedAddress
	localInfo    *router.LocalRouterInfo
	logger       *slog.Logger
	newNATPMP    func(netip.AddrPort) natPMPClient
	upnp         upnpClient
	prefixes     func() ([]netip.Prefix, error)
	now          func() time.Time
	route        func(context.Context, string, uint16) (netip.Addr, error)
	upnpLocation *url.URL
	wait         func(context.Context, time.Duration) bool
	// +checklocks:mu
	ctx context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	// +checklocks:mu
	active []*activeNATMapping
	// +checklocks:mu
	activeInline [4]*activeNATMapping
	// +checklocks:mu
	overrides map[string]netip.AddrPort
	// +checklocks:mu
	cachedNAT natPMPClient
	// +checklocks:mu
	cachedUPnP upnp.Gateway

	config         configTransports
	natPMPEndpoint netip.AddrPort
	// +checklocks:mu
	cachedNATIP netip.Addr
	// +checklocks:mu
	cachedPublic netip.Addr
	// +checklocks:mu
	natPMPUnavailableBound netip.Addr
	retryInterval          time.Duration
	// +checklocks:mu
	natPMPUnavailableEpoch uint64
	publishMu              sync.Mutex
	mu                     sync.Mutex
	wg                     sync.WaitGroup
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
	// +checklocks:mu
	natPMPUnavailable bool
	// +checklocks:mu
	natPMPUnavailableHasHint bool
	// +checklocks:mu
	upnpUnavailable bool
	// +checklocks:mu
	autoNATForcedFirewalled bool
	onSSU2MappingReady      func()
	onVQUICMappingReady     func()
	onVQUICMappingCleared   func()
	veilPortWarner          *veilNonStandardPortWarner
}

type configTransports struct {
	ntcp2 autoTransportConfig
	ssu2  autoTransportConfig
	vtls  autoTransportConfig
	vquic autoTransportConfig
}

type autoTransportConfig struct {
	enabled      bool
	outboundOnly bool
	automatic    bool
	publicHint   netip.Addr
}

func newNATMappingPublisher(base staticAddressPublisher, ntcp2, ssu2 autoTransportConfig, natPMPEndpoint netip.AddrPort, upnpEndpoint string, localInfo *router.LocalRouterInfo, logger *slog.Logger) router.AddressPublisher {
	return newNATMappingPublisherAll(base, configTransports{ntcp2: ntcp2, ssu2: ssu2}, natPMPEndpoint, upnpEndpoint, localInfo, logger)
}

func newNATMappingPublisherAll(base staticAddressPublisher, transports configTransports, natPMPEndpoint netip.AddrPort, upnpEndpoint string, localInfo *router.LocalRouterInfo, logger *slog.Logger) router.AddressPublisher {
	if !transports.ntcp2.automatic && !transports.ssu2.automatic && !transports.vtls.automatic && !transports.vquic.automatic {
		return base
	}
	publisher := &natMappingPublisher{
		base:           append([]router.PublishedAddress(nil), base...),
		config:         transports,
		localInfo:      localInfo,
		logger:         logger,
		upnp:           &upnp.Client{MX: 1},
		prefixes:       interfacePrefixes,
		now:            time.Now,
		route:          routedLocalIPv4Host,
		natPMPEndpoint: natPMPEndpoint,
		retryInterval:  natRetryInterval,
		wait:           waitFor,
	}
	if len(base) <= len(publisher.activeInline) {
		publisher.active = publisher.activeInline[:len(base)]
	} else {
		publisher.active = make([]*activeNATMapping, len(base))
	}
	if upnpEndpoint != "" {
		publisher.upnpLocation, _ = url.Parse(upnpEndpoint)
	}
	publisher.newNATPMP = func(endpoint netip.AddrPort) natPMPClient {
		client := natpmp.NewClient(endpoint.Addr())
		client.Port = endpoint.Port()
		client.Timeout = natPMPProbeTimeout
		return client
	}
	return publisher
}

func (p *natMappingPublisher) Addresses(context.Context) ([]router.PublishedAddress, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.addressesLocked(), nil
}

func (p *natMappingPublisher) AddressesForSockets(ctx context.Context, ntcp2 net.Listener, ssu2 net.PacketConn) ([]router.PublishedAddress, error) {
	return p.AddressesForAllSockets(ctx, ntcp2, nil, ssu2, nil)
}

func (p *natMappingPublisher) AddressesForAllSockets(ctx context.Context, ntcp2, vtls net.Listener, ssu2, vquic net.PacketConn) ([]router.PublishedAddress, error) {
	p.mu.Lock()
	if p.started || p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	p.started = true
	p.ctx, p.cancel = context.WithCancel(ctx)
	workerCtx := p.ctx
	p.mu.Unlock()

	specs := make([]natMappingSpec, 0, 4)
	if p.config.ntcp2.enabled && p.config.ntcp2.automatic && ntcp2 != nil {
		if spec, err := p.specForSocket("NTCP2", "TCP", ntcp2.Addr(), p.config.ntcp2.publicHint); err == nil {
			specs = append(specs, spec)
		} else {
			p.logger.Warn("automatic NTCP2 mapping disabled", "error", err)
		}
	}
	if p.config.ssu2.enabled && p.config.ssu2.automatic && ssu2 != nil {
		if spec, err := p.specForSocket("SSU2", "UDP", ssu2.LocalAddr(), p.config.ssu2.publicHint); err == nil {
			specs = append(specs, spec)
		} else {
			p.logger.Warn("automatic SSU2 mapping disabled", "error", err)
		}
	}
	if p.config.vtls.enabled && p.config.vtls.automatic && vtls != nil {
		if spec, err := p.specForSocket("VTLS", "TCP", vtls.Addr(), p.config.vtls.publicHint); err == nil {
			specs = append(specs, spec)
		} else {
			p.logger.Warn("automatic VTLS mapping disabled", "error", err)
		}
	}
	if p.config.vquic.enabled && p.config.vquic.automatic && vquic != nil {
		if spec, err := p.specForSocket("VQUIC", "UDP", vquic.LocalAddr(), p.config.vquic.publicHint); err == nil {
			specs = append(specs, spec)
		} else {
			p.logger.Warn("automatic VQUIC mapping disabled", "error", err)
		}
	}

	for i := range specs {
		mapping, err := p.attemptEpoch(workerCtx, specs[i], 0, 0)
		if err != nil {
			p.logger.Warn("automatic port mapping unavailable", "transport", specs[i].transport, "error", err)
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			if mapping != nil {
				p.remove(mapping)
			}
			return nil, net.ErrClosed
		}
		if mapping != nil {
			p.setActiveSlotLocked(specs[i].addressIndex, mapping)
		}
		p.wg.Add(1)
		p.mu.Unlock()
		if mapping != nil {
			p.logger.Info("automatic port mapping established", "transport", specs[i].transport, "method", mapping.method, "public", mapping.public.String(), "port", mapping.externalPort, "lease", mapping.lifetime)
			p.veilPortWarner.warnIfNon443(specs[i].transport, mapping.externalPort)
		}
		go p.maintain(workerCtx, specs[i], mapping)
	}

	p.publishMu.Lock()
	defer p.publishMu.Unlock()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	addresses := p.addressesLocked()
	update := p.reachabilityUpdateLocked()
	p.mu.Unlock()
	switch update.mode {
	case natReachabilitySet:
		p.localInfo.SetReachability(update.value)
	case natReachabilityPromoteUnlessFirewalled:
		p.localInfo.PromoteReachabilityUnlessFirewalled()
	}
	return addresses, nil
}

func (p *natMappingPublisher) specForSocket(transport, protocol string, address net.Addr, publicHint netip.Addr) (natMappingSpec, error) {
	bound, port, err := socketEndpoint(address)
	if err != nil {
		return natMappingSpec{}, err
	}
	if bound.IsLoopback() {
		return natMappingSpec{}, errLoopbackMappingListener
	}
	index := -1
	for i := range p.base {
		if p.base[i].Transport == transport || (transport == "SSU2" && p.base[i].Transport == "SSU") {
			index = i
			break
		}
	}
	if index < 0 {
		return natMappingSpec{}, fmt.Errorf("daemon: missing %s publication", transport)
	}
	return natMappingSpec{addressIndex: index, transport: transport, protocol: protocol, internalPort: port, boundAddress: bound, publicHint: publicHint}, nil
}

func socketEndpoint(address net.Addr) (netip.Addr, uint16, error) {
	if address == nil {
		return netip.Addr{}, 0, errMappingSocketUnavailable
	}
	host, portText, err := net.SplitHostPort(address.String())
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("daemon: invalid mapping socket: %w", err)
	}
	parsedHost, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("daemon: invalid mapping address: %w", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return netip.Addr{}, 0, errMappingSocketUnassignedPort
	}
	return parsedHost.Unmap(), uint16(port), nil
}

func (p *natMappingPublisher) attempt(ctx context.Context, spec natMappingSpec, externalPort uint16) (*activeNATMapping, error) {
	return p.attemptEpoch(ctx, spec, externalPort, 0)
}

func (p *natMappingPublisher) attemptEpoch(ctx context.Context, spec natMappingSpec, externalPort uint16, epoch uint64) (*activeNATMapping, error) {
	natCtx, cancel := context.WithTimeout(ctx, natRequestTimeout)
	mapping, natErr := p.attemptNATPMPEpoch(natCtx, spec, externalPort, epoch)
	cancel()
	if natErr == nil {
		return mapping, nil
	}
	upnpCtx, cancel := context.WithTimeout(ctx, natRequestTimeout)
	mapping, upnpErr := p.attemptUPnP(upnpCtx, spec, externalPort)
	cancel()
	if upnpErr == nil {
		return mapping, nil
	}
	return nil, errors.Join(natErr, upnpErr)
}

func (p *natMappingPublisher) attemptNATPMP(ctx context.Context, spec natMappingSpec, externalPort uint16) (*activeNATMapping, error) {
	return p.attemptNATPMPEpoch(ctx, spec, externalPort, 0)
}

func (p *natMappingPublisher) attemptNATPMPEpoch(ctx context.Context, spec natMappingSpec, externalPort uint16, epoch uint64) (*activeNATMapping, error) {
	hasHint := validPublicIPv4(spec.publicHint)
	p.mu.Lock()
	cachedClient, cachedGateway, cachedPublic := p.cachedNAT, p.cachedNATIP, p.cachedPublic
	unavailable := p.natPMPUnavailable && p.natPMPUnavailableEpoch == epoch && p.natPMPUnavailableBound == spec.boundAddress && (!hasHint || p.natPMPUnavailableHasHint)
	p.mu.Unlock()
	if cachedClient != nil {
		public := cachedPublic
		publicOK := validPublicIPv4(public)
		if epoch > 0 {
			public, publicOK = p.refreshNATPMPPublic(ctx, cachedClient, cachedPublic, spec.publicHint)
		}
		if publicOK {
			if mapping, err := p.mapNATPMP(ctx, cachedClient, cachedGateway, public, spec, externalPort); err == nil {
				return mapping, nil
			}
		}
	}
	if cachedClient == nil && unavailable {
		return nil, errNATPMPUnavailable
	}
	var candidates []netip.AddrPort
	if p.natPMPEndpoint.IsValid() {
		candidates = []netip.AddrPort{p.natPMPEndpoint}
	} else {
		prefixes, err := p.prefixes()
		if err != nil {
			return nil, err
		}
		gateways := gatewayCandidates(prefixes)
		candidates = make([]netip.AddrPort, len(gateways))
		for i := range gateways {
			candidates[i] = netip.AddrPortFrom(gateways[i], natpmp.DefaultPort)
		}
	}
	if len(candidates) == 0 {
		return nil, errNoNATPMPGatewayCandidates
	}
	var (
		mapping   *activeNATMapping
		responded bool
		err       error
	)
	if len(candidates) == 1 {
		mapping, responded, err = p.probeAndMapSingleNATPMP(ctx, candidates[0], spec, externalPort)
	} else {
		mapping, responded, err = p.probeAndMapParallelNATPMP(ctx, candidates, spec, externalPort)
	}
	if err == nil {
		return mapping, nil
	}
	if !responded && ctx.Err() == nil {
		p.mu.Lock()
		p.natPMPUnavailable = true
		p.natPMPUnavailableEpoch = epoch
		p.natPMPUnavailableBound = spec.boundAddress
		p.natPMPUnavailableHasHint = hasHint
		p.mu.Unlock()
	}
	return nil, err
}

func (p *natMappingPublisher) probeAndMapSingleNATPMP(ctx context.Context, endpoint netip.AddrPort, spec natMappingSpec, externalPort uint16) (*activeNATMapping, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	gateway := endpoint.Addr()
	local, routeErr := p.route(ctx, gateway.String(), endpoint.Port())
	if routeErr != nil || !boundAccepts(spec.boundAddress, local) {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		return nil, false, errNATPMPUnavailable
	}
	client := p.newNATPMP(endpoint)
	public := spec.publicHint
	observed, publicErr := client.PublicAddress(ctx)
	responded := publicErr == nil && validPublicIPv4(observed.Address)
	if responded {
		public = observed.Address.Unmap()
	}
	if !validPublicIPv4(public) {
		if publicErr != nil {
			return nil, false, publicErr
		}
		return nil, false, errNATPMPUnavailable
	}
	mapping, mapErr := p.mapNATPMP(ctx, client, gateway, public, spec, externalPort)
	if mapErr != nil {
		return nil, responded, mapErr
	}
	p.mu.Lock()
	p.cachedNAT, p.cachedNATIP, p.cachedPublic = client, gateway, public
	p.natPMPUnavailable = false
	p.mu.Unlock()
	return mapping, true, nil
}

type natPMPProbeOutcome struct {
	index     int
	gateway   netip.Addr
	client    natPMPClient
	public    netip.Addr
	responded bool
	err       error
}

func (p *natMappingPublisher) probeAndMapParallelNATPMP(ctx context.Context, candidates []netip.AddrPort, spec natMappingSpec, externalPort uint16) (*activeNATMapping, bool, error) {
	probeCtx, cancelProbes := context.WithCancel(ctx)
	results := make(chan natPMPProbeOutcome, len(candidates))
	var wg sync.WaitGroup
	wg.Add(len(candidates))
	for index, endpoint := range candidates {
		go func(idx int, ep netip.AddrPort) {
			defer wg.Done()
			gateway := ep.Addr()
			local, routeErr := p.route(probeCtx, gateway.String(), ep.Port())
			if routeErr != nil || !boundAccepts(spec.boundAddress, local) {
				results <- natPMPProbeOutcome{index: idx}
				return
			}
			client := p.newNATPMP(ep)
			observed, publicErr := client.PublicAddress(probeCtx)
			if publicErr == nil && validPublicIPv4(observed.Address) {
				results <- natPMPProbeOutcome{
					index:     idx,
					gateway:   gateway,
					client:    client,
					public:    observed.Address.Unmap(),
					responded: true,
				}
				return
			}
			results <- natPMPProbeOutcome{
				index:   idx,
				gateway: gateway,
				client:  client,
				public:  spec.publicHint,
				err:     publicErr,
			}
		}(index, endpoint)
	}
	defer func() {
		cancelProbes()
		wg.Wait()
	}()

	var (
		hintFallbacks []natPMPProbeOutcome
		anyResponded  bool
		resultErr     error
	)
	for range len(candidates) {
		outcome := <-results
		if outcome.responded {
			anyResponded = true
			mapping, mapErr := p.mapNATPMP(ctx, outcome.client, outcome.gateway, outcome.public, spec, externalPort)
			if mapErr == nil {
				p.mu.Lock()
				p.cachedNAT, p.cachedNATIP, p.cachedPublic = outcome.client, outcome.gateway, outcome.public
				p.natPMPUnavailable = false
				p.mu.Unlock()
				return mapping, true, nil
			}
			resultErr = errors.Join(resultErr, mapErr)
			continue
		}
		if outcome.client != nil && validPublicIPv4(outcome.public) {
			hintFallbacks = append(hintFallbacks, outcome)
		} else if outcome.err != nil {
			resultErr = errors.Join(resultErr, outcome.err)
		}
	}
	sort.Slice(hintFallbacks, func(i, j int) bool { return hintFallbacks[i].index < hintFallbacks[j].index })
	for _, fallback := range hintFallbacks {
		if err := ctx.Err(); err != nil {
			return nil, anyResponded, err
		}
		mapping, mapErr := p.mapNATPMP(ctx, fallback.client, fallback.gateway, fallback.public, spec, externalPort)
		if mapErr == nil {
			p.mu.Lock()
			p.cachedNAT, p.cachedNATIP, p.cachedPublic = fallback.client, fallback.gateway, fallback.public
			p.natPMPUnavailable = false
			p.mu.Unlock()
			return mapping, true, nil
		}
		resultErr = errors.Join(resultErr, mapErr)
	}
	if resultErr == nil {
		if err := ctx.Err(); err != nil {
			resultErr = err
		} else {
			resultErr = errNATPMPUnavailable
		}
	}
	return nil, anyResponded, resultErr
}

func (p *natMappingPublisher) mapNATPMP(ctx context.Context, client natPMPClient, gateway, public netip.Addr, spec natMappingSpec, externalPort uint16) (*activeNATMapping, error) {
	protocol := natpmp.TCP
	if spec.protocol == "UDP" {
		protocol = natpmp.UDP
	}
	mapping, err := client.Map(ctx, natpmp.MappingRequest{Protocol: protocol, InternalPort: spec.internalPort, ExternalPort: externalPort, Lifetime: natRequestedLifetime})
	if err != nil {
		return nil, err
	}
	if mapping.ExternalPort == 0 || mapping.Lifetime <= 0 {
		return nil, errEmptyNATPMPMapping
	}
	now := p.now()
	return &activeNATMapping{spec: spec, method: "natpmp", public: public, externalPort: mapping.ExternalPort, lifetime: mapping.Lifetime, expiresAt: now.Add(mapping.Lifetime), natClient: client, natMapping: mapping}, nil
}

func (p *natMappingPublisher) attemptUPnP(ctx context.Context, spec natMappingSpec, externalPort uint16) (*activeNATMapping, error) {
	gateway, err := p.upnpGateway(ctx)
	if err != nil {
		return nil, err
	}
	public := spec.publicHint
	observed, err := p.upnp.ExternalAddress(ctx, gateway)
	if err == nil && validPublicIPv4(observed) {
		public = observed.Unmap()
	}
	if !validPublicIPv4(public) {
		return nil, errUPnPPublicIPv4Unavailable
	}
	internalIP, err := p.route(ctx, gateway.ControlURL.Hostname(), 80)
	if err != nil {
		return nil, err
	}
	if !boundAccepts(spec.boundAddress, internalIP) {
		return nil, errUPnPInternalAddressRejected
	}

	externalPort = cmp.Or(externalPort, spec.internalPort)

	mapping := upnp.PortMapping{ExternalPort: externalPort, Protocol: spec.protocol, InternalPort: spec.internalPort, InternalClient: internalIP.String(), Enabled: true, Description: "ivnp " + strings.ToLower(spec.transport), LeaseDuration: uint32(natRequestedLifetime / time.Second)}
	if err = p.upnp.AddPortMapping(ctx, gateway, mapping); err != nil {
		return nil, err
	}
	now := p.now()
	return &activeNATMapping{spec: spec, method: "upnp", public: public, externalPort: externalPort, lifetime: natRequestedLifetime, expiresAt: now.Add(natRequestedLifetime), upnpClient: p.upnp, upnpGateway: gateway, internalIP: internalIP}, nil
}

func (p *natMappingPublisher) upnpGateway(ctx context.Context) (upnp.Gateway, error) {
	p.mu.Lock()
	cached := p.cachedUPnP
	p.mu.Unlock()
	if cached.ControlURL != nil {
		return cached, nil
	}
	if p.upnpLocation != nil {
		gateway, err := p.upnp.Describe(ctx, p.upnpLocation)
		if err != nil {
			return upnp.Gateway{}, err
		}
		p.mu.Lock()
		p.cachedUPnP = gateway
		p.mu.Unlock()
		return gateway, nil
	}
	p.mu.Lock()
	unavailable := p.upnpUnavailable
	p.mu.Unlock()
	if unavailable {
		return upnp.Gateway{}, errUPnPDiscoveryUnavailable
	}
	responses, err := p.upnp.Discover(ctx)
	if err != nil {
		return upnp.Gateway{}, err
	}
	var result error
	for _, response := range responses {
		gateway, describeErr := p.upnp.Describe(ctx, response.Location)
		if describeErr != nil {
			result = errors.Join(result, describeErr)
			continue
		}
		p.mu.Lock()
		p.cachedUPnP = gateway
		p.mu.Unlock()
		return gateway, nil
	}
	if result == nil {
		p.mu.Lock()
		p.upnpUnavailable = true
		p.mu.Unlock()
		result = errUPnPDiscoveryUnavailable
	}
	return upnp.Gateway{}, result
}

func (p *natMappingPublisher) maintain(ctx context.Context, spec natMappingSpec, current *activeNATMapping) {
	defer p.wg.Done()
	defer func() {
		if current != nil {
			p.remove(current)
		}
	}()
	var retryEpoch uint64
	for {
		if current == nil {
			if !p.wait(ctx, p.retryInterval) {
				return
			}
			retryEpoch++
			mapping, err := p.attemptEpoch(ctx, spec, 0, retryEpoch)
			if err != nil {
				if errors.Is(err, errUPnPDiscoveryUnavailable) {
					p.logger.Debug("automatic port mapping retry skipped unavailable UPnP discovery", "transport", spec.transport, "error", err)
				} else {
					p.logger.Warn("automatic port mapping retry failed", "transport", spec.transport, "error", err)
				}
				continue
			}
			current = mapping
			p.setActive(ctx, mapping)
			continue
		}

		if !p.wait(ctx, adaptiveRenewDelay(current.lifetime)) {
			return
		}
		for current != nil {
			renewCtx, cancel := context.WithTimeout(ctx, natRequestTimeout)
			renewed, err := p.renew(renewCtx, current)
			cancel()
			if err == nil {
				old := current
				current = renewed
				p.setActive(ctx, renewed)
				if old.public != renewed.public || old.externalPort != renewed.externalPort {
					p.logger.Info("automatic port mapping updated", "transport", spec.transport, "method", renewed.method, "public", renewed.public.String(), "port", renewed.externalPort, "lease", renewed.lifetime)
				} else {
					p.logger.Debug("automatic port mapping renewed", "transport", spec.transport, "method", renewed.method, "port", renewed.externalPort, "lease", renewed.lifetime)
				}
				// RFC 6886 NAT-PMP unmapping deletes by (protocol, internal port), so
				// removing old after a NAT-PMP external port rotation would destroy the
				// renewed mapping itself.
				if old.method != renewed.method || (old.method != "natpmp" && old.externalPort != renewed.externalPort) {
					p.remove(old)
				}
				break
			}
			p.logger.Warn("automatic port mapping renewal failed", "transport", spec.transport, "method", current.method, "error", err)
			remaining := current.expiresAt.Sub(p.now())
			if remaining <= 0 {
				p.clearActive(ctx, spec.addressIndex, current)
				current = nil
				break
			}
			retry := min(remaining/2, 5*time.Second)
			if retry <= 0 || !p.wait(ctx, retry) {
				return
			}
		}
	}
}

func (p *natMappingPublisher) refreshNATPMPPublic(ctx context.Context, client natPMPClient, fallback, publicHint netip.Addr) (netip.Addr, bool) {
	observed, err := client.PublicAddress(ctx)
	if err != nil {
		return fallback, validPublicIPv4(fallback)
	}
	if validPublicIPv4(observed.Address) {
		public := observed.Address.Unmap()
		p.mu.Lock()
		if p.cachedNAT == client {
			p.cachedPublic = public
		}
		p.mu.Unlock()
		return public, true
	}
	// The gateway authoritatively reported a non-public WAN address (e.g.
	// CGNAT 100.64.0.0/10, 0.0.0.0/8, or RFC 1918). Invalidate cached gateway
	// state so retries cannot resurrect the stale public IPv4.
	p.mu.Lock()
	if p.cachedNAT == client {
		p.cachedNAT = nil
		p.cachedNATIP = netip.Addr{}
		p.cachedPublic = netip.Addr{}
	}
	p.mu.Unlock()
	if validPublicIPv4(publicHint) {
		return publicHint.Unmap(), true
	}
	return netip.Addr{}, false
}

func (p *natMappingPublisher) renew(ctx context.Context, current *activeNATMapping) (*activeNATMapping, error) {
	if current.method == "natpmp" {
		public, ok := p.refreshNATPMPPublic(ctx, current.natClient, current.public, current.spec.publicHint)
		if !ok {
			return nil, errNATPMPPublicIPv4Unavailable
		}
		return p.mapNATPMP(ctx, current.natClient, current.natMapping.Gateway, public, current.spec, current.externalPort)
	}
	public := current.public
	if observed, err := current.upnpClient.ExternalAddress(ctx, current.upnpGateway); err == nil {
		if validPublicIPv4(observed) {
			public = observed.Unmap()
		} else if validPublicIPv4(current.spec.publicHint) {
			public = current.spec.publicHint.Unmap()
		} else {
			return nil, errUPnPPublicIPv4Unavailable
		}
	}
	mapping := upnp.PortMapping{ExternalPort: current.externalPort, Protocol: current.spec.protocol, InternalPort: current.spec.internalPort, InternalClient: current.internalIP.String(), Enabled: true, Description: "ivnp " + strings.ToLower(current.spec.transport), LeaseDuration: uint32(natRequestedLifetime / time.Second)}
	if err := current.upnpClient.AddPortMapping(ctx, current.upnpGateway, mapping); err != nil {
		return nil, err
	}
	now := p.now()
	copy := *current
	copy.public = public
	copy.lifetime = natRequestedLifetime
	copy.expiresAt = now.Add(natRequestedLifetime)
	return &copy, nil
}

func adaptiveRenewDelay(granted time.Duration) time.Duration {
	if granted <= 0 {
		return natRetryInterval
	}
	delay := granted * 2 / 3
	if delay < time.Second {
		return granted / 2
	}
	return delay
}

// +checklocks:p.mu
func (p *natMappingPublisher) activeAtLocked(index int) *activeNATMapping {
	if index < 0 || index >= len(p.active) {
		return nil
	}
	return p.active[index]
}

// +checklocks:p.mu
func (p *natMappingPublisher) setActiveSlotLocked(index int, mapping *activeNATMapping) {
	if index < 0 {
		return
	}
	if index >= len(p.active) {
		grown := make([]*activeNATMapping, index+1)
		copy(grown, p.active)
		p.active = grown
	}
	p.active[index] = mapping
}

func (p *natMappingPublisher) setActive(ctx context.Context, mapping *activeNATMapping) {
	p.mu.Lock()
	old := p.activeAtLocked(mapping.spec.addressIndex)
	p.setActiveSlotLocked(mapping.spec.addressIndex, mapping)
	changed := old == nil || old.public != mapping.public || old.externalPort != mapping.externalPort
	p.mu.Unlock()
	if changed {
		p.veilPortWarner.warnIfNon443(mapping.spec.transport, mapping.externalPort)
		p.publish(ctx)
		if (mapping.spec.transport == "SSU2" || mapping.spec.transport == "SSU") && p.onSSU2MappingReady != nil {
			p.onSSU2MappingReady()
		}
		if mapping.spec.transport == "VQUIC" && p.onVQUICMappingReady != nil {
			p.onVQUICMappingReady()
		}
	}
}

func (p *natMappingPublisher) clearActive(ctx context.Context, index int, expected *activeNATMapping) {
	p.mu.Lock()
	if p.activeAtLocked(index) != expected {
		p.mu.Unlock()
		return
	}
	p.active[index] = nil
	vquicCleared := expected != nil && expected.spec.transport == "VQUIC" && !p.hasActiveVQUICMappingLocked()
	p.mu.Unlock()
	p.publish(ctx)
	if vquicCleared && p.onVQUICMappingCleared != nil {
		p.onVQUICMappingCleared()
	}
}

// PublishSSU2PeerTestResult publishes an SSU2 Peer Test verdict serialized
// under publishMu with AutoNAT publication and SetEndpointOverrides. Explicit
// static or overridden endpoints are never downgraded, and expired SSU2
// mappings are never promoted to Reachable.
func (p *natMappingPublisher) PublishSSU2PeerTestResult(ctx context.Context, result dataplane.RouterPeerTestResult) error {
	if p == nil || p.localInfo == nil {
		return nil
	}
	p.publishMu.Lock()
	defer p.publishMu.Unlock()

	p.mu.Lock()
	explicit := p.explicitEndpointConfiguredLocked()
	hasSSU2 := p.hasActiveSSU2MappingLocked()
	p.mu.Unlock()
	if explicit {
		return nil
	}
	if result.Outcome == dataplane.RouterPeerTestOK && !hasSSU2 {
		return nil
	}
	return router.PublishPeerTestResult(ctx, p.localInfo, result)
}

// PublishVQUICPeerTestResult publishes a VQUIC Peer Test verdict atomically
// serialized with AutoNAT publication and SetEndpointOverrides. Explicit static
// or overridden endpoints are never downgraded, and expired VQUIC mappings are
// never promoted to Reachable.
func (p *natMappingPublisher) PublishVQUICPeerTestResult(ctx context.Context, result dataplane.RouterPeerTestResult) error {
	if p == nil || p.localInfo == nil {
		return nil
	}
	p.publishMu.Lock()
	defer p.publishMu.Unlock()

	p.mu.Lock()
	explicit := p.explicitEndpointConfiguredLocked()
	hasVQUIC := p.hasActiveVQUICMappingLocked()
	p.mu.Unlock()
	if explicit {
		return nil
	}
	if result.Outcome == dataplane.RouterPeerTestOK && !hasVQUIC {
		return nil
	}
	return router.PublishPeerTestResult(ctx, p.localInfo, result)
}

// PublishVQUICPeerTestUnavailable applies the 30-second mixed rollout fallback
// atomically under publishMu only while an active AutoNAT VQUIC mapping exists
// and no explicit endpoint override is configured.
func (p *natMappingPublisher) PublishVQUICPeerTestUnavailable(ctx context.Context) error {
	if p == nil || p.localInfo == nil {
		return nil
	}
	p.publishMu.Lock()
	defer p.publishMu.Unlock()

	p.mu.Lock()
	explicit := p.explicitEndpointConfiguredLocked()
	hasVQUIC := p.hasActiveVQUICMappingLocked()
	p.mu.Unlock()
	if explicit || !hasVQUIC {
		return nil
	}
	return p.localInfo.PromoteReachabilityUnlessFirewalledAndPublish(ctx)
}

// SetEndpointOverrides pins operator-supplied advertised endpoints so future
// automatic NAT refreshes never clobber them, and publishes the update
// atomically serialized with background NAT publication.
func (p *natMappingPublisher) SetEndpointOverrides(ctx context.Context, updates map[string]netip.AddrPort) (bool, error) {
	if p == nil || p.localInfo == nil {
		return false, nil
	}
	p.publishMu.Lock()
	defer p.publishMu.Unlock()

	p.mu.Lock()
	prev := make(map[string]netip.AddrPort, len(p.overrides))
	for k, v := range p.overrides {
		prev[k] = v
	}
	if p.overrides == nil {
		p.overrides = make(map[string]netip.AddrPort, len(updates))
	}
	for style, addr := range updates {
		p.overrides[style] = addr
	}
	p.mu.Unlock()

	changed, err := p.localInfo.UpdateTransportEndpointsAndPublish(ctx, updates)
	if err != nil {
		p.mu.Lock()
		p.overrides = prev
		p.mu.Unlock()
		return false, err
	}
	return changed, nil
}

func (p *natMappingPublisher) publish(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	p.publishMu.Lock()
	defer p.publishMu.Unlock()
	p.mu.Lock()
	addresses := p.addressesLocked()
	update := p.reachabilityUpdateLocked()
	p.mu.Unlock()
	var err error
	switch update.mode {
	case natReachabilitySet:
		err = p.localInfo.ReplaceAddressesPreservingIntroducersAndPublish(ctx, addresses, update.value)
	case natReachabilityPromoteUnlessFirewalled:
		err = p.localInfo.ReplaceAddressesPromotingUnlessFirewalledAndPublish(ctx, addresses)
	default:
		err = p.localInfo.ReplaceAddressesPreservingStateAndPublish(ctx, addresses)
	}
	if err != nil && ctx.Err() == nil {
		p.logger.Error("automatic mapping RouterInfo publication failed", "error", err)
	}
}

// +checklocks:p.mu
func (p *natMappingPublisher) addressesLocked() []router.PublishedAddress {
	addresses := make([]router.PublishedAddress, len(p.base))
	for i := range p.base {
		addresses[i] = p.base[i]
		style := p.base[i].Transport
		if style == "SSU" {
			style = "SSU2"
		}
		if override, pinned := p.overrides[style]; pinned {
			addresses[i].Options = overrideAddressOptions(p.base[i].Options, override)
		} else if mapping := p.activeAtLocked(i); mapping != nil {
			addresses[i].Options = mappedAddressOptions(p.base[i].Options, mapping)
		} else {
			addresses[i].Options = append([]router.MappingOption(nil), p.base[i].Options...)
		}
	}
	return addresses
}

func overrideAddressOptions(base []router.MappingOption, endpoint netip.AddrPort) []router.MappingOption {
	options := make([]router.MappingOption, 0, len(base)+2)
	for _, option := range base {
		switch option.Key {
		case "host", "port":
			continue
		case "caps":
			if trimmed := stripAddressFamilyCaps(option.Value); trimmed != "" {
				options = append(options, router.MappingOption{Key: "caps", Value: trimmed})
			}
		default:
			options = append(options, option)
		}
	}
	return append(options,
		router.MappingOption{Key: "host", Value: endpoint.Addr().Unmap().String()},
		router.MappingOption{Key: "port", Value: strconv.Itoa(int(endpoint.Port()))},
	)
}

func mappedAddressOptions(base []router.MappingOption, mapping *activeNATMapping) []router.MappingOption {
	options := make([]router.MappingOption, 0, len(base)+2)
	for _, option := range base {
		if option.Key != "caps" {
			options = append(options, option)
			continue
		}
		// Published addresses infer IP family from host; strip unpublished
		// family caps ("4"/"6") while NAT-mapped.
		if trimmed := stripAddressFamilyCaps(option.Value); trimmed != "" {
			options = append(options, router.MappingOption{Key: "caps", Value: trimmed})
		}
	}
	return append(options,
		router.MappingOption{Key: "host", Value: mapping.public.String()},
		router.MappingOption{Key: "port", Value: strconv.Itoa(int(mapping.externalPort))},
	)
}

func stripAddressFamilyCaps(caps string) string {
	var b strings.Builder
	for i := range len(caps) {
		if caps[i] != '4' && caps[i] != '6' {
			b.WriteByte(caps[i])
		}
	}
	return b.String()
}

type natReachabilityMode uint8

const (
	natReachabilityPreserve natReachabilityMode = iota
	natReachabilitySet
	natReachabilityPromoteUnlessFirewalled
)

type natReachabilityUpdate struct {
	mode  natReachabilityMode
	value router.Reachability
}

// +checklocks:p.mu
func (p *natMappingPublisher) explicitEndpointConfiguredLocked() bool {
	if len(p.overrides) != 0 {
		return true
	}
	for i := range p.base {
		for _, option := range p.base[i].Options {
			if option.Key == "host" && option.Value != "" {
				return true
			}
		}
	}
	return false
}

// HasExplicitEndpoint reports whether static advertised addresses or operator
// endpoint overrides are active so dynamic Peer Test verdicts never downgrade
// operator-pinned endpoints.
func (p *natMappingPublisher) HasExplicitEndpoint() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	explicit := p.explicitEndpointConfiguredLocked()
	p.mu.Unlock()
	return explicit
}

// +checklocks:p.mu
func (p *natMappingPublisher) hasActiveMappingLocked() bool {
	for _, mapping := range p.active {
		if mapping != nil {
			return true
		}
	}
	return false
}

// +checklocks:p.mu
func (p *natMappingPublisher) hasActiveVQUICMappingLocked() bool {
	if !p.config.vquic.enabled || p.config.vquic.outboundOnly {
		return false
	}
	for i, mapping := range p.active {
		if mapping == nil || i >= len(p.base) {
			continue
		}
		if p.base[i].Transport == "VQUIC" {
			return true
		}
	}
	return false
}

// +checklocks:p.mu
func (p *natMappingPublisher) hasActiveSSU2MappingLocked() bool {
	if !p.config.ssu2.enabled || p.config.ssu2.outboundOnly {
		return false
	}
	for i, mapping := range p.active {
		if mapping == nil || i >= len(p.base) {
			continue
		}
		transport := p.base[i].Transport
		if transport == "SSU2" || transport == "SSU" {
			return true
		}
	}
	return false
}

// +checklocks:p.mu
func (p *natMappingPublisher) canExpectUDPPeerTestLocked() bool {
	// Active VQUIC mapping expects authenticated 3-party VQUIC Peer Test
	// (with a 30s mixed-rollout fallback in VQUICManager).
	if p.hasActiveVQUICMappingLocked() {
		return true
	}
	// SSU2 Peer Test requires both an active published SSU2 endpoint
	// (localSSU2Endpoint rejects unpublished SSU2) and a non-Veil transport
	// stack (when VTLS or VQUIC is enabled, TransportMux selects Veil ahead of
	// SSU2 so remote relays do not maintain active SSU2 Charlie helpers).
	if p.config.vtls.enabled || p.config.vquic.enabled {
		return false
	}
	return p.hasActiveSSU2MappingLocked()
}

// +checklocks:p.mu
func (p *natMappingPublisher) reachabilityUpdateLocked() natReachabilityUpdate {
	if p.explicitEndpointConfiguredLocked() {
		p.autoNATForcedFirewalled = false
		return natReachabilityUpdate{mode: natReachabilitySet, value: router.ReachabilityReachable}
	}
	if !p.hasActiveMappingLocked() {
		p.autoNATForcedFirewalled = true
		return natReachabilityUpdate{mode: natReachabilitySet, value: router.ReachabilityFirewalled}
	}
	if p.canExpectUDPPeerTestLocked() {
		if p.autoNATForcedFirewalled {
			// Recovering from AutoNAT's own zero-mapping Firewalled state: reset
			// to Unknown so UDP Peer Test evaluates the newly mapped endpoint.
			p.autoNATForcedFirewalled = false
			return natReachabilityUpdate{mode: natReachabilitySet, value: router.ReachabilityUnknown}
		}
		return natReachabilityUpdate{mode: natReachabilityPreserve}
	}
	wasAutoNATFirewalled := p.autoNATForcedFirewalled
	p.autoNATForcedFirewalled = false
	ssu2Inactive := !p.config.ssu2.enabled || p.config.ssu2.outboundOnly
	vquicInactive := !p.config.vquic.enabled || p.config.vquic.outboundOnly
	if wasAutoNATFirewalled || (ssu2Inactive && vquicInactive) {
		return natReachabilityUpdate{mode: natReachabilitySet, value: router.ReachabilityReachable}
	}
	return natReachabilityUpdate{mode: natReachabilityPromoteUnlessFirewalled}
}

func (p *natMappingPublisher) remove(mapping *activeNATMapping) {
	ctx, cancel := context.WithTimeout(context.Background(), natRequestTimeout)
	defer cancel()
	var err error
	if mapping.method == "natpmp" {
		err = mapping.natClient.Unmap(ctx, mapping.natMapping)
	} else {
		err = mapping.upnpClient.DeletePortMapping(ctx, mapping.upnpGateway, "", mapping.externalPort, mapping.spec.protocol)
	}
	if err != nil {
		p.logger.Warn("automatic port mapping removal failed", "transport", mapping.spec.transport, "method", mapping.method, "error", err)
	}
	if err == nil {
		p.logger.Debug("automatic port mapping removed", "transport", mapping.spec.transport, "method", mapping.method, "port", mapping.externalPort)
	}
}

func (p *natMappingPublisher) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	cancel := p.cancel
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	p.wg.Wait()
	return nil
}

func waitFor(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func interfacePrefixes() ([]netip.Prefix, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(interfaces))
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Is4() {
				prefixes = append(prefixes, prefix)
			}
		}
	}
	return prefixes, nil
}

func gatewayCandidates(prefixes []netip.Prefix) []netip.Addr {
	type candidate struct {
		address netip.Addr
		score   int
	}
	seen := make(map[netip.Addr]struct{})
	items := make([]candidate, 0, len(prefixes)*2)
	add := func(address netip.Addr, score int) {
		address = address.Unmap()
		if !address.Is4() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
			return
		}
		if _, exists := seen[address]; exists {
			return
		}
		seen[address] = struct{}{}
		items = append(items, candidate{address: address, score: score})
	}
	for _, prefix := range prefixes {
		address := prefix.Addr().Unmap()
		if !address.Is4() || address.IsLoopback() || address.IsLinkLocalUnicast() {
			continue
		}
		value := binary.BigEndian.Uint32(address.AsSlice())
		if value > 1 {
			score := 10
			if prefix.Bits() >= 30 {
				score = 100
			}
			add(ipv4FromUint32(value-1), score)
		}
		if prefix.Bits() <= 30 {
			network := prefix.Masked().Addr()
			raw := binary.BigEndian.Uint32(network.AsSlice()) + 1
			add(ipv4FromUint32(raw), 50)
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].score > items[j].score })
	if len(items) > 8 {
		items = items[:8]
	}
	result := make([]netip.Addr, len(items))
	for i := range items {
		result[i] = items[i].address
	}
	return result
}

func ipv4FromUint32(value uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
}

func routedLocalIPv4Host(ctx context.Context, host string, port uint16) (netip.Addr, error) {
	connection, err := (&net.Dialer{}).DialContext(ctx, "udp4", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		return netip.Addr{}, err
	}
	defer connection.Close()
	udp, ok := connection.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, errMappingInterfaceUnavailable
	}
	address, ok := netip.AddrFromSlice(udp.IP)
	if !ok || !address.Is4() {
		return netip.Addr{}, errMappingInterfaceNotIPv4
	}
	return address.Unmap(), nil
}

func boundAccepts(bound, internal netip.Addr) bool {
	if !bound.IsValid() || !internal.IsValid() {
		return false
	}
	bound, internal = bound.Unmap(), internal.Unmap()
	return bound.IsUnspecified() || bound == internal || bound.IsLoopback() && internal.IsLoopback()
}

func validPublicIPv4(address netip.Addr) bool {
	if !address.IsValid() || address.Zone() != "" {
		return false
	}
	address = address.Unmap()
	if !address.Is4() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return false
	}
	octets := address.As4()
	if octets[0] == 0 || (octets[0] == 100 && octets[1]&0xc0 == 64) {
		return false
	}
	return true
}

var _ router.SocketAddressPublisher = (*natMappingPublisher)(nil)
var _ router.AddressPublisherCloser = (*natMappingPublisher)(nil)
