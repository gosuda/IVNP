package noderuntime

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gosuda.org/ivnp/client"
	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/observability"
	"gosuda.org/ivnp/state"
)

type Options struct {
	SocketRuntime             dataplane.RouterSocketRuntime
	Transport                 dataplane.RouterTransportManager
	HTTPClient                *http.Client
	Clock                     dataplane.RouterClock
	Logger                    *slog.Logger
	Listener                  Listener
	NAT                       controlplane.NATRuntime
	PanicReporter             ingress.Reporter
	Embedded                  bool
	DisableClientDestinations bool
	RouterLimit               int
	TaintedCopy               bool
	PromoteToMaster           *bool
	LockRetryInterval         time.Duration
}

type nodeService interface {
	Start(context.Context) error
	Close() error
	Wait() error
}

type Daemon struct {
	*controlplane.Controller
	config               state.ConfigurationOperating
	registry             *observability.Registry
	listener             Listener
	services             []nodeService
	addressBook          *client.AddressBookService
	addressBookTransport *http.Transport
	samServer            *client.SimpleAnonymousMessagingServer
	control              *client.ClientControl
	httpProxy            *client.ClientHTTPProxy
	socks5               *client.ClientSOCKS5Proxy
	metrics              *http.Server
	metricsListener      net.Listener
	embedded             bool
	// +checklocks:mu
	proxyEndpoint destination.DestinationEndpoint
	mu            sync.Mutex
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
	ctx    context.Context
	// +checklocks:mu
	cancel     context.CancelFunc
	startReady chan struct{}
	closeOnce  sync.Once
	closeErr   error
	// +checklocks:mu
	err error
	wg  sync.WaitGroup
}

func New(cfg state.ConfigurationOperating, options Options) (*Daemon, error) {
	invalid := (cfg.HTTPProxy.BearerToken != "" || cfg.SOCKS5.BearerToken != "" || cfg.SAM.BearerToken != "") ||
		(cfg.HTTPProxy.Enabled && !loopbackEndpoint(cfg.HTTPProxy.Address)) ||
		(cfg.SOCKS5.Enabled && !loopbackEndpoint(cfg.SOCKS5.Address)) ||
		(cfg.SAM.Enabled && (!loopbackEndpoint(cfg.SAM.Address) || (cfg.SAM.UDPAddress.Host != "" && !loopbackEndpoint(cfg.SAM.UDPAddress)))) ||
		(cfg.Metrics.Enabled && !loopbackEndpoint(cfg.Metrics.Address) && cfg.Metrics.BearerToken == "")
	if invalid {
		return nil, client.ClientErrInvalidConfig
	}
	registry := observability.NewRegistry()
	core, err := controlplane.NewController(cfg, controlplane.ControllerOptions{
		SocketRuntime: options.SocketRuntime, Transport: options.Transport, HTTPClient: options.HTTPClient,
		Clock: options.Clock, Logger: options.Logger, NAT: options.NAT, PanicReporter: options.PanicReporter, Registry: registry,
		Embedded: options.Embedded, DisableClientDestinations: options.DisableClientDestinations,
		RouterLimit: options.RouterLimit, TaintedCopy: options.TaintedCopy,
		PromoteToMaster: options.PromoteToMaster, LockRetryInterval: options.LockRetryInterval,
	})
	if err != nil {
		return nil, err
	}
	listener := options.Listener
	if listener == nil {
		listener = nativeListener{}
	}
	d := &Daemon{Controller: core, config: cfg, registry: registry, listener: listener, embedded: options.Embedded, startReady: make(chan struct{})}
	complete := false
	defer func() {
		if !complete {
			_ = d.Close()
		}
	}()
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	reporter := nodePanicReporter{registry: registry, logger: logger, next: options.PanicReporter}
	if cfg.AddressBook.Enabled {
		addressBookStatePath := cfg.AddressBook.StatePath
		if core.TaintedDir() != "" && addressBookStatePath != "" {
			addressBookStatePath = filepath.Join(core.TaintedDir(), filepath.Base(addressBookStatePath))
		}
		addressBookHTTPClient := options.HTTPClient
		if addressBookHTTPClient == nil {
			d.addressBookTransport = newAddressBookTransport(core, d, cfg.AddressBook.RequestTimeout)
			addressBookHTTPClient = &http.Client{Transport: d.addressBookTransport}
		}
		d.addressBook, err = client.AddressBookNewService(client.AddressBookConfig{
			PrivateHostsPath: cfg.AddressBook.PrivateHostsPath, UserHostsPath: cfg.AddressBook.UserHostsPath,
			HostsPath: cfg.AddressBook.HostsPath, StatePath: addressBookStatePath,
			Subscriptions:   append([]string(nil), cfg.AddressBook.Subscriptions...),
			RefreshInterval: cfg.AddressBook.RefreshInterval, RetryInterval: cfg.AddressBook.RetryInterval,
			RequestTimeout: cfg.AddressBook.RequestTimeout, MaxEntries: cfg.AddressBook.MaxEntries,
			MaxFileBytes: cfg.AddressBook.MaxFileBytes, MaxResponseBytes: cfg.AddressBook.MaxResponseBytes,
			MaxRedirects: cfg.AddressBook.MaxRedirects, HTTPClient: addressBookHTTPClient, Logger: logger,
		})
		if err != nil {
			return nil, err
		}
		d.services = append(d.services, d.addressBook)
	}
	if cfg.SAM.Enabled {
		if !cfg.Tunnel.Enabled {
			return nil, dataplane.RouterErrDefaultDestination
		}
		udpAddress := ""
		if cfg.SAM.UDPAddress.Host != "" {
			udpAddress = cfg.SAM.UDPAddress.String()
		}
		d.samServer, err = client.SimpleAnonymousMessagingNewServer(client.SimpleAnonymousMessagingServerConfig{
			Address: cfg.SAM.Address.String(), UDPAddress: udpAddress, Listen: client.SimpleAnonymousMessagingListenFunc(listener.Listen),
			ListenPacket: client.SimpleAnonymousMessagingListenPacketFunc(listener.ListenPacket), Controller: core.DestinationController(), Resolver: d.addressBook,
			PanicReporter: reporter, Metrics: registry, MaxConnections: cfg.SAM.MaxConnections,
			MaxSessions: cfg.State.MaxDestinations, ReadinessTimeout: cfg.SAM.ReadinessTimeout, SessionQueue: cfg.SAM.SessionQueue,
			MaxSessionQueueBytes: cfg.SAM.MaxSessionQueueBytes, MaxServerQueueBytes: cfg.SAM.MaxServerQueueBytes, AllowLoopbackForward: true,
		})
		if err != nil {
			return nil, err
		}
		d.services = append(d.services, d.samServer)
	}
	if cfg.Control.Enabled {
		d.control, err = client.ClientNewControl(client.ClientControlConfig{
			ListenAddress: cfg.Control.Address.String(), AllowRemote: true, BearerToken: cfg.Control.BearerToken,
			MaxConnections: cfg.Control.MaxConnections, Status: d, Catalog: d, RouterPeers: d, Drainer: core, Listen: listener.Listen, PanicReporter: reporter,
		})
		if err != nil {
			return nil, err
		}
		d.services = append(d.services, d.control)
	}
	if cfg.HTTPProxy.Enabled {
		d.httpProxy, err = client.ClientNewHTTPProxy(client.ClientHTTPProxyConfig{
			Network: core, Resolver: d.addressBook, Outproxies: cfg.HTTPProxy.Outproxies,
			OutproxyWarmupReady: core.OutproxyReady,
			ListenAddress:       cfg.HTTPProxy.Address.String(), MaxConnections: cfg.HTTPProxy.MaxConnections,
			Listen: listener.Listen, PanicReporter: reporter,
		})
		if err != nil {
			return nil, err
		}
		d.services = append(d.services, d.httpProxy)
	}
	if cfg.SOCKS5.Enabled {
		d.socks5, err = client.ClientNewSOCKS5Proxy(client.ClientSOCKS5Config{
			Network: core, ListenAddress: cfg.SOCKS5.Address.String(), MaxConnections: cfg.SOCKS5.MaxConnections,
			Listen: listener.Listen, PanicReporter: reporter,
		})
		if err != nil {
			return nil, err
		}
		d.services = append(d.services, d.socks5)
	}
	complete = true
	return d, nil
}

func (d *Daemon) Start(parent context.Context) error {
	if d == nil {
		return net.ErrClosed
	}
	if parent == nil {
		parent = context.Background()
	}
	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return controlplane.ErrStarted
	}
	if d.closed {
		d.mu.Unlock()
		return net.ErrClosed
	}
	d.started = true
	d.ctx, d.cancel = context.WithCancel(parent)
	d.mu.Unlock()
	defer close(d.startReady)
	fail := func(err error) error {
		d.recordNodeError(err)
		d.mu.Lock()
		d.closed = true
		d.cancel()
		d.mu.Unlock()
		_ = d.closeResources()
		return err
	}
	if err := d.Controller.Start(d.ctx); err != nil {
		return fail(err)
	}
	if err := d.startProxyDestination(); err != nil {
		return fail(err)
	}
	for _, service := range d.services {
		if err := d.startNodeAllowed(); err != nil {
			return fail(err)
		}
		if err := service.Start(d.ctx); err != nil {
			return fail(err)
		}
		d.wg.Go(func() { d.recordNodeError(service.Wait()) })
	}
	if d.config.Metrics.Enabled {
		listener, err := d.listener.Listen(d.ctx, "tcp", d.config.Metrics.Address.String())
		if err != nil {
			return fail(err)
		}
		if err := d.startNodeAllowed(); err != nil {
			_ = listener.Close()
			return fail(err)
		}
		limit := max(1, d.config.Metrics.MaxConnections)
		d.metricsListener = client.ClientNewConnectionLimitedListener(listener, limit)
		handler := observability.NewHandler(d.registry, func(context.Context) observability.HealthStatus {
			if d.Status().Running {
				return observability.HealthOK
			}
			return observability.HealthUnavailable
		}, observability.HandlerConfig{
			Readiness: func(ctx context.Context) observability.HealthStatus {
				clientStatus, _ := d.ClientStatus(ctx)
				if clientStatus.Ready {
					return observability.HealthOK
				}
				return observability.HealthUnavailable
			},
		})
		if d.config.Metrics.BearerToken != "" {
			handler = observability.RequireBearer(handler, d.config.Metrics.BearerToken)
		}
		d.metrics = &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
		d.wg.Go(func() {
			if err := d.metrics.Serve(d.metricsListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				d.recordNodeError(err)
			}
		})
	}
	if err := d.startNodeAllowed(); err != nil {
		return fail(err)
	}
	d.wg.Go(func() { <-d.ctx.Done(); _ = d.Close() })
	d.wg.Go(func() { d.recordNodeError(d.Controller.Wait()); d.mu.Lock(); d.cancel(); d.mu.Unlock() })
	return nil
}

// startProxyDestination gives embedded (memory-mode) daemons a client
// destination so local proxies have a default streaming session. Persistent
// daemons already restore their destinations from encrypted state.
func (d *Daemon) startProxyDestination() error {
	proxiesEnabled := d.config.HTTPProxy.Enabled || d.config.SOCKS5.Enabled
	if !d.embedded || !d.config.Tunnel.Enabled || !proxiesEnabled {
		return nil
	}
	endpoint, err := d.DestinationController().CreateDestination(d.ctx, destination.DestinationSpec{Name: "default"})
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.proxyEndpoint = endpoint
	d.mu.Unlock()
	return nil
}

func (d *Daemon) startNodeAllowed() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.ctx.Err() != nil {
		return net.ErrClosed
	}
	return nil
}

func (d *Daemon) recordNodeError(err error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
		return
	}
	d.mu.Lock()
	if d.err == nil {
		d.err = err
	}
	if d.cancel != nil {
		d.cancel()
	}
	d.mu.Unlock()
}

func (d *Daemon) closeResources() error {
	d.closeOnce.Do(func() {
		var result error
		for i := len(d.services) - 1; i >= 0; i-- {
			result = errors.Join(result, d.services[i].Close())
		}
		if d.metrics != nil {
			result = errors.Join(result, d.metrics.Close())
		} else if d.metricsListener != nil {
			result = errors.Join(result, d.metricsListener.Close())
		}
		d.mu.Lock()
		endpoint := d.proxyEndpoint
		d.proxyEndpoint = nil
		d.mu.Unlock()
		if endpoint != nil {
			result = errors.Join(result, endpoint.Close())
		}
		if d.addressBookTransport != nil {
			d.addressBookTransport.CloseIdleConnections()
		}
		d.closeErr = errors.Join(result, d.Controller.Close())
	})
	return d.closeErr
}

func (d *Daemon) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	d.closed = true
	started := d.started
	if d.cancel != nil {
		d.cancel()
	}
	d.mu.Unlock()
	if started {
		<-d.startReady
	}
	return d.closeResources()
}

func (d *Daemon) Wait() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	if !d.started {
		err := d.err
		d.mu.Unlock()
		return err
	}
	d.mu.Unlock()
	<-d.startReady
	d.wg.Wait()
	coreErr := d.Controller.Wait()
	d.mu.Lock()
	err := d.err
	d.mu.Unlock()
	return errors.Join(err, coreErr)
}

func (d *Daemon) Status() controlplane.Status {
	if d == nil {
		return controlplane.Status{}
	}
	status := d.Controller.Status()
	d.mu.Lock()
	status.Running = status.Running && d.started && !d.closed
	status.Error = errors.Join(status.Error, d.err)
	d.mu.Unlock()
	return status
}

func (d *Daemon) ClientStatus(ctx context.Context) (controlplane.ManagementStatus, error) {
	status, err := d.Controller.ClientStatus(ctx)
	nodeStatus := d.Status()
	status.Ready = status.Ready && nodeStatus.Running
	return status, errors.Join(err, nodeStatus.Error)
}

// ServiceListeners reports which client services hold a bound listener.
// A service that is disabled, not yet started, or closed reports false.
type ServiceListeners struct {
	HTTPProxy bool
	SOCKS5    bool
	SAM       bool
	Control   bool
	Metrics   bool
}

// ServiceListeners returns the listener state of node-owned client services.
func (d *Daemon) ServiceListeners() ServiceListeners {
	if d == nil {
		return ServiceListeners{}
	}
	d.mu.Lock()
	active := d.started && !d.closed
	d.mu.Unlock()
	if !active {
		return ServiceListeners{}
	}
	// Start publishes service fields before closing startReady.
	select {
	case <-d.startReady:
	default:
		return ServiceListeners{}
	}
	return ServiceListeners{
		HTTPProxy: d.httpProxy != nil && d.httpProxy.Addr() != nil,
		SOCKS5:    d.socks5 != nil && d.socks5.Addr() != nil,
		SAM:       d.samServer != nil && d.samServer.Addr() != nil,
		Control:   d.control != nil && d.control.Addr() != nil,
		Metrics:   d.metricsListener != nil,
	}
}

// Listener provides stream and packet listening interfaces for node services.
type Listener interface {
	Listen(context.Context, string, string) (net.Listener, error)
	ListenPacket(context.Context, string, string) (net.PacketConn, error)
}

// ListenerFunc adapts a stream-only listener function to the Listener interface.
type ListenerFunc func(context.Context, string, string) (net.Listener, error)

func (f ListenerFunc) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return f(ctx, network, address)
}
func (ListenerFunc) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, ErrPacketListenerUnsupported
}

type PacketListenerFunc func(context.Context, string, string) (net.PacketConn, error)

type ListenerFuncs struct {
	Stream ListenerFunc
	Packet PacketListenerFunc
}

func (f ListenerFuncs) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	if f.Stream == nil {
		return nil, net.ErrClosed
	}
	return f.Stream(ctx, network, address)
}
func (f ListenerFuncs) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	if f.Packet == nil {
		return nil, ErrPacketListenerUnsupported
	}
	return f.Packet(ctx, network, address)
}

type nativeListener struct{}

func (nativeListener) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	lc := net.ListenConfig{KeepAlive: -1}
	lc.SetMultipathTCP(false)
	return lc.Listen(ctx, network, address)
}
func (nativeListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
}

var ErrPacketListenerUnsupported = errors.New("node: packet listener edge not configured")

type nodePanicReporter struct {
	registry *observability.Registry
	logger   *slog.Logger
	next     ingress.Reporter
}

func (r nodePanicReporter) ReportRecoveredPanic(p ingress.Panic) {
	r.registry.IncIngressRecoveredPanics()
	if r.next != nil {
		r.next.ReportRecoveredPanic(p)
		return
	}
	r.logger.Error("contained untrusted ingress panic", "boundary", p.Boundary, "peer", p.Peer, "type", p.ValueType)
}

func loopbackEndpoint(endpoint state.ConfigurationEndpoint) bool {
	if endpoint.Host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(endpoint.Host)
	return err == nil && address.IsLoopback()
}

func newAddressBookTransport(core *controlplane.Controller, d *Daemon, requestTimeout time.Duration) *http.Transport {
	if requestTimeout <= 0 {
		requestTimeout = 30 * time.Second
	}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
				portStr = "80"
			}
			port, _ := strconv.Atoi(portStr)
			if port <= 0 {
				port = 80
			}
			if strings.HasSuffix(strings.ToLower(host), ".i2p") {
				target := host
				if d.addressBook != nil {
					if resolved, resErr := d.addressBook.ResolveDestination(ctx, host); resErr == nil && resolved != "" {
						target = resolved
					}
				}
				return core.DialI2P(ctx, net.JoinHostPort(target, strconv.Itoa(port)))
			}
			d := net.Dialer{Timeout: 30 * time.Second, KeepAlive: -1}
			d.SetMultipathTCP(false)
			return d.DialContext(ctx, network, addr)
		},
		DisableCompression:    false,
		ForceAttemptHTTP2:     true,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: requestTimeout,
	}
}
