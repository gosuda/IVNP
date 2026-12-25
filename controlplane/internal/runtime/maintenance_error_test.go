package noderuntime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"testing"
	"testing/synctest"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/internal/ingress"
)

type maintenanceErrorSource struct {
	err  error
	next func()
}

func (s maintenanceErrorSource) NextInbound(context.Context, uint64, uint32) (tunnel.InboundBuild, error) {
	if s.next != nil {
		s.next()
	}
	return tunnel.InboundBuild{}, s.err
}

func (s maintenanceErrorSource) NextOutboundForReply(context.Context, uint64, tunnel.ReplyRoute) (tunnel.OutboundBuild, error) {
	return tunnel.OutboundBuild{}, s.err
}

func newMaintenanceErrorRuntime(t *testing.T, source maintenanceErrorSource) *destinationRuntime {
	t.Helper()
	const now = uint64(100)
	pool := tunnel.NewPool(2)
	sender := new(requestDirectCapture)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: sender, Now: func() uint64 { return now }})
	builder, err := tunnel.NewBuildManager(tunnel.BuildManagerConfig{
		Runtime: runtime, Pool: pool, Sender: sender,
		ReplyKeys: dataplane.GarlicNewReplyKeyRegistry(4), Now: func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(builder.ReleaseSensitive)
	maintainer, err := tunnel.NewPairedPoolMaintainer(tunnel.PairedPoolMaintainerConfig{
		Pool: pool, Runtime: runtime, Builder: builder, InboundSource: source, OutboundSource: source,
		Now: func() uint64 { return now }, InboundTarget: 1, OutboundTarget: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := maintainer.Close(); err != nil {
			t.Error(err)
		}
	})
	return &destinationRuntime{maintainer: maintainer}
}

type testClassifiedTransportError struct {
	class error
	cause error
}

func (e *testClassifiedTransportError) Error() string {
	return e.class.Error() + ": " + e.cause.Error()
}
func (e *testClassifiedTransportError) Unwrap() error        { return e.cause }
func (e *testClassifiedTransportError) Is(target error) bool { return errors.Is(e.class, target) }

func TestMaintenanceErrorsPreserveIndependentFailures(t *testing.T) {
	failure := errors.New("invalid destination tunnel configuration")
	classifiedVQUIC := &testClassifiedTransportError{
		class: dataplane.RouterErrVQUICPeer,
		cause: errors.New("vquic: packet authentication failed"),
	}
	classifiedVQUICMultiCause := &testClassifiedTransportError{
		class: dataplane.RouterErrVQUICPeer,
		cause: errors.Join(context.DeadlineExceeded, io.EOF),
	}
	classifiedVTLS := &testClassifiedTransportError{
		class: dataplane.RouterErrVTLSPeer,
		cause: io.EOF,
	}
	classifiedRecoveredPanic := &testClassifiedTransportError{
		class: dataplane.RouterErrVQUICPeer,
		cause: ingress.ErrRecoveredPanic,
	}
	classifiedPeerDeniedMultiCause := &testClassifiedTransportError{
		class: dataplane.RouterErrPeerDenied,
		cause: errors.Join(errors.New("acl rejected"), errors.New("expired cert")),
	}
	transients := errors.Join(
		tunnel.ErrBuildPending, context.Canceled, context.DeadlineExceeded, net.ErrClosed,
		tunnel.ErrNoEligiblePeers, netdb.ErrNoFloodfill, router.ErrTransportUnavailable,
		classifiedVQUIC, classifiedVQUICMultiCause, classifiedVTLS,
		&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
	)
	tests := []struct {
		name string
		err  error
		want error
	}{
		{name: "pending", err: tunnel.ErrBuildPending},
		{name: "wrapped pending", err: fmt.Errorf("renew destination: %w", tunnel.ErrBuildPending)},
		{name: "peer denied", err: dataplane.RouterErrPeerDenied},
		{name: "wrapped peer denied", err: fmt.Errorf("dial peer: %w", dataplane.RouterErrPeerDenied)},
		{name: "classified peer denied multi-cause", err: classifiedPeerDeniedMultiCause},
		{name: "peer denied joined with failure", err: errors.Join(dataplane.RouterErrPeerDenied, failure), want: failure},
		{name: "wrapped peer denied joined with failure", err: fmt.Errorf("dial peer: %w", errors.Join(dataplane.RouterErrPeerDenied, failure)), want: failure},
		{name: "classified vquic handshake error", err: classifiedVQUIC},
		{name: "classified vquic multi-cause error", err: fmt.Errorf("dial peer: %w", classifiedVQUICMultiCause)},
		{name: "classified vtls handshake error", err: classifiedVTLS},
		{name: "transient siblings", err: fmt.Errorf("renew destination: %w", transients)},
		{name: "pending with failure", err: errors.Join(tunnel.ErrBuildPending, failure), want: failure},
		{name: "classified vquic with failure", err: errors.Join(classifiedVQUIC, failure), want: failure},
		{name: "classified multi-cause with failure", err: errors.Join(classifiedVQUICMultiCause, failure), want: failure},
		{name: "local vquic config failure", err: dataplane.RouterErrVQUICManagerConfig, want: dataplane.RouterErrVQUICManagerConfig},
		{name: "recovered panic never suppressed", err: classifiedRecoveredPanic, want: ingress.ErrRecoveredPanic},
		{name: "wrapper over join", err: fmt.Errorf("renew destination: %w", errors.Join(tunnel.ErrBuildPending, failure)), want: failure},
		{name: "transient siblings with failure", err: fmt.Errorf("renew destination: %w", errors.Join(transients, fmt.Errorf("select inbound path: %w", failure))), want: failure},
	}
	paths := []struct {
		name string
		run  func(*testing.T, *Controller, *destinationRuntime)
	}{
		{name: "destination", run: func(_ *testing.T, d *Controller, runtime *destinationRuntime) {
			d.maintainDestination(runtime)
		}},
		{name: "destination tunnels", run: func(_ *testing.T, d *Controller, runtime *destinationRuntime) {
			d.maintainDestinationTunnels(runtime)
		}},
		{name: "exploratory tunnels", run: func(t *testing.T, d *Controller, runtime *destinationRuntime) {
			ctx, cancel := context.WithCancel(d.ctx)
			d.ctx = ctx
			runtime.maintenanceMu.Lock()
			d.maintainer = runtime.maintainer
			runtime.maintenanceMu.Unlock()
			d.tunnelWake = make(chan struct{}, 1)
			d.maintenanceWG.Add(1)
			go d.tunnelMaintenanceLoop()
			defer func() { cancel(); d.maintenanceWG.Wait() }()
			d.requestExploratoryMaintenance()
			synctest.Wait()
		}},
	}
	for _, path := range paths {
		t.Run(path.name, func(t *testing.T) {
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						d, err := NewController(daemonTestConfig(t), ControllerOptions{
							SocketRuntime: new(recordingSockets), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
						})
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() {
							if err := d.Close(); err != nil {
								t.Error(err)
							}
						})
						d.ctx = t.Context()
						runtime := newMaintenanceErrorRuntime(t, maintenanceErrorSource{err: test.err})
						path.run(t, d, runtime)
						status := d.Status()
						if test.want == nil {
							if status.Error != nil {
								t.Fatalf("expected maintenance condition poisoned status: %v", status.Error)
							}
							if failures := d.registry.Snapshot().Lifecycle.Failures; failures != 0 {
								t.Fatalf("expected maintenance condition recorded %d lifecycle failures", failures)
							}
							return
						}
						if !errors.Is(status.Error, test.want) || !errors.Is(status.Error, test.err) {
							t.Fatalf("status error = %v, want genuine failure and original diagnostic context %v", status.Error, test.err)
						}
						if failures := d.registry.Snapshot().Lifecycle.Failures; failures != 1 {
							t.Fatalf("genuine maintenance failure recorded %d lifecycle failures, want 1", failures)
						}
					})
				})
			}
		})
	}
}

func TestDestinationMaintenanceSuppressesNodeShutdownErrors(t *testing.T) {
	d, err := NewController(daemonTestConfig(t), ControllerOptions{SocketRuntime: new(recordingSockets)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d.ctx = ctx
	runtime := newMaintenanceErrorRuntime(t, maintenanceErrorSource{
		err: errors.New("source closed during node shutdown"), next: cancel,
	})
	d.maintainDestination(runtime)
	if err := d.Status().Error; err != nil {
		t.Fatalf("node shutdown poisoned status: %v", err)
	}
	if failures := d.registry.Snapshot().Lifecycle.Failures; failures != 0 {
		t.Fatalf("node shutdown recorded %d lifecycle failures", failures)
	}
}

func TestDedicatedProfileExplorerAndProbeDefaults(t *testing.T) {
	cfg := daemonTestConfig(t)
	cfg.Network.Profile = "dedicated"
	cfg.NetDB.MinRouters = 2
	cfg.NetDB.RouterInfoFloodfillK = 5

	if got := explorerIdleTarget(cfg); got != daemonExplorerDedicatedIdleTarget {
		t.Fatalf("dedicated explorerIdleTarget = %d, want %d", got, daemonExplorerDedicatedIdleTarget)
	}
	if got := explorerIdleCheckInterval(cfg); got != daemonExplorerDedicatedIdleCheckIntervalMillis {
		t.Fatalf("dedicated explorerIdleCheckInterval = %d, want %d", got, daemonExplorerDedicatedIdleCheckIntervalMillis)
	}
	if got := explorerMinFloodfillTarget(cfg); got != 10 {
		t.Fatalf("dedicated explorerMinFloodfillTarget = %d, want 10", got)
	}
	if got := healthProbeMinInterval(cfg); got != 10_000 {
		t.Fatalf("dedicated healthProbeMinInterval = %d, want 10000", got)
	}
}

func TestDestinationCloseMidMaintenanceDoesNotPoisonController(t *testing.T) {
	d, err := NewController(daemonTestConfig(t), ControllerOptions{
		SocketRuntime: new(recordingSockets),
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := d.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	d.ctx = t.Context()

	var runtime *destinationRuntime
	runtime = newMaintenanceErrorRuntime(t, maintenanceErrorSource{
		err: errors.New("destination closed mid-maintenance"),
		next: func() {
			runtime.released.Store(true)
		},
	})
	d.maintainDestination(runtime)
	if statusErr := d.Status().Error; statusErr != nil {
		t.Fatalf("destination release mid-maintenance poisoned status: %v", statusErr)
	}
	if failures := d.registry.Snapshot().Lifecycle.Failures; failures != 0 {
		t.Fatalf("destination release mid-maintenance recorded %d lifecycle failures, want 0", failures)
	}
}
