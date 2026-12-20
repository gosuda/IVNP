package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/simnet"
	"gosuda.org/ivnp/state"
)

type ifaceWrappingSocketRuntime struct {
	tag any
}

func (ifaceWrappingSocketRuntime) ListenStream(context.Context, dataplane.RouterEndpoint) (net.Listener, error) {
	return nil, net.ErrClosed
}
func (ifaceWrappingSocketRuntime) DialStream(context.Context, dataplane.RouterEndpoint) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (ifaceWrappingSocketRuntime) ListenUDP(context.Context, dataplane.RouterEndpoint) (dataplane.RouterUDPSocket, error) {
	return nil, net.ErrClosed
}

type ifaceWrappingSharedPortRuntime struct {
	dataplane.RouterSharedPortSocketRuntime
	tag any
}

// TestPrepareSharedPortSpecsInterfaceWrappingUncomparablePanics reproduces a
// runtime panic in prepareSharedPortSpecs (and collectSharedVeilMuxGroups):
// reflect.TypeOf(s).Comparable() returns true for structs with an `any` field,
// so comparing pair.base == base panics when the dynamic value is uncomparable
// (e.g., slice, map, or func).
func TestPrepareSharedPortSpecsInterfaceWrappingUncomparablePanics(t *testing.T) {
	homun.Exhaust(t, func(t *homun.T) {
		kind := t.Draw("kind", gen.IntRange(0, 3))
		target := t.Draw("target", gen.OneOf("prepareSharedPortSpecs", "collectSharedVeilMuxGroups"))
		t.CoverOneOf("kind", 10, kind, 0, 1, 2, 3)
		t.CoverOneOf("target", 20, target, "prepareSharedPortSpecs", "collectSharedVeilMuxGroups")

		var tag any
		switch kind {
		case 0:
			tag = 1
		case 1:
			tag = []int{1}
		case 2:
			tag = map[string]int{"a": 1}
		case 3:
			tag = func() {}
		}

		var panicVal any
		func() {
			defer func() {
				panicVal = recover()
			}()
			op := state.ConfigurationDefaultOperating()
			op.Network.Profile = state.ConfigurationNetworkProfileDedicated
			op.Network.ID = 105
			if target == "prepareSharedPortSpecs" {
				op.NTCP2.Enabled = true
				op.NTCP2.SharePort = true
				op.NTCP2.ShareGroup = "shared-tcp"
				rt := ifaceWrappingSocketRuntime{tag: tag}
				specs := []NetworkSpec{
					{Name: "netA", Operating: op, Options: controlplane.ControllerOptions{SocketRuntime: rt}},
					{Name: "netB", Operating: op, Options: controlplane.ControllerOptions{SocketRuntime: rt}},
				}
				_ = prepareSharedPortSpecs(specs)
				return
			}
			op.VTLS.Enabled = true
			op.VTLS.OutboundOnly = false
			baseMux := dataplane.RouterNewSharedPortMux(nil)
			rt := ifaceWrappingSharedPortRuntime{RouterSharedPortSocketRuntime: baseMux, tag: tag}
			specs := []NetworkSpec{
				{Name: "netA", Operating: op, Options: controlplane.ControllerOptions{SocketRuntime: rt}},
				{Name: "netB", Operating: op, Options: controlplane.ControllerOptions{SocketRuntime: rt}},
			}
			_ = collectSharedVeilMuxGroups(specs)
		}()

		t.Always("no_uncomparable_interface_panic", panicVal == nil,
			"target=%s kind=%d panicked: %v", target, kind, panicVal)
	}, homun.WithPropID("node:uncomparable_interface_runtime"), homun.WithStrictCoverage())
}

// TestCollectSharedVeilMuxGroupsInterfaceWrappingUncomparablePanics confirms
// the same panic class in collectSharedVeilMuxGroups.
func TestCollectSharedVeilMuxGroupsInterfaceWrappingUncomparablePanics(t *testing.T) {
	homun.Exhaust(t, func(t *homun.T) {
		kind := t.Draw("kind", gen.IntRange(0, 3))
		t.CoverOneOf("kind", 10, kind, 0, 1, 2, 3)

		var tag any
		switch kind {
		case 0:
			tag = 1
		case 1:
			tag = []int{1}
		case 2:
			tag = map[string]int{"a": 1}
		case 3:
			tag = func() {}
		}

		var panicVal any
		func() {
			defer func() {
				panicVal = recover()
			}()
			op := state.ConfigurationDefaultOperating()
			op.Network.Profile = state.ConfigurationNetworkProfileDedicated
			op.Network.ID = 105
			op.VTLS.Enabled = true
			op.VTLS.OutboundOnly = false
			baseMux := dataplane.RouterNewSharedPortMux(nil)
			rt := ifaceWrappingSharedPortRuntime{RouterSharedPortSocketRuntime: baseMux, tag: tag}
			specs := []NetworkSpec{
				{Name: "netA", Operating: op, Options: controlplane.ControllerOptions{SocketRuntime: rt}},
				{Name: "netB", Operating: op, Options: controlplane.ControllerOptions{SocketRuntime: rt}},
			}
			_ = collectSharedVeilMuxGroups(specs)
		}()

		t.Always("no_veil_uncomparable_interface_panic", panicVal == nil,
			"kind=%d panicked: %v", kind, panicVal)
	}, homun.WithPropID("node:veil_uncomparable_interface_runtime"), homun.WithStrictCoverage())
}

func TestNewEmbeddedRouterNetworksValidationAndNilReceiverExhaust(t *testing.T) {
	homun.Exhaust(t, func(t *homun.T) {
		caseIdx := t.Draw("case", gen.IntRange(0, 4))
		t.CoverOneOf("case", 10, caseIdx, 0, 1, 2, 3, 4)

		op := state.ConfigurationDefaultOperating()
		op.DataDir, op.StateDir, op.StatePath, op.KeyPath = "", "", "", ""
		op.NTCP2.Enabled, op.SSU2.Enabled, op.Reseed.Enabled = false, false, false
		op.SAM.Enabled, op.AddressBook.Enabled = false, false

		switch caseIdx {
		case 0:
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			r, err := NewEmbeddedRouterNetworks(ctx, []NetworkSpec{{Name: "a", Operating: op}}, "a")
			t.Always("canceled_ctx_rejected", r == nil && errors.Is(err, context.Canceled), "got r=%v err=%v", r, err)
		case 1:
			r, err := NewEmbeddedRouterNetworks(context.Background(), nil, "a")
			t.Always("empty_specs_rejected", r == nil && errors.Is(err, errNetworkSpecRequired), "got r=%v err=%v", r, err)
		case 2:
			r, err := NewEmbeddedRouterNetworks(context.Background(), []NetworkSpec{{Name: "", Operating: op}}, "")
			t.Always("empty_name_rejected", r == nil && err != nil, "got r=%v err=%v", r, err)
		case 3:
			r, err := NewEmbeddedRouterNetworks(context.Background(), []NetworkSpec{{Name: "dup", Operating: op}, {Name: "dup", Operating: op}}, "dup")
			t.Always("duplicate_name_rejected", r == nil && err != nil, "got r=%v err=%v", r, err)
		case 4:
			r, err := NewEmbeddedRouterNetworks(context.Background(), []NetworkSpec{{Name: "only", Operating: op}}, "missing")
			t.Always("unknown_default_rejected", r == nil && err != nil, "got r=%v err=%v", r, err)
		}
	}, homun.WithPropID("node:validation_exhaust"), homun.WithStrictCoverage())

	// Exhaustive nil-receiver safety check.
	homun.Exhaust(t, func(t *homun.T) {
		var r *EmbeddedRouter
		t.Always("nil_context", r.Context("x") == nil, "expected nil")
		t.Always("nil_default", r.Default() == nil, "expected nil")
		t.Always("nil_networks", r.Networks() == nil, "expected nil")
		t.Always("nil_hash", r.Hash() == (foundation.Hash{}), "expected zero hash")
		_, err := r.ExportLocalRouterInfo("")
		t.Always("nil_export_local", errors.Is(err, net.ErrClosed), "got %v", err)
		_, ok := r.ExportPeerRouterInfo("", foundation.Hash{})
		t.Always("nil_export_peer", !ok, "expected false")
		_, err = r.ImportRouterInfo(context.Background(), "", nil)
		t.Always("nil_import", errors.Is(err, net.ErrClosed), "got %v", err)
		t.Always("nil_drain", r.Drain(context.Background()) == nil, "expected nil")
		_, err = r.MetricsSnapshot("")
		t.Always("nil_metrics", errors.Is(err, net.ErrClosed), "got %v", err)
		t.Always("nil_wait_ready", errors.Is(r.WaitReady(context.Background()), net.ErrClosed), "expected ErrClosed")
		t.Always("nil_wait_ready_net", errors.Is(r.WaitReadyNetwork(context.Background(), "x"), net.ErrClosed), "expected ErrClosed")
		t.Always("nil_wait_ready_all", errors.Is(r.WaitReadyAll(context.Background()), net.ErrClosed), "expected ErrClosed")
		_, err = r.ListenAddrs("")
		t.Always("nil_listen_addrs", errors.Is(err, net.ErrClosed), "got %v", err)
		err = r.UpdateAdvertisedAddrs(context.Background(), "", nil)
		t.Always("nil_update_addrs", errors.Is(err, net.ErrClosed), "got %v", err)
		err = r.NotifyNetworkChange(context.Background(), NetworkChangeDown, nil, false)
		t.Always("nil_notify", errors.Is(err, net.ErrClosed), "got %v", err)
		t.Always("nil_close", r.Close() == nil, "expected nil")
	}, homun.WithPropID("node:nil_receiver_exhaust"))
}

func TestEmbeddedRouterConcurrentCloseAndDrainSyncTest(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		closers := t.Draw("closers", gen.IntRange(2, 4))
		resetConn := t.Draw("reset_conn", gen.Bool())
		netCount := t.Draw("net_count", gen.IntRange(1, 2))
		t.CoverBool("reset_conn", 20, 20, resetConn)
		t.CoverOneOf("net_count", 20, netCount, 1, 2)

		homun.SyncTest(t, func(t *homun.T) {
			netw := simnet.NewNetwork(simnet.Config{})
			defer func() { _ = netw.Close() }()

			specs := make([]NetworkSpec, netCount)
			for i := range netCount {
				host := netw.Host(fmt.Sprintf("n%d", i))
				cfg := state.ConfigurationDefaultOperating()
				cfg.DataDir, cfg.StateDir, cfg.StatePath, cfg.KeyPath = "", "", "", ""
				cfg.NTCP2.Enabled, cfg.SSU2.Enabled, cfg.Reseed.Enabled = true, false, false
				ep := state.ConfigurationEndpoint{Host: host.Addr().String(), Port: uint16(32768 + i)}
				cfg.NTCP2.Bind = ep
				cfg.NTCP2.Advertised = ep
				cfg.SAM.Enabled, cfg.AddressBook.Enabled = false, false
				cfg.Network.ID = uint32(105 + i)
				cfg.Network.Profile = state.ConfigurationNetworkProfileDedicated
				specs[i] = NetworkSpec{
					Name:      fmt.Sprintf("net%d", i),
					Operating: cfg,
					Options:   controlplane.ControllerOptions{SocketRuntime: &embeddedSocketRuntime{host: host}},
				}
			}

			r, err := NewEmbeddedRouterNetworks(t.Context(), specs, "net0")
			t.Always("router_started", err == nil, "NewEmbeddedRouterNetworks err=%v", err)
			if err != nil {
				return
			}

			var wg sync.WaitGroup
			closeErrs := make([]error, closers)
			for i := range closers {
				wg.Go(func() {
					closeErrs[i] = r.Close()
				})
			}
			wg.Go(func() {
				_ = r.Drain(context.Background())
			})
			wg.Go(func() {
				_ = r.NotifyNetworkChange(context.Background(), NetworkChangeTopology, nil, resetConn)
			})
			homun.Settle()
			wg.Wait()

			for i, cerr := range closeErrs {
				t.Always("close_idempotent_nil", cerr == nil, "closer[%d] err=%v", i, cerr)
			}
			t.Always("second_close_nil", r.Close() == nil, "second Close returned non-nil")
			_, err = r.ExportLocalRouterInfo("net0")
			t.Always("export_after_close_err", errors.Is(err, net.ErrClosed), "got %v", err)
		})
	}, homun.WithChecks(20), homun.WithStrictCoverage())
}
