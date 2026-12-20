package noderuntime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/sched"
	"github.com/ironpark/homun/stateful"
	"gosuda.org/ivnp/client"
	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
	"gosuda.org/ivnp/state"
)

// TestPrepareMultiLegUnknownScheduleDoesNotExpandToAllNetworks reproduces a
// fail-open routing bug: when WithDomainDialSchedule specifies only unknown
// network names, PrepareMultiLeg silently drops every leg and falls back to
// dialing ALL member networks (turning a typoed single-leg or sequential dial
// into an unintended parallel dial across the entire domain).
func TestPrepareMultiLegUnknownScheduleDoesNotExpandToAllNetworks(t *testing.T) {
	networks := []string{"netA", "netB", "netC"}
	regs := map[string]*observability.Registry{
		"netA": observability.NewRegistry(),
		"netB": observability.NewRegistry(),
		"netC": observability.NewRegistry(),
	}
	coord := newMigrationCoordinator("sched-bug", networks, regs, defaultBalancedRoutePolicy{}, 8)
	defer coord.Stop()

	badNames := []string{"typo", "unknown-net", "netZ"}
	homun.Exhaust(t, func(t *homun.T) {
		badName := t.Draw("bad_net", gen.OneOf(badNames...))
		fastFail := t.Draw("fast_fail", gen.Bool())
		t.CoverOneOf("bad_net", 10, badName, badNames...)
		t.CoverBool("fast_fail", 20, 20, fastFail)

		ctx := WithDomainDialSchedule(context.Background(), DomainDialSchedule{
			Legs:            []DomainDialLeg{{Network: badName, After: 0}},
			FastFailAdvance: fastFail,
		})
		plan, err := coord.PrepareMultiLeg(ctx, foundation.Hash{1}, "")
		expanded := err == nil && len(plan.Legs) == len(networks)
		t.Always("unknown_schedule_rejected_not_expanded", !expanded,
			"PrepareMultiLeg(Legs=[%q]) returned err=%v with %d legs (expanded to all member networks)",
			badName, err, len(plan.Legs))
	}, homun.WithStrictCoverage())
}

func TestDaemonConfigValidationAndLoopbackHardening(t *testing.T) {
	nonLoopback := []string{"0.0.0.0", "::", "192.168.1.1", "10.0.0.1", "LOCALHOST", "example.com"}
	loopback := []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"}

	homun.Check(t, func(t *homun.T) {
		target := t.Draw("target", gen.IntRange(0, 5))
		useBadHost := t.Draw("use_bad_host", gen.Bool())
		host := ""
		if useBadHost {
			host = t.Draw("bad_host", gen.OneOf(nonLoopback...))
		} else {
			host = t.Draw("good_host", gen.OneOf(loopback...))
		}
		t.CoverOneOf("target", 5, target, 0, 1, 2, 3, 4, 5)
		t.CoverBool("use_bad_host", 20, 20, useBadHost)

		cfg := state.ConfigurationDefaultOperating()
		cfg.DataDir, cfg.StateDir, cfg.StatePath, cfg.KeyPath = "", "", "", ""
		cfg.NTCP2.Enabled, cfg.SSU2.Enabled, cfg.Reseed.Enabled = false, false, false
		cfg.AddressBook.Enabled, cfg.SAM.Enabled = false, false
		cfg.HTTPProxy.Enabled, cfg.SOCKS5.Enabled = false, false
		cfg.Control.Enabled, cfg.Metrics.Enabled = false, false

		expectInvalid := useBadHost
		switch target {
		case 0:
			cfg.HTTPProxy.Enabled = true
			cfg.HTTPProxy.Address = state.ConfigurationEndpoint{Host: host, Port: 0}
		case 1:
			cfg.SOCKS5.Enabled = true
			cfg.SOCKS5.Address = state.ConfigurationEndpoint{Host: host, Port: 0}
		case 2:
			cfg.SAM.Enabled = true
			cfg.SAM.Address = state.ConfigurationEndpoint{Host: host, Port: 0}
		case 3:
			cfg.SAM.Enabled = true
			cfg.SAM.Address = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
			cfg.SAM.UDPAddress = state.ConfigurationEndpoint{Host: host, Port: 0}
		case 4:
			cfg.Metrics.Enabled = true
			cfg.Metrics.Address = state.ConfigurationEndpoint{Host: host, Port: 0}
			cfg.Metrics.BearerToken = ""
		case 5:
			cfg.HTTPProxy.BearerToken = "forbidden"
			expectInvalid = true
		}

		if expectInvalid {
			d, err := New(cfg, Options{Embedded: true})
			t.Always("invalid_cfg_rejected", d == nil && errors.Is(err, client.ClientErrInvalidConfig),
				"target=%d host=%q -> d=%v err=%v want ClientErrInvalidConfig", target, host, d, err)
			return
		}
		got := loopbackEndpoint(state.ConfigurationEndpoint{Host: host})
		t.Always("loopback_accepted", got, "loopbackEndpoint(%q) = false", host)
	}, homun.WithChecks(200), homun.WithStrictCoverage())
}

type trackingListener struct {
	net.Listener
	closed atomic.Bool
}

func (l *trackingListener) Close() error {
	l.closed.Store(true)
	return l.Listener.Close()
}

func TestDaemonPartialListenerFailureRollbackCheck(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		enableSAM := t.Draw("sam", gen.Bool())
		enableControl := t.Draw("control", gen.Bool())
		enableHTTP := t.Draw("http", gen.Bool())
		enableSOCKS := t.Draw("socks", gen.Bool())
		enableMetrics := t.Draw("metrics", gen.Bool())
		total := 0
		for _, on := range []bool{enableSAM, enableControl, enableHTTP, enableSOCKS, enableMetrics} {
			if on {
				total++
			}
		}
		t.Assume(total >= 1)
		failAt := t.Draw("fail_at", gen.IntRange(1, total))

		cfg := state.ConfigurationDefaultOperating()
		cfg.DataDir, cfg.StateDir, cfg.StatePath, cfg.KeyPath = "", "", "", ""
		cfg.Network.ID = 2
		cfg.NTCP2.Enabled, cfg.SSU2.Enabled, cfg.Reseed.Enabled = false, false, false
		cfg.AddressBook.Enabled = false
		cfg.Tunnel.Enabled = true
		cfg.Tunnel.ZeroHop = true
		cfg.Tunnel.Hops = 0
		cfg.Tunnel.ExploratoryInboundTarget = 1
		cfg.Tunnel.ExploratoryOutboundTarget = 1
		cfg.Tunnel.ClientInboundTarget = 1
		cfg.Tunnel.ClientOutboundTarget = 1
		cfg.Tunnel.Lifetime = 10 * time.Minute
		cfg.Tunnel.RenewBefore = 10 * time.Second
		cfg.SAM.Enabled = enableSAM
		cfg.SAM.Address = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
		cfg.SAM.MaxConnections = 4
		cfg.Control = state.ConfigurationListener{Enabled: enableControl, Address: state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}, BearerToken: "mining-secret", MaxConnections: 4}
		cfg.HTTPProxy.Enabled = enableHTTP
		cfg.HTTPProxy.Address = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
		cfg.HTTPProxy.MaxConnections = 4
		cfg.SOCKS5 = state.ConfigurationListener{Enabled: enableSOCKS, Address: state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}, MaxConnections: 4}
		cfg.Metrics = state.ConfigurationListener{Enabled: enableMetrics, Address: state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}, MaxConnections: 4}

		var (
			calls     atomic.Int32
			mu        sync.Mutex
			listeners []*trackingListener
		)
		injected := errors.New("injected listener bind failure")
		sockets := &nodeSockets{}
		defer sockets.Close()

		d, err := New(cfg, Options{
			Embedded:      true,
			SocketRuntime: sockets,
			Transport:     &idleNodeTransport{},
			Listener: ListenerFuncs{
				Stream: func(_ context.Context, _, address string) (net.Listener, error) {
					n := int(calls.Add(1))
					if n == failAt {
						return nil, injected
					}
					ln, lErr := net.Listen("tcp", address)
					if lErr != nil {
						return nil, lErr
					}
					tracked := &trackingListener{Listener: ln}
					mu.Lock()
					listeners = append(listeners, tracked)
					mu.Unlock()
					return tracked, nil
				},
				Packet: func(_ context.Context, _, address string) (net.PacketConn, error) {
					return net.ListenPacket("udp", address)
				},
			},
		})
		t.Always("daemon_new_ok", err == nil, "New err=%v", err)
		if err != nil {
			return
		}

		startErr := d.Start(context.Background())
		t.Always("start_returns_injected", errors.Is(startErr, injected), "Start err=%v want %v", startErr, injected)
		waitErr := d.Wait()
		t.Always("wait_returns_injected", errors.Is(waitErr, injected), "Wait err=%v want %v", waitErr, injected)
		t.Always("close_idempotent_after_fail", d.Close() == nil, "Close after failed Start failed")
		t.Always("status_not_running", !d.Status().Running, "Status().Running=true after failed Start")
		sl := d.ServiceListeners()
		t.Always("no_active_listeners_reported", !sl.SAM && !sl.Control && !sl.HTTPProxy && !sl.SOCKS5 && !sl.Metrics,
			"ServiceListeners=%+v after rollback", sl)

		mu.Lock()
		for i, ln := range listeners {
			t.Always("prior_listener_closed", ln.closed.Load(), "prior listener %d remained open after rollback", i)
		}
		mu.Unlock()
	}, homun.WithChecks(40))
}

func TestDaemonConcurrentCloseAndWaitSyncTest(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		closers := t.Draw("closers", gen.IntRange(2, 4))
		withMetrics := t.Draw("metrics", gen.Bool())
		t.CoverBool("metrics", 20, 20, withMetrics)

		homun.SyncTest(t, func(t *homun.T) {
			cfg := state.ConfigurationDefaultOperating()
			cfg.DataDir, cfg.StateDir, cfg.StatePath, cfg.KeyPath = "", "", "", ""
			cfg.Network.ID = 2
			cfg.NTCP2.Enabled, cfg.SSU2.Enabled, cfg.Reseed.Enabled = false, false, false
			cfg.AddressBook.Enabled, cfg.SAM.Enabled = false, false
			cfg.Tunnel.Enabled = false
			cfg.Metrics = state.ConfigurationListener{
				Enabled:        withMetrics,
				Address:        state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0},
				MaxConnections: 4,
			}

			sockets := &nodeSockets{}
			defer sockets.Close()
			d, err := New(cfg, Options{
				Embedded:      true,
				SocketRuntime: sockets,
				Transport:     &idleNodeTransport{},
				Listener: ListenerFunc(func(_ context.Context, _, _ string) (net.Listener, error) {
					return &nopNetListener{done: make(chan struct{})}, nil
				}),
			})
			t.Always("new_ok", err == nil, "New err=%v", err)
			if err != nil {
				return
			}
			err = d.Start(t.Context())
			t.Always("start_ok", err == nil, "Start err=%v", err)

			var wg sync.WaitGroup
			errs := make([]error, closers)
			for i := range closers {
				wg.Go(func() {
					errs[i] = d.Close()
				})
			}
			wg.Go(func() {
				_ = d.Wait()
			})
			wg.Go(func() {
				_ = d.Status()
				_ = d.ServiceListeners()
			})
			homun.Settle()
			wg.Wait()

			for i, cerr := range errs {
				t.Always("close_nil", cerr == nil, "Close[%d] err=%v", i, cerr)
			}
			t.Always("stopped_after_close", !d.Status().Running, "still running after Close")
			sl := d.ServiceListeners()
			t.Always("listeners_cleared", !sl.Metrics && !sl.Control && !sl.SAM && !sl.HTTPProxy && !sl.SOCKS5,
				"ServiceListeners=%+v after Close", sl)
		})
	}, homun.WithChecks(20), homun.WithStrictCoverage())
}

type nopNetListener struct {
	once sync.Once
	done chan struct{}
}

func (l *nopNetListener) Accept() (net.Conn, error) {
	<-l.done
	return nil, net.ErrClosed
}
func (l *nopNetListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}
func (l *nopNetListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
}

type coordSUT struct {
	coord      *MigrationCoordinator
	routeTable *dataplane.RouterDomainRouteTable
	regs       map[string]*observability.Registry
	execs      map[string]*dataplane.RouterPreparedRouteSender
	networks   []string
	remotes    []foundation.Hash
	now        time.Time
}

type coordModel struct {
	retired [3]bool
	now     time.Time
}

func newCoordSUT() *coordSUT {
	networks := []string{"netA", "netB", "netC"}
	regs := map[string]*observability.Registry{
		"netA": observability.NewRegistry(),
		"netB": observability.NewRegistry(),
		"netC": observability.NewRegistry(),
	}
	coord := newMigrationCoordinator("stateful", networks, regs, defaultBalancedRoutePolicy{}, 6)
	rt := dataplane.RouterNewDomainRouteTable(dataplane.RouterDomainRouteTableConfig{
		MaxRemotes:    5,
		OnSendFailure: coord.onSendFailure,
	})
	coord.routeTable = rt
	execs := make(map[string]*dataplane.RouterPreparedRouteSender, len(networks))
	members := make(map[string]controlplane.AttachedDestination, len(networks))
	for _, name := range networks {
		exec := &dataplane.RouterPreparedRouteSender{}
		execs[name] = exec
		netName := name
		members[name] = &stubAttachedMember{
			exec:     exec,
			inReady:  2,
			outReady: 2,
			prepareDestFn: func(_ context.Context, target foundation.Hash) error {
				coord.onPreparedRoute(netName, target, exec)
				return nil
			},
		}
	}
	coord.setMembers(members)
	remotes := make([]foundation.Hash, 6)
	for i := range remotes {
		remotes[i][0] = byte(i + 1)
	}
	return &coordSUT{
		coord:      coord,
		routeTable: rt,
		regs:       regs,
		execs:      execs,
		networks:   networks,
		remotes:    remotes,
		now:        time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestMigrationCoordinatorStateful(t *testing.T) {
	type rttArgs struct {
		remoteIdx int
		netIdx    int
		ms        int
	}
	type netArgs struct {
		remoteIdx int
		netIdx    int
		flag      bool
	}
	type changeArgs struct {
		kind   NetworkChangeKind
		netIdx int
	}

	rttGen := homun.Custom(func(s *homun.Source) rttArgs {
		return rttArgs{
			remoteIdx: s.Draw(gen.IntRange(0, 5)),
			netIdx:    s.Draw(gen.IntRange(0, 2)),
			ms:        s.Draw(gen.IntRange(1, 500)),
		}
	})
	netArgsGen := homun.Custom(func(s *homun.Source) netArgs {
		return netArgs{
			remoteIdx: s.Draw(gen.IntRange(0, 5)),
			netIdx:    s.Draw(gen.IntRange(0, 2)),
			flag:      s.Draw(gen.Bool()),
		}
	})
	changeGen := homun.Custom(func(s *homun.Source) changeArgs {
		return changeArgs{
			kind:   NetworkChangeKind(s.Draw(gen.IntRange(0, 2))),
			netIdx: s.Draw(gen.IntRange(0, 2)),
		}
	})

	stateful.Run(t, stateful.Config[*coordSUT, coordModel]{
		Init: func(_ *homun.T) (*coordSUT, coordModel) {
			s := newCoordSUT()
			return s, coordModel{now: s.now}
		},
		CloseSUTErr: func(s *coordSUT) error {
			s.coord.Stop()
			s.coord.Stop()
			s.routeTable.RetireAll()
			return nil
		},
		CheckInvariant: func(s *coordSUT, m coordModel) error {
			for _, name := range s.networks {
				snap := s.regs[name].Snapshot().Route
				if snap.Migrations != snap.Failovers+snap.Upgrades {
					return fmt.Errorf("registry %s migration accounting mismatch: %+v", name, snap)
				}
			}
			for _, r := range s.remotes {
				if active, ok := s.routeTable.ActiveNetwork(r); ok {
					for i, name := range s.networks {
						if active == name && m.retired[i] {
							return fmt.Errorf("remote %x active on retired network %s", r[:4], name)
						}
					}
				}
			}
			return nil
		},
		Actions: []stateful.ActionSpec[*coordSUT, coordModel]{
			stateful.VoidRule("PrepareAndEstablish", 4, netArgsGen,
				func(s *coordSUT, a netArgs) {
					name := s.networks[a.netIdx]
					s.coord.handlePrepared(coordPreparedEvent{remote: s.remotes[a.remoteIdx], netIdx: uint8(a.netIdx)}, s.now)
					if a.flag {
						s.routeTable.InstallSlot(s.remotes[a.remoteIdx], name, s.execs[name], false)
						s.coord.handleEstablished(coordEstablishedEvent{remote: s.remotes[a.remoteIdx], netIdx: uint8(a.netIdx)}, s.now)
					}
				},
				func(_ *coordModel, _ netArgs) error { return nil },
			),
			stateful.VoidRule("ObserveRTT", 4, rttGen,
				func(s *coordSUT, a rttArgs) {
					s.coord.handleTelemetry(coordTelemetryEvent{
						kind:   telemetryRTT,
						remote: s.remotes[a.remoteIdx],
						netIdx: uint8(a.netIdx),
						rtt:    time.Duration(a.ms) * time.Millisecond,
					}, s.now)
				},
				func(_ *coordModel, _ rttArgs) error { return nil },
			),
			stateful.VoidRule("ObserveInbound", 4, netArgsGen,
				func(s *coordSUT, a netArgs) {
					s.coord.handleTelemetry(coordTelemetryEvent{
						kind:    telemetryInbound,
						remote:  s.remotes[a.remoteIdx],
						netIdx:  uint8(a.netIdx),
						current: a.flag,
					}, s.now)
				},
				func(_ *coordModel, _ netArgs) error { return nil },
			),
			stateful.VoidRule("Failure", 3, netArgsGen,
				func(s *coordSUT, a netArgs) {
					idx := uint8(a.netIdx)
					if a.flag {
						idx = noNet
					}
					s.coord.handleFailure(coordFailureEvent{remote: s.remotes[a.remoteIdx], netIdx: idx}, s.now)
				},
				func(_ *coordModel, _ netArgs) error { return nil },
			),
			stateful.VoidRule("NetworkChange", 3, changeGen,
				func(s *coordSUT, a changeArgs) {
					s.coord.handleNetworkChange(NetworkChangeSignal{Kind: a.kind, Networks: []string{s.networks[a.netIdx]}}, s.now)
				},
				func(_ *coordModel, _ changeArgs) error { return nil },
			),
			stateful.VoidRule("RetireSlot", 1, gen.IntRange(0, 2),
				func(s *coordSUT, netIdx int) {
					name := s.networks[netIdx]
					s.coord.removeMember(name)
					s.routeTable.RetireSlot(name)
					s.coord.onSlotRetired(name)
				},
				func(m *coordModel, netIdx int) error {
					m.retired[netIdx] = true
					return nil
				},
			),
			stateful.VoidRule("Tick", 2, gen.IntRange(1, 35),
				func(s *coordSUT, secs int) {
					s.now = s.now.Add(time.Duration(secs) * time.Second)
					s.coord.handleTick(s.now)
				},
				func(m *coordModel, secs int) error {
					m.now = m.now.Add(time.Duration(secs) * time.Second)
					return nil
				},
			),
		},
		MaxSteps: 40,
	}, homun.WithChecks(60))
}

func TestMigrationCoordinatorConcurrencySched(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		sched.Run(t, sched.Config{
			PCTDepth:        2,
			DetectLockOrder: true,
			FailOnLockOrder: true,
		}, func(_ context.Context) {
			s := newCoordSUT()
			s.coord.Start()
			r := s.remotes[0]
			fb := newDomainLegFeedback(s.coord, r, "netA", false)
			var wg sched.WaitGroup
			wg.Add(4)
			sched.Go(func() {
				defer wg.Done()
				_ = fb.SendTunnel(context.Background(), dataplane.StreamingTunnelDelivery{})
				fb.Established()
			})
			sched.Go(func() {
				defer wg.Done()
				fb.Cancel()
			})
			sched.Go(func() {
				defer wg.Done()
				s.coord.ObserveRouteRTT(r, "netA", 20*time.Millisecond)
				s.coord.ObserveInboundNetwork(r, "netB", true)
				s.coord.NotifyNetworkChange(NetworkChangeSignal{Kind: NetworkChangeDown, Networks: []string{"netA"}})
				s.coord.ReportRouteSilent(r)
			})
			sched.Go(func() {
				defer wg.Done()
				s.coord.Stop()
			})
			wg.Wait()
			s.coord.Stop()
			s.routeTable.RetireAll()
		})
	}, homun.WithWorkers(1), homun.WithChecks(40))
}
