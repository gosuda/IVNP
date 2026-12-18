package router

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/stateful"
	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
)

func TestPreparedRoutesLocalLeaseSetRefreshAllowsSendUntilEffectiveExpires(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		baseNow := uint64(10_000)
		initialRouteTTL := t.Draw("initial_route_ttl", gen.UintRange[uint64](100, 1000))
		extraPathTTL := t.Draw("extra_path_ttl", gen.UintRange[uint64](100, 2000))
		extraLocalLSTTL := t.Draw("extra_local_ls_ttl", gen.UintRange[uint64](100, 2000))

		initialExpires := baseNow + initialRouteTTL
		pathExpires := initialExpires + extraPathTTL
		refreshedLSExpires := initialExpires + extraLocalLSTTL
		effectiveLimit := min(pathExpires, refreshedLSExpires)
		sendNow := t.Draw("send_now", gen.UintRange(initialExpires, effectiveLimit-1))

		t.Cover("past_initial_expires", 80, sendNow >= initialExpires)

		var now atomic.Uint64
		now.Store(baseNow)
		var sent atomic.Int64

		rt := dataplanetunnel.NewRuntime(dataplanetunnel.RuntimeConfig{Now: now.Load})
		token, err := rt.RegisterOutbound(dataplanetunnel.OutboundCircuit{ID: 1, NextTunnelID: 2})
		if err != nil {
			t.Fatalf("RegisterOutbound: %v", err)
		}
		defer rt.RemoveCircuit(token)

		sender, err := NewPreparedRouteSender(PreparedRouteSenderConfig{
			Owner:  foundation.Hash{1},
			Garlic: dataplanegarlic.NewSessionManager(dataplanegarlic.SessionManagerConfig{}),
			Tunnels: preparedTestWriter(func(context.Context, dataplanetunnel.CircuitToken, dataplanetunnel.Block) error {
				sent.Add(1)
				return nil
			}),
			Now:           now.Load,
			RouteCapacity: 4,
		})
		if err != nil {
			t.Fatalf("NewPreparedRouteSender: %v", err)
		}
		defer sender.ReleaseSensitive()

		route := PreparedRoute{
			Owner:         foundation.Hash{1},
			Remote:        foundation.Hash{2},
			Generation:    1,
			KeyType:       foundation.CryptoX25519,
			KeyData:       append([]byte{9}, make([]byte, 31)...),
			Circuit:       token,
			Gateway:       foundation.Hash{3},
			TunnelID:      4,
			Expires:       initialExpires,
			PathExpires:   pathExpires,
			LocalLeaseSet: []byte("initial local ls"),
		}
		if err := sender.InstallRoute(route); err != nil {
			t.Fatalf("InstallRoute: %v", err)
		}
		sender.UpdateLocalLeaseSet(2, []byte("refreshed local ls2"), true, refreshedLSExpires)

		now.Store(sendNow)
		if !sender.HasRoute(route.Remote, 1) {
			t.Fatalf("HasRoute = false at now=%d < effectiveLimit=%d", sendNow, effectiveLimit)
		}
		if err := sender.SendRatchetReply(context.Background(), route.Remote, []byte{0xaa, 0xbb}); err != nil {
			t.Fatalf("SendRatchetReply failed at now=%d (initialExpires=%d effectiveLimit=%d) while HasRoute=true: %v",
				sendNow, initialExpires, effectiveLimit, err)
		}
		if sent.Load() != 1 {
			t.Fatalf("sent = %d, want 1", sent.Load())
		}
	}, homun.WithChecks(80), homun.WithPropID("prepared_routes_local_ls_refresh_send"))
}

type prepGenSUT struct {
	rt     *dataplanetunnel.Runtime
	token  dataplanetunnel.CircuitToken
	sender *PreparedRouteSender
}

func newPrepGenSUT() *prepGenSUT {
	nowFn := func() uint64 { return 1000 }
	rt := dataplanetunnel.NewRuntime(dataplanetunnel.RuntimeConfig{Now: nowFn})
	token, err := rt.RegisterOutbound(dataplanetunnel.OutboundCircuit{ID: 1, NextTunnelID: 2})
	if err != nil {
		panic(err)
	}
	sender, err := NewPreparedRouteSender(PreparedRouteSenderConfig{
		Owner:         foundation.Hash{1},
		Garlic:        dataplanegarlic.NewSessionManager(dataplanegarlic.SessionManagerConfig{}),
		Tunnels:       preparedTestWriter(func(context.Context, dataplanetunnel.CircuitToken, dataplanetunnel.Block) error { return nil }),
		Now:           nowFn,
		RouteCapacity: 4,
	})
	if err != nil {
		rt.RemoveCircuit(token)
		panic(err)
	}
	return &prepGenSUT{rt: rt, token: token, sender: sender}
}

func (s *prepGenSUT) close() {
	s.sender.ReleaseSensitive()
	s.rt.RemoveCircuit(s.token)
}

type prepGenModel struct {
	gen      uint64
	hasRoute bool
	routeGen uint64
}

func TestPreparedRoutesInvalidateRoutesPreservesCurrentGenerationStateful(t *testing.T) {
	t.Parallel()

	remote := foundation.Hash{2}
	makeRoute := func(sut *prepGenSUT, g uint64) PreparedRoute {
		return PreparedRoute{
			Owner:         foundation.Hash{1},
			Remote:        remote,
			Generation:    g,
			KeyType:       foundation.CryptoX25519,
			KeyData:       append([]byte{9}, make([]byte, 31)...),
			Circuit:       sut.token,
			Gateway:       foundation.Hash{3},
			TunnelID:      4,
			Expires:       5000,
			LocalLeaseSet: []byte("local ls"),
		}
	}

	installRule := stateful.StaticRule("InstallRoute", 5, gen.UintRange[uint64](1, 4),
		func(sut *prepGenSUT, g uint64) error {
			return sut.sender.InstallRoute(makeRoute(sut, g))
		},
		func(m *prepGenModel, g uint64, err error) error {
			if g != m.gen {
				if err == nil {
					return fmt.Errorf("InstallRoute(gen=%d) succeeded with model gen=%d", g, m.gen)
				}
				return nil
			}
			if err != nil {
				return fmt.Errorf("InstallRoute(gen=%d) with model gen=%d failed: %v", g, m.gen, err)
			}
			m.hasRoute = true
			m.routeGen = g
			return nil
		},
	)

	invalidateRule := stateful.StaticRule("InvalidateRoutes", 4, gen.UintRange[uint64](1, 4),
		func(sut *prepGenSUT, g uint64) struct{} {
			sut.sender.InvalidateRoutes(g)
			return struct{}{}
		},
		func(m *prepGenModel, g uint64, _ struct{}) error {
			if g > m.gen {
				m.gen = g
			}
			if m.hasRoute && m.routeGen < m.gen {
				m.hasRoute = false
				m.routeGen = 0
			}
			return nil
		},
	)

	hasRouteRule := stateful.StaticRule("CheckRoute", 4, gen.Const(struct{}{}),
		func(sut *prepGenSUT, _ struct{}) bool {
			_, ok := sut.sender.RouteReceipt(remote)
			return ok
		},
		func(m *prepGenModel, _ struct{}, got bool) error {
			if got != m.hasRoute {
				return fmt.Errorf("HasRoute = %t, want %t (model gen=%d routeGen=%d)", got, m.hasRoute, m.gen, m.routeGen)
			}
			return nil
		},
	)

	stateful.Run(t, stateful.Config[*prepGenSUT, prepGenModel]{
		MaxSteps: 20,
		NewSUT:   newPrepGenSUT,
		CloseSUT: func(s *prepGenSUT) { s.close() },
		NewModel: func() prepGenModel { return prepGenModel{gen: 1} },
		Actions:  []stateful.ActionSpec[*prepGenSUT, prepGenModel]{installRule, invalidateRule, hasRouteRule},
		CheckInvariant: func(sut *prepGenSUT, m prepGenModel) error {
			sut.sender.routesMu.RLock()
			retiring := len(sut.sender.retiring)
			sut.sender.routesMu.RUnlock()
			if retiring != 0 {
				return fmt.Errorf("leaked %d entries in retiring (model gen=%d routeGen=%d)", retiring, m.gen, m.routeGen)
			}
			return nil
		},
	}, homun.WithChecks(80), homun.WithPropID("prepared_routes_invalidate_generation_stateful"))

	stateful.RunParallel(t, stateful.ParallelConfig[*prepGenSUT, prepGenModel]{
		Config: stateful.Config[*prepGenSUT, prepGenModel]{
			NewSUT:   newPrepGenSUT,
			CloseSUT: func(s *prepGenSUT) { s.close() },
			NewModel: func() prepGenModel { return prepGenModel{gen: 1} },
			Actions:  []stateful.ActionSpec[*prepGenSUT, prepGenModel]{installRule, invalidateRule, hasRouteRule},
		},
		Workers:          3,
		MaxPrefixSteps:   2,
		MaxParallelSteps: 3,
		ParallelRetries:  4,
		AttemptTimeout:   2 * time.Second,
		CloneModel:       func(m prepGenModel) prepGenModel { return m },
		EqualModel:       func(a, b prepGenModel) bool { return a == b },
		HashModel:        func(m prepGenModel) uint64 { return m.gen*17 + m.routeGen*3 + boolToU64(m.hasRoute) },
		FinalSnapshot: func(sut *prepGenSUT) func(prepGenModel) error {
			_, has := sut.sender.RouteReceipt(remote)
			sut.sender.routesMu.RLock()
			retiring := len(sut.sender.retiring)
			sut.sender.routesMu.RUnlock()
			return func(m prepGenModel) error {
				if has != m.hasRoute {
					return fmt.Errorf("final HasRoute = %t, want %t (model gen=%d routeGen=%d)", has, m.hasRoute, m.gen, m.routeGen)
				}
				if retiring != 0 {
					return fmt.Errorf("final leaked %d entries in retiring (model gen=%d routeGen=%d)", retiring, m.gen, m.routeGen)
				}
				return nil
			}
		},
	}, homun.WithChecks(40), homun.WithPropID("prepared_routes_invalidate_generation_parallel"))
}

func boolToU64(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}
