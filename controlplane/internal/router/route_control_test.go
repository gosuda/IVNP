package router

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	controlplanetunnel "gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

var errRemoteLeaseVanished = errors.New("remote lease vanished")

func routeControlFixture(t testing.TB, prepare func(context.Context, foundation.Hash) error, localLeases ...foundation.NetworkDatabaseLease) (*StreamingTunnelSender, []dataplane.StreamingTunnelDelivery, *controlPlaneTunnelSender) {
	t.Helper()
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	return routeControlFixtureForOwner(t, local, prepare, localLeases...)
}

func routeControlFixtureForOwner(t testing.TB, local foundation.LocalAddress, prepare func(context.Context, foundation.Hash) error, localLeases ...foundation.NetworkDatabaseLease) (*StreamingTunnelSender, []dataplane.StreamingTunnelDelivery, *controlPlaneTunnelSender) {
	t.Helper()
	owner := local.Hash
	database := controlplanenetdb.NewDatabase(owner, controlplanenetdb.DefaultBucketCapacity)
	if len(localLeases) == 0 {
		localLeases = []foundation.NetworkDatabaseLease{{Gateway: foundation.Hash{6}, TunnelID: 7, EndDate: 90000}}
	}
	admitLocalControlLegacyLeaseSet(t, database, local, localLeases...)
	deliveries := make([]dataplane.StreamingTunnelDelivery, 3)
	for i := range deliveries {
		remote, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		storeControlLegacyLeaseSetFor(t, database, owner, remote, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{4}, TunnelID: 5, EndDate: 100000})
		deliveries[i] = dataplane.StreamingTunnelDelivery{From: owner, To: remote.Hash, Protocol: 6, Payload: []byte("bulk packet")}
	}
	sender, wire := newRouteControlSender(t, StreamingTunnelSenderConfig{
		Owner: owner, Database: database, PrepareTunnel: prepare,
		Garlic: dataplane.GarlicNewSessionManager(dataplane.GarlicSessionManagerConfig{}),
	})
	return sender, deliveries, wire
}

func newRouteControlSender(t testing.TB, config StreamingTunnelSenderConfig) (*StreamingTunnelSender, *controlPlaneTunnelSender) {
	t.Helper()
	const now = uint64(1000)
	owner := config.Owner
	wire := new(controlPlaneTunnelSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: wire, Now: func() uint64 { return now }})
	token, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, Owner: owner, FirstHop: foundation.Hash{7}, NextTunnelID: 2, ExpiresAt: 100000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { runtime.RemoveCircuit(token) })
	pool := controlplanetunnel.NewOwnedPool(owner, 1)
	if err := pool.Add(controlplanetunnel.Entry{ID: 1, Owner: owner, Circuit: token, Direction: controlplanetunnel.Outbound, Expires: 100000}, now); err != nil {
		t.Fatal(err)
	}
	requests, err := controlplanenetdb.NewRequestManager(config.Database, dataPlaneRequestSender{}, dataPlaneReplyRoute{}, controlplanenetdb.RequestManagerConfig{Owner: owner, Capacity: 4, TimeoutMillis: 60000, Now: func() uint64 { return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := requests.Close(); err != nil {
			t.Error(err)
		}
	})
	config.Requests, config.Pool, config.Tunnels = requests, pool, runtime
	config.Now = func() uint64 { return now }
	config.PreparationCapacity, config.WaiterCapacity = 1, 2
	sender, err := NewStreamingTunnelSender(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sender.ReleaseSensitive)
	return sender, wire
}

func TestWarmSenderProgressesWhileMissesAreCoalescedAndBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		var blocked atomic.Bool
		var once sync.Once
		defer once.Do(func() { close(release) })
		sender, deliveries, _ := routeControlFixture(t, func(ctx context.Context, _ foundation.Hash) error {
			if !blocked.Load() {
				return nil
			}
			close(entered)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
			t.Fatal(err)
		}
		blocked.Store(true)
		cold := make(chan error, 2)
		go func() { cold <- sender.SendTunnel(t.Context(), deliveries[1]) }()
		<-entered
		if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
			t.Fatalf("warm send stalled behind lookup: %v", err)
		}
		if err := sender.SendTunnel(t.Context(), deliveries[2]); !errors.Is(err, dataplane.RouterErrRoutePreparationBusy) {
			t.Fatalf("excess distinct miss = %v", err)
		}
		go func() { cold <- sender.SendTunnel(t.Context(), deliveries[1]) }()
		synctest.Wait()
		if err := sender.SendTunnel(t.Context(), deliveries[1]); !errors.Is(err, dataplane.RouterErrRoutePreparationBusy) {
			t.Fatalf("excess waiting caller = %v", err)
		}
		once.Do(func() { close(release) })
		for range 2 {
			if err := <-cold; err != nil {
				t.Fatalf("coalesced miss = %v", err)
			}
		}
	})
}

func TestELSPolicyReplacementRejectsInflightPlaintextPreparation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		defer once.Do(func() { close(release) })
		sender, deliveries, wire := routeControlFixture(t, func(ctx context.Context, _ foundation.Hash) error {
			close(entered)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		pending := make(chan error, 1)
		go func() { pending <- sender.SendTunnel(t.Context(), deliveries[0]) }()
		<-entered
		legacy, ok := sender.database.LeaseSetFor(sender.owner, deliveries[0].To)
		if !ok {
			t.Fatal("missing plaintext fixture")
		}
		if err := sender.UpdateRemoteELS(map[foundation.Hash]RemoteELSContext{deliveries[0].To: {Identity: legacy.Destination}}); err != nil {
			t.Fatal(err)
		}
		once.Do(func() { close(release) })
		if err := <-pending; err == nil {
			t.Fatal("encrypted policy downgraded to plaintext")
		}
		wire.mu.Lock()
		defer wire.mu.Unlock()
		if len(wire.messages) != 0 {
			t.Fatal("stale plaintext route transmitted")
		}
	})
}

func TestLocalPublicationRefreshReplacesWarmBundle(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil)
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
		t.Fatal(err)
	}
	sender.pool = controlplanetunnel.NewPool(1)
	if err := sender.RefreshLocalLeaseSet(); err != nil {
		t.Fatal(err)
	}
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
		t.Fatalf("prepared send reselected pool: %v", err)
	}
	sender.database.ExpireLeases(90001)
	if _, _, found := sender.database.StoredLocalLeaseSet(sender.owner); found {
		t.Fatal("local publication remains stored after its retention deadline")
	}
	if err := sender.RefreshLocalLeaseSet(); err != nil {
		t.Fatal(err)
	}
	if err := sender.SendTunnel(t.Context(), deliveries[0]); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
		t.Fatalf("publication refresh kept old circuit/bundle: %v", err)
	}
}

func TestLocalPublicationRenewalDoesNotRejectUnsentPayload(t *testing.T) {
	for _, phase := range []string{"during preparation", "after installation"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, err := foundation.GenerateLocalAddress()
				if err != nil {
					t.Fatal(err)
				}
				entered, release := make(chan struct{}), make(chan struct{})
				var unblock, first sync.Once
				defer unblock.Do(func() { close(release) })
				sender, deliveries, _ := routeControlFixtureForOwner(t, local, func(ctx context.Context, _ foundation.Hash) error {
					var err error
					first.Do(func() {
						close(entered)
						select {
						case <-release:
						case <-ctx.Done():
							err = ctx.Err()
						}
					})
					return err
				}, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{6}, TunnelID: 7, EndDate: 30000})
				result := make(chan error, 1)
				go func() { result <- sender.SendTunnel(t.Context(), deliveries[0]) }()
				<-entered
				var reply dataplane.RouterRatchetReplyReservation
				if phase == "after installation" {
					reply, err = sender.ReserveRatchetReply(deliveries[0].To)
					if err != nil {
						t.Fatal(err)
					}
					defer reply.Release()
					unblock.Do(func() { close(release) })
					synctest.Wait()
					if _, ok := sender.execution.RouteReceipt(deliveries[0].To); !ok {
						t.Fatal("route was not installed before publication renewal")
					}
				}
				admitLocalControlLegacyLeaseSet(t, sender.database, local, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{8}, TunnelID: 9, EndDate: 90000})
				if err := sender.RefreshLocalLeaseSet(); err != nil {
					t.Fatal(err)
				}
				unblock.Do(func() { close(release) })
				if reply != nil {
					reply.Release()
				}
				if err := <-result; err != nil {
					t.Fatalf("renewal rejected unsent payload: %v", err)
				}
				receipt, ok := sender.execution.RouteReceipt(deliveries[0].To)
				if !ok || receipt.Expires != 90000 {
					t.Fatalf("replacement route = %+v, present=%t; want renewed return lease deadline 90000", receipt, ok)
				}
			})
		})
	}
}

func TestRouteReacquisitionStopsWhenCallerCancels(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sender *StreamingTunnelSender
	prepare := func(context.Context, foundation.Hash) error {
		if err := sender.UpdateRemoteELS(nil); err != nil {
			return err
		}
		cancel()
		return nil
	}
	sender, deliveries, wire := routeControlFixture(t, prepare)
	if err := sender.SendTunnel(ctx, deliveries[0]); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled route re-acquisition = %v", err)
	}
	wire.mu.Lock()
	defer wire.mu.Unlock()
	if len(wire.messages) != 0 {
		t.Fatal("canceled route re-acquisition transmitted payload")
	}
}

func TestRouteReacquisitionDoesNotReplayTransportFailure(t *testing.T) {
	sender, deliveries, wire := routeControlFixture(t, nil)
	failure := errors.New("tunnel write failed after admission")
	wire.handle = func(context.Context, foundation.I2NPMessage) error { return failure }
	if err := sender.SendTunnel(t.Context(), deliveries[0]); !errors.Is(err, failure) {
		t.Fatalf("admitted tunnel write = %v", err)
	}
	wire.mu.Lock()
	defer wire.mu.Unlock()
	if len(wire.messages) != 1 {
		t.Fatalf("failed tunnel write was replayed: %d frames", len(wire.messages))
	}
}

func TestFailedSendPreservesConcurrentRouteReplacement(t *testing.T) {
	for _, handshake := range []bool{false, true} {
		name := "established"
		if handshake {
			name = "handshake"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sender, deliveries, wire := routeControlFixture(t, nil)
				feedback, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
				if err != nil {
					t.Fatal(err)
				}
				receipt, ok := sender.execution.RouteReceipt(deliveries[0].To)
				if !ok {
					t.Fatal("missing initial route")
				}
				entered, release := make(chan struct{}), make(chan struct{})
				var unblock sync.Once
				defer unblock.Do(func() { close(release) })
				wire.handle = func(context.Context, foundation.I2NPMessage) error {
					close(entered)
					<-release
					return dataplane.RouterErrSSU2SendStalled
				}
				result := make(chan error, 1)
				go func() {
					if handshake {
						result <- feedback.SendTunnel(t.Context(), deliveries[0])
					} else {
						result <- sender.SendTunnel(t.Context(), deliveries[0])
					}
				}()
				<-entered
				if !sender.execution.RetireUnresponsiveRoute(receipt) {
					t.Fatal("could not detach blocked route")
				}
				if err := sender.PrepareDestination(t.Context(), deliveries[0].To); err != nil {
					t.Fatal(err)
				}
				replacement, ok := sender.execution.RouteReceipt(deliveries[0].To)
				if !ok {
					t.Fatal("missing replacement route")
				}
				unblock.Do(func() { close(release) })
				if err := <-result; !errors.Is(err, dataplane.RouterErrSSU2SendStalled) {
					t.Fatalf("blocked send = %v", err)
				}
				wire.mu.Lock()
				wire.handle = nil
				wire.mu.Unlock()
				if err := sender.execution.SendTunnelOnRoute(t.Context(), deliveries[0], replacement); err != nil {
					t.Fatalf("old send failure retired replacement: %v", err)
				}
			})
		})
	}
}

func TestFailedRatchetReplyPreservesConcurrentRouteReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, _, wire := routeControlFixture(t, nil)
		remote, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer remote.ReleaseSensitive()
		local, err := controlplanenetdb.NewLocalLeaseSet2(remote)
		if err != nil {
			t.Fatal(err)
		}
		if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
			{Gateway: foundation.Hash{10}, TunnelID: 11, EndDate: 90000},
			{Gateway: foundation.Hash{20}, TunnelID: 21, EndDate: 90000},
		}); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n, err := local.MarshalTo(raw, 1000, remote.Sign)
		if err != nil {
			t.Fatal(err)
		}
		if err := sender.database.AdmitPrivateLeaseSet(sender.owner, foundation.I2NPDatabaseStoreMessage{Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}, 1000); err != nil {
			t.Fatal(err)
		}
		target := remote.Hash()
		if err := sender.PrepareDestination(t.Context(), target); err != nil {
			t.Fatal(err)
		}
		receipt, ok := sender.execution.RouteReceipt(target)
		if !ok {
			t.Fatal("missing initial route")
		}
		entered, release := make(chan struct{}), make(chan struct{})
		var unblock sync.Once
		defer unblock.Do(func() { close(release) })
		wire.handle = func(context.Context, foundation.I2NPMessage) error {
			close(entered)
			<-release
			return dataplane.RouterErrSSU2SendStalled
		}
		reservation, err := sender.ReserveRatchetReply(target)
		if err != nil {
			t.Fatal(err)
		}
		defer reservation.Release()
		if err := reservation.Activate(); err != nil {
			t.Fatal(err)
		}
		if err := reservation.Send(t.Context(), []byte{1, 2, 3}); err != nil {
			t.Fatal(err)
		}
		<-entered
		if !sender.execution.RetireUnresponsiveRoute(receipt) {
			t.Fatal("could not detach blocked route")
		}
		if err := sender.PrepareDestination(t.Context(), target); err != nil {
			t.Fatal(err)
		}
		replacement, ok := sender.execution.RouteReceipt(target)
		if !ok {
			t.Fatal("missing replacement route")
		}
		unblock.Do(func() { close(release) })
		if err := sender.waitForRatchetReply(t.Context(), target); !errors.Is(err, dataplane.RouterErrSSU2SendStalled) {
			t.Fatalf("blocked reply = %v", err)
		}
		wire.mu.Lock()
		wire.handle = nil
		wire.mu.Unlock()
		if err := sender.execution.SendRatchetReplyOnRoute(t.Context(), target, []byte{4}, replacement); err != nil {
			t.Fatalf("old reply failure retired replacement: %v", err)
		}
	})
}

func TestSenderRetirementCancelsBlockedPreparation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		sender, deliveries, _ := routeControlFixture(t, func(ctx context.Context, _ foundation.Hash) error { close(entered); <-ctx.Done(); return ctx.Err() })
		result := make(chan error, 1)
		go func() { result <- sender.SendTunnel(t.Context(), deliveries[0]) }()
		<-entered
		sender.ReleaseSensitive()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("retired preparation = %v", err)
		}
		if err := sender.SendTunnel(t.Context(), deliveries[0]); !errors.Is(err, dataplane.RouterErrDataPlaneConfig) {
			t.Fatalf("retired sender accepted work: %v", err)
		}
	})
}

func assertRatchetReplyCancelPreserved(t *testing.T, send func(*testing.T, *StreamingTunnelSender, dataplane.StreamingTunnelDelivery) error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		sender, deliveries, _ := routeControlFixture(t, nil)
		gate := &ratchetReplyGate{done: make(chan struct{})}
		sender.remoteMu.Lock()
		sender.setReplyGateLocked(deliveries[0].To, gate)
		sender.remoteMu.Unlock()
		result := make(chan error, 1)
		go func() { result <- send(t, sender, deliveries[0]) }()
		synctest.Wait()
		stopped := make(chan struct{})
		go func() {
			sender.ReleaseSensitive()
			close(stopped)
		}()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("blocked waitForRatchetReply = %v, want context.Canceled", err)
		}
		<-stopped
	})
}

func assertRatchetReplyTransportErrorPreserved(t *testing.T, send func(*testing.T, *StreamingTunnelSender, dataplane.StreamingTunnelDelivery) error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		sender, deliveries, _ := routeControlFixture(t, nil)
		gate := &ratchetReplyGate{done: make(chan struct{})}
		sender.remoteMu.Lock()
		sender.setReplyGateLocked(deliveries[0].To, gate)
		sender.remoteMu.Unlock()
		result := make(chan error, 1)
		go func() { result <- send(t, sender, deliveries[0]) }()
		synctest.Wait()
		sender.remoteMu.Lock()
		gate.completed = true
		gate.err = dataplane.RouterErrSSU2SendStalled
		close(gate.done)
		sender.remoteMu.Unlock()
		if err := <-result; !errors.Is(err, dataplane.RouterErrSSU2SendStalled) {
			t.Fatalf("completed waitForRatchetReply = %v, want RouterErrSSU2SendStalled", err)
		}
	})
}

func TestSendTunnelPreservesRatchetReplyErrorAndCancellationDuringRelease(t *testing.T) {
	t.Run("direct_cancel_nil_ctx", func(t *testing.T) {
		assertRatchetReplyCancelPreserved(t, func(_ *testing.T, s *StreamingTunnelSender, d dataplane.StreamingTunnelDelivery) error {
			return s.SendTunnel(nil, d)
		})
	})
	t.Run("handshake_cancel_nil_ctx", func(t *testing.T) {
		assertRatchetReplyCancelPreserved(t, func(t *testing.T, s *StreamingTunnelSender, d dataplane.StreamingTunnelDelivery) error {
			feedback, err := s.PrepareHandshake(t.Context(), d.To)
			if err != nil {
				return err
			}
			return feedback.SendTunnel(nil, d)
		})
	})
	t.Run("direct_transport_error", func(t *testing.T) {
		assertRatchetReplyTransportErrorPreserved(t, func(t *testing.T, s *StreamingTunnelSender, d dataplane.StreamingTunnelDelivery) error {
			return s.SendTunnel(t.Context(), d)
		})
	})
	t.Run("handshake_transport_error", func(t *testing.T) {
		assertRatchetReplyTransportErrorPreserved(t, func(t *testing.T, s *StreamingTunnelSender, d dataplane.StreamingTunnelDelivery) error {
			feedback, err := s.PrepareHandshake(t.Context(), d.To)
			if err != nil {
				return err
			}
			return feedback.SendTunnel(t.Context(), d)
		})
	})
}

func TestDestinationPreparationIsReusedWithoutSendingPayload(t *testing.T) {
	var preparations atomic.Int32
	sender, deliveries, wire := routeControlFixture(t, func(context.Context, foundation.Hash) error {
		preparations.Add(1)
		return nil
	})
	if err := sender.PrepareDestination(t.Context(), deliveries[0].To); err != nil {
		t.Fatal(err)
	}
	wire.mu.Lock()
	sentBeforeDial := len(wire.messages)
	wire.mu.Unlock()
	if sentBeforeDial != 0 {
		t.Fatalf("preparation sent %d application frames", sentBeforeDial)
	}
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
		t.Fatal(err)
	}
	if got := preparations.Load(); got != 1 {
		t.Fatalf("prepared route was not reused: preparations=%d", got)
	}
}

func TestLastPreparationWaiterCancelsAndJoinsWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, stopped := make(chan struct{}), make(chan struct{})
		sender, deliveries, _ := routeControlFixture(t, func(ctx context.Context, _ foundation.Hash) error {
			close(entered)
			<-ctx.Done()
			defer close(stopped)
			return ctx.Err()
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- sender.PrepareDestination(ctx, deliveries[0].To) }()
		<-entered
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled preparation = %v", err)
		}
		select {
		case <-stopped:
		default:
			t.Fatal("preparation returned before worker stopped")
		}
	})
}

func TestRatchetReplyAdmissionBoundsOwnedPacketBytes(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	reservation, err := sender.ReserveRatchetReply(foundation.Hash{8})
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Release()
	if err := reservation.Activate(); err != nil {
		t.Fatal(err)
	}
	if err := reservation.Send(t.Context(), make([]byte, foundation.I2NPI2PDMaxPayload)); !errors.Is(err, foundation.I2NPErrPayloadTooLarge) {
		t.Fatalf("oversize reply admission = %v", err)
	}
}

func TestRatchetReplyMissQueuesWithoutBlockingReceive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		sender, deliveries, wire := routeControlFixture(t, func(ctx context.Context, _ foundation.Hash) error { close(entered); <-ctx.Done(); return ctx.Err() })
		reservation, err := sender.ReserveRatchetReply(deliveries[0].To)
		if err != nil {
			t.Fatal(err)
		}
		defer reservation.Release()
		if err := reservation.Activate(); err != nil {
			t.Fatal(err)
		}
		if err := reservation.Send(t.Context(), []byte{1}); err != nil {
			t.Fatal(err)
		}
		<-entered
		if _, err := sender.ReserveRatchetReply(deliveries[0].To); !errors.Is(err, dataplane.RouterErrRoutePreparationBusy) {
			t.Fatalf("excess queued reply = %v", err)
		}
		sender.ReleaseSensitive()
		wire.mu.Lock()
		defer wire.mu.Unlock()
		if len(wire.messages) != 0 {
			t.Fatal("retired reply queue transmitted")
		}
	})
}

func TestELSPolicyReplacementRetiresWarmPlaintextRoute(t *testing.T) {
	sender, deliveries, wire := routeControlFixture(t, nil)
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
		t.Fatal(err)
	}
	legacy, ok := sender.database.LeaseSetFor(sender.owner, deliveries[0].To)
	if !ok {
		t.Fatal("missing plaintext fixture")
	}
	wire.mu.Lock()
	before := len(wire.messages)
	wire.mu.Unlock()
	if err := sender.UpdateRemoteELS(map[foundation.Hash]RemoteELSContext{deliveries[0].To: {Identity: legacy.Destination}}); err != nil {
		t.Fatal(err)
	}
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err == nil {
		t.Fatal("encrypted policy reused warm plaintext route")
	}
	wire.mu.Lock()
	defer wire.mu.Unlock()
	if len(wire.messages) != before {
		t.Fatal("encrypted policy transmitted through old plaintext route")
	}
}

func TestRoutePreparationRejectsReusedOrForeignCircuit(t *testing.T) {
	for _, scenario := range []string{"stale token", "ownerless replacement", "foreign replacement"} {
		t.Run(scenario, func(t *testing.T) {
			sender, deliveries, wire := routeControlFixture(t, nil)
			selected, ok := sender.pool.Select(controlplanetunnel.Outbound, 1000)
			if !ok {
				t.Fatal("missing selected circuit")
			}
			if !sender.tunnels.RemoveCircuit(selected.Circuit) {
				t.Fatal("failed to retire selected installation")
			}
			owner := sender.owner
			if scenario == "ownerless replacement" {
				owner = foundation.Hash{}
			}
			if scenario == "foreign replacement" {
				owner = foundation.Hash{42}
			}
			replacement, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: selected.ID, Owner: owner, FirstHop: foundation.Hash{8}, NextTunnelID: 9, ExpiresAt: 100000})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { sender.tunnels.RemoveCircuit(replacement) })
			if scenario != "stale token" {
				if !sender.pool.Remove(selected) {
					t.Fatal("failed to replace pool selection")
				}
				selected.Circuit = replacement
				if err := sender.pool.Add(selected, 1000); err != nil {
					t.Fatal(err)
				}
			}
			if err := sender.SendTunnel(t.Context(), deliveries[0]); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
				t.Fatalf("reused circuit preparation = %v", err)
			}
			wire.mu.Lock()
			defer wire.mu.Unlock()
			if len(wire.messages) != 0 {
				t.Fatal("payload escaped through an unselected installation")
			}
		})
	}
}

func TestSilentRouteRecoverySelectsAlternatePreparedCircuit(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil)
	first, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	receipt, ok := sender.execution.RouteReceipt(deliveries[0].To)
	if !ok {
		t.Fatal("missing prepared route")
	}
	// Both circuits remain eligible; failure must not tear down a shared tunnel.
	pool := controlplanetunnel.NewOwnedPool(sender.owner, 2)
	for _, entry := range sender.pool.Snapshot(1000) {
		if err := pool.Add(entry, 1000); err != nil {
			t.Fatal(err)
		}
	}
	alternate, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 11, Owner: sender.owner, FirstHop: foundation.Hash{8}, NextTunnelID: 12, ExpiresAt: 95000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(alternate) })
	if err := pool.Add(controlplanetunnel.Entry{ID: 11, Owner: sender.owner, Circuit: alternate, Direction: controlplanetunnel.Outbound, Expires: 95000}, 1000); err != nil {
		t.Fatal(err)
	}
	sender.pool = pool
	first.NoResponse()
	if sender.execution.HasRoute(deliveries[0].To, 1) {
		t.Fatal("silent route remained cached")
	}
	second, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	replacement, ok := sender.execution.RouteReceipt(deliveries[0].To)
	if !ok || replacement.Circuit != alternate || replacement.Circuit == receipt.Circuit {
		t.Fatalf("replacement route = %+v", replacement)
	}
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
		t.Fatalf("alternate route send = %v", err)
	}
	second.Established()
	established, ok := sender.execution.RouteReceipt(deliveries[0].To)
	if !ok {
		t.Fatal("missing established route receipt")
	}
	first.NoResponse()
	current, ok := sender.execution.RouteReceipt(deliveries[0].To)
	if !ok || current.Circuit != established.Circuit || current.TunnelID != established.TunnelID || current.Generation != established.Generation {
		t.Fatalf("stale timeout retired established replacement: established=%+v current=%+v ok=%t", established, current, ok)
	}
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
		t.Fatalf("stale timeout retired connected replacement: %v", err)
	}
	if pool.Count(controlplanetunnel.Outbound, 1000) != 2 {
		t.Fatal("per-destination timeout retired shared circuit")
	}
}

func TestEvictGatewayDrainsWithoutBlockingOtherPreparedSends(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		db := controlplanenetdb.NewDatabase(local.Hash, controlplanenetdb.DefaultBucketCapacity)
		admitLocalControlLegacyLeaseSet(t, db, local, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{6}, TunnelID: 7, EndDate: 90000})
		limiter, err := dataplane.RouterNewDestinationBandwidthLimiter(dataplane.RouterDestinationBandwidthConfig{
			RateBytesPerSecond: 1, BurstBytes: 16,
		})
		if err != nil {
			t.Fatal(err)
		}
		sender, wire := newRouteControlSender(t, StreamingTunnelSenderConfig{
			Owner: local.Hash, Database: db, Limiter: limiter,
			Garlic: dataplane.GarlicNewSessionManager(dataplane.GarlicSessionManagerConfig{}),
		})
		prepare := func(gateway foundation.Hash, payload string) dataplane.StreamingTunnelDelivery {
			peer, err := foundation.GenerateLocalAddress()
			if err != nil {
				t.Fatal(err)
			}
			storeControlLegacyLeaseSetFor(t, db, local.Hash, peer, foundation.NetworkDatabaseLease{Gateway: gateway, TunnelID: 5, EndDate: 100000})
			if err := sender.PrepareDestination(t.Context(), peer.Hash); err != nil {
				t.Fatal(err)
			}
			return dataplane.StreamingTunnelDelivery{From: local.Hash, To: peer.Hash, Protocol: 6, Payload: []byte(payload)}
		}
		gateway := foundation.Hash{4}
		a := prepare(gateway, "waiting for rate")
		b := prepare(foundation.Hash{9}, "b")
		if !limiter.TryAcquire(15) {
			t.Fatal("failed to leave one byte for B")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sent := make(chan error, 1)
		go func() { sent <- sender.SendTunnel(ctx, a) }()
		synctest.Wait()
		if limiter.Snapshot().Waiters != 1 {
			t.Fatal("A did not reach the limiter after route admission")
		}
		drained := make(chan struct{})
		go func() {
			sender.EvictGateway(gateway)
			close(drained)
		}()
		synctest.Wait()
		if _, ok := sender.Execution().RouteReceipt(a.To); ok {
			t.Fatal("eviction did not detach A before draining")
		}
		select {
		case <-drained:
			t.Fatal("eviction returned with A still admitted")
		default:
		}
		// A mutex wait is not durably blocked in synctest. Fail here rather
		// than deadlocking the bubble if eviction holds the registration lock.
		if !sender.remoteMu.TryLock() {
			t.Fatal("gateway A's drain holds the route registration lock")
		}
		sender.remoteMu.Unlock() // +checklocksignore
		waitCtx, stopWaiting := context.WithCancel(t.Context())
		defer stopWaiting()
		waiting := make(chan error, 1)
		go func() { waiting <- sender.PrepareDestination(waitCtx, a.To) }()
		synctest.Wait()
		select {
		case err := <-waiting:
			t.Fatalf("preparation through A escaped its drain: %v", err)
		default:
		}
		if _, ok := sender.Execution().RouteReceipt(a.To); ok {
			t.Fatal("A was reinstalled before its drain completed")
		}
		deadline, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if err := sender.SendTunnel(deadline, b); err != nil {
			t.Fatalf("prepared send through B while A drains: %v", err)
		}
		wire.mu.Lock()
		delivered := len(wire.messages) != 0
		wire.mu.Unlock()
		if !delivered || limiter.Snapshot().Waiters != 1 {
			t.Fatal("B did not reach the wire while A remained stalled")
		}
		stopWaiting()
		if err := <-waiting; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceling preparation during A's drain = %v", err)
		}
		cancel()
		if err := <-sent; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceling A = %v, want context.Canceled", err)
		}
		<-drained
	})
}

func TestDirectFallbackProbeDoesNotEscapeGatewayDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		db := controlplanenetdb.NewDatabase(local.Hash, controlplanenetdb.DefaultBucketCapacity)
		admitLocalControlLegacyLeaseSet(t, db, local, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{6}, TunnelID: 7, EndDate: 90000})
		limiter, err := dataplane.RouterNewDestinationBandwidthLimiter(dataplane.RouterDestinationBandwidthConfig{
			RateBytesPerSecond: 1, BurstBytes: 16,
		})
		if err != nil {
			t.Fatal(err)
		}
		sender, _ := newRouteControlSender(t, StreamingTunnelSenderConfig{
			Owner: local.Hash, Database: db, Limiter: limiter,
			Garlic: dataplane.GarlicNewSessionManager(dataplane.GarlicSessionManagerConfig{}),
		})
		gateway := foundation.Hash{4}
		peer, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		storeControlLegacyLeaseSetFor(t, db, local.Hash, peer, foundation.NetworkDatabaseLease{Gateway: gateway, TunnelID: 5, EndDate: 100000})
		if err := sender.PrepareDestination(t.Context(), peer.Hash); err != nil {
			t.Fatal(err)
		}
		delivery := dataplane.StreamingTunnelDelivery{From: local.Hash, To: peer.Hash, Protocol: 6, Payload: []byte("waiting for rate")}
		if !limiter.TryAcquire(15) {
			t.Fatal("failed to leave one byte for the admitted send")
		}
		sender.remoteMu.RLock()
		generation := sender.generation
		initialEvictionSeq := sender.evictionSeq
		sender.remoteMu.RUnlock()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sent := make(chan error, 1)
		go func() { sent <- sender.SendTunnel(ctx, delivery) }()
		synctest.Wait()
		if limiter.Snapshot().Waiters != 1 {
			t.Fatal("admitted send did not reach the limiter")
		}
		drained := make(chan struct{})
		go func() {
			sender.EvictGateway(gateway)
			close(drained)
		}()
		synctest.Wait()
		select {
		case <-drained:
			t.Fatal("eviction returned before the admitted send drained")
		default:
		}
		entries := sender.pool.SelectableOutbound(1000)
		if len(entries) == 0 {
			t.Fatal("missing relayed outbound entry")
		}
		circuit, ok := sender.tunnels.InspectCircuit(entries[0].ID)
		if !ok {
			t.Fatal("missing relayed outbound circuit")
		}
		snap := resolvedLeaseSet2Snapshot{
			keyType:            foundation.CryptoX25519,
			keyData:            make([]byte, 32),
			expires:            50000,
			pathExpires:        50000,
			generation:         generation,
			initialEvictionSeq: initialEvictionSeq,
		}
		feedback, retry, installErr := sender.installRelayedProbe(t.Context(), peer.Hash, snap, foundation.NetworkDatabaseLease{
			Gateway: gateway, TunnelID: 5, EndDate: 100000,
		}, entries[0], circuit)
		if installErr == nil {
			feedback.Cancel()
			t.Fatal("direct fallback probe installed through a draining gateway")
		}
		if !retry || !errors.Is(installErr, dataplane.RouterErrRouteGeneration) {
			t.Fatalf("draining probe install = retry:%t err:%v, want retryable route generation", retry, installErr)
		}
		cancel()
		if err := <-sent; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceling admitted send = %v, want context.Canceled", err)
		}
		<-drained
	})
}

// A late transport result must neither blacklist the only zero-hop path nor
// install an obsolete route after disconnect. The next caller must prepare
// through the current transport policy, even if the old worker is still busy.
func TestDirectUpgradeDrainDoesNotHoldRouteRegistrationLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, deliveries, wire := routeControlFixture(t, nil)
		delivery := deliveries[0]
		if err := sender.PrepareDestination(t.Context(), delivery.To); err != nil {
			t.Fatal(err)
		}
		entries := sender.pool.SelectableOutbound(1000)
		if len(entries) == 0 {
			t.Fatal("missing outbound entry")
		}
		circuit, ok := sender.tunnels.InspectCircuit(entries[0].ID)
		if !ok {
			t.Fatal("missing outbound circuit")
		}
		entered, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		var first atomic.Bool
		wire.handle = func(context.Context, foundation.I2NPMessage) error {
			if first.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
			return nil
		}
		sent := make(chan error, 1)
		go func() { sent <- sender.SendTunnel(t.Context(), delivery) }()
		select {
		case <-entered:
		case err := <-sent:
			t.Fatalf("send ended before reaching the wire: %v", err)
		}
		sender.remoteMu.RLock()
		generation := sender.generation
		initialEvictionSeq := sender.evictionSeq
		sender.remoteMu.RUnlock()
		snap := resolvedLeaseSet2Snapshot{
			keyType:            foundation.CryptoX25519,
			keyData:            make([]byte, 32),
			expires:            50000,
			pathExpires:        50000,
			generation:         generation,
			initialEvictionSeq: initialEvictionSeq,
		}
		lease := foundation.NetworkDatabaseLease{Gateway: foundation.Hash{10}, TunnelID: 11, EndDate: 100000}
		route, err := sender.buildRouteFromSnapshot(delivery.To, snap, lease, entries[0], circuit, true)
		if err != nil {
			t.Fatal(err)
		}
		installed := make(chan error, 1)
		go func() {
			receipt, installErr := sender.installRouteWithReceiptAtSnapshotBoundary(t.Context(), route, snap)
			if installErr == nil && (!receipt.Direct || receipt.Gateway != lease.Gateway) {
				installErr = errors.New("installed receipt lost the direct upgrade target")
			}
			installed <- installErr
		}()
		synctest.Wait()
		select {
		case err := <-installed:
			t.Fatalf("direct upgrade finished before the replaced send drained: %v", err)
		default:
		}
		if !sender.remoteMu.TryLock() {
			t.Fatal("direct upgrade drain holds the route registration lock")
		}
		sender.remoteMu.Unlock() // +checklocksignore
		unblock()
		if err := <-sent; err != nil {
			t.Fatalf("admitted replaced send: %v", err)
		}
		if err := <-installed; err != nil {
			t.Fatalf("direct upgrade install: %v", err)
		}
	})
}

func TestEvictGatewayFencesInflightZeroHopPreparation(t *testing.T) {
	for _, tc := range []gatewayEvictionCase{
		{name: "late failure", oldErr: dataplane.RouterErrSessionUnavailable},
		{name: "overlapping readmission", oldErr: dataplane.RouterErrSessionUnavailable, overlap: true},
		{name: "late success while revoked", currentErr: dataplane.RouterErrSessionUnavailable, overlap: true},
	} {
		t.Run(tc.name, func(t *testing.T) { synctest.Test(t, tc.run) })
	}
}

type gatewayEvictionCase struct {
	name       string
	oldErr     error
	currentErr error
	overlap    bool
}

func (tc gatewayEvictionCase) run(t *testing.T) {
	entered := make(chan foundation.Hash, 1)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var first atomic.Bool
	sender, deliveries, _ := routeControlFixture(t, func(_ context.Context, peer foundation.Hash) error {
		if first.CompareAndSwap(false, true) {
			entered <- peer
			// Hold the completed transport result until after eviction.
			<-release
			return tc.oldErr
		}
		return tc.currentErr
	})
	token := useZeroHopOutbound(t, sender)
	remote := deliveries[0].To
	old := make(chan error, 1)
	go func() { old <- sender.PrepareDestination(t.Context(), remote) }()
	var gateway foundation.Hash
	select {
	case gateway = <-entered:
	case err := <-old:
		t.Fatalf("preparation ended before reaching transport: %v", err)
	}
	sender.EvictGateway(gateway)
	fresh := make(chan error, 1)
	if tc.overlap {
		go func() { fresh <- sender.PrepareDestination(t.Context(), remote) }()
		synctest.Wait()
	}
	unblock()
	oldErr := <-old
	if !tc.overlap {
		fresh <- sender.PrepareDestination(t.Context(), remote)
	}
	err := <-fresh
	if oldErr == nil {
		t.Fatal("evicted preparation installed a route")
	}
	receipt, ok := sender.Execution().RouteReceipt(remote)
	if tc.currentErr != nil {
		if err == nil || ok {
			t.Fatalf("revoked gateway admitted a route: (%+v, %t, %v)", receipt, ok, err)
		}
		return
	}
	if err != nil || !ok || receipt.Gateway != gateway || receipt.Circuit != token {
		t.Fatalf("first preparation after readmission = (%+v, %t, %v), want the sole direct path", receipt, ok, err)
	}
}

func useZeroHopOutbound(t *testing.T, sender *StreamingTunnelSender) dataplane.TunnelCircuitToken {
	t.Helper()
	token, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 77, Owner: sender.owner, ZeroHop: true, ExpiresAt: 100000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(token) })
	sender.pool = controlplanetunnel.NewOwnedPool(sender.owner, 1)
	if err := sender.pool.Add(controlplanetunnel.Entry{
		ID: 77, Owner: sender.owner, Circuit: token, Direction: controlplanetunnel.Outbound, Expires: 100000,
	}, 1000); err != nil {
		t.Fatal(err)
	}
	sender.directByDefault = true
	return token
}

// Eviction must also fence a gateway that the worker has not selected yet.
// A waiter arriving after eviction must not inherit that worker's result.
func TestEvictGatewayBeforeCandidateSelection(t *testing.T) {
	for _, tc := range []gatewaySelectionCase{
		{name: "before first lease", evict: foundation.Hash{4}},
		{name: "before later lease", evict: foundation.Hash{4}, later: true},
		{name: "unrelated gateway", evict: foundation.Hash{9}},
	} {
		t.Run(tc.name, func(t *testing.T) { synctest.Test(t, tc.run) })
	}
}

type gatewaySelectionCase struct {
	name  string
	evict foundation.Hash
	later bool
}

func (tc gatewaySelectionCase) run(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	gateway, other := foundation.Hash{4}, foundation.Hash{9}
	sender, deliveries, _ := routeControlFixture(t, func(_ context.Context, peer foundation.Hash) error {
		if peer != other {
			return nil
		}
		close(entered)
		<-release
		return dataplane.RouterErrSessionUnavailable
	})
	token := useZeroHopOutbound(t, sender)
	remote := deliveries[0].To
	if tc.later {
		address, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		storeControlLegacyLeaseSetFor(t, sender.database, sender.owner, address,
			foundation.NetworkDatabaseLease{Gateway: other, TunnelID: 10, EndDate: 100000},
			foundation.NetworkDatabaseLease{Gateway: gateway, TunnelID: 5, EndDate: 100000})
		remote = address.Hash
	} else {
		// Pause at the clock read after lookup, before lease selection.
		now := sender.now
		var paused atomic.Bool
		sender.now = func() uint64 {
			if paused.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
			return now()
		}
	}
	old := make(chan error, 1)
	go func() { old <- sender.PrepareDestination(t.Context(), remote) }()
	select {
	case <-entered:
	case err := <-old:
		t.Fatalf("preparation ended before eviction: %v", err)
	}
	sender.EvictGateway(tc.evict)
	fresh := make(chan error, 1)
	go func() { fresh <- sender.PrepareDestination(t.Context(), remote) }()
	synctest.Wait()
	unblock()
	oldErr, freshErr := <-old, <-fresh
	if tc.evict != gateway && oldErr != nil {
		t.Fatalf("unrelated eviction interrupted preparation: %v", oldErr)
	}
	if tc.evict == gateway && oldErr == nil {
		t.Fatal("pre-eviction worker installed a late candidate")
	}
	receipt, ok := sender.Execution().RouteReceipt(remote)
	if freshErr != nil || !ok || receipt.Gateway != gateway || receipt.Circuit != token {
		t.Fatalf("fresh preparation = (%+v, %t, %v), want the available direct path", receipt, ok, freshErr)
	}
}

func TestSilentRouteDoesNotReuseOnlyFailedPath(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil)
	feedback, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	feedback.NoResponse()
	if err := sender.PrepareDestination(t.Context(), deliveries[0].To); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
		t.Fatalf("only silent path was reused: %v", err)
	}
}

func TestConnectedRouteSurvivesAnotherHandshakeTimeout(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil)
	silent, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	connected, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	connected.Established()
	silent.NoResponse()
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
		t.Fatalf("connected route retired: %v", err)
	}
	sender.execution.RetireRoute(deliveries[0].To)
	if err := sender.PrepareDestination(t.Context(), deliveries[0].To); err != nil {
		t.Fatalf("stale timeout penalized responsive path: %v", err)
	}
}

func TestSilentRoutesExhaustRemoteLeasesBeforeReusingFailure(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	remote, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()
	local, err := controlplanenetdb.NewLocalLeaseSet2(remote)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{10}, TunnelID: 11, EndDate: 90000},
		{Gateway: foundation.Hash{20}, TunnelID: 21, EndDate: 90000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, 1000, remote.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.database.AdmitPrivateLeaseSet(sender.owner, foundation.I2NPDatabaseStoreMessage{Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}, 1000); err != nil {
		t.Fatal(err)
	}
	first, err := sender.PrepareHandshake(t.Context(), remote.Hash())
	if err != nil {
		t.Fatal(err)
	}
	initial, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok {
		t.Fatal("missing first lease route")
	}
	first.NoResponse()
	second, err := sender.PrepareHandshake(t.Context(), remote.Hash())
	if err != nil {
		t.Fatal(err)
	}
	alternate, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok || alternate.Circuit != initial.Circuit || alternate.TunnelID == initial.TunnelID {
		t.Fatalf("alternate lease = %+v; first = %+v", alternate, initial)
	}
	second.NoResponse()
	if err := sender.PrepareDestination(t.Context(), remote.Hash()); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
		t.Fatalf("exhausted silent leases were reused: %v", err)
	}
}

func TestSilentRouteStaysExcludedAcrossDialRetryGap(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil)
	feedback, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	receipt, ok := sender.execution.RouteReceipt(deliveries[0].To)
	if !ok {
		t.Fatal("missing prepared route")
	}
	feedback.NoResponse()
	// A dial retry lands after a short failure mark would have lapsed but
	// while the route is still valid; the exhausted cached LeaseSet must be
	// refreshed instead of silently repicking the dead lease.
	sender.now = func() uint64 { return receipt.Expires - 1 }
	if err := sender.PrepareDestination(t.Context(), deliveries[0].To); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
		t.Fatalf("dead lease repicked across retry gap: %v", err)
	}
}

func TestSilentLeaseStaysExcludedAcrossCircuitReplacement(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil)
	pool := controlplanetunnel.NewOwnedPool(sender.owner, 2)
	for _, entry := range sender.pool.Snapshot(1000) {
		if err := pool.Add(entry, 1000); err != nil {
			t.Fatal(err)
		}
	}
	second, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 11, Owner: sender.owner, FirstHop: foundation.Hash{8}, NextTunnelID: 12, ExpiresAt: 95000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(second) })
	if err := pool.Add(controlplanetunnel.Entry{ID: 11, Owner: sender.owner, Circuit: second, Direction: controlplanetunnel.Outbound, Expires: 95000}, 1000); err != nil {
		t.Fatal(err)
	}
	sender.pool = pool
	first, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	first.NoResponse()
	retry, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	retry.NoResponse()
	// Both distinct circuits absorbed a silent handshake on the same lease:
	// the remote path is dead, not either local circuit. Replacing every
	// outbound installation (renewal or health-driven churn) must not
	// unmark it, otherwise the dead lease is repicked forever.
	third, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 21, Owner: sender.owner, FirstHop: foundation.Hash{9}, NextTunnelID: 22, ExpiresAt: 99000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(third) })
	fresh := controlplanetunnel.NewOwnedPool(sender.owner, 1)
	if err := fresh.Add(controlplanetunnel.Entry{ID: 21, Owner: sender.owner, Circuit: third, Direction: controlplanetunnel.Outbound, Expires: 99000}, 1000); err != nil {
		t.Fatal(err)
	}
	sender.pool = fresh
	if err := sender.PrepareDestination(t.Context(), deliveries[0].To); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
		t.Fatalf("dead lease repicked after circuit replacement: %v", err)
	}
}

func TestExhaustedRemoteLeaseRefreshClearsSilenceMarks(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	remote, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()
	local, err := controlplanenetdb.NewLocalLeaseSet2(remote)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{10}, TunnelID: 11, EndDate: 90000},
		{Gateway: foundation.Hash{20}, TunnelID: 21, EndDate: 90000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, 1000, remote.Sign)
	if err != nil {
		t.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}
	if err := sender.database.AdmitPrivateLeaseSet(sender.owner, store, 1000); err != nil {
		t.Fatal(err)
	}
	first, err := sender.PrepareHandshake(t.Context(), remote.Hash())
	if err != nil {
		t.Fatal(err)
	}
	first.NoResponse()
	second, err := sender.PrepareHandshake(t.Context(), remote.Hash())
	if err != nil {
		t.Fatal(err)
	}
	second.NoResponse()
	// Every (circuit, lease) pair now carries a silence mark. A completed
	// refresh returning the identical LeaseSet is proof the marks measured
	// transient loss, not a stale cache, so the leases must be retried.
	if err := sender.database.AdmitRouterInfo(dataPlaneFloodfill(t), true, 1000); err != nil {
		t.Fatal(err)
	}
	var requests *controlplanenetdb.RequestManager
	lookupSender := routeLookupSender(func(ctx context.Context, _ controlplanenetdb.RouterRef, message foundation.I2NPMessage) error {
		if err := sender.database.AdmitPrivateLeaseSet(sender.owner, store, 1000); err != nil {
			return err
		}
		requests.HandleDatabaseStore(ctx, store)
		return nil
	})
	requests, err = controlplanenetdb.NewRequestManager(sender.database, lookupSender, dataPlaneReplyRoute{}, controlplanenetdb.RequestManagerConfig{Owner: sender.owner, Capacity: 4, TimeoutMillis: 60000, Now: func() uint64 { return 1000 }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := requests.Close(); err != nil {
			t.Error(err)
		}
	})
	sender.requests = requests
	if err := sender.PrepareDestination(t.Context(), remote.Hash()); err != nil {
		t.Fatalf("refresh returning the current lease left it marked: %v", err)
	}
	if _, ok := sender.execution.RouteReceipt(remote.Hash()); !ok {
		t.Fatal("no route installed after identical refresh")
	}
}

func TestLeaseLevelExclusionClearsAfterRefresh(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil)
	pool := controlplanetunnel.NewOwnedPool(sender.owner, 2)
	for _, entry := range sender.pool.Snapshot(1000) {
		if err := pool.Add(entry, 1000); err != nil {
			t.Fatal(err)
		}
	}
	second, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 11, Owner: sender.owner, FirstHop: foundation.Hash{8}, NextTunnelID: 12, ExpiresAt: 95000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(second) })
	if err := pool.Add(controlplanetunnel.Entry{ID: 11, Owner: sender.owner, Circuit: second, Direction: controlplanetunnel.Outbound, Expires: 95000}, 1000); err != nil {
		t.Fatal(err)
	}
	sender.pool = pool
	first, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	first.NoResponse()
	retry, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
	if err != nil {
		t.Fatal(err)
	}
	retry.NoResponse()
	// Two distinct circuits went silent on the same lease, so the lease
	// itself is excluded; route-level marks alone no longer describe the
	// failure. A completed refresh must clear that evidence too.
	if err := sender.database.AdmitRouterInfo(dataPlaneFloodfill(t), true, 1000); err != nil {
		t.Fatal(err)
	}
	target := deliveries[0].To
	var requests *controlplanenetdb.RequestManager
	lookupSender := routeLookupSender(func(ctx context.Context, _ controlplanenetdb.RouterRef, message foundation.I2NPMessage) error {
		kind, raw, ok := sender.database.StoredLeaseSetFor(sender.owner, target)
		if !ok {
			return errRemoteLeaseVanished
		}
		store := foundation.I2NPDatabaseStoreMessage{Key: target, Type: kind, Data: raw}
		if err := sender.database.AdmitPrivateLeaseSet(sender.owner, store, 1000); err != nil {
			return err
		}
		requests.HandleDatabaseStore(ctx, store)
		return nil
	})
	requests, err = controlplanenetdb.NewRequestManager(sender.database, lookupSender, dataPlaneReplyRoute{}, controlplanenetdb.RequestManagerConfig{Owner: sender.owner, Capacity: 4, TimeoutMillis: 60000, Now: func() uint64 { return 1000 }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := requests.Close(); err != nil {
			t.Error(err)
		}
	})
	sender.requests = requests
	if err := sender.PrepareDestination(t.Context(), target); err != nil {
		t.Fatalf("refresh did not clear lease-level exclusion: %v", err)
	}
	if _, ok := sender.execution.RouteReceipt(target); !ok {
		t.Fatal("no route installed after lease-level exclusion cleared")
	}
}

func TestSendFailureMarkClearsForLaterRetry(t *testing.T) {
	sender, deliveries, wire := routeControlFixture(t, nil)
	wire.handle = func(context.Context, foundation.I2NPMessage) error {
		return dataplane.RouterErrSSU2SendStalled
	}
	if err := sender.SendTunnel(t.Context(), deliveries[0]); !errors.Is(err, dataplane.RouterErrSSU2SendStalled) {
		t.Fatalf("first send = %v", err)
	}
	sender.now = func() uint64 { return 1000 + sendFailureMarkMillis + 1 }
	wire.handle = nil
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
		t.Fatalf("transient failure blacklisted healthy path: %v", err)
	}
}

func TestPreparedRouteSurvivesFirstLocalLeaseExpiry(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil,
		foundation.NetworkDatabaseLease{Gateway: foundation.Hash{6}, TunnelID: 7, EndDate: 500},
		foundation.NetworkDatabaseLease{Gateway: foundation.Hash{8}, TunnelID: 9, EndDate: 90000},
	)
	if err := sender.SendTunnel(t.Context(), deliveries[0]); err != nil {
		t.Fatalf("live return lease was rejected after another lease expired: %v", err)
	}
	receipt, ok := sender.execution.RouteReceipt(deliveries[0].To)
	if !ok || receipt.Expires != 90000 {
		t.Fatalf("route deadline = %d, present=%t; want last return lease deadline 90000", receipt.Expires, ok)
	}
}

func TestLocalLeaseSet2RemainsUsableUntilLastLeaseExpiry(t *testing.T) {
	const now = uint64(1_750_000_000_000)
	destination, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(destination.ReleaseSensitive)
	local, err := controlplanenetdb.NewLocalLeaseSet2(destination)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{1}, TunnelID: 11, EndDate: now - 1000},
		{Gateway: foundation.Hash{2}, TunnelID: 22, EndDate: now + 60000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, now-60000, destination.Sign)
	if err != nil {
		t.Fatal(err)
	}
	deadline, err := localLeaseSetDeadline(foundation.I2NPStoreLeaseSet2, raw[:n], now)
	if err != nil || deadline != now+60000 {
		t.Fatalf("local LS2 deadline = %d, %v; want %d", deadline, err, now+60000)
	}
	if _, err := localLeaseSetDeadline(foundation.I2NPStoreLeaseSet2, raw[:n], now+60000); !errors.Is(err, dataplane.RouterErrLeaseSetExpired) {
		t.Fatalf("LS2 with no live return lease = %v, want expired", err)
	}
}

type routeLookupSender func(context.Context, controlplanenetdb.RouterRef, foundation.I2NPMessage) error

func (f routeLookupSender) Send(ctx context.Context, peer controlplanenetdb.RouterRef, message foundation.I2NPMessage) error {
	return f(ctx, peer, message)
}

func TestRoutePreparationRefreshesExpiredCachedLeaseSet(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	remote, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	storeControlLegacyLeaseSetFor(t, sender.database, sender.owner, remote, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{4}, TunnelID: 5, EndDate: 500})
	refreshed := controlplanenetdb.NewDatabase(sender.owner, controlplanenetdb.DefaultBucketCapacity)
	storeControlLegacyLeaseSet(t, refreshed, remote, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{6}, TunnelID: 7, EndDate: 50000})
	kind, raw, ok := refreshed.StoredLeaseSet(remote.Hash)
	if !ok {
		t.Fatal("missing refreshed LeaseSet")
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: remote.Hash, Type: kind, Data: raw}
	if err := sender.database.AdmitRouterInfo(dataPlaneFloodfill(t), true, 1000); err != nil {
		t.Fatal(err)
	}
	var requests *controlplanenetdb.RequestManager
	lookupSender := routeLookupSender(func(ctx context.Context, _ controlplanenetdb.RouterRef, message foundation.I2NPMessage) error {
		if err := sender.database.AdmitPrivateLeaseSet(sender.owner, store, 1000); err != nil {
			return err
		}
		requests.HandleDatabaseStore(ctx, store)
		return nil
	})
	requests, err = controlplanenetdb.NewRequestManager(sender.database, lookupSender, dataPlaneReplyRoute{}, controlplanenetdb.RequestManagerConfig{Owner: sender.owner, Capacity: 4, TimeoutMillis: 60000, Now: func() uint64 { return 1000 }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := requests.Close(); err != nil {
			t.Error(err)
		}
	})
	sender.requests = requests
	if err := sender.SendTunnel(t.Context(), dataplane.StreamingTunnelDelivery{From: sender.owner, To: remote.Hash, Protocol: 6, Payload: []byte("after renewal")}); err != nil {
		t.Fatalf("expired cache entry prevented route refresh: %v", err)
	}
	receipt, ok := sender.execution.RouteReceipt(remote.Hash)
	if !ok || receipt.TunnelID != 7 || receipt.Expires != 50000 {
		t.Fatalf("refreshed route = %+v, present=%t", receipt, ok)
	}
}

func TestRoutePreparationRotatesOutboundCircuitAcrossMultipleLeases(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	pool := controlplanetunnel.NewOwnedPool(sender.owner, 2)
	for _, entry := range sender.pool.Snapshot(1000) {
		if err := pool.Add(entry, 1000); err != nil {
			t.Fatal(err)
		}
	}
	second, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 11, Owner: sender.owner, FirstHop: foundation.Hash{8}, NextTunnelID: 12, ExpiresAt: 95000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(second) })
	if err := pool.Add(controlplanetunnel.Entry{ID: 11, Owner: sender.owner, Circuit: second, Direction: controlplanetunnel.Outbound, Expires: 95000}, 1000); err != nil {
		t.Fatal(err)
	}
	sender.pool = pool

	remote, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()
	local, err := controlplanenetdb.NewLocalLeaseSet2(remote)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{10}, TunnelID: 11, EndDate: 90000},
		{Gateway: foundation.Hash{20}, TunnelID: 21, EndDate: 90000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, 1000, remote.Sign)
	if err != nil {
		t.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}
	if err := sender.database.AdmitPrivateLeaseSet(sender.owner, store, 1000); err != nil {
		t.Fatal(err)
	}

	first, err := sender.PrepareHandshake(t.Context(), remote.Hash())
	if err != nil {
		t.Fatal(err)
	}
	initial, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok {
		t.Fatal("missing first route receipt")
	}
	first.NoResponse()

	if _, err := sender.PrepareHandshake(t.Context(), remote.Hash()); err != nil {
		t.Fatal(err)
	}
	next, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok {
		t.Fatal("missing second route receipt")
	}
	if next.Circuit == initial.Circuit || next.TunnelID == initial.TunnelID {
		t.Fatalf("second attempt reused failed circuit or lease: initial=%+v next=%+v", initial, next)
	}
}

func newRouteRatchetPeer(t *testing.T) (*foundation.LocalDestination, *dataplane.GarlicRatchetManager) {
	t.Helper()
	dest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dest.ReleaseSensitive)
	ratchet, err := dataplane.GarlicNewRatchetManager(dest, dataplane.GarlicRatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ratchet.ReleaseSensitive)
	return dest, ratchet
}

func TestStreamingTunnelSenderReportRouteSilentRotatesConfirmedRoute(t *testing.T) {
	now := uint64(1000)
	owner, outbound := newRouteRatchetPeer(t)
	remote, inbound := newRouteRatchetPeer(t)
	sender, _ := newRouteControlSender(t, StreamingTunnelSenderConfig{
		Owner: owner.Hash(), Ratchet: outbound,
		Database: controlplanenetdb.NewDatabase(owner.Hash(), controlplanenetdb.DefaultBucketCapacity),
	})
	pool := controlplanetunnel.NewOwnedPool(sender.owner, 2)
	for _, entry := range sender.pool.Snapshot(1000) {
		if err := pool.Add(entry, 1000); err != nil {
			t.Fatal(err)
		}
	}
	second, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 42, Owner: sender.owner, FirstHop: foundation.Hash{8}, NextTunnelID: 43, ExpiresAt: 95000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(second) })
	if err := pool.Add(controlplanetunnel.Entry{ID: 42, Owner: sender.owner, Circuit: second, Direction: controlplanetunnel.Outbound, Expires: 95000}, 1000); err != nil {
		t.Fatal(err)
	}
	sender.pool = pool

	local, err := controlplanenetdb.NewLocalLeaseSet2(remote)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{10}, TunnelID: 11, EndDate: 90000},
		{Gateway: foundation.Hash{20}, TunnelID: 21, EndDate: 90000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, 1000, remote.Sign)
	if err != nil {
		t.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}
	if err := sender.database.AdmitPrivateLeaseSet(sender.owner, store, 1000); err != nil {
		t.Fatal(err)
	}

	feedback, err := sender.PrepareHandshake(t.Context(), remote.Hash())
	if err != nil {
		t.Fatal(err)
	}
	initial, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok {
		t.Fatal("missing initial route receipt")
	}
	key, err := remote.CryptoPublic(foundation.CryptoX25519)
	if err != nil {
		t.Fatal(err)
	}
	sendNew := func(payload []byte) dataplane.GarlicRatchetResult {
		t.Helper()
		packet, fresh, err := outbound.EncryptWithNewSessionPrefix(make([]byte, 2048), nil, remote.Hash(), key[:], uint16(foundation.CryptoX25519), nil, payload, now)
		if err != nil || !fresh {
			t.Fatalf("outbound handshake: new session = %t, err = %v", fresh, err)
		}
		got, err := inbound.Receive(make([]byte, 2048), make([]byte, 2048), packet, now)
		if err != nil || got.Candidate == nil || !bytes.Equal(got.Payload, payload) {
			t.Fatalf("receive handshake: payload = %x, err = %v", got.Payload, err)
		}
		t.Cleanup(got.Candidate.Discard)
		return got
	}
	sendExisting := func(payload []byte) {
		t.Helper()
		packet, err := outbound.TryEncryptExistingDisjoint(make([]byte, 2048), nil, remote.Hash(), payload, now)
		if err != nil {
			t.Fatalf("send on established session: %v", err)
		}
		got, err := inbound.Receive(make([]byte, 2048), nil, packet, now)
		if err != nil || !got.TagMatched || got.Peer != owner.Hash() || !bytes.Equal(got.Payload, payload) {
			t.Fatalf("receive established packet: payload = %x, err = %v", got.Payload, err)
		}
	}

	hello := sendNew(nil)
	if commit, err := inbound.CommitNew(hello.Candidate, owner.Hash(), now); err != nil || commit != dataplane.GarlicNewSessionInstalled {
		t.Fatalf("install initial session: commit = %v, err = %v", commit, err)
	}
	if _, err := outbound.Receive(make([]byte, 2048), nil, hello.Reply, now); err != nil {
		t.Fatal(err)
	}
	sendExisting([]byte{11, 0, 1, 'a'})
	feedback.Established()
	feedback.NoResponse()
	delayed, ok := sender.TryPreparedHandshake(remote.Hash())
	if !ok {
		t.Fatal("answered timeout detached the confirmed route")
	}
	sendExisting([]byte{11, 0, 1, 'b'})
	now += 2_000

	// Even after Established confirmed the route, ReportRouteSilent must retire
	// the installation so the next preparation rotates away from the dead path.
	sender.ReportRouteSilent(remote.Hash())
	if _, ok := sender.execution.RouteReceipt(remote.Hash()); ok {
		t.Fatal("confirmed route remained installed after ReportRouteSilent")
	}
	if err := sender.PrepareDestination(t.Context(), remote.Hash()); err != nil {
		t.Fatal(err)
	}
	next, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok {
		t.Fatal("missing rotated route receipt")
	}
	if next.Circuit == initial.Circuit && next.TunnelID == initial.TunnelID {
		t.Fatalf("PrepareDestination after ReportRouteSilent reused silent route: initial=%+v next=%+v", initial, next)
	}

	if _, err := outbound.TryEncryptExistingDisjoint(make([]byte, 2048), nil, remote.Hash(), nil, now); !errors.Is(err, dataplane.GarlicErrRatchetNoSession) {
		t.Fatalf("silent route still selected the old outbound session: %v", err)
	}
	retry := sendNew([]byte{11, 0, 1, 'c'})
	if retained, err := inbound.RetainNew(retry.Candidate, owner.Hash(), now); err != nil || !retained {
		t.Fatalf("remote retained confirmed session = %t, err = %v", retained, err)
	}
	reply := []byte{11, 0, 2, 'o', 'k'}
	packet, err := inbound.EncryptExisting(make([]byte, 2048), owner.Hash(), reply, dataplane.GarlicRatchetOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := outbound.Receive(make([]byte, 2048), nil, packet, now)
	if err != nil || !got.TagMatched || got.Peer != remote.Hash() || !bytes.Equal(got.Payload, reply) {
		t.Fatalf("reply on retained session: payload = %x, err = %v", got.Payload, err)
	}

	sender.execution.MarkRouteResponsive(next)
	delayed.NoResponse()
	if _, ok := sender.TryPreparedHandshake(remote.Hash()); !ok {
		t.Fatal("delayed timeout detached the replacement route")
	}
	sendExisting([]byte{11, 0, 1, 'd'})
}

func TestStreamingTunnelSenderReportRouteSilentRecordsDirectFailure(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	directCircuit, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 77, Owner: sender.owner, ZeroHop: true, ExpiresAt: 95000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(directCircuit) })
	sender.pathPolicy = destination.PathPolicy{Mode: destination.PathDirectFirst}
	sender.directOutbound = func(uint64) (controlplanetunnel.Entry, bool) {
		return controlplanetunnel.Entry{
			ID: 77, Owner: sender.owner, Circuit: directCircuit,
			Direction: controlplanetunnel.Outbound, Expires: 95000,
		}, true
	}
	directGateway := foundation.Hash{10}
	relayedGateway := foundation.Hash{20}
	sender.hasSession = func(peer foundation.Hash) bool { return peer == directGateway }

	remote, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()
	local, err := controlplanenetdb.NewLocalLeaseSet2(remote)
	if err != nil {
		t.Fatal(err)
	}
	if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: directGateway, TunnelID: 11, EndDate: 90000},
		{Gateway: relayedGateway, TunnelID: 21, EndDate: 90000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := local.MarshalTo(raw, 1000, remote.Sign)
	if err != nil {
		t.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}
	if err := sender.database.AdmitPrivateLeaseSet(sender.owner, store, 1000); err != nil {
		t.Fatal(err)
	}

	if !sender.installConnectedDirectReplyRoute(t.Context(), remote.Hash()) {
		t.Fatal("installConnectedDirectReplyRoute = false, want true")
	}
	initial, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok || !initial.Direct {
		t.Fatalf("initial receipt = (%+v, %t), want Direct=true", initial, ok)
	}

	// Silence on a 0-hop direct route (e.g. peer WAN handover with stale VQUIC
	// session) must record directFailed so reply re-resolution falls back to a
	// relayed lease instead of re-installing the dead direct session.
	sender.ReportRouteSilent(remote.Hash())
	if !sender.isDirectFailed(remote.Hash(), 1000) {
		t.Fatal("ReportRouteSilent on Direct route did not record directFailed cooldown")
	}
	if sender.installConnectedDirectReplyRoute(t.Context(), remote.Hash()) {
		t.Fatal("installConnectedDirectReplyRoute re-installed silent direct route during cooldown")
	}
	if err := sender.PrepareDestination(t.Context(), remote.Hash()); err != nil {
		t.Fatal(err)
	}
	fallback, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok || fallback.Direct || fallback.Gateway != relayedGateway {
		t.Fatalf("fallback receipt = (%+v, %t), want relayed gateway %x", fallback, ok, relayedGateway[:4])
	}
}

func TestStreamingTunnelSenderRoutineDirectRotationDoesNotPoisonDirectFailed(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	directCircuit, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 78, Owner: sender.owner, ZeroHop: true, ExpiresAt: 95000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(directCircuit) })
	sender.pathPolicy = destination.PathPolicy{Mode: destination.PathDirectOutbound}
	sender.directOutbound = func(uint64) (controlplanetunnel.Entry, bool) {
		return controlplanetunnel.Entry{
			ID: 78, Owner: sender.owner, Circuit: directCircuit,
			Direction: controlplanetunnel.Outbound, Expires: 95000,
		}, true
	}
	directGateway := foundation.Hash{10}
	relayedGateway := foundation.Hash{20}
	sender.hasSession = func(peer foundation.Hash) bool { return peer == directGateway }

	remote, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()
	publishLS2 := func(ts uint64, directTunnelID uint32) {
		t.Helper()
		local, err := controlplanenetdb.NewLocalLeaseSet2(remote)
		if err != nil {
			t.Fatal(err)
		}
		if err := local.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
			{Gateway: directGateway, TunnelID: directTunnelID, EndDate: 90000},
			{Gateway: relayedGateway, TunnelID: 21, EndDate: 90000},
		}); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n, err := local.MarshalTo(raw, ts, remote.Sign)
		if err != nil {
			t.Fatal(err)
		}
		store := foundation.I2NPDatabaseStoreMessage{Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n]}
		if err := sender.database.AdmitPrivateLeaseSet(sender.owner, store, ts); err != nil {
			t.Fatal(err)
		}
	}

	publishLS2(1000, 11)
	if !sender.installConnectedDirectReplyRoute(t.Context(), remote.Hash()) {
		t.Fatal("initial direct route install failed")
	}

	// 1. Routine LeaseSet2 TunnelID rotation: PrepareHandshake must retire the
	// stale direct route and immediately install the rotated direct route
	// without poisoning directFailed.
	publishLS2(2000, 12)
	feedback, err := sender.PrepareHandshake(t.Context(), remote.Hash())
	if err != nil {
		t.Fatalf("PrepareHandshake after LeaseSet2 rotation: %v", err)
	}
	if sender.isDirectFailed(remote.Hash(), 2000) {
		t.Fatal("PrepareHandshake poisoned directFailed on routine LeaseSet2 TunnelID rotation")
	}
	if pathReporter, ok := feedback.(interface {
		ConnectionPath() destination.ConnectionPath
	}); !ok || pathReporter.ConnectionPath() != destination.ConnectionPathDirect {
		t.Fatalf("ConnectionPath after rotation = (%v, %t), want direct", pathReporter, ok)
	}
	rotated, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok || !rotated.Direct || rotated.TunnelID != 12 {
		t.Fatalf("rotated receipt = (%+v, %t), want Direct=true TunnelID=12", rotated, ok)
	}

	// 2. Local 0-hop circuit rotation error (TunnelErrCircuitNotFound) must not
	// poison directFailed.
	_ = sender.retireFailedRoute(rotated, dataplane.TunnelErrCircuitNotFound)
	if sender.isDirectFailed(remote.Hash(), 2000) {
		t.Fatal("retireFailedRoute(TunnelErrCircuitNotFound) poisoned directFailed")
	}

	// 3. Genuine transport-session failure on a Direct route must record directFailed.
	if !sender.installConnectedDirectReplyRoute(t.Context(), remote.Hash()) {
		t.Fatal("re-install direct route failed")
	}
	reinstalled, ok := sender.execution.RouteReceipt(remote.Hash())
	if !ok || !reinstalled.Direct {
		t.Fatalf("reinstalled receipt = (%+v, %t), want Direct=true", reinstalled, ok)
	}
	_ = sender.retireFailedRoute(reinstalled, dataplane.RouterErrSessionUnavailable)
	if !sender.isDirectFailed(remote.Hash(), 2000) {
		t.Fatal("retireFailedRoute(RouterErrSessionUnavailable) on Direct route did not record directFailed")
	}
}

func TestSeedLeaseGatewayAllowsConcurrentDistinctPairs(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	startedA := make(chan struct{})
	releaseA := make(chan struct{})
	completedB := make(chan struct{})

	gwA := foundation.Hash{1}
	gwB := foundation.Hash{2}
	sender.seedRouterInfo = func(ctx context.Context, _ foundation.Hash, gateway foundation.Hash) error {
		if gateway == gwA {
			close(startedA)
			select {
			case <-releaseA:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if gateway == gwB {
			close(completedB)
		}
		return nil
	}

	outbound := controlplanetunnel.Entry{
		HopCount: 1,
		Hops:     [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{{9}},
		Expires:  50_000,
	}
	doneA := make(chan struct{})
	go func() {
		defer close(doneA)
		sender.seedLeaseGateway(t.Context(), outbound, gwA)
	}()
	<-startedA

	// While gwA is blocked in network I/O, seeding distinct gwB must not block on seedMu.
	sender.seedLeaseGateway(t.Context(), outbound, gwB)
	select {
	case <-completedB:
	default:
		t.Fatal("distinct gateway seed did not execute while another gateway seed was in flight")
	}
	close(releaseA)
	<-doneA
}

func TestSeedLeaseGatewayCanceledLeaderDoesNotPoisonBackoff(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	leaderStarted := make(chan struct{})
	var calls atomic.Int32
	gw := foundation.Hash{7}
	sender.seedRouterInfo = func(ctx context.Context, _ foundation.Hash, _ foundation.Hash) error {
		attempt := calls.Add(1)
		if attempt == 1 {
			close(leaderStarted)
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}

	outbound := controlplanetunnel.Entry{
		HopCount: 1,
		Hops:     [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{{9}},
		Expires:  50_000,
	}
	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		sender.seedLeaseGateway(leaderCtx, outbound, gw)
	}()
	<-leaderStarted

	followerDone := make(chan struct{})
	go func() {
		defer close(followerDone)
		sender.seedLeaseGateway(t.Context(), outbound, gw)
	}()

	cancelLeader()
	<-leaderDone
	<-followerDone

	if got := calls.Load(); got != 2 {
		t.Fatalf("seedRouterInfo calls = %d, want 2 (follower must retry after leader cancel without 10s backoff)", got)
	}
}

func TestPrepareHandshakeAwaitsControlBeforeDirectReply(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	remote, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()
	remoteLS2, err := controlplanenetdb.NewLocalLeaseSet2(remote)
	if err != nil {
		t.Fatal(err)
	}
	directGateway := foundation.Hash{44}
	if err = remoteLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: directGateway, TunnelID: 55, EndDate: 100_000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := remoteLS2.MarshalTo(raw, 1_000, remote.Sign)
	if err != nil {
		t.Fatal(err)
	}

	directToken, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 77, Owner: sender.owner, ZeroHop: true, ExpiresAt: 100_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(directToken) })

	sender.pathPolicy.Mode = destination.PathDirectFirst
	sender.directOutbound = func(uint64) (controlplanetunnel.Entry, bool) {
		return controlplanetunnel.Entry{
			ID: 77, Owner: sender.owner, Circuit: directToken,
			Direction: controlplanetunnel.Outbound, Expires: 100_000,
		}, true
	}
	sender.hasSession = func(peer foundation.Hash) bool {
		return peer == directGateway
	}
	// Simulate async ControlQueue ingestion delivering the remote's bundled LS2
	// during awaitControl; without awaitControl before tryPrepareConnectedDirectReply,
	// PrepareHandshake would miss the LS2 and fail to choose the direct reply path.
	sender.awaitControl = func(context.Context) error {
		return sender.database.AdmitPrivateLeaseSet(sender.owner, foundation.I2NPDatabaseStoreMessage{
			Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n],
		}, 1_000)
	}

	feedback, err := sender.PrepareHandshake(t.Context(), remote.Hash())
	if err != nil {
		t.Fatalf("PrepareHandshake() = %v", err)
	}
	fb, ok := feedback.(*streamingHandshakeFeedback)
	if !ok || fb.ConnectionPath() != destination.ConnectionPathDirect {
		t.Fatalf("feedback = %T (%v), want direct *streamingHandshakeFeedback", feedback, ok)
	}
}

func TestReleaseSensitiveUnblocksBlockedHandshakeAndProbePreparation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, deliveries, _ := routeControlFixture(t, nil)
		entered := make(chan struct{})
		sender.awaitControl = func(ctx context.Context) error {
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		}

		handshakeDone := make(chan error, 1)
		go func() {
			_, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
			handshakeDone <- err
		}()
		<-entered

		sender.ReleaseSensitive()
		if err := <-handshakeDone; !errors.Is(err, dataplane.RouterErrDataPlaneConfig) {
			t.Fatalf("PrepareHandshake() after ReleaseSensitive = %v, want RouterErrDataPlaneConfig", err)
		}
	})

	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		sender, deliveries, _ := routeControlFixture(t, func(ctx context.Context, _ foundation.Hash) error {
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		})
		probe := &probeHandshakeFeedback{
			sender:     sender,
			targetPeer: foundation.Hash{9},
			direct:     true,
		}

		sendDone := make(chan error, 1)
		go func() {
			sendDone <- probe.SendTunnel(t.Context(), deliveries[0])
		}()
		<-entered

		releaseDone := make(chan struct{})
		go func() {
			sender.ReleaseSensitive()
			close(releaseDone)
		}()

		if err := <-sendDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("probe.SendTunnel() after ReleaseSensitive = %v, want context.Canceled", err)
		}
		<-releaseDone
	})
}

func TestTryPreparedHandshakeFastPathRequiresConfirmedUsableRoute(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil)
	remote := deliveries[0].To

	if _, ok := sender.TryPreparedHandshake(remote); ok {
		t.Fatal("TryPreparedHandshake returned true before any route was prepared")
	}
	fb, err := sender.PrepareHandshake(t.Context(), remote)
	if err != nil {
		t.Fatalf("PrepareHandshake: %v", err)
	}
	// Route is installed but not yet confirmed.
	if _, ok := sender.TryPreparedHandshake(remote); ok {
		t.Fatal("TryPreparedHandshake returned true for unconfirmed route")
	}
	fb.Established()
	fast, ok := sender.TryPreparedHandshake(remote)
	if !ok || fast == nil {
		t.Fatal("TryPreparedHandshake returned false after route confirmation")
	}
}

func TestSelectRoutePassFailsOverPastDeadFirstHopAndNotifiesUnreachable(t *testing.T) {
	t.Run("fails over to healthy second outbound circuit", func(t *testing.T) {
		deadHop := foundation.Hash{7}
		liveHop := foundation.Hash{8}
		dialErr := errors.New("connect: connection refused")
		var unreachable []foundation.Hash

		sender, deliveries, _ := routeControlFixture(t, func(_ context.Context, peer foundation.Hash) error {
			if peer == deadHop {
				return dialErr
			}
			return nil
		})
		sender.onOutboundUnreachable = func(_ controlplanetunnel.Entry, firstHop foundation.Hash) {
			unreachable = append(unreachable, firstHop)
		}
		// Add a second healthy outbound circuit (expires later so deadHop is tried or liveHop succeeds).
		liveToken, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
			ID: 2, Owner: sender.owner, FirstHop: liveHop, NextTunnelID: 3, ExpiresAt: 90000,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sender.tunnels.RemoveCircuit(liveToken) })
		sender.pool = controlplanetunnel.NewOwnedPool(sender.owner, 4)
		deadToken, ok := sender.tunnels.InspectCircuit(1)
		if !ok {
			t.Fatal("missing initial circuit 1")
		}
		if err := sender.pool.Add(controlplanetunnel.Entry{
			ID: 1, Owner: sender.owner, Circuit: deadToken.Token, Direction: controlplanetunnel.Outbound, Expires: 100000,
		}, 1000); err != nil {
			t.Fatal(err)
		}
		if err := sender.pool.Add(controlplanetunnel.Entry{
			ID: 2, Owner: sender.owner, Circuit: liveToken, Direction: controlplanetunnel.Outbound, Expires: 90000,
		}, 1000); err != nil {
			t.Fatal(err)
		}

		if err := sender.PrepareDestination(t.Context(), deliveries[0].To); err != nil {
			t.Fatalf("PrepareDestination with one dead and one live first hop failed: %v", err)
		}
		if len(unreachable) != 1 || unreachable[0] != deadHop {
			t.Fatalf("OnOutboundUnreachable = %v, want [%v]", unreachable, deadHop)
		}
		receipt, ok := sender.execution.RouteReceipt(deliveries[0].To)
		if !ok || receipt.Circuit != liveToken {
			t.Fatalf("installed route circuit = %+v, want live circuit %v", receipt, liveToken)
		}
	})

	t.Run("all outbound first hops dead returns CircuitNotFound joined with dial error", func(t *testing.T) {
		dialErr := errors.New("connect: connection refused")
		var called int
		sender, deliveries, _ := routeControlFixture(t, func(context.Context, foundation.Hash) error {
			return dialErr
		})
		sender.onOutboundUnreachable = func(_ controlplanetunnel.Entry, _ foundation.Hash) {
			called++
		}
		err := sender.PrepareDestination(t.Context(), deliveries[0].To)
		if !errors.Is(err, dataplane.TunnelErrCircuitNotFound) || !errors.Is(err, dialErr) {
			t.Fatalf("PrepareDestination(all dead first hops) = %v, want join(TunnelErrCircuitNotFound, dialErr)", err)
		}
		if called != 1 {
			t.Fatalf("OnOutboundUnreachable calls = %d, want 1", called)
		}
	})
}

func TestSelectRoutePassDoesNotFallbackToIncompatiblePairWhenExhausted(t *testing.T) {
	sender, deliveries, _ := routeControlFixture(t, nil)
	remote := deliveries[0].To
	now := uint64(1000)

	// Store two OBEPs: compatPeer (NTCP2-only) and incompatPeer (SSU2-only), and an NTCP2-only gateway.
	addPeer := func(ntcp2, ssu2 bool) foundation.Hash {
		db, h := muxTestPeer(t, ntcp2, ssu2)
		ref, ok := db.Routers().Get(h)
		if !ok {
			t.Fatal("missing muxTestPeer RouterInfo")
		}
		sender.database.Routers().StoreVerified(ref.Info, false, now)
		return h
	}
	compatPeer := addPeer(true, false)
	incompatPeer := addPeer(false, true)
	gwPeer := addPeer(true, false)

	compatToken, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 11, Owner: sender.owner, FirstHop: compatPeer, NextTunnelID: 12, ExpiresAt: 100000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(compatToken) })
	incompatToken, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 13, Owner: sender.owner, FirstHop: incompatPeer, NextTunnelID: 14, ExpiresAt: 100000})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(incompatToken) })

	entries := []controlplanetunnel.Entry{
		{ID: 11, Owner: sender.owner, Circuit: compatToken, Direction: controlplanetunnel.Outbound, Expires: 100000, HopCount: 1, Hops: [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{compatPeer}},
		{ID: 13, Owner: sender.owner, Circuit: incompatToken, Direction: controlplanetunnel.Outbound, Expires: 100000, HopCount: 1, Hops: [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{incompatPeer}},
	}
	lease := foundation.NetworkDatabaseLease{Gateway: gwPeer, TunnelID: 55, EndDate: 100000}

	// Mark the only compatible pair as failed. selectRoutePass must report
	// exhausted=true, found=false rather than falling back to incompatPeer.
	sender.remoteMu.Lock()
	sender.failedRoutes[failedRoutePath{remote: remote, circuit: compatToken, gateway: gwPeer, tunnelID: 55}] = 100000
	sender.remoteMu.Unlock()

	_, _, _, found, exhausted, _, _, _, err := sender.selectRoutePass(
		t.Context(), &routePreparation{remote: remote}, nil, nil, nil, lease, 1, 0, entries, now,
	)
	if err != nil {
		t.Fatalf("selectRoutePass err = %v", err)
	}
	if found || !exhausted {
		t.Fatalf("selectRoutePass(compat failed, incompat unmarked) = (found=%v, exhausted=%v), want (false, true)", found, exhausted)
	}
}

func TestResolveRoutePrefersMLKEMAndPopulatesUnboundX25519(t *testing.T) {
	for _, tc := range []struct {
		name           string
		remoteTypes    []foundation.CryptoKeyType
		wantKeyType    foundation.CryptoKeyType
		wantHasUnbound bool
	}{
		{name: "mlkem768_and_x25519", remoteTypes: []foundation.CryptoKeyType{foundation.CryptoX25519, foundation.CryptoMLKEM768X25519}, wantKeyType: foundation.CryptoMLKEM768X25519, wantHasUnbound: true},
		{name: "mlkem768_over_mlkem1024", remoteTypes: []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519, foundation.CryptoMLKEM768X25519, foundation.CryptoX25519}, wantKeyType: foundation.CryptoMLKEM768X25519, wantHasUnbound: true},
		{name: "mlkem1024_over_x25519", remoteTypes: []foundation.CryptoKeyType{foundation.CryptoX25519, foundation.CryptoMLKEM1024X25519}, wantKeyType: foundation.CryptoMLKEM1024X25519, wantHasUnbound: true},
		{name: "x25519_only", remoteTypes: []foundation.CryptoKeyType{foundation.CryptoX25519}, wantKeyType: foundation.CryptoX25519, wantHasUnbound: false},
		{name: "mlkem768_only", remoteTypes: []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519}, wantKeyType: foundation.CryptoMLKEM768X25519, wantHasUnbound: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, _, _ := routeControlFixture(t, nil)
			remote, err := foundation.GenerateLocalDestination()
			if err != nil {
				t.Fatal(err)
			}
			defer remote.ReleaseSensitive()
			remoteLS2, err := controlplanenetdb.NewLocalLeaseSet2WithTypes(remote, tc.remoteTypes)
			if err != nil {
				t.Fatal(err)
			}
			if err := remoteLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
				{Gateway: foundation.Hash{9}, TunnelID: 42, EndDate: 100_000},
			}); err != nil {
				t.Fatal(err)
			}
			raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
			n, err := remoteLS2.MarshalTo(raw, 1_000, remote.Sign)
			if err != nil {
				t.Fatal(err)
			}
			if err := sender.database.AdmitPrivateLeaseSet(sender.owner, foundation.I2NPDatabaseStoreMessage{
				Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n],
			}, 1_000); err != nil {
				t.Fatal(err)
			}
			route, err := sender.resolveRoute(t.Context(), remote.Hash(), 0, RemoteELSContext{}, false)
			if err != nil {
				t.Fatalf("resolveRoute(%s) = %v", tc.name, err)
			}
			if route.KeyType != tc.wantKeyType {
				t.Fatalf("route.KeyType = %d, want %d", route.KeyType, tc.wantKeyType)
			}
			if route.HasUnboundX25519 != tc.wantHasUnbound {
				t.Fatalf("route.HasUnboundX25519 = %t, want %t", route.HasUnboundX25519, tc.wantHasUnbound)
			}
			if tc.wantHasUnbound {
				wantX, err := remote.CryptoPublic(foundation.CryptoX25519)
				if err != nil {
					t.Fatal(err)
				}
				if route.UnboundKeyData != wantX {
					t.Fatalf("route.UnboundKeyData mismatch")
				}
			}
		})
	}
}

func TestResolveRouteRespectsOutboundCryptoTypesPreferenceAndFailClosed(t *testing.T) {
	newSenderWithCrypto := func(t *testing.T, outbound []foundation.CryptoKeyType) *StreamingTunnelSender {
		t.Helper()
		const now = uint64(1_000)
		local, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		database := controlplanenetdb.NewDatabase(local.Hash, controlplanenetdb.DefaultBucketCapacity)
		storeControlLegacyLeaseSetFor(t, database, local.Hash, local, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{6}, TunnelID: 7, EndDate: 90_000})
		wire := new(controlPlaneTunnelSender)
		runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: wire, Now: func() uint64 { return now }})
		token, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, Owner: local.Hash, FirstHop: foundation.Hash{7}, NextTunnelID: 2, ExpiresAt: 100_000})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { runtime.RemoveCircuit(token) })
		pool := controlplanetunnel.NewOwnedPool(local.Hash, 1)
		if err := pool.Add(controlplanetunnel.Entry{ID: 1, Owner: local.Hash, Circuit: token, Direction: controlplanetunnel.Outbound, Expires: 100_000}, now); err != nil {
			t.Fatal(err)
		}
		requests, err := controlplanenetdb.NewRequestManager(database, dataPlaneRequestSender{}, dataPlaneReplyRoute{}, controlplanenetdb.RequestManagerConfig{Owner: local.Hash, Capacity: 4, TimeoutMillis: 60_000, Now: func() uint64 { return now }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = requests.Close() })
		sender, err := NewStreamingTunnelSender(StreamingTunnelSenderConfig{
			Owner: local.Hash, Database: database, Requests: requests, Pool: pool, Tunnels: runtime,
			Garlic: dataplane.GarlicNewSessionManager(dataplane.GarlicSessionManagerConfig{}), Now: func() uint64 { return now },
			OutboundCryptoTypes: outbound,
		})
		if err != nil {
			t.Fatalf("NewStreamingTunnelSender(%v): %v", outbound, err)
		}
		t.Cleanup(sender.ReleaseSensitive)
		return sender
	}

	storeRemote := func(t *testing.T, sender *StreamingTunnelSender, remoteTypes []foundation.CryptoKeyType) foundation.Hash {
		t.Helper()
		remote, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer remote.ReleaseSensitive()
		remoteLS2, err := controlplanenetdb.NewLocalLeaseSet2WithTypes(remote, remoteTypes)
		if err != nil {
			t.Fatal(err)
		}
		if err := remoteLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
			{Gateway: foundation.Hash{9}, TunnelID: 42, EndDate: 100_000},
		}); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n, err := remoteLS2.MarshalTo(raw, 1_000, remote.Sign)
		if err != nil {
			t.Fatal(err)
		}
		if err := sender.database.AdmitPrivateLeaseSet(sender.owner, foundation.I2NPDatabaseStoreMessage{
			Key: remote.Hash(), Type: foundation.I2NPStoreLeaseSet2, Data: raw[:n],
		}, 1_000); err != nil {
			t.Fatal(err)
		}
		return remote.Hash()
	}

	t.Run("prefers_mlkem1024_over_mlkem768", func(t *testing.T) {
		sender := newSenderWithCrypto(t, []foundation.CryptoKeyType{
			foundation.CryptoMLKEM1024X25519,
			foundation.CryptoMLKEM768X25519,
			foundation.CryptoX25519,
		})
		remote := storeRemote(t, sender, []foundation.CryptoKeyType{
			foundation.CryptoMLKEM768X25519,
			foundation.CryptoMLKEM1024X25519,
			foundation.CryptoX25519,
		})
		route, err := sender.resolveRoute(t.Context(), remote, 0, RemoteELSContext{}, false)
		if err != nil {
			t.Fatalf("resolveRoute: %v", err)
		}
		if route.KeyType != foundation.CryptoMLKEM1024X25519 || !route.HasUnboundX25519 {
			t.Fatalf("route = type:%d unbound:%t, want 7/true", route.KeyType, route.HasUnboundX25519)
		}
		sender.lifecycleMu.RLock()
		snap, ok, snapErr := sender.resolveDirectFallbackSnapshot(t.Context(), remote)
		sender.lifecycleMu.RUnlock()
		if snapErr != nil || !ok || snap.keyType != foundation.CryptoMLKEM1024X25519 || !snap.hasUnboundX25519 {
			t.Fatalf("directFallbackSnapshot = ok:%t type:%d unbound:%t err:%v, want true/7/true/nil", ok, snap.keyType, snap.hasUnboundX25519, snapErr)
		}
	})

	t.Run("strict_mlkem1024_blocks_unbound_x25519_and_rejects_downgrade", func(t *testing.T) {
		sender := newSenderWithCrypto(t, []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519})
		remote1024 := storeRemote(t, sender, []foundation.CryptoKeyType{
			foundation.CryptoMLKEM1024X25519,
			foundation.CryptoX25519,
		})
		route, err := sender.resolveRoute(t.Context(), remote1024, 0, RemoteELSContext{}, false)
		if err != nil {
			t.Fatalf("resolveRoute(1024): %v", err)
		}
		if route.KeyType != foundation.CryptoMLKEM1024X25519 || route.HasUnboundX25519 {
			t.Fatalf("strict 1024 route = type:%d unbound:%t, want 7/false", route.KeyType, route.HasUnboundX25519)
		}
		sender.lifecycleMu.RLock()
		snap, ok, snapErr := sender.resolveDirectFallbackSnapshot(t.Context(), remote1024)
		sender.lifecycleMu.RUnlock()
		if snapErr != nil || !ok || snap.keyType != foundation.CryptoMLKEM1024X25519 || snap.hasUnboundX25519 {
			t.Fatalf("strict directFallbackSnapshot = ok:%t type:%d unbound:%t err:%v, want true/7/false/nil", ok, snap.keyType, snap.hasUnboundX25519, snapErr)
		}

		remote768 := storeRemote(t, sender, []foundation.CryptoKeyType{
			foundation.CryptoMLKEM768X25519,
			foundation.CryptoX25519,
		})
		if _, err := sender.resolveRoute(t.Context(), remote768, 0, RemoteELSContext{}, false); !errors.Is(err, foundation.NetworkDatabaseErrNoSupportedEncryptionKey) {
			t.Fatalf("strict 1024 against 768/x25519 peer err = %v, want ErrNoSupportedEncryptionKey", err)
		}

		legacyRemote, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		storeControlLegacyLeaseSetFor(t, sender.database, sender.owner, legacyRemote, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{9}, TunnelID: 43, EndDate: 100_000})
		if _, err := sender.resolveRoute(t.Context(), legacyRemote.Hash, 0, RemoteELSContext{}, false); !errors.Is(err, foundation.NetworkDatabaseErrNoSupportedEncryptionKey) {
			t.Fatalf("strict 1024 against legacy ElGamal LS1 err = %v, want ErrNoSupportedEncryptionKey", err)
		}
	})

	t.Run("rejects_invalid_outbound_crypto_types", func(t *testing.T) {
		for _, bad := range [][]foundation.CryptoKeyType{
			{foundation.CryptoMLKEM512X25519},
			{foundation.CryptoX25519, foundation.CryptoX25519},
			{foundation.CryptoMLKEM1024X25519, foundation.CryptoMLKEM768X25519, foundation.CryptoX25519, foundation.CryptoX25519},
		} {
			if _, err := normalizeOutboundCryptoTypes(bad); !errors.Is(err, dataplane.RouterErrDataPlaneConfig) {
				t.Fatalf("normalizeOutboundCryptoTypes(%v) = %v, want RouterErrDataPlaneConfig", bad, err)
			}
		}
	})
}

// Property under attack: concurrent PrepareHandshake calls for the same remote
// (e.g. outbound DialStream racing an inbound SYN) must not fail with
// RouterErrPreparedRouteMissing when one caller detaches an unconfirmed route
// between PrepareDestination and RouteReceipt or before feedback.SendTunnel.
func TestPrepareHandshakeSurvivesConcurrentUnconfirmedRouteRetirement(t *testing.T) {
	assertFreshHandshake := func(t *testing.T, sender *StreamingTunnelSender, remote foundation.Hash) {
		t.Helper()
		old, ok := sender.execution.RouteReceipt(remote)
		if !ok || old.Confirmed() {
			t.Fatal("expected an abandoned unconfirmed route")
		}
		feedback, err := sender.PrepareHandshake(t.Context(), remote)
		if err != nil {
			t.Fatalf("independent handshake on the only path: %v", err)
		}
		fresh, ok := sender.execution.RouteReceipt(remote)
		if !ok || fresh.Installation() == old.Installation() || fresh.Circuit != old.Circuit || fresh.Gateway != old.Gateway || fresh.TunnelID != old.TunnelID {
			t.Fatalf("abandoned installation %d not replaced on the same path: %+v", old.Installation(), fresh)
		}
		sender.remoteMu.RLock()
		penalized := len(sender.failedRoutes) != 0 || len(sender.failedLeases) != 0 || len(sender.directFailed) != 0
		sender.remoteMu.RUnlock()
		if penalized {
			t.Fatal("abandonment recorded failure evidence")
		}

		feedback.Established()
		if _, err := sender.PrepareHandshake(t.Context(), remote); err != nil {
			t.Fatal(err)
		}
		current, ok := sender.execution.RouteReceipt(remote)
		if !ok || !current.Confirmed() || current.Installation() != fresh.Installation() {
			t.Fatal("independent handshake replaced a confirmed usable route")
		}
	}

	t.Run("abandoned_unconfirmed_route_is_replaced_without_penalty", func(t *testing.T) {
		sender, deliveries, _ := routeControlFixture(t, nil)
		remote := deliveries[0].To
		if _, err := sender.PrepareHandshake(t.Context(), remote); err != nil {
			t.Fatal(err)
		}
		assertFreshHandshake(t, sender, remote)
	})

	t.Run("cancelled_prepare_releases_ownership", func(t *testing.T) {
		sender, deliveries, _ := routeControlFixture(t, nil)
		remote := deliveries[0].To
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sender.awaitControl = func(waitCtx context.Context) error {
			if err := sender.PrepareDestination(waitCtx, remote); err != nil {
				return err
			}
			cancel()
			return waitCtx.Err()
		}
		if _, err := sender.PrepareHandshake(ctx, remote); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled handshake = %v, want context.Canceled", err)
		}
		sender.awaitControl = nil
		assertFreshHandshake(t, sender, remote)
	})

	for _, name := range []string{"feedback", "sender"} {
		t.Run("cancelled_"+name+"_send_releases_ownership", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sender, deliveries, _ := routeControlFixture(t, nil)
				remote := deliveries[0].To
				feedback, err := sender.PrepareHandshake(t.Context(), remote)
				if err != nil {
					t.Fatal(err)
				}
				old, ok := sender.execution.RouteReceipt(remote)
				if !ok || old.Confirmed() {
					t.Fatal("missing initial unconfirmed route")
				}
				gate := &ratchetReplyGate{done: make(chan struct{})}
				sender.remoteMu.Lock()
				sender.setReplyGateLocked(remote, gate)
				sender.remoteMu.Unlock() // +checklocksignore
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				send := feedback.SendTunnel
				if name == "sender" {
					send = sender.SendTunnel
				}
				result := make(chan error, 1)
				go func() { result <- send(ctx, deliveries[0]) }()
				synctest.Wait()
				if _, err := sender.PrepareHandshake(t.Context(), remote); err != nil {
					t.Fatal(err)
				}
				if current, ok := sender.execution.RouteReceipt(remote); !ok || current.Installation() != old.Installation() {
					t.Fatal("overlapping handshake detached the send's unconfirmed route")
				}
				cancel()
				if err := <-result; !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled send = %v, want context.Canceled", err)
				}
				sender.remoteMu.Lock()
				sender.deleteReplyGateLocked(remote)
				sender.remoteMu.Unlock()
				assertFreshHandshake(t, sender, remote)
			})
		})
	}

	t.Run("failed_handoff_preserves_older_timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			sender, deliveries, _ := routeControlFixture(t, nil)
			delivery := deliveries[0]
			older, err := sender.PrepareHandshake(t.Context(), delivery.To)
			if err != nil {
				t.Fatal(err)
			}
			gate := &ratchetReplyGate{done: make(chan struct{})}
			sender.remoteMu.Lock()
			sender.setReplyGateLocked(delivery.To, gate)
			sender.remoteMu.Unlock()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			sent := make(chan error, 1)
			go func() { sent <- older.SendTunnel(ctx, delivery) }()
			synctest.Wait()
			controlErr := errors.New("control unavailable")
			sender.awaitControl = func(context.Context) error {
				older.NoResponse()
				if _, ok := sender.Execution().RouteReceipt(delivery.To); !ok {
					t.Fatal("timeout preempted the handoff before its outcome was known")
				}
				return controlErr
			}
			if _, err := sender.PrepareHandshake(t.Context(), delivery.To); !errors.Is(err, controlErr) {
				t.Fatalf("failed preparation = %v", err)
			}
			cancel()
			if err := <-sent; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceling older send = %v", err)
			}
			if _, ok := sender.Execution().RouteReceipt(delivery.To); ok {
				t.Fatal("failed preparation suppressed the previous owner's timeout")
			}
			if err := sender.PrepareDestination(t.Context(), delivery.To); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
				t.Fatalf("failed handoff lost the silent-path exclusion: %v", err)
			}
		})
	})

	for _, tc := range []struct {
		name    string
		prepare func(*StreamingTunnelSender, context.Context, foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error)
	}{
		{
			name:    "older_timeout_cannot_retire_newer_first_send",
			prepare: (*StreamingTunnelSender).PrepareHandshake,
		},
		{
			name: "older_timeout_cannot_retire_single_fallback_first_send",
			prepare: func(s *StreamingTunnelSender, ctx context.Context, remote foundation.Hash) (dataplane.StreamingTunnelHandshakeFeedback, error) {
				s.lifecycleMu.RLock()
				defer s.lifecycleMu.RUnlock()
				return s.prepareSingleHandshakeLocked(ctx, remote)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sender, deliveries, wire := routeControlFixture(t, nil)
				delivery := deliveries[0]
				older, err := sender.PrepareHandshake(t.Context(), delivery.To)
				if err != nil {
					t.Fatal(err)
				}
				initial, ok := sender.Execution().RouteReceipt(delivery.To)
				if !ok || initial.Confirmed() {
					t.Fatal("missing initial unconfirmed route")
				}
				entered, release := make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				defer unblock()
				var first atomic.Bool
				wire.handle = func(context.Context, foundation.I2NPMessage) error {
					if first.CompareAndSwap(false, true) {
						close(entered)
						<-release
					}
					return nil
				}
				sent := make(chan error, 1)
				go func() { sent <- older.SendTunnel(t.Context(), delivery) }()
				select {
				case <-entered:
				case err := <-sent:
					t.Fatalf("older send ended before reaching the wire: %v", err)
				}
				newer, err := tc.prepare(sender, t.Context(), delivery.To)
				if err != nil {
					t.Fatal(err)
				}
				unblock()
				if err := <-sent; err != nil {
					t.Fatalf("admitted older send: %v", err)
				}
				// Neither call is active now. The newer dial still owns the
				// shared installation even though its first send hasn't begun.
				older.NoResponse()
				if current, ok := sender.Execution().RouteReceipt(delivery.To); !ok || current.Installation() != initial.Installation() || current.Confirmed() {
					t.Fatal("older timeout displaced or confirmed the newer dial's unconfirmed route")
				}
				wire.mu.Lock()
				before := len(wire.messages)
				wire.mu.Unlock()
				if err := newer.SendTunnel(t.Context(), delivery); err != nil {
					t.Fatalf("first send on the only path: %v", err)
				}
				wire.mu.Lock()
				delivered := len(wire.messages) > before
				wire.mu.Unlock()
				if !delivered {
					t.Fatal("newer first send did not reach the wire")
				}
				newer.NoResponse()
				if _, ok := sender.Execution().RouteReceipt(delivery.To); ok {
					t.Fatal("latest timeout left the silent route installed")
				}
				if err := sender.PrepareDestination(t.Context(), delivery.To); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
					t.Fatalf("latest timeout did not exclude the silent path: %v", err)
				}
			})
		})
	}

	t.Run("cancelled_newer_owner_releases_shared_silent_route", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			sender, deliveries, wire := routeControlFixture(t, nil)
			delivery := deliveries[0]
			older, err := sender.PrepareHandshake(t.Context(), delivery.To)
			if err != nil {
				t.Fatal(err)
			}
			initial, ok := sender.Execution().RouteReceipt(delivery.To)
			if !ok || initial.Confirmed() {
				t.Fatal("missing initial unconfirmed route")
			}
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			var first atomic.Bool
			wire.handle = func(context.Context, foundation.I2NPMessage) error {
				if first.CompareAndSwap(false, true) {
					close(entered)
					<-release
				}
				return nil
			}
			sent := make(chan error, 1)
			go func() { sent <- older.SendTunnel(t.Context(), delivery) }()
			select {
			case <-entered:
			case err := <-sent:
				t.Fatalf("older send ended before reaching the wire: %v", err)
			}
			newer, err := sender.PrepareHandshake(t.Context(), delivery.To)
			if err != nil {
				t.Fatal(err)
			}
			shared, ok := sender.Execution().RouteReceipt(delivery.To)
			if !ok || shared.Installation() != initial.Installation() {
				t.Fatal("concurrent dials did not share the unconfirmed route")
			}
			unblock()
			if err := <-sent; err != nil {
				t.Fatalf("admitted older send: %v", err)
			}
			cancelable, ok := newer.(dataplane.StreamingTunnelCancelableHandshakeFeedback)
			if !ok {
				t.Fatal("newer handshake owner is not cancelable")
			}
			cancelable.Cancel()
			older.NoResponse()
			if current, ok := sender.Execution().RouteReceipt(delivery.To); ok && current.Installation() == initial.Installation() {
				t.Fatal("canceled newer owner kept the older dial from retiring the silent route")
			}
			if err := sender.PrepareDestination(t.Context(), delivery.To); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
				t.Fatalf("canceled newer owner lost the silent-path exclusion: %v", err)
			}
		})
	})

	t.Run("overlapping_prepare_cannot_starve_first_send", func(t *testing.T) {
		local, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		peer, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		remote := peer.Hash
		delivery := dataplane.StreamingTunnelDelivery{From: local.Hash, To: remote, Protocol: 6, Payload: []byte("bulk packet")}
		database := controlplanenetdb.NewDatabase(local.Hash, controlplanenetdb.DefaultBucketCapacity)
		admitLocalControlLegacyLeaseSet(t, database, local, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{6}, TunnelID: 7, EndDate: 90000})
		storeControlLegacyLeaseSetFor(t, database, local.Hash, peer, foundation.NetworkDatabaseLease{Gateway: foundation.Hash{4}, TunnelID: 5, EndDate: 100000})
		limiter, err := dataplane.RouterNewDestinationBandwidthLimiter(dataplane.RouterDestinationBandwidthConfig{
			RateBytesPerSecond: 1 << 20, BurstBytes: 1 << 20,
		})
		if err != nil {
			t.Fatal(err)
		}
		sender, wire := newRouteControlSender(t, StreamingTunnelSenderConfig{
			Owner: local.Hash, Database: database, Limiter: limiter,
			Garlic: dataplane.GarlicNewSessionManager(dataplane.GarlicSessionManagerConfig{}),
		})
		var preparingCompetitor, overlapped atomic.Bool
		controlErr := errors.New("competing handshake lost its control connection")
		sender.awaitControl = func(context.Context) error {
			if preparingCompetitor.Load() {
				return controlErr
			}
			return nil
		}
		sender.onPreparedRoute = func(r foundation.Hash, _ *dataplane.RouterPreparedRouteSender) {
			if r != remote || !preparingCompetitor.CompareAndSwap(false, true) {
				return
			}
			defer preparingCompetitor.Store(false)
			if _, err := sender.PrepareHandshake(t.Context(), remote); !errors.Is(err, controlErr) {
				t.Errorf("competing PrepareHandshake = %v, want %v", err, controlErr)
				return
			}
			overlapped.Store(true)
		}

		feedback, err := sender.PrepareHandshake(t.Context(), remote)
		if err != nil {
			t.Fatal(err)
		}
		if !overlapped.Load() {
			t.Fatal("no competing handshake during route installation")
		}
		// One logical delivery can span multiple tunnel frames.
		before := sender.BandwidthSnapshot().AcceptedBytes
		wire.mu.Lock()
		first := len(wire.messages)
		wire.mu.Unlock()
		if err := feedback.SendTunnel(t.Context(), delivery); err != nil {
			t.Fatalf("first send with overlapping handshakes: %v", err)
		}
		if got, want := sender.BandwidthSnapshot().AcceptedBytes-before, uint64(len(delivery.Payload)); got != want {
			t.Fatalf("first send admitted %d bytes, want one payload of %d bytes", got, want)
		}
		wire.mu.Lock()
		defer wire.mu.Unlock()
		for _, message := range wire.messages[first:] {
			if len(message.Payload) > 0 {
				return
			}
		}
		t.Fatal("first send produced no nonempty tunnel frame")
	})

	t.Run("deterministic_retirement_between_prepare_and_receipt", func(t *testing.T) {
		sender, deliveries, _ := routeControlFixture(t, nil)
		remote := deliveries[0].To

		var retiredOnce atomic.Bool
		sender.onPreparedRoute = func(r foundation.Hash, _ *dataplane.RouterPreparedRouteSender) {
			if r != remote || !retiredOnce.CompareAndSwap(false, true) {
				return
			}
			// Simulate concurrent inbound SYN PrepareHandshake retiring the
			// freshly installed unconfirmed route strictly before the outbound
			// caller executes s.execution.RouteReceipt(remote).
			if receipt, ok := sender.execution.RouteReceipt(remote); ok && !receipt.Confirmed() {
				sender.execution.RetireUnresponsiveRoute(receipt)
			}
		}

		feedback, err := sender.PrepareHandshake(t.Context(), remote)
		if err != nil {
			t.Fatalf("PrepareHandshake after concurrent unconfirmed retirement = %v, want nil", err)
		}
		if !retiredOnce.Load() {
			t.Fatal("test hook did not fire concurrent route retirement")
		}
		if err := feedback.SendTunnel(t.Context(), deliveries[0]); err != nil {
			t.Fatalf("feedback.SendTunnel = %v, want nil", err)
		}
	})

	t.Run("feedback_send_survives_repeated_pre_delivery_route_churn", func(t *testing.T) {
		sender, deliveries, _ := routeControlFixture(t, nil)
		remote := deliveries[0].To

		feedback, err := sender.PrepareHandshake(t.Context(), remote)
		if err != nil {
			t.Fatalf("PrepareHandshake = %v", err)
		}
		// Retire initial route before first SendTunnel, AND retire the first
		// re-prepared route immediately on installation before SendTunnelOnRoute.
		if receipt, ok := sender.execution.RouteReceipt(remote); ok {
			sender.execution.RetireUnresponsiveRoute(receipt)
		}
		var churnCount atomic.Int32
		sender.onPreparedRoute = func(r foundation.Hash, _ *dataplane.RouterPreparedRouteSender) {
			if r != remote || churnCount.Add(1) > 2 {
				return
			}
			if receipt, ok := sender.execution.RouteReceipt(remote); ok && !receipt.Confirmed() {
				sender.execution.RetireUnresponsiveRoute(receipt)
			}
		}

		if err := feedback.SendTunnel(t.Context(), deliveries[0]); err != nil {
			t.Fatalf("feedback.SendTunnel under repeated pre-delivery churn = %v, want nil", err)
		}
		if churnCount.Load() < 2 {
			t.Fatalf("churnCount = %d, want >= 2", churnCount.Load())
		}
	})

	t.Run("concurrent_prepare_handshake_race_stress", func(t *testing.T) {
		sender, deliveries, _ := routeControlFixture(t, nil)
		sender.remoteMu.Lock()
		sender.waiterCapacity = 32
		sender.remoteMu.Unlock()
		remote := deliveries[0].To

		const workers = 4
		const iterations = 40
		errCh := make(chan error, workers*iterations)
		var wg sync.WaitGroup
		for id := range workers {
			wg.Add(1)
			go func(workerID int) {
				defer wg.Done()
				for iter := range iterations {
					fb, err := sender.PrepareHandshake(t.Context(), remote)
					if err != nil {
						errCh <- err
						return
					}
					if err := fb.SendTunnel(t.Context(), deliveries[0]); err != nil {
						errCh <- err
						return
					}
					if (workerID+iter)%4 == 0 {
						fb.Established()
					}
				}
			}(id)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent PrepareHandshake/SendTunnel failed: %v", err)
		}
	})
}

func TestRefreshLocalLeaseSetIgnoresRemotePublishedAndPrivateStores(t *testing.T) {
	sender, _, _ := routeControlFixture(t, nil)
	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dest.ReleaseSensitive)
	sender.owner = dest.Hash()

	localLS2, err := controlplanenetdb.NewLocalLeaseSet2(dest)
	if err != nil {
		t.Fatal(err)
	}
	if err := localLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
		{Gateway: foundation.Hash{9}, TunnelID: 44, EndDate: 100_000},
	}); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := localLS2.MarshalTo(raw, 1_000, dest.Sign)
	if err != nil {
		t.Fatal(err)
	}
	store := foundation.I2NPDatabaseStoreMessage{
		Key:  dest.Hash(),
		Type: foundation.I2NPStoreLeaseSet2,
		Data: raw[:n],
	}
	// Inject valid signed LS2 for s.owner into both publishedLeases and privateLeases
	// (simulating an attacker pushing an EncryptedLeaseSet's decrypted inner LS2).
	if err := sender.database.HandleDatabaseStoreAsPublished(store, true, 1_000, true); err != nil {
		t.Fatalf("public store: %v", err)
	}
	if err := sender.database.AdmitPrivateLeaseSet(sender.owner, store, 1_000); err != nil {
		t.Fatalf("private store: %v", err)
	}
	if err := sender.RefreshLocalLeaseSet(); err != nil {
		t.Fatalf("RefreshLocalLeaseSet: %v", err)
	}
	if _, _, ok := sender.database.StoredLocalLeaseSet(dest.Hash()); ok {
		t.Fatal("StoredLocalLeaseSet unexpectedly fell through to remote SubDBs")
	}
	sender.remoteMu.Lock()
	localPub := sender.localPublication
	sender.remoteMu.Unlock()
	if localPub != (foundation.Hash{}) || sender.localLSGen.Load() != 0 {
		t.Fatalf("RefreshLocalLeaseSet installed remote published/private LeaseSet2: pub=%x gen=%d", localPub[:4], sender.localLSGen.Load())
	}

	// Only explicit AdmitLocalLeaseSet installs the local LeaseSet; RemoveLocalLeaseSet withdraws it.
	if err := sender.database.AdmitLocalLeaseSet(store, 1_000); err != nil {
		t.Fatalf("AdmitLocalLeaseSet: %v", err)
	}
	if err := sender.RefreshLocalLeaseSet(); err != nil {
		t.Fatalf("RefreshLocalLeaseSet(local): %v", err)
	}
	sender.remoteMu.Lock()
	localPub = sender.localPublication
	sender.remoteMu.Unlock()
	if localPub == (foundation.Hash{}) || sender.localLSGen.Load() != 1 {
		t.Fatalf("RefreshLocalLeaseSet did not install localLeases record: pub=%x gen=%d", localPub[:4], sender.localLSGen.Load())
	}
	sender.database.RemoveLocalLeaseSet(dest.Hash())
	if err := sender.RefreshLocalLeaseSet(); err != nil {
		t.Fatalf("RefreshLocalLeaseSet(after withdraw): %v", err)
	}
	sender.remoteMu.Lock()
	localPub = sender.localPublication
	sender.remoteMu.Unlock()
	if localPub != (foundation.Hash{}) {
		t.Fatalf("RefreshLocalLeaseSet fell back to publishedLeases after RemoveLocalLeaseSet withdrawal: pub=%x", localPub[:4])
	}

	// seedLeaseGateway MUST skip multi-hop (HopCount >= 2) outbound tunnels so
	// the hosting router never directly dials a remote OBEP.
	var seedEndpoints []foundation.Hash
	sender.seedRouterInfo = func(_ context.Context, endpoint, _ foundation.Hash) error {
		seedEndpoints = append(seedEndpoints, endpoint)
		return nil
	}
	twoHop := controlplanetunnel.Entry{ID: 88, Direction: controlplanetunnel.Outbound, HopCount: 2, Expires: 100_000}
	twoHop.Hops[0] = foundation.Hash{10}
	twoHop.Hops[1] = foundation.Hash{20}
	sender.seedLeaseGateway(t.Context(), twoHop, foundation.Hash{30})
	if len(seedEndpoints) != 0 {
		t.Fatalf("seedLeaseGateway directly dialed multi-hop OBEP: %v", seedEndpoints)
	}
	oneHop := controlplanetunnel.Entry{ID: 89, Direction: controlplanetunnel.Outbound, HopCount: 1, Expires: 100_000}
	oneHop.Hops[0] = foundation.Hash{10}
	sender.seedLeaseGateway(t.Context(), oneHop, foundation.Hash{30})
	if len(seedEndpoints) != 1 || seedEndpoints[0] != (foundation.Hash{10}) {
		t.Fatalf("seedLeaseGateway(1-hop) = %v, want [Hops[0]]", seedEndpoints)
	}
}
