package router

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	controlplanetunnel "gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

func TestStreamingTunnelSenderRefreshLocalLeaseSetInvalidatesOnExpiry(t *testing.T) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner := local.Hash
	database := controlplanenetdb.NewDatabase(owner, controlplanenetdb.DefaultBucketCapacity)
	admitLocalControlLegacyLeaseSet(t, database, local, foundation.NetworkDatabaseLease{
		Gateway:  foundation.Hash{6},
		TunnelID: 7,
		EndDate:  5000,
	})
	storeControlLegacyLeaseSetFor(t, database, owner, remote, foundation.NetworkDatabaseLease{
		Gateway:  foundation.Hash{4},
		TunnelID: 5,
		EndDate:  100000,
	})

	var now atomic.Uint64
	now.Store(1000)
	wire := new(controlPlaneTunnelSender)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: wire, Now: now.Load})
	token, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 1, Owner: owner, FirstHop: foundation.Hash{7}, NextTunnelID: 2, ExpiresAt: 100000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { runtime.RemoveCircuit(token) })
	pool := controlplanetunnel.NewOwnedPool(owner, 1)
	if err := pool.Add(controlplanetunnel.Entry{
		ID: 1, Owner: owner, Circuit: token, Direction: controlplanetunnel.Outbound, Expires: 100000,
	}, now.Load()); err != nil {
		t.Fatal(err)
	}
	requests, err := controlplanenetdb.NewRequestManager(database, dataPlaneRequestSender{}, dataPlaneReplyRoute{}, controlplanenetdb.RequestManagerConfig{
		Owner: owner, Capacity: 4, TimeoutMillis: 60000, Now: now.Load,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = requests.Close() })

	sender, err := NewStreamingTunnelSender(StreamingTunnelSenderConfig{
		Owner:               owner,
		Database:            database,
		Requests:            requests,
		Pool:                pool,
		Tunnels:             runtime,
		Garlic:              dataplane.GarlicNewSessionManager(dataplane.GarlicSessionManagerConfig{}),
		Now:                 now.Load,
		PreparationCapacity: 1,
		WaiterCapacity:      2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sender.ReleaseSensitive)

	if err := sender.PrepareDestination(t.Context(), remote.Hash); err != nil {
		t.Fatalf("PrepareDestination: %v", err)
	}
	sender.remoteMu.RLock()
	genBefore := sender.generation
	pubBefore := sender.localPublication
	sender.remoteMu.RUnlock()
	if pubBefore == (foundation.Hash{}) {
		t.Fatal("expected non-zero localPublication before expiry")
	}

	// Advance clock past local LeaseSet EndDate (5000) WITHOUT replacing the stored LeaseSet bytes.
	now.Store(6000)
	if err := sender.RefreshLocalLeaseSet(); err != nil {
		t.Fatalf("RefreshLocalLeaseSet after expiry: %v", err)
	}
	sender.remoteMu.RLock()
	genAfter := sender.generation
	pubAfter := sender.localPublication
	sender.remoteMu.RUnlock()
	if genAfter != genBefore+1 || pubAfter != (foundation.Hash{}) {
		t.Fatalf("after expired RefreshLocalLeaseSet: gen=%d->%d pub=%x, want gen+1 and zero pub", genBefore, genAfter, pubAfter)
	}

	// Repeated call while still expired must be idempotent and not bump generation again.
	if err := sender.RefreshLocalLeaseSet(); err != nil {
		t.Fatalf("second RefreshLocalLeaseSet after expiry: %v", err)
	}
	sender.remoteMu.RLock()
	genSecond := sender.generation
	sender.remoteMu.RUnlock()
	if genSecond != genAfter {
		t.Fatalf("repeated expired RefreshLocalLeaseSet bumped generation %d -> %d", genAfter, genSecond)
	}
}

func TestStreamingTunnelSenderReleaseSensitiveNoDeadlockDuringRouteDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		var blockFirst atomic.Bool
		var once sync.Once
		defer once.Do(func() { close(release) })

		local, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		remote1, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		remote2, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatal(err)
		}
		owner := local.Hash
		database := controlplanenetdb.NewDatabase(owner, controlplanenetdb.DefaultBucketCapacity)
		admitLocalControlLegacyLeaseSet(t, database, local, foundation.NetworkDatabaseLease{
			Gateway:  foundation.Hash{6},
			TunnelID: 7,
			EndDate:  90000,
		})
		storeControlLegacyLeaseSetFor(t, database, owner, remote1, foundation.NetworkDatabaseLease{
			Gateway:  foundation.Hash{4},
			TunnelID: 5,
			EndDate:  100000,
		})
		storeControlLegacyLeaseSetFor(t, database, owner, remote2, foundation.NetworkDatabaseLease{
			Gateway:  foundation.Hash{8},
			TunnelID: 9,
			EndDate:  100000,
		})

		const now = uint64(1000)
		wire := &blockingControlTunnelSender{
			onSend: func(ctx context.Context) error {
				if blockFirst.CompareAndSwap(true, false) {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			},
		}
		runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: wire, Now: func() uint64 { return now }})
		token, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{
			ID: 1, Owner: owner, FirstHop: foundation.Hash{7}, NextTunnelID: 2, ExpiresAt: 100000,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer runtime.RemoveCircuit(token)
		pool := controlplanetunnel.NewOwnedPool(owner, 1)
		if err := pool.Add(controlplanetunnel.Entry{
			ID: 1, Owner: owner, Circuit: token, Direction: controlplanetunnel.Outbound, Expires: 100000,
		}, now); err != nil {
			t.Fatal(err)
		}
		requests, err := controlplanenetdb.NewRequestManager(database, dataPlaneRequestSender{}, dataPlaneReplyRoute{}, controlplanenetdb.RequestManagerConfig{
			Owner: owner, Capacity: 4, TimeoutMillis: 60000, Now: func() uint64 { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = requests.Close() }()

		// RouteCapacity = 1 forces installing remote2 to evict active remote1 via InstallRouteWithReceiptDeferred.
		sender, err := NewStreamingTunnelSender(StreamingTunnelSenderConfig{
			Owner:               owner,
			Database:            database,
			Requests:            requests,
			Pool:                pool,
			Tunnels:             runtime,
			Garlic:              dataplane.GarlicNewSessionManager(dataplane.GarlicSessionManagerConfig{}),
			Now:                 func() uint64 { return now },
			RouteCapacity:       1,
			PreparationCapacity: 2,
			WaiterCapacity:      4,
		})
		if err != nil {
			t.Fatal(err)
		}

		if err := sender.PrepareDestination(t.Context(), remote1.Hash); err != nil {
			t.Fatal(err)
		}
		blockFirst.Store(true)
		sendDone := make(chan error, 1)
		go func() {
			sendDone <- sender.SendTunnel(t.Context(), dataplane.StreamingTunnelDelivery{
				From: owner, To: remote1.Hash, Protocol: 6, Payload: []byte("in-flight"),
			})
		}()
		<-entered

		// Prepare remote2: this evicts remote1 (which has an active send in flight).
		// With InstallRouteWithReceiptDeferred, PrepareDestination must return immediately
		// and remoteMu must NOT be held while the background worker drains remote1.
		prepDone := make(chan error, 1)
		go func() {
			prepDone <- sender.PrepareDestination(t.Context(), remote2.Hash)
		}()
		synctest.Wait()
		if err := <-prepDone; err != nil {
			t.Fatalf("PrepareDestination(remote2) while remote1 active: %v", err)
		}
		sender.remoteMu.Lock()
		sender.remoteMu.Unlock()

		// Launch ReleaseSensitive concurrently while remote1's send and deferred
		// retirement are still active. ReleaseSensitive cancels sendCtx and signals
		// execution.BeginRelease(), unblocking the parked send, draining the
		// deferred retirement, and returning without deadlocking.
		releaseDone := make(chan struct{})
		go func() {
			sender.ReleaseSensitive()
			close(releaseDone)
		}()
		<-releaseDone
		if err := <-sendDone; err == nil {
			t.Fatal("expected parked SendTunnel to abort when ReleaseSensitive canceled preparation")
		}
	})
}

type blockingControlTunnelSender struct {
	onSend func(context.Context) error
}

func (s *blockingControlTunnelSender) Send(ctx context.Context, _ foundation.Hash, _ foundation.I2NPMessage) error {
	if s.onSend != nil {
		return s.onSend(ctx)
	}
	return nil
}
