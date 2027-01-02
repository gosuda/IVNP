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

	// Prepare and verify route is active while local LeaseSet is valid.
	if err := sender.PrepareDestination(t.Context(), remote.Hash); err != nil {
		t.Fatalf("PrepareDestination: %v", err)
	}
	if _, ok := sender.execution.RouteReceipt(remote.Hash); !ok {
		t.Fatal("prepared route missing before local LeaseSet expiry")
	}

	// Advance clock past local LeaseSet EndDate (5000) WITHOUT replacing the stored LeaseSet bytes.
	now.Store(6000)
	if err := sender.RefreshLocalLeaseSet(); err != nil {
		t.Fatalf("RefreshLocalLeaseSet after expiry: %v", err)
	}
	if _, ok := sender.execution.RouteReceipt(remote.Hash); ok {
		t.Fatal("RefreshLocalLeaseSet failed to invalidate route when existing local LeaseSet expired")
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
		remote, err := foundation.GenerateLocalAddress()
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
		storeControlLegacyLeaseSetFor(t, database, owner, remote, foundation.NetworkDatabaseLease{
			Gateway:  foundation.Hash{4},
			TunnelID: 5,
			EndDate:  100000,
		})

		const now = uint64(1000)
		wire := &blockingControlTunnelSender{
			onSend: func() {
				if blockFirst.CompareAndSwap(true, false) {
					close(entered)
					<-release
				}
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

		sender, err := NewStreamingTunnelSender(StreamingTunnelSenderConfig{
			Owner:               owner,
			Database:            database,
			Requests:            requests,
			Pool:                pool,
			Tunnels:             runtime,
			Garlic:              dataplane.GarlicNewSessionManager(dataplane.GarlicSessionManagerConfig{}),
			Now:                 func() uint64 { return now },
			PreparationCapacity: 2,
			WaiterCapacity:      4,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Install initial route and park an active send on it.
		if err := sender.PrepareDestination(t.Context(), remote.Hash); err != nil {
			t.Fatal(err)
		}
		blockFirst.Store(true)
		sendDone := make(chan error, 1)
		go func() {
			sendDone <- sender.SendTunnel(t.Context(), dataplane.StreamingTunnelDelivery{
				From: owner, To: remote.Hash, Protocol: 6, Payload: []byte("in-flight"),
			})
		}()
		<-entered

		// Trigger a concurrent replacement install (via fresh LeaseSet + PrepareDestination)
		// while the old send is still active: remoteMu must NOT be held across active.Wait().
		storeControlLegacyLeaseSetFor(t, database, owner, remote, foundation.NetworkDatabaseLease{
			Gateway:  foundation.Hash{8},
			TunnelID: 9,
			EndDate:  100000,
		})
		prepDone := make(chan error, 1)
		go func() {
			prepDone <- sender.PrepareDestination(t.Context(), remote.Hash)
		}()
		synctest.Wait()

		// Acquire remoteMu to prove the replacement preparation did NOT hold remoteMu while draining previous.
		sender.remoteMu.Lock()
		sender.remoteMu.Unlock()

		// Release the parked send and verify ReleaseSensitive finishes cleanly.
		once.Do(func() { close(release) })
		if err := <-sendDone; err != nil {
			t.Fatalf("parked SendTunnel: %v", err)
		}
		if err := <-prepDone; err != nil {
			t.Fatalf("replacement PrepareDestination: %v", err)
		}
		sender.ReleaseSensitive()
	})
}

type blockingControlTunnelSender struct {
	onSend func()
}

func (s *blockingControlTunnelSender) Send(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage) error {
	if s.onSend != nil {
		s.onSend()
	}
	return nil
}
