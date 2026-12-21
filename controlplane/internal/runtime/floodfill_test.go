package noderuntime

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/state"
)

type floodfillDirectReplyRoute struct{ gateway foundation.Hash }

func (r floodfillDirectReplyRoute) DatabaseLookupReplyRoute() (foundation.Hash, uint32, bool) {
	return r.gateway, 0, false
}

func TestConfiguredFloodfillPropagatesStoreAndAnswersLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := uint64(time.Now().UnixMilli())
		dummy := daemonProductionFloodfill(t, now)
		network := newDaemonMemoryNetwork(dummy, func() uint64 { return uint64(time.Now().UnixMilli()) })
		newNode := func(floodfill bool) *Controller {
			cfg := daemonTestConfig(t)
			cfg.Router.Floodfill = floodfill
			cfg.Tunnel.Enabled = false
			cfg.NTCP2.Enabled = false
			cfg.SSU2.Enabled = false
			node, err := NewController(cfg, ControllerOptions{Transport: network.transport()})
			if err != nil {
				t.Fatal(err)
			}
			if err = node.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = node.Close()
				_ = node.Wait()
			})
			return node
		}
		client := newNode(false)
		primary := newNode(true)
		targets := []*Controller{newNode(true), newNode(true), newNode(true)}
		for _, node := range append([]*Controller{primary}, targets...) {
			node.localInfo.SetReachability(router.ReachabilityReachable)
			if err := node.localInfo.Publish(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !foundation.NetworkDatabaseIsFloodfill(node.localInfo.Snapshot()) {
				t.Fatal("reachable configured node did not publish floodfill capability")
			}
		}
		for _, target := range targets {
			info := target.localInfo.Snapshot()
			if err := primary.database.AdmitRouterInfo(info, true, now); err != nil {
				t.Fatal(err)
			}
		}

		destination, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer destination.ReleaseSensitive()
		leaseSet, err := netdb.NewLocalLeaseSet2WithTypes(destination, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = leaseSet.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{
			Gateway: primary.localInfo.Hash(), TunnelID: 77, EndDate: now + uint64((10*time.Minute)/time.Millisecond),
		}}); err != nil {
			t.Fatal(err)
		}
		leaseWire := make([]byte, 64<<10)
		n, err := leaseSet.MarshalTo(leaseWire, now, destination.Sign)
		if err != nil {
			t.Fatal(err)
		}
		key := destination.Hash()
		storePayload, err := foundation.NetworkDatabaseMarshalDatabaseStore(
			key, foundation.I2NPStoreLeaseSet2, leaseWire[:n], 91, client.localInfo.Hash(), 0,
		)
		if err != nil {
			t.Fatal(err)
		}
		storeMessage := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 92, Expiration: now + 60_000},
			Payload: storePayload,
		}
		if err = network.route(client.localInfo.Hash(), primary.localInfo.Hash(), storeMessage); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		for i, target := range targets {
			if _, _, found := target.database.StoredPublishedLeaseSet(key, now); !found {
				t.Fatalf("target %d did not receive propagated LeaseSet2 store", i)
			}
		}

		lookupPayload, err := netdb.BuildDatabaseLookup(
			key, netdb.LeaseSetLookup,
			floodfillDirectReplyRoute{gateway: client.localInfo.Hash()}, nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		lookupMessage := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseLookup, ID: 93, Expiration: now + 60_000},
			Payload: lookupPayload,
		}
		if err = network.route(client.localInfo.Hash(), targets[0].localInfo.Hash(), lookupMessage); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if _, _, found := client.database.StoredPublishedLeaseSet(key, now); !found {
			t.Fatal("client did not receive LeaseSet2 lookup reply")
		}
	})
}

func TestShouldPublishToLocalFloodfillPolicy(t *testing.T) {
	directCfg := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfileDirect)
	directCfg.Network.ID = 91

	directNet2 := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfileDirect)
	directNet2.Network.ID = 2

	directLarge := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfileDirect)
	directLarge.Network.ID = 91
	directLarge.NetDB.MinRouters = 4
	directLarge.NetDB.LeaseSetFloodfillK = 3

	dedicatedDefault := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfileDedicated)
	dedicatedDefault.Network.ID = 105

	dedicatedTwoNode := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfileDedicated)
	dedicatedTwoNode.Network.ID = 105
	dedicatedTwoNode.NetDB.MinRouters = 1
	dedicatedTwoNode.NetDB.LeaseSetFloodfillK = 1

	dedicatedNonFF := dedicatedTwoNode
	dedicatedNonFF.Router.Floodfill = false

	publicFF := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfilePublic)
	publicFF.Router.Floodfill = true
	publicFF.NetDB.MinRouters = 1
	publicFF.NetDB.LeaseSetFloodfillK = 1

	publicCustomNetID := publicFF
	publicCustomNetID.Network.ID = 99

	zeroCfg := state.ConfigurationOperating{
		Network: state.ConfigurationNetwork{ID: 99, Profile: state.ConfigurationNetworkProfileDedicated},
		Router:  state.ConfigurationRouter{Floodfill: true},
	}

	cases := []struct {
		name     string
		cfg      *state.ConfigurationOperating
		dialOnly bool
		want     bool
	}{
		{name: "nil_config", cfg: nil, want: false},
		{name: "zero_netdb_fail_closed", cfg: &zeroCfg, want: false},
		{name: "public_net2_blocked", cfg: &publicFF, want: false},
		{name: "public_profile_custom_netid_blocked", cfg: &publicCustomNetID, want: false},
		{name: "direct_net2_blocked", cfg: &directNet2, want: false},
		{name: "direct_private_default_allowed", cfg: &directCfg, want: true},
		{name: "direct_private_dial_only_blocked", cfg: &directCfg, dialOnly: true, want: false},
		{name: "direct_private_large_mesh_blocked", cfg: &directLarge, want: false},
		{name: "dedicated_default_multinode_blocked", cfg: &dedicatedDefault, want: false},
		{name: "dedicated_explicit_two_node_allowed", cfg: &dedicatedTwoNode, want: true},
		{name: "dedicated_two_node_non_floodfill_blocked", cfg: &dedicatedNonFF, want: false},
		{name: "dedicated_two_node_dial_only_blocked", cfg: &dedicatedTwoNode, dialOnly: true, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldPublishToLocalFloodfill(tc.cfg, tc.dialOnly); got != tc.want {
				t.Fatalf("shouldPublishToLocalFloodfill(%s, dialOnly=%t) = %t, want %t", tc.name, tc.dialOnly, got, tc.want)
			}
		})
	}
}
