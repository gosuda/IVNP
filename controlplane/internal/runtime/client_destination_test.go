package noderuntime

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/state"
)

func TestNeutralDestinationControllerUsesDaemonOwnedIsolatedGraph(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	flood := daemonProductionFloodfill(t, now)
	network := newDaemonMemoryNetwork(flood, func() uint64 { return uint64(time.Now().UnixMilli()) })
	cfg := daemonTestConfig(t)
	cfg.StateDir = filepath.Dir(cfg.StatePath)
	cfg.Tunnel.Enabled = true
	cfg.NTCP2.Enabled = false
	cfg.Tunnel.MaintenanceInterval = time.Hour
	d, err := NewController(cfg, ControllerOptions{Transport: network.transport()})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	beforeRuntime := d.clientRuntimeSnapshot()
	d.mu.Lock()
	beforeDurable := len(d.bundle.DestinationPrivate)
	d.mu.Unlock()
	source, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	public := string(source.Destination())
	controller := clientDestinationController{daemon: d}
	endpoint, err := controller.CreateDestination(context.Background(), destination.DestinationSpec{Local: source, Policy: destination.LeaseSetPolicy{CryptoTypes: []uint16{7, 6, 4}}})
	source.ReleaseSensitive()
	if err != nil {
		t.Fatal(err)
	}
	if string(endpoint.Destination()) != public {
		t.Fatal("controller did not clone supplied destination")
	}
	after := d.clientRuntimeSnapshot()
	if len(after) != len(beforeRuntime)+1 {
		t.Fatalf("runtime count = %d", len(after))
	}
	transient := after[len(after)-1]
	if transient.pool == beforeRuntime[0].pool || transient.pool.Owner() != endpoint.Hash() {
		t.Fatal("transient destination reused another owner pool")
	}
	d.mu.Lock()
	afterDurable := len(d.bundle.DestinationPrivate)
	d.mu.Unlock()
	if afterDurable != beforeDurable {
		t.Fatal("transient destination was persisted")
	}
	if err = controller.DestroyDestination(context.Background(), endpoint); err != nil {
		t.Fatal(err)
	}
	if transient.active() {
		t.Fatal("DestroyDestination left transient graph active")
	}
	if len(d.clientRuntimeSnapshot()) != len(beforeRuntime) {
		t.Fatal("DestroyDestination left transient owner registered")
	}
}

func TestDuplicateDestinationPreservesExistingOwner(t *testing.T) {
	for _, named := range []bool{false, true} {
		name := "transient"
		if named {
			name = "named"
		}
		t.Run(name, func(t *testing.T) {
			cfg := daemonTestConfig(t)
			cfg.Tunnel.Enabled = true
			d, err := NewController(cfg, ControllerOptions{SocketRuntime: new(recordingSockets), Logger: discardNATLogger()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			})
			controller := d.DestinationController()
			var first *clientDestinationEndpoint
			if named {
				first = &clientDestinationEndpoint{runtime: d.clientRuntimeSnapshot()[0]}
			} else {
				endpoint, err := controller.CreateDestination(t.Context(), destination.DestinationSpec{})
				if err != nil {
					t.Fatal(err)
				}
				first = endpoint.(*clientDestinationEndpoint)
			}
			source, err := first.runtime.local.Clone()
			if err != nil {
				t.Fatal(err)
			}
			defer source.ReleaseSensitive()
			owner := first.Hash()
			if _, err := d.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
				Owner: owner, ID: 9001, FirstHop: foundation.Hash{1}, NextTunnelID: 9002,
				ExpiresAt: uint64(time.Now().Add(time.Minute).UnixMilli()),
			}); err != nil {
				t.Fatal(err)
			}
			if duplicate, err := controller.CreateDestination(t.Context(), destination.DestinationSpec{Local: source}); !errors.Is(err, ErrDuplicateDestination) || duplicate != nil {
				t.Fatalf("duplicate destination = %v, %v; want nil, ErrDuplicateDestination", duplicate, err)
			}
			if got, ok := d.tunnels.CircuitOwner(9001); !ok || got != owner {
				t.Errorf("original circuit owner = %v, %v; want %v, true", got, ok, owner)
			}
			var wire [4096]byte
			n, err := first.MarshalDatagramV1To(wire[:], []byte("still usable"))
			if err != nil {
				t.Fatalf("original destination signing after duplicate rejection: %v", err)
			}
			packet, err := dataplane.DatagramParseV1(wire[:n])
			if err != nil {
				t.Fatal(err)
			}
			if valid, err := packet.Verify(); err != nil || !valid {
				t.Fatalf("original destination signature = %v, %v", valid, err)
			}
			if string(packet.Payload) != "still usable" {
				t.Fatalf("original destination payload = %q", packet.Payload)
			}
		})
	}
}

func TestClosingDestinationReservesIdentityUntilUnregistered(t *testing.T) {
	cfg := daemonTestConfig(t)
	cfg.Tunnel.Enabled = true
	d, err := NewController(cfg, ControllerOptions{SocketRuntime: new(recordingSockets), Logger: discardNATLogger()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	controller := d.DestinationController()
	endpoint, err := controller.CreateDestination(t.Context(), destination.DestinationSpec{})
	if err != nil {
		t.Fatal(err)
	}
	runtime := endpoint.(*clientDestinationEndpoint).runtime
	source, err := runtime.local.Clone()
	if err != nil {
		t.Fatal(err)
	}
	defer source.ReleaseSensitive()
	erased := make(chan struct{})
	unregister := make(chan struct{})
	closed := make(chan error, 1)
	runtime.onRelease = func(runtime *destinationRuntime) {
		close(erased)
		<-unregister
		d.removeClientRuntime(runtime)
	}
	go func() { closed <- endpoint.Close() }()
	<-erased
	duplicate, duplicateErr := controller.CreateDestination(t.Context(), destination.DestinationSpec{Local: source})
	close(unregister)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if !errors.Is(duplicateErr, ErrDuplicateDestination) || duplicate != nil {
		t.Fatalf("duplicate while closing = %v, %v; want nil, ErrDuplicateDestination", duplicate, duplicateErr)
	}
	if _, err := controller.CreateDestination(t.Context(), destination.DestinationSpec{Local: source}); err != nil {
		t.Fatalf("reuse identity after close completed: %v", err)
	}
}

func TestDestinationSpecNameLabelsRuntime(t *testing.T) {
	cfg := daemonTestConfig(t)
	cfg.Tunnel.Enabled = true
	d, err := NewController(cfg, ControllerOptions{SocketRuntime: new(recordingSockets), Logger: discardNATLogger()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	controller := d.DestinationController()
	named, err := controller.CreateDestination(t.Context(), destination.DestinationSpec{Name: "default"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = named.Close() })
	if name := named.(*clientDestinationEndpoint).runtime.name; name != "default" {
		t.Fatalf("named runtime = %q, want default", name)
	}
	anonymous, err := controller.CreateDestination(t.Context(), destination.DestinationSpec{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = anonymous.Close() })
	if name := anonymous.(*clientDestinationEndpoint).runtime.name; !strings.HasPrefix(name, "sam:") {
		t.Fatalf("anonymous runtime name = %q, want sam: prefix", name)
	}
}

func TestDestinationCapacityIncludesTransientClients(t *testing.T) {
	const capacity = 190
	cfg := daemonTestConfig(t)
	cfg.Tunnel.Enabled = true
	cfg.State.MaxDestinations = capacity
	d, err := NewController(cfg, ControllerOptions{SocketRuntime: new(recordingSockets), Logger: discardNATLogger()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	controller := d.DestinationController()
	endpoints := make([]destination.DestinationEndpoint, 0, capacity-1)
	hashes := make([]foundation.Hash, 0, capacity-1)
	for index := range capacity - 1 {
		endpoint, err := controller.CreateDestination(t.Context(), destination.DestinationSpec{})
		if err != nil {
			t.Fatalf("create transient destination %d: %v", index+1, err)
		}
		endpoints = append(endpoints, endpoint)
		hashes = append(hashes, endpoint.Hash())
		if _, ok := d.garlicReceiver.BandwidthSnapshot(endpoint.Hash()); !ok {
			t.Fatalf("transient destination %d is missing its Garlic receiver", index+1)
		}
	}
	if _, err := controller.CreateDestination(t.Context(), destination.DestinationSpec{}); !errors.Is(err, ErrTooManyDestinations) {
		t.Fatalf("transient destination over total capacity: %v", err)
	}
	if _, err := d.CreateDestination(t.Context(), "overflow", DestinationPolicy{}); !errors.Is(err, ErrTooManyDestinations) {
		t.Fatalf("durable destination over total capacity: %v", err)
	}
	if err := endpoints[0].Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.garlicReceiver.BandwidthSnapshot(hashes[0]); ok {
		t.Fatal("closed transient destination retained its Garlic registration")
	}
	if _, err := d.CreateDestination(t.Context(), "replacement", DestinationPolicy{}); err != nil {
		t.Fatalf("reuse transient capacity for a durable destination: %v", err)
	}
	if _, err := controller.CreateDestination(t.Context(), destination.DestinationSpec{}); !errors.Is(err, ErrTooManyDestinations) {
		t.Fatalf("transient destination exceeded capacity after durable replacement: %v", err)
	}
	if err := d.DestroyDestination(t.Context(), "replacement"); err != nil {
		t.Fatal(err)
	}
	endpoints[0], err = controller.CreateDestination(t.Context(), destination.DestinationSpec{})
	if err != nil {
		t.Fatalf("reuse durable capacity for a transient destination: %v", err)
	}
	hashes[0] = endpoints[0].Hash()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for index, endpoint := range endpoints {
		if _, err := endpoint.Subscribe(destination.DestinationRoute{Protocol: 17}, 1); !errors.Is(err, net.ErrClosed) {
			t.Errorf("transient destination %d after controller close: %v", index+1, err)
		}
		if _, ok := d.garlicReceiver.BandwidthSnapshot(hashes[index]); ok {
			t.Errorf("controller close retained transient Garlic registration %d", index+1)
		}
	}
}

func TestPreparationWaitsForDestinationPair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := daemonTestConfig(t)
		cfg.Tunnel.Enabled = true
		d, err := NewController(cfg, ControllerOptions{SocketRuntime: new(recordingSockets)})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		endpoint, err := d.DestinationController().CreateDestination(t.Context(), destination.DestinationSpec{})
		if err != nil {
			t.Fatal(err)
		}
		defer endpoint.Close()
		preparation := endpoint.(destination.PreparingDestinationEndpoint)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- preparation.PrepareDestination(ctx, foundation.Hash{19}) }()
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("preparation reached resolver before its owner pair existed: %v", err)
		default:
		}
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("pair wait cancellation = %v", err)
		}
	})
}

type missingDestinationPair struct{}

func (missingDestinationPair) Pair(uint64) (tunnel.CircuitPair, bool) {
	return tunnel.CircuitPair{}, false
}

func TestDestinationLookupDoesNotFallBackAfterPairLoss(t *testing.T) {
	payload, err := netdb.BuildDatabaseLookup(foundation.Hash{3}, netdb.LeaseSetLookup, requestReplyRouteCapture{gateway: foundation.Hash{2}, tunnel: 7}, nil)
	if err != nil {
		t.Fatal(err)
	}
	direct := new(requestDirectCapture)
	throughTunnel := new(requestTunnelCapture)
	sender := muxRequestSender{sender: direct, tunnels: throughTunnel, pairs: missingDestinationPair{}, now: func() uint64 { return 100 }, private: true}
	message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseLookup, ID: 9, Expiration: 1000}, Payload: payload}
	if err := sender.Send(t.Context(), netdb.RouterRef{Hash: foundation.Hash{1}}, message); !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
		t.Fatalf("lookup after owner pair loss = %v", err)
	}
	if direct.calls != 0 || throughTunnel.calls != 0 {
		t.Fatalf("lookup escaped lost pair: direct=%d tunnel=%d", direct.calls, throughTunnel.calls)
	}
}

func TestDestinationLookupRejectsReusedOutboundCircuit(t *testing.T) {
	const now = uint64(100)
	owner := foundation.Hash{1}
	wire := new(requestDirectCapture)
	runtime := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: wire, Now: func() uint64 { return now }})
	token, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, Owner: owner, FirstHop: foundation.Hash{2}, NextTunnelID: 3, ExpiresAt: 1000})
	if err != nil {
		t.Fatal(err)
	}
	pool := tunnel.NewOwnedPool(owner, 1)
	if err := pool.Add(tunnel.Entry{ID: 1, Owner: owner, Circuit: token, Direction: tunnel.Outbound, Expires: 1000}, now); err != nil {
		t.Fatal(err)
	}
	runtime.RemoveCircuit(token)
	replacement, err := runtime.RegisterOutbound(dataplane.TunnelOutboundCircuit{ID: 1, Owner: foundation.Hash{9}, FirstHop: foundation.Hash{2}, NextTunnelID: 3, ExpiresAt: 1000})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.RemoveCircuit(replacement)
	path := destinationRequestPath{pool: pool, tunnels: runtime, now: func() uint64 { return now }}
	err = path.SendBlock(t.Context(), 1, dataplane.TunnelBlock{Delivery: dataplane.TunnelDeliveryRouter, Gateway: foundation.Hash{4}, Last: true, Data: []byte{1}})
	if !errors.Is(err, dataplane.TunnelErrCircuitNotFound) {
		t.Fatalf("lookup on reused circuit = %v", err)
	}
	if wire.calls != 0 {
		t.Fatal("lookup escaped through a replacement owner's circuit")
	}
}
func TestClientDestinationRejectsRemovedCryptoType5(t *testing.T) {
	controller := clientDestinationController{daemon: &Controller{
		destinationFactory: new(destinationRuntimeFactory),
		destinations:       new(dataplane.RouterDestinationManager),
	}}
	endpoint, err := controller.CreateDestination(context.Background(), destination.DestinationSpec{
		Policy: destination.LeaseSetPolicy{CryptoTypes: []uint16{5}},
	})
	if !errors.Is(err, errDestinationCryptoTypes) || endpoint != nil {
		t.Fatalf("CreateDestination(type 5) = %#v, %v", endpoint, err)
	}
}

func TestClientDestinationRejectsOfflineDatagram1(t *testing.T) {
	longTerm, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer longTerm.ReleaseSensitive()
	state := make([]byte, longTerm.PrivateEncodedLen())
	defer clear(state)
	if _, err := longTerm.MarshalPrivateTo(state); err != nil {
		t.Fatal(err)
	}
	publicLength := int(binary.BigEndian.Uint16(state[:2]))
	clear(state[2+publicLength : 2+publicLength+ed25519.PrivateKeySize])
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	seed := private.Seed()
	defer clear(seed)
	offline := foundation.OfflineSignature{
		Expires: uint32(time.Now().Add(time.Hour).Unix()),
		Type:    foundation.SigningEdDSASHA512Ed25519, PublicKey: public,
	}
	var content [6 + ed25519.PublicKeySize]byte
	n, err := offline.MarshalSignedContentTo(content[:])
	if err != nil {
		t.Fatal(err)
	}
	offline.Signature, err = longTerm.Sign(content[:n])
	if err != nil {
		t.Fatal(err)
	}
	local, err := foundation.ImportLocalDestinationOffline(state, offline, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	endpoint := &clientDestinationEndpoint{runtime: &destinationRuntime{local: local}}
	var packet [1024]byte
	if n, err := endpoint.MarshalDatagramV1To(packet[:], []byte("hello")); n != 0 || !errors.Is(err, foundation.ErrInvalidIdentity) {
		t.Fatalf("offline Datagram1 = %d, %v; want invalid identity", n, err)
	}
}

func TestValidateDestinationTunnelsBuildPendingCapacity(t *testing.T) {
	valid := destination.TunnelPoolConfig{
		Inbound:              destination.TunnelDirectionConfig{Hops: 3, Count: 2},
		Outbound:             destination.TunnelDirectionConfig{Hops: 3, Count: 2},
		RenewBefore:          time.Minute,
		BuildPendingCapacity: 32,
	}
	if err := validateDestinationTunnels(valid); err != nil {
		t.Fatalf("validate valid config: %v", err)
	}

	invalidNegative := valid
	invalidNegative.BuildPendingCapacity = -1
	if err := validateDestinationTunnels(invalidNegative); !errors.Is(err, tunnel.ErrPairedMaintenanceConfig) {
		t.Fatalf("validate negative BuildPendingCapacity: want ErrPairedMaintenanceConfig, got %v", err)
	}

	invalidTooHigh := valid
	invalidTooHigh.BuildPendingCapacity = 257
	if err := validateDestinationTunnels(invalidTooHigh); !errors.Is(err, tunnel.ErrPairedMaintenanceConfig) {
		t.Fatalf("validate too high BuildPendingCapacity: want ErrPairedMaintenanceConfig, got %v", err)
	}
}

func TestDestinationPolicyCryptoTypesValidationAndDurableRejection(t *testing.T) {
	if err := (DestinationPolicy{CryptoTypes: []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoX25519}}).Validate(); err != nil {
		t.Fatalf("valid CryptoTypes rejected: %v", err)
	}
	for _, bad := range [][]foundation.CryptoKeyType{
		{foundation.CryptoMLKEM512X25519},
		{foundation.CryptoElGamal},
		{foundation.CryptoX25519, foundation.CryptoX25519},
		{foundation.CryptoMLKEM768X25519, foundation.CryptoMLKEM1024X25519, foundation.CryptoX25519, foundation.CryptoMLKEM512X25519},
	} {
		if err := (DestinationPolicy{CryptoTypes: bad}).Validate(); !errors.Is(err, ErrDestinationPolicy) {
			t.Fatalf("DestinationPolicy(%v).Validate() = %v, want ErrDestinationPolicy", bad, err)
		}
	}
	controller := &Controller{destinationFactory: new(destinationRuntimeFactory)}
	if _, err := controller.CreateDestination(t.Context(), "durable", DestinationPolicy{
		Kind:        DestinationPublicLS2,
		CryptoTypes: []foundation.CryptoKeyType{foundation.CryptoX25519},
	}); !errors.Is(err, ErrDestinationPolicy) {
		t.Fatalf("durable CreateDestination(CryptoTypes) = %v, want ErrDestinationPolicy", err)
	}
}

func TestRouterLeaseSetEncTypesInheritanceOverrideAndIsolation(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	flood := daemonProductionFloodfill(t, now)
	network := newDaemonMemoryNetwork(flood, func() uint64 { return uint64(time.Now().UnixMilli()) })

	// 1. NewController rejects invalid Go-constructed Router.LeaseSetEncTypes.
	for _, bad := range [][]uint16{{5}, {0}, {6, 6}, {4, 6, 7, 4}} {
		badCfg := daemonTestConfig(t)
		badCfg.StateDir = filepath.Dir(badCfg.StatePath)
		badCfg.Tunnel.Enabled = false
		badCfg.NTCP2.Enabled = false
		badCfg.Router.LeaseSetEncTypes = bad
		if _, err := NewController(badCfg, ControllerOptions{Transport: network.transport()}); !errors.Is(err, state.ConfigurationErrInvalidOperating) {
			t.Fatalf("NewController(LeaseSetEncTypes=%v) err = %v, want ConfigurationErrInvalidOperating", bad, err)
		}
	}

	// 2. NewController and Config() isolate Router.LeaseSetEncTypes from caller mutation.
	cfg := daemonTestConfig(t)
	cfg.StateDir = filepath.Dir(cfg.StatePath)
	cfg.Tunnel.Enabled = true
	cfg.NTCP2.Enabled = false
	cfg.Tunnel.MaintenanceInterval = time.Hour
	callerTypes := []uint16{4}
	cfg.Router.LeaseSetEncTypes = callerTypes
	d, err := NewController(cfg, ControllerOptions{Transport: network.transport()})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	callerTypes[0] = 99
	snapCfg := d.Config()
	if len(snapCfg.Router.LeaseSetEncTypes) != 1 || snapCfg.Router.LeaseSetEncTypes[0] != 4 {
		t.Fatalf("Controller.Config() Router.LeaseSetEncTypes = %v, want [4]", snapCfg.Router.LeaseSetEncTypes)
	}
	snapCfg.Router.LeaseSetEncTypes[0] = 88
	if got := d.Config().Router.LeaseSetEncTypes; len(got) != 1 || got[0] != 4 {
		t.Fatalf("mutating Config() snapshot leaked into Controller: %v", got)
	}

	inspectLS2Keys := func(t *testing.T, rt *destinationRuntime) []foundation.CryptoKeyType {
		t.Helper()
		rt.pool.Add(tunnel.Entry{
			ID:              9,
			Owner:           rt.local.Hash(),
			Direction:       tunnel.Inbound,
			Gateway:         foundation.Hash{1},
			GatewayTunnelID: 9,
			Expires:         now + 120_000,
		}, now)
		if _, err := rt.publisher.Maintain(t.Context()); err != nil {
			t.Fatalf("publish local LS2: %v", err)
		}
		set, ok := d.database.LeaseSet2(rt.local.Hash())
		if !ok {
			t.Fatal("published LeaseSet2 missing from local NetDB")
		}
		var out []foundation.CryptoKeyType
		it := set.Keys()
		for {
			k, hasNext, keyErr := it.Next()
			if keyErr != nil {
				t.Fatal(keyErr)
			}
			if !hasNext {
				break
			}
			out = append(out, k.Type)
		}
		return out
	}

	controller := clientDestinationController{daemon: d}

	// 3. Destination without explicit CryptoTypes inherits Router.LeaseSetEncTypes ([4])
	// in both LocalLeaseSet2 and RatchetManager.
	inheritedDest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer inheritedDest.ReleaseSensitive()
	inheritedEndpoint, err := controller.CreateDestination(context.Background(), destination.DestinationSpec{
		Local:  inheritedDest,
		Policy: destination.LeaseSetPolicy{DialOnly: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inheritedEndpoint.Close()
	inheritedRT := inheritedEndpoint.(*clientDestinationEndpoint).runtime
	if keys := inspectLS2Keys(t, inheritedRT); len(keys) != 1 || keys[0] != foundation.CryptoX25519 {
		t.Fatalf("inherited LS2 keys = %v, want [4]", keys)
	}
	peerDest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer peerDest.ReleaseSensitive()
	peerRatchet, err := dataplane.GarlicNewRatchetManager(peerDest, dataplane.GarlicRatchetConfig{TagLookahead: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer peerRatchet.ReleaseSensitive()
	inheritedPub, err := inheritedDest.CryptoPublic(foundation.CryptoX25519)
	if err != nil {
		t.Fatal(err)
	}
	inheritedRT.maintenanceMu.Lock()
	inheritedRatchet := inheritedRT.ratchet
	inheritedRT.maintenanceMu.Unlock()
	pqPacket, err := peerRatchet.Encrypt(make([]byte, 4096), inheritedDest.Hash(), inheritedPub[:], uint16(foundation.CryptoMLKEM768X25519), []byte("pq"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inheritedRatchet.Receive(make([]byte, 4096), make([]byte, 4096), pqPacket, now); err == nil {
		t.Fatal("X25519-only inherited RatchetManager accepted ML-KEM-768 NewSession")
	}
	xPacket, err := peerRatchet.EncryptUnbound(make([]byte, 4096), inheritedPub[:], uint16(foundation.CryptoX25519), []byte("x25519"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inheritedRatchet.Receive(make([]byte, 4096), make([]byte, 4096), xPacket, now); err != nil {
		t.Fatalf("X25519-only inherited RatchetManager rejected X25519 NewSession: %v", err)
	}

	// 4. Per-destination CryptoTypes overrides Router.LeaseSetEncTypes in both LS2 and RatchetManager.
	overrideDest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer overrideDest.ReleaseSensitive()
	overrideEndpoint, err := controller.CreateDestination(context.Background(), destination.DestinationSpec{
		Local:  overrideDest,
		Policy: destination.LeaseSetPolicy{DialOnly: true, CryptoTypes: []uint16{7, 4}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer overrideEndpoint.Close()
	overrideRT := overrideEndpoint.(*clientDestinationEndpoint).runtime
	if keys := inspectLS2Keys(t, overrideRT); len(keys) != 2 || keys[0] != foundation.CryptoMLKEM1024X25519 || keys[1] != foundation.CryptoX25519 {
		t.Fatalf("override LS2 keys = %v, want [7 4]", keys)
	}
	overridePub, err := overrideDest.CryptoPublic(foundation.CryptoX25519)
	if err != nil {
		t.Fatal(err)
	}
	overrideRT.maintenanceMu.Lock()
	overrideRatchet := overrideRT.ratchet
	overrideRT.maintenanceMu.Unlock()
	mlkem1024Pkt, err := peerRatchet.Encrypt(make([]byte, 4096), overrideDest.Hash(), overridePub[:], uint16(foundation.CryptoMLKEM1024X25519), []byte("pq1024"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := overrideRatchet.Receive(make([]byte, 4096), make([]byte, 4096), mlkem1024Pkt, now); err != nil {
		t.Fatalf("override {7,4} RatchetManager rejected ML-KEM-1024 NewSession: %v", err)
	}
}

func TestDeriveOutboundCryptoTypes(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []foundation.CryptoKeyType
		want []foundation.CryptoKeyType
	}{
		{name: "unset_default", in: nil, want: nil},
		{name: "x25519_sam_keeps_pq_outbound", in: []foundation.CryptoKeyType{foundation.CryptoX25519}, want: []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoMLKEM1024X25519, foundation.CryptoX25519}},
		{name: "default_6_4_keeps_pq_order", in: []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoX25519}, want: []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoMLKEM1024X25519, foundation.CryptoX25519}},
		{name: "7_4_promotes_1024_without_dropping_768", in: []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519, foundation.CryptoX25519}, want: []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519, foundation.CryptoMLKEM768X25519, foundation.CryptoX25519}},
		{name: "7_6_4_promotes_1024", in: []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519, foundation.CryptoMLKEM768X25519, foundation.CryptoX25519}, want: []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519, foundation.CryptoMLKEM768X25519, foundation.CryptoX25519}},
		{name: "6_7_4_keeps_768_first", in: []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoMLKEM1024X25519, foundation.CryptoX25519}, want: []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoMLKEM1024X25519, foundation.CryptoX25519}},
		{name: "strict_1024_only_fail_closed", in: []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519}, want: []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519}},
		{name: "strict_pq_only_7_6", in: []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519, foundation.CryptoMLKEM768X25519}, want: []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519, foundation.CryptoMLKEM768X25519}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := deriveOutboundCryptoTypes(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("deriveOutboundCryptoTypes(%v) = %v, want %v", tc.in, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("deriveOutboundCryptoTypes(%v) = %v, want %v", tc.in, got, tc.want)
				}
			}
		})
	}
}

func TestDestinationRequestPathSkipsUninstalledOutboundInReplyAndPeekPair(t *testing.T) {
	const now = uint64(1_700_000_000_000)
	owner := foundation.Hash{0x44}
	rt := dataplane.TunnelNewRuntime(dataplane.TunnelRuntimeConfig{Sender: new(requestDirectCapture), Now: func() uint64 { return now }})
	defer rt.Close()
	pool := tunnel.NewOwnedPool(owner, 8)
	builder, err := tunnel.NewBuildManager(tunnel.BuildManagerConfig{
		Pool:      pool,
		Runtime:   rt,
		Sender:    new(requestDirectCapture),
		ReplyKeys: dataplane.GarlicNewReplyKeyRegistry(4),
		Now:       func() uint64 { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.ReleaseSensitive()
	maintainer, err := tunnel.NewPairedPoolMaintainer(tunnel.PairedPoolMaintainerConfig{
		Pool:           pool,
		Runtime:        rt,
		Builder:        builder,
		InboundSource:  pairedInboundSourceStub{},
		OutboundSource: pairedOutboundSourceStub{},
		Now:            func() uint64 { return now },
		InboundTarget:  2,
		OutboundTarget: 2,
		RenewBefore:    60_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer maintainer.Close()

	inTok, err := rt.RegisterInbound(dataplane.TunnelInboundCircuit{
		ID: 101, Owner: owner, ZeroHop: true, ExpiresAt: now + 600_000,
		Local: func(foundation.I2NPMessage) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Add(tunnel.Entry{
		ID: 101, Owner: owner, Circuit: inTok, Direction: tunnel.Inbound, Expires: now + 600_000,
		Gateway: foundation.Hash{0x10}, GatewayTunnelID: 1101,
	}, now); err != nil {
		t.Fatal(err)
	}

	out0Tok, err := rt.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 201, Owner: owner, FirstHop: foundation.Hash{0x21}, NextTunnelID: 2201, ExpiresAt: now + 600_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	out1Tok, err := rt.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 202, Owner: owner, FirstHop: foundation.Hash{0x22}, NextTunnelID: 2202, ExpiresAt: now + 600_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []struct {
		id  uint32
		tok dataplane.TunnelCircuitToken
		hop byte
	}{
		{201, out0Tok, 0x21},
		{202, out1Tok, 0x22},
	} {
		if err := pool.Add(tunnel.Entry{
			ID: spec.id, Owner: owner, Circuit: spec.tok, Direction: tunnel.Outbound, Expires: now + 600_000,
			HopCount: 1, Hops: [foundation.I2NPMaxVariableBuildRecords]foundation.Hash{{spec.hop}},
		}, now); err != nil {
			t.Fatal(err)
		}
	}

	// Uninstall out0 (201) from TunnelRuntime while leaving it in pool so pairIndex=0
	// would otherwise land on the stale outbound circuit.
	rt.RemoveCircuit(out0Tok)

	path := destinationRequestPath{pool: pool, tunnels: rt, maintainer: maintainer, now: func() uint64 { return now }}
	replyPair, ok := path.ReplyPair(now)
	if !ok || replyPair.OutboundID != 202 || replyPair.InboundID != 1101 {
		t.Fatalf("ReplyPair with stale out0 = (%+v, %t), want outbound 202 and inbound 1101", replyPair, ok)
	}
	peekPair, ok := path.PeekPair(now)
	if !ok || peekPair.OutboundID != 202 || peekPair.OutboundHopCount != 1 {
		t.Fatalf("PeekPair with stale out0 = (%+v, %t), want 1-hop outbound 202", peekPair, ok)
	}
	sendPair, ok := path.Pair(now)
	if !ok || sendPair.OutboundID != 202 {
		t.Fatalf("Pair with stale out0 = (%+v, %t), want outbound 202", sendPair, ok)
	}
}

type pairedInboundSourceStub struct{}

func (pairedInboundSourceStub) NextInbound(context.Context, uint64, uint32) (tunnel.InboundBuild, error) {
	return tunnel.InboundBuild{}, nil
}

type pairedOutboundSourceStub struct{}

func (pairedOutboundSourceStub) NextOutboundForReply(context.Context, uint64, tunnel.ReplyRoute) (tunnel.OutboundBuild, error) {
	return tunnel.OutboundBuild{}, nil
}
