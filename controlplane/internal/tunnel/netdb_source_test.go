package tunnel

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/foundation"
)

func TestNetDBOutboundBuildSourceUsesJavaClientSubtiers(t *testing.T) {
	left := verifiedX25519Router(t, 1)
	right := verifiedX25519Router(t, 2)
	table := controlplanenetdb.NewTable(foundation.Hash{}, 8)
	table.StoreVerified(left, false, 1)
	table.StoreVerified(right, false, 1)
	target := javaTwoHopSelectionTarget(t, right.Hash(), left.Hash())
	nextTunnel := uint32(80)
	source, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
		Table: table, Profiles: NewPeerProfiles(PeerProfilesConfig{}), ReplyRouter: foundation.Hash{9}, ReplyTunnelID: 10,
		Hops: 2, CandidateLimit: 4, Lifetime: 100,
		CircuitID: func() uint32 { return 70 },
		TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
		Target:    func(uint64) foundation.Hash { return target }, SelectionKey: target,
	})
	if err != nil {
		t.Fatal(err)
	}
	build, err := source.NextOutbound(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	if build.CircuitID != 70 || build.ExpiresAt != 600 || len(build.Hops) != 2 {
		t.Fatalf("build = %#v", build)
	}
	if build.Hops[0].Router != right.Hash() || build.Hops[1].Router != left.Hash() ||
		build.Hops[0].ReceiveTunnelID != 81 || build.Hops[1].ReceiveTunnelID != 82 {
		t.Fatalf("selected hops = %#v", build.Hops)
	}
	if build.Hops[0].StaticKey[0] != 2 || build.Hops[1].StaticKey[0] != 1 {
		t.Fatalf("static keys = %x, %x", build.Hops[0].StaticKey, build.Hops[1].StaticKey)
	}
}

func javaTwoHopSelectionTarget(t *testing.T, gateway, endpoint foundation.Hash) foundation.Hash {
	t.Helper()
	for marker := 1; marker < 1<<16; marker++ {
		var target foundation.Hash
		binary.BigEndian.PutUint16(target[14:16], uint16(marker))
		keys := newJavaPeerSelectionKeys(target)
		if keys.subTier(gateway) >= 2 && keys.subTier(endpoint) < 2 {
			return target
		}
	}
	t.Fatal("could not derive a two-hop Java selection key")
	return foundation.Hash{}
}

func TestJavaSipHashPeerOrderingIsCanonicalAndTargetDiverse(t *testing.T) {
	base := make([]hopCandidate, 8)
	reversed := make([]hopCandidate, len(base))
	for index := range base {
		base[index].hop.Router = foundation.Hash{byte(index + 1)}
		reversed[len(base)-1-index] = base[index]
	}
	selectFirst := func(input []hopCandidate, target foundation.Hash) foundation.Hash {
		keys := newJavaPeerSelectionKeys(target)
		candidates := append([]hopCandidate(nil), input...)
		for index := range candidates {
			candidates[index].order = keys.order(candidates[index].hop.Router)
		}
		sortHopCandidates(candidates)
		return candidates[0].hop.Router
	}

	var fixedTarget foundation.Hash
	fixedTarget[31] = 9
	fixedFirst := selectFirst(base, fixedTarget)
	for repeat := range 16 {
		input := base
		if repeat%2 != 0 {
			input = reversed
		}
		if first := selectFirst(input, fixedTarget); first != fixedFirst {
			t.Fatalf("fixed target repetition %d selected %x, want %x", repeat, first, fixedFirst)
		}
	}

	selected := make(map[foundation.Hash]struct{})
	for marker := byte(1); marker <= 32; marker++ {
		var target foundation.Hash
		target[31] = marker
		selected[selectFirst(base, target)] = struct{}{}
	}
	if len(selected) < 2 {
		t.Fatalf("32 targets selected only %d peer", len(selected))
	}
}

func TestSipHash24MatchesJavaReferenceVector(t *testing.T) {
	data := make([]byte, 15)
	for index := range data {
		data[index] = byte(index)
	}
	if got := sipHash24(0x0706050403020100, 0x0f0e0d0c0b0a0908, data); got != 0xa129ca6149be45e5 {
		t.Fatalf("SipHash-2-4 = %016x", got)
	}
}

func TestJavaClientSubtiersMapGatewayMiddleAndEndpoint(t *testing.T) {
	candidates := make([]hopCandidate, 4)
	for subTier := range candidates {
		candidates[subTier] = hopCandidate{
			hop:  ShortBuildHop{Router: foundation.Hash{byte(subTier + 1)}},
			tier: 0, subTier: uint8(subTier),
		}
	}
	policy := peerSelectionPolicy{direction: Outbound}
	selected := make([]hopCandidate, 0, 3)
	for len(selected) < cap(selected) {
		choice := selectDiverseHop(candidates, selected, cap(selected), 0, policy)
		if choice < 0 {
			t.Fatalf("selected %d of %d client positions", len(selected), cap(selected))
		}
		selected = append(selected, candidates[choice])
	}
	if selected[0].subTier != 1 || selected[1].subTier < 2 || selected[2].subTier != 0 {
		t.Fatalf("three-hop subtiers = %d, %d, %d", selected[0].subTier, selected[1].subTier, selected[2].subTier)
	}
}

func TestBootstrapInboundEndpointRequiresLocalTransportReachability(t *testing.T) {
	unreachable, reachable := foundation.Hash{1}, foundation.Hash{2}
	policy := peerSelectionPolicy{
		direction: Inbound, directFirst: true, exploratory: true,
		eligible: func(peer foundation.Hash) bool { return peer == reachable },
	}
	selected := []hopCandidate{{hop: ShortBuildHop{Router: foundation.Hash{9}}}}
	candidates := []hopCandidate{
		{hop: ShortBuildHop{Router: unreachable}, reachable: true},
		{hop: ShortBuildHop{Router: reachable}, reachable: true},
	}
	choice := selectDiverseHop(candidates, selected, 2, 0, policy)
	if choice < 0 || candidates[choice].hop.Router != reachable {
		t.Fatal("bootstrap endpoint cannot return a build response over a local transport")
	}
	policy.connected = func(peer foundation.Hash) bool { return peer == unreachable }
	if !peerAllowedAtPosition(candidates[0], 1, 2, policy) {
		t.Fatal("established endpoint session did not satisfy the return path")
	}
	policy.connected = nil
	policy.directFirst = false
	if !peerAllowedAtPosition(candidates[0], 1, 2, policy) {
		t.Fatal("established carrier required a new direct endpoint connection")
	}
}

func TestPoolSelectionKeyKeepsSubtiersStableWhileBuildTargetsVaryMembership(t *testing.T) {
	table := controlplanenetdb.NewTable(foundation.Hash{}, 64)
	peers := make([]foundation.Hash, 0, 32)
	for marker := byte(1); marker <= 32; marker++ {
		info := verifiedX25519Router(t, marker)
		table.StoreVerified(info, false, 1)
		peers = append(peers, info.Hash())
	}
	foundSelectionKey := false
	var selectionKey foundation.Hash
	for marker := 1; marker < 1<<16; marker++ {
		binary.BigEndian.PutUint16(selectionKey[14:16], uint16(marker))
		keys := newJavaPeerSelectionKeys(selectionKey)
		low, high := 0, 0
		for _, peer := range peers {
			if keys.subTier(peer) < 2 {
				low++
			} else {
				high++
			}
		}
		if low >= 4 && high >= 4 {
			foundSelectionKey = true
			break
		}
	}
	if !foundSelectionKey {
		t.Fatal("could not derive a balanced pool selection key")
	}
	targetCounter := uint64(0)
	nextTunnel := uint32(100)
	nextCircuit := uint32(200)
	source, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
		Table: table, Profiles: NewPeerProfiles(PeerProfilesConfig{}), ReplyRouter: foundation.Hash{9}, ReplyTunnelID: 10,
		Hops: 2, CandidateLimit: len(peers), Lifetime: 100, SelectionKey: selectionKey,
		CircuitID: func() uint32 { nextCircuit++; return nextCircuit },
		TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
		Target: func(uint64) foundation.Hash {
			targetCounter++
			var target foundation.Hash
			binary.BigEndian.PutUint64(target[24:], targetCounter)
			return target
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	keys := newJavaPeerSelectionKeys(selectionKey)
	selected := make(map[[2]foundation.Hash]struct{})
	for buildIndex := range 32 {
		build, buildErr := source.NextOutbound(context.Background(), uint64(500+buildIndex))
		if buildErr != nil {
			t.Fatal(buildErr)
		}
		if keys.subTier(build.Hops[0].Router) < 2 || keys.subTier(build.Hops[1].Router) >= 2 {
			t.Fatalf("build %d subtiers changed: gateway=%d endpoint=%d", buildIndex, keys.subTier(build.Hops[0].Router), keys.subTier(build.Hops[1].Router))
		}
		selected[[2]foundation.Hash{build.Hops[0].Router, build.Hops[1].Router}] = struct{}{}
	}
	if len(selected) < 2 {
		t.Fatalf("per-build targets selected only %d membership", len(selected))
	}
}

func TestJavaClientMiddlePeersReverseKeyedEndpointFirstOrder(t *testing.T) {
	candidates := []hopCandidate{
		{hop: ShortBuildHop{Router: foundation.Hash{1}}, order: 4, tier: 0, subTier: 1},
		{hop: ShortBuildHop{Router: foundation.Hash{2}}, order: 1, tier: 0, subTier: 2},
		{hop: ShortBuildHop{Router: foundation.Hash{3}}, order: 9, tier: 0, subTier: 3},
		{hop: ShortBuildHop{Router: foundation.Hash{4}}, order: 2, tier: 0, subTier: 0},
	}
	sortHopCandidates(candidates)
	policy := peerSelectionPolicy{direction: Outbound}
	selected := make([]hopCandidate, 0, 4)
	for len(selected) < cap(selected) {
		choice := selectDiverseHop(candidates, selected, cap(selected), 0, policy)
		if choice < 0 {
			t.Fatalf("selected %d of %d client positions", len(selected), cap(selected))
		}
		selected = append(selected, candidates[choice])
	}
	if selected[1].order != 9 || selected[2].order != 1 {
		t.Fatalf("gateway-first middle order = %d, %d", selected[1].order, selected[2].order)
	}
}

func TestJavaExploratoryNormalSelectionReservesHighCapacityQuota(t *testing.T) {
	candidates := []hopCandidate{
		{hop: ShortBuildHop{Router: foundation.Hash{1}}, order: 1, tier: 0},
		{hop: ShortBuildHop{Router: foundation.Hash{2}}, order: 2, tier: 2},
		{hop: ShortBuildHop{Router: foundation.Hash{3}}, order: 3, tier: 0},
		{hop: ShortBuildHop{Router: foundation.Hash{4}}, order: 4, tier: 2},
	}
	policy := peerSelectionPolicy{direction: Outbound, exploratory: true}
	selected := make([]hopCandidate, 0, 4)
	for len(selected) < 2 {
		choice := selectDiverseHop(candidates, selected, cap(selected), 0, policy)
		if choice < 0 {
			t.Fatalf("selected %d high-capacity exploratory peers", len(selected))
		}
		selected = append(selected, candidates[choice])
	}
	if selected[0].tier != 0 || selected[1].tier != 0 {
		t.Fatalf("exploratory high-capacity quota tiers = %d, %d", selected[0].tier, selected[1].tier)
	}
}

func TestNetDBBuildSourceRejectsReseedFreshButTransportStalePeer(t *testing.T) {
	info := verifiedX25519Router(t, 1)
	table := controlplanenetdb.NewTable(foundation.Hash{}, 8)
	table.StoreVerified(info, false, 1)
	source, err := NewNetDBInboundBuildSource(NetDBInboundBuildSourceConfig{
		Table: table, Profiles: NewPeerProfiles(PeerProfilesConfig{}), LocalRouter: foundation.Hash{8},
		Hops: 1, Lifetime: uint64((10 * time.Minute) / time.Millisecond),
		CircuitID: func() uint32 { return 70 }, TunnelID: func() uint32 { return 80 },
	})
	if err != nil {
		t.Fatal(err)
	}
	now := uint64((91 * time.Minute) / time.Millisecond)
	if _, err = source.NextInbound(context.Background(), now, 0); !errors.Is(err, ErrNoEligiblePeers) {
		t.Fatalf("stale reseed peer selection error = %v, want %v", err, ErrNoEligiblePeers)
	}
}

func TestNetDBBuildSourceAllowsExploratoryReseedFreshPeerWhenNeeded(t *testing.T) {
	info := verifiedX25519Router(t, 1)
	table := controlplanenetdb.NewTable(foundation.Hash{}, 8)
	table.StoreVerified(info, false, 1)
	source, err := NewNetDBInboundBuildSource(NetDBInboundBuildSourceConfig{
		Table: table, Profiles: NewPeerProfiles(PeerProfilesConfig{}), LocalRouter: foundation.Hash{8},
		Hops: 1, Lifetime: uint64((10 * time.Minute) / time.Millisecond),
		CircuitID: func() uint32 { return 70 }, TunnelID: func() uint32 { return 80 },
		Exploratory: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := uint64((91 * time.Minute) / time.Millisecond)
	build, err := source.NextInbound(context.Background(), now, 0)
	if err != nil {
		t.Fatalf("exploratory reseed peer selection error = %v, want nil", err)
	}
	if len(build.Hops) != 1 || build.Hops[0].Router != info.Hash() {
		t.Fatalf("unexpected hops selected: %#v", build.Hops)
	}
}

func TestNetDBBuildSourceExcludesTransportIneligiblePeer(t *testing.T) {
	unusable := verifiedX25519Router(t, 1)
	usable := verifiedX25519Router(t, 2)
	table := controlplanenetdb.NewTable(foundation.Hash{}, 8)
	table.StoreVerified(unusable, false, 1)
	table.StoreVerified(usable, false, 1)
	source, err := NewNetDBInboundBuildSource(NetDBInboundBuildSourceConfig{
		Table: table, Profiles: NewPeerProfiles(PeerProfilesConfig{}), LocalRouter: foundation.Hash{8},
		Hops: 1, CandidateLimit: 8, Lifetime: 100,
		CircuitID: func() uint32 { return 70 }, TunnelID: func() uint32 { return 80 },
		Eligible: func(peer foundation.Hash) bool { return peer == usable.Hash() },
	})
	if err != nil {
		t.Fatal(err)
	}
	build, err := source.NextInbound(context.Background(), 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(build.Hops) != 1 || build.Hops[0].Router != usable.Hash() {
		t.Fatalf("transport-filtered build = %#v", build)
	}
}

func TestNetDBBuildSourceRequiresAdjacentTransportCompatibility(t *testing.T) {
	first := verifiedX25519RouterTransport(t, 1, "NTCP2", "192.0.2.1", "", "")
	incompatible := verifiedX25519RouterTransport(t, 2, "SSU2", "2001:db8::1", "", "")
	compatible := verifiedX25519RouterTransport(t, 3, "NTCP2", "198.51.100.1", "", "")
	table := controlplanenetdb.NewTable(foundation.Hash{}, 8)
	table.StoreVerified(first, false, 1)
	table.StoreVerified(incompatible, false, 1)
	table.StoreVerified(compatible, false, 1)
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	profiles.RecordSuccess(first.Hash(), 1)
	profiles.RecordSuccess(first.Hash(), 2)
	profiles.RecordSuccess(incompatible.Hash(), 1)
	nextTunnel := uint32(80)
	source, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
		Table: table, Profiles: profiles, ReplyRouter: foundation.Hash{9}, ReplyTunnelID: 10,
		Hops: 2, CandidateLimit: 3, Lifetime: 100, Exploratory: true,
		CircuitID: func() uint32 { return 70 },
		TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
	})
	if err != nil {
		t.Fatal(err)
	}
	build, err := source.NextOutbound(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(build.Hops) != 2 {
		t.Fatalf("transport-compatible path = %#v", build.Hops)
	}
	selected := map[foundation.Hash]bool{
		build.Hops[0].Router: true,
		build.Hops[1].Router: true,
	}
	if !selected[first.Hash()] || !selected[compatible.Hash()] || selected[incompatible.Hash()] {
		t.Fatalf("transport-compatible path = %#v", build.Hops)
	}
}

func TestNetDBBuildSourceExcludesPeersRejectingTunnelParticipation(t *testing.T) {
	table := controlplanenetdb.NewTable(foundation.Hash{}, 8)
	for marker, capability := range []string{"H", "U", "K", "E", "G"} {
		table.StoreVerified(verifiedX25519RouterTransport(t, byte(marker+1), "NTCP2", "192.0.2.1", "", capability), false, 1)
	}
	healthy := verifiedX25519RouterTransport(t, 9, "NTCP2", "198.51.100.1", "", "OR")
	table.StoreVerified(healthy, false, 1)
	source, err := NewNetDBInboundBuildSource(NetDBInboundBuildSourceConfig{
		Table: table, Profiles: NewPeerProfiles(PeerProfilesConfig{}), LocalRouter: foundation.Hash{8},
		Hops: 1, CandidateLimit: 8, Lifetime: 100,
		CircuitID: func() uint32 { return 70 }, TunnelID: func() uint32 { return 80 },
	})
	if err != nil {
		t.Fatal(err)
	}
	build, err := source.NextInbound(context.Background(), 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(build.Hops) != 1 || build.Hops[0].Router != healthy.Hash() {
		t.Fatalf("tunnel-capable path = %#v", build.Hops)
	}
}
func TestTunnelPeerCapabilitiesMatchJavaPolicy(t *testing.T) {
	tests := []struct {
		name            string
		caps            string
		exploratory     bool
		allowRestricted bool
		want            bool
	}{
		{name: "hidden capability is not a slow-peer signal", caps: "OH", want: true},
		{name: "client unreachable", caps: "OU"},
		{name: "exploratory unreachable cover", caps: "OU", exploratory: true, allowRestricted: true, want: true},
		{name: "low bandwidth", caps: "OK"},
		{name: "severe congestion", caps: "OE"},
		{name: "occasional severe congestion", caps: "OE", allowRestricted: true, want: true},
		{name: "no tunnels", caps: "OG"},
		{name: "client floodfill", caps: "Of", want: true},
		{name: "exploratory floodfill", caps: "Of", exploratory: true},
		{name: "occasional exploratory floodfill", caps: "Of", exploratory: true, allowRestricted: true, want: true},
	}
	for marker, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			info := verifiedX25519RouterTransport(t, byte(marker+20), "NTCP2", "192.0.2.1", "", test.caps)
			_, got := tunnelPeerCapabilitiesAllowed(info, test.exploratory, test.allowRestricted)
			if got != test.want {
				t.Fatalf("allowed = %t, want %t", got, test.want)
			}
		})
	}
}

func TestTunnelPeerCapabilityRelaxationsAreIndependent(t *testing.T) {
	severeFloodfill := verifiedX25519RouterTransport(t, 35, "NTCP2", "192.0.2.1", "", "OEf")
	if _, allowed := tunnelPeerCapabilitiesAllowedWithDecisions(severeFloodfill, true, true, false, false); allowed {
		t.Fatal("severe-congestion relaxation also relaxed exploratory floodfill")
	}
	if _, allowed := tunnelPeerCapabilitiesAllowedWithDecisions(severeFloodfill, true, true, true, false); !allowed {
		t.Fatal("independently relaxed severe-congestion and floodfill peer was rejected")
	}

	severeUnreachable := verifiedX25519RouterTransport(t, 36, "NTCP2", "192.0.2.1", "", "OEU")
	if _, allowed := tunnelPeerCapabilitiesAllowedWithDecisions(severeUnreachable, true, true, false, false); allowed {
		t.Fatal("severe-congestion relaxation also relaxed exploratory unreachable")
	}
	if _, allowed := tunnelPeerCapabilitiesAllowedWithDecisions(severeUnreachable, true, true, false, true); !allowed {
		t.Fatal("independently relaxed severe-congestion and unreachable peer was rejected")
	}
}

func TestPrefixConflictUsesJavaIPRestrictionAndPortRules(t *testing.T) {
	selected := []hopCandidate{{
		v4:        [2][4]byte{{192, 0, 2, 1}},
		v6:        [2][8]byte{{0x20, 0x01, 0x0d, 0xb8, 1}},
		ports:     [4]uint16{12345},
		v4Count:   1,
		v6Count:   1,
		portCount: 1,
	}}
	if !prefixConflict(selected, hopCandidate{v4: [2][4]byte{{192, 0, 99, 1}}, v4Count: 1}, 2) {
		t.Fatal("IPv4 /16 conflict was accepted")
	}
	if !prefixConflict(selected, hopCandidate{v6: [2][8]byte{{0x20, 0x01, 0x0d, 0xb8, 2}}, v6Count: 1}, 2) {
		t.Fatal("IPv6 /32 conflict was accepted")
	}
	if prefixConflict(selected, hopCandidate{v6: [2][8]byte{{0x20, 0x01, 0x0d, 0xb9}}, v6Count: 1}, 2) {
		t.Fatal("distinct IPv6 /32 prefix was rejected")
	}
	if !prefixConflict(selected, hopCandidate{v4: [2][4]byte{{198, 51, 100, 1}}, v4Count: 1, ports: [4]uint16{12345}, portCount: 1}, 2) {
		t.Fatal("shared transport port was accepted")
	}
	if prefixConflict(selected, hopCandidate{v4: [2][4]byte{{192, 0, 2, 2}}, v4Count: 1}, 0) {
		t.Fatal("disabled IP restriction rejected a peer")
	}
}

func TestTunnelPeerCapabilitiesRequireCurrentBuildVersion(t *testing.T) {
	old := verifiedX25519RouterTransportVersion(t, 40, "NTCP2", "192.0.2.1", "", "OR", "0.9.61")
	current := verifiedX25519RouterTransportVersion(t, 41, "NTCP2", "192.0.2.1", "", "OR", "0.9.62")
	if _, allowed := tunnelPeerCapabilitiesAllowed(old, false, false); allowed {
		t.Fatal("pre-0.9.62 peer was eligible for current tunnel builds")
	}
	if _, allowed := tunnelPeerCapabilitiesAllowed(current, false, false); !allowed {
		t.Fatal("0.9.62 peer was ineligible for current tunnel builds")
	}
}

func verifiedX25519Router(t *testing.T, marker byte) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	return verifiedX25519RouterTransport(t, marker, "NTCP2", "192.0.2.1", "", "")
}

func verifiedX25519RouterTransport(t *testing.T, marker byte, style, host, addressCaps, routerCaps string) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	return verifiedX25519RouterTransportVersion(t, marker, style, host, addressCaps, routerCaps, "0.9.70")
}

func verifiedX25519RouterTransportVersion(t *testing.T, marker byte, style, host, addressCaps, routerCaps, version string) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	routerCaps = cmp.Or(routerCaps, "OR")
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = marker
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	identity := make([]byte, foundation.IdentityBaseLength+foundation.CertificateHeader+4)
	identity[0] = marker
	copy(identity[foundation.IdentityBaseLength-32:foundation.IdentityBaseLength], public)
	identity[foundation.IdentityBaseLength] = byte(foundation.CertificateKey)
	binary.BigEndian.PutUint16(identity[foundation.IdentityBaseLength+1:], 4)
	binary.BigEndian.PutUint16(identity[foundation.IdentityBaseLength+3:], uint16(foundation.SigningEdDSASHA512Ed25519))
	binary.BigEndian.PutUint16(identity[foundation.IdentityBaseLength+5:], uint16(foundation.CryptoX25519))

	addressEntries := make([]foundation.MappingEntry, 0, 4)
	if addressCaps != "" {
		addressEntries = append(addressEntries, foundation.MappingEntry{Key: []byte("caps"), Value: []byte(addressCaps)})
	}
	if host != "" {
		addressEntries = append(addressEntries, foundation.MappingEntry{Key: []byte("host"), Value: []byte(host)})
	}
	addressEntries = append(addressEntries, foundation.MappingEntry{Key: []byte("port"), Value: []byte("12345")})
	if style == "SSU2" || style == "SSU" || style == "NTCP2" {
		addressEntries = append(addressEntries, foundation.MappingEntry{Key: []byte("v"), Value: []byte("2")})
	}
	addressMappingLen, err := foundation.MappingEncodedLen(addressEntries)
	if err != nil {
		t.Fatal(err)
	}
	routerEntries := []foundation.MappingEntry{
		{Key: []byte("caps"), Value: []byte(routerCaps)},
		{Key: []byte("router.version"), Value: []byte(version)},
	}
	routerMappingLen, err := foundation.MappingEncodedLen(routerEntries)
	if err != nil {
		t.Fatal(err)
	}
	addressLen := 1 + 8 + 1 + len(style) + addressMappingLen
	unsigned := make([]byte, len(identity)+8+1+addressLen+1+routerMappingLen)
	copy(unsigned, identity)
	offset := len(identity)
	binary.BigEndian.PutUint64(unsigned[offset:], 1)
	offset += 8
	unsigned[offset] = 1
	offset++
	unsigned[offset] = 10
	offset++
	offset += 8
	unsigned[offset] = byte(len(style))
	offset++
	copy(unsigned[offset:], style)
	offset += len(style)
	if _, err = foundation.MarshalMappingTo(unsigned[offset:], addressEntries); err != nil {
		t.Fatal(err)
	}
	offset += addressMappingLen
	offset++ // peer count
	if _, err = foundation.MarshalMappingTo(unsigned[offset:], routerEntries); err != nil {
		t.Fatal(err)
	}

	signature := ed25519.Sign(private, unsigned)
	info, err := foundation.NetworkDatabaseParseRouterInfo(append(unsigned, signature...))
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestNetDBBuildSourcesUseFullProfilePopulation(t *testing.T) {
	table := controlplanenetdb.NewTable(foundation.Hash{}, 8)
	for marker := byte(1); marker <= 3; marker++ {
		table.StoreVerified(verifiedX25519RouterTransport(t, marker, "NTCP2", "192.0.2.1", "", "LR"), false, 1)
	}
	target := foundation.Hash{}
	all := table.ClosestInto(make([]controlplanenetdb.RouterRef, table.Len()), target)
	outside := all[2].Hash
	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 4})
	profiles.RecordSuccess(outside, 1)
	profiles.RecordSuccess(outside, 1)
	profiles.RecordSuccess(outside, 1)
	nextTunnel := uint32(100)
	outbound, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
		Table: table, Profiles: profiles, ReplyRouter: foundation.Hash{9}, ReplyTunnelID: 10,
		Hops: 1, Lifetime: 100,
		CircuitID: func() uint32 { return 70 },
		TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
		Target:    func(uint64) foundation.Hash { return target },
	})
	if err != nil {
		t.Fatal(err)
	}
	outboundBuild, err := outbound.NextOutbound(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	if outboundBuild.Hops[0].Router != outside {
		t.Fatalf("outbound did not select high-profile peer from full population: %#v", outboundBuild.Hops)
	}
	inbound, err := NewNetDBInboundBuildSource(NetDBInboundBuildSourceConfig{
		Table: table, Profiles: profiles, LocalRouter: foundation.Hash{8},
		Hops: 1, Lifetime: 100,
		CircuitID: func() uint32 { return 71 },
		TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
		Target:    func(uint64) foundation.Hash { return target },
	})
	if err != nil {
		t.Fatal(err)
	}
	inboundBuild, err := inbound.NextInbound(context.Background(), 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	if inboundBuild.Hops[0].Router != outside {
		t.Fatalf("inbound did not select high-profile peer from full population: %#v", inboundBuild.Hops)
	}
}

func TestSmallNetworkHopSelectionFallbacks(t *testing.T) {
	t.Run("two-node outbound allows coalesced reply gateway when no other peer exists", func(t *testing.T) {
		onlyPeer := verifiedX25519RouterTransport(t, 1, "NTCP2", "192.0.2.1", "", "OfR")
		table := controlplanenetdb.NewTable(foundation.Hash{9}, 8)
		table.StoreVerified(onlyPeer, false, 1)
		nextTunnel := uint32(100)
		source, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
			Table: table, Profiles: NewPeerProfiles(PeerProfilesConfig{}), LocalRouter: foundation.Hash{9},
			Hops: 1, Lifetime: 100, Exploratory: true,
			CircuitID: func() uint32 { return 70 },
			TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
		})
		if err != nil {
			t.Fatal(err)
		}
		build, err := source.NextOutboundForReply(context.Background(), 50, ReplyRoute{Gateway: onlyPeer.Hash(), TunnelID: 10})
		if err != nil {
			t.Fatalf("NextOutboundForReply() error = %v", err)
		}
		if len(build.Hops) != 1 || build.Hops[0].Router != onlyPeer.Hash() || !build.AllowCoalescedReply {
			t.Fatalf("coalesced 2-node outbound build = %#v", build)
		}
	})

	t.Run("client multi-hop relaxes subTier when all peers hash to same subTier", func(t *testing.T) {
		left := verifiedX25519Router(t, 1)
		right := verifiedX25519Router(t, 2)
		table := controlplanenetdb.NewTable(foundation.Hash{9}, 8)
		table.StoreVerified(left, false, 1)
		table.StoreVerified(right, false, 1)

		var collidedKey foundation.Hash
		for marker := 1; marker < 1<<16; marker++ {
			binary.BigEndian.PutUint16(collidedKey[14:16], uint16(marker))
			keys := newJavaPeerSelectionKeys(collidedKey)
			if keys.subTier(left.Hash()) < 2 && keys.subTier(right.Hash()) < 2 {
				break
			}
		}

		nextTunnel := uint32(100)
		source, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
			Table: table, Profiles: NewPeerProfiles(PeerProfilesConfig{}), LocalRouter: foundation.Hash{9},
			ReplyRouter: foundation.Hash{8}, ReplyTunnelID: 10,
			Hops: 2, Lifetime: 100, SelectionKey: collidedKey,
			CircuitID: func() uint32 { return 70 },
			TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
		})
		if err != nil {
			t.Fatal(err)
		}
		build, err := source.NextOutbound(context.Background(), 50)
		if err != nil {
			t.Fatalf("NextOutbound() with collided subTiers error = %v", err)
		}
		if len(build.Hops) != 2 || build.Hops[0].Router == build.Hops[1].Router {
			t.Fatalf("relaxed client 2-hop build = %#v", build.Hops)
		}
	})
}

func TestClientThreeHopSelectionVariesMiddleHopAcrossBuilds(t *testing.T) {
	table := controlplanenetdb.NewTable(foundation.Hash{}, 64)
	for marker := byte(1); marker <= 32; marker++ {
		info := verifiedX25519RouterTransport(t, marker, "NTCP2", "192.0.2.1", "", "OR")
		table.StoreVerified(info, false, 1)
	}
	nextTunnel := uint32(100)
	nextCircuit := uint32(200)
	targetCounter := uint64(0)
	var ipRestriction uint8
	source, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
		Table: table, Profiles: NewPeerProfiles(PeerProfilesConfig{}),
		ReplyRouter: foundation.Hash{9}, ReplyTunnelID: 10,
		Hops: 3, CandidateLimit: 64, Lifetime: 100, IPRestriction: &ipRestriction,
		CircuitID: func() uint32 { nextCircuit++; return nextCircuit },
		TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
		Target: func(uint64) foundation.Hash {
			targetCounter++
			var target foundation.Hash
			binary.BigEndian.PutUint64(target[24:], targetCounter)
			return target
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	middlePeers := make(map[foundation.Hash]struct{})
	for buildIndex := range 24 {
		build, buildErr := source.NextOutbound(context.Background(), uint64(500+buildIndex))
		if buildErr != nil {
			t.Fatal(buildErr)
		}
		middlePeers[build.Hops[1].Router] = struct{}{}
	}
	if len(middlePeers) < 2 {
		t.Fatalf("24 three-hop client builds selected only %d distinct middle hop", len(middlePeers))
	}
}

func TestConnectedPeerRespectsBuildFailureCooldownWhenAlternativesExist(t *testing.T) {
	failingConnected := verifiedX25519RouterTransport(t, 1, "NTCP2", "192.0.2.1", "", "OR")
	healthy := verifiedX25519RouterTransport(t, 2, "NTCP2", "198.51.100.1", "", "OR")
	table := controlplanenetdb.NewTable(foundation.Hash{9}, 8)
	table.StoreVerified(failingConnected, false, 1)
	table.StoreVerified(healthy, false, 1)

	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 8})
	now := uint64(1_000)
	profiles.RecordTransportFailure(failingConnected.Hash(), now)

	nextTunnel := uint32(100)
	source, err := NewNetDBInboundBuildSource(NetDBInboundBuildSourceConfig{
		Table: table, Profiles: profiles, LocalRouter: foundation.Hash{9},
		Hops: 1, CandidateLimit: 8, Lifetime: 100, Exploratory: true,
		Connected: func(peer foundation.Hash) bool { return peer == failingConnected.Hash() },
		CircuitID: func() uint32 { return 70 },
		TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		profiles.Record(failingConnected.Hash(), Observation{Kind: BuildObservation, Success: false, AtMillis: now})
	}
	for attempt := range 8 {
		build, buildErr := source.NextInbound(context.Background(), now+1, 0)
		if buildErr != nil {
			t.Fatal(buildErr)
		}
		if build.Hops[0].Router != healthy.Hash() {
			t.Fatalf("attempt %d selected build-quarantined connected peer %x", attempt, build.Hops[0].Router)
		}
	}
}

func TestOutboundSelectionReusesHealthyReplyGatewayBeforeCooldownPeer(t *testing.T) {
	liveGateway := verifiedX25519RouterTransport(t, 1, "NTCP2", "192.0.2.1", "", "OR")
	cooldownPeer := verifiedX25519RouterTransport(t, 2, "NTCP2", "198.51.100.1", "", "OR")
	table := controlplanenetdb.NewTable(foundation.Hash{9}, 8)
	table.StoreVerified(liveGateway, false, 1)
	table.StoreVerified(cooldownPeer, false, 1)

	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 8})
	now := uint64(1_000)
	profiles.RecordTransportFailure(cooldownPeer.Hash(), now)

	nextTunnel := uint32(100)
	source, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
		Table: table, Profiles: profiles, LocalRouter: foundation.Hash{9},
		ReplyRouter: liveGateway.Hash(), ReplyTunnelID: 10,
		Hops: 1, CandidateLimit: 8, Lifetime: 100, Exploratory: true,
		CircuitID: func() uint32 { return 70 },
		TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
	})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := range 8 {
		build, buildErr := source.NextOutbound(context.Background(), now+1)
		if buildErr != nil {
			t.Fatalf("attempt %d failed: %v", attempt, buildErr)
		}
		if build.Hops[0].Router != liveGateway.Hash() {
			t.Fatalf("attempt %d selected cooldown peer %x instead of reusing healthy gateway %x",
				attempt, build.Hops[0].Router, liveGateway.Hash())
		}
	}
}

func TestExploratorySelectionFallsBackWhenReorderedPathIncompatible(t *testing.T) {
	// Only hop0 is directly eligible; hop1 is reachable only via hop0.
	// If post-selection exploratory re-sorting places hop1 at position 0,
	// selection must retain the original compatible order instead of returning nil.
	hop0 := verifiedX25519RouterTransport(t, 1, "NTCP2", "192.0.2.1", "", "OR")
	hop1 := verifiedX25519RouterTransport(t, 2, "NTCP2", "198.51.100.1", "", "OR")
	table := controlplanenetdb.NewTable(foundation.Hash{9}, 8)
	table.StoreVerified(hop0, false, 1)
	table.StoreVerified(hop1, false, 1)

	profiles := NewPeerProfiles(PeerProfilesConfig{Window: 8})
	nextTunnel := uint32(200)
	source, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
		Table: table, Profiles: profiles, LocalRouter: foundation.Hash{9},
		ReplyRouter: foundation.Hash{10}, ReplyTunnelID: 11,
		Hops: 2, CandidateLimit: 8, Lifetime: 100, Exploratory: true,
		Eligible:  func(peer foundation.Hash) bool { return peer == hop0.Hash() },
		CircuitID: func() uint32 { return 70 },
		TunnelID:  func() uint32 { nextTunnel++; return nextTunnel },
	})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := range 16 {
		build, buildErr := source.NextOutbound(context.Background(), uint64(500+attempt))
		if buildErr != nil {
			t.Fatalf("attempt %d failed: %v", attempt, buildErr)
		}
		if len(build.Hops) != 2 || build.Hops[0].Router != hop0.Hash() {
			t.Fatalf("attempt %d selected incompatible hop order: %#v", attempt, build.Hops)
		}
	}
}

func TestTunnelPeerTransportMaskSSU2LegacyAndCanonicalFormats(t *testing.T) {
	tests := []struct {
		name    string
		style   string
		host    string
		caps    string
		version string
		want    tunnelTransportMask
	}{
		{name: "legacy SSU v=2 published IPv4", style: "SSU", host: "198.51.100.11", version: "2", want: tunnelSSU2V4},
		{name: "legacy SSU v=1,2 published IPv4", style: "SSU", host: "198.51.100.12", version: "1,2", want: tunnelSSU2V4},
		{name: "legacy SSU v=2 unpublished caps=4", style: "SSU", caps: "4", version: "2", want: tunnelSSU2V4},
		{name: "canonical SSU2 v=2 published IPv4", style: "SSU2", host: "203.0.113.21", version: "2", want: tunnelSSU2V4},
		{name: "canonical SSU2 v=2 published IPv6", style: "SSU2", host: "2001:db8:2::22", version: "2", want: tunnelSSU2V6},
		{name: "canonical SSU2 v=2 unpublished caps=4", style: "SSU2", caps: "4", version: "2", want: tunnelSSU2V4},
		{name: "canonical SSU2 v=2 unpublished caps=6", style: "SSU2", caps: "6", version: "2", want: tunnelSSU2V6},
		{name: "canonical SSU2 v=2 unpublished caps=46", style: "SSU2", caps: "46", version: "2", want: tunnelSSU2V4 | tunnelSSU2V6},
		{name: "canonical SSU2 v=2,3 published IPv4", style: "SSU2", host: "203.0.113.25", version: "2,3", want: tunnelSSU2V4},
		{name: "rejected legacy SSU1 without v", style: "SSU", host: "198.51.100.90", version: "", want: 0},
		{name: "rejected SSU v=12 token boundary", style: "SSU", host: "198.51.100.91", version: "12", want: 0},
		{name: "rejected SSU v=20 token boundary", style: "SSU", host: "198.51.100.92", version: "20", want: 0},
		{name: "rejected SSU2 v=3 only", style: "SSU2", host: "203.0.113.93", version: "3", want: 0},
		{name: "rejected SSU2 unpublished missing caps", style: "SSU2", version: "2", want: 0},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			info := testTunnelSSU2RouterInfo(t, byte(i+1), tc.style, tc.host, tc.caps, tc.version)
			if got := tunnelPeerTransportMask(info); got != tc.want {
				t.Fatalf("tunnelPeerTransportMask(%s) = %#x, want %#x", tc.name, got, tc.want)
			}
		})
	}
}

func testTunnelSSU2RouterInfo(t *testing.T, marker byte, style, host, addressCaps, v string) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	local, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]foundation.MappingEntry, 0, 4)
	if addressCaps != "" {
		entries = append(entries, foundation.MappingEntry{Key: []byte("caps"), Value: []byte(addressCaps)})
	}
	if host != "" {
		entries = append(entries,
			foundation.MappingEntry{Key: []byte("host"), Value: []byte(host)},
			foundation.MappingEntry{Key: []byte("port"), Value: []byte("28442")},
		)
	}
	if v != "" {
		entries = append(entries, foundation.MappingEntry{Key: []byte("v"), Value: []byte(v)})
	}
	owner, err := controlplanenetdb.NewLocalRouterInfo(controlplanenetdb.LocalRouterInfoConfig{
		Local: local,
		Contacts: controlplanenetdb.RouterInfoContacts{
			Addresses: []controlplanenetdb.LocalRouterAddress{{
				TransportStyle: []byte(style),
				Options:        entries,
			}},
			Options: []foundation.MappingEntry{
				{Key: []byte("caps"), Value: []byte("OR")},
				{Key: []byte("netId"), Value: []byte("2")},
				{Key: []byte("router.version"), Value: []byte("0.9.70")},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := owner.Publish(uint64(1_750_000_000_000 + int(marker)))
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func BenchmarkNetDBOutboundBuildSourceSelect3Hop(b *testing.B) {
	table := controlplanenetdb.NewTable(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
	for i := range 256 {
		info := verifiedX25519RouterTransportBenchmark(b, byte(i), byte(i>>4))
		table.StoreVerified(info, i%10 == 0, 1_000)
	}
	profiles := NewPeerProfiles(PeerProfilesConfig{MaxPeers: 512, Window: 32})
	var nextTunnel uint32 = 100
	var nextCircuit uint32 = 1000
	source, err := NewNetDBOutboundBuildSource(NetDBOutboundBuildSourceConfig{
		Table:          table,
		Profiles:       profiles,
		LocalRouter:    foundation.Hash{0xff},
		ReplyRouter:    foundation.Hash{0xfe},
		ReplyTunnelID:  42,
		Hops:           3,
		CandidateLimit: 64,
		Lifetime:       600_000,
		SelectionKey:   foundation.Hash{1, 2, 3, 4},
		CircuitID:      func() uint32 { nextCircuit++; return nextCircuit },
		TunnelID:       func() uint32 { nextTunnel++; return nextTunnel },
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		build, buildErr := source.NextOutbound(ctx, 2_000)
		if buildErr != nil || len(build.Hops) != 3 {
			b.Fatalf("NextOutbound() = %d hops, %v", len(build.Hops), buildErr)
		}
	}
}

func verifiedX25519RouterTransportBenchmark(tb testing.TB, marker, salt byte) foundation.NetworkDatabaseRouterInfo {
	tb.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = marker
	seed[1] = salt
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	identity := make([]byte, foundation.IdentityBaseLength+foundation.CertificateHeader+4)
	identity[0] = marker
	identity[1] = salt
	copy(identity[foundation.IdentityBaseLength-32:foundation.IdentityBaseLength], public)
	identity[foundation.IdentityBaseLength] = byte(foundation.CertificateKey)
	binary.BigEndian.PutUint16(identity[foundation.IdentityBaseLength+1:], 4)
	binary.BigEndian.PutUint16(identity[foundation.IdentityBaseLength+3:], uint16(foundation.SigningEdDSASHA512Ed25519))
	binary.BigEndian.PutUint16(identity[foundation.IdentityBaseLength+5:], uint16(foundation.CryptoX25519))

	host := []byte{
		'1', '9', '8', '.',
		byte('0' + (int(marker)/10)%10), byte('0' + int(marker)%10), '.',
		byte('0' + int(salt)%10), '.', '1',
	}
	port := []byte{'1', byte('0' + int(marker)/100), byte('0' + (int(marker)/10)%10), byte('0' + int(marker)%10), '5'}
	addressEntries := []foundation.MappingEntry{
		{Key: []byte("host"), Value: host},
		{Key: []byte("port"), Value: port},
		{Key: []byte("v"), Value: []byte("2")},
	}
	addressMappingLen, err := foundation.MappingEncodedLen(addressEntries)
	if err != nil {
		tb.Fatal(err)
	}
	routerEntries := []foundation.MappingEntry{
		{Key: []byte("caps"), Value: []byte("OR")},
		{Key: []byte("router.version"), Value: []byte("0.9.70")},
	}
	routerMappingLen, err := foundation.MappingEncodedLen(routerEntries)
	if err != nil {
		tb.Fatal(err)
	}
	style := "NTCP2"
	addressLen := 1 + 8 + 1 + len(style) + addressMappingLen
	unsigned := make([]byte, len(identity)+8+1+addressLen+1+routerMappingLen)
	copy(unsigned, identity)
	offset := len(identity)
	binary.BigEndian.PutUint64(unsigned[offset:], 1_000)
	offset += 8
	unsigned[offset] = 1
	offset++
	unsigned[offset] = 10
	offset++
	offset += 8
	unsigned[offset] = byte(len(style))
	offset++
	copy(unsigned[offset:], style)
	offset += len(style)
	if _, err = foundation.MarshalMappingTo(unsigned[offset:], addressEntries); err != nil {
		tb.Fatal(err)
	}
	offset += addressMappingLen
	offset++
	if _, err = foundation.MarshalMappingTo(unsigned[offset:], routerEntries); err != nil {
		tb.Fatal(err)
	}
	signature := ed25519.Sign(private, unsigned)
	info, err := foundation.NetworkDatabaseParseRouterInfo(append(unsigned, signature...))
	if err != nil {
		tb.Fatal(err)
	}
	return info
}

func TestPeerAllowedAtPositionRejectsConnectedIncompatibleOBEP(t *testing.T) {
	candidate := hopCandidate{
		hop:        ShortBuildHop{Router: foundation.Hash{1}},
		transports: tunnelVTLSV4,
	}
	policy := peerSelectionPolicy{
		direction:    Outbound,
		endpointMask: tunnelVQUICV4,
		connected:    func(foundation.Hash) bool { return true },
	}
	if peerAllowedAtPosition(candidate, 0, 1, policy) {
		t.Fatal("connected VTLS-only peer was allowed as OBEP for VQUIC-only reply router")
	}
	policy.endpointMask = tunnelVTLSV4 | tunnelVQUICV4
	if !peerAllowedAtPosition(candidate, 0, 1, policy) {
		t.Fatal("compatible VTLS peer was rejected as OBEP")
	}
}
