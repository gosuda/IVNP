package netdb

import (
	"fmt"
	"net/netip"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func legacyIdentity() []byte {
	identity := make([]byte, foundation.IdentityBaseLength+foundation.CertificateHeader)
	identity[384] = byte(foundation.CertificateNull)
	return identity
}
func routerWithSeed(seed byte) foundation.NetworkDatabaseRouterInfo {
	encoded := legacyIdentity()
	encoded[0] = seed
	identity, _, err := foundation.ParseIdentity(encoded)
	if err != nil {
		panic(err)
	}
	return foundation.NetworkDatabaseRouterInfo{Identity: identity}
}

func TestStoreVerifiedNeverDowngradesRouterInfo(t *testing.T) {
	var local foundation.Hash
	table := NewTable(local, 4)
	newer := routerWithSeed(1)
	newer.Published = 20
	table.StoreVerified(newer, true, 20)
	older := newer
	older.Published = 10
	table.StoreVerified(older, false, 30)
	stored, ok := table.Get(newer.Hash())
	if !ok || stored.Info.Published != newer.Published || !stored.Floodfill || stored.LastSeen != 20 {
		t.Fatalf("stale RouterInfo replaced newer entry: %#v, %t", stored, ok)
	}
}
func TestDistanceMetricAndClosestSelection(t *testing.T) {
	var local foundation.Hash
	var near, middle, far foundation.Hash
	near[31] = 1
	middle[0] = 1
	far[0] = 0x80
	if got := distanceBucket(local, near); got != 255 {
		t.Fatalf("near bucket = %d", got)
	}
	if got := distanceBucket(local, far); got != 0 {
		t.Fatalf("far bucket = %d", got)
	}
	if !distanceLess(local, near, middle) || !distanceLess(local, middle, far) {
		t.Fatal("XOR ordering is wrong")
	}

	table := NewTable(local, 4)
	nearInfo, middleInfo, farInfo := routerWithSeed(1), routerWithSeed(2), routerWithSeed(3)
	table.StoreVerified(nearInfo, true, 10)
	table.StoreVerified(middleInfo, false, 10)
	table.StoreVerified(farInfo, true, 10)
	out := make([]RouterRef, 0, 3)
	closest := table.ClosestInto(out, nearInfo.Hash())
	if len(closest) != 3 || closest[0].Hash != nearInfo.Hash() {
		t.Fatalf("closest results = %#v", closest)
	}
	floodfills := table.ClosestFloodfillsInto(out, nearInfo.Hash())
	if len(floodfills) != 2 || !floodfills[0].Floodfill || !floodfills[1].Floodfill {
		t.Fatalf("floodfill results = %#v", floodfills)
	}
}

func TestJavaKademliaRangeVectors(t *testing.T) {
	local := foundation.Hash{}
	vectors := []struct {
		peer foundation.Hash
		want int
	}{
		{peer: foundation.Hash{}, want: -1},
		{peer: foundation.Hash{31: 0x01}, want: 0},
		{peer: foundation.Hash{31: 0x02}, want: 8},
		{peer: foundation.Hash{31: 0x0f}, want: 31},
		{peer: foundation.Hash{0: 0x80}, want: 2040},
		{peer: foundation.Hash{0: 0xf0}, want: 2047},
	}
	for _, vector := range vectors {
		if got := kademliaRange(local, vector.peer); got != vector.want {
			t.Fatalf("kademliaRange(%x) = %d, want %d", vector.peer, got, vector.want)
		}
	}
}

func TestJavaKBucketRejectTrimmerAndIndependentRouterStore(t *testing.T) {
	candidate := routerWithSeed(10)
	candidateRange := kademliaRange(foundation.Hash{}, candidate.Hash())
	table := NewTable(foundation.Hash{}, 5)
	table.mu.Lock()
	fullBucket := kBucket{begin: uint16(candidateRange), end: uint16(candidateRange)}
	for i := range uint32(5) {
		fullBucket.appendEntry(kBucketEntry{slot: ^uint32(0) - i, kRange: uint16(candidateRange)})
	}
	table.routing.buckets = []kBucket{fullBucket}
	table.mu.Unlock()
	table.StoreVerified(candidate, false, 1)
	if _, ok := table.Get(candidate.Hash()); !ok {
		t.Fatal("RouterInfo rejected with full terminal KBucket")
	}
	if got := table.ClosestRoutingInto(make([]RouterRef, 0, 1), candidate.Hash()); len(got) != 0 {
		t.Fatalf("RejectTrimmer admitted candidate: %#v", got)
	}
	if removed := table.Expire(2); removed != 1 || table.Len() != 0 {
		t.Fatalf("Expire() = %d, len %d", removed, table.Len())
	}
}

func TestJavaKBucketSplitShape(t *testing.T) {
	set := newKBucketSet(5)
	for marker := byte(0x80); marker <= 0x85; marker++ {
		var peer foundation.Hash
		peer[0], peer[31] = marker, marker
		set.add(uint32(marker), kademliaRange(foundation.Hash{}, peer), 1)
	}
	if len(set.buckets) != 2 {
		t.Fatalf("bucket count = %d, want 2", len(set.buckets))
	}
	if first, second := set.buckets[0], set.buckets[1]; first.begin != 0 || first.end != 2039 || second.begin != 2040 || second.end != 2047 {
		t.Fatalf("split = (%d,%d) (%d,%d)", first.begin, first.end, second.begin, second.end)
	}
}

func TestJavaKBucketSplitReinsertionRejectsTerminalOverflow(t *testing.T) {
	set := newKBucketSet(5)
	for marker := byte(1); marker <= 7; marker++ {
		var peer foundation.Hash
		peer[0], peer[31] = 0x80, marker
		r := kademliaRange(foundation.Hash{}, peer)
		if r != 2040 {
			t.Fatalf("range = %d, want 2040", r)
		}
		set.add(uint32(marker), r, 1)
	}
	index := set.bucketIndex(2040)
	terminal := set.buckets[index]
	if terminal.begin != 2040 || terminal.end != 2040 {
		t.Fatalf("terminal range = (%d,%d)", terminal.begin, terminal.end)
	}
	if terminal.len() != 5 {
		t.Fatalf("terminal members = %d, want RejectTrimmer cap 5", terminal.len())
	}
}

func bucketZeroSeed(t *testing.T, ordinal int) byte {
	t.Helper()
	var local foundation.Hash
	found := 0
	for candidate := 0; candidate < 256; candidate++ {
		info := routerWithSeed(byte(candidate))
		if distanceBucket(local, info.Hash()) == 0 {
			if found == ordinal {
				return byte(candidate)
			}
			found++
		}
	}
	t.Fatalf("insufficient bucket-0 seeds for ordinal %d", ordinal)
	return 0
}

func routerWithSeedAndHost(t *testing.T, seed byte, host string, published uint64) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	info := routerWithSeed(seed)
	entries := []foundation.MappingEntry{
		{Key: []byte("host"), Value: []byte(host)},
		{Key: []byte("port"), Value: []byte("12345")},
	}
	optionsLen, err := foundation.MappingEncodedLen(entries)
	if err != nil {
		t.Fatal(err)
	}
	optionsRaw := make([]byte, optionsLen)
	if _, err := foundation.MarshalMappingTo(optionsRaw, entries); err != nil {
		t.Fatal(err)
	}
	emptyRaw := []byte{0, 0}
	wire := make([]byte, 0, 512)
	wire = append(wire, info.Identity.Bytes()...)
	var header [9]byte
	header[8] = 1
	wire = append(wire, header[:]...)
	var addrHeader [9]byte
	addrHeader[0] = 5
	wire = append(wire, addrHeader[:]...)
	wire = append(wire, byte(len("NTCP2")))
	wire = append(wire, "NTCP2"...)
	wire = append(wire, optionsRaw...)
	wire = append(wire, 0)
	wire = append(wire, emptyRaw...)
	wire = append(wire, make([]byte, 40)...)
	parsed, err := foundation.NetworkDatabaseParseRouterInfo(wire)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Published = published
	return parsed
}

func TestRoutingBucketSubnetDiversityQuota(t *testing.T) {
	var local foundation.Hash
	table := NewTable(local, 8)

	s1 := bucketZeroSeed(t, 0)
	s2 := bucketZeroSeed(t, 1)
	s3 := bucketZeroSeed(t, 2)
	s4 := bucketZeroSeed(t, 3)
	first := routerWithSeedAndHost(t, s1, "198.51.100.1", 10)
	second := routerWithSeedAndHost(t, s2, "198.51.100.2", 10)
	thirdSameV4Subnet := routerWithSeedAndHost(t, s3, "198.51.100.3", 10)
	distinctV4Subnet := routerWithSeedAndHost(t, s4, "203.0.113.1", 10)
	for _, candidate := range []foundation.NetworkDatabaseRouterInfo{first, second, thirdSameV4Subnet, distinctV4Subnet} {
		if band := distanceBucket(local, candidate.Hash()); band != 0 {
			t.Fatalf("candidate distanceBucket = %d, want 0", band)
		}
		table.StoreVerified(candidate, false, 10)
	}

	// All 4 verified RouterInfos remain in the independent data store.
	if got := table.Len(); got != 4 {
		t.Fatalf("table.Len() = %d, want 4", got)
	}
	// Only 2 from 198.51.0.0/16 plus 1 from 203.0.0.0/16 may enter the routing index.
	routing := table.ClosestRoutingInto(make([]RouterRef, 0, 8), local)
	if len(routing) != 3 {
		t.Fatalf("routing count = %d, want 3 (2 from /16 + 1 distinct)", len(routing))
	}
	for _, ref := range routing {
		if ref.Hash == thirdSameV4Subnet.Hash() {
			t.Fatal("third router in same IPv4 /16 subnet admitted to routing bucket")
		}
	}

	// Updating distinctV4Subnet to rebind into the saturated 198.51.0.0/16 subnet
	// must evict it from the routing index while keeping its newer RouterInfo in the store.
	rebound := routerWithSeedAndHost(t, s4, "198.51.100.99", 20)
	table.StoreVerified(rebound, false, 20)
	routing = table.ClosestRoutingInto(make([]RouterRef, 0, 8), local)
	if len(routing) != 2 {
		t.Fatalf("routing count after subnet-rebinding update = %d, want 2", len(routing))
	}

	// Verify IPv6 /48 per-bucket quota as well.
	v6first := routerWithSeedAndHost(t, bucketZeroSeed(t, 4), "2001:db8:abcd:1::1", 10)
	v6second := routerWithSeedAndHost(t, bucketZeroSeed(t, 5), "2001:db8:abcd:2::1", 10)
	v6thirdSame48 := routerWithSeedAndHost(t, bucketZeroSeed(t, 6), "2001:db8:abcd:3::1", 10)
	for _, candidate := range []foundation.NetworkDatabaseRouterInfo{v6first, v6second, v6thirdSame48} {
		table.StoreVerified(candidate, false, 10)
	}
	routing = table.ClosestRoutingInto(make([]RouterRef, 0, 8), local)
	if len(routing) != 4 {
		t.Fatalf("routing count after IPv6 /48 admission = %d, want 4", len(routing))
	}
	for _, ref := range routing {
		if ref.Hash == v6thirdSame48.Hash() {
			t.Fatal("third router in same IPv6 /48 subnet admitted to routing bucket")
		}
	}
}

// +checklocksignore
func assertBandSubnetsConsistent(t *testing.T, table *Table) {
	t.Helper()
	want := make(map[bandSubnetKey]uint16)
	visitSlot := func(slot uint32) {
		if int(slot) >= len(table.meta) {
			return
		}
		entry := &table.meta[slot]
		if entry.flags&routerFlagActive == 0 || entry.subnetCount == 0 {
			return
		}
		band := uint8(distanceBucket(table.local, entry.hash))
		for _, subnet := range entry.subnets[:entry.subnetCount] {
			want[bandSubnetKey{band: band, subnet: subnet}]++
		}
	}
	for i := range table.routing.buckets {
		bucket := &table.routing.buckets[i]
		for j := range bucket.count {
			visitSlot(bucket.inline[j].slot)
		}
		for j := range bucket.overflow {
			visitSlot(bucket.overflow[j].slot)
		}
	}
	if len(table.bandSubnets) != len(want) {
		t.Fatalf("bandSubnets map len = %d, want %d", len(table.bandSubnets), len(want))
	}
	for key, count := range want {
		if got := table.bandSubnets[key]; got != count {
			t.Fatalf("band %d subnet %x count = %d, want %d", key.band, key.subnet, got, count)
		}
	}
}

func TestTableBandSubnetsConsistentAcrossMutationsAndSplits(t *testing.T) {
	var local foundation.Hash
	table := NewTable(local, 5)
	table.SetRouterLimit(40)

	var hashes []foundation.Hash
	for i := range 60 {
		host := fmt.Sprintf("198.%d.1.%d", i%10, (i%250)+1)
		info := routerWithSeedAndHost(t, byte(i), host, uint64(100+i))
		table.StoreVerified(info, i%3 == 0, uint64(100+i))
		hashes = append(hashes, info.Hash())
		assertBandSubnetsConsistent(t, table)
	}
	// Re-bind several routers into new subnets (forcing routing removals and updates).
	for i := range 15 {
		host := fmt.Sprintf("198.0.2.%d", i+1)
		info := routerWithSeedAndHost(t, byte(i), host, uint64(500+i))
		table.StoreVerified(info, false, uint64(500+i))
		assertBandSubnetsConsistent(t, table)
	}
	// Remove a subset.
	for i := 0; i < 10; i++ {
		table.Remove(hashes[i])
		assertBandSubnetsConsistent(t, table)
	}
	// Expire older entries.
	table.Expire(140)
	assertBandSubnetsConsistent(t, table)
}

func TestTableBandSubnetsConsistentOnTerminalSplitDrops(t *testing.T) {
	var local foundation.Hash
	table := NewTable(local, 5)
	// Find 8 distinct routers that all hash into the exact same terminal
	// kademliaRange so splitting triggers RejectTrimmer drops during redistribute.
	var targetRange = -1
	var matched []foundation.NetworkDatabaseRouterInfo
	for seed := 0; seed < 4096 && len(matched) < 8; seed++ {
		encoded := legacyIdentity()
		encoded[0] = byte(seed)
		encoded[1] = byte(seed >> 8)
		identity, _, err := foundation.ParseIdentity(encoded)
		if err != nil {
			t.Fatal(err)
		}
		r := kademliaRange(local, identity.Hash())
		if r < 2040 {
			continue
		}
		if targetRange == -1 {
			targetRange = r
		}
		if r != targetRange {
			continue
		}
		entries := []foundation.MappingEntry{
			{Key: []byte("host"), Value: []byte(fmt.Sprintf("198.%d.1.1", 10+len(matched)))},
			{Key: []byte("port"), Value: []byte("12345")},
		}
		optLen, err := foundation.MappingEncodedLen(entries)
		if err != nil {
			t.Fatal(err)
		}
		optRaw := make([]byte, optLen)
		if _, err := foundation.MarshalMappingTo(optRaw, entries); err != nil {
			t.Fatal(err)
		}
		wire := make([]byte, 0, 512)
		wire = append(wire, identity.Bytes()...)
		var header [9]byte
		header[8] = 1
		wire = append(wire, header[:]...)
		var addrHeader [9]byte
		addrHeader[0] = 5
		wire = append(wire, addrHeader[:]...)
		wire = append(wire, byte(len("NTCP2")))
		wire = append(wire, "NTCP2"...)
		wire = append(wire, optRaw...)
		wire = append(wire, 0, 0, 0)
		wire = append(wire, make([]byte, 40)...)
		parsed, err := foundation.NetworkDatabaseParseRouterInfo(wire)
		if err != nil {
			t.Fatal(err)
		}
		parsed.Published = 100
		matched = append(matched, parsed)
	}
	if len(matched) < 8 {
		t.Fatalf("found only %d routers in range %d, want 8", len(matched), targetRange)
	}
	for _, info := range matched {
		table.StoreVerified(info, false, 100)
		assertBandSubnetsConsistent(t, table)
	}
}

func BenchmarkTableStoreVerifiedSubnetQuota(b *testing.B) {
	var local foundation.Hash
	routers := make([]foundation.NetworkDatabaseRouterInfo, 256)
	for i := range routers {
		encoded := legacyIdentity()
		encoded[0] = byte(i)
		encoded[1] = byte(i >> 4)
		identity, _, err := foundation.ParseIdentity(encoded)
		if err != nil {
			b.Fatal(err)
		}
		entries := []foundation.MappingEntry{
			{Key: []byte("host"), Value: []byte(fmt.Sprintf("198.%d.%d.1", (i/8)%250, i%250))},
			{Key: []byte("port"), Value: []byte("12345")},
		}
		optLen, err := foundation.MappingEncodedLen(entries)
		if err != nil {
			b.Fatal(err)
		}
		optRaw := make([]byte, optLen)
		if _, err := foundation.MarshalMappingTo(optRaw, entries); err != nil {
			b.Fatal(err)
		}
		wire := make([]byte, 0, 512)
		wire = append(wire, identity.Bytes()...)
		var header [9]byte
		header[8] = 1
		wire = append(wire, header[:]...)
		var addrHeader [9]byte
		addrHeader[0] = 5
		wire = append(wire, addrHeader[:]...)
		wire = append(wire, byte(len("NTCP2")))
		wire = append(wire, "NTCP2"...)
		wire = append(wire, optRaw...)
		wire = append(wire, 0, 0, 0)
		wire = append(wire, make([]byte, 40)...)
		parsed, err := foundation.NetworkDatabaseParseRouterInfo(wire)
		if err != nil {
			b.Fatal(err)
		}
		parsed.Published = 1000
		routers[i] = parsed
	}
	b.ReportAllocs()
	for b.Loop() {
		table := NewTable(local, DefaultBucketCapacity)
		for _, info := range routers {
			table.StoreVerified(info, false, 1000)
		}
	}
}

func TestParseIPBytesMatchesNetipParseAddr(t *testing.T) {
	cases := []string{
		"",
		"0.0.0.0",
		"127.0.0.1",
		"198.51.100.42",
		"255.255.255.255",
		"01.2.3.4",
		"1.2.3.256",
		"1.2.3",
		"1.2.3.4.5",
		"::",
		"::1",
		"2001:db8::1",
		"2001:0db8:0000:0000:0000:ff00:0042:8329",
		"::ffff:192.0.2.128",
		"fe80::1%eth0",
		"2001:db8:::1",
		"2001:db8::1::2",
		"1:2:3:4:5:6:7:8:9",
		"not-an-ip",
	}
	for _, tc := range cases {
		want, wantErr := netip.ParseAddr(tc)
		got, ok := ParseIPBytes([]byte(tc))
		if wantErr == nil {
			if !ok || got != want {
				t.Fatalf("ParseIPBytes(%q) = (%v, %v), want (%v, true)", tc, got, ok, want)
			}
		} else if ok {
			t.Fatalf("ParseIPBytes(%q) = (%v, true), want false", tc, got)
		}
	}
	ipv4 := []byte("198.51.100.42")
	if allocs := testing.AllocsPerRun(100, func() {
		if _, ok := ParseIPBytes(ipv4); !ok {
			t.Fatal("failed to parse ipv4")
		}
	}); allocs != 0 {
		t.Fatalf("ParseIPBytes(ipv4) allocs = %v, want 0", allocs)
	}
	ipv6 := []byte("2001:db8::1")
	if allocs := testing.AllocsPerRun(100, func() {
		if _, ok := ParseIPBytes(ipv6); !ok {
			t.Fatal("failed to parse ipv6")
		}
	}); allocs != 0 {
		t.Fatalf("ParseIPBytes(ipv6) allocs = %v, want 0", allocs)
	}
}

func makeTransportRouterInfo(t *testing.T, seed byte, published uint64, style string, host, port string, expiration uint64) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	encoded := legacyIdentity()
	encoded[0] = seed
	identity, _, err := foundation.ParseIdentity(encoded)
	if err != nil {
		t.Fatal(err)
	}
	key32 := foundation.EncodeI2PBase64(make([]byte, 32))
	iv16 := foundation.EncodeI2PBase64(make([]byte, 16))
	var entries []foundation.MappingEntry
	switch style {
	case "SSU2":
		entries = []foundation.MappingEntry{
			{Key: []byte("host"), Value: []byte(host)},
			{Key: []byte("i"), Value: []byte(key32)},
			{Key: []byte("port"), Value: []byte(port)},
			{Key: []byte("s"), Value: []byte(key32)},
			{Key: []byte("v"), Value: []byte("2")},
		}
	case "NTCP2":
		entries = []foundation.MappingEntry{
			{Key: []byte("host"), Value: []byte(host)},
			{Key: []byte("i"), Value: []byte(iv16)},
			{Key: []byte("port"), Value: []byte(port)},
			{Key: []byte("s"), Value: []byte(key32)},
			{Key: []byte("v"), Value: []byte("2")},
		}
	}
	optLen, err := foundation.MappingEncodedLen(entries)
	if err != nil {
		t.Fatal(err)
	}
	optRaw := make([]byte, optLen)
	if _, err := foundation.MarshalMappingTo(optRaw, entries); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, 0, 512)
	wire = append(wire, identity.Bytes()...)
	var header [9]byte
	header[8] = 1
	wire = append(wire, header[:]...)
	var addrHeader [9]byte
	addrHeader[0] = 5
	for i := range 8 {
		addrHeader[1+i] = byte(expiration >> (56 - 8*i))
	}
	wire = append(wire, addrHeader[:]...)
	wire = append(wire, byte(len(style)))
	wire = append(wire, style...)
	wire = append(wire, optRaw...)
	wire = append(wire, 0, 0, 0)
	wire = append(wire, make([]byte, 40)...)
	parsed, err := foundation.NetworkDatabaseParseRouterInfo(wire)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Published = published
	return parsed
}

func TestTableExpireFastPathAndTransportCounters(t *testing.T) {
	table := NewTable(foundation.Hash{}, DefaultBucketCapacity)
	if removed := table.Expire(10_000); removed != 0 {
		t.Fatalf("empty Expire = %d, want 0", removed)
	}
	r1 := makeTransportRouterInfo(t, 1, 1_000, "NTCP2", "198.51.100.1", "9001", 0)
	r2 := makeTransportRouterInfo(t, 2, 1_000, "SSU2", "198.51.100.2", "9002", 0)
	r3 := makeTransportRouterInfo(t, 3, 1_000, "NTCP2", "198.51.100.3", "9003", 500)
	table.StoreVerified(r1, false, 1_000)
	table.StoreVerified(r2, false, 2_000)
	table.StoreVerified(r3, false, 3_000)

	if !table.HasUsableTransportPeers(1_500, 1, TransportCapNTCP2) {
		t.Fatal("expected 1 usable NTCP2 peer")
	}
	if table.HasUsableTransportPeers(1_500, 2, TransportCapNTCP2) {
		t.Fatal("finite-expiration NTCP2 address should not be counted in fast capMaskCounts")
	}
	if !table.HasUsableTransportPeers(1_500, 2, TransportCapNTCP2|TransportCapSSU2) {
		t.Fatal("expected 2 usable NTCP2|SSU2 peers")
	}
	if removed := table.Expire(1_000); removed != 0 {
		t.Fatalf("Expire(minLastSeen) = %d, want 0", removed)
	}
	if removed := table.Expire(1_500); removed != 1 {
		t.Fatalf("Expire(1500) = %d, want 1", removed)
	}
	if table.minLastSeen.Load() != 2_000 {
		t.Fatalf("minLastSeen = %d, want 2000", table.minLastSeen.Load())
	}
	if table.HasUsableTransportPeers(1_500, 1, TransportCapNTCP2) {
		t.Fatal("expired NTCP2 peer still counted")
	}
	if removed := table.Expire(4_000); removed != 2 {
		t.Fatalf("Expire(4000) = %d, want 2", removed)
	}
	if table.minLastSeen.Load() != ^uint64(0) {
		t.Fatalf("empty minLastSeen = %d, want max uint64", table.minLastSeen.Load())
	}
}

func TestTablePeerAtEndpointHandlesCollisionsAndUpdates(t *testing.T) {
	table := NewTable(foundation.Hash{}, DefaultBucketCapacity)
	ep1 := netip.MustParseAddrPort("198.51.100.10:9100")
	ep2 := netip.MustParseAddrPort("198.51.100.11:9101")
	p1 := makeTransportRouterInfo(t, 10, 1_000, "SSU2", "198.51.100.10", "9100", 0)
	p2 := makeTransportRouterInfo(t, 11, 1_000, "SSU2", "198.51.100.10", "9100", 0)
	p3 := makeTransportRouterInfo(t, 12, 1_000, "SSU2", "198.51.100.10", "9100", 0)

	table.StoreVerified(p1, false, 1_000)
	if got, ok := table.PeerAtEndpoint(ep1); !ok || got != p1.Hash() {
		t.Fatalf("PeerAtEndpoint(ep1) = (%x, %v), want (%x, true)", got, ok, p1.Hash())
	}
	// IPv4-mapped IPv6 lookup normalizes cleanly.
	mapped := netip.MustParseAddrPort("[::ffff:198.51.100.10]:9100")
	if got, ok := table.PeerAtEndpoint(mapped); !ok || got != p1.Hash() {
		t.Fatalf("PeerAtEndpoint(mapped) = (%x, %v), want (%x, true)", got, ok, p1.Hash())
	}

	// 2-way and 3-way NAT collisions return ambiguous (false).
	table.StoreVerified(p2, false, 1_000)
	if _, ok := table.PeerAtEndpoint(ep1); ok {
		t.Fatal("2-way collision should return false")
	}
	table.StoreVerified(p3, false, 1_000)
	if _, ok := table.PeerAtEndpoint(ep1); ok {
		t.Fatal("3-way collision should return false")
	}

	// Removing first two peers recovers the third peer cleanly.
	table.Remove(p1.Hash())
	table.Remove(p2.Hash())
	if got, ok := table.PeerAtEndpoint(ep1); !ok || got != p3.Hash() {
		t.Fatalf("PeerAtEndpoint after recovery = (%x, %v), want (%x, true)", got, ok, p3.Hash())
	}

	// Updating p3 to a new endpoint moves the index cleanly.
	p3Updated := makeTransportRouterInfo(t, 12, 2_000, "SSU2", "198.51.100.11", "9101", 0)
	table.StoreVerified(p3Updated, false, 2_000)
	if _, ok := table.PeerAtEndpoint(ep1); ok {
		t.Fatal("old endpoint remained indexed after update")
	}
	if got, ok := table.PeerAtEndpoint(ep2); !ok || got != p3Updated.Hash() {
		t.Fatalf("PeerAtEndpoint(ep2) = (%x, %v), want (%x, true)", got, ok, p3Updated.Hash())
	}
}

func TestTablePeerAtEndpoint3WayCollisionUpdateRecoversRemainingPeer(t *testing.T) {
	table := NewTable(foundation.Hash{}, DefaultBucketCapacity)
	ep1 := netip.MustParseAddrPort("198.51.100.20:9200")
	ep2 := netip.MustParseAddrPort("198.51.100.21:9201")

	peerA := makeTransportRouterInfo(t, 20, 1_000, "SSU2", "198.51.100.20", "9200", 0)
	peerB := makeTransportRouterInfo(t, 21, 1_000, "SSU2", "198.51.100.20", "9200", 0)
	peerC := makeTransportRouterInfo(t, 22, 1_000, "SSU2", "198.51.100.20", "9200", 0)

	table.StoreVerified(peerA, false, 1_000)
	table.StoreVerified(peerB, false, 1_000)
	table.StoreVerified(peerC, false, 1_000)

	// Collapse 3-way collision by removing A, then moving B to a new endpoint.
	table.Remove(peerA.Hash())
	peerBMoved := makeTransportRouterInfo(t, 21, 2_000, "SSU2", "198.51.100.21", "9201", 0)
	table.StoreVerified(peerBMoved, false, 2_000)

	if got, ok := table.PeerAtEndpoint(ep1); !ok || got != peerC.Hash() {
		t.Fatalf("PeerAtEndpoint(ep1) = (%x, %v), want peerC (%x, true)", got, ok, peerC.Hash())
	}
	if got, ok := table.PeerAtEndpoint(ep2); !ok || got != peerB.Hash() {
		t.Fatalf("PeerAtEndpoint(ep2) = (%x, %v), want peerB (%x, true)", got, ok, peerB.Hash())
	}
}

func TestTableHasUsableTransportPeersHandlesStaleAndFutureOutliers(t *testing.T) {
	table := NewTable(foundation.Hash{}, DefaultBucketCapacity)
	now := uint64(10) * ReseedRouterInfoMaxAgeMillis
	stalePublished := now - ReseedRouterInfoMaxAgeMillis - 60_000

	fresh1 := makeTransportRouterInfo(t, 31, now-1_000, "NTCP2", "198.51.100.31", "9301", 0)
	fresh2 := makeTransportRouterInfo(t, 32, now-2_000, "NTCP2", "198.51.100.32", "9302", 0)
	stale := makeTransportRouterInfo(t, 33, stalePublished, "NTCP2", "198.51.100.33", "9303", 0)

	table.StoreVerified(fresh1, false, now)
	table.StoreVerified(fresh2, false, now)
	table.StoreVerified(stale, false, now)

	if !table.HasUsableTransportPeers(now, 2, TransportCapNTCP2) {
		t.Fatal("HasUsableTransportPeers returned false despite 2 fresh peers alongside 1 stale peer")
	}
	if table.HasUsableTransportPeers(now, 3, TransportCapNTCP2) {
		t.Fatal("HasUsableTransportPeers counted stale peer toward minCount=3")
	}

	// Refreshing the stale peer leaves minPublished stale until Expire, yet 3 peers are now fresh.
	refreshed := makeTransportRouterInfo(t, 33, now, "NTCP2", "198.51.100.33", "9303", 0)
	table.StoreVerified(refreshed, false, now)
	if !table.HasUsableTransportPeers(now, 3, TransportCapNTCP2) {
		t.Fatal("HasUsableTransportPeers returned false after updating stale peer to fresh")
	}

	// Inserting and removing a stale peer (or adding a far-future peer) must not break fresh peers.
	evictedStale := makeTransportRouterInfo(t, 34, stalePublished-1_000, "NTCP2", "198.51.100.34", "9304", 0)
	table.StoreVerified(evictedStale, false, now)
	table.Remove(evictedStale.Hash())
	if !table.HasUsableTransportPeers(now, 3, TransportCapNTCP2) {
		t.Fatal("HasUsableTransportPeers returned false after removing stale peer")
	}

	futureOutlier := makeTransportRouterInfo(t, 35, now+RouterInfoMaxFutureMillis+60_000, "NTCP2", "198.51.100.35", "9305", 0)
	table.StoreVerified(futureOutlier, false, now)
	if !table.HasUsableTransportPeers(now, 3, TransportCapNTCP2) {
		t.Fatal("HasUsableTransportPeers returned false despite 3 fresh peers alongside 1 future peer")
	}
	if table.HasUsableTransportPeers(now, 4, TransportCapNTCP2) {
		t.Fatal("HasUsableTransportPeers counted far-future peer toward minCount=4")
	}
}

func bruteForceClosestRouting(table *Table, target foundation.Hash, limit int, excludeFF bool, excluded map[foundation.Hash]struct{}) []foundation.Hash {
	table.mu.RLock()
	defer table.mu.RUnlock()
	out := make([]foundation.Hash, 0, limit)
	visit := func(slot uint32) {
		if int(slot) >= len(table.meta) {
			return
		}
		m := &table.meta[slot]
		if m.flags&routerFlagActive == 0 {
			return
		}
		if excludeFF && m.flags&routerFlagFloodfill != 0 {
			return
		}
		if _, skip := excluded[m.hash]; skip {
			return
		}
		idx := len(out)
		for idx > 0 && distanceLess(target, m.hash, out[idx-1]) {
			idx--
		}
		if idx == limit {
			return
		}
		if len(out) < limit {
			out = append(out, foundation.Hash{})
		}
		copy(out[idx+1:], out[idx:len(out)-1])
		out[idx] = m.hash
	}
	for i := range table.routing.buckets {
		b := &table.routing.buckets[i]
		for j := range b.count {
			visit(b.inline[j].slot)
		}
		for j := range b.overflow {
			visit(b.overflow[j].slot)
		}
	}
	return out
}

func assertRoutingQueryMatchesBruteForce(t *testing.T, table *Table, capacity int, target foundation.Hash, limit int, excludeFF bool, excluded map[foundation.Hash]struct{}) {
	t.Helper()
	want := bruteForceClosestRouting(table, target, limit, excludeFF, excluded)
	got := table.closestRoutingHashesInto(make([]foundation.Hash, 0, limit), target, excludeFF, nil, excluded)
	if len(got) != len(want) {
		t.Fatalf("cap=%d limit=%d excludeFF=%t target=%x: len=%d, want %d", capacity, limit, excludeFF, target[:4], len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("cap=%d limit=%d excludeFF=%t target=%x idx=%d: got=%x want=%x", capacity, limit, excludeFF, target[:4], i, got[i][:4], want[i][:4])
		}
	}
}

func makeKademliaTestTargets(local foundation.Hash, allHashes []foundation.Hash) []foundation.Hash {
	targets := make([]foundation.Hash, 0, 144)
	targets = append(targets, local, foundation.Hash{}, allHashes[0], allHashes[len(allHashes)-1])
	state := uint64(0x123456789abcdef0)
	for range 120 {
		var h foundation.Hash
		for off := 0; off < 32; off += 8 {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			for b := range 8 {
				h[off+b] = byte(state >> (8 * b))
			}
		}
		targets = append(targets, h)
	}
	for bit := range 16 {
		h := local
		h[bit/8] ^= 1 << uint(7-bit%8)
		targets = append(targets, h)
	}
	return targets
}

func TestBucketLocalKademliaMatchesBruteForceScan(t *testing.T) {
	local := foundation.Hash{0x42, 0x13, 0x37}
	for _, capacity := range []int{6, DefaultBucketCapacity} {
		table := NewTable(local, capacity)
		table.SetBucketSubnetQuota(0)
		var allHashes []foundation.Hash
		for i := range 260 {
			encoded := legacyIdentity()
			encoded[0] = byte(i)
			encoded[1] = byte(i >> 8)
			encoded[2] = byte(i*37 + 11)
			identity, _, err := foundation.ParseIdentity(encoded)
			if err != nil {
				t.Fatal(err)
			}
			info := foundation.NetworkDatabaseRouterInfo{Identity: identity, Published: 1_000}
			table.StoreVerified(info, i%4 == 0, uint64(1_000+i))
			allHashes = append(allHashes, info.Hash())
		}
		targets := makeKademliaTestTargets(local, allHashes)
		excluded := map[foundation.Hash]struct{}{
			allHashes[0]:  {},
			allHashes[5]:  {},
			allHashes[17]: {},
			allHashes[42]: {},
		}
		for _, target := range targets {
			for _, limit := range []int{1, 3, 8, 24} {
				assertRoutingQueryMatchesBruteForce(t, table, capacity, target, limit, false, excluded)
				assertRoutingQueryMatchesBruteForce(t, table, capacity, target, limit, true, excluded)
			}
		}
	}
}

func TestTableVisitPeerDescriptorsAndWireGetters(t *testing.T) {
	table := NewTable(foundation.Hash{}, DefaultBucketCapacity)
	r1 := makeTransportRouterInfo(t, 1, 5_000, "NTCP2", "198.51.100.1", "9001", 0)
	r2 := makeTransportRouterInfo(t, 2, 6_000, "SSU2", "2001:db8:abcd::2", "9002", 0)
	table.StoreVerified(r1, true, 5_000)
	table.StoreVerified(r2, false, 6_000)

	if wire, ok := table.GetWire(r1.Hash()); !ok || len(wire) != len(r1.Bytes()) {
		t.Fatalf("GetWire(r1) = (%d bytes, %t), want (%d, true)", len(wire), ok, len(r1.Bytes()))
	}
	if info, ok := table.GetRouterInfo(r2.Hash()); !ok || info.Published != 6_000 {
		t.Fatalf("GetRouterInfo(r2) = (%d, %t), want (6000, true)", info.Published, ok)
	}
	desc, ok := table.PeerDescriptor(r1.Hash())
	if !ok || !desc.Floodfill || desc.IPv4Count != 1 || desc.PortCount != 1 || desc.Ports[0] != 9001 {
		t.Fatalf("PeerDescriptor(r1) = %+v, %t", desc, ok)
	}
	seen := 0
	table.VisitPeerDescriptors(func(d PeerDescriptor) bool {
		seen++
		return true
	})
	if seen != 2 {
		t.Fatalf("VisitPeerDescriptors saw %d peers, want 2", seen)
	}
	// Warm pool then assert zero allocations in steady state.
	if allocs := testing.AllocsPerRun(50, func() {
		count := 0
		table.VisitPeerDescriptors(func(d PeerDescriptor) bool {
			count++
			return true
		})
		if count != 2 {
			t.Fatal("unexpected descriptor count")
		}
	}); allocs != 0 {
		t.Fatalf("VisitPeerDescriptors allocs = %v, want 0", allocs)
	}
}

func TestTableSoASlotReuseBoundsMetaSlab(t *testing.T) {
	table := NewTable(foundation.Hash{}, DefaultBucketCapacity)
	table.SetRouterLimit(16)
	for i := range 200 {
		encoded := legacyIdentity()
		encoded[0] = byte(i)
		encoded[1] = byte(i >> 8)
		identity, _, err := foundation.ParseIdentity(encoded)
		if err != nil {
			t.Fatal(err)
		}
		table.StoreVerified(foundation.NetworkDatabaseRouterInfo{Identity: identity, Published: uint64(i + 1)}, i%5 == 0, uint64(i+1))
	}
	table.mu.RLock()
	metaLen := len(table.meta)
	routerCount := len(table.routers)
	table.mu.RUnlock()
	if routerCount != 16 {
		t.Fatalf("routerCount = %d, want 16", routerCount)
	}
	if metaLen > 16 {
		t.Fatalf("meta slab grew to %d, want bounded <= 16 via free list", metaLen)
	}
}
