package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/keygen"
	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/sim"
	"github.com/ironpark/homun/stateful"
	"gosuda.org/ivnp/foundation"
)

var (
	miningRSAOnce sync.Once
	miningRSAKey  *rsa.PrivateKey
)

func getDeterministicMiningRSAKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	miningRSAOnce.Do(func() {
		var secret [64]byte
		for i := range secret {
			secret[i] = byte(i + 1)
		}
		k, err := keygen.RSA(4096, secret[:])
		if err != nil {
			panic(err)
		}
		miningRSAKey = k
	})
	return miningRSAKey
}

func makeDeterministicRI(t testing.TB, seed [32]byte, caps, host, port string, netID uint8, published uint64) (foundation.NetworkDatabaseRouterInfo, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(bytes.NewReader(seed[:]))
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	identity := make([]byte, foundation.IdentityBaseLength+7)
	copy(identity[352:384], pub)
	identity[384] = byte(foundation.CertificateKey)
	identity[385], identity[386] = 0, 4
	identity[387], identity[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	identity[389], identity[390] = 0, byte(foundation.CryptoElGamal)

	addrOpts := make([]byte, 160)
	addrLen, err := foundation.MarshalMappingTo(addrOpts, []foundation.MappingEntry{
		{Key: []byte("host"), Value: []byte(host)},
		{Key: []byte("port"), Value: []byte(port)},
	})
	if err != nil {
		t.Fatalf("MarshalMappingTo addr: %v", err)
	}
	style := []byte("NTCP2")
	address := make([]byte, 0, 10+len(style)+addrLen)
	address = append(address, 4)
	address = append(address, make([]byte, 8)...)
	address = append(address, byte(len(style)))
	address = append(address, style...)
	address = append(address, addrOpts[:addrLen]...)

	opts := make([]byte, 128)
	optLen, err := foundation.MarshalMappingTo(opts, []foundation.MappingEntry{
		{Key: []byte("caps"), Value: []byte(caps)},
		{Key: []byte("netId"), Value: []byte(strconv.Itoa(int(netID)))},
	})
	if err != nil {
		t.Fatalf("MarshalMappingTo opts: %v", err)
	}
	unsigned := append(identity, make([]byte, 8)...)
	binary.BigEndian.PutUint64(unsigned[len(identity):], published)
	unsigned = append(unsigned, 1)
	unsigned = append(unsigned, address...)
	unsigned = append(unsigned, 0)
	unsigned = append(unsigned, opts[:optLen]...)
	wire := append(unsigned, ed25519.Sign(priv, unsigned)...)
	info, err := foundation.NetworkDatabaseParseRouterInfo(wire)
	if err != nil {
		t.Fatalf("NetworkDatabaseParseRouterInfo: %v", err)
	}
	return info, wire
}

// --- Bug-reproducing tests (intentionally failing) ---

// TestProbeTargetsRejectsZonedNonPublicIPv6Homun reproduces an SSRF-filter
// bypass in probe_targets.go:isProbeableAddr. Go's netip.Prefix.Contains
// returns false whenever ip.Zone() != "", so zoned IPv6 addresses inside
// nonPublicProbePrefixes (such as 64:ff9b::127.0.0.1%eth0, 64:ff9b:1::1%eth0,
// and fec0::1%eth0) bypass the denylist and are emitted by probeTargets.
func TestProbeTargetsRejectsZonedNonPublicIPv6Homun(t *testing.T) {
	bases := []string{
		"64:ff9b::127.0.0.1",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::1",
		"fec0::1",
	}
	zones := []string{"eth0", "lo0", "en0"}
	homun.Check(t, func(t *homun.T) {
		base := t.Draw("base", gen.ElementOf(bases))
		zone := t.Draw("zone", gen.ElementOf(zones))
		port := t.Draw("port", gen.UintRange(uint16(1), uint16(65535)))
		unzoned := netip.MustParseAddr(base)
		if isProbeableAddr(unzoned) {
			t.Fatalf("baseline unzoned %s unexpectedly probeable", base)
		}
		zoned := netip.MustParseAddr(base + "%" + zone)
		if isProbeableAddr(zoned) {
			t.FailureID("ssrf:zoned_ipv6_prefix_bypass")
			t.Fatalf("isProbeableAddr(%s) = true, want false", zoned)
		}
		var seed [32]byte
		seed[0] = 77
		info, _ := makeDeterministicRI(t.TB(), seed, "f", zoned.String(), strconv.Itoa(int(port)), 2, uint64(time.Now().UnixMilli()))
		contact := extractRouterAddresses(info)
		if len(contact.ipv4) != 0 || len(contact.ipv6) != 0 {
			t.Fatalf("extractRouterAddresses accepted zoned IPv6 %s (ipv4=%v ipv6=%v)", zoned, contact.ipv4, contact.ipv6)
		}
	}, homun.WithChecks(40))
}

// TestBuildSU3UsesI2PBase64EntryNamesHomun reproduces the filename encoding bug
// in packager.go:BuildSU3. BuildSU3 uses base64.RawURLEncoding (43 chars, '_'
// and no '=' padding) instead of foundation.EncodeI2PBase64 (44 chars, '~' and
// '=' padding), violating cmd/ivnp-reseed/README.md and golden vectors, and
// breaking round-tripping through admin.go:parseAdminRouterHash whenever a hash
// contains '_'.
func TestBuildSU3UsesI2PBase64EntryNamesHomun(t *testing.T) {
	priv := getDeterministicMiningRSAKey(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	homun.Check(t, func(t *homun.T) {
		rawHash := t.Draw("hash", gen.BytesN(foundation.HashLength))
		var h foundation.Hash
		copy(h[:], rawHash)
		peers := []PeerRecord{{Hash: h, Raw: []byte("dummy-ri")}}
		su3, err := BuildSU3(peers, "test@ivnp.network", priv, now)
		if err != nil {
			t.Fatalf("BuildSU3: %v", err)
		}
		zipStart := su3HeaderLen + int(su3[13]) + int(su3[15])
		zipLen := int(binary.BigEndian.Uint64(su3[16:24]))
		zr, err := zip.NewReader(bytes.NewReader(su3[zipStart:zipStart+zipLen]), int64(zipLen))
		if err != nil {
			t.Fatalf("zip.NewReader: %v", err)
		}
		if len(zr.File) != 1 {
			t.Fatalf("zip entry count = %d, want 1", len(zr.File))
		}
		gotName := zr.File[0].Name
		wantName := "routerInfo-" + foundation.EncodeI2PBase64(h[:]) + ".dat"
		if gotName != wantName {
			t.FailureID("packager:non_i2p_base64_zip_entry")
			t.Fatalf("ZIP entry name = %q, want %q", gotName, wantName)
		}
	}, homun.WithChecks(10))
}

// TestInspectSU3ArchiveUnboundedReadAndCountsInvalidHomun reproduces two issues
// in packager.go:InspectSU3Archive:
//  1. Unbounded io.ReadAll on ZIP entries matching routerInfo-*.dat (decompression bomb risk).
//  2. peerCount is incremented before validating that the entry is a parseable RouterInfo.
func TestInspectSU3ArchiveUnboundedReadAndCountsInvalidHomun(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		payloadSize := t.Draw("payload_kb", gen.IntRange(128, 256)) * 1024
		var zipBuf bytes.Buffer
		zw := zip.NewWriter(&zipBuf)
		w, err := zw.Create("routerInfo-not-a-valid-router.dat")
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		if _, err := w.Write(make([]byte, payloadSize)); err != nil {
			t.Fatalf("zip write: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("zip close: %v", err)
		}
		var su3 bytes.Buffer
		var hdr [su3HeaderLen]byte
		copy(hdr[:7], []byte{'I', '2', 'P', 's', 'u', '3', 0})
		hdr[13] = 16
		hdr[15] = 4
		binary.BigEndian.PutUint64(hdr[16:24], uint64(zipBuf.Len()))
		su3.Write(hdr[:])
		su3.WriteString("2026121912000000")
		su3.WriteString("test")
		su3.Write(zipBuf.Bytes())
		su3.Write(make([]byte, su3RSASignatureLen))

		peers, floods, err := InspectSU3Archive(su3.Bytes())
		if err == nil && peers != 0 {
			t.FailureID("packager:inspect_counts_oversize_invalid_entry")
			t.Fatalf("InspectSU3Archive accepted invalid %d-byte routerInfo entry as peerCount=%d floodfills=%d",
				payloadSize, peers, floods)
		}
	}, homun.WithChecks(10))
}

// TestRunRejectsOutOfRangeNetIDHomun reproduces silent uint8 truncation of the
// -netid CLI flag in main.go:run (lines 137, 205, 227, 250, 261, 396, 560).
// Passing -netid=259 truncates uint8(259) to 3, colliding with -dedicated-netids=3.
func TestRunRejectsOutOfRangeNetIDHomun(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		low := t.Draw("low_id", gen.IntRange(3, 20))
		mult := t.Draw("mult", gen.IntRange(1, 3))
		netID := low + 256*mult
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"-netid", strconv.Itoa(netID),
			"-dedicated-netids", strconv.Itoa(low),
			"-router-port", "-1",
			"-once", "-no-router",
			"-data-dir", t.TempDir(),
		}, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("run exit=%d, want 2; stderr=%s", code, stderr.String())
		}
		out := stderr.String()
		if !strings.Contains(out, "invalid -netid") {
			t.FailureID("cli:netid_uint8_truncation")
			t.Fatalf("run accepted out-of-range -netid=%d (truncated to %d); stderr=%q", netID, uint8(netID), out)
		}
	}, homun.WithChecks(15))
}

// TestPeerStoreLoadFromFileNullElementNoPanicHomun reproduces a nil-pointer
// dereference panic in store.go:LoadFromFile (line 769) when a persisted JSON
// peer cache contains a null array entry such as "[null]".
func TestPeerStoreLoadFromFileNullElementNoPanicHomun(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		prefixNulls := t.Draw("null_count", gen.IntRange(1, 3))
		elems := make([]string, prefixNulls)
		for i := range elems {
			elems[i] = "null"
		}
		p := filepath.Join(t.TempDir(), "peers.json")
		if err := os.WriteFile(p, []byte("["+strings.Join(elems, ",")+"]"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		store := NewPeerStore()
		var recovered any
		var err error
		func() {
			defer func() { recovered = recover() }()
			err = store.LoadFromFile(p)
		}()
		if recovered != nil {
			t.FailureID("store:load_json_null_panic")
			t.Fatalf("LoadFromFile panicked on %d null entry(ies): %v", prefixNulls, recovered)
		}
		_ = err
	}, homun.WithChecks(10))
}

// TestGeneratePrefixTargetQuadrantsDisjointHomun reproduces a bitmask bug in
// crawler.go:generatePrefixTarget. TreeExplore passes 4-way quadrant prefixes
// {0x00, 0x40, 0x80, 0xC0}, but generatePrefixTarget uses "|= subBranch" (and
// "&^= 0x80" when 0) instead of "(target[1] & 0x3f) | subBranch", so quadrants
// 0x00, 0x40, and 0x80 leak into neighboring quadrants ~50% of the time.
func TestGeneratePrefixTargetQuadrantsDisjointHomun(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		prefix := t.Draw("prefix", gen.Byte())
		quad := t.Draw("quadrant", gen.OneOf(byte(0x00), byte(0x40), byte(0x80), byte(0xC0)))
		// Sample 128 draws so the production crypto/rand call fails deterministically
		// on replay for quadrants 0x00, 0x40, and 0x80 (false-pass probability 2^-128).
		for range 128 {
			target := generatePrefixTarget(prefix, 0xC0, quad)
			if target[0] != prefix {
				t.Fatalf("target[0] = %#x, want %#x", target[0], prefix)
			}
			if got := target[1] & 0xC0; got != quad {
				t.FailureID("crawler:quadrant_mask_overlap")
				t.Fatalf("generatePrefixTarget(%#02x, 0xC0, %#02x): top2=%#02x, want %#02x",
					prefix, quad, got, quad)
			}
		}
		// Verify 2-way (0x80) and 1-way (0x00) branches preserve unconstrained bits.
		var sawBit6Set, sawBit7Set bool
		for range 128 {
			if generatePrefixTarget(prefix, 0x80, 0x00)[1]&0x40 != 0 {
				sawBit6Set = true
			}
			if generatePrefixTarget(prefix, 0x00, 0x00)[1]&0x80 != 0 {
				sawBit7Set = true
			}
		}
		if !sawBit6Set || !sawBit7Set {
			t.Fatalf("unconstrained sub-branch bits collapsed (sawBit6Set=%t sawBit7Set=%t)", sawBit6Set, sawBit7Set)
		}
	}, homun.WithChecks(60))
}

func TestIsProbeableAddrRejectsZonedMappedAndTransitionPrefixes(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"::ffff:8.8.8.8%eth0",
		"64:ff9b::127.0.0.1%eth0",
		"::127.0.0.1",
		"100::1",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"2002:a9fe:a9fe::1",
	} {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if isProbeableAddr(ip) {
			t.Fatalf("isProbeableAddr(%q) = true, want false", raw)
		}
	}
}

func TestExtractRouterAddressesUnmapsIPv4AndRejectsZoned(t *testing.T) {
	t.Parallel()
	info, _ := buildSignedTestRouterInfo(t, 2, "NTCP2", "::ffff:203.0.113.5", 12345, nil)
	contact := extractRouterAddresses(info)
	if len(contact.ipv4) != 1 || contact.ipv4[0] != netip.MustParseAddr("203.0.113.5") || len(contact.ipv6) != 0 {
		t.Fatalf("expected unmapped IPv4 contact, got ipv4=%v ipv6=%v", contact.ipv4, contact.ipv6)
	}
	zoned, _ := buildSignedTestRouterInfo(t, 2, "NTCP2", "::ffff:203.0.113.5%eth0", 12345, nil)
	contactZoned := extractRouterAddresses(zoned)
	if len(contactZoned.ipv4) != 0 || len(contactZoned.ipv6) != 0 {
		t.Fatalf("expected zoned address rejected, got ipv4=%v ipv6=%v", contactZoned.ipv4, contactZoned.ipv6)
	}
}

// --- Non-bug passing hardening tests ---

func TestSelectorCoverageOracleAndInvariantsHomun(t *testing.T) {
	// Differential oracle for coverageGapLZHashes against O(K^2) brute force.
	homun.CheckDiff(t, homun.DiffSpec[[]foundation.Hash, int]{
		Gen: gen.SliceOf(
			gen.BytesN(foundation.HashLength).Map(func(b []byte) foundation.Hash {
				var h foundation.Hash
				copy(h[:], b)
				return h
			}),
			0, 24,
		),
		Clone: slices.Clone[[]foundation.Hash],
		Candidate: func(xs []foundation.Hash) (int, error) {
			return coverageGapLZHashes(xs), nil
		},
		Reference: func(xs []foundation.Hash) (int, error) {
			if len(xs) < 2 {
				return foundation.HashLength * 8, nil
			}
			gap := foundation.HashLength * 8
			for i := range xs {
				best := -1
				for j := range xs {
					if i == j {
						continue
					}
					if lz := leadingZerosXOR(xs[i], xs[j]); lz > best {
						best = lz
					}
				}
				if best < gap {
					gap = best
				}
			}
			return gap, nil
		},
		Equal: func(a, b int) bool { return a == b },
	}, homun.WithPropID("selector_coverage_gap_diff"), homun.WithChecks(200))

	// Selector permutation determinism, subnet uniqueness, and bucket stratification.
	now := time.Now()
	homun.Check(t, func(t *homun.T) {
		n := t.Draw("n", gen.IntRange(0, 28))
		target := t.Draw("target", gen.IntRange(1, 20))
		peers := make([]PeerRecord, n)
		for i := range n {
			var h foundation.Hash
			h[0] = t.Draw("b0", gen.Byte())
			h[1] = byte(i)
			h[31] = byte(i*37 + 1)
			oct1 := t.Draw("oct1", gen.IntRange(1, 6))
			oct2 := t.Draw("oct2", gen.IntRange(1, 4))
			ip := netip.AddrFrom4([4]byte{byte(45 + oct1), byte(oct2), 1, byte(i + 1)})
			isFF := t.Draw("ff", gen.Bool())
			peers[i] = PeerRecord{
				Hash:        h,
				Raw:         []byte{1},
				PublishedAt: now.Add(-10 * time.Minute),
				IsFloodfill: isFF,
				IPv4:        []netip.Addr{ip},
				Ports:       []uint16{12345},
				TCPPorts:    []uint16{12345},
				HasNTCP2:    true,
				Stats: PeerStats{
					FirstSeen:     now.Add(-48 * time.Hour),
					LastSeen:      now,
					TotalProbes:   10,
					SuccessProbes: 10,
					WinProbes:     10,
					WinSuccess:    10,
					IsReachable:   true,
					EWMARTT:       time.Duration(t.Draw("rtt_ms", gen.IntRange(10, 400))) * time.Millisecond,
				},
				Score: float64(t.Draw("score", gen.IntRange(1, 100))),
			}
		}
		perm := t.Draw("perm", gen.Permutation(peers))
		cfg := DefaultSelectorConfig()
		cfg.TargetCount = target
		selA, statsA := SelectDiversePeersWithStats(peers, cfg)
		selB, statsB := SelectDiversePeersWithStats(perm, cfg)

		if len(selA) != len(selB) || statsA != statsB {
			t.Fatalf("selector not permutation-invariant: len %d vs %d, stats %+v vs %+v",
				len(selA), len(selB), statsA, statsB)
		}
		if len(selA) > target {
			t.Fatalf("selected %d > target %d", len(selA), target)
		}
		seen16 := make(map[[2]byte]struct{}, len(selA))
		for i := range selA {
			if selA[i].Hash != selB[i].Hash {
				t.Fatalf("order mismatch at %d: %x vs %x", i, selA[i].Hash[:4], selB[i].Hash[:4])
			}
			for _, ip := range selA[i].IPv4 {
				sub := IPv4Subnet16(ip)
				if _, dup := seen16[sub]; dup {
					t.Fatalf("duplicate IPv4 /16 subnet %v selected", sub)
				}
				seen16[sub] = struct{}{}
			}
		}
		// Verify bucket stratification: first pass visits distinct Hash[0] buckets.
		totalBuckets := make(map[byte]bool, len(selA))
		for _, p := range selA {
			totalBuckets[p.Hash[0]] = true
		}
		firstBuckets := make(map[byte]bool, len(totalBuckets))
		for i := range min(len(totalBuckets), len(selA)) {
			if firstBuckets[selA[i].Hash[0]] {
				t.Fatalf("bucket %#x repeated at index %d before all %d buckets appeared",
					selA[i].Hash[0], i, len(totalBuckets))
			}
			firstBuckets[selA[i].Hash[0]] = true
		}
	}, homun.WithPropID("selector_permutation_and_diversity"), homun.WithChecks(120), homun.WithSwarm())
}

type peerStoreModel struct {
	local   foundation.Hash
	members map[foundation.Hash]bool
}

func (m peerStoreModel) clone() peerStoreModel {
	cp := make(map[foundation.Hash]bool, len(m.members))
	for k, v := range m.members {
		cp[k] = v
	}
	return peerStoreModel{local: m.local, members: cp}
}

func TestPeerStoreStatefulContentionHomun(t *testing.T) {
	const numPeers = 8
	baseNow := uint64(time.Now().UnixMilli())
	seeds := make([][32]byte, numPeers)
	for i := range numPeers {
		seeds[i][0] = byte(i + 1)
		seeds[i][31] = byte(i*19 + 7)
	}
	precomp := make(map[string]struct {
		info foundation.NetworkDatabaseRouterInfo
		raw  []byte
	})
	for idx := range numPeers {
		for subIdx := range 4 {
			for pubStep := range 6 {
				key := fmt.Sprintf("%d:%d:%d", idx, subIdx, pubStep)
				host := fmt.Sprintf("45.%d.1.%d", 10+subIdx, idx+1)
				info, raw := makeDeterministicRI(t, seeds[idx], "f", host, "12345", 2, baseNow+uint64(pubStep*1000))
				precomp[key] = struct {
					info foundation.NetworkDatabaseRouterInfo
					raw  []byte
				}{info: info, raw: raw}
			}
		}
	}
	getRI := func(idx, subIdx, pubStep int) (foundation.NetworkDatabaseRouterInfo, []byte) {
		key := fmt.Sprintf("%d:%d:%d", idx, subIdx, pubStep)
		cached := precomp[key]
		return cached.info, cached.raw
	}

	type peerKey struct {
		idx int
		sub int
		pub int
	}
	cfg := stateful.Config[*PeerStore, peerStoreModel]{
		MaxSteps: 40,
		NewSUT: func() *PeerStore {
			s := NewPeerStoreForNetwork(2)
			s.mu.Lock()
			s.maxPeers = 6
			s.mu.Unlock()
			return s
		},
		NewModel: func() peerStoreModel {
			return peerStoreModel{members: make(map[foundation.Hash]bool)}
		},
		CheckInvariant: func(s *PeerStore, _ peerStoreModel) error {
			s.mu.RLock()
			defer s.mu.RUnlock()
			if len(s.peers) > s.maxPeers {
				return fmt.Errorf("store len %d > maxPeers %d", len(s.peers), s.maxPeers)
			}
			if s.localHash != (foundation.Hash{}) {
				if _, ok := s.peers[s.localHash]; ok {
					return fmt.Errorf("localHash present in store")
				}
			}
			// Every indexed hash in bySubnet16 must exist in peers with that /16.
			for sub, b := range s.bySubnet16 {
				if !b.hasPrimary {
					return fmt.Errorf("empty subnet bucket %v retained in map", sub)
				}
				check := func(h foundation.Hash) error {
					rec, ok := s.peers[h]
					if !ok {
						return fmt.Errorf("dangling hash %x in subnet bucket %v", h[:4], sub)
					}
					for _, ip := range rec.IPv4 {
						if ip.Is4() && IPv4Subnet16(ip) == sub {
							return nil
						}
					}
					return fmt.Errorf("hash %x in subnet bucket %v lacks matching IPv4", h[:4], sub)
				}
				if err := check(b.primary); err != nil {
					return err
				}
				for _, h := range b.extra {
					if err := check(h); err != nil {
						return err
					}
				}
			}
			// Every peer IPv4 /16 must be indexed in bySubnet16.
			for h, rec := range s.peers {
				for _, ip := range rec.IPv4 {
					if !ip.Is4() {
						continue
					}
					sub := IPv4Subnet16(ip)
					b := s.bySubnet16[sub]
					if !b.hasPrimary || (b.primary != h && !slices.Contains(b.extra, h)) {
						return fmt.Errorf("peer %x IP %v missing from bySubnet16[%v]", h[:4], ip, sub)
					}
				}
			}
			return nil
		},
		Actions: []stateful.ActionSpec[*PeerStore, peerStoreModel]{
			stateful.StaticRule("add_or_update", 5,
				homun.Custom(func(src *homun.Source) peerKey {
					return peerKey{
						idx: src.Draw(gen.IntRange(0, numPeers-1)),
						sub: src.Draw(gen.IntRange(0, 3)),
						pub: src.Draw(gen.IntRange(0, 5)),
					}
				}),
				func(s *PeerStore, k peerKey) bool {
					info, raw := getRI(k.idx, k.sub, k.pub)
					_, ok := s.AddOrUpdateWithSeen(info, raw, baseNow+uint64(k.pub*1000))
					return ok
				},
				func(_ *peerStoreModel, _ peerKey, _ bool) error { return nil },
			),
			stateful.StaticRule("record_probe", 4,
				gen.Pair(gen.IntRange(0, numPeers-1), gen.Bool()),
				func(s *PeerStore, p gen.Tuple2[int, bool]) int {
					info, _ := getRI(p.First, 0, 0)
					s.RecordProbeResult(info.Hash(), p.Second, 50*time.Millisecond)
					return s.ReachableCount()
				},
				func(_ *peerStoreModel, _ gen.Tuple2[int, bool], _ int) error { return nil },
			),
			stateful.NoArgRule("prune_redundant", 2,
				func(s *PeerStore) int { return s.PruneRedundant() },
				func(_ *peerStoreModel, _ int) error { return nil },
			),
			stateful.NoArgRule("prune_stale", 2,
				func(s *PeerStore) int { return s.PruneStale(12 * time.Hour) },
				func(_ *peerStoreModel, _ int) error { return nil },
			),
			stateful.StaticRule("set_local_hash", 1,
				gen.IntRange(0, numPeers-1),
				func(s *PeerStore, idx int) foundation.Hash {
					info, _ := getRI(idx, 0, 0)
					s.SetLocalHash(info.Hash())
					return info.Hash()
				},
				func(m *peerStoreModel, _ int, h foundation.Hash) error {
					m.local = h
					return nil
				},
			),
		},
	}
	homun.Check(t, stateful.Property(cfg), homun.WithChecks(80), homun.WithWorkers(1))
}

func TestPeerStoreParallelRaceFreeHomun(t *testing.T) {
	baseNow := uint64(time.Now().UnixMilli())
	const n = 4
	infos := make([]foundation.NetworkDatabaseRouterInfo, n)
	raws := make([][]byte, n)
	for i := range n {
		var seed [32]byte
		seed[0] = byte(i + 50)
		infos[i], raws[i] = makeDeterministicRI(t, seed, "f", fmt.Sprintf("45.%d.1.1", 20+i), "12345", 2, baseNow)
	}
	cfg := stateful.ParallelConfig[*PeerStore, struct{}]{
		Config: stateful.Config[*PeerStore, struct{}]{
			NewSUT:   func() *PeerStore { return NewPeerStoreForNetwork(2) },
			NewModel: func() struct{} { return struct{}{} },
			Actions: []stateful.ActionSpec[*PeerStore, struct{}]{
				stateful.StaticRule("add", 4, gen.IntRange(0, n-1),
					func(s *PeerStore, i int) bool {
						_, ok := s.AddOrUpdate(infos[i], raws[i])
						return ok
					},
					func(_ *struct{}, _ int, _ bool) error { return nil },
				),
				stateful.StaticRule("probe", 4, gen.Pair(gen.IntRange(0, n-1), gen.Bool()),
					func(s *PeerStore, p gen.Tuple2[int, bool]) bool {
						s.RecordProbeResult(infos[p.First].Hash(), p.Second, 40*time.Millisecond)
						return true
					},
					func(_ *struct{}, _ gen.Tuple2[int, bool], _ bool) error { return nil },
				),
				stateful.NoArgRule("snapshot_len", 2,
					func(s *PeerStore) bool { return len(s.Snapshot()) >= 0 },
					func(_ *struct{}, _ bool) error { return nil },
				),
			},
		},
		Workers:          3,
		MaxPrefixSteps:   2,
		MaxParallelSteps: 4,
		ParallelRetries:  3,
		CloneModel:       func(_ struct{}) struct{} { return struct{}{} },
		EqualModel:       func(_, _ struct{}) bool { return true },
		HashModel:        func(_ struct{}) uint64 { return 0 },
	}
	stateful.RunParallel(t, cfg, homun.WithChecks(40), homun.WithWorkers(1))
}

func TestPeerStorePersistenceSimDiskCrashAndTamperHomun(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		dir := t.TempDir()
		store := NewPeerStoreForNetwork(2)
		now := uint64(time.Now().UnixMilli())
		var seedA, seedB [32]byte
		seedA[0], seedB[0] = 1, 2
		infoA, rawA := makeDeterministicRI(t.TB(), seedA, "f", "45.1.1.1", "12345", 2, now)
		infoB, rawB := makeDeterministicRI(t.TB(), seedB, "f", "45.2.1.1", "12345", 2, now)

		peersPath := filepath.Join(dir, "peers.json")
		store.AddOrUpdate(infoA, rawA)
		if err := store.SaveToFile(peersPath); err != nil {
			t.Fatalf("SaveToFile (1 peer): %v", err)
		}
		reloaded1 := NewPeerStoreForNetwork(2)
		if err := reloaded1.LoadFromFile(peersPath); err != nil {
			t.Fatalf("LoadFromFile (1 peer): %v", err)
		}
		if reloaded1.Len() != 1 {
			t.Fatalf("LoadFromFile (1 peer) len=%d, want 1", reloaded1.Len())
		}

		store.AddOrUpdate(infoB, rawB)
		store.RecordProbeResult(infoB.Hash(), true, 30*time.Millisecond)
		if err := store.SaveToFile(peersPath); err != nil {
			t.Fatalf("SaveToFile (2 peers): %v", err)
		}
		reloaded2 := NewPeerStoreForNetwork(2)
		if err := reloaded2.LoadFromFile(peersPath); err != nil {
			t.Fatalf("LoadFromFile (2 peers): %v", err)
		}
		if reloaded2.Len() != 2 {
			t.Fatalf("LoadFromFile (2 peers) len=%d, want 2", reloaded2.Len())
		}

		newBytes, err := os.ReadFile(peersPath)
		if err != nil {
			t.Fatalf("read saved peers.json: %v", err)
		}

		// Truncated JSON must always return an error cleanly.
		cut := t.Draw("cut", gen.IntRange(1, len(newBytes)-1))
		truncPath := filepath.Join(dir, "trunc.json")
		if err := os.WriteFile(truncPath, newBytes[:cut], 0o600); err != nil {
			t.Fatalf("write trunc: %v", err)
		}
		reloaded := NewPeerStoreForNetwork(2)
		if err := reloaded.LoadFromFile(truncPath); err == nil {
			t.Fatalf("LoadFromFile accepted truncated JSON len=%d/%d", cut, len(newBytes))
		}
	}, homun.WithChecks(40))
}

func TestReseedServerAndAdminPipeHTTPHomun(t *testing.T) {
	store := NewPeerStoreForNetwork(2)
	srv := NewReseedServer(ServerConfig{
		NetworkID:     2,
		CacheDuration: 10 * time.Minute,
		SignerID:      "reseed@ivnp.network",
	}, store)
	primaryData := []byte("primary-su3-payload")
	srv.UpdatePackage(ReseedPackage{
		GeneratedAt: time.Now(),
		SU3Data:     primaryData,
		ETag:        `"abc123"`,
		PeerCount:   1,
	})
	dedData := []byte("dedicated-105-payload")
	if err := srv.RegisterDedicatedPackage(105, ReseedPackage{
		GeneratedAt: time.Now(),
		SU3Data:     dedData,
		ETag:        `"def456"`,
		PeerCount:   1,
	}); err != nil {
		t.Fatalf("RegisterDedicatedPackage: %v", err)
	}
	adminToken := "0123456789abcdef-secret"
	adminSrv, err := NewReseedAdminServer(ReseedAdminConfig{
		ListenAddress: "0.0.0.0:8081",
		BearerToken:   adminToken,
		PrimaryNetID:  2,
		PrimaryStore:  store,
	})
	if err != nil {
		t.Fatalf("NewReseedAdminServer: %v", err)
	}

	homun.Check(t, func(t *homun.T) {
		homun.SyncTest(t, func(t *homun.T) {
			t.Choose("endpoint",
				homun.Case("public_su3_and_etag", func(t *homun.T) {
					pipe := sim.NewPipeHTTP(srv)
					defer pipe.Close()
					client := pipe.Client()
					req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://reseed/i2pseeds.su3", nil)
					inm := t.Draw("inm", gen.OneOf("", `"abc123"`, `W/"abc123"`, "*", `"other"`))
					if inm != "" {
						req.Header.Set("If-None-Match", inm)
					}
					resp, err := client.Do(req)
					if err != nil {
						t.Fatalf("GET /i2pseeds.su3: %v", err)
					}
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					wantNotMod := inm == `"abc123"` || inm == `W/"abc123"` || inm == "*"
					if wantNotMod && resp.StatusCode != http.StatusNotModified {
						t.Fatalf("inm=%q status=%d, want 304", inm, resp.StatusCode)
					}
					if !wantNotMod && (resp.StatusCode != http.StatusOK || !bytes.Equal(body, primaryData)) {
						t.Fatalf("inm=%q status=%d body=%q", inm, resp.StatusCode, body)
					}
				}),
				homun.Case("dedicated_netid_isolation", func(t *homun.T) {
					pipe := sim.NewPipeHTTP(srv)
					defer pipe.Close()
					client := pipe.Client()
					netID := t.Draw("netid", gen.OneOf("0", "2", "99", "105", "256", "abc"))
					path := t.Draw("path", gen.OneOf("/i2pseeds.su3?netid="+netID, "/net/"+netID+"/i2pseeds.su3"))
					resp, err := client.Get("http://reseed" + path)
					if err != nil {
						t.Fatalf("GET %s: %v", path, err)
					}
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					expectOK := netID == "105" || (netID == "2" && strings.HasPrefix(path, "/i2pseeds.su3"))
					dedMismatch := netID == "105" && !bytes.Equal(body, dedData)
					if expectOK && (resp.StatusCode != http.StatusOK || dedMismatch) {
						t.Fatalf("path=%s status=%d", path, resp.StatusCode)
					}
					if !expectOK && resp.StatusCode != http.StatusBadRequest {
						t.Fatalf("path=%s status=%d, want 400", path, resp.StatusCode)
					}
				}),
				homun.Case("admin_bearer_auth", func(t *homun.T) {
					pipe := sim.NewPipeHTTP(adminSrv)
					defer pipe.Close()
					client := pipe.Client()
					auth := t.Draw("auth", gen.OneOf("", "Basic abc", "Bearer wrong", "Bearer  "+adminToken, "Bearer "+adminToken))
					req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://admin/admin/peers", nil)
					if auth != "" {
						req.Header.Set("Authorization", auth)
					}
					resp, err := client.Do(req)
					if err != nil {
						t.Fatalf("GET /admin/peers: %v", err)
					}
					_, _ = io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					wantOK := auth == "Bearer "+adminToken
					if wantOK && resp.StatusCode != http.StatusOK {
						t.Fatalf("valid token got status %d", resp.StatusCode)
					}
					if !wantOK && resp.StatusCode != http.StatusUnauthorized {
						t.Fatalf("auth=%q got status %d, want 401", auth, resp.StatusCode)
					}
				}),
			)
		})
	}, homun.WithChecks(60), homun.WithStrictCoverage(), homun.WithWorkers(1))
}

func TestParsersAndValidatorsHomun(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	homun.Check(t, func(t *homun.T) {
		t.Choose("target",
			homun.Case("dedicated_netids_parser", func(t *homun.T) {
				primary := uint8(t.Draw("primary", gen.OneOf(2, 105)))
				ids := t.Draw("ids", gen.SliceOf(gen.IntRange(-1, 260), 0, 6))
				parts := make([]string, len(ids))
				for i, v := range ids {
					parts[i] = strconv.Itoa(v)
				}
				got, err := parseDedicatedNetIDs(strings.Join(parts, ","), primary)
				hasBad := false
				for _, v := range ids {
					if v <= 0 || v > 255 || v == 2 || uint8(v) == primary {
						hasBad = true
					}
				}
				if hasBad && err == nil {
					t.Fatalf("parseDedicatedNetIDs(%v, %d) unexpectedly succeeded: %v", ids, primary, got)
				}
				if !hasBad && err != nil {
					t.Fatalf("parseDedicatedNetIDs(%v, %d) failed: %v", ids, primary, err)
				}
				if !hasBad && !slices.IsSorted(got) {
					t.Fatalf("parseDedicatedNetIDs output not sorted: %v", got)
				}
			}),
			homun.Case("net_options_policy", func(t *homun.T) {
				tok := t.Draw("tok", gen.OneOf("ntcp2", "ssu2", "vtls", "vquic", "bogus"))
				targetID := t.Draw("tid", gen.OneOf(uint8(2), uint8(105)))
				_, err := parseNetworkTransportPolicies(
					[]uint8{2, 105},
					rawNetTransportFlags{DisableTransports: fmt.Sprintf("%d:%s", targetID, tok)},
					nil,
				)
				wantErr := tok == "bogus" || (targetID == 2 && (tok == "vtls" || tok == "vquic"))
				if wantErr && err == nil {
					t.Fatalf("expected error for %d:%s", targetID, tok)
				}
				if !wantErr && err != nil {
					t.Fatalf("unexpected error for %d:%s: %v", targetID, tok, err)
				}
			}),
			homun.Case("admin_policy_bounds", func(t *homun.T) {
				addr := t.Draw("addr", gen.OneOf("127.0.0.1:8081", "[::1]:8081", "localhost:8081", "0.0.0.0:8081", "badaddr"))
				tokLen := t.Draw("tok_len", gen.IntRange(0, 20))
				tok := strings.Repeat("a", tokLen)
				_, _, err := validateReseedAdminPolicy(addr, tok)
				isLoop := addr == "127.0.0.1:8081" || addr == "[::1]:8081" || addr == "localhost:8081"
				isValidNonLoop := addr == "0.0.0.0:8081" && tokLen >= minReseedAdminTokenLen
				if addr == "badaddr" && !errors.Is(err, errAdminInvalidAddr) {
					t.Fatalf("badaddr err=%v", err)
				}
				if addr == "0.0.0.0:8081" && tokLen < minReseedAdminTokenLen && !errors.Is(err, errAdminTokenRequired) {
					t.Fatalf("non-loopback short token err=%v", err)
				}
				if (isLoop || isValidNonLoop) && err != nil {
					t.Fatalf("valid (%s, len=%d) err=%v", addr, tokLen, err)
				}
			}),
			homun.Case("advertise_and_seed_kdf", func(t *homun.T) {
				host := t.Draw("host", gen.OneOf("", "1.2.3.4", "example.com", "-bad.com", "a..b"))
				advPort := t.Draw("adv_port", gen.OneOf(0, -1, 443, 65536))
				rPort := t.Draw("r_port", gen.OneOf(0, 9000))
				_, _, _ = resolveAdvertisedEndpoint(host, advPort, rPort, logger)

				rawKDF := t.Draw("kdf", gen.OneOf("", "hkdf-sha512", "argon2id-v2", "pbkdf2"))
				_, err := parseSeedKDF(rawKDF)
				if (rawKDF == "pbkdf2") != (err != nil) {
					t.Fatalf("parseSeedKDF(%q) err=%v", rawKDF, err)
				}
				_ = rngSmoke(t.Draw("rng_seed", gen.Uint64()))
			}),
		)
	}, homun.WithChecks(120), homun.WithSwarm(), homun.WithStrictCoverage())
}

func rngSmoke(seed uint64) uint64 {
	return rand.New(rand.NewPCG(seed, seed^1)).Uint64()
}
