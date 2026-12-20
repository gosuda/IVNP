package veil

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestDefaultSNIDatabaseInvariants(t *testing.T) {
	db := DefaultSNIDatabase()
	if len(db) < 40 {
		t.Fatalf("DefaultSNIDatabase len = %d, want >= 40 expanded entries", len(db))
	}
	seen := make(map[string]bool, len(db))
	var classesSeen SNIClassMask
	var hasMITMBypass, hasVendorBucket, hasQUIC, hasServerPQ bool
	for i, profile := range db {
		if profile.SlotID != uint16(i) {
			t.Fatalf("entry %d (%q) SlotID = %d, want contiguous append-only index %d", i, profile.Host, profile.SlotID, i)
		}
		if profile.AddedInVersion == 0 || profile.AddedInVersion > SNIDBVersion {
			t.Fatalf("entry %q invalid AddedInVersion=%d", profile.Host, profile.AddedInVersion)
		}
		hasIdentity := profile.Host != "" && profile.FallbackAddr != "" && len(profile.ALPN) > 0
		hasPolicy := profile.Weight > 0 && profile.Class != 0 && profile.Provider != 0
		if !hasIdentity || !hasPolicy {
			t.Fatalf("incomplete SNI profile: %+v", profile)
		}
		if seen[profile.Host] {
			t.Fatalf("duplicate SNI host %q", profile.Host)
		}
		seen[profile.Host] = true
		classesSeen |= profile.Class
		hasMITMBypass = hasMITMBypass || profile.LikelyBypassMITM()
		hasVendorBucket = hasVendorBucket || (profile.Flags&FlagVendorReadOnlyBucket != 0)
		hasQUIC = hasQUIC || profile.SupportsQUIC()
		hasServerPQ = hasServerPQ || profile.SupportsServerPQ()
		byHost, ok := LookupSNIProfile(profile.Host)
		if !ok || byHost.SlotID != profile.SlotID {
			t.Fatalf("LookupSNIProfile(%q) mismatch: ok=%t got=%+v", profile.Host, ok, byHost)
		}
		bySlot, ok := LookupSNISlot(profile.SlotID)
		if !ok || bySlot.Host != profile.Host {
			t.Fatalf("LookupSNISlot(%d) mismatch: ok=%t got=%+v", profile.SlotID, ok, bySlot)
		}
	}
	if classesSeen != ClassAll || !hasMITMBypass || !hasVendorBucket || !hasQUIC || !hasServerPQ {
		t.Fatalf("missing expected coverage: classes=0x%x mitm=%t vendorBucket=%t quic=%t serverPQ=%t",
			classesSeen, hasMITMBypass, hasVendorBucket, hasQUIC, hasServerPQ)
	}
}

func TestDefaultSNIDatabaseV2CohortsAndDeprecations(t *testing.T) {
	db := DefaultSNIDatabase()
	type cohortSignature struct {
		class    SNIClassMask
		provider SNIProviderMask
		tcp      bool
		quic     bool
		serverPQ bool
	}
	activeCohorts := make(map[string]cohortSignature, len(db))
	for _, profile := range db {
		depFlag := profile.Flags&FlagDeprecated != 0
		depVer := profile.DeprecatedInVersion != 0
		if depFlag != depVer {
			t.Fatalf("entry %q deprecation metadata mismatch: FlagDeprecated=%t DeprecatedInVersion=%d",
				profile.Host, depFlag, profile.DeprecatedInVersion)
		}
		if depVer && profile.DeprecatedInVersion <= profile.AddedInVersion {
			t.Fatalf("entry %q DeprecatedInVersion=%d <= AddedInVersion=%d",
				profile.Host, profile.DeprecatedInVersion, profile.AddedInVersion)
		}
		if profile.SupportsQUIC() && !profile.SupportsTCP() {
			t.Fatalf("entry %q sets FlagQUIC without FlagTCP", profile.Host)
		}
		if depFlag && profile.SupportsServerPQ() {
			t.Fatalf("deprecated entry %q must not set FlagServerPQ", profile.Host)
		}
		if !profile.ActiveInVersion(SNIDBVersion) {
			continue
		}
		sig := cohortSignature{
			class:    profile.Class,
			provider: profile.Provider,
			tcp:      profile.SupportsTCP(),
			quic:     profile.SupportsQUIC(),
			serverPQ: profile.SupportsServerPQ(),
		}
		if prev, exists := activeCohorts[profile.Cohort]; exists && prev != sig {
			t.Fatalf("active cohort %q mixes mismatched profile attributes: prev=%+v cur=%+v (%s)",
				profile.Cohort, prev, sig, profile.Host)
		}
		activeCohorts[profile.Cohort] = sig
	}
	// Verify retired v1 slots preserve legacy transport bits and ActiveInVersion semantics.
	for _, retired := range []struct {
		slot     uint16
		wantQUIC bool
	}{
		{slot: 1, wantQUIC: false},
		{slot: 9, wantQUIC: false},
		{slot: 12, wantQUIC: true},
		{slot: 30, wantQUIC: true},
		{slot: 39, wantQUIC: true},
	} {
		p, ok := LookupSNISlot(retired.slot)
		if !ok {
			t.Fatalf("retired slot %d missing", retired.slot)
		}
		if !p.ActiveInVersion(1) || p.ActiveInVersion(2) || p.ActiveInVersion(0) {
			t.Fatalf("slot %d (%s) ActiveInVersion(1,2,0)=(%t,%t,%t), want (true,false,false)",
				retired.slot, p.Host, p.ActiveInVersion(1), p.ActiveInVersion(2), p.ActiveInVersion(0))
		}
		if p.SupportsQUIC() != retired.wantQUIC {
			t.Fatalf("retired slot %d (%s) FlagQUIC=%t, want %t preserved for v1 fallback",
				retired.slot, p.Host, p.SupportsQUIC(), retired.wantQUIC)
		}
	}
}

func TestSNICatalogV2AutoPinDistributionAndBackwardCompat(t *testing.T) {
	// 1. 1000-seed AutoPinServerPolicy distribution over VQUIC & VTLS:
	// PQ-first, single cohort/provider per relay, no single domain > 13%.
	for _, kind := range []TransportKind{TransportVQUIC, TransportVTLS} {
		cohortHits := make(map[string]int)
		providerHits := make(map[SNIProviderMask]int)
		const seeds = 1000
		for i := range seeds {
			var seed [32]byte
			binary.BigEndian.PutUint32(seed[:4], uint32(i+1))
			policy := AutoPinServerPolicy(seed, kind, 0)
			if policy.DBVersion != SNIDBVersion || policy.Slots.Count() == 0 || policy.Slots.Count() > 4 {
				t.Fatalf("%s seed %d invalid policy: %+v", kind, i, policy)
			}
			var cohort string
			var provider SNIProviderMask
			fallbackMatched := false
			for slot := range uint16(MaxSNISlots) {
				if !policy.Slots.Has(slot) {
					continue
				}
				p, ok := LookupSNISlot(slot)
				if !ok || !p.ActiveInVersion(SNIDBVersion) || !p.MatchesTransport(kind) || !p.SupportsServerPQ() {
					t.Fatalf("%s seed %d pinned non-active/non-PQ slot %d: %+v", kind, i, slot, p)
				}
				if p.Class != policy.Classes {
					t.Fatalf("%s seed %d slot %d class %#x != policy class %#x", kind, i, slot, p.Class, policy.Classes)
				}
				if cohort == "" {
					cohort = p.Cohort
					provider = p.Provider
				} else if p.Cohort != cohort || p.Provider != provider {
					t.Fatalf("%s seed %d mixed cohorts/providers: (%q,%#x) vs (%q,%#x)",
						kind, i, cohort, provider, p.Cohort, p.Provider)
				}
				if p.FallbackAddr == policy.FallbackAddr {
					fallbackMatched = true
				}
			}
			if !fallbackMatched {
				t.Fatalf("%s seed %d FallbackAddr %q not from pinned cohort %q", kind, i, policy.FallbackAddr, cohort)
			}
			cohortHits[cohort]++
			providerHits[provider]++
		}
		for cohort, count := range cohortHits {
			if count > 130 {
				t.Fatalf("%s cohort %q over-concentrated: %d/%d (>13%%)", kind, cohort, count, seeds)
			}
		}
		for prov, count := range providerHits {
			if count > 260 {
				t.Fatalf("%s provider %#x over-concentrated: %d/%d (>26%%)", kind, prov, count, seeds)
			}
		}
	}

	// 2. 4-tier fallback: denying every PQ provider falls back to active non-PQ
	// ProviderOSS (or ignores denied when all providers are denied).
	allExceptOSS := ProviderApple | ProviderMicrosoft | ProviderGoogle | ProviderCloudflare | ProviderFastly | ProviderAWSVendor
	ossOnly := AutoPinServerPolicy([32]byte{0x11}, TransportVTLS, allExceptOSS)
	if ossOnly.Slots.IsZero() || ossOnly.FallbackAddr == "" {
		t.Fatalf("AutoPinServerPolicy(OSS-only) returned empty policy: %+v", ossOnly)
	}
	allProviders := allExceptOSS | ProviderOSS
	neverEmpty := AutoPinServerPolicy([32]byte{0x22}, TransportVQUIC, allProviders)
	if neverEmpty.Slots.IsZero() || neverEmpty.FallbackAddr == "" {
		t.Fatalf("AutoPinServerPolicy(all denied) returned empty policy: %+v", neverEmpty)
	}

	// 3. v2 client dialing v1 peer (PeerDBVersion=1):
	// Pass 1 skips deprecated slot 1 (oscdn.apple.com) when healthy slots exist.
	picker := NewSNIPicker(SNIPickerConfig{LocalSeed: [32]byte{3, 4, 5}})
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var mixedV1 SNISlotBitset
	mixedV1.Set(0)
	mixedV1.Set(1) // deprecated oscdn.apple.com
	mixedV1.Set(2)
	for i := range 32 {
		var peer [32]byte
		peer[0] = byte(i + 1)
		picked, ok := picker.Pick(SNIPickRequest{
			Peer:          peer,
			Transport:     TransportVTLS,
			PeerDBVersion: 1,
			PeerClasses:   ClassUpdateApple,
			PeerSlots:     mixedV1,
			Now:           now,
		})
		if !ok || picked.SlotID == 1 {
			t.Fatalf("v2->v1 mixed slots picked deprecated slot 1 or failed: ok=%t profile=%+v", ok, picked)
		}
	}

	// 4. v2 client dialing v1 peer pinned EXCLUSIVELY to retired slot 30 (dev-pkg-js VQUIC):
	// Pass 2 emergency fallback succeeds so v2->v1 connectivity never breaks.
	var legacyOnly30 SNISlotBitset
	legacyOnly30.Set(30)
	legacyPick, ok := picker.Pick(SNIPickRequest{
		Peer:          [32]byte{0x77},
		Transport:     TransportVQUIC,
		PeerDBVersion: 1,
		PeerClasses:   ClassDevRegistry,
		PeerSlots:     legacyOnly30,
		Now:           now,
	})
	if !ok || legacyPick.SlotID != 30 || legacyPick.Host != "registry.npmjs.org" {
		t.Fatalf("v2->v1 emergency fallback for slot 30 VQUIC failed: ok=%t profile=%+v", ok, legacyPick)
	}

	// 5. Built-in deprecated or transport-mismatched hosts in AllowedSNIs must NOT
	// be re-injected via customSNIProfile on v2.
	if got, ok := picker.Pick(SNIPickRequest{
		Peer:          [32]byte{0x88},
		Transport:     TransportVTLS,
		PeerDBVersion: SNIDBVersion,
		AllowedSNIs:   []string{"oscdn.apple.com"},
		Now:           now,
	}); ok {
		t.Fatalf("deprecated built-in host oscdn.apple.com was re-injected: %+v", got)
	}
	if got, ok := picker.Pick(SNIPickRequest{
		Peer:          [32]byte{0x89},
		Transport:     TransportVQUIC,
		PeerDBVersion: SNIDBVersion,
		AllowedSNIs:   []string{"swcdn.apple.com"},
		Now:           now,
	}); ok {
		t.Fatalf("TCP-only built-in host swcdn.apple.com was re-injected for VQUIC: %+v", got)
	}
	if got, ok := picker.Pick(SNIPickRequest{
		Peer:          [32]byte{0x8a},
		Transport:     TransportVQUIC,
		PeerDBVersion: SNIDBVersion,
		AllowedSNIs:   []string{"custom.operator.example"},
		Now:           now,
	}); !ok || got.Host != "custom.operator.example" {
		t.Fatalf("custom non-catalog host rejected: ok=%t got=%+v", ok, got)
	}

	// 6. SNIDBVersion 3 transport accuracy and mixed-version compatibility:
	// - Demoted slots {13, 15, 33, 35, 37, 46} are TCP-only in v3, yet Pass 2
	//   still dials un-upgraded v1/v2 peers pinned exclusively to them on VQUIC.
	// - Promoted Apple slots {16, 19, 45} support QUIC+PQ in v3.
	if SNIDBVersion != 3 {
		t.Fatalf("SNIDBVersion = %d, want 3", SNIDBVersion)
	}
	for _, demoted := range []uint16{13, 15, 33, 35, 37, 46} {
		p, ok := LookupSNISlot(demoted)
		if !ok || !p.ActiveInVersion(SNIDBVersion) || !p.SupportsTCP() || p.SupportsQUIC() {
			t.Fatalf("demoted slot %d want active TCP-only in v3, got ok=%t profile=%+v", demoted, ok, p)
		}
		var onlyDemoted SNISlotBitset
		onlyDemoted.Set(demoted)
		// Legacy v2 peer explicitly pinned to demoted slot on VQUIC -> Pass 2 succeeds.
		gotLegacy, ok := picker.Pick(SNIPickRequest{
			Peer:          [32]byte{0x91, byte(demoted)},
			Transport:     TransportVQUIC,
			PeerDBVersion: 2,
			PeerClasses:   p.Class,
			PeerSlots:     onlyDemoted,
			Now:           now,
		})
		if !ok || gotLegacy.SlotID != demoted {
			t.Fatalf("v3->v2 Pass 2 VQUIC fallback for demoted slot %d failed: ok=%t got=%+v", demoted, ok, gotLegacy)
		}
		// Legacy v2 peer explicitly naming demoted host via AllowedSNIs (no PeerSlots) -> Pass 2 succeeds.
		gotLegacySNI, ok := picker.Pick(SNIPickRequest{
			Peer:          [32]byte{0x93, byte(demoted)},
			Transport:     TransportVQUIC,
			PeerDBVersion: 2,
			AllowedSNIs:   []string{p.Host},
			Now:           now,
		})
		if !ok || gotLegacySNI.SlotID != demoted {
			t.Fatalf("v3->v2 Pass 2 VQUIC fallback for AllowedSNIs %q failed: ok=%t got=%+v", p.Host, ok, gotLegacySNI)
		}
		// Current v3 peer must NOT dial a TCP-only slot over VQUIC.
		if gotCurrent, ok := picker.Pick(SNIPickRequest{
			Peer:          [32]byte{0x92, byte(demoted)},
			Transport:     TransportVQUIC,
			PeerDBVersion: SNIDBVersion,
			PeerClasses:   p.Class,
			PeerSlots:     onlyDemoted,
			Now:           now,
		}); ok {
			t.Fatalf("v3->v3 unexpectedly selected TCP-only slot %d over VQUIC: %+v", demoted, gotCurrent)
		}
	}
	for _, promoted := range []uint16{16, 19, 45} {
		p, ok := LookupSNISlot(promoted)
		if !ok || !p.ActiveInVersion(SNIDBVersion) || !p.SupportsTCP() || !p.SupportsQUIC() || !p.SupportsServerPQ() {
			t.Fatalf("promoted Apple QUIC slot %d mismatch: ok=%t profile=%+v", promoted, ok, p)
		}
	}

	// 7. Forward compatibility (v2 49-slot client -> v3 103-slot auto-pinned server):
	// Simulate an un-upgraded v2 client holding only slots 0..48 (with slots 16, 19, 45
	// still TCP-only as in v2). When a v3 server publishes sni= for pinned AddedInVersion > 1
	// slots alongside sb=, the v2 client must pick a valid server-accepted SNI for 100% of seeds!
	v2DB := DefaultSNIDatabase()[:49]
	for _, idx := range []int{16, 19, 45} {
		v2DB[idx].Flags &^= FlagQUIC
	}
	v2Picker := NewSNIPicker(SNIPickerConfig{
		Database:  v2DB,
		LocalSeed: [32]byte{0xaa, 0xbb},
	})
	for _, kind := range []TransportKind{TransportVQUIC, TransportVTLS} {
		for i := range 256 {
			var seed [32]byte
			binary.BigEndian.PutUint32(seed[:4], uint32(i+1))
			srvPolicy := AutoPinServerPolicy(seed, kind, 0)
			var compatSNIs []string
			for slot := range uint16(MaxSNISlots) {
				if !srvPolicy.Slots.Has(slot) {
					continue
				}
				if prof, ok := LookupSNISlot(slot); ok && prof.AddedInVersion > 1 {
					compatSNIs = append(compatSNIs, prof.Host)
				}
			}
			picked, ok := v2Picker.Pick(SNIPickRequest{
				Peer:          seed,
				Transport:     kind,
				PeerDBVersion: SNIDBVersion,
				PeerClasses:   srvPolicy.Classes,
				PeerSlots:     srvPolicy.Slots,
				AllowedSNIs:   compatSNIs,
				Now:           now,
			})
			if !ok || !srvPolicy.AllowsHost(picked.Host, kind) {
				t.Fatalf("v2 client failed to dial v3 %s server (seed=%d slots=%s compatSNIs=%v): ok=%t picked=%+v",
					kind, i, srvPolicy.Slots.FormatHex(), compatSNIs, ok, picked)
			}
		}
	}
}

func TestSNIBitsetVersioningAutoPinAndMITMBypass(t *testing.T) {
	// 1. Slot bitset hex round-trip and forward-compatibility with extra bytes.
	var bs SNISlotBitset
	bs.Set(0)
	bs.Set(10)
	bs.Set(48)
	encoded := bs.FormatHex()
	decoded, err := ParseSNISlotBitset(encoded)
	if err != nil || decoded != bs || decoded.Count() != 3 {
		t.Fatalf("bitsets mismatch: encoded=%q decoded=%v err=%v", encoded, decoded, err)
	}
	// Extra future version bytes (> 16 bytes) must decode safely ignoring >=128.
	future, err := ParseSNISlotBitset(encoded + "0000000000000000000000ff")
	if err != nil || !future.Has(0) || !future.Has(10) || !future.Has(48) {
		t.Fatalf("forward-compat bitset parse failed: %v err=%v", future, err)
	}

	// 2. AutoPinServerPolicy deterministically pins 1 class + <=4 hosts + 1 fixed FallbackAddr.
	seed := [32]byte{0x42, 0x11, 0x99}
	vtlsPin := AutoPinServerPolicy(seed, TransportVTLS, 0)
	if vtlsPin.DBVersion != SNIDBVersion || vtlsPin.Classes == 0 || vtlsPin.Slots.Count() == 0 || vtlsPin.Slots.Count() > 4 || vtlsPin.FallbackAddr == "" {
		t.Fatalf("invalid VTLS auto-pin: %+v", vtlsPin)
	}
	if vtlsPin.Classes&ClassPinnedEnterprise != 0 {
		t.Fatalf("auto-pin must not include ClassPinnedEnterprise by default: %+v", vtlsPin)
	}
	// Repeating with the same seed is deterministic.
	if again := AutoPinServerPolicy(seed, TransportVTLS, 0); again.Classes != vtlsPin.Classes || again.Slots != vtlsPin.Slots || again.FallbackAddr != vtlsPin.FallbackAddr {
		t.Fatalf("auto-pin not deterministic: first=%+v second=%+v", vtlsPin, again)
	}
	// Strict fallback never dials an arbitrary probed SNI outside the pinned FallbackAddr.
	if got := vtlsPin.ResolveFallbackAddr("evil.attacker.example", TransportVTLS); got != vtlsPin.FallbackAddr {
		t.Fatalf("ResolveFallbackAddr(unapproved) = %q, want pinned %q", got, vtlsPin.FallbackAddr)
	}
	vquicPin := AutoPinServerPolicy(seed, TransportVQUIC, 0)
	if vquicPin.Slots.Count() == 0 || vquicPin.FallbackAddr == "" {
		t.Fatalf("invalid VQUIC auto-pin: %+v", vquicPin)
	}

	// 3. One-shot MITM bypass promotion selects a FlagLikelyBypassMITM host once.
	picker := NewSNIPicker(SNIPickerConfig{
		LocalSeed:       [32]byte{7, 7, 7},
		AllowMITMBypass: true,
	})
	peer := [32]byte{0xaa, 0xbb}
	now := time.Date(2026, 11, 29, 15, 0, 0, 0, time.UTC)
	picker.ReportMITMSuspected(peer, TransportVTLS, "www.ietf.org", now)
	bypassPick, ok := picker.Pick(SNIPickRequest{Peer: peer, Transport: TransportVTLS, Now: now.Add(time.Second)})
	if !ok || !bypassPick.LikelyBypassMITM() {
		t.Fatalf("one-shot MITM bypass did not pick LikelyBypassMITM host: %+v ok=%t", bypassPick, ok)
	}
}

func TestFallbackLimiterTwoGearAndUDPAmplification(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	policy := DefaultFallbackPolicy()
	policy.BurstBytes = 1024
	policy.SlowRateBytesPerSec = 10_000
	policy.HardMaxBytes = 12_000
	policy.MaxDuration = 10 * time.Second
	policy.MaxConcurrentPerSubnet = 2
	limiter := NewFallbackLimiter(policy, func() time.Time { return now })

	addr1 := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 50001}
	addr2 := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 20), Port: 50002}
	addr3 := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 30), Port: 50003}
	rel1, ok1 := limiter.Acquire(addr1)
	rel2, ok2 := limiter.Acquire(addr2)
	_, ok3 := limiter.Acquire(addr3) // same /24 subnet exceeds MaxConcurrentPerSubnet=2
	if !ok1 || !ok2 || ok3 {
		t.Fatalf("per-subnet concurrency = (%t,%t,%t), want (true,true,false)", ok1, ok2, ok3)
	}
	rel1()
	rel2()

	// Gear 1 passes BurstBytes immediately; Gear 2 paces excess; exceeding HardMaxBytes stops with ErrFallbackBudgetEnd.
	flow := limiter.NewFlow()
	if n, err := flow.AllowTransfer(t.Context(), 1024); err != nil || n != 1024 {
		t.Fatalf("Gear-1 burst = (%d, %v), want (1024, nil)", n, err)
	}
	if n, err := flow.AllowTransfer(t.Context(), 10_000); err != nil || n != 10_000 {
		t.Fatalf("Gear-2 initial bucket = (%d, %v), want (10000, nil)", n, err)
	}
	// Remaining hard budget is 976 bytes (~97ms Gear-2 pacing).
	if n, err := flow.AllowTransfer(t.Context(), 2000); err != nil || n != 976 {
		t.Fatalf("capped remaining = (%d, %v), want (976, nil)", n, err)
	}
	if _, err := flow.AllowTransfer(t.Context(), 1); !errors.Is(err, ErrFallbackBudgetEnd) {
		t.Fatalf("over HardMaxBytes err = %v, want ErrFallbackBudgetEnd", err)
	}

	// UDP anti-amplification blocks tx > 3*rx.
	udpFlow := limiter.NewFlow()
	if !udpFlow.RecordUDPInbound(100) {
		t.Fatal("RecordUDPInbound failed")
	}
	if _, ok := udpFlow.AllowUDPOutbound(250); !ok {
		t.Fatal("250B <= 300B amplification limit should be allowed")
	}
	if _, ok := udpFlow.AllowUDPOutbound(100); ok {
		t.Fatal("350B > 300B amplification limit should be rejected")
	}
}

func TestSNIPickerSessionAffinityCooldownAndDiurnalTiming(t *testing.T) {
	picker := NewSNIPicker(SNIPickerConfig{
		LocalSeed:  [32]byte{1, 2, 3, 4},
		MaxEntries: 4,
	})
	peer := [32]byte{9, 8, 7}
	now := time.Date(2026, 11, 29, 14, 0, 0, 0, time.UTC)

	first, ok := picker.Pick(SNIPickRequest{Peer: peer, Transport: TransportVTLS, Now: now})
	if !ok {
		t.Fatal("Pick(VTLS) returned false")
	}
	// Within affinity TTL, repeated dials to the same peer stick to the same SNI.
	second, ok := picker.Pick(SNIPickRequest{Peer: peer, Transport: TransportVTLS, Now: now.Add(5 * time.Minute)})
	if !ok || second.Host != first.Host {
		t.Fatalf("session affinity broken: first=%q second=%q", first.Host, second.Host)
	}

	// Failure places the SNI on cooldown and forces rotation to a different host.
	picker.ReportFailure(peer, TransportVTLS, first.Host, now.Add(6*time.Minute))
	rotated, ok := picker.Pick(SNIPickRequest{Peer: peer, Transport: TransportVTLS, Now: now.Add(6*time.Minute + time.Second)})
	if !ok || rotated.Host == first.Host {
		t.Fatalf("ReportFailure did not rotate away from %q: got %q", first.Host, rotated.Host)
	}

	// VQUIC picks strictly QUIC-capable profiles.
	for i := range byte(32) {
		var p [32]byte
		p[0] = i
		profile, picked := picker.Pick(SNIPickRequest{Peer: p, Transport: TransportVQUIC, Now: now})
		if !picked || !profile.SupportsQUIC() {
			t.Fatalf("VQUIC peer %d picked non-QUIC profile: %+v", i, profile)
		}
	}

	// Peer-advertised SNI allowlist (including custom operator domains) is respected.
	custom, ok := picker.Pick(SNIPickRequest{
		Peer:        peer,
		Transport:   TransportVQUIC,
		AllowedSNIs: []string{"status.example.internal"},
		Now:         now,
	})
	if !ok || custom.Host != "status.example.internal" || !custom.SupportsQUIC() {
		t.Fatalf("custom AllowedSNIs pick = %+v, ok=%t", custom, ok)
	}

	// Neutral DeniedProviders bitset filters any provider symmetrically (no provider privilege).
	noGoogle := NewSNIPicker(SNIPickerConfig{LocalSeed: [32]byte{5}, DeniedProviders: ProviderGoogle})
	for i := range byte(32) {
		var p [32]byte
		p[0] = i
		profile, picked := noGoogle.Pick(SNIPickRequest{Peer: p, Transport: TransportVQUIC, Now: now})
		if !picked || profile.Provider&ProviderGoogle != 0 {
			t.Fatalf("DeniedProviders(Google) picked Google host %q", profile.Host)
		}
	}
	noApple := NewSNIPicker(SNIPickerConfig{LocalSeed: [32]byte{5}, DeniedProviders: ProviderApple})
	for i := range byte(32) {
		var p [32]byte
		p[0] = i
		profile, picked := noApple.Pick(SNIPickRequest{Peer: p, Transport: TransportVTLS, Now: now})
		if !picked || profile.Provider&ProviderApple != 0 {
			t.Fatalf("DeniedProviders(Apple) picked Apple host %q", profile.Host)
		}
	}

	// Peer bitset negotiation respects PeerClasses and PeerSlots.
	msOnly, ok := picker.Pick(SNIPickRequest{
		Peer:          [32]byte{0x55},
		Transport:     TransportVTLS,
		PeerDBVersion: SNIDBVersion,
		PeerClasses:   ClassUpdateMS,
		Now:           now,
	})
	if !ok || msOnly.Class != ClassUpdateMS {
		t.Fatalf("PeerClasses(ClassUpdateMS) picked %+v ok=%t", msOnly, ok)
	}

	// Diurnal timing: evening peak window increases peak-window Apple media
	// frequency vs 03:00 off-peak relative to 24h ClassAppMedia hosts.
	countPeakAppleMedia := func(hour int) int {
		at := time.Date(2026, 11, 29, hour, 0, 0, 0, time.UTC)
		hits := 0
		for i := range 400 {
			var p [32]byte
			binary.BigEndian.PutUint32(p[:4], uint32(i+1))
			profile, ok := PickSNI(SNIPickRequest{
				Peer:          p,
				Transport:     TransportVTLS,
				PeerDBVersion: SNIDBVersion,
				PeerClasses:   ClassAppMedia,
				Now:           at,
			}, [32]byte{7}, 0)
			if ok && profile.Provider == ProviderApple && profile.PeakStartHour > 0 {
				hits++
			}
		}
		return hits
	}
	peakHits := countPeakAppleMedia(19)
	offPeakHits := countPeakAppleMedia(3)
	if peakHits <= offPeakHits {
		t.Fatalf("diurnal peak weighting ineffective: peak(19:00)=%d offPeak(03:00)=%d", peakHits, offPeakHits)
	}
}

func TestAuthTokenSealOpenValidationAndReplayRing(t *testing.T) {
	serverPriv, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := ParseShortID("0a1b2c3d4e5f")
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatShortID(shortID); got != "0a1b2c3d4e5f" {
		t.Fatalf("FormatShortID = %q, want 0a1b2c3d4e5f", got)
	}

	now := time.Unix(1_750_000_000, 0).UTC()
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	aad := append(append([]byte(nil), salt...), []byte("fonts.gstatic.com")...)
	claims := AuthClaims{
		Version:   ProtocolVersion,
		Flags:     AuthFlagFastPath,
		NetworkID: 77,
		Mode:      1,
		Timestamp: uint32(now.Unix()),
		ShortID:   shortID,
	}

	token, clientAuthKey, err := SealAuthToken(clientPriv, serverPriv.PublicKey(), salt, aad, LabelVQUICAuth, claims)
	if err != nil {
		t.Fatal(err)
	}
	opened, serverAuthKey, err := OpenAuthToken(serverPriv, clientPriv.PublicKey().Bytes(), salt, aad, LabelVQUICAuth, token)
	if err != nil {
		t.Fatal(err)
	}
	if opened != claims || clientAuthKey != serverAuthKey {
		t.Fatalf("opened=%+v want=%+v authKeyMatch=%t", opened, claims, clientAuthKey == serverAuthKey)
	}
	if err := ValidateAuthClaims(opened, 77, shortID, now.Add(30*time.Second)); err != nil {
		t.Fatalf("ValidateAuthClaims valid skew: %v", err)
	}
	if err := ValidateAuthClaims(opened, 77, shortID, now.Add(MaxClockSkew+time.Second)); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("ValidateAuthClaims expired skew = %v, want ErrClockSkew", err)
	}
	if err := ValidateAuthClaims(opened, 2, shortID, now); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("ValidateAuthClaims wrong netId = %v, want ErrAuthFailed", err)
	}

	// Tampering with salt (DCID) must reject authentication.
	tamperedSalt := append([]byte(nil), salt...)
	tamperedSalt[0] ^= 0xff
	if _, _, err := OpenAuthToken(serverPriv, clientPriv.PublicKey().Bytes(), tamperedSalt, aad, LabelVQUICAuth, token); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("tampered salt err = %v, want ErrAuthFailed", err)
	}

	// Replay ring rejects duplicate within TTL and admits again after expiry.
	ring := NewReplayRing()
	digest := ReplayDigest(clientPriv.PublicKey().Bytes(), token)
	if !ring.CheckAndRecord(digest, now) {
		t.Fatal("first digest rejected")
	}
	if ring.CheckAndRecord(digest, now.Add(10*time.Second)) {
		t.Fatal("duplicate digest accepted within TTL")
	}
	if !ring.CheckAndRecord(digest, now.Add(ReplayWindowTTL+time.Second)) {
		t.Fatal("expired digest rejected after TTL")
	}
}

func TestTLS13ClientHelloServerHelloCertAndKeySchedule(t *testing.T) {
	clientPriv, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	var random [32]byte
	var sessID [32]byte
	_, _ = rand.Read(random[:])
	_, _ = rand.Read(sessID[:])
	var clientKey [32]byte
	copy(clientKey[:], clientPriv.PublicKey().Bytes())

	// 1. VTLS ClientHello (32B legacy_session_id, no QUIC transport params).
	chVTLS, err := BuildClientHello(ClientHelloParams{
		SNI:             "swcdn.apple.com",
		ALPN:            []string{"http/1.1"},
		Random:          random,
		LegacySessionID: sessID[:],
		KeyShareX25519:  clientKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsedVTLS, err := ParseClientHello(chVTLS)
	if err != nil {
		t.Fatal(err)
	}
	if parsedVTLS.SNI != "swcdn.apple.com" || !parsedVTLS.SupportsTLS13 || !parsedVTLS.HasKeyShareX25519 ||
		parsedVTLS.KeyShareX25519 != clientKey || !bytes.Equal(parsedVTLS.LegacySessionID, sessID[:]) {
		t.Fatalf("parsed VTLS ClientHello = %+v", parsedVTLS)
	}

	// 2. VQUIC ClientHello (0B legacy_session_id per RFC 9001 Section 8.4 + QUIC params).
	quicParams := []byte{0x01, 0x02, 0x40, 0x64}
	chVQUIC, err := BuildClientHello(ClientHelloParams{
		SNI:                 "fonts.gstatic.com",
		ALPN:                []string{"h3"},
		Random:              random,
		LegacySessionID:     nil,
		KeyShareX25519:      clientKey,
		QUICTransportParams: quicParams,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsedVQUIC, err := ParseClientHello(chVQUIC)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsedVQUIC.LegacySessionID) != 0 || !bytes.Equal(parsedVQUIC.QUICTransportParams, quicParams) || parsedVQUIC.Random != random {
		t.Fatalf("parsed VQUIC ClientHello violates RFC 9001 layout: %+v", parsedVQUIC)
	}
	if !parsedVTLS.SupportsAES128GCM || !parsedVTLS.SupportsChaCha20 || !parsedVQUIC.SupportsAES128GCM || !parsedVQUIC.SupportsChaCha20 {
		t.Fatalf("Chrome ClientHello missing expected TLS 1.3 cipher suites: vtls=%+v vquic=%+v", parsedVTLS, parsedVQUIC)
	}
	if len(chVTLS) < 1800 {
		t.Fatalf("Chrome 158 TCP ClientHello len = %d, want >= 1800 (with X25519MLKEM768 + ECH + TrustAnchors)", len(chVTLS))
	}
	if len(chVQUIC) < 1800 || len(chVQUIC) > 2200 {
		t.Fatalf("Chrome 158 QUIC ClientHello len = %d, want [1800..2200] (2-packet 1250B Initial)", len(chVQUIC))
	}
	// Verify per-connection random GREASE + extension permutation produce distinct ClientHello encodings.
	chVTLS2, err := BuildClientHello(ClientHelloParams{
		SNI:             "swcdn.apple.com",
		ALPN:            []string{"h2", "http/1.1"},
		Random:          random,
		LegacySessionID: sessID[:],
		KeyShareX25519:  clientKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(chVTLS, chVTLS2) {
		t.Fatal("two default ClientHellos were byte-identical; expected random GREASE and extension permutation")
	}

	// 3. ServerHello + Key Schedule + Bound Certificate + CertificateVerify + Finished.
	var serverKey [32]byte
	copy(serverKey[:], serverPriv.PublicKey().Bytes())
	sh := BuildServerHello(random, sessID[:], CipherSuiteChaCha20Poly1305, serverKey)
	parsedSH, err := ParseServerHello(sh)
	if err != nil || !parsedSH.SelectedTLS13 || !parsedSH.HasKeyShare || parsedSH.KeyShareX25519 != serverKey {
		t.Fatalf("ParseServerHello = %+v err=%v", parsedSH, err)
	}

	shared, err := clientPriv.ECDH(serverPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	tr := sha256.New()
	_, _ = tr.Write(chVTLS)
	_, _ = tr.Write(sh)
	var helloHash [32]byte
	copy(helloHash[:], tr.Sum(nil))
	hsSecret, cHS, sHS, err := DeriveHandshakeSecrets(shared, helloHash)
	if err != nil {
		t.Fatal(err)
	}
	if cHS == sHS {
		t.Fatal("client and server handshake secrets must differ")
	}

	certPub, certPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authKey := sha256.Sum256([]byte("bound-auth-key"))
	certMsg, err := BuildBoundCertificate("swcdn.apple.com", authKey, certPub, certPriv, 2400, time.Unix(1_750_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	verifiedPub, err := VerifyBoundCertificate(certMsg, authKey)
	if err != nil || !bytes.Equal(verifiedPub, certPub) {
		t.Fatalf("VerifyBoundCertificate err=%v match=%t", err, bytes.Equal(verifiedPub, certPub))
	}
	wrongKey := sha256.Sum256([]byte("wrong-auth-key"))
	if _, err := VerifyBoundCertificate(certMsg, wrongKey); !errors.Is(err, ErrServerBind) {
		t.Fatalf("VerifyBoundCertificate wrong key = %v, want ErrServerBind", err)
	}

	ee := BuildEncryptedExtensions("h2", nil)
	_, _ = tr.Write(ee)
	_, _ = tr.Write(certMsg)
	var cvHash [32]byte
	copy(cvHash[:], tr.Sum(nil))
	cv := BuildCertificateVerify(certPriv, cvHash)
	if err := VerifyCertificateVerify(cv, verifiedPub, cvHash); err != nil {
		t.Fatalf("VerifyCertificateVerify failed: %v", err)
	}
	_, _ = tr.Write(cv)
	var finHash [32]byte
	copy(finHash[:], tr.Sum(nil))
	finData, err := ComputeFinished(sHS, finHash)
	if err != nil {
		t.Fatal(err)
	}
	finMsg := BuildFinished(finData)
	parsedFin, err := ParseFinished(finMsg)
	if err != nil || parsedFin != finData {
		t.Fatalf("ParseFinished err=%v", err)
	}
	_, _ = tr.Write(finMsg)
	var appHash [32]byte
	copy(appHash[:], tr.Sum(nil))
	cApp, sApp, err := DeriveAppSecrets(hsSecret, appHash)
	if err != nil {
		t.Fatal(err)
	}
	cAppNext, err := UpdateTrafficSecret(cApp)
	if err != nil || cAppNext == cApp || cApp == sApp {
		t.Fatalf("UpdateTrafficSecret failed: err=%v", err)
	}
}

func TestIsLoopbackFallbackAddrAndLocalFallbackPolicy(t *testing.T) {
	t.Parallel()
	for _, yes := range []string{"127.0.0.1:8443", "127.0.1.1:443", "[::1]:8443"} {
		if !IsLoopbackFallbackAddr(yes) {
			t.Errorf("IsLoopbackFallbackAddr(%q) = false, want true", yes)
		}
	}
	for _, no := range []string{"", "localhost:8443", "192.168.1.10:8443", "203.0.113.10:443", "fonts.gstatic.com:443", "127.0.0.1"} {
		if IsLoopbackFallbackAddr(no) {
			t.Errorf("IsLoopbackFallbackAddr(%q) = true, want false", no)
		}
	}

	localLimiter := NewFallbackLimiter(DefaultLocalFallbackPolicy(), nil)
	flow := localLimiter.NewFlow()
	allowed, err := flow.AllowTransfer(t.Context(), 1<<20)
	if err != nil || allowed != 1<<20 {
		t.Fatalf("DefaultLocalFallbackPolicy(1 MiB) = (%d, %v), want (1MiB, nil)", allowed, err)
	}
	remoteLimiter := NewFallbackLimiter(DefaultFallbackPolicy(), nil)
	remoteFlow := remoteLimiter.NewFlow()
	if _, err := remoteFlow.AllowTransfer(t.Context(), 128<<10); !errors.Is(err, ErrFallbackBudgetEnd) {
		t.Fatalf("DefaultFallbackPolicy(128 KiB) err = %v, want ErrFallbackBudgetEnd", err)
	}
}

func TestTLS13ParsersRejectTrailingBytes(t *testing.T) {
	clientPriv, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	var random, pub [32]byte
	_, _ = rand.Read(random[:])
	copy(pub[:], clientPriv.PublicKey().Bytes())

	ch, err := BuildClientHello(ClientHelloParams{
		SNI:            "fonts.gstatic.com",
		Random:         random,
		KeyShareX25519: pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseClientHello(append(bytes.Clone(ch), 0x00)); !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("ParseClientHello(trailing) = %v, want ErrMalformedTLS", err)
	}

	sh := BuildServerHello(random, nil, CipherSuiteAES128GCM, pub)
	if _, err := ParseServerHello(append(bytes.Clone(sh), 0x00)); !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("ParseServerHello(trailing) = %v, want ErrMalformedTLS", err)
	}

	certPub, certPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authKey := sha256.Sum256([]byte("auth-key"))
	certMsg, err := BuildBoundCertificate("fonts.gstatic.com", authKey, certPub, certPriv, 700, time.Unix(1_750_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBoundCertificate(append(bytes.Clone(certMsg), 0x00), authKey); !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("VerifyBoundCertificate(trailing) = %v, want ErrMalformedTLS", err)
	}

	cvMsg := BuildCertificateVerify(certPriv, authKey)
	if err := VerifyCertificateVerify(append(bytes.Clone(cvMsg), 0x00), certPub, authKey); !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("VerifyCertificateVerify(trailing) = %v, want ErrMalformedTLS", err)
	}

	finMsg := BuildFinished(authKey)
	if _, err := ParseFinished(append(bytes.Clone(finMsg), 0x00)); !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("ParseFinished(trailing) = %v, want ErrMalformedTLS", err)
	}
}

func TestSNIPickerCooldownMapIsBoundedAndExpires(t *testing.T) {
	picker := NewSNIPicker(SNIPickerConfig{
		LocalSeed:  [32]byte{1, 2, 3},
		MaxEntries: 3,
	})
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	peer := [32]byte{0x42}

	picker.ReportFailure(peer, TransportVTLS, "host1.example", base)
	picker.ReportFailure(peer, TransportVTLS, "host2.example", base.Add(1*time.Minute))
	picker.ReportFailure(peer, TransportVTLS, "host3.example", base.Add(2*time.Minute))
	picker.ReportFailure(peer, TransportVTLS, "host4.example", base.Add(3*time.Minute))

	picker.mu.Lock()
	count := len(picker.cooldowns)
	_, hasHost1 := picker.cooldowns[cooldownKey{host: "host1.example", transport: TransportVTLS}]
	_, hasHost4 := picker.cooldowns[cooldownKey{host: "host4.example", transport: TransportVTLS}]
	picker.mu.Unlock()
	if count != 3 || hasHost1 || !hasHost4 {
		t.Fatalf("cooldowns bounded eviction failed: len=%d hasHost1=%t hasHost4=%t", count, hasHost1, hasHost4)
	}

	// Advancing past all cooldowns clears expired entries inside markCooldownLocked.
	picker.ReportFailure(peer, TransportVTLS, "host5.example", base.Add(30*time.Minute))
	picker.mu.Lock()
	afterExpire := len(picker.cooldowns)
	picker.mu.Unlock()
	if afterExpire != 1 {
		t.Fatalf("cooldowns after expiration = %d, want 1", afterExpire)
	}
}

func TestSNIPickerCrossTransportCooldownAndVQUICFallbackContinuity(t *testing.T) {
	picker := NewSNIPicker(SNIPickerConfig{
		LocalSeed: [32]byte{9, 8, 7},
	})
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	peerA := [32]byte{0xAA}
	peerB := [32]byte{0xBB}

	// Pick VQUIC SNI for peerA, then simulate UDP failure on VQUIC.
	vquicProf, ok := picker.Pick(SNIPickRequest{
		Peer:      peerA,
		Transport: TransportVQUIC,
		Now:       base,
	})
	if !ok {
		t.Fatal("Pick(VQUIC) returned false")
	}
	picker.ReportFailure(peerA, TransportVQUIC, vquicProf.Host, base.Add(time.Second))

	// VQUIC failure must NOT cool down TransportVTLS and must feed same-peer VTLS continuity.
	vtlsProf, ok := picker.Pick(SNIPickRequest{
		Peer:      peerA,
		Transport: TransportVTLS,
		Now:       base.Add(2 * time.Second),
	})
	if !ok {
		t.Fatal("Pick(VTLS) returned false")
	}
	if vquicProf.SupportsTCP() && vtlsProf.Host != vquicProf.Host {
		t.Fatalf("VTLS fallback picked %q, want VQUIC hint %q", vtlsProf.Host, vquicProf.Host)
	}
	// Verify VTLS profile retains full session TTL (not the 30s fallback hint TTL) and never h3 ALPN.
	for _, alpn := range vtlsProf.ALPN {
		if alpn == "h3" {
			t.Fatalf("VTLS profile leaked QUIC ALPN h3: %v", vtlsProf.ALPN)
		}
	}
	picker.mu.Lock()
	vtlsEntry := picker.affinity[affinityKey{peer: peerA, transport: TransportVTLS}]
	picker.mu.Unlock()
	if time.Duration(vtlsEntry.expiresAtNano-base.Add(2*time.Second).UnixNano()) < 5*time.Minute {
		t.Fatalf("VTLS affinity copied short hint TTL instead of full jittered SessionTTL")
	}

	// ReportMITMSuspected must cool down BOTH VTLS and VQUIC AND clear recentVQUICFallback.
	picker.ReportFailure(peerB, TransportVQUIC, vquicProf.Host, base.Add(3*time.Second))
	picker.ReportMITMSuspected(peerB, TransportVQUIC, vquicProf.Host, base.Add(4*time.Second))
	picker.mu.Lock()
	_, cooledVTLS := picker.cooldowns[cooldownKey{host: vquicProf.Host, transport: TransportVTLS}]
	_, cooledVQUIC := picker.cooldowns[cooldownKey{host: vquicProf.Host, transport: TransportVQUIC}]
	_, hasHint := picker.recentVQUICFallback[peerB]
	picker.mu.Unlock()
	if !cooledVTLS || !cooledVQUIC || hasHint {
		t.Fatalf("ReportMITMSuspected state = (vtls=%v vquic=%v hint=%v), want (true, true, false)", cooledVTLS, cooledVQUIC, hasHint)
	}
}

func TestReplayRingCollisionsWraparoundAndWipe(t *testing.T) {
	ring := NewReplayRing()
	base := time.Unix(1_750_000_000, 0).UTC()

	// Force hash bucket collisions (identical low 2 bytes) and verify backward-shift deletion.
	makeDigest := func(bucket uint16, seq uint32) [32]byte {
		var d [32]byte
		binary.LittleEndian.PutUint16(d[0:2], bucket)
		binary.LittleEndian.PutUint32(d[2:6], seq)
		return d
	}

	const collideBucket = uint16(0x1ffe) // near wrap boundary of 8192-entry table
	var firstWave [16][32]byte
	for i := range firstWave {
		firstWave[i] = makeDigest(collideBucket, uint32(i+1))
		if !ring.CheckAndRecord(firstWave[i], base) {
			t.Fatalf("initial insert %d rejected", i)
		}
	}
	for i := range firstWave {
		if ring.CheckAndRecord(firstWave[i], base.Add(time.Second)) {
			t.Fatalf("duplicate %d accepted within TTL", i)
		}
	}

	// Expire and re-insert half of the colliding chain while other colliding entries remain active.
	for i := 0; i < 8; i++ {
		if !ring.CheckAndRecord(firstWave[i], base.Add(ReplayWindowTTL+time.Second)) {
			t.Fatalf("expired colliding entry %d rejected", i)
		}
	}
	// Remaining entries from firstWave must still be found if tested at base+1s (before their expiry),
	// and re-inserted entries must be rejected as duplicates at base+ReplayWindowTTL+2s.
	for i := 8; i < 16; i++ {
		if ring.CheckAndRecord(firstWave[i], base.Add(time.Second)) {
			t.Fatalf("active colliding entry %d lost after backward-shift delete", i)
		}
	}
	for i := 0; i < 8; i++ {
		if ring.CheckAndRecord(firstWave[i], base.Add(ReplayWindowTTL+2*time.Second)) {
			t.Fatalf("re-inserted colliding entry %d not tracked", i)
		}
	}

	// Fill past ReplayRingSize to exercise ring wrap-around eviction with collisions.
	ring.Wipe()
	for i := range ReplayRingSize + 64 {
		d := makeDigest(uint16(i%7), uint32(i+1))
		if !ring.CheckAndRecord(d, base) {
			t.Fatalf("unique wraparound entry %d rejected", i)
		}
	}
	// Entries 0..63 were evicted by ring wrap-around and must be re-admitted.
	for i := range 64 {
		d := makeDigest(uint16(i%7), uint32(i+1))
		if !ring.CheckAndRecord(d, base.Add(time.Second)) {
			t.Fatalf("evicted entry %d was still rejected", i)
		}
	}
	// Recent entries (still in ring) must still be rejected.
	for i := ReplayRingSize - 32; i < ReplayRingSize+64; i++ {
		d := makeDigest(uint16(i%7), uint32(i+1))
		if ring.CheckAndRecord(d, base.Add(time.Second)) {
			t.Fatalf("un-evicted entry %d was accepted as duplicate", i)
		}
	}

	// Wipe resets all state.
	ring.Wipe()
	d := makeDigest(0, uint32(ReplayRingSize))
	if !ring.CheckAndRecord(d, base.Add(time.Second)) {
		t.Fatal("entry rejected after Wipe")
	}

	// ReplayDigest zero-alloc fast path matches SHA-256 of clientPub||token.
	pub := make([]byte, 32)
	var tok [AuthTokenSize]byte
	for i := range pub {
		pub[i] = byte(i + 1)
		tok[i] = byte(0x80 + i)
	}
	want := sha256.Sum256(append(append([]byte(nil), pub...), tok[:]...))
	if got := ReplayDigest(pub, tok); got != want {
		t.Fatalf("ReplayDigest mismatch: got %x want %x", got, want)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		_ = ReplayDigest(pub, tok)
	}); allocs != 0 {
		t.Fatalf("ReplayDigest allocs = %v, want 0", allocs)
	}
}

func reflectPtrSpan(t reflect.Type) uintptr {
	switch t.Kind() {
	case reflect.Pointer, reflect.UnsafePointer, reflect.Chan, reflect.Map, reflect.Func:
		return t.Size()
	case reflect.String, reflect.Slice:
		return reflect.TypeFor[uintptr]().Size()
	case reflect.Interface:
		return t.Size()
	case reflect.Array:
		if t.Len() == 0 {
			return 0
		}
		elemSpan := reflectPtrSpan(t.Elem())
		if elemSpan == 0 {
			return 0
		}
		return uintptr(t.Len()-1)*t.Elem().Size() + elemSpan
	case reflect.Struct:
		var maxEnd uintptr
		for i := range t.NumField() {
			f := t.Field(i)
			if span := reflectPtrSpan(f.Type); span > 0 {
				if end := f.Offset + span; end > maxEnd {
					maxEnd = end
				}
			}
		}
		return maxEnd
	default:
		return 0
	}
}

func TestVeilNoscanAndCompactLayouts(t *testing.T) {
	if span := reflectPtrSpan(reflect.TypeFor[ReplayRing]()); span != 0 {
		t.Fatalf("ReplayRing ptrSpan = %d, want 0 (noscan)", span)
	}
	if sz := reflect.TypeFor[replayEntry]().Size(); sz != 40 {
		t.Fatalf("replayEntry size = %d, want 40", sz)
	}
	if sz := reflect.TypeFor[affinityEntry]().Size(); sz > 48 {
		t.Fatalf("affinityEntry size = %d, want <= 48", sz)
	}
	if span := reflectPtrSpan(reflect.TypeFor[FallbackLimiter]()); span > 16 {
		t.Fatalf("FallbackLimiter ptrSpan = %d, want <= 16", span)
	}
	if span := reflectPtrSpan(reflect.TypeFor[FallbackFlow]()); span > 16 {
		t.Fatalf("FallbackFlow ptrSpan = %d, want <= 16", span)
	}
}

func buildRawClientHelloWithExtensions(random [32]byte, sessID []byte, exts []byte) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint16(body, TLSVersion12)
	body = append(body, random[:]...)
	body = append(body, byte(len(sessID)))
	body = append(body, sessID...)
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint16(body, CipherSuiteAES128GCM)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	return wrapHandshake(TLSHandshakeClientHello, body)
}

func encodeKeyShareEntry(group uint16, key []byte) []byte {
	out := make([]byte, 4+len(key))
	binary.BigEndian.PutUint16(out[0:2], group)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(key)))
	copy(out[4:], key)
	return out
}

func encodeKeyShareExt(entries ...[]byte) []byte {
	total := 0
	for _, e := range entries {
		total += len(e)
	}
	out := make([]byte, 2+total)
	binary.BigEndian.PutUint16(out[0:2], uint16(total))
	off := 2
	for _, e := range entries {
		off += copy(out[off:], e)
	}
	return out
}

func TestTLS13HybridMLKEM768KeyShareParsingAndValidation(t *testing.T) {
	dk, ek, err := GenerateMLKEM768Key(false)
	if err != nil {
		t.Fatalf("GenerateMLKEM768Key(false): %v", err)
	}
	if len(ek) != mlkem.EncapsulationKeySize768 {
		t.Fatalf("ek len = %d, want %d", len(ek), mlkem.EncapsulationKeySize768)
	}
	parsedEK, err := mlkem.NewEncapsulationKey768(ek)
	if err != nil {
		t.Fatalf("NewEncapsulationKey768: %v", err)
	}
	encSS, ct := parsedEK.Encapsulate()
	decSS, err := dk.Decapsulate(ct)
	if err != nil || !bytes.Equal(encSS, decSS) {
		t.Fatalf("ML-KEM round-trip failed: eq=%t err=%v", bytes.Equal(encSS, decSS), err)
	}

	detDK1, detEK1, err := GenerateMLKEM768Key(true)
	if err != nil {
		t.Fatalf("GenerateMLKEM768Key(true) #1: %v", err)
	}
	_, detEK2, err := GenerateMLKEM768Key(true)
	if err != nil {
		t.Fatalf("GenerateMLKEM768Key(true) #2: %v", err)
	}
	if !bytes.Equal(detEK1, detEK2) || bytes.Equal(detEK1, ek) {
		t.Fatal("GenerateMLKEM768Key deterministic/random invariants failed")
	}
	detParsedEK, err := mlkem.NewEncapsulationKey768(detEK1)
	if err != nil {
		t.Fatal(err)
	}
	detSS, detCT := detParsedEK.Encapsulate()
	detDec, err := detDK1.Decapsulate(detCT)
	if err != nil || !bytes.Equal(detSS, detDec) {
		t.Fatalf("deterministic ML-KEM round-trip failed: err=%v", err)
	}

	// RFC 10024 combined shared secret: mlkemSS || x25519SS.
	var x25519SS [32]byte
	for i := range x25519SS {
		x25519SS[i] = byte(0x40 + i)
	}
	combined, err := CombineX25519MLKEM768SharedSecret(encSS, x25519SS[:])
	if err != nil {
		t.Fatalf("CombineX25519MLKEM768SharedSecret: %v", err)
	}
	if !bytes.Equal(combined[:32], encSS) || !bytes.Equal(combined[32:], x25519SS[:]) {
		t.Fatal("CombineX25519MLKEM768SharedSecret ordering mismatch (must be mlkemSS || x25519SS)")
	}
	if _, err := CombineX25519MLKEM768SharedSecret(encSS[:31], x25519SS[:]); !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("short mlkemSS err = %v, want ErrMalformedTLS", err)
	}
	if _, err := CombineX25519MLKEM768SharedSecret(encSS, x25519SS[:31]); !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("short x25519SS err = %v, want ErrMalformedTLS", err)
	}

	if KeyShareGroupName(GroupX25519MLKEM768) != "X25519MLKEM768" ||
		KeyShareGroupName(GroupX25519) != "X25519" ||
		KeyShareGroupName(0x9999) != "unknown" {
		t.Fatal("KeyShareGroupName mismatch")
	}

	var random, x25519Pub, otherX25519 [32]byte
	_, _ = rand.Read(random[:])
	_, _ = rand.Read(x25519Pub[:])
	otherX25519 = x25519Pub
	otherX25519[0] ^= 0xff

	hybridShare := append(append([]byte(nil), ek...), x25519Pub[:]...)
	mismatchedHybrid := append(append([]byte(nil), ek...), otherX25519[:]...)
	svPayload := []byte{0x02, 0x03, 0x04}

	// Valid ClientHello with both 0x11ec and 0x001d extracts zero-copy ML-KEM EK.
	ch, err := BuildClientHello(ClientHelloParams{
		SNI:              "fonts.gstatic.com",
		Random:           random,
		LegacySessionID:  random[:],
		KeyShareX25519:   x25519Pub,
		KeyShareMLKEM768: ek,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseClientHello(ch)
	if err != nil {
		t.Fatalf("ParseClientHello valid hybrid: %v", err)
	}
	if !parsed.HasKeyShareX25519 || !parsed.HasKeyShareMLKEM768 ||
		parsed.KeyShareX25519 != x25519Pub || !bytes.Equal(parsed.KeyShareMLKEM768, ek) {
		t.Fatalf("parsed hybrid ClientHello mismatch: hasX=%t hasPQ=%t ekLen=%d", parsed.HasKeyShareX25519, parsed.HasKeyShareMLKEM768, len(parsed.KeyShareMLKEM768))
	}

	// Hybrid-only ClientHello (0x11ec without standalone 0x001d) fills KeyShareX25519 from trailing 32B.
	var hybridOnlyExts []byte
	hybridOnlyExts = appendExtension(hybridOnlyExts, ExtSupportedVersions, svPayload)
	hybridOnlyExts = appendExtension(hybridOnlyExts, ExtKeyShare, encodeKeyShareExt(encodeKeyShareEntry(GroupX25519MLKEM768, hybridShare)))
	hybridOnlyExts = appendExtension(hybridOnlyExts, ExtServerName, encodeSNIExtension("fonts.gstatic.com"))
	parsedHybridOnly, err := ParseClientHello(buildRawClientHelloWithExtensions(random, random[:], hybridOnlyExts))
	if err != nil {
		t.Fatalf("ParseClientHello hybrid-only: %v", err)
	}
	if !parsedHybridOnly.HasKeyShareX25519 || !parsedHybridOnly.HasKeyShareMLKEM768 ||
		parsedHybridOnly.KeyShareX25519 != x25519Pub || !bytes.Equal(parsedHybridOnly.KeyShareMLKEM768, ek) {
		t.Fatalf("hybrid-only ClientHello failed to populate X25519 + ML-KEM: %+v", parsedHybridOnly)
	}

	// Negative ClientHello key_share cases: all rejected with ErrMalformedTLS,
	// key shares cleared, and SNI still extracted even when ExtKeyShare precedes ExtServerName.
	negCases := []struct {
		name string
		exts func() []byte
	}{
		{
			name: "mismatched_0x11ec_vs_0x001d",
			exts: func() []byte {
				var e []byte
				e = appendExtension(e, ExtKeyShare, encodeKeyShareExt(
					encodeKeyShareEntry(GroupX25519MLKEM768, mismatchedHybrid),
					encodeKeyShareEntry(GroupX25519, x25519Pub[:]),
				))
				e = appendExtension(e, ExtServerName, encodeSNIExtension("fonts.gstatic.com"))
				e = appendExtension(e, ExtSupportedVersions, svPayload)
				return e
			},
		},
		{
			name: "duplicate_key_share_extension",
			exts: func() []byte {
				var e []byte
				e = appendExtension(e, ExtKeyShare, encodeKeyShareExt(encodeKeyShareEntry(GroupX25519, x25519Pub[:])))
				e = appendExtension(e, ExtKeyShare, encodeKeyShareExt(encodeKeyShareEntry(GroupX25519MLKEM768, hybridShare)))
				e = appendExtension(e, ExtServerName, encodeSNIExtension("fonts.gstatic.com"))
				e = appendExtension(e, ExtSupportedVersions, svPayload)
				return e
			},
		},
		{
			name: "duplicate_x25519_group",
			exts: func() []byte {
				var e []byte
				e = appendExtension(e, ExtKeyShare, encodeKeyShareExt(
					encodeKeyShareEntry(GroupX25519, x25519Pub[:]),
					encodeKeyShareEntry(GroupX25519, x25519Pub[:]),
				))
				e = appendExtension(e, ExtServerName, encodeSNIExtension("fonts.gstatic.com"))
				e = appendExtension(e, ExtSupportedVersions, svPayload)
				return e
			},
		},
		{
			name: "duplicate_hybrid_group",
			exts: func() []byte {
				var e []byte
				e = appendExtension(e, ExtKeyShare, encodeKeyShareExt(
					encodeKeyShareEntry(GroupX25519MLKEM768, hybridShare),
					encodeKeyShareEntry(GroupX25519MLKEM768, hybridShare),
				))
				e = appendExtension(e, ExtServerName, encodeSNIExtension("fonts.gstatic.com"))
				e = appendExtension(e, ExtSupportedVersions, svPayload)
				return e
			},
		},
		{
			name: "wrong_x25519_length",
			exts: func() []byte {
				var e []byte
				e = appendExtension(e, ExtKeyShare, encodeKeyShareExt(encodeKeyShareEntry(GroupX25519, x25519Pub[:31])))
				e = appendExtension(e, ExtServerName, encodeSNIExtension("fonts.gstatic.com"))
				e = appendExtension(e, ExtSupportedVersions, svPayload)
				return e
			},
		},
		{
			name: "wrong_hybrid_length",
			exts: func() []byte {
				var e []byte
				e = appendExtension(e, ExtKeyShare, encodeKeyShareExt(encodeKeyShareEntry(GroupX25519MLKEM768, hybridShare[:len(hybridShare)-1])))
				e = appendExtension(e, ExtServerName, encodeSNIExtension("fonts.gstatic.com"))
				e = appendExtension(e, ExtSupportedVersions, svPayload)
				return e
			},
		},
	}
	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			got, parseErr := ParseClientHello(buildRawClientHelloWithExtensions(random, random[:], tc.exts()))
			if !errors.Is(parseErr, ErrMalformedTLS) {
				t.Fatalf("ParseClientHello(%s) err = %v, want ErrMalformedTLS", tc.name, parseErr)
			}
			if got.HasKeyShareX25519 || got.HasKeyShareMLKEM768 || got.KeyShareMLKEM768 != nil {
				t.Fatalf("ParseClientHello(%s) leaked key shares after error: %+v", tc.name, got)
			}
			if got.SNI != "fonts.gstatic.com" {
				t.Fatalf("ParseClientHello(%s) SNI = %q, want fonts.gstatic.com preserved for fallback routing", tc.name, got.SNI)
			}
		})
	}

	// ServerHello X25519MLKEM768 (1120B) and X25519 (32B) round-trip + malformed rejections.
	var serverHybridKS [mlkem.CiphertextSize768 + 32]byte
	copy(serverHybridKS[:mlkem.CiphertextSize768], ct)
	copy(serverHybridKS[mlkem.CiphertextSize768:], x25519Pub[:])
	shPQ := BuildServerHelloWithKeyShare(random, random[:], CipherSuiteAES128GCM, GroupX25519MLKEM768, serverHybridKS[:])
	parsedSHPQ, err := ParseServerHello(shPQ)
	if err != nil {
		t.Fatalf("ParseServerHello(PQ): %v", err)
	}
	validPQHeader := parsedSHPQ.SelectedTLS13 && parsedSHPQ.HasKeyShare && parsedSHPQ.KeyShareGroup == GroupX25519MLKEM768
	validPQKeys := bytes.Equal(parsedSHPQ.KeyShareMLKEM768CT, ct) && parsedSHPQ.KeyShareX25519 == x25519Pub
	if !validPQHeader || !validPQKeys {
		t.Fatalf("ParseServerHello(PQ) mismatch: %+v", parsedSHPQ)
	}
	shX := BuildServerHello(random, random[:], CipherSuiteChaCha20Poly1305, x25519Pub)
	parsedSHX, err := ParseServerHello(shX)
	if err != nil || !parsedSHX.HasKeyShare || parsedSHX.KeyShareGroup != GroupX25519 || parsedSHX.KeyShareX25519 != x25519Pub {
		t.Fatalf("ParseServerHello(X25519) = %+v err=%v", parsedSHX, err)
	}
	// Wrong 0x11ec length in ServerHello must fail.
	badSHLen := BuildServerHelloWithKeyShare(random, random[:], CipherSuiteAES128GCM, GroupX25519MLKEM768, serverHybridKS[:mlkem.CiphertextSize768+31])
	if _, err := ParseServerHello(badSHLen); !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("ParseServerHello(short 0x11ec) err = %v, want ErrMalformedTLS", err)
	}
	// Duplicate ExtKeyShare in ServerHello must fail.
	var dupSHExts []byte
	dupSHExts = appendExtension(dupSHExts, ExtSupportedVersions, []byte{0x03, 0x04})
	dupSHExts = appendExtension(dupSHExts, ExtKeyShare, encodeKeyShareEntry(GroupX25519, x25519Pub[:]))
	dupSHExts = appendExtension(dupSHExts, ExtKeyShare, encodeKeyShareEntry(GroupX25519, x25519Pub[:]))
	var dupSHBody []byte
	dupSHBody = binary.BigEndian.AppendUint16(dupSHBody, TLSVersion12)
	dupSHBody = append(dupSHBody, random[:]...)
	dupSHBody = append(dupSHBody, 0)
	dupSHBody = binary.BigEndian.AppendUint16(dupSHBody, CipherSuiteAES128GCM)
	dupSHBody = append(dupSHBody, 0)
	dupSHBody = binary.BigEndian.AppendUint16(dupSHBody, uint16(len(dupSHExts)))
	dupSHBody = append(dupSHBody, dupSHExts...)
	if gotDup, err := ParseServerHello(wrapHandshake(TLSHandshakeServerHello, dupSHBody)); !errors.Is(err, ErrMalformedTLS) || gotDup.SelectedTLS13 || gotDup.HasKeyShare {
		t.Fatalf("ParseServerHello(duplicate ExtKeyShare) = %+v err=%v, want zero + ErrMalformedTLS", gotDup, err)
	}
	// Duplicate ExtSupportedVersions (including conflicting 0x0304 then 0x0303) must fail with zero struct.
	var dupSVExts []byte
	dupSVExts = appendExtension(dupSVExts, ExtSupportedVersions, []byte{0x03, 0x04})
	dupSVExts = appendExtension(dupSVExts, ExtKeyShare, encodeKeyShareEntry(GroupX25519, x25519Pub[:]))
	dupSVExts = appendExtension(dupSVExts, ExtSupportedVersions, []byte{0x03, 0x03})
	var dupSVBody []byte
	dupSVBody = binary.BigEndian.AppendUint16(dupSVBody, TLSVersion12)
	dupSVBody = append(dupSVBody, random[:]...)
	dupSVBody = append(dupSVBody, 0)
	dupSVBody = binary.BigEndian.AppendUint16(dupSVBody, CipherSuiteAES128GCM)
	dupSVBody = append(dupSVBody, 0)
	dupSVBody = binary.BigEndian.AppendUint16(dupSVBody, uint16(len(dupSVExts)))
	dupSVBody = append(dupSVBody, dupSVExts...)
	if gotSV, err := ParseServerHello(wrapHandshake(TLSHandshakeServerHello, dupSVBody)); !errors.Is(err, ErrMalformedTLS) || gotSV.SelectedTLS13 || gotSV.HasKeyShare {
		t.Fatalf("ParseServerHello(duplicate ExtSupportedVersions) = %+v err=%v, want zero + ErrMalformedTLS", gotSV, err)
	}
}

func TestServerAllowsPQForSNI(t *testing.T) {
	cases := []struct {
		name         string
		sni          string
		fallbackAddr string
		forceCustom  bool
		want         bool
	}{
		{"catalog_pq_host", "fonts.gstatic.com", "fonts.gstatic.com:443", false, true},
		{"catalog_pq_apple", "swcdn.apple.com", "swcdn.apple.com:443", false, true},
		{"catalog_non_pq_quad9_external", "dns.quad9.net", "dns.quad9.net:443", false, false},
		{"catalog_non_pq_quad9_loopback_force", "dns.quad9.net", "127.0.0.1:443", true, false},
		{"catalog_non_pq_ubuntu", "archive.ubuntu.com", "127.0.0.1:443", true, false},
		{"custom_sni_external_default", "custom-origin.example", "203.0.113.10:443", false, false},
		{"custom_sni_empty_fallback_default", "custom-origin.example", "", false, false},
		{"custom_sni_loopback_v4", "custom-origin.example", "127.0.0.1:8443", false, true},
		{"custom_sni_loopback_v6", "custom-origin.example", "[::1]:8443", false, true},
		{"custom_sni_external_force", "custom-origin.example", "203.0.113.10:443", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ServerAllowsPQForSNI(tc.sni, tc.fallbackAddr, tc.forceCustom); got != tc.want {
				t.Fatalf("ServerAllowsPQForSNI(%q, %q, %t) = %t, want %t", tc.sni, tc.fallbackAddr, tc.forceCustom, got, tc.want)
			}
		})
	}
}
