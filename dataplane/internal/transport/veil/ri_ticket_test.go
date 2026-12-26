package veil

import (
	"bytes"
	"errors"
	"math"
	"slices"
	"testing"
	"time"
)

func TestRICacheTicketRoundTripAndAADBinding(t *testing.T) {
	issuer := NewRICacheTicketIssuer()
	defer issuer.Wipe()

	now := time.Unix(1_760_000_000, 0).UTC()
	aadParams := RICacheTicketAADParams{
		ServerRouterHash:   [32]byte{0x11, 0x22},
		ServerStaticPublic: [32]byte{0x33, 0x44},
		AuthDomain:         [32]byte{0x55, 0x66},
		ShortID:            [ShortIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8},
		NetworkID:          105,
		Transport:          TransportVQUIC,
		HasAuthDomain:      true,
	}
	aad := BuildRICacheTicketAAD(aadParams)

	for _, keyType := range []uint16{7, 11} { // Ed25519, Red25519
		want := RICacheTicketClaims{
			ClientRouterHash:    [32]byte{0xaa, byte(keyType)},
			ClientRISHA256:      [32]byte{0xbb, byte(keyType)},
			ClientSigningPubKey: [32]byte{0xcc, byte(keyType)},
			SigningKeyType:      keyType,
			OrigFullRIAuthUnix:  now.Unix() - 120,
			IssuedAtUnix:        now.Unix(),
			AdmissionGen:        42,
		}
		ticket, err := issuer.Issue(want, aad, now)
		if err != nil {
			t.Fatalf("Issue(keyType=%d): %v", keyType, err)
		}
		got, usedPrev, err := issuer.Open(ticket[:], aad, now)
		if err != nil {
			t.Fatalf("Open(keyType=%d): %v", keyType, err)
		}
		if usedPrev {
			t.Fatalf("expected usedPrev=false immediately after Issue")
		}
		if got != want {
			t.Fatalf("claims mismatch:\ngot  %+v\nwant %+v", got, want)
		}

		// Tampered ciphertext byte must fail with ErrRICacheTicketInvalid.
		tampered := ticket
		tampered[len(tampered)-1] ^= 0x01
		if _, _, err := issuer.Open(tampered[:], aad, now); err != ErrRICacheTicketInvalid {
			t.Fatalf("Open(tampered) = %v, want ErrRICacheTicketInvalid", err)
		}

		// Every AAD dimension mismatch must fail with ErrRICacheTicketInvalid.
		mutations := []func(*RICacheTicketAADParams){
			func(p *RICacheTicketAADParams) { p.NetworkID++ },
			func(p *RICacheTicketAADParams) { p.Transport = TransportVTLS },
			func(p *RICacheTicketAADParams) { p.ServerRouterHash[0] ^= 0xff },
			func(p *RICacheTicketAADParams) { p.ServerStaticPublic[0] ^= 0xff },
			func(p *RICacheTicketAADParams) { p.ShortID[0] ^= 0xff },
			func(p *RICacheTicketAADParams) { p.AuthDomain[0] ^= 0xff },
			func(p *RICacheTicketAADParams) { p.HasAuthDomain = false },
		}
		for i, mutate := range mutations {
			p := aadParams
			mutate(&p)
			badAAD := BuildRICacheTicketAAD(p)
			if _, _, err := issuer.Open(ticket[:], badAAD, now); err != ErrRICacheTicketInvalid {
				t.Fatalf("AAD mutation %d: Open = %v, want ErrRICacheTicketInvalid", i, err)
			}
		}
	}
}

func TestRICacheTicketLazyRotationNonceUniquenessAndWipe(t *testing.T) {
	issuer := NewRICacheTicketIssuer()
	now := time.Unix(1_760_000_000, 0).UTC()
	aad := BuildRICacheTicketAAD(RICacheTicketAADParams{NetworkID: 105, Transport: TransportVTLS})
	claims := RICacheTicketClaims{
		ClientRouterHash:   [32]byte{1},
		ClientRISHA256:     [32]byte{2},
		SigningKeyType:     7,
		OrigFullRIAuthUnix: now.Unix(),
		IssuedAtUnix:       now.Unix(),
	}

	t1, err := issuer.Issue(claims, aad, now)
	if err != nil {
		t.Fatal(err)
	}
	t2, err := issuer.Issue(claims, aad, now)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(t1[4:16], t2[4:16]) {
		t.Fatal("monotonic counter nonces collided on same-timestamp Issue")
	}

	// After 45m rotation, t1 still opens under prevKey (usedPrev=true).
	t45 := now.Add(RICacheKeyRotateInterval)
	t3, err := issuer.Issue(claims, aad, t45)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(t1[:4], t3[:4]) {
		t.Fatal("expected fresh keyID after 45m rotation")
	}
	if _, usedPrev, err := issuer.Open(t1[:], aad, t45); err != nil || !usedPrev {
		t.Fatalf("Open(t1 at +45m) = (usedPrev=%t, err=%v), want (true, nil)", usedPrev, err)
	}
	if _, usedPrev, err := issuer.Open(t3[:], aad, t45); err != nil || usedPrev {
		t.Fatalf("Open(t3 at +45m) = (usedPrev=%t, err=%v), want (false, nil)", usedPrev, err)
	}

	// After second 45m rotation (+90m), t1's key is expired (ErrRICacheTicketKeyUnknown).
	t90 := now.Add(2 * RICacheKeyRotateInterval)
	if _, _, err := issuer.Open(t1[:], aad, t90); err != ErrRICacheTicketKeyUnknown {
		t.Fatalf("Open(t1 at +90m) = %v, want ErrRICacheTicketKeyUnknown", err)
	}

	// Wipe clears all RAM keys (simulating server restart).
	issuer.Wipe()
	if _, _, err := issuer.Open(t3[:], aad, t90); err != ErrRICacheTicketKeyUnknown {
		t.Fatalf("Open(t3 after Wipe) = %v, want ErrRICacheTicketKeyUnknown", err)
	}
}

func TestRICacheClientAndServerCaches(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	peer := [32]byte{0x09}
	srvPub := [32]byte{0x10}
	idDigest := [32]byte{0x20}
	riHash := [32]byte{0x30}

	cc := NewClientRICache(2)
	cc.Put(peer, ClientRICacheEntry{
		Ticket:                 [RICacheTicketSize]byte{0xaa},
		ClientRISHA256:         riHash,
		ClientRIIdentityDigest: idDigest,
		ClientRIPublishedUnix:  now.Unix(),
		ServerStaticPublic:     srvPub,
	}, now)
	// Survives routine 30m refresh (same identityDigest, < 75m publish age).
	if _, ok := cc.Get(peer, srvPub, idDigest, now.Add(35*time.Minute)); !ok {
		t.Fatal("expected client cache hit at +35m with matching identityDigest")
	}
	// Invalidated once published age reaches 75m.
	if _, ok := cc.Get(peer, srvPub, idDigest, now.Add(RICacheRefreshMargin)); ok {
		t.Fatal("expected client cache miss at +75m refresh margin")
	}
	// Invalidated when identityDigest changes (keys/addresses changed).
	cc.Put(peer, ClientRICacheEntry{
		Ticket:                 [RICacheTicketSize]byte{0xbb},
		ClientRISHA256:         riHash,
		ClientRIIdentityDigest: idDigest,
		ClientRIPublishedUnix:  now.Unix(),
		ServerStaticPublic:     srvPub,
	}, now)
	if _, ok := cc.Get(peer, srvPub, [32]byte{0x21}, now.Add(time.Minute)); ok {
		t.Fatal("expected client cache miss on changed identityDigest")
	}

	sc := NewServerRICache(2)
	raw := []byte("signed-router-info-bytes")
	sc.Put(peer, riHash, raw, now.Unix(), now)
	gotRaw, gotPub, ok := sc.Get(peer, riHash, now.Add(89*time.Minute))
	if !ok || !bytes.Equal(gotRaw, raw) || gotPub != now.Unix() {
		t.Fatalf("ServerRICache.Get(+89m) = (%q, %d, %t), want hit", gotRaw, gotPub, ok)
	}
	if _, _, ok := sc.Get(peer, riHash, now.Add(91*time.Minute)); ok {
		t.Fatal("expected ServerRICache miss after 90m TTL")
	}
	sc.Put(peer, riHash, raw, now.Unix(), now)
	sc.DeletePeer(peer)
	if _, _, ok := sc.Get(peer, riHash, now); ok {
		t.Fatal("expected ServerRICache miss after DeletePeer")
	}
}

func TestAutoPinServerPolicyHighVolumeH2CoverageAndExclusion(t *testing.T) {
	for _, kind := range []TransportKind{TransportVTLS, TransportVQUIC} {
		cohorts := collectCohortsMatching(ClassAllDefault&^ClassStandardsNet, kind, 0, true, func(entry SNIProfile) bool {
			return entry.Flags&FlagHighVolumeNatural != 0 && slices.Contains(entry.ALPN, "h2")
		})
		providers := countDistinctCohortProviders(cohorts)
		if providers < 6 {
			t.Fatalf("kind=%v distinct high-volume h2 PQ providers = %d, want >= 6", kind, providers)
		}
		for i := range 64 {
			var seed [32]byte
			seed[0] = byte(i)
			seed[1] = byte(i * 7)
			pol := AutoPinServerPolicyHighVolumeH2(seed, kind, 0)
			if pol.Slots.IsZero() {
				t.Fatalf("kind=%v seed=%d returned empty Slots", kind, i)
			}
			for slot := range uint16(MaxSNISlots) {
				if !pol.Slots.Has(slot) {
					continue
				}
				prof, ok := LookupSNISlot(slot)
				if !ok {
					t.Fatalf("unknown slot %d", slot)
				}
				if prof.Class&ClassStandardsNet != 0 {
					t.Fatalf("kind=%v pinned DoH/standards-net host %s", kind, prof.Host)
				}
				if prof.Flags&FlagHighVolumeNatural == 0 {
					t.Fatalf("kind=%v pinned non-high-volume host %s", kind, prof.Host)
				}
				if !slices.Contains(prof.ALPN, "h2") {
					t.Fatalf("kind=%v pinned non-h2 host %s (alpn=%v)", kind, prof.Host, prof.ALPN)
				}
			}
		}

		// When deniedProviders leaves < 3 providers, falls back to AutoPinServerPolicy.
		var seed [32]byte
		seed[0] = 0x42
		allDenied := ^SNIProviderMask(0) &^ ProviderGoogle
		got := AutoPinServerPolicyHighVolumeH2(seed, kind, allDenied)
		want := AutoPinServerPolicy(seed, kind, allDenied)
		if got.Slots != want.Slots || got.FallbackAddr != want.FallbackAddr {
			t.Fatalf("fallback mismatch when < 3 providers remain: got=%+v want=%+v", got, want)
		}
	}
}

func TestSNIPickerExpireAffinityNoCooldownPenalty(t *testing.T) {
	now := time.Unix(1_760_000_000, 0).UTC()
	picker := NewSNIPicker(SNIPickerConfig{LocalSeed: [32]byte{0x5a}})
	peer := [32]byte{0x77}
	req := SNIPickRequest{
		Peer:        peer,
		Transport:   TransportVQUIC,
		AllowedSNIs: []string{"fonts.gstatic.com"},
		Now:         now,
	}
	p1, ok := picker.Pick(req)
	if !ok || p1.Host != "fonts.gstatic.com" {
		t.Fatalf("first Pick = (%+v, %t)", p1, ok)
	}
	picker.ExpireAffinity(peer, TransportVQUIC)
	// ExpireAffinity clears sticky affinity without putting the host on cooldown.
	picker.mu.Lock()
	_, stillSticky := picker.affinity[affinityKey{peer: peer, transport: TransportVQUIC}]
	cooledDown := picker.isCooledDownLocked(p1.Host, TransportVQUIC, now.UnixNano())
	picker.mu.Unlock()
	if stillSticky {
		t.Fatal("expected ExpireAffinity to clear affinity entry")
	}
	if cooledDown {
		t.Fatal("expected ExpireAffinity NOT to place host on failure cooldown")
	}
}

func TestRICacheTicketIdleGapPreservesValidTicket(t *testing.T) {
	issuer := NewRICacheTicketIssuer()
	t0 := time.Unix(1_760_000_000, 0).UTC()
	aad := BuildRICacheTicketAAD(RICacheTicketAADParams{
		ServerRouterHash:   [32]byte{1},
		ServerStaticPublic: [32]byte{2},
		ShortID:            [ShortIDSize]byte{3},
		NetworkID:          105,
		Transport:          TransportVQUIC,
	})
	claims := RICacheTicketClaims{
		ClientRouterHash:    [32]byte{9},
		ClientRISHA256:      [32]byte{8},
		ClientSigningPubKey: [32]byte{7},
		SigningKeyType:      7,
		OrigFullRIAuthUnix:  t0.Unix(),
		IssuedAtUnix:        t0.Unix(),
		AdmissionGen:        1,
	}
	// Seed curKey at t0, then issue a ticket at t0 + 44m under curKey.
	if _, err := issuer.Issue(claims, aad, t0); err != nil {
		t.Fatalf("seed Issue: %v", err)
	}
	tIssue := t0.Add(44 * time.Minute)
	claims.IssuedAtUnix = tIssue.Unix()
	ticket, err := issuer.Issue(claims, aad, tIssue)
	if err != nil {
		t.Fatalf("Issue at +44m: %v", err)
	}
	// Idle server gap until t0 + 91m (ticket is 47m old, well within 90m TTL).
	opened, usedPrev, err := issuer.Open(ticket[:], aad, t0.Add(91*time.Minute))
	if err != nil {
		t.Fatalf("Open after 91m idle gap failed: %v", err)
	}
	if !usedPrev {
		t.Fatal("expected ticket issued under demoted curKey to report usedPrev=true")
	}
	if opened.ClientRouterHash != claims.ClientRouterHash {
		t.Fatal("opened claims mismatch")
	}
	// Verify a fresh issuer with NO intermediate Open/Issue calls drops curKey
	// directly once past curRotatedAt + 135m (45m rotate + 90m TTL).
	freshIssuer := NewRICacheTicketIssuer()
	if _, err := freshIssuer.Issue(claims, aad, t0); err != nil {
		t.Fatalf("fresh seed Issue: %v", err)
	}
	freshTicket, err := freshIssuer.Issue(claims, aad, tIssue)
	if err != nil {
		t.Fatalf("fresh Issue at +44m: %v", err)
	}
	if _, _, err := freshIssuer.Open(freshTicket[:], aad, t0.Add(136*time.Minute)); !errors.Is(err, ErrRICacheTicketKeyUnknown) {
		t.Fatalf("fresh Open past 135m = %v, want ErrRICacheTicketKeyUnknown", err)
	}
}

func TestRICachePublishedExpiredOverflowSafe(t *testing.T) {
	const (
		marginSec = int64(RICacheRefreshMargin / time.Second)
		skewSec   = int64(RICacheMaxFutureSkew / time.Second)
	)
	cases := []struct {
		name         string
		nowSec       int64
		publishedSec int64
		wantExpired  bool
	}{
		{"fresh", 1_760_000_000, 1_760_000_000, false},
		{"just_before_margin", 1_760_000_000 + marginSec - 1, 1_760_000_000, false},
		{"at_margin", 1_760_000_000 + marginSec, 1_760_000_000, true},
		{"within_future_skew", 1_760_000_000, 1_760_000_000 + skewSec, false},
		{"past_future_skew", 1_760_000_000, 1_760_000_000 + skewSec + 1, true},
		{"max_int64_published", 1_760_000_000, math.MaxInt64, true},
		{"min_int64_now_pos_pub", math.MinInt64, 1_760_000_000, true},
		{"max_int64_now_pos_pub", math.MaxInt64, 1, true},
		{"min_int64_pub_pos_now", 1, math.MinInt64, true},
	}
	for _, tc := range cases {
		if got := riCachePublishedExpired(tc.nowSec, tc.publishedSec); got != tc.wantExpired {
			t.Errorf("%s: riCachePublishedExpired(%d, %d) = %t, want %t", tc.name, tc.nowSec, tc.publishedSec, got, tc.wantExpired)
		}
	}
}
