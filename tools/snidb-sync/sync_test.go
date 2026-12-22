package main

import (
	"context"
	"crypto/tls"
	"go/parser"
	"go/token"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/veil"
)

type fakeProber struct {
	endpoints map[string]EndpointProbe
	cross     map[string]CrossSNIProbe
}

func (f fakeProber) ProbeEndpoint(_ context.Context, _, sniHost string) EndpointProbe {
	if pr, ok := f.endpoints[strings.ToLower(sniHost)]; ok {
		return pr
	}
	return EndpointProbe{TLSError: "unexpected host"}
}

func (f fakeProber) ProbeCrossSNI(_ context.Context, targetFallbackAddr, sniHost string, checkQUIC bool) CrossSNIProbe {
	key := strings.ToLower(targetFallbackAddr) + "->" + strings.ToLower(sniHost)
	if pr, ok := f.cross[key]; ok {
		pr.QUICChecked = checkQUIC
		return pr
	}
	return CrossSNIProbe{
		TLSOk:         true,
		TLSCurve:      tls.X25519MLKEM768,
		TLSServerPQ:   true,
		QUICChecked:   checkQUIC,
		QUICSupported: checkQUIC,
		QUICServerPQ:  checkQUIC,
		QUICStatus:    "SH(PQ)",
	}
}

func TestReconcileWireCompatFlagsCohortsAndCandidates(t *testing.T) {
	base := []veil.SNIProfile{
		{
			SlotID: 0, AddedInVersion: 1, Host: "dead.example", FallbackAddr: "dead.example:443",
			Class: veil.SNIClassUpdateOSS, Provider: veil.SNIProviderFastly,
			Flags: veil.SNIFlagTCP | veil.SNIFlagQUIC | veil.SNIFlagServerPQ, Cohort: "oss-dead",
			ALPN: []string{"h2", "http/1.1"}, Weight: 16, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
		},
		{
			SlotID: 1, AddedInVersion: 1, Host: "noquic.example", FallbackAddr: "noquic.example:443",
			Class: veil.SNIClassUpdateOSS, Provider: veil.SNIProviderFastly,
			Flags: veil.SNIFlagTCP | veil.SNIFlagQUIC | veil.SNIFlagServerPQ, Cohort: "oss-shared",
			ALPN: []string{"h2", "http/1.1"}, Weight: 16, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
		},
		{
			SlotID: 2, AddedInVersion: 1, Host: "goodquic.example", FallbackAddr: "goodquic.example:443",
			Class: veil.SNIClassUpdateOSS, Provider: veil.SNIProviderFastly,
			Flags: veil.SNIFlagTCP | veil.SNIFlagQUIC | veil.SNIFlagServerPQ, Cohort: "oss-shared",
			ALPN: []string{"h2", "http/1.1"}, Weight: 16, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
		},
		{
			SlotID: 3, AddedInVersion: 1, Host: "promote.example", FallbackAddr: "promote.example:443",
			Class: veil.SNIClassAppMedia, Provider: veil.SNIProviderApple,
			Flags: veil.SNIFlagTCP | veil.SNIFlagServerPQ, Cohort: "apple-h3",
			ALPN: []string{"h2", "http/1.1"}, Weight: 16, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2700,
		},
	}

	prober := fakeProber{
		endpoints: map[string]EndpointProbe{
			"dead.example":       {TLSOk: false, TLSError: "no such host"},
			"noquic.example":     {TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, ALPN: "h2", QUICSupported: false, QUICStatus: "TIMEOUT"},
			"goodquic.example":   {TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, ALPN: "h2", QUICSupported: true, QUICServerPQ: true, QUICStatus: "SH(PQ)"},
			"promote.example":    {TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, ALPN: "h2", QUICSupported: true, QUICServerPQ: true, QUICStatus: "SH(PQ)"},
			"newpeer.example":    {TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, ALPN: "h2", CertChainBytes: 2840, QUICSupported: true, QUICServerPQ: true, QUICStatus: "SH(PQ)"},
			"badcross.example":   {TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, ALPN: "h2", CertChainBytes: 2840, QUICSupported: true, QUICServerPQ: true, QUICStatus: "SH(PQ)"},
			"brokencand.example": {TLSOk: false, TLSError: "certificate mismatch"},
		},
		cross: map[string]CrossSNIProbe{
			"promote.example:443->badcross.example": {TLSOk: false, TLSError: "x509: wrong host"},
		},
	}

	// Guard: promoting QUIC or adding candidates without version bump must fail.
	if _, err := Reconcile(t.Context(), base, prober, ReconcileOptions{
		CurrentVersion:     2,
		TargetVersion:      2,
		AllowQUICPromotion: true,
	}); err == nil {
		t.Fatal("expected error when promoting FlagQUIC without version bump")
	}
	if _, err := Reconcile(t.Context(), base, prober, ReconcileOptions{
		CurrentVersion: 2,
		TargetVersion:  2,
		Candidates:     []CandidateSpec{{Host: "newpeer.example", Class: "app-media", Provider: "apple", Cohort: "apple-h3"}},
	}); err == nil {
		t.Fatal("expected error when appending candidates without version bump")
	}

	res, err := Reconcile(t.Context(), base, prober, ReconcileOptions{
		CurrentVersion:     2,
		TargetVersion:      3,
		AllowQUICPromotion: true,
		Workers:            4,
		Candidates: []CandidateSpec{
			{Host: "newpeer.example", Class: "app-media", Provider: "apple", Cohort: "apple-h3", Flags: []string{"high-volume"}},
			{Host: "badcross.example", Class: "app-media", Provider: "apple", Cohort: "apple-h3"},
			{Host: "brokencand.example", Class: "app-media", Provider: "apple", Cohort: "apple-h3"},
		},
	})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(res.Profiles) != 6 {
		t.Fatalf("reconciled profile count = %d, want 6", len(res.Profiles))
	}
	// Slot 0: dead host tombstoned in v3 while keeping SlotID=0 and legacy FlagQUIC for v1/v2 compat.
	p0 := res.Profiles[0]
	if p0.SlotID != 0 || p0.DeprecatedInVersion != 3 || p0.Flags&veil.SNIFlagDeprecated == 0 || p0.SupportsServerPQ() || !p0.SupportsQUIC() {
		t.Fatalf("slot 0 tombstone mismatch: %+v", p0)
	}
	// Slot 1 & 2: slot 1 drops FlagQUIC and splits from slot 2's cohort so cohort attributes stay uniform.
	p1, p2 := res.Profiles[1], res.Profiles[2]
	if p1.SupportsQUIC() || !p1.SupportsTCP() || !p1.SupportsServerPQ() {
		t.Fatalf("slot 1 demotion mismatch: %+v", p1)
	}
	if !p2.SupportsQUIC() || p2.Cohort == p1.Cohort {
		t.Fatalf("slot 1 and slot 2 should have distinct cohorts after QUIC demotion: p1=%q p2=%q", p1.Cohort, p2.Cohort)
	}
	// Slot 3: promoted to FlagQUIC; slot 4 joined cohort apple-h3; slot 5 failed cross-SNI and split cleanly.
	p3, p4, p5 := res.Profiles[3], res.Profiles[4], res.Profiles[5]
	if !p3.SupportsQUIC() || p4.SlotID != 4 || p4.AddedInVersion != 3 || p4.Cohort != "apple-h3" || p4.CertChainBytes != 2900 {
		t.Fatalf("promoted/appended cohort mismatch: p3=%+v p4=%+v", p3, p4)
	}
	if p5.SlotID != 5 || p5.Cohort == "apple-h3" {
		t.Fatalf("cross-SNI failing candidate slot 5 was not split out of apple-h3: %+v", p5)
	}
	if len(res.Rejected) != 1 || res.Rejected[0].Host != "brokencand.example" {
		t.Fatalf("rejected candidates = %+v, want [brokencand.example]", res.Rejected)
	}

	// Rendered Go source must parse cleanly with go/parser.
	rendered, err := RenderCatalog(3, res.Profiles)
	if err != nil {
		t.Fatalf("RenderCatalog: %v", err)
	}
	fset := token.NewFileSet()
	if _, err := parser.ParseFile(fset, "sni_db_catalog.go", rendered, parser.ParseComments); err != nil {
		t.Fatalf("generated catalog failed Go parse: %v\n%s", err, rendered)
	}
	if !strings.Contains(string(rendered), "const SNIDBVersion uint16 = 3") {
		t.Fatalf("generated catalog missing SNIDBVersion = 3")
	}
}

type sequenceProber struct {
	seq []EndpointProbe
	idx int
}

func (s *sequenceProber) ProbeEndpoint(_ context.Context, _, _ string) EndpointProbe {
	pr := s.seq[min(s.idx, len(s.seq)-1)]
	s.idx++
	return pr
}

func (s *sequenceProber) ProbeCrossSNI(_ context.Context, _, _ string, _ bool) CrossSNIProbe {
	return CrossSNIProbe{TLSOk: true, TLSCurve: tls.X25519}
}

func TestReconcileMixedECMPDoesNotFlapFlagServerPQ(t *testing.T) {
	base := []veil.SNIProfile{
		{
			SlotID: 0, AddedInVersion: 1, Host: "dns.quad9.net", FallbackAddr: "dns.quad9.net:443",
			Class: veil.SNIClassStandardsNet, Provider: veil.SNIProviderOSS,
			Flags: veil.SNIFlagTCP | veil.SNIFlagQUIC | veil.SNIFlagLikelyBypassMITM, Cohort: "standards-quad9",
			ALPN: []string{"h2", "http/1.1"}, Weight: 14, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
		},
	}
	prober := &sequenceProber{
		seq: []EndpointProbe{
			// Probe 0 hits a PQ TCP backend while QUIC speaks X25519; confirmation
			// probe 1 returns X25519 so neither FlagServerPQ nor FlagQUIC may flap.
			{TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, QUICSupported: true, QUICServerPQ: false, QUICStatus: "SH(X25519)"},
			{TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519, TLSServerPQ: false, QUICSupported: true, QUICServerPQ: false, QUICStatus: "SH(X25519)"},
		},
	}
	res, err := Reconcile(t.Context(), base, prober, ReconcileOptions{CurrentVersion: 3, TargetVersion: 3, Workers: -1})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if res.HasDrift() || res.RequiresVersionBump() {
		t.Fatalf("mixed ECMP host unexpectedly reported drift: changes=%+v", res.Changes)
	}
	if res.Profiles[0].SupportsServerPQ() || !res.Profiles[0].SupportsQUIC() {
		t.Fatalf("mixed ECMP host flapped flags: pq=%t quic=%t", res.Profiles[0].SupportsServerPQ(), res.Profiles[0].SupportsQUIC())
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "mixed ECMP") {
		t.Fatalf("expected mixed ECMP warning, got %v", res.Warnings)
	}
}

func TestQUICPacketParserRejectsMalformedAndSpoofedInputs(t *testing.T) {
	scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	gcm, iv, hp, err := deriveQUICInitialAEAD(scid, "server in")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Spoofed 1-byte 0xf0 and QUIC Version Negotiation (Version=0) must NOT match RETRY.
	for _, bogus := range [][]byte{
		{0xf0},
		{0xf0, 0x00, 0x00, 0x00, 0x00, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		// Valid v1 Retry header with matching SCID but truncated (< 16-byte Retry Integrity Tag).
		{0xf0, 0x00, 0x00, 0x00, 0x01, 8, 1, 2, 3, 4, 5, 6, 7, 8, 4, 9, 9, 9, 9, 1, 2, 3},
	} {
		if got := parseQUICServerFlight([][]byte{bogus}, scid, gcm, iv, hp); got == "RETRY" {
			t.Fatalf("bogus packet %x falsely classified as RETRY", bogus)
		}
	}

	// 2. Valid RFC 9000 v1 Retry echoing SCID + >= 16-byte Retry Integrity Tag succeeds.
	validRetry := append([]byte{0xf0, 0x00, 0x00, 0x00, 0x01, 8}, scid...)
	validRetry = append(validRetry, 4, 9, 9, 9, 9) // server SCID
	validRetry = append(validRetry, make([]byte, 20)...)
	if got := parseQUICServerFlight([][]byte{validRetry}, scid, gcm, iv, hp); got != "RETRY" {
		t.Fatalf("valid Retry classified as %q, want RETRY", got)
	}

	// 3. Truncated Initial with SCID overflow or huge varint token/packet length must not panic.
	malformedInitials := [][]byte{
		{0xc0, 0x00, 0x00, 0x00, 0x01, 0, 200, 1, 2},                                            // SCID length exceeds buffer
		{0xc0, 0x00, 0x00, 0x00, 0x01, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},    // 62-bit token length overflow
		{0xc0, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // 62-bit packet length overflow
	}
	for _, dg := range malformedInitials {
		_ = parseQUICServerFlight([][]byte{dg}, scid, gcm, iv, hp)
	}

	// 4. ACK frame with huge rangeCount (0x3fffffffffffffff) must terminate immediately without hanging.
	ackBomb := []byte{
		0x02,                                           // ACK frame
		0x00,                                           // largest acked
		0x00,                                           // ack delay
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // rangeCount = 2^62 - 1
		0x00, // first ack range
	}
	if chunks, closeSt := parseQUICInitialFrames(ackBomb); len(chunks) != 0 || closeSt != "" {
		t.Fatalf("ackBomb = (%v, %q), want empty", chunks, closeSt)
	}

	// 5. CRYPTO frame with huge 62-bit length must not panic.
	cryptoBomb := []byte{0x06, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if chunks, closeSt := parseQUICInitialFrames(cryptoBomb); len(chunks) != 0 || closeSt != "" {
		t.Fatalf("cryptoBomb = (%v, %q), want empty", chunks, closeSt)
	}
}

func TestReconcileExistingSlotCertChainBytesDriftWithoutVersionBump(t *testing.T) {
	base := []veil.SNIProfile{
		{
			SlotID: 0, AddedInVersion: 1, Host: "drift.example", FallbackAddr: "drift.example:443",
			Class: veil.SNIClassUpdateOSS, Provider: veil.SNIProviderFastly,
			Flags: veil.SNIFlagTCP | veil.SNIFlagServerPQ, Cohort: "oss-drift",
			ALPN: []string{"h2", "http/1.1"}, Weight: 16, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
		},
		{
			SlotID: 1, AddedInVersion: 1, Host: "clamp-high.example", FallbackAddr: "clamp-high.example:443",
			Class: veil.SNIClassUpdateMS, Provider: veil.SNIProviderMicrosoft,
			Flags: veil.SNIFlagTCP | veil.SNIFlagServerPQ, Cohort: "ms-high",
			ALPN: []string{"h2", "http/1.1"}, Weight: 16, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 4000,
		},
		{
			SlotID: 2, AddedInVersion: 1, Host: "small-delta.example", FallbackAddr: "small-delta.example:443",
			Class: veil.SNIClassWebAssets, Provider: veil.SNIProviderGoogle,
			Flags: veil.SNIFlagTCP | veil.SNIFlagServerPQ, Cohort: "google-small",
			ALPN: []string{"h2", "http/1.1"}, Weight: 16, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
		},
		{
			SlotID: 3, AddedInVersion: 1, Host: "clamp-low.example", FallbackAddr: "clamp-low.example:443",
			Class: veil.SNIClassStandardsNet, Provider: veil.SNIProviderCloudflare,
			Flags: veil.SNIFlagTCP | veil.SNIFlagServerPQ, Cohort: "cf-low",
			ALPN: []string{"h2", "http/1.1"}, Weight: 16, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
		},
	}

	prober := fakeProber{
		endpoints: map[string]EndpointProbe{
			"drift.example":       {TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, CertChainBytes: 3820},
			"clamp-high.example":  {TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, CertChainBytes: 7500},
			"small-delta.example": {TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, CertChainBytes: 2680},
			"clamp-low.example":   {TLSOk: true, TLSVersion: tls.VersionTLS13, TLSCurve: tls.X25519MLKEM768, TLSServerPQ: true, CertChainBytes: 1200},
		},
	}

	res, err := Reconcile(t.Context(), base, prober, ReconcileOptions{CurrentVersion: 3, TargetVersion: 3, Workers: 2})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !res.HasDrift() {
		t.Fatal("expected cert_chain_bytes drift")
	}
	if res.RequiresVersionBump() {
		t.Fatalf("cert_chain_bytes drift must not require version bump: %+v", res.Changes)
	}
	if got := res.Profiles[0].CertChainBytes; got != 3900 {
		t.Fatalf("slot 0 CertChainBytes = %d, want 3900", got)
	}
	if got := res.Profiles[1].CertChainBytes; got != 6000 {
		t.Fatalf("slot 1 CertChainBytes = %d, want 6000 (clamped high)", got)
	}
	if got := res.Profiles[2].CertChainBytes; got != 2600 {
		t.Fatalf("slot 2 CertChainBytes = %d, want 2600 (< 200B delta ignored)", got)
	}
	if got := res.Profiles[3].CertChainBytes; got != 2000 {
		t.Fatalf("slot 3 CertChainBytes = %d, want 2000 (clamped low)", got)
	}
	if len(res.Changes) != 3 {
		t.Fatalf("changes count = %d, want 3 (%+v)", len(res.Changes), res.Changes)
	}
	for _, ch := range res.Changes {
		if ch.Kind != "cert_chain_bytes" || !ch.Applied {
			t.Fatalf("unexpected drift item: %+v", ch)
		}
	}
}
