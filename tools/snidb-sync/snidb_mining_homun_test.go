package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"go/format"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/veil"
)

type scriptedProber struct {
	mu          sync.Mutex
	endpointSeq map[string][]EndpointProbe
	endpointIdx map[string]int
	cross       map[string]CrossSNIProbe
}

func (s *scriptedProber) ProbeEndpoint(_ context.Context, _, sniHost string) EndpointProbe {
	key := strings.ToLower(sniHost)
	s.mu.Lock()
	seq := s.endpointSeq[key]
	if len(seq) == 0 {
		s.mu.Unlock()
		return EndpointProbe{TLSError: "missing"}
	}
	idx := s.endpointIdx[key]
	s.endpointIdx[key] = idx + 1
	s.mu.Unlock()
	return seq[min(idx, len(seq)-1)]
}

func (s *scriptedProber) ProbeCrossSNI(_ context.Context, targetFallbackAddr, sniHost string, checkQUIC bool) CrossSNIProbe {
	key := strings.ToLower(targetFallbackAddr) + "->" + strings.ToLower(sniHost)
	if pr, ok := s.cross[key]; ok {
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

// TestReconcileMixedECMPPQToX25519PreservesQUICHomun reproduces a real bug in
// reconcileSingleExistingSlot: when an existing FlagServerPQ|FlagQUIC slot sees
// an initial X25519 TCP+QUIC probe from a mixed-ECMP host (or transient failure
// on confirmation), confirmPQTransition correctly keeps FlagServerPQ=true, yet
// line 258 unconditionally strips FlagQUIC using the unconfirmed initial probe
// and emits a contradictory "TCP negotiated PQ" warning.
func TestReconcileMixedECMPPQToX25519PreservesQUICHomun(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		confirmIsMixed := t.Draw("confirm_mixed", gen.Bool())
		hadQUIC := t.Draw("had_quic", gen.Bool())
		allowPromotion := t.Draw("allow_promotion", gen.Bool())
		quicStatus := t.Draw("quic_status", gen.OneOf("SH(X25519)", "NO_SH(0B)"))
		t.CoverBool("confirm_mixed", 20, 20, confirmIsMixed)
		t.CoverBool("had_quic", 20, 20, hadQUIC)
		t.CoverBool("allow_promotion", 20, 20, allowPromotion)

		flags := veil.SNIFlagTCP | veil.SNIFlagServerPQ
		if hadQUIC {
			flags |= veil.SNIFlagQUIC
		}
		base := []veil.SNIProfile{
			{
				SlotID:         0,
				AddedInVersion: 1,
				Host:           "pq-ecmp.example",
				FallbackAddr:   "pq-ecmp.example:443",
				Class:          veil.SNIClassStandardsNet,
				Provider:       veil.SNIProviderOSS,
				Flags:          flags,
				Cohort:         "pq-ecmp",
				ALPN:           []string{"h2", "http/1.1"},
				Weight:         14,
				PeakEndHour:    24,
				SessionTTL:     45 * time.Minute,
				Cooldown:       15 * time.Minute,
				CertChainBytes: 2500,
			},
		}
		initial := EndpointProbe{
			TLSOk:         true,
			TLSVersion:    tls.VersionTLS13,
			TLSCurve:      tls.X25519,
			TLSServerPQ:   false,
			QUICSupported: true,
			QUICServerPQ:  false,
			QUICStatus:    quicStatus,
		}
		confirm := EndpointProbe{
			TLSOk:         confirmIsMixed,
			TLSVersion:    tls.VersionTLS13,
			TLSCurve:      tls.X25519MLKEM768,
			TLSServerPQ:   confirmIsMixed,
			TLSError:      "transient reset",
			QUICSupported: true,
			QUICServerPQ:  confirmIsMixed,
			QUICStatus:    "SH(PQ)",
		}
		prober := &scriptedProber{
			endpointSeq: map[string][]EndpointProbe{"pq-ecmp.example": {initial, confirm}},
			endpointIdx: make(map[string]int),
		}
		res, err := Reconcile(t.Context(), base, prober, ReconcileOptions{
			CurrentVersion:     3,
			TargetVersion:      4,
			AllowQUICPromotion: allowPromotion,
			Workers:            1,
		})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		if !res.Profiles[0].SupportsServerPQ() {
			t.Fatalf("expected FlagServerPQ preserved when transition was unconfirmed")
		}
		if res.Profiles[0].SupportsQUIC() != hadQUIC {
			t.FailureID("snidb:mixed_ecmp_mutates_flag_quic")
			t.Fatalf("unconfirmed PQ->X25519 probe changed FlagQUIC from %t to %t (confirmMixed=%t, allowPromotion=%t, quicStatus=%s, changes=%+v, warnings=%v)",
				hadQUIC, res.Profiles[0].SupportsQUIC(), confirmIsMixed, allowPromotion, quicStatus, res.Changes, res.Warnings)
		}
	}, homun.WithChecks(60), homun.WithStrictCoverage())
}

func drawSlotAndProbe(t *homun.T, idx int, allClasses, allProviders []string) (veil.SNIProfile, EndpointProbe) {
	host := fmt.Sprintf("slot%d.example", idx)
	className := t.Draw("slot_class", gen.ElementOf(allClasses))
	provName := t.Draw("slot_prov", gen.ElementOf(allProviders))
	classMask, _ := parseSingleClass(className)
	provMask, _ := parseSingleProvider(provName)
	hasQUIC := t.Draw("slot_quic", gen.Bool())
	hasPQ := t.Draw("slot_pq", gen.Bool())
	flags := veil.SNIFlagTCP
	if hasQUIC {
		flags |= veil.SNIFlagQUIC
	}
	if hasPQ {
		flags |= veil.SNIFlagServerPQ
	}
	cohort := t.Draw("slot_cohort", gen.OneOf("c0", "c1"))
	profile := veil.SNIProfile{
		SlotID:         uint16(idx),
		AddedInVersion: 1,
		Host:           host,
		FallbackAddr:   host + ":443",
		Class:          classMask,
		Provider:       provMask,
		Flags:          flags,
		Cohort:         cohort,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         12,
		PeakEndHour:    24,
		SessionTTL:     45 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2600,
	}
	tlsOK := t.Draw("tls_ok", gen.BoolP(0.8))
	tlsPQ := t.Draw("tls_pq", gen.Bool())
	quicOK := t.Draw("quic_ok", gen.Bool())
	quicPQ := tlsPQ && quicOK
	qStatus := "TIMEOUT"
	if quicOK {
		qStatus = "SH(X25519)"
		if quicPQ {
			qStatus = "SH(PQ)"
		}
	}
	curve := tls.X25519
	if tlsPQ {
		curve = tls.X25519MLKEM768
	}
	probe := EndpointProbe{
		TLSOk:          tlsOK,
		TLSVersion:     tls.VersionTLS13,
		TLSCurve:       curve,
		TLSServerPQ:    tlsPQ,
		ALPN:           "h2",
		CertChainBytes: 2600,
		TLSError:       "dial failed",
		QUICSupported:  quicOK,
		QUICServerPQ:   quicPQ,
		QUICStatus:     qStatus,
	}
	return profile, probe
}

func TestReconcileInvariantsHomun(t *testing.T) {
	allClasses := []string{
		"update-apple", "update-ms", "update-oss", "app-media", "web-assets",
		"dev-registry", "vendor-buckets", "standards-net", "pinned-enterprise",
	}
	allProviders := []string{
		"apple", "microsoft", "google", "cloudflare", "fastly", "aws-vendor", "oss",
	}
	homun.Check(t, func(t *homun.T) {
		nSlots := t.Draw("n_slots", gen.IntRange(0, 6))
		bump := t.Draw("bump", gen.BoolP(0.7))
		nCands := 0
		allowQUIC := false
		if bump {
			nCands = t.Draw("n_cands", gen.IntRange(0, 4))
			allowQUIC = t.Draw("allow_quic", gen.Bool())
		}
		curVer := uint16(3)
		tgtVer := curVer
		if bump {
			tgtVer = curVer + 1
		}
		t.CoverBool("bump", 20, 10, bump)

		base := make([]veil.SNIProfile, nSlots)
		seq := make(map[string][]EndpointProbe, nSlots+nCands)
		for i := range nSlots {
			profile, probe := drawSlotAndProbe(t, i, allClasses, allProviders)
			base[i] = profile
			seq[profile.Host] = []EndpointProbe{probe}
		}

		cands := make([]CandidateSpec, nCands)
		for i := range nCands {
			host := fmt.Sprintf("cand%d.example", i)
			if i > 0 && t.Draw("dup_cand", gen.Chance(1, 5)) {
				host = "CAND0.EXAMPLE "
			}
			cands[i] = CandidateSpec{
				Host:     host,
				Class:    t.Draw("cand_class", gen.ElementOf(allClasses)),
				Provider: t.Draw("cand_prov", gen.ElementOf(allProviders)),
				Cohort:   t.Draw("cand_cohort", gen.OneOf("c0", "c1", "c2")),
			}
			tlsOK := t.Draw("cand_tls_ok", gen.BoolP(0.75))
			tlsPQ := t.Draw("cand_pq", gen.Bool())
			quicOK := t.Draw("cand_quic", gen.Bool())
			qStatus := "TIMEOUT"
			if quicOK {
				qStatus = "SH(X25519)"
				if tlsPQ {
					qStatus = "SH(PQ)"
				}
			}
			seq[strings.ToLower(strings.TrimSpace(host))] = []EndpointProbe{{
				TLSOk:          tlsOK,
				TLSVersion:     tls.VersionTLS13,
				TLSCurve:       tls.X25519,
				TLSServerPQ:    tlsPQ,
				ALPN:           "h2",
				CertChainBytes: 2800,
				QUICSupported:  quicOK,
				QUICServerPQ:   tlsPQ && quicOK,
				QUICStatus:     qStatus,
			}}
		}

		cross := make(map[string]CrossSNIProbe)
		total := nSlots + nCands
		for i := range total {
			for j := range total {
				if i == j {
					continue
				}
				if t.Draw("cross_fail", gen.Chance(1, 4)) {
					hi := fmt.Sprintf("slot%d.example", i)
					if i >= nSlots {
						hi = fmt.Sprintf("cand%d.example", i-nSlots)
					}
					hj := fmt.Sprintf("slot%d.example", j)
					if j >= nSlots {
						hj = fmt.Sprintf("cand%d.example", j-nSlots)
					}
					cross[hi+":443->"+hj] = CrossSNIProbe{TLSOk: false, TLSError: "mismatch"}
				}
			}
		}

		prober := &scriptedProber{
			endpointSeq: seq,
			endpointIdx: make(map[string]int),
			cross:       cross,
		}
		res, err := Reconcile(t.Context(), base, prober, ReconcileOptions{
			CurrentVersion:     curVer,
			TargetVersion:      tgtVer,
			AllowQUICPromotion: allowQUIC,
			Workers:            2,
			Candidates:         cands,
		})
		if err != nil {
			t.Fatalf("Reconcile: %v", err)
		}

		// Invariant 1: SlotIDs contiguous, existing slots never move/rename.
		if len(res.Profiles) < len(base) {
			t.Fatalf("profiles shrank from %d to %d", len(base), len(res.Profiles))
		}
		for i, p := range res.Profiles {
			if p.SlotID != uint16(i) {
				t.Fatalf("slot %d has SlotID %d", i, p.SlotID)
			}
			if i < len(base) {
				if p.Host != base[i].Host || p.AddedInVersion != base[i].AddedInVersion {
					t.Fatalf("slot %d mutated identity: got %+v want %+v", i, p, base[i])
				}
				if !p.ActiveInVersion(tgtVer) && p.SupportsQUIC() != base[i].SupportsQUIC() {
					t.Fatalf("deprecated slot %d changed legacy FlagQUIC", i)
				}
			}
		}

		// Invariant 2: Active cohorts share uniform cohortSig and pass bidirectional cross-SNI.
		cohortSigs := make(map[string]cohortSig)
		members := make(map[string][]veil.SNIProfile)
		for _, p := range res.Profiles {
			if !p.ActiveInVersion(tgtVer) {
				continue
			}
			sig := profileCohortSig(p)
			if prev, ok := cohortSigs[p.Cohort]; ok && prev != sig {
				t.Fatalf("cohort %q has mixed sigs: %+v vs %+v", p.Cohort, prev, sig)
			}
			cohortSigs[p.Cohort] = sig
			members[p.Cohort] = append(members[p.Cohort], p)
		}
		for cohort, group := range members {
			for i := range group {
				for j := i + 1; j < len(group); j++ {
					pa, pb := group[i], group[j]
					if _, bad := cross[pa.FallbackAddr+"->"+pb.Host]; bad {
						t.Fatalf("cohort %q kept failing cross-SNI pair %s->%s", cohort, pa.Host, pb.Host)
					}
					if _, bad := cross[pb.FallbackAddr+"->"+pa.Host]; bad {
						t.Fatalf("cohort %q kept failing cross-SNI pair %s->%s", cohort, pb.Host, pa.Host)
					}
				}
			}
		}

		// Invariant 3: Wire-visible mutations imply RequiresVersionBump().
		wireChanged := len(res.Profiles) != len(base)
		for i := range base {
			if res.Profiles[i].DeprecatedInVersion != base[i].DeprecatedInVersion ||
				res.Profiles[i].SupportsQUIC() != base[i].SupportsQUIC() {
				wireChanged = true
			}
		}
		if wireChanged && !res.RequiresVersionBump() {
			t.Fatalf("wire-visible change not flagged by RequiresVersionBump(): changes=%+v", res.Changes)
		}

		// Invariant 4: Rendered catalog always parses and is gofmt-clean.
		src, err := RenderCatalog(tgtVer, res.Profiles)
		if err != nil {
			t.Fatalf("RenderCatalog: %v", err)
		}
		if _, err := parser.ParseFile(token.NewFileSet(), "sni_db_catalog.go", src, parser.ParseComments); err != nil {
			t.Fatalf("RenderCatalog parse error: %v", err)
		}
		formatted, err := format.Source(src)
		if err != nil || !bytes.Equal(src, formatted) {
			t.Fatalf("RenderCatalog output not gofmt-clean: err=%v", err)
		}
	}, homun.WithChecks(100), homun.WithSwarm(), homun.WithStrictCoverage())
}

func TestClassProviderRoundTripExhaust(t *testing.T) {
	classes := []veil.SNIClassMask{
		veil.SNIClassUpdateApple, veil.SNIClassUpdateMS, veil.SNIClassUpdateOSS,
		veil.SNIClassAppMedia, veil.SNIClassWebAssets, veil.SNIClassDevRegistry,
		veil.SNIClassVendorBuckets, veil.SNIClassStandardsNet, veil.SNIClassPinnedEnterprise,
	}
	classTokens := []string{
		"update-apple", "update-ms", "update-oss",
		"app-media", "web-assets", "dev-registry",
		"vendor-buckets", "standards-net", "pinned-enterprise",
	}
	providers := []veil.SNIProviderMask{
		veil.SNIProviderApple, veil.SNIProviderMicrosoft, veil.SNIProviderGoogle,
		veil.SNIProviderCloudflare, veil.SNIProviderFastly, veil.SNIProviderAWSVendor,
		veil.SNIProviderOSS,
	}
	providerTokens := []string{
		"apple", "microsoft", "google", "cloudflare", "fastly", "aws-vendor", "oss",
	}
	homun.Exhaust(t, func(t *homun.T) {
		ci := t.Draw("class_idx", gen.Index(len(classes)))
		pi := t.Draw("prov_idx", gen.Index(len(providers)))
		gotC, err := parseSingleClass(classTokens[ci])
		if err != nil || gotC != classes[ci] {
			t.Fatalf("parseSingleClass(%q) = %v, %v; want %v", classTokens[ci], gotC, err, classes[ci])
		}
		if strings.HasPrefix(classConstName(gotC), "SNIClassMask(") {
			t.Fatalf("missing constant name for class %v", gotC)
		}
		gotP, err := parseSingleProvider(providerTokens[pi])
		if err != nil || gotP != providers[pi] {
			t.Fatalf("parseSingleProvider(%q) = %v, %v; want %v", providerTokens[pi], gotP, err, providers[pi])
		}
		if strings.HasPrefix(providerConstName(gotP), "SNIProviderMask(") {
			t.Fatalf("missing constant name for provider %v", gotP)
		}
	})
}

func TestQUICParserRobustnessHomun(t *testing.T) {
	scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	gcm, iv, hp, err := deriveQUICInitialAEAD(scid, "server in")
	if err != nil {
		t.Fatal(err)
	}
	homun.Check(t, func(t *homun.T) {
		dg := t.Draw("dg", gen.Bytes(0, 180))
		scidLen := t.Draw("scid_len", gen.IntRange(0, 8))
		_ = parseQUICServerFlight([][]byte{dg}, scid[:scidLen], gcm, iv, hp)
		_, _ = parseQUICInitialFrames(dg)
		_ = classifyQUICServerHello(dg, t.Draw("matched_hs", gen.Bool()))
		if v, n := readQUICVarint(dg); n > 0 {
			if n != 1 && n != 2 && n != 4 && n != 8 {
				t.Fatalf("invalid varint byte length %d", n)
			}
			if n > len(dg) || v >= (uint64(1)<<62) {
				t.Fatalf("invalid varint (%d, %d) for len %d", v, n, len(dg))
			}
		}
		// Ensure reassembleCryptoStream handles overflow offsets safely.
		off := t.Draw("chunk_off", gen.OneOf(uint64(0), uint64(4), uint64(16384), uint64(math.MaxUint64-1), uint64(math.MaxUint64)))
		payload := t.Draw("chunk_data", gen.Bytes(0, 32))
		res := reassembleCryptoStream([]quicCryptoChunk{{off: off, data: payload}})
		if len(res) > 16384 {
			t.Fatalf("reassembleCryptoStream exceeded cap: len=%d", len(res))
		}
	}, homun.WithChecks(300), homun.WithSwarm())
}

func TestLoadCandidatesCorruptAndValidHomun(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "candidates.json")
		cands := []CandidateSpec{{
			Host:     "edge.example",
			Class:    t.Draw("class", gen.OneOf("app-media", "update-oss", "standards-net")),
			Provider: t.Draw("prov", gen.OneOf("apple", "fastly", "oss")),
			Cohort:   "edge",
		}}
		valid, err := json.Marshal(cands)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		t.Choose("mode",
			homun.Case("valid_roundtrip", func(t *homun.T) {
				if err := os.WriteFile(p, valid, 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				got, err := LoadCandidates(p)
				if err != nil || len(got) != 1 || got[0].Host != "edge.example" {
					t.Fatalf("LoadCandidates(valid) = %+v, %v", got, err)
				}
			}),
			homun.Case("truncated_rejected", func(t *homun.T) {
				cut := t.Draw("cut", gen.IntRange(0, len(valid)-1))
				if err := os.WriteFile(p, valid[:cut], 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				if _, err := LoadCandidates(p); err == nil {
					t.Fatalf("LoadCandidates accepted truncated JSON len=%d/%d", cut, len(valid))
				}
			}),
			homun.Case("tampered_no_panic", func(t *homun.T) {
				bad := t.Draw("bad", gen.TamperBytes(valid))
				if err := os.WriteFile(p, bad, 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				_, _ = LoadCandidates(p)
			}),
		)
	}, homun.WithChecks(60), homun.WithSwarm(), homun.WithStrictCoverage())
}

type scriptedSequenceProber struct {
	mu      sync.Mutex
	results []EndpointProbe
	idx     int
}

func (s *scriptedSequenceProber) ProbeEndpoint(_ context.Context, _, _ string) EndpointProbe {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idx >= len(s.results) {
		return EndpointProbe{TLSOk: false, TLSError: "exhausted"}
	}
	res := s.results[s.idx]
	s.idx++
	return res
}

func (s *scriptedSequenceProber) ProbeCrossSNI(_ context.Context, _, _ string, _ bool) CrossSNIProbe {
	return CrossSNIProbe{}
}

func TestReconcileSingleExistingSlotMixedAndUnconfirmedOutcomes(t *testing.T) {
	t.Parallel()
	// Mixed ECMP with healthy QUIC preserves FlagQUIC.
	p1 := veil.SNIProfile{SlotID: 1, Host: "mixed-ok.example", Flags: veil.SNIFlagServerPQ | veil.SNIFlagQUIC}
	r1 := &ReconcileResult{}
	mixedProber := &scriptedSequenceProber{results: []EndpointProbe{
		{TLSOk: true, TLSServerPQ: true},
		{TLSOk: true, TLSServerPQ: false},
	}}
	reconcileSingleExistingSlot(t.Context(), &p1, EndpointProbe{TLSOk: true, TLSServerPQ: false, QUICSupported: true, QUICStatus: "OK"}, mixedProber, ReconcileOptions{AllowQUICPromotion: true}, r1)
	if !p1.SupportsQUIC() || !p1.SupportsServerPQ() {
		t.Fatalf("mixed ECMP with live QUIC altered flags: flags=%#x warnings=%v", p1.Flags, r1.Warnings)
	}

	// Mixed ECMP with dead QUIC still demotes FlagQUIC.
	p2 := veil.SNIProfile{SlotID: 2, Host: "mixed-dead.example", Flags: veil.SNIFlagServerPQ | veil.SNIFlagQUIC}
	r2 := &ReconcileResult{}
	mixedProber2 := &scriptedSequenceProber{results: []EndpointProbe{
		{TLSOk: true, TLSServerPQ: true},
		{TLSOk: true, TLSServerPQ: false},
	}}
	reconcileSingleExistingSlot(t.Context(), &p2, EndpointProbe{TLSOk: true, TLSServerPQ: false, QUICSupported: false, QUICStatus: "TIMEOUT"}, mixedProber2, ReconcileOptions{}, r2)
	if p2.SupportsQUIC() {
		t.Fatalf("mixed ECMP with dead QUIC kept FlagQUIC: flags=%#x", p2.Flags)
	}

	// Unconfirmed PQ transition logs a warning and preserves FlagQUIC.
	p3 := veil.SNIProfile{SlotID: 3, Host: "unconf.example", Flags: veil.SNIFlagServerPQ | veil.SNIFlagQUIC}
	r3 := &ReconcileResult{}
	unconfProber := &scriptedSequenceProber{results: []EndpointProbe{
		{TLSOk: false, TLSError: "timeout"},
		{TLSOk: false, TLSError: "timeout"},
	}}
	reconcileSingleExistingSlot(t.Context(), &p3, EndpointProbe{TLSOk: true, TLSServerPQ: false, QUICSupported: false, QUICStatus: "TIMEOUT"}, unconfProber, ReconcileOptions{}, r3)
	if !p3.SupportsQUIC() || !p3.SupportsServerPQ() || len(r3.Warnings) == 0 {
		t.Fatalf("unconfirmed transition flags=%#x warnings=%v", p3.Flags, r3.Warnings)
	}
}
