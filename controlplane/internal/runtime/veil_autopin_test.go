package noderuntime

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/state"
)

func TestResolveNodeVeilSNIPoliciesMatrix(t *testing.T) {
	routerHash := foundation.Hash{0x11, 0x22, 0x33, 0x44}
	nodeSeed := deriveVeilNodeSeed(routerHash, [32]byte{})
	emptySlots := dataplane.VeilSNISlotBitset{}

	t.Run("both_listening_auto_pin_shares_dual_stack_cohort", func(t *testing.T) {
		var cfg state.ConfigurationOperating
		cfg.VTLS.Enabled = true
		cfg.VQUIC.Enabled = true
		// "00" parses to a zero bitset and must still enter unified auto-pin.
		zeroSlots, err := dataplane.VeilParseSNISlotBitset("00")
		if err != nil || !zeroSlots.IsZero() {
			t.Fatalf("VeilParseSNISlotBitset(\"00\") = (%v, %v), want zero", zeroSlots, err)
		}
		vtlsPol, vquicPol, vtlsDis, vquicDis := resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, zeroSlots, emptySlots, nil)
		if vtlsDis || vquicDis {
			t.Fatalf("DisableAutoPin = (%t,%t), want (false,false)", vtlsDis, vquicDis)
		}
		if vtlsPol.Classes == 0 || vtlsPol.Slots.IsZero() || vtlsPol.FallbackAddr == "" {
			t.Fatalf("VTLS policy not pinned: %+v", vtlsPol)
		}
		if vtlsPol.Classes != vquicPol.Classes || vtlsPol.Slots != vquicPol.Slots || vtlsPol.FallbackAddr != vquicPol.FallbackAddr {
			t.Fatalf("VTLS and VQUIC auto-pin diverged: vtls=%+v vquic=%+v", vtlsPol, vquicPol)
		}
		for slot := range uint16(dataplane.VeilMaxSNISlots) {
			if !vtlsPol.Slots.Has(slot) {
				continue
			}
			p, ok := dataplane.VeilLookupSNISlot(slot)
			if !ok || !p.SupportsTCP() || !p.SupportsQUIC() || !p.SupportsServerPQ() {
				t.Fatalf("shared auto-pin picked non-dual-stack or non-PQ slot %d: %+v", slot, p)
			}
		}

		// A VTLS-only sibling with preferDualStack=true and the same nodeSeed must
		// select the exact same cohort and fallback origin as the VTLS+VQUIC primary.
		var vtlsOnlyCfg state.ConfigurationOperating
		vtlsOnlyCfg.VTLS.Enabled = true
		siblingPol, _, _, _ := resolveNodeVeilSNIPolicies(vtlsOnlyCfg, nodeSeed, true, emptySlots, emptySlots, nil)
		if siblingPol.Classes != vtlsPol.Classes || siblingPol.Slots != vtlsPol.Slots || siblingPol.FallbackAddr != vtlsPol.FallbackAddr {
			t.Fatalf("VTLS-only preferDualStack sibling diverged: got=%+v want=%+v", siblingPol, vtlsPol)
		}
	})

	t.Run("explicit_fallback_addr_overrides_pinned_fallback", func(t *testing.T) {
		var cfg state.ConfigurationOperating
		cfg.VTLS.Enabled = true
		cfg.VTLS.FallbackAddr = "127.0.0.1:8443"
		cfg.VQUIC.Enabled = true
		cfg.VQUIC.FallbackAddr = "127.0.0.1:8444"
		vtlsPol, vquicPol, _, _ := resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, emptySlots, emptySlots, nil)
		if vtlsPol.FallbackAddr != "127.0.0.1:8443" || vquicPol.FallbackAddr != "127.0.0.1:8444" {
			t.Fatalf("explicit FallbackAddr not preserved: vtls=%q vquic=%q", vtlsPol.FallbackAddr, vquicPol.FallbackAddr)
		}
		if vtlsPol.Slots != vquicPol.Slots {
			t.Fatalf("slots diverged despite shared auto-pin: vtls=%v vquic=%v", vtlsPol.Slots, vquicPol.Slots)
		}
	})

	t.Run("outbound_only_disables_auto_pin", func(t *testing.T) {
		var cfg state.ConfigurationOperating
		cfg.VTLS.Enabled = true
		cfg.VTLS.OutboundOnly = true
		cfg.VQUIC.Enabled = true
		cfg.VQUIC.OutboundOnly = true
		vtlsPol, vquicPol, vtlsDis, vquicDis := resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, emptySlots, emptySlots, nil)
		if !vtlsDis || !vquicDis || !vtlsPol.Slots.IsZero() || !vquicPol.Slots.IsZero() {
			t.Fatalf("OutboundOnly should disable auto-pin: vtls=(%+v,%t) vquic=(%+v,%t)", vtlsPol, vtlsDis, vquicPol, vquicDis)
		}
	})

	t.Run("same_explicit_class_dual_stack_shared_and_disjoint_or_tcp_only_warns", func(t *testing.T) {
		var cfg state.ConfigurationOperating
		cfg.VTLS.Enabled = true
		cfg.VQUIC.Enabled = true
		cfg.VTLS.SNIClasses = uint16(dataplane.VeilSNIClassWebAssets)
		cfg.VQUIC.SNIClasses = uint16(dataplane.VeilSNIClassWebAssets)
		vtlsPol, vquicPol, _, _ := resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, emptySlots, emptySlots, nil)
		if vtlsPol.Classes != dataplane.VeilSNIClassWebAssets || vtlsPol.Slots != vquicPol.Slots || vtlsPol.FallbackAddr != vquicPol.FallbackAddr {
			t.Fatalf("identical dual-stack class not shared: vtls=%+v vquic=%+v", vtlsPol, vquicPol)
		}

		// Disjoint DeniedProviders on the same dual-stack class must still pin
		// both VTLS and VQUIC deterministically with nodeSeed.
		var disjointCfg state.ConfigurationOperating
		disjointCfg.VTLS.Enabled = true
		disjointCfg.VQUIC.Enabled = true
		disjointCfg.VTLS.SNIClasses = uint16(dataplane.VeilSNIClassWebAssets)
		disjointCfg.VQUIC.SNIClasses = uint16(dataplane.VeilSNIClassWebAssets)
		disjointCfg.VTLS.DeniedProviders = uint16(dataplane.VeilSNIProviderCloudflare | dataplane.VeilSNIProviderFastly)
		disjointCfg.VQUIC.DeniedProviders = uint16(dataplane.VeilSNIProviderGoogle)
		vtlsDisj, vquicDisj, _, _ := resolveNodeVeilSNIPolicies(disjointCfg, nodeSeed, false, emptySlots, emptySlots, nil)
		if vtlsDisj.Slots.IsZero() || vquicDisj.Slots.IsZero() {
			t.Fatalf("disjoint DeniedProviders must still pin both transports with nodeSeed: vtls=%+v vquic=%+v", vtlsDisj, vquicDisj)
		}

		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
		cfg.VTLS.SNIClasses = uint16(dataplane.VeilSNIClassUpdateApple)
		cfg.VQUIC.SNIClasses = uint16(dataplane.VeilSNIClassUpdateApple)
		vtlsPol, vquicPol, _, _ = resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, emptySlots, emptySlots, logger)
		if vtlsPol.Slots.IsZero() || !vquicPol.Slots.IsZero() {
			t.Fatalf("TCP-only class pin mismatch: vtls=%+v vquic=%+v", vtlsPol, vquicPol)
		}
		if !strings.Contains(logs.String(), "no shared QUIC+TCP cohort") {
			t.Fatalf("expected warning for TCP-only class on dual-stack node, got %q", logs.String())
		}
	})

	t.Run("asymmetric_class_and_auto_narrows_when_possible_else_warns", func(t *testing.T) {
		var cfg state.ConfigurationOperating
		cfg.VTLS.Enabled = true
		cfg.VQUIC.Enabled = true
		cfg.VTLS.SNIClasses = uint16(dataplane.VeilSNIClassStandardsNet)
		vtlsPol, vquicPol, _, _ := resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, emptySlots, emptySlots, nil)
		if vtlsPol.Classes != dataplane.VeilSNIClassStandardsNet || vtlsPol.Slots != vquicPol.Slots {
			t.Fatalf("asymmetric dual-stack class did not unify: vtls=%+v vquic=%+v", vtlsPol, vquicPol)
		}

		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
		cfg.VTLS.SNIClasses = uint16(dataplane.VeilSNIClassUpdateApple)
		vtlsPol, vquicPol, _, _ = resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, emptySlots, emptySlots, logger)
		if vtlsPol.Slots.IsZero() || vquicPol.Slots.IsZero() {
			t.Fatalf("asymmetric fallback pin returned empty slots: vtls=%+v vquic=%+v", vtlsPol, vquicPol)
		}
		if !strings.Contains(logs.String(), "asymmetric") {
			t.Fatalf("expected asymmetric camouflage warning, got %q", logs.String())
		}
	})

	t.Run("isolated_veil_only_partition_uses_high_volume_h2_policy", func(t *testing.T) {
		var partKey [32]byte
		partKey[0] = 0x5a
		partKey[31] = 0xa5

		var cfg state.ConfigurationOperating
		cfg.Network.PartitionKey = partKey
		cfg.VTLS.Enabled = true
		cfg.VQUIC.Enabled = true
		vtlsPol, vquicPol, _, _ := resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, emptySlots, emptySlots, nil)
		want := dataplane.VeilAutoPinServerPolicyHighVolumeH2(nodeSeed, dataplane.VeilTransportVQUIC, 0)
		if vtlsPol.Slots != want.Slots || vquicPol.Slots != want.Slots || vtlsPol.FallbackAddr != want.FallbackAddr || vquicPol.FallbackAddr != want.FallbackAddr {
			t.Fatalf("isolated Veil-only PartitionKey dual-stack policy = (%+v, %+v), want %+v", vtlsPol, vquicPol, want)
		}

		// Single-transport VTLS-only isolated Veil partition also uses HighVolumeH2.
		var vtlsOnly state.ConfigurationOperating
		vtlsOnly.Network.PartitionKey = partKey
		vtlsOnly.VTLS.Enabled = true
		singleVTLS, _, _, _ := resolveNodeVeilSNIPolicies(vtlsOnly, nodeSeed, false, emptySlots, emptySlots, nil)
		wantVTLS := dataplane.VeilAutoPinServerPolicyHighVolumeH2(nodeSeed, dataplane.VeilTransportVTLS, 0)
		if singleVTLS.Slots != wantVTLS.Slots || singleVTLS.FallbackAddr != wantVTLS.FallbackAddr {
			t.Fatalf("isolated VTLS-only PartitionKey policy = %+v, want %+v", singleVTLS, wantVTLS)
		}

		// Disjoint DeniedProviders on an isolated Veil-only dual-stack partition shares
		// one HighVolumeH2 cohort across the union of denied providers.
		var sharedDenied state.ConfigurationOperating
		sharedDenied.Network.PartitionKey = partKey
		sharedDenied.VTLS.Enabled = true
		sharedDenied.VQUIC.Enabled = true
		sharedDenied.VTLS.DeniedProviders = uint16(dataplane.VeilSNIProviderGoogle)
		sharedDenied.VQUIC.DeniedProviders = uint16(dataplane.VeilSNIProviderCloudflare)
		sdVTLS, sdVQUIC, _, _ := resolveNodeVeilSNIPolicies(sharedDenied, nodeSeed, false, emptySlots, emptySlots, nil)
		wantSharedDenied := dataplane.VeilAutoPinServerPolicyHighVolumeH2(nodeSeed, dataplane.VeilTransportVQUIC, dataplane.VeilSNIProviderGoogle|dataplane.VeilSNIProviderCloudflare)
		if sdVTLS.Slots != wantSharedDenied.Slots || sdVQUIC.Slots != wantSharedDenied.Slots {
			t.Fatalf("isolated merged-denied HighVolumeH2 mismatch: got (%+v,%+v) want %+v", sdVTLS, sdVQUIC, wantSharedDenied)
		}

		// Asymmetric TCP-only explicit class on VTLS + auto-pin on VQUIC uses HighVolumeH2 for VQUIC.
		var asym state.ConfigurationOperating
		asym.Network.PartitionKey = partKey
		asym.VTLS.Enabled = true
		asym.VQUIC.Enabled = true
		asym.VTLS.SNIClasses = uint16(dataplane.VeilSNIClassUpdateApple)
		_, asymVQUIC, _, _ := resolveNodeVeilSNIPolicies(asym, nodeSeed, false, emptySlots, emptySlots, nil)
		wantAsymVQUIC := dataplane.VeilAutoPinServerPolicyHighVolumeH2(nodeSeed, dataplane.VeilTransportVQUIC, 0)
		if asymVQUIC.Slots != wantAsymVQUIC.Slots {
			t.Fatalf("isolated asymmetric VQUIC HighVolumeH2 mismatch: got %+v want %+v", asymVQUIC, wantAsymVQUIC)
		}

		// Mixed NTCP2/SSU2 partition keeps standard AutoPinServerPolicy unchanged.
		cfg.NTCP2.Enabled = true
		mixedVTLS, mixedVQUIC, _, _ := resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, emptySlots, emptySlots, nil)
		wantStd := dataplane.VeilAutoPinServerPolicy(nodeSeed, dataplane.VeilTransportVQUIC, 0)
		if mixedVTLS.Slots != wantStd.Slots || mixedVQUIC.Slots != wantStd.Slots {
			t.Fatalf("mixed NTCP2+Veil PartitionKey unexpectedly switched to HighVolumeH2: got (%+v,%+v) want %+v", mixedVTLS, mixedVQUIC, wantStd)
		}
		cfg.NTCP2.Enabled = false
		cfg.SSU2.Enabled = true
		mixedSSU2VTLS, mixedSSU2VQUIC, _, _ := resolveNodeVeilSNIPolicies(cfg, nodeSeed, false, emptySlots, emptySlots, nil)
		if mixedSSU2VTLS.Slots != wantStd.Slots || mixedSSU2VQUIC.Slots != wantStd.Slots {
			t.Fatalf("mixed SSU2+Veil PartitionKey unexpectedly switched to HighVolumeH2: got (%+v,%+v) want %+v", mixedSSU2VTLS, mixedSSU2VQUIC, wantStd)
		}
	})
}

func TestVeilNonStandardPortWarnerLogsOncePerTransport(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	warner := &veilNonStandardPortWarner{logger: logger}

	warner.warnIfNon443("VTLS", 0)
	warner.warnIfNon443("VTLS", 443)
	warner.warnIfNon443("VQUIC", 443)
	if logs.Len() != 0 {
		t.Fatalf("unexpected warnings for port 0/443: %q", logs.String())
	}

	warner.warnIfNon443("VTLS", 14443)
	warner.warnIfNon443("VTLS", 39763)
	warner.warnIfNon443("VQUIC", 14443)
	warner.warnIfNon443("VQUIC", 39763)
	out := logs.String()
	if strings.Count(out, "transport=VTLS") != 1 || strings.Count(out, "transport=VQUIC") != 1 {
		t.Fatalf("expected exactly one warning per transport, got:\n%s", out)
	}
}

func TestLegacyCompatSNIsForPinnedSlots(t *testing.T) {
	// Pure v1 slots (0..48) emit no sni= overhead.
	var v1Only dataplane.VeilSNISlotBitset
	v1Only.Set(27) // fonts.gstatic.com (AddedInVersion=1)
	v1Only.Set(38) // dl.k8s.io (AddedInVersion=1)
	v1Pol := dataplane.VeilSNIServerPolicy{DBVersion: dataplane.VeilSNIDBVersion, Slots: v1Only}
	if got := legacyCompatSNIsForPinnedSlots(v1Pol, dataplane.VeilTransportVQUIC); len(got) != 0 {
		t.Fatalf("pure v1 slots emitted compat SNIs %v, want empty", got)
	}

	// Mixed v1+v3 cohort (apple-music-api: slot 16 + slot 55) emits v3 hostnames only.
	var mixed dataplane.VeilSNISlotBitset
	mixed.Set(16) // amp-api.music.apple.com (AddedInVersion=1)
	mixed.Set(55) // amp-api-edge.music.apple.com (AddedInVersion=3)
	mixedPol := dataplane.VeilSNIServerPolicy{DBVersion: dataplane.VeilSNIDBVersion, Classes: dataplane.VeilSNIClassAppMedia, Slots: mixed}
	gotMixed := legacyCompatSNIsForPinnedSlots(mixedPol, dataplane.VeilTransportVQUIC)
	if len(gotMixed) != 1 || gotMixed[0] != "amp-api-edge.music.apple.com" {
		t.Fatalf("mixed v1+v3 slots compat SNIs = %v, want [amp-api-edge.music.apple.com]", gotMixed)
	}

	// Manual VQUIC policy containing a TCP-only v3 slot (slot 75: www.apple.com) or
	// a v3 slot outside policy.Classes (slot 59: ClassVendorBuckets) must NOT emit them.
	var manual dataplane.VeilSNISlotBitset
	manual.Set(55) // amp-api-edge.music.apple.com (ClassAppMedia, QUIC+TCP)
	manual.Set(75) // www.apple.com (ClassAppMedia, TCP-only)
	manual.Set(59) // d1.awsstatic.com (ClassVendorBuckets, QUIC+TCP)
	manualPol := dataplane.VeilSNIServerPolicy{DBVersion: dataplane.VeilSNIDBVersion, Classes: dataplane.VeilSNIClassAppMedia, Slots: manual}
	gotVQUIC := legacyCompatSNIsForPinnedSlots(manualPol, dataplane.VeilTransportVQUIC)
	if len(gotVQUIC) != 1 || gotVQUIC[0] != "amp-api-edge.music.apple.com" {
		t.Fatalf("VQUIC compat SNIs = %v, want [amp-api-edge.music.apple.com]", gotVQUIC)
	}
	gotVTLS := legacyCompatSNIsForPinnedSlots(manualPol, dataplane.VeilTransportVTLS)
	if len(gotVTLS) != 2 || gotVTLS[0] != "amp-api-edge.music.apple.com" || gotVTLS[1] != "www.apple.com" {
		t.Fatalf("VTLS compat SNIs = %v, want [amp-api-edge.music.apple.com www.apple.com]", gotVTLS)
	}

	// Large manual slot sets remain bounded to maxLegacyCompatSNIs.
	var many dataplane.VeilSNISlotBitset
	for slot := uint16(49); slot < 65; slot++ {
		many.Set(slot)
	}
	manyPol := dataplane.VeilSNIServerPolicy{DBVersion: dataplane.VeilSNIDBVersion, Slots: many}
	if gotMany := legacyCompatSNIsForPinnedSlots(manyPol, dataplane.VeilTransportVQUIC); len(gotMany) != maxLegacyCompatSNIs {
		t.Fatalf("bounded compat SNIs len = %d, want %d", len(gotMany), maxLegacyCompatSNIs)
	}
}
