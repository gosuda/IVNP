package ivnp

import (
	"net/netip"
	"testing"
)

func TestEGMClientProfileHardensVeilTransports(t *testing.T) {
	t.Parallel()
	cfg := NetworkConfig{
		Name:      "ded",
		NetworkID: 105,
		VTLS: VeilTransportConfig{
			TransportConfig: TransportConfig{
				Enabled: true,
				Bind:    netip.MustParseAddrPort("0.0.0.0:443"),
			},
		},
		VQUIC: VeilTransportConfig{
			TransportConfig: TransportConfig{
				Enabled: true,
				Bind:    netip.MustParseAddrPort("0.0.0.0:443"),
			},
		},
	}
	WithNetworkProfile(NetworkProfileClient)(&cfg)
	if !cfg.VTLS.OutboundOnly || cfg.VTLS.Bind.IsValid() || cfg.VTLS.MaxSessions != 16 || cfg.VTLS.Keepalive == 0 {
		t.Fatalf("client profile did not harden VTLS: %+v", cfg.VTLS)
	}
	if !cfg.VQUIC.OutboundOnly || cfg.VQUIC.Bind.IsValid() || cfg.VQUIC.MaxSessions != 16 || cfg.VQUIC.Keepalive == 0 {
		t.Fatalf("client profile did not harden VQUIC: %+v", cfg.VQUIC)
	}
}

func TestEGMDialPolicyValidatesNetworksWithoutLegs(t *testing.T) {
	t.Parallel()
	bound := map[string]struct{}{"public": {}, "ded": {}}
	isBound := func(name string) bool {
		_, ok := bound[name]
		return ok
	}
	cases := []DialPolicy{
		{Networks: []string{""}},
		{Networks: []string{"public", "public"}},
		{Networks: []string{"public", "unknown"}},
	}
	for _, policy := range cases {
		if err := validateDialPolicy("DialPolicy", policy, bound); err == nil {
			t.Fatalf("validateDialPolicy(%+v) succeeded, want error", policy)
		}
		if err := validateDialPolicyWithBound("DialPolicy", policy, isBound); err == nil {
			t.Fatalf("validateDialPolicyWithBound(%+v) succeeded, want error", policy)
		}
	}
	valid := DialPolicy{Networks: []string{"ded", "public"}}
	if err := validateDialPolicy("DialPolicy", valid, bound); err != nil {
		t.Fatalf("validateDialPolicy(valid): %v", err)
	}
	if err := validateDialPolicyWithBound("DialPolicy", valid, isBound); err != nil {
		t.Fatalf("validateDialPolicyWithBound(valid): %v", err)
	}
}
