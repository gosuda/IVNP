package main

import (
	"errors"
	"slices"
	"testing"
)

func TestParseNetworkTransportPoliciesPerNetEnvAndFlags(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"RESEED_NET_2_DISABLE_TRANSPORTS":   "ssu2",
		"RESEED_NET_105_DISABLE_TRANSPORTS": "ntcp2,ssu2",
		"RESEED_NET_105_VTLS_SNI":           "relay.example.com",
		"RESEED_NET_105_VTLS_FALLBACK":      "127.0.0.1:8443",
	}
	policies, err := parseNetworkTransportPolicies(
		[]uint8{2, 105, 106},
		rawNetTransportFlags{
			DisableTransports: "106:vquic",
			VTLSSNI:           "106:edge.example.org",
			VQUICFallback:     "105:[::1]:9443",
		},
		func(k string) string { return env[k] },
	)
	if err != nil {
		t.Fatalf("parseNetworkTransportPolicies unexpected error: %v", err)
	}

	p2 := policies[2]
	if p2.DisableNTCP2 || !p2.DisableSSU2 {
		t.Fatalf("netId=2 policy = %+v, want DisableNTCP2=false DisableSSU2=true", p2)
	}
	p105 := policies[105]
	if !p105.DisableNTCP2 || !p105.DisableSSU2 || p105.DisableVTLS || p105.DisableVQUIC {
		t.Fatalf("netId=105 disable flags = %+v", p105)
	}
	if !slices.Equal(p105.VTLSSNIs, []string{"relay.example.com"}) || p105.VTLSFallback != "127.0.0.1:8443" || p105.VQUICFallback != "[::1]:9443" {
		t.Fatalf("netId=105 veil overrides = %+v", p105)
	}

	cfg := configureDedicatedCrawlerRouter(DedicatedRunnerConfig{
		NetID:           105,
		DataDir:         t.TempDir(),
		RouterPort:      10443,
		AdvertisedHost:  "203.0.113.10",
		AdvertisedPort:  443,
		TransportPolicy: p105,
	})
	if cfg.NTCP2.Enabled || cfg.SSU2.Enabled || !cfg.VTLS.Enabled || !cfg.VQUIC.Enabled {
		t.Fatalf("dedicated transports = ntcp2:%t ssu2:%t vtls:%t vquic:%t",
			cfg.NTCP2.Enabled, cfg.SSU2.Enabled, cfg.VTLS.Enabled, cfg.VQUIC.Enabled)
	}
	if !cfg.VTLS.DisableAutoPin || !slices.Equal(cfg.VTLS.SNIs, []string{"relay.example.com"}) || cfg.VTLS.FallbackAddr != "127.0.0.1:8443" {
		t.Fatalf("VTLS config = %+v", cfg.VTLS)
	}
}

func TestParseNetworkTransportPoliciesRejectsInvalid(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		flags rawNetTransportFlags
		want  error
	}{
		{
			name:  "disable all on public net 2",
			flags: rawNetTransportFlags{DisableTransports: "2:ntcp2,2:ssu2"},
			want:  errNoEnabledTransports,
		},
		{
			name:  "disable all on dedicated net 105",
			flags: rawNetTransportFlags{DisableTransports: "105:ntcp2,105:ssu2,105:vtls,105:vquic"},
			want:  errNoEnabledTransports,
		},
		{
			name:  "vtls sni on public net 2",
			flags: rawNetTransportFlags{VTLSSNI: "2:relay.example.com"},
			want:  errVeilOptionOnPublicNet,
		},
		{
			name:  "unknown netId",
			flags: rawNetTransportFlags{DisableTransports: "99:ntcp2"},
			want:  errInvalidNetOption,
		},
		{
			name:  "bad fallback address",
			flags: rawNetTransportFlags{VTLSFallback: "105:not-a-hostport"},
			want:  errInvalidNetOption,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseNetworkTransportPolicies([]uint8{2, 105}, tc.flags, nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
