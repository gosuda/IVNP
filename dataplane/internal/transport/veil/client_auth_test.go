package veil

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

func testClientAuthParams() ClientAuthParams {
	return ClientAuthParams{
		ExporterMaster:         sha256.Sum256([]byte("exporter-master-secret")),
		ServerStaticPublic:     sha256.Sum256([]byte("server-static-pub")),
		ServerRouterHash:       sha256.Sum256([]byte("server-router-hash")),
		ClientRouterInfoSHA256: sha256.Sum256([]byte("client-router-info")),
		Transport:              TransportVTLS,
		NetworkID:              105,
	}
}

func TestDeriveAppSecretsWithExporterMatchesRFC8446(t *testing.T) {
	hsSecret := sha256.Sum256([]byte("handshake-secret"))
	serverFinHash := sha256.Sum256([]byte("server-finished-hash"))

	cApp, sApp, expMaster, err := DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		t.Fatalf("DeriveAppSecretsWithExporter: %v", err)
	}
	cAppLegacy, sAppLegacy, err := DeriveAppSecrets(hsSecret, serverFinHash)
	if err != nil {
		t.Fatalf("DeriveAppSecrets: %v", err)
	}
	if cApp != cAppLegacy || sApp != sAppLegacy {
		t.Fatal("DeriveAppSecretsWithExporter diverged from DeriveAppSecrets traffic secrets")
	}
	if expMaster == ([32]byte{}) {
		t.Fatal("exporter_master_secret is all-zero")
	}
	if expMaster == cApp || expMaster == sApp {
		t.Fatal("exporter_master_secret must be distinct from application traffic secrets")
	}

	// Deterministic replay on identical inputs.
	cApp2, sApp2, expMaster2, err := DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		t.Fatalf("second DeriveAppSecretsWithExporter: %v", err)
	}
	if cApp != cApp2 || sApp != sApp2 || expMaster != expMaster2 {
		t.Fatal("DeriveAppSecretsWithExporter is not deterministic")
	}

	// Flipping 1 bit in serverFinHash must change exporter_master_secret.
	serverFinHash[0] ^= 0x01
	_, _, expMasterFlipped, err := DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		t.Fatalf("flipped DeriveAppSecretsWithExporter: %v", err)
	}
	if expMaster == expMasterFlipped {
		t.Fatal("exporter_master_secret did not change on transcript bit flip")
	}
}

func TestDeriveClientAuthChallengeDomainSeparationAndBitSensitivity(t *testing.T) {
	base := testClientAuthParams()
	baseChallenge, err := DeriveClientAuthChallenge(&base)
	if err != nil {
		t.Fatalf("DeriveClientAuthChallenge(base): %v", err)
	}
	if baseChallenge == ([32]byte{}) {
		t.Fatal("derived challenge is all-zero")
	}

	preimage, err := BuildClientAuthPreimageFromParams(&base)
	if err != nil {
		t.Fatalf("BuildClientAuthPreimageFromParams: %v", err)
	}
	if len(preimage) != ClientAuthPreimageSize {
		t.Fatalf("preimage len = %d, want %d", len(preimage), ClientAuthPreimageSize)
	}
	for i := range 64 {
		if preimage[i] != 0x20 {
			t.Fatalf("preimage[%d] = 0x%02x, want 0x20", i, preimage[i])
		}
	}
	if !bytes.Equal(preimage[64:64+len(LabelClientAuthContext)], []byte(LabelClientAuthContext)) {
		t.Fatalf("preimage context = %q, want %q", preimage[64:64+len(LabelClientAuthContext)], LabelClientAuthContext)
	}
	if !bytes.Equal(preimage[64+len(LabelClientAuthContext):], baseChallenge[:]) {
		t.Fatal("preimage trailing challenge mismatch")
	}

	mutations := []struct {
		name   string
		mutate func(*ClientAuthParams)
	}{
		{"ExporterMaster", func(p *ClientAuthParams) { p.ExporterMaster[0] ^= 0x01 }},
		{"ServerStaticPublic", func(p *ClientAuthParams) { p.ServerStaticPublic[15] ^= 0x80 }},
		{"ServerRouterHash", func(p *ClientAuthParams) { p.ServerRouterHash[31] ^= 0x04 }},
		{"ClientRouterInfoSHA256", func(p *ClientAuthParams) { p.ClientRouterInfoSHA256[7] ^= 0x10 }},
		{"Transport", func(p *ClientAuthParams) { p.Transport = TransportVQUIC }},
		{"NetworkID", func(p *ClientAuthParams) { p.NetworkID = 106 }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			p := testClientAuthParams()
			tc.mutate(&p)
			got, err := DeriveClientAuthChallenge(&p)
			if err != nil {
				t.Fatalf("DeriveClientAuthChallenge(%s): %v", tc.name, err)
			}
			if got == baseChallenge {
				t.Fatalf("mutation %s did not alter challenge", tc.name)
			}
		})
	}
}

func TestDeriveClientAuthChallengeRejectsInvalidAndZeroInputs(t *testing.T) {
	if _, err := DeriveClientAuthChallenge(nil); !errors.Is(err, ErrClientAuth) {
		t.Fatalf("nil params err = %v, want ErrClientAuth", err)
	}

	cases := []struct {
		name   string
		mutate func(*ClientAuthParams)
	}{
		{"zero_exporter_master", func(p *ClientAuthParams) { p.ExporterMaster = [32]byte{} }},
		{"zero_server_static", func(p *ClientAuthParams) { p.ServerStaticPublic = [32]byte{} }},
		{"zero_server_hash", func(p *ClientAuthParams) { p.ServerRouterHash = [32]byte{} }},
		{"zero_client_ri_hash", func(p *ClientAuthParams) { p.ClientRouterInfoSHA256 = [32]byte{} }},
		{"invalid_transport_0", func(p *ClientAuthParams) { p.Transport = 0 }},
		{"invalid_transport_99", func(p *ClientAuthParams) { p.Transport = TransportKind(99) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := testClientAuthParams()
			tc.mutate(&p)
			if _, err := DeriveClientAuthChallenge(&p); !errors.Is(err, ErrClientAuth) {
				t.Fatalf("%s: err = %v, want ErrClientAuth", tc.name, err)
			}
		})
	}

	p := testClientAuthParams()
	p.Wipe()
	if p != (ClientAuthParams{}) {
		t.Fatal("ClientAuthParams.Wipe did not clear all fields")
	}
}
