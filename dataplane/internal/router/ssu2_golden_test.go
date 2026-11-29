package router

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"gosuda.org/ivnp/foundation"
)

const (
	ssu2GoldenDir           = "testdata/ssu2-formats"
	ssu2GoldenPublishedMS   = uint64(1_750_000_000_000)
	ssu2GoldenNowUnix       = uint64(1_750_000_000)
	ssu2GoldenIntroducerExp = "1800000000"
)

var updateSSU2Golden = flag.Bool("update-ssu2-golden", false, "regenerate golden SSU2 RouterInfo wire fixtures")

type ssu2GoldenManifest struct {
	Format   string                    `json:"format"`
	Fixtures []ssu2GoldenManifestEntry `json:"fixtures"`
}

type ssu2GoldenManifestEntry struct {
	File          string `json:"file"`
	Format        string `json:"format"`
	RouterVersion string `json:"router_version"`
	Style         string `json:"transport_style"`
	VersionOption string `json:"version_option"`
	Description   string `json:"description"`
	Bytes         int    `json:"bytes"`
	SHA256        string `json:"sha256"`
}

type ssu2GoldenFixture struct {
	file               string
	format             string
	routerVersion      string
	style              string
	versionOption      string
	description        string
	seed               byte
	routerCaps         string
	addresses          func(staticPub, introKey []byte) []transportTestAddress
	wantKeys           bool
	wantDirectIPv4     bool
	wantDirectDual     bool
	wantHost           string
	wantPort           uint16
	wantMTU            int
	wantIntroducer     bool
	wantIntroducerTags []uint32
	wantCaps           SSU2PeerCapabilities
	wantDirectCapable  bool
	wantPeerCapable    bool
	probeMTUAddr       string
	wantProbeMTU       int
}

func ssu2GoldenIntroducerPeer(marker byte) string {
	var hash foundation.Hash
	for i := range hash {
		hash[i] = marker + byte(i)
	}
	return foundation.EncodeI2PBase64(hash[:])
}

func ssu2GoldenKeys(seed byte) (staticPub, introKey []byte, err error) {
	rawStatic := sha256.Sum256([]byte{'s', 's', 'u', '2', '-', 's', seed})
	private, err := ecdh.X25519().NewPrivateKey(rawStatic[:])
	if err != nil {
		return nil, nil, err
	}
	rawIntro := sha256.Sum256([]byte{'s', 's', 'u', '2', '-', 'i', seed})
	return private.PublicKey().Bytes(), rawIntro[:], nil
}

func buildSSU2GoldenWire(fixture ssu2GoldenFixture) (wire, staticPub, introKey []byte, err error) {
	staticPub, introKey, err = ssu2GoldenKeys(fixture.seed)
	if err != nil {
		return nil, nil, nil, err
	}
	signSeed := sha256.Sum256([]byte{'s', 's', 'u', '2', '-', 'e', 'd', fixture.seed})
	signPrivate := ed25519.NewKeyFromSeed(signSeed[:])
	signPublic := signPrivate.Public().(ed25519.PublicKey)

	encSeed := sha256.Sum256([]byte{'s', 's', 'u', '2', '-', 'x', fixture.seed})
	encPrivate, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		return nil, nil, nil, err
	}

	identity := make([]byte, foundation.IdentityBaseLength+foundation.CertificateHeader+4)
	copy(identity[:32], encPrivate.PublicKey().Bytes())
	copy(identity[foundation.IdentityBaseLength-32:foundation.IdentityBaseLength], signPublic)
	identity[foundation.IdentityBaseLength] = byte(foundation.CertificateKey)
	binary.BigEndian.PutUint16(identity[foundation.IdentityBaseLength+1:], 4)
	binary.BigEndian.PutUint16(identity[foundation.IdentityBaseLength+3:], uint16(foundation.SigningEdDSASHA512Ed25519))
	binary.BigEndian.PutUint16(identity[foundation.IdentityBaseLength+5:], uint16(foundation.CryptoX25519))

	addresses := fixture.addresses(staticPub, introKey)
	raw := append([]byte(nil), identity...)
	raw = binary.BigEndian.AppendUint64(raw, ssu2GoldenPublishedMS)
	raw = append(raw, byte(len(addresses)))
	for _, address := range addresses {
		raw = append(raw, address.Cost)
		raw = binary.BigEndian.AppendUint64(raw, 0)
		raw = append(raw, byte(len(address.Transport)))
		raw = append(raw, address.Transport...)
		raw, err = appendTransportTestMapping(raw, address.Options)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	raw = append(raw, 0)
	routerOptions := []transportTestOption{
		{Key: "caps", Value: fixture.routerCaps},
		{Key: "netId", Value: "2"},
		{Key: "router.version", Value: fixture.routerVersion},
	}
	raw, err = appendTransportTestMapping(raw, routerOptions)
	if err != nil {
		return nil, nil, nil, err
	}
	raw = append(raw, ed25519.Sign(signPrivate, raw)...)
	return raw, staticPub, introKey, nil
}

func ssu2GoldenFixtures() []ssu2GoldenFixture {
	return []ssu2GoldenFixture{
		{
			file:          "legacy-ssu-v2-ipv4-0.9.56.router.info",
			format:        "legacy",
			routerVersion: "0.9.56",
			style:         "SSU",
			versionOption: "2",
			description:   "Legacy SSU transport style with v=2, IPv4 host/port, introducer/peertest caps, and MTU",
			seed:          1,
			routerCaps:    "LR",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				return []transportTestAddress{{
					Transport: "SSU",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "caps", Value: "BC"},
						{Key: "host", Value: "198.51.100.11"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "mtu", Value: "1472"},
						{Key: "port", Value: "28441"},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "2"},
					},
				}}
			},
			wantKeys:          true,
			wantDirectIPv4:    true,
			wantDirectDual:    true,
			wantHost:          "198.51.100.11",
			wantPort:          28441,
			wantMTU:           1472,
			wantIntroducer:    true,
			wantCaps:          SSU2PeerCapabilities{Direct: true, Introducer: true},
			wantDirectCapable: true,
			wantPeerCapable:   true,
			probeMTUAddr:      "198.51.100.11:28441",
			wantProbeMTU:      1472,
		},
		{
			file:          "legacy-ssu-v12-dual-ipv4-0.9.55.router.info",
			format:        "legacy",
			routerVersion: "0.9.55",
			style:         "SSU",
			versionOption: "1,2",
			description:   "Legacy SSU1+SSU2 transition style with v=1,2 alongside legacy SSU1 key option",
			seed:          2,
			routerCaps:    "LR",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				legacyKey := bytes.Repeat([]byte{0x42}, 32)
				return []transportTestAddress{{
					Transport: "SSU",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "caps", Value: "B"},
						{Key: "host", Value: "198.51.100.12"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "key", Value: foundation.EncodeI2PBase64(legacyKey)},
						{Key: "mtu", Value: "1452"},
						{Key: "port", Value: "28442"},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "1,2"},
					},
				}}
			},
			wantKeys:          true,
			wantDirectIPv4:    true,
			wantDirectDual:    true,
			wantHost:          "198.51.100.12",
			wantPort:          28442,
			wantMTU:           1452,
			wantCaps:          SSU2PeerCapabilities{Direct: true},
			wantDirectCapable: true,
			wantPeerCapable:   true,
			probeMTUAddr:      "198.51.100.12:28442",
			wantProbeMTU:      1452,
		},
		{
			file:          "legacy-ssu-v2-unpublished-introduced-0.9.56.router.info",
			format:        "legacy",
			routerVersion: "0.9.56",
			style:         "SSU",
			versionOption: "2",
			description:   "Legacy firewalled SSU v=2 address with caps=4 and one SSU2 introducer relay",
			seed:          3,
			routerCaps:    "LU",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				return []transportTestAddress{{
					Transport: "SSU",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "caps", Value: "4"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "iexp0", Value: ssu2GoldenIntroducerExp},
						{Key: "ih0", Value: ssu2GoldenIntroducerPeer(0x10)},
						{Key: "itag0", Value: "1001"},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "2"},
					},
				}}
			},
			wantKeys:           true,
			wantIntroducerTags: []uint32{1001},
			wantCaps:           SSU2PeerCapabilities{Introduced: true},
			wantPeerCapable:    true,
		},
		{
			file:          "canonical-ssu2-v2-ipv4-0.9.64.router.info",
			format:        "canonical",
			routerVersion: "0.9.64",
			style:         "SSU2",
			versionOption: "2",
			description:   "Canonical SSU2 IPv4 reachable address with introducer/peertest caps and 1488 MTU",
			seed:          4,
			routerCaps:    "LR",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				return []transportTestAddress{{
					Transport: "SSU2",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "caps", Value: "BC"},
						{Key: "host", Value: "203.0.113.21"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "mtu", Value: "1488"},
						{Key: "port", Value: "29441"},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "2"},
					},
				}}
			},
			wantKeys:          true,
			wantDirectIPv4:    true,
			wantDirectDual:    true,
			wantHost:          "203.0.113.21",
			wantPort:          29441,
			wantMTU:           1488,
			wantIntroducer:    true,
			wantCaps:          SSU2PeerCapabilities{Direct: true, Introducer: true},
			wantDirectCapable: true,
			wantPeerCapable:   true,
			probeMTUAddr:      "203.0.113.21:29441",
			wantProbeMTU:      1488,
		},
		{
			file:          "canonical-ssu2-v2-ipv6-0.9.66.router.info",
			format:        "canonical",
			routerVersion: "0.9.66",
			style:         "SSU2",
			versionOption: "2",
			description:   "Canonical SSU2 IPv6 reachable address gated by IPv6 transport availability",
			seed:          5,
			routerCaps:    "LR",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				return []transportTestAddress{{
					Transport: "SSU2",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "caps", Value: "B"},
						{Key: "host", Value: "2001:db8:2::22"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "mtu", Value: "1452"},
						{Key: "port", Value: "29442"},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "2"},
					},
				}}
			},
			wantKeys:          true,
			wantDirectIPv4:    false,
			wantDirectDual:    true,
			wantHost:          "2001:db8:2::22",
			wantPort:          29442,
			wantMTU:           1452,
			wantCaps:          SSU2PeerCapabilities{Direct: true, IPv6: true},
			wantDirectCapable: true,
			wantPeerCapable:   true,
			probeMTUAddr:      "[2001:db8:2::22]:29442",
			wantProbeMTU:      1452,
		},
		{
			file:          "canonical-ssu2-v2-unpublished-caps4-0.9.70.router.info",
			format:        "canonical",
			routerVersion: "0.9.70",
			style:         "SSU2",
			versionOption: "2",
			description:   "Canonical unpublished IPv4 SSU2 address with caps=4 and two active introducers",
			seed:          6,
			routerCaps:    "LU",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				return []transportTestAddress{{
					Transport: "SSU2",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "caps", Value: "4"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "iexp0", Value: ssu2GoldenIntroducerExp},
						{Key: "iexp1", Value: ssu2GoldenIntroducerExp},
						{Key: "ih0", Value: ssu2GoldenIntroducerPeer(0x20)},
						{Key: "ih1", Value: ssu2GoldenIntroducerPeer(0x30)},
						{Key: "itag0", Value: "2001"},
						{Key: "itag1", Value: "2002"},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "2"},
					},
				}}
			},
			wantKeys:           true,
			wantIntroducerTags: []uint32{2001, 2002},
			wantCaps:           SSU2PeerCapabilities{Introduced: true},
			wantPeerCapable:    true,
		},
		{
			file:          "canonical-ssu2-v2-unpublished-caps46-0.9.70.router.info",
			format:        "canonical",
			routerVersion: "0.9.70",
			style:         "SSU2",
			versionOption: "2",
			description:   "Canonical unpublished dual-stack SSU2 address with caps=46 (client/outbound-only)",
			seed:          7,
			routerCaps:    "LU",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				return []transportTestAddress{{
					Transport: "SSU2",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "caps", Value: "46"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "2"},
					},
				}}
			},
			wantKeys: true,
		},
		{
			file:          "canonical-ssu2-v23-multiversion-0.9.70.router.info",
			format:        "canonical",
			routerVersion: "0.9.70",
			style:         "SSU2",
			versionOption: "2,3",
			description:   "Canonical SSU2 multi-version list v=2,3 advertising version 2 compatibility",
			seed:          8,
			routerCaps:    "LR",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				return []transportTestAddress{{
					Transport: "SSU2",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "host", Value: "203.0.113.25"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "mtu", Value: "1472"},
						{Key: "port", Value: "29445"},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "2,3"},
					},
				}}
			},
			wantKeys:          true,
			wantDirectIPv4:    true,
			wantDirectDual:    true,
			wantHost:          "203.0.113.25",
			wantPort:          29445,
			wantMTU:           1472,
			wantCaps:          SSU2PeerCapabilities{Direct: true},
			wantDirectCapable: true,
			wantPeerCapable:   true,
			probeMTUAddr:      "203.0.113.25:29445",
			wantProbeMTU:      1472,
		},
		{
			file:          "mixed-ssu1-and-canonical-ssu2-0.9.58.router.info",
			format:        "mixed",
			routerVersion: "0.9.58",
			style:         "SSU2",
			versionOption: "2",
			description:   "Dual-address RouterInfo carrying legacy SSU1 before canonical SSU2; SSU2 MTU and keys must win",
			seed:          9,
			routerCaps:    "LR",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				legacyKey := bytes.Repeat([]byte{0x55}, 32)
				return []transportTestAddress{
					{
						Transport: "SSU",
						Cost:      6,
						Options: []transportTestOption{
							{Key: "caps", Value: "B"},
							{Key: "host", Value: "203.0.113.26"},
							{Key: "key", Value: foundation.EncodeI2PBase64(legacyKey)},
							{Key: "mtu", Value: "1280"},
							{Key: "port", Value: "29446"},
						},
					},
					{
						Transport: "SSU2",
						Cost:      8,
						Options: []transportTestOption{
							{Key: "caps", Value: "BC"},
							{Key: "host", Value: "203.0.113.26"},
							{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
							{Key: "mtu", Value: "1472"},
							{Key: "port", Value: "29446"},
							{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
							{Key: "v", Value: "2"},
						},
					},
				}
			},
			wantKeys:          true,
			wantDirectIPv4:    true,
			wantDirectDual:    true,
			wantHost:          "203.0.113.26",
			wantPort:          29446,
			wantMTU:           1472,
			wantIntroducer:    true,
			wantCaps:          SSU2PeerCapabilities{Direct: true, Introducer: true},
			wantDirectCapable: true,
			wantPeerCapable:   true,
			probeMTUAddr:      "203.0.113.26:29446",
			wantProbeMTU:      1472,
		},
		{
			file:          "rejected-legacy-ssu1-only-0.9.54.router.info",
			format:        "rejected",
			routerVersion: "0.9.54",
			style:         "SSU",
			versionOption: "",
			description:   "Legacy SSU1-only address without v=2 or s/i keys must be rejected by all SSU2 parsers",
			seed:          10,
			routerCaps:    "LR",
			addresses: func(_, _ []byte) []transportTestAddress {
				legacyKey := bytes.Repeat([]byte{0x77}, 32)
				return []transportTestAddress{{
					Transport: "SSU",
					Cost:      6,
					Options: []transportTestOption{
						{Key: "caps", Value: "BC"},
						{Key: "host", Value: "198.51.100.90"},
						{Key: "key", Value: foundation.EncodeI2PBase64(legacyKey)},
						{Key: "mtu", Value: "1484"},
						{Key: "port", Value: "28490"},
					},
				}}
			},
			probeMTUAddr: "198.51.100.90:28490",
			wantProbeMTU: 0,
		},
		{
			file:          "rejected-ssu-v12-token-0.9.56.router.info",
			format:        "rejected",
			routerVersion: "0.9.56",
			style:         "SSU",
			versionOption: "12",
			description:   "Non-comma version token v=12 must not match SSU2 version 2 substring check",
			seed:          11,
			routerCaps:    "LR",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				return []transportTestAddress{{
					Transport: "SSU",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "host", Value: "198.51.100.91"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "iexp0", Value: ssu2GoldenIntroducerExp},
						{Key: "ih0", Value: ssu2GoldenIntroducerPeer(0x90)},
						{Key: "itag0", Value: "9001"},
						{Key: "mtu", Value: "1472"},
						{Key: "port", Value: "28491"},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "12"},
					},
				}}
			},
			probeMTUAddr: "198.51.100.91:28491",
			wantProbeMTU: 0,
		},
		{
			file:          "rejected-ssu2-v3-only-0.9.71.router.info",
			format:        "rejected",
			routerVersion: "0.9.71",
			style:         "SSU2",
			versionOption: "3",
			description:   "Canonical SSU2 style advertising unsupported v=3 only must be rejected",
			seed:          12,
			routerCaps:    "LR",
			addresses: func(staticPub, introKey []byte) []transportTestAddress {
				return []transportTestAddress{{
					Transport: "SSU2",
					Cost:      8,
					Options: []transportTestOption{
						{Key: "host", Value: "203.0.113.92"},
						{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
						{Key: "iexp0", Value: ssu2GoldenIntroducerExp},
						{Key: "ih0", Value: ssu2GoldenIntroducerPeer(0x91)},
						{Key: "itag0", Value: "9002"},
						{Key: "mtu", Value: "1472"},
						{Key: "port", Value: "29492"},
						{Key: "s", Value: foundation.EncodeI2PBase64(staticPub)},
						{Key: "v", Value: "3"},
					},
				}}
			},
			probeMTUAddr: "203.0.113.92:29492",
			wantProbeMTU: 0,
		},
	}
}

func TestSSU2RouterInfoGoldenFormats(t *testing.T) {
	fixtures := ssu2GoldenFixtures()
	if *updateSSU2Golden {
		writeSSU2GoldenFixtures(t, fixtures)
	}
	manifest := readSSU2GoldenManifest(t)
	if len(manifest.Fixtures) != len(fixtures) {
		t.Fatalf("manifest fixture count = %d, want %d", len(manifest.Fixtures), len(fixtures))
	}
	for i, fixture := range fixtures {
		entry := manifest.Fixtures[i]
		t.Run(fixture.file, func(t *testing.T) {
			verifySSU2GoldenFixture(t, fixture, entry)
		})
	}
}

func writeSSU2GoldenFixtures(t *testing.T, fixtures []ssu2GoldenFixture) {
	t.Helper()
	if err := os.MkdirAll(ssu2GoldenDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", ssu2GoldenDir, err)
	}
	manifest := ssu2GoldenManifest{
		Format:   "signed I2P RouterInfo wire fixtures (EdDSA_SHA512_Ed25519 + X25519)",
		Fixtures: make([]ssu2GoldenManifestEntry, 0, len(fixtures)),
	}
	for _, fixture := range fixtures {
		wire, _, _, err := buildSSU2GoldenWire(fixture)
		if err != nil {
			t.Fatalf("build golden %s: %v", fixture.file, err)
		}
		path := filepath.Join(ssu2GoldenDir, fixture.file)
		if err := os.WriteFile(path, wire, 0o644); err != nil {
			t.Fatalf("write golden %s: %v", path, err)
		}
		sum := sha256.Sum256(wire)
		manifest.Fixtures = append(manifest.Fixtures, ssu2GoldenManifestEntry{
			File:          fixture.file,
			Format:        fixture.format,
			RouterVersion: fixture.routerVersion,
			Style:         fixture.style,
			VersionOption: fixture.versionOption,
			Description:   fixture.description,
			Bytes:         len(wire),
			SHA256:        hex.EncodeToString(sum[:]),
		})
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal golden manifest: %v", err)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(filepath.Join(ssu2GoldenDir, "manifest.json"), encoded, 0o644); err != nil {
		t.Fatalf("write golden manifest: %v", err)
	}
}

func readSSU2GoldenManifest(t *testing.T) ssu2GoldenManifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(ssu2GoldenDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read golden manifest: %v", err)
	}
	var manifest ssu2GoldenManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("unmarshal golden manifest: %v", err)
	}
	return manifest
}

func verifySSU2GoldenFixture(t *testing.T, fixture ssu2GoldenFixture, entry ssu2GoldenManifestEntry) {
	t.Helper()
	wire, err := os.ReadFile(filepath.Join(ssu2GoldenDir, fixture.file))
	if err != nil {
		t.Fatalf("read golden fixture %s: %v", fixture.file, err)
	}
	expectedWire, staticPub, introKey, err := buildSSU2GoldenWire(fixture)
	if err != nil {
		t.Fatalf("rebuild golden fixture %s: %v", fixture.file, err)
	}
	if !bytes.Equal(wire, expectedWire) {
		t.Fatalf("golden fixture %s bytes drifted from deterministic encoder (run with -update-ssu2-golden to refresh)", fixture.file)
	}
	sum := sha256.Sum256(wire)
	wantEntry := ssu2GoldenManifestEntry{
		File:          fixture.file,
		Format:        fixture.format,
		RouterVersion: fixture.routerVersion,
		Style:         fixture.style,
		VersionOption: fixture.versionOption,
		Description:   fixture.description,
		Bytes:         len(wire),
		SHA256:        hex.EncodeToString(sum[:]),
	}
	if entry != wantEntry {
		t.Fatalf("manifest entry mismatch for %s:\n got: %+v\nwant: %+v", fixture.file, entry, wantEntry)
	}

	info, err := foundation.NetworkDatabaseParseRouterInfo(wire)
	if err != nil {
		t.Fatalf("parse RouterInfo %s: %v", fixture.file, err)
	}
	if valid, verifyErr := info.Verify(); verifyErr != nil || !valid {
		t.Fatalf("verify RouterInfo %s: valid=%t err=%v", fixture.file, valid, verifyErr)
	}
	if gotVersion := goldenRouterOption(info, "router.version"); gotVersion != fixture.routerVersion {
		t.Fatalf("router.version = %q, want %q", gotVersion, fixture.routerVersion)
	}

	verifySSU2GoldenKeysAndAddress(t, fixture, info, staticPub, introKey)
	verifySSU2GoldenIntroducersAndInspection(t, fixture, info)
}

func verifySSU2GoldenKeysAndAddress(t *testing.T, fixture ssu2GoldenFixture, info foundation.NetworkDatabaseRouterInfo, staticPub, introKey []byte) {
	t.Helper()
	keys, err := selectSSU2Keys(info)
	if fixture.wantKeys {
		if err != nil {
			t.Fatalf("selectSSU2Keys(%s) error = %v, want keys", fixture.file, err)
		}
		if !bytes.Equal(keys.static[:], staticPub) || !bytes.Equal(keys.intro[:], introKey) {
			t.Fatalf("selectSSU2Keys(%s) returned mismatched key material", fixture.file)
		}
		gotIntro, ok := ssu2IntroForStatic(info, staticPub)
		if !ok || !bytes.Equal(gotIntro, introKey) {
			t.Fatalf("ssu2IntroForStatic(%s) = ok:%t, want matching intro key", fixture.file, ok)
		}
	} else {
		if !errors.Is(err, ErrSSU2Peer) {
			t.Fatalf("selectSSU2Keys(%s) = %v, want ErrSSU2Peer", fixture.file, err)
		}
		if _, ok := ssu2IntroForStatic(info, staticPub); ok {
			t.Fatalf("ssu2IntroForStatic(%s) matched rejected fixture", fixture.file)
		}
	}

	selectedIPv4, errIPv4 := selectSSU2AddressForNetwork(info, false, dialPublicAddresses)
	if fixture.wantDirectIPv4 {
		assertSSU2GoldenAddress(t, fixture, "ipv4", selectedIPv4, errIPv4)
	} else if !errors.Is(errIPv4, ErrSSU2Peer) {
		t.Fatalf("selectSSU2AddressForNetwork(ipv4, %s) = %+v, err=%v; want ErrSSU2Peer", fixture.file, selectedIPv4, errIPv4)
	}

	selectedDual, errDual := selectSSU2AddressForNetwork(info, true, dialPublicAddresses)
	if fixture.wantDirectDual {
		assertSSU2GoldenAddress(t, fixture, "dual", selectedDual, errDual)
	} else if !errors.Is(errDual, ErrSSU2Peer) {
		t.Fatalf("selectSSU2AddressForNetwork(dual, %s) = %+v, err=%v; want ErrSSU2Peer", fixture.file, selectedDual, errDual)
	}
}

func assertSSU2GoldenAddress(t *testing.T, fixture ssu2GoldenFixture, mode string, selected ssu2PeerAddress, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("selectSSU2AddressForNetwork(%s, %s) error = %v", mode, fixture.file, err)
	}
	if selected.host != fixture.wantHost || selected.port != fixture.wantPort ||
		selected.mtu != fixture.wantMTU || selected.introducer != fixture.wantIntroducer {
		t.Fatalf("selectSSU2AddressForNetwork(%s, %s) = host:%q port:%d mtu:%d introducer:%t, want host:%q port:%d mtu:%d introducer:%t",
			mode, fixture.file, selected.host, selected.port, selected.mtu, selected.introducer,
			fixture.wantHost, fixture.wantPort, fixture.wantMTU, fixture.wantIntroducer)
	}
}

func verifySSU2GoldenIntroducersAndInspection(t *testing.T, fixture ssu2GoldenFixture, info foundation.NetworkDatabaseRouterInfo) {
	t.Helper()
	introducers := selectSSU2Introducers(info, ssu2GoldenNowUnix)
	gotTags := make([]uint32, len(introducers))
	for i, candidate := range introducers {
		gotTags[i] = candidate.relayTag
	}
	if !slices.Equal(gotTags, fixture.wantIntroducerTags) {
		t.Fatalf("selectSSU2Introducers(%s) tags = %v, want %v", fixture.file, gotTags, fixture.wantIntroducerTags)
	}

	if gotCaps := InspectSSU2Peer(info, ssu2GoldenNowUnix); gotCaps != fixture.wantCaps {
		t.Fatalf("InspectSSU2Peer(%s) = %+v, want %+v", fixture.file, gotCaps, fixture.wantCaps)
	}
	if gotDirect := SSU2DirectPeerCapable(info, ssu2GoldenNowUnix); gotDirect != fixture.wantDirectCapable {
		t.Fatalf("SSU2DirectPeerCapable(%s) = %t, want %t", fixture.file, gotDirect, fixture.wantDirectCapable)
	}
	if gotPeer := SSU2PeerCapable(info, ssu2GoldenNowUnix); gotPeer != fixture.wantPeerCapable {
		t.Fatalf("SSU2PeerCapable(%s) = %t, want %t", fixture.file, gotPeer, fixture.wantPeerCapable)
	}

	if fixture.probeMTUAddr != "" {
		addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(fixture.probeMTUAddr))
		if gotMTU := ssu2AdvertisedMTU(info, addr); gotMTU != fixture.wantProbeMTU {
			t.Fatalf("ssu2AdvertisedMTU(%s, %s) = %d, want %d", fixture.file, fixture.probeMTUAddr, gotMTU, fixture.wantProbeMTU)
		}
	}
}

func goldenRouterOption(info foundation.NetworkDatabaseRouterInfo, target string) string {
	iterator := info.Options.Iterator()
	for {
		key, value, ok, err := iterator.Next()
		if err != nil || !ok {
			return ""
		}
		if string(key) == target {
			return string(value)
		}
	}
}
