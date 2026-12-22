package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strconv"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestEGMPeerStoreLoadFromFileEnforcesNetworkAndVeilIsolation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "reseed-peers.json")

	makeRI := func(netID uint8, style, host string) (foundation.NetworkDatabaseRouterInfo, []byte) {
		t.Helper()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		identity := make([]byte, foundation.IdentityBaseLength+7)
		copy(identity[352:384], public)
		identity[384] = byte(foundation.CertificateKey)
		identity[385], identity[386] = 0, 4
		identity[387], identity[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
		identity[389], identity[390] = 0, byte(foundation.CryptoElGamal)

		addrOpts := make([]byte, 128)
		addrLen, err := foundation.MarshalMappingTo(addrOpts, []foundation.MappingEntry{
			{Key: []byte("host"), Value: []byte(host)},
			{Key: []byte("port"), Value: []byte("12345")},
		})
		if err != nil {
			t.Fatal(err)
		}
		address := make([]byte, 0, 10+len(style)+addrLen)
		address = append(address, 4)
		address = append(address, make([]byte, 8)...)
		address = append(address, byte(len(style)))
		address = append(address, []byte(style)...)
		address = append(address, addrOpts[:addrLen]...)

		riOpts := make([]byte, 128)
		optLen, err := foundation.MarshalMappingTo(riOpts, []foundation.MappingEntry{
			{Key: []byte("caps"), Value: []byte("XR")},
			{Key: []byte("netId"), Value: []byte(strconv.Itoa(int(netID)))},
		})
		if err != nil {
			t.Fatal(err)
		}

		unsigned := make([]byte, 0, len(identity)+10+len(address)+optLen)
		unsigned = append(unsigned, identity...)
		unsigned = append(unsigned, make([]byte, 8)...) // date
		unsigned = append(unsigned, 1)                  // 1 address
		unsigned = append(unsigned, address...)
		unsigned = append(unsigned, 0) // 0 peers
		unsigned = append(unsigned, riOpts[:optLen]...)
		wire := append(unsigned, ed25519.Sign(private, unsigned)...)

		ri, err := foundation.NetworkDatabaseParseRouterInfo(wire)
		if err != nil {
			t.Fatal(err)
		}
		return ri, wire
	}

	pubNTCP, pubNTCPRaw := makeRI(2, "NTCP2", "198.51.100.10")
	pubVTLS, pubVTLSRaw := makeRI(2, "VTLS", "203.0.113.10")
	dedNTCP, dedNTCPRaw := makeRI(105, "NTCP2", "192.0.2.10")

	// Write a mixed cache file using an unfiltered store (networkID == 0).
	unfiltered := NewPeerStore()
	unfiltered.AddOrUpdate(pubNTCP, pubNTCPRaw)
	unfiltered.AddOrUpdate(pubVTLS, pubVTLSRaw)
	unfiltered.AddOrUpdate(dedNTCP, dedNTCPRaw)
	if err := unfiltered.SaveToFile(cachePath); err != nil {
		t.Fatal(err)
	}

	// Reloading into a public netId=2 store must retain ONLY pubNTCP (rejecting dedNTCP and pubVTLS).
	publicStore := NewPeerStoreForNetwork(2)
	if err := publicStore.LoadFromFile(cachePath); err != nil {
		t.Fatal(err)
	}
	if publicStore.Len() != 1 {
		t.Fatalf("publicStore.Len() = %d, want 1", publicStore.Len())
	}
	if _, ok := publicStore.Get(pubNTCP.Hash()); !ok {
		t.Fatal("publicStore missing valid public NTCP2 peer")
	}
	if _, ok := publicStore.Get(pubVTLS.Hash()); ok {
		t.Fatal("publicStore admitted Veil VTLS peer on netId=2 from cache")
	}
	if _, ok := publicStore.Get(dedNTCP.Hash()); ok {
		t.Fatal("publicStore admitted netId=105 peer from cache")
	}
}
