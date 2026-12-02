package netdb

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/hkdf"
	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/foundation/internal/identity"
)

type netdbGoldenFile struct {
	Spec          string                    `json:"spec"`
	RouterInfo    netdbRouterInfoVector     `json:"router_info"`
	LeaseSet2s    []netdbLeaseSet2Vector    `json:"lease_set2"`
	ELS2Blinding  netdbELS2BlindingVector   `json:"els2_blinding_reference"`
	EncryptedLS2s []netdbEncryptedLS2Vector `json:"encrypted_lease_set2"`
	MetaLeaseSet  netdbMetaLeaseSetVector   `json:"meta_lease_set"`
}

type netdbRouterInfoVector struct {
	Spec           string `json:"spec"`
	SigningSeed    string `json:"signing_ed25519_seed"`
	X25519Pub      string `json:"x25519_pub"`
	Published      uint64 `json:"published"`
	ExpectedHash   string `json:"expected_hash"`
	ExpectedNetID  uint32 `json:"expected_net_id"`
	IsFloodfill    bool   `json:"is_floodfill"`
	AddressCount   int    `json:"address_count"`
	TransportStyle string `json:"transport_style"`
	Wire           string `json:"wire"`
}

type netdbLeaseSet2Vector struct {
	Name             string `json:"name"`
	Spec             string `json:"spec"`
	Published        uint32 `json:"published"`
	Expires          uint16 `json:"expires"`
	Flags            uint16 `json:"flags"`
	HasOffline       bool   `json:"has_offline"`
	ExpectedHash     string `json:"expected_hash"`
	KeyCount         int    `json:"key_count"`
	PreferredKeyType uint16 `json:"preferred_key_type"`
	LeaseCount       int    `json:"lease_count"`
	Wire             string `json:"wire"`
}

type netdbELS2BlindingVector struct {
	Spec                  string `json:"spec"`
	PublicKey             string `json:"public_key"`
	DateUTC               string `json:"date_utc"`
	Secret                string `json:"secret"`
	ExpectedAlpha         string `json:"expected_alpha"`
	SampleBlinded         string `json:"sample_blinded"`
	ExpectedSubcredential string `json:"expected_subcredential"`
}

type netdbEncryptedLS2Vector struct {
	Name               string `json:"name"`
	Spec               string `json:"spec"`
	AuthMode           string `json:"auth_mode"`
	AuthFlag           uint8  `json:"auth_flag"`
	DateUTC            string `json:"date_utc"`
	Published          uint32 `json:"published"`
	Expires            uint16 `json:"expires"`
	Secret             string `json:"secret"`
	DestIdentity       string `json:"dest_identity"`
	DestRedPrivate     string `json:"dest_red25519_private"`
	DestRedPublic      string `json:"dest_red25519_public"`
	BlindedPrivate     string `json:"blinded_private"`
	BlindedPublic      string `json:"blinded_public"`
	Subcredential      string `json:"subcredential"`
	ELSHash            string `json:"els_hash"`
	DailyRoutingKey    string `json:"daily_routing_key"`
	OuterSalt          string `json:"outer_salt"`
	InnerSalt          string `json:"inner_salt"`
	AuthCookie         string `json:"auth_cookie"`
	ClientDHPriv       string `json:"client_dh_priv"`
	ClientDHPub        string `json:"client_dh_pub"`
	ServerDHEphPriv    string `json:"server_dh_eph_priv"`
	ClientPSK          string `json:"client_psk"`
	PSKAuthSalt        string `json:"psk_auth_salt"`
	InnerLeaseSet2Wire string `json:"inner_lease_set2_wire"`
	Wire               string `json:"wire"`
}

type netdbMetaLeaseSetVector struct {
	Spec            string `json:"spec"`
	Published       uint32 `json:"published"`
	Expires         uint16 `json:"expires"`
	ExpectedHash    string `json:"expected_hash"`
	LeaseCount      int    `json:"lease_count"`
	RevocationCount int    `json:"revocation_count"`
	Wire            string `json:"wire"`
}

func hashHex(h identity.Hash) string {
	return hex.EncodeToString(h[:])
}

func decodeNetDBHex(t testing.TB, field, encoded string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode hex %s: %v", field, err)
	}
	return raw
}

func dailyRoutingKey(key identity.Hash, dateUTC string) identity.Hash {
	var buf [identity.HashLength + 8]byte
	copy(buf[:identity.HashLength], key[:])
	copy(buf[identity.HashLength:], dateUTC)
	return identity.Sum(buf[:])
}

func elsHKDFBytes(t testing.TB, salt, ikm []byte, info string, n int) []byte {
	t.Helper()
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, salt, []byte(info)), out); err != nil {
		t.Fatalf("HKDF(%s): %v", info, err)
	}
	return out
}

func elsChaCha20Counter1(t testing.TB, src, key, nonce []byte) []byte {
	t.Helper()
	stream, err := cryptography.NewChaCha20Stream(key, nonce)
	if err != nil {
		t.Fatalf("NewChaCha20Stream: %v", err)
	}
	stream.SetCounter(1)
	dst := make([]byte, len(src))
	stream.XORKeyStream(dst, src)
	return dst
}

func decryptELS2Layer(t testing.TB, ciphertext, saltInput []byte, info string) []byte {
	t.Helper()
	if len(ciphertext) < 32 {
		t.Fatalf("ELS2 layer %s too short: %d", info, len(ciphertext))
	}
	keys := elsHKDFBytes(t, ciphertext[:32], saltInput, info, 44)
	return elsChaCha20Counter1(t, ciphertext[32:], keys[:32], keys[32:44])
}

func TestNetDBGoldenWireVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "netdb_vectors.json"))
	if err != nil {
		t.Fatalf("read NetDB golden vectors: %v", err)
	}
	var golden netdbGoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal NetDB golden vectors: %v", err)
	}

	t.Run("RouterInfo", func(t *testing.T) {
		v := golden.RouterInfo
		wire := decodeNetDBHex(t, "router_info.wire", v.Wire)
		ri, err := ParseRouterInfo(wire)
		if err != nil {
			t.Fatalf("ParseRouterInfo: %v", err)
		}
		valid, err := ri.Verify()
		if err != nil || !valid {
			t.Fatalf("RouterInfo.Verify() = %t, %v; want true, nil", valid, err)
		}
		if got := hashHex(ri.Hash()); got != v.ExpectedHash {
			t.Fatalf("RouterInfo.Hash() = %s, want %s", got, v.ExpectedHash)
		}
		if ri.Published != v.Published {
			t.Fatalf("Published = %d, want %d", ri.Published, v.Published)
		}
		if netID, err := ri.NetID(); err != nil || netID != v.ExpectedNetID {
			t.Fatalf("NetID() = %d, %v; want %d", netID, err, v.ExpectedNetID)
		}
		if IsFloodfill(ri) != v.IsFloodfill {
			t.Fatalf("IsFloodfill() = %t, want %t", IsFloodfill(ri), v.IsFloodfill)
		}
		if ri.AddressCount() != v.AddressCount {
			t.Fatalf("AddressCount() = %d, want %d", ri.AddressCount(), v.AddressCount)
		}
		addrs := ri.Addresses()
		addr, ok, err := addrs.Next()
		if err != nil || !ok || string(addr.TransportStyle) != v.TransportStyle {
			t.Fatalf("first RouterAddress = %q, ok=%t, err=%v", addr.TransportStyle, ok, err)
		}

		// 1-bit flip in unsigned body and in signature must fail Verify().
		for _, off := range []int{len(ri.Unsigned) - 1, len(wire) - 1} {
			tampered := bytes.Clone(wire)
			tampered[off] ^= 0x01
			parsed, err := ParseRouterInfo(tampered)
			if err != nil {
				continue
			}
			if ok, _ := parsed.Verify(); ok {
				t.Fatalf("RouterInfo.Verify() accepted 1-bit flip at offset %d", off)
			}
		}
	})

	t.Run("LeaseSet2", func(t *testing.T) {
		if len(golden.LeaseSet2s) < 2 {
			t.Fatalf("expected standard and offline-signed LeaseSet2 vectors, got %d", len(golden.LeaseSet2s))
		}
		for _, v := range golden.LeaseSet2s {
			t.Run(v.Name, func(t *testing.T) {
				wire := decodeNetDBHex(t, "ls2.wire", v.Wire)
				ls2, err := ParseLeaseSet2(wire)
				if err != nil {
					t.Fatalf("ParseLeaseSet2: %v", err)
				}
				valid, err := ls2.Verify()
				if err != nil || !valid {
					t.Fatalf("LeaseSet2.Verify() = %t, %v; want true, nil", valid, err)
				}
				if got := hashHex(ls2.Hash()); got != v.ExpectedHash {
					t.Fatalf("LeaseSet2.Hash() = %s, want %s", got, v.ExpectedHash)
				}
				if ls2.Header.Published != v.Published || ls2.Header.Expires != v.Expires || ls2.Header.Flags != v.Flags {
					t.Fatalf("header mismatch: %+v", ls2.Header)
				}
				if ls2.Header.Offline.Present() != v.HasOffline {
					t.Fatalf("Offline.Present() = %t, want %t", ls2.Header.Offline.Present(), v.HasOffline)
				}
				if ls2.KeyCount() != v.KeyCount || ls2.LeaseCount() != v.LeaseCount {
					t.Fatalf("counts keys=%d leases=%d, want %d/%d", ls2.KeyCount(), ls2.LeaseCount(), v.KeyCount, v.LeaseCount)
				}
				selected, err := ls2.SelectUsableEncryptionKey(uint64(v.Published)*1000, identity.CryptoMLKEM1024X25519, identity.CryptoMLKEM768X25519, identity.CryptoX25519)
				if err != nil || uint16(selected.Type) != v.PreferredKeyType {
					t.Fatalf("SelectUsableEncryptionKey = type %d, %v; want %d", selected.Type, err, v.PreferredKeyType)
				}

				// 1-bit flip in unsigned payload and in signature must fail Verify().
				for _, off := range []int{len(ls2.Unsigned) - 5, len(wire) - 1} {
					tampered := bytes.Clone(wire)
					tampered[off] ^= 0x01
					parsed, err := ParseLeaseSet2(tampered)
					if err != nil {
						continue
					}
					if ok, _ := parsed.Verify(); ok {
						t.Fatalf("LeaseSet2.Verify() accepted 1-bit flip at offset %d", off)
					}
				}
			})
		}
	})

	t.Run("ELS2BlindingReference", func(t *testing.T) {
		v := golden.ELS2Blinding
		pub := decodeNetDBHex(t, "public_key", v.PublicKey)
		date, err := time.Parse("20060102", v.DateUTC)
		if err != nil {
			t.Fatalf("parse date_utc: %v", err)
		}
		alpha, err := identity.EncryptedLeaseSetAlpha(identity.SigningEdDSASHA512Ed25519, pub, date, []byte(v.Secret))
		if err != nil {
			t.Fatalf("EncryptedLeaseSetAlpha: %v", err)
		}
		if !bytes.Equal(alpha[:], decodeNetDBHex(t, "expected_alpha", v.ExpectedAlpha)) {
			t.Fatalf("alpha = %x, want %s", alpha, v.ExpectedAlpha)
		}
		sub, err := identity.EncryptedLeaseSetSubcredential(identity.SigningEdDSASHA512Ed25519, pub, decodeNetDBHex(t, "sample_blinded", v.SampleBlinded))
		if err != nil {
			t.Fatalf("EncryptedLeaseSetSubcredential: %v", err)
		}
		if !bytes.Equal(sub[:], decodeNetDBHex(t, "expected_subcredential", v.ExpectedSubcredential)) {
			t.Fatalf("subcredential = %x, want %s", sub, v.ExpectedSubcredential)
		}
	})

	t.Run("EncryptedLeaseSet2", func(t *testing.T) {
		if len(golden.EncryptedLS2s) != 3 {
			t.Fatalf("expected 3 EncryptedLeaseSet2 modes (none, dh, psk), got %d", len(golden.EncryptedLS2s))
		}
		for _, v := range golden.EncryptedLS2s {
			t.Run(v.Name, func(t *testing.T) {
				date, err := time.Parse("20060102", v.DateUTC)
				if err != nil {
					t.Fatalf("parse date: %v", err)
				}
				destRedPriv := decodeNetDBHex(t, "dest_red25519_private", v.DestRedPrivate)
				destRedPub := decodeNetDBHex(t, "dest_red25519_public", v.DestRedPublic)
				wantBlindedPriv := decodeNetDBHex(t, "blinded_private", v.BlindedPrivate)
				wantBlindedPub := decodeNetDBHex(t, "blinded_public", v.BlindedPublic)
				wantSub := decodeNetDBHex(t, "subcredential", v.Subcredential)

				gotBlindedPriv, err := identity.BlindEncryptedLeaseSetPrivate(identity.SigningRedDSASHA512Ed25519, destRedPriv, destRedPub, date, []byte(v.Secret))
				if err != nil || !bytes.Equal(gotBlindedPriv[:], wantBlindedPriv) {
					t.Fatalf("BlindEncryptedLeaseSetPrivate = %x, %v; want %x", gotBlindedPriv, err, wantBlindedPriv)
				}
				gotBlindedPub, err := identity.BlindEncryptedLeaseSetPublic(identity.SigningRedDSASHA512Ed25519, destRedPub, date, []byte(v.Secret))
				if err != nil || !bytes.Equal(gotBlindedPub[:], wantBlindedPub) {
					t.Fatalf("BlindEncryptedLeaseSetPublic = %x, %v; want %x", gotBlindedPub, err, wantBlindedPub)
				}
				gotSub, err := identity.EncryptedLeaseSetSubcredential(identity.SigningRedDSASHA512Ed25519, destRedPub, gotBlindedPub[:])
				if err != nil || !bytes.Equal(gotSub[:], wantSub) {
					t.Fatalf("EncryptedLeaseSetSubcredential = %x, %v; want %x", gotSub, err, wantSub)
				}

				wire := decodeNetDBHex(t, "els2.wire", v.Wire)
				els, err := ParseEncryptedLeaseSet(wire)
				if err != nil {
					t.Fatalf("ParseEncryptedLeaseSet: %v", err)
				}
				valid, err := els.Verify()
				if err != nil || !valid {
					t.Fatalf("EncryptedLeaseSet.Verify() = %t, %v; want true, nil", valid, err)
				}
				if els.SigningType != identity.SigningRedDSASHA512Ed25519 || !bytes.Equal(els.BlindedPublicKey, wantBlindedPub) {
					t.Fatalf("ELS2 signingType=%d blindedKey=%x", els.SigningType, els.BlindedPublicKey)
				}
				elsHash := els.Hash()
				if !bytes.Equal(elsHash[:], decodeNetDBHex(t, "els_hash", v.ELSHash)) {
					t.Fatalf("ELS2 Hash = %x, want %s", elsHash, v.ELSHash)
				}
				gotRoutingKey := dailyRoutingKey(elsHash, v.DateUTC)
				if !bytes.Equal(gotRoutingKey[:], decodeNetDBHex(t, "daily_routing_key", v.DailyRoutingKey)) {
					t.Fatalf("daily routing key = %x, want %s", gotRoutingKey, v.DailyRoutingKey)
				}

				// Decrypt outer layer (ELS2_L1K).
				var outerInput [36]byte
				copy(outerInput[:32], gotSub[:])
				binary.BigEndian.PutUint32(outerInput[32:], els.Published)
				layer1 := decryptELS2Layer(t, els.EncryptedData, outerInput[:], "ELS2_L1K")
				if len(layer1) < 1 || layer1[0] != v.AuthFlag {
					t.Fatalf("layer1 authFlag = %d, want %d", layer1[0], v.AuthFlag)
				}

				off := 1
				var authCookie []byte
				switch v.AuthMode {
				case "none":
				case "dh":
					serverEphPub := layer1[off : off+32]
					off += 32
					count := int(binary.BigEndian.Uint16(layer1[off : off+2]))
					off += 2
					if count != 1 {
						t.Fatalf("DH client count = %d, want 1", count)
					}
					clientPriv, err := ecdh.X25519().NewPrivateKey(decodeNetDBHex(t, "client_dh_priv", v.ClientDHPriv))
					if err != nil {
						t.Fatalf("parse client DH priv: %v", err)
					}
					peerEph, err := ecdh.X25519().NewPublicKey(serverEphPub)
					if err != nil {
						t.Fatalf("parse server ephemeral pub: %v", err)
					}
					shared, err := clientPriv.ECDH(peerEph)
					if err != nil {
						t.Fatalf("ECDH: %v", err)
					}
					var input [100]byte
					copy(input[0:32], shared)
					copy(input[32:64], decodeNetDBHex(t, "client_dh_pub", v.ClientDHPub))
					copy(input[64:96], gotSub[:])
					binary.BigEndian.PutUint32(input[96:100], els.Published)
					mat := elsHKDFBytes(t, serverEphPub, input[:], "ELS2_XCA", 52)
					entry := layer1[off : off+40]
					if !bytes.Equal(entry[:8], mat[44:52]) {
						t.Fatalf("DH client ID = %x, want %x", entry[:8], mat[44:52])
					}
					authCookie = elsChaCha20Counter1(t, entry[8:40], mat[:32], mat[32:44])
					off += 40

					// Wrong client DH private key must not match client ID (mutate byte 1 outside X25519 clamp bits).
					badPrivBytes := decodeNetDBHex(t, "client_dh_priv", v.ClientDHPriv)
					badPrivBytes[1] ^= 0x01
					badPriv, _ := ecdh.X25519().NewPrivateKey(badPrivBytes)
					badShared, _ := badPriv.ECDH(peerEph)
					var badIn [100]byte
					copy(badIn[0:32], badShared)
					copy(badIn[32:64], badPriv.PublicKey().Bytes())
					copy(badIn[64:96], gotSub[:])
					binary.BigEndian.PutUint32(badIn[96:100], els.Published)
					badMat := elsHKDFBytes(t, serverEphPub, badIn[:], "ELS2_XCA", 52)
					if bytes.Equal(entry[:8], badMat[44:52]) {
						t.Fatal("wrong DH client matched client ID")
					}
				case "psk":
					authSalt := layer1[off : off+32]
					off += 32
					count := int(binary.BigEndian.Uint16(layer1[off : off+2]))
					off += 2
					if count != 1 {
						t.Fatalf("PSK client count = %d, want 1", count)
					}
					var input [68]byte
					copy(input[0:32], decodeNetDBHex(t, "client_psk", v.ClientPSK))
					copy(input[32:64], gotSub[:])
					binary.BigEndian.PutUint32(input[64:68], els.Published)
					mat := elsHKDFBytes(t, authSalt, input[:], "ELS2PSKA", 52)
					entry := layer1[off : off+40]
					if !bytes.Equal(entry[:8], mat[44:52]) {
						t.Fatalf("PSK client ID = %x, want %x", entry[:8], mat[44:52])
					}
					authCookie = elsChaCha20Counter1(t, entry[8:40], mat[:32], mat[32:44])
					off += 40

					// Wrong PSK must not match client ID.
					badPSK := decodeNetDBHex(t, "client_psk", v.ClientPSK)
					badPSK[0] ^= 0x01
					copy(input[0:32], badPSK)
					badMat := elsHKDFBytes(t, authSalt, input[:], "ELS2PSKA", 52)
					if bytes.Equal(entry[:8], badMat[44:52]) {
						t.Fatal("wrong PSK matched client ID")
					}
				default:
					t.Fatalf("unknown auth mode %q", v.AuthMode)
				}

				if len(authCookie) != 0 && !bytes.Equal(authCookie, decodeNetDBHex(t, "auth_cookie", v.AuthCookie)) {
					t.Fatalf("recovered authCookie = %x, want %s", authCookie, v.AuthCookie)
				}

				// Decrypt inner layer (ELS2_L2K) and verify inner LeaseSet2.
				innerInput := make([]byte, 0, len(authCookie)+36)
				innerInput = append(innerInput, authCookie...)
				innerInput = append(innerInput, gotSub[:]...)
				var ts [4]byte
				binary.BigEndian.PutUint32(ts[:], els.Published)
				innerInput = append(innerInput, ts[:]...)
				innerPlain := decryptELS2Layer(t, layer1[off:], innerInput, "ELS2_L2K")
				if len(innerPlain) < 2 || innerPlain[0] != 3 {
					t.Fatalf("inner ELS2 store type = %d, want 3 (LeaseSet2)", innerPlain[0])
				}
				wantInnerLS2 := decodeNetDBHex(t, "inner_lease_set2_wire", v.InnerLeaseSet2Wire)
				if !bytes.Equal(innerPlain[1:], wantInnerLS2) {
					t.Fatal("decrypted inner LeaseSet2 bytes do not match golden fixture")
				}
				innerLS2, err := ParseLeaseSet2(innerPlain[1:])
				if err != nil {
					t.Fatalf("ParseLeaseSet2(inner): %v", err)
				}
				if ok, err := innerLS2.Verify(); err != nil || !ok {
					t.Fatalf("inner LeaseSet2.Verify() = %t, %v", ok, err)
				}

				// 1-bit flip in blinded key, encrypted data, or signature must fail Verify().
				for _, off := range []int{2, len(els.Unsigned) - 1, len(wire) - 1} {
					tampered := bytes.Clone(wire)
					tampered[off] ^= 0x01
					parsed, err := ParseEncryptedLeaseSet(tampered)
					if err != nil {
						continue
					}
					if ok, _ := parsed.Verify(); ok {
						t.Fatalf("EncryptedLeaseSet.Verify() accepted 1-bit flip at offset %d", off)
					}
				}
			})
		}
	})

	t.Run("MetaLeaseSet", func(t *testing.T) {
		v := golden.MetaLeaseSet
		wire := decodeNetDBHex(t, "meta_lease_set.wire", v.Wire)
		mls, err := ParseMetaLeaseSet(wire)
		if err != nil {
			t.Fatalf("ParseMetaLeaseSet: %v", err)
		}
		valid, err := mls.Verify()
		if err != nil || !valid {
			t.Fatalf("MetaLeaseSet.Verify() = %t, %v; want true, nil", valid, err)
		}
		if got := hashHex(mls.Hash()); got != v.ExpectedHash {
			t.Fatalf("MetaLeaseSet.Hash() = %s, want %s", got, v.ExpectedHash)
		}
		if mls.Header.Published != v.Published || mls.Header.Expires != v.Expires {
			t.Fatalf("MetaLeaseSet header = %+v", mls.Header)
		}
		if mls.LeaseCount() != v.LeaseCount || mls.RevocationCount() != v.RevocationCount {
			t.Fatalf("MetaLeaseSet counts leases=%d revocations=%d, want %d/%d", mls.LeaseCount(), mls.RevocationCount(), v.LeaseCount, v.RevocationCount)
		}
		it := mls.Leases()
		l0, ok0, err0 := it.Next()
		if err0 != nil || !ok0 || l0.Type != 3 {
			t.Fatalf("MetaLease[0] = %+v, ok=%t, err=%v; want type 3", l0, ok0, err0)
		}
		l1, ok1, err1 := it.Next()
		if err1 != nil || !ok1 || l1.Type != 5 {
			t.Fatalf("MetaLease[1] = %+v, ok=%t, err=%v; want type 5", l1, ok1, err1)
		}

		// 1-bit flip in unsigned body and in signature must fail Verify().
		for _, off := range []int{len(mls.Unsigned) - 1, len(wire) - 1} {
			tampered := bytes.Clone(wire)
			tampered[off] ^= 0x01
			parsed, err := ParseMetaLeaseSet(tampered)
			if err != nil {
				continue
			}
			if ok, _ := parsed.Verify(); ok {
				t.Fatalf("MetaLeaseSet.Verify() accepted 1-bit flip at offset %d", off)
			}
		}
	})
}
