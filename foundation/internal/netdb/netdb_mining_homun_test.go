package netdb

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation/internal/i2np"
	foundation "gosuda.org/ivnp/foundation/internal/identity"
)

func buildEd25519Identity(t *homun.T) (ed25519.PrivateKey, []byte) {
	seed := t.Draw("id_seed", gen.Bytes32())
	defer clear(seed[:])
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv[ed25519.SeedSize:]
	// KeysAndCert: 256B crypto (X25519 in trailing 32B of first 256), 128B signing (Ed25519 in trailing 32B),
	// cert type 5, len 4, sigType 7, cryptoType 4.
	id := make([]byte, foundation.IdentityBaseLength+foundation.CertificateHeader+4)
	copy(id[foundation.IdentityBaseLength-ed25519.PublicKeySize:foundation.IdentityBaseLength], pub)
	id[foundation.IdentityBaseLength] = byte(foundation.CertificateKey)
	binary.BigEndian.PutUint16(id[foundation.IdentityBaseLength+1:foundation.IdentityBaseLength+3], 4)
	binary.BigEndian.PutUint16(id[foundation.IdentityBaseLength+3:foundation.IdentityBaseLength+5], uint16(foundation.SigningEdDSASHA512Ed25519))
	binary.BigEndian.PutUint16(id[foundation.IdentityBaseLength+5:foundation.IdentityBaseLength+7], uint16(foundation.CryptoX25519))
	return priv, id
}

func buildSignedLS2(id []byte, destPriv ed25519.PrivateKey, published uint32, expires uint16, options []byte, keyTypes []foundation.CryptoKeyType, leaseEnd uint32, offline bool, offlineExpires uint32, offPriv ed25519.PrivateKey) []byte {
	var buf []byte
	buf = append(buf, id...)
	buf = binary.BigEndian.AppendUint32(buf, published)
	buf = binary.BigEndian.AppendUint16(buf, expires)
	var flags uint16
	if offline {
		flags |= LeaseSetOfflineFlag
	}
	buf = binary.BigEndian.AppendUint16(buf, flags)
	if offline {
		offStart := len(buf)
		buf = binary.BigEndian.AppendUint32(buf, offlineExpires)
		buf = binary.BigEndian.AppendUint16(buf, uint16(foundation.SigningEdDSASHA512Ed25519))
		buf = append(buf, offPriv[ed25519.SeedSize:]...)
		offSig := ed25519.Sign(destPriv, buf[offStart:])
		buf = append(buf, offSig...)
	}
	if len(options) == 0 {
		buf = append(buf, 0, 0)
	} else {
		buf = append(buf, options...)
	}
	buf = append(buf, byte(len(keyTypes)))
	for i, kt := range keyTypes {
		klen, known := kt.LeaseSetPublicKeyLen()
		if !known {
			klen = 32
		}
		buf = binary.BigEndian.AppendUint16(buf, uint16(kt))
		buf = binary.BigEndian.AppendUint16(buf, uint16(klen))
		kdata := make([]byte, klen)
		kdata[0] = byte(i + 1)
		buf = append(buf, kdata...)
	}
	buf = append(buf, 1) // 1 lease
	var gw foundation.Hash
	gw[0] = 0x11
	buf = append(buf, gw[:]...)
	buf = binary.BigEndian.AppendUint32(buf, 42)
	buf = binary.BigEndian.AppendUint32(buf, leaseEnd)

	// Signature over prefix 3 || unsigned.
	signer := destPriv
	if offline {
		signer = offPriv
	}
	prefixed := make([]byte, 1+len(buf))
	prefixed[0] = 3
	copy(prefixed[1:], buf)
	sig := ed25519.Sign(signer, prefixed)
	buf = append(buf, sig...)
	return buf
}

func TestMiningLeaseSet2EnforcesMaxLeaseSet2Keys(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		priv, id := buildEd25519Identity(t)
		defer clear(priv)
		keyCount := t.Draw("key_count", gen.IntRange(MaxLeaseSet2Keys+1, MaxLeaseSet2Keys+8))
		keyTypes := make([]foundation.CryptoKeyType, keyCount)
		for i := range keyTypes {
			keyTypes[i] = foundation.CryptoX25519
		}
		raw := buildSignedLS2(id, priv, 1000, 600, nil, keyTypes, 1500, false, 0, nil)
		parsed, err := ParseLeaseSet2(raw)
		if err == nil {
			t.Fatalf("ParseLeaseSet2 accepted %d encryption keys (exceeds MaxLeaseSet2Keys=%d)", parsed.KeyCount(), MaxLeaseSet2Keys)
		}
	}, homun.WithChecks(20))
}

func TestMiningLeaseSet2OfflineSignatureAndExpiry(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		destPriv, id := buildEd25519Identity(t)
		defer clear(destPriv)
		offSeed := t.Draw("off_seed", gen.Bytes32())
		defer clear(offSeed[:])
		offPriv := ed25519.NewKeyFromSeed(offSeed[:])
		defer clear(offPriv)

		published := t.Draw("published", gen.WithEdges(gen.UintRange[uint32](100, 5000), 100, 5000))
		expires := t.Draw("expires", gen.WithEdges(gen.UintRange[uint16](0, 1000), 0, 1, 600, 1000))
		offlineExpires := t.Draw("off_exp", gen.WithEdges(gen.UintRange[uint32](0, 6500), 0, published, uint32(uint64(published)+uint64(expires))))
		leaseEnd := t.Draw("lease_end", gen.WithEdges(gen.UintRange[uint32](1, 7000), 1, offlineExpires, offlineExpires+1))

		raw := buildSignedLS2(id, destPriv, published, expires, nil, []foundation.CryptoKeyType{foundation.CryptoX25519}, leaseEnd, true, offlineExpires, offPriv)
		parsed, err := ParseLeaseSet2(raw)
		if err != nil {
			t.Fatalf("ParseLeaseSet2 offline failed: %v", err)
		}
		valid, err := parsed.Verify()
		if err != nil {
			t.Fatalf("Verify error: %v", err)
		}
		wantValid := published <= offlineExpires &&
			uint64(published)+uint64(expires) <= uint64(offlineExpires) &&
			leaseEnd <= offlineExpires
		t.CoverBool("offline_valid", 10, 10, wantValid)
		if valid != wantValid {
			t.Fatalf("offline Verify=%t want=%t (pub=%d exp=%d offExp=%d leaseEnd=%d)",
				valid, wantValid, published, expires, offlineExpires, leaseEnd)
		}

		// Tampering any byte in offline payload or signature must either fail Parse or Verify.
		tampered := t.Draw("tampered", gen.FlipBit(raw))
		if p2, err := ParseLeaseSet2(tampered); err == nil {
			if ok2, verr := p2.Verify(); verr == nil && ok2 && valid {
				// Flipping header/offline/options/keys/leases/sig bytes of a valid LS2 must never verify.
				if !bytes.Equal(tampered, raw) {
					t.Fatalf("tampered valid LeaseSet2 still passed Verify()")
				}
			}
		}
	}, homun.WithChecks(200), homun.WithSwarm(), homun.WithStrictCoverage())
}

func TestMiningLeaseSet2OptionSortingAndMutationSafety(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		destPriv, id := buildEd25519Identity(t)
		defer clear(destPriv)
		// Unsorted options mapping: "b=1;a=1;" must be rejected.
		unsorted := []byte{0, 8, 1, 'b', '=', 1, '1', ';', 1, 'a', '=', 1, '1', ';'}
		binary.BigEndian.PutUint16(unsorted[:2], uint16(len(unsorted)-2))
		rawUnsorted := buildSignedLS2(id, destPriv, 1000, 600, unsorted, []foundation.CryptoKeyType{foundation.CryptoX25519}, 1500, false, 0, nil)
		if _, err := ParseLeaseSet2(rawUnsorted); !errors.Is(err, foundation.ErrUnsortedMapping) {
			t.Fatalf("ParseLeaseSet2 accepted unsorted options: %v", err)
		}
		// Duplicate options mapping: "a=1;a=2;" must be rejected.
		dup := []byte{0, 0, 1, 'a', '=', 1, '1', ';', 1, 'a', '=', 1, '2', ';'}
		binary.BigEndian.PutUint16(dup[:2], uint16(len(dup)-2))
		rawDup := buildSignedLS2(id, destPriv, 1000, 600, dup, []foundation.CryptoKeyType{foundation.CryptoX25519}, 1500, false, 0, nil)
		if _, err := ParseLeaseSet2(rawDup); !errors.Is(err, foundation.ErrUnsortedMapping) {
			t.Fatalf("ParseLeaseSet2 accepted duplicate options: %v", err)
		}

		// TamperBytes mutation safety across valid LS2.
		validRaw := buildSignedLS2(id, destPriv, 1000, 600, nil, []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoX25519}, 1500, false, 0, nil)
		tampered := t.Draw("tampered", gen.TamperBytes(validRaw))
		if p, err := ParseLeaseSet2(tampered); err == nil {
			_, _ = p.SelectUsableEncryptionKey(1499*1000, foundation.CryptoMLKEM1024X25519, foundation.CryptoMLKEM768X25519, foundation.CryptoX25519)
			_, _ = p.Verify()
		}
	}, homun.WithChecks(200), homun.WithSwarm())
}

func TestMiningMetaAndEncryptedLeaseSetOfflineAndMutation(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		destPriv, id := buildEd25519Identity(t)
		defer clear(destPriv)
		offSeed := t.Draw("off_seed", gen.Bytes32())
		defer clear(offSeed[:])
		offPriv := ed25519.NewKeyFromSeed(offSeed[:])
		defer clear(offPriv)

		// Valid MetaLeaseSet with offline signature.
		published := t.Draw("pub", gen.UintRange[uint32](100, 5000))
		expires := t.Draw("exp", gen.UintRange[uint16](0, 500))
		offExp := t.Draw("off_exp", gen.WithEdges(gen.UintRange[uint32](0, 6000), published, uint32(uint64(published)+uint64(expires))))
		leaseEnd := t.Draw("lease_end", gen.WithEdges(gen.UintRange[uint32](0, 6500), offExp, offExp+1))

		var meta []byte
		meta = append(meta, id...)
		meta = binary.BigEndian.AppendUint32(meta, published)
		meta = binary.BigEndian.AppendUint16(meta, expires)
		meta = binary.BigEndian.AppendUint16(meta, LeaseSetOfflineFlag)
		offStart := len(meta)
		meta = binary.BigEndian.AppendUint32(meta, offExp)
		meta = binary.BigEndian.AppendUint16(meta, uint16(foundation.SigningEdDSASHA512Ed25519))
		meta = append(meta, offPriv[ed25519.SeedSize:]...)
		meta = append(meta, ed25519.Sign(destPriv, meta[offStart:])...)
		meta = append(meta, 0, 0) // options
		meta = append(meta, 1)    // 1 meta lease
		var lease [40]byte
		lease[0] = 0x22
		lease[34] = 3 // LS2 entry
		binary.BigEndian.PutUint32(lease[36:40], leaseEnd)
		meta = append(meta, lease[:]...)
		meta = append(meta, 0) // 0 revocations
		pref := make([]byte, 1+len(meta))
		pref[0] = 7
		copy(pref[1:], meta)
		meta = append(meta, ed25519.Sign(offPriv, pref)...)

		parsedMeta, err := ParseMetaLeaseSet(meta)
		if err != nil {
			t.Fatalf("ParseMetaLeaseSet: %v", err)
		}
		valid, err := parsedMeta.Verify()
		if err != nil {
			t.Fatalf("MetaLeaseSet.Verify: %v", err)
		}
		wantValid := published <= offExp && uint64(published)+uint64(expires) <= uint64(offExp) && leaseEnd <= offExp
		if valid != wantValid {
			t.Fatalf("MetaLeaseSet.Verify=%t want=%t", valid, wantValid)
		}

		// TamperBytes safety on MetaLeaseSet.
		tm := t.Draw("tampered_meta", gen.TamperBytes(meta))
		if pm, err := ParseMetaLeaseSet(tm); err == nil {
			_, _ = pm.Verify()
		}

		// Valid EncryptedLeaseSet with offline signature.
		var els []byte
		els = binary.BigEndian.AppendUint16(els, uint16(foundation.SigningEdDSASHA512Ed25519))
		els = append(els, destPriv[ed25519.SeedSize:]...)
		els = binary.BigEndian.AppendUint32(els, published)
		els = binary.BigEndian.AppendUint16(els, expires)
		els = binary.BigEndian.AppendUint16(els, LeaseSetOfflineFlag)
		eOffStart := len(els)
		els = binary.BigEndian.AppendUint32(els, offExp)
		els = binary.BigEndian.AppendUint16(els, uint16(foundation.SigningEdDSASHA512Ed25519))
		els = append(els, offPriv[ed25519.SeedSize:]...)
		els = append(els, ed25519.Sign(destPriv, els[eOffStart:])...)
		encData := t.Draw("enc_data", gen.Bytes(MinEncryptedLeaseSetDataBytes, 64))
		els = binary.BigEndian.AppendUint16(els, uint16(len(encData)))
		els = append(els, encData...)
		ePref := make([]byte, 1+len(els))
		ePref[0] = 5
		copy(ePref[1:], els)
		els = append(els, ed25519.Sign(offPriv, ePref)...)

		parsedELS, err := ParseEncryptedLeaseSet(els)
		if err != nil {
			t.Fatalf("ParseEncryptedLeaseSet: %v", err)
		}
		validELS, err := parsedELS.Verify()
		if err != nil {
			t.Fatalf("EncryptedLeaseSet.Verify: %v", err)
		}
		wantELS := published <= offExp && uint64(published)+uint64(expires) <= uint64(offExp)
		if validELS != wantELS {
			t.Fatalf("EncryptedLeaseSet.Verify=%t want=%t", validELS, wantELS)
		}
		te := t.Draw("tampered_els", gen.TamperBytes(els))
		if pe, err := ParseEncryptedLeaseSet(te); err == nil {
			_ = pe.Hash()
			_, _ = pe.Verify()
		}
	}, homun.WithChecks(200), homun.WithSwarm())
}

func TestMiningRouterInfoAndCompressDiff(t *testing.T) {
	t.Parallel()

	// CompressRouterInfo vs CompressRouterInfoTo differential test.
	homun.CheckDiff(t, homun.DiffSpec[[]byte, []byte]{
		Gen:   gen.Bytes(0, MaxRouterInfoBytes+16),
		Clone: slices.Clone[[]byte],
		Reference: func(raw []byte) ([]byte, error) {
			return CompressRouterInfo(raw)
		},
		Candidate: func(raw []byte) ([]byte, error) {
			dst := make([]byte, MaxRouterInfoBytes+128)
			return CompressRouterInfoTo(dst, raw)
		},
		Equal: bytes.Equal,
	}, homun.WithPropID("netdb_compress_diff"), homun.WithChecks(150), homun.WithSwarm())

	// MarshalDatabaseStore -> i2np.ParseDatabaseStore round-trip.
	homun.Check(t, func(t *homun.T) {
		key := foundation.Hash(t.Draw("key", gen.Bytes32()))
		st := t.Draw("store_type", gen.OneOf(
			i2np.StoreRouterInfo, i2np.StoreLeaseSet, i2np.StoreLeaseSet2,
			i2np.StoreEncryptedLeaseSet, i2np.StoreMetaLeaseSet,
		))
		data := t.Draw("data", gen.Bytes(1, 256))
		token := t.Draw("token", gen.WithEdges(gen.UintRange[uint32](0, 10), 0, 1))
		gw := foundation.Hash(t.Draw("gw", gen.Bytes32()))
		tid := t.Draw("tid", gen.WithEdges(gen.UintRange[uint32](0, 10), 0, 1))

		payload, err := MarshalDatabaseStore(key, st, data, token, gw, tid)
		wantOK := key != (foundation.Hash{}) && (token == 0 || gw != (foundation.Hash{}))
		if (err == nil) != wantOK {
			t.Fatalf("MarshalDatabaseStore err=%v wantOK=%t", err, wantOK)
		}
		if err != nil {
			return
		}
		parsed, err := i2np.ParseDatabaseStore(payload)
		if err != nil {
			t.Fatalf("i2np.ParseDatabaseStore rejected MarshalDatabaseStore output: %v", err)
		}
		if parsed.Key != key || parsed.Type != st || parsed.ReplyToken != token || !bytes.Equal(parsed.Data, data) {
			t.Fatalf("DatabaseStore round-trip mismatch")
		}
		if token != 0 && (parsed.ReplyGateway != gw || parsed.ReplyTunnelID != tid) {
			t.Fatalf("DatabaseStore reply fields mismatch")
		}
	}, homun.WithPropID("netdb_dbstore_rt"), homun.WithChecks(250), homun.WithSwarm())

	// RouterInfo parsing & Verify & TamperBytes mutation safety.
	homun.Check(t, func(t *homun.T) {
		priv, id := buildEd25519Identity(t)
		defer clear(priv)
		var ri []byte
		ri = append(ri, id...)
		ri = binary.BigEndian.AppendUint64(ri, 123456789)
		ri = append(ri, 1) // 1 address
		addr := []byte{5, 0, 0, 0, 0, 0, 0, 0, 0, 5, 'N', 'T', 'C', 'P', '2', 0, 0}
		ri = append(ri, addr...)
		ri = append(ri, 0)    // 0 peers
		ri = append(ri, 0, 0) // empty options
		ri = append(ri, ed25519.Sign(priv, ri)...)

		parsed, err := ParseRouterInfo(ri)
		if err != nil {
			t.Fatalf("ParseRouterInfo: %v", err)
		}
		if ok, err := parsed.Verify(); err != nil || !ok {
			t.Fatalf("RouterInfo.Verify = (%t, %v)", ok, err)
		}
		// Unsorted options inside RouterAddress must be rejected.
		badAddr := slices.Clone(ri)
		tampered := t.Draw("tampered", gen.TamperBytes(badAddr))
		if p, err := ParseRouterInfo(tampered); err == nil {
			it := p.Addresses()
			for {
				_, ok, ierr := it.Next()
				if ierr != nil {
					t.Fatalf("RouterInfo parsed cleanly but lazy Addresses().Next() failed: %v", ierr)
				}
				if !ok {
					break
				}
			}
			_, _ = p.NetID()
			_, _ = p.Verify()
		}
	}, homun.WithPropID("netdb_ri_tamper"), homun.WithChecks(250), homun.WithSwarm())
}
