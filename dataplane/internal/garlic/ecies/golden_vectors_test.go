package garlicecies

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"gosuda.org/ivnp/cryptography"
	dataplanenoise "gosuda.org/ivnp/dataplane/internal/transport/noise"
	"gosuda.org/ivnp/foundation"
)

type eciesGoldenFile struct {
	Spec           string                     `json:"spec"`
	BoundSession   eciesBoundSessionVector    `json:"bound_session"`
	UnboundSession eciesUnboundSessionVector  `json:"unbound_session"`
	JavaRatchet    eciesJavaRatchetVector     `json:"java_i2p_2130_ratchet"`
	NextKeyRatchet eciesNextKeyRatchetVector  `json:"dh_ratchet_next_key"`
	HybridSessions []eciesHybridSessionVector `json:"hybrid_pq_sessions"`
}

type eciesBoundSessionVector struct {
	Spec              string `json:"spec"`
	Protocol          string `json:"protocol"`
	CryptoType        uint16 `json:"crypto_type"`
	AliceStaticPriv   string `json:"alice_static_priv"`
	AliceStaticPub    string `json:"alice_static_pub"`
	BobStaticPriv     string `json:"bob_static_priv"`
	BobStaticPub      string `json:"bob_static_pub"`
	AliceEphRNGSeed   string `json:"alice_ephemeral_rng_seed"`
	AliceEphPub       string `json:"alice_ephemeral_pub"`
	AliceEphElligator string `json:"alice_ephemeral_elligator2"`
	BobEphRNGSeed     string `json:"bob_ephemeral_rng_seed"`
	BobEphPub         string `json:"bob_ephemeral_pub"`
	BobEphElligator   string `json:"bob_ephemeral_elligator2"`
	NSPayload         string `json:"ns_payload"`
	NSWire            string `json:"ns_wire"`
	ReplyTag          string `json:"reply_tag"`
	NSRPayload        string `json:"nsr_payload"`
	NSRWire           string `json:"nsr_wire"`
	SplitRoot         string `json:"split_root"`
	SendKey           string `json:"send_key"`
	RecvKey           string `json:"recv_key"`
	ExistingPayload   string `json:"existing_payload"`
	ExistingWire      string `json:"existing_wire"`
}

type eciesUnboundSessionVector struct {
	Spec            string `json:"spec"`
	CryptoType      uint16 `json:"crypto_type"`
	BobStaticPriv   string `json:"bob_static_priv"`
	BobStaticPub    string `json:"bob_static_pub"`
	AliceEphRNGSeed string `json:"alice_ephemeral_rng_seed"`
	Payload         string `json:"payload"`
	Wire            string `json:"wire"`
	ReplyTag        string `json:"reply_tag"`
}

type eciesJavaRatchetEntry struct {
	Index  uint32 `json:"index"`
	Packet string `json:"packet"`
}

type eciesJavaRatchetVector struct {
	Spec     string                  `json:"spec"`
	Root     string                  `json:"root"`
	Material string                  `json:"material"`
	Entries  []eciesJavaRatchetEntry `json:"entries"`
}

type eciesNextKeyRatchetVector struct {
	Spec               string `json:"spec"`
	Root               string `json:"root"`
	ABMaterial         string `json:"ab_material"`
	BAMaterial         string `json:"ba_material"`
	AliceDHPriv0       string `json:"alice_dh_priv0"`
	AliceDHPub0        string `json:"alice_dh_pub0"`
	BobDHPriv0         string `json:"bob_dh_priv0"`
	BobDHPub0          string `json:"bob_dh_pub0"`
	ForwardPayload     string `json:"forward_payload"`
	ForwardWire        string `json:"forward_wire"`
	ReversePayload     string `json:"reverse_payload"`
	ReverseWire        string `json:"reverse_wire"`
	TagSet1Payload     string `json:"tagset1_payload"`
	TagSet1Wire        string `json:"tagset1_wire"`
	TagSet1ExpectedTag string `json:"tagset1_expected_tag"`
}

type eciesHybridSessionVector struct {
	Name            string `json:"name"`
	Spec            string `json:"spec"`
	Protocol        string `json:"protocol"`
	CryptoType      uint16 `json:"crypto_type"`
	AliceStaticPriv string `json:"alice_static_priv"`
	BobStaticPriv   string `json:"bob_static_priv"`
	BobStaticPub    string `json:"bob_static_pub"`
	AliceEphRNGSeed string `json:"alice_ephemeral_rng_seed"`
	BobEphRNGSeed   string `json:"bob_ephemeral_rng_seed"`
	MLKEMSeed       string `json:"mlkem_seed"`
	MLKEMPublicKey  string `json:"mlkem_public_key"`
	MLKEMCiphertext string `json:"mlkem_ciphertext"`
	MLKEMShared     string `json:"mlkem_shared_secret"`
	NSPayload       string `json:"ns_payload"`
	NSWire          string `json:"ns_wire"`
	ReplyTag        string `json:"reply_tag"`
	NSRPayload      string `json:"nsr_payload"`
	NSRWire         string `json:"nsr_wire"`
	SplitRoot       string `json:"split_root"`
	SendKey         string `json:"send_key"`
	RecvKey         string `json:"recv_key"`
}

type sha256CounterReader struct {
	seed    []byte
	counter uint32
	buf     [sha256.Size]byte
	off     int
}

func newDeterministicReader(seed []byte) *sha256CounterReader {
	return &sha256CounterReader{seed: bytes.Clone(seed), off: sha256.Size}
}

func (r *sha256CounterReader) Read(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		if r.off == len(r.buf) {
			h := sha256.New()
			h.Write(r.seed)
			var c [4]byte
			binary.BigEndian.PutUint32(c[:], r.counter)
			h.Write(c[:])
			h.Sum(r.buf[:0])
			r.counter++
			r.off = 0
		}
		n := copy(p[written:], r.buf[r.off:])
		r.off += n
		written += n
	}
	return written, nil
}

func decodeECIESHex(t testing.TB, field, encoded string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode hex %s: %v", field, err)
	}
	return raw
}

func createDeterministicReply(t testing.TB, h *Responder, dst []byte, tag [replyTagLen]byte, payload []byte, bobEphSeed []byte, kemCiphertext, kemShared []byte) ([]byte, [32]byte, [32]byte) {
	t.Helper()
	hybridLen := 0
	if h.hybrid != nil {
		hybridLen = h.hybrid.params.CiphertextSize + 16
	}
	total := replyTagLen + newSessionEphemeralLen + hybridLen + replyKeySectionLen + len(payload) + 16
	copy(dst[:replyTagLen], tag[:])
	if err := h.state.MixHash(tag[:]); err != nil {
		t.Fatalf("MixHash(tag): %v", err)
	}
	var ephemeral cryptography.X25519PrivateKey
	var encoded [32]byte
	if err := generateElligator2X25519To(&ephemeral, &encoded, newDeterministicReader(bobEphSeed)); err != nil {
		t.Fatalf("generate bob Elligator2 ephemeral: %v", err)
	}
	defer ephemeral.ReleaseSensitive()
	off := replyTagLen
	copy(dst[off:off+newSessionEphemeralLen], encoded[:])
	off += newSessionEphemeralLen
	var ephPub [32]byte
	if err := ephemeral.PublicKey(&ephPub); err != nil {
		t.Fatalf("bob ephemeral pub: %v", err)
	}
	if err := h.state.MixHash(ephPub[:]); err != nil {
		t.Fatalf("MixHash(bobEph): %v", err)
	}
	if err := mixDH(&h.state, &ephemeral, h.aliceEphemeral[:]); err != nil {
		t.Fatalf("mixDH(ee): %v", err)
	}
	if h.hybrid != nil {
		if _, err := h.state.EncryptAndHash(dst[off:off+hybridLen], kemCiphertext); err != nil {
			t.Fatalf("EncryptAndHash(ekem1): %v", err)
		}
		if err := h.state.MixKey(kemShared); err != nil {
			t.Fatalf("MixKey(kemShared): %v", err)
		}
		off += hybridLen
	}
	if err := mixDH(&h.state, &ephemeral, h.aliceStatic[:]); err != nil {
		t.Fatalf("mixDH(se): %v", err)
	}
	if _, err := h.state.EncryptAndHash(dst[off:off+replyKeySectionLen], nil); err != nil {
		t.Fatalf("EncryptAndHash(empty key section): %v", err)
	}
	off += replyKeySectionLen
	hash := h.state.Hash()
	h.splitRoot = h.state.ChainingKey()
	first, second, err := h.state.Split()
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	h.hasState = false
	h.splitReceive, h.splitSend, h.splitReady = first, second, true
	attachKey, err := deriveAttachPayloadKey(h.splitSend)
	if err != nil {
		t.Fatalf("deriveAttachPayloadKey: %v", err)
	}
	defer clear(attachKey[:])
	var nonce [cryptography.ChaChaNonceSize]byte
	if _, err := cryptography.SealChaCha20Poly1305To(dst[off:total], attachKey[:], nonce[:], payload, hash[:]); err != nil {
		t.Fatalf("SealChaCha20Poly1305To(NSR payload): %v", err)
	}
	return dst[:total], ephPub, encoded
}

func mlkemPublicAndDecap(t testing.TB, cryptoType uint16, seed []byte) (cryptography.MLKEMPublicKey, func([]byte) ([]byte, error)) {
	t.Helper()
	switch cryptoType {
	case cryptography.MLKEM768X25519:
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			t.Fatalf("NewDecapsulationKey768: %v", err)
		}
		pub, err := cryptography.NewMLKEMPublicKey(cryptoType, dk.EncapsulationKey().Bytes())
		if err != nil {
			t.Fatalf("NewMLKEMPublicKey(768): %v", err)
		}
		return pub, dk.Decapsulate
	case cryptography.MLKEM1024X25519:
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			t.Fatalf("NewDecapsulationKey1024: %v", err)
		}
		pub, err := cryptography.NewMLKEMPublicKey(cryptoType, dk.EncapsulationKey().Bytes())
		if err != nil {
			t.Fatalf("NewMLKEMPublicKey(1024): %v", err)
		}
		return pub, dk.Decapsulate
	default:
		t.Fatalf("unsupported ML-KEM cryptoType %d", cryptoType)
		return cryptography.MLKEMPublicKey{}, nil
	}
}

func newHybridInitiatorWithPublic(t testing.TB, staticPrivate, remoteStatic []byte, cryptoType uint16, ephSeed []byte, pub cryptography.MLKEMPublicKey) *Initiator {
	t.Helper()
	params, ok := cryptography.Parameters(cryptoType)
	if !ok {
		t.Fatalf("unknown ML-KEM cryptoType %d", cryptoType)
	}
	h := &Initiator{bound: true}
	if err := cryptography.InitX25519PrivateKey(&h.static, staticPrivate); err != nil {
		t.Fatalf("InitX25519PrivateKey: %v", err)
	}
	h.hasStatic = true
	copy(h.remoteStatic[:], remoteStatic)
	h.hasRemoteStatic = true
	dataplanenoise.InitSymmetricStateString(&h.state, params.NoiseIdentifier)
	if err := h.state.MixHash(nil); err != nil {
		t.Fatalf("MixHash(nil): %v", err)
	}
	if err := h.state.MixHash(h.remoteStatic[:]); err != nil {
		t.Fatalf("MixHash(rs): %v", err)
	}
	if err := generateElligator2X25519To(&h.ephemeral, &h.ephemeralEnc, newDeterministicReader(ephSeed)); err != nil {
		t.Fatalf("generate Elligator2 ephemeral: %v", err)
	}
	h.hasEphemeral = true
	h.hasState = true
	h.hybrid = &HybridInitiator{params: params, public: pub}
	return h
}

func parseHybridReplyWithDecap(t testing.TB, h *Initiator, src, payloadDst []byte, decap func([]byte) ([]byte, error)) (payload []byte, kemShared []byte, root, sendKey, recvKey [32]byte, err error) {
	t.Helper()
	tag := src[:replyTagLen]
	if err := h.state.MixHash(tag); err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	var bobEphemeral [32]byte
	if err := cryptography.DecodeElligator2(bobEphemeral[:], src[replyTagLen:replyTagLen+newSessionEphemeralLen]); err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	if err := h.state.MixHash(bobEphemeral[:]); err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	if err := mixDH(&h.state, &h.ephemeral, bobEphemeral[:]); err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	off := replyTagLen + newSessionEphemeralLen
	hybridLen := h.hybrid.params.CiphertextSize + 16
	kemCT, err := h.state.DecryptAndHash(make([]byte, h.hybrid.params.CiphertextSize), src[off:off+hybridLen])
	if err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	kemShared, err = decap(kemCT)
	if err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	if err := h.state.MixKey(kemShared); err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	off += hybridLen
	if err := mixDH(&h.state, &h.static, bobEphemeral[:]); err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	if _, err := h.state.DecryptAndHash(nil, src[off:off+replyKeySectionLen]); err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	off += replyKeySectionLen
	hash := h.state.Hash()
	root = h.state.ChainingKey()
	first, second, err := h.state.Split()
	if err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	defer first.ReleaseSensitive()
	defer second.ReleaseSensitive()
	if err := first.CopyKey(sendKey[:]); err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	if err := second.CopyKey(recvKey[:]); err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	attachKey, err := deriveAttachPayloadKey(second)
	if err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	defer clear(attachKey[:])
	var nonce [cryptography.ChaChaNonceSize]byte
	opened, err := cryptography.OpenChaCha20Poly1305To(payloadDst, attachKey[:], nonce[:], src[off:], hash[:])
	if err != nil {
		return nil, nil, root, sendKey, recvKey, err
	}
	return opened, kemShared, root, sendKey, recvKey, nil
}

func TestECIESGoldenWireVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "ecies_vectors.json"))
	if err != nil {
		t.Fatalf("read ECIES golden vectors: %v", err)
	}
	var golden eciesGoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal ECIES golden vectors: %v", err)
	}

	t.Run("BoundNewSessionAndReplyAndExisting", func(t *testing.T) {
		v := golden.BoundSession
		aliceStaticPriv := decodeECIESHex(t, "alice_static_priv", v.AliceStaticPriv)
		aliceStaticPub := decodeECIESHex(t, "alice_static_pub", v.AliceStaticPub)
		bobStaticPriv := decodeECIESHex(t, "bob_static_priv", v.BobStaticPriv)
		bobStaticPub := decodeECIESHex(t, "bob_static_pub", v.BobStaticPub)
		aliceEphSeed := decodeECIESHex(t, "alice_ephemeral_rng_seed", v.AliceEphRNGSeed)
		nsPayload := decodeECIESHex(t, "ns_payload", v.NSPayload)
		wantNSWire := decodeECIESHex(t, "ns_wire", v.NSWire)
		wantReplyTag := decodeECIESHex(t, "reply_tag", v.ReplyTag)
		nsrPayload := decodeECIESHex(t, "nsr_payload", v.NSRPayload)
		wantNSRWire := decodeECIESHex(t, "nsr_wire", v.NSRWire)

		alice, err := newInitiator(aliceStaticPriv, bobStaticPub, v.CryptoType, true, newDeterministicReader(aliceEphSeed))
		if err != nil {
			t.Fatalf("newInitiator: %v", err)
		}
		t.Cleanup(alice.ReleaseSensitive)

		var aliceEphPub [32]byte
		if err := alice.ephemeral.PublicKey(&aliceEphPub); err != nil {
			t.Fatalf("alice ephemeral pub: %v", err)
		}
		if !bytes.Equal(aliceEphPub[:], decodeECIESHex(t, "alice_ephemeral_pub", v.AliceEphPub)) {
			t.Fatalf("alice ephemeral pub = %x, want %s", aliceEphPub, v.AliceEphPub)
		}
		if !bytes.Equal(alice.ephemeralEnc[:], decodeECIESHex(t, "alice_ephemeral_elligator2", v.AliceEphElligator)) {
			t.Fatalf("alice ephemeral Elligator2 = %x, want %s", alice.ephemeralEnc, v.AliceEphElligator)
		}

		gotNS := make([]byte, len(wantNSWire))
		n, err := alice.CreateNewSession(gotNS, nsPayload)
		if err != nil || n != len(wantNSWire) {
			t.Fatalf("CreateNewSession = %d, %v", n, err)
		}
		if !bytes.Equal(gotNS, wantNSWire) {
			t.Fatalf("Bound NS wire mismatch:\n got: %x\nwant: %x", gotNS, wantNSWire)
		}
		aliceTag, err := alice.ReplyTag()
		if err != nil || !bytes.Equal(aliceTag[:], wantReplyTag) {
			t.Fatalf("alice.ReplyTag() = %x, %v; want %x", aliceTag, err, wantReplyTag)
		}

		bob, err := NewResponder(bobStaticPriv, v.CryptoType)
		if err != nil {
			t.Fatalf("NewResponder: %v", err)
		}
		t.Cleanup(bob.ReleaseSensitive)
		parsedNSPayload, err := bob.ParseNewSession(wantNSWire, make([]byte, len(nsPayload)))
		if err != nil || !bytes.Equal(parsedNSPayload, nsPayload) {
			t.Fatalf("ParseNewSession = %x, %v", parsedNSPayload, err)
		}
		if !bob.bound || !bytes.Equal(bob.aliceStatic[:], aliceStaticPub) {
			t.Fatalf("bob bound=%t aliceStatic=%x", bob.bound, bob.aliceStatic)
		}
		bobTag, err := bob.ReplyTag()
		if err != nil || bobTag != aliceTag {
			t.Fatalf("bob.ReplyTag() = %x, %v; want %x", bobTag, err, aliceTag)
		}

		bobEphSeed := decodeECIESHex(t, "bob_ephemeral_rng_seed", v.BobEphRNGSeed)
		gotNSR, bobEphPub, bobEphEnc := createDeterministicReply(t, bob, make([]byte, len(wantNSRWire)), bobTag, nsrPayload, bobEphSeed, nil, nil)
		if !bytes.Equal(bobEphPub[:], decodeECIESHex(t, "bob_ephemeral_pub", v.BobEphPub)) {
			t.Fatalf("bob ephemeral pub = %x, want %s", bobEphPub, v.BobEphPub)
		}
		if !bytes.Equal(bobEphEnc[:], decodeECIESHex(t, "bob_ephemeral_elligator2", v.BobEphElligator)) {
			t.Fatalf("bob ephemeral Elligator2 = %x, want %s", bobEphEnc, v.BobEphElligator)
		}
		if !bytes.Equal(gotNSR, wantNSRWire) {
			t.Fatalf("NSR wire mismatch:\n got: %x\nwant: %x", gotNSR, wantNSRWire)
		}

		parsedNSRPayload, err := alice.ParseReply(wantNSRWire, make([]byte, len(nsrPayload)))
		if err != nil || !bytes.Equal(parsedNSRPayload, nsrPayload) {
			t.Fatalf("ParseReply = %x, %v", parsedNSRPayload, err)
		}

		aliceRoot, aliceSend, aliceRecv, err := alice.SplitWithRoot()
		if err != nil {
			t.Fatalf("alice.SplitWithRoot: %v", err)
		}
		t.Cleanup(aliceSend.ReleaseSensitive)
		t.Cleanup(aliceRecv.ReleaseSensitive)
		bobRoot, bobSend, bobRecv, err := bob.SplitWithRoot()
		if err != nil {
			t.Fatalf("bob.SplitWithRoot: %v", err)
		}
		t.Cleanup(bobSend.ReleaseSensitive)
		t.Cleanup(bobRecv.ReleaseSensitive)

		if aliceRoot != bobRoot || !bytes.Equal(aliceRoot[:], decodeECIESHex(t, "split_root", v.SplitRoot)) {
			t.Fatalf("split root mismatch: alice=%x bob=%x want=%s", aliceRoot, bobRoot, v.SplitRoot)
		}
		var sendKey, recvKey [32]byte
		if err := aliceSend.CopyKey(sendKey[:]); err != nil {
			t.Fatalf("CopyKey(send): %v", err)
		}
		if err := aliceRecv.CopyKey(recvKey[:]); err != nil {
			t.Fatalf("CopyKey(recv): %v", err)
		}
		if !bytes.Equal(sendKey[:], decodeECIESHex(t, "send_key", v.SendKey)) {
			t.Fatalf("send_key = %x, want %s", sendKey, v.SendKey)
		}
		if !bytes.Equal(recvKey[:], decodeECIESHex(t, "recv_key", v.RecvKey)) {
			t.Fatalf("recv_key = %x, want %s", recvKey, v.RecvKey)
		}

		// Verify post-handshake ExistingSession tag + AEAD ciphertext.
		localDest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatalf("GenerateLocalDestination: %v", err)
		}
		t.Cleanup(localDest.ReleaseSensitive)
		mgr, err := NewRatchetManager(localDest, RatchetConfig{InitialTagWindow: DefaultTagLookahead})
		if err != nil {
			t.Fatalf("NewRatchetManager: %v", err)
		}
		t.Cleanup(mgr.ReleaseSensitive)
		const now = uint64(1_800_000_000_000)
		inSet, err := newTagSet(0, aliceRoot, sendKey[:], now+defaultSessionLife)
		if err != nil {
			t.Fatalf("newTagSet(in): %v", err)
		}
		outSet, err := newTagSet(0, aliceRoot, sendKey[:], now+defaultSessionLife)
		if err != nil {
			t.Fatalf("newTagSet(out): %v", err)
		}
		peer := foundation.Hash{0xaa}
		s := &session{peer: peer, inbound: inSet, outbound: outSet, created: now, expires: now + defaultSessionLife}
		inSet.owner, outSet.owner = s, s
		inSet.window = DefaultTagLookahead
		mgr.mu.Lock()
		installErr := mgr.installSessionLocked(s, now)
		mgr.mu.Unlock()
		if installErr != nil {
			releaseSession(s)
			t.Fatalf("installSessionLocked: %v", installErr)
		}

		existingPayload := decodeECIESHex(t, "existing_payload", v.ExistingPayload)
		wantExisting := decodeECIESHex(t, "existing_wire", v.ExistingWire)
		gotExisting, err := mgr.EncryptExisting(make([]byte, 128), peer, existingPayload, RatchetOptions{}, now+1)
		if err != nil {
			t.Fatalf("EncryptExisting: %v", err)
		}
		if !bytes.Equal(gotExisting, wantExisting) {
			t.Fatalf("ExistingSession wire mismatch:\n got: %x\nwant: %x", gotExisting, wantExisting)
		}
		gotRec, err := mgr.Receive(make([]byte, 128), nil, wantExisting, now+1)
		if err != nil || !bytes.Equal(gotRec.Payload, existingPayload) {
			t.Fatalf("Receive(ExistingSession) = %+v, %v", gotRec, err)
		}

		// Negative tamper checks on NS, NSR, and ExistingSession.
		for _, off := range []int{0, newSessionEphemeralLen + staticSectionLen - 1, len(wantNSWire) - 1} {
			badNS := bytes.Clone(wantNSWire)
			badNS[off] ^= 0x01
			rBad, err := NewResponder(bobStaticPriv, v.CryptoType)
			if err != nil {
				t.Fatalf("NewResponder(tamper): %v", err)
			}
			if _, err := rBad.ParseNewSession(badNS, make([]byte, len(nsPayload))); err == nil {
				t.Fatalf("ParseNewSession accepted NS tampered at offset %d", off)
			}
			rBad.ReleaseSensitive()
		}

		for _, off := range []int{0, replyTagLen, replyTagLen + newSessionEphemeralLen + replyKeySectionLen - 1, len(wantNSRWire) - 1} {
			aBad, err := newInitiator(aliceStaticPriv, bobStaticPub, v.CryptoType, true, newDeterministicReader(aliceEphSeed))
			if err != nil {
				t.Fatalf("newInitiator(NSR tamper): %v", err)
			}
			if _, err := aBad.CreateNewSession(make([]byte, len(wantNSWire)), nsPayload); err != nil {
				t.Fatalf("CreateNewSession(NSR tamper): %v", err)
			}
			badNSR := bytes.Clone(wantNSRWire)
			badNSR[off] ^= 0x01
			if _, err := aBad.ParseReply(badNSR, make([]byte, len(nsrPayload))); err == nil {
				t.Fatalf("ParseReply accepted NSR tampered at offset %d", off)
			}
			aBad.ReleaseSensitive()
		}

		// Replay of already-consumed ExistingSession tag and bit-flipped tag/ciphertext must fail.
		if _, err := mgr.Receive(make([]byte, 128), nil, wantExisting, now+2); err == nil {
			t.Fatal("replayed ExistingSession tag was accepted")
		}
		badExisting := bytes.Clone(wantExisting)
		badExisting[len(badExisting)-1] ^= 0x01
		if _, err := mgr.Receive(make([]byte, 128), nil, badExisting, now+2); err == nil {
			t.Fatal("tampered ExistingSession ciphertext was accepted")
		}
	})

	t.Run("UnboundNewSession", func(t *testing.T) {
		v := golden.UnboundSession
		bobStaticPriv := decodeECIESHex(t, "bob_static_priv", v.BobStaticPriv)
		bobStaticPub := decodeECIESHex(t, "bob_static_pub", v.BobStaticPub)
		seed := decodeECIESHex(t, "alice_ephemeral_rng_seed", v.AliceEphRNGSeed)
		payload := decodeECIESHex(t, "payload", v.Payload)
		wantWire := decodeECIESHex(t, "wire", v.Wire)

		got := make([]byte, len(wantWire))
		n, err := createUnboundNewSessionTo(got, bobStaticPub, v.CryptoType, payload, newDeterministicReader(seed))
		if err != nil || n != len(wantWire) {
			t.Fatalf("createUnboundNewSessionTo = %d, %v", n, err)
		}
		if !bytes.Equal(got, wantWire) {
			t.Fatalf("Unbound NS wire mismatch:\n got: %x\nwant: %x", got, wantWire)
		}

		bob, err := NewResponder(bobStaticPriv, v.CryptoType)
		if err != nil {
			t.Fatalf("NewResponder: %v", err)
		}
		t.Cleanup(bob.ReleaseSensitive)
		opened, err := bob.ParseNewSession(wantWire, make([]byte, len(payload)))
		if err != nil || !bytes.Equal(opened, payload) {
			t.Fatalf("ParseNewSession(unbound) = %x, %v", opened, err)
		}
		if bob.bound {
			t.Fatal("unbound NewSession was parsed as bound")
		}
		tag, err := bob.ReplyTag()
		if err != nil || !bytes.Equal(tag[:], decodeECIESHex(t, "reply_tag", v.ReplyTag)) {
			t.Fatalf("unbound ReplyTag = %x, %v; want %s", tag, err, v.ReplyTag)
		}
		if _, err := bob.CreateReply(make([]byte, 128), tag, nil); !errors.Is(err, ErrHandshakeClosed) {
			t.Fatalf("CreateReply on unbound session = %v, want ErrHandshakeClosed", err)
		}

		// 1-bit flip in unbound static-zero section must fail.
		bad := bytes.Clone(wantWire)
		bad[newSessionEphemeralLen+10] ^= 0x01
		bobBad, err := NewResponder(bobStaticPriv, v.CryptoType)
		if err != nil {
			t.Fatalf("NewResponder(bad): %v", err)
		}
		if _, err := bobBad.ParseNewSession(bad, make([]byte, len(payload))); err == nil {
			t.Fatal("ParseNewSession accepted tampered unbound NS")
		}
		bobBad.ReleaseSensitive()
	})

	t.Run("JavaI2P2130RatchetTagSet", func(t *testing.T) {
		v := golden.JavaRatchet
		local, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatalf("GenerateLocalDestination: %v", err)
		}
		t.Cleanup(local.ReleaseSensitive)
		mgr, err := NewRatchetManager(local, RatchetConfig{InitialTagWindow: DefaultTagLookahead})
		if err != nil {
			t.Fatalf("NewRatchetManager: %v", err)
		}
		t.Cleanup(mgr.ReleaseSensitive)
		var root [32]byte
		copy(root[:], decodeECIESHex(t, "root", v.Root))
		material := decodeECIESHex(t, "material", v.Material)
		const now = uint64(1_800_000_000_000)
		inSet, err := newTagSet(0, root, material, now+defaultSessionLife)
		if err != nil {
			t.Fatalf("newTagSet(in): %v", err)
		}
		outSet, err := newTagSet(0, root, material, now+defaultSessionLife)
		if err != nil {
			t.Fatalf("newTagSet(out): %v", err)
		}
		peer := foundation.Hash{1}
		s := &session{peer: peer, inbound: inSet, outbound: outSet, created: now, expires: now + defaultSessionLife}
		inSet.owner, outSet.owner = s, s
		inSet.window = DefaultTagLookahead
		mgr.mu.Lock()
		installErr := mgr.installSessionLocked(s, now)
		mgr.mu.Unlock()
		if installErr != nil {
			releaseSession(s)
			t.Fatalf("installSessionLocked: %v", installErr)
		}

		var encrypted, scratch, plaintext [64]byte
		payload := []byte{ratchetGarlicClove, 0, 4, 0, 0, 0, 0}
		sel := 0
		maxIndex := v.Entries[len(v.Entries)-1].Index
		for idx := uint32(0); idx <= maxIndex; idx++ {
			binary.BigEndian.PutUint32(payload[3:], idx)
			pkt, err := mgr.EncryptExistingWithScratch(encrypted[:], scratch[:], peer, payload, RatchetOptions{}, now+1)
			if err != nil {
				t.Fatalf("encrypt index %d: %v", idx, err)
			}
			if idx != v.Entries[sel].Index {
				continue
			}
			wantPkt := decodeECIESHex(t, "packet", v.Entries[sel].Packet)
			if !bytes.Equal(pkt, wantPkt) {
				t.Fatalf("index %d packet = %x, want Java %x", idx, pkt, wantPkt)
			}
			got, err := mgr.Receive(plaintext[:], nil, wantPkt, now+1)
			if err != nil || !bytes.Equal(got.Payload, payload) {
				t.Fatalf("receive Java index %d = %x, %v", idx, got.Payload, err)
			}
			sel++
		}
	})

	t.Run("DHRatchetNextKeyRotation", func(t *testing.T) {
		v := golden.NextKeyRatchet
		var root [32]byte
		copy(root[:], decodeECIESHex(t, "root", v.Root))
		abMat := decodeECIESHex(t, "ab_material", v.ABMaterial)
		baMat := decodeECIESHex(t, "ba_material", v.BAMaterial)
		aliceDHPrivBytes := decodeECIESHex(t, "alice_dh_priv0", v.AliceDHPriv0)
		aliceDHPubBytes := decodeECIESHex(t, "alice_dh_pub0", v.AliceDHPub0)
		bobDHPrivBytes := decodeECIESHex(t, "bob_dh_priv0", v.BobDHPriv0)
		bobDHPubBytes := decodeECIESHex(t, "bob_dh_pub0", v.BobDHPub0)

		aliceDest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(aliceDest.ReleaseSensitive)
		bobDest, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(bobDest.ReleaseSensitive)

		aliceMgr, err := NewRatchetManager(aliceDest, RatchetConfig{InitialTagWindow: DefaultTagLookahead})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(aliceMgr.ReleaseSensitive)
		bobMgr, err := NewRatchetManager(bobDest, RatchetConfig{InitialTagWindow: DefaultTagLookahead})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(bobMgr.ReleaseSensitive)

		const now = uint64(1_800_000_000_000)
		aliceOut, _ := newTagSet(0, root, abMat, now+defaultSessionLife)
		aliceIn, _ := newTagSet(0, root, baMat, now+defaultSessionLife)
		bobOut, _ := newTagSet(0, root, baMat, now+defaultSessionLife)
		bobIn, _ := newTagSet(0, root, abMat, now+defaultSessionLife)

		bobPeer := foundation.Hash{0xbb}
		alicePeer := foundation.Hash{0xaa}
		aliceSess := &session{peer: bobPeer, inbound: aliceIn, outbound: aliceOut, created: now, expires: now + defaultSessionLife}
		aliceIn.owner, aliceOut.owner = aliceSess, aliceSess
		aliceIn.window = DefaultTagLookahead

		bobSess := &session{peer: alicePeer, inbound: bobIn, outbound: bobOut, created: now, expires: now + defaultSessionLife}
		bobIn.owner, bobOut.owner = bobSess, bobSess
		bobIn.window = DefaultTagLookahead

		aliceMgr.mu.Lock()
		errA := aliceMgr.installSessionLocked(aliceSess, now)
		aliceMgr.mu.Unlock()
		if errA != nil {
			t.Fatalf("install alice session: %v", errA)
		}
		bobMgr.mu.Lock()
		errB := bobMgr.installSessionLocked(bobSess, now)
		bobMgr.mu.Unlock()
		if errB != nil {
			t.Fatalf("install bob session: %v", errB)
		}

		// Seed Alice's forward DH ratchet with pinned key 0 (flags=0x05: key present + request reverse key).
		var aliceDHPriv cryptography.X25519PrivateKey
		if err := cryptography.InitX25519PrivateKey(&aliceDHPriv, aliceDHPrivBytes); err != nil {
			t.Fatalf("InitX25519PrivateKey(aliceDH): %v", err)
		}
		var aliceDHPub [32]byte
		if err := aliceDHPriv.PublicKey(&aliceDHPub); err != nil {
			t.Fatalf("aliceDHPriv.PublicKey: %v", err)
		}
		if !bytes.Equal(aliceDHPub[:], aliceDHPubBytes) {
			t.Fatalf("aliceDHPub = %x, want %x", aliceDHPub, aliceDHPubBytes)
		}

		aliceMgr.mu.Lock()
		fwdDH := &aliceSess.ensureDH().forward
		fwdDH.localKey = &aliceDHPriv
		fwdDH.localKeyID = 0
		fwdDH.pending = nextKey{flags: 5, id: 0, key: aliceDHPub}
		fwdDH.send = true
		aliceMgr.mu.Unlock()

		fwdPayload := decodeECIESHex(t, "forward_payload", v.ForwardPayload)
		wantFwdWire := decodeECIESHex(t, "forward_wire", v.ForwardWire)
		gotFwdWire, err := aliceMgr.EncryptExisting(make([]byte, 256), bobPeer, fwdPayload, RatchetOptions{}, now+1)
		if err != nil {
			t.Fatalf("EncryptExisting(forward NextKey): %v", err)
		}
		if !bytes.Equal(gotFwdWire, wantFwdWire) {
			t.Fatalf("forward NextKey wire mismatch:\n got: %x\nwant: %x", gotFwdWire, wantFwdWire)
		}

		// Bob advances inbound deterministically with pinned bobDHPriv0 and Alice's forward NextKey, then emits reverse NextKey (flags=0x03).
		var bobDHPriv cryptography.X25519PrivateKey
		if err := cryptography.InitX25519PrivateKey(&bobDHPriv, bobDHPrivBytes); err != nil {
			t.Fatalf("InitX25519PrivateKey(bobDH): %v", err)
		}
		var bobDHPub [32]byte
		if err := bobDHPriv.PublicKey(&bobDHPub); err != nil {
			t.Fatalf("bobDHPriv.PublicKey: %v", err)
		}
		if !bytes.Equal(bobDHPub[:], bobDHPubBytes) {
			t.Fatalf("bobDHPub = %x, want %x", bobDHPub, bobDHPubBytes)
		}
		aliceRemoteKey, err := ecdh.X25519().NewPublicKey(aliceDHPub[:])
		if err != nil {
			t.Fatalf("NewPublicKey(aliceDHPub): %v", err)
		}
		var sharedDH [32]byte
		if err := bobDHPriv.ECDH(&sharedDH, aliceDHPub[:]); err != nil {
			t.Fatalf("ECDH(bobDH, aliceDH): %v", err)
		}
		defer clear(sharedDH[:])

		// Verify Bob's plaintext decryption of Alice's forward NextKey block header (0x07, len=35, flags=0x05, id=0).
		bobMgr.mu.Lock()
		nextIn, nextEntries, prepErr := deriveInboundTagSet(bobSess.inbound.id+1, bobSess.inbound.nextRoot, sharedDH[:], int(bobSess.inbound.window), now+1+bobMgr.config.SessionLifetime)
		if prepErr != nil {
			bobMgr.mu.Unlock()
			t.Fatalf("deriveInboundTagSet(bob): %v", prepErr)
		}
		nextIn.owner = bobSess
		bobMgr.commitRatchetDirectionLocked(bobSess, false, nextIn, nextEntries, now+1)
		revDH := &bobSess.ensureDH().reverse
		revDH.localKey = &bobDHPriv
		revDH.localKeyID = 0
		revDH.remoteKey = aliceRemoteKey
		revDH.remoteKeyID = 0
		revDH.pending = nextKey{flags: 3, id: 0, key: bobDHPub}
		revDH.send = true
		bobMgr.mu.Unlock()

		revPayload := decodeECIESHex(t, "reverse_payload", v.ReversePayload)
		wantRevWire := decodeECIESHex(t, "reverse_wire", v.ReverseWire)
		gotRevWire, err := bobMgr.EncryptExisting(make([]byte, 256), alicePeer, revPayload, RatchetOptions{}, now+2)
		if err != nil {
			t.Fatalf("EncryptExisting(reverse NextKey): %v", err)
		}
		if !bytes.Equal(gotRevWire, wantRevWire) {
			t.Fatalf("reverse NextKey wire mismatch:\n got: %x\nwant: %x", gotRevWire, wantRevWire)
		}

		// Alice receives Bob's reverse NextKey packet through production Receive(), deterministically rotating outbound to TagSet 1.
		gotRevRec, err := aliceMgr.Receive(make([]byte, 256), nil, wantRevWire, now+2)
		if err != nil {
			t.Fatalf("alice.Receive(reverse NextKey): %v", err)
		}
		// Confirm clove payload followed by NextKey block (0x07, len=35, flags=0x03, id=0, bobDHPub0).
		if !bytes.HasPrefix(gotRevRec.Payload, revPayload) {
			t.Fatalf("decrypted reverse payload prefix = %x, want %x", gotRevRec.Payload, revPayload)
		}
		nkBlock := gotRevRec.Payload[len(revPayload):]
		if len(nkBlock) != ratchetNextKeyBlockLen {
			t.Fatalf("NextKey block len = %d, want %d", len(nkBlock), ratchetNextKeyBlockLen)
		}
		headerValid := nkBlock[0] == ratchetNextKey && binary.BigEndian.Uint16(nkBlock[1:3]) == 35 && nkBlock[3] == 3
		keyValid := binary.BigEndian.Uint16(nkBlock[4:6]) == 0 && bytes.Equal(nkBlock[6:], bobDHPub[:])
		if !headerValid || !keyValid {
			t.Fatalf("decrypted reverse NextKey block = %x", nkBlock)
		}

		// Alice sends under newly derived TagSet 1 with ACKRequest.
		ts1Payload := decodeECIESHex(t, "tagset1_payload", v.TagSet1Payload)
		wantTS1Wire := decodeECIESHex(t, "tagset1_wire", v.TagSet1Wire)
		gotTS1Wire, err := aliceMgr.EncryptExisting(make([]byte, 256), bobPeer, ts1Payload, RatchetOptions{ACKRequest: true}, now+3)
		if err != nil {
			t.Fatalf("EncryptExisting(TagSet 1): %v", err)
		}
		if !bytes.Equal(gotTS1Wire, wantTS1Wire) {
			t.Fatalf("TagSet 1 wire mismatch:\n got: %x\nwant: %x", gotTS1Wire, wantTS1Wire)
		}
		if !bytes.Equal(gotTS1Wire[:ratchetTagLen], decodeECIESHex(t, "tagset1_expected_tag", v.TagSet1ExpectedTag)) {
			t.Fatalf("TagSet 1 tag = %x, want %s", gotTS1Wire[:ratchetTagLen], v.TagSet1ExpectedTag)
		}

		// Bob receives TagSet 1 packet and confirms ACKRequest reports TagSet=1, Message=0.
		gotTS1Rec, err := bobMgr.Receive(make([]byte, 256), nil, wantTS1Wire, now+3)
		if err != nil {
			t.Fatalf("bob.Receive(TagSet 1): %v", err)
		}
		if len(gotTS1Rec.ACKRequests) != 1 || gotTS1Rec.ACKRequests[0] != (ACK{TagSet: 1, Message: 0}) {
			t.Fatalf("TagSet 1 ACKRequests = %+v, want [{TagSet:1 Message:0}]", gotTS1Rec.ACKRequests)
		}

		// Tampered TagSet 1 packet fails decryption.
		badTS1 := bytes.Clone(wantTS1Wire)
		badTS1[len(badTS1)-1] ^= 0x01
		if _, err := bobMgr.Receive(make([]byte, 256), nil, badTS1, now+4); err == nil {
			t.Fatal("tampered TagSet 1 packet was accepted")
		}
	})

	t.Run("PostQuantumHybridMLKEM", func(t *testing.T) {
		if len(golden.HybridSessions) != 2 {
			t.Fatalf("hybrid session count = %d, want 2 (ML-KEM-768 and ML-KEM-1024)", len(golden.HybridSessions))
		}
		for _, v := range golden.HybridSessions {
			t.Run(v.Name, func(t *testing.T) {
				params, ok := cryptography.Parameters(v.CryptoType)
				if !ok || params.NoiseIdentifier != v.Protocol {
					t.Fatalf("ML-KEM params for type %d = %+v, want protocol %q", v.CryptoType, params, v.Protocol)
				}

				aliceStaticPriv := decodeECIESHex(t, "alice_static_priv", v.AliceStaticPriv)
				bobStaticPriv := decodeECIESHex(t, "bob_static_priv", v.BobStaticPriv)
				bobStaticPub := decodeECIESHex(t, "bob_static_pub", v.BobStaticPub)
				aliceEphSeed := decodeECIESHex(t, "alice_ephemeral_rng_seed", v.AliceEphRNGSeed)
				bobEphSeed := decodeECIESHex(t, "bob_ephemeral_rng_seed", v.BobEphRNGSeed)
				kemSeed := decodeECIESHex(t, "mlkem_seed", v.MLKEMSeed)
				wantKEMPub := decodeECIESHex(t, "mlkem_public_key", v.MLKEMPublicKey)
				kemCT := decodeECIESHex(t, "mlkem_ciphertext", v.MLKEMCiphertext)
				wantKEMShared := decodeECIESHex(t, "mlkem_shared_secret", v.MLKEMShared)
				nsPayload := decodeECIESHex(t, "ns_payload", v.NSPayload)
				wantNSWire := decodeECIESHex(t, "ns_wire", v.NSWire)
				wantReplyTag := decodeECIESHex(t, "reply_tag", v.ReplyTag)
				nsrPayload := decodeECIESHex(t, "nsr_payload", v.NSRPayload)
				wantNSRWire := decodeECIESHex(t, "nsr_wire", v.NSRWire)

				// FIPS-203 deterministic key derivation and decapsulation check.
				kemPub, decap := mlkemPublicAndDecap(t, v.CryptoType, kemSeed)
				if !bytes.Equal(kemPub.Bytes(), wantKEMPub) {
					t.Fatalf("ML-KEM public key mismatch for %s", v.Name)
				}
				gotShared, err := decap(kemCT)
				if err != nil || !bytes.Equal(gotShared, wantKEMShared) {
					t.Fatalf("ML-KEM Decapsulate = %x, %v; want %x", gotShared, err, wantKEMShared)
				}

				// Deterministic hybrid NewSession generation and Responder.ParseNewSession verification.
				alice := newHybridInitiatorWithPublic(t, aliceStaticPriv, bobStaticPub, v.CryptoType, aliceEphSeed, kemPub)
				t.Cleanup(alice.ReleaseSensitive)
				gotNS := make([]byte, len(wantNSWire))
				n, err := alice.CreateNewSession(gotNS, nsPayload)
				if err != nil || n != len(wantNSWire) {
					t.Fatalf("CreateNewSession(%s) = %d, %v", v.Name, n, err)
				}
				if !bytes.Equal(gotNS, wantNSWire) {
					t.Fatalf("hybrid NS wire mismatch for %s", v.Name)
				}
				aliceTag, err := alice.ReplyTag()
				if err != nil || !bytes.Equal(aliceTag[:], wantReplyTag) {
					t.Fatalf("hybrid alice.ReplyTag() = %x, %v; want %x", aliceTag, err, wantReplyTag)
				}

				bob, err := NewResponder(bobStaticPriv, v.CryptoType)
				if err != nil {
					t.Fatalf("NewResponder(%s): %v", v.Name, err)
				}
				t.Cleanup(bob.ReleaseSensitive)
				gotNSPayload, err := bob.ParseNewSession(wantNSWire, make([]byte, len(nsPayload)))
				if err != nil || !bytes.Equal(gotNSPayload, nsPayload) {
					t.Fatalf("ParseNewSession(%s) = %x, %v", v.Name, gotNSPayload, err)
				}
				if !bytes.Equal(bob.hybrid.public.Bytes(), wantKEMPub) {
					t.Fatalf("responder recovered wrong ML-KEM e1 public key for %s", v.Name)
				}
				bobTag, err := bob.ReplyTag()
				if err != nil || bobTag != aliceTag {
					t.Fatalf("hybrid bob.ReplyTag() = %x, %v; want %x", bobTag, err, aliceTag)
				}

				// Deterministic hybrid NewSessionReply verification.
				gotNSR, _, _ := createDeterministicReply(t, bob, make([]byte, len(wantNSRWire)), bobTag, nsrPayload, bobEphSeed, kemCT, wantKEMShared)
				if !bytes.Equal(gotNSR, wantNSRWire) {
					t.Fatalf("hybrid NSR wire mismatch for %s", v.Name)
				}
				bobRoot, bobSend, bobRecv, err := bob.SplitWithRoot()
				if err != nil {
					t.Fatalf("bob.SplitWithRoot(%s): %v", v.Name, err)
				}
				t.Cleanup(bobSend.ReleaseSensitive)
				t.Cleanup(bobRecv.ReleaseSensitive)

				openedNSR, decappedShared, aliceRoot, aliceSendKey, aliceRecvKey, err := parseHybridReplyWithDecap(t, alice, wantNSRWire, make([]byte, len(nsrPayload)), decap)
				if err != nil {
					t.Fatalf("parseHybridReplyWithDecap(%s): %v", v.Name, err)
				}
				if !bytes.Equal(openedNSR, nsrPayload) || !bytes.Equal(decappedShared, wantKEMShared) {
					t.Fatalf("hybrid NSR opened payload or shared secret mismatch for %s", v.Name)
				}
				if aliceRoot != bobRoot || !bytes.Equal(aliceRoot[:], decodeECIESHex(t, "split_root", v.SplitRoot)) {
					t.Fatalf("hybrid split root mismatch for %s", v.Name)
				}
				if !bytes.Equal(aliceSendKey[:], decodeECIESHex(t, "send_key", v.SendKey)) {
					t.Fatalf("hybrid send_key = %x, want %s", aliceSendKey, v.SendKey)
				}
				if !bytes.Equal(aliceRecvKey[:], decodeECIESHex(t, "recv_key", v.RecvKey)) {
					t.Fatalf("hybrid recv_key = %x, want %s", aliceRecvKey, v.RecvKey)
				}

				// Negative tamper checks on e1 section in NS and ekem1/payload sections in NSR.
				badNS := bytes.Clone(wantNSWire)
				badNS[newSessionEphemeralLen+params.PublicKeySize] ^= 0x01
				bobBad, err := NewResponder(bobStaticPriv, v.CryptoType)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := bobBad.ParseNewSession(badNS, make([]byte, len(nsPayload))); err == nil {
					t.Fatalf("ParseNewSession(%s) accepted 1-bit flip in e1 section", v.Name)
				}
				bobBad.ReleaseSensitive()

				for _, off := range []int{replyTagLen + newSessionEphemeralLen + params.CiphertextSize, len(wantNSRWire) - 1} {
					aliceTamper := newHybridInitiatorWithPublic(t, aliceStaticPriv, bobStaticPub, v.CryptoType, aliceEphSeed, kemPub)
					if _, err := aliceTamper.CreateNewSession(make([]byte, len(wantNSWire)), nsPayload); err != nil {
						t.Fatal(err)
					}
					badNSR := bytes.Clone(wantNSRWire)
					badNSR[off] ^= 0x01
					if _, _, _, _, _, err := parseHybridReplyWithDecap(t, aliceTamper, badNSR, make([]byte, len(nsrPayload)), decap); err == nil {
						t.Fatalf("hybrid %s accepted NSR tampered at offset %d", v.Name, off)
					}
					aliceTamper.ReleaseSensitive()
				}

				// End-to-end live Initiator.ParseReply + Responder.CreateReply verification.
				liveAlice, err := NewInitiator(aliceStaticPriv, bobStaticPub, v.CryptoType, true)
				if err != nil {
					t.Fatalf("NewInitiator(live %s): %v", v.Name, err)
				}
				t.Cleanup(liveAlice.ReleaseSensitive)
				liveBob, err := NewResponder(bobStaticPriv, v.CryptoType)
				if err != nil {
					t.Fatalf("NewResponder(live %s): %v", v.Name, err)
				}
				t.Cleanup(liveBob.ReleaseSensitive)
				liveNS := make([]byte, len(wantNSWire))
				if _, err := liveAlice.CreateNewSession(liveNS, nsPayload); err != nil {
					t.Fatalf("live CreateNewSession(%s): %v", v.Name, err)
				}
				if _, err := liveBob.ParseNewSession(liveNS, make([]byte, len(nsPayload))); err != nil {
					t.Fatalf("live ParseNewSession(%s): %v", v.Name, err)
				}
				liveTag, err := liveBob.ReplyTag()
				if err != nil {
					t.Fatalf("live ReplyTag(%s): %v", v.Name, err)
				}
				liveNSR := make([]byte, len(wantNSRWire))
				if _, err := liveBob.CreateReply(liveNSR, liveTag, nsrPayload); err != nil {
					t.Fatalf("live CreateReply(%s): %v", v.Name, err)
				}
				liveOpened, err := liveAlice.ParseReply(liveNSR, make([]byte, len(nsrPayload)))
				if err != nil || !bytes.Equal(liveOpened, nsrPayload) {
					t.Fatalf("live ParseReply(%s) = %x, %v", v.Name, liveOpened, err)
				}
				r1, s1, c1, err := liveAlice.SplitWithRoot()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(s1.ReleaseSensitive)
				t.Cleanup(c1.ReleaseSensitive)
				r2, s2, c2, err := liveBob.SplitWithRoot()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(s2.ReleaseSensitive)
				t.Cleanup(c2.ReleaseSensitive)
				if r1 != r2 {
					t.Fatalf("live hybrid %s split roots diverged", v.Name)
				}
			})
		}
	})
}
