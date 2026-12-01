package noise

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"testing"

	"gosuda.org/ivnp/cryptography"
)

func TestSymmetricStateTranscriptAndCipher(t *testing.T) {
	left := Initialize("Noise_XK_25519_ChaChaPoly_SHA256")
	right := Initialize("Noise_XK_25519_ChaChaPoly_SHA256")
	transcript := []byte("prologue and ephemeral key")
	if err := left.MixHash(transcript); err != nil {
		t.Fatal(err)
	}
	if err := right.MixHash(transcript); err != nil {
		t.Fatal(err)
	}
	shared := bytes.Repeat([]byte{7}, 32)
	if err := left.MixKey(shared); err != nil {
		t.Fatal(err)
	}
	if err := right.MixKey(shared); err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len("payload")+16)
	sealed, err := left.EncryptAndHash(ciphertext, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := right.DecryptAndHash(make([]byte, len("payload")), sealed)
	if err != nil || string(plaintext) != "payload" {
		t.Fatalf("DecryptAndHash() = %q, %v", plaintext, err)
	}
	if left.Hash() != right.Hash() {
		t.Fatal("transcript hashes diverged")
	}
}

func TestSymmetricStateNonceLimit(t *testing.T) {
	state := Initialize("test")
	if err := state.MixKey(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	state.nonce = math.MaxUint64 - 1
	if _, err := state.EncryptAndHash(make([]byte, 16), nil); !errors.Is(err, ErrNonceExhausted) {
		t.Fatalf("nonce error = %v", err)
	}
}

func TestKDF2MatchesKnownAnswerVectors(t *testing.T) {
	// Noise HKDF with SHA-256, independently evaluated with Python hmac.digest.
	tests := []struct {
		name, key, input string
		first, second    string
	}{
		{
			name: "baseline", key: "chain", input: "input",
			first:  "0ad098edfae70064fa085efc4fd36ad923fac173c7be2ebad75d8165522c2a46",
			second: "16d4e090e54c028de0a9a2441ca97f53c1160ce5337c693e5f2a993e5d0463bc",
		},
		{
			name: "changed input", key: "chain", input: "other input",
			first:  "58e0543f98b5e27bef5f176f0f55faa89090cf52119d9cad588dd7c648a71820",
			second: "24850fdc0bb9a81a8b489380fd6ef90bbd6d535b9a3593c4a57cb2384b1c5601",
		},
		{
			name: "changed chaining key", key: "other chain", input: "input",
			first:  "440b67337f7b88e5e41f00e684cb1f1a3a107d02b5cf22f3f68b08b55f3a11cc",
			second: "7c953578a22ce57c485408d07664c05be6c497f0127c0b29963c6851f2c4850b",
		},
		{
			name: "empty input", key: "chain",
			first:  "af5ca53c6b5df1f431b6d7a1b80ca4297c9efa0b2acab32869546246d0c59a82",
			second: "ee5ea8ef9b43b669fa462bc23a56e178399b426fe87744ee72d3cac4d16ef01b",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			first, second := kdf2([]byte(test.key), []byte(test.input))
			if got := hex.EncodeToString(first[:]); got != test.first {
				t.Errorf("first output = %s, want %s", got, test.first)
			}
			if got := hex.EncodeToString(second[:]); got != test.second {
				t.Errorf("second output = %s, want %s", got, test.second)
			}
		})
	}
}

func TestSymmetricStateReleaseZeroizesAndRejectsUse(t *testing.T) {
	state := Initialize("release")
	if err := state.MixKey(bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if state.key == [32]byte{} {
		t.Fatal("MixKey did not populate symmetric key")
	}
	state.ReleaseSensitive()
	state.ReleaseSensitive()
	retainedKeys := state.chainingKey != [32]byte{} || state.hash != [32]byte{} || state.key != [32]byte{}
	retainedFlags := state.nonce != 0 || state.hasKey || !state.released
	if retainedKeys || retainedFlags {
		t.Fatalf("released state retained key material: %#v", state)
	}
	if _, err := state.EncryptAndHash(make([]byte, 16), nil); !errors.Is(err, cryptography.ErrSensitiveReleased) {
		t.Fatalf("EncryptAndHash after release = %v", err)
	}
	if _, err := state.DecryptAndHash(make([]byte, 16), make([]byte, 16)); !errors.Is(err, cryptography.ErrSensitiveReleased) {
		t.Fatalf("DecryptAndHash after release = %v", err)
	}
	if err := state.MixHash([]byte("late")); !errors.Is(err, cryptography.ErrSensitiveReleased) {
		t.Fatalf("MixHash after release = %v", err)
	}
	if err := state.MixKey(make([]byte, 32)); !errors.Is(err, cryptography.ErrSensitiveReleased) {
		t.Fatalf("MixKey after release = %v", err)
	}
}

func TestSymmetricStateAliasedDstPreservesTranscriptHash(t *testing.T) {
	// 1. Keyed DecryptAndHash with exact in-place alias dst == ciphertext.
	sender := Initialize("Noise_XK_25519_ChaChaPoly_SHA256")
	recvSeparate := Initialize("Noise_XK_25519_ChaChaPoly_SHA256")
	recvAliased := Initialize("Noise_XK_25519_ChaChaPoly_SHA256")
	shared := bytes.Repeat([]byte{0x5a}, 32)
	for _, st := range []*SymmetricState{sender, recvSeparate, recvAliased} {
		if err := st.MixKey(shared); err != nil {
			t.Fatal(err)
		}
	}
	plain := []byte("aliased-decrypt-and-hash-payload")
	ct, err := sender.EncryptAndHash(make([]byte, len(plain)+cryptography.ChaChaTagSize), plain)
	if err != nil {
		t.Fatal(err)
	}
	gotSep, err := recvSeparate.DecryptAndHash(make([]byte, len(plain)), ct)
	if err != nil || !bytes.Equal(gotSep, plain) {
		t.Fatalf("separate DecryptAndHash = %q, %v", gotSep, err)
	}
	aliasedBuf := bytes.Clone(ct)
	gotAlias, err := recvAliased.DecryptAndHash(aliasedBuf, aliasedBuf)
	if err != nil || !bytes.Equal(gotAlias, plain) {
		t.Fatalf("aliased DecryptAndHash = %q, %v", gotAlias, err)
	}
	if recvAliased.Hash() != sender.Hash() || recvAliased.Hash() != recvSeparate.Hash() {
		t.Fatalf("aliased keyed DecryptAndHash corrupted transcript hash: got=%x want=%x", recvAliased.Hash(), sender.Hash())
	}

	// 2. Unkeyed EncryptAndHash and DecryptAndHash with overlapping dst/src.
	refEnc := Initialize("unkeyed-alias")
	aliasEnc := Initialize("unkeyed-alias")
	srcData := []byte("0123456789abcdef")
	if _, err := refEnc.EncryptAndHash(make([]byte, len(srcData)), srcData); err != nil {
		t.Fatal(err)
	}
	bufEnc := append([]byte{0xff, 0xee}, srcData...)
	gotUnkeyedEnc, err := aliasEnc.EncryptAndHash(bufEnc[:len(srcData)], bufEnc[2:])
	if err != nil || !bytes.Equal(gotUnkeyedEnc, srcData) {
		t.Fatalf("unkeyed aliased EncryptAndHash = %q, %v", gotUnkeyedEnc, err)
	}
	if aliasEnc.Hash() != refEnc.Hash() {
		t.Fatalf("unkeyed aliased EncryptAndHash corrupted hash: got=%x want=%x", aliasEnc.Hash(), refEnc.Hash())
	}

	refDec := Initialize("unkeyed-alias")
	aliasDec := Initialize("unkeyed-alias")
	if _, err := refDec.DecryptAndHash(make([]byte, len(srcData)), srcData); err != nil {
		t.Fatal(err)
	}
	bufDec := append([]byte{0xff, 0xee}, srcData...)
	gotUnkeyedDec, err := aliasDec.DecryptAndHash(bufDec[:len(srcData)], bufDec[2:])
	if err != nil || !bytes.Equal(gotUnkeyedDec, srcData) {
		t.Fatalf("unkeyed aliased DecryptAndHash = %q, %v", gotUnkeyedDec, err)
	}
	if aliasDec.Hash() != refDec.Hash() {
		t.Fatalf("unkeyed aliased DecryptAndHash corrupted hash: got=%x want=%x", aliasDec.Hash(), refDec.Hash())
	}
}

func TestInitSymmetricStateAndLargeInputsMatchStdlib(t *testing.T) {
	proto := []byte("Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256")
	var byBytes, byString SymmetricState
	InitSymmetricState(&byBytes, proto)
	InitSymmetricStateString(&byString, string(proto))
	heapState := Initialize(string(proto))
	if byBytes.Hash() != heapState.Hash() || byString.Hash() != heapState.Hash() {
		t.Fatalf("value-init hashes diverged: bytes=%x string=%x heap=%x", byBytes.Hash(), byString.Hash(), heapState.Hash())
	}

	// Verify large MixHash (>224 bytes) against stdlib sha256.
	large := bytes.Repeat([]byte{0x42}, 8192)
	prev := byBytes.Hash()
	if err := byBytes.MixHash(large); err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, _ = h.Write(prev[:])
	_, _ = h.Write(large)
	var wantHash [32]byte
	h.Sum(wantHash[:0])
	if byBytes.Hash() != wantHash {
		t.Fatalf("large MixHash = %x, want %x", byBytes.Hash(), wantHash)
	}

	// Verify large kdf2 input (>192 bytes) and key (>64 bytes) against stdlib hmac.
	longKey := bytes.Repeat([]byte{0x11}, 96)
	longInput := bytes.Repeat([]byte{0x22}, 512)
	gotFirst, gotSecond := kdf2(longKey, longInput)
	m := hmac.New(sha256.New, longKey)
	_, _ = m.Write(longInput)
	prk := m.Sum(nil)
	m1 := hmac.New(sha256.New, prk)
	_, _ = m1.Write([]byte{1})
	wantFirst := m1.Sum(nil)
	m2 := hmac.New(sha256.New, prk)
	_, _ = m2.Write(wantFirst)
	_, _ = m2.Write([]byte{2})
	wantSecond := m2.Sum(nil)
	if !bytes.Equal(gotFirst[:], wantFirst) || !bytes.Equal(gotSecond[:], wantSecond) {
		t.Fatalf("large kdf2 mismatch:\nfirst  got=%x want=%x\nsecond got=%x want=%x", gotFirst, wantFirst, gotSecond, wantSecond)
	}
}

func BenchmarkSymmetricStateMixAndEncrypt(b *testing.B) {
	proto := []byte("Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256")
	var remoteStatic, ephemeral, shared [32]byte
	for i := range remoteStatic {
		remoteStatic[i] = byte(i + 1)
		ephemeral[i] = byte(i + 33)
		shared[i] = byte(i + 65)
	}
	for _, size := range []int{128, 48 * 1024} {
		name := "small"
		if size > 1024 {
			name = "large"
		}
		b.Run(name, func(b *testing.B) {
			plain := make([]byte, size)
			dst := make([]byte, size+cryptography.ChaChaTagSize)
			var staticSection [48]byte
			var binding [32]byte
			b.ReportAllocs()
			b.SetBytes(int64(size))
			b.ResetTimer()
			for b.Loop() {
				var s SymmetricState
				InitSymmetricState(&s, proto)
				if err := s.MixHash(nil); err != nil {
					b.Fatal(err)
				}
				if err := s.MixHash(remoteStatic[:]); err != nil {
					b.Fatal(err)
				}
				if err := s.MixHash(ephemeral[:]); err != nil {
					b.Fatal(err)
				}
				if err := s.MixKey(shared[:]); err != nil {
					b.Fatal(err)
				}
				if _, err := s.EncryptAndHash(staticSection[:], binding[:]); err != nil {
					b.Fatal(err)
				}
				if _, err := s.EncryptAndHash(dst, plain); err != nil {
					b.Fatal(err)
				}
				s.ReleaseSensitive()
			}
		})
	}
}
