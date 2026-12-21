package ntcp2

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"testing"

	dataplanenoise "gosuda.org/ivnp/dataplane/internal/transport/noise"
)

func TestSessionRequestRoundTrip(t *testing.T) {
	curve := ecdh.X25519()
	staticPrivate, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remoteHash := bytes.Repeat([]byte{1}, 32)
	remoteIV := bytes.Repeat([]byte{2}, 16)
	initiator, err := NewInitiator(staticPrivate.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	padding := bytes.Repeat([]byte{3}, 32)
	options := SessionRequestOptions{NetworkID: 2, Version: 2, PaddingLength: uint16(len(padding)), Message3Part2Length: 32, Timestamp: 123}
	packet, err := initiator.BuildSessionRequest(make([]byte, SessionRequestCiphertextLen+len(padding)), remoteHash, remoteIV, padding, options, false)
	if err != nil {
		t.Fatal(err)
	}
	responder, got, err := ParseSessionRequest(packet, staticPrivate.Bytes(), remoteHash, remoteIV, 2, false)
	if err != nil || got != options {
		t.Fatalf("ParseSessionRequest() = %#v, %v", got, err)
	}
	if initiator.state.Hash() != responder.state.Hash() || initiator.state.ChainingKey() != responder.state.ChainingKey() {
		t.Fatal("initiator and responder state diverged")
	}
	createdPadding := bytes.Repeat([]byte{4}, 16)
	createdOptions := SessionCreatedOptions{PaddingLength: uint16(len(createdPadding)), Timestamp: 456}
	created, err := responder.BuildSessionCreated(make([]byte, SessionRequestCiphertextLen+len(createdPadding)), remoteHash, createdPadding, createdOptions)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := initiator.ParseSessionCreated(created, remoteHash); err != nil || got != createdOptions {
		t.Fatalf("ParseSessionCreated() = %#v, %v", got, err)
	}
	if initiator.state.Hash() != responder.state.Hash() || initiator.state.ChainingKey() != responder.state.ChainingKey() {
		t.Fatal("initiator and responder state diverged after SessionCreated")
	}
	aliceStatic, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	confirmedPayload := bytes.Repeat([]byte{5}, 16)
	confirmed, err := initiator.BuildSessionConfirmed(make([]byte, 64+len(confirmedPayload)), aliceStatic.Bytes(), confirmedPayload)
	if err != nil {
		t.Fatal(err)
	}
	staticKey, receivedPayload, err := responder.ParseSessionConfirmed(confirmed)
	if err != nil || !bytes.Equal(staticKey, aliceStatic.PublicKey().Bytes()) || !bytes.Equal(receivedPayload, confirmedPayload) {
		t.Fatalf("ParseSessionConfirmed() = %x / %x / %v", staticKey, receivedPayload, err)
	}
	if initiator.state.Hash() != responder.state.Hash() || initiator.state.ChainingKey() != responder.state.ChainingKey() {
		t.Fatal("initiator and responder state diverged after SessionConfirmed")
	}
	packet[40] ^= 1
	if _, _, err := ParseSessionRequest(packet, staticPrivate.Bytes(), remoteHash, remoteIV, 2, false); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
}

func TestDataSessionsDeriveOppositeDirections(t *testing.T) {
	curve := ecdh.X25519()
	bobStatic, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aliceStatic, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := NewInitiator(bobStatic.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	options := SessionRequestOptions{NetworkID: 2, Version: 2, Message3Part2Length: 16}
	request, err := alice.BuildSessionRequest(make([]byte, SessionRequestCiphertextLen), make([]byte, 32), make([]byte, 16), nil, options, false)
	if err != nil {
		t.Fatal(err)
	}
	bob, _, err := ParseSessionRequest(request, bobStatic.Bytes(), make([]byte, 32), make([]byte, 16), 2, false)
	if err != nil {
		t.Fatal(err)
	}
	created, err := bob.BuildSessionCreated(make([]byte, SessionRequestCiphertextLen), make([]byte, 32), nil, SessionCreatedOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = alice.ParseSessionCreated(created, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	confirmed, err := alice.BuildSessionConfirmed(make([]byte, 64), aliceStatic.Bytes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = bob.ParseSessionConfirmed(confirmed); err != nil {
		t.Fatal(err)
	}

	left, right := net.Pipe()
	aliceSession, err := alice.NewDataSession(left)
	if err != nil {
		t.Fatal(err)
	}
	bobSession, err := bob.NewDataSession(right)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = aliceSession.Close()
		_ = bobSession.Close()
	})

	received := make(chan []byte, 1)
	errs := make(chan error, 2)
	go func() {
		plain, err := bobSession.Read(make([]byte, 32))
		if err != nil {
			errs <- err
			return
		}
		received <- append([]byte(nil), plain...)
	}()
	if err := aliceSession.Write([]byte("alice-to-bob")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if !bytes.Equal(got, []byte("alice-to-bob")) {
			t.Fatalf("Bob frame = %q", got)
		}
	case err := <-errs:
		t.Fatal(err)
	}

	go func() {
		plain, err := aliceSession.Read(make([]byte, 32))
		if err != nil {
			errs <- err
			return
		}
		received <- append([]byte(nil), plain...)
	}()
	if err := bobSession.Write([]byte("bob-to-alice")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if !bytes.Equal(got, []byte("bob-to-alice")) {
			t.Fatalf("Alice frame = %q", got)
		}
	case err := <-errs:
		t.Fatal(err)
	}
	if _, err := alice.NewDataSession(left); !errors.Is(err, ErrHandshake) {
		t.Fatalf("second data session = %v, want ErrHandshake", err)
	}
}

func TestSessionRequestLengthAndOptionsValidation(t *testing.T) {
	curve := ecdh.X25519()
	private, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	initiator, err := NewInitiator(private.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	options := SessionRequestOptions{NetworkID: 2, Version: 2, PaddingLength: 224}
	if _, err := initiator.BuildSessionRequest(make([]byte, LegacyNTCPMaxSessionRequestLen+1), make([]byte, 32), make([]byte, 16), make([]byte, 224), options, true); !errors.Is(err, ErrHandshake) {
		t.Fatalf("legacy packet limit = %v", err)
	}
	var encoded [16]byte
	options.PaddingLength = 0
	options.marshalTo(encoded[:])
	encoded[6] = 1
	if _, err := parseSessionRequestOptions(encoded[:], 2); !errors.Is(err, ErrNetwork) {
		t.Fatalf("reserved option = %v", err)
	}
}

func TestAESCBCRoundTrip(t *testing.T) {
	key, iv := bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 16)
	plaintext := bytes.Repeat([]byte{6}, 32)
	ciphertext := make([]byte, len(plaintext))
	if err := aesCBCEncrypt(ciphertext, plaintext, key, iv); err != nil {
		t.Fatal(err)
	}
	opened := make([]byte, len(plaintext))
	if err := aesCBCDecrypt(opened, ciphertext, key, iv); err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("aes CBC = %x, %v", opened, err)
	}
}

// Vector copied from libi2pd tests/test-aes.cpp.
func TestI2PDAESCBCVector(t *testing.T) {
	key, iv := decodeHex(t, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"), decodeHex(t, "f58c4c04d6e5f1ba779eabfb5f7bfbd6")
	plaintext := decodeHex(t, "ae2d8a571e03ac9c9eb76fac45af8e51")
	expected := decodeHex(t, "9cfc4e967edb808d679f777bc6702c7d")
	ciphertext := make([]byte, len(plaintext))
	if err := aesCBCEncrypt(ciphertext, plaintext, key, iv); err != nil || !bytes.Equal(ciphertext, expected) {
		t.Fatalf("AES-CBC encrypt = %x, %v", ciphertext, err)
	}
	opened := make([]byte, len(plaintext))
	if err := aesCBCDecrypt(opened, ciphertext, key, iv); err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("AES-CBC decrypt = %x, %v", opened, err)
	}
}

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestHandshakeReleaseSensitiveIsIdempotentAndTerminal(t *testing.T) {
	curve := ecdh.X25519()
	bobStatic, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := NewInitiator(bobStatic.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	alice.ReleaseSensitive()
	alice.ReleaseSensitive()
	if alice.state != nil || alice.ephemeral != nil || alice.peerEphemeral != nil || alice.aesState != ([16]byte{}) {
		t.Fatal("initiator retained handshake state after release")
	}
	if _, err = alice.BuildSessionRequest(make([]byte, SessionRequestCiphertextLen), make([]byte, 32), make([]byte, 16), nil, SessionRequestOptions{}, false); !errors.Is(err, ErrHandshake) {
		t.Fatalf("BuildSessionRequest after release = %v", err)
	}

	fresh, err := NewInitiator(bobStatic.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	request, err := fresh.BuildSessionRequest(make([]byte, SessionRequestCiphertextLen), make([]byte, 32), make([]byte, 16), nil, SessionRequestOptions{NetworkID: 2, Version: 2}, false)
	if err != nil {
		t.Fatal(err)
	}
	bob, _, err := ParseSessionRequest(request, bobStatic.Bytes(), make([]byte, 32), make([]byte, 16), 2, false)
	if err != nil {
		t.Fatal(err)
	}
	bob.ReleaseSensitive()
	bob.ReleaseSensitive()
	if bob.state != nil || bob.ephemeral != nil || bob.peerEphemeral != nil || bob.aesState != ([16]byte{}) {
		t.Fatal("responder retained handshake state after release")
	}
	if _, err = bob.BuildSessionCreated(make([]byte, SessionRequestCiphertextLen), make([]byte, 32), nil, SessionCreatedOptions{}); !errors.Is(err, ErrHandshake) {
		t.Fatalf("BuildSessionCreated after release = %v", err)
	}
}

func TestReadSessionRequestAndCreatedValidatePaddingBeforeReading(t *testing.T) {
	curve := ecdh.X25519()
	bobStatic, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remoteHash := bytes.Repeat([]byte{0x11}, 32)
	remoteIV := bytes.Repeat([]byte{0x22}, 16)

	// Craft a valid 64-byte SessionRequest header advertising PaddingLength=224 (64+224=288 > 287 legacy limit)
	// and feed ONLY the 64-byte header (no padding bytes). ReadSessionRequest must reject with ErrHandshake
	// before trying io.ReadFull for padding (which would return io.EOF).
	alice, err := NewInitiator(bobStatic.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer alice.ReleaseSensitive()
	reqOpts := SessionRequestOptions{NetworkID: 2, Version: 2, PaddingLength: 224}
	reqBuf := make([]byte, SessionRequestCiphertextLen+224)
	fullReq, err := alice.BuildSessionRequest(reqBuf, remoteHash, remoteIV, make([]byte, 224), reqOpts, false)
	if err != nil {
		t.Fatal(err)
	}
	headerOnly := bytes.NewReader(fullReq[:SessionRequestCiphertextLen])
	if _, _, err := ReadSessionRequest(headerOnly, bobStatic.Bytes(), remoteHash, remoteIV, 2, true); !errors.Is(err, ErrHandshake) {
		t.Fatalf("ReadSessionRequest(legacy oversize padding, header-only) = %v, want ErrHandshake", err)
	}

	// Oversize SessionRequest > MaxSessionRequestLen (PaddingLength = 65500 -> 64+65500 > 65535):
	// construct raw 64-byte header directly via Noise state.
	aliceOver, err := NewInitiator(bobStatic.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer aliceOver.ReleaseSensitive()
	var overHdr [SessionRequestCiphertextLen]byte
	if err := aesCBCEncrypt(overHdr[:32], aliceOver.ephemeral.PublicKey().Bytes(), remoteHash, remoteIV); err != nil {
		t.Fatal(err)
	}
	var overOpts [16]byte
	(SessionRequestOptions{NetworkID: 2, Version: 2, PaddingLength: 65500}).marshalTo(overOpts[:])
	if _, err := aliceOver.state.EncryptAndHash(overHdr[32:64], overOpts[:]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadSessionRequest(bytes.NewReader(overHdr[:]), bobStatic.Bytes(), remoteHash, remoteIV, 2, false); !errors.Is(err, ErrHandshake) {
		t.Fatalf("ReadSessionRequest(MaxSessionRequestLen overflow, header-only) = %v, want ErrHandshake", err)
	}

	// Responder.BuildSessionCreated must reject duplicate calls (r.ephemeral != nil).
	bob, _, err := ParseSessionRequest(fullReq, bobStatic.Bytes(), remoteHash, remoteIV, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bob.ReleaseSensitive()
	if _, err := bob.BuildSessionCreated(make([]byte, SessionRequestCiphertextLen), remoteHash, nil, SessionCreatedOptions{}); err != nil {
		t.Fatalf("first BuildSessionCreated: %v", err)
	}
	if _, err := bob.BuildSessionCreated(make([]byte, SessionRequestCiphertextLen), remoteHash, nil, SessionCreatedOptions{}); !errors.Is(err, ErrHandshake) {
		t.Fatalf("second BuildSessionCreated = %v, want ErrHandshake", err)
	}

	// ReadSessionCreated must reject PaddingLength > MaxSessionRequestLen-64 BEFORE reading padding.
	alice2, err := NewInitiator(bobStatic.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer alice2.ReleaseSensitive()
	req2, err := alice2.BuildSessionRequest(make([]byte, SessionRequestCiphertextLen), remoteHash, remoteIV, nil, SessionRequestOptions{NetworkID: 2, Version: 2}, false)
	if err != nil {
		t.Fatal(err)
	}
	bob2, _, err := ParseSessionRequest(req2, bobStatic.Bytes(), remoteHash, remoteIV, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bob2.ReleaseSensitive()
	bobEph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bob2.state.MixHash(bobEph.PublicKey().Bytes())
	shared, err := bobEph.ECDH(bob2.peerEphemeral)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob2.state.MixKey(shared); err != nil {
		t.Fatal(err)
	}
	var badCreatedHdr [SessionRequestCiphertextLen]byte
	if err := aesCBCEncrypt(badCreatedHdr[:32], bobEph.PublicKey().Bytes(), remoteHash, bob2.aesState[:]); err != nil {
		t.Fatal(err)
	}
	var badCreatedOpts [16]byte
	(SessionCreatedOptions{PaddingLength: 65500}).marshalTo(badCreatedOpts[:])
	if _, err := bob2.state.EncryptAndHash(badCreatedHdr[32:64], badCreatedOpts[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := alice2.ReadSessionCreated(bytes.NewReader(badCreatedHdr[:]), remoteHash); !errors.Is(err, ErrHandshake) {
		t.Fatalf("ReadSessionCreated(oversize padding, header-only) = %v, want ErrHandshake", err)
	}
}

func assertNTCP2PaddingHandshake(t *testing.T, msg1PadLen, msg2PadLen int) {
	t.Helper()
	curve := ecdh.X25519()
	bobStatic, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aliceStatic, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	remoteHash := bytes.Repeat([]byte{0x41}, 32)
	remoteIV := bytes.Repeat([]byte{0x42}, 16)

	alice, err := NewInitiator(bobStatic.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer alice.ReleaseSensitive()

	var msg1Pad []byte
	if msg1PadLen > 0 {
		msg1Pad = bytes.Repeat([]byte{0xaa}, msg1PadLen)
	}
	reqOpts := SessionRequestOptions{
		NetworkID:           2,
		Version:             2,
		PaddingLength:       uint16(msg1PadLen),
		Message3Part2Length: 32,
		Timestamp:           1_700_000_000,
	}
	reqPacket, err := alice.BuildSessionRequest(make([]byte, SessionRequestCiphertextLen+msg1PadLen), remoteHash, remoteIV, msg1Pad, reqOpts, false)
	if err != nil {
		t.Fatalf("BuildSessionRequest: %v", err)
	}

	// Independent Noise XK transcript check matching i2pd and Java I2P:
	// MixHash(padding) is invoked only when PaddingLength > 0.
	ref := dataplanenoise.Initialize(HandshakeProtocol)
	defer ref.ReleaseSensitive()
	ref.MixHash(nil)
	ref.MixHash(bobStatic.PublicKey().Bytes())
	ref.MixHash(alice.ephemeral.PublicKey().Bytes())
	es, err := alice.ephemeral.ECDH(bobStatic.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.MixKey(es); err != nil {
		t.Fatal(err)
	}
	var reqOptsRaw [16]byte
	reqOpts.marshalTo(reqOptsRaw[:])
	if _, err := ref.EncryptAndHash(make([]byte, 32), reqOptsRaw[:]); err != nil {
		t.Fatal(err)
	}
	postMsg1AEADHash := ref.Hash()
	if msg1PadLen > 0 {
		ref.MixHash(msg1Pad)
	}
	wantMsg1Hash := ref.Hash()

	if alice.state.Hash() != wantMsg1Hash {
		t.Fatalf("alice msg1 hash = %x, want %x", alice.state.Hash(), wantMsg1Hash)
	}
	if msg1PadLen == 0 {
		wrongEmptyMix := sha256.Sum256(postMsg1AEADHash[:])
		if alice.state.Hash() == wrongEmptyMix {
			t.Fatal("alice msg1 hash called MixHash on 0-byte padding")
		}
	}

	// Exercise both ParseSessionRequest and ReadSessionRequest.
	bobParsed, gotReqOpts, err := ParseSessionRequest(reqPacket, bobStatic.Bytes(), remoteHash, remoteIV, 2, false)
	if err != nil || gotReqOpts != reqOpts {
		t.Fatalf("ParseSessionRequest = %#v, %v", gotReqOpts, err)
	}
	defer bobParsed.ReleaseSensitive()
	if bobParsed.state.Hash() != wantMsg1Hash {
		t.Fatalf("bob ParseSessionRequest hash = %x, want %x", bobParsed.state.Hash(), wantMsg1Hash)
	}

	bob, gotReadOpts, err := ReadSessionRequest(bytes.NewReader(reqPacket), bobStatic.Bytes(), remoteHash, remoteIV, 2, false)
	if err != nil || gotReadOpts != reqOpts {
		t.Fatalf("ReadSessionRequest = %#v, %v", gotReadOpts, err)
	}
	defer bob.ReleaseSensitive()
	if bob.state.Hash() != wantMsg1Hash {
		t.Fatalf("bob ReadSessionRequest hash = %x, want %x", bob.state.Hash(), wantMsg1Hash)
	}

	var msg2Pad []byte
	if msg2PadLen > 0 {
		msg2Pad = bytes.Repeat([]byte{0xbb}, msg2PadLen)
	}
	createdOpts := SessionCreatedOptions{
		PaddingLength: uint16(msg2PadLen),
		Timestamp:     1_700_000_001,
	}
	createdPacket, err := bob.BuildSessionCreated(make([]byte, SessionRequestCiphertextLen+msg2PadLen), remoteHash, msg2Pad, createdOpts)
	if err != nil {
		t.Fatalf("BuildSessionCreated: %v", err)
	}

	ref.MixHash(bob.ephemeral.PublicKey().Bytes())
	ee, err := bob.ephemeral.ECDH(alice.ephemeral.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.MixKey(ee); err != nil {
		t.Fatal(err)
	}
	var createdOptsRaw [16]byte
	createdOpts.marshalTo(createdOptsRaw[:])
	if _, err := ref.EncryptAndHash(make([]byte, 32), createdOptsRaw[:]); err != nil {
		t.Fatal(err)
	}
	postMsg2AEADHash := ref.Hash()
	if msg2PadLen > 0 {
		ref.MixHash(msg2Pad)
	}
	wantMsg2Hash := ref.Hash()

	if bob.state.Hash() != wantMsg2Hash {
		t.Fatalf("bob msg2 hash = %x, want %x", bob.state.Hash(), wantMsg2Hash)
	}
	if msg2PadLen == 0 {
		wrongEmptyMix := sha256.Sum256(postMsg2AEADHash[:])
		if bob.state.Hash() == wrongEmptyMix {
			t.Fatal("bob msg2 hash called MixHash on 0-byte padding")
		}
	}

	gotCreatedOpts, err := alice.ReadSessionCreated(bytes.NewReader(createdPacket), remoteHash)
	if err != nil || gotCreatedOpts != createdOpts {
		t.Fatalf("ReadSessionCreated = %#v, %v", gotCreatedOpts, err)
	}
	if alice.state.Hash() != wantMsg2Hash {
		t.Fatalf("alice msg2 hash = %x, want %x", alice.state.Hash(), wantMsg2Hash)
	}

	confirmedPayload := bytes.Repeat([]byte{0xcc}, 16)
	confirmedPacket, err := alice.BuildSessionConfirmed(make([]byte, 64+len(confirmedPayload)), aliceStatic.Bytes(), confirmedPayload)
	if err != nil {
		t.Fatalf("BuildSessionConfirmed: %v", err)
	}
	peerStatic, peerPayload, err := bob.ParseSessionConfirmed(confirmedPacket)
	if err != nil {
		t.Fatalf("ParseSessionConfirmed: %v", err)
	}
	if !bytes.Equal(peerStatic, aliceStatic.PublicKey().Bytes()) || !bytes.Equal(peerPayload, confirmedPayload) {
		t.Fatalf("SessionConfirmed mismatch")
	}

	left, right := net.Pipe()
	aliceData, err := alice.NewDataSession(left)
	if err != nil {
		t.Fatal(err)
	}
	bobData, err := bob.NewDataSession(right)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = aliceData.Close()
		_ = bobData.Close()
	}()

	gotFrame := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		plain, err := bobData.Read(make([]byte, 32))
		if err != nil {
			readErr <- err
			return
		}
		gotFrame <- append([]byte(nil), plain...)
	}()
	wantFrame := []byte("zero-pad-ok")
	if err := aliceData.Write(wantFrame); err != nil {
		t.Fatalf("aliceData.Write: %v", err)
	}
	select {
	case got := <-gotFrame:
		if !bytes.Equal(got, wantFrame) {
			t.Fatalf("data frame = %q, want %q", got, wantFrame)
		}
	case err := <-readErr:
		t.Fatalf("bobData.Read: %v", err)
	}
}

func TestNTCP2ZeroPaddingSkipsMixHash(t *testing.T) {
	t.Run("m1_0_m2_0", func(t *testing.T) { assertNTCP2PaddingHandshake(t, 0, 0) })
	t.Run("m1_0_m2_16", func(t *testing.T) { assertNTCP2PaddingHandshake(t, 0, 16) })
	t.Run("m1_16_m2_0", func(t *testing.T) { assertNTCP2PaddingHandshake(t, 16, 0) })
	t.Run("m1_16_m2_12", func(t *testing.T) { assertNTCP2PaddingHandshake(t, 16, 12) })
}
