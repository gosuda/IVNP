package ssu2

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"gosuda.org/ivnp/cryptography"
	dataplanenoise "gosuda.org/ivnp/dataplane/internal/transport/noise"
)

type ssu2GoldenFile struct {
	Spec            string                    `json:"spec"`
	HeaderProtects  []ssu2HeaderProtectVector `json:"header_protection"`
	RetryTokens     []ssu2RetryTokenVector    `json:"retry_tokens"`
	OutOfSession    []ssu2OutOfSessionVector  `json:"out_of_session"`
	Handshake       ssu2HandshakeVector       `json:"handshake"`
	MultiFragConf   ssu2MultiFragVector       `json:"multi_fragment_confirmed"`
	ACKRanges       ssu2ACKVector             `json:"ack_ranges"`
	DataPacket      ssu2DataPacketVector      `json:"data_packet"`
	RelayVectors    ssu2RelayVectors          `json:"relay"`
	PeerTestVectors []ssu2PeerTestVector      `json:"peer_test"`
}

type ssu2HeaderProtectVector struct {
	Name       string `json:"name"`
	Spec       string `json:"spec"`
	Extra      int    `json:"extra"`
	HeaderKey1 string `json:"header_key1"`
	HeaderKey2 string `json:"header_key2"`
	PlainWire  string `json:"plain_wire"`
	MaskedWire string `json:"masked_wire"`
}

type ssu2RetryTokenVector struct {
	Name          string `json:"name"`
	Spec          string `json:"spec"`
	TokenSecret   string `json:"token_secret"`
	Endpoint      string `json:"endpoint"`
	DestinationID uint64 `json:"destination_id"`
	SourceID      uint64 `json:"source_id"`
	Bucket        uint64 `json:"bucket"`
	Token         uint64 `json:"token"`
}

type ssu2OutOfSessionVector struct {
	Name          string     `json:"name"`
	Spec          string     `json:"spec"`
	Type          PacketType `json:"type"`
	NetworkID     uint8      `json:"network_id"`
	IntroKey      string     `json:"intro_key"`
	DestinationID uint64     `json:"destination_id"`
	SourceID      uint64     `json:"source_id"`
	PacketNumber  uint32     `json:"packet_number"`
	Token         uint64     `json:"token"`
	Payload       string     `json:"payload"`
	Wire          string     `json:"wire"`
}

type ssu2HandshakeVector struct {
	Spec             string `json:"spec"`
	Protocol         string `json:"protocol"`
	NetworkID        uint8  `json:"network_id"`
	DestinationID    uint64 `json:"destination_id"`
	SourceID         uint64 `json:"source_id"`
	RetryToken       uint64 `json:"retry_token"`
	AliceStaticPriv  string `json:"alice_static_priv"`
	AliceStaticPub   string `json:"alice_static_pub"`
	BobStaticPriv    string `json:"bob_static_priv"`
	BobStaticPub     string `json:"bob_static_pub"`
	AliceIntroKey    string `json:"alice_intro_key"`
	BobIntroKey      string `json:"bob_intro_key"`
	AliceEphPriv     string `json:"alice_ephemeral_priv"`
	AliceEphPub      string `json:"alice_ephemeral_pub"`
	BobEphPriv       string `json:"bob_ephemeral_priv"`
	BobEphPub        string `json:"bob_ephemeral_pub"`
	ReqPacketNumber  uint32 `json:"req_packet_number"`
	ReqPayload       string `json:"req_payload"`
	ReqWire          string `json:"req_wire"`
	ReqHeaderKey     string `json:"req_header_key"`
	CreaPacketNumber uint32 `json:"created_packet_number"`
	CreaPayload      string `json:"created_payload"`
	CreaWire         string `json:"created_wire"`
	ConfirmHeaderKey string `json:"confirm_header_key"`
	ConfPayload      string `json:"confirmed_payload"`
	ConfWire         string `json:"confirmed_wire"`
	ABDataKey        string `json:"ab_data_key"`
	ABHeaderKey2     string `json:"ab_header_key2"`
	BADataKey        string `json:"ba_data_key"`
	BAHeaderKey2     string `json:"ba_header_key2"`
}

type ssu2MultiFragVector struct {
	Spec      string   `json:"spec"`
	MaxPacket int      `json:"max_packet"`
	Payload   string   `json:"payload"`
	Fragments []string `json:"fragments"`
}

type ssu2ACKVector struct {
	Spec   string     `json:"spec"`
	Ranges []ACKRange `json:"ranges"`
	Wire   string     `json:"wire"`
}

type ssu2DataPacketVector struct {
	Spec          string `json:"spec"`
	DestinationID uint64 `json:"destination_id"`
	PacketNumber  uint32 `json:"packet_number"`
	Flags         uint8  `json:"flags"`
	Plaintext     string `json:"plaintext"`
	Wire          string `json:"wire"`
}

type ssu2RelayVectors struct {
	Spec                string `json:"spec"`
	AliceEdSeed         string `json:"alice_ed25519_seed"`
	CharlieEdSeed       string `json:"charlie_ed25519_seed"`
	AliceHash           string `json:"alice_hash"`
	BobHash             string `json:"bob_hash"`
	CharlieHash         string `json:"charlie_hash"`
	Nonce               uint32 `json:"nonce"`
	RelayTag            uint32 `json:"relay_tag"`
	Timestamp           uint32 `json:"timestamp"`
	AliceEndpoint       string `json:"alice_endpoint"`
	CharlieEndpoint     string `json:"charlie_endpoint"`
	HolePunchDestID     uint64 `json:"hole_punch_dest_id"`
	HolePunchSrcID      uint64 `json:"hole_punch_src_id"`
	RequestPreimage     string `json:"request_preimage"`
	RequestSignature    string `json:"request_signature"`
	RequestBlockWire    string `json:"request_block_wire"`
	IntroBlockWire      string `json:"intro_block_wire"`
	RespAcceptToken     uint64 `json:"response_accept_token"`
	RespAcceptPreimage  string `json:"response_accept_preimage"`
	RespAcceptSignature string `json:"response_accept_signature"`
	RespAcceptBlockWire string `json:"response_accept_block_wire"`
	RespRejectCode      uint8  `json:"response_reject_code"`
	RespRejectPreimage  string `json:"response_reject_preimage"`
	RespRejectSignature string `json:"response_reject_signature"`
	RespRejectBlockWire string `json:"response_reject_block_wire"`
}

type ssu2PeerTestVector struct {
	Name       string `json:"name"`
	Spec       string `json:"spec"`
	SignerSeed string `json:"signer_ed25519_seed"`
	BobHash    string `json:"bob_hash"`
	AliceHash  string `json:"alice_hash"`
	Message    uint8  `json:"message"`
	Code       uint8  `json:"code"`
	Nonce      uint32 `json:"nonce"`
	Timestamp  uint32 `json:"timestamp"`
	Endpoint   string `json:"endpoint"`
	HasHash    bool   `json:"has_hash"`
	Hash       string `json:"hash"`
	Preimage   string `json:"preimage"`
	Signature  string `json:"signature"`
	BlockWire  string `json:"block_wire"`
	OOSDestID  uint64 `json:"oos_dest_id"`
	OOSSrcID   uint64 `json:"oos_src_id"`
}

func decodeSSU2Hex(t testing.TB, field, encoded string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode hex %s: %v", field, err)
	}
	return raw
}

func computeSSU2RetryToken(secret []byte, endpoint netip.AddrPort, destID, srcID, bucket uint64) uint64 {
	var ip [16]byte
	ipLen := 16
	if endpoint.Addr().Is4() {
		v4 := endpoint.Addr().As4()
		copy(ip[:4], v4[:])
		ipLen = 4
	} else {
		ip = endpoint.Addr().As16()
	}
	var fields [26]byte
	binary.BigEndian.PutUint16(fields[:2], endpoint.Port())
	binary.BigEndian.PutUint64(fields[2:10], destID)
	binary.BigEndian.PutUint64(fields[10:18], srcID)
	binary.BigEndian.PutUint64(fields[18:26], bucket)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte{byte(ipLen)})
	_, _ = mac.Write(ip[:ipLen])
	_, _ = mac.Write(fields[:])
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8]) | 1
}

func newDeterministicSSU2Initiator(t testing.TB, remoteStatic, introKey, ephemeralPriv []byte, destID, srcID uint64, networkID uint8) *Initiator {
	t.Helper()
	remote, err := ecdh.X25519().NewPublicKey(remoteStatic)
	if err != nil {
		t.Fatalf("parse remote static: %v", err)
	}
	ephemeral, err := ecdh.X25519().NewPrivateKey(ephemeralPriv)
	if err != nil {
		t.Fatalf("parse ephemeral private: %v", err)
	}
	state := dataplanenoise.Initialize(HandshakeProtocol)
	if err := state.MixHash(nil); err != nil {
		state.ReleaseSensitive()
		t.Fatalf("MixHash(nil): %v", err)
	}
	if err := state.MixHash(remote.Bytes()); err != nil {
		state.ReleaseSensitive()
		t.Fatalf("MixHash(rs): %v", err)
	}
	var key [cryptography.ChaChaKeySize]byte
	copy(key[:], introKey)
	return &Initiator{
		state:         state,
		introKey:      key,
		remoteStatic:  remote,
		ephemeral:     ephemeral,
		destinationID: destID,
		sourceID:      srcID,
		networkID:     networkID,
	}
}

func buildDeterministicSSU2SessionCreated(t testing.TB, r *Responder, dst, payload, bobEphPriv []byte, packetNumber uint32) []byte {
	t.Helper()
	total := LongHeaderLen + 32 + len(payload) + PacketTagLen
	header := LongHeader{
		DestinationID: r.sourceID,
		PacketNumber:  packetNumber,
		Type:          SessionCreated,
		Version:       Version,
		NetworkID:     r.networkID,
		SourceID:      r.destinationID,
	}
	if err := header.MarshalTo(dst[:LongHeaderLen]); err != nil {
		t.Fatalf("marshal SessionCreated header: %v", err)
	}
	if err := r.state.MixHash(dst[:LongHeaderLen]); err != nil {
		t.Fatalf("MixHash(header): %v", err)
	}
	ephemeral, err := ecdh.X25519().NewPrivateKey(bobEphPriv)
	if err != nil {
		t.Fatalf("parse bob ephemeral: %v", err)
	}
	if err := r.state.MixHash(ephemeral.PublicKey().Bytes()); err != nil {
		t.Fatalf("MixHash(re): %v", err)
	}
	shared, err := ephemeral.ECDH(r.peerEphemeral)
	if err != nil {
		t.Fatalf("ECDH(re, e): %v", err)
	}
	defer clear(shared)
	if err := r.state.MixKey(shared); err != nil {
		t.Fatalf("MixKey(ee): %v", err)
	}
	if _, err := r.state.EncryptAndHash(dst[LongHeaderLen+32:total], payload); err != nil {
		t.Fatalf("EncryptAndHash(SessionCreated payload): %v", err)
	}
	r.confirmHeaderKey = deriveHeaderKey(r.state.ChainingKey(), "SessionConfirmed")
	r.ephemeral = ephemeral
	copy(dst[LongHeaderLen:LongHeaderLen+32], ephemeral.PublicKey().Bytes())
	if err := ProtectHeader(dst[:total], r.introKey[:], r.requestHeaderKey[:], 48); err != nil {
		t.Fatalf("ProtectHeader(SessionCreated): %v", err)
	}
	return dst[:total]
}

func TestSSU2GoldenWireVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "ssu2_vectors.json"))
	if err != nil {
		t.Fatalf("read SSU2 golden vectors: %v", err)
	}
	var golden ssu2GoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("unmarshal SSU2 golden vectors: %v", err)
	}

	t.Run("HeaderProtection", func(t *testing.T) {
		for _, vec := range golden.HeaderProtects {
			t.Run(vec.Name, func(t *testing.T) {
				k1 := decodeSSU2Hex(t, "header_key1", vec.HeaderKey1)
				k2 := decodeSSU2Hex(t, "header_key2", vec.HeaderKey2)
				plain := decodeSSU2Hex(t, "plain_wire", vec.PlainWire)
				wantMasked := decodeSSU2Hex(t, "masked_wire", vec.MaskedWire)

				buf := bytes.Clone(plain)
				if err := ProtectHeader(buf, k1, k2, vec.Extra); err != nil {
					t.Fatalf("ProtectHeader(mask): %v", err)
				}
				if !bytes.Equal(buf, wantMasked) {
					t.Fatalf("masked packet mismatch:\n got: %x\nwant: %x", buf, wantMasked)
				}
				if err := ProtectHeader(buf, k1, k2, vec.Extra); err != nil {
					t.Fatalf("ProtectHeader(unmask): %v", err)
				}
				if !bytes.Equal(buf, plain) {
					t.Fatalf("unmasked packet mismatch:\n got: %x\nwant: %x", buf, plain)
				}
			})
		}
	})

	t.Run("RetryTokenHMAC", func(t *testing.T) {
		for _, vec := range golden.RetryTokens {
			t.Run(vec.Name, func(t *testing.T) {
				secret := decodeSSU2Hex(t, "token_secret", vec.TokenSecret)
				ep, err := netip.ParseAddrPort(vec.Endpoint)
				if err != nil {
					t.Fatalf("parse endpoint %q: %v", vec.Endpoint, err)
				}
				got := computeSSU2RetryToken(secret, ep, vec.DestinationID, vec.SourceID, vec.Bucket)
				if got != vec.Token {
					t.Fatalf("retry token = 0x%016x, want 0x%016x", got, vec.Token)
				}
				if got&1 == 0 {
					t.Fatal("retry token must be nonzero (LSB set)")
				}
				// Endpoint, ID, and bucket tamper must not match.
				if bad := computeSSU2RetryToken(secret, netip.AddrPortFrom(ep.Addr(), ep.Port()+1), vec.DestinationID, vec.SourceID, vec.Bucket); bad == got {
					t.Fatal("mutated port produced identical retry token")
				}
				if bad := computeSSU2RetryToken(secret, ep, vec.DestinationID^1, vec.SourceID, vec.Bucket); bad == got {
					t.Fatal("mutated destination ID produced identical retry token")
				}
				if bad := computeSSU2RetryToken(secret, ep, vec.DestinationID, vec.SourceID, vec.Bucket+1); bad == got {
					t.Fatal("mutated bucket produced identical retry token")
				}
			})
		}
	})

	t.Run("TokenRequestAndRetry", func(t *testing.T) {
		for _, vec := range golden.OutOfSession {
			t.Run(vec.Name, func(t *testing.T) {
				intro := decodeSSU2Hex(t, "intro_key", vec.IntroKey)
				payload := decodeSSU2Hex(t, "payload", vec.Payload)
				wantWire := decodeSSU2Hex(t, "wire", vec.Wire)

				var gotWire []byte
				var err error
				switch vec.Type {
				case TokenRequest:
					gotWire, err = BuildTokenRequest(make([]byte, MaxIPv4PacketLen), intro, vec.DestinationID, vec.SourceID, vec.PacketNumber, payload, vec.NetworkID)
				case Retry:
					gotWire, err = BuildRetry(make([]byte, MaxIPv4PacketLen), intro, vec.DestinationID, vec.SourceID, vec.Token, vec.PacketNumber, payload, vec.NetworkID)
				default:
					t.Fatalf("unexpected out-of-session type %d", vec.Type)
				}
				if err != nil {
					t.Fatalf("build out-of-session: %v", err)
				}
				if !bytes.Equal(gotWire, wantWire) {
					t.Fatalf("wire mismatch:\n got: %x\nwant: %x", gotWire, wantWire)
				}
				if vec.Type == TokenRequest && !PeekOutOfSession(wantWire, intro, vec.NetworkID) {
					t.Fatal("PeekOutOfSession rejected valid TokenRequest")
				}

				var hdr LongHeader
				var opened []byte
				switch vec.Type {
				case TokenRequest:
					hdr, opened, err = ParseTokenRequest(bytes.Clone(wantWire), intro, vec.NetworkID)
				case Retry:
					hdr, opened, err = ParseRetry(bytes.Clone(wantWire), intro, vec.NetworkID)
				}
				if err != nil {
					t.Fatalf("parse out-of-session: %v", err)
				}
				if hdr.DestinationID != vec.DestinationID || hdr.SourceID != vec.SourceID || hdr.PacketNumber != vec.PacketNumber || hdr.Token != vec.Token || hdr.Type != vec.Type {
					t.Fatalf("parsed header = %+v", hdr)
				}
				if !bytes.Equal(opened, payload) {
					t.Fatalf("opened payload = %x, want %x", opened, payload)
				}

				// 1-bit tamper in AEAD tag must fail.
				tampered := bytes.Clone(wantWire)
				tampered[len(tampered)-1] ^= 0x01
				if vec.Type == TokenRequest {
					if _, _, err := ParseTokenRequest(tampered, intro, vec.NetworkID); err == nil {
						t.Fatal("tampered TokenRequest was accepted")
					}
				} else {
					if _, _, err := ParseRetry(tampered, intro, vec.NetworkID); err == nil {
						t.Fatal("tampered Retry was accepted")
					}
				}
			})
		}
	})

	hs := golden.Handshake
	if hs.Protocol != HandshakeProtocol {
		t.Fatalf("protocol = %q, want %q", hs.Protocol, HandshakeProtocol)
	}

	aliceStaticPriv := decodeSSU2Hex(t, "alice_static_priv", hs.AliceStaticPriv)
	aliceStaticPub := decodeSSU2Hex(t, "alice_static_pub", hs.AliceStaticPub)
	bobStaticPriv := decodeSSU2Hex(t, "bob_static_priv", hs.BobStaticPriv)
	bobStaticPub := decodeSSU2Hex(t, "bob_static_pub", hs.BobStaticPub)
	aliceIntro := decodeSSU2Hex(t, "alice_intro_key", hs.AliceIntroKey)
	bobIntro := decodeSSU2Hex(t, "bob_intro_key", hs.BobIntroKey)
	aliceEphPriv := decodeSSU2Hex(t, "alice_ephemeral_priv", hs.AliceEphPriv)
	bobEphPriv := decodeSSU2Hex(t, "bob_ephemeral_priv", hs.BobEphPriv)
	reqPayload := decodeSSU2Hex(t, "req_payload", hs.ReqPayload)
	wantReqWire := decodeSSU2Hex(t, "req_wire", hs.ReqWire)
	creaPayload := decodeSSU2Hex(t, "created_payload", hs.CreaPayload)
	wantCreaWire := decodeSSU2Hex(t, "created_wire", hs.CreaWire)
	confPayload := decodeSSU2Hex(t, "confirmed_payload", hs.ConfPayload)
	wantConfWire := decodeSSU2Hex(t, "confirmed_wire", hs.ConfWire)

	t.Run("HandshakeAndDataPhase", func(t *testing.T) {
		alice := newDeterministicSSU2Initiator(t, bobStaticPub, bobIntro, aliceEphPriv, hs.DestinationID, hs.SourceID, hs.NetworkID)
		t.Cleanup(alice.ReleaseSensitive)

		gotReq, err := alice.BuildSessionRequest(make([]byte, MaxIPv4PacketLen), reqPayload, hs.ReqPacketNumber, hs.RetryToken)
		if err != nil {
			t.Fatalf("BuildSessionRequest: %v", err)
		}
		if !bytes.Equal(gotReq, wantReqWire) {
			t.Fatalf("SessionRequest mismatch:\n got: %x\nwant: %x", gotReq, wantReqWire)
		}
		peekedReq, err := PeekSessionRequest(wantReqWire, bobIntro, hs.NetworkID)
		if err != nil || peekedReq.DestinationID != hs.DestinationID || peekedReq.SourceID != hs.SourceID || peekedReq.Token != hs.RetryToken {
			t.Fatalf("PeekSessionRequest = %+v, %v", peekedReq, err)
		}

		bob, reqHdr, gotReqPayload, err := ParseSessionRequest(bytes.Clone(wantReqWire), bobStaticPriv, bobIntro, hs.NetworkID)
		if err != nil {
			t.Fatalf("ParseSessionRequest: %v", err)
		}
		t.Cleanup(bob.ReleaseSensitive)
		if reqHdr.Token != hs.RetryToken || !bytes.Equal(gotReqPayload, reqPayload) {
			t.Fatalf("ParseSessionRequest mismatch: hdr=%+v payload=%x", reqHdr, gotReqPayload)
		}
		if !bytes.Equal(bob.requestHeaderKey[:], decodeSSU2Hex(t, "req_header_key", hs.ReqHeaderKey)) {
			t.Fatalf("requestHeaderKey = %x, want %s", bob.requestHeaderKey, hs.ReqHeaderKey)
		}

		gotCrea := buildDeterministicSSU2SessionCreated(t, bob, make([]byte, MaxIPv4PacketLen), creaPayload, bobEphPriv, hs.CreaPacketNumber)
		if !bytes.Equal(gotCrea, wantCreaWire) {
			t.Fatalf("SessionCreated mismatch:\n got: %x\nwant: %x", gotCrea, wantCreaWire)
		}
		creaHdr, gotCreaPayload, err := alice.ParseSessionCreated(bytes.Clone(wantCreaWire))
		if err != nil {
			t.Fatalf("ParseSessionCreated: %v", err)
		}
		if creaHdr.PacketNumber != hs.CreaPacketNumber || !bytes.Equal(gotCreaPayload, creaPayload) {
			t.Fatalf("ParseSessionCreated mismatch: hdr=%+v payload=%x", creaHdr, gotCreaPayload)
		}
		if !bytes.Equal(alice.confirmHeaderKey[:], decodeSSU2Hex(t, "confirm_header_key", hs.ConfirmHeaderKey)) {
			t.Fatalf("confirmHeaderKey = %x, want %s", alice.confirmHeaderKey, hs.ConfirmHeaderKey)
		}

		gotConf, err := alice.BuildSessionConfirmed(make([]byte, MaxIPv4PacketLen), aliceStaticPriv, confPayload)
		if err != nil {
			t.Fatalf("BuildSessionConfirmed: %v", err)
		}
		if !bytes.Equal(gotConf, wantConfWire) {
			t.Fatalf("SessionConfirmed mismatch:\n got: %x\nwant: %x", gotConf, wantConfWire)
		}
		destID, err := PeekDestinationID(wantConfWire, bobIntro)
		if err != nil || destID != hs.DestinationID {
			t.Fatalf("PeekDestinationID = %d, %v; want %d", destID, err, hs.DestinationID)
		}
		if !PeekSessionConfirmed(wantConfWire, bobIntro, bob.confirmHeaderKey[:], hs.DestinationID) {
			t.Fatal("PeekSessionConfirmed rejected valid golden packet")
		}
		gotStatic, gotConfPayload, err := bob.ParseSessionConfirmed(bytes.Clone(wantConfWire))
		if err != nil {
			t.Fatalf("ParseSessionConfirmed: %v", err)
		}
		if !bytes.Equal(gotStatic, aliceStaticPub) || !bytes.Equal(gotConfPayload, confPayload) {
			t.Fatalf("ParseSessionConfirmed static=%x payload=%x", gotStatic, gotConfPayload)
		}

		chain := alice.state.ChainingKey()
		split := hkdfExpand64(chain[:], nil, nil)
		abKey := hkdfExpand64(split[:32], nil, []byte("HKDFSSU2DataKeys"))
		baKey := hkdfExpand64(split[32:], nil, []byte("HKDFSSU2DataKeys"))
		if !bytes.Equal(abKey[:32], decodeSSU2Hex(t, "ab_data_key", hs.ABDataKey)) {
			t.Fatalf("ab_data_key = %x, want %s", abKey[:32], hs.ABDataKey)
		}
		if !bytes.Equal(abKey[32:], decodeSSU2Hex(t, "ab_header_key2", hs.ABHeaderKey2)) {
			t.Fatalf("ab_header_key2 = %x, want %s", abKey[32:], hs.ABHeaderKey2)
		}
		if !bytes.Equal(baKey[:32], decodeSSU2Hex(t, "ba_data_key", hs.BADataKey)) {
			t.Fatalf("ba_data_key = %x, want %s", baKey[:32], hs.BADataKey)
		}
		if !bytes.Equal(baKey[32:], decodeSSU2Hex(t, "ba_header_key2", hs.BAHeaderKey2)) {
			t.Fatalf("ba_header_key2 = %x, want %s", baKey[32:], hs.BAHeaderKey2)
		}

		aliceSend, aliceRecv, err := alice.DataCiphers(aliceIntro)
		if err != nil {
			t.Fatalf("alice.DataCiphers: %v", err)
		}
		t.Cleanup(aliceSend.ReleaseSensitive)
		t.Cleanup(aliceRecv.ReleaseSensitive)
		bobSend, bobRecv, err := bob.DataCiphers(aliceIntro)
		if err != nil {
			t.Fatalf("bob.DataCiphers: %v", err)
		}
		t.Cleanup(bobSend.ReleaseSensitive)
		t.Cleanup(bobRecv.ReleaseSensitive)

		// Verify golden Data packet with ACK ranges block.
		ackPlain := decodeSSU2Hex(t, "ack_wire", golden.ACKRanges.Wire)
		gotACKWire, err := MarshalACKRanges(nil, golden.ACKRanges.Ranges)
		if err != nil {
			t.Fatalf("MarshalACKRanges: %v", err)
		}
		if !bytes.Equal(gotACKWire, ackPlain) {
			t.Fatalf("ACK wire = %x, want %x", gotACKWire, ackPlain)
		}
		parsedRanges, err := ParseACKRanges(ackPlain, make([]ACKRange, 0, MaxACKRanges))
		if err != nil || len(parsedRanges) != len(golden.ACKRanges.Ranges) {
			t.Fatalf("ParseACKRanges = %+v, %v", parsedRanges, err)
		}
		for i, wantR := range golden.ACKRanges.Ranges {
			if parsedRanges[i] != wantR {
				t.Fatalf("ACK range[%d] = %+v, want %+v", i, parsedRanges[i], wantR)
			}
		}

		dp := golden.DataPacket
		dpPlain := decodeSSU2Hex(t, "data_plaintext", dp.Plaintext)
		wantDPWire := decodeSSU2Hex(t, "data_wire", dp.Wire)
		gotDPWire, err := aliceSend.SealDataTo(make([]byte, MaxIPv4PacketLen), ShortHeader{
			DestinationID: dp.DestinationID,
			PacketNumber:  dp.PacketNumber,
			Type:          Data,
			Fragment:      dp.Flags,
		}, dpPlain)
		if err != nil {
			t.Fatalf("SealDataTo: %v", err)
		}
		if !bytes.Equal(gotDPWire, wantDPWire) {
			t.Fatalf("Data packet wire mismatch:\n got: %x\nwant: %x", gotDPWire, wantDPWire)
		}
		gotHdr, openedDP, err := bobRecv.OpenDataTo(make([]byte, len(dpPlain)), wantDPWire)
		if err != nil {
			t.Fatalf("OpenDataTo: %v", err)
		}
		if gotHdr.DestinationID != dp.DestinationID || gotHdr.PacketNumber != dp.PacketNumber || !bytes.Equal(openedDP, dpPlain) {
			t.Fatalf("OpenDataTo mismatch: hdr=%+v plain=%x", gotHdr, openedDP)
		}

		// Tamper checks on Data packet header and Poly1305 tag.
		for _, off := range []int{0, 12, len(wantDPWire) - 1} {
			tampered := bytes.Clone(wantDPWire)
			tampered[off] ^= 0x01
			if _, _, err := bobRecv.OpenDataTo(make([]byte, len(dpPlain)), tampered); err == nil {
				t.Fatalf("OpenDataTo accepted Data packet tampered at offset %d", off)
			}
		}

		// Malformed (0, 0) ACK range pair must be rejected.
		badACK := append(bytes.Clone(ackPlain), 0, 0)
		if _, err := ParseACKRanges(badACK, make([]ACKRange, 0, MaxACKRanges)); err == nil {
			t.Fatal("ParseACKRanges accepted (0, 0) pair")
		}
	})

	t.Run("MultiFragmentSessionConfirmed", func(t *testing.T) {
		mf := golden.MultiFragConf
		mfPayload := decodeSSU2Hex(t, "mf_payload", mf.Payload)

		alice := newDeterministicSSU2Initiator(t, bobStaticPub, bobIntro, aliceEphPriv, hs.DestinationID, hs.SourceID, hs.NetworkID)
		t.Cleanup(alice.ReleaseSensitive)
		if _, err := alice.BuildSessionRequest(make([]byte, MaxIPv4PacketLen), reqPayload, hs.ReqPacketNumber, hs.RetryToken); err != nil {
			t.Fatalf("BuildSessionRequest: %v", err)
		}
		bob, _, _, err := ParseSessionRequest(bytes.Clone(wantReqWire), bobStaticPriv, bobIntro, hs.NetworkID)
		if err != nil {
			t.Fatalf("ParseSessionRequest: %v", err)
		}
		t.Cleanup(bob.ReleaseSensitive)
		_ = buildDeterministicSSU2SessionCreated(t, bob, make([]byte, MaxIPv4PacketLen), creaPayload, bobEphPriv, hs.CreaPacketNumber)
		if _, _, err := alice.ParseSessionCreated(bytes.Clone(wantCreaWire)); err != nil {
			t.Fatalf("ParseSessionCreated: %v", err)
		}

		gotFrags, err := alice.BuildSessionConfirmedFragments(aliceStaticPriv, mfPayload, mf.MaxPacket)
		if err != nil {
			t.Fatalf("BuildSessionConfirmedFragments: %v", err)
		}
		if len(gotFrags) != len(mf.Fragments) || len(gotFrags) < 2 {
			t.Fatalf("fragment count = %d, want %d", len(gotFrags), len(mf.Fragments))
		}
		for i, wantHex := range mf.Fragments {
			wantFrag := decodeSSU2Hex(t, "fragment", wantHex)
			if !bytes.Equal(gotFrags[i], wantFrag) {
				t.Fatalf("fragment[%d] mismatch:\n got: %x\nwant: %x", i, gotFrags[i], wantFrag)
			}
		}

		// Reassemble out of order (last fragment first, then fragment 0 + duplicate, then middle).
		reasm := NewConfirmedReassembler(bob)
		t.Cleanup(reasm.ReleaseSensitive)
		order := []int{len(gotFrags) - 1, 0, 0}
		for i := 1; i < len(gotFrags)-1; i++ {
			order = append(order, i)
		}
		var gotStatic, gotPayload []byte
		var complete bool
		for step, idx := range order {
			fragCopy := bytes.Clone(gotFrags[idx])
			if !reasm.PeekSessionConfirmed(fragCopy) {
				t.Fatalf("PeekSessionConfirmed rejected valid fragment %d", idx)
			}
			gotStatic, gotPayload, complete, err = reasm.Add(fragCopy)
			if err != nil {
				t.Fatalf("ConfirmedReassembler.Add(step %d, frag %d): %v", step, idx, err)
			}
			if step < len(order)-1 && complete {
				t.Fatalf("reassembly completed prematurely at step %d", step)
			}
		}
		if !complete || !bytes.Equal(gotStatic, aliceStaticPub) || !bytes.Equal(gotPayload, mfPayload) {
			t.Fatalf("multi-fragment reassembly mismatch: complete=%t static=%x", complete, gotStatic)
		}

		// 1-bit tamper in final fragment ciphertext must fail authentication upon reassembly.
		bobBad, _, _, err := ParseSessionRequest(bytes.Clone(wantReqWire), bobStaticPriv, bobIntro, hs.NetworkID)
		if err != nil {
			t.Fatalf("ParseSessionRequest(tamper): %v", err)
		}
		t.Cleanup(bobBad.ReleaseSensitive)
		_ = buildDeterministicSSU2SessionCreated(t, bobBad, make([]byte, MaxIPv4PacketLen), creaPayload, bobEphPriv, hs.CreaPacketNumber)
		badReasm := NewConfirmedReassembler(bobBad)
		t.Cleanup(badReasm.ReleaseSensitive)
		for i, frag := range gotFrags {
			c := bytes.Clone(frag)
			if i == len(gotFrags)-1 {
				c[len(c)-1] ^= 0x01
			}
			_, _, done, addErr := badReasm.Add(c)
			if i == len(gotFrags)-1 {
				if addErr == nil || done {
					t.Fatal("tampered multi-fragment SessionConfirmed was accepted")
				}
			} else if addErr != nil {
				t.Fatalf("unexpected error on untampered fragment %d: %v", i, addErr)
			}
		}
	})

	t.Run("HandshakeTamperRejection", func(t *testing.T) {
		badReq := bytes.Clone(wantReqWire)
		badReq[len(badReq)-1] ^= 0x01
		if _, _, _, err := ParseSessionRequest(badReq, bobStaticPriv, bobIntro, hs.NetworkID); err == nil {
			t.Fatal("tampered SessionRequest was accepted")
		}

		alice := newDeterministicSSU2Initiator(t, bobStaticPub, bobIntro, aliceEphPriv, hs.DestinationID, hs.SourceID, hs.NetworkID)
		t.Cleanup(alice.ReleaseSensitive)
		if _, err := alice.BuildSessionRequest(make([]byte, MaxIPv4PacketLen), reqPayload, hs.ReqPacketNumber, hs.RetryToken); err != nil {
			t.Fatalf("BuildSessionRequest: %v", err)
		}
		badCrea := bytes.Clone(wantCreaWire)
		badCrea[len(badCrea)-1] ^= 0x01
		if _, _, err := alice.ParseSessionCreated(badCrea); err == nil {
			t.Fatal("tampered SessionCreated was accepted")
		}

		bob, _, _, err := ParseSessionRequest(bytes.Clone(wantReqWire), bobStaticPriv, bobIntro, hs.NetworkID)
		if err != nil {
			t.Fatalf("ParseSessionRequest: %v", err)
		}
		t.Cleanup(bob.ReleaseSensitive)
		_ = buildDeterministicSSU2SessionCreated(t, bob, make([]byte, MaxIPv4PacketLen), creaPayload, bobEphPriv, hs.CreaPacketNumber)
		badConf := bytes.Clone(wantConfWire)
		badConf[len(badConf)-1] ^= 0x01
		if _, _, err := bob.ParseSessionConfirmed(badConf); err == nil {
			t.Fatal("tampered SessionConfirmed was accepted")
		}
	})

	t.Run("RelayAndIntroductionSignaturePreimages", func(t *testing.T) {
		rv := golden.RelayVectors
		aliceKey := ed25519.NewKeyFromSeed(decodeSSU2Hex(t, "alice_ed25519_seed", rv.AliceEdSeed))
		charlieKey := ed25519.NewKeyFromSeed(decodeSSU2Hex(t, "charlie_ed25519_seed", rv.CharlieEdSeed))
		alicePub := aliceKey.Public().(ed25519.PublicKey)
		charliePub := charlieKey.Public().(ed25519.PublicKey)
		aliceHash := decodeSSU2Hex(t, "alice_hash", rv.AliceHash)
		bobHash := decodeSSU2Hex(t, "bob_hash", rv.BobHash)
		charlieHash := decodeSSU2Hex(t, "charlie_hash", rv.CharlieHash)
		aliceEP := netip.MustParseAddrPort(rv.AliceEndpoint)
		charlieEP := netip.MustParseAddrPort(rv.CharlieEndpoint)

		hpDest, hpSrc := RelayConnectionIDs(rv.Nonce)
		if hpDest != rv.HolePunchDestID || hpSrc != rv.HolePunchSrcID {
			t.Fatalf("RelayConnectionIDs = (%x, %x), want (%x, %x)", hpDest, hpSrc, rv.HolePunchDestID, rv.HolePunchSrcID)
		}

		req := RelayRequest{Nonce: rv.Nonce, RelayTag: rv.RelayTag, Timestamp: rv.Timestamp, Endpoint: aliceEP}
		reqPreimage, err := RelayRequestSignatureInput(nil, bobHash, charlieHash, req)
		if err != nil {
			t.Fatalf("RelayRequestSignatureInput: %v", err)
		}
		wantReqPreimage := decodeSSU2Hex(t, "request_preimage", rv.RequestPreimage)
		if !bytes.Equal(reqPreimage, wantReqPreimage) {
			t.Fatalf("RelayRequest preimage = %x, want %x", reqPreimage, wantReqPreimage)
		}
		if !bytes.HasPrefix(reqPreimage, []byte("RelayRequestData")) {
			t.Fatal("RelayRequest preimage missing RelayRequestData prologue")
		}
		reqSig := ed25519.Sign(aliceKey, reqPreimage)
		wantReqSig := decodeSSU2Hex(t, "request_signature", rv.RequestSignature)
		if !bytes.Equal(reqSig, wantReqSig) {
			t.Fatalf("RelayRequest signature = %x, want %x", reqSig, wantReqSig)
		}
		if !ed25519.Verify(alicePub, reqPreimage, reqSig) {
			t.Fatal("RelayRequest Ed25519 verification failed")
		}
		badPre := bytes.Clone(reqPreimage)
		badPre[len(badPre)-1] ^= 0x01
		if ed25519.Verify(alicePub, badPre, reqSig) {
			t.Fatal("RelayRequest verified with 1-bit flipped preimage")
		}

		req.Signature = reqSig
		gotReqBlk, err := MarshalRelayRequestBlock(nil, req)
		if err != nil {
			t.Fatalf("MarshalRelayRequestBlock: %v", err)
		}
		if !bytes.Equal(gotReqBlk, decodeSSU2Hex(t, "request_block_wire", rv.RequestBlockWire)) {
			t.Fatalf("RelayRequest block = %x, want %s", gotReqBlk, rv.RequestBlockWire)
		}
		parsedReq, err := ParseRelayRequestBlock(gotReqBlk[3:])
		if err != nil || parsedReq.Nonce != req.Nonce || parsedReq.RelayTag != req.RelayTag || !bytes.Equal(parsedReq.Signature, reqSig) {
			t.Fatalf("ParseRelayRequestBlock = %+v, %v", parsedReq, err)
		}

		var intro RelayIntro
		copy(intro.AliceHash[:], aliceHash)
		intro.Request = req
		gotIntroBlk, err := MarshalRelayIntroBlock(nil, intro)
		if err != nil {
			t.Fatalf("MarshalRelayIntroBlock: %v", err)
		}
		if !bytes.Equal(gotIntroBlk, decodeSSU2Hex(t, "intro_block_wire", rv.IntroBlockWire)) {
			t.Fatalf("RelayIntro block = %x, want %s", gotIntroBlk, rv.IntroBlockWire)
		}
		parsedIntro, err := ParseRelayIntroBlock(gotIntroBlk[3:])
		if err != nil || parsedIntro.AliceHash != intro.AliceHash || !bytes.Equal(parsedIntro.Request.Signature, reqSig) {
			t.Fatalf("ParseRelayIntroBlock = %+v, %v", parsedIntro, err)
		}

		respAccept := RelayResponse{
			Code:      0,
			Nonce:     rv.Nonce,
			Timestamp: rv.Timestamp,
			Endpoint:  charlieEP,
			Token:     rv.RespAcceptToken,
			HasToken:  true,
		}
		acceptPreimage, err := RelayResponseSignatureInput(nil, bobHash, respAccept)
		if err != nil {
			t.Fatalf("RelayResponseSignatureInput(accept): %v", err)
		}
		if !bytes.Equal(acceptPreimage, decodeSSU2Hex(t, "response_accept_preimage", rv.RespAcceptPreimage)) {
			t.Fatalf("RelayResponse(accept) preimage = %x, want %s", acceptPreimage, rv.RespAcceptPreimage)
		}
		acceptSig := ed25519.Sign(charlieKey, acceptPreimage)
		if !bytes.Equal(acceptSig, decodeSSU2Hex(t, "response_accept_signature", rv.RespAcceptSignature)) {
			t.Fatalf("RelayResponse(accept) sig = %x", acceptSig)
		}
		respAccept.Signature = acceptSig
		gotAcceptBlk, err := MarshalRelayResponseBlock(nil, respAccept)
		if err != nil {
			t.Fatalf("MarshalRelayResponseBlock(accept): %v", err)
		}
		if !bytes.Equal(gotAcceptBlk, decodeSSU2Hex(t, "response_accept_block_wire", rv.RespAcceptBlockWire)) {
			t.Fatalf("RelayResponse(accept) block = %x", gotAcceptBlk)
		}
		parsedAccept, err := ParseRelayResponseBlock(gotAcceptBlk[3:])
		if err != nil || !parsedAccept.HasToken || parsedAccept.Token != rv.RespAcceptToken || !ed25519.Verify(charliePub, acceptPreimage, parsedAccept.Signature) {
			t.Fatalf("ParseRelayResponseBlock(accept) = %+v, %v", parsedAccept, err)
		}

		respReject := RelayResponse{Code: rv.RespRejectCode, Nonce: rv.Nonce, Timestamp: rv.Timestamp}
		rejectPreimage, err := RelayResponseSignatureInput(nil, bobHash, respReject)
		if err != nil {
			t.Fatalf("RelayResponseSignatureInput(reject): %v", err)
		}
		if !bytes.Equal(rejectPreimage, decodeSSU2Hex(t, "response_reject_preimage", rv.RespRejectPreimage)) {
			t.Fatalf("RelayResponse(reject) preimage = %x", rejectPreimage)
		}
		rejectSig := ed25519.Sign(charlieKey, rejectPreimage)
		if !bytes.Equal(rejectSig, decodeSSU2Hex(t, "response_reject_signature", rv.RespRejectSignature)) {
			t.Fatalf("RelayResponse(reject) sig = %x", rejectSig)
		}
		respReject.Signature = rejectSig
		gotRejectBlk, err := MarshalRelayResponseBlock(nil, respReject)
		if err != nil {
			t.Fatalf("MarshalRelayResponseBlock(reject): %v", err)
		}
		if !bytes.Equal(gotRejectBlk, decodeSSU2Hex(t, "response_reject_block_wire", rv.RespRejectBlockWire)) {
			t.Fatalf("RelayResponse(reject) block = %x", gotRejectBlk)
		}
		parsedReject, err := ParseRelayResponseBlock(gotRejectBlk[3:])
		if err != nil || parsedReject.Code != rv.RespRejectCode || parsedReject.HasToken {
			t.Fatalf("ParseRelayResponseBlock(reject) = %+v, %v", parsedReject, err)
		}
	})

	t.Run("PeerTestSignaturePreimages", func(t *testing.T) {
		for _, vec := range golden.PeerTestVectors {
			t.Run(vec.Name, func(t *testing.T) {
				signerKey := ed25519.NewKeyFromSeed(decodeSSU2Hex(t, "signer_ed25519_seed", vec.SignerSeed))
				signerPub := signerKey.Public().(ed25519.PublicKey)
				bobHash := decodeSSU2Hex(t, "bob_hash", vec.BobHash)
				var aliceHash []byte
				if vec.AliceHash != "" {
					aliceHash = decodeSSU2Hex(t, "alice_hash", vec.AliceHash)
				}
				ep := netip.MustParseAddrPort(vec.Endpoint)

				ptDest, ptSrc := PeerTestConnectionIDs(vec.Nonce)
				if ptDest != vec.OOSDestID || ptSrc != vec.OOSSrcID {
					t.Fatalf("PeerTestConnectionIDs = (%x, %x), want (%x, %x)", ptDest, ptSrc, vec.OOSDestID, vec.OOSSrcID)
				}

				blk := PeerTestBlock{
					Message:   vec.Message,
					Code:      vec.Code,
					Nonce:     vec.Nonce,
					Timestamp: vec.Timestamp,
					Address:   ep,
					HasHash:   vec.HasHash,
				}
				if vec.HasHash {
					copy(blk.Hash[:], decodeSSU2Hex(t, "hash", vec.Hash))
				}

				preimage, err := PeerTestSignatureInput(nil, bobHash, aliceHash, blk)
				if err != nil {
					t.Fatalf("PeerTestSignatureInput: %v", err)
				}
				wantPreimage := decodeSSU2Hex(t, "preimage", vec.Preimage)
				if !bytes.Equal(preimage, wantPreimage) {
					t.Fatalf("PeerTest preimage = %x, want %x", preimage, wantPreimage)
				}
				if !bytes.HasPrefix(preimage, []byte("PeerTestValidate")) {
					t.Fatal("PeerTest preimage missing PeerTestValidate prologue")
				}
				sig := ed25519.Sign(signerKey, preimage)
				if !bytes.Equal(sig, decodeSSU2Hex(t, "signature", vec.Signature)) {
					t.Fatalf("PeerTest signature = %x, want %s", sig, vec.Signature)
				}
				if !ed25519.Verify(signerPub, preimage, sig) {
					t.Fatal("PeerTest signature verification failed")
				}
				badSig := bytes.Clone(sig)
				badSig[0] ^= 0x01
				if ed25519.Verify(signerPub, preimage, badSig) {
					t.Fatal("PeerTest verified 1-bit flipped signature")
				}

				blk.Signature = sig
				gotWire, err := MarshalPeerTestBlock(nil, blk)
				if err != nil {
					t.Fatalf("MarshalPeerTestBlock: %v", err)
				}
				if !bytes.Equal(gotWire, decodeSSU2Hex(t, "block_wire", vec.BlockWire)) {
					t.Fatalf("PeerTest block wire = %x, want %s", gotWire, vec.BlockWire)
				}
				parsed, err := ParsePeerTestBlock(gotWire[3:])
				if err != nil || parsed.Message != vec.Message || parsed.Code != vec.Code || parsed.Nonce != vec.Nonce || !bytes.Equal(parsed.Signature, sig) {
					t.Fatalf("ParsePeerTestBlock = %+v, %v", parsed, err)
				}
			})
		}
	})
}
