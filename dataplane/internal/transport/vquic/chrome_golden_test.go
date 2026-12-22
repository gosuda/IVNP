package vquic

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const goldenChrome158QUICJA4 = "q13d0312h3_55b375c5d22e_178839b6cec1"

func TestGoldenChrome158VQUICWireInitialAndTransportParams(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("0102030405060708")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }

	serverHash, signAuth, verifyAuth := testVQUICClientAuthPair(t)
	// Check deterministic + 16 randomized Chrome 158 QUIC Initial flights.
	for i := range 17 {
		det := i == 0
		clientHS, initPkts, buildErr := BuildClientInitial(ClientConfig{
			ServerStaticPublic:  serverStatic.PublicKey().Bytes(),
			ServerRouterHash:    serverHash,
			NetworkID:           105,
			ShortID:             shortID,
			SNI:                 "fonts.gstatic.com",
			LocalRouterInfo:     bytes.Repeat([]byte("C"), 384),
			SignClientAuth:      signAuth,
			Clock:               clock,
			DeterministicChrome: det,
		})
		if buildErr != nil {
			t.Fatalf("BuildClientInitial[%d]: %v", i, buildErr)
		}

		// 1. Exact Chrome 158 QUIC Initial packet count, size (1250B), DCID=8B, SCID=0B, PN=1,2.
		if len(initPkts) != 2 {
			clientHS.Wipe()
			t.Fatalf("run[%d] Initial packet count = %d, want 2", i, len(initPkts))
		}
		var firstDCID []byte
		for pIdx, pkt := range initPkts {
			if len(pkt) != ChromeInitialBytes {
				clientHS.Wipe()
				t.Fatalf("run[%d] pkt[%d] len = %d, want %d", i, pIdx, len(pkt), ChromeInitialBytes)
			}
			pktType, ver, dcid, scid, ok := PeekLongHeader(pkt)
			if !ok || pktType != PacketTypeInitial || ver != QUICVersion1 || len(dcid) != ConnIDLen || len(scid) != 0 {
				clientHS.Wipe()
				t.Fatalf("run[%d] pkt[%d] header ok=%t type=%d ver=%#x dcid=%d scid=%d", i, pIdx, ok, pktType, ver, len(dcid), len(scid))
			}
			if pIdx == 0 {
				firstDCID = append([]byte(nil), dcid...)
			} else if !bytes.Equal(dcid, firstDCID) {
				clientHS.Wipe()
				t.Fatalf("run[%d] pkt[1] DCID mismatch", i)
			}
			pubClientInit, pubServerInit, cErr := DeriveInitialCiphers(dcid)
			if cErr != nil {
				clientHS.Wipe()
				t.Fatal(cErr)
			}
			_, _, _, pn, _, _, openErr := OpenLongHeaderPacket(pkt, pubClientInit)
			pubClientInit.Wipe()
			pubServerInit.Wipe()
			if openErr != nil || pn != uint64(pIdx+1) {
				clientHS.Wipe()
				t.Fatalf("run[%d] pkt[%d] pn=%d err=%v, want pn=%d", i, pIdx, pn, openErr, pIdx+1)
			}
		}

		// 2. Reassemble out-of-order ([pkt1, pkt0]) on odd runs and in-order on even runs.
		asm := NewInitialAssembler()
		order := [][]byte{initPkts[0], initPkts[1]}
		if i%2 == 1 {
			order = [][]byte{initPkts[1], initPkts[0]}
		}
		if r0 := asm.Push(netip.AddrPort{}, order[0], now); r0.Status != InitialAssemblyPending {
			clientHS.Wipe()
			t.Fatalf("run[%d] push[0] status = %v, want Pending", i, r0.Status)
		}
		r1 := asm.Push(netip.AddrPort{}, order[1], now)
		if r1.Status != InitialAssemblyComplete || r1.SCIDLen != 0 {
			clientHS.Wipe()
			t.Fatalf("run[%d] push[1] status=%v scidLen=%d, want Complete/0", i, r1.Status, r1.SCIDLen)
		}

		// 3. Exact Chrome 158 QUIC JA4 fingerprint.
		ja4, _, ja4Err := veil.ComputeJA4('q', r1.ClientHello)
		if ja4Err != nil {
			clientHS.Wipe()
			t.Fatalf("run[%d] ComputeJA4: %v", i, ja4Err)
		}
		if ja4 != goldenChrome158QUICJA4 {
			clientHS.Wipe()
			t.Fatalf("run[%d] VQUIC JA4 = %q, want %q (Chrome 158)", i, ja4, goldenChrome158QUICJA4)
		}

		// 4. Exact 13 Chrome 158 QUIC Transport Parameters (0x0039).
		assertChrome158QUICTransportParams(t, r1.Parsed.QUICTransportParams, 0)

		// 5. Complete full handshake on deterministic run and verify 0-byte DCID replies.
		if i == 0 {
			srvHS, srvFlight, _, acceptErr := AcceptClientInitialPackets(initPkts, ServerConfig{
				StaticPrivate:   serverStatic.Bytes(),
				NetworkID:       105,
				ShortID:         shortID,
				AllowedSNIs:     []string{"fonts.gstatic.com"},
				LocalRouterInfo: bytes.Repeat([]byte("S"), 384),
				LocalRouterHash: serverHash,
				Replay:          veil.NewReplayRing(),
				Clock:           clock,
			})
			if acceptErr != nil {
				clientHS.Wipe()
				t.Fatalf("AcceptClientInitialPackets: %v", acceptErr)
			}
			// PQ SNI fonts.gstatic.com negotiates X25519MLKEM768 across 2 MTU-safe UDP datagrams.
			if len(srvFlight) != 2 || len(srvFlight[0]) > 1232 || srvHS.NegotiatedGroup != veil.GroupX25519MLKEM768 {
				srvHS.Wipe()
				srvHS.Client1RTT.Wipe()
				srvHS.Server1RTT.Wipe()
				clientHS.Wipe()
				t.Fatalf("PQ server flight = (count=%d initLen=%d group=0x%04x), want (2, <=1232, X25519MLKEM768)",
					len(srvFlight), len(srvFlight[0]), srvHS.NegotiatedGroup)
			}
			// Server flight echoes client SCID=0 as DCID=0 and carries 8B server SCID.
			sType, sVer, sDCID, sSCID, sOK := PeekLongHeader(srvFlight[0])
			if !sOK || sType != PacketTypeInitial || sVer != QUICVersion1 || len(sDCID) != 0 || len(sSCID) != ConnIDLen {
				srvHS.Wipe()
				srvHS.Client1RTT.Wipe()
				srvHS.Server1RTT.Wipe()
				clientHS.Wipe()
				t.Fatalf("server Initial header ok=%t type=%d ver=%#x dcid=%d scid=%d", sOK, sType, sVer, len(sDCID), len(sSCID))
			}
			complete, cliFin, c1, s1, _, psfErr := clientHS.ConsumeServerFlightDatagram(srvFlight[0])
			if psfErr != nil || complete {
				srvHS.Wipe()
				srvHS.Client1RTT.Wipe()
				srvHS.Server1RTT.Wipe()
				clientHS.Wipe()
				t.Fatalf("ConsumeServerFlightDatagram[0]: complete=%t err=%v", complete, psfErr)
			}
			complete, cliFin, c1, s1, _, psfErr = clientHS.ConsumeServerFlightDatagram(srvFlight[1])
			if psfErr != nil || !complete || clientHS.NegotiatedGroup() != veil.GroupX25519MLKEM768 {
				srvHS.Wipe()
				srvHS.Client1RTT.Wipe()
				srvHS.Server1RTT.Wipe()
				clientHS.Wipe()
				t.Fatalf("ConsumeServerFlightDatagram[1]: complete=%t group=0x%04x err=%v", complete, clientHS.NegotiatedGroup(), psfErr)
			}
			srvReply, _, pcfErr := srvHS.ProcessClientFinished(cliFin, verifyAuth)
			if pcfErr != nil {
				c1.Wipe()
				s1.Wipe()
				srvHS.Wipe()
				srvHS.Client1RTT.Wipe()
				srvHS.Server1RTT.Wipe()
				clientHS.Wipe()
				t.Fatalf("ProcessClientFinished: %v", pcfErr)
			}
			// Server 1-RTT reply uses 0-byte DCID matching Chrome SCID=0.
			if _, _, _, openErr := OpenShortHeaderPacketWithDCIDLen(srvReply, 0, s1, func(bool) *PacketCipher { return s1 }, 0); openErr != nil {
				t.Fatalf("open 0-byte-DCID server 1-RTT reply: %v", openErr)
			}
			c1.Wipe()
			s1.Wipe()
			srvHS.Wipe()
			srvHS.Client1RTT.Wipe()
			srvHS.Server1RTT.Wipe()
		}
		clientHS.Wipe()
	}
}

func TestGoldenVQUICLegacyV0105SinglePacketSCID8Ed25519Compat(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	clientEph, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("feedface01020304")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	var dcid, scid [ConnIDLen]byte
	_, _ = rand.Read(dcid[:])
	_, _ = rand.Read(scid[:])
	sni := "fonts.gstatic.com"
	aad := append(append([]byte(nil), dcid[:]...), sni...)
	claims := veil.AuthClaims{
		Version:   veil.ProtocolVersion,
		Flags:     veil.AuthFlagFastPath,
		NetworkID: 105,
		Mode:      2,
		Timestamp: uint32(now.Unix()),
		ShortID:   shortID,
	}
	authToken, authKey, err := veil.SealAuthToken(clientEph, serverStatic.PublicKey(), dcid[:], aad, veil.LabelVQUICAuth, claims)
	if err != nil {
		t.Fatal(err)
	}
	var clientPub [32]byte
	copy(clientPub[:], clientEph.PublicKey().Bytes())
	legacyCH := buildLegacyV0105QUICClientHello(sni, authToken, clientPub, scid[:])

	clientInit, serverInit, err := DeriveInitialCiphers(dcid[:])
	if err != nil {
		t.Fatal(err)
	}
	defer clientInit.Wipe()
	defer serverInit.Wipe()

	legacyPkt, err := BuildLongHeaderPacket(PacketTypeInitial, dcid[:], scid[:], nil, 0, AppendCryptoFrame(nil, 0, legacyCH), clientInit, MinInitialBytes)
	if err != nil {
		t.Fatal(err)
	}

	serverHash, signAuth, verifyAuth := testVQUICClientAuthPair(t)
	srvHS, srvFlight, gotSNI, err := AcceptClientInitial(legacyPkt, ServerConfig{
		StaticPrivate:   serverStatic.Bytes(),
		NetworkID:       105,
		ShortID:         shortID,
		AllowedSNIs:     []string{sni},
		LocalRouterInfo: bytes.Repeat([]byte("S"), 256),
		LocalRouterHash: serverHash,
		Replay:          veil.NewReplayRing(),
		Clock:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("AcceptClientInitial rejected legacy v0.10.5 client: %v", err)
	}
	defer srvHS.Wipe()
	defer srvHS.Client1RTT.Wipe()
	defer srvHS.Server1RTT.Wipe()
	if gotSNI != sni || srvHS.ClientSCIDLen != ConnIDLen || srvHS.ClientSCID != scid {
		t.Fatalf("legacy server state mismatch: sni=%q scidLen=%d", gotSNI, srvHS.ClientSCIDLen)
	}
	if len(srvFlight) != 1 || srvHS.NegotiatedGroup != veil.GroupX25519 {
		t.Fatalf("legacy v0.10.5 client must get 1 coalesced X25519 datagram: count=%d group=0x%04x", len(srvFlight), srvHS.NegotiatedGroup)
	}

	// Verify server echoes 8-byte client SCID and signs bound cert with Ed25519!
	pktType, gotDCID, gotSCID, _, initPlain, consumed, err := OpenLongHeaderPacket(srvFlight[0], serverInit)
	if err != nil || pktType != PacketTypeInitial || !bytes.Equal(gotDCID, scid[:]) || len(gotSCID) != ConnIDLen {
		t.Fatalf("open legacy server Initial: type=%d dcidMatch=%t err=%v", pktType, bytes.Equal(gotDCID, scid[:]), err)
	}
	shMsg, err := ExtractCryptoData(initPlain)
	if err != nil {
		t.Fatal(err)
	}
	parsedSH, err := veil.ParseServerHello(shMsg)
	if err != nil {
		t.Fatal(err)
	}
	serverEphPub, err := ecdh.X25519().NewPublicKey(parsedSH.KeyShareX25519[:])
	if err != nil {
		t.Fatal(err)
	}
	tlsShared, err := clientEph.ECDH(serverEphPub)
	if err != nil {
		t.Fatal(err)
	}
	transcript := sha256.New()
	_, _ = transcript.Write(legacyCH)
	_, _ = transcript.Write(shMsg)
	var helloHash [32]byte
	copy(helloHash[:], transcript.Sum(nil))
	hsSecret, clientHS, serverHS, err := veil.DeriveHandshakeSecrets(tlsShared, helloHash)
	if err != nil {
		t.Fatal(err)
	}
	srvHSCipher, err := NewPacketCipher(parsedSH.CipherSuite, serverHS, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srvHSCipher.Wipe()
	cliHSCipher, err := NewPacketCipher(parsedSH.CipherSuite, clientHS, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cliHSCipher.Wipe()

	_, _, _, _, hsPlain, _, err := OpenLongHeaderPacket(srvFlight[0][consumed:], srvHSCipher)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := ExtractCryptoData(hsPlain)
	if err != nil {
		t.Fatal(err)
	}
	var certPub ed25519.PublicKey
	for len(stream) > 0 {
		mType, raw, rest, ok, nextErr := veil.NextHandshakeMessage(stream)
		if nextErr != nil || !ok {
			t.Fatalf("NextHandshakeMessage: ok=%t err=%v", ok, nextErr)
		}
		stream = rest
		switch mType {
		case veil.TLSHandshakeEncryptedExtensions:
			_, _ = transcript.Write(raw)
		case veil.TLSHandshakeCertificate:
			// Strict Ed25519 verification matching v0.10.5 client!
			pub, vErr := veil.VerifyBoundCertificate(raw, authKey)
			if vErr != nil {
				t.Fatalf("legacy Ed25519 VerifyBoundCertificate failed: %v", vErr)
			}
			certPub = pub
			_, _ = transcript.Write(raw)
		case veil.TLSHandshakeCertificateVerify:
			var cvHash [32]byte
			copy(cvHash[:], transcript.Sum(nil))
			if vErr := veil.VerifyCertificateVerify(raw, certPub, cvHash); vErr != nil {
				t.Fatalf("legacy Ed25519 VerifyCertificateVerify failed: %v", vErr)
			}
			_, _ = transcript.Write(raw)
		case veil.TLSHandshakeFinished:
			var finHash [32]byte
			copy(finHash[:], transcript.Sum(nil))
			wantFin, _ := veil.ComputeFinished(serverHS, finHash)
			gotFin, _ := veil.ParseFinished(raw)
			if subtle.ConstantTimeCompare(gotFin[:], wantFin[:]) != 1 {
				t.Fatal("server Finished mismatch")
			}
			_, _ = transcript.Write(raw)
		}
	}

	var serverFinHash [32]byte
	copy(serverFinHash[:], transcript.Sum(nil))
	clientApp, serverApp, exporterMaster, err := veil.DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		t.Fatal(err)
	}
	cli1RTT, err := NewPacketCipher(parsedSH.CipherSuite, clientApp, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cli1RTT.Wipe()
	srv1RTT, err := NewPacketCipher(parsedSH.CipherSuite, serverApp, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srv1RTT.Wipe()

	var peerDCID [ConnIDLen]byte
	copy(peerDCID[:], gotSCID)
	cliVerify, _ := veil.ComputeFinished(clientHS, serverFinHash)
	finPkt, err := BuildLongHeaderPacket(PacketTypeHandshake, peerDCID[:], scid[:], nil, 0, AppendCryptoFrame(nil, 0, veil.BuildFinished(cliVerify)), cliHSCipher, 0)
	if err != nil {
		t.Fatal(err)
	}
	clientRI := bytes.Repeat([]byte("C"), 256)
	var srvStaticPub [32]byte
	copy(srvStaticPub[:], serverStatic.PublicKey().Bytes())
	authParams := veil.ClientAuthParams{
		ExporterMaster:         exporterMaster,
		ServerStaticPublic:     srvStaticPub,
		ServerRouterHash:       serverHash,
		ClientRouterInfoSHA256: sha256.Sum256(clientRI),
		Transport:              veil.TransportVQUIC,
		NetworkID:              105,
	}
	preimage, err := veil.BuildClientAuthPreimageFromParams(&authParams)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signAuth(preimage[:])
	if err != nil {
		t.Fatal(err)
	}
	riPayload := AppendRouterInfoFrame(nil, clientRI)
	riPayload = AppendClientAuthFrame(riPayload, sig)
	riPkt, err := BuildShortHeaderPacket(peerDCID, 0, false, riPayload, cli1RTT)
	if err != nil {
		t.Fatal(err)
	}
	srvReply, _, err := srvHS.ProcessClientFinished(append(finPkt, riPkt...), verifyAuth)
	if err != nil {
		t.Fatalf("ProcessClientFinished for legacy v0.10.5 client: %v", err)
	}
	// Legacy v0.10.5 client opens server 1-RTT reply using 8-byte DCID == scid.
	replyDCID, _, _, _, err := OpenShortHeaderPacket(srvReply, srv1RTT, func(bool) *PacketCipher { return srv1RTT }, 0)
	if err != nil || replyDCID != scid {
		t.Fatalf("legacy 8-byte DCID 1-RTT open failed: match=%t err=%v", replyDCID == scid, err)
	}
}

func assertChrome158QUICTransportParams(t *testing.T, raw []byte, wantSCIDLen int) {
	t.Helper()
	params := make(map[uint64][]byte, 13)
	greaseCount := 0
	src := raw
	for len(src) > 0 {
		id, n1, err := ReadVarInt(src)
		if err != nil {
			t.Fatalf("ReadVarInt TP id: %v", err)
		}
		src = src[n1:]
		vlen, n2, err := ReadVarInt(src)
		if err != nil || vlen > uint64(len(src)-n2) {
			t.Fatalf("ReadVarInt TP len: %v", err)
		}
		val := src[n2 : n2+int(vlen)]
		src = src[n2+int(vlen):]
		if id >= 27 && (id-27)%31 == 0 {
			if len(val) < 1 || len(val) > 8 {
				t.Fatalf("GREASE TP %#x len = %d, want 1..8", id, len(val))
			}
			greaseCount++
			continue
		}
		params[id] = val
	}
	if len(params) != 12 || greaseCount != 1 {
		t.Fatalf("QUIC TP count = %d known + %d GREASE, want 12 + 1 (total 13 Chrome 158 TPs)", len(params), greaseCount)
	}
	checkVarInt := func(id, want uint64) {
		val, ok := params[id]
		if !ok {
			t.Fatalf("missing QUIC TP %#x", id)
		}
		got, n, err := ReadVarInt(val)
		if err != nil || n != len(val) || got != want {
			t.Fatalf("QUIC TP %#x = %d (err=%v), want %d", id, got, err, want)
		}
	}
	checkVarInt(0x01, 30_000)
	checkVarInt(0x03, 1472)
	checkVarInt(0x04, 15_728_640)
	checkVarInt(0x05, 6_291_456)
	checkVarInt(0x06, 6_291_456)
	checkVarInt(0x07, 6_291_456)
	checkVarInt(0x08, 100)
	checkVarInt(0x09, 103)
	checkVarInt(0x20, 65_536)
	if scidTP, ok := params[0x0f]; !ok || len(scidTP) != wantSCIDLen {
		t.Fatalf("QUIC TP 0x0f (initial_scid) ok=%t len=%d, want %d", ok, len(scidTP), wantSCIDLen)
	}
	if orig, ok := params[0x3128]; !ok || string(orig) != "ORIG" {
		t.Fatalf("QUIC TP 0x3128 = %q, want ORIG", string(orig))
	}
	vi, ok := params[0x11]
	if !ok || len(vi) != 12 || binary.BigEndian.Uint32(vi[0:4]) != QUICVersion1 {
		t.Fatalf("QUIC TP 0x11 (version_info) invalid: %x", vi)
	}
	greaseVer := binary.BigEndian.Uint32(vi[4:8])
	if greaseVer&0x0f0f0f0f != 0x0a0a0a0a || binary.BigEndian.Uint32(vi[8:12]) != QUICVersion1 {
		t.Fatalf("QUIC TP 0x11 versions invalid: grease=%#08x tail=%#08x", greaseVer, binary.BigEndian.Uint32(vi[8:12]))
	}
}

func buildLegacyV0105QUICClientHello(sni string, random [32]byte, x25519Pub [32]byte, scid []byte) []byte {
	var exts []byte
	appendExt := func(extType uint16, payload []byte) {
		exts = binary.BigEndian.AppendUint16(exts, extType)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(payload)))
		exts = append(exts, payload...)
	}
	sniPayload := make([]byte, 2+1+2+len(sni))
	binary.BigEndian.PutUint16(sniPayload[0:2], uint16(1+2+len(sni)))
	sniPayload[2] = 0
	binary.BigEndian.PutUint16(sniPayload[3:5], uint16(len(sni)))
	copy(sniPayload[5:], sni)
	appendExt(veil.ExtServerName, sniPayload)
	appendExt(veil.ExtSupportedVersions, []byte{0x02, 0x03, 0x04})
	appendExt(veil.ExtSignatureAlgorithms, []byte{0x00, 0x04, 0x08, 0x07, 0x04, 0x03})
	ks := make([]byte, 2+4+32)
	binary.BigEndian.PutUint16(ks[0:2], 36)
	binary.BigEndian.PutUint16(ks[2:4], veil.GroupX25519)
	binary.BigEndian.PutUint16(ks[4:6], 32)
	copy(ks[6:], x25519Pub[:])
	appendExt(veil.ExtKeyShare, ks)
	appendExt(veil.ExtQUICTransportParams, appendTPBytes(appendTPVarInt(nil, 0x01, 30_000), 0x0f, scid))

	var body []byte
	body = binary.BigEndian.AppendUint16(body, veil.TLSVersion12)
	body = append(body, random[:]...)
	body = append(body, 0x00) // empty legacy_session_id
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, veil.CipherSuiteAES128GCM)
	body = binary.BigEndian.AppendUint16(body, veil.CipherSuiteChaCha20Poly1305)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = veil.TLSHandshakeClientHello
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

func TestVQUICServerFlightOriginProfileKeyShareFirstAndMTUBound(t *testing.T) {
	serverStatic, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("0102030405060708")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	clock := func() time.Time { return now }
	serverHash, signAuth, verifyAuth := testVQUICClientAuthPair(t)

	longSNI := "a123456789012345678901234567890123456789012345678901.example.com" // 64 bytes
	if len(longSNI) != 64 {
		t.Fatalf("longSNI len = %d, want 64", len(longSNI))
	}

	var originCache veil.OriginProfileCache
	// CertChainBytes=5800 must NOT inflate VQUIC certTargetBytes (stays 650 for IPv6 MTU safety).
	originCache.Store(veil.OriginServerProfile{
		KeyShareFirst:  true,
		OmitCCS:        true,
		RecordSplit:    veil.ServerRecordPerMessage,
		CertChainBytes: 5800,
	})

	cases := []struct {
		name            string
		sni             string
		disableHybridPQ bool
		useNonZeroSCID  bool
		wantFlightCount int
		wantGroup       uint16
	}{
		{
			name:            "PQ_DefaultSNI_SCID0",
			sni:             "fonts.gstatic.com",
			disableHybridPQ: false,
			useNonZeroSCID:  false,
			wantFlightCount: 2,
			wantGroup:       veil.GroupX25519MLKEM768,
		},
		{
			name:            "PQ_Long64BSNI_SCID8",
			sni:             longSNI,
			disableHybridPQ: false,
			useNonZeroSCID:  true,
			wantFlightCount: 2,
			wantGroup:       veil.GroupX25519MLKEM768,
		},
		{
			name:            "X25519_Long64BSNI_SCID8_Coalesced",
			sni:             longSNI,
			disableHybridPQ: true,
			useNonZeroSCID:  true,
			wantFlightCount: 1,
			wantGroup:       veil.GroupX25519,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cliHS, initPkts, err := BuildClientInitial(ClientConfig{
				ServerStaticPublic:  serverStatic.PublicKey().Bytes(),
				ServerRouterHash:    serverHash,
				NetworkID:           105,
				ShortID:             shortID,
				SNI:                 tc.sni,
				LocalRouterInfo:     bytes.Repeat([]byte("C"), 384),
				SignClientAuth:      signAuth,
				Clock:               clock,
				DeterministicChrome: true,
				DisableHybridPQ:     tc.disableHybridPQ,
				UseNonZeroSCID:      tc.useNonZeroSCID,
			})
			if err != nil {
				t.Fatalf("BuildClientInitial: %v", err)
			}
			defer cliHS.Wipe()

			srvHS, srvFlight, _, err := AcceptClientInitialPackets(initPkts, ServerConfig{
				StaticPrivate:   serverStatic.Bytes(),
				NetworkID:       105,
				ShortID:         shortID,
				AllowedSNIs:     []string{tc.sni},
				LocalRouterInfo: bytes.Repeat([]byte("S"), 384),
				LocalRouterHash: serverHash,
				Replay:          veil.NewReplayRing(),
				OriginProfile:   &originCache,
				ForceServerPQ:   !tc.disableHybridPQ,
				Clock:           clock,
			})
			if err != nil {
				t.Fatalf("AcceptClientInitialPackets: %v", err)
			}
			defer srvHS.Wipe()
			defer srvHS.Client1RTT.Wipe()
			defer srvHS.Server1RTT.Wipe()

			if len(srvFlight) != tc.wantFlightCount || srvHS.NegotiatedGroup != tc.wantGroup {
				t.Fatalf("flight count=%d group=0x%04x, want count=%d group=0x%04x",
					len(srvFlight), srvHS.NegotiatedGroup, tc.wantFlightCount, tc.wantGroup)
			}
			for idx, pkt := range srvFlight {
				if len(pkt) > 1232 {
					t.Fatalf("server flight[%d] len = %d, exceeds IPv6 MTU guard 1232B", idx, len(pkt))
				}
			}

			// Verify wire ServerHello places ExtKeyShare before ExtSupportedVersions.
			_, srvInit, err := DeriveInitialCiphers(srvHS.ClientDCID[:])
			if err != nil {
				t.Fatal(err)
			}
			defer srvInit.Wipe()
			_, _, _, _, initPlain, _, err := OpenLongHeaderPacket(srvFlight[0], srvInit)
			if err != nil {
				t.Fatalf("OpenLongHeaderPacket: %v", err)
			}
			shMsg, err := ExtractCryptoData(initPlain)
			if err != nil {
				t.Fatalf("ExtractCryptoData: %v", err)
			}
			parsedSH, err := veil.ParseServerHello(shMsg)
			if err != nil {
				t.Fatalf("ParseServerHello: %v", err)
			}
			if !parsedSH.KeyShareFirst {
				t.Fatal("VQUIC ServerHello KeyShareFirst = false, want true")
			}

			// Complete client consumption to verify full wire compatibility.
			var cliFin []byte
			var c1, s1 *PacketCipher
			var complete bool
			for _, pkt := range srvFlight {
				complete, cliFin, c1, s1, _, err = cliHS.ConsumeServerFlightDatagram(pkt)
				if err != nil {
					t.Fatalf("ConsumeServerFlightDatagram: %v", err)
				}
			}
			if !complete {
				t.Fatal("client handshake did not complete")
			}
			defer c1.Wipe()
			defer s1.Wipe()
			if _, _, err := srvHS.ProcessClientFinished(cliFin, verifyAuth); err != nil {
				t.Fatalf("ProcessClientFinished: %v", err)
			}
		})
	}
}
