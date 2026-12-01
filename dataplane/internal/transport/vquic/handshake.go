package vquic

import (
	"cmp"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"hash"
	"runtime"
	"strings"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

// ClientConfig configures the initiator side of a VQUIC QUIC v1 handshake.
type ClientConfig struct {
	ServerStaticPublic []byte
	NetworkID          uint8
	ShortID            [veil.ShortIDSize]byte
	SNI                string
	LocalRouterInfo    []byte
	Clock              func() time.Time
}

// ServerConfig configures the responder side of a VQUIC QUIC v1 handshake.
type ServerConfig struct {
	StaticPrivate   []byte
	NetworkID       uint8
	ShortID         [veil.ShortIDSize]byte
	SNIPolicy       veil.SNIServerPolicy
	AllowedSNIs     []string
	LocalRouterInfo []byte
	Replay          *veil.ReplayRing
	Clock           func() time.Time
}

// ClientHandshakeState tracks one in-flight VQUIC client handshake.
type ClientHandshakeState struct {
	dcid            [ConnIDLen]byte
	scid            [ConnIDLen]byte
	eph             *ecdh.PrivateKey
	authKey         [32]byte
	localRouterInfo []byte
	transcript      hash.Hash
	serverInit      *PacketCipher
}

// LocalSCID returns the client's 8-byte source connection ID echoed as DCID by the server.
func (c *ClientHandshakeState) LocalSCID() [ConnIDLen]byte {
	if c == nil {
		return [ConnIDLen]byte{}
	}
	return c.scid
}

// ServerHandshakeState tracks one in-flight VQUIC server handshake.
type ServerHandshakeState struct {
	ClientDCID      [ConnIDLen]byte
	ClientSCID      [ConnIDLen]byte
	ServerSCID      [ConnIDLen]byte
	SNI             string
	ClientHS        *PacketCipher
	Client1RTT      *PacketCipher
	Server1RTT      *PacketCipher
	clientHSSecret  [32]byte
	serverFinHash   [32]byte
	localRouterInfo []byte
}

// Wipe clears sensitive handshake keys.
func (c *ClientHandshakeState) Wipe() {
	if c == nil {
		return
	}
	clear(c.authKey[:])
	if c.serverInit != nil {
		c.serverInit.Wipe()
		c.serverInit = nil
	}
	c.eph = nil
	c.transcript = nil
}

// Wipe clears sensitive handshake keys.
func (s *ServerHandshakeState) Wipe() {
	if s == nil {
		return
	}
	clear(s.clientHSSecret[:])
	clear(s.serverFinHash[:])
	if s.ClientHS != nil {
		s.ClientHS.Wipe()
		s.ClientHS = nil
	}
}

// minimalQUICTransportParams encodes minimal valid RFC 9000 Section 18 transport
// parameters (max_idle_timeout=30000ms, max_udp_payload_size=1452, initial_max_data=1MiB).
func minimalQUICTransportParams(scid []byte) []byte {
	var p []byte
	p = appendTPVarInt(p, 0x01, 30_000)  // max_idle_timeout
	p = appendTPVarInt(p, 0x03, 1452)    // max_udp_payload_size
	p = appendTPVarInt(p, 0x04, 1<<20)   // initial_max_data
	p = appendTPVarInt(p, 0x05, 256<<10) // initial_max_stream_data_bidi_local
	p = appendTPVarInt(p, 0x06, 256<<10) // initial_max_stream_data_bidi_remote
	p = appendTPVarInt(p, 0x08, 100)     // initial_max_streams_bidi
	p = appendTPBytes(p, 0x0f, scid)     // initial_source_connection_id
	return p
}

func appendTPVarInt(dst []byte, id, val uint64) []byte {
	encoded := AppendVarInt(nil, val)
	return appendTPBytes(dst, id, encoded)
}

func appendTPBytes(dst []byte, id uint64, val []byte) []byte {
	dst = AppendVarInt(dst, id)
	dst = AppendVarInt(dst, uint64(len(val)))
	return append(dst, val...)
}

// BuildClientInitial constructs an RFC 9000/9001 QUIC v1 Initial datagram
// (>= 1200 bytes) hiding the 32-byte REALITY-inspired auth token in
// ClientHello.random while keeping legacy_session_id empty per RFC 9001 Section 8.4.
func BuildClientInitial(cfg ClientConfig) (*ClientHandshakeState, []byte, error) {
	if len(cfg.ServerStaticPublic) != 32 || len(cfg.LocalRouterInfo) == 0 {
		return nil, nil, ErrHandshake
	}
	serverStatic, err := ecdh.X25519().NewPublicKey(cfg.ServerStaticPublic)
	if err != nil {
		return nil, nil, err
	}
	clientEph, err := veil.GenerateX25519Key()
	if err != nil {
		return nil, nil, err
	}
	var dcid [ConnIDLen]byte
	var scid [ConnIDLen]byte
	if _, err = rand.Read(dcid[:]); err != nil {
		return nil, nil, err
	}
	if _, err = rand.Read(scid[:]); err != nil {
		return nil, nil, err
	}
	sni := cmp.Or(strings.ToLower(strings.TrimSpace(cfg.SNI)), "fonts.gstatic.com")
	now := clockNow(cfg.Clock)
	aad := make([]byte, len(dcid)+len(sni))
	copy(aad, dcid[:])
	copy(aad[len(dcid):], sni)

	claims := veil.AuthClaims{
		Version:   veil.ProtocolVersion,
		Flags:     veil.AuthFlagFastPath,
		NetworkID: cfg.NetworkID,
		Mode:      2,
		Timestamp: uint32(now.Unix()),
		ShortID:   cfg.ShortID,
	}
	authToken, authKey, err := veil.SealAuthToken(clientEph, serverStatic, dcid[:], aad, veil.LabelVQUICAuth, claims)
	if err != nil {
		return nil, nil, err
	}

	var clientPub [32]byte
	copy(clientPub[:], clientEph.PublicKey().Bytes())
	chMsg, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:                 sni,
		ALPN:                []string{"h3"},
		Random:              authToken, // RFC 9001: 32B auth carrier in ClientHello.random
		LegacySessionID:     nil,       // RFC 9001 Section 8.4: MUST be empty in QUIC
		KeyShareX25519:      clientPub,
		QUICTransportParams: minimalQUICTransportParams(scid[:]),
	})
	if err != nil {
		clear(authKey[:])
		return nil, nil, err
	}

	clientInit, serverInit, err := DeriveInitialCiphers(dcid[:])
	if err != nil {
		clear(authKey[:])
		return nil, nil, err
	}
	defer clientInit.Wipe()

	cryptoPayload := AppendCryptoFrame(nil, 0, chMsg)
	datagram, err := BuildLongHeaderPacket(PacketTypeInitial, dcid[:], scid[:], nil, 0, cryptoPayload, clientInit, MinInitialBytes)
	if err != nil {
		clear(authKey[:])
		serverInit.Wipe()
		return nil, nil, err
	}

	transcript := sha256.New()
	_, _ = transcript.Write(chMsg)
	state := &ClientHandshakeState{
		dcid:            dcid,
		scid:            scid,
		eph:             clientEph,
		authKey:         authKey,
		localRouterInfo: append([]byte(nil), cfg.LocalRouterInfo...),
		transcript:      transcript,
		serverInit:      serverInit,
	}
	return state, datagram, nil
}

// ProbeClientInitial decodes and parses an RFC 9000/9001 QUIC v1 Initial
// datagram without authenticating against a specific server key. Shared-port
// UDP multiplexers use this to parse an incoming QUIC Initial once before
// matching against registered VQUIC routes across multiple network IDs.
func ProbeClientInitial(datagram []byte) (dcid, scid [ConnIDLen]byte, parsed veil.ParsedClientHello, ok bool) {
	pktType, version, rawDCID, rawSCID, hdrOK := PeekLongHeader(datagram)
	if !hdrOK || version != QUICVersion1 || pktType != PacketTypeInitial {
		return dcid, scid, parsed, false
	}
	if len(rawDCID) != ConnIDLen || len(rawSCID) != ConnIDLen || len(datagram) < MinInitialBytes {
		return dcid, scid, parsed, false
	}
	clientInit, serverInit, err := DeriveInitialCiphers(rawDCID)
	if err != nil {
		return dcid, scid, parsed, false
	}
	defer clientInit.Wipe()
	defer serverInit.Wipe()

	_, _, _, _, plain, _, openErr := OpenLongHeaderPacket(datagram, clientInit)
	if openErr != nil {
		return dcid, scid, parsed, false
	}
	chMsg, extractErr := ExtractCryptoData(plain)
	if extractErr != nil {
		return dcid, scid, parsed, false
	}
	parsedCH, parseErr := veil.ParseClientHello(chMsg)
	if parseErr != nil || len(parsedCH.LegacySessionID) != 0 || !parsedCH.SupportsTLS13 || !parsedCH.HasKeyShareX25519 {
		return dcid, scid, parsed, false
	}
	copy(dcid[:], rawDCID)
	copy(scid[:], rawSCID)
	return dcid, scid, parsedCH, true
}

// AcceptClientInitial authenticates an incoming QUIC v1 Initial datagram.
// On any authentication, RFC 9001 compliance, clock-skew, or replay failure it
// returns ErrFallbackProbe (with any parsed SNI) so the UDP manager forwards
// the unmodified datagram to the configured fallback server.
func AcceptClientInitial(datagram []byte, cfg ServerConfig) (state *ServerHandshakeState, serverFlight []byte, parsedSNI string, err error) {
	if len(cfg.StaticPrivate) != 32 || len(cfg.LocalRouterInfo) == 0 {
		return nil, nil, "", ErrHandshake
	}
	pktType, version, dcid, scid, ok := PeekLongHeader(datagram)
	validHeader := ok && version == QUICVersion1 && pktType == PacketTypeInitial
	validCIDs := len(dcid) == ConnIDLen && len(scid) == ConnIDLen
	if !validHeader || !validCIDs || len(datagram) < MinInitialBytes {
		return nil, nil, "", ErrFallbackProbe
	}
	clientInit, serverInit, err := DeriveInitialCiphers(dcid)
	if err != nil {
		return nil, nil, "", ErrFallbackProbe
	}
	defer clientInit.Wipe()
	defer serverInit.Wipe()

	_, _, _, _, plain, _, openErr := OpenLongHeaderPacket(datagram, clientInit)
	if openErr != nil {
		return nil, nil, "", ErrFallbackProbe
	}
	chMsg, extractErr := ExtractCryptoData(plain)
	if extractErr != nil {
		return nil, nil, "", ErrFallbackProbe
	}
	parsedCH, parseErr := veil.ParseClientHello(chMsg)
	if parseErr != nil {
		return nil, nil, "", ErrFallbackProbe
	}
	parsedSNI = parsedCH.SNI

	// RFC 9001 Section 8.4: QUIC MUST carry empty legacy_session_id.
	if len(parsedCH.LegacySessionID) != 0 || !parsedCH.SupportsTLS13 || !parsedCH.HasKeyShareX25519 {
		return nil, nil, parsedSNI, ErrFallbackProbe
	}
	policy := effectiveServerSNIPolicy(cfg)
	if !policy.AllowsHost(parsedCH.SNI, veil.TransportVQUIC) {
		return nil, nil, parsedSNI, ErrFallbackProbe
	}

	serverStatic, err := ecdh.X25519().NewPrivateKey(cfg.StaticPrivate)
	if err != nil {
		return nil, nil, parsedSNI, ErrHandshake
	}
	aad := make([]byte, len(dcid)+len(parsedCH.SNI))
	copy(aad, dcid)
	copy(aad[len(dcid):], parsedCH.SNI)
	now := clockNow(cfg.Clock)

	claims, authKey, authErr := veil.OpenAuthToken(serverStatic, parsedCH.KeyShareX25519[:], dcid, aad, veil.LabelVQUICAuth, parsedCH.Random)
	if authErr != nil {
		return nil, nil, parsedSNI, ErrFallbackProbe
	}
	defer clear(authKey[:])
	if err := veil.ValidateAuthClaims(claims, cfg.NetworkID, cfg.ShortID, now); err != nil {
		return nil, nil, parsedSNI, ErrFallbackProbe
	}
	if cfg.Replay != nil && !cfg.Replay.CheckAndRecord(veil.ReplayDigest(parsedCH.KeyShareX25519[:], parsedCH.Random), now) {
		return nil, nil, parsedSNI, ErrFallbackProbe
	}

	return buildServerFlight(dcid, scid, chMsg, parsedCH, authKey, serverInit, cfg.LocalRouterInfo, now)
}

func buildServerFlight(clientDCID, clientSCID, chMsg []byte, parsedCH veil.ParsedClientHello, authKey [32]byte, serverInit *PacketCipher, localRI []byte, now time.Time) (*ServerHandshakeState, []byte, string, error) {
	serverEph, err := veil.GenerateX25519Key()
	if err != nil {
		return nil, nil, parsedCH.SNI, err
	}
	clientEphPub, err := ecdh.X25519().NewPublicKey(parsedCH.KeyShareX25519[:])
	if err != nil {
		return nil, nil, parsedCH.SNI, ErrHandshake
	}
	tlsShared, err := serverEph.ECDH(clientEphPub)
	if err != nil {
		return nil, nil, parsedCH.SNI, ErrHandshake
	}
	defer clear(tlsShared)

	var serverRandom [32]byte
	var serverSCID [ConnIDLen]byte
	_, _ = rand.Read(serverRandom[:])
	_, _ = rand.Read(serverSCID[:])
	var serverEphBytes [32]byte
	copy(serverEphBytes[:], serverEph.PublicKey().Bytes())

	cipherSuite := selectVQUICCipherSuite(parsedCH)
	if cipherSuite == 0 {
		return nil, nil, parsedCH.SNI, ErrFallbackProbe
	}
	shMsg := veil.BuildServerHello(serverRandom, nil, cipherSuite, serverEphBytes)
	transcript := sha256.New()
	_, _ = transcript.Write(chMsg)
	_, _ = transcript.Write(shMsg)
	var helloHash [32]byte
	copy(helloHash[:], transcript.Sum(nil))

	hsSecret, clientHS, serverHS, err := veil.DeriveHandshakeSecrets(tlsShared, helloHash)
	if err != nil {
		return nil, nil, parsedCH.SNI, err
	}
	defer clear(hsSecret[:])
	defer clear(serverHS[:])

	serverHSCipher, err := NewPacketCipher(cipherSuite, serverHS, false)
	if err != nil {
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}
	defer serverHSCipher.Wipe()
	clientHSCipher, err := NewPacketCipher(cipherSuite, clientHS, false)
	if err != nil {
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}

	eeMsg := veil.BuildEncryptedExtensions("h3", minimalQUICTransportParams(serverSCID[:]))
	certPub, certPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		clientHSCipher.Wipe()
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}
	defer clear(certPriv)
	// Keep single-datagram coalesced Initial+Handshake compact while retaining real DER cert binding.
	certMsg, err := veil.BuildBoundCertificate(parsedCH.SNI, authKey, certPub, certPriv, 650, now)
	if err != nil {
		clientHSCipher.Wipe()
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}
	_, _ = transcript.Write(eeMsg)
	_, _ = transcript.Write(certMsg)
	var cvHash [32]byte
	copy(cvHash[:], transcript.Sum(nil))
	cvMsg := veil.BuildCertificateVerify(certPriv, cvHash)
	_, _ = transcript.Write(cvMsg)
	var finHash [32]byte
	copy(finHash[:], transcript.Sum(nil))
	serverVerify, err := veil.ComputeFinished(serverHS, finHash)
	if err != nil {
		clientHSCipher.Wipe()
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}
	finMsg := veil.BuildFinished(serverVerify)
	_, _ = transcript.Write(finMsg)
	var serverFinHash [32]byte
	copy(serverFinHash[:], transcript.Sum(nil))

	clientApp, serverApp, err := veil.DeriveAppSecrets(hsSecret, serverFinHash)
	if err != nil {
		clientHSCipher.Wipe()
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}
	defer clear(clientApp[:])
	defer clear(serverApp[:])

	client1RTT, err := NewPacketCipher(cipherSuite, clientApp, false)
	if err != nil {
		clientHSCipher.Wipe()
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}
	server1RTT, err := NewPacketCipher(cipherSuite, serverApp, false)
	if err != nil {
		client1RTT.Wipe()
		clientHSCipher.Wipe()
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}

	initPkt, err := BuildLongHeaderPacket(PacketTypeInitial, clientSCID, serverSCID[:], nil, 0, AppendCryptoFrame(nil, 0, shMsg), serverInit, 0)
	if err != nil {
		client1RTT.Wipe()
		server1RTT.Wipe()
		clientHSCipher.Wipe()
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}
	hsCrypto := make([]byte, 0, len(eeMsg)+len(certMsg)+len(cvMsg)+len(finMsg))
	hsCrypto = append(hsCrypto, eeMsg...)
	hsCrypto = append(hsCrypto, certMsg...)
	hsCrypto = append(hsCrypto, cvMsg...)
	hsCrypto = append(hsCrypto, finMsg...)
	hsPkt, err := BuildLongHeaderPacket(PacketTypeHandshake, clientSCID, serverSCID[:], nil, 0, AppendCryptoFrame(nil, 0, hsCrypto), serverHSCipher, 0)
	if err != nil {
		client1RTT.Wipe()
		server1RTT.Wipe()
		clientHSCipher.Wipe()
		clear(clientHS[:])
		return nil, nil, parsedCH.SNI, err
	}

	coalesced := make([]byte, 0, len(initPkt)+len(hsPkt))
	coalesced = append(coalesced, initPkt...)
	coalesced = append(coalesced, hsPkt...)

	var dcidArr [ConnIDLen]byte
	var clientSCIDArr [ConnIDLen]byte
	copy(dcidArr[:], clientDCID)
	copy(clientSCIDArr[:], clientSCID)
	state := &ServerHandshakeState{
		ClientDCID:      dcidArr,
		ClientSCID:      clientSCIDArr,
		ServerSCID:      serverSCID,
		SNI:             parsedCH.SNI,
		ClientHS:        clientHSCipher,
		Client1RTT:      client1RTT,
		Server1RTT:      server1RTT,
		clientHSSecret:  clientHS,
		serverFinHash:   serverFinHash,
		localRouterInfo: append([]byte(nil), localRI...),
	}
	return state, coalesced, parsedCH.SNI, nil
}

// ProcessServerFlight validates the server's coalesced Initial+Handshake datagram
// and produces the client's coalesced Handshake(Finished) + 1-RTT(RouterInfo) datagram.
func (c *ClientHandshakeState) ProcessServerFlight(datagram []byte) (clientFinishedDatagram []byte, client1RTT, server1RTT *PacketCipher, peerDCID [ConnIDLen]byte, err error) {
	if c == nil || c.serverInit == nil || c.eph == nil || c.transcript == nil {
		return nil, nil, nil, peerDCID, ErrHandshake
	}
	pktType, dcid, scid, _, initPlain, consumed, err := OpenLongHeaderPacket(datagram, c.serverInit)
	if err != nil || pktType != PacketTypeInitial || len(dcid) != ConnIDLen || len(scid) != ConnIDLen || subtle.ConstantTimeCompare(dcid, c.scid[:]) != 1 {
		return nil, nil, nil, peerDCID, ErrHandshake
	}
	copy(peerDCID[:], scid)

	shMsg, err := ExtractCryptoData(initPlain)
	if err != nil {
		return nil, nil, nil, peerDCID, ErrHandshake
	}
	parsedSH, err := veil.ParseServerHello(shMsg)
	validSuite := parsedSH.CipherSuite == veil.CipherSuiteAES128GCM || parsedSH.CipherSuite == veil.CipherSuiteChaCha20Poly1305
	if err != nil || !parsedSH.SelectedTLS13 || !parsedSH.HasKeyShare || !validSuite {
		return nil, nil, nil, peerDCID, ErrHandshake
	}
	_, _ = c.transcript.Write(shMsg)

	serverEphPub, err := ecdh.X25519().NewPublicKey(parsedSH.KeyShareX25519[:])
	if err != nil {
		return nil, nil, nil, peerDCID, ErrHandshake
	}
	tlsShared, err := c.eph.ECDH(serverEphPub)
	if err != nil {
		return nil, nil, nil, peerDCID, ErrHandshake
	}
	defer clear(tlsShared)

	var helloHash [32]byte
	copy(helloHash[:], c.transcript.Sum(nil))
	hsSecret, clientHS, serverHS, err := veil.DeriveHandshakeSecrets(tlsShared, helloHash)
	if err != nil {
		return nil, nil, nil, peerDCID, err
	}
	defer clear(hsSecret[:])
	defer clear(clientHS[:])
	defer clear(serverHS[:])

	serverHSCipher, err := NewPacketCipher(parsedSH.CipherSuite, serverHS, false)
	if err != nil {
		return nil, nil, nil, peerDCID, err
	}
	defer serverHSCipher.Wipe()
	clientHSCipher, err := NewPacketCipher(parsedSH.CipherSuite, clientHS, false)
	if err != nil {
		return nil, nil, nil, peerDCID, err
	}
	defer clientHSCipher.Wipe()

	hsType, _, _, _, hsPlain, _, err := OpenLongHeaderPacket(datagram[consumed:], serverHSCipher)
	if err != nil || hsType != PacketTypeHandshake {
		return nil, nil, nil, peerDCID, ErrHandshake
	}
	hsCrypto, err := ExtractCryptoData(hsPlain)
	if err != nil {
		return nil, nil, nil, peerDCID, ErrHandshake
	}
	if err = verifyQUICServerHandshakeFlight(hsCrypto, serverHS, c.authKey, c.transcript); err != nil {
		return nil, nil, nil, peerDCID, err
	}

	var serverFinHash [32]byte
	copy(serverFinHash[:], c.transcript.Sum(nil))
	clientApp, serverApp, err := veil.DeriveAppSecrets(hsSecret, serverFinHash)
	if err != nil {
		return nil, nil, nil, peerDCID, err
	}
	defer clear(clientApp[:])
	defer clear(serverApp[:])

	client1RTT, err = NewPacketCipher(parsedSH.CipherSuite, clientApp, false)
	if err != nil {
		return nil, nil, nil, peerDCID, err
	}
	server1RTT, err = NewPacketCipher(parsedSH.CipherSuite, serverApp, false)
	if err != nil {
		client1RTT.Wipe()
		return nil, nil, nil, peerDCID, err
	}

	clientVerify, err := veil.ComputeFinished(clientHS, serverFinHash)
	if err != nil {
		client1RTT.Wipe()
		server1RTT.Wipe()
		return nil, nil, nil, peerDCID, err
	}
	finPkt, err := BuildLongHeaderPacket(PacketTypeHandshake, peerDCID[:], c.scid[:], nil, 0, AppendCryptoFrame(nil, 0, veil.BuildFinished(clientVerify)), clientHSCipher, 0)
	if err != nil {
		client1RTT.Wipe()
		server1RTT.Wipe()
		return nil, nil, nil, peerDCID, err
	}
	riPkt, err := BuildShortHeaderPacket(peerDCID, 0, false, AppendRouterInfoFrame(nil, c.localRouterInfo), client1RTT)
	if err != nil {
		client1RTT.Wipe()
		server1RTT.Wipe()
		return nil, nil, nil, peerDCID, err
	}
	out := make([]byte, 0, len(finPkt)+len(riPkt))
	out = append(out, finPkt...)
	out = append(out, riPkt...)
	return out, client1RTT, server1RTT, peerDCID, nil
}

// ProcessClientFinished verifies the client's Handshake(Finished) + 1-RTT(RouterInfo)
// datagram and produces the server's 1-RTT(RouterInfo + ACK) response packet.
func (s *ServerHandshakeState) ProcessClientFinished(datagram []byte) (server1RTTReply, clientRouterInfo []byte, err error) {
	if s == nil || s.ClientHS == nil || s.Client1RTT == nil || s.Server1RTT == nil {
		return nil, nil, ErrHandshake
	}
	pktType, dcid, _, _, hsPlain, consumed, err := OpenLongHeaderPacket(datagram, s.ClientHS)
	if err != nil || pktType != PacketTypeHandshake || len(dcid) != ConnIDLen {
		return nil, nil, ErrHandshake
	}
	var gotDCID [ConnIDLen]byte
	copy(gotDCID[:], dcid)
	if gotDCID != s.ServerSCID {
		return nil, nil, ErrHandshake
	}
	finCrypto, err := ExtractCryptoData(hsPlain)
	if err != nil {
		return nil, nil, ErrHandshake
	}
	wantFin, err := veil.ComputeFinished(s.clientHSSecret, s.serverFinHash)
	if err != nil {
		return nil, nil, err
	}
	gotFin, err := veil.ParseFinished(finCrypto)
	if err != nil || subtle.ConstantTimeCompare(gotFin[:], wantFin[:]) != 1 {
		return nil, nil, ErrHandshake
	}

	_, pn, _, appPlain, err := OpenShortHeaderPacket(datagram[consumed:], s.Client1RTT, func(bool) *PacketCipher { return s.Client1RTT }, 0)
	if err != nil {
		return nil, nil, err
	}
	frames, err := ParseFrames(appPlain)
	if err != nil || len(frames.RouterInfos) == 0 {
		return nil, nil, ErrHandshake
	}
	replyPayload := AppendACKSingle(nil, pn, 0)
	replyPayload = AppendRouterInfoFrame(replyPayload, s.localRouterInfo)
	replyPkt, err := BuildShortHeaderPacket(s.ClientSCID, 0, false, replyPayload, s.Server1RTT)
	if err != nil {
		return nil, nil, err
	}
	return replyPkt, frames.RouterInfos[0], nil
}

func selectVQUICCipherSuite(ch veil.ParsedClientHello) uint16 {
	preferAES := runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"
	if preferAES && ch.SupportsAES128GCM {
		return veil.CipherSuiteAES128GCM
	}
	if ch.SupportsChaCha20 {
		return veil.CipherSuiteChaCha20Poly1305
	}
	if ch.SupportsAES128GCM {
		return veil.CipherSuiteAES128GCM
	}
	return 0
}

func verifyQUICServerHandshakeFlight(stream []byte, serverHS [32]byte, authKey [32]byte, transcript hash.Hash) error {
	var gotEE, gotCert, gotCV, gotFin bool
	var certPub ed25519.PublicKey
	for len(stream) > 0 {
		msgType, raw, rest, ok, err := veil.NextHandshakeMessage(stream)
		if err != nil || !ok {
			return ErrHandshake
		}
		stream = rest
		switch msgType {
		case veil.TLSHandshakeEncryptedExtensions:
			if gotEE {
				return ErrHandshake
			}
			gotEE = true
			_, _ = transcript.Write(raw)
		case veil.TLSHandshakeCertificate:
			if !gotEE || gotCert {
				return ErrHandshake
			}
			pub, certErr := veil.VerifyBoundCertificate(raw, authKey)
			if certErr != nil {
				return certErr
			}
			certPub = pub
			gotCert = true
			_, _ = transcript.Write(raw)
		case veil.TLSHandshakeCertificateVerify:
			if !gotCert || gotCV {
				return ErrHandshake
			}
			var cvHash [32]byte
			copy(cvHash[:], transcript.Sum(nil))
			if err := veil.VerifyCertificateVerify(raw, certPub, cvHash); err != nil {
				return err
			}
			gotCV = true
			_, _ = transcript.Write(raw)
		case veil.TLSHandshakeFinished:
			if !gotCV || gotFin {
				return ErrHandshake
			}
			var finHash [32]byte
			copy(finHash[:], transcript.Sum(nil))
			wantFin, finErr := veil.ComputeFinished(serverHS, finHash)
			if finErr != nil {
				return finErr
			}
			gotVerify, finErr := veil.ParseFinished(raw)
			if finErr != nil || subtle.ConstantTimeCompare(gotVerify[:], wantFin[:]) != 1 {
				return ErrHandshake
			}
			gotFin = true
			_, _ = transcript.Write(raw)
		default:
			return ErrHandshake
		}
	}
	if !gotFin {
		return ErrHandshake
	}
	return nil
}

func effectiveServerSNIPolicy(cfg ServerConfig) veil.SNIServerPolicy {
	policy := cfg.SNIPolicy
	if len(cfg.AllowedSNIs) > 0 && len(policy.CustomSNIs) == 0 {
		policy.CustomSNIs = cfg.AllowedSNIs
	}
	return policy
}

func clockNow(clock func() time.Time) time.Time {
	if clock != nil {
		return clock().UTC()
	}
	return time.Now().UTC()
}
