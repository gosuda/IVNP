package vquic

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"net/netip"
	"strings"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const (
	maxClientCandidateInitials     = 3
	maxClientCandidateHandshakes   = 4
	maxServerFlightDatagramBytes   = 2048
	maxClientFinishedDatagramBytes = 4096
	// Reserve worst-case coalesced framing overhead inside a 4096-byte UDP
	// datagram: ClientFinished (~82B) + 1-RTT header/tag/frame headers + max
	// 256B ClientAuth signature (~289B) = 371B, leaving 3725B -> 3700B cap so
	// oversized LocalRouterInfo fails closed up front before spending an RTT.
	maxHandshakeRouterInfoBytes = 3700

	vquicHandshakePadPlainCeiling = 1200
	vquicHandshakePadWireCeiling  = 1229
	vquicHandshakeMaxPad          = 320
)

// ClientTicketVerifier authenticates a server-issued RICacheTicket and verifies
// client Proof-of-Possession before checking freshness, admission generation,
// or server RI cache membership. Returning sendAck=true tells the transport to
// reply with FrameRouterInfoAck instead of full FrameRouterInfo.
type ClientTicketVerifier func(
	expectedServerRIHash [32]byte,
	ticketBytes, clientSig []byte,
	buildPreimage func(clientRISHA256 [32]byte) ([veil.ClientAuthPreimageSize]byte, error),
) (sendAck bool, err error)

// ClientConfig configures the initiator side of a VQUIC QUIC v1 handshake.
type ClientConfig struct {
	ServerStaticPublic   []byte
	SNI                  string
	LocalRouterInfo      []byte
	RICacheTicket        []byte
	TicketClientRISHA256 [32]byte
	ExpectedServerRIHash [32]byte
	SignClientAuth       veil.ClientAuthSigner
	Clock                func() time.Time
	// KeyShareMLKEM768 optionally overrides the 1184-byte ML-KEM-768 encapsulation key.
	KeyShareMLKEM768 []byte
	ServerRouterHash [32]byte
	AuthDomain       [32]byte
	ShortID          [veil.ShortIDSize]byte
	NetworkID        uint8
	HasAuthDomain    bool
	// UseNonZeroSCID emits an 8-byte client SCID instead of Chrome's 0-byte SCID.
	// Used only when multiple VQUIC routes share one local UDP port to the same remote endpoint.
	UseNonZeroSCID bool
	// DeterministicChrome pins GREASE, ML-KEM, and transport parameter ordering for golden tests.
	DeterministicChrome bool
	// DisableHybridPQ suppresses AuthFlagHybridMLKEM768 so the server negotiates X25519 (compatibility testing).
	DisableHybridPQ bool
	// PreferChaCha20 forces AuthFlagPreferChaCha20 so responders prefer ChaCha20-Poly1305.
	PreferChaCha20 bool
	// RequestObservedAddr sets veil.AuthFlagVQUICNAT so servers include
	// FrameObservedAddr in their encrypted 1-RTT handshake reply.
	RequestObservedAddr bool
	// OfferPeerTestHelper sets veil.AuthFlagVQUICPeerTestHelper advertising that
	// this client is a transit-enabled non-outbound-only Peer Test helper.
	OfferPeerTestHelper bool
	// RequestDatagram sets veil.AuthFlagVQUICDatagram advertising support for
	// RFC 9221 FrameDatagram (0x30/0x31) unreliable delivery.
	RequestDatagram bool
	// PadSmallPackets appends bounded random FramePadding (0x00) to the
	// client's 1-RTT RouterInfo/ClientAuth handshake packet when within the
	// 1229-byte IPv6-safe UDP ceiling.
	PadSmallPackets bool
	// SupportRICache sets veil.AuthFlagRouterInfoCache advertising support for
	// post-install FrameNewRICacheTicket frames.
	SupportRICache bool
}

// ServerConfig configures the responder side of a VQUIC QUIC v1 handshake.
type ServerConfig struct {
	StaticPrivate   []byte
	SNIPolicy       veil.SNIServerPolicy
	AllowedSNIs     []string
	FallbackAddr    string
	LocalRouterInfo []byte
	Replay          *veil.ReplayRing
	OriginProfile   *veil.OriginProfileCache
	Clock           func() time.Time
	LocalRouterHash [32]byte
	AuthDomain      [32]byte
	ShortID         [veil.ShortIDSize]byte
	NetworkID       uint8
	HasAuthDomain   bool
	ForceServerPQ   bool
	PreferChaCha20  bool
	PadSmallPackets bool
}

type vquicCandidateInitial struct {
	shMsg    []byte
	parsedSH veil.ParsedServerHello
	shHash   [32]byte
	peerDCID [ConnIDLen]byte
}

// ClientHandshakeState tracks one in-flight VQUIC client handshake, supporting
// both single coalesced [Initial||Handshake] flights and split 2-datagram
// X25519MLKEM768 server flights across reordering, duplicates, and spoofed UDP packets.
type ClientHandshakeState struct {
	eph                   *ecdh.PrivateKey
	mlkemDK               *mlkem.DecapsulationKey768
	serverInit            *PacketCipher
	signClientAuth        veil.ClientAuthSigner
	localRouterInfo       []byte
	riCacheTicket         []byte
	clientHello           []byte
	candidateInitials     []vquicCandidateInitial
	candidateHandshakes   [][]byte
	dcid                  [ConnIDLen]byte
	scid                  [ConnIDLen]byte
	authKey               [32]byte
	serverStaticPub       [32]byte
	serverRouterHash      [32]byte
	ticketClientRISHA256  [32]byte
	expectedServerRIHash  [32]byte
	negotiatedGroup       uint16
	negotiatedCipherSuite uint16
	networkID             uint8
	scidLen               uint8
	offerHybridPQ         bool
	padSmallPackets       bool
	usedTicket            bool
	completed             bool
}

// NegotiatedGroup returns the TLS 1.3 key_share group negotiated during the handshake.
func (c *ClientHandshakeState) NegotiatedGroup() uint16 {
	if c == nil {
		return 0
	}
	return c.negotiatedGroup
}

// NegotiatedCipherSuite returns the TLS 1.3 cipher suite negotiated during the handshake.
func (c *ClientHandshakeState) NegotiatedCipherSuite() uint16 {
	if c == nil {
		return 0
	}
	return c.negotiatedCipherSuite
}

// LocalSCID returns the client's 8-byte source connection ID (zero array when SCID length is 0).
func (c *ClientHandshakeState) LocalSCID() [ConnIDLen]byte {
	if c == nil {
		return [ConnIDLen]byte{}
	}
	return c.scid
}

// LocalSCIDLen returns the wire byte length of the client's source connection ID
// (0 for Chrome-aligned connections, ConnIDLen when UseNonZeroSCID is set).
func (c *ClientHandshakeState) LocalSCIDLen() int {
	if c == nil {
		return 0
	}
	return int(c.scidLen)
}

// LocalSCIDBytes returns the client's wire source connection ID slice (empty when SCID length is 0).
func (c *ClientHandshakeState) LocalSCIDBytes() []byte {
	if c == nil || c.scidLen == 0 {
		return nil
	}
	return c.scid[:c.scidLen]
}

// ServerHandshakeState tracks one in-flight VQUIC server handshake.
type ServerHandshakeState struct {
	SNI                          string
	ClientHS                     *PacketCipher
	Client1RTT                   *PacketCipher
	Server1RTT                   *PacketCipher
	localRouterInfo              []byte
	ClientDCID                   [ConnIDLen]byte
	ClientSCID                   [ConnIDLen]byte
	ServerSCID                   [ConnIDLen]byte
	clientHSSecret               [32]byte
	serverFinHash                [32]byte
	exporterMaster               [32]byte
	serverStaticPub              [32]byte
	localRouterHash              [32]byte
	NegotiatedGroup              uint16
	NegotiatedCipherSuite        uint16
	networkID                    uint8
	ClientSCIDLen                uint8
	ClientSupportsNATControl     bool
	ClientSupportsPeerTestHelper bool
	ClientSupportsDatagram       bool
	ClientSupportsRICache        bool
	DatagramNegotiated           bool
	padSmallPackets              bool
}

// Wipe clears sensitive handshake keys.
func (c *ClientHandshakeState) Wipe() {
	if c == nil {
		return
	}
	clear(c.authKey[:])
	clear(c.serverStaticPub[:])
	clear(c.serverRouterHash[:])
	if c.serverInit != nil {
		c.serverInit.Wipe()
		c.serverInit = nil
	}
	c.eph = nil
	c.mlkemDK = nil
	c.signClientAuth = nil
	clear(c.localRouterInfo)
	c.localRouterInfo = nil
	clear(c.riCacheTicket)
	c.riCacheTicket = nil
	clear(c.ticketClientRISHA256[:])
	clear(c.expectedServerRIHash[:])
	clear(c.clientHello)
	c.clientHello = nil
	for i := range c.candidateInitials {
		clear(c.candidateInitials[i].shMsg)
		clear(c.candidateInitials[i].shHash[:])
		c.candidateInitials[i] = vquicCandidateInitial{}
	}
	c.candidateInitials = nil
	for i := range c.candidateHandshakes {
		clear(c.candidateHandshakes[i])
		c.candidateHandshakes[i] = nil
	}
	c.candidateHandshakes = nil
}

// Wipe clears sensitive handshake keys.
func (s *ServerHandshakeState) Wipe() {
	if s == nil {
		return
	}
	clear(s.clientHSSecret[:])
	clear(s.serverFinHash[:])
	clear(s.exporterMaster[:])
	clear(s.serverStaticPub[:])
	clear(s.localRouterHash[:])
	if s.ClientHS != nil {
		s.ClientHS.Wipe()
		s.ClientHS = nil
	}
}

type quicTPItem struct {
	id  uint64
	val []byte
}

// chromeQUICTransportParams encodes the exact 13 RFC 9000 / RFC 9221 / RFC 9368
// QUIC transport parameters observed in Google Chrome 158 QUICHE Initial packets,
// shuffled per connection unless deterministic is true.
func chromeQUICTransportParams(scid []byte, deterministic bool) []byte {
	var versionInfo [12]byte
	binary.BigEndian.PutUint32(versionInfo[0:4], QUICVersion1)
	binary.BigEndian.PutUint32(versionInfo[4:8], chromeGREASEQUICVersion(deterministic))
	binary.BigEndian.PutUint32(versionInfo[8:12], QUICVersion1)

	greaseID, greaseVal := chromeGREASETransportParam(deterministic)
	items := []quicTPItem{
		{id: 0x01, val: AppendVarInt(nil, 30_000)},     // max_idle_timeout
		{id: 0x03, val: AppendVarInt(nil, 1472)},       // max_udp_payload_size
		{id: 0x04, val: AppendVarInt(nil, 15_728_640)}, // initial_max_data (15 MiB)
		{id: 0x05, val: AppendVarInt(nil, 6_291_456)},  // initial_max_stream_data_bidi_local (6 MiB)
		{id: 0x06, val: AppendVarInt(nil, 6_291_456)},  // initial_max_stream_data_bidi_remote (6 MiB)
		{id: 0x07, val: AppendVarInt(nil, 6_291_456)},  // initial_max_stream_data_uni (6 MiB)
		{id: 0x08, val: AppendVarInt(nil, 100)},        // initial_max_streams_bidi
		{id: 0x09, val: AppendVarInt(nil, 103)},        // initial_max_streams_uni
		{id: 0x0f, val: scid},                          // initial_source_connection_id
		{id: 0x11, val: versionInfo[:]},                // version_information (RFC 9368)
		{id: 0x20, val: AppendVarInt(nil, 65_536)},     // max_datagram_frame_size (RFC 9221)
		{id: 0x3128, val: []byte("ORIG")},              // Chrome Google QUIC ORIG tag
		{id: greaseID, val: greaseVal},                 // RFC 9000 Section 18.1 GREASE TP (27 + 31*N)
	}
	if !deterministic {
		shuffleQUICTPItems(items)
	}
	p := make([]byte, 0, 128)
	for _, item := range items {
		p = appendTPBytes(p, item.id, item.val)
	}
	return p
}

func chromeServerQUICTransportParams(origDCID, serverSCID []byte) []byte {
	p := make([]byte, 0, 96)
	p = appendTPBytes(p, 0x00, origDCID)    // original_destination_connection_id
	p = appendTPVarInt(p, 0x01, 30_000)     // max_idle_timeout
	p = appendTPVarInt(p, 0x03, 1472)       // max_udp_payload_size
	p = appendTPVarInt(p, 0x04, 15_728_640) // initial_max_data
	p = appendTPVarInt(p, 0x05, 6_291_456)  // initial_max_stream_data_bidi_local
	p = appendTPVarInt(p, 0x06, 6_291_456)  // initial_max_stream_data_bidi_remote
	p = appendTPVarInt(p, 0x07, 6_291_456)  // initial_max_stream_data_uni
	p = appendTPVarInt(p, 0x08, 100)        // initial_max_streams_bidi
	p = appendTPVarInt(p, 0x09, 103)        // initial_max_streams_uni
	p = appendTPBytes(p, 0x0f, serverSCID)  // initial_source_connection_id
	p = appendTPVarInt(p, 0x20, 65_536)     // max_datagram_frame_size
	return p
}

func chromeGREASEQUICVersion(deterministic bool) uint32 {
	if deterministic {
		return 0x1a2a3a4a
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	// RFC 9000 Section 15 reserved GREASE version: 0x?a?a?a?a.
	return uint32(b[0]&0xf0|0x0a)<<24 |
		uint32(b[1]&0xf0|0x0a)<<16 |
		uint32(b[2]&0xf0|0x0a)<<8 |
		uint32(b[3]&0xf0|0x0a)
}

func chromeGREASETransportParam(deterministic bool) (uint64, []byte) {
	if deterministic {
		return 27 + 31*1000, []byte{0x41, 0x42, 0x43, 0x44}
	}
	var b [13]byte
	_, _ = rand.Read(b[:])
	// Keep 27 + 31*N comfortably within 4-byte QUIC varint range (< 2^30).
	n := uint64(binary.BigEndian.Uint32(b[0:4]) % 30_000_000)
	id := 27 + 31*n
	valLen := 1 + int(b[4]%8)
	return id, append([]byte(nil), b[5:5+valLen]...)
}

func shuffleQUICTPItems(items []quicTPItem) {
	var r [16]byte
	_, _ = rand.Read(r[:])
	for i := len(items) - 1; i > 0; i-- {
		j := int(r[i%len(r)]) % (i + 1)
		items[i], items[j] = items[j], items[i]
	}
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

// BuildClientInitial constructs Chrome 158 QUICHE-aligned RFC 9000/9001 QUIC v1
// Initial datagrams (two exact 1250-byte UDP packets with 8-byte DCID and
// 0-byte SCID by default) hiding the 32-byte REALITY-inspired auth token in
// ClientHello.random while keeping legacy_session_id empty per RFC 9001 Section 8.4.
func BuildClientInitial(cfg ClientConfig) (*ClientHandshakeState, [][]byte, error) {
	if len(cfg.ServerStaticPublic) != 32 || cfg.SignClientAuth == nil || cfg.ServerRouterHash == ([32]byte{}) {
		return nil, nil, ErrHandshake
	}
	usedTicket := len(cfg.RICacheTicket) > 0
	if usedTicket {
		if len(cfg.RICacheTicket) != veil.RICacheTicketSize ||
			cfg.TicketClientRISHA256 == ([32]byte{}) ||
			cfg.ExpectedServerRIHash == ([32]byte{}) {
			return nil, nil, ErrHandshake
		}
	} else if len(cfg.LocalRouterInfo) == 0 || len(cfg.LocalRouterInfo) > maxHandshakeRouterInfoBytes {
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
	var scidLen uint8
	if _, err = rand.Read(dcid[:]); err != nil {
		return nil, nil, err
	}
	if cfg.UseNonZeroSCID {
		if _, err = rand.Read(scid[:]); err != nil {
			return nil, nil, err
		}
		scidLen = ConnIDLen
	}
	scidBytes := scid[:scidLen]

	sni := cmp.Or(strings.ToLower(strings.TrimSpace(cfg.SNI)), "fonts.gstatic.com")
	now := clockNow(cfg.Clock)
	aad := make([]byte, len(dcid)+len(sni))
	copy(aad, dcid[:])
	copy(aad[len(dcid):], sni)

	var mlkemDK *mlkem.DecapsulationKey768
	mlkemEK := cfg.KeyShareMLKEM768
	authFlags := veil.AuthFlagFastPath
	offerHybridPQ := false
	if !cfg.DisableHybridPQ && len(cfg.KeyShareMLKEM768) == 0 {
		mlkemDK, mlkemEK, err = veil.GenerateMLKEM768Key(cfg.DeterministicChrome)
		if err != nil {
			return nil, nil, err
		}
		authFlags |= veil.AuthFlagHybridMLKEM768
		offerHybridPQ = true
	}
	if cfg.RequestObservedAddr {
		authFlags |= veil.AuthFlagVQUICNAT
	}
	if cfg.OfferPeerTestHelper {
		authFlags |= veil.AuthFlagVQUICPeerTestHelper
	}
	if !veil.HasHardwareAES() || cfg.PreferChaCha20 {
		authFlags |= veil.AuthFlagPreferChaCha20
	}
	if cfg.RequestDatagram {
		authFlags |= veil.AuthFlagVQUICDatagram
	}
	if cfg.SupportRICache {
		authFlags |= veil.AuthFlagRouterInfoCache
	}

	claims := veil.AuthClaims{
		Version:   veil.ProtocolVersion,
		Flags:     authFlags,
		NetworkID: cfg.NetworkID,
		Mode:      2,
		Timestamp: uint32(now.Unix()),
		ShortID:   cfg.ShortID,
	}
	authSalt := dcid[:]
	var mixedSalt [32]byte
	if cfg.HasAuthDomain {
		veil.MixPartitionSalt(&mixedSalt, dcid[:], cfg.AuthDomain)
		defer clear(mixedSalt[:])
		authSalt = mixedSalt[:]
	}
	authToken, authKey, err := veil.SealAuthToken(clientEph, serverStatic, authSalt, aad, veil.LabelVQUICAuth, claims)
	if err != nil {
		return nil, nil, err
	}

	var clientPub [32]byte
	copy(clientPub[:], clientEph.PublicKey().Bytes())
	var grease uint16
	if cfg.DeterministicChrome {
		grease = 0x2a2a
	}
	chMsg, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:                 sni,
		ALPN:                []string{"h3"},
		Random:              authToken, // RFC 9001: 32B auth carrier in ClientHello.random
		LegacySessionID:     nil,       // RFC 9001 Section 8.4: MUST be empty in QUIC
		KeyShareX25519:      clientPub,
		KeyShareMLKEM768:    mlkemEK,
		QUICTransportParams: chromeQUICTransportParams(scidBytes, cfg.DeterministicChrome),
		GREASE:              grease,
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

	datagrams, err := buildChromeInitialPackets(dcid[:], scidBytes, chMsg, clientInit)
	if err != nil {
		clear(authKey[:])
		serverInit.Wipe()
		return nil, nil, err
	}

	var serverStaticPub [32]byte
	copy(serverStaticPub[:], cfg.ServerStaticPublic)
	var riTicketCopy []byte
	if usedTicket {
		riTicketCopy = append([]byte(nil), cfg.RICacheTicket...)
	}
	state := &ClientHandshakeState{
		dcid:                 dcid,
		scid:                 scid,
		scidLen:              scidLen,
		eph:                  clientEph,
		mlkemDK:              mlkemDK,
		offerHybridPQ:        offerHybridPQ,
		padSmallPackets:      cfg.PadSmallPackets,
		usedTicket:           usedTicket,
		authKey:              authKey,
		signClientAuth:       cfg.SignClientAuth,
		serverStaticPub:      serverStaticPub,
		serverRouterHash:     cfg.ServerRouterHash,
		ticketClientRISHA256: cfg.TicketClientRISHA256,
		expectedServerRIHash: cfg.ExpectedServerRIHash,
		networkID:            cfg.NetworkID,
		localRouterInfo:      append([]byte(nil), cfg.LocalRouterInfo...),
		riCacheTicket:        riTicketCopy,
		clientHello:          chMsg,
		serverInit:           serverInit,
	}
	return state, datagrams, nil
}

// buildChromeInitialPackets splits chMsg across ChromeInitialBytes (1250B)
// QUIC v1 Initial packets (PN 1, 2, ...), matching Chrome QUICHE's 2x 1250B
// Initial flight for post-quantum X25519MLKEM768 ClientHellos.
func buildChromeInitialPackets(dcid, scid, chMsg []byte, clientInit *PacketCipher) ([][]byte, error) {
	// Long header overhead for a 1250-byte Initial with 0-byte token and 2-byte pktLen/PN:
	// first(1) + ver(4) + dcidLen(1) + len(dcid) + scidLen(1) + len(scid) + tokLen(1) + pktLen(2) + pn(2).
	hdrLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + defaultPNLenBytes
	maxPlain := ChromeInitialBytes - hdrLen - AEADTagLen
	if maxPlain < 64 {
		return nil, ErrMalformedPacket
	}

	var packets [][]byte
	pn := uint64(1)
	for offset := 0; offset < len(chMsg); {
		frameHdrLen := 1 + VarIntLen(uint64(offset)) + 2 // worst-case 2-byte length varint
		maxChunk := maxPlain - frameHdrLen
		chunkLen := min(maxChunk, len(chMsg)-offset)
		cryptoPayload := AppendCryptoFrame(nil, uint64(offset), chMsg[offset:offset+chunkLen])
		pkt, err := BuildLongHeaderPacket(PacketTypeInitial, dcid, scid, nil, pn, cryptoPayload, clientInit, ChromeInitialBytes)
		if err != nil {
			return nil, err
		}
		packets = append(packets, pkt)
		offset += chunkLen
		pn++
	}
	return packets, nil
}

// ProbeClientInitial decodes and parses a single-datagram RFC 9000/9001 QUIC v1
// Initial datagram without authenticating against a specific server key.
// Multi-packet Chrome Initial flights should use InitialAssembler.
func ProbeClientInitial(datagram []byte) (dcid, scid [ConnIDLen]byte, parsed veil.ParsedClientHello, ok bool) {
	res := (*InitialAssembler)(nil).Push(netip.AddrPort{}, datagram, time.Time{})
	if res.Status != InitialAssemblyComplete {
		return dcid, scid, parsed, false
	}
	if len(res.Parsed.LegacySessionID) != 0 || !res.Parsed.SupportsTLS13 || !res.Parsed.HasKeyShareX25519 {
		return dcid, scid, parsed, false
	}
	return res.DCID, res.SCID, res.Parsed, true
}

// AcceptClientInitial authenticates a single-packet QUIC v1 Initial datagram.
// On authentication, RFC 9001 compliance, or clock-skew failure it returns
// ErrFallbackProbe (with any parsed SNI) so the UDP manager forwards the
// unmodified datagram to the configured fallback server; duplicate tokens from
// authenticated clients return veil.ErrReplayDetected.
func AcceptClientInitial(datagram []byte, cfg ServerConfig) (state *ServerHandshakeState, serverFlight [][]byte, parsedSNI string, err error) {
	return AcceptClientInitialPackets([][]byte{datagram}, cfg)
}

// AcceptClientInitialPackets reassembles and authenticates a 1-packet (legacy)
// or multi-packet (Chrome 158 2x 1250B) QUIC v1 Initial flight.
func AcceptClientInitialPackets(datagrams [][]byte, cfg ServerConfig) (state *ServerHandshakeState, serverFlight [][]byte, parsedSNI string, err error) {
	if len(cfg.StaticPrivate) != 32 ||
		len(cfg.LocalRouterInfo) == 0 || len(cfg.LocalRouterInfo) > maxHandshakeRouterInfoBytes ||
		cfg.LocalRouterHash == ([32]byte{}) {
		return nil, nil, "", ErrHandshake
	}
	if len(datagrams) == 0 {
		return nil, nil, "", ErrFallbackProbe
	}
	now := clockNow(cfg.Clock)
	asm := NewInitialAssembler()
	var completed InitialAssemblyResult
	for _, pkt := range datagrams {
		res := asm.Push(netip.AddrPort{}, pkt, now)
		if res.Status == InitialAssemblyFallback {
			return nil, nil, res.Parsed.SNI, ErrFallbackProbe
		}
		if res.Status == InitialAssemblyComplete {
			completed = res
			break
		}
	}
	if completed.Status != InitialAssemblyComplete {
		return nil, nil, "", ErrFallbackProbe
	}
	return AcceptClientInitialClientHello(completed.DCID[:], completed.SCID[:completed.SCIDLen], completed.ClientHello, completed.Parsed, cfg)
}

// AcceptClientInitialClientHello authenticates a reassembled QUIC v1 ClientHello
// and constructs the server's response flight: 1 coalesced [Initial||Handshake]
// datagram for X25519 / legacy peers or 2 MTU-safe datagrams [Initial, Handshake]
// for X25519MLKEM768.
func AcceptClientInitialClientHello(dcid, scid, chMsg []byte, parsedCH veil.ParsedClientHello, cfg ServerConfig) (state *ServerHandshakeState, serverFlight [][]byte, parsedSNI string, err error) {
	if len(cfg.StaticPrivate) != 32 ||
		len(cfg.LocalRouterInfo) == 0 || len(cfg.LocalRouterInfo) > maxHandshakeRouterInfoBytes ||
		cfg.LocalRouterHash == ([32]byte{}) {
		return nil, nil, "", ErrHandshake
	}
	validCIDs := len(dcid) == ConnIDLen && (len(scid) == 0 || len(scid) == ConnIDLen)
	if !validCIDs || len(chMsg) == 0 {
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

	authSalt := dcid
	var mixedSalt [32]byte
	if cfg.HasAuthDomain {
		veil.MixPartitionSalt(&mixedSalt, dcid, cfg.AuthDomain)
		defer clear(mixedSalt[:])
		authSalt = mixedSalt[:]
	}
	claims, authKey, authErr := veil.OpenAuthToken(serverStatic, parsedCH.KeyShareX25519[:], authSalt, aad, veil.LabelVQUICAuth, parsedCH.Random)
	if authErr != nil {
		return nil, nil, parsedSNI, ErrFallbackProbe
	}
	defer clear(authKey[:])
	if err := veil.ValidateAuthClaims(claims, cfg.NetworkID, cfg.ShortID, now); err != nil {
		return nil, nil, parsedSNI, ErrFallbackProbe
	}
	if cfg.Replay != nil && !cfg.Replay.CheckAndRecord(veil.ReplayDigest(parsedCH.KeyShareX25519[:], parsedCH.Random), now) {
		return nil, nil, parsedSNI, veil.ErrReplayDetected
	}

	clientInit, serverInit, err := DeriveInitialCiphers(dcid)
	if err != nil {
		return nil, nil, parsedSNI, ErrFallbackProbe
	}
	defer clientInit.Wipe()
	defer serverInit.Wipe()

	var serverStaticPub [32]byte
	copy(serverStaticPub[:], serverStatic.PublicKey().Bytes())
	originProf, hasOrigin := cfg.OriginProfile.Load()
	keyShareFirst := hasOrigin && originProf.KeyShareFirst
	preferChaCha := !veil.HasHardwareAES() || cfg.PreferChaCha20 || claims.Flags&veil.AuthFlagPreferChaCha20 != 0
	state, serverFlight, parsedSNI, err = buildServerFlight(dcid, scid, chMsg, parsedCH, claims, policy, cfg.ForceServerPQ, preferChaCha, keyShareFirst, authKey, serverInit, cfg.LocalRouterInfo, serverStaticPub, cfg.LocalRouterHash, cfg.NetworkID, now)
	if err == nil && state != nil {
		state.padSmallPackets = cfg.PadSmallPackets
	}
	return state, serverFlight, parsedSNI, err
}

func buildBoundServerCertAndVerify(parsedCH veil.ParsedClientHello, authKey [32]byte, transcript hash.Hash, now time.Time) (certMsg, cvMsg []byte, err error) {
	if parsedCH.OffersEd25519 {
		// Legacy v0.10.5 peer compatibility: client offered ed25519 (0x0807).
		certPub, certPriv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, nil, genErr
		}
		defer clear(certPriv)
		certMsg, err = veil.BuildBoundCertificate(parsedCH.SNI, authKey, certPub, certPriv, 650, now)
		if err != nil {
			return nil, nil, err
		}
		_, _ = transcript.Write(certMsg)
		var cvHash [32]byte
		copy(cvHash[:], transcript.Sum(nil))
		cvMsg = veil.BuildCertificateVerify(certPriv, cvHash)
		return certMsg, cvMsg, nil
	}
	certPriv, genErr := veil.GenerateECDSAP256Key()
	if genErr != nil {
		return nil, nil, genErr
	}
	certMsg, err = veil.BuildBoundECDSACertificate(parsedCH.SNI, authKey, certPriv, 650, now)
	if err != nil {
		return nil, nil, err
	}
	_, _ = transcript.Write(certMsg)
	var cvHash [32]byte
	copy(cvHash[:], transcript.Sum(nil))
	cvMsg, err = veil.BuildECDSACertificateVerify(certPriv, cvHash)
	if err != nil {
		return nil, nil, err
	}
	return certMsg, cvMsg, nil
}

func buildServerFlight(
	clientDCID, clientSCID, chMsg []byte,
	parsedCH veil.ParsedClientHello,
	claims veil.AuthClaims,
	policy veil.SNIServerPolicy,
	forceServerPQ bool,
	preferChaCha bool,
	keyShareFirst bool,
	authKey [32]byte,
	serverInit *PacketCipher,
	localRI []byte,
	serverStaticPub [32]byte,
	localRouterHash [32]byte,
	networkID uint8,
	now time.Time,
) (*ServerHandshakeState, [][]byte, string, error) {
	cipherSuite := selectVQUICCipherSuite(parsedCH, preferChaCha)
	if cipherSuite == 0 {
		return nil, nil, parsedCH.SNI, ErrHandshake
	}
	serverEph, err := veil.GenerateX25519Key()
	if err != nil {
		return nil, nil, parsedCH.SNI, err
	}
	clientEphPub, err := ecdh.X25519().NewPublicKey(parsedCH.KeyShareX25519[:])
	if err != nil {
		return nil, nil, parsedCH.SNI, ErrHandshake
	}
	x25519SS, err := serverEph.ECDH(clientEphPub)
	if err != nil {
		return nil, nil, parsedCH.SNI, ErrHandshake
	}
	defer clear(x25519SS)

	var serverRandom [32]byte
	var serverSCID [ConnIDLen]byte
	if _, err = rand.Read(serverRandom[:]); err != nil {
		return nil, nil, parsedCH.SNI, err
	}
	if _, err = rand.Read(serverSCID[:]); err != nil {
		return nil, nil, parsedCH.SNI, err
	}
	var serverEphBytes [32]byte
	copy(serverEphBytes[:], serverEph.PublicKey().Bytes())

	var combinedHybrid [64]byte
	defer clear(combinedHybrid[:])
	var mlkemSS []byte
	defer func() { clear(mlkemSS) }()
	var tlsShared []byte
	var shMsg []byte
	negotiatedGroup := veil.GroupX25519

	fallbackTarget := policy.ResolveFallbackAddr(parsedCH.SNI, veil.TransportVQUIC)
	wantPQ := claims.Flags&veil.AuthFlagHybridMLKEM768 != 0 &&
		veil.ServerAllowsPQForSNI(parsedCH.SNI, fallbackTarget, forceServerPQ)
	if wantPQ {
		// Authenticated PQ client: never downgrade to X25519 or leak authToken to
		// fallback if ML-KEM-768 key share is missing or fails FIPS 203 validation.
		if !parsedCH.HasKeyShareMLKEM768 {
			return nil, nil, parsedCH.SNI, ErrHandshake
		}
		ek, ekErr := mlkem.NewEncapsulationKey768(parsedCH.KeyShareMLKEM768)
		if ekErr != nil {
			return nil, nil, parsedCH.SNI, ErrHandshake
		}
		var mlkemCT []byte
		mlkemSS, mlkemCT = ek.Encapsulate()
		combinedHybrid, err = veil.CombineX25519MLKEM768SharedSecret(mlkemSS, x25519SS)
		if err != nil {
			return nil, nil, parsedCH.SNI, ErrHandshake
		}
		tlsShared = combinedHybrid[:]
		var serverKeyShare [mlkem.CiphertextSize768 + 32]byte
		copy(serverKeyShare[:mlkem.CiphertextSize768], mlkemCT)
		copy(serverKeyShare[mlkem.CiphertextSize768:], serverEphBytes[:])
		negotiatedGroup = veil.GroupX25519MLKEM768
		shMsg = veil.BuildServerHelloWithOptions(serverRandom, nil, cipherSuite, negotiatedGroup, serverKeyShare[:], keyShareFirst)
	} else {
		tlsShared = x25519SS
		shMsg = veil.BuildServerHelloWithOptions(serverRandom, nil, cipherSuite, veil.GroupX25519, serverEphBytes[:], keyShareFirst)
	}

	transcript := sha256.New()
	_, _ = transcript.Write(chMsg)
	_, _ = transcript.Write(shMsg)
	var helloHash [32]byte
	copy(helloHash[:], transcript.Sum(nil))

	hsSecret, clientHS, serverHS, err := veil.DeriveHandshakeSecrets(tlsShared, helloHash)
	clear(x25519SS)
	clear(mlkemSS)
	clear(combinedHybrid[:])
	if err != nil {
		return nil, nil, parsedCH.SNI, err
	}
	defer clear(hsSecret[:])
	defer clear(clientHS[:])
	defer clear(serverHS[:])

	serverHSCipher, err := NewPacketCipher(cipherSuite, serverHS, false)
	if err != nil {
		return nil, nil, parsedCH.SNI, err
	}
	defer serverHSCipher.Wipe()
	clientHSCipher, err := NewPacketCipher(cipherSuite, clientHS, false)
	if err != nil {
		return nil, nil, parsedCH.SNI, err
	}

	eeMsg := veil.BuildEncryptedExtensions("h3", chromeServerQUICTransportParams(clientDCID, serverSCID[:]))
	_, _ = transcript.Write(eeMsg)
	certMsg, cvMsg, err := buildBoundServerCertAndVerify(parsedCH, authKey, transcript, now)
	if err != nil {
		clientHSCipher.Wipe()
		return nil, nil, parsedCH.SNI, err
	}
	_, _ = transcript.Write(cvMsg)
	var finHash [32]byte
	copy(finHash[:], transcript.Sum(nil))
	serverVerify, err := veil.ComputeFinished(serverHS, finHash)
	if err != nil {
		clientHSCipher.Wipe()
		return nil, nil, parsedCH.SNI, err
	}
	finMsg := veil.BuildFinished(serverVerify)
	_, _ = transcript.Write(finMsg)
	var serverFinHash [32]byte
	copy(serverFinHash[:], transcript.Sum(nil))

	clientApp, serverApp, exporterMaster, err := veil.DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		clientHSCipher.Wipe()
		return nil, nil, parsedCH.SNI, err
	}
	defer clear(clientApp[:])
	defer clear(serverApp[:])
	defer clear(exporterMaster[:])

	client1RTT, err := NewPacketCipher(cipherSuite, clientApp, false)
	if err != nil {
		clientHSCipher.Wipe()
		return nil, nil, parsedCH.SNI, err
	}
	server1RTT, err := NewPacketCipher(cipherSuite, serverApp, false)
	if err != nil {
		client1RTT.Wipe()
		clientHSCipher.Wipe()
		return nil, nil, parsedCH.SNI, err
	}

	initPkt, err := BuildLongHeaderPacket(PacketTypeInitial, clientSCID, serverSCID[:], nil, 0, AppendCryptoFrame(nil, 0, shMsg), serverInit, 0)
	if err != nil {
		client1RTT.Wipe()
		server1RTT.Wipe()
		clientHSCipher.Wipe()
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
		return nil, nil, parsedCH.SNI, err
	}

	var flight [][]byte
	if negotiatedGroup == veil.GroupX25519MLKEM768 {
		// Split into 2 MTU-safe UDP datagrams: initPkt (<= 1232B) + hsPkt (~910B).
		flight = [][]byte{initPkt, hsPkt}
	} else {
		// Preserve single coalesced datagram for X25519 / legacy v0.10.x compatibility.
		coalesced := make([]byte, 0, len(initPkt)+len(hsPkt))
		coalesced = append(coalesced, initPkt...)
		coalesced = append(coalesced, hsPkt...)
		flight = [][]byte{coalesced}
	}

	var dcidArr [ConnIDLen]byte
	var clientSCIDArr [ConnIDLen]byte
	copy(dcidArr[:], clientDCID)
	copy(clientSCIDArr[:], clientSCID)
	state := &ServerHandshakeState{
		ClientDCID:                   dcidArr,
		ClientSCID:                   clientSCIDArr,
		ClientSCIDLen:                uint8(len(clientSCID)),
		ServerSCID:                   serverSCID,
		SNI:                          parsedCH.SNI,
		ClientHS:                     clientHSCipher,
		Client1RTT:                   client1RTT,
		Server1RTT:                   server1RTT,
		clientHSSecret:               clientHS,
		serverFinHash:                serverFinHash,
		exporterMaster:               exporterMaster,
		serverStaticPub:              serverStaticPub,
		localRouterHash:              localRouterHash,
		networkID:                    networkID,
		localRouterInfo:              append([]byte(nil), localRI...),
		NegotiatedGroup:              negotiatedGroup,
		NegotiatedCipherSuite:        cipherSuite,
		ClientSupportsNATControl:     claims.Flags&veil.AuthFlagVQUICNAT != 0,
		ClientSupportsPeerTestHelper: claims.Flags&veil.AuthFlagVQUICNAT != 0 && claims.Flags&veil.AuthFlagVQUICPeerTestHelper != 0,
		ClientSupportsDatagram:       networkID != 2 && claims.Flags&veil.AuthFlagVQUICDatagram != 0,
		ClientSupportsRICache:        claims.Flags&veil.AuthFlagRouterInfoCache != 0,
	}
	return state, flight, parsedCH.SNI, nil
}

// ProcessServerFlight validates a single coalesced [Initial||Handshake] server
// flight datagram and produces the client's coalesced Handshake(Finished) +
// 1-RTT(RouterInfo) datagram. Multi-datagram X25519MLKEM768 flights should feed
// each UDP datagram into ConsumeServerFlightDatagram.
func (c *ClientHandshakeState) ProcessServerFlight(datagram []byte) (clientFinishedDatagram []byte, client1RTT, server1RTT *PacketCipher, peerDCID [ConnIDLen]byte, err error) {
	complete, fin, c1, s1, peerDCID, err := c.ConsumeServerFlightDatagram(datagram)
	if err != nil {
		return nil, nil, nil, peerDCID, err
	}
	if !complete {
		return nil, nil, nil, peerDCID, ErrHandshake
	}
	return fin, c1, s1, peerDCID, nil
}

// ConsumeServerFlightDatagram feeds one received server Long Header UDP datagram
// (Initial, Handshake, or coalesced [Initial||Handshake]) into the client handshake
// state machine. Unauthenticated, malformed, or spoofed datagrams are silently
// ignored (complete=false, err=nil) without mutating or poisoning the transcript.
// Only an authenticated Handshake packet failing server certificate binding returns
// fatal veil.ErrServerBind.
func (c *ClientHandshakeState) ConsumeServerFlightDatagram(datagram []byte) (
	complete bool,
	clientFinishedDatagram []byte,
	client1RTT *PacketCipher,
	server1RTT *PacketCipher,
	peerDCID [ConnIDLen]byte,
	err error,
) {
	if c == nil || c.completed || c.serverInit == nil || c.eph == nil || len(c.clientHello) == 0 {
		return false, nil, nil, nil, peerDCID, ErrHandshake
	}
	if len(datagram) == 0 || len(datagram) > maxServerFlightDatagramBytes {
		return false, nil, nil, nil, peerDCID, nil
	}
	pktType, version, dcid, scid, ok := PeekLongHeader(datagram)
	wantSCID := c.scid[:c.scidLen]
	validHeader := ok && version == QUICVersion1 && len(dcid) == len(wantSCID) &&
		len(scid) == ConnIDLen && subtle.ConstantTimeCompare(dcid, wantSCID) == 1
	if !validHeader {
		return false, nil, nil, nil, peerDCID, nil
	}
	switch pktType {
	case PacketTypeInitial:
		return c.consumeServerInitial(datagram, wantSCID)
	case PacketTypeHandshake:
		return c.consumeServerHandshake(datagram, wantSCID)
	default:
		return false, nil, nil, nil, peerDCID, nil
	}
}

func hasValidLongHeaderHandshakeShape(datagram, wantSCID []byte) bool {
	pktType, version, dcid, scid, ok := PeekLongHeader(datagram)
	if !ok || version != QUICVersion1 || pktType != PacketTypeHandshake {
		return false
	}
	if len(dcid) != len(wantSCID) || subtle.ConstantTimeCompare(dcid, wantSCID) != 1 || len(scid) != ConnIDLen {
		return false
	}
	offset := 7 + len(dcid) + len(scid)
	pktLen, n, err := ReadVarInt(datagram[offset:])
	if err != nil || pktLen < 4+AEADTagLen || pktLen > uint64(len(datagram)-offset-n) {
		return false
	}
	pnOffset := offset + n
	total := pnOffset + int(pktLen)
	return pnOffset+4+HeaderSampleBytes <= total
}

func (c *ClientHandshakeState) parseServerInitialCandidate(datagram, wantSCID []byte) (cand vquicCandidateInitial, consumed int, ok bool) {
	pktType, dcid, scid, _, initPlain, n, openErr := OpenLongHeaderPacket(datagram, c.serverInit)
	validOpen := openErr == nil && pktType == PacketTypeInitial &&
		len(dcid) == len(wantSCID) && len(scid) == ConnIDLen &&
		subtle.ConstantTimeCompare(dcid, wantSCID) == 1
	if !validOpen {
		return vquicCandidateInitial{}, 0, false
	}
	shRaw, cryptoErr := ExtractCryptoData(initPlain)
	if cryptoErr != nil {
		return vquicCandidateInitial{}, 0, false
	}
	shCopy := append([]byte(nil), shRaw...)
	parsedSH, parseErr := veil.ParseServerHello(shCopy)
	validSuite := parsedSH.CipherSuite == veil.CipherSuiteAES128GCM || parsedSH.CipherSuite == veil.CipherSuiteChaCha20Poly1305
	validGroup := parsedSH.KeyShareGroup == veil.GroupX25519 ||
		(parsedSH.KeyShareGroup == veil.GroupX25519MLKEM768 && c.offerHybridPQ && c.mlkemDK != nil)
	// RFC 9001 Section 8.4 / RFC 8446 Section 4.1.3: ServerHello MUST echo empty legacy_session_id in QUIC.
	validHeader := parseErr == nil && parsedSH.SelectedTLS13 && parsedSH.HasKeyShare && len(parsedSH.LegacySessionID) == 0
	if !validHeader || !validSuite || !validGroup {
		return vquicCandidateInitial{}, 0, false
	}
	cand = vquicCandidateInitial{
		shMsg:    shCopy,
		parsedSH: parsedSH,
		shHash:   sha256.Sum256(shCopy),
	}
	copy(cand.peerDCID[:], scid)
	return cand, n, true
}

func (c *ClientHandshakeState) consumeServerInitial(datagram, wantSCID []byte) (
	bool, []byte, *PacketCipher, *PacketCipher, [ConnIDLen]byte, error,
) {
	var zeroCID [ConnIDLen]byte
	cand, consumed, ok := c.parseServerInitialCandidate(datagram, wantSCID)
	if !ok {
		return false, nil, nil, nil, zeroCID, nil
	}

	// Fast path: coalesced [Initial || Handshake] in one UDP datagram.
	if consumed < len(datagram) {
		matched, fin, c1, s1, pairErr := c.tryCompletePair(cand, datagram[consumed:])
		if pairErr != nil {
			return false, nil, nil, nil, zeroCID, pairErr
		}
		if matched {
			return true, fin, c1, s1, cand.peerDCID, nil
		}
	}

	c.storeCandidateInitial(cand)
	for _, hs := range c.candidateHandshakes {
		matched, fin, c1, s1, pairErr := c.tryCompletePair(cand, hs)
		if pairErr != nil {
			return false, nil, nil, nil, zeroCID, pairErr
		}
		if matched {
			return true, fin, c1, s1, cand.peerDCID, nil
		}
	}
	return false, nil, nil, nil, zeroCID, nil
}

func (c *ClientHandshakeState) consumeServerHandshake(datagram, wantSCID []byte) (
	bool, []byte, *PacketCipher, *PacketCipher, [ConnIDLen]byte, error,
) {
	var zeroCID [ConnIDLen]byte
	if !hasValidLongHeaderHandshakeShape(datagram, wantSCID) {
		return false, nil, nil, nil, zeroCID, nil
	}
	c.storeCandidateHandshake(datagram)
	for _, cand := range c.candidateInitials {
		matched, fin, c1, s1, pairErr := c.tryCompletePair(cand, datagram)
		if pairErr != nil {
			return false, nil, nil, nil, zeroCID, pairErr
		}
		if matched {
			return true, fin, c1, s1, cand.peerDCID, nil
		}
	}
	return false, nil, nil, nil, zeroCID, nil
}

func (c *ClientHandshakeState) storeCandidateInitial(cand vquicCandidateInitial) {
	for _, existing := range c.candidateInitials {
		if existing.shHash == cand.shHash && existing.peerDCID == cand.peerDCID {
			return
		}
	}
	// FIFO eviction prevents a burst of forged public-key Initials from permanently
	// wedging subsequent genuine 2-datagram PQ server flights.
	if len(c.candidateInitials) >= maxClientCandidateInitials {
		clear(c.candidateInitials[0].shMsg)
		clear(c.candidateInitials[0].shHash[:])
		copy(c.candidateInitials, c.candidateInitials[1:])
		c.candidateInitials[len(c.candidateInitials)-1] = cand
		return
	}
	c.candidateInitials = append(c.candidateInitials, cand)
}

func (c *ClientHandshakeState) storeCandidateHandshake(datagram []byte) {
	for _, existing := range c.candidateHandshakes {
		if bytes.Equal(existing, datagram) {
			return
		}
	}
	owned := append([]byte(nil), datagram...)
	// FIFO eviction prevents spoofed Handshake packets from wedging reordered PQ flights.
	if len(c.candidateHandshakes) >= maxClientCandidateHandshakes {
		clear(c.candidateHandshakes[0])
		copy(c.candidateHandshakes, c.candidateHandshakes[1:])
		c.candidateHandshakes[len(c.candidateHandshakes)-1] = owned
		return
	}
	c.candidateHandshakes = append(c.candidateHandshakes, owned)
}

func (c *ClientHandshakeState) openCandidateHandshakeCrypto(cand vquicCandidateInitial, hsDatagram, wantSCID []byte) (
	hsCrypto []byte, hsSecret, clientHS, serverHS [32]byte, transcript hash.Hash, ok bool,
) {
	pktType, version, hsDCID, hsSCID, hdrOK := PeekLongHeader(hsDatagram)
	validHS := hdrOK && version == QUICVersion1 && pktType == PacketTypeHandshake &&
		len(hsDCID) == len(wantSCID) && subtle.ConstantTimeCompare(hsDCID, wantSCID) == 1 &&
		len(hsSCID) == ConnIDLen && subtle.ConstantTimeCompare(hsSCID, cand.peerDCID[:]) == 1
	if !validHS {
		return nil, hsSecret, clientHS, serverHS, nil, false
	}

	serverEphPub, err := ecdh.X25519().NewPublicKey(cand.parsedSH.KeyShareX25519[:])
	if err != nil {
		return nil, hsSecret, clientHS, serverHS, nil, false
	}
	x25519SS, err := c.eph.ECDH(serverEphPub)
	if err != nil {
		return nil, hsSecret, clientHS, serverHS, nil, false
	}
	defer clear(x25519SS)

	var combinedHybrid [64]byte
	defer clear(combinedHybrid[:])
	var mlkemSS []byte
	defer func() { clear(mlkemSS) }()
	var tlsShared []byte

	switch cand.parsedSH.KeyShareGroup {
	case veil.GroupX25519:
		tlsShared = x25519SS
	case veil.GroupX25519MLKEM768:
		if !c.offerHybridPQ || c.mlkemDK == nil {
			return nil, hsSecret, clientHS, serverHS, nil, false
		}
		var decErr error
		mlkemSS, decErr = c.mlkemDK.Decapsulate(cand.parsedSH.KeyShareMLKEM768CT)
		if decErr != nil {
			return nil, hsSecret, clientHS, serverHS, nil, false
		}
		combinedHybrid, err = veil.CombineX25519MLKEM768SharedSecret(mlkemSS, x25519SS)
		if err != nil {
			return nil, hsSecret, clientHS, serverHS, nil, false
		}
		tlsShared = combinedHybrid[:]
	default:
		return nil, hsSecret, clientHS, serverHS, nil, false
	}

	transcript = sha256.New()
	_, _ = transcript.Write(c.clientHello)
	_, _ = transcript.Write(cand.shMsg)
	var helloHash [32]byte
	copy(helloHash[:], transcript.Sum(nil))
	hsSecret, clientHS, serverHS, err = veil.DeriveHandshakeSecrets(tlsShared, helloHash)
	clear(x25519SS)
	clear(mlkemSS)
	clear(combinedHybrid[:])
	if err != nil {
		return nil, [32]byte{}, [32]byte{}, [32]byte{}, nil, false
	}

	serverHSCipher, err := NewPacketCipher(cand.parsedSH.CipherSuite, serverHS, false)
	if err != nil {
		clear(hsSecret[:])
		clear(clientHS[:])
		clear(serverHS[:])
		return nil, [32]byte{}, [32]byte{}, [32]byte{}, nil, false
	}
	defer serverHSCipher.Wipe()

	hsType, openedDCID, openedSCID, _, hsPlain, _, openErr := OpenLongHeaderPacket(hsDatagram, serverHSCipher)
	validOpen := openErr == nil && hsType == PacketTypeHandshake &&
		len(openedDCID) == len(wantSCID) && subtle.ConstantTimeCompare(openedDCID, wantSCID) == 1 &&
		len(openedSCID) == ConnIDLen && subtle.ConstantTimeCompare(openedSCID, cand.peerDCID[:]) == 1
	if !validOpen {
		// AEAD failure indicates a spoofed or mismatched Handshake datagram: ignore cleanly.
		clear(hsSecret[:])
		clear(clientHS[:])
		clear(serverHS[:])
		return nil, [32]byte{}, [32]byte{}, [32]byte{}, nil, false
	}

	hsCrypto, err = ExtractCryptoData(hsPlain)
	if err != nil {
		clear(hsSecret[:])
		clear(clientHS[:])
		clear(serverHS[:])
		return nil, [32]byte{}, [32]byte{}, [32]byte{}, nil, false
	}
	return hsCrypto, hsSecret, clientHS, serverHS, transcript, true
}

func (c *ClientHandshakeState) tryCompletePair(cand vquicCandidateInitial, hsDatagram []byte) (
	matched bool, clientFinishedDatagram []byte, client1RTT, server1RTT *PacketCipher, fatalErr error,
) {
	wantSCID := c.scid[:c.scidLen]
	hsCrypto, hsSecret, clientHS, serverHS, transcript, ok := c.openCandidateHandshakeCrypto(cand, hsDatagram, wantSCID)
	if !ok {
		return false, nil, nil, nil, nil
	}
	defer clear(hsSecret[:])
	defer clear(clientHS[:])
	defer clear(serverHS[:])

	if err := verifyQUICServerHandshakeFlight(hsCrypto, serverHS, c.authKey, transcript); err != nil {
		if errors.Is(err, veil.ErrServerBind) {
			return false, nil, nil, nil, err
		}
		return false, nil, nil, nil, nil
	}

	clientHSCipher, err := NewPacketCipher(cand.parsedSH.CipherSuite, clientHS, false)
	if err != nil {
		return false, nil, nil, nil, err
	}
	defer clientHSCipher.Wipe()

	var serverFinHash [32]byte
	copy(serverFinHash[:], transcript.Sum(nil))
	clientApp, serverApp, exporterMaster, err := veil.DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		return false, nil, nil, nil, err
	}
	defer clear(clientApp[:])
	defer clear(serverApp[:])
	defer clear(exporterMaster[:])

	if c.signClientAuth == nil {
		return false, nil, nil, nil, veil.ErrClientAuth
	}
	clientRISHA256 := c.ticketClientRISHA256
	if !c.usedTicket {
		clientRISHA256 = sha256.Sum256(c.localRouterInfo)
	}
	authParams := veil.ClientAuthParams{
		ExporterMaster:         exporterMaster,
		ServerStaticPublic:     c.serverStaticPub,
		ServerRouterHash:       c.serverRouterHash,
		ClientRouterInfoSHA256: clientRISHA256,
		Transport:              veil.TransportVQUIC,
		NetworkID:              c.networkID,
	}
	defer authParams.Wipe()
	preimage, err := veil.BuildClientAuthPreimageFromParams(&authParams)
	if err != nil {
		return false, nil, nil, nil, err
	}
	defer clear(preimage[:])
	clientSig, err := c.signClientAuth(preimage[:])
	if err != nil {
		return false, nil, nil, nil, err
	}
	defer clear(clientSig)
	if len(clientSig) == 0 || len(clientSig) > veil.ClientAuthMaxSignatureBytes {
		return false, nil, nil, nil, veil.ErrClientAuth
	}

	client1RTT, err = NewPacketCipher(cand.parsedSH.CipherSuite, clientApp, false)
	if err != nil {
		return false, nil, nil, nil, err
	}
	server1RTT, err = NewPacketCipher(cand.parsedSH.CipherSuite, serverApp, false)
	if err != nil {
		client1RTT.Wipe()
		return false, nil, nil, nil, err
	}

	clientVerify, err := veil.ComputeFinished(clientHS, serverFinHash)
	if err != nil {
		client1RTT.Wipe()
		server1RTT.Wipe()
		return false, nil, nil, nil, err
	}
	finPkt, err := BuildLongHeaderPacket(PacketTypeHandshake, cand.peerDCID[:], wantSCID, nil, 0, AppendCryptoFrame(nil, 0, veil.BuildFinished(clientVerify)), clientHSCipher, 0)
	if err != nil {
		client1RTT.Wipe()
		server1RTT.Wipe()
		return false, nil, nil, nil, err
	}
	var riAuthPayload []byte
	if c.usedTicket {
		riAuthCap := 3 + veil.RICacheFramePayloadSize + 3 + len(clientSig)
		if c.padSmallPackets {
			riAuthCap += vquicHandshakeMaxPad
		}
		riAuthPayload = AppendRouterInfoTicketFrame(make([]byte, 0, riAuthCap), c.expectedServerRIHash, c.riCacheTicket)
	} else {
		riAuthCap := 3 + len(c.localRouterInfo) + 3 + len(clientSig)
		if c.padSmallPackets {
			riAuthCap += vquicHandshakeMaxPad
		}
		riAuthPayload = AppendRouterInfoFrame(make([]byte, 0, riAuthCap), c.localRouterInfo)
	}
	riAuthPayload = AppendClientAuthFrame(riAuthPayload, clientSig)
	defer func() { clear(riAuthPayload) }()
	if c.padSmallPackets {
		overhead := len(finPkt) + 1 + ConnIDLen + defaultPNLenBytes + AEADTagLen
		maxPad := min(vquicHandshakeMaxPad, vquicHandshakePadPlainCeiling-len(riAuthPayload), vquicHandshakePadWireCeiling-overhead-len(riAuthPayload))
		if maxPad > 0 {
			rng := veil.NewSmallPadRNG()
			if padLen := rng.NextSkewed(maxPad); padLen > 0 {
				oldLen := len(riAuthPayload)
				riAuthPayload = riAuthPayload[:oldLen+padLen]
				clear(riAuthPayload[oldLen:])
			}
		}
	}
	riPkt, err := BuildShortHeaderPacket(cand.peerDCID, 0, false, riAuthPayload, client1RTT)
	if err != nil {
		client1RTT.Wipe()
		server1RTT.Wipe()
		return false, nil, nil, nil, err
	}
	if len(finPkt)+len(riPkt) > maxClientFinishedDatagramBytes {
		client1RTT.Wipe()
		server1RTT.Wipe()
		return false, nil, nil, nil, ErrHandshake
	}
	out := make([]byte, 0, len(finPkt)+len(riPkt))
	out = append(out, finPkt...)
	out = append(out, riPkt...)

	// Handshake authenticated: immediately wipe ephemeral secrets, signing
	// callback, and candidate buffers.
	clear(c.authKey[:])
	clear(c.serverStaticPub[:])
	clear(c.serverRouterHash[:])
	clear(c.localRouterInfo)
	c.localRouterInfo = nil
	clear(c.riCacheTicket)
	c.riCacheTicket = nil
	clear(c.ticketClientRISHA256[:])
	clear(c.expectedServerRIHash[:])
	c.eph = nil
	c.mlkemDK = nil
	c.signClientAuth = nil
	c.negotiatedGroup = cand.parsedSH.KeyShareGroup
	c.negotiatedCipherSuite = cand.parsedSH.CipherSuite
	c.completed = true
	for i := range c.candidateInitials {
		clear(c.candidateInitials[i].shMsg)
		clear(c.candidateInitials[i].shHash[:])
		c.candidateInitials[i] = vquicCandidateInitial{}
	}
	c.candidateInitials = nil
	for i := range c.candidateHandshakes {
		clear(c.candidateHandshakes[i])
		c.candidateHandshakes[i] = nil
	}
	c.candidateHandshakes = nil
	return true, out, client1RTT, server1RTT, nil
}

// ProcessClientFinished verifies the client's Handshake(Finished) +
// 1-RTT(RouterInfo + ClientAuth) datagram and produces the server's
// 1-RTT(RouterInfo + ACK) response packet.
func (s *ServerHandshakeState) ProcessClientFinished(datagram []byte, verifyClientAuth veil.ClientAuthVerifier) (server1RTTReply, clientRouterInfo []byte, err error) {
	return s.ProcessClientFinishedWithRemote(datagram, netip.AddrPort{}, false, verifyClientAuth, nil)
}

// ProcessClientFinishedWithRemote verifies the client's Handshake(Finished) +
// 1-RTT(RouterInfo or RouterInfoTicket + ClientAuth) datagram and produces the
// server's 1-RTT reply. Failures prior to ClientFinished HMAC verification
// return ErrHandshake so the caller can preserve pending state against off-path
// spoofed packets; all post-ClientFinished framing, bounds, or Proof-of-Possession
// failures wipe exporterMaster and fail closed (preserving verifyClientTicket's
// error verbatim so callers can distinguish cache misses and admission denials).
func (s *ServerHandshakeState) ProcessClientFinishedWithRemote(
	datagram []byte,
	observedRemote netip.AddrPort,
	peerTestHelper bool,
	verifyClientAuth veil.ClientAuthVerifier,
	verifyClientTicket ClientTicketVerifier,
) (server1RTTReply, clientRouterInfo []byte, err error) {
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
		return nil, nil, ErrHandshake
	}
	gotFin, err := veil.ParseFinished(finCrypto)
	if err != nil || subtle.ConstantTimeCompare(gotFin[:], wantFin[:]) != 1 {
		return nil, nil, ErrHandshake
	}

	// Step 2: ClientFinished HMAC succeeded (sender holds clientHS). Any
	// subsequent failure wipes exporterMaster and fails closed.
	defer clear(s.exporterMaster[:])
	if consumed >= len(datagram) {
		return nil, nil, veil.ErrClientAuth
	}
	shortDCID, pn, _, appPlain, err := OpenShortHeaderPacket(datagram[consumed:], s.Client1RTT, func(kp bool) *PacketCipher {
		if kp {
			return nil
		}
		return s.Client1RTT
	}, 0)
	defer clear(appPlain)
	if err != nil || shortDCID != s.ServerSCID || pn != 0 {
		return nil, nil, veil.ErrClientAuth
	}

	frames, err := ParseFrames(appPlain)
	if err != nil {
		return nil, nil, veil.ErrClientAuth
	}
	unexpectedFrames := frames.HasPing || frames.HasACK || frames.HasObservedAddr ||
		frames.HasPeerTest || frames.HasClose ||
		frames.HasPathChallenge || frames.HasPathResponse ||
		frames.HasRouterInfoAck || frames.HasNewRICacheTicket ||
		len(frames.I2NPSingles) > 0 || len(frames.I2NPChunks) > 0 || len(frames.Datagrams) > 0
	hasFullRI := len(frames.RouterInfos) > 0
	hasTicket := frames.HasRouterInfoTicket
	if unexpectedFrames || hasFullRI == hasTicket || len(frames.ClientAuthSig) == 0 {
		return nil, nil, veil.ErrClientAuth
	}
	clientSig := frames.ClientAuthSig
	defer clear(clientSig)

	var clientRI []byte
	sendAck := false
	if hasTicket {
		if verifyClientTicket == nil || len(frames.RouterInfoTicket) != veil.RICacheFramePayloadSize {
			return nil, nil, veil.ErrClientAuth
		}
		var expectedServerRIHash [32]byte
		copy(expectedServerRIHash[:], frames.RouterInfoTicket[:32])
		ticketBytes := frames.RouterInfoTicket[32:]
		buildPreimage := func(clientRISHA256 [32]byte) ([veil.ClientAuthPreimageSize]byte, error) {
			authParams := veil.ClientAuthParams{
				ExporterMaster:         s.exporterMaster,
				ServerStaticPublic:     s.serverStaticPub,
				ServerRouterHash:       s.localRouterHash,
				ClientRouterInfoSHA256: clientRISHA256,
				Transport:              veil.TransportVQUIC,
				NetworkID:              s.networkID,
			}
			defer authParams.Wipe()
			return veil.BuildClientAuthPreimageFromParams(&authParams)
		}
		var verifyErr error
		sendAck, verifyErr = verifyClientTicket(expectedServerRIHash, ticketBytes, clientSig, buildPreimage)
		if verifyErr != nil {
			return nil, nil, verifyErr
		}
	} else {
		if verifyClientAuth == nil || len(frames.RouterInfos) != 1 ||
			len(frames.RouterInfos[0]) == 0 || len(frames.RouterInfos[0]) > maxHandshakeRouterInfoBytes {
			return nil, nil, veil.ErrClientAuth
		}
		clientRI = frames.RouterInfos[0]
		authParams := veil.ClientAuthParams{
			ExporterMaster:         s.exporterMaster,
			ServerStaticPublic:     s.serverStaticPub,
			ServerRouterHash:       s.localRouterHash,
			ClientRouterInfoSHA256: sha256.Sum256(clientRI),
			Transport:              veil.TransportVQUIC,
			NetworkID:              s.networkID,
		}
		defer authParams.Wipe()
		preimage, preErr := veil.BuildClientAuthPreimageFromParams(&authParams)
		if preErr != nil {
			return nil, nil, veil.ErrClientAuth
		}
		defer clear(preimage[:])
		if err = verifyClientAuth(clientRI, preimage[:], clientSig); err != nil {
			return nil, nil, veil.ErrClientAuth
		}
	}

	replyPayload := AppendACKSingle(nil, pn, 0)
	if sendAck {
		replyPayload = AppendRouterInfoAckFrame(replyPayload)
	} else {
		replyPayload = AppendRouterInfoFrame(replyPayload, s.localRouterInfo)
	}
	if (s.ClientSupportsNATControl || s.ClientSupportsDatagram) && ValidObservedAddr(observedRemote) {
		obsLen := ObservedAddrFrameLen(observedRemote)
		if obsLen > 0 && len(replyPayload)+obsLen <= maxClientFinishedDatagramBytes-32 {
			var obsFlags uint8
			if peerTestHelper && s.ClientSupportsNATControl {
				obsFlags |= ObservedAddrFlagPeerTestHelper
			}
			if s.ClientSupportsDatagram {
				obsFlags |= ObservedAddrFlagDatagram
				s.DatagramNegotiated = true
			}
			replyPayload = AppendObservedAddrFrame(replyPayload, observedRemote, obsFlags)
		}
	}
	if s.padSmallPackets {
		minPlain := max(4-defaultPNLenBytes+HeaderSampleBytes-AEADTagLen, 1)
		replyWireLen := 1 + int(s.ClientSCIDLen) + defaultPNLenBytes + max(len(replyPayload), minPlain) + AEADTagLen
		maxAmpWire := min(uint64(vquicHandshakePadWireCeiling), uint64(len(datagram))*2)
		if maxAmpWire > uint64(replyWireLen) {
			padCap := vquicHandshakeMaxPad
			if sendAck {
				padCap = 160
			}
			maxPad := min(padCap, vquicHandshakePadPlainCeiling-len(replyPayload), int(maxAmpWire-uint64(replyWireLen)))
			if maxPad > 0 {
				rng := veil.NewSmallPadRNG()
				var padLen int
				if sendAck && maxPad > 16 {
					padLen = 16 + rng.NextSkewed(maxPad-16)
				} else {
					padLen = rng.NextSkewed(maxPad)
				}
				if padLen > 0 {
					replyPayload = append(replyPayload, make([]byte, padLen)...)
				}
			}
		}
	}
	replyPkt, err := BuildShortHeaderPacketSliceTo(nil, s.ClientSCID[:s.ClientSCIDLen], 0, defaultPNLenBytes, false, replyPayload, s.Server1RTT)
	if err != nil || len(replyPkt) > maxClientFinishedDatagramBytes {
		return nil, nil, veil.ErrClientAuth
	}
	return replyPkt, clientRI, nil
}

func selectVQUICCipherSuite(ch veil.ParsedClientHello, preferChaCha bool) uint16 {
	return veil.SelectCipherSuite(ch, preferChaCha)
}

func verifyQUICServerHandshakeFlight(stream []byte, serverHS [32]byte, authKey [32]byte, transcript hash.Hash) error {
	var gotEE, gotCert, gotCV, gotFin bool
	var certPub crypto.PublicKey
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
			pub, certErr := veil.VerifyBoundCertificateAny(raw, authKey)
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
			if err := veil.VerifyCertificateVerifyAny(raw, certPub, cvHash); err != nil {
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
	if cfg.FallbackAddr != "" && policy.FallbackAddr == "" {
		policy.FallbackAddr = cfg.FallbackAddr
	}
	return policy
}

func clockNow(clock func() time.Time) time.Time {
	if clock != nil {
		return clock().UTC()
	}
	return time.Now().UTC()
}
