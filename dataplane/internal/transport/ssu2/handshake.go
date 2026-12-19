package ssu2

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"gosuda.org/ivnp/cryptography"
	dataplanenoise "gosuda.org/ivnp/dataplane/internal/transport/noise"
	"gosuda.org/ivnp/internal/wire"
)

const HandshakeProtocol = "Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256"

var ErrHandshake = errors.New("ssu2: invalid handshake message")

// Initiator owns one SSU2 Noise XK exchange. The local static key is supplied
// when SessionConfirmed is built; remoteStatic and introKey are the `s` and
// `i` values selected from Bob's RouterInfo.
type Initiator struct {
	state            *dataplanenoise.SymmetricState
	introKey         [cryptography.ChaChaKeySize]byte
	remoteStatic     *ecdh.PublicKey
	ephemeral        *ecdh.PrivateKey
	peerEphemeral    *ecdh.PublicKey
	destinationID    uint64
	sourceID         uint64
	networkID        uint8
	requestHeaderKey [cryptography.ChaChaKeySize]byte
	confirmHeaderKey [cryptography.ChaChaKeySize]byte
	completed        bool
}

// Responder owns one parsed SessionRequest through SessionConfirmed. It must
// be discarded after any parse failure or after SessionConfirmed is accepted.
type Responder struct {
	state            *dataplanenoise.SymmetricState
	introKey         [cryptography.ChaChaKeySize]byte
	peerEphemeral    *ecdh.PublicKey
	ephemeral        *ecdh.PrivateKey
	destinationID    uint64
	sourceID         uint64
	networkID        uint8
	requestHeaderKey [cryptography.ChaChaKeySize]byte
	confirmHeaderKey [cryptography.ChaChaKeySize]byte
	completed        bool
}

// ReleaseSensitive abandons the handshake and overwrites IVNP-owned transcript,
// introduction, and header-key buffers.
func (i *Initiator) ReleaseSensitive() {
	if i == nil {
		return
	}
	if i.state != nil {
		i.state.ReleaseSensitive()
		i.state = nil
	}
	clear(i.introKey[:])
	clear(i.requestHeaderKey[:])
	clear(i.confirmHeaderKey[:])
	i.remoteStatic, i.ephemeral, i.peerEphemeral = nil, nil, nil
	i.completed = false
}

// ReleaseSensitive abandons the handshake and overwrites IVNP-owned transcript,
// introduction, and header-key buffers.
func (r *Responder) ReleaseSensitive() {
	if r == nil {
		return
	}
	if r.state != nil {
		r.state.ReleaseSensitive()
		r.state = nil
	}
	clear(r.introKey[:])
	clear(r.requestHeaderKey[:])
	clear(r.confirmHeaderKey[:])
	r.peerEphemeral, r.ephemeral = nil, nil
	r.completed = false
}

// NewInitiator prepares a one-use exchange. destinationID and sourceID are
// Alice's random nonzero connection IDs and must be distinct.
func NewInitiator(remoteStatic, introKey []byte, destinationID, sourceID uint64, networkID uint8) (*Initiator, error) {
	if len(introKey) != cryptography.ChaChaKeySize || destinationID == 0 || sourceID == 0 || SameConnectionID(destinationID, sourceID) {
		return nil, ErrHandshake
	}
	remote, err := ecdh.X25519().NewPublicKey(remoteStatic)
	if err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	state := dataplanenoise.Initialize(HandshakeProtocol)
	state.MixHash(nil)
	state.MixHash(remote.Bytes())
	var key [cryptography.ChaChaKeySize]byte
	copy(key[:], introKey)
	return &Initiator{state: state, introKey: key, remoteStatic: remote, ephemeral: ephemeral, destinationID: destinationID, sourceID: sourceID, networkID: networkID}, nil
}

// BuildSessionRequest writes an encrypted long-header SessionRequest. payload
// must contain a DateTime block and at least eight bytes of SSU2 blocks.
func (i *Initiator) BuildSessionRequest(dst, payload []byte, packetNumber uint32, token uint64) ([]byte, error) {
	if i == nil || i.state == nil || i.completed || i.ephemeral == nil || i.remoteStatic == nil {
		return nil, ErrHandshake
	}
	if !validHandshakePayload(payload) {
		return nil, ErrHandshake
	}
	total := LongHeaderLen + 32 + len(payload) + PacketTagLen
	if total < MinPacketLen || total > MaxIPv4PacketLen {
		return nil, ErrPacketLength
	}
	if len(dst) < total {
		return nil, wire.ErrShortBuffer
	}
	header := LongHeader{DestinationID: i.destinationID, PacketNumber: packetNumber, Type: SessionRequest, Version: Version, NetworkID: i.networkID, SourceID: i.sourceID, Token: token}
	if err := header.MarshalTo(dst[:LongHeaderLen]); err != nil {
		return nil, err
	}
	i.state.MixHash(dst[:LongHeaderLen])
	i.state.MixHash(i.ephemeral.PublicKey().Bytes())
	shared, err := i.ephemeral.ECDH(i.remoteStatic)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	if err = i.state.MixKey(shared); err != nil {
		return nil, err
	}
	if _, err = i.state.EncryptAndHash(dst[LongHeaderLen+32:total], payload); err != nil {
		return nil, err
	}
	i.requestHeaderKey = deriveHeaderKey(i.state.ChainingKey(), "SessCreateHeader")
	copy(dst[LongHeaderLen:LongHeaderLen+32], i.ephemeral.PublicKey().Bytes())
	if err = ProtectHeader(dst[:total], i.introKey[:], i.introKey[:], 48); err != nil {
		return nil, err
	}
	return dst[:total], nil
}

// PeekSessionRequest authenticates neither the ephemeral key nor the payload;
// it only removes enough header protection to validate a token before the
// responder performs an expensive X25519 operation. packet remains unchanged.
func PeekSessionRequest(packet, introKey []byte, networkID uint8) (LongHeader, error) {
	if len(packet) < LongHeaderLen+32+8+PacketTagLen || len(packet) > MaxIPv4PacketLen || len(introKey) != cryptography.ChaChaKeySize {
		return LongHeader{}, ErrHandshake
	}
	var raw [LongHeaderLen]byte
	copy(raw[8:16], packet[8:16])
	if err := xorHeaderMask(raw[8:16], introKey, packet[len(packet)-12:]); err != nil {
		return LongHeader{}, err
	}
	if PacketType(raw[12]) != SessionRequest || raw[13] != Version || raw[14] != networkID || raw[15] != 0 {
		return LongHeader{}, ErrHandshake
	}
	copy(raw[:8], packet[:8])
	copy(raw[16:], packet[16:LongHeaderLen])
	if err := xorHeaderMask(raw[:8], introKey, packet[len(packet)-24:len(packet)-12]); err != nil {
		return LongHeader{}, err
	}
	if err := maskHeaderExtension(raw[16:], introKey); err != nil {
		return LongHeader{}, err
	}
	header, err := ParseLongHeader(raw[:], networkID)
	if err != nil || header.Type != SessionRequest || header.DestinationID == 0 || header.SourceID == 0 || SameConnectionID(header.DestinationID, header.SourceID) {
		return LongHeader{}, ErrHandshake
	}
	return header, nil
}

// PeekDestinationID recovers the routing connection ID from a short-header
// packet without requiring the per-session second header key. packet remains
// unchanged, so it may subsequently be authenticated by a DataCipher or a
// ConfirmedReassembler.
func PeekDestinationID(packet, receiverIntroKey []byte) (uint64, error) {
	if len(packet) < MinPacketLen || len(packet) > MaxIPv4PacketLen || len(receiverIntroKey) != cryptography.ChaChaKeySize {
		return 0, ErrHandshake
	}
	var destination [8]byte
	copy(destination[:], packet[:8])
	if err := xorHeaderMask(destination[:], receiverIntroKey, packet[len(packet)-24:len(packet)-12]); err != nil {
		return 0, err
	}
	id := binary.BigEndian.Uint64(destination[:])
	if id == 0 {
		return 0, ErrHandshake
	}
	return id, nil
}

// PeekSessionConfirmed reports whether packet carries a valid SessionConfirmed
// short header matching destinationID without mutating packet in place.
func PeekSessionConfirmed(packet, introKey, confirmHeaderKey []byte, destinationID uint64) bool {
	if len(packet) < MinPacketLen || len(packet) > MaxIPv4PacketLen || len(introKey) != cryptography.ChaChaKeySize || len(confirmHeaderKey) != cryptography.ChaChaKeySize || destinationID == 0 {
		return false
	}
	var first [8]byte
	defer clear(first[:])
	copy(first[:], packet[:8])
	if err := xorHeaderMask(first[:], introKey, packet[len(packet)-24:len(packet)-12]); err != nil {
		return false
	}
	if binary.BigEndian.Uint64(first[:]) != destinationID {
		return false
	}
	var second [8]byte
	defer clear(second[:])
	copy(second[:], packet[8:16])
	if err := xorHeaderMask(second[:], confirmHeaderKey, packet[len(packet)-12:]); err != nil {
		return false
	}
	packetNumber := binary.BigEndian.Uint32(second[:4])
	packetType := PacketType(second[4])
	fragment := second[5]
	flags := binary.BigEndian.Uint16(second[6:8])
	if packetNumber != 0 || packetType != SessionConfirmed || flags != 0 {
		return false
	}
	count := fragment & 0x0f
	index := fragment >> 4
	return count > 0 && index < count
}

// ParseSessionRequest removes header protection and authenticates one complete
// SessionRequest. packet is modified in place and must be caller-owned.
func ParseSessionRequest(packet, staticPrivate, introKey []byte, networkID uint8) (*Responder, LongHeader, []byte, error) {
	if len(packet) < LongHeaderLen+32+8+PacketTagLen || len(packet) > MaxIPv4PacketLen || len(introKey) != cryptography.ChaChaKeySize {
		return nil, LongHeader{}, nil, ErrHandshake
	}
	if err := ProtectHeader(packet, introKey, introKey, 48); err != nil {
		return nil, LongHeader{}, nil, err
	}
	header, err := ParseLongHeader(packet[:LongHeaderLen], networkID)
	if err != nil || header.Type != SessionRequest || header.DestinationID == 0 || header.SourceID == 0 || SameConnectionID(header.DestinationID, header.SourceID) {
		return nil, LongHeader{}, nil, ErrHandshake
	}
	static, err := ecdh.X25519().NewPrivateKey(staticPrivate)
	if err != nil {
		return nil, LongHeader{}, nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(packet[LongHeaderLen : LongHeaderLen+32])
	if err != nil {
		return nil, LongHeader{}, nil, err
	}
	state := dataplanenoise.Initialize(HandshakeProtocol)
	keepState := false
	defer func() {
		if !keepState {
			state.ReleaseSensitive()
		}
	}()
	state.MixHash(nil)
	state.MixHash(static.PublicKey().Bytes())
	state.MixHash(packet[:LongHeaderLen])
	state.MixHash(peer.Bytes())
	shared, err := static.ECDH(peer)
	if err != nil {
		return nil, LongHeader{}, nil, err
	}
	defer clear(shared)
	if err = state.MixKey(shared); err != nil {
		return nil, LongHeader{}, nil, err
	}
	payload := make([]byte, len(packet)-(LongHeaderLen+32+PacketTagLen))
	plain, err := state.DecryptAndHash(payload, packet[LongHeaderLen+32:])
	if err != nil || !validHandshakePayload(plain) {
		return nil, LongHeader{}, nil, ErrHandshake
	}
	var key [cryptography.ChaChaKeySize]byte
	copy(key[:], introKey)
	responder := &Responder{
		state:            state,
		introKey:         key,
		peerEphemeral:    peer,
		destinationID:    header.DestinationID,
		sourceID:         header.SourceID,
		networkID:        networkID,
		requestHeaderKey: deriveHeaderKey(state.ChainingKey(), "SessCreateHeader"),
	}
	keepState = true
	return responder, header, plain, nil
}

// BuildSessionCreated writes Bob's response to a parsed SessionRequest.
func (r *Responder) BuildSessionCreated(dst, payload []byte, packetNumber uint32) ([]byte, error) {
	if r == nil || r.state == nil || r.peerEphemeral == nil || r.completed || r.ephemeral != nil {
		return nil, ErrHandshake
	}
	if !validHandshakePayload(payload) {
		return nil, ErrHandshake
	}
	total := LongHeaderLen + 32 + len(payload) + PacketTagLen
	if total < MinPacketLen || total > MaxIPv4PacketLen {
		return nil, ErrPacketLength
	}
	if len(dst) < total {
		return nil, wire.ErrShortBuffer
	}
	header := LongHeader{DestinationID: r.sourceID, PacketNumber: packetNumber, Type: SessionCreated, Version: Version, NetworkID: r.networkID, SourceID: r.destinationID}
	if err := header.MarshalTo(dst[:LongHeaderLen]); err != nil {
		return nil, err
	}
	r.state.MixHash(dst[:LongHeaderLen])
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	r.state.MixHash(ephemeral.PublicKey().Bytes())
	shared, err := ephemeral.ECDH(r.peerEphemeral)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	if err = r.state.MixKey(shared); err != nil {
		return nil, err
	}
	if _, err = r.state.EncryptAndHash(dst[LongHeaderLen+32:total], payload); err != nil {
		return nil, err
	}
	r.confirmHeaderKey = deriveHeaderKey(r.state.ChainingKey(), "SessionConfirmed")
	r.ephemeral = ephemeral
	copy(dst[LongHeaderLen:LongHeaderLen+32], ephemeral.PublicKey().Bytes())
	if err = ProtectHeader(dst[:total], r.introKey[:], r.requestHeaderKey[:], 48); err != nil {
		return nil, err
	}
	return dst[:total], nil
}

// ParseSessionCreated advances an initiator after removing Bob's header
// protection. packet is modified in place and must be caller-owned.
func (i *Initiator) ParseSessionCreated(packet []byte) (LongHeader, []byte, error) {
	if i == nil || i.state == nil || i.ephemeral == nil || i.completed || i.peerEphemeral != nil {
		return LongHeader{}, nil, ErrHandshake
	}
	if len(packet) < LongHeaderLen+32+8+PacketTagLen || len(packet) > MaxIPv4PacketLen {
		return LongHeader{}, nil, ErrHandshake
	}
	if err := ProtectHeader(packet, i.introKey[:], i.requestHeaderKey[:], 48); err != nil {
		return LongHeader{}, nil, err
	}
	header, err := ParseLongHeader(packet[:LongHeaderLen], i.networkID)
	if err != nil || header.Type != SessionCreated || header.DestinationID != i.sourceID || header.SourceID != i.destinationID || header.Token != 0 {
		return LongHeader{}, nil, ErrHandshake
	}
	peer, err := ecdh.X25519().NewPublicKey(packet[LongHeaderLen : LongHeaderLen+32])
	if err != nil {
		return LongHeader{}, nil, err
	}
	i.state.MixHash(packet[:LongHeaderLen])
	i.state.MixHash(peer.Bytes())
	shared, err := i.ephemeral.ECDH(peer)
	if err != nil {
		return LongHeader{}, nil, err
	}
	defer clear(shared)
	if err = i.state.MixKey(shared); err != nil {
		return LongHeader{}, nil, err
	}
	payload := make([]byte, len(packet)-(LongHeaderLen+32+PacketTagLen))
	plain, err := i.state.DecryptAndHash(payload, packet[LongHeaderLen+32:])
	if err != nil || !validHandshakePayload(plain) {
		return LongHeader{}, nil, ErrHandshake
	}
	i.peerEphemeral = peer
	i.confirmHeaderKey = deriveHeaderKey(i.state.ChainingKey(), "SessionConfirmed")
	return header, plain, nil
}

// BuildSessionConfirmed writes one unfragmented SessionConfirmed packet. The
// caller must use BuildSessionConfirmedFragments for RouterInfos that exceed a
// single datagram's MTU budget.
func (i *Initiator) BuildSessionConfirmed(dst, staticPrivate, payload []byte) ([]byte, error) {
	if i == nil || i.completed || i.peerEphemeral == nil || !validConfirmedPayload(payload) {
		return nil, ErrHandshake
	}
	total := ShortHeaderLen + 48 + len(payload) + PacketTagLen
	if total < MinPacketLen || total > MaxIPv4PacketLen {
		return nil, ErrPacketLength
	}
	if len(dst) < total {
		return nil, wire.ErrShortBuffer
	}
	static, err := ecdh.X25519().NewPrivateKey(staticPrivate)
	if err != nil {
		return nil, err
	}
	header := ShortHeader{DestinationID: i.destinationID, Type: SessionConfirmed, Fragment: 1}
	if err = header.MarshalTo(dst[:ShortHeaderLen]); err != nil {
		return nil, err
	}
	i.state.MixHash(dst[:ShortHeaderLen])
	if _, err = i.state.EncryptAndHash(dst[ShortHeaderLen:ShortHeaderLen+48], static.PublicKey().Bytes()); err != nil {
		return nil, err
	}
	shared, err := static.ECDH(i.peerEphemeral)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	if err = i.state.MixKey(shared); err != nil {
		return nil, err
	}
	if _, err = i.state.EncryptAndHash(dst[ShortHeaderLen+48:total], payload); err != nil {
		return nil, err
	}
	if err = ProtectHeader(dst[:total], i.introKey[:], i.confirmHeaderKey[:], 0); err != nil {
		return nil, err
	}
	i.completed = true
	return dst[:total], nil
}

// BuildSessionConfirmedFragments writes SessionConfirmed fragments for payloads
// whose RouterInfo does not fit in one datagram. Every returned packet is
// immutable for retransmission and uses packet number zero as required by SSU2.
func (i *Initiator) BuildSessionConfirmedFragments(staticPrivate, payload []byte, maxPacket int) ([][]byte, error) {
	if i == nil || i.completed || i.peerEphemeral == nil || !validConfirmedPayload(payload) {
		return nil, ErrHandshake
	}
	if maxPacket > MaxIPv4PacketLen {
		maxPacket = MaxIPv4PacketLen
	}
	if maxPacket < MinPacketLen {
		return nil, ErrPacketLength
	}
	ciphertextLen := 48 + len(payload) + PacketTagLen
	maxFragment := maxPacket - ShortHeaderLen
	if maxFragment < 24 {
		return nil, ErrPacketLength
	}
	count := (ciphertextLen + maxFragment - 1) / maxFragment
	if count < 1 || count > 15 || count*24 > ciphertextLen {
		return nil, ErrPacketLength
	}
	var fragSizes [15]int
	remaining := ciphertextLen
	for index := range count {
		n := min(remaining, maxFragment)
		fragSizes[index] = n
		remaining -= n
	}
	if count > 1 && fragSizes[count-1] < 24 {
		deficit := 24 - fragSizes[count-1]
		for index := count - 2; index >= 0 && deficit > 0; index-- {
			spare := fragSizes[index] - 24
			if spare <= 0 {
				continue
			}
			take := min(spare, deficit)
			fragSizes[index] -= take
			fragSizes[count-1] += take
			deficit -= take
		}
		if deficit > 0 {
			return nil, ErrPacketLength
		}
	}
	static, err := ecdh.X25519().NewPrivateKey(staticPrivate)
	if err != nil {
		return nil, err
	}
	header := ShortHeader{DestinationID: i.destinationID, Type: SessionConfirmed, Fragment: uint8(count)}
	var firstHeader [ShortHeaderLen]byte
	if err = header.MarshalTo(firstHeader[:]); err != nil {
		return nil, err
	}
	i.state.MixHash(firstHeader[:])
	ciphertext := make([]byte, ciphertextLen)
	if _, err = i.state.EncryptAndHash(ciphertext[:48], static.PublicKey().Bytes()); err != nil {
		return nil, err
	}
	shared, err := static.ECDH(i.peerEphemeral)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	if err = i.state.MixKey(shared); err != nil {
		return nil, err
	}
	if _, err = i.state.EncryptAndHash(ciphertext[48:], payload); err != nil {
		return nil, err
	}
	packets := make([][]byte, 0, count)
	offset := 0
	for index := range count {
		n := fragSizes[index]
		header.Fragment = uint8(index<<4 | count)
		packet := make([]byte, ShortHeaderLen+n)
		if err = header.MarshalTo(packet[:ShortHeaderLen]); err != nil {
			return nil, err
		}
		copy(packet[ShortHeaderLen:], ciphertext[offset:offset+n])
		if err = ProtectHeader(packet, i.introKey[:], i.confirmHeaderKey[:], 0); err != nil {
			return nil, err
		}
		packets = append(packets, packet)
		offset += n
	}
	if offset != len(ciphertext) {
		return nil, ErrHandshake
	}
	i.completed = true
	return packets, nil
}

// ConfirmedReassembler bounds one pending fragmented SessionConfirmed. It
// buffers encrypted fragments until all arrive, then authenticates them as a
// single Noise payload using fragment zero's header as associated data.
type ConfirmedReassembler struct {
	responder *Responder
	total     uint8
	count     uint8
	header    [ShortHeaderLen]byte
	fragments [15][]byte
}

func NewConfirmedReassembler(responder *Responder) *ConfirmedReassembler {
	return &ConfirmedReassembler{responder: responder}
}

// ReleaseSensitive clears retained fragment ciphertext and releases the
// unpromoted responder state.
func (r *ConfirmedReassembler) ReleaseSensitive() {
	if r == nil {
		return
	}
	for i := range r.fragments {
		clear(r.fragments[i])
		r.fragments[i] = nil
	}
	clear(r.header[:])
	r.total, r.count = 0, 0
	if r.responder != nil {
		r.responder.ReleaseSensitive()
		r.responder = nil
	}
}

// PeekSessionConfirmed reports whether packet carries a SessionConfirmed short
// header addressed to this pending handshake without mutating packet in place.
func (r *ConfirmedReassembler) PeekSessionConfirmed(packet []byte) bool {
	if r == nil || r.responder == nil || r.responder.completed {
		return false
	}
	return PeekSessionConfirmed(packet, r.responder.introKey[:], r.responder.confirmHeaderKey[:], r.responder.destinationID)
}

// Add accepts one caller-owned packet. complete is true only after a complete,
// authenticated SessionConfirmed has been returned. Duplicate fragments are
// ignored before transcript processing so a valid retransmission remains safe.
func (r *ConfirmedReassembler) Add(packet []byte) (static, payload []byte, complete bool, err error) {
	if r == nil || r.responder == nil || r.responder.completed || len(packet) < MinPacketLen || len(packet) > MaxIPv4PacketLen {
		return nil, nil, false, ErrHandshake
	}
	if err = ProtectHeader(packet, r.responder.introKey[:], r.responder.confirmHeaderKey[:], 0); err != nil {
		return nil, nil, false, err
	}
	header, err := ParseShortHeader(packet[:ShortHeaderLen])
	if err != nil || header.Type != SessionConfirmed || header.DestinationID != r.responder.destinationID {
		return nil, nil, false, ErrHandshake
	}
	total := header.Fragment & 0x0f
	index := header.Fragment >> 4
	if total == 1 && index == 0 {
		static, payload, err = r.responder.parseSessionConfirmed(packet[:ShortHeaderLen], packet[ShortHeaderLen:])
		if err != nil {
			return nil, nil, false, err
		}
		return static, payload, true, nil
	}
	if total < 2 || index >= total {
		return nil, nil, false, ErrHandshake
	}
	if r.total == 0 {
		r.total = total
	} else if r.total != total {
		return nil, nil, false, ErrHandshake
	}
	if r.fragments[index] != nil {
		return nil, nil, false, nil
	}
	r.fragments[index] = append([]byte(nil), packet[ShortHeaderLen:]...)
	r.count++
	if index == 0 {
		copy(r.header[:], packet[:ShortHeaderLen])
	}
	if r.count != r.total || r.fragments[0] == nil {
		return nil, nil, false, nil
	}
	totalLen := 0
	for index := 0; index < int(r.total); index++ {
		if r.fragments[index] == nil {
			return nil, nil, false, nil
		}
		totalLen += len(r.fragments[index])
	}
	ciphertext := make([]byte, 0, totalLen)
	for index := 0; index < int(r.total); index++ {
		ciphertext = append(ciphertext, r.fragments[index]...)
	}
	static, payload, err = r.responder.parseSessionConfirmed(r.header[:], ciphertext)
	if err != nil {
		return nil, nil, false, err
	}
	return static, payload, true, nil
}

// ParseSessionConfirmed authenticates one unfragmented SessionConfirmed and
// returns Alice's static key and its required RouterInfo-first payload.
func (r *Responder) ParseSessionConfirmed(packet []byte) ([]byte, []byte, error) {
	if r == nil || r.completed || r.ephemeral == nil || len(packet) < ShortHeaderLen+48+PacketTagLen || len(packet) > MaxIPv4PacketLen {
		return nil, nil, ErrHandshake
	}
	if err := ProtectHeader(packet, r.introKey[:], r.confirmHeaderKey[:], 0); err != nil {
		return nil, nil, err
	}
	header, err := ParseShortHeader(packet[:ShortHeaderLen])
	if err != nil || header.Type != SessionConfirmed || header.DestinationID != r.destinationID || header.Fragment != 1 {
		return nil, nil, ErrHandshake
	}
	return r.parseSessionConfirmed(packet[:ShortHeaderLen], packet[ShortHeaderLen:])
}

func (r *Responder) parseSessionConfirmed(header, ciphertext []byte) ([]byte, []byte, error) {
	if r == nil || r.state == nil || r.ephemeral == nil || r.completed {
		return nil, nil, ErrHandshake
	}
	if len(header) != ShortHeaderLen || len(ciphertext) < 48+PacketTagLen {
		return nil, nil, ErrHandshake
	}
	r.state.MixHash(header)
	var static [32]byte
	plainStatic, err := r.state.DecryptAndHash(static[:], ciphertext[:48])
	if err != nil || len(plainStatic) != len(static) {
		return nil, nil, ErrHandshake
	}
	peer, err := ecdh.X25519().NewPublicKey(static[:])
	if err != nil {
		return nil, nil, err
	}
	shared, err := r.ephemeral.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	defer clear(shared)
	if err = r.state.MixKey(shared); err != nil {
		return nil, nil, err
	}
	payload := make([]byte, len(ciphertext)-(48+PacketTagLen))
	plain, err := r.state.DecryptAndHash(payload, ciphertext[48:])
	if err != nil || !validConfirmedPayload(plain) {
		return nil, nil, ErrHandshake
	}
	r.completed = true
	return append([]byte(nil), static[:]...), plain, nil
}

// DataCiphers derives directional data packet ciphers after SessionConfirmed.
// localIntro is Alice's RouterInfo `i` key. The initiator's first result sends
// to Bob; its second result receives from Bob.
func (i *Initiator) DataCiphers(localIntro []byte) (*DataCipher, *DataCipher, error) {
	if i == nil || !i.completed || i.state == nil {
		return nil, nil, ErrHandshake
	}
	send, receive, err := deriveDataCiphers(i.state, localIntro, i.introKey[:], true)
	if err == nil {
		i.ReleaseSensitive()
	}
	return send, receive, err
}

// DataCiphers derives directional data packet ciphers after SessionConfirmed.
// peerIntro is Alice's RouterInfo `i` key. The responder's first result sends
// to Alice; its second result receives from Alice.
func (r *Responder) DataCiphers(peerIntro []byte) (*DataCipher, *DataCipher, error) {
	if r == nil || !r.completed || r.state == nil {
		return nil, nil, ErrHandshake
	}
	send, receive, err := deriveDataCiphers(r.state, r.introKey[:], peerIntro, false)
	if err == nil {
		r.ReleaseSensitive()
	}
	return send, receive, err
}

func deriveDataCiphers(state *dataplanenoise.SymmetricState, localIntro, peerIntro []byte, initiator bool) (*DataCipher, *DataCipher, error) {
	if state == nil || len(localIntro) != cryptography.ChaChaKeySize || len(peerIntro) != cryptography.ChaChaKeySize {
		return nil, nil, ErrHandshake
	}
	chain := state.ChainingKey()
	split := hkdfExpand64(chain[:], nil, nil)
	abKey := hkdfExpand64(split[:32], nil, []byte("HKDFSSU2DataKeys"))
	baKey := hkdfExpand64(split[32:], nil, []byte("HKDFSSU2DataKeys"))
	defer clear(chain[:])
	defer clear(split[:])
	defer clear(abKey[:])
	defer clear(baKey[:])
	if initiator {
		send, err := NewDataCipher(abKey[:32], peerIntro, abKey[32:])
		if err != nil {
			return nil, nil, err
		}
		receive, err := NewDataCipher(baKey[:32], localIntro, baKey[32:])
		if err != nil {
			send.ReleaseSensitive()
			return nil, nil, err
		}
		return send, receive, nil
	}
	send, err := NewDataCipher(baKey[:32], peerIntro, baKey[32:])
	if err != nil {
		return nil, nil, err
	}
	receive, err := NewDataCipher(abKey[:32], localIntro, abKey[32:])
	if err != nil {
		send.ReleaseSensitive()
		return nil, nil, err
	}
	return send, receive, nil
}

func deriveHeaderKey(chain [32]byte, label string) [cryptography.ChaChaKeySize]byte {
	return hkdfExpand(chain[:], nil, []byte(label))
}

func hkdfExpand(salt, input, info []byte) [cryptography.ChaChaKeySize]byte {
	expanded := hkdfExpand64(salt, input, info)
	defer clear(expanded[:])
	var out [cryptography.ChaChaKeySize]byte
	copy(out[:], expanded[:32])
	return out
}

func hkdfExpand64(salt, input, info []byte) [64]byte {
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write(input)
	prk := mac.Sum(nil)
	mac = hmac.New(sha256.New, prk)
	_, _ = mac.Write(info)
	_, _ = mac.Write([]byte{1})
	first := mac.Sum(nil)
	mac = hmac.New(sha256.New, prk)
	_, _ = mac.Write(first)
	_, _ = mac.Write(info)
	_, _ = mac.Write([]byte{2})
	second := mac.Sum(nil)
	var out [64]byte
	copy(out[:32], first)
	copy(out[32:], second)
	clear(prk)
	clear(first)
	clear(second)
	return out
}

func validHandshakePayload(payload []byte) bool {
	if len(payload) < 8 {
		return false
	}
	iterator := NewBlockIterator(payload)
	dateTime := false
	for {
		block, ok, err := iterator.Next()
		if err != nil {
			return false
		}
		if !ok {
			return dateTime
		}
		if block.Type == BlockDateTime {
			if dateTime {
				return false
			}
			dateTime = true
		}
	}
}

func validConfirmedPayload(payload []byte) bool {
	iterator := NewBlockIterator(payload)
	block, ok, err := iterator.Next()
	if err != nil || !ok || block.Type != BlockRouterInfo {
		return false
	}
	for {
		block, ok, err = iterator.Next()
		if err != nil {
			return false
		}
		if !ok {
			return true
		}
		if block.Type != BlockOptions && block.Type != BlockI2NP && block.Type != BlockPadding {
			return false
		}
	}
}

// MarshalBlock appends a caller-owned SSU2 block. It is useful for handshake
// DateTime and RouterInfo payload construction.
func MarshalBlock(dst []byte, kind uint8, data []byte) ([]byte, error) {
	if len(data) > 0xffff {
		return nil, ErrPacketLength
	}
	start := len(dst)
	dst = append(dst, make([]byte, 3+len(data))...)
	dst[start] = kind
	binary.BigEndian.PutUint16(dst[start+1:start+3], uint16(len(data)))
	copy(dst[start+3:], data)
	return dst, nil
}
