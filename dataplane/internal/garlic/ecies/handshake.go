package garlicecies

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"

	"gosuda.org/ivnp/cryptography"
	dataplanenoise "gosuda.org/ivnp/dataplane/internal/transport/noise"
	"gosuda.org/ivnp/internal/wire"
)

const (
	newSessionEphemeralLen = 32
	staticSectionLen       = 32 + 16
	replyTagLen            = 8
	replyKeySectionLen     = 16
	minNewSessionPayload   = 7 // DateTime block header and timestamp
	maxHybridSectionBytes  = 1568
	minX25519NewSessionLen = newSessionEphemeralLen + staticSectionLen + 16 + minNewSessionPayload
)

// minNewSessionLen returns the minimum wire length of a valid New Session
// message for cryptoType: 103B (X25519), 1303B (MLKEM768), or 1687B (MLKEM1024).
func minNewSessionLen(cryptoType uint16) (int, bool) {
	switch cryptoType {
	case 4:
		return minX25519NewSessionLen, true
	case 6:
		return minX25519NewSessionLen + 1184 + 16, true
	case 7:
		return minX25519NewSessionLen + 1568 + 16, true
	default:
		return 0, false
	}
}

var (
	ErrHandshake       = errors.New("garlic/ecies: invalid ECIES handshake")
	ErrHandshakeClosed = errors.New("garlic/ecies: handshake already consumed")
)

type pooledRandBuf struct {
	buf [32]byte
	r   io.Reader
}

var randBufPool = sync.Pool{
	New: func() any {
		return new(pooledRandBuf)
	},
}

func (p *pooledRandBuf) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func (p *pooledRandBuf) ReadByte() (byte, error) {
	if _, err := io.ReadFull(p.r, p.buf[:1]); err != nil {
		return 0, err
	}
	b := p.buf[0]
	p.buf[0] = 0
	return b, nil
}

// Initiator is a one-use ECIES IK or IKhfs new-session state. It deliberately
// contains no shared registry; a destination-scoped session manager owns one
// instance per concurrent handshake.
type Initiator struct {
	state           dataplanenoise.SymmetricState
	static          cryptography.X25519PrivateKey
	ephemeral       cryptography.X25519PrivateKey
	remoteStatic    [32]byte
	ephemeralEnc    [32]byte
	hybrid          *HybridInitiator
	hasState        bool
	hasStatic       bool
	hasRemoteStatic bool
	hasEphemeral    bool
	bound           bool
	created         bool
	closed          bool
	splitRoot       [32]byte
	splitSend       *cryptography.ChaCha20Poly1305
	splitReceive    *cryptography.ChaCha20Poly1305
	splitReady      bool
}

// Responder is the one-use peer state retained between a valid New Session and
// the corresponding New Session Reply.
type Responder struct {
	state             dataplanenoise.SymmetricState
	static            cryptography.X25519PrivateKey
	aliceEphemeral    [32]byte
	aliceStatic       [32]byte
	hybrid            *HybridResponder
	hasState          bool
	hasStatic         bool
	hasAliceEphemeral bool
	hasAliceStatic    bool
	bound             bool
	parsed            bool
	closed            bool
	splitRoot         [32]byte
	splitSend         *cryptography.ChaCha20Poly1305
	splitReceive      *cryptography.ChaCha20Poly1305
	splitReady        bool
}

// ReleaseSensitive discards all IVNP-owned ECIES handshake state.
func (h *Initiator) ReleaseSensitive() {
	if h == nil || h.closed {
		return
	}
	if h.hasState {
		h.state.ReleaseSensitive()
		h.hasState = false
	}
	if h.hasStatic {
		h.static.ReleaseSensitive()
		h.hasStatic = false
	}
	if h.hasEphemeral {
		h.ephemeral.ReleaseSensitive()
		h.hasEphemeral = false
	}
	if h.splitSend != nil {
		h.splitSend.ReleaseSensitive()
	}
	if h.splitReceive != nil {
		h.splitReceive.ReleaseSensitive()
	}
	if h.hybrid != nil {
		h.hybrid.ReleaseSensitive()
		h.hybrid = nil
	}
	clear(h.remoteStatic[:])
	clear(h.ephemeralEnc[:])
	clear(h.splitRoot[:])
	h.hasRemoteStatic = false
	h.splitSend, h.splitReceive = nil, nil
	h.closed = true
}

// ReleaseSensitive discards all IVNP-owned ECIES handshake state.
func (h *Responder) ReleaseSensitive() {
	if h == nil || h.closed {
		return
	}
	if h.hasState {
		h.state.ReleaseSensitive()
		h.hasState = false
	}
	if h.hasStatic {
		h.static.ReleaseSensitive()
		h.hasStatic = false
	}
	if h.splitSend != nil {
		h.splitSend.ReleaseSensitive()
	}
	if h.splitReceive != nil {
		h.splitReceive.ReleaseSensitive()
	}
	if h.hybrid != nil {
		h.hybrid.ReleaseSensitive()
		h.hybrid = nil
	}
	clear(h.aliceEphemeral[:])
	clear(h.aliceStatic[:])
	clear(h.splitRoot[:])
	h.hasAliceEphemeral = false
	h.hasAliceStatic = false
	h.splitSend, h.splitReceive = nil, nil
	h.closed = true
}

// NewInitiator prepares a bound IK session when bound is true, otherwise the
// unbound N-style variation. cryptoType is X25519 (4) or a registered hybrid
// LeaseSet2 type (6/7).
func NewInitiator(staticPrivate, remoteStatic []byte, cryptoType uint16, bound bool) (*Initiator, error) {
	return newInitiator(staticPrivate, remoteStatic, cryptoType, bound, nil)
}

func newInitiator(staticPrivate, remoteStatic []byte, cryptoType uint16, bound bool, random io.Reader) (*Initiator, error) {
	handshake := new(Initiator)
	if err := initInitiator(handshake, staticPrivate, remoteStatic, cryptoType, bound, random); err != nil {
		return nil, err
	}
	return handshake, nil
}

func initInitiator(h *Initiator, staticPrivate, remoteStatic []byte, cryptoType uint16, bound bool, random io.Reader) error {
	if h == nil {
		return ErrHandshake
	}
	*h = Initiator{bound: bound}
	if len(remoteStatic) != 32 {
		h.closed = true
		return cryptography.ErrKeyLength
	}
	if bound {
		if err := cryptography.InitX25519PrivateKey(&h.static, staticPrivate); err != nil {
			h.closed = true
			return err
		}
		h.hasStatic = true
	}
	copy(h.remoteStatic[:], remoteStatic)
	h.hasRemoteStatic = true

	if err := initInitiatorState(&h.state, &h.hybrid, cryptoType); err != nil {
		h.ReleaseSensitive()
		return err
	}
	h.hasState = true
	// Java's IKelg2+hs2 engine mixes the raw responder static key here. The
	// hs2 name does not change this pre-message input in Java I2P.
	if err := h.state.MixHash(h.remoteStatic[:]); err != nil {
		h.ReleaseSensitive()
		return err
	}
	if err := generateElligator2X25519To(&h.ephemeral, &h.ephemeralEnc, random); err != nil {
		h.ReleaseSensitive()
		return err
	}
	h.hasEphemeral = true
	return nil
}

// CreateUnboundNewSessionTo writes an unbound ECIES New Session directly into
// dst using stack-confined handshake state.
func CreateUnboundNewSessionTo(dst, remoteStatic []byte, cryptoType uint16, payload []byte) (int, error) {
	return createUnboundNewSessionTo(dst, remoteStatic, cryptoType, payload, nil)
}

func createUnboundNewSessionTo(dst, remoteStatic []byte, cryptoType uint16, payload []byte, random io.Reader) (int, error) {
	var handshake Initiator
	if err := initInitiator(&handshake, nil, remoteStatic, cryptoType, false, random); err != nil {
		return 0, err
	}
	n, err := handshake.CreateNewSession(dst, payload)
	handshake.ReleaseSensitive()
	return n, err
}

// NewResponder prepares a local ECIES receive context. The received New
// Session determines whether it is bound; callers should discard this value on
// any ParseNewSession error rather than retry it with attacker-controlled data.
func NewResponder(staticPrivate []byte, cryptoType uint16) (*Responder, error) {
	responder := new(Responder)
	if err := initResponder(responder, staticPrivate, cryptoType); err != nil {
		return nil, err
	}
	return responder, nil
}

func initResponder(h *Responder, staticPrivate []byte, cryptoType uint16) error {
	return initResponderWithStaticPub(h, staticPrivate, nil, cryptoType)
}

func newResponderWithStaticPub(staticPrivate, staticPub []byte, cryptoType uint16) (*Responder, error) {
	responder := new(Responder)
	if err := initResponderWithStaticPub(responder, staticPrivate, staticPub, cryptoType); err != nil {
		return nil, err
	}
	return responder, nil
}

func initResponderWithStaticPub(h *Responder, staticPrivate, staticPub []byte, cryptoType uint16) error {
	if h == nil {
		return ErrHandshake
	}
	*h = Responder{}
	if err := cryptography.InitX25519PrivateKey(&h.static, staticPrivate); err != nil {
		h.closed = true
		return err
	}
	h.hasStatic = true
	if err := initResponderState(&h.state, &h.hybrid, cryptoType); err != nil {
		h.ReleaseSensitive()
		return err
	}
	h.hasState = true
	var derivedPub [32]byte
	pub := staticPub
	if len(pub) != 32 {
		if err := h.static.PublicKey(&derivedPub); err != nil {
			h.ReleaseSensitive()
			return err
		}
		pub = derivedPub[:]
	}
	if err := h.state.MixHash(pub); err != nil {
		h.ReleaseSensitive()
		return err
	}
	return nil
}

// CreateNewSession writes an NS message: encoded Alice ephemeral, optional
// encrypted e1, encrypted binding/static section, then encrypted payload.
// payload must begin with a valid ECIES DateTime block; this layer enforces the
// minimum structural size while block-level validation remains its caller's job.
func (h *Initiator) CreateNewSession(dst, payload []byte) (int, error) {
	notReady := h == nil || h.closed || h.created
	if !notReady {
		notReady = !h.hasState || !h.hasEphemeral || !h.hasRemoteStatic
	}
	if notReady {
		return 0, ErrHandshakeClosed
	}
	if len(payload) < minNewSessionPayload {
		return 0, ErrHandshake
	}
	hybridLen := 0
	if h.hybrid != nil {
		hybridLen = h.hybrid.params.PublicKeySize + 16
	}
	total := newSessionEphemeralLen + hybridLen + staticSectionLen + len(payload) + 16
	if len(dst) < total {
		return 0, wire.ErrShortBuffer
	}
	copy(dst[:newSessionEphemeralLen], h.ephemeralEnc[:])
	var ephPub [32]byte
	if err := h.ephemeral.PublicKey(&ephPub); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	if err := h.state.MixHash(ephPub[:]); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	if err := mixDH(&h.state, &h.ephemeral, h.remoteStatic[:]); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	off := newSessionEphemeralLen
	if h.hybrid != nil {
		section, err := h.hybrid.EncryptE1(&h.state, dst[off:off+hybridLen])
		if err != nil || len(section) != hybridLen {
			h.ReleaseSensitive()
			return 0, handshakeError(err)
		}
		off += hybridLen
	}
	var binding [32]byte
	if h.bound {
		if err := h.static.PublicKey(&binding); err != nil {
			h.ReleaseSensitive()
			return 0, err
		}
	}
	section, err := h.state.EncryptAndHash(dst[off:off+staticSectionLen], binding[:])
	if err != nil || len(section) != staticSectionLen {
		h.ReleaseSensitive()
		return 0, handshakeError(err)
	}
	off += staticSectionLen
	if h.bound {
		if err = mixDH(&h.state, &h.static, h.remoteStatic[:]); err != nil {
			h.ReleaseSensitive()
			return 0, err
		}
	}
	section, err = h.state.EncryptAndHash(dst[off:total], payload)
	if err != nil || len(section) != len(payload)+16 {
		h.ReleaseSensitive()
		return 0, handshakeError(err)
	}
	h.created = true
	return total, nil
}

// ReplyTag returns the first destination-scoped NSR dispatch tag for this
// created New Session. It is derived from the authenticated handshake chain,
// never chosen by the caller or sent in the New Session.
func (h *Initiator) ReplyTag() ([replyTagLen]byte, error) {
	if h == nil || h.closed || !h.created || !h.hasState {
		return [replyTagLen]byte{}, ErrHandshakeClosed
	}
	return deriveReplyTag(h.state.ChainingKey()), nil
}

// ParseNewSession authenticates an NS message and returns its plaintext
// payload. payloadDst remains caller-owned and the returned view aliases it.
func (h *Responder) ParseNewSession(src, payloadDst []byte) ([]byte, error) {
	notReady := h == nil || h.closed || h.parsed || !h.hasState || !h.hasStatic
	if notReady {
		return nil, ErrHandshake
	}
	minLen := minX25519NewSessionLen
	if h.hybrid != nil {
		minLen += h.hybrid.params.PublicKeySize + 16
	}
	if len(src) < minLen {
		h.ReleaseSensitive()
		return nil, ErrHandshake
	}
	if err := cryptography.DecodeElligator2(h.aliceEphemeral[:], src[:newSessionEphemeralLen]); err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	h.hasAliceEphemeral = true
	if err := h.state.MixHash(h.aliceEphemeral[:]); err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	if err := mixDH(&h.state, &h.static, h.aliceEphemeral[:]); err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	off := newSessionEphemeralLen
	if h.hybrid != nil {
		hybridLen := h.hybrid.params.PublicKeySize + 16
		if len(src)-off < hybridLen+staticSectionLen+16+minNewSessionPayload {
			h.ReleaseSensitive()
			return nil, ErrHandshake
		}
		var e1Stack [maxHybridSectionBytes]byte
		var e1Dst []byte
		if h.hybrid.params.PublicKeySize <= len(e1Stack) {
			e1Dst = e1Stack[:h.hybrid.params.PublicKeySize]
		} else {
			e1Dst = make([]byte, h.hybrid.params.PublicKeySize)
		}
		err := h.hybrid.ConsumeE1(&h.state, e1Dst, src[off:off+hybridLen])
		clear(e1Dst)
		if err != nil {
			h.ReleaseSensitive()
			return nil, handshakeError(err)
		}
		off += hybridLen
	}
	var binding [32]byte
	plain, err := h.state.DecryptAndHash(binding[:], src[off:off+staticSectionLen])
	if err != nil || len(plain) != len(binding) {
		h.ReleaseSensitive()
		return nil, handshakeError(err)
	}
	off += staticSectionLen
	if binding != ([32]byte{}) {
		h.aliceStatic = binding
		h.hasAliceStatic = true
		h.bound = true
		if err = mixDH(&h.state, &h.static, h.aliceStatic[:]); err != nil {
			h.ReleaseSensitive()
			return nil, err
		}
	}
	if len(src)-off < 16 || len(payloadDst) < len(src)-off-16 {
		h.ReleaseSensitive()
		return nil, wire.ErrShortBuffer
	}
	payload, err := h.state.DecryptAndHash(payloadDst, src[off:])
	if err != nil || len(payload) < minNewSessionPayload {
		h.ReleaseSensitive()
		return nil, handshakeError(err)
	}
	h.parsed = true
	return payload, nil
}

// ReplyTag returns the first destination-scoped NSR dispatch tag for this
// parsed New Session. It is available only after authentication succeeds.
func (h *Responder) ReplyTag() ([replyTagLen]byte, error) {
	if h == nil || h.closed || !h.parsed || !h.hasState {
		return [replyTagLen]byte{}, ErrHandshakeClosed
	}
	return deriveReplyTag(h.state.ChainingKey()), nil
}

// CreateReply writes an NSR message for a successfully parsed bound session.
func (h *Responder) CreateReply(dst []byte, tag [replyTagLen]byte, payload []byte) (int, error) {
	createReplyRejected := h == nil || h.closed || !h.parsed || !h.bound || !h.hasState || !h.hasAliceStatic || !h.hasAliceEphemeral
	if !createReplyRejected {
		createReplyRejected = h.splitReady
	}
	if createReplyRejected {
		return 0, ErrHandshakeClosed
	}
	hybridLen := 0
	if h.hybrid != nil {
		hybridLen = h.hybrid.params.CiphertextSize + 16
	}
	total := replyTagLen + newSessionEphemeralLen + hybridLen + replyKeySectionLen + len(payload) + 16
	if len(dst) < total {
		return 0, wire.ErrShortBuffer
	}
	copy(dst[:replyTagLen], tag[:])
	if err := h.state.MixHash(tag[:]); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	var ephemeral cryptography.X25519PrivateKey
	var encoded [32]byte
	if err := generateElligator2X25519To(&ephemeral, &encoded, nil); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	defer ephemeral.ReleaseSensitive()
	off := replyTagLen
	copy(dst[off:off+newSessionEphemeralLen], encoded[:])
	off += newSessionEphemeralLen
	var ephPub [32]byte
	if err := ephemeral.PublicKey(&ephPub); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	if err := h.state.MixHash(ephPub[:]); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	if err := mixDH(&h.state, &ephemeral, h.aliceEphemeral[:]); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	if h.hybrid != nil {
		section, hybridErr := h.hybrid.EncryptEKEM(&h.state, dst[off:off+hybridLen])
		if hybridErr != nil || len(section) != hybridLen {
			h.ReleaseSensitive()
			return 0, handshakeError(hybridErr)
		}
		off += hybridLen
	}
	if err := mixDH(&h.state, &ephemeral, h.aliceStatic[:]); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	section, err := h.state.EncryptAndHash(dst[off:off+replyKeySectionLen], nil)
	if err != nil || len(section) != replyKeySectionLen {
		h.ReleaseSensitive()
		return 0, handshakeError(err)
	}
	off += replyKeySectionLen
	hash := h.state.Hash()
	h.splitRoot = h.state.ChainingKey()
	first, second, err := h.state.Split()
	h.hasState = false
	if err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	h.splitReceive, h.splitSend, h.splitReady = first, second, true
	attachKey, err := deriveAttachPayloadKey(h.splitSend)
	if err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	defer clear(attachKey[:])
	var nonce [cryptography.ChaChaNonceSize]byte
	if _, err = cryptography.SealChaCha20Poly1305To(dst[off:total], attachKey[:], nonce[:], payload, hash[:]); err != nil {
		h.ReleaseSensitive()
		return 0, err
	}
	return total, nil
}

// ParseReply authenticates an NSR produced for this bound initiator and
// returns its plaintext payload. The returned view aliases payloadDst.
func (h *Initiator) ParseReply(src, payloadDst []byte) ([]byte, error) {
	parseReplyRejected := h == nil || h.closed || !h.created || !h.bound || !h.hasState || !h.hasStatic || !h.hasEphemeral || h.splitReady
	if !parseReplyRejected {
		parseReplyRejected = len(src) < replyTagLen+newSessionEphemeralLen+replyKeySectionLen+16
	}
	if parseReplyRejected {
		return nil, ErrHandshake
	}
	tag := src[:replyTagLen]
	if err := h.state.MixHash(tag); err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	var bobEphemeral [32]byte
	if err := cryptography.DecodeElligator2(bobEphemeral[:], src[replyTagLen:replyTagLen+newSessionEphemeralLen]); err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	if err := h.state.MixHash(bobEphemeral[:]); err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	if err := mixDH(&h.state, &h.ephemeral, bobEphemeral[:]); err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	off := replyTagLen + newSessionEphemeralLen
	if h.hybrid != nil {
		hybridLen := h.hybrid.params.CiphertextSize + 16
		if len(src)-off < hybridLen+replyKeySectionLen+16 {
			h.ReleaseSensitive()
			return nil, ErrHandshake
		}
		var ekemStack [maxHybridSectionBytes]byte
		var ekemDst []byte
		if h.hybrid.params.CiphertextSize <= len(ekemStack) {
			ekemDst = ekemStack[:h.hybrid.params.CiphertextSize]
		} else {
			ekemDst = make([]byte, h.hybrid.params.CiphertextSize)
		}
		err := h.hybrid.ConsumeEKEM(&h.state, ekemDst, src[off:off+hybridLen])
		clear(ekemDst)
		if err != nil {
			h.ReleaseSensitive()
			return nil, handshakeError(err)
		}
		off += hybridLen
	}
	if err := mixDH(&h.state, &h.static, bobEphemeral[:]); err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	empty, err := h.state.DecryptAndHash(nil, src[off:off+replyKeySectionLen])
	if err != nil || len(empty) != 0 {
		h.ReleaseSensitive()
		return nil, fmt.Errorf("%w: NSR handshake section", handshakeError(err))
	}
	off += replyKeySectionLen
	if len(src)-off < 16 || len(payloadDst) < len(src)-off-16 {
		h.ReleaseSensitive()
		return nil, wire.ErrShortBuffer
	}
	hash := h.state.Hash()
	h.splitRoot = h.state.ChainingKey()
	first, second, err := h.state.Split()
	h.hasState = false
	if err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	h.splitSend, h.splitReceive, h.splitReady = first, second, true
	attachKey, err := deriveAttachPayloadKey(h.splitReceive)
	if err != nil {
		h.ReleaseSensitive()
		return nil, err
	}
	defer clear(attachKey[:])
	var nonce [cryptography.ChaChaNonceSize]byte
	payload, err := cryptography.OpenChaCha20Poly1305To(payloadDst, attachKey[:], nonce[:], src[off:], hash[:])
	if err != nil {
		h.ReleaseSensitive()
		return nil, fmt.Errorf("%w: NSR attached payload", handshakeError(err))
	}
	return payload, nil
}

// Split consumes a completed initiator handshake and returns the directional
// data-phase ciphers in send, receive order.
func (h *Initiator) Split() (send, receive *cryptography.ChaCha20Poly1305, err error) {
	_, send, receive, err = h.SplitWithRoot()
	return send, receive, err
}

// SplitWithRoot additionally returns the post-handshake chaining key required
// as the root key for both initial ratchet tag sets.
func (h *Initiator) SplitWithRoot() (root [32]byte, send, receive *cryptography.ChaCha20Poly1305, err error) {
	if h == nil || h.closed || !h.splitReady || h.splitSend == nil || h.splitReceive == nil {
		return root, nil, nil, ErrHandshakeClosed
	}
	root, send, receive = h.splitRoot, h.splitSend, h.splitReceive
	clear(h.splitRoot[:])
	h.splitSend, h.splitReceive, h.splitReady = nil, nil, false
	if h.hasState {
		h.state.ReleaseSensitive()
		h.hasState = false
	}
	if h.hasStatic {
		h.static.ReleaseSensitive()
		h.hasStatic = false
	}
	if h.hasEphemeral {
		h.ephemeral.ReleaseSensitive()
		h.hasEphemeral = false
	}
	if h.hybrid != nil {
		h.hybrid.ReleaseSensitive()
		h.hybrid = nil
	}
	clear(h.remoteStatic[:])
	clear(h.ephemeralEnc[:])
	h.hasRemoteStatic = false
	h.closed = true
	return root, send, receive, nil
}

// Split consumes a successfully parsed responder handshake and returns its
// directional data-phase ciphers in send, receive order.
func (h *Responder) Split() (send, receive *cryptography.ChaCha20Poly1305, err error) {
	_, send, receive, err = h.SplitWithRoot()
	return send, receive, err
}

// SplitWithRoot returns the same post-handshake chaining key as the initiator.
// Noise Split is initiator ordered, so responder cipher ownership is reversed.
func (h *Responder) SplitWithRoot() (root [32]byte, send, receive *cryptography.ChaCha20Poly1305, err error) {
	if h == nil || h.closed || !h.splitReady || h.splitSend == nil || h.splitReceive == nil {
		return root, nil, nil, ErrHandshakeClosed
	}
	root, send, receive = h.splitRoot, h.splitSend, h.splitReceive
	clear(h.splitRoot[:])
	h.splitSend, h.splitReceive, h.splitReady = nil, nil, false
	if h.hasState {
		h.state.ReleaseSensitive()
		h.hasState = false
	}
	if h.hasStatic {
		h.static.ReleaseSensitive()
		h.hasStatic = false
	}
	if h.hybrid != nil {
		h.hybrid.ReleaseSensitive()
		h.hybrid = nil
	}
	clear(h.aliceEphemeral[:])
	clear(h.aliceStatic[:])
	h.hasAliceEphemeral = false
	h.hasAliceStatic = false
	h.closed = true
	return root, send, receive, nil
}

func deriveAttachPayloadKey(cipher *cryptography.ChaCha20Poly1305) ([32]byte, error) {
	var key [32]byte
	if cipher == nil {
		return key, ErrHandshake
	}
	var split [32]byte
	if err := cipher.CopyKey(split[:]); err != nil {
		return key, err
	}
	defer clear(split[:])
	material := hkdf64(split[:], nil, "AttachPayloadKDF")
	defer clear(material[:])
	copy(key[:], material[:32])
	return key, nil
}

func initInitiatorState(state *dataplanenoise.SymmetricState, hybridOut **HybridInitiator, cryptoType uint16) error {
	name, err := protocolName(cryptoType)
	if err != nil {
		return err
	}
	dataplanenoise.InitSymmetricStateString(state, name)
	if err := state.MixHash(nil); err != nil {
		state.ReleaseSensitive()
		return err
	}
	if cryptoType == 4 {
		*hybridOut = nil
		return nil
	}
	hybrid, err := NewHybridInitiator(cryptoType)
	if err != nil {
		state.ReleaseSensitive()
		return err
	}
	*hybridOut = hybrid
	return nil
}

func initResponderState(state *dataplanenoise.SymmetricState, hybridOut **HybridResponder, cryptoType uint16) error {
	name, err := protocolName(cryptoType)
	if err != nil {
		return err
	}
	dataplanenoise.InitSymmetricStateString(state, name)
	if err := state.MixHash(nil); err != nil {
		state.ReleaseSensitive()
		return err
	}
	if cryptoType == 4 {
		*hybridOut = nil
		return nil
	}
	hybrid, err := NewHybridResponder(cryptoType)
	if err != nil {
		state.ReleaseSensitive()
		return err
	}
	*hybridOut = hybrid
	return nil
}

func generateElligator2X25519To(ephemeral *cryptography.X25519PrivateKey, encoded *[32]byte, random io.Reader) error {
	if random == nil {
		random = rand.Reader
	}
	rb := randBufPool.Get().(*pooledRandBuf)
	rb.r = random
	var pub [32]byte
	for range 128 {
		if _, err := io.ReadFull(random, rb.buf[:]); err != nil {
			clear(rb.buf[:])
			rb.r = nil
			randBufPool.Put(rb)
			clear(pub[:])
			ephemeral.ReleaseSensitive()
			return err
		}
		err := cryptography.InitX25519PrivateKey(ephemeral, rb.buf[:])
		clear(rb.buf[:])
		if err != nil {
			rb.r = nil
			randBufPool.Put(rb)
			clear(pub[:])
			ephemeral.ReleaseSensitive()
			return err
		}
		if err = ephemeral.PublicKey(&pub); err != nil {
			rb.r = nil
			randBufPool.Put(rb)
			clear(pub[:])
			ephemeral.ReleaseSensitive()
			return err
		}
		ok, encErr := cryptography.EncodeElligator2(encoded[:], pub[:], rb)
		if encErr != nil {
			clear(rb.buf[:])
			rb.r = nil
			randBufPool.Put(rb)
			clear(pub[:])
			ephemeral.ReleaseSensitive()
			return encErr
		}
		if ok {
			clear(rb.buf[:])
			rb.r = nil
			randBufPool.Put(rb)
			clear(pub[:])
			return nil
		}
		ephemeral.ReleaseSensitive()
	}
	clear(rb.buf[:])
	rb.r = nil
	randBufPool.Put(rb)
	clear(pub[:])
	ephemeral.ReleaseSensitive()
	return cryptography.ErrElligator
}

func protocolName(cryptoType uint16) (string, error) {
	if cryptoType == 4 {
		return "Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256", nil
	}
	params, known := cryptography.Parameters(cryptoType)
	if !known {
		return "", ErrHandshake
	}
	return params.NoiseIdentifier, nil
}

func mixDH(state *dataplanenoise.SymmetricState, private *cryptography.X25519PrivateKey, public []byte) error {
	var secret [32]byte
	if err := private.ECDH(&secret, public); err != nil {
		return err
	}
	err := state.MixKey(secret[:])
	clear(secret[:])
	return err
}

func handshakeError(err error) error {
	if err == nil {
		return ErrHandshake
	}
	return err
}
