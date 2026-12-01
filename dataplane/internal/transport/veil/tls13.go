package veil

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"time"

	"gosuda.org/ivnp/internal/wire"
)

const (
	TLSRecordChangeCipherSpec = uint8(20)
	TLSRecordAlert            = uint8(21)
	TLSRecordHandshake        = uint8(22)
	TLSRecordApplicationData  = uint8(23)

	TLSHandshakeClientHello         = uint8(1)
	TLSHandshakeServerHello         = uint8(2)
	TLSHandshakeEncryptedExtensions = uint8(8)
	TLSHandshakeCertificate         = uint8(11)
	TLSHandshakeCertificateVerify   = uint8(15)
	TLSHandshakeFinished            = uint8(20)
	TLSHandshakeKeyUpdate           = uint8(24)

	TLSVersion10 = uint16(0x0301)
	TLSVersion12 = uint16(0x0303)
	TLSVersion13 = uint16(0x0304)

	CipherSuiteAES128GCM        = uint16(0x1301)
	CipherSuiteAES256GCM        = uint16(0x1302)
	CipherSuiteChaCha20Poly1305 = uint16(0x1303)

	GroupX25519         = uint16(0x001d)
	GroupP256           = uint16(0x0017)
	GroupP384           = uint16(0x0018)
	GroupX25519MLKEM768 = uint16(0x11ec)

	SigSchemeECDSAP256SHA256 = uint16(0x0403)
	SigSchemeRSAPSSSHA256    = uint16(0x0804)
	SigSchemeRSAPKCS1SHA256  = uint16(0x0401)
	SigSchemeECDSAP384SHA384 = uint16(0x0503)
	SigSchemeRSAPSSSHA384    = uint16(0x0805)
	SigSchemeRSAPKCS1SHA384  = uint16(0x0501)
	SigSchemeRSAPSSSHA512    = uint16(0x0806)
	SigSchemeRSAPKCS1SHA512  = uint16(0x0601)
	SigSchemeEd25519         = uint16(0x0807)

	ExtServerName          = uint16(0x0000)
	ExtStatusRequest       = uint16(0x0005)
	ExtSupportedGroups     = uint16(0x000a)
	ExtECPointFormats      = uint16(0x000b)
	ExtSignatureAlgorithms = uint16(0x000d)
	ExtALPN                = uint16(0x0010)
	ExtSCT                 = uint16(0x0012)
	ExtPadding             = uint16(0x0015)
	ExtExtendedMasterSec   = uint16(0x0017)
	ExtCompressCertificate = uint16(0x001b)
	ExtSessionTicket       = uint16(0x0023)
	ExtSupportedVersions   = uint16(0x002b)
	ExtPSKKeyExchangeModes = uint16(0x002d)
	ExtKeyShare            = uint16(0x0033)
	ExtQUICTransportParams = uint16(0x0039)
	ExtApplicationSettings = uint16(0x4469)
	ExtRenegotiationInfo   = uint16(0xff01)
)

var (
	serverBindExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62499, 1, 1}
	certPadExtensionOID    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 62499, 1, 2}
	emptySHA256            = sha256.Sum256(nil)
	zeroHash32             [32]byte
)

// ClientHelloParams describes the fields encoded into a TLS 1.3 ClientHello.
type ClientHelloParams struct {
	SNI                 string
	ALPN                []string
	Random              [32]byte
	LegacySessionID     []byte // 32B for VTLS (TCP); 0B for VQUIC (RFC 9001 Section 8.4)
	KeyShareX25519      [32]byte
	QUICTransportParams []byte // non-empty for VQUIC
	GREASE              uint16 // e.g., 0x2a2a; 0 defaults to 0x2a2a
}

// ParsedClientHello holds zero-copy views extracted from a TLS 1.3 ClientHello.
type ParsedClientHello struct {
	Random              [32]byte
	LegacySessionID     []byte
	SNI                 string
	ALPN                []string
	KeyShareX25519      [32]byte
	HasKeyShareX25519   bool
	QUICTransportParams []byte
	SupportsTLS13       bool
	SupportsChaCha20    bool
	SupportsAES128GCM   bool
}

// ParsedServerHello holds fields extracted from a TLS 1.3 ServerHello.
type ParsedServerHello struct {
	Random          [32]byte
	LegacySessionID []byte
	CipherSuite     uint16
	KeyShareX25519  [32]byte
	HasKeyShare     bool
	SelectedTLS13   bool
}

// BuildClientHello encodes a Chrome-aligned RFC 8446 / RFC 9001 TLS 1.3
// ClientHello handshake message (leading 4-byte handshake header included)
// with RFC 8701 per-connection GREASE values and Chrome BoringSSL extension
// permutation.
func BuildClientHello(params ClientHelloParams) ([]byte, error) {
	if len(params.LegacySessionID) > 32 {
		return nil, ErrMalformedTLS
	}
	isQUIC := len(params.QUICTransportParams) > 0
	greaseCipher, greaseGroup, greaseVer, greaseExt1, greaseExt2 := resolveGREASESet(params.GREASE)
	alpn := params.ALPN
	if len(alpn) == 0 {
		if isQUIC {
			alpn = []string{"h3"}
		} else {
			alpn = []string{"h2", "http/1.1"}
		}
	}

	type rawExtension struct {
		extType uint16
		payload []byte
	}
	middle := make([]rawExtension, 0, 16)
	if params.SNI != "" {
		middle = append(middle, rawExtension{ExtServerName, encodeSNIExtension(params.SNI)})
	}
	if !isQUIC {
		middle = append(middle,
			rawExtension{ExtExtendedMasterSec, nil},
			rawExtension{ExtRenegotiationInfo, []byte{0x00}},
			rawExtension{ExtECPointFormats, []byte{0x01, 0x00}},
		)
	}
	middle = append(middle,
		rawExtension{ExtSupportedGroups, encodeUint16List(greaseGroup, GroupX25519, GroupP256, GroupP384)},
		rawExtension{ExtSessionTicket, nil},
		rawExtension{ExtALPN, encodeALPNExtension(alpn)},
		rawExtension{ExtStatusRequest, []byte{0x01, 0x00, 0x00, 0x00, 0x00}},
		rawExtension{ExtSignatureAlgorithms, encodeUint16List(
			SigSchemeECDSAP256SHA256,
			SigSchemeRSAPSSSHA256,
			SigSchemeRSAPKCS1SHA256,
			SigSchemeECDSAP384SHA384,
			SigSchemeRSAPSSSHA384,
			SigSchemeRSAPKCS1SHA384,
			SigSchemeRSAPSSSHA512,
			SigSchemeRSAPKCS1SHA512,
			SigSchemeEd25519,
		)},
		rawExtension{ExtSCT, nil},
		// RFC 8701 Section 3.1: GREASE key_share MUST match the GREASE entry in supported_groups.
		rawExtension{ExtKeyShare, encodeClientKeyShare(greaseGroup, params.KeyShareX25519)},
		rawExtension{ExtPSKKeyExchangeModes, []byte{0x01, 0x01}},
		rawExtension{ExtCompressCertificate, []byte{0x02, 0x00, 0x02}},
	)
	if isQUIC {
		middle = append(middle,
			rawExtension{ExtSupportedVersions, []byte{0x04, byte(greaseVer >> 8), byte(greaseVer), 0x03, 0x04}},
			rawExtension{ExtQUICTransportParams, params.QUICTransportParams},
		)
		if containsString(alpn, "h3") {
			middle = append(middle, rawExtension{ExtApplicationSettings, encodeALPNExtension([]string{"h3"})})
		}
	} else {
		middle = append(middle,
			rawExtension{ExtSupportedVersions, []byte{0x06, byte(greaseVer >> 8), byte(greaseVer), 0x03, 0x04, 0x03, 0x03}},
		)
		if containsString(alpn, "h2") {
			middle = append(middle, rawExtension{ExtApplicationSettings, encodeALPNExtension([]string{"h2"})})
		}
	}

	// Permute middle extensions per connection (Chrome 110+ BoringSSL behavior)
	// unless caller passed an explicit deterministic GREASE value for testing.
	if params.GREASE == 0 && len(middle) > 1 {
		permuteExtensions(middle)
	}

	exts := make([]byte, 0, 512)
	exts = appendExtension(exts, greaseExt1, nil)
	for _, ext := range middle {
		exts = appendExtension(exts, ext.extType, ext.payload)
	}
	exts = appendExtension(exts, greaseExt2, []byte{0x00})

	var suites []uint16
	if isQUIC {
		suites = []uint16{
			greaseCipher,
			CipherSuiteAES128GCM,
			CipherSuiteAES256GCM,
			CipherSuiteChaCha20Poly1305,
		}
	} else {
		// Exact Chrome TLS 1.3 + TLS 1.2 cipher suite offer order (16 suites).
		suites = []uint16{
			greaseCipher,
			CipherSuiteAES128GCM,
			CipherSuiteAES256GCM,
			CipherSuiteChaCha20Poly1305,
			0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xcca9, 0xcca8, 0xc013, 0xc014,
			0x009c, 0x009d, 0x002f, 0x0035,
		}
	}

	// Chrome BoringSSL F5-bug avoidance: pad TCP ClientHello to 517 bytes when
	// total handshake message length falls inside [256, 511].
	if !isQUIC {
		baseBodyLen := 2 + 32 + 1 + len(params.LegacySessionID) + 2 + len(suites)*2 + 2 + 2 + len(exts)
		totalMsgLen := 4 + baseBodyLen
		if totalMsgLen >= 256 && totalMsgLen < 512 {
			const chromePaddedClientHelloLen = 517
			padDataLen := max(chromePaddedClientHelloLen-totalMsgLen-4, 0)
			exts = appendExtension(exts, ExtPadding, make([]byte, padDataLen))
		}
	}

	body := make([]byte, 0, 2+32+1+len(params.LegacySessionID)+2+len(suites)*2+2+2+len(exts))
	body = binary.BigEndian.AppendUint16(body, TLSVersion12)
	body = append(body, params.Random[:]...)
	body = append(body, byte(len(params.LegacySessionID)))
	body = append(body, params.LegacySessionID...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(suites)*2))
	for _, suite := range suites {
		body = binary.BigEndian.AppendUint16(body, suite)
	}
	// Legacy compression methods: 1 method = null (0x00).
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	return wrapHandshake(TLSHandshakeClientHello, body), nil
}

// ParseClientHello parses a TLS 1.3 ClientHello handshake message without heap
// copies for slice fields.
func ParseClientHello(handshakeMsg []byte) (ParsedClientHello, error) {
	var parsed ParsedClientHello
	cursor := wire.NewCursor(handshakeMsg)
	msgType, err := cursor.ReadU8()
	if err != nil || msgType != TLSHandshakeClientHello {
		return parsed, ErrMalformedTLS
	}
	bodyLen, err := readUint24(&cursor)
	if err != nil || cursor.Remaining() != bodyLen {
		return parsed, ErrMalformedTLS
	}
	bodySlice, err := cursor.ReadBytes(bodyLen)
	if err != nil {
		return parsed, ErrMalformedTLS
	}
	body := wire.NewCursor(bodySlice)
	if _, err := body.ReadU16(); err != nil { // legacy_version
		return parsed, ErrMalformedTLS
	}
	randomSlice, err := body.ReadBytes(32)
	if err != nil {
		return parsed, ErrMalformedTLS
	}
	copy(parsed.Random[:], randomSlice)

	sessionIDLen, err := body.ReadU8()
	if err != nil || sessionIDLen > 32 {
		return parsed, ErrMalformedTLS
	}
	parsed.LegacySessionID, err = body.ReadBytes(int(sessionIDLen))
	if err != nil {
		return parsed, ErrMalformedTLS
	}

	cipherLen, err := body.ReadU16()
	if err != nil || cipherLen%2 != 0 || cipherLen == 0 {
		return parsed, ErrMalformedTLS
	}
	cipherBytes, err := body.ReadBytes(int(cipherLen))
	if err != nil {
		return parsed, ErrMalformedTLS
	}
	for i := 0; i < len(cipherBytes); i += 2 {
		switch binary.BigEndian.Uint16(cipherBytes[i : i+2]) {
		case CipherSuiteChaCha20Poly1305:
			parsed.SupportsChaCha20 = true
		case CipherSuiteAES128GCM:
			parsed.SupportsAES128GCM = true
		}
	}

	compLen, err := body.ReadU8()
	if err != nil || compLen == 0 {
		return parsed, ErrMalformedTLS
	}
	if _, err := body.ReadBytes(int(compLen)); err != nil {
		return parsed, ErrMalformedTLS
	}

	if body.Remaining() < 2 {
		return parsed, ErrMalformedTLS
	}
	extTotalLen, err := body.ReadU16()
	if err != nil || body.Remaining() < int(extTotalLen) {
		return parsed, ErrMalformedTLS
	}
	extSlice, err := body.ReadBytes(int(extTotalLen))
	if err != nil {
		return parsed, ErrMalformedTLS
	}
	if err := parseClientHelloExtensions(extSlice, &parsed); err != nil {
		return parsed, err
	}
	return parsed, nil
}

func parseClientHelloExtensions(extSlice []byte, parsed *ParsedClientHello) error {
	cursor := wire.NewCursor(extSlice)
	for cursor.Remaining() > 0 {
		extType, err := cursor.ReadU16()
		if err != nil {
			return ErrMalformedTLS
		}
		extLen, err := cursor.ReadU16()
		if err != nil {
			return ErrMalformedTLS
		}
		data, err := cursor.ReadBytes(int(extLen))
		if err != nil {
			return ErrMalformedTLS
		}
		if err := applyClientHelloExtension(extType, data, parsed); err != nil {
			return err
		}
	}
	return nil
}

func applyClientHelloExtension(extType uint16, data []byte, parsed *ParsedClientHello) error {
	switch extType {
	case ExtServerName:
		sni, err := parseSNIExtension(data)
		if err != nil {
			return err
		}
		parsed.SNI = sni
	case ExtALPN:
		alpn, err := parseALPNExtension(data)
		if err != nil {
			return err
		}
		parsed.ALPN = alpn
	case ExtSupportedVersions:
		if parseClientSupportedVersions(data) {
			parsed.SupportsTLS13 = true
		}
	case ExtKeyShare:
		if key, ok := parseClientKeyShareX25519(data); ok {
			parsed.KeyShareX25519 = key
			parsed.HasKeyShareX25519 = true
		}
	case ExtQUICTransportParams:
		parsed.QUICTransportParams = data
	}
	return nil
}

// BuildServerHello encodes an RFC 8446 TLS 1.3 ServerHello handshake message.
func BuildServerHello(random [32]byte, legacySessionID []byte, cipherSuite uint16, serverKeyShare [32]byte) []byte {
	var exts []byte
	exts = appendExtension(exts, ExtSupportedVersions, []byte{0x03, 0x04})
	keyShare := make([]byte, 4+32)
	binary.BigEndian.PutUint16(keyShare[0:2], GroupX25519)
	binary.BigEndian.PutUint16(keyShare[2:4], 32)
	copy(keyShare[4:], serverKeyShare[:])
	exts = appendExtension(exts, ExtKeyShare, keyShare)

	var body []byte
	body = binary.BigEndian.AppendUint16(body, TLSVersion12)
	body = append(body, random[:]...)
	body = append(body, byte(len(legacySessionID)))
	body = append(body, legacySessionID...)
	body = binary.BigEndian.AppendUint16(body, cipherSuite)
	body = append(body, 0x00) // legacy compression method
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	return wrapHandshake(TLSHandshakeServerHello, body)
}

// ParseServerHello parses an RFC 8446 TLS 1.3 ServerHello handshake message.
func ParseServerHello(handshakeMsg []byte) (ParsedServerHello, error) {
	var parsed ParsedServerHello
	cursor := wire.NewCursor(handshakeMsg)
	msgType, err := cursor.ReadU8()
	if err != nil || msgType != TLSHandshakeServerHello {
		return parsed, ErrMalformedTLS
	}
	bodyLen, err := readUint24(&cursor)
	if err != nil || cursor.Remaining() != bodyLen {
		return parsed, ErrMalformedTLS
	}
	bodySlice, err := cursor.ReadBytes(bodyLen)
	if err != nil {
		return parsed, ErrMalformedTLS
	}
	body := wire.NewCursor(bodySlice)
	if _, err := body.ReadU16(); err != nil {
		return parsed, ErrMalformedTLS
	}
	randomSlice, err := body.ReadBytes(32)
	if err != nil {
		return parsed, ErrMalformedTLS
	}
	copy(parsed.Random[:], randomSlice)
	sessionIDLen, err := body.ReadU8()
	if err != nil || sessionIDLen > 32 {
		return parsed, ErrMalformedTLS
	}
	parsed.LegacySessionID, err = body.ReadBytes(int(sessionIDLen))
	if err != nil {
		return parsed, ErrMalformedTLS
	}
	parsed.CipherSuite, err = body.ReadU16()
	if err != nil {
		return parsed, ErrMalformedTLS
	}
	if _, err := body.ReadU8(); err != nil {
		return parsed, ErrMalformedTLS
	}
	extTotalLen, err := body.ReadU16()
	if err != nil || body.Remaining() < int(extTotalLen) {
		return parsed, ErrMalformedTLS
	}
	extSlice, err := body.ReadBytes(int(extTotalLen))
	if err != nil {
		return parsed, ErrMalformedTLS
	}
	extCur := wire.NewCursor(extSlice)
	for extCur.Remaining() > 0 {
		extType, err := extCur.ReadU16()
		if err != nil {
			return parsed, ErrMalformedTLS
		}
		extLen, err := extCur.ReadU16()
		if err != nil {
			return parsed, ErrMalformedTLS
		}
		data, err := extCur.ReadBytes(int(extLen))
		if err != nil {
			return parsed, ErrMalformedTLS
		}
		applyServerHelloExtension(extType, data, &parsed)
	}
	return parsed, nil
}

func applyServerHelloExtension(extType uint16, data []byte, parsed *ParsedServerHello) {
	if extType == ExtSupportedVersions && len(data) == 2 && binary.BigEndian.Uint16(data) == TLSVersion13 {
		parsed.SelectedTLS13 = true
	}
	isX25519KeyShare := extType == ExtKeyShare && len(data) == 36 && binary.BigEndian.Uint16(data[0:2]) == GroupX25519
	if isX25519KeyShare && binary.BigEndian.Uint16(data[2:4]) == 32 {
		copy(parsed.KeyShareX25519[:], data[4:36])
		parsed.HasKeyShare = true
	}
}

// BuildEncryptedExtensions encodes TLS 1.3 EncryptedExtensions with ALPN and optional QUIC params.
func BuildEncryptedExtensions(alpn string, quicTransportParams []byte) []byte {
	var exts []byte
	if alpn != "" {
		exts = appendExtension(exts, ExtALPN, encodeALPNExtension([]string{alpn}))
	}
	if len(quicTransportParams) > 0 {
		exts = appendExtension(exts, ExtQUICTransportParams, quicTransportParams)
	}
	body := make([]byte, 2+len(exts))
	binary.BigEndian.PutUint16(body[:2], uint16(len(exts)))
	copy(body[2:], exts)
	return wrapHandshake(TLSHandshakeEncryptedExtensions, body)
}

// BuildBoundCertificate generates an ephemeral Ed25519 X.509 certificate carrying
// an HMAC-SHA256 binding under authKey and wraps it in a TLS 1.3 Certificate message.
func BuildBoundCertificate(sni string, authKey [32]byte, certPub ed25519.PublicKey, certPriv ed25519.PrivateKey, targetBytes int, now time.Time) ([]byte, error) {
	bindTag := computeServerBindTag(authKey, certPub)
	extraExts := []pkix.Extension{{Id: serverBindExtensionOID, Value: bindTag[:]}}
	if targetBytes > 700 {
		padLen := min(targetBytes-650, 2400)
		pad := make([]byte, padLen)
		_, _ = rand.Read(pad)
		extraExts = append(extraExts, pkix.Extension{Id: certPadExtensionOID, Value: pad})
	}
	serialBytes := make([]byte, 16)
	_, _ = rand.Read(serialBytes)
	serialBytes[0] &= 0x7f
	dnsNames := []string{sni}
	if sni == "" {
		dnsNames = []string{"localhost"}
	}
	template := &x509.Certificate{
		SerialNumber:    new(big.Int).SetBytes(serialBytes),
		Subject:         pkix.Name{CommonName: dnsNames[0]},
		DNSNames:        dnsNames,
		NotBefore:       now.Add(-24 * time.Hour),
		NotAfter:        now.Add(90 * 24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: extraExts,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, certPub, certPriv)
	if err != nil {
		return nil, err
	}
	// TLS 1.3 Certificate message: context(1B=0) || listLen(3B) || certLen(3B) || der || extLen(2B=0).
	entryLen := 3 + len(der) + 2
	body := make([]byte, 1+3+entryLen)
	body[0] = 0
	putUint24(body[1:4], entryLen)
	putUint24(body[4:7], len(der))
	copy(body[7:7+len(der)], der)
	return wrapHandshake(TLSHandshakeCertificate, body), nil
}

// VerifyBoundCertificate parses a TLS 1.3 Certificate message and verifies the
// REALITY-inspired server HMAC binding under authKey.
func VerifyBoundCertificate(certMsg []byte, authKey [32]byte) (ed25519.PublicKey, error) {
	cursor := wire.NewCursor(certMsg)
	msgType, err := cursor.ReadU8()
	if err != nil || msgType != TLSHandshakeCertificate {
		return nil, ErrMalformedTLS
	}
	bodyLen, err := readUint24(&cursor)
	if err != nil || cursor.Remaining() != bodyLen {
		return nil, ErrMalformedTLS
	}
	bodySlice, err := cursor.ReadBytes(bodyLen)
	if err != nil {
		return nil, ErrMalformedTLS
	}
	body := wire.NewCursor(bodySlice)
	ctxLen, err := body.ReadU8()
	if err != nil {
		return nil, ErrMalformedTLS
	}
	if _, err := body.ReadBytes(int(ctxLen)); err != nil {
		return nil, ErrMalformedTLS
	}
	listLen, err := readUint24(&body)
	if err != nil || listLen < 5 || body.Remaining() < listLen {
		return nil, ErrMalformedTLS
	}
	derLen, err := readUint24(&body)
	if err != nil || derLen == 0 {
		return nil, ErrMalformedTLS
	}
	der, err := body.ReadBytes(derLen)
	if err != nil {
		return nil, ErrMalformedTLS
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrMalformedTLS
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrServerBind
	}
	wantTag := computeServerBindTag(authKey, pub)
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(serverBindExtensionOID) && subtle.ConstantTimeCompare(ext.Value, wantTag[:]) == 1 {
			return pub, nil
		}
	}
	return nil, ErrServerBind
}

// BuildCertificateVerify encodes an RFC 8446 Section 4.4.3 server CertificateVerify message.
func BuildCertificateVerify(certPriv ed25519.PrivateKey, transcriptHash [32]byte) []byte {
	sigInput := certificateVerifyInput(transcriptHash)
	sig := ed25519.Sign(certPriv, sigInput)
	body := make([]byte, 4+len(sig))
	binary.BigEndian.PutUint16(body[0:2], SigSchemeEd25519)
	binary.BigEndian.PutUint16(body[2:4], uint16(len(sig)))
	copy(body[4:], sig)
	return wrapHandshake(TLSHandshakeCertificateVerify, body)
}

// VerifyCertificateVerify validates an RFC 8446 Section 4.4.3 server CertificateVerify signature.
func VerifyCertificateVerify(msg []byte, certPub ed25519.PublicKey, transcriptHash [32]byte) error {
	cursor := wire.NewCursor(msg)
	msgType, err := cursor.ReadU8()
	if err != nil || msgType != TLSHandshakeCertificateVerify {
		return ErrMalformedTLS
	}
	bodyLen, err := readUint24(&cursor)
	if err != nil || bodyLen < 4 || cursor.Remaining() != bodyLen {
		return ErrMalformedTLS
	}
	scheme, err := cursor.ReadU16()
	if err != nil || scheme != SigSchemeEd25519 {
		return ErrUnsupportedPeer
	}
	sigLen, err := cursor.ReadU16()
	if err != nil || int(sigLen) != ed25519.SignatureSize {
		return ErrMalformedTLS
	}
	sig, err := cursor.ReadBytes(int(sigLen))
	if err != nil || cursor.Remaining() != 0 {
		return ErrMalformedTLS
	}
	if !ed25519.Verify(certPub, certificateVerifyInput(transcriptHash), sig) {
		return ErrServerBind
	}
	return nil
}

// BuildFinished encodes an RFC 8446 Finished handshake message.
func BuildFinished(verifyData [32]byte) []byte {
	return wrapHandshake(TLSHandshakeFinished, verifyData[:])
}

// ParseFinished parses an RFC 8446 Finished handshake message.
func ParseFinished(msg []byte) ([32]byte, error) {
	var out [32]byte
	cursor := wire.NewCursor(msg)
	msgType, err := cursor.ReadU8()
	if err != nil || msgType != TLSHandshakeFinished {
		return out, ErrMalformedTLS
	}
	bodyLen, err := readUint24(&cursor)
	if err != nil || bodyLen != 32 || cursor.Remaining() != bodyLen {
		return out, ErrMalformedTLS
	}
	data, err := cursor.ReadBytes(32)
	if err != nil {
		return out, ErrMalformedTLS
	}
	copy(out[:], data)
	return out, nil
}

// BuildKeyUpdate encodes an RFC 8446 Section 4.6.3 KeyUpdate handshake message.
func BuildKeyUpdate(requestUpdate bool) []byte {
	req := byte(0)
	if requestUpdate {
		req = 1
	}
	return wrapHandshake(TLSHandshakeKeyUpdate, []byte{req})
}

// NextHandshakeMessage splits one complete TLS handshake message from stream.
func NextHandshakeMessage(stream []byte) (msgType uint8, raw, rest []byte, ok bool, err error) {
	if len(stream) < 4 {
		return 0, nil, stream, false, nil
	}
	msgType = stream[0]
	bodyLen := int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3])
	if bodyLen > 1<<18 {
		return 0, nil, nil, false, ErrMalformedTLS
	}
	total := 4 + bodyLen
	if len(stream) < total {
		return 0, nil, stream, false, nil
	}
	return msgType, stream[:total], stream[total:], true, nil
}

// HKDFExpandLabel implements RFC 8446 Section 7.1 HKDF-Expand-Label using SHA-256.
func HKDFExpandLabel(secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 2+1+len(fullLabel)+1+len(context))
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:3+len(fullLabel)], fullLabel)
	info[3+len(fullLabel)] = byte(len(context))
	copy(info[4+len(fullLabel):], context)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

// DeriveHandshakeSecrets derives RFC 8446 handshake secret and client/server handshake traffic secrets.
func DeriveHandshakeSecrets(tlsShared []byte, helloTranscriptHash [32]byte) (handshakeSecret, clientHS, serverHS [32]byte, err error) {
	defer func() {
		if err != nil {
			clear(handshakeSecret[:])
			clear(clientHS[:])
			clear(serverHS[:])
		}
	}()
	earlySecret, err := hkdf.Extract(sha256.New, zeroHash32[:], zeroHash32[:])
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(earlySecret)
	derived, err := HKDFExpandLabel(earlySecret, "derived", emptySHA256[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(derived)
	hs, err := hkdf.Extract(sha256.New, tlsShared, derived)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(hs)
	cHS, err := HKDFExpandLabel(hs, "c hs traffic", helloTranscriptHash[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(cHS)
	sHS, err := HKDFExpandLabel(hs, "s hs traffic", helloTranscriptHash[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(sHS)
	copy(handshakeSecret[:], hs)
	copy(clientHS[:], cHS)
	copy(serverHS[:], sHS)
	return handshakeSecret, clientHS, serverHS, nil
}

// DeriveAppSecrets derives RFC 8446 master secret and client/server application traffic secrets.
func DeriveAppSecrets(handshakeSecret [32]byte, serverFinishedTranscriptHash [32]byte) (clientApp, serverApp [32]byte, err error) {
	defer func() {
		if err != nil {
			clear(clientApp[:])
			clear(serverApp[:])
		}
	}()
	derived, err := HKDFExpandLabel(handshakeSecret[:], "derived", emptySHA256[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	defer clear(derived)
	master, err := hkdf.Extract(sha256.New, zeroHash32[:], derived)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	defer clear(master)
	cApp, err := HKDFExpandLabel(master, "c ap traffic", serverFinishedTranscriptHash[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	defer clear(cApp)
	sApp, err := HKDFExpandLabel(master, "s ap traffic", serverFinishedTranscriptHash[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	defer clear(sApp)
	copy(clientApp[:], cApp)
	copy(serverApp[:], sApp)
	return clientApp, serverApp, nil
}

// DeriveTrafficKeyIV derives RFC 8446 traffic key and IV from a traffic secret.
func DeriveTrafficKeyIV(secret [32]byte, keyLen, ivLen int) (key, iv []byte, err error) {
	key, err = HKDFExpandLabel(secret[:], "key", nil, keyLen)
	if err != nil {
		return nil, nil, err
	}
	iv, err = HKDFExpandLabel(secret[:], "iv", nil, ivLen)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	return key, iv, nil
}

// UpdateTrafficSecret derives the next RFC 8446 Section 7.2 application traffic secret.
func UpdateTrafficSecret(secret [32]byte) ([32]byte, error) {
	var next [32]byte
	out, err := HKDFExpandLabel(secret[:], "traffic upd", nil, 32)
	if err != nil {
		return next, err
	}
	copy(next[:], out)
	clear(out)
	return next, nil
}

// ComputeFinished computes the RFC 8446 Section 4.4.4 Finished verify_data MAC.
func ComputeFinished(baseSecret [32]byte, transcriptHash [32]byte) ([32]byte, error) {
	var out [32]byte
	finishedKey, err := HKDFExpandLabel(baseSecret[:], "finished", nil, 32)
	if err != nil {
		return out, err
	}
	defer clear(finishedKey)
	mac := hmac.New(sha256.New, finishedKey)
	_, _ = mac.Write(transcriptHash[:])
	copy(out[:], mac.Sum(nil))
	return out, nil
}

// GenerateX25519Key generates an ephemeral X25519 key pair.
func GenerateX25519Key() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func computeServerBindTag(authKey [32]byte, certPub ed25519.PublicKey) [32]byte {
	mac := hmac.New(sha256.New, authKey[:])
	_, _ = mac.Write([]byte(LabelServerBind))
	_, _ = mac.Write(certPub)
	var tag [32]byte
	copy(tag[:], mac.Sum(nil))
	return tag
}

func certificateVerifyInput(transcriptHash [32]byte) []byte {
	const contextStr = "TLS 1.3, server CertificateVerify\x00"
	buf := make([]byte, 64+len(contextStr)+32)
	copy(buf[:64], bytes.Repeat([]byte{0x20}, 64))
	copy(buf[64:64+len(contextStr)], contextStr)
	copy(buf[64+len(contextStr):], transcriptHash[:])
	return buf
}

var greaseTable = [16]uint16{
	0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a,
	0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
	0xcaca, 0xdada, 0xeaea, 0xfafa,
}

func isValidGREASE(value uint16) bool {
	return value != 0 && (value&0x0f0f) == 0x0a0a && (value>>8) == (value&0xff)
}

func resolveGREASESet(explicit uint16) (cipher, group, version, ext1, ext2 uint16) {
	if isValidGREASE(explicit) {
		alt := greaseTable[((explicit>>12)+3)&0x0f]
		return explicit, explicit, explicit, explicit, alt
	}
	var rnd [5]byte
	_, _ = rand.Read(rnd[:])
	cipher = greaseTable[rnd[0]&0x0f]
	group = greaseTable[rnd[1]&0x0f]
	version = greaseTable[rnd[2]&0x0f]
	ext1 = greaseTable[rnd[3]&0x0f]
	ext2Idx := rnd[4] & 0x0f
	if greaseTable[ext2Idx] == ext1 {
		ext2Idx = (ext2Idx + 1) & 0x0f
	}
	ext2 = greaseTable[ext2Idx]
	return cipher, group, version, ext1, ext2
}

func permuteExtensions[T any](items []T) {
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	for i := len(items) - 1; i > 0; i-- {
		j := int(rnd[i%len(rnd)]) % (i + 1)
		items[i], items[j] = items[j], items[i]
	}
}

func containsString(items []string, target string) bool {
	for _, s := range items {
		if s == target {
			return true
		}
	}
	return false
}

func wrapHandshake(msgType uint8, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = msgType
	putUint24(out[1:4], len(body))
	copy(out[4:], body)
	return out
}

func putUint24(dst []byte, v int) {
	dst[0] = byte(v >> 16)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v)
}

func readUint24(cursor *wire.Cursor) (int, error) {
	b, err := cursor.ReadBytes(3)
	if err != nil {
		return 0, err
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2]), nil
}

func appendExtension(dst []byte, extType uint16, payload []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, extType)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)))
	return append(dst, payload...)
}

func encodeUint16List(values ...uint16) []byte {
	out := make([]byte, 2+len(values)*2)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(values)*2))
	for i, v := range values {
		binary.BigEndian.PutUint16(out[2+i*2:4+i*2], v)
	}
	return out
}

func encodeSNIExtension(host string) []byte {
	entryLen := 1 + 2 + len(host)
	out := make([]byte, 2+entryLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(entryLen))
	out[2] = 0x00 // host_name
	binary.BigEndian.PutUint16(out[3:5], uint16(len(host)))
	copy(out[5:], host)
	return out
}

func parseSNIExtension(data []byte) (string, error) {
	cursor := wire.NewCursor(data)
	listLen, err := cursor.ReadU16()
	if err != nil || cursor.Remaining() < int(listLen) {
		return "", ErrMalformedTLS
	}
	sub := wire.NewCursor(data[2 : 2+listLen])
	for sub.Remaining() > 0 {
		nameType, err := sub.ReadU8()
		if err != nil {
			return "", ErrMalformedTLS
		}
		nameLen, err := sub.ReadU16()
		if err != nil {
			return "", ErrMalformedTLS
		}
		nameBytes, err := sub.ReadBytes(int(nameLen))
		if err != nil {
			return "", ErrMalformedTLS
		}
		if nameType == 0x00 {
			return string(nameBytes), nil
		}
	}
	return "", nil
}

func encodeALPNExtension(protocols []string) []byte {
	total := 0
	for _, proto := range protocols {
		total += 1 + len(proto)
	}
	out := make([]byte, 2+total)
	binary.BigEndian.PutUint16(out[0:2], uint16(total))
	offset := 2
	for _, proto := range protocols {
		out[offset] = byte(len(proto))
		offset++
		offset += copy(out[offset:], proto)
	}
	return out
}

func parseALPNExtension(data []byte) ([]string, error) {
	cursor := wire.NewCursor(data)
	listLen, err := cursor.ReadU16()
	if err != nil || cursor.Remaining() < int(listLen) {
		return nil, ErrMalformedTLS
	}
	sub := wire.NewCursor(data[2 : 2+listLen])
	var out []string
	for sub.Remaining() > 0 {
		l, err := sub.ReadU8()
		if err != nil || l == 0 {
			return nil, ErrMalformedTLS
		}
		b, err := sub.ReadBytes(int(l))
		if err != nil {
			return nil, ErrMalformedTLS
		}
		out = append(out, string(b))
	}
	return out, nil
}

func parseClientSupportedVersions(data []byte) bool {
	if len(data) < 3 || int(data[0])+1 != len(data) || data[0]%2 != 0 {
		return false
	}
	for i := 1; i < len(data); i += 2 {
		if binary.BigEndian.Uint16(data[i:i+2]) == TLSVersion13 {
			return true
		}
	}
	return false
}

func encodeClientKeyShare(grease uint16, x25519Pub [32]byte) []byte {
	// GREASE 1-byte key share + X25519 32-byte key share.
	entriesLen := (4 + 1) + (4 + 32)
	out := make([]byte, 2+entriesLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(entriesLen))
	binary.BigEndian.PutUint16(out[2:4], grease)
	binary.BigEndian.PutUint16(out[4:6], 1)
	out[6] = 0x00
	binary.BigEndian.PutUint16(out[7:9], GroupX25519)
	binary.BigEndian.PutUint16(out[9:11], 32)
	copy(out[11:43], x25519Pub[:])
	return out
}

func parseClientKeyShareX25519(data []byte) ([32]byte, bool) {
	var out [32]byte
	cursor := wire.NewCursor(data)
	listLen, err := cursor.ReadU16()
	if err != nil || cursor.Remaining() < int(listLen) {
		return out, false
	}
	sub := wire.NewCursor(data[2 : 2+listLen])
	for sub.Remaining() > 0 {
		group, err := sub.ReadU16()
		if err != nil {
			return out, false
		}
		keyLen, err := sub.ReadU16()
		if err != nil {
			return out, false
		}
		keyBytes, err := sub.ReadBytes(int(keyLen))
		if err != nil {
			return out, false
		}
		if group == GroupX25519 && len(keyBytes) == 32 {
			copy(out[:], keyBytes)
			return out, true
		}
		// Hybrid X25519MLKEM768 carries MLKEM768_ek[1184] || X25519_pk[32].
		if group == GroupX25519MLKEM768 && len(keyBytes) == 1184+32 {
			copy(out[:], keyBytes[1184:])
			return out, true
		}
	}
	return out, false
}
