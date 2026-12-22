package veil

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"hash"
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

	SigSchemeRSAPKCS1SHA1    = uint16(0x0201)
	SigSchemeECDSAP256SHA256 = uint16(0x0403)
	SigSchemeRSAPSSSHA256    = uint16(0x0804)
	SigSchemeRSAPKCS1SHA256  = uint16(0x0401)
	SigSchemeECDSAP384SHA384 = uint16(0x0503)
	SigSchemeRSAPSSSHA384    = uint16(0x0805)
	SigSchemeRSAPKCS1SHA384  = uint16(0x0501)
	SigSchemeRSAPSSSHA512    = uint16(0x0806)
	SigSchemeRSAPKCS1SHA512  = uint16(0x0601)
	SigSchemeEd25519         = uint16(0x0807)
	SigSchemeMLDSA44         = uint16(0x0904)
	SigSchemeMLDSA65         = uint16(0x0905)
	SigSchemeMLDSA87         = uint16(0x0906)

	ExtServerName                = uint16(0x0000)
	ExtStatusRequest             = uint16(0x0005)
	ExtSupportedGroups           = uint16(0x000a)
	ExtECPointFormats            = uint16(0x000b)
	ExtSignatureAlgorithms       = uint16(0x000d)
	ExtALPN                      = uint16(0x0010)
	ExtSCT                       = uint16(0x0012)
	ExtPadding                   = uint16(0x0015)
	ExtExtendedMasterSec         = uint16(0x0017)
	ExtCompressCertificate       = uint16(0x001b)
	ExtSessionTicket             = uint16(0x0023)
	ExtSupportedVersions         = uint16(0x002b)
	ExtPSKKeyExchangeModes       = uint16(0x002d)
	ExtKeyShare                  = uint16(0x0033)
	ExtQUICTransportParams       = uint16(0x0039)
	ExtApplicationSettingsLegacy = uint16(0x4469)
	ExtApplicationSettings       = uint16(0x44cd)
	ExtTrustAnchors              = uint16(0xca34)
	ExtEncryptedClientHello      = uint16(0xfe0d)
	ExtRenegotiationInfo         = uint16(0xff01)
)

// chromeTrustAnchorsPayload is the exact TLS Trust Anchor Identifiers (0xca34)
// extension payload observed in Google Chrome 158 BoringSSL ClientHellos.
var chromeTrustAnchorsPayload = mustDecodeHex(
	"00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df130212" +
		"0582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d0109" +
		"08839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a" +
		"648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d67909" +
		"0704d679090804d679090a04d679090b04d679090c04d679090d04d679090f",
)

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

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
	KeyShareMLKEM768    []byte // optional 1184B FIPS 203 ML-KEM-768 encapsulation key; generated if empty
	QUICTransportParams []byte // non-empty for VQUIC
	GREASE              uint16 // non-zero enables deterministic GREASE/ECH/order for tests
}

// ParsedClientHello holds zero-copy views extracted from a TLS 1.3 ClientHello.
type ParsedClientHello struct {
	Random              [32]byte
	LegacySessionID     []byte
	SNI                 string
	ALPN                []string
	KeyShareX25519      [32]byte
	HasKeyShareX25519   bool
	KeyShareMLKEM768    []byte // zero-copy 1184B ML-KEM-768 encapsulation key view
	HasKeyShareMLKEM768 bool
	QUICTransportParams []byte
	SupportsTLS13       bool
	SupportsChaCha20    bool
	SupportsAES128GCM   bool
	OffersEd25519       bool
}

// ParsedServerHello holds fields extracted from a TLS 1.3 ServerHello.
type ParsedServerHello struct {
	Random             [32]byte
	LegacySessionID    []byte
	CipherSuite        uint16
	KeyShareGroup      uint16
	KeyShareX25519     [32]byte
	KeyShareMLKEM768CT []byte // zero-copy 1088B ML-KEM-768 ciphertext view
	HasKeyShare        bool
	SelectedTLS13      bool
	KeyShareFirst      bool
}

// KeyShareGroupName returns a canonical human-readable name for group.
func KeyShareGroupName(group uint16) string {
	switch group {
	case GroupX25519MLKEM768:
		return "X25519MLKEM768"
	case GroupX25519:
		return "X25519"
	default:
		return "unknown"
	}
}

// CombineX25519MLKEM768SharedSecret concatenates the 32-byte ML-KEM-768 shared
// secret followed by the 32-byte X25519 shared secret per RFC 10024. Callers
// must wipe the returned array with clear after HKDF derivation.
func CombineX25519MLKEM768SharedSecret(mlkemSS, x25519SS []byte) ([64]byte, error) {
	var combined [64]byte
	if len(mlkemSS) != mlkem.SharedKeySize || len(x25519SS) != 32 {
		return combined, ErrMalformedTLS
	}
	copy(combined[:mlkem.SharedKeySize], mlkemSS)
	copy(combined[mlkem.SharedKeySize:], x25519SS)
	return combined, nil
}

// ServerAllowsPQForSNI reports whether a Veil server should negotiate
// X25519MLKEM768 (0x11ec) for sni so its ServerHello matches the real fallback
// origin's post-quantum capability. Built-in catalog hosts follow FlagServerPQ;
// non-catalog operator domains enable PQ only for loopback fallback targets or
// explicit forceCustomPQ opt-in.
func ServerAllowsPQForSNI(sni, fallbackAddr string, forceCustomPQ bool) bool {
	if profile, ok := LookupSNIProfile(sni); ok {
		return profile.SupportsServerPQ()
	}
	return IsLoopbackFallbackAddr(fallbackAddr) || forceCustomPQ
}

// BuildClientHello encodes a Chrome 158 BoringSSL / QUICHE-aligned RFC 8446 /
// RFC 9001 TLS 1.3 ClientHello handshake message (leading 4-byte handshake
// header included), including FIPS 203 X25519MLKEM768 hybrid key share, ALPS
// (0x44cd), Trust Anchors (0xca34), ECH GREASE (0xfe0d), and per-connection
// extension permutation.
func BuildClientHello(params ClientHelloParams) ([]byte, error) {
	if len(params.LegacySessionID) > 32 {
		return nil, ErrMalformedTLS
	}
	isQUIC := len(params.QUICTransportParams) > 0
	deterministic := params.GREASE != 0
	mlkemEK, err := resolveMLKEM768EncapsulationKey(params.KeyShareMLKEM768, deterministic)
	if err != nil {
		return nil, err
	}
	alpn := params.ALPN
	if len(alpn) == 0 {
		if isQUIC {
			alpn = []string{"h3"}
		} else {
			alpn = []string{"h2", "http/1.1"}
		}
	}

	var exts []byte
	var suites []uint16
	if isQUIC {
		exts, suites = buildChromeQUICClientHelloParts(params, alpn, mlkemEK, deterministic)
	} else {
		exts, suites = buildChromeTCPClientHelloParts(params, alpn, mlkemEK, deterministic)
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

type rawTLSExtension struct {
	extType uint16
	payload []byte
}

func buildChromeTCPClientHelloParts(params ClientHelloParams, alpn []string, mlkemEK []byte, deterministic bool) ([]byte, []uint16) {
	greaseCipher, greaseGroup, greaseVer, greaseSig, greaseExt1, greaseExt2 := resolveGREASESet(params.GREASE)
	middle := make([]rawTLSExtension, 0, 17)
	if params.SNI != "" {
		middle = append(middle, rawTLSExtension{ExtServerName, encodeSNIExtension(params.SNI)})
	}
	middle = append(middle,
		rawTLSExtension{ExtExtendedMasterSec, nil},
		rawTLSExtension{ExtRenegotiationInfo, []byte{0x00}},
		rawTLSExtension{ExtECPointFormats, []byte{0x01, 0x00}},
		rawTLSExtension{ExtSupportedGroups, encodeUint16List(greaseGroup, GroupX25519MLKEM768, GroupX25519, GroupP256, GroupP384)},
		rawTLSExtension{ExtSessionTicket, nil},
		rawTLSExtension{ExtALPN, encodeALPNExtension(alpn)},
		rawTLSExtension{ExtStatusRequest, []byte{0x01, 0x00, 0x00, 0x00, 0x00}},
		rawTLSExtension{ExtSignatureAlgorithms, encodeUint16List(
			greaseSig,
			SigSchemeMLDSA44,
			SigSchemeMLDSA65,
			SigSchemeMLDSA87,
			SigSchemeECDSAP256SHA256,
			SigSchemeRSAPSSSHA256,
			SigSchemeRSAPKCS1SHA256,
			SigSchemeECDSAP384SHA384,
			SigSchemeRSAPSSSHA384,
			SigSchemeRSAPKCS1SHA384,
			SigSchemeRSAPSSSHA512,
			SigSchemeRSAPKCS1SHA512,
		)},
		rawTLSExtension{ExtSCT, nil},
		// RFC 8701 Section 3.1: GREASE key_share MUST match the GREASE entry in supported_groups.
		rawTLSExtension{ExtKeyShare, encodeClientKeyShareTCP(greaseGroup, mlkemEK, params.KeyShareX25519)},
		rawTLSExtension{ExtPSKKeyExchangeModes, []byte{0x01, 0x01}},
		rawTLSExtension{ExtCompressCertificate, []byte{0x02, 0x00, 0x02}},
		rawTLSExtension{ExtSupportedVersions, []byte{0x06, byte(greaseVer >> 8), byte(greaseVer), 0x03, 0x04, 0x03, 0x03}},
		rawTLSExtension{ExtTrustAnchors, chromeTrustAnchorsPayload},
		rawTLSExtension{ExtEncryptedClientHello, encodeChromeECHGrease(deterministic)},
	)
	if containsString(alpn, "h2") {
		middle = append(middle, rawTLSExtension{ExtApplicationSettings, encodeALPNExtension([]string{"h2"})})
	}
	if !deterministic && len(middle) > 1 {
		permuteExtensions(middle)
	}
	exts := make([]byte, 0, 1920)
	exts = appendExtension(exts, greaseExt1, nil)
	for _, ext := range middle {
		exts = appendExtension(exts, ext.extType, ext.payload)
	}
	exts = appendExtension(exts, greaseExt2, []byte{0x00})

	// Exact Chrome TLS 1.3 + TLS 1.2 cipher suite offer order (16 suites).
	suites := []uint16{
		greaseCipher,
		CipherSuiteAES128GCM,
		CipherSuiteAES256GCM,
		CipherSuiteChaCha20Poly1305,
		0xc02b, 0xc02f, 0xc02c, 0xc030,
		0xcca9, 0xcca8, 0xc013, 0xc014,
		0x009c, 0x009d, 0x002f, 0x0035,
	}
	return exts, suites
}

func buildChromeQUICClientHelloParts(params ClientHelloParams, alpn []string, mlkemEK []byte, deterministic bool) ([]byte, []uint16) {
	// Chrome QUICHE disables TLS GREASE in QUIC Initial ClientHellos and emits
	// the exact 12 non-GREASE extensions matching JA4 q13d0312h3_55b375c5d22e_178839b6cec1.
	middle := make([]rawTLSExtension, 0, 12)
	if params.SNI != "" {
		middle = append(middle, rawTLSExtension{ExtServerName, encodeSNIExtension(params.SNI)})
	}
	middle = append(middle,
		rawTLSExtension{ExtSupportedGroups, encodeUint16List(GroupX25519MLKEM768, GroupX25519, GroupP256, GroupP384)},
		rawTLSExtension{ExtALPN, encodeALPNExtension(alpn)},
		rawTLSExtension{ExtSignatureAlgorithms, encodeUint16List(
			SigSchemeECDSAP256SHA256,
			SigSchemeRSAPSSSHA256,
			SigSchemeRSAPKCS1SHA256,
			SigSchemeECDSAP384SHA384,
			SigSchemeRSAPSSSHA384,
			SigSchemeRSAPKCS1SHA384,
			SigSchemeRSAPSSSHA512,
			SigSchemeRSAPKCS1SHA512,
			SigSchemeRSAPKCS1SHA1,
		)},
		rawTLSExtension{ExtKeyShare, encodeClientKeyShareQUIC(mlkemEK, params.KeyShareX25519)},
		rawTLSExtension{ExtPSKKeyExchangeModes, []byte{0x01, 0x01}},
		rawTLSExtension{ExtCompressCertificate, []byte{0x02, 0x00, 0x02}},
		rawTLSExtension{ExtSupportedVersions, []byte{0x02, 0x03, 0x04}},
		rawTLSExtension{ExtQUICTransportParams, params.QUICTransportParams},
		rawTLSExtension{ExtTrustAnchors, chromeTrustAnchorsPayload},
		rawTLSExtension{ExtEncryptedClientHello, encodeChromeECHGrease(deterministic)},
	)
	if containsString(alpn, "h3") {
		middle = append(middle, rawTLSExtension{ExtApplicationSettings, encodeALPNExtension([]string{"h3"})})
	}
	if !deterministic && len(middle) > 1 {
		permuteExtensions(middle)
	}
	exts := make([]byte, 0, 1920)
	for _, ext := range middle {
		exts = appendExtension(exts, ext.extType, ext.payload)
	}
	suites := []uint16{
		CipherSuiteAES128GCM,
		CipherSuiteAES256GCM,
		CipherSuiteChaCha20Poly1305,
	}
	return exts, suites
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
	seenKeyShareExt := false
	var keyShareErr error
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
		if extType == ExtKeyShare {
			if seenKeyShareExt {
				clearParsedClientKeyShares(parsed)
				keyShareErr = ErrMalformedTLS
				continue
			}
			seenKeyShareExt = true
			if err := parseClientKeyShares(data, parsed); err != nil {
				clearParsedClientKeyShares(parsed)
				keyShareErr = err
			}
			continue
		}
		if err := applyClientHelloExtension(extType, data, parsed); err != nil {
			return err
		}
	}
	return keyShareErr
}

func clearParsedClientKeyShares(parsed *ParsedClientHello) {
	clear(parsed.KeyShareX25519[:])
	parsed.HasKeyShareX25519 = false
	parsed.KeyShareMLKEM768 = nil
	parsed.HasKeyShareMLKEM768 = false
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
	case ExtSignatureAlgorithms:
		parsed.OffersEd25519 = signatureAlgorithmsContains(data, SigSchemeEd25519)
	case ExtQUICTransportParams:
		parsed.QUICTransportParams = data
	}
	return nil
}

func signatureAlgorithmsContains(data []byte, target uint16) bool {
	if len(data) < 4 {
		return false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen%2 != 0 || 2+listLen > len(data) {
		return false
	}
	for i := 2; i < 2+listLen; i += 2 {
		if binary.BigEndian.Uint16(data[i:i+2]) == target {
			return true
		}
	}
	return false
}

// BuildServerHello encodes an RFC 8446 TLS 1.3 ServerHello with an X25519 key share.
func BuildServerHello(random [32]byte, legacySessionID []byte, cipherSuite uint16, serverKeyShare [32]byte) []byte {
	return BuildServerHelloWithOptions(random, legacySessionID, cipherSuite, GroupX25519, serverKeyShare[:], false)
}

// BuildServerHelloWithKeyShare encodes an RFC 8446 TLS 1.3 ServerHello carrying
// an arbitrary named group key_share entry (32B for GroupX25519 or 1120B
// mlkem768_ct || x25519_pub for GroupX25519MLKEM768).
func BuildServerHelloWithKeyShare(random [32]byte, legacySessionID []byte, cipherSuite uint16, group uint16, serverKeyShare []byte) []byte {
	return BuildServerHelloWithOptions(random, legacySessionID, cipherSuite, group, serverKeyShare, false)
}

// BuildServerHelloWithOptions encodes an RFC 8446 TLS 1.3 ServerHello with
// configurable extension ordering between key_share and supported_versions.
func BuildServerHelloWithOptions(random [32]byte, legacySessionID []byte, cipherSuite uint16, group uint16, serverKeyShare []byte, keyShareFirst bool) []byte {
	keyShare := make([]byte, 4+len(serverKeyShare))
	binary.BigEndian.PutUint16(keyShare[0:2], group)
	binary.BigEndian.PutUint16(keyShare[2:4], uint16(len(serverKeyShare)))
	copy(keyShare[4:], serverKeyShare)

	exts := make([]byte, 0, 4+2+4+len(keyShare))
	if keyShareFirst {
		exts = appendExtension(exts, ExtKeyShare, keyShare)
		exts = appendExtension(exts, ExtSupportedVersions, []byte{0x03, 0x04})
	} else {
		exts = appendExtension(exts, ExtSupportedVersions, []byte{0x03, 0x04})
		exts = appendExtension(exts, ExtKeyShare, keyShare)
	}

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
		return ParsedServerHello{}, ErrMalformedTLS
	}
	bodyLen, err := readUint24(&cursor)
	if err != nil || cursor.Remaining() != bodyLen {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	bodySlice, err := cursor.ReadBytes(bodyLen)
	if err != nil {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	body := wire.NewCursor(bodySlice)
	if _, err := body.ReadU16(); err != nil {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	randomSlice, err := body.ReadBytes(32)
	if err != nil {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	copy(parsed.Random[:], randomSlice)
	sessionIDLen, err := body.ReadU8()
	if err != nil || sessionIDLen > 32 {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	parsed.LegacySessionID, err = body.ReadBytes(int(sessionIDLen))
	if err != nil {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	parsed.CipherSuite, err = body.ReadU16()
	if err != nil {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	if _, err := body.ReadU8(); err != nil {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	extTotalLen, err := body.ReadU16()
	if err != nil || body.Remaining() != int(extTotalLen) {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	extSlice, err := body.ReadBytes(int(extTotalLen))
	if err != nil {
		return ParsedServerHello{}, ErrMalformedTLS
	}
	extCur := wire.NewCursor(extSlice)
	seenKeyShareExt := false
	seenSupportedVersionsExt := false
	for extCur.Remaining() > 0 {
		extType, err := extCur.ReadU16()
		if err != nil {
			return ParsedServerHello{}, ErrMalformedTLS
		}
		extLen, err := extCur.ReadU16()
		if err != nil {
			return ParsedServerHello{}, ErrMalformedTLS
		}
		data, err := extCur.ReadBytes(int(extLen))
		if err != nil {
			return ParsedServerHello{}, ErrMalformedTLS
		}
		switch extType {
		case ExtKeyShare:
			if seenKeyShareExt {
				return ParsedServerHello{}, ErrMalformedTLS
			}
			seenKeyShareExt = true
			if !seenSupportedVersionsExt {
				parsed.KeyShareFirst = true
			}
		case ExtSupportedVersions:
			if seenSupportedVersionsExt {
				return ParsedServerHello{}, ErrMalformedTLS
			}
			seenSupportedVersionsExt = true
		}
		if err := applyServerHelloExtension(extType, data, &parsed); err != nil {
			return ParsedServerHello{}, err
		}
	}
	return parsed, nil
}

func applyServerHelloExtension(extType uint16, data []byte, parsed *ParsedServerHello) error {
	switch extType {
	case ExtSupportedVersions:
		if len(data) != 2 {
			return ErrMalformedTLS
		}
		if binary.BigEndian.Uint16(data) == TLSVersion13 {
			parsed.SelectedTLS13 = true
		}
	case ExtKeyShare:
		if len(data) < 4 {
			return ErrMalformedTLS
		}
		group := binary.BigEndian.Uint16(data[0:2])
		keyLen := int(binary.BigEndian.Uint16(data[2:4]))
		if 4+keyLen != len(data) {
			return ErrMalformedTLS
		}
		switch group {
		case GroupX25519:
			if keyLen != 32 {
				return ErrMalformedTLS
			}
			parsed.KeyShareGroup = GroupX25519
			copy(parsed.KeyShareX25519[:], data[4:36])
			parsed.HasKeyShare = true
		case GroupX25519MLKEM768:
			if keyLen != mlkem.CiphertextSize768+32 {
				return ErrMalformedTLS
			}
			parsed.KeyShareGroup = GroupX25519MLKEM768
			parsed.KeyShareMLKEM768CT = data[4 : 4+mlkem.CiphertextSize768]
			copy(parsed.KeyShareX25519[:], data[4+mlkem.CiphertextSize768:4+mlkem.CiphertextSize768+32])
			parsed.HasKeyShare = true
		default:
			if keyLen == 0 {
				return ErrMalformedTLS
			}
			parsed.KeyShareGroup = group
		}
	}
	return nil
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
	return buildBoundX509Certificate(sni, authKey, certPub, certPub, certPriv, targetBytes, now)
}

// BuildBoundECDSACertificate generates an ephemeral ECDSA P-256 X.509
// certificate carrying an HMAC-SHA256 binding under authKey and wraps it in a
// TLS 1.3 Certificate message, matching Chrome's preferred ecdsa_secp256r1_sha256
// signature algorithm (0x0403).
func BuildBoundECDSACertificate(sni string, authKey [32]byte, certPriv *ecdsa.PrivateKey, targetBytes int, now time.Time) ([]byte, error) {
	if certPriv == nil {
		return nil, ErrMalformedTLS
	}
	ecdhPub, err := certPriv.PublicKey.ECDH()
	if err != nil {
		return nil, err
	}
	return buildBoundX509Certificate(sni, authKey, ecdhPub.Bytes(), &certPriv.PublicKey, certPriv, targetBytes, now)
}

// GenerateECDSAP256Key generates an ephemeral P-256 signing key pair for bound
// TLS 1.3 server certificates.
func GenerateECDSAP256Key() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func buildBoundX509Certificate(sni string, authKey [32]byte, bindPubBytes []byte, certPub any, certSigner crypto.Signer, targetBytes int, now time.Time) ([]byte, error) {
	bindTag := computeServerBindTag(authKey, bindPubBytes)
	extraExts := []pkix.Extension{{Id: serverBindExtensionOID, Value: bindTag[:]}}
	if targetBytes > 700 {
		const boundCertBaseDERBytes = 460
		padLen := min(targetBytes-boundCertBaseDERBytes, 5600)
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
	der, err := x509.CreateCertificate(rand.Reader, template, template, certPub, certSigner)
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

// VerifyBoundCertificate parses a TLS 1.3 Certificate message and verifies an
// Ed25519 REALITY-inspired server HMAC binding under authKey.
func VerifyBoundCertificate(certMsg []byte, authKey [32]byte) (ed25519.PublicKey, error) {
	pubAny, err := VerifyBoundCertificateAny(certMsg, authKey)
	if err != nil {
		return nil, err
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return nil, ErrServerBind
	}
	return pub, nil
}

// VerifyBoundCertificateAny parses a TLS 1.3 Certificate message and verifies a
// REALITY-inspired server HMAC binding under authKey for either ECDSA P-256
// (Chrome-aligned default) or legacy Ed25519 certificates.
func VerifyBoundCertificateAny(certMsg []byte, authKey [32]byte) (crypto.PublicKey, error) {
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
	bindBytes, err := boundCertPublicBytes(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	wantTag := computeServerBindTag(authKey, bindBytes)
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(serverBindExtensionOID) && subtle.ConstantTimeCompare(ext.Value, wantTag[:]) == 1 {
			return cert.PublicKey, nil
		}
	}
	return nil, ErrServerBind
}

func boundCertPublicBytes(pub crypto.PublicKey) ([]byte, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() {
			return nil, ErrServerBind
		}
		ecdhPub, err := k.ECDH()
		if err != nil {
			return nil, ErrServerBind
		}
		return ecdhPub.Bytes(), nil
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, ErrServerBind
		}
		return k, nil
	default:
		return nil, ErrServerBind
	}
}

// BuildCertificateVerify encodes an RFC 8446 Section 4.4.3 server CertificateVerify message using Ed25519.
func BuildCertificateVerify(certPriv ed25519.PrivateKey, transcriptHash [32]byte) []byte {
	sigInput := certificateVerifyInput(transcriptHash)
	sig := ed25519.Sign(certPriv, sigInput)
	body := make([]byte, 4+len(sig))
	binary.BigEndian.PutUint16(body[0:2], SigSchemeEd25519)
	binary.BigEndian.PutUint16(body[2:4], uint16(len(sig)))
	copy(body[4:], sig)
	return wrapHandshake(TLSHandshakeCertificateVerify, body)
}

// BuildECDSACertificateVerify encodes an RFC 8446 Section 4.4.3 server
// CertificateVerify message using ecdsa_secp256r1_sha256 (0x0403).
func BuildECDSACertificateVerify(certPriv *ecdsa.PrivateKey, transcriptHash [32]byte) ([]byte, error) {
	if certPriv == nil {
		return nil, ErrMalformedTLS
	}
	digest := sha256.Sum256(certificateVerifyInput(transcriptHash))
	sig, err := ecdsa.SignASN1(rand.Reader, certPriv, digest[:])
	if err != nil {
		return nil, err
	}
	body := make([]byte, 4+len(sig))
	binary.BigEndian.PutUint16(body[0:2], SigSchemeECDSAP256SHA256)
	binary.BigEndian.PutUint16(body[2:4], uint16(len(sig)))
	copy(body[4:], sig)
	return wrapHandshake(TLSHandshakeCertificateVerify, body), nil
}

// VerifyCertificateVerify validates an RFC 8446 Section 4.4.3 Ed25519 server CertificateVerify signature.
func VerifyCertificateVerify(msg []byte, certPub ed25519.PublicKey, transcriptHash [32]byte) error {
	return VerifyCertificateVerifyAny(msg, certPub, transcriptHash)
}

// VerifyCertificateVerifyAny validates an RFC 8446 Section 4.4.3 server
// CertificateVerify signature for either ECDSA P-256 or legacy Ed25519 keys.
func VerifyCertificateVerifyAny(msg []byte, certPub crypto.PublicKey, transcriptHash [32]byte) error {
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
	if err != nil {
		return ErrMalformedTLS
	}
	sigLen, err := cursor.ReadU16()
	if err != nil || sigLen == 0 {
		return ErrMalformedTLS
	}
	sig, err := cursor.ReadBytes(int(sigLen))
	if err != nil || cursor.Remaining() != 0 {
		return ErrMalformedTLS
	}
	switch scheme {
	case SigSchemeECDSAP256SHA256:
		pub, ok := certPub.(*ecdsa.PublicKey)
		if !ok || pub == nil || pub.Curve != elliptic.P256() {
			return ErrServerBind
		}
		digest := sha256.Sum256(certificateVerifyInput(transcriptHash))
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return ErrServerBind
		}
		return nil
	case SigSchemeEd25519:
		pub, ok := certPub.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			return ErrMalformedTLS
		}
		if !ed25519.Verify(pub, certificateVerifyInput(transcriptHash), sig) {
			return ErrServerBind
		}
		return nil
	default:
		return ErrUnsupportedPeer
	}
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
	return hkdfExpandLabelHash(sha256.New, secret, label, context, length)
}

func hkdfExpandLabelHash(hashFunc func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 2+1+len(fullLabel)+1+len(context))
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:3+len(fullLabel)], fullLabel)
	info[3+len(fullLabel)] = byte(len(context))
	copy(info[4+len(fullLabel):], context)
	return hkdf.Expand(hashFunc, secret, string(info), length)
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
	var exporterMaster [32]byte
	clientApp, serverApp, exporterMaster, err = DeriveAppSecretsWithExporter(handshakeSecret, serverFinishedTranscriptHash)
	clear(exporterMaster[:])
	return clientApp, serverApp, err
}

// DeriveAppSecretsWithExporter derives RFC 8446 Section 7.1 client/server
// application traffic secrets alongside exporter_master_secret.
func DeriveAppSecretsWithExporter(handshakeSecret [32]byte, serverFinishedTranscriptHash [32]byte) (clientApp, serverApp, exporterMaster [32]byte, err error) {
	defer func() {
		if err != nil {
			clear(clientApp[:])
			clear(serverApp[:])
			clear(exporterMaster[:])
		}
	}()
	derived, err := HKDFExpandLabel(handshakeSecret[:], "derived", emptySHA256[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(derived)
	master, err := hkdf.Extract(sha256.New, zeroHash32[:], derived)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(master)
	cApp, err := HKDFExpandLabel(master, "c ap traffic", serverFinishedTranscriptHash[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(cApp)
	sApp, err := HKDFExpandLabel(master, "s ap traffic", serverFinishedTranscriptHash[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(sApp)
	expMaster, err := HKDFExpandLabel(master, "exp master", serverFinishedTranscriptHash[:], 32)
	if err != nil {
		return [32]byte{}, [32]byte{}, [32]byte{}, err
	}
	defer clear(expMaster)
	copy(clientApp[:], cApp)
	copy(serverApp[:], sApp)
	copy(exporterMaster[:], expMaster)
	return clientApp, serverApp, exporterMaster, nil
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

func computeServerBindTag(authKey [32]byte, certPubBytes []byte) [32]byte {
	mac := hmac.New(sha256.New, authKey[:])
	_, _ = mac.Write([]byte(LabelServerBind))
	_, _ = mac.Write(certPubBytes)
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

func resolveGREASESet(explicit uint16) (cipher, group, version, sig, ext1, ext2 uint16) {
	if isValidGREASE(explicit) {
		alt := greaseTable[((explicit>>12)+3)&0x0f]
		sigVal := greaseTable[((explicit>>12)+5)&0x0f]
		return explicit, explicit, explicit, sigVal, explicit, alt
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	cipher = greaseTable[rnd[0]&0x0f]
	group = greaseTable[rnd[1]&0x0f]
	version = greaseTable[rnd[2]&0x0f]
	sig = greaseTable[rnd[3]&0x0f]
	ext1 = greaseTable[rnd[4]&0x0f]
	ext2Idx := rnd[5] & 0x0f
	if greaseTable[ext2Idx] == ext1 {
		ext2Idx = (ext2Idx + 1) & 0x0f
	}
	ext2 = greaseTable[ext2Idx]
	return cipher, group, version, sig, ext1, ext2
}

var deterministicMLKEM768Seed = [mlkem.SeedSize]byte{
	0x43, 0x68, 0x72, 0x6f, 0x6d, 0x65, 0x31, 0x35,
	0x38, 0x2d, 0x4d, 0x4c, 0x4b, 0x45, 0x4d, 0x37,
	0x36, 0x38, 0x2d, 0x47, 0x6f, 0x6c, 0x64, 0x65,
	0x6e, 0x2d, 0x53, 0x65, 0x65, 0x64, 0x2d, 0x31,
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
}

// GenerateMLKEM768Key generates a FIPS 203 ML-KEM-768 decapsulation key and
// its 1184-byte encapsulation key, immediately wiping any intermediate seed
// bytes before returning.
func GenerateMLKEM768Key(deterministic bool) (*mlkem.DecapsulationKey768, []byte, error) {
	if deterministic {
		var seed [mlkem.SeedSize]byte
		copy(seed[:], deterministicMLKEM768Seed[:])
		defer clear(seed[:])
		dk, err := mlkem.NewDecapsulationKey768(seed[:])
		if err != nil {
			return nil, nil, err
		}
		return dk, dk.EncapsulationKey().Bytes(), nil
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return dk, dk.EncapsulationKey().Bytes(), nil
}

func resolveMLKEM768EncapsulationKey(explicit []byte, deterministic bool) ([]byte, error) {
	if len(explicit) == mlkem.EncapsulationKeySize768 {
		return explicit, nil
	}
	if len(explicit) != 0 {
		return nil, ErrMalformedTLS
	}
	_, ek, err := GenerateMLKEM768Key(deterministic)
	return ek, err
}

// encodeChromeECHGrease emits a valid draft-ietf-tls-esni outer ECHClientHello
// GREASE extension (0xfe0d) matching Chrome BoringSSL's HPKE cipher suite
// (HKDF-SHA256 / AES-128-GCM), 32-byte X25519 enc, and {144, 176, 208}-byte
// encrypted payload lengths (total 186, 218, or 250 bytes).
func encodeChromeECHGrease(deterministic bool) []byte {
	payloadLengths := [3]int{144, 176, 208}
	payloadLen := payloadLengths[0]
	var configID byte = 0xcf
	var enc [32]byte
	if deterministic {
		for i := range enc {
			enc[i] = byte(0x30 + i)
		}
	} else {
		var rnd [2]byte
		_, _ = rand.Read(rnd[:])
		payloadLen = payloadLengths[int(rnd[0])%len(payloadLengths)]
		configID = rnd[1]
		_, _ = rand.Read(enc[:])
	}
	out := make([]byte, 1+2+2+1+2+len(enc)+2+payloadLen)
	out[0] = 0x00 // ECHClientHelloType outer
	binary.BigEndian.PutUint16(out[1:3], 0x0001)
	binary.BigEndian.PutUint16(out[3:5], 0x0001)
	out[5] = configID
	binary.BigEndian.PutUint16(out[6:8], uint16(len(enc)))
	copy(out[8:40], enc[:])
	binary.BigEndian.PutUint16(out[40:42], uint16(payloadLen))
	if deterministic {
		for i := range payloadLen {
			out[42+i] = byte(0xa0 ^ i)
		}
	} else {
		_, _ = rand.Read(out[42:])
	}
	return out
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
	sub := wire.NewCursor(data[2 : 2+int(listLen)])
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
	sub := wire.NewCursor(data[2 : 2+int(listLen)])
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

func encodeClientKeyShareTCP(grease uint16, mlkemEK []byte, x25519Pub [32]byte) []byte {
	// Chrome 158 TCP key_share: GREASE(1B) + X25519MLKEM768(1216B) + X25519(32B).
	hybridLen := len(mlkemEK) + len(x25519Pub)
	entriesLen := (4 + 1) + (4 + hybridLen) + (4 + len(x25519Pub))
	out := make([]byte, 2+entriesLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(entriesLen))
	off := 2
	binary.BigEndian.PutUint16(out[off:off+2], grease)
	binary.BigEndian.PutUint16(out[off+2:off+4], 1)
	out[off+4] = 0x00
	off += 5
	binary.BigEndian.PutUint16(out[off:off+2], GroupX25519MLKEM768)
	binary.BigEndian.PutUint16(out[off+2:off+4], uint16(hybridLen))
	off += 4
	off += copy(out[off:], mlkemEK)
	off += copy(out[off:], x25519Pub[:])
	binary.BigEndian.PutUint16(out[off:off+2], GroupX25519)
	binary.BigEndian.PutUint16(out[off+2:off+4], uint16(len(x25519Pub)))
	copy(out[off+4:], x25519Pub[:])
	return out
}

func encodeClientKeyShareQUIC(mlkemEK []byte, x25519Pub [32]byte) []byte {
	// Chrome 158 QUIC key_share: X25519MLKEM768(1216B) + X25519(32B), no GREASE.
	hybridLen := len(mlkemEK) + len(x25519Pub)
	entriesLen := (4 + hybridLen) + (4 + len(x25519Pub))
	out := make([]byte, 2+entriesLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(entriesLen))
	off := 2
	binary.BigEndian.PutUint16(out[off:off+2], GroupX25519MLKEM768)
	binary.BigEndian.PutUint16(out[off+2:off+4], uint16(hybridLen))
	off += 4
	off += copy(out[off:], mlkemEK)
	off += copy(out[off:], x25519Pub[:])
	binary.BigEndian.PutUint16(out[off:off+2], GroupX25519)
	binary.BigEndian.PutUint16(out[off+2:off+4], uint16(len(x25519Pub)))
	copy(out[off+4:], x25519Pub[:])
	return out
}

func parseClientKeyShares(data []byte, parsed *ParsedClientHello) error {
	cursor := wire.NewCursor(data)
	listLen, err := cursor.ReadU16()
	if err != nil || cursor.Remaining() != int(listLen) {
		return ErrMalformedTLS
	}
	sub := wire.NewCursor(data[2 : 2+int(listLen)])
	var x25519Key [32]byte
	var hybridX25519 [32]byte
	var mlkemEK []byte
	seenX25519 := false
	seenHybrid := false
	for sub.Remaining() > 0 {
		group, err := sub.ReadU16()
		if err != nil {
			return ErrMalformedTLS
		}
		keyLen, err := sub.ReadU16()
		if err != nil {
			return ErrMalformedTLS
		}
		keyBytes, err := sub.ReadBytes(int(keyLen))
		if err != nil {
			return ErrMalformedTLS
		}
		switch group {
		case GroupX25519:
			if seenX25519 || len(keyBytes) != 32 {
				return ErrMalformedTLS
			}
			copy(x25519Key[:], keyBytes)
			seenX25519 = true
		case GroupX25519MLKEM768:
			// Hybrid X25519MLKEM768 carries MLKEM768_ek[1184] || X25519_pk[32].
			if seenHybrid || len(keyBytes) != mlkem.EncapsulationKeySize768+32 {
				return ErrMalformedTLS
			}
			mlkemEK = keyBytes[:mlkem.EncapsulationKeySize768]
			copy(hybridX25519[:], keyBytes[mlkem.EncapsulationKeySize768:])
			seenHybrid = true
		}
	}
	if seenHybrid && seenX25519 && subtle.ConstantTimeCompare(hybridX25519[:], x25519Key[:]) != 1 {
		return ErrMalformedTLS
	}
	if seenX25519 {
		parsed.KeyShareX25519 = x25519Key
		parsed.HasKeyShareX25519 = true
	} else if seenHybrid {
		parsed.KeyShareX25519 = hybridX25519
		parsed.HasKeyShareX25519 = true
	}
	if seenHybrid {
		parsed.KeyShareMLKEM768 = mlkemEK
		parsed.HasKeyShareMLKEM768 = true
	}
	return nil
}
