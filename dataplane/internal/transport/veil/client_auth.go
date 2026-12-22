package veil

import (
	"crypto/sha256"
)

const (
	// ClientAuthPreimageSize is the fixed byte length of the Veil v2 client
	// Proof-of-Possession signing input:
	//   0x20*64 (64B) || LabelClientAuthContext (25B) || challenge (32B).
	ClientAuthPreimageSize = 64 + len(LabelClientAuthContext) + 32

	// ClientAuthMaxSignatureBytes caps accepted client PoP signature bytes on
	// the wire (covers Ed25519, Red25519, ECDSA P-256, and ECDSA P-384).
	ClientAuthMaxSignatureBytes = 256

	clientAuthExporterContextSize = 1 + 1 + 1 + 32 + 32 + 32
)

// ClientAuthSigner signs the 121-byte Veil v2 client PoP preimage using the
// local router's signing key. Its signature matches SignControl.
type ClientAuthSigner func(preimage []byte) ([]byte, error)

// ClientAuthVerifier verifies that sig is a valid signature over preimage under
// routerInfo's signing key and that routerInfo itself is valid for the local
// network and peer identity policy.
type ClientAuthVerifier func(routerInfo, preimage, sig []byte) error

// ClientAuthParams supplies the inputs for RFC 8446 Section 7.5 TLS-Exporter
// channel binding of a Veil v2 client Proof-of-Possession signature.
type ClientAuthParams struct {
	ExporterMaster         [32]byte
	ServerStaticPublic     [32]byte
	ServerRouterHash       [32]byte
	ClientRouterInfoSHA256 [32]byte
	Transport              TransportKind
	NetworkID              uint8
}

// Wipe zeroes all sensitive and session-specific fields in p.
func (p *ClientAuthParams) Wipe() {
	if p == nil {
		return
	}
	clear(p.ExporterMaster[:])
	clear(p.ServerStaticPublic[:])
	clear(p.ServerRouterHash[:])
	clear(p.ClientRouterInfoSHA256[:])
	p.Transport = 0
	p.NetworkID = 0
}

func clientAuthTransportTag(kind TransportKind) (byte, bool) {
	switch kind {
	case TransportVTLS:
		return 0x01, true
	case TransportVQUIC:
		return 0x02, true
	default:
		return 0, false
	}
}

func isZeroHash32(v [32]byte) bool {
	return v == zeroHash32
}

// DeriveClientAuthChallenge derives a 32-byte RFC 8446 Section 7.5 TLS-Exporter
// channel-binding challenge from exporter_master_secret and the canonical Veil
// v2 session context.
func DeriveClientAuthChallenge(p *ClientAuthParams) ([32]byte, error) {
	var challenge [32]byte
	if p == nil {
		return challenge, ErrClientAuth
	}
	transportTag, ok := clientAuthTransportTag(p.Transport)
	if !ok {
		return challenge, ErrClientAuth
	}
	if isZeroHash32(p.ExporterMaster) ||
		isZeroHash32(p.ServerStaticPublic) ||
		isZeroHash32(p.ServerRouterHash) ||
		isZeroHash32(p.ClientRouterInfoSHA256) {
		return challenge, ErrClientAuth
	}

	var exporterCtx [clientAuthExporterContextSize]byte
	exporterCtx[0] = transportTag
	exporterCtx[1] = ProtocolVersion
	exporterCtx[2] = p.NetworkID
	copy(exporterCtx[3:35], p.ServerStaticPublic[:])
	copy(exporterCtx[35:67], p.ServerRouterHash[:])
	copy(exporterCtx[67:99], p.ClientRouterInfoSHA256[:])
	ctxHash := sha256.Sum256(exporterCtx[:])
	clear(exporterCtx[:])

	derivedSecret, err := HKDFExpandLabel(p.ExporterMaster[:], LabelClientAuthExporter, emptySHA256[:], 32)
	if err != nil {
		clear(ctxHash[:])
		return challenge, err
	}
	defer clear(derivedSecret)

	ekm, err := HKDFExpandLabel(derivedSecret, "exporter", ctxHash[:], 32)
	clear(ctxHash[:])
	if err != nil {
		return challenge, err
	}
	defer clear(ekm)

	copy(challenge[:], ekm)
	return challenge, nil
}

// BuildClientAuthPreimage constructs the 121-byte RFC 8446 Section 4.4.3-style
// domain-separated signing input over challenge.
func BuildClientAuthPreimage(challenge [32]byte) [ClientAuthPreimageSize]byte {
	var preimage [ClientAuthPreimageSize]byte
	for i := range 64 {
		preimage[i] = 0x20
	}
	copy(preimage[64:64+len(LabelClientAuthContext)], LabelClientAuthContext)
	copy(preimage[64+len(LabelClientAuthContext):], challenge[:])
	return preimage
}

// BuildClientAuthPreimageFromParams derives the RFC 8446 Section 7.5 exporter
// challenge from p and wraps it into the 121-byte Veil v2 signing preimage.
func BuildClientAuthPreimageFromParams(p *ClientAuthParams) ([ClientAuthPreimageSize]byte, error) {
	challenge, err := DeriveClientAuthChallenge(p)
	if err != nil {
		return [ClientAuthPreimageSize]byte{}, err
	}
	preimage := BuildClientAuthPreimage(challenge)
	clear(challenge[:])
	return preimage, nil
}
