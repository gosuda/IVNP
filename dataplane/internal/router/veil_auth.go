package router

import (
	"strconv"
	"strings"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	"gosuda.org/ivnp/foundation"
)

var veilProtocolVersionString = strconv.Itoa(int(veil.ProtocolVersion))

type routerControlSigner interface {
	Sign([]byte) []byte
}

func supportsVeilVersion(version string) bool {
	for part := range strings.SplitSeq(version, ",") {
		if strings.TrimSpace(part) == veilProtocolVersionString {
			return true
		}
	}
	return false
}

func allowedVeilClientAuthSigningType(kind foundation.SigningKeyType) bool {
	switch kind {
	case foundation.SigningEdDSASHA512Ed25519,
		foundation.SigningRedDSASHA512Ed25519,
		foundation.SigningECDSASHA256P256,
		foundation.SigningECDSASHA384P384:
		return true
	default:
		return false
	}
}

func resolveRouterControlSigner(signControl func([]byte) ([]byte, error), local TransportLocalInfo) (func([]byte) ([]byte, error), bool) {
	if signControl != nil {
		return signControl, true
	}
	signer, ok := local.(routerControlSigner)
	if !ok || signer == nil {
		return nil, false
	}
	return func(message []byte) ([]byte, error) {
		return signer.Sign(message), nil
	}, true
}

func snapshotLocalVeilInfo(
	local TransportLocalInfo,
	signControl func([]byte) ([]byte, error),
	networkID uint8,
	configErr error,
) (riBytes []byte, localHash foundation.Hash, signer veil.ClientAuthSigner, err error) {
	if local == nil {
		return nil, foundation.Hash{}, nil, configErr
	}
	info := local.Snapshot()
	raw := info.Bytes()
	if len(raw) == 0 || !routerInfoMatchesNetwork(info, networkID) {
		return nil, foundation.Hash{}, nil, configErr
	}
	valid, verifyErr := info.Verify()
	if verifyErr != nil || !valid {
		return nil, foundation.Hash{}, nil, configErr
	}
	kind := info.Identity.SigningKeyType()
	sigLen, ok := kind.SignatureLen()
	if !ok || !allowedVeilClientAuthSigningType(kind) || sigLen == 0 || sigLen > veil.ClientAuthMaxSignatureBytes {
		return nil, foundation.Hash{}, nil, configErr
	}
	signFn, ok := resolveRouterControlSigner(signControl, local)
	if !ok {
		return nil, foundation.Hash{}, nil, configErr
	}
	clientSigner := func(preimage []byte) ([]byte, error) {
		sig, signErr := signFn(preimage)
		if signErr != nil {
			return nil, signErr
		}
		if len(sig) != sigLen {
			clear(sig)
			return nil, veil.ErrClientAuth
		}
		return sig, nil
	}
	return append([]byte(nil), raw...), info.Hash(), clientSigner, nil
}

func verifyVeilClientAuth(
	riBytes []byte,
	preimage []byte,
	sig []byte,
	localHash foundation.Hash,
	networkID uint8,
) (foundation.NetworkDatabaseRouterInfo, error) {
	if len(riBytes) == 0 || len(riBytes) > foundation.NetworkDatabaseMaxRouterInfoBytes ||
		len(sig) == 0 || len(sig) > veil.ClientAuthMaxSignatureBytes {
		return foundation.NetworkDatabaseRouterInfo{}, veil.ErrClientAuth
	}
	peerInfo, err := foundation.NetworkDatabaseParseRouterInfo(riBytes)
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, veil.ErrClientAuth
	}
	if peerInfo.Hash() == localHash || !routerInfoMatchesNetwork(peerInfo, networkID) {
		return foundation.NetworkDatabaseRouterInfo{}, veil.ErrClientAuth
	}
	kind := peerInfo.Identity.SigningKeyType()
	sigLen, ok := kind.SignatureLen()
	if !ok || !allowedVeilClientAuthSigningType(kind) || len(sig) != sigLen {
		return foundation.NetworkDatabaseRouterInfo{}, veil.ErrClientAuth
	}
	validPoP, err := peerInfo.Identity.Verify(preimage, sig)
	if err != nil || !validPoP {
		return foundation.NetworkDatabaseRouterInfo{}, veil.ErrClientAuth
	}
	validRI, err := peerInfo.Verify()
	if err != nil || !validRI {
		return foundation.NetworkDatabaseRouterInfo{}, veil.ErrClientAuth
	}
	return peerInfo, nil
}
