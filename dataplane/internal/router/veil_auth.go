package router

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevtls "gosuda.org/ivnp/dataplane/internal/transport/vtls"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
)

var (
	veilProtocolVersionString = strconv.Itoa(int(veil.ProtocolVersion))
	errRICacheMiss            = errors.New("router: router info cache ticket miss")
	errVQUICTicketClosed      = errors.New("router: peer closed connection during ticket handshake")
)

const (
	veilMinIdleRotateAge     = 2 * time.Minute
	veilIdleRotateMin        = 4 * time.Minute
	veilIdleRotateMax        = 10 * time.Minute
	veilActiveRotateMinAge   = 25 * time.Minute
	veilActiveRotateMaxAge   = 55 * time.Minute
	veilActiveRotateMinBytes = uint64(4 << 30)  // 4 GiB
	veilActiveRotateMaxBytes = uint64(12 << 30) // 12 GiB
	veilRotateRetryBackoff   = 60 * time.Second

	vtlsDrainOverlapMin  = 1000 * time.Millisecond
	vtlsDrainOverlapMax  = 3500 * time.Millisecond
	vtlsDrainHardKillPad = 1000 * time.Millisecond

	vquicDrainOverlapMin    = 1000 * time.Millisecond
	vquicDrainOverlapMax    = 2500 * time.Millisecond
	vquicDrainRxQuietWindow = 500 * time.Millisecond

	veilRIFreshMaxAgeMillis    = uint64(veil.RICacheTicketMaxAge / time.Millisecond)
	veilRIFreshMaxFutureMillis = uint64(veil.RICacheMaxFutureSkew / time.Millisecond)
)

type veilRotationThresholds struct {
	idleRotateAfter time.Duration
	minIdleAge      time.Duration
	activeMaxAge    time.Duration
	activeMaxBytes  uint64
}

func defaultVeilRotationThresholds() veilRotationThresholds {
	rng := veil.NewSmallPadRNG()
	return veilRotationThresholds{
		idleRotateAfter: veilRandDurationRange(&rng, veilIdleRotateMin, veilIdleRotateMax),
		minIdleAge:      veilMinIdleRotateAge,
		activeMaxAge:    veilRandDurationRange(&rng, veilActiveRotateMinAge, veilActiveRotateMaxAge),
		activeMaxBytes:  veilRandUint64Range(&rng, veilActiveRotateMinBytes, veilActiveRotateMaxBytes),
	}
}

func veilRandDurationRange(rng *veil.SmallPadRNG, minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return minD
	}
	span := uint64(maxD - minD)
	return minD + time.Duration(rng.NextUint64()%(span+1))
}

func veilRandUint64Range(rng *veil.SmallPadRNG, minV, maxV uint64) uint64 {
	if maxV <= minV {
		return minV
	}
	span := maxV - minV
	return minV + (rng.NextUint64() % (span + 1))
}

func canIssueRICacheTicketForSigningType(kind foundation.SigningKeyType) bool {
	return kind == foundation.SigningEdDSASHA512Ed25519 || kind == foundation.SigningRedDSASHA512Ed25519
}

func extractRICacheSigningPubKey(info foundation.NetworkDatabaseRouterInfo) ([32]byte, foundation.SigningKeyType, bool) {
	var pub [32]byte
	kind := info.Identity.SigningKeyType()
	if !canIssueRICacheTicketForSigningType(kind) {
		return pub, kind, false
	}
	first, rest := info.Identity.SigningKeyParts()
	if len(first)+len(rest) != 32 {
		return pub, kind, false
	}
	n := copy(pub[:], first)
	copy(pub[n:], rest)
	return pub, kind, true
}

// localRIIdentityDigest hashes a RouterInfo's identity, published addresses,
// and router options while excluding Published and Signature so routine
// 30-minute timestamp-only refreshes preserve cached ticket validity.
func localRIIdentityDigest(info foundation.NetworkDatabaseRouterInfo) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("ivnp-veil-ri-id-v1"))
	idBytes := info.Identity.Bytes()
	_, _ = h.Write(idBytes)
	addrs := info.Addresses()
	for {
		addr, ok, err := addrs.Next()
		if err != nil || !ok {
			break
		}
		_, _ = h.Write([]byte{0x01})
		_, _ = h.Write(addr.TransportStyle)
		opts := addr.Options.Iterator()
		for {
			k, v, okOpt, optErr := opts.Next()
			if optErr != nil || !okOpt {
				break
			}
			_, _ = h.Write([]byte{0x02})
			_, _ = h.Write(k)
			_, _ = h.Write([]byte{0x03})
			_, _ = h.Write(v)
		}
	}
	opts := info.Options.Iterator()
	for {
		k, v, okOpt, optErr := opts.Next()
		if optErr != nil || !okOpt {
			break
		}
		_, _ = h.Write([]byte{0x04})
		_, _ = h.Write(k)
		_, _ = h.Write([]byte{0x05})
		_, _ = h.Write(v)
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// veilLocalRIHashTracker maintains a 2-slot (curRIHash, prevRIHash) record of
// the server's own RouterInfo hashes so routine 30-minute timestamp-only local
// RI refreshes still hit FrameRouterInfoAck instead of forcing a full RI send.
type veilLocalRIHashTracker struct {
	mu sync.Mutex
	// +checklocks:mu
	curRIHash [32]byte
	// +checklocks:mu
	curIdentityDigest [32]byte
	// +checklocks:mu
	curPublished uint64
	// +checklocks:mu
	prevRIHash [32]byte
	// +checklocks:mu
	hasPrev bool
}

func (t *veilLocalRIHashTracker) Observe(info foundation.NetworkDatabaseRouterInfo) [32]byte {
	riHash := sha256.Sum256(info.Bytes())
	t.mu.Lock()
	if riHash == t.curRIHash {
		t.mu.Unlock()
		return riHash
	}
	t.mu.Unlock()

	idDigest := localRIIdentityDigest(info)
	published := info.Published
	t.mu.Lock()
	if riHash != t.curRIHash {
		if t.curRIHash == ([32]byte{}) || published >= t.curPublished || idDigest != t.curIdentityDigest {
			if t.curRIHash != ([32]byte{}) && idDigest == t.curIdentityDigest {
				t.prevRIHash = t.curRIHash
				t.hasPrev = true
			} else {
				t.prevRIHash = [32]byte{}
				t.hasPrev = false
			}
			t.curRIHash = riHash
			t.curIdentityDigest = idDigest
			t.curPublished = published
		} else if !t.hasPrev && idDigest == t.curIdentityDigest {
			t.prevRIHash = riHash
			t.hasPrev = true
		}
	}
	t.mu.Unlock()
	return riHash
}

func (t *veilLocalRIHashTracker) Match(expected [32]byte) (matchedCur, matchedPrev bool) {
	if expected == ([32]byte{}) {
		return false, false
	}
	t.mu.Lock()
	matchedCur = expected == t.curRIHash
	matchedPrev = !matchedCur && t.hasPrev && expected == t.prevRIHash
	t.mu.Unlock()
	return matchedCur, matchedPrev
}

func isTicketRetryableError(err error, ctxErr error) bool {
	if err == nil || ctxErr != nil {
		return false
	}
	if errors.Is(err, veil.ErrServerBind) || errors.Is(err, ErrPeerDenied) {
		return false
	}
	return errors.Is(err, veil.ErrClientAuth) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, dataplanevtls.ErrClosed) ||
		errors.Is(err, errVQUICTicketClosed)
}

func issueVeilNewRICacheTicket(
	issuer *veil.RICacheTicketIssuer,
	clientSupportsRICache bool,
	peerInfo foundation.NetworkDatabaseRouterInfo,
	rawClientRI []byte,
	usedTicket bool,
	ticketRes veilTicketVerifyResult,
	aad [veil.RICacheTicketAADSize]byte,
	admitGen uint64,
	now time.Time,
) ([veil.RICacheTicketSize]byte, bool) {
	var zero [veil.RICacheTicketSize]byte
	if issuer == nil || !clientSupportsRICache {
		return zero, false
	}
	signingPub, signingKind, ok := extractRICacheSigningPubKey(peerInfo)
	if !ok {
		return zero, false
	}
	nowUnix := now.Unix()
	var claims veil.RICacheTicketClaims
	if !usedTicket {
		if len(rawClientRI) == 0 {
			return zero, false
		}
		claims = veil.RICacheTicketClaims{
			ClientRouterHash:    peerInfo.Hash(),
			ClientRISHA256:      sha256.Sum256(rawClientRI),
			ClientSigningPubKey: signingPub,
			SigningKeyType:      uint16(signingKind),
			OrigFullRIAuthUnix:  nowUnix,
			IssuedAtUnix:        nowUnix,
			AdmissionGen:        admitGen,
		}
	} else {
		needsRefresh := ticketRes.usedPrevKey || nowUnix-ticketRes.claims.IssuedAtUnix >= int64(veil.RICacheKeyRotateInterval/time.Second)
		withinChainCap := nowUnix-ticketRes.claims.OrigFullRIAuthUnix < int64(veil.RICacheRefreshMargin/time.Second)
		if !needsRefresh || !withinChainCap {
			return zero, false
		}
		claims = veil.RICacheTicketClaims{
			ClientRouterHash:    peerInfo.Hash(),
			ClientRISHA256:      ticketRes.claims.ClientRISHA256,
			ClientSigningPubKey: signingPub,
			SigningKeyType:      uint16(signingKind),
			OrigFullRIAuthUnix:  ticketRes.claims.OrigFullRIAuthUnix,
			IssuedAtUnix:        nowUnix,
			AdmissionGen:        admitGen,
		}
	}
	ticket, err := issuer.Issue(claims, aad, now)
	claims.Wipe()
	if err != nil {
		return zero, false
	}
	return ticket, true
}

type veilTicketVerifyResult struct {
	peerInfo         foundation.NetworkDatabaseRouterInfo
	claims           veil.RICacheTicketClaims
	usedPrevKey      bool
	matchedPrevSrvRI bool
	sendAck          bool
}

func verifyVeilClientTicket(
	ctx context.Context,
	issuer *veil.RICacheTicketIssuer,
	riCache *veil.ServerRICache,
	localRIHashes *veilLocalRIHashTracker,
	aad [veil.RICacheTicketAADSize]byte,
	expectedServerRIHash [32]byte,
	ticketBytes, clientSig []byte,
	buildPreimage func(clientRISHA256 [32]byte) ([veil.ClientAuthPreimageSize]byte, error),
	localHash foundation.Hash,
	networkID uint8,
	currentAdmissionGen uint64,
	admitFn PeerAdmissionFunc,
	reporter ingress.Reporter,
	boundary ingress.Boundary,
	transport PeerTransport,
	remoteAddr net.Addr,
	now time.Time,
) (veilTicketVerifyResult, error) {
	var res veilTicketVerifyResult
	missingDeps := issuer == nil || riCache == nil || buildPreimage == nil
	badLens := len(ticketBytes) != veil.RICacheTicketSize || len(clientSig) == 0 || len(clientSig) > veil.ClientAuthMaxSignatureBytes
	if missingDeps || badLens {
		return res, veil.ErrClientAuth
	}

	// Step 1: Key lookup and AEAD authentication. Unknown keyID (e.g. after
	// server restart) returns errRICacheMiss; tampered ciphertext/AAD fails
	// closed with veil.ErrClientAuth.
	claims, usedPrevKey, err := issuer.Open(ticketBytes, aad, now)
	if err != nil {
		if errors.Is(err, veil.ErrRICacheTicketKeyUnknown) {
			return res, errRICacheMiss
		}
		return res, veil.ErrClientAuth
	}

	// Step 2: Client Proof-of-Possession strictly BEFORE any freshness,
	// admissionGen, or server riCache checks (zero cache-probing oracle).
	kind := foundation.SigningKeyType(claims.SigningKeyType)
	sigLen, ok := kind.SignatureLen()
	if !ok || !canIssueRICacheTicketForSigningType(kind) || len(clientSig) != sigLen {
		claims.Wipe()
		return res, veil.ErrClientAuth
	}
	preimage, preErr := buildPreimage(claims.ClientRISHA256)
	if preErr != nil {
		claims.Wipe()
		return res, veil.ErrClientAuth
	}
	defer clear(preimage[:])
	validPoP, sigErr := foundation.VerifySignature(kind, claims.ClientSigningPubKey[:], nil, preimage[:], clientSig)
	if sigErr != nil || !validPoP {
		claims.Wipe()
		return res, veil.ErrClientAuth
	}

	// Step 3: Post-PoP freshness, admissionGen, unconditional riCache lookup,
	// and live PeerAdmission check.
	nowUnix := now.Unix()
	maxAgeSec := int64(veil.RICacheTicketMaxAge / time.Second)
	maxFutureSec := int64(veil.RICacheMaxFutureSkew / time.Second)
	issuedAge := nowUnix - claims.IssuedAtUnix
	origAge := nowUnix - claims.OrigFullRIAuthUnix
	if issuedAge > maxAgeSec || -issuedAge > maxFutureSec ||
		origAge > maxAgeSec || -origAge > maxFutureSec ||
		claims.AdmissionGen != currentAdmissionGen {
		claims.Wipe()
		return res, errRICacheMiss
	}

	cachedRaw, publishedUnix, hit := riCache.Get(claims.ClientRouterHash, claims.ClientRISHA256, now)
	if !hit || len(cachedRaw) == 0 {
		claims.Wipe()
		return res, errRICacheMiss
	}
	pubAge := nowUnix - publishedUnix
	if pubAge > maxAgeSec || -pubAge > maxFutureSec {
		clear(cachedRaw)
		claims.Wipe()
		return res, errRICacheMiss
	}
	cachedRI, parseErr := foundation.NetworkDatabaseParseRouterInfo(cachedRaw)
	if parseErr != nil || cachedRI.Hash() != foundation.Hash(claims.ClientRouterHash) ||
		cachedRI.Hash() == localHash || !routerInfoMatchesNetwork(cachedRI, networkID) {
		clear(cachedRaw)
		claims.Wipe()
		return res, errRICacheMiss
	}
	nowMillis := uint64(max(now.UnixMilli(), 0))
	if cachedRI.Published > nowMillis {
		if cachedRI.Published-nowMillis > veilRIFreshMaxFutureMillis {
			clear(cachedRaw)
			claims.Wipe()
			return res, errRICacheMiss
		}
	} else if nowMillis-cachedRI.Published > veilRIFreshMaxAgeMillis {
		clear(cachedRaw)
		claims.Wipe()
		return res, errRICacheMiss
	}

	if admitFn != nil {
		request := PeerAdmission{
			Peer:       cachedRI.Hash(),
			RouterInfo: cachedRI,
			Transport:  transport,
			Inbound:    true,
			RemoteAddr: remoteAddr,
		}
		if admitErr := runPeerAdmission(ctx, admitFn, reporter, boundary, request); admitErr != nil {
			clear(cachedRaw)
			claims.Wipe()
			return res, ErrPeerDenied
		}
	}

	matchedCur, matchedPrev := localRIHashes.Match(expectedServerRIHash)
	res = veilTicketVerifyResult{
		peerInfo:         cachedRI,
		claims:           claims,
		usedPrevKey:      usedPrevKey,
		matchedPrevSrvRI: matchedPrev,
		sendAck:          matchedCur || matchedPrev,
	}
	return res, nil
}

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
) (info foundation.NetworkDatabaseRouterInfo, riBytes []byte, localHash foundation.Hash, signer veil.ClientAuthSigner, err error) {
	if local == nil {
		return foundation.NetworkDatabaseRouterInfo{}, nil, foundation.Hash{}, nil, configErr
	}
	info = local.Snapshot()
	raw := info.Bytes()
	if len(raw) == 0 || !routerInfoMatchesNetwork(info, networkID) {
		return foundation.NetworkDatabaseRouterInfo{}, nil, foundation.Hash{}, nil, configErr
	}
	valid, verifyErr := info.Verify()
	if verifyErr != nil || !valid {
		return foundation.NetworkDatabaseRouterInfo{}, nil, foundation.Hash{}, nil, configErr
	}
	kind := info.Identity.SigningKeyType()
	sigLen, ok := kind.SignatureLen()
	if !ok || !allowedVeilClientAuthSigningType(kind) || sigLen == 0 || sigLen > veil.ClientAuthMaxSignatureBytes {
		return foundation.NetworkDatabaseRouterInfo{}, nil, foundation.Hash{}, nil, configErr
	}
	signFn, ok := resolveRouterControlSigner(signControl, local)
	if !ok {
		return foundation.NetworkDatabaseRouterInfo{}, nil, foundation.Hash{}, nil, configErr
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
	return info, append([]byte(nil), raw...), info.Hash(), clientSigner, nil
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
