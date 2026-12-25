package vtls

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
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

// ClientConfig configures the initiator side of a VTLS handshake.
type ClientConfig struct {
	ServerStaticPublic   []byte
	SNI                  string
	ALPN                 []string
	LocalRouterInfo      []byte
	RICacheTicket        []byte
	TicketClientRISHA256 [32]byte
	ExpectedServerRIHash [32]byte
	SignClientAuth       veil.ClientAuthSigner
	Clock                func() time.Time
	ServerRouterHash     [32]byte
	AuthDomain           [32]byte
	ShortID              [veil.ShortIDSize]byte
	NetworkID            uint8
	HasAuthDomain        bool
	DisableHybridPQ      bool
	PreferChaCha20       bool
	PadSmallRecords      bool
	SupportRICache       bool
}

// ServerConfig configures the responder side of a VTLS handshake, including
// versioned bitset SNI policy and two-gear anti-open-proxy fallback forwarding.
type ServerConfig struct {
	StaticPrivate   []byte
	SNIPolicy       veil.SNIServerPolicy
	AllowedSNIs     []string
	LocalRouterInfo []byte
	FallbackAddr    string
	FallbackDial    func(context.Context, string) (net.Conn, error)
	FallbackLimiter *veil.FallbackLimiter
	// OnFallback is invoked once just before splicing an unauthenticated probe
	// to the fallback origin so callers can release handshake pending slots.
	OnFallback         func()
	WrapEstablished    func(net.Conn) net.Conn
	VerifyClientAuth   veil.ClientAuthVerifier
	VerifyClientTicket ClientTicketVerifier
	Replay             *veil.ReplayRing
	OriginProfile      *veil.OriginProfileCache
	Clock              func() time.Time
	LocalRouterHash    [32]byte
	AuthDomain         [32]byte
	ShortID            [veil.ShortIDSize]byte
	NetworkID          uint8
	HasAuthDomain      bool
	ForceServerPQ      bool
	PreferChaCha20     bool
	PadSmallRecords    bool
}

var (
	changeCipherSpecPayload = []byte{0x01}
	errNoFallbackTarget     = errors.New("vtls: no fallback target configured")
)

func validClientHandshakeConfig(cfg ClientConfig) bool {
	if len(cfg.ServerStaticPublic) != 32 || cfg.SignClientAuth == nil || cfg.ServerRouterHash == ([32]byte{}) {
		return false
	}
	if len(cfg.RICacheTicket) > 0 {
		return len(cfg.RICacheTicket) == veil.RICacheTicketSize &&
			cfg.TicketClientRISHA256 != ([32]byte{}) &&
			cfg.ExpectedServerRIHash != ([32]byte{})
	}
	return len(cfg.LocalRouterInfo) > 0 && len(cfg.LocalRouterInfo) <= maxHandshakeRouterInfoBytes
}

func validServerHandshakeConfig(cfg ServerConfig) bool {
	validRI := len(cfg.LocalRouterInfo) > 0 && len(cfg.LocalRouterInfo) <= maxHandshakeRouterInfoBytes
	return len(cfg.StaticPrivate) == 32 && validRI && cfg.VerifyClientAuth != nil && cfg.LocalRouterHash != ([32]byte{})
}

// ClientHandshake executes the VTLS TLS 1.3 handshake and mutual RouterInfo
// authentication over conn.
func ClientHandshake(ctx context.Context, conn net.Conn, cfg ClientConfig) (*Session, []byte, error) {
	if conn == nil || !validClientHandshakeConfig(cfg) {
		return nil, nil, ErrHandshake
	}
	stopDeadline := applyContextDeadline(ctx, conn)
	defer stopDeadline()

	now := clockNow(cfg.Clock)
	serverStatic, err := ecdh.X25519().NewPublicKey(cfg.ServerStaticPublic)
	if err != nil {
		return nil, nil, err
	}
	clientEph, err := veil.GenerateX25519Key()
	if err != nil {
		return nil, nil, err
	}

	var clientRandom [32]byte
	if _, err = rand.Read(clientRandom[:]); err != nil {
		return nil, nil, err
	}
	sni := cmp.Or(strings.ToLower(strings.TrimSpace(cfg.SNI)), "fonts.gstatic.com")
	alpn := cfg.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	var mlkemDK *mlkem.DecapsulationKey768
	var mlkemEK []byte
	authFlags := veil.AuthFlagFastPath
	if !cfg.DisableHybridPQ {
		mlkemDK, mlkemEK, err = veil.GenerateMLKEM768Key(false)
		if err != nil {
			return nil, nil, err
		}
		authFlags |= veil.AuthFlagHybridMLKEM768
	}
	if !veil.HasHardwareAES() || cfg.PreferChaCha20 {
		authFlags |= veil.AuthFlagPreferChaCha20
	}
	if cfg.SupportRICache {
		authFlags |= veil.AuthFlagRouterInfoCache
	}

	claims := veil.AuthClaims{
		Version:   veil.ProtocolVersion,
		Flags:     authFlags,
		NetworkID: cfg.NetworkID,
		Mode:      1,
		Timestamp: uint32(now.Unix()),
		ShortID:   cfg.ShortID,
	}
	authSalt := clientRandom[:]
	var mixedSalt [32]byte
	if cfg.HasAuthDomain {
		veil.MixPartitionSalt(&mixedSalt, clientRandom[:], cfg.AuthDomain)
		defer clear(mixedSalt[:])
		authSalt = mixedSalt[:]
	}
	authToken, authKey, err := veil.SealAuthToken(clientEph, serverStatic, authSalt, []byte(sni), veil.LabelVTLSAuth, claims)
	if err != nil {
		return nil, nil, err
	}
	defer clear(authKey[:])

	var clientPub [32]byte
	copy(clientPub[:], clientEph.PublicKey().Bytes())
	chMsg, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:              sni,
		ALPN:             alpn,
		Random:           clientRandom,
		LegacySessionID:  authToken[:],
		KeyShareX25519:   clientPub,
		KeyShareMLKEM768: mlkemEK,
	})
	if err != nil {
		return nil, nil, err
	}
	if err = writePlainRecord(conn, veil.TLSRecordHandshake, veil.TLSVersion10, chMsg); err != nil {
		return nil, nil, err
	}

	transcript := sha256.New()
	_, _ = transcript.Write(chMsg)

	shMsg, err := readServerHelloRecord(conn)
	if err != nil {
		return nil, nil, err
	}
	parsedSH, err := veil.ParseServerHello(shMsg)
	if err != nil || !parsedSH.SelectedTLS13 || !parsedSH.HasKeyShare {
		return nil, nil, ErrHandshake
	}
	if !bytes.Equal(parsedSH.LegacySessionID, authToken[:]) {
		return nil, nil, ErrHandshake
	}
	if parsedSH.CipherSuite != veil.CipherSuiteChaCha20Poly1305 && parsedSH.CipherSuite != veil.CipherSuiteAES128GCM {
		return nil, nil, ErrHandshake
	}
	_, _ = transcript.Write(shMsg)

	serverEphPub, err := ecdh.X25519().NewPublicKey(parsedSH.KeyShareX25519[:])
	if err != nil {
		return nil, nil, ErrHandshake
	}
	x25519SS, err := clientEph.ECDH(serverEphPub)
	if err != nil {
		return nil, nil, ErrHandshake
	}
	defer clear(x25519SS)

	var combinedHybrid [64]byte
	defer clear(combinedHybrid[:])
	var mlkemSS []byte
	defer func() { clear(mlkemSS) }()
	var tlsShared []byte
	switch parsedSH.KeyShareGroup {
	case veil.GroupX25519:
		mlkemDK = nil
		tlsShared = x25519SS
	case veil.GroupX25519MLKEM768:
		if cfg.DisableHybridPQ || mlkemDK == nil {
			return nil, nil, ErrHandshake
		}
		var decErr error
		mlkemSS, decErr = mlkemDK.Decapsulate(parsedSH.KeyShareMLKEM768CT)
		mlkemDK = nil
		if decErr != nil {
			return nil, nil, ErrHandshake
		}
		combinedHybrid, err = veil.CombineX25519MLKEM768SharedSecret(mlkemSS, x25519SS)
		if err != nil {
			return nil, nil, ErrHandshake
		}
		tlsShared = combinedHybrid[:]
	default:
		return nil, nil, ErrHandshake
	}

	var helloHash [32]byte
	copy(helloHash[:], transcript.Sum(nil))
	hsSecret, clientHS, serverHS, err := veil.DeriveHandshakeSecrets(tlsShared, helloHash)
	clear(x25519SS)
	clear(mlkemSS)
	clear(combinedHybrid[:])
	if err != nil {
		return nil, nil, err
	}
	defer clear(hsSecret[:])
	defer clear(clientHS[:])
	defer clear(serverHS[:])

	serverHSCipher, err := newTrafficCipher(parsedSH.CipherSuite, serverHS)
	if err != nil {
		return nil, nil, err
	}
	defer serverHSCipher.Wipe()
	clientHSCipher, err := newTrafficCipher(parsedSH.CipherSuite, clientHS)
	if err != nil {
		return nil, nil, err
	}
	defer clientHSCipher.Wipe()

	if err = verifyServerEncryptedFlight(conn, serverHSCipher, serverHS, authKey, transcript); err != nil {
		return nil, nil, err
	}

	var serverFinHash [32]byte
	copy(serverFinHash[:], transcript.Sum(nil))
	clientApp, serverApp, exporterMaster, err := veil.DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		return nil, nil, err
	}
	defer clear(clientApp[:])
	defer clear(serverApp[:])
	defer clear(exporterMaster[:])

	usedTicket := len(cfg.RICacheTicket) == veil.RICacheTicketSize
	clientRISHA256 := cfg.TicketClientRISHA256
	if !usedTicket {
		clientRISHA256 = sha256.Sum256(cfg.LocalRouterInfo)
	}
	var serverStaticPub [32]byte
	copy(serverStaticPub[:], cfg.ServerStaticPublic)
	authParams := veil.ClientAuthParams{
		ExporterMaster:         exporterMaster,
		ServerStaticPublic:     serverStaticPub,
		ServerRouterHash:       cfg.ServerRouterHash,
		ClientRouterInfoSHA256: clientRISHA256,
		Transport:              veil.TransportVTLS,
		NetworkID:              cfg.NetworkID,
	}
	defer authParams.Wipe()
	preimage, err := veil.BuildClientAuthPreimageFromParams(&authParams)
	if err != nil {
		return nil, nil, err
	}
	defer clear(preimage[:])
	clientSig, err := cfg.SignClientAuth(preimage[:])
	if err != nil {
		return nil, nil, err
	}
	defer clear(clientSig)
	if len(clientSig) == 0 || len(clientSig) > veil.ClientAuthMaxSignatureBytes {
		return nil, nil, veil.ErrClientAuth
	}

	clientAppCipher, err := newTrafficCipher(parsedSH.CipherSuite, clientApp)
	if err != nil {
		return nil, nil, err
	}
	serverAppCipher, err := newTrafficCipher(parsedSH.CipherSuite, serverApp)
	if err != nil {
		clientAppCipher.Wipe()
		return nil, nil, err
	}
	handOffCiphers := false
	defer func() {
		if !handOffCiphers {
			clientAppCipher.Wipe()
			serverAppCipher.Wipe()
		}
	}()

	clientVerify, err := veil.ComputeFinished(clientHS, serverFinHash)
	if err != nil {
		return nil, nil, err
	}
	clientFinMsg := veil.BuildFinished(clientVerify)
	sealedFin, err := clientHSCipher.SealRecord(nil, veil.TLSRecordHandshake, clientFinMsg, 0)
	if err != nil {
		return nil, nil, err
	}

	var appPlain []byte
	if usedTicket {
		var ticketPayload [veil.RICacheFramePayloadSize]byte
		copy(ticketPayload[:32], cfg.ExpectedServerRIHash[:])
		copy(ticketPayload[32:], cfg.RICacheTicket)
		appPlain = make([]byte, 0, frameHeaderLen+len(ticketPayload)+frameHeaderLen+len(clientSig))
		appPlain = appendFramedPayload(appPlain, FrameRouterInfoTicket, ticketPayload[:])
		clear(ticketPayload[:])
	} else {
		appPlain = make([]byte, 0, frameHeaderLen+len(cfg.LocalRouterInfo)+frameHeaderLen+len(clientSig))
		appPlain = appendFramedPayload(appPlain, FrameRouterInfo, cfg.LocalRouterInfo)
	}
	appPlain = appendFramedPayload(appPlain, FrameClientAuth, clientSig)
	defer clear(appPlain)
	appPadLen := 0
	if cfg.PadSmallRecords {
		appPadLen = handshakeAppPadLen(len(appPlain))
	}
	sealedApp, err := clientAppCipher.SealRecord(nil, veil.TLSRecordApplicationData, appPlain, appPadLen)
	if err != nil {
		return nil, nil, err
	}

	clientFlight := make([]byte, 0, tlsRecordHeaderLen+len(changeCipherSpecPayload)+len(sealedFin)+len(sealedApp))
	clientFlight = appendPlainTLSRecord(clientFlight, veil.TLSRecordChangeCipherSpec, veil.TLSVersion12, changeCipherSpecPayload)
	clientFlight = append(clientFlight, sealedFin...)
	clientFlight = append(clientFlight, sealedApp...)
	if err = writeAll(conn, clientFlight); err != nil {
		return nil, nil, err
	}

	peerInfo, leftoverRx, err := readServerHandshakeReply(conn, serverAppCipher, usedTicket)
	if err != nil {
		return nil, nil, err
	}
	defer clear(leftoverRx)

	handOffCiphers = true
	session := newSessionWithCiphers(conn, parsedSH.KeyShareGroup, clientAppCipher, serverAppCipher, leftoverRx, vtlsSessionOptions{
		clock:           cfg.Clock,
		padSmallRecords: cfg.PadSmallRecords,
		isServer:        false,
	})
	return session, peerInfo, nil
}

// ServerHandshake inspects the incoming TLS ClientHello; authenticated IVNP
// peers complete a TLS 1.3 handshake while unauthenticated probes are spliced
// transparently to the configured fallback server.
func ServerHandshake(ctx context.Context, conn net.Conn, cfg ServerConfig) (*Session, []byte, error) {
	if conn == nil || !validServerHandshakeConfig(cfg) {
		return nil, nil, ErrHandshake
	}
	stopDeadline := applyContextDeadline(ctx, conn)
	defer stopDeadline()

	now := clockNow(cfg.Clock)
	serverStatic, err := ecdh.X25519().NewPrivateKey(cfg.StaticPrivate)
	if err != nil {
		return nil, nil, err
	}

	const initialProbeReadTimeout = 5 * time.Second
	if d, ok := ctx.Deadline(); !ok || time.Until(d) > initialProbeReadTimeout {
		_ = conn.SetReadDeadline(time.Now().Add(initialProbeReadTimeout))
	}
	header, payload, rawPeek, isTLSRecord, hasBytes := readInitialServerRecord(conn)
	if !hasBytes {
		return nil, nil, io.ErrUnexpectedEOF
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(d)
	} else {
		_ = conn.SetReadDeadline(time.Time{})
	}
	if unwrapper, ok := conn.(interface{ UnwrapIfDrained() net.Conn }); ok {
		conn = unwrapper.UnwrapIfDrained()
	}

	policy := effectiveServerSNIPolicy(cfg)
	if !isTLSRecord {
		if cfg.OnFallback != nil {
			cfg.OnFallback()
		}
		fallbackAddr := policy.ResolveFallbackAddr("", veil.TransportVTLS)
		_ = spliceFallback(ctx, conn, rawPeek, fallbackAddr, cfg.FallbackDial, cfg.FallbackLimiter)
		return nil, nil, ErrFallbackSplice
	}

	parsedCH, claims, authKey, ok := authenticateServerClientHello(header, payload, serverStatic, cfg, policy, now)
	if !ok {
		if cfg.OnFallback != nil {
			cfg.OnFallback()
		}
		fallbackAddr := policy.ResolveFallbackAddr(parsedCH.SNI, veil.TransportVTLS)
		_ = spliceFallback(ctx, conn, rawPeek, fallbackAddr, cfg.FallbackDial, cfg.FallbackLimiter)
		return nil, nil, ErrFallbackSplice
	}
	defer clear(authKey[:])

	preferChaCha := !veil.HasHardwareAES() || cfg.PreferChaCha20 || claims.Flags&veil.AuthFlagPreferChaCha20 != 0
	cipherSuite := selectCipherSuite(parsedCH, preferChaCha)
	if cipherSuite == 0 {
		return nil, nil, ErrHandshake
	}

	serverEph, err := veil.GenerateX25519Key()
	if err != nil {
		return nil, nil, err
	}
	clientEphPub, err := ecdh.X25519().NewPublicKey(parsedCH.KeyShareX25519[:])
	if err != nil {
		return nil, nil, ErrHandshake
	}
	x25519SS, err := serverEph.ECDH(clientEphPub)
	if err != nil {
		return nil, nil, ErrHandshake
	}
	defer clear(x25519SS)

	var serverRandom [32]byte
	if _, err = rand.Read(serverRandom[:]); err != nil {
		return nil, nil, err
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

	originProf, _ := cfg.OriginProfile.Load()
	keyShareFirst := originProf.KeyShareFirst

	fallbackTarget := policy.ResolveFallbackAddr(parsedCH.SNI, veil.TransportVTLS)
	wantPQ := claims.Flags&veil.AuthFlagHybridMLKEM768 != 0 &&
		veil.ServerAllowsPQForSNI(parsedCH.SNI, fallbackTarget, cfg.ForceServerPQ)
	if wantPQ {
		// Authenticated PQ client: never downgrade to X25519 or leak authToken
		// to fallback if the ML-KEM-768 key share is missing or fails FIPS 203 validation.
		if !parsedCH.HasKeyShareMLKEM768 {
			return nil, nil, ErrHandshake
		}
		ek, ekErr := mlkem.NewEncapsulationKey768(parsedCH.KeyShareMLKEM768)
		if ekErr != nil {
			return nil, nil, ErrHandshake
		}
		var mlkemCT []byte
		mlkemSS, mlkemCT = ek.Encapsulate()
		combinedHybrid, err = veil.CombineX25519MLKEM768SharedSecret(mlkemSS, x25519SS)
		if err != nil {
			return nil, nil, ErrHandshake
		}
		tlsShared = combinedHybrid[:]
		var serverKeyShare [mlkem.CiphertextSize768 + 32]byte
		copy(serverKeyShare[:mlkem.CiphertextSize768], mlkemCT)
		copy(serverKeyShare[mlkem.CiphertextSize768:], serverEphBytes[:])
		negotiatedGroup = veil.GroupX25519MLKEM768
		shMsg = veil.BuildServerHelloWithOptions(serverRandom, parsedCH.LegacySessionID, cipherSuite, negotiatedGroup, serverKeyShare[:], keyShareFirst)
	} else {
		tlsShared = x25519SS
		shMsg = veil.BuildServerHelloWithOptions(serverRandom, parsedCH.LegacySessionID, cipherSuite, veil.GroupX25519, serverEphBytes[:], keyShareFirst)
	}

	transcript := sha256.New()
	_, _ = transcript.Write(payload)
	_, _ = transcript.Write(shMsg)
	var helloHash [32]byte
	copy(helloHash[:], transcript.Sum(nil))

	hsSecret, clientHS, serverHS, err := veil.DeriveHandshakeSecrets(tlsShared, helloHash)
	clear(x25519SS)
	clear(mlkemSS)
	clear(combinedHybrid[:])
	if err != nil {
		return nil, nil, err
	}
	defer clear(hsSecret[:])
	defer clear(clientHS[:])
	defer clear(serverHS[:])

	serverHSCipher, err := newTrafficCipher(cipherSuite, serverHS)
	if err != nil {
		return nil, nil, err
	}
	defer serverHSCipher.Wipe()
	clientHSCipher, err := newTrafficCipher(cipherSuite, clientHS)
	if err != nil {
		return nil, nil, err
	}
	defer clientHSCipher.Wipe()

	if err = sendServerFlight(conn, shMsg, parsedCH, authKey, serverHSCipher, serverHS, transcript, now, originProf); err != nil {
		return nil, nil, err
	}

	var serverFinHash [32]byte
	copy(serverFinHash[:], transcript.Sum(nil))
	clientApp, serverApp, exporterMaster, err := veil.DeriveAppSecretsWithExporter(hsSecret, serverFinHash)
	if err != nil {
		return nil, nil, err
	}
	defer clear(clientApp[:])
	defer clear(serverApp[:])
	defer clear(exporterMaster[:])

	if err = verifyClientFinished(conn, clientHSCipher, clientHS, serverFinHash); err != nil {
		return nil, nil, err
	}

	serverAppCipher, err := newTrafficCipher(cipherSuite, serverApp)
	if err != nil {
		return nil, nil, err
	}
	clientAppCipher, err := newTrafficCipher(cipherSuite, clientApp)
	if err != nil {
		serverAppCipher.Wipe()
		return nil, nil, err
	}
	handOffCiphers := false
	defer func() {
		if !handOffCiphers {
			serverAppCipher.Wipe()
			clientAppCipher.Wipe()
		}
	}()

	peerInfo, ticketPayload, clientSig, leftoverRx, err := readClientHandshakeAuthFrames(conn, clientAppCipher)
	if err != nil {
		return nil, nil, err
	}
	defer clear(ticketPayload)
	defer clear(clientSig)
	defer clear(leftoverRx)

	var serverStaticPub [32]byte
	copy(serverStaticPub[:], serverStatic.PublicKey().Bytes())
	sendAck := false
	if len(ticketPayload) > 0 {
		if cfg.VerifyClientTicket == nil || len(ticketPayload) != veil.RICacheFramePayloadSize {
			return nil, nil, veil.ErrClientAuth
		}
		var expectedServerRIHash [32]byte
		copy(expectedServerRIHash[:], ticketPayload[:32])
		ticketBytes := ticketPayload[32:]
		buildPreimage := func(clientRISHA256 [32]byte) ([veil.ClientAuthPreimageSize]byte, error) {
			authParams := veil.ClientAuthParams{
				ExporterMaster:         exporterMaster,
				ServerStaticPublic:     serverStaticPub,
				ServerRouterHash:       cfg.LocalRouterHash,
				ClientRouterInfoSHA256: clientRISHA256,
				Transport:              veil.TransportVTLS,
				NetworkID:              cfg.NetworkID,
			}
			defer authParams.Wipe()
			return veil.BuildClientAuthPreimageFromParams(&authParams)
		}
		var verifyErr error
		sendAck, verifyErr = cfg.VerifyClientTicket(expectedServerRIHash, ticketBytes, clientSig, buildPreimage)
		if verifyErr != nil {
			return nil, nil, verifyErr
		}
	} else {
		authParams := veil.ClientAuthParams{
			ExporterMaster:         exporterMaster,
			ServerStaticPublic:     serverStaticPub,
			ServerRouterHash:       cfg.LocalRouterHash,
			ClientRouterInfoSHA256: sha256.Sum256(peerInfo),
			Transport:              veil.TransportVTLS,
			NetworkID:              cfg.NetworkID,
		}
		defer authParams.Wipe()
		preimage, preErr := veil.BuildClientAuthPreimageFromParams(&authParams)
		if preErr != nil {
			return nil, nil, preErr
		}
		defer clear(preimage[:])
		if err = cfg.VerifyClientAuth(peerInfo, preimage[:], clientSig); err != nil {
			return nil, nil, veil.ErrClientAuth
		}
	}

	var serverRIPlain []byte
	serverRIPadLen := 0
	if sendAck {
		serverRIPlain = appendFramedPayload(make([]byte, 0, frameHeaderLen), FrameRouterInfoAck, nil)
		if cfg.PadSmallRecords {
			serverRIPadLen = handshakeAckPadLen(len(serverRIPlain))
		}
	} else {
		serverRIPlain = appendFramedPayload(make([]byte, 0, frameHeaderLen+len(cfg.LocalRouterInfo)), FrameRouterInfo, cfg.LocalRouterInfo)
		if cfg.PadSmallRecords {
			serverRIPadLen = handshakeAppPadLen(len(serverRIPlain))
		}
	}
	defer clear(serverRIPlain)
	sealedServerRI, err := serverAppCipher.SealRecord(nil, veil.TLSRecordApplicationData, serverRIPlain, serverRIPadLen)
	if err != nil {
		return nil, nil, err
	}
	if err = writeAll(conn, sealedServerRI); err != nil {
		return nil, nil, err
	}

	established := conn
	if cfg.WrapEstablished != nil {
		established = cfg.WrapEstablished(conn)
	}
	handOffCiphers = true
	session := newSessionWithCiphers(established, negotiatedGroup, serverAppCipher, clientAppCipher, leftoverRx, vtlsSessionOptions{
		clock:                 cfg.Clock,
		padSmallRecords:       cfg.PadSmallRecords,
		isServer:              true,
		clientSupportsRICache: claims.Flags&veil.AuthFlagRouterInfoCache != 0,
	})
	return session, peerInfo, nil
}

func handshakeAppPadLen(plainLen int) int {
	maxPad := min(320, maxAppRecordPayload-plainLen)
	if maxPad <= 0 {
		return 0
	}
	rng := veil.NewSmallPadRNG()
	if maxPad <= 32 {
		return rng.NextSkewed(maxPad)
	}
	return 32 + rng.NextSkewed(maxPad-32)
}

func handshakeAckPadLen(plainLen int) int {
	maxPad := min(160, maxAppRecordPayload-plainLen)
	if maxPad <= 0 {
		return 0
	}
	rng := veil.NewSmallPadRNG()
	if maxPad <= 16 {
		return rng.NextSkewed(maxPad)
	}
	return 16 + rng.NextSkewed(maxPad-16)
}

func appendFramedPayload(dst []byte, frameType uint8, payload []byte) []byte {
	dst = append(dst, frameType)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)))
	return append(dst, payload...)
}

func readHandshakeAppRecord(conn net.Conn, cipher *TrafficCipher, protocolErr error) ([]byte, error) {
	header, payload, err := readTLSRecord(conn, nil)
	if err != nil {
		if errors.Is(err, ErrRecord) && errors.Is(protocolErr, veil.ErrClientAuth) {
			return nil, protocolErr
		}
		return nil, err
	}
	if header[0] != veil.TLSRecordApplicationData {
		return nil, protocolErr
	}
	innerType, plain, err := cipher.OpenRecord(header, payload)
	if err != nil {
		if errors.Is(err, ErrRecord) && errors.Is(protocolErr, veil.ErrClientAuth) {
			return nil, protocolErr
		}
		return nil, err
	}
	if innerType != veil.TLSRecordApplicationData || len(plain) == 0 {
		// Reject empty ApplicationData records, pre-auth KeyUpdate, or alerts.
		clear(plain)
		return nil, protocolErr
	}
	return plain, nil
}

const maxHandshakeAppRecords = 4

func fillHandshakeAppBuffer(
	conn net.Conn,
	recvCipher *TrafficCipher,
	buf *[]byte,
	recordsRead *int,
	need int,
	maxBuffered int,
	protocolErr error,
	mapEOF bool,
) error {
	for len(*buf) < need {
		if *recordsRead >= maxHandshakeAppRecords {
			return protocolErr
		}
		plain, readErr := readHandshakeAppRecord(conn, recvCipher, protocolErr)
		if readErr != nil {
			if mapEOF && (errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF)) {
				return protocolErr
			}
			return readErr
		}
		*recordsRead++
		*buf = append(*buf, plain...)
		clear(plain)
		if len(*buf) > maxBuffered {
			return protocolErr
		}
	}
	return nil
}

func readServerHandshakeReply(conn net.Conn, recvCipher *TrafficCipher, allowAck bool) (peerInfo, leftover []byte, err error) {
	const maxTotalBuffered = frameHeaderLen + maxHandshakeRouterInfoBytes + maxAppRecordPayload
	var buf []byte
	defer func() {
		clear(buf)
	}()
	recordsRead := 0
	if err := fillHandshakeAppBuffer(conn, recvCipher, &buf, &recordsRead, frameHeaderLen, maxTotalBuffered, ErrHandshake, false); err != nil {
		return nil, nil, err
	}
	frameType := buf[0]
	payloadLen := int(binary.BigEndian.Uint16(buf[1:frameHeaderLen]))
	switch frameType {
	case FrameRouterInfo:
		if payloadLen == 0 || payloadLen > maxHandshakeRouterInfoBytes {
			return nil, nil, ErrHandshake
		}
		need := frameHeaderLen + payloadLen
		if err := fillHandshakeAppBuffer(conn, recvCipher, &buf, &recordsRead, need, maxTotalBuffered, ErrHandshake, false); err != nil {
			return nil, nil, err
		}
		peerInfo = append([]byte(nil), buf[frameHeaderLen:need]...)
		if need < len(buf) {
			leftover = append([]byte(nil), buf[need:]...)
		}
		return peerInfo, leftover, nil
	case FrameRouterInfoAck:
		if !allowAck || payloadLen != 0 {
			return nil, nil, ErrHandshake
		}
		if frameHeaderLen < len(buf) {
			leftover = append([]byte(nil), buf[frameHeaderLen:]...)
		}
		return nil, leftover, nil
	default:
		return nil, nil, ErrHandshake
	}
}

func readClientHandshakeAuthFrames(conn net.Conn, recvCipher *TrafficCipher) (peerInfo, ticketPayload, clientSig, leftover []byte, err error) {
	const maxTotalBuffered = frameHeaderLen + maxHandshakeRouterInfoBytes + frameHeaderLen + veil.ClientAuthMaxSignatureBytes + maxAppRecordPayload
	var buf []byte
	defer func() {
		clear(buf)
	}()
	recordsRead := 0
	if err := fillHandshakeAppBuffer(conn, recvCipher, &buf, &recordsRead, frameHeaderLen, maxTotalBuffered, veil.ErrClientAuth, false); err != nil {
		return nil, nil, nil, nil, err
	}
	firstType := buf[0]
	firstLen := int(binary.BigEndian.Uint16(buf[1:frameHeaderLen]))
	switch firstType {
	case FrameRouterInfo:
		if firstLen == 0 || firstLen > maxHandshakeRouterInfoBytes {
			return nil, nil, nil, nil, veil.ErrClientAuth
		}
	case FrameRouterInfoTicket:
		if firstLen != veil.RICacheFramePayloadSize {
			return nil, nil, nil, nil, veil.ErrClientAuth
		}
	default:
		return nil, nil, nil, nil, veil.ErrClientAuth
	}
	firstEnd := frameHeaderLen + firstLen
	if err := fillHandshakeAppBuffer(conn, recvCipher, &buf, &recordsRead, firstEnd, maxTotalBuffered, veil.ErrClientAuth, false); err != nil {
		return nil, nil, nil, nil, err
	}

	authHdrEnd := firstEnd + frameHeaderLen
	if err := fillHandshakeAppBuffer(conn, recvCipher, &buf, &recordsRead, authHdrEnd, maxTotalBuffered, veil.ErrClientAuth, true); err != nil {
		return nil, nil, nil, nil, err
	}
	if buf[firstEnd] != FrameClientAuth {
		return nil, nil, nil, nil, veil.ErrClientAuth
	}
	sigLen := int(binary.BigEndian.Uint16(buf[firstEnd+1 : authHdrEnd]))
	if sigLen == 0 || sigLen > veil.ClientAuthMaxSignatureBytes {
		return nil, nil, nil, nil, veil.ErrClientAuth
	}
	authEnd := authHdrEnd + sigLen
	if err := fillHandshakeAppBuffer(conn, recvCipher, &buf, &recordsRead, authEnd, maxTotalBuffered, veil.ErrClientAuth, true); err != nil {
		return nil, nil, nil, nil, err
	}

	if firstType == FrameRouterInfo {
		peerInfo = append([]byte(nil), buf[frameHeaderLen:firstEnd]...)
	} else {
		ticketPayload = append([]byte(nil), buf[frameHeaderLen:firstEnd]...)
	}
	clientSig = append([]byte(nil), buf[authHdrEnd:authEnd]...)
	if authEnd < len(buf) {
		leftover = append([]byte(nil), buf[authEnd:]...)
	}
	return peerInfo, ticketPayload, clientSig, leftover, nil
}

func readInitialServerRecord(r io.Reader) (header [tlsRecordHeaderLen]byte, payload, raw []byte, isTLSRecord, hasBytes bool) {
	var initial [4096]byte
	n, readErr := r.Read(initial[:])
	if n == 0 {
		return header, nil, nil, false, false
	}
	// Non-TLS probes (plain HTTP, SSH, raw banners) must be spliced to fallback
	// immediately instead of blocking in io.ReadFull or closing with zero bytes.
	if initial[0] != veil.TLSRecordHandshake {
		return header, nil, append([]byte(nil), initial[:n]...), false, true
	}
	if n < tlsRecordHeaderLen {
		if readErr != nil {
			return header, nil, append([]byte(nil), initial[:n]...), false, true
		}
		extra, hdrErr := io.ReadFull(r, initial[n:tlsRecordHeaderLen])
		n += extra
		if hdrErr != nil {
			return header, nil, append([]byte(nil), initial[:n]...), false, true
		}
	}
	copy(header[:], initial[:tlsRecordHeaderLen])
	length := int(binary.BigEndian.Uint16(header[3:5]))
	if header[1] != 0x03 || length == 0 || length > maxRecordCiphertext {
		return header, nil, append([]byte(nil), initial[:n]...), false, true
	}
	total := tlsRecordHeaderLen + length
	full := make([]byte, total)
	copied := min(n, total)
	copy(full[:copied], initial[:copied])
	if copied < total {
		if readErr != nil {
			return header, nil, full[:copied], false, true
		}
		extra, bodyErr := io.ReadFull(r, full[copied:total])
		copied += extra
		if bodyErr != nil {
			return header, nil, full[:copied], false, true
		}
	}
	if n > total {
		// Rare case where a probe sent extra trailing bytes in the first read.
		// Retain them in raw only for fallback; authenticated TLS ClientHello
		// only consumes the first handshake record.
		raw = append([]byte(nil), initial[:n]...)
	} else {
		raw = full
	}
	return header, full[tlsRecordHeaderLen:total], raw, true, true
}

func authenticateServerClientHello(header [tlsRecordHeaderLen]byte, payload []byte, serverStatic *ecdh.PrivateKey, cfg ServerConfig, policy veil.SNIServerPolicy, now time.Time) (veil.ParsedClientHello, veil.AuthClaims, [32]byte, bool) {
	var zeroClaims veil.AuthClaims
	var zeroKey [32]byte
	if header[0] != veil.TLSRecordHandshake {
		return veil.ParsedClientHello{}, zeroClaims, zeroKey, false
	}
	parsedCH, err := veil.ParseClientHello(payload)
	if err != nil || !parsedCH.SupportsTLS13 || !parsedCH.HasKeyShareX25519 || len(parsedCH.LegacySessionID) != veil.AuthTokenSize {
		return parsedCH, zeroClaims, zeroKey, false
	}
	if !policy.AllowsHost(parsedCH.SNI, veil.TransportVTLS) {
		return parsedCH, zeroClaims, zeroKey, false
	}
	var token [veil.AuthTokenSize]byte
	copy(token[:], parsedCH.LegacySessionID)
	authSalt := parsedCH.Random[:]
	var mixedSalt [32]byte
	if cfg.HasAuthDomain {
		veil.MixPartitionSalt(&mixedSalt, parsedCH.Random[:], cfg.AuthDomain)
		defer clear(mixedSalt[:])
		authSalt = mixedSalt[:]
	}
	claims, authKey, err := veil.OpenAuthToken(serverStatic, parsedCH.KeyShareX25519[:], authSalt, []byte(parsedCH.SNI), veil.LabelVTLSAuth, token)
	if err != nil {
		return parsedCH, zeroClaims, zeroKey, false
	}
	if err := veil.ValidateAuthClaims(claims, cfg.NetworkID, cfg.ShortID, now); err != nil {
		clear(authKey[:])
		return parsedCH, zeroClaims, zeroKey, false
	}
	if cfg.Replay != nil && !cfg.Replay.CheckAndRecord(veil.ReplayDigest(parsedCH.KeyShareX25519[:], token), now) {
		clear(authKey[:])
		return parsedCH, zeroClaims, zeroKey, false
	}
	return parsedCH, claims, authKey, true
}

func appendPlainTLSRecord(dst []byte, recordType uint8, version uint16, payload []byte) []byte {
	dst = append(dst, recordType)
	dst = binary.BigEndian.AppendUint16(dst, version)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)))
	return append(dst, payload...)
}

func sendServerFlight(conn net.Conn, shMsg []byte, parsedCH veil.ParsedClientHello, authKey [32]byte, serverHSCipher *TrafficCipher, serverHS [32]byte, transcript io.Writer, now time.Time, originProf veil.OriginServerProfile) error {
	selectedALPN := "h2"
	if len(parsedCH.ALPN) > 0 {
		selectedALPN = parsedCH.ALPN[0]
	}
	eeMsg := veil.BuildEncryptedExtensions(selectedALPN, nil)
	targetBytes := 2600
	if originProf.CertChainBytes > 0 {
		targetBytes = originProf.CertChainBytes
	} else if profile, ok := veil.LookupSNIProfile(parsedCH.SNI); ok && profile.CertChainBytes > 0 {
		targetBytes = profile.CertChainBytes
	}
	certMsg, cvMsg, err := buildServerCertAndVerify(parsedCH, authKey, targetBytes, eeMsg, transcript, now)
	if err != nil {
		return err
	}
	hasher := transcript.(interface{ Sum([]byte) []byte })
	var finHash [32]byte
	copy(finHash[:], hasher.Sum(nil))
	finVerify, err := veil.ComputeFinished(serverHS, finHash)
	if err != nil {
		return err
	}
	finMsg := veil.BuildFinished(finVerify)
	_, _ = transcript.Write(finMsg)

	totalPlain := len(eeMsg) + len(certMsg) + len(cvMsg) + len(finMsg)
	wireBuf := make([]byte, 0, tlsRecordHeaderLen+len(shMsg)+tlsRecordHeaderLen+len(changeCipherSpecPayload)+totalPlain+4*(tlsRecordHeaderLen+1+16))
	wireBuf = appendPlainTLSRecord(wireBuf, veil.TLSRecordHandshake, veil.TLSVersion12, shMsg)
	if !originProf.OmitCCS {
		wireBuf = appendPlainTLSRecord(wireBuf, veil.TLSRecordChangeCipherSpec, veil.TLSVersion12, changeCipherSpecPayload)
	}

	sealChunk := func(chunk []byte) error {
		var sealErr error
		wireBuf, sealErr = serverHSCipher.SealRecord(wireBuf, veil.TLSRecordHandshake, chunk, 0)
		return sealErr
	}

	switch originProf.RecordSplit {
	case veil.ServerRecordSplit2:
		if err = sealChunk(eeMsg); err != nil {
			return err
		}
		tail := make([]byte, 0, len(certMsg)+len(cvMsg)+len(finMsg))
		tail = append(tail, certMsg...)
		tail = append(tail, cvMsg...)
		tail = append(tail, finMsg...)
		if err = sealChunk(tail); err != nil {
			return err
		}
	case veil.ServerRecordPerMessage:
		for _, chunk := range [][]byte{eeMsg, certMsg, cvMsg, finMsg} {
			if err = sealChunk(chunk); err != nil {
				return err
			}
		}
	default:
		flight := make([]byte, 0, totalPlain)
		flight = append(flight, eeMsg...)
		flight = append(flight, certMsg...)
		flight = append(flight, cvMsg...)
		flight = append(flight, finMsg...)
		if err = sealChunk(flight); err != nil {
			return err
		}
	}
	return writeAll(conn, wireBuf)
}

func buildServerCertAndVerify(parsedCH veil.ParsedClientHello, authKey [32]byte, targetBytes int, eeMsg []byte, transcript io.Writer, now time.Time) (certMsg, cvMsg []byte, err error) {
	hasher := transcript.(interface{ Sum([]byte) []byte })
	if parsedCH.OffersEd25519 {
		certPub, certPriv, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			return nil, nil, keyErr
		}
		defer clear(certPriv)
		certMsg, err = veil.BuildBoundCertificate(parsedCH.SNI, authKey, certPub, certPriv, targetBytes, now)
		if err != nil {
			return nil, nil, err
		}
		_, _ = transcript.Write(eeMsg)
		_, _ = transcript.Write(certMsg)
		var cvHash [32]byte
		copy(cvHash[:], hasher.Sum(nil))
		cvMsg = veil.BuildCertificateVerify(certPriv, cvHash)
		_, _ = transcript.Write(cvMsg)
		return certMsg, cvMsg, nil
	}
	certPriv, err := veil.GenerateECDSAP256Key()
	if err != nil {
		return nil, nil, err
	}
	certMsg, err = veil.BuildBoundECDSACertificate(parsedCH.SNI, authKey, certPriv, targetBytes, now)
	if err != nil {
		return nil, nil, err
	}
	_, _ = transcript.Write(eeMsg)
	_, _ = transcript.Write(certMsg)
	var cvHash [32]byte
	copy(cvHash[:], hasher.Sum(nil))
	cvMsg, err = veil.BuildECDSACertificateVerify(certPriv, cvHash)
	if err != nil {
		return nil, nil, err
	}
	_, _ = transcript.Write(cvMsg)
	return certMsg, cvMsg, nil
}

func readServerHelloRecord(conn net.Conn) ([]byte, error) {
	header, payload, err := readTLSRecord(conn, nil)
	if err != nil || header[0] != veil.TLSRecordHandshake {
		if err != nil {
			return nil, err
		}
		return nil, ErrHandshake
	}
	return payload, nil
}

func verifyServerEncryptedFlight(conn net.Conn, serverHSCipher *TrafficCipher, serverHS [32]byte, authKey [32]byte, transcript io.Writer) error {
	var stream []byte
	var gotEE, gotCert, gotCV, gotFin, sawCCS bool
	var certPub crypto.PublicKey
	hasher := transcript.(interface{ Sum([]byte) []byte })

	for !gotFin {
		header, payload, err := readTLSRecord(conn, nil)
		if err != nil {
			return err
		}
		if header[0] == veil.TLSRecordChangeCipherSpec {
			if sawCCS {
				return ErrHandshake
			}
			sawCCS = true
			continue
		}
		innerType, plain, err := serverHSCipher.OpenRecord(header, payload)
		if err != nil || innerType != veil.TLSRecordHandshake {
			return ErrHandshake
		}
		stream = append(stream, plain...)
		for {
			msgType, raw, rest, ok, parseErr := veil.NextHandshakeMessage(stream)
			if parseErr != nil {
				return parseErr
			}
			if !ok {
				break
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
				copy(cvHash[:], hasher.Sum(nil))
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
				copy(finHash[:], hasher.Sum(nil))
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
	}
	return nil
}

func verifyClientFinished(conn net.Conn, clientHSCipher *TrafficCipher, clientHS [32]byte, serverFinHash [32]byte) error {
	wantFin, err := veil.ComputeFinished(clientHS, serverFinHash)
	if err != nil {
		return err
	}
	var sawCCS bool
	for {
		header, payload, err := readTLSRecord(conn, nil)
		if err != nil {
			return err
		}
		if header[0] == veil.TLSRecordChangeCipherSpec {
			if sawCCS {
				return ErrHandshake
			}
			sawCCS = true
			continue
		}
		innerType, plain, err := clientHSCipher.OpenRecord(header, payload)
		if err != nil || innerType != veil.TLSRecordHandshake {
			return ErrHandshake
		}
		gotVerify, err := veil.ParseFinished(plain)
		if err != nil || subtle.ConstantTimeCompare(gotVerify[:], wantFin[:]) != 1 {
			return ErrHandshake
		}
		return nil
	}
}

func selectCipherSuite(ch veil.ParsedClientHello, preferChaCha bool) uint16 {
	return veil.SelectCipherSuite(ch, preferChaCha)
}

func effectiveServerSNIPolicy(cfg ServerConfig) veil.SNIServerPolicy {
	policy := cfg.SNIPolicy
	if len(cfg.AllowedSNIs) > 0 && len(policy.CustomSNIs) == 0 {
		policy.CustomSNIs = cfg.AllowedSNIs
	}
	if strings.TrimSpace(policy.FallbackAddr) == "" {
		policy.FallbackAddr = strings.TrimSpace(cfg.FallbackAddr)
	}
	return policy
}

func spliceFallback(ctx context.Context, client net.Conn, peeked []byte, target string, dialFn func(context.Context, string) (net.Conn, error), limiter *veil.FallbackLimiter) error {
	if target == "" {
		return errNoFallbackTarget
	}
	if limiter == nil {
		limiter = veil.NewFallbackLimiter(veil.DefaultFallbackPolicy(), nil)
	}
	release, ok := limiter.Acquire(client.RemoteAddr())
	if !ok {
		return veil.ErrFallbackRejected
	}
	defer release()

	flow := limiter.NewFlow()
	wallDeadline := time.Now().Add(flow.Remaining())
	flowCtx, cancelFlow := context.WithDeadline(ctx, wallDeadline)
	defer cancelFlow()

	if dialFn == nil {
		d := net.Dialer{KeepAlive: -1}
		d.SetMultipathTCP(false)
		dialFn = func(dialCtx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(dialCtx, "tcp", addr)
		}
	}
	dialCtx, cancelDial := context.WithTimeout(flowCtx, 5*time.Second)
	defer cancelDial()
	upstream, err := dialFn(dialCtx, target)
	if err != nil {
		return err
	}
	defer upstream.Close()

	if d, ok := flowCtx.Deadline(); ok {
		_ = client.SetDeadline(d)
		_ = upstream.SetDeadline(d)
	}
	stop := context.AfterFunc(flowCtx, func() {
		now := time.Now()
		_ = upstream.SetDeadline(now)
		_ = client.SetDeadline(now)
	})
	defer stop()
	if _, err := flow.AllowTransfer(flowCtx, int64(len(peeked))); err != nil {
		return err
	}
	if err := writeAll(upstream, peeked); err != nil {
		return err
	}

	done := make(chan struct{}, 2)
	go func() {
		budgetHit := copyThrottled(flowCtx, upstream, client, flow)
		if budgetHit {
			cancelFlow()
			now := time.Now()
			_ = client.SetDeadline(now)
			_ = upstream.SetDeadline(now)
		} else if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		budgetHit := copyThrottled(flowCtx, client, upstream, flow)
		if budgetHit {
			cancelFlow()
			now := time.Now()
			_ = client.SetDeadline(now)
			_ = upstream.SetDeadline(now)
		} else if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = client.Close()
		}
		// Unblock any client->upstream reader once the fallback server finishes.
		_ = client.SetReadDeadline(time.Now())
		done <- struct{}{}
	}()
	<-done
	<-done
	return nil
}

func copyThrottled(ctx context.Context, dst, src net.Conn, flow *veil.FallbackFlow) (budgetHit bool) {
	buf := make([]byte, 4096)
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			allowed, allowErr := flow.AllowTransfer(ctx, int64(n))
			if allowed > 0 {
				if writeErr := writeAll(dst, buf[:allowed]); writeErr != nil {
					return false
				}
			}
			if allowErr != nil {
				return true
			}
			if allowed < int64(n) {
				return true
			}
		}
		if readErr != nil {
			return false
		}
	}
}

func applyContextDeadline(ctx context.Context, conn net.Conn) func() {
	if ctx == nil {
		return func() {}
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	return func() {
		stop()
		_ = conn.SetDeadline(time.Time{})
	}
}

func clockNow(clock func() time.Time) time.Time {
	if clock != nil {
		return clock().UTC()
	}
	return time.Now().UTC()
}
