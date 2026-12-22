package veil

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/netaddr"
)

// ErrOriginProbeRejected reports that an origin self-calibration target failed
// syntactic, SNI, or public-unicast SSRF validation.
var ErrOriginProbeRejected = errors.New("veil: origin calibration target rejected")

const (
	minOriginCertBytes  = 650
	maxOriginCertBytes  = 6000
	maxOriginTapBytes   = 64 << 10
	originProbeTimeout  = 10 * time.Second
	originDialTimeout   = 8 * time.Second
	originCloseDeadline = 100 * time.Millisecond
)

// hrrMagicRandom is the RFC 8446 Section 4.1.3 SHA-256("HelloRetryRequest")
// sentinel placed in ServerHello.random to distinguish HelloRetryRequest from
// an actual ServerHello.
var hrrMagicRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ServerRecordSplit describes how a TLS 1.3 server frames its encrypted
// handshake flight (EncryptedExtensions, Certificate, CertificateVerify, Finished).
type ServerRecordSplit uint8

const (
	// ServerRecordCoalesced packs [EE || Cert || CV || Fin] into one TLS record.
	ServerRecordCoalesced ServerRecordSplit = 0
	// ServerRecordSplit2 splits [EE] into record 1 and [Cert || CV || Fin] into record 2.
	ServerRecordSplit2 ServerRecordSplit = 1
	// ServerRecordPerMessage places each handshake message into its own TLS record.
	ServerRecordPerMessage ServerRecordSplit = 2
)

// OriginServerProfile captures the observable TLS 1.3 server handshake shape of
// a relay's pinned fallback origin.
type OriginServerProfile struct {
	KeyShareFirst  bool
	OmitCCS        bool
	RecordSplit    ServerRecordSplit
	CertChainBytes int
}

// OriginProfileCache publishes an immutable OriginServerProfile snapshot for
// lock-free reads on the handshake hot path. Its zero value is ready for use.
type OriginProfileCache struct {
	profile atomic.Pointer[OriginServerProfile]
}

// Load returns the latest calibrated origin profile if available.
func (c *OriginProfileCache) Load() (OriginServerProfile, bool) {
	if c == nil {
		return OriginServerProfile{}, false
	}
	p := c.profile.Load()
	if p == nil {
		return OriginServerProfile{}, false
	}
	return *p, true
}

// Store atomically publishes p after clamping positive CertChainBytes into
// [650, 6000].
func (c *OriginProfileCache) Store(p OriginServerProfile) {
	if c == nil {
		return
	}
	if p.CertChainBytes > 0 {
		p.CertChainBytes = clampOriginCertBytes(p.CertChainBytes)
	} else {
		p.CertChainBytes = 0
	}
	cp := p
	c.profile.Store(&cp)
}

// Refresh probes fallbackAddr for sni and updates the cache only on success,
// preserving any previously calibrated profile across transient failures.
func (c *OriginProfileCache) Refresh(
	ctx context.Context,
	fallbackAddr, sni string,
	socketControl func(string, string, syscall.RawConn) error,
	requirePublic bool,
) error {
	prof, err := ProbeOriginServerProfile(ctx, fallbackAddr, sni, socketControl, requirePublic)
	if err != nil {
		return err
	}
	c.Store(prof)
	return nil
}

// ProbeOriginServerProfile executes a single standard TLS 1.3 handshake against
// fallbackAddr using a disposable pre-allocated in-memory KeyLogWriter (wiped
// before returning) to observe exact ServerHello extension order, dummy CCS
// omission, encrypted handshake record split, and leaf+intermediate certificate
// chain byte length.
func ProbeOriginServerProfile(
	ctx context.Context,
	fallbackAddr, sni string,
	socketControl func(string, string, syscall.RawConn) error,
	requirePublic bool,
) (OriginServerProfile, error) {
	d := net.Dialer{
		Timeout:   originDialTimeout,
		KeepAlive: -1,
		Control:   socketControl,
	}
	d.SetMultipathTCP(false)
	if requirePublic {
		baseControl := d.Control
		d.Control = func(network, address string, c syscall.RawConn) error {
			ap, parseErr := netip.ParseAddrPort(address)
			if parseErr != nil || !netaddr.IsPublicUnicast(ap.Addr()) {
				return ErrOriginProbeRejected
			}
			if baseControl != nil {
				return baseControl(network, address, c)
			}
			return nil
		}
	}
	return probeOriginServerProfileWithDial(
		ctx,
		fallbackAddr,
		sni,
		func(dialCtx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(dialCtx, "tcp", addr)
		},
		nil,
		requirePublic,
	)
}

func probeOriginServerProfileWithDial(
	ctx context.Context,
	fallbackAddr, sni string,
	dialFn func(context.Context, string) (net.Conn, error),
	tlsCfgOverride func(*tls.Config),
	requirePublic bool,
) (OriginServerProfile, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dialFn == nil {
		return OriginServerProfile{}, ErrOriginProbeRejected
	}
	target := strings.TrimSpace(fallbackAddr)
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return OriginServerProfile{}, ErrOriginProbeRejected
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return OriginServerProfile{}, ErrOriginProbeRejected
	}
	cleanHost := strings.TrimRight(host, ".")
	if requirePublic {
		if cleanHost == "" || isLocalhostName(cleanHost) {
			return OriginServerProfile{}, ErrOriginProbeRejected
		}
		if netaddr.IsIPLiteral(host) {
			ip, ok := netaddr.Parse(host)
			if !ok || !netaddr.IsPublicUnicast(ip) {
				return OriginServerProfile{}, ErrOriginProbeRejected
			}
		}
	}
	effectiveSNI := strings.TrimRight(strings.TrimSpace(sni), ".")
	if effectiveSNI == "" {
		if cleanHost != "" && !netaddr.IsIPLiteral(host) && !isLocalhostName(cleanHost) {
			effectiveSNI = cleanHost
		} else {
			return OriginServerProfile{}, ErrOriginProbeRejected
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, originProbeTimeout)
	defer cancel()

	rawConn, err := dialFn(probeCtx, target)
	if err != nil {
		return OriginServerProfile{}, err
	}
	defer func() { _ = rawConn.Close() }()
	stopClose := context.AfterFunc(probeCtx, func() { _ = rawConn.Close() })
	defer stopClose()

	if deadline, ok := probeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	if requirePublic {
		tcpAddr, ok := rawConn.RemoteAddr().(*net.TCPAddr)
		if !ok || tcpAddr == nil || !netaddr.IsPublicUnicast(tcpAddr.AddrPort().Addr()) {
			return OriginServerProfile{}, ErrOriginProbeRejected
		}
	}

	keyLogBuf := bytes.NewBuffer(make([]byte, 0, 1024))
	defer func() {
		b := keyLogBuf.Bytes()
		clear(b[:cap(b)])
	}()

	tap := &originRecordTapConn{Conn: rawConn}
	tlsCfg := &tls.Config{
		ServerName:       effectiveSNI,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		NextProtos:       []string{"h2", "http/1.1"},
		KeyLogWriter:     keyLogBuf,
	}
	if tlsCfgOverride != nil {
		tlsCfgOverride(tlsCfg)
	}
	tlsConn := tls.Client(tap, tlsCfg)
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		return OriginServerProfile{}, err
	}
	state := tlsConn.ConnectionState()
	if probeCtx.Err() == nil {
		_ = rawConn.SetWriteDeadline(time.Now().Add(originCloseDeadline))
		_ = tlsConn.Close()
	}
	if state.Version != tls.VersionTLS13 {
		return OriginServerProfile{}, ErrMalformedTLS
	}

	prof, err := parseObservedServerFlight(tap.buf, keyLogBuf.Bytes(), state.CipherSuite)
	if err != nil {
		return OriginServerProfile{}, err
	}
	certBytes := 0
	for _, cert := range state.PeerCertificates {
		if cert != nil {
			certBytes += len(cert.Raw)
		}
	}
	if certBytes > 0 {
		prof.CertChainBytes = clampOriginCertBytes(certBytes)
	}
	return prof, nil
}

type originRecordTapConn struct {
	net.Conn
	buf         []byte
	doneCapture bool
}

func (c *originRecordTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.doneCapture && len(c.buf) < maxOriginTapBytes {
		take := min(n, maxOriginTapBytes-len(c.buf))
		c.buf = append(c.buf, p[:take]...)
	}
	return n, err
}

func (c *originRecordTapConn) Write(p []byte) (int, error) {
	if !c.doneCapture {
		for off := 0; off+5 <= len(p); {
			recType := p[off]
			if recType == TLSRecordApplicationData {
				c.doneCapture = true
				break
			}
			recLen := int(binary.BigEndian.Uint16(p[off+3 : off+5]))
			next := off + 5 + recLen
			if next <= off || next > len(p) {
				break
			}
			off = next
		}
	}
	return c.Conn.Write(p)
}

type observedFlightParser struct {
	keyLog      []byte
	cipherSuite uint16
	hsStream    []byte
	decStream   []byte
	parsedSH    ParsedServerHello
	gotRealSH   bool
	sawHRR      bool
	sawCCS      bool
	sawFinished bool
	encRecs     int
	hsAEAD      cipher.AEAD
	hsIV        []byte
	hsSeq       uint64
}

func (p *observedFlightParser) wipe() {
	clear(p.hsIV)
	clear(p.decStream)
}

func (p *observedFlightParser) handleHandshakeRecord(payload []byte) error {
	if p.gotRealSH {
		return ErrMalformedTLS
	}
	p.hsStream = append(p.hsStream, payload...)
	for {
		msgType, msgRaw, rest, ok, err := NextHandshakeMessage(p.hsStream)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		p.hsStream = rest
		if msgType != TLSHandshakeServerHello {
			return ErrMalformedTLS
		}
		if isHelloRetryRequest(msgRaw) {
			if p.sawHRR {
				return ErrMalformedTLS
			}
			p.sawHRR = true
			p.encRecs = 0
			continue
		}
		pSH, err := ParseServerHello(msgRaw)
		if err != nil || !pSH.SelectedTLS13 || pSH.KeyShareGroup == 0 {
			return ErrMalformedTLS
		}
		aead, iv, err := deriveObservedServerHandshakeAEAD(p.keyLog, p.cipherSuite)
		if err != nil {
			return err
		}
		p.parsedSH = pSH
		p.gotRealSH = true
		p.hsAEAD = aead
		p.hsIV = iv
		if len(p.hsStream) > 0 {
			return ErrMalformedTLS
		}
	}
}

func (p *observedFlightParser) openHandshakeRecord(aad, payload []byte) ([]byte, bool) {
	var nonce [12]byte
	copy(nonce[:], p.hsIV)
	xorRecordSeq(nonce[:], p.hsSeq)
	plain, err := p.hsAEAD.Open(nil, nonce[:], payload, aad)
	if err != nil {
		return nil, false
	}
	return plain, true
}

func (p *observedFlightParser) handleAppDataRecord(aad, payload []byte) (stop bool, err error) {
	if !p.gotRealSH || p.hsAEAD == nil {
		return false, ErrMalformedTLS
	}
	plain, ok := p.openHandshakeRecord(aad, payload)
	if !ok {
		// Stop cleanly on post-handshake application-key records such as NST.
		return true, nil
	}
	defer clear(plain)
	p.hsSeq++
	innerType, content, ok := stripTLS13InnerPlaintext(plain)
	if !ok {
		return false, ErrMalformedTLS
	}
	if innerType == TLSRecordAlert {
		return true, nil
	}
	if innerType != TLSRecordHandshake {
		return false, nil
	}
	p.encRecs++
	p.decStream = append(p.decStream, content...)
	return p.drainDecryptedHandshakeMessages()
}

func (p *observedFlightParser) drainDecryptedHandshakeMessages() (stop bool, err error) {
	for {
		msgType, _, rest, hasMsg, parseErr := NextHandshakeMessage(p.decStream)
		if parseErr != nil {
			return false, parseErr
		}
		if !hasMsg {
			return false, nil
		}
		p.decStream = rest
		if msgType == TLSHandshakeFinished {
			p.sawFinished = true
			return true, nil
		}
	}
}

func parseObservedServerFlight(raw []byte, keyLog []byte, cipherSuite uint16) (OriginServerProfile, error) {
	p := observedFlightParser{
		keyLog:      keyLog,
		cipherSuite: cipherSuite,
	}
	defer p.wipe()

	pos := 0
	for pos+5 <= len(raw) && !p.sawFinished {
		recStart := pos
		recType := raw[pos]
		recLen := int(binary.BigEndian.Uint16(raw[pos+3 : pos+5]))
		if pos+5+recLen > len(raw) {
			break
		}
		aad := raw[recStart : recStart+5]
		payload := raw[pos+5 : pos+5+recLen]
		pos += 5 + recLen

		switch recType {
		case TLSRecordHandshake:
			if err := p.handleHandshakeRecord(payload); err != nil {
				return OriginServerProfile{}, err
			}
		case TLSRecordChangeCipherSpec:
			p.sawCCS = true
		case TLSRecordApplicationData:
			stop, err := p.handleAppDataRecord(aad, payload)
			if err != nil {
				return OriginServerProfile{}, err
			}
			if stop {
				pos = len(raw)
			}
		default:
			return OriginServerProfile{}, ErrMalformedTLS
		}
	}

	if !p.gotRealSH || !p.sawFinished || p.encRecs < 1 {
		return OriginServerProfile{}, ErrMalformedTLS
	}
	split := ServerRecordCoalesced
	switch {
	case p.encRecs >= 4:
		split = ServerRecordPerMessage
	case p.encRecs >= 2:
		split = ServerRecordSplit2
	}
	return OriginServerProfile{
		KeyShareFirst: p.parsedSH.KeyShareFirst,
		OmitCCS:       !p.sawCCS,
		RecordSplit:   split,
	}, nil
}

func isHelloRetryRequest(shMsg []byte) bool {
	return len(shMsg) >= 38 && shMsg[0] == TLSHandshakeServerHello && bytes.Equal(shMsg[6:38], hrrMagicRandom[:])
}

func deriveObservedServerHandshakeAEAD(keyLog []byte, cipherSuite uint16) (cipher.AEAD, []byte, error) {
	var (
		hashFunc  func() hash.Hash
		secretLen int
		keyLen    int
	)
	switch cipherSuite {
	case tls.TLS_AES_128_GCM_SHA256:
		hashFunc = sha256.New
		secretLen = 32
		keyLen = 16
	case tls.TLS_AES_256_GCM_SHA384:
		hashFunc = sha512.New384
		secretLen = 48
		keyLen = 32
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		hashFunc = sha256.New
		secretLen = 32
		keyLen = chacha20poly1305.KeySize
	default:
		return nil, nil, ErrMalformedTLS
	}

	hsSecret, err := extractServerHandshakeSecret(keyLog, secretLen)
	if err != nil {
		return nil, nil, err
	}
	defer clear(hsSecret)

	key, err := hkdfExpandLabelHash(hashFunc, hsSecret, "key", nil, keyLen)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	iv, err := hkdfExpandLabelHash(hashFunc, hsSecret, "iv", nil, 12)
	if err != nil {
		return nil, nil, err
	}

	var aead cipher.AEAD
	if cipherSuite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		aead, err = chacha20poly1305.New(key)
	} else {
		var block cipher.Block
		block, err = aes.NewCipher(key)
		if err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		clear(iv)
		return nil, nil, err
	}
	return aead, iv, nil
}

func extractServerHandshakeSecret(keyLog []byte, expectedLen int) ([]byte, error) {
	var secret []byte
	for _, line := range bytes.Split(keyLog, []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) != 3 {
			continue
		}
		if !bytes.Equal(fields[0], []byte("SERVER_HANDSHAKE_TRAFFIC_SECRET")) {
			continue
		}
		if len(fields[1]) != 64 {
			continue
		}
		decoded := make([]byte, hex.DecodedLen(len(fields[2])))
		n, err := hex.Decode(decoded, fields[2])
		if err != nil || n != expectedLen {
			clear(decoded)
			continue
		}
		clear(secret)
		secret = decoded[:n]
	}
	if len(secret) != expectedLen {
		clear(secret)
		return nil, ErrMalformedTLS
	}
	return secret, nil
}

func xorRecordSeq(nonce []byte, seq uint64) {
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := range 8 {
		nonce[len(nonce)-8+i] ^= seqBytes[i]
	}
}

func stripTLS13InnerPlaintext(plain []byte) (byte, []byte, bool) {
	idx := len(plain) - 1
	for idx >= 0 && plain[idx] == 0 {
		idx--
	}
	if idx < 0 {
		return 0, nil, false
	}
	return plain[idx], plain[:idx], true
}

func clampOriginCertBytes(n int) int {
	return max(minOriginCertBytes, min(maxOriginCertBytes, n))
}

func isLocalhostName(host string) bool {
	return ascii.EqualFold(host, "localhost") || ascii.HasSuffixFold(host, ".localhost")
}
