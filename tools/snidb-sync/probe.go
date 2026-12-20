package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"gosuda.org/ivnp/internal/netaddr"
)

const (
	quicV1InitialSaltHex = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"
	quicVersion1         = uint32(0x00000001)
	tlsGroupX25519       = uint16(0x001d)
	tlsGroupX25519MLKEM  = uint16(0x11ec)
)

// EndpointProbe records live TLS 1.3 (TCP) and QUIC v1 (UDP) fingerprint measurements.
type EndpointProbe struct {
	TLSOk          bool        `json:"tls_ok"`
	TLSVersion     uint16      `json:"tls_version"`
	TLSCurve       tls.CurveID `json:"tls_curve"`
	TLSServerPQ    bool        `json:"tls_server_pq"`
	ALPN           string      `json:"alpn,omitempty"`
	CertChainBytes int         `json:"cert_chain_bytes,omitempty"`
	TLSError       string      `json:"tls_error,omitempty"`

	QUICSupported bool   `json:"quic_supported"`
	QUICServerPQ  bool   `json:"quic_server_pq"`
	QUICStatus    string `json:"quic_status"`
}

// CrossSNIProbe records live verification of dialing targetAddr with sniHost.
type CrossSNIProbe struct {
	TLSOk         bool        `json:"tls_ok"`
	TLSCurve      tls.CurveID `json:"tls_curve"`
	TLSServerPQ   bool        `json:"tls_server_pq"`
	TLSError      string      `json:"tls_error,omitempty"`
	QUICChecked   bool        `json:"quic_checked"`
	QUICSupported bool        `json:"quic_supported"`
	QUICServerPQ  bool        `json:"quic_server_pq"`
	QUICStatus    string      `json:"quic_status,omitempty"`
}

// Prober abstracts live network probing so reconciliation logic is unit-tested offline.
type Prober interface {
	ProbeEndpoint(ctx context.Context, fallbackAddr, sniHost string) EndpointProbe
	ProbeCrossSNI(ctx context.Context, targetFallbackAddr, sniHost string, checkQUIC bool) CrossSNIProbe
}

// LiveProber probes real port 443 TCP and UDP endpoints with bounded retries.
type LiveProber struct {
	Timeout  time.Duration
	Attempts int
}

func (p LiveProber) attempts() int {
	if p.Attempts <= 0 {
		return 3
	}
	return p.Attempts
}

func (p LiveProber) timeout() time.Duration {
	if p.Timeout <= 0 {
		return 4 * time.Second
	}
	return p.Timeout
}

// ProbeEndpoint measures both TLS 1.3 over TCP and QUIC v1 over UDP for (fallbackAddr, sniHost).
func (p LiveProber) ProbeEndpoint(ctx context.Context, fallbackAddr, sniHost string) EndpointProbe {
	res := p.probeTLS(ctx, fallbackAddr, sniHost)
	if !res.TLSOk {
		res.QUICStatus = "SKIPPED"
		return res
	}
	quicOK, quicPQ, quicStatus := p.probeQUICWithRetry(ctx, fallbackAddr, sniHost)
	res.QUICSupported = quicOK
	res.QUICServerPQ = quicPQ
	res.QUICStatus = quicStatus
	return res
}

// ProbeCrossSNI dials targetFallbackAddr while presenting sniHost over TCP (and UDP when checkQUIC is true).
func (p LiveProber) ProbeCrossSNI(ctx context.Context, targetFallbackAddr, sniHost string, checkQUIC bool) CrossSNIProbe {
	tlsRes := p.probeTLS(ctx, targetFallbackAddr, sniHost)
	out := CrossSNIProbe{
		TLSOk:       tlsRes.TLSOk,
		TLSCurve:    tlsRes.TLSCurve,
		TLSServerPQ: tlsRes.TLSServerPQ,
		TLSError:    tlsRes.TLSError,
		QUICChecked: checkQUIC,
	}
	if !checkQUIC || !tlsRes.TLSOk {
		return out
	}
	quicOK, quicPQ, quicStatus := p.probeQUICWithRetry(ctx, targetFallbackAddr, sniHost)
	out.QUICSupported = quicOK
	out.QUICServerPQ = quicPQ
	out.QUICStatus = quicStatus
	return out
}

func (p LiveProber) probeTLS(ctx context.Context, fallbackAddr, sniHost string) EndpointProbe {
	var lastErr error
	for attempt := range p.attempts() {
		if ctx.Err() != nil {
			return EndpointProbe{TLSError: ctx.Err().Error()}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, p.timeout())
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: p.timeout()},
			Config: &tls.Config{
				ServerName:       sniHost,
				MinVersion:       tls.VersionTLS12,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
				NextProtos:       []string{"h2", "http/1.1"},
			},
		}
		conn, err := dialer.DialContext(attemptCtx, "tcp", fallbackAddr)
		cancel()
		if err != nil {
			lastErr = err
			if !isTransientNetErr(err) || attempt+1 >= p.attempts() {
				break
			}
			select {
			case <-ctx.Done():
				return EndpointProbe{TLSError: ctx.Err().Error()}
			case <-time.After(150 * time.Millisecond):
			}
			continue
		}
		tlsConn := conn.(*tls.Conn)
		state := tlsConn.ConnectionState()
		_ = conn.Close()

		certBytes := 0
		for _, cert := range state.PeerCertificates {
			certBytes += len(cert.Raw)
		}
		if state.Version != tls.VersionTLS13 {
			return EndpointProbe{
				TLSOk:          false,
				TLSVersion:     state.Version,
				TLSCurve:       state.CurveID,
				ALPN:           state.NegotiatedProtocol,
				CertChainBytes: certBytes,
				TLSError:       fmt.Sprintf("negotiated TLS %#04x (TLS 1.3 required)", state.Version),
			}
		}
		return EndpointProbe{
			TLSOk:          true,
			TLSVersion:     state.Version,
			TLSCurve:       state.CurveID,
			TLSServerPQ:    state.CurveID == tls.X25519MLKEM768,
			ALPN:           state.NegotiatedProtocol,
			CertChainBytes: certBytes,
		}
	}
	errMsg := "tls dial failed"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}
	return EndpointProbe{TLSError: errMsg}
}

func (p LiveProber) probeQUICWithRetry(ctx context.Context, fallbackAddr, sniHost string) (supported, serverPQ bool, status string) {
	targets := resolveQUICTargets(ctx, fallbackAddr)
	totalAttempts := max(p.attempts(), len(targets))
	sawHSOnly := false
	for attempt := range totalAttempts {
		if ctx.Err() != nil {
			return false, false, "CANCELED"
		}
		target := fallbackAddr
		if len(targets) > 0 {
			target = targets[attempt%len(targets)]
		}
		st := probeQUICOnce(ctx, target, sniHost, true, p.timeout())
		switch {
		case st == "SH(PQ)":
			return true, true, st
		case st == "SH(X25519)":
			return true, false, st
		case st == "RETRY":
			return true, false, st
		case strings.HasPrefix(st, "SH("):
			return true, false, st
		case st == "HS_ONLY":
			// The server sent a QUIC v1 Handshake packet echoing our exact SCID
			// as DCID, proving it accepted our ClientInitial and SNI, while the
			// preceding full-size Initial datagram was dropped on the UDP path.
			// Retry once to decrypt ServerHello directly; keep HS_ONLY as a
			// confirmed QUIC fallback even if a later retry times out.
			sawHSOnly = true
			status = st
		case st == "NO_SH(0B)" || st == "TIMEOUT":
			// Retry with classical X25519 only once per attempt to distinguish
			// non-PQ QUIC servers from endpoints that drop QUIC entirely.
			stX := probeQUICOnce(ctx, target, sniHost, false, p.timeout())
			switch {
			case stX == "SH(X25519)" || stX == "RETRY" || strings.HasPrefix(stX, "SH("):
				return true, false, stX
			case stX == "HS_ONLY":
				sawHSOnly = true
				status = stX
			default:
				status = st
			}
		default:
			// Definite rejection (CLOSE(0x...), DECRYPT_ERR, DIAL_ERR): retry once
			// only on DIAL_ERR in case of transient DNS resolution failure.
			status = st
			if st != "DIAL_ERR" {
				return false, false, status
			}
		}
		if attempt+1 < totalAttempts {
			select {
			case <-ctx.Done():
				return false, false, "CANCELED"
			case <-time.After(150 * time.Millisecond):
			}
		}
	}
	if sawHSOnly {
		return true, false, "HS_ONLY"
	}
	return false, false, status
}

func resolveQUICTargets(ctx context.Context, fallbackAddr string) []string {
	host, port, err := net.SplitHostPort(fallbackAddr)
	if err != nil {
		return []string{fallbackAddr}
	}
	if netaddr.IsIPLiteral(host) {
		return []string{fallbackAddr}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ips, lookupErr := net.DefaultResolver.LookupIP(lookupCtx, "ip4", host)
	if lookupErr != nil || len(ips) == 0 {
		return []string{fallbackAddr}
	}
	out := make([]string, 0, min(len(ips), 4))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, net.JoinHostPort(v4.String(), port))
			if len(out) >= 4 {
				break
			}
		}
	}
	if len(out) == 0 {
		return []string{fallbackAddr}
	}
	return out
}

func isTransientNetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

func hkdfExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func deriveQUICInitialAEAD(dcid []byte, label string) (cipher.AEAD, []byte, cipher.Block, error) {
	salt, err := hex.DecodeString(quicV1InitialSaltHex)
	if err != nil {
		return nil, nil, nil, err
	}
	initialSecret, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, nil, nil, err
	}
	dirSecret, err := hkdfExpandLabel(initialSecret, label, 32)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := hkdfExpandLabel(dirSecret, "quic key", 16)
	if err != nil {
		return nil, nil, nil, err
	}
	iv, err := hkdfExpandLabel(dirSecret, "quic iv", 12)
	if err != nil {
		return nil, nil, nil, err
	}
	hpKey, err := hkdfExpandLabel(dirSecret, "quic hp", 16)
	if err != nil {
		return nil, nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, err
	}
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, nil, nil, err
	}
	return gcm, iv, hpBlock, nil
}

func buildQUICv1Initial(sni string, withPQ bool) ([][]byte, [8]byte, [8]byte, error) {
	var dcid, scid [8]byte
	if _, err := rand.Read(dcid[:]); err != nil {
		return nil, dcid, scid, err
	}
	if _, err := rand.Read(scid[:]); err != nil {
		return nil, dcid, scid, err
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, dcid, scid, err
	}
	xPub := xPriv.PublicKey().Bytes()

	var ksEntries bytes.Buffer
	if withPQ {
		dk, mlErr := mlkem.GenerateKey768()
		if mlErr != nil {
			return nil, dcid, scid, mlErr
		}
		hybridPub := append(dk.EncapsulationKey().Bytes(), xPub...)
		_ = binary.Write(&ksEntries, binary.BigEndian, tlsGroupX25519MLKEM)
		_ = binary.Write(&ksEntries, binary.BigEndian, uint16(len(hybridPub)))
		ksEntries.Write(hybridPub)
	}
	_ = binary.Write(&ksEntries, binary.BigEndian, tlsGroupX25519)
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(len(xPub)))
	ksEntries.Write(xPub)

	var exts bytes.Buffer
	var sniBody bytes.Buffer
	_ = binary.Write(&sniBody, binary.BigEndian, uint16(len(sni)+3))
	sniBody.WriteByte(0)
	_ = binary.Write(&sniBody, binary.BigEndian, uint16(len(sni)))
	sniBody.WriteString(sni)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniBody.Len()))
	exts.Write(sniBody.Bytes())
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04})
	if withPQ {
		exts.Write([]byte{0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x11, 0xec, 0x00, 0x1d})
	} else {
		exts.Write([]byte{0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d})
	}
	exts.Write([]byte{0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01})
	var ks bytes.Buffer
	_ = binary.Write(&ks, binary.BigEndian, uint16(ksEntries.Len()))
	ks.Write(ksEntries.Bytes())
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&exts, binary.BigEndian, uint16(ks.Len()))
	exts.Write(ks.Bytes())
	exts.Write([]byte{0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'})

	// Full RFC 9000 transport parameters so strict QUICHE servers accept Initial.
	var tp bytes.Buffer
	tp.Write([]byte{0x01, 0x02, 0x75, 0x30})             // max_idle_timeout
	tp.Write([]byte{0x03, 0x02, 0x44, 0xe4})             // max_udp_payload_size = 1252
	tp.Write([]byte{0x04, 0x04, 0x80, 0x01, 0x00, 0x00}) // initial_max_data
	tp.Write([]byte{0x05, 0x04, 0x80, 0x01, 0x00, 0x00}) // initial_max_stream_data_bidi_local
	tp.Write([]byte{0x06, 0x04, 0x80, 0x01, 0x00, 0x00}) // initial_max_stream_data_bidi_remote
	tp.Write([]byte{0x07, 0x04, 0x80, 0x01, 0x00, 0x00}) // initial_max_stream_data_uni
	tp.Write([]byte{0x08, 0x01, 0x04})                   // initial_max_streams_bidi
	tp.Write([]byte{0x09, 0x01, 0x04})                   // initial_max_streams_uni
	tp.WriteByte(0x0f)                                   // initial_source_connection_id
	tp.WriteByte(byte(len(scid)))
	tp.Write(scid[:])
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0039))
	_ = binary.Write(&exts, binary.BigEndian, uint16(tp.Len()))
	exts.Write(tp.Bytes())

	var chBody bytes.Buffer
	chBody.Write([]byte{0x03, 0x03})
	var rnd [32]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, dcid, scid, err
	}
	chBody.Write(rnd[:])
	chBody.WriteByte(0)
	chBody.Write([]byte{0x00, 0x04, 0x13, 0x01, 0x13, 0x02, 0x01, 0x00})
	_ = binary.Write(&chBody, binary.BigEndian, uint16(exts.Len()))
	chBody.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	hl := chBody.Len()
	hs.Write([]byte{byte(hl >> 16), byte(hl >> 8), byte(hl)})
	hs.Write(chBody.Bytes())
	chBytes := hs.Bytes()

	gcm, iv, hpBlock, err := deriveQUICInitialAEAD(dcid[:], "client in")
	if err != nil {
		return nil, dcid, scid, err
	}

	const maxChunk = 1100
	var packets [][]byte
	for off, pn := 0, uint16(0); off < len(chBytes); pn++ {
		end := min(off+maxChunk, len(chBytes))
		chunk := chBytes[off:end]
		var payload bytes.Buffer
		payload.WriteByte(0x06)
		if off < 64 {
			payload.WriteByte(byte(off))
		} else {
			_ = binary.Write(&payload, binary.BigEndian, uint16(0x4000|off))
		}
		if len(chunk) < 64 {
			payload.WriteByte(byte(len(chunk)))
		} else {
			_ = binary.Write(&payload, binary.BigEndian, uint16(0x4000|len(chunk)))
		}
		payload.Write(chunk)
		const targetPlainLen = 1200 - 28 - 16
		if payload.Len() < targetPlainLen {
			payload.Write(make([]byte, targetPlainLen-payload.Len()))
		}
		plaintext := payload.Bytes()

		var hdr bytes.Buffer
		hdr.WriteByte(0xc1)
		_ = binary.Write(&hdr, binary.BigEndian, quicVersion1)
		hdr.WriteByte(byte(len(dcid)))
		hdr.Write(dcid[:])
		hdr.WriteByte(byte(len(scid)))
		hdr.Write(scid[:])
		hdr.WriteByte(0)
		_ = binary.Write(&hdr, binary.BigEndian, uint16(0x4000|(2+len(plaintext)+16)))
		pnOffset := hdr.Len()
		_ = binary.Write(&hdr, binary.BigEndian, pn)

		nonce := append([]byte(nil), iv...)
		nonce[10] ^= byte(pn >> 8)
		nonce[11] ^= byte(pn)
		ct := gcm.Seal(nil, nonce, plaintext, hdr.Bytes())
		pkt := append(hdr.Bytes(), ct...)

		var mask [16]byte
		hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
		pkt[0] ^= mask[0] & 0x0f
		pkt[pnOffset] ^= mask[1]
		pkt[pnOffset+1] ^= mask[2]
		packets = append(packets, pkt)
		off = end
	}
	return packets, dcid, scid, nil
}

func readQUICVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n
}

func probeQUICOnce(ctx context.Context, fallbackAddr, sni string, withPQ bool, timeout time.Duration) string {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp4", fallbackAddr)
	if err != nil {
		conn, err = dialer.DialContext(ctx, "udp", fallbackAddr)
	}
	if err != nil {
		return "DIAL_ERR"
	}
	defer func() { _ = conn.Close() }()

	pkts, dcid, scid, err := buildQUICv1Initial(sni, withPQ)
	if err != nil {
		return "BUILD_ERR"
	}
	for _, pkt := range pkts {
		if _, err := conn.Write(pkt); err != nil {
			return "WRITE_ERR"
		}
	}

	readWait := min(timeout, 2500*time.Millisecond)
	overallDeadline := time.Now().Add(readWait)
	var dgs [][]byte
	_ = conn.SetReadDeadline(overallDeadline)
	for range 8 {
		buf := make([]byte, 2048)
		n, readErr := conn.Read(buf)
		if readErr != nil {
			break
		}
		dgs = append(dgs, append([]byte(nil), buf[:n]...))
		// Servers such as Fastly may send an Initial ACK-only datagram before
		// the Initial CRYPTO (ServerHello) datagram. Only shorten the wait once
		// we have received at least 2 datagrams, and keep >= 500ms so cross-PoP
		// ServerHello flights are never truncated.
		if len(dgs) >= 2 {
			next := time.Now().Add(500 * time.Millisecond)
			if next.After(overallDeadline) {
				next = overallDeadline
			}
			_ = conn.SetReadDeadline(next)
		}
	}
	if len(dgs) == 0 {
		return "TIMEOUT"
	}

	gcm, iv, hpBlock, err := deriveQUICInitialAEAD(dcid[:], "server in")
	if err != nil {
		return "AEAD_ERR"
	}
	return parseQUICServerFlight(dgs, scid[:], gcm, iv, hpBlock)
}

type quicCryptoChunk struct {
	off  uint64
	data []byte
}

func parseQUICServerFlight(dgs [][]byte, scid []byte, gcm cipher.AEAD, iv []byte, hpBlock cipher.Block) string {
	var cryptoChunks []quicCryptoChunk
	sawMatchingHandshake := false
	for _, dg := range dgs {
		chunks, matchedHS, terminal := parseQUICServerDatagram(dg, scid, gcm, iv, hpBlock)
		if terminal != "" {
			return terminal
		}
		if matchedHS {
			sawMatchingHandshake = true
		}
		cryptoChunks = append(cryptoChunks, chunks...)
	}
	return classifyQUICServerHello(reassembleCryptoStream(cryptoChunks), sawMatchingHandshake)
}

func parseQUICServerDatagram(dg, scid []byte, gcm cipher.AEAD, iv []byte, hpBlock cipher.Block) ([]quicCryptoChunk, bool, string) {
	var chunks []quicCryptoChunk
	matchedHS := false
	for off := 0; off < len(dg) && dg[off]&0x80 != 0; {
		ptype := (dg[off] >> 4) & 0x03
		if ptype == 3 {
			if isValidQUICRetryPacket(dg[off:], scid) {
				return nil, false, "RETRY"
			}
			break
		}
		if ptype == 2 {
			matchedHS = matchesHandshakeSCID(dg[off:], scid)
			break
		}
		if ptype != 0 {
			break
		}
		plain, pktEnd, status := openQUICInitialPacket(dg, off, gcm, iv, hpBlock)
		if status != "" {
			return nil, false, status
		}
		if pktEnd <= off {
			break
		}
		pktChunks, closeStatus := parseQUICInitialFrames(plain)
		if closeStatus != "" {
			return nil, false, closeStatus
		}
		chunks = append(chunks, pktChunks...)
		off = pktEnd
	}
	return chunks, matchedHS, ""
}

func matchesHandshakeSCID(pkt, scid []byte) bool {
	if len(pkt) < 6+len(scid) {
		return false
	}
	return binary.BigEndian.Uint32(pkt[1:5]) == quicVersion1 &&
		int(pkt[5]) == len(scid) &&
		bytes.Equal(pkt[6:6+len(scid)], scid)
}

func isValidQUICRetryPacket(pkt, scid []byte) bool {
	// RFC 9000 Section 17.2.5: Version(4) + DCIDLen(1) + DCID + SCIDLen(1) + SCID + RetryToken + RetryIntegrityTag(16).
	if !matchesHandshakeSCID(pkt, scid) {
		return false
	}
	scidLenOff := 6 + len(scid)
	if scidLenOff >= len(pkt) {
		return false
	}
	serverSCIDLen := int(pkt[scidLenOff])
	const retryIntegrityTagLen = 16
	return scidLenOff+1+serverSCIDLen+retryIntegrityTagLen <= len(pkt)
}

func openQUICInitialPacket(dg []byte, off int, gcm cipher.AEAD, iv []byte, hpBlock cipher.Block) ([]byte, int, string) {
	if off+5 > len(dg) || binary.BigEndian.Uint32(dg[off+1:off+5]) != quicVersion1 {
		return nil, 0, ""
	}
	p := off + 5
	if p >= len(dg) {
		return nil, 0, ""
	}
	p += 1 + int(dg[p])
	if p >= len(dg) {
		return nil, 0, ""
	}
	p += 1 + int(dg[p])
	if p >= len(dg) {
		return nil, 0, ""
	}
	tl, n := readQUICVarint(dg[p:])
	if n == 0 || tl > uint64(len(dg)-p-n) {
		return nil, 0, ""
	}
	p += n + int(tl)
	pl, n := readQUICVarint(dg[p:])
	if n == 0 || pl > uint64(len(dg)-p-n) {
		return nil, 0, ""
	}
	p += n
	pktEnd := p + int(pl)
	if p+20 > pktEnd {
		return nil, 0, ""
	}
	pkt := append([]byte(nil), dg[off:pktEnd]...)
	relPN := p - off
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[relPN+4:relPN+20])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&0x03) + 1
	var pn uint64
	for i := range pnLen {
		pkt[relPN+i] ^= mask[1+i]
		pn = (pn << 8) | uint64(pkt[relPN+i])
	}
	nonce := append([]byte(nil), iv...)
	for i := range 8 {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	plain, openErr := gcm.Open(nil, nonce, pkt[relPN+pnLen:], pkt[:relPN+pnLen])
	if openErr != nil {
		return nil, 0, "DECRYPT_ERR"
	}
	return plain, pktEnd, ""
}

func parseQUICInitialFrames(plain []byte) ([]quicCryptoChunk, string) {
	var chunks []quicCryptoChunk
	for fo := 0; fo < len(plain); {
		ft := plain[fo]
		fo++
		switch ft {
		case 0x00, 0x01:
		case 0x02, 0x03:
			fo = skipQUICACKFrame(plain, fo, ft == 0x03)
		case 0x06:
			cOff, n1 := readQUICVarint(plain[fo:])
			if n1 == 0 {
				return chunks, ""
			}
			fo += n1
			cl, n2 := readQUICVarint(plain[fo:])
			if n2 == 0 || cl > uint64(len(plain)-fo-n2) {
				return chunks, ""
			}
			fo += n2
			chunks = append(chunks, quicCryptoChunk{off: cOff, data: append([]byte(nil), plain[fo:fo+int(cl)]...)})
			fo += int(cl)
		case 0x1c, 0x1d:
			ec, _ := readQUICVarint(plain[fo:])
			return nil, fmt.Sprintf("CLOSE(0x%x)", ec)
		default:
			return chunks, ""
		}
	}
	return chunks, ""
}

func skipQUICACKFrame(plain []byte, fo int, hasECN bool) int {
	_, n1 := readQUICVarint(plain[fo:])
	if n1 == 0 {
		return len(plain)
	}
	fo += n1
	_, n2 := readQUICVarint(plain[fo:])
	if n2 == 0 {
		return len(plain)
	}
	fo += n2
	rc, n3 := readQUICVarint(plain[fo:])
	if n3 == 0 {
		return len(plain)
	}
	fo += n3
	_, n4 := readQUICVarint(plain[fo:])
	if n4 == 0 {
		return len(plain)
	}
	fo += n4
	if rc > uint64(len(plain)-fo)/2 {
		return len(plain)
	}
	for range rc {
		_, a := readQUICVarint(plain[fo:])
		if a == 0 {
			return len(plain)
		}
		fo += a
		_, b := readQUICVarint(plain[fo:])
		if b == 0 {
			return len(plain)
		}
		fo += b
	}
	if hasECN {
		for range 3 {
			_, a := readQUICVarint(plain[fo:])
			if a == 0 {
				return len(plain)
			}
			fo += a
		}
	}
	return fo
}

func classifyQUICServerHello(cb []byte, sawMatchingHandshake bool) string {
	if len(cb) < 42 || cb[0] != 0x02 {
		if sawMatchingHandshake && len(cb) == 0 {
			return "HS_ONLY"
		}
		return fmt.Sprintf("NO_SH(%dB)", len(cb))
	}
	p := 4 + 2 + 32
	sidLen := int(cb[p])
	p += 1 + sidLen + 2 + 1
	if p+2 > len(cb) {
		return "SH_SHORT"
	}
	extEnd := min(p+2+int(binary.BigEndian.Uint16(cb[p:p+2])), len(cb))
	p += 2
	group := "unknown"
	for p+4 <= extEnd {
		et := binary.BigEndian.Uint16(cb[p : p+2])
		el := int(binary.BigEndian.Uint16(cb[p+2 : p+4]))
		p += 4
		if p+el > extEnd {
			break
		}
		if et == 0x0033 && el >= 2 {
			group = formatQUICKeyShareGroup(binary.BigEndian.Uint16(cb[p : p+2]))
		}
		p += el
	}
	return fmt.Sprintf("SH(%s)", group)
}

func formatQUICKeyShareGroup(g uint16) string {
	switch g {
	case tlsGroupX25519MLKEM:
		return "PQ"
	case tlsGroupX25519:
		return "X25519"
	default:
		return fmt.Sprintf("0x%04x", g)
	}
}

func reassembleCryptoStream(chunks []quicCryptoChunk) []byte {
	var maxEnd uint64
	for _, c := range chunks {
		if end := c.off + uint64(len(c.data)); end > maxEnd && end <= 16384 {
			maxEnd = end
		}
	}
	if maxEnd == 0 {
		return nil
	}
	buf := make([]byte, maxEnd)
	for _, c := range chunks {
		if c.off >= maxEnd {
			continue
		}
		copy(buf[c.off:], c.data)
	}
	return buf
}
