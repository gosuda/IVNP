package veil

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

var (
	errExpectedCH1    = errors.New("expected ClientHello1")
	errExpectedCH2    = errors.New("expected ClientHello2")
	errUnexpectedDial = errors.New("must not dial")
)

func generateTestOriginCert(t *testing.T, dnsName string, extraPad int) (tls.Certificate, *x509.CertPool, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var extraExts []pkix.Extension
	if extraPad > 0 {
		pad := bytes.Repeat([]byte{0x42}, extraPad)
		extraExts = append(extraExts, pkix.Extension{Id: certPadExtensionOID, Value: pad})
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		ExtraExtensions:       extraExts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        cert,
	}, pool, priv, der
}

func TestBuildServerHelloWithOptionsAndParseKeyShareFirst(t *testing.T) {
	var random [32]byte
	_, _ = rand.Read(random[:])
	sid := bytes.Repeat([]byte{0xab}, 32)
	var keyShare [32]byte
	_, _ = rand.Read(keyShare[:])

	for _, ksFirst := range []bool{false, true} {
		sh := BuildServerHelloWithOptions(random, sid, CipherSuiteAES128GCM, GroupX25519, keyShare[:], ksFirst)
		parsed, err := ParseServerHello(sh)
		if err != nil {
			t.Fatalf("ParseServerHello(keyShareFirst=%t): %v", ksFirst, err)
		}
		if !parsed.SelectedTLS13 || !parsed.HasKeyShare || parsed.KeyShareGroup != GroupX25519 {
			t.Fatalf("parsed ServerHello mismatch: %+v", parsed)
		}
		if parsed.KeyShareFirst != ksFirst {
			t.Fatalf("parsed.KeyShareFirst = %t, want %t", parsed.KeyShareFirst, ksFirst)
		}
	}

	// Empty key share for non-X25519/PQ group must fail ParseServerHello.
	emptyP256 := BuildServerHelloWithOptions(random, sid, CipherSuiteAES128GCM, GroupP256, nil, true)
	if _, err := ParseServerHello(emptyP256); !errors.Is(err, ErrMalformedTLS) {
		t.Fatalf("ParseServerHello(empty P256 key share) err = %v, want ErrMalformedTLS", err)
	}
}

func TestBoundCertificatePaddingCalibrationRange(t *testing.T) {
	var authKey [32]byte
	_, _ = rand.Read(authKey[:])
	now := time.Unix(1_760_000_000, 0).UTC()

	extractDERLen := func(t *testing.T, certMsg []byte) int {
		t.Helper()
		if len(certMsg) < 11 {
			t.Fatalf("certMsg too short: %d", len(certMsg))
		}
		return int(certMsg[8])<<16 | int(certMsg[9])<<8 | int(certMsg[10])
	}

	ecdsaPriv, err := GenerateECDSAP256Key()
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for _, target := range []int{650, 700} {
		ecMsg, err := BuildBoundECDSACertificate("example.com", authKey, ecdsaPriv, target, now)
		if err != nil {
			t.Fatal(err)
		}
		if derLen := extractDERLen(t, ecMsg); derLen >= 700 {
			t.Fatalf("ECDSA target=%d unexpectedly padded: derLen=%d", target, derLen)
		}
		edMsg, err := BuildBoundCertificate("example.com", authKey, edPub, edPriv, target, now)
		if err != nil {
			t.Fatal(err)
		}
		if derLen := extractDERLen(t, edMsg); derLen >= 700 {
			t.Fatalf("Ed25519 target=%d unexpectedly padded: derLen=%d", target, derLen)
		}
	}

	ecLarge, err := BuildBoundECDSACertificate("example.com", authKey, ecdsaPriv, 4200, now)
	if err != nil {
		t.Fatal(err)
	}
	if derLen := extractDERLen(t, ecLarge); derLen < 4000 || derLen > 4500 {
		t.Fatalf("ECDSA target=4200 DER len = %d, want [4000, 4500]", derLen)
	}
	edLarge, err := BuildBoundCertificate("example.com", authKey, edPub, edPriv, 4200, now)
	if err != nil {
		t.Fatal(err)
	}
	if derLen := extractDERLen(t, edLarge); derLen < 4000 || derLen > 4500 {
		t.Fatalf("Ed25519 target=4200 DER len = %d, want [4000, 4500]", derLen)
	}
}

func TestOriginProfileCacheNilSafeAndClampsCertBytes(t *testing.T) {
	var nilCache *OriginProfileCache
	if _, ok := nilCache.Load(); ok {
		t.Fatal("nil OriginProfileCache.Load() returned ok=true")
	}
	nilCache.Store(OriginServerProfile{CertChainBytes: 3000})

	var cache OriginProfileCache
	if _, ok := cache.Load(); ok {
		t.Fatal("zero OriginProfileCache.Load() returned ok=true")
	}
	cache.Store(OriginServerProfile{KeyShareFirst: true, OmitCCS: true, RecordSplit: ServerRecordPerMessage, CertChainBytes: 12000})
	got, ok := cache.Load()
	if !ok || !got.KeyShareFirst || !got.OmitCCS || got.RecordSplit != ServerRecordPerMessage || got.CertChainBytes != maxOriginCertBytes {
		t.Fatalf("clamped high profile = %+v ok=%t", got, ok)
	}
	cache.Store(OriginServerProfile{CertChainBytes: 200})
	got, ok = cache.Load()
	if !ok || got.CertChainBytes != minOriginCertBytes {
		t.Fatalf("clamped low profile = %+v ok=%t", got, ok)
	}
	cache.Store(OriginServerProfile{CertChainBytes: -50})
	got, ok = cache.Load()
	if !ok || got.CertChainBytes != 0 {
		t.Fatalf("negative CertChainBytes = %+v ok=%t, want 0", got, ok)
	}
	cache.Store(OriginServerProfile{KeyShareFirst: true, CertChainBytes: 3100})
	got, _ = cache.Load()

	// Failed Refresh must retain the previously stored valid profile.
	if err := cache.Refresh(t.Context(), "127.0.0.1:443", "example.com", nil); !errors.Is(err, ErrOriginProbeRejected) {
		t.Fatalf("cache.Refresh(loopback) err = %v, want ErrOriginProbeRejected", err)
	}
	retained, ok := cache.Load()
	if !ok || retained != got {
		t.Fatalf("cache.Load after failed Refresh = %+v ok=%t, want retained %+v", retained, ok, got)
	}
}

func TestProbeOriginServerProfileRealCryptoTLSServerPipelinedNSTAndP256(t *testing.T) {
	cases := []struct {
		name      string
		curves    []tls.CurveID
		extraPad  int
		wantClamp int
	}{
		{name: "X25519MLKEM768_Hybrid", curves: []tls.CurveID{tls.X25519MLKEM768}, extraPad: 2200},
		{name: "X25519_PipelinedNST", curves: []tls.CurveID{tls.X25519}, extraPad: 3200},
		{name: "P256_Origin", curves: []tls.CurveID{tls.CurveP256}, extraPad: 1500},
		{name: "P384_Origin", curves: []tls.CurveID{tls.CurveP384}, extraPad: 1600},
		{name: "LargeCertClampedTo6000", curves: []tls.CurveID{tls.X25519}, extraPad: 7500, wantClamp: maxOriginCertBytes},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tlsCert, rootPool, _, certDER := generateTestOriginCert(t, "origin.example", tc.extraPad)
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			srvCfg := &tls.Config{
				Certificates:           []tls.Certificate{tlsCert},
				MinVersion:             tls.VersionTLS13,
				CurvePreferences:       tc.curves,
				NextProtos:             []string{"h2", "http/1.1"},
				SessionTicketsDisabled: false,
			}
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				defer c.Close()
				sc := tls.Server(c, srvCfg)
				_ = sc.SetDeadline(time.Now().Add(5 * time.Second))
				if hsErr := sc.Handshake(); hsErr != nil {
					return
				}
				// Write an application byte to force Go's server to flush any pipelined NST immediately.
				_, _ = sc.Write([]byte("ok"))
				_, _ = io.Copy(io.Discard, sc)
			}()

			dialFn := func(ctx context.Context, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp4", addr)
			}
			prof, err := probeOriginServerProfileWithDial(
				t.Context(),
				ln.Addr().String(),
				"origin.example",
				dialFn,
				func(c *tls.Config) { c.RootCAs = rootPool },
				false,
			)
			if err != nil {
				t.Fatalf("probeOriginServerProfileWithDial: %v", err)
			}
			<-srvDone

			// Go's crypto/tls server emits 4 separate encrypted handshake records
			// (EE, Cert, CV, Fin -> ServerRecordPerMessage) with dummy CCS.
			if prof.OmitCCS {
				t.Fatalf("Go crypto/tls server OmitCCS = true, want false")
			}
			if prof.RecordSplit != ServerRecordPerMessage {
				t.Fatalf("Go crypto/tls server RecordSplit = %v, want ServerRecordPerMessage", prof.RecordSplit)
			}
			wantBytes := clampOriginCertBytes(len(certDER))
			if tc.wantClamp > 0 {
				wantBytes = tc.wantClamp
			}
			if prof.CertChainBytes != wantBytes {
				t.Fatalf("CertChainBytes = %d, want %d", prof.CertChainBytes, wantBytes)
			}
		})
	}
}

type syntheticOriginOpts struct {
	keyShareFirst      bool
	omitCCS            bool
	split              ServerRecordSplit
	sendHRR            bool
	fragmentSH         bool
	appendPipelinedNST bool
	smallBufferChunk   int
	extraPad           int
}

func extractClientHelloGroupKeyShare(chMsg []byte, wantGroup uint16) ([]byte, error) {
	if len(chMsg) < 42 {
		return nil, ErrMalformedTLS
	}
	off := 4 + 2 + 32 // header + legacy_version + random
	sidLen := int(chMsg[off])
	off += 1 + sidLen
	if off+2 > len(chMsg) {
		return nil, ErrMalformedTLS
	}
	csLen := int(binary.BigEndian.Uint16(chMsg[off : off+2]))
	off += 2 + csLen
	if off+1 > len(chMsg) {
		return nil, ErrMalformedTLS
	}
	compLen := int(chMsg[off])
	off += 1 + compLen
	if off+2 > len(chMsg) {
		return nil, ErrMalformedTLS
	}
	extTotal := int(binary.BigEndian.Uint16(chMsg[off : off+2]))
	off += 2
	end := off + extTotal
	if end > len(chMsg) {
		return nil, ErrMalformedTLS
	}
	for off+4 <= end {
		extType := binary.BigEndian.Uint16(chMsg[off : off+2])
		extLen := int(binary.BigEndian.Uint16(chMsg[off+2 : off+4]))
		off += 4
		if off+extLen > end {
			return nil, ErrMalformedTLS
		}
		if extType == ExtKeyShare && extLen >= 2 {
			listLen := int(binary.BigEndian.Uint16(chMsg[off : off+2]))
			p := off + 2
			listEnd := p + listLen
			if listEnd > off+extLen {
				return nil, ErrMalformedTLS
			}
			for p+4 <= listEnd {
				g := binary.BigEndian.Uint16(chMsg[p : p+2])
				kLen := int(binary.BigEndian.Uint16(chMsg[p+2 : p+4]))
				p += 4
				if p+kLen > listEnd {
					return nil, ErrMalformedTLS
				}
				if g == wantGroup {
					return chMsg[p : p+kLen], nil
				}
				p += kLen
			}
		}
		off += extLen
	}
	return nil, ErrMalformedTLS
}

func serveSyntheticTLS13Origin(t *testing.T, conn net.Conn, certPriv *ecdsa.PrivateKey, certDER []byte, opts syntheticOriginOpts) error {
	t.Helper()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	readRec := func() (byte, []byte, error) {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return 0, nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		payload := make([]byte, n)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return 0, nil, err
		}
		return hdr[0], payload, nil
	}
	appendRec := func(dst []byte, recType byte, payload []byte) []byte {
		dst = append(dst, recType, 0x03, 0x03)
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)))
		return append(dst, payload...)
	}

	recType, ch1, err := readRec()
	if err != nil || recType != TLSRecordHandshake {
		return errExpectedCH1
	}
	parsedCH, err := ParseClientHello(ch1)
	if err != nil {
		return err
	}

	transcript := sha256.New()
	if opts.sendHRR {
		// RFC 8446 Section 4.4.1: replace ClientHello1 with message_hash synthetic message.
		ch1Hash := sha256.Sum256(ch1)
		msgHash := make([]byte, 4+32)
		msgHash[0] = 0xfe // message_hash
		msgHash[3] = 32
		copy(msgHash[4:], ch1Hash[:])
		_, _ = transcript.Write(msgHash)

		// HRR selects P-256 via 2-byte key_share (not sent in ClientHello1's key_share).
		var hrrExts []byte
		hrrExts = appendExtension(hrrExts, ExtSupportedVersions, []byte{0x03, 0x04})
		hrrExts = appendExtension(hrrExts, ExtKeyShare, []byte{byte(GroupP256 >> 8), byte(GroupP256)})
		var hrrBody []byte
		hrrBody = binary.BigEndian.AppendUint16(hrrBody, TLSVersion12)
		hrrBody = append(hrrBody, hrrMagicRandom[:]...)
		hrrBody = append(hrrBody, byte(len(parsedCH.LegacySessionID)))
		hrrBody = append(hrrBody, parsedCH.LegacySessionID...)
		hrrBody = binary.BigEndian.AppendUint16(hrrBody, CipherSuiteAES128GCM)
		hrrBody = append(hrrBody, 0x00)
		hrrBody = binary.BigEndian.AppendUint16(hrrBody, uint16(len(hrrExts)))
		hrrBody = append(hrrBody, hrrExts...)
		hrrMsg := wrapHandshake(TLSHandshakeServerHello, hrrBody)
		_, _ = transcript.Write(hrrMsg)

		var hrrWire []byte
		hrrWire = appendRec(hrrWire, TLSRecordHandshake, hrrMsg)
		if !opts.omitCCS {
			// RFC 8446 Appendix D.4: server emits its single dummy CCS after HRR and omits a second one after real SH.
			hrrWire = appendRec(hrrWire, TLSRecordChangeCipherSpec, []byte{0x01})
		}
		if _, err = conn.Write(hrrWire); err != nil {
			return err
		}

		// Read client CCS (if any) + ClientHello2.
		for {
			rt, payload, rErr := readRec()
			if rErr != nil {
				return rErr
			}
			if rt == TLSRecordChangeCipherSpec {
				continue
			}
			if rt != TLSRecordHandshake {
				return errExpectedCH2
			}
			ch1 = payload
			parsedCH, err = ParseClientHello(ch1)
			if err != nil {
				return err
			}
			break
		}
	}
	_, _ = transcript.Write(ch1)

	var (
		shared      []byte
		selectedGrp uint16
		srvKeyBytes []byte
	)
	if opts.sendHRR {
		clientP256Raw, ksErr := extractClientHelloGroupKeyShare(ch1, GroupP256)
		if ksErr != nil {
			return ksErr
		}
		serverEph, eErr := ecdh.P256().GenerateKey(rand.Reader)
		if eErr != nil {
			return eErr
		}
		clientEphPub, pErr := ecdh.P256().NewPublicKey(clientP256Raw)
		if pErr != nil {
			return pErr
		}
		shared, err = serverEph.ECDH(clientEphPub)
		if err != nil {
			return err
		}
		selectedGrp = GroupP256
		srvKeyBytes = serverEph.PublicKey().Bytes()
	} else {
		serverEph, eErr := ecdh.X25519().GenerateKey(rand.Reader)
		if eErr != nil {
			return eErr
		}
		clientEphPub, pErr := ecdh.X25519().NewPublicKey(parsedCH.KeyShareX25519[:])
		if pErr != nil {
			return pErr
		}
		shared, err = serverEph.ECDH(clientEphPub)
		if err != nil {
			return err
		}
		selectedGrp = GroupX25519
		srvKeyBytes = serverEph.PublicKey().Bytes()
	}
	defer clear(shared)

	var srvRandom [32]byte
	_, _ = rand.Read(srvRandom[:])
	shMsg := BuildServerHelloWithOptions(srvRandom, parsedCH.LegacySessionID, CipherSuiteAES128GCM, selectedGrp, srvKeyBytes, opts.keyShareFirst)
	_, _ = transcript.Write(shMsg)

	var helloHash [32]byte
	copy(helloHash[:], transcript.Sum(nil))
	hsSecret, _, serverHS, err := DeriveHandshakeSecrets(shared, helloHash)
	if err != nil {
		return err
	}
	hsKey, hsIV, err := DeriveTrafficKeyIV(serverHS, 16, 12)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(hsKey)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	eeMsg := BuildEncryptedExtensions("h2", nil)
	_, _ = transcript.Write(eeMsg)

	entryLen := 3 + len(certDER) + 2
	certBody := make([]byte, 1+3+entryLen)
	putUint24(certBody[1:4], entryLen)
	putUint24(certBody[4:7], len(certDER))
	copy(certBody[7:7+len(certDER)], certDER)
	certMsg := wrapHandshake(TLSHandshakeCertificate, certBody)
	_, _ = transcript.Write(certMsg)

	var cvHash [32]byte
	copy(cvHash[:], transcript.Sum(nil))
	cvMsg, err := BuildECDSACertificateVerify(certPriv, cvHash)
	if err != nil {
		return err
	}
	_, _ = transcript.Write(cvMsg)

	var finHash [32]byte
	copy(finHash[:], transcript.Sum(nil))
	finVerify, err := ComputeFinished(serverHS, finHash)
	if err != nil {
		return err
	}
	finMsg := BuildFinished(finVerify)
	_, _ = transcript.Write(finMsg)

	var wire []byte
	if opts.fragmentSH && len(shMsg) > 24 {
		wire = appendRec(wire, TLSRecordHandshake, shMsg[:24])
		wire = appendRec(wire, TLSRecordHandshake, shMsg[24:])
	} else {
		wire = appendRec(wire, TLSRecordHandshake, shMsg)
	}
	if !opts.omitCCS && !opts.sendHRR {
		wire = appendRec(wire, TLSRecordChangeCipherSpec, []byte{0x01})
	}

	seq := uint64(0)
	sealHS := func(chunk []byte) {
		inner := append(append([]byte(nil), chunk...), TLSRecordHandshake)
		ctLen := len(inner) + aead.Overhead()
		aad := [5]byte{TLSRecordApplicationData, 0x03, 0x03, byte(ctLen >> 8), byte(ctLen)}
		var nonce [12]byte
		copy(nonce[:], hsIV)
		xorRecordSeq(nonce[:], seq)
		seq++
		ct := aead.Seal(nil, nonce[:], inner, aad[:])
		wire = append(wire, aad[:]...)
		wire = append(wire, ct...)
	}

	switch opts.split {
	case ServerRecordSplit2:
		sealHS(eeMsg)
		tail := make([]byte, 0, len(certMsg)+len(cvMsg)+len(finMsg))
		tail = append(tail, certMsg...)
		tail = append(tail, cvMsg...)
		tail = append(tail, finMsg...)
		sealHS(tail)
	case ServerRecordPerMessage:
		sealHS(eeMsg)
		sealHS(certMsg)
		sealHS(cvMsg)
		sealHS(finMsg)
	default:
		all := make([]byte, 0, len(eeMsg)+len(certMsg)+len(cvMsg)+len(finMsg))
		all = append(all, eeMsg...)
		all = append(all, certMsg...)
		all = append(all, cvMsg...)
		all = append(all, finMsg...)
		if opts.smallBufferChunk > 0 {
			for off := 0; off < len(all); off += opts.smallBufferChunk {
				end := min(off+opts.smallBufferChunk, len(all))
				sealHS(all[off:end])
			}
		} else {
			sealHS(all)
		}
	}

	if opts.appendPipelinedNST {
		var srvFinHash [32]byte
		copy(srvFinHash[:], transcript.Sum(nil))
		_, serverApp, appErr := DeriveAppSecrets(hsSecret, srvFinHash)
		if appErr != nil {
			return appErr
		}
		appKey, appIV, appErr := DeriveTrafficKeyIV(serverApp, 16, 12)
		if appErr != nil {
			return appErr
		}
		appBlk, appErr := aes.NewCipher(appKey)
		if appErr != nil {
			return appErr
		}
		appAEAD, appErr := cipher.NewGCM(appBlk)
		if appErr != nil {
			return appErr
		}
		// Valid RFC 8446 Section 4.6.1 NewSessionTicket (type 4) encrypted under serverApp.
		nstBody := make([]byte, 4+4+1+1+2+16+2)
		binary.BigEndian.PutUint32(nstBody[0:4], 3600)
		nstBody[8] = 1
		binary.BigEndian.PutUint16(nstBody[10:12], 16)
		nstMsg := wrapHandshake(4, nstBody)
		inner := append(nstMsg, TLSRecordHandshake)
		ctLen := len(inner) + appAEAD.Overhead()
		aad := [5]byte{TLSRecordApplicationData, 0x03, 0x03, byte(ctLen >> 8), byte(ctLen)}
		var nonce [12]byte
		copy(nonce[:], appIV)
		ct := appAEAD.Seal(nil, nonce[:], inner, aad[:])
		wire = append(wire, aad[:]...)
		wire = append(wire, ct...)
	}

	if _, err = conn.Write(wire); err != nil {
		return err
	}
	// Drain client Finished until peer closes.
	_, _ = io.Copy(io.Discard, conn)
	return nil
}

func TestProbeOriginServerProfileSyntheticFlightsHRRAndFragmentedSH(t *testing.T) {
	cases := []struct {
		name string
		opts syntheticOriginOpts
	}{
		{
			name: "Split1_NoKeyShareFirst_WithCCS_PipelinedNST",
			opts: syntheticOriginOpts{keyShareFirst: false, omitCCS: false, split: ServerRecordCoalesced, appendPipelinedNST: true, extraPad: 1200},
		},
		{
			name: "Split2_KeyShareFirst_OmitCCS",
			opts: syntheticOriginOpts{keyShareFirst: true, omitCCS: true, split: ServerRecordSplit2, extraPad: 2200},
		},
		{
			name: "Split4_KeyShareFirst_WithCCS",
			opts: syntheticOriginOpts{keyShareFirst: true, omitCCS: false, split: ServerRecordPerMessage, extraPad: 2600},
		},
		{
			name: "HRR_AppendixD4_PreservesCCS",
			opts: syntheticOriginOpts{keyShareFirst: true, omitCCS: false, split: ServerRecordSplit2, sendHRR: true, extraPad: 1800},
		},
		{
			name: "HRR_OmitCCS",
			opts: syntheticOriginOpts{keyShareFirst: false, omitCCS: true, split: ServerRecordCoalesced, sendHRR: true, extraPad: 1800},
		},
		{
			name: "FragmentedServerHello",
			opts: syntheticOriginOpts{keyShareFirst: true, omitCCS: true, split: ServerRecordPerMessage, fragmentSH: true, extraPad: 1900},
		},
		{
			name: "SmallBufferMidCertCoalesced",
			opts: syntheticOriginOpts{keyShareFirst: false, omitCCS: false, split: ServerRecordCoalesced, smallBufferChunk: 1024, extraPad: 2800},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, rootPool, certPriv, certDER := generateTestOriginCert(t, "synth.example", tc.opts.extraPad)
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			srvErrCh := make(chan error, 1)
			go func() {
				c, aErr := ln.Accept()
				if aErr != nil {
					srvErrCh <- aErr
					return
				}
				srvErrCh <- serveSyntheticTLS13Origin(t, c, certPriv, certDER, tc.opts)
			}()

			dialFn := func(ctx context.Context, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp4", addr)
			}
			prof, err := probeOriginServerProfileWithDial(
				t.Context(),
				ln.Addr().String(),
				"synth.example",
				dialFn,
				func(c *tls.Config) { c.RootCAs = rootPool },
				false,
			)
			if err != nil {
				t.Fatalf("probeOriginServerProfileWithDial: %v (srvErr=%v)", err, <-srvErrCh)
			}
			if srvErr := <-srvErrCh; srvErr != nil {
				t.Fatalf("synthetic server error: %v", srvErr)
			}

			if prof.KeyShareFirst != tc.opts.keyShareFirst {
				t.Fatalf("KeyShareFirst = %t, want %t", prof.KeyShareFirst, tc.opts.keyShareFirst)
			}
			if prof.OmitCCS != tc.opts.omitCCS {
				t.Fatalf("OmitCCS = %t, want %t", prof.OmitCCS, tc.opts.omitCCS)
			}
			if prof.RecordSplit != tc.opts.split {
				t.Fatalf("RecordSplit = %v, want %v", prof.RecordSplit, tc.opts.split)
			}
			wantCertBytes := clampOriginCertBytes(len(certDER))
			if prof.CertChainBytes != wantCertBytes {
				t.Fatalf("CertChainBytes = %d, want %d", prof.CertChainBytes, wantCertBytes)
			}
		})
	}
}

func TestServerHandshakeKeyLogWriterAndAllTLS13CipherSuites(t *testing.T) {
	// Verify fixed keylog writer ignores other secrets, handles split writes, and wipes completely.
	var kl serverHandshakeKeyLogWriter
	clientRandHex := string(bytes.Repeat([]byte("a"), 64))
	secret48Hex := string(bytes.Repeat([]byte("b"), 96))
	secret32Hex := string(bytes.Repeat([]byte("c"), 64))
	allLines := "CLIENT_HANDSHAKE_TRAFFIC_SECRET " + clientRandHex + " " + secret48Hex + "\n" +
		"SERVER_HANDSHAKE_TRAFFIC_SECRET " + clientRandHex + " " + secret48Hex + "\n" +
		"CLIENT_TRAFFIC_SECRET_0 " + clientRandHex + " " + secret48Hex + "\n" +
		"SERVER_TRAFFIC_SECRET_0 " + clientRandHex + " " + secret48Hex + "\n" +
		"EXPORTER_SECRET " + clientRandHex + " " + secret48Hex + "\n"
	for i := 0; i < len(allLines); i += 17 {
		end := min(i+17, len(allLines))
		if _, err := kl.Write([]byte(allLines[i:end])); err != nil {
			t.Fatal(err)
		}
	}
	wantLine := "SERVER_HANDSHAKE_TRAFFIC_SECRET " + clientRandHex + " " + secret48Hex
	if got := string(kl.secretLine()); got != wantLine {
		t.Fatalf("secretLine = %q, want %q", got, wantLine)
	}
	kl.wipe()
	for i, b := range kl.secretBuf {
		if b != 0 {
			t.Fatalf("secretBuf[%d] not wiped: %x", i, b)
		}
	}

	// Verify SHA-384 (AES-256-GCM) and ChaCha20-Poly1305 AEAD derivation and flight parsing.
	for _, tc := range []struct {
		name      string
		suite     uint16
		secretHex string
	}{
		{name: "AES256GCM_SHA384", suite: tls.TLS_AES_256_GCM_SHA384, secretHex: secret48Hex},
		{name: "ChaCha20Poly1305_SHA256", suite: tls.TLS_CHACHA20_POLY1305_SHA256, secretHex: secret32Hex},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyLogLine := []byte("SERVER_HANDSHAKE_TRAFFIC_SECRET " + clientRandHex + " " + tc.secretHex + "\n")
			aead, iv, err := deriveObservedServerHandshakeAEAD(keyLogLine, tc.suite)
			if err != nil {
				t.Fatalf("deriveObservedServerHandshakeAEAD: %v", err)
			}
			var rnd, ks [32]byte
			_, _ = rand.Read(rnd[:])
			_, _ = rand.Read(ks[:])
			sh := BuildServerHelloWithOptions(rnd, nil, tc.suite, GroupX25519, ks[:], true)
			ee := BuildEncryptedExtensions("h2", nil)
			fin := BuildFinished([32]byte{1, 2, 3})

			var raw []byte
			raw = append(raw, TLSRecordHandshake, 0x03, 0x03)
			raw = binary.BigEndian.AppendUint16(raw, uint16(len(sh)))
			raw = append(raw, sh...)

			seq := uint64(0)
			for _, msg := range [][]byte{ee, fin} {
				inner := append(append([]byte(nil), msg...), TLSRecordHandshake)
				ctLen := len(inner) + aead.Overhead()
				aad := [5]byte{TLSRecordApplicationData, 0x03, 0x03, byte(ctLen >> 8), byte(ctLen)}
				var nonce [12]byte
				copy(nonce[:], iv)
				xorRecordSeq(nonce[:], seq)
				seq++
				raw = append(raw, aad[:]...)
				raw = append(raw, aead.Seal(nil, nonce[:], inner, aad[:])...)
			}

			prof, err := parseObservedServerFlight(raw, keyLogLine, tc.suite)
			if err != nil {
				t.Fatalf("parseObservedServerFlight: %v", err)
			}
			if !prof.KeyShareFirst || !prof.OmitCCS || prof.RecordSplit != ServerRecordSplit2 {
				t.Fatalf("parsed profile = %+v, want KeyShareFirst=true OmitCCS=true RecordSplit=Split2", prof)
			}
		})
	}
}

func TestProbeOriginServerProfileRejectsSSRFTargets(t *testing.T) {
	rejectedTargets := []string{
		"127.0.0.1:443",
		"127.0.0.1.:443",
		"[::1]:443",
		"localhost:443",
		"localhost.:443",
		"sub.localhost.:443",
		"[fe80::1%lo0]:443",
		"10.0.0.1:443",
		"169.254.169.254:443",
		"192.168.1.1:443",
		"badhost",
		"example.com:0",
		"example.com:+443",
		"example.com:0443",
	}

	for _, target := range rejectedTargets {
		dialed := false
		_, err := probeOriginServerProfileWithDial(
			t.Context(),
			target,
			"example.com",
			func(context.Context, string) (net.Conn, error) {
				dialed = true
				return nil, errUnexpectedDial
			},
			nil,
			true,
		)
		if !errors.Is(err, ErrOriginProbeRejected) {
			t.Fatalf("target=%q err=%v, want ErrOriginProbeRejected", target, err)
		}
		if dialed {
			t.Fatalf("target=%q invoked dialFn before rejecting", target)
		}
		if _, pubErr := ProbeOriginServerProfile(t.Context(), target, "example.com", nil); !errors.Is(pubErr, ErrOriginProbeRejected) {
			t.Fatalf("ProbeOriginServerProfile(%q) err=%v, want ErrOriginProbeRejected", target, pubErr)
		}
	}

	// Explicit IP-literal or localhost SNI must be rejected before dialing.
	for _, badSNI := range []string{"127.0.0.1", "198.51.100.10", "localhost", "sub.localhost."} {
		if _, err := ProbeOriginServerProfile(t.Context(), "example.com:443", badSNI, nil); !errors.Is(err, ErrOriginProbeRejected) {
			t.Fatalf("ProbeOriginServerProfile(badSNI=%q) err=%v, want ErrOriginProbeRejected", badSNI, err)
		}
	}

	// Post-dial fail-closed SSRF guard: hostname resolves/connects to loopback TCPConn -> must close before any TLS bytes.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotBytes := make(chan int, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			gotBytes <- -1
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		gotBytes <- n
	}()

	_, err = probeOriginServerProfileWithDial(
		t.Context(),
		"rebind.example:443",
		"rebind.example",
		func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", ln.Addr().String())
		},
		nil,
		true,
	)
	if !errors.Is(err, ErrOriginProbeRejected) {
		t.Fatalf("post-dial loopback err = %v, want ErrOriginProbeRejected", err)
	}
	if n := <-gotBytes; n != 0 {
		t.Fatalf("post-dial SSRF rejection leaked %d bytes onto loopback socket", n)
	}
}
