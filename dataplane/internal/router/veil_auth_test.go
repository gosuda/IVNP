package router

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	dataplanevtls "gosuda.org/ivnp/dataplane/internal/transport/vtls"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

type veilNoSignLocal struct {
	hash     foundation.Hash
	snapshot foundation.NetworkDatabaseRouterInfo
}

func (l *veilNoSignLocal) Hash() foundation.Hash                          { return l.hash }
func (l *veilNoSignLocal) Snapshot() foundation.NetworkDatabaseRouterInfo { return l.snapshot }

type veilFixedClock struct{ now time.Time }

func (c veilFixedClock) Now() time.Time { return c.now }

func veilPeersWith(t *testing.T, now time.Time, ris ...foundation.NetworkDatabaseRouterInfo) *transportTestPeers {
	t.Helper()
	peers := newTransportTestPeers()
	for _, ri := range ris {
		if err := peers.AdmitRouterInfo(ri, uint64(now.UnixMilli())); err != nil {
			t.Fatalf("AdmitRouterInfo: %v", err)
		}
	}
	return peers
}

func waitForVTLSSession(t *testing.T, mgr *VTLSManager, peer foundation.Hash) *dataplanevtls.Session {
	t.Helper()
	if s := mgr.session(peer); s != nil {
		return s
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-ticker.C:
			if s := mgr.session(peer); s != nil {
				return s
			}
		case <-timeout.C:
			t.Fatalf("server did not install VTLS session for peer %x", peer[:4])
		}
	}
}

func waitForVQUICSession(t *testing.T, mgr *VQUICManager, peer foundation.Hash) *vquicSession {
	t.Helper()
	if s := mgr.session(peer); s != nil {
		return s
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-ticker.C:
			if s := mgr.session(peer); s != nil {
				return s
			}
		case <-timeout.C:
			t.Fatalf("server did not install VQUIC session for peer %x", peer[:4])
		}
	}
}

func TestVTLSAndVQUICStartFailsClosedWithoutSigner(t *testing.T) {
	now := time.Now().UTC()
	clock := veilFixedClock{now: now}
	priv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := foundation.EncodeI2PBase64(priv.PublicKey().Bytes())
	fullLocal := newVeilTestLocal(t, 105, []transportTestAddress{
		{Transport: "VTLS", Cost: 4, Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"}, {Key: "port", Value: "443"},
			{Key: "pk", Value: pubB64}, {Key: "v", Value: "2"},
		}},
		{Transport: "VQUIC", Cost: 3, Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"}, {Key: "port", Value: "443"},
			{Key: "pk", Value: pubB64}, {Key: "v", Value: "2"},
		}},
	}, now)
	noSign := &veilNoSignLocal{hash: fullLocal.Hash(), snapshot: fullLocal.Snapshot()}

	vtlsMgr, err := NewVTLSManager(VTLSManagerConfig{
		StaticPrivate: priv.Bytes(),
		NetworkID:     105,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := vtlsMgr.Start(t.Context(), TransportBindings{
		LocalInfo:  noSign,
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		Clock:      clock,
	}); !errors.Is(err, ErrVTLSManagerConfig) {
		t.Fatalf("VTLSManager.Start without signer err = %v, want ErrVTLSManagerConfig", err)
	}

	udpSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()
	vquicMgr, err := NewVQUICManager(VQUICManagerConfig{
		StaticPrivate: priv.Bytes(),
		NetworkID:     105,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := vquicMgr.Start(t.Context(), TransportBindings{
		VQUIC:      udpSock,
		LocalInfo:  noSign,
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		Clock:      clock,
	}); !errors.Is(err, ErrVQUICManagerConfig) {
		t.Fatalf("VQUICManager.Start without signer err = %v, want ErrVQUICManagerConfig", err)
	}
}

func TestVTLSManagerRejectsRouterInfoImpersonationWithoutDisplacingLiveSession(t *testing.T) {
	now := time.Now().UTC()
	clock := veilFixedClock{now: now}
	serverPriv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	victimPriv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("deadbeef0102")
	if err != nil {
		t.Fatal(err)
	}

	serverLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serverLn.Close()
	serverPort := strconv.Itoa(serverLn.Addr().(*net.TCPAddr).Port)

	serverLocal := newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: serverPort},
			{Key: "pk", Value: foundation.EncodeI2PBase64(serverPriv.PublicKey().Bytes())},
			{Key: "sid", Value: "deadbeef0102"},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	victimLocal := newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: "14443"},
			{Key: "pk", Value: foundation.EncodeI2PBase64(victimPriv.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}, now)
	attackerLocal := newVeilTestLocal(t, 105, nil, now)

	serverPeers := newTransportTestPeers()
	victimPeers := veilPeersWith(t, now, serverLocal.Snapshot())
	metrics := observability.NewRegistry()

	victimRecvCh := make(chan []byte, 4)
	serverMgr, err := NewVTLSManager(VTLSManagerConfig{
		Peers:          serverPeers,
		StaticPrivate:  serverPriv.Bytes(),
		ShortID:        shortID,
		NetworkID:      105,
		AllowedSNIs:    []string{"fonts.gstatic.com"},
		DisableAutoPin: true,
		Metrics:        metrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	victimMgr, err := NewVTLSManager(VTLSManagerConfig{
		Peers:          victimPeers,
		StaticPrivate:  victimPriv.Bytes(),
		NetworkID:      105,
		AllowedSNIs:    []string{"fonts.gstatic.com"},
		DisableAutoPin: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := serverMgr.Start(t.Context(), TransportBindings{
		VTLS:       serverLn,
		LocalInfo:  serverLocal,
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		Clock:      clock,
	}); err != nil {
		t.Fatal(err)
	}
	defer serverMgr.Close()
	if err := victimMgr.Start(t.Context(), TransportBindings{
		LocalInfo: victimLocal,
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
			select {
			case victimRecvCh <- bytes.Clone(msg.Payload):
			default:
			}
			return nil
		},
		Clock: clock,
	}); err != nil {
		t.Fatal(err)
	}
	defer victimMgr.Close()

	// 1. Victim establishes an authentic VTLS v2 session with server.
	if err := victimMgr.EnsureSession(t.Context(), serverLocal.Hash()); err != nil {
		t.Fatalf("victim EnsureSession: %v", err)
	}
	liveSess := waitForVTLSSession(t, serverMgr, victimLocal.Hash())

	// 2. Attacker replays victim's public signed RouterInfo while signing with attacker's own key.
	conn, err := net.Dial("tcp4", serverLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	forgedSess, _, forgedErr := dataplanevtls.ClientHandshake(t.Context(), conn, dataplanevtls.ClientConfig{
		ServerStaticPublic: serverPriv.PublicKey().Bytes(),
		ServerRouterHash:   serverLocal.Hash(),
		NetworkID:          105,
		ShortID:            shortID,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    victimLocal.Snapshot().Bytes(),
		SignClientAuth: func(preimage []byte) ([]byte, error) {
			return attackerLocal.Sign(preimage), nil
		},
		Clock: clock.Now,
	})
	if forgedSess != nil {
		_ = forgedSess.Close()
	}
	if forgedErr == nil {
		t.Fatal("attacker impersonating victim RouterInfo unexpectedly succeeded")
	}

	// 3. Victim's live session MUST remain intact and continue receiving I2NP traffic!
	if got := serverMgr.session(victimLocal.Hash()); got != liveSess {
		t.Fatal("attacker displaced victim's live VTLS session")
	}
	if err := serverMgr.Send(t.Context(), victimLocal.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 7, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: []byte("still-alive-vtls"),
	}); err != nil {
		t.Fatalf("server Send to victim after impersonation attempt: %v", err)
	}
	select {
	case got := <-victimRecvCh:
		if !bytes.Equal(got, []byte("still-alive-vtls")) {
			t.Fatalf("victim payload = %q, want still-alive-vtls", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("victim did not receive I2NP message after failed impersonation attempt")
	}
	if metrics.Snapshot().Transport.HandshakeFailures == 0 {
		t.Fatal("expected TransportHandshakeFailures metric to increment on ErrClientAuth")
	}
}

func TestVQUICManagerRejectsRouterInfoImpersonationAndPostHandshakeClientAuth(t *testing.T) {
	now := time.Now().UTC()
	clock := veilFixedClock{now: now}
	serverPriv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	victimPriv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	shortID, err := veil.ParseShortID("cafe0102")
	if err != nil {
		t.Fatal(err)
	}

	serverSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverSock.Close()
	victimSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer victimSock.Close()

	serverPort := strconv.Itoa(serverSock.LocalAddr().(*net.UDPAddr).Port)
	victimPort := strconv.Itoa(victimSock.LocalAddr().(*net.UDPAddr).Port)

	serverLocal := newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: serverPort},
			{Key: "pk", Value: foundation.EncodeI2PBase64(serverPriv.PublicKey().Bytes())},
			{Key: "sid", Value: "cafe0102"},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	victimLocal := newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: victimPort},
			{Key: "pk", Value: foundation.EncodeI2PBase64(victimPriv.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}, now)
	attackerLocal := newVeilTestLocal(t, 105, nil, now)

	serverPeers := newTransportTestPeers()
	victimPeers := veilPeersWith(t, now, serverLocal.Snapshot())
	metrics := observability.NewRegistry()

	victimRecvCh := make(chan []byte, 4)
	serverRecvCh := make(chan []byte, 4)
	serverMgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:          serverPeers,
		StaticPrivate:  serverPriv.Bytes(),
		ShortID:        shortID,
		NetworkID:      105,
		AllowedSNIs:    []string{"fonts.gstatic.com"},
		DisableAutoPin: true,
		Metrics:        metrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	victimMgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:          victimPeers,
		StaticPrivate:  victimPriv.Bytes(),
		NetworkID:      105,
		AllowedSNIs:    []string{"fonts.gstatic.com"},
		DisableAutoPin: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := serverMgr.Start(t.Context(), TransportBindings{
		VQUIC:     serverSock,
		LocalInfo: serverLocal,
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
			select {
			case serverRecvCh <- bytes.Clone(msg.Payload):
			default:
			}
			return nil
		},
		Clock: clock,
	}); err != nil {
		t.Fatal(err)
	}
	defer serverMgr.Close()
	if err := victimMgr.Start(t.Context(), TransportBindings{
		VQUIC:     victimSock,
		LocalInfo: victimLocal,
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
			select {
			case victimRecvCh <- bytes.Clone(msg.Payload):
			default:
			}
			return nil
		},
		Clock: clock,
	}); err != nil {
		t.Fatal(err)
	}
	defer victimMgr.Close()

	// 1. Victim establishes an authentic VQUIC v2 session.
	if err := victimMgr.EnsureSession(t.Context(), serverLocal.Hash()); err != nil {
		t.Fatalf("victim VQUIC EnsureSession: %v", err)
	}
	liveSess := waitForVQUICSession(t, serverMgr, victimLocal.Hash())
	pendingBeforeAttack := serverMgr.inboundPendingCount.Load()

	// 2. Attacker replays victim's public RouterInfo with attacker's signing key over raw UDP.
	atkSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer atkSock.Close()
	srvUDPAddr := serverSock.LocalAddr().(*net.UDPAddr)

	atkHS, initDGs, err := dataplanevquic.BuildClientInitial(dataplanevquic.ClientConfig{
		ServerStaticPublic: serverPriv.PublicKey().Bytes(),
		ServerRouterHash:   serverLocal.Hash(),
		NetworkID:          105,
		ShortID:            shortID,
		SNI:                "fonts.gstatic.com",
		LocalRouterInfo:    victimLocal.Snapshot().Bytes(),
		SignClientAuth: func(preimage []byte) ([]byte, error) {
			return attackerLocal.Sign(preimage), nil
		},
		Clock: clock.Now,
	})
	if err != nil {
		t.Fatalf("attacker BuildClientInitial: %v", err)
	}
	defer atkHS.Wipe()
	for _, dg := range initDGs {
		if _, err := atkSock.WriteToUDP(dg, srvUDPAddr); err != nil {
			t.Fatal(err)
		}
	}
	_ = atkSock.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	var cliFin []byte
	for len(cliFin) == 0 {
		n, _, rErr := atkSock.ReadFromUDP(buf)
		if rErr != nil {
			t.Fatalf("attacker read server flight: %v", rErr)
		}
		done, fin, c1, s1, _, cErr := atkHS.ConsumeServerFlightDatagram(buf[:n])
		if cErr != nil {
			t.Fatalf("attacker ConsumeServerFlightDatagram: %v", cErr)
		}
		if done {
			cliFin = fin
			c1.Wipe()
			s1.Wipe()
		}
	}
	if _, err := atkSock.WriteToUDP(cliFin, srvUDPAddr); err != nil {
		t.Fatal(err)
	}

	// Wait for server to process attacker's ClientFinished and increment HandshakeFailures.
	pollTicker := time.NewTicker(10 * time.Millisecond)
	defer pollTicker.Stop()
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	for metrics.Snapshot().Transport.HandshakeFailures == 0 {
		select {
		case <-pollTicker.C:
		case <-timeout.C:
			t.Fatal("server did not reject impersonated VQUIC ClientAuth")
		}
	}
	// Verify attacker's pending state was destroyed immediately (not restored for retries),
	// returning inboundPendingCount to its pre-attack baseline (victim's 5s completedReply cache).
	if gotPending := serverMgr.inboundPendingCount.Load(); gotPending != pendingBeforeAttack {
		t.Fatalf("inboundPendingCount = %d after ErrClientAuth, want %d (attacker pending must be destroyed)", gotPending, pendingBeforeAttack)
	}
	// Victim's live session must remain untouched and operational!
	if got := serverMgr.session(victimLocal.Hash()); got != liveSess {
		t.Fatal("attacker displaced victim's live VQUIC session")
	}
	if err := serverMgr.Send(t.Context(), victimLocal.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 8, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: []byte("still-alive-vquic"),
	}); err != nil {
		t.Fatalf("server Send to victim after VQUIC impersonation attempt: %v", err)
	}
	select {
	case got := <-victimRecvCh:
		if !bytes.Equal(got, []byte("still-alive-vquic")) {
			t.Fatalf("victim payload = %q, want still-alive-vquic", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("victim did not receive VQUIC I2NP message after failed impersonation attempt")
	}

	// 3. Post-handshake 1-RTT packet carrying FrameClientAuth + valid piggybacked FrameI2NPSingle
	//    must be completely dropped (I2NP not dispatched), while a subsequent normal packet succeeds.
	victimSess := victimMgr.session(serverLocal.Hash())
	if victimSess == nil {
		t.Fatal("victim missing established session")
	}
	var badHdr [foundation.I2NPTransportHeaderLen]byte
	badHdr[0] = uint8(foundation.I2NPData)
	binary.BigEndian.PutUint32(badHdr[1:5], 777)
	binary.BigEndian.PutUint32(badHdr[5:9], uint32(now.Add(time.Minute).Unix()))
	rawForbiddenI2NP := append(badHdr[:], []byte("forbidden-piggybacked-i2np")...)

	var payload []byte
	payload = dataplanevquic.AppendClientAuthFrame(payload, bytes.Repeat([]byte{0x99}, 64))
	payload = dataplanevquic.AppendI2NPSingleFrame(payload, rawForbiddenI2NP)

	// Seal while holding victimSess.mu so sendCipher is never raced with egressLoop/ACK writes.
	victimSess.mu.Lock()
	pn := victimSess.nextSendPN
	victimSess.nextSendPN++
	badPkt, err := dataplanevquic.BuildShortHeaderPacket(victimSess.peerCID, pn, false, payload, victimSess.sendCipher)
	victimSess.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := victimSock.WriteToUDP(badPkt, srvUDPAddr); err != nil {
		t.Fatal(err)
	}
	if err := victimMgr.Send(t.Context(), serverLocal.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 9, Expiration: uint64(now.Add(time.Minute).UnixMilli())},
		Payload: []byte("valid-after-bad-client-auth"),
	}); err != nil {
		t.Fatalf("victim Send follow-up: %v", err)
	}
	select {
	case got := <-serverRecvCh:
		if !bytes.Equal(got, []byte("valid-after-bad-client-auth")) {
			t.Fatalf("server dispatched unexpected payload %q (possible forbidden piggybacked I2NP)", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not receive valid follow-up I2NP message")
	}
}

func makeUnboundTLS13FallbackServer(t *testing.T, sni string) net.Listener {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				tlsConn := conn.(*tls.Conn)
				_ = tlsConn.Handshake()
			}(c)
		}
	}()
	return ln
}

func TestVTLSFallbackOriginWrapsErrServerBindAndPostHandshakeClientAuthCloses(t *testing.T) {
	now := time.Now().UTC()
	clock := veilFixedClock{now: now}
	serverPriv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}

	// Real TLS 1.3 fallback server serving a genuine unbound certificate so
	// clients hitting fallback observe both ErrVTLSPeer and veil.ErrServerBind.
	fbLn := makeUnboundTLS13FallbackServer(t, "fonts.gstatic.com")

	serverLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serverLn.Close()
	serverPort := strconv.Itoa(serverLn.Addr().(*net.TCPAddr).Port)

	serverLocal := newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: serverPort},
			{Key: "pk", Value: foundation.EncodeI2PBase64(serverPriv.PublicKey().Bytes())},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	clientLocal := newVeilTestLocal(t, 105, nil, now)

	wrongKeyPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	staleServerRI := newVeilTestLocal(t, 105, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: serverPort},
			{Key: "pk", Value: foundation.EncodeI2PBase64(wrongKeyPriv.PublicKey().Bytes())},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)

	srvMgr, err := NewVTLSManager(VTLSManagerConfig{
		Peers:          newTransportTestPeers(),
		StaticPrivate:  serverPriv.Bytes(),
		NetworkID:      105,
		AllowedSNIs:    []string{"fonts.gstatic.com"},
		FallbackAddr:   fbLn.Addr().String(),
		DisableAutoPin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srvMgr.Start(t.Context(), TransportBindings{
		VTLS:       serverLn,
		LocalInfo:  serverLocal,
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		Clock:      clock,
	}); err != nil {
		t.Fatal(err)
	}
	defer srvMgr.Close()

	// 1. Wrong static key triggers fallback splice to unbound TLS 1.3 origin ->
	//    client observes ErrVTLSPeer wrapping veil.ErrServerBind.
	cliStaleMgr, err := NewVTLSManager(VTLSManagerConfig{
		Peers:          veilPeersWith(t, now, staleServerRI.Snapshot()),
		StaticPrivate:  clientPriv.Bytes(),
		NetworkID:      105,
		AllowedSNIs:    []string{"fonts.gstatic.com"},
		DisableAutoPin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cliStaleMgr.Start(t.Context(), TransportBindings{
		LocalInfo:  clientLocal,
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		Clock:      clock,
	}); err != nil {
		t.Fatal(err)
	}
	defer cliStaleMgr.Close()

	dialErr := cliStaleMgr.EnsureSession(t.Context(), staleServerRI.Hash())
	if !errors.Is(dialErr, ErrVTLSPeer) || !errors.Is(dialErr, veil.ErrServerBind) {
		t.Fatalf("EnsureSession hitting unbound TLS 1.3 fallback err = %v, want ErrVTLSPeer wrapping veil.ErrServerBind", dialErr)
	}

	// 2. Post-handshake FrameClientAuth on an established VTLS session must tear down the server session.
	cliMgr, err := NewVTLSManager(VTLSManagerConfig{
		Peers:          veilPeersWith(t, now, serverLocal.Snapshot()),
		StaticPrivate:  clientPriv.Bytes(),
		NetworkID:      105,
		AllowedSNIs:    []string{"fonts.gstatic.com"},
		DisableAutoPin: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cliMgr.Start(t.Context(), TransportBindings{
		LocalInfo:  clientLocal,
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		Clock:      clock,
	}); err != nil {
		t.Fatal(err)
	}
	defer cliMgr.Close()

	if err := cliMgr.EnsureSession(t.Context(), serverLocal.Hash()); err != nil {
		t.Fatalf("cliMgr.EnsureSession: %v", err)
	}
	waitForVTLSSession(t, srvMgr, clientLocal.Hash())
	cliSess := cliMgr.session(serverLocal.Hash())
	if cliSess == nil {
		t.Fatal("missing established client VTLS session")
	}
	if err := cliSess.WriteFramePartsContext(t.Context(), dataplanevtls.FrameClientAuth, bytes.Repeat([]byte{0x77}, 64), nil); err != nil {
		t.Fatalf("WriteFramePartsContext(FrameClientAuth): %v", err)
	}
	pollTicker := time.NewTicker(10 * time.Millisecond)
	defer pollTicker.Stop()
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	for srvMgr.session(clientLocal.Hash()) != nil {
		select {
		case <-pollTicker.C:
		case <-timeout.C:
			t.Fatal("server did not close VTLS session after post-handshake FrameClientAuth")
		}
	}
}

func TestVerifyVeilClientAuthEdgeCasesAndVersionParsing(t *testing.T) {
	now := time.Now().UTC()
	localHash := foundation.Hash{0xaa, 0xbb}
	preimage := bytes.Repeat([]byte{0x33}, veil.ClientAuthPreimageSize)

	// 1. supportsVeilVersion exact comma-token matching.
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"2", true},
		{"1,2", true},
		{"1, 2 ", true},
		{"1", false},
		{"12", false},
		{"21", false},
		{"", false},
	} {
		if got := supportsVeilVersion(tc.v); got != tc.want {
			t.Fatalf("supportsVeilVersion(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}

	// 2. Allowed signing types (Ed25519, Red25519, ECDSA-P384) verify cleanly.
	edLocal := newVeilTestLocal(t, 105, nil, now)
	edRI := edLocal.Snapshot().Bytes()
	edSig := edLocal.Sign(preimage)
	if _, err := verifyVeilClientAuth(edRI, preimage, edSig, localHash, 105); err != nil {
		t.Fatalf("verifyVeilClientAuth(Ed25519): %v", err)
	}

	// Self-hash reflection rejected.
	if _, err := verifyVeilClientAuth(edRI, preimage, edSig, edLocal.Hash(), 105); !errors.Is(err, veil.ErrClientAuth) {
		t.Fatalf("self-hash reflection err = %v, want veil.ErrClientAuth", err)
	}
	// Wrong networkID rejected.
	if _, err := verifyVeilClientAuth(edRI, preimage, edSig, localHash, 106); !errors.Is(err, veil.ErrClientAuth) {
		t.Fatalf("wrong networkID err = %v, want veil.ErrClientAuth", err)
	}
	// Valid PoP over tampered RouterInfo signature rejected.
	tamperedRI := bytes.Clone(edRI)
	tamperedRI[len(tamperedRI)-1] ^= 0x01
	if _, err := verifyVeilClientAuth(tamperedRI, preimage, edSig, localHash, 105); !errors.Is(err, veil.ErrClientAuth) {
		t.Fatalf("tampered RouterInfo signature err = %v, want veil.ErrClientAuth", err)
	}
	// Disallowed signing types fail allowlist check.
	for _, disallowed := range []foundation.SigningKeyType{
		foundation.SigningDSASHA1,
		foundation.SigningECDSASHA512P521,
		foundation.SigningRSASHA256_2048,
		foundation.SigningRSASHA384_3072,
		foundation.SigningRSASHA512_4096,
	} {
		if allowedVeilClientAuthSigningType(disallowed) {
			t.Fatalf("allowedVeilClientAuthSigningType(%v) = true, want false", disallowed)
		}
	}
	for _, allowed := range []foundation.SigningKeyType{
		foundation.SigningEdDSASHA512Ed25519,
		foundation.SigningRedDSASHA512Ed25519,
		foundation.SigningECDSASHA256P256,
		foundation.SigningECDSASHA384P384,
	} {
		if !allowedVeilClientAuthSigningType(allowed) {
			t.Fatalf("allowedVeilClientAuthSigningType(%v) = false, want true", allowed)
		}
	}

	// Verify Red25519 and ECDSA-P384 live RouterInfos end-to-end through verifyVeilClientAuth.
	for _, tc := range []struct {
		name string
		gen  func() (*foundation.LocalDestination, error)
	}{
		{"Red25519", foundation.GenerateEncryptedLocalDestination},
		{"ECDSA-P384", foundation.GenerateP384LocalDestination},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest, err := tc.gen()
			if err != nil {
				t.Fatal(err)
			}
			defer dest.ReleaseSensitive()
			id, err := dest.Identity()
			if err != nil {
				t.Fatal(err)
			}
			rawRI := append([]byte(nil), id.Bytes()...)
			rawRI = binary.BigEndian.AppendUint64(rawRI, uint64(now.UnixMilli()))
			rawRI = append(rawRI, 0) // addresses count
			rawRI = append(rawRI, 0) // peer size
			rawRI, err = appendTransportTestMapping(rawRI, []transportTestOption{
				{Key: "netId", Value: "105"},
				{Key: "router.version", Value: "0.9.67"},
			})
			if err != nil {
				t.Fatal(err)
			}
			riSig, err := dest.Sign(rawRI)
			if err != nil {
				t.Fatal(err)
			}
			rawRI = append(rawRI, riSig...)
			sig, err := dest.Sign(preimage)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifyVeilClientAuth(rawRI, preimage, sig, localHash, 105); err != nil {
				t.Fatalf("verifyVeilClientAuth(%s): %v", tc.name, err)
			}
		})
	}
}
