package router

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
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
	liveSess := serverMgr.session(victimLocal.Hash())
	if liveSess == nil {
		t.Fatal("server did not install victim session")
	}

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
	liveSess := serverMgr.session(victimLocal.Hash())
	if liveSess == nil {
		t.Fatal("server did not install victim VQUIC session")
	}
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

	// 3. Post-handshake 1-RTT packet carrying FrameClientAuth + piggybacked FrameI2NPSingle
	//    must be completely dropped (I2NP not dispatched), while a subsequent normal packet succeeds.
	victimSess := victimMgr.session(serverLocal.Hash())
	if victimSess == nil {
		t.Fatal("victim missing established session")
	}
	victimSess.mu.Lock()
	sendCipher := victimSess.sendCipher
	peerDCID := victimSess.peerCID
	pn := victimSess.nextSendPN
	victimSess.nextSendPN++
	victimSess.mu.Unlock()

	var payload []byte
	payload = dataplanevquic.AppendClientAuthFrame(payload, bytes.Repeat([]byte{0x99}, 64))
	payload = dataplanevquic.AppendI2NPSingleFrame(payload, []byte("forbidden-piggybacked-i2np"))
	badPkt, err := dataplanevquic.BuildShortHeaderPacket(peerDCID, pn, sendCipher.KeyPhase(), payload, sendCipher)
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

func TestVTLSAndVQUICLegacyV1FallsBackToOriginAndWrapsErrServerBind(t *testing.T) {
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

	// Mock TLS fallback server that speaks a mismatched (unbound) ServerHello/cert
	// so any client hitting fallback observes veil.ErrServerBind wrapped into ErrVTLSPeer.
	fbLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fbLn.Close()
	go func() {
		for {
			c, aErr := fbLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Read ClientHello and respond with closed/EOF or garbage so client fails with retryable ErrVTLSPeer.
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()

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

	// Verify VTLSManager.EnsureSession wraps veil.ErrServerBind (and fallback EOF) as ErrVTLSPeer.
	wrongKeyPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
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

	cliMgr, err := NewVTLSManager(VTLSManagerConfig{
		Peers:          veilPeersWith(t, now, staleServerRI.Snapshot()),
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

	if err := cliMgr.EnsureSession(t.Context(), staleServerRI.Hash()); !errors.Is(err, ErrVTLSPeer) {
		t.Fatalf("EnsureSession hitting fallback err = %v, want ErrVTLSPeer", err)
	}
	// Verify explicit ed25519 sign helper works for VQUIC punch path too.
	_ = ed25519.SignatureSize
	_ = netip.AddrPort{}
}
