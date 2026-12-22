package router

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/observability"
)

type veilTestLocal struct {
	owner    foundation.LocalIdentityOwner
	identity []byte
	private  ed25519.PrivateKey
	netID    uint8
	snapshot foundation.NetworkDatabaseRouterInfo
}

func newVeilTestLocal(t *testing.T, netID uint8, addresses []transportTestAddress, now time.Time) *veilTestLocal {
	t.Helper()
	owner, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	id, err := owner.Identity()
	if err != nil {
		t.Fatal(err)
	}
	_, priv := owner.SigningKeyPair()
	raw := append([]byte(nil), id.Bytes()...)
	raw = binary.BigEndian.AppendUint64(raw, uint64(now.UnixMilli()))
	raw = append(raw, byte(len(addresses)))
	for _, address := range addresses {
		raw = append(raw, address.Cost)
		raw = binary.BigEndian.AppendUint64(raw, 0)
		raw = append(raw, byte(len(address.Transport)))
		raw = append(raw, address.Transport...)
		var err error
		raw, err = appendTransportTestMapping(raw, address.Options)
		if err != nil {
			t.Fatal(err)
		}
	}
	raw = append(raw, 0)
	options := []transportTestOption{
		{Key: "caps", Value: "LR"},
		{Key: "netId", Value: strconv.Itoa(int(netID))},
		{Key: "router.version", Value: "0.9.67"},
	}
	raw, err = appendTransportTestMapping(raw, options)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, ed25519.Sign(priv, raw)...)
	info, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &veilTestLocal{
		owner:    owner,
		identity: append([]byte(nil), id.Bytes()...),
		private:  priv,
		netID:    netID,
		snapshot: info,
	}
}

func (l *veilTestLocal) Hash() foundation.Hash                          { return l.owner.IdentityHash() }
func (l *veilTestLocal) Snapshot() foundation.NetworkDatabaseRouterInfo { return l.snapshot }
func (l *veilTestLocal) Sign(message []byte) []byte                     { return ed25519.Sign(l.private, message) }

func TestVTLSAndVQUICRejectPublicNetworkID(t *testing.T) {
	priv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewVTLSManager(VTLSManagerConfig{
		StaticPrivate: priv.Bytes(),
		NetworkID:     2,
	}); !errors.Is(err, ErrVTLSManagerConfig) {
		t.Fatalf("NewVTLSManager(netId=2) err = %v, want ErrVTLSManagerConfig", err)
	}
	if _, err := NewVQUICManager(VQUICManagerConfig{
		StaticPrivate: priv.Bytes(),
		NetworkID:     2,
	}); !errors.Is(err, ErrVQUICManagerConfig) {
		t.Fatalf("NewVQUICManager(netId=2) err = %v, want ErrVQUICManagerConfig", err)
	}

	now := time.Now().UTC()
	pubInfo := newVeilTestLocal(t, 2, []transportTestAddress{
		{
			Transport: "VTLS",
			Cost:      4,
			Options: []transportTestOption{
				{Key: "host", Value: "127.0.0.1"},
				{Key: "port", Value: "443"},
				{Key: "pk", Value: foundation.EncodeI2PBase64(priv.PublicKey().Bytes())},
				{Key: "v", Value: "2"},
			},
		},
		{
			Transport: "VQUIC",
			Cost:      3,
			Options: []transportTestOption{
				{Key: "host", Value: "127.0.0.1"},
				{Key: "port", Value: "443"},
				{Key: "pk", Value: foundation.EncodeI2PBase64(priv.PublicKey().Bytes())},
				{Key: "v", Value: "2"},
			},
		},
	}, now).Snapshot()
	if VTLSPeerCapable(pubInfo, uint64(now.UnixMilli())) {
		t.Fatal("VTLSPeerCapable must return false for public netId=2")
	}
	if VQUICPeerCapable(pubInfo, uint64(now.UnixMilli())) {
		t.Fatal("VQUICPeerCapable must return false for public netId=2")
	}

	// Explicit AllowPublicNetwork opt-in permits netId=2 managers and capability checks.
	vtlsPub, err := NewVTLSManager(VTLSManagerConfig{
		StaticPrivate:      priv.Bytes(),
		NetworkID:          2,
		AllowPublicNetwork: true,
	})
	if err != nil {
		t.Fatalf("NewVTLSManager(netId=2, AllowPublicNetwork=true) unexpected error: %v", err)
	}
	vquicPub, err := NewVQUICManager(VQUICManagerConfig{
		StaticPrivate:      priv.Bytes(),
		NetworkID:          2,
		AllowPublicNetwork: true,
	})
	if err != nil {
		t.Fatalf("NewVQUICManager(netId=2, AllowPublicNetwork=true) unexpected error: %v", err)
	}
	if !vtlsPub.PeerCapable(pubInfo, uint64(now.UnixMilli())) {
		t.Fatal("vtlsPub.PeerCapable(AllowPublicNetwork=true) = false, want true")
	}
	if !vquicPub.PeerCapable(pubInfo, uint64(now.UnixMilli())) {
		t.Fatal("vquicPub.PeerCapable(AllowPublicNetwork=true) = false, want true")
	}
	if !VTLSPeerCapableWithPolicy(pubInfo, uint64(now.UnixMilli()), true) {
		t.Fatal("VTLSPeerCapableWithPolicy(allowPublic=true) = false, want true")
	}
	if !VQUICPeerCapableWithPolicy(pubInfo, uint64(now.UnixMilli()), true) {
		t.Fatal("VQUICPeerCapableWithPolicy(allowPublic=true) = false, want true")
	}
}

func TestVTLSManagerBidirectionalI2NPAndActiveProbeFallback(t *testing.T) {
	now := time.Now().UTC()
	const netID uint8 = 77
	shortID, err := veil.ParseShortID("0102030405060708")
	if err != nil {
		t.Fatal(err)
	}
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	lnA, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	lnB, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()

	// Mock fallback TCP server for unauthenticated active probes to B.
	fallbackLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const mockBanner = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
	fallbackDone := make(chan struct{})
	go func() {
		defer close(fallbackDone)
		conn, acceptErr := fallbackLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2048)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte(mockBanner))
	}()
	t.Cleanup(func() {
		_ = fallbackLn.Close()
		<-fallbackDone
	})

	addrA := lnA.Addr().(*net.TCPAddr)
	addrB := lnB.Addr().(*net.TCPAddr)
	localA := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrA.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "swcdn.apple.com,fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	localB := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrB.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "swcdn.apple.com,fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)

	peersA := newTransportTestPeers()
	peersB := newTransportTestPeers()
	if err := peersA.AdmitRouterInfo(localB.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if err := peersB.AdmitRouterInfo(localA.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}

	gotAtA := make(chan foundation.I2NPMessage, 4)
	gotAtB := make(chan foundation.I2NPMessage, 4)

	metricsA := observability.NewRegistry()
	metricsB := observability.NewRegistry()
	mgrA, err := NewVTLSManager(VTLSManagerConfig{
		Peers:         peersA,
		Metrics:       metricsA,
		StaticPrivate: keyA.Bytes(),
		ShortID:       shortID,
		NetworkID:     netID,
		AllowedSNIs:   []string{"swcdn.apple.com", "fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewVTLSManager(VTLSManagerConfig{
		Peers:         peersB,
		Metrics:       metricsB,
		StaticPrivate: keyB.Bytes(),
		ShortID:       shortID,
		NetworkID:     netID,
		AllowedSNIs:   []string{"swcdn.apple.com", "fonts.gstatic.com"},
		FallbackAddr:  fallbackLn.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := mgrA.Start(ctx, TransportBindings{
		VTLS:       lnA,
		LocalInfo:  localA,
		Clock:      WallClock{},
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error { gotAtA <- msg; return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()

	if err := mgrB.Start(ctx, TransportBindings{
		VTLS:       lnB,
		LocalInfo:  localB,
		Clock:      WallClock{},
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error { gotAtB <- msg; return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("VTLS EnsureSession A->B: %v", err)
	}
	snapA := metricsA.Snapshot().Transport
	if snapA.VTLSHandshakeX25519MLKEM768 != 1 || snapA.VTLSHandshakeX25519 != 0 {
		t.Fatalf("mgrA VTLS handshake metrics = (pq=%d, x25519=%d), want (1, 0)", snapA.VTLSHandshakeX25519MLKEM768, snapA.VTLSHandshakeX25519)
	}
	bigPayload := bytes.Repeat([]byte("vtls-payload-"), 1800) // ~23 KiB (multi-record TLS 1.3 chunking)
	exp := uint64(time.Now().Add(time.Minute).UnixMilli())
	if err := mgrA.Send(ctx, localB.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 101, Expiration: exp},
		Payload: bigPayload,
	}); err != nil {
		t.Fatalf("VTLS Send A->B: %v", err)
	}
	select {
	case msg := <-gotAtB:
		if msg.Header.ID != 101 || !bytes.Equal(msg.Payload, bigPayload) {
			t.Fatalf("B received wrong message: id=%d len=%d", msg.Header.ID, len(msg.Payload))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for VTLS message at B")
	}
	snapB := metricsB.Snapshot().Transport
	if snapB.VTLSHandshakeX25519MLKEM768 != 1 || snapB.VTLSHandshakeX25519 != 0 {
		t.Fatalf("mgrB VTLS handshake metrics = (pq=%d, x25519=%d), want (1, 0)", snapB.VTLSHandshakeX25519MLKEM768, snapB.VTLSHandshakeX25519)
	}

	// Reply B->A over the same established session.
	replyPayload := []byte("vtls-reply-ok")
	if err := mgrB.Send(ctx, localA.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 202, Expiration: exp},
		Payload: replyPayload,
	}); err != nil {
		t.Fatalf("VTLS Send B->A: %v", err)
	}
	select {
	case msg := <-gotAtA:
		if msg.Header.ID != 202 || !bytes.Equal(msg.Payload, replyPayload) {
			t.Fatalf("A received wrong reply: id=%d payload=%q", msg.Header.ID, string(msg.Payload))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for VTLS reply at A")
	}

	// Active prober sends unauthenticated TLS ClientHello to B -> spliced transparently to fallbackLn.
	probeConn, err := net.DialTimeout("tcp4", lnB.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer probeConn.Close()
	_ = probeConn.SetDeadline(time.Now().Add(5 * time.Second))
	var fakeRand, fakeKey [32]byte
	_, _ = rand.Read(fakeRand[:])
	_, _ = rand.Read(fakeKey[:])
	probeCH, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:             "swcdn.apple.com",
		ALPN:            []string{"h2"},
		Random:          fakeRand,
		LegacySessionID: fakeRand[:],
		KeyShareX25519:  fakeKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := append([]byte{veil.TLSRecordHandshake, 0x03, 0x01, byte(len(probeCH) >> 8), byte(len(probeCH))}, probeCH...)
	if _, err := probeConn.Write(rec); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(probeConn)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp) != mockBanner {
		t.Fatalf("fallback probe got %q, want %q", string(resp), mockBanner)
	}
}

func TestVTLSManagerNonPQSNIRecordsX25519HandshakeMetric(t *testing.T) {
	now := time.Now().UTC()
	const netID uint8 = 77
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	lnA, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	lnB, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()

	addrA := lnA.Addr().(*net.TCPAddr)
	addrB := lnB.Addr().(*net.TCPAddr)
	localA := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrA.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sni", Value: "dns.quad9.net"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	localB := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VTLS",
		Cost:      4,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrB.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "sni", Value: "dns.quad9.net"},
			{Key: "v", Value: "2"},
		},
	}}, now)

	peersA := newTransportTestPeers()
	peersB := newTransportTestPeers()
	if err := peersA.AdmitRouterInfo(localB.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if err := peersB.AdmitRouterInfo(localA.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}

	metricsA := observability.NewRegistry()
	metricsB := observability.NewRegistry()
	mgrA, err := NewVTLSManager(VTLSManagerConfig{
		Peers:         peersA,
		Metrics:       metricsA,
		StaticPrivate: keyA.Bytes(),
		NetworkID:     netID,
		AllowedSNIs:   []string{"dns.quad9.net"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewVTLSManager(VTLSManagerConfig{
		Peers:         peersB,
		Metrics:       metricsB,
		StaticPrivate: keyB.Bytes(),
		NetworkID:     netID,
		AllowedSNIs:   []string{"dns.quad9.net"},
	})
	if err != nil {
		t.Fatal(err)
	}

	gotAtB := make(chan foundation.I2NPMessage, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := mgrA.Start(ctx, TransportBindings{
		VTLS:       lnA,
		LocalInfo:  localA,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()
	if err := mgrB.Start(ctx, TransportBindings{
		VTLS:       lnB,
		LocalInfo:  localB,
		Clock:      WallClock{},
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error { gotAtB <- msg; return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("VTLS EnsureSession A->B (dns.quad9.net): %v", err)
	}
	if err := mgrA.Send(ctx, localB.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 303, Expiration: uint64(time.Now().Add(time.Minute).UnixMilli())},
		Payload: []byte("quad9-x25519"),
	}); err != nil {
		t.Fatalf("VTLS Send A->B: %v", err)
	}
	select {
	case <-gotAtB:
	case <-ctx.Done():
		t.Fatal("timed out waiting for VTLS message at B")
	}

	snapA := metricsA.Snapshot().Transport
	snapB := metricsB.Snapshot().Transport
	if snapA.VTLSHandshakeX25519 != 1 || snapA.VTLSHandshakeX25519MLKEM768 != 0 {
		t.Fatalf("mgrA metrics = (x25519=%d pq=%d), want (1, 0)", snapA.VTLSHandshakeX25519, snapA.VTLSHandshakeX25519MLKEM768)
	}
	if snapB.VTLSHandshakeX25519 != 1 || snapB.VTLSHandshakeX25519MLKEM768 != 0 {
		t.Fatalf("mgrB metrics = (x25519=%d pq=%d), want (1, 0)", snapB.VTLSHandshakeX25519, snapB.VTLSHandshakeX25519MLKEM768)
	}
}

type dropOnceShortHeaderUDPSocket struct {
	UDPSocket
	dropped atomic.Bool
}

func (d *dropOnceShortHeaderUDPSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	// Drop the very first 1-RTT Short Header data packet (bit 7 == 0) to verify RTO retransmission.
	if len(b) > 20 && b[0]&0x80 == 0 && !d.dropped.Swap(true) {
		return len(b), nil
	}
	return d.UDPSocket.WriteToUDPAddrPort(b, addr)
}

func TestVQUICManagerFragmentedI2NPLossRecoveryAndFallback(t *testing.T) {
	now := time.Now().UTC()
	const netID uint8 = 77
	shortID, err := veil.ParseShortID("aabbccddeeff0011")
	if err != nil {
		t.Fatal(err)
	}
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	sockA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()
	sockB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()

	// Mock fallback HTTP/3 UDP target for unauthenticated probes to B.
	fallbackUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	const mockH3Resp = "mock-http3-server-initial"
	fallbackDone := make(chan struct{})
	go func() {
		defer close(fallbackDone)
		buf := make([]byte, 2048)
		n, remote, readErr := fallbackUDP.ReadFromUDP(buf)
		if readErr == nil && n >= dataplanevquic.MinInitialBytes {
			_, _ = fallbackUDP.WriteToUDP([]byte(mockH3Resp), remote)
		}
	}()
	t.Cleanup(func() {
		_ = fallbackUDP.Close()
		<-fallbackDone
	})

	addrA := sockA.LocalAddr().(*net.UDPAddr)
	addrB := sockB.LocalAddr().(*net.UDPAddr)
	localA := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrA.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com,www.kernel.org"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	localB := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrB.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com,www.kernel.org"},
			{Key: "v", Value: "2"},
		},
	}}, now)

	peersA := newTransportTestPeers()
	peersB := newTransportTestPeers()
	if err := peersA.AdmitRouterInfo(localB.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if err := peersB.AdmitRouterInfo(localA.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}

	gotAtA := make(chan foundation.I2NPMessage, 4)
	gotAtB := make(chan foundation.I2NPMessage, 4)

	metricsA := observability.NewRegistry()
	metricsB := observability.NewRegistry()
	mgrA, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         peersA,
		Metrics:       metricsA,
		StaticPrivate: keyA.Bytes(),
		ShortID:       shortID,
		NetworkID:     netID,
		AllowedSNIs:   []string{"fonts.gstatic.com", "www.kernel.org"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         peersB,
		Metrics:       metricsB,
		StaticPrivate: keyB.Bytes(),
		ShortID:       shortID,
		NetworkID:     netID,
		AllowedSNIs:   []string{"fonts.gstatic.com", "www.kernel.org"},
		FallbackAddr:  fallbackUDP.LocalAddr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lossyA := &dropOnceShortHeaderUDPSocket{UDPSocket: sockA}
	if err := mgrA.Start(ctx, TransportBindings{
		VQUIC:      lossyA,
		LocalInfo:  localA,
		Clock:      WallClock{},
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error { gotAtA <- msg; return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()

	if err := mgrB.Start(ctx, TransportBindings{
		VQUIC:      sockB,
		LocalInfo:  localB,
		Clock:      WallClock{},
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error { gotAtB <- msg; return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("VQUIC EnsureSession A->B: %v", err)
	}
	snapA := metricsA.Snapshot().Transport
	snapB := metricsB.Snapshot().Transport
	if snapA.VQUICHandshakeX25519MLKEM768 != 1 || snapA.VQUICHandshakeX25519 != 0 {
		t.Fatalf("mgrA VQUIC handshake metrics = (pq=%d, x25519=%d), want (1, 0)", snapA.VQUICHandshakeX25519MLKEM768, snapA.VQUICHandshakeX25519)
	}
	if snapB.VQUICHandshakeX25519MLKEM768 != 1 || snapB.VQUICHandshakeX25519 != 0 {
		t.Fatalf("mgrB VQUIC handshake metrics = (pq=%d, x25519=%d), want (1, 0)", snapB.VQUICHandshakeX25519MLKEM768, snapB.VQUICHandshakeX25519)
	}
	bigPayload := bytes.Repeat([]byte("vquic-chunked-i2np-"), 800) // ~15.2 KiB -> 14 UDP chunks + 1 dropped & retransmitted
	exp := uint64(time.Now().Add(time.Minute).UnixMilli())
	if err := mgrA.Send(ctx, localB.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 303, Expiration: exp},
		Payload: bigPayload,
	}); err != nil {
		t.Fatalf("VQUIC Send A->B: %v", err)
	}
	select {
	case msg := <-gotAtB:
		if msg.Header.ID != 303 || !bytes.Equal(msg.Payload, bigPayload) {
			t.Fatalf("B received mismatched VQUIC message: id=%d len=%d", msg.Header.ID, len(msg.Payload))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for VQUIC reassembled message at B")
	}
	if !lossyA.dropped.Load() {
		t.Fatal("expected lossy wrapper to drop one 1-RTT packet and verify RTO recovery")
	}

	// Reply B->A over the established VQUIC session.
	replyPayload := []byte("vquic-reply-ok")
	if err := mgrB.Send(ctx, localA.Hash(), foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 404, Expiration: exp},
		Payload: replyPayload,
	}); err != nil {
		t.Fatalf("VQUIC Send B->A: %v", err)
	}
	select {
	case msg := <-gotAtA:
		if msg.Header.ID != 404 || !bytes.Equal(msg.Payload, replyPayload) {
			t.Fatalf("A received mismatched VQUIC reply: id=%d payload=%q", msg.Header.ID, string(msg.Payload))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for VQUIC reply at A")
	}

	// Unauthenticated QUIC Initial probe sent to B -> relayed via UDP fallback proxy to fallbackUDP!
	probeSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer probeSock.Close()
	_ = probeSock.SetDeadline(time.Now().Add(5 * time.Second))
	var probeDCID, probeSCID [dataplanevquic.ConnIDLen]byte
	var probeRand, probeKey [32]byte
	_, _ = rand.Read(probeDCID[:])
	_, _ = rand.Read(probeSCID[:])
	_, _ = rand.Read(probeRand[:])
	_, _ = rand.Read(probeKey[:])
	probeCH, err := veil.BuildClientHello(veil.ClientHelloParams{
		SNI:            "fonts.gstatic.com",
		ALPN:           []string{"h3"},
		Random:         probeRand,
		KeyShareX25519: probeKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	cInit, _, err := dataplanevquic.DeriveInitialCiphers(probeDCID[:])
	if err != nil {
		t.Fatal(err)
	}
	defer cInit.Wipe()
	probeInitial, err := dataplanevquic.BuildLongHeaderPacket(
		dataplanevquic.PacketTypeInitial,
		probeDCID[:],
		probeSCID[:],
		nil,
		0,
		dataplanevquic.AppendCryptoFrame(nil, 0, probeCH),
		cInit,
		dataplanevquic.MinInitialBytes,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probeSock.WriteToUDP(probeInitial, addrB); err != nil {
		t.Fatal(err)
	}
	respBuf := make([]byte, 512)
	n, _, err := probeSock.ReadFromUDP(respBuf)
	if err != nil {
		t.Fatalf("reading VQUIC fallback response: %v", err)
	}
	if string(respBuf[:n]) != mockH3Resp {
		t.Fatalf("VQUIC fallback probe got %q, want %q", string(respBuf[:n]), mockH3Resp)
	}
}

func TestDefaultPinnedFallbackSkipsDeprecatedSlots(t *testing.T) {
	var slots veil.SNISlotBitset
	slots.Set(1) // oscdn.apple.com (deprecated in v2)
	slots.Set(2) // mesu.apple.com (active in v2)
	policy := veil.SNIServerPolicy{
		DBVersion: veil.SNIDBVersion,
		Slots:     slots,
	}
	if got := defaultPinnedFallback(policy, veil.TransportVTLS); got != "mesu.apple.com:443" {
		t.Fatalf("defaultPinnedFallback(v2 slots {1,2}) = %q, want mesu.apple.com:443", got)
	}
	customPolicy := veil.SNIServerPolicy{
		DBVersion:  veil.SNIDBVersion,
		CustomSNIs: []string{"oscdn.apple.com", "mesu.apple.com"},
	}
	if got := defaultPinnedFallback(customPolicy, veil.TransportVTLS); got != "mesu.apple.com:443" {
		t.Fatalf("defaultPinnedFallback(v2 custom {oscdn,mesu}) = %q, want mesu.apple.com:443", got)
	}
}

func TestVQUICActiveProbeFallbackFollowUpPacketsDirectAndSharedPortMux(t *testing.T) {
	runCase := func(t *testing.T, useSharedMux bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		// Mock external HTTP/3 origin using a non-8B (12-byte) CDN SCID so
		// follow-up Handshake, small Initial ACK, and 1-RTT Short Header packets
		// cannot match VQUIC's 8-byte SCID table.
		cdnSCID := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
		fallbackConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer fallbackConn.Close()

		var upstreamPackets atomic.Int32
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, readErr := fallbackConn.ReadFromUDP(buf)
				if readErr != nil {
					return
				}
				idx := upstreamPackets.Add(1)
				reply := append([]byte("h3-reply-"+strconv.Itoa(int(idx))+"-len="+strconv.Itoa(n)+"-"), cdnSCID...)
				_, _ = fallbackConn.WriteToUDP(reply, from)
			}
		}()

		priv, err := veil.GenerateX25519Key()
		if err != nil {
			t.Fatal(err)
		}
		mgr, err := NewVQUICManager(VQUICManagerConfig{
			StaticPrivate: priv.Bytes(),
			NetworkID:     105,
			FallbackAddr:  fallbackConn.LocalAddr().String(),
		})
		if err != nil {
			t.Fatal(err)
		}

		var vquicSock UDPSocket
		var ssu2Sock UDPSocket
		var targetAddr *net.UDPAddr
		if useSharedMux {
			mux := NewSharedPortMux(nil)
			ep := Endpoint{Network: "udp4", Address: "127.0.0.1:0"}
			ssu2Sock, err = mux.ListenUDPRoute(ctx, UDPPortRoute{
				Endpoint:    ep,
				ShareGroup:  "udp-test",
				Protocol:    UDPProtocolSSU2,
				NetworkID:   2,
				MatchPacket: func([]byte, netip.AddrPort) bool { return false },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer ssu2Sock.Close()
			vquicSock, err = mux.ListenUDPRoute(ctx, UDPPortRoute{
				Endpoint:      ep,
				ShareGroup:    "udp-test",
				Protocol:      UDPProtocolVQUIC,
				NetworkID:     105,
				StaticPrivate: priv.Bytes(),
				Fallback:      true,
			})
			if err != nil {
				t.Fatal(err)
			}
			targetAddr = vquicSock.LocalAddr().(*net.UDPAddr)
		} else {
			raw, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if listenErr != nil {
				t.Fatal(listenErr)
			}
			vquicSock = raw
			targetAddr = raw.LocalAddr().(*net.UDPAddr)
		}

		local := newVeilTestLocal(t, 105, []transportTestAddress{
			{
				Transport: "VQUIC",
				Cost:      3,
				Options: []transportTestOption{
					{Key: "host", Value: "127.0.0.1"},
					{Key: "port", Value: strconv.Itoa(targetAddr.Port)},
					{Key: "pk", Value: foundation.EncodeI2PBase64(priv.PublicKey().Bytes())},
					{Key: "v", Value: "2"},
				},
			},
		}, time.Now().UTC())

		if err := mgr.Start(ctx, TransportBindings{
			VQUIC:      vquicSock,
			LocalInfo:  local,
			Clock:      WallClock{},
			HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
		}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = mgr.Close(); _ = mgr.Wait() }()

		probeSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer probeSock.Close()
		_ = probeSock.SetDeadline(time.Now().Add(5 * time.Second))

		// Build a realistic unauthenticated QUIC v1 Initial probe.
		var probeDCID, probeSCID [dataplanevquic.ConnIDLen]byte
		var probeRand, probeKey [32]byte
		_, _ = rand.Read(probeDCID[:])
		_, _ = rand.Read(probeSCID[:])
		_, _ = rand.Read(probeRand[:])
		_, _ = rand.Read(probeKey[:])
		probeCH, err := veil.BuildClientHello(veil.ClientHelloParams{
			SNI:            "fonts.gstatic.com",
			ALPN:           []string{"h3"},
			Random:         probeRand,
			KeyShareX25519: probeKey,
		})
		if err != nil {
			t.Fatal(err)
		}
		cInit, _, err := dataplanevquic.DeriveInitialCiphers(probeDCID[:])
		if err != nil {
			t.Fatal(err)
		}
		defer cInit.Wipe()
		probeInitial, err := dataplanevquic.BuildLongHeaderPacket(
			dataplanevquic.PacketTypeInitial,
			probeDCID[:], probeSCID[:], nil, 0,
			dataplanevquic.AppendCryptoFrame(nil, 0, probeCH),
			cInit, dataplanevquic.MinInitialBytes,
		)
		if err != nil {
			t.Fatal(err)
		}

		// Build follow-up QUIC v1 Handshake, small Initial ACK, and 1-RTT Short
		// Header packets addressed to the upstream CDN's 12-byte SCID.
		makeLongHeader := func(pktType byte, dcid []byte, bodyLen int) []byte {
			out := make([]byte, 0, 64+bodyLen)
			out = append(out, 0xc0|(pktType<<4)|0x01)
			out = binary.BigEndian.AppendUint32(out, dataplanevquic.QUICVersion1)
			out = append(out, byte(len(dcid)))
			out = append(out, dcid...)
			out = append(out, byte(len(probeSCID)))
			out = append(out, probeSCID[:]...)
			if pktType == dataplanevquic.PacketTypeInitial {
				out = append(out, 0) // token len = 0
			}
			out = append(out, byte(bodyLen))
			out = append(out, bytes.Repeat([]byte{0xaa}, bodyLen)...)
			return out
		}
		handshakePkt := makeLongHeader(dataplanevquic.PacketTypeHandshake, cdnSCID, 48)
		smallInitACK := makeLongHeader(dataplanevquic.PacketTypeInitial, cdnSCID, 24)
		shortHeaderPkt := append([]byte{0x41}, cdnSCID...)
		shortHeaderPkt = append(shortHeaderPkt, bytes.Repeat([]byte{0xbb}, 32)...)

		steps := []struct {
			name string
			pkt  []byte
		}{
			{name: "initial", pkt: probeInitial},
			{name: "handshake-12B-dcid", pkt: handshakePkt},
			{name: "small-initial-ack-12B-dcid", pkt: smallInitACK},
			{name: "short-header-1rtt-12B-dcid", pkt: shortHeaderPkt},
		}
		buf := make([]byte, 512)
		for i, step := range steps {
			if _, err := probeSock.WriteToUDP(step.pkt, targetAddr); err != nil {
				t.Fatalf("step %s write: %v", step.name, err)
			}
			n, _, err := probeSock.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("step %s waiting for relayed fallback reply: %v", step.name, err)
			}
			wantPrefix := "h3-reply-" + strconv.Itoa(i+1) + "-len=" + strconv.Itoa(len(step.pkt)) + "-"
			if !bytes.HasPrefix(buf[:n], []byte(wantPrefix)) {
				t.Fatalf("step %s reply = %q, want prefix %q", step.name, string(buf[:n]), wantPrefix)
			}
		}
	}

	t.Run("direct_vquic_manager", func(t *testing.T) { runCase(t, false) })
	t.Run("shared_port_mux_with_ssu2", func(t *testing.T) { runCase(t, true) })

	// Verify sharedUDPSocket.failRead clears fallbackFlowChecker and rejects late installs.
	sock := &sharedUDPSocket{
		protocol: UDPProtocolVQUIC,
		rx:       make(chan sharedUDPPacket, 1),
		closeCh:  make(chan struct{}),
	}
	sock.setFallbackFlowChecker(func(netip.AddrPort) bool { return true })
	if sock.fallbackFlowChecker.Load() == nil {
		t.Fatal("setFallbackFlowChecker did not install checker on open socket")
	}
	sock.failRead(io.EOF)
	if sock.fallbackFlowChecker.Load() != nil {
		t.Fatal("failRead did not clear fallbackFlowChecker")
	}
	sock.setFallbackFlowChecker(func(netip.AddrPort) bool { return true })
	if sock.fallbackFlowChecker.Load() != nil {
		t.Fatal("setFallbackFlowChecker installed checker on closed socket")
	}
}

type captureClientInitialUDPSocket struct {
	UDPSocket
	mu       sync.Mutex
	captured [][]byte
}

func (c *captureClientInitialUDPSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if len(b) >= dataplanevquic.MinInitialBytes && b[0]&0xc0 == 0xc0 {
		if pktType, ver, _, _, ok := dataplanevquic.PeekLongHeader(b); ok && ver == dataplanevquic.QUICVersion1 && pktType == dataplanevquic.PacketTypeInitial {
			c.mu.Lock()
			if len(c.captured) < 2 {
				c.captured = append(c.captured, append([]byte(nil), b...))
			}
			c.mu.Unlock()
		}
	}
	return c.UDPSocket.WriteToUDPAddrPort(b, addr)
}

// chaosServerFlightUDPSocket intercepts a VQUIC server's outbound 2-datagram PQ
// server flight to exercise:
//  1. Recording the cleartext ServerSCID from the server's first Initial and
//     dropping the first PacketTypeHandshake (forcing client Initial retransmit
//     -> server ErrReplayDetected -> cached flight retransmission).
//  2. Reordering the retransmitted [Initial, Handshake] flight into [Handshake, Initial]
//     preceded by spoofed garbage Initial and Handshake packets.
type chaosServerFlightUDPSocket struct {
	UDPSocket
	mu               sync.Mutex
	droppedFirstHS   bool
	reorderedRetx    bool
	bufferedRetxInit []byte
	serverSCID       [dataplanevquic.ConnIDLen]byte
	hasServerSCID    bool
	spoofSent        bool
	serverAddr       netip.AddrPort
}

func (c *chaosServerFlightUDPSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if len(b) >= 24 && b[0]&0xc0 == 0xc0 {
		if pktType, ver, _, scid, ok := dataplanevquic.PeekLongHeader(b); ok && ver == dataplanevquic.QUICVersion1 {
			c.mu.Lock()
			if pktType == dataplanevquic.PacketTypeInitial && len(scid) == dataplanevquic.ConnIDLen && !c.hasServerSCID {
				copy(c.serverSCID[:], scid)
				c.hasServerSCID = true
			}
			// Phase 1: Drop the very first server Handshake packet so the client must retransmit Initial,
			// AND inject a spoofed PacketTypeHandshake carrying cleartext ServerSCID back to the server
			// to verify handleInboundFinished preserves the pending handshake + retransmit cache!
			if pktType == dataplanevquic.PacketTypeHandshake && !c.droppedFirstHS {
				c.droppedFirstHS = true
				target := c.serverAddr
				srvSCID := c.serverSCID
				sendSpoof := c.hasServerSCID && !c.spoofSent && target.IsValid()
				if sendSpoof {
					c.spoofSent = true
				}
				c.mu.Unlock()
				if sendSpoof {
					spoofedFin := make([]byte, 48)
					spoofedFin[0] = 0xe1 // PacketTypeHandshake, 2-byte PN
					binary.BigEndian.PutUint32(spoofedFin[1:5], dataplanevquic.QUICVersion1)
					spoofedFin[5] = dataplanevquic.ConnIDLen
					copy(spoofedFin[6:6+dataplanevquic.ConnIDLen], srvSCID[:])
					spoofedFin[6+dataplanevquic.ConnIDLen] = 0 // 0-byte SCID
					spoofedFin[7+dataplanevquic.ConnIDLen] = 32
					if spoofConn, dErr := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(target)); dErr == nil {
						_, _ = spoofConn.Write(spoofedFin)
						_ = spoofConn.Close()
					}
				}
				return len(b), nil
			}
			// Phase 2: On the server's cached flight retransmission, hold Initial until Handshake arrives,
			// then inject spoofed garbage and deliver [Handshake, Initial] out of order.
			if c.droppedFirstHS && !c.reorderedRetx {
				if pktType == dataplanevquic.PacketTypeInitial && c.bufferedRetxInit == nil {
					c.bufferedRetxInit = append([]byte(nil), b...)
					c.mu.Unlock()
					return len(b), nil
				}
				if pktType == dataplanevquic.PacketTypeHandshake && c.bufferedRetxInit != nil {
					heldInit := c.bufferedRetxInit
					c.bufferedRetxInit = nil
					c.reorderedRetx = true
					c.mu.Unlock()

					spoofInit := append([]byte(nil), heldInit...)
					spoofInit[len(spoofInit)-1] ^= 0xff
					spoofHS := append([]byte(nil), b...)
					spoofHS[len(spoofHS)-1] ^= 0xff
					_, _ = c.UDPSocket.WriteToUDPAddrPort(spoofInit, addr)
					_, _ = c.UDPSocket.WriteToUDPAddrPort(spoofHS, addr)
					_, _ = c.UDPSocket.WriteToUDPAddrPort(b, addr)
					return c.UDPSocket.WriteToUDPAddrPort(heldInit, addr)
				}
			}
			c.mu.Unlock()
		}
	}
	return c.UDPSocket.WriteToUDPAddrPort(b, addr)
}

func TestVQUICManagerPQReorderLossRetransmitCacheAndNoFallbackLeak(t *testing.T) {
	now := time.Now().UTC()
	const netID uint8 = 77
	shortID, err := veil.ParseShortID("1122334455667788")
	if err != nil {
		t.Fatal(err)
	}
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	sockA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()
	sockB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()

	// Fallback UDP sink counts every datagram leaked to fallback.
	fallbackUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var fallbackRecv atomic.Int32
	fallbackPackets := make(chan []byte, 16)
	fallbackDone := make(chan struct{})
	go func() {
		defer close(fallbackDone)
		buf := make([]byte, 2048)
		for {
			n, _, readErr := fallbackUDP.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			fallbackRecv.Add(1)
			select {
			case fallbackPackets <- append([]byte(nil), buf[:n]...):
			default:
			}
		}
	}()
	t.Cleanup(func() {
		_ = fallbackUDP.Close()
		<-fallbackDone
	})

	addrA := sockA.LocalAddr().(*net.UDPAddr)
	addrB := sockB.LocalAddr().(*net.UDPAddr)
	localA := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrA.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	localB := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrB.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "sid", Value: veil.FormatShortID(shortID)},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)

	peersA := newTransportTestPeers()
	peersB := newTransportTestPeers()
	if err := peersA.AdmitRouterInfo(localB.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if err := peersB.AdmitRouterInfo(localA.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}

	metricsA := observability.NewRegistry()
	metricsB := observability.NewRegistry()
	mgrA, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         peersA,
		Metrics:       metricsA,
		StaticPrivate: keyA.Bytes(),
		ShortID:       shortID,
		NetworkID:     netID,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         peersB,
		Metrics:       metricsB,
		StaticPrivate: keyB.Bytes(),
		ShortID:       shortID,
		NetworkID:     netID,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
		FallbackAddr:  fallbackUDP.LocalAddr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	captureA := &captureClientInitialUDPSocket{UDPSocket: sockA}
	chaosB := &chaosServerFlightUDPSocket{UDPSocket: sockB, serverAddr: addrB.AddrPort()}
	if err := mgrA.Start(ctx, TransportBindings{
		VQUIC:      captureA,
		LocalInfo:  localA,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()
	if err := mgrB.Start(ctx, TransportBindings{
		VQUIC:      chaosB,
		LocalInfo:  localB,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	// 1. Handshake must survive dropped HS[0] + spoofed PacketTypeHandshake with
	// cleartext ServerSCID -> client Initial retransmit -> server ErrReplayDetected
	// cache retransmit -> spoofed + reordered [HS, Initial] delivery!
	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("VQUIC EnsureSession under loss+reorder+spoof chaos: %v", err)
	}
	chaosB.mu.Lock()
	droppedFirst := chaosB.droppedFirstHS
	reordered := chaosB.reorderedRetx
	spoofSent := chaosB.spoofSent
	srvSCID := chaosB.serverSCID
	chaosB.mu.Unlock()
	captureA.mu.Lock()
	captured := append([][]byte(nil), captureA.captured...)
	captureA.mu.Unlock()
	if !droppedFirst || !reordered || !spoofSent || len(captured) != 2 {
		t.Fatalf("chaos assertions failed: droppedFirst=%t reordered=%t spoofSent=%t captured=%d",
			droppedFirst, reordered, spoofSent, len(captured))
	}
	if got := fallbackRecv.Load(); got != 0 {
		t.Fatalf("client Initial retransmit leaked %d packets to external fallback", got)
	}
	snapA := metricsA.Snapshot().Transport
	snapB := metricsB.Snapshot().Transport
	if snapA.VQUICHandshakeX25519MLKEM768 != 1 || snapB.VQUICHandshakeX25519MLKEM768 != 1 {
		t.Fatalf("expected PQ VQUIC handshake metrics = 1 on both peers, got A=%d B=%d",
			snapA.VQUICHandshakeX25519MLKEM768, snapB.VQUICHandshakeX25519MLKEM768)
	}

	// 2. Late duplicate ClientInitials (8 rounds > retransmit cap 6) from the SAME
	// IP:port during the 5s completed stub window must ALL be silently dropped (ZERO
	// fallback leak). Also test cross-IP completedReply reflection resistance.
	for range 8 {
		for _, pkt := range captured {
			if _, err := sockA.WriteToUDPAddrPort(pkt, addrB.AddrPort()); err != nil {
				t.Fatalf("same-source post-completion replay write: %v", err)
			}
		}
	}
	otherSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer otherSock.Close()
	// Cross-IP PacketTypeHandshake carrying cleartext ServerSCID must NOT trigger completedReply reflection.
	reflectProbe := make([]byte, 48)
	reflectProbe[0] = 0xe1
	binary.BigEndian.PutUint32(reflectProbe[1:5], dataplanevquic.QUICVersion1)
	reflectProbe[5] = dataplanevquic.ConnIDLen
	copy(reflectProbe[6:6+dataplanevquic.ConnIDLen], srvSCID[:])
	reflectProbe[6+dataplanevquic.ConnIDLen] = 0
	reflectProbe[7+dataplanevquic.ConnIDLen] = 32
	if _, err := otherSock.WriteToUDPAddrPort(reflectProbe, addrB.AddrPort()); err != nil {
		t.Fatalf("cross-IP reflect probe write: %v", err)
	}

	// 3. Send a distinct Long Header fallback marker strictly AFTER step 2's Long Headers
	// on authQueues[0] (FIFO barrier): receiving the marker at fallbackUDP proves worker 0
	// already processed every same-source replay and cross-IP reflect probe cleanly!
	markerPkt := make([]byte, 32)
	markerPkt[0] = 0xc0 // Long Header with non-QUICv1 version -> immediate fallback on authQueues[0]
	binary.BigEndian.PutUint32(markerPkt[1:5], 0xdeadbeef)
	copy(markerPkt[5:], "FENCE-MARKER-VQUIC")
	fenceSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer fenceSock.Close()
	if _, err := fenceSock.WriteToUDPAddrPort(markerPkt, addrB.AddrPort()); err != nil {
		t.Fatalf("fence write: %v", err)
	}
	select {
	case got := <-fallbackPackets:
		if !bytes.Equal(got, markerPkt) {
			t.Fatalf("fallback received leaked packet before FIFO fence (len=%d)", len(got))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for Long Header FIFO fence at fallback")
	}
	if got := fallbackRecv.Load(); got != 1 {
		t.Fatalf("same-source replays leaked packets to fallback: fallbackRecv=%d, want 1 (fence only)", got)
	}
	// Verify cross-IP reflect probe received zero reflected bytes on otherSock.
	_ = otherSock.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	var reflectBuf [2048]byte
	if n, _, rErr := otherSock.ReadFromUDP(reflectBuf[:]); rErr == nil {
		t.Fatalf("cross-IP completedReply reflected %d bytes to spoofed source", n)
	}

	// 4. Replaying the same captured ClientInitial from a DIFFERENT source endpoint
	// must forward to fallback (preserving active-probing indistinguishability).
	for _, pkt := range captured {
		if _, err := otherSock.WriteToUDPAddrPort(pkt, addrB.AddrPort()); err != nil {
			t.Fatalf("different-source replay write: %v", err)
		}
	}
	select {
	case got := <-fallbackPackets:
		if len(got) != dataplanevquic.ChromeInitialBytes {
			t.Fatalf("different-source replay forwarded len=%d, want %d", len(got), dataplanevquic.ChromeInitialBytes)
		}
	case <-ctx.Done():
		t.Fatal("different-source Initial replay was not forwarded to fallback")
	}
}

func TestVQUICManagerNonPQSNIRecordsX25519HandshakeMetric(t *testing.T) {
	now := time.Now().UTC()
	const netID uint8 = 77
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	sockA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()
	sockB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()

	addrA := sockA.LocalAddr().(*net.UDPAddr)
	addrB := sockB.LocalAddr().(*net.UDPAddr)
	localA := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrA.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sni", Value: "dns.quad9.net"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	localB := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrB.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "sni", Value: "dns.quad9.net"},
			{Key: "v", Value: "2"},
		},
	}}, now)

	peersA := newTransportTestPeers()
	peersB := newTransportTestPeers()
	if err := peersA.AdmitRouterInfo(localB.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if err := peersB.AdmitRouterInfo(localA.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}

	metricsA := observability.NewRegistry()
	metricsB := observability.NewRegistry()
	mgrA, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         peersA,
		Metrics:       metricsA,
		StaticPrivate: keyA.Bytes(),
		NetworkID:     netID,
		AllowedSNIs:   []string{"dns.quad9.net"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         peersB,
		Metrics:       metricsB,
		StaticPrivate: keyB.Bytes(),
		NetworkID:     netID,
		AllowedSNIs:   []string{"dns.quad9.net"},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := mgrA.Start(ctx, TransportBindings{
		VQUIC:      sockA,
		LocalInfo:  localA,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()
	if err := mgrB.Start(ctx, TransportBindings{
		VQUIC:      sockB,
		LocalInfo:  localB,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("VQUIC EnsureSession A->B (dns.quad9.net): %v", err)
	}
	snapA := metricsA.Snapshot().Transport
	snapB := metricsB.Snapshot().Transport
	if snapA.VQUICHandshakeX25519 != 1 || snapA.VQUICHandshakeX25519MLKEM768 != 0 {
		t.Fatalf("mgrA VQUIC metrics = (x25519=%d pq=%d), want (1, 0)", snapA.VQUICHandshakeX25519, snapA.VQUICHandshakeX25519MLKEM768)
	}
	if snapB.VQUICHandshakeX25519 != 1 || snapB.VQUICHandshakeX25519MLKEM768 != 0 {
		t.Fatalf("mgrB VQUIC metrics = (x25519=%d pq=%d), want (1, 0)", snapB.VQUICHandshakeX25519, snapB.VQUICHandshakeX25519MLKEM768)
	}
}

type staleShortHeaderUDPSocket struct {
	UDPSocket
	mu                   sync.Mutex
	injectedPreFinished  int
	injectedPostFinished int
	droppedFirstReply    bool
}

func (s *staleShortHeaderUDPSocket) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if len(b) > 0 {
		if b[0]&0x80 != 0 {
			if pktType, ver, _, _, ok := dataplanevquic.PeekLongHeader(b); ok && ver == dataplanevquic.QUICVersion1 && pktType == dataplanevquic.PacketTypeInitial {
				s.mu.Lock()
				shouldInject := s.injectedPreFinished == 0
				if shouldInject {
					s.injectedPreFinished = 4
				}
				s.mu.Unlock()
				if shouldInject {
					for i := range 4 {
						stale := make([]byte, 64)
						stale[0] = 0x41 // Short Header, fixed bit set
						stale[1] = byte(i + 1)
						stale[len(stale)-1] = 0xa5
						_, _ = s.UDPSocket.WriteToUDPAddrPort(stale, addr)
					}
				}
			}
		} else {
			s.mu.Lock()
			shouldInject := s.injectedPostFinished == 0
			if shouldInject {
				s.injectedPostFinished = 4
			}
			dropFirst := !s.droppedFirstReply
			if dropFirst {
				s.droppedFirstReply = true
			}
			s.mu.Unlock()
			if shouldInject {
				for i := range 4 {
					stale := make([]byte, 64)
					stale[0] = 0x41 // Short Header, fixed bit set (undecryptable 1-RTT)
					stale[1] = byte(0x80 + i)
					stale[len(stale)-1] = 0x5a
					_, _ = s.UDPSocket.WriteToUDPAddrPort(stale, addr)
				}
			}
			if dropFirst {
				// Drop the first server 1-RTT reply so awaitServerReply must
				// retransmit ClientFinished and recover via completedReply.
				return len(b), nil
			}
		}
	}
	return s.UDPSocket.WriteToUDPAddrPort(b, addr)
}

func TestVQUICZeroCIDIgnoresStaleShortHeaderPacketsDuringHandshake(t *testing.T) {
	now := time.Now().UTC()
	const netID uint8 = 77
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	sockA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()
	sockB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()

	addrA := sockA.LocalAddr().(*net.UDPAddr)
	addrB := sockB.LocalAddr().(*net.UDPAddr)
	localA := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrA.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	localB := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrB.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)

	peersA := newTransportTestPeers()
	peersB := newTransportTestPeers()
	if err := peersA.AdmitRouterInfo(localB.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if err := peersB.AdmitRouterInfo(localA.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}

	mgrA, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         peersA,
		StaticPrivate: keyA.Bytes(),
		NetworkID:     netID,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         peersB,
		StaticPrivate: keyB.Bytes(),
		NetworkID:     netID,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	staleSockB := &staleShortHeaderUDPSocket{UDPSocket: sockB}
	if err := mgrA.Start(ctx, TransportBindings{
		VQUIC:      sockA,
		LocalInfo:  localA,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()
	if err := mgrB.Start(ctx, TransportBindings{
		VQUIC:      staleSockB,
		LocalInfo:  localB,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	if err := mgrA.EnsureSession(ctx, localB.Hash()); err != nil {
		t.Fatalf("VQUIC EnsureSession failed when stale 1-RTT Short Header packets arrived: %v", err)
	}
	sess := mgrA.session(localB.Hash())
	if sess == nil || !sess.zeroLocalCID {
		t.Fatalf("expected installed zero-CID session on mgrA, got sess=%v zeroLocalCID=%t", sess != nil, sess != nil && sess.zeroLocalCID)
	}
	staleSockB.mu.Lock()
	pre := staleSockB.injectedPreFinished
	post := staleSockB.injectedPostFinished
	dropped := staleSockB.droppedFirstReply
	staleSockB.mu.Unlock()
	if pre != 4 || post != 4 || !dropped {
		t.Fatalf("stale packet injections = (pre=%d post=%d droppedFirstReply=%t), want (4, 4, true)", pre, post, dropped)
	}
}

type nonComparableTestError []string

func (e nonComparableTestError) Error() string { return "non-comparable slice error" }

func TestVQUICAwaitServerReplyEdgeCases(t *testing.T) {
	priv, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         newTransportTestPeers(),
		StaticPrivate: priv.Bytes(),
		NetworkID:     77,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.runtimeState.Store(&vquicRuntimeState{
		ctx:      t.Context(),
		conn:     sock,
		bindings: TransportBindings{VQUIC: sock, Clock: WallClock{}},
	})
	remote := sock.LocalAddr().(*net.UDPAddr).AddrPort()
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	serverSend, err := dataplanevquic.NewPacketCipher(veil.CipherSuiteAES128GCM, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSend.Wipe()
	clientRecv, err := dataplanevquic.NewPacketCipher(veil.CipherSuiteAES128GCM, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	defer clientRecv.Wipe()

	t.Run("ignores_non_routerinfo_1rtt_and_pre_drained_packets", func(t *testing.T) {
		ch := make(chan []byte, 4)
		// Fill pre-send buffer with undecryptable stale packets.
		for range cap(ch) {
			stale := make([]byte, 48)
			stale[0] = 0x41
			ch <- stale
		}
		// Seal a valid 1-RTT ACK-only packet (PN=1, no RouterInfo) and a real reply (PN=0, with RouterInfo).
		ackPayload := dataplanevquic.AppendACKSingle(nil, 0, 0)
		pingPkt, err := dataplanevquic.BuildShortHeaderPacketSliceTo(make([]byte, 0, 128), nil, 1, 2, false, ackPayload, serverSend)
		if err != nil {
			t.Fatal(err)
		}
		wantRI := []byte("router-info-payload")
		riPayload := dataplanevquic.AppendRouterInfoFrame(nil, wantRI)
		riPkt, err := dataplanevquic.BuildShortHeaderPacketSliceTo(make([]byte, 0, 128), nil, 0, 2, false, riPayload, serverSend)
		if err != nil {
			t.Fatal(err)
		}

		go func() {
			// Wait until awaitServerReply finishes pre-drain and transmits clientFin.
			var rxBuf [64]byte
			_, _, _ = sock.ReadFromUDPAddrPort(rxBuf[:])
			bad := make([]byte, 48)
			bad[0] = 0x41
			ch <- bad
			ch <- pingPkt
			ch <- riPkt
		}()

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		reply, err := mgr.awaitServerReply(ctx, remote, []byte{0xe1, 0, 0, 0, 1}, ch, 0, clientRecv)
		if err != nil {
			t.Fatalf("awaitServerReply: %v", err)
		}
		if reply.pn != 0 || !bytes.Equal(reply.routerInfo, wantRI) {
			t.Fatalf("awaitServerReply = (pn=%d ri=%q), want (0, %q)", reply.pn, reply.routerInfo, wantRI)
		}
	})

	t.Run("cancels_on_ctx_done", func(t *testing.T) {
		ch := make(chan []byte, 4)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := mgr.awaitServerReply(ctx, remote, []byte{0xe1, 0, 0, 0, 1}, ch, 0, clientRecv); !errors.Is(err, context.Canceled) {
			t.Fatalf("awaitServerReply(canceled) = %v, want context.Canceled", err)
		}
	})

	t.Run("bounds_undecryptable_recv_events", func(t *testing.T) {
		ch := make(chan []byte, 16)
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			for {
				bad := make([]byte, 48)
				bad[0] = 0x41
				select {
				case ch <- bad:
				case <-stop:
					return
				}
			}
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if _, err := mgr.awaitServerReply(ctx, remote, []byte{0xe1, 0, 0, 0, 1}, ch, 0, clientRecv); !errors.Is(err, ErrVQUICPeer) {
			t.Fatalf("awaitServerReply(flood) = %v, want ErrVQUICPeer", err)
		}
	})
}

func TestVQUICEnsureSessionWrapsFailureAsSingleClassifiedError(t *testing.T) {
	now := time.Now().UTC()
	const netID uint8 = 77
	keyA, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	wrongKeyB, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	sockA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()
	sockB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()

	addrA := sockA.LocalAddr().(*net.UDPAddr)
	addrB := sockB.LocalAddr().(*net.UDPAddr)
	localA := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrA.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyA.PublicKey().Bytes())},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	localB := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrB.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(keyB.PublicKey().Bytes())},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	// Give peer A a RouterInfo pointing to addrB with wrongKeyB so handshake authentication fails.
	staleB := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(addrB.Port)},
			{Key: "pk", Value: foundation.EncodeI2PBase64(wrongKeyB.PublicKey().Bytes())},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)

	peersA := newTransportTestPeers()
	if err := peersA.AdmitRouterInfo(staleB.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}
	metricsA := observability.NewRegistry()
	mgrA, err := NewVQUICManager(VQUICManagerConfig{
		Peers:            peersA,
		Metrics:          metricsA,
		StaticPrivate:    keyA.Bytes(),
		NetworkID:        netID,
		AllowedSNIs:      []string{"fonts.gstatic.com"},
		HandshakeTimeout: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         newTransportTestPeers(),
		StaticPrivate: keyB.Bytes(),
		NetworkID:     netID,
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := mgrA.Start(ctx, TransportBindings{
		VQUIC:      sockA,
		LocalInfo:  localA,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrA.Close(); _ = mgrA.Wait() }()
	if err := mgrB.Start(ctx, TransportBindings{
		VQUIC:      sockB,
		LocalInfo:  localB,
		Clock:      WallClock{},
		HandleI2NP: func(foundation.I2NPMessage, uint64, bool) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgrB.Close(); _ = mgrB.Wait() }()

	hsErr := mgrA.EnsureSession(ctx, staleB.Hash())
	if hsErr == nil {
		t.Fatal("expected VQUIC EnsureSession with mismatched server key to fail")
	}
	if !errors.Is(hsErr, ErrVQUICPeer) {
		t.Fatalf("VQUIC EnsureSession err = %v, want errors.Is(_, ErrVQUICPeer)", hsErr)
	}
	for cause := hsErr; cause != nil; cause = errors.Unwrap(cause) {
		if _, multi := cause.(interface{ Unwrap() []error }); multi {
			t.Fatalf("VQUIC EnsureSession error unexpectedly exposed multi-error chain: %v", hsErr)
		}
	}
	if got := metricsA.Snapshot().Transport.HandshakeFailures; got != 1 {
		t.Fatalf("HandshakeFailures = %d, want 1", got)
	}

	wrapped := wrapTransportError(ErrVQUICPeer, dataplanevquic.ErrDecryptFailed)
	if !errors.Is(wrapped, ErrVQUICPeer) || !errors.Is(wrapped, dataplanevquic.ErrDecryptFailed) {
		t.Fatalf("wrapTransportError did not preserve class and cause: %v", wrapped)
	}
	for cause := wrapped; cause != nil; cause = errors.Unwrap(cause) {
		if _, multi := cause.(interface{ Unwrap() []error }); multi {
			t.Fatalf("wrapTransportError unexpectedly exposed multi-error chain: %v", wrapped)
		}
	}
	// Pointer-backed transportClassifiedError must not panic in errors.Is when
	// wrapping non-comparable value errors (e.g. slice-backed error types).
	nonCompA := wrapTransportError(ErrVQUICPeer, nonComparableTestError{"a"})
	nonCompB := wrapTransportError(ErrVTLSPeer, nonComparableTestError{"b"})
	if errors.Is(nonCompA, nonCompB) {
		t.Fatal("distinct transportClassifiedError values unexpectedly matched")
	}
	if !errors.Is(nonCompA, ErrVQUICPeer) || !errors.Is(nonCompB, ErrVTLSPeer) {
		t.Fatalf("wrapped non-comparable errors lost transport class: %v / %v", nonCompA, nonCompB)
	}
	// Local configuration faults, peer denials, and recovered panics must never
	// be reclassified as retryable peer failures.
	if shouldWrapOutboundTransportError(ErrVQUICManagerConfig, ErrVQUICPeer, ErrVQUICSession, ErrVQUICManagerConfig) {
		t.Fatal("ErrVQUICManagerConfig must not be wrapped in ErrVQUICPeer")
	}
	if shouldWrapOutboundTransportError(ErrVTLSManagerConfig, ErrVTLSPeer, ErrVTLSSession, ErrVTLSManagerConfig) {
		t.Fatal("ErrVTLSManagerConfig must not be wrapped in ErrVTLSPeer")
	}
	if shouldWrapOutboundTransportError(ErrNTCP2ManagerConfig, ErrNTCP2Peer, ErrNTCP2Session, ErrNTCP2ManagerConfig) {
		t.Fatal("ErrNTCP2ManagerConfig must not be wrapped in ErrNTCP2Peer")
	}
	if shouldWrapOutboundTransportError(ErrPeerDenied, ErrVQUICPeer, ErrVQUICSession, ErrVQUICManagerConfig) {
		t.Fatal("ErrPeerDenied must not be wrapped in ErrVQUICPeer")
	}
	if shouldWrapOutboundTransportError(ingress.ErrRecoveredPanic, ErrVQUICPeer, ErrVQUICSession, ErrVQUICManagerConfig) {
		t.Fatal("ingress.ErrRecoveredPanic must not be wrapped in ErrVQUICPeer")
	}
}
