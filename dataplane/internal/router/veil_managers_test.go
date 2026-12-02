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
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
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
				{Key: "v", Value: "1"},
			},
		},
		{
			Transport: "VQUIC",
			Cost:      3,
			Options: []transportTestOption{
				{Key: "host", Value: "127.0.0.1"},
				{Key: "port", Value: "443"},
				{Key: "pk", Value: foundation.EncodeI2PBase64(priv.PublicKey().Bytes())},
				{Key: "v", Value: "1"},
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
			{Key: "v", Value: "1"},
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
			{Key: "v", Value: "1"},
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

	mgrA, err := NewVTLSManager(VTLSManagerConfig{
		Peers:         peersA,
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
			{Key: "v", Value: "1"},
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
			{Key: "v", Value: "1"},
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

	mgrA, err := NewVQUICManager(VQUICManagerConfig{
		Peers:         peersA,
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
