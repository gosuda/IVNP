//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp"
)

func startMockTCPFallback() (string, *atomic.Int64, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, nil, err
	}
	var hits atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				// Verify we received the raw TLS record starting with 0x16 0x03.
				if n >= 2 && buf[0] == 0x16 && buf[1] == 0x03 {
					_, _ = conn.Write([]byte("MOCK-HTTP2-FALLBACK-OK\r\n"))
					return
				}
				_, _ = conn.Write([]byte("UNEXPECTED-PROBE\r\n"))
			}(c)
		}
	}()
	return ln.Addr().String(), &hits, func() { _ = ln.Close() }, nil
}

func startMockUDPFallback() (string, *atomic.Int64, func(), error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return "", nil, nil, err
	}
	var hits atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			reply := fmt.Sprintf("MOCK-H3-RELAY-OK:hdr=0x%02x:len=%d", buf[0], n)
			_, _ = pc.WriteTo([]byte(reply), addr)
		}
	}()
	return pc.LocalAddr().String(), &hits, func() { _ = pc.Close() }, nil
}

func verifyActiveProbeFallback(t *testing.T, ctx context.Context, cluster *e2eCluster) {
	t.Helper()

	addrs, err := cluster.fallbackRelay.router.ListenAddrs(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("fallback relay ListenAddrs: %v", err)
	}
	var vtlsAddr, vquicAddr netip.AddrPort
	for _, a := range addrs {
		switch a.Transport {
		case ivnp.TransportVTLS:
			vtlsAddr = a.Addr
		case ivnp.TransportVQUIC:
			vquicAddr = a.Addr
		}
	}
	if !vtlsAddr.IsValid() || !vquicAddr.IsValid() {
		t.Fatalf("fallback relay missing VTLS (%v) or VQUIC (%v) listen addr", vtlsAddr, vquicAddr)
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}

	// 1. VTLS TCP active probe (unauthenticated TLS 1.3 ClientHello with SNI=fonts.gstatic.com).
	{
		conn, err := dialer.DialContext(ctx, "tcp", vtlsAddr.String())
		if err != nil {
			t.Fatalf("dial VTLS probe: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		ch := buildUnauthTLSClientHello("fonts.gstatic.com")
		if _, err := conn.Write(ch); err != nil {
			t.Fatalf("write VTLS probe: %v", err)
		}
		resp := make([]byte, 128)
		n, err := conn.Read(resp)
		if err != nil {
			t.Fatalf("read VTLS fallback reply: %v", err)
		}
		got := string(resp[:n])
		if !strings.Contains(got, "MOCK-HTTP2-FALLBACK-OK") {
			t.Fatalf("VTLS fallback reply = %q, want MOCK-HTTP2-FALLBACK-OK", got)
		}
		if cluster.tcpFallbackHits.Load() == 0 {
			t.Fatal("mock TCP fallback server received 0 hits")
		}
		t.Logf("VTLS TCP active probe -> transparently spliced to fallback (%q)", strings.TrimSpace(got))
	}

	// 2. VQUIC UDP active probe: Initial (1200B, random unauth DCID) -> Handshake -> 1-RTT Short Header.
	{
		conn, err := dialer.DialContext(ctx, "udp", vquicAddr.String())
		if err != nil {
			t.Fatalf("dial VQUIC probe: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		var dcid [8]byte
		_, _ = rand.Read(dcid[:])

		pkt1 := make([]byte, 1200)
		pkt1[0] = 0xc3 // Long Header, Initial (0x00)
		binary.BigEndian.PutUint32(pkt1[1:5], 0x00000001)
		pkt1[5] = 8
		copy(pkt1[6:14], dcid[:])
		pkt1[14] = 8
		_, _ = rand.Read(pkt1[15:23])
		pkt1[23] = 0
		pkt1[24] = 0x44
		pkt1[25] = 0x90
		_, _ = rand.Read(pkt1[26:])

		pkt2 := make([]byte, 200)
		pkt2[0] = 0xe3 // Long Header, Handshake (0x02)
		binary.BigEndian.PutUint32(pkt2[1:5], 0x00000001)
		pkt2[5] = 8
		copy(pkt2[6:14], dcid[:])
		pkt2[14] = 0
		_, _ = rand.Read(pkt2[15:])

		pkt3 := make([]byte, 128)
		pkt3[0] = 0x43 // Short Header (Fixed bit = 1)
		copy(pkt3[1:9], dcid[:])
		_, _ = rand.Read(pkt3[9:])

		packets := [][]byte{pkt1, pkt2, pkt3}
		wantHdrs := []byte{0xc3, 0xe3, 0x43}
		replyBuf := make([]byte, 512)
		for idx, pkt := range packets {
			if _, err := conn.Write(pkt); err != nil {
				t.Fatalf("write VQUIC probe pkt %d: %v", idx, err)
			}
			n, err := conn.Read(replyBuf)
			if err != nil {
				t.Fatalf("read VQUIC fallback reply %d: %v", idx, err)
			}
			got := string(replyBuf[:n])
			want := fmt.Sprintf("MOCK-H3-RELAY-OK:hdr=0x%02x:len=%d", wantHdrs[idx], len(pkt))
			if got != want {
				t.Fatalf("VQUIC fallback reply %d = %q, want %q", idx, got, want)
			}
		}
		if cluster.udpFallbackHits.Load() < 3 {
			t.Fatalf("mock UDP fallback server hits = %d, want >= 3", cluster.udpFallbackHits.Load())
		}
		t.Logf("VQUIC UDP active probe -> full 3-packet Initial/Handshake/1-RTT flow relayed (%d hits)", cluster.udpFallbackHits.Load())
	}
}

func buildUnauthTLSClientHello(sni string) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	body.Write(rnd[:])
	body.WriteByte(32) // 32-byte random session ID (fails Veil HMAC auth -> triggers fallback)
	var sid [32]byte
	_, _ = rand.Read(sid[:])
	body.Write(sid[:])
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // TLS_AES_128_GCM_SHA256
	body.Write([]byte{0x01, 0x00})             // null compression

	var exts bytes.Buffer
	var sniExt bytes.Buffer
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sni)+3))
	sniExt.WriteByte(0x00)
	_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sni)))
	sniExt.WriteString(sni)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniExt.Len()))
	exts.Write(sniExt.Bytes())
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04}) // supported_versions: TLS 1.3

	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hl := body.Len()
	hs.Write([]byte{byte(hl >> 16), byte(hl >> 8), byte(hl)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func verifyNonPQVeilHandshakes(t *testing.T, ctx context.Context, cluster *e2eCluster) {
	t.Helper()

	vtlsOnly := cluster.vtlsOnly.router
	vquicOnly := cluster.vquicOnly.router
	quad9Router := cluster.nonPQQuad9.router

	riQuad9, err := quad9Router.ExportLocalRouterInfo(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("export quad9 RI: %v", err)
	}
	if _, err := vtlsOnly.ImportRouterInfo(ctx, ivnp.NetworkNameIVNP, riQuad9); err != nil {
		t.Fatalf("vtls-only import quad9 RI: %v", err)
	}
	if _, err := vquicOnly.ImportRouterInfo(ctx, ivnp.NetworkNameIVNP, riQuad9); err != nil {
		t.Fatalf("vquic-only import quad9 RI: %v", err)
	}

	destQuad9, err := quad9Router.NewDestination(ctx, ivnp.DirectDestinationConfig())
	if err != nil {
		t.Fatalf("quad9 direct dest: %v", err)
	}
	defer destQuad9.Close()

	ln, err := destQuad9.ListenContext(ctx, ivnp.NetworkNameIVNP, ":9024")
	if err != nil {
		t.Fatalf("quad9 listen :9024: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	beforeVTLS, _ := vtlsOnly.Metrics(ivnp.NetworkNameIVNP)
	beforeVQUIC, _ := vquicOnly.Metrics(ivnp.NetworkNameIVNP)

	target := net.JoinHostPort(destQuad9.B32(), "9024")
	for _, tc := range []struct {
		name string
		r    *ivnp.Router
	}{
		{"vtls-only->quad9", vtlsOnly},
		{"vquic-only->quad9", vquicOnly},
	} {
		cd, err := tc.r.NewDestination(ctx, ivnp.DirectDestinationConfig())
		if err != nil {
			t.Fatalf("%s dest: %v", tc.name, err)
		}
		c, err := cd.DialContext(ctx, ivnp.NetworkNameIVNP, target)
		if err != nil {
			_ = cd.Close()
			t.Fatalf("%s dial: %v", tc.name, err)
		}
		msg := "non-pq-check:" + tc.name
		_, werr := c.Write([]byte(msg))
		buf := make([]byte, len(msg))
		_, rerr := io.ReadFull(c, buf)
		_ = c.Close()
		_ = cd.Close()
		if werr != nil || rerr != nil {
			t.Fatalf("%s echo io: werr=%v rerr=%v", tc.name, werr, rerr)
		}
		if string(buf) != msg {
			t.Fatalf("%s echo mismatch: got %q want %q", tc.name, string(buf), msg)
		}
	}

	snapVTLS, _ := vtlsOnly.Metrics(ivnp.NetworkNameIVNP)
	snapVQUIC, _ := vquicOnly.Metrics(ivnp.NetworkNameIVNP)
	snapQuad9, err := quad9Router.Metrics(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("quad9 metrics: %v", err)
	}
	t.Logf("dns.quad9.net relay counters: VTLS(x25519=%d, pq=%d) VQUIC(x25519=%d, pq=%d) | client deltas: VTLS-x25519=+%d VQUIC-x25519=+%d",
		snapQuad9.Transport.VTLSHandshakeX25519, snapQuad9.Transport.VTLSHandshakeX25519MLKEM768,
		snapQuad9.Transport.VQUICHandshakeX25519, snapQuad9.Transport.VQUICHandshakeX25519MLKEM768,
		snapVTLS.Transport.VTLSHandshakeX25519-beforeVTLS.Transport.VTLSHandshakeX25519,
		snapVQUIC.Transport.VQUICHandshakeX25519-beforeVQUIC.Transport.VQUICHandshakeX25519)

	if snapQuad9.Transport.VTLSHandshakeX25519 == 0 {
		t.Fatal("expected VTLS X25519 handshake on dns.quad9.net relay, got 0")
	}
	if snapQuad9.Transport.VQUICHandshakeX25519 == 0 {
		t.Fatal("expected VQUIC X25519 handshake on dns.quad9.net relay, got 0")
	}
	if snapVTLS.Transport.VTLSHandshakeX25519 == 0 {
		t.Fatalf("expected VTLS-only client to record X25519 handshake with dns.quad9.net (before=%d after=%d)",
			beforeVTLS.Transport.VTLSHandshakeX25519, snapVTLS.Transport.VTLSHandshakeX25519)
	}
	if snapVQUIC.Transport.VQUICHandshakeX25519 == 0 {
		t.Fatalf("expected VQUIC-only client to record X25519 handshake with dns.quad9.net (before=%d after=%d)",
			beforeVQUIC.Transport.VQUICHandshakeX25519, snapVQUIC.Transport.VQUICHandshakeX25519)
	}
}
