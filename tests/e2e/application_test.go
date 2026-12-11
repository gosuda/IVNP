//go:build e2e

package e2e_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"gosuda.org/ivnp"
	"gosuda.org/ivnp/foundation"
)

func verifyCoreApplicationFeatures(t *testing.T, ctx context.Context, cluster *e2eCluster) {
	t.Helper()

	outboundClient := cluster.outboundClient.router
	appServer := cluster.appServer.router
	appClient := cluster.appClient.router

	// Default {6, 4} PQ server destination on appServer hosting:
	//   - Port 80: HTTP eepsite (/e2e) for ivnpd HTTP & SOCKS5 proxy tests
	//   - Port 7000: Streaming echo server
	//   - Port 7001: Reset test server
	//   - Ports 4001/4002/4003: Datagram1 / Datagram2 / Datagram3
	srvDest, err := appServer.NewDestination(ctx, ivnp.DefaultDestinationConfig())
	if err != nil {
		t.Fatalf("server dest: %v", err)
	}
	var httpSrv *http.Server
	var httpLn, echoLn, resetLn net.Listener
	stopAll := func() {
		if httpSrv != nil {
			_ = httpSrv.Close()
		}
		if httpLn != nil {
			_ = httpLn.Close()
		}
		if echoLn != nil {
			_ = echoLn.Close()
		}
		if resetLn != nil {
			_ = resetLn.Close()
		}
		_ = srvDest.Close()
	}
	// Register on parent cluster so the eepsite stays live for DaemonsEndToEnd and always cleans up on failure.
	cluster.setEepsite(srvDest.B32(), stopAll)

	httpLn, err = srvDest.ListenContext(ctx, ivnp.NetworkNameIVNP, ":80")
	if err != nil {
		t.Fatalf("eepsite listen :80: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(e2eEepsitePath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, e2eEepsiteResponse)
	})
	httpSrv = &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(httpLn) }()

	echoLn, err = srvDest.ListenContext(ctx, ivnp.NetworkNameIVNP, ":7000")
	if err != nil {
		t.Fatalf("echo listen :7000: %v", err)
	}
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	resetLn, err = srvDest.ListenContext(ctx, ivnp.NetworkNameIVNP, ":7001")
	if err != nil {
		t.Fatalf("reset listen :7001: %v", err)
	}
	go func() {
		for {
			c, err := resetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				var b [1]byte
				_, _ = conn.Read(b[:])
				if r, ok := conn.(interface{ Reset() error }); ok {
					_ = r.Reset()
					return
				}
				_ = conn.Close()
			}(c)
		}
	}()

	// 2-hop client destination on appClient.
	cliDest, err := appClient.NewDestination(ctx, ivnp.DefaultDestinationConfig(ivnp.WithHops(2, 2)))
	if err != nil {
		t.Fatalf("2-hop client dest: %v", err)
	}
	defer cliDest.Close()

	verifyMultiHopLargeStream(t, ctx, cliDest, srvDest.B32())
	verifyConcurrentStreams(t, ctx, cliDest, srvDest.B32())
	verifyStreamReset(t, ctx, cliDest, srvDest.B32())
	verifyOutboundOnlyClientStream(t, ctx, outboundClient, srvDest.B32())
	verifyDirectFirstStream(t, ctx, appServer, appClient)
	verifyGarlicMLKEM1024Stream(t, ctx, cliDest, appServer, appClient)
	verifyAllDatagrams(t, ctx, srvDest, cliDest, appServer, appClient)
	verifyEncryptedLeaseSets(t, ctx, appServer, appClient)
}

func verifyMultiHopLargeStream(t *testing.T, ctx context.Context, cliDest *ivnp.Destination, serverB32 string) {
	t.Helper()

	conn, err := cliDest.DialContext(ctx, ivnp.NetworkNameIVNP, net.JoinHostPort(serverB32, "7000"))
	if err != nil {
		t.Fatalf("2-hop dial echo: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))

	info, ok := ivnp.ConnInfo(conn)
	sigKey, sigErr := info.RemoteSigningKey()
	validInfo := ok && info.Network == ivnp.NetworkNameIVNP && sigErr == nil && len(sigKey) > 0
	if !validInfo {
		t.Fatalf("unexpected ConnInfo: %+v ok=%t sigErr=%v", info, ok, sigErr)
	}

	payload := make([]byte, 256*1024)
	_, _ = rand.Read(payload)
	wantSum := sha256.Sum256(payload)

	writeErr := make(chan error, 1)
	go func() {
		_, werr := conn.Write(payload)
		if werr == nil {
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				werr = cw.CloseWrite()
			}
		}
		if werr != nil {
			_ = conn.Close()
		}
		writeErr <- werr
	}()
	got, rerr := io.ReadAll(conn)
	werr := <-writeErr
	if werr != nil || rerr != nil {
		t.Fatalf("256KiB stream werr=%v rerr=%v", werr, rerr)
	}
	if sha256.Sum256(got) != wantSum {
		t.Fatalf("256KiB payload SHA-256 mismatch (got %d bytes)", len(got))
	}
	t.Log("2-hop stream 256 KiB SHA-256 + CloseWrite + ConnInfo: OK")
}

func verifyConcurrentStreams(t *testing.T, ctx context.Context, cliDest *ivnp.Destination, serverB32 string) {
	t.Helper()

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	target := net.JoinHostPort(serverB32, "7000")
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := cliDest.DialContext(ctx, ivnp.NetworkNameIVNP, target)
			if err != nil {
				errCh <- fmt.Errorf("concurrent stream %d dial: %w", idx, err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			msg := fmt.Sprintf("concurrent-stream-%02d-%s", idx, strings.Repeat("x", 1024))
			if _, err := c.Write([]byte(msg)); err != nil {
				errCh <- err
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(c, buf); err != nil {
				errCh <- err
				return
			}
			if string(buf) != msg {
				errCh <- fmt.Errorf("stream %d mismatch", idx)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent stream failed: %v", err)
	}
	t.Log("8 concurrent multi-hop streams: OK")
}

func verifyStreamReset(t *testing.T, ctx context.Context, cliDest *ivnp.Destination, serverB32 string) {
	t.Helper()

	c, err := cliDest.DialContext(ctx, ivnp.NetworkNameIVNP, net.JoinHostPort(serverB32, "7001"))
	if err != nil {
		t.Fatalf("reset dial: %v", err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{'!'})
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 16)
	_, rerr := c.Read(buf)
	if !errors.Is(rerr, ivnp.ErrStreamReset) {
		t.Fatalf("expected ErrStreamReset on reset stream, got %v", rerr)
	}
	t.Logf("Stream Reset() teardown: OK (%v)", rerr)
}

func verifyOutboundOnlyClientStream(t *testing.T, ctx context.Context, outboundClient *ivnp.Router, serverB32 string) {
	t.Helper()

	outDest, err := outboundClient.NewDestination(ctx, ivnp.ClientDestinationConfig())
	if err != nil {
		t.Fatalf("outbound-only client dest: %v", err)
	}
	defer outDest.Close()

	c, err := outDest.DialContext(ctx, ivnp.NetworkNameIVNP, net.JoinHostPort(serverB32, "7000"))
	if err != nil {
		t.Fatalf("outbound-only client dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	const msg = "hello-from-outbound-only-veil-client"
	_, werr := c.Write([]byte(msg))
	buf := make([]byte, len(msg))
	_, rerr := io.ReadFull(c, buf)
	if werr != nil || rerr != nil {
		t.Fatalf("outbound-only client echo io: werr=%v rerr=%v", werr, rerr)
	}
	if string(buf) != msg {
		t.Fatalf("outbound-only client echo mismatch: got=%q want=%q", string(buf), msg)
	}
	t.Log("Outbound-only Veil client (0 listeners) multi-hop stream: OK")
}

func verifyDirectFirstStream(t *testing.T, ctx context.Context, appServer, appClient *ivnp.Router) {
	t.Helper()

	dfSrv, err := appServer.NewDestination(ctx, ivnp.DefaultDestinationConfig(ivnp.WithDirectFirst()))
	if err != nil {
		t.Fatalf("DirectFirst srv dest: %v", err)
	}
	defer dfSrv.Close()
	dfLn, err := dfSrv.ListenContext(ctx, ivnp.NetworkNameIVNP, ":7002")
	if err != nil {
		t.Fatalf("DirectFirst listen: %v", err)
	}
	defer dfLn.Close()
	go func() {
		c, err := dfLn.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()

	dfCli, err := appClient.NewDestination(ctx, ivnp.DefaultDestinationConfig(ivnp.WithDirectFirst()))
	if err != nil {
		t.Fatalf("DirectFirst cli dest: %v", err)
	}
	defer dfCli.Close()
	c, err := dfCli.DialContext(ctx, ivnp.NetworkNameIVNP, net.JoinHostPort(dfSrv.B32(), "7002"))
	if err != nil {
		t.Fatalf("DirectFirst dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	const msg = "direct-first-ok"
	_, _ = c.Write([]byte(msg))
	buf := make([]byte, len(msg))
	_, rerr := io.ReadFull(c, buf)
	info, _ := ivnp.ConnInfo(c)
	if rerr != nil || string(buf) != msg {
		t.Fatalf("DirectFirst echo err=%v got=%q", rerr, string(buf))
	}
	t.Logf("DirectFirst stream: OK (path=%v)", info.Path)
}

func verifyGarlicMLKEM1024Stream(t *testing.T, ctx context.Context, cliDest *ivnp.Destination, appServer, appClient *ivnp.Router) {
	t.Helper()

	// 1. Default IVNP destinations negotiate ML-KEM-1024 (type 7) without explicit override.
	snapCli, _ := appClient.Metrics(ivnp.NetworkNameIVNP)
	snapSrv, _ := appServer.Metrics(ivnp.NetworkNameIVNP)
	if snapCli.Garlic.NewSessionSentMLKEM1024 == 0 || snapSrv.Garlic.NewSessionReceivedMLKEM1024 == 0 {
		t.Fatalf("expected ML-KEM-1024 Garlic counters > 0 on default IVNP destinations: cli=%+v srv=%+v", snapCli.Garlic, snapSrv.Garlic)
	}
	t.Logf("Garlic ML-KEM-1024 default stream + counters: OK (sent1024=%d recv1024=%d)",
		snapCli.Garlic.NewSessionSentMLKEM1024, snapSrv.Garlic.NewSessionReceivedMLKEM1024)

	// 2. Verify backward-compatible ML-KEM-768 negotiation when dialing a peer advertising only {6, 4}.
	ml768Cfg := ivnp.DefaultDestinationConfig()
	ml768Cfg.Policy.CryptoTypes = []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoX25519}
	srv768, err := appServer.NewDestination(ctx, ml768Cfg)
	if err != nil {
		t.Fatalf("MLKEM768 dest: %v", err)
	}
	defer srv768.Close()
	ln768, err := srv768.ListenContext(ctx, ivnp.NetworkNameIVNP, ":7003")
	if err != nil {
		t.Fatalf("MLKEM768 listen: %v", err)
	}
	acceptDone := make(chan struct{})
	defer func() {
		_ = ln768.Close()
		<-acceptDone
	}()
	go func() {
		defer close(acceptDone)
		c, err := ln768.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()

	beforeCli768, _ := appClient.Metrics(ivnp.NetworkNameIVNP)
	beforeSrv768, _ := appServer.Metrics(ivnp.NetworkNameIVNP)
	c, err := cliDest.DialContext(ctx, ivnp.NetworkNameIVNP, net.JoinHostPort(srv768.B32(), "7003"))
	if err != nil {
		t.Fatalf("dial MLKEM768 dest: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	const msg = "garlic-mlkem768-compat-ok"
	_, _ = c.Write([]byte(msg))
	buf := make([]byte, len(msg))
	_, rerr := io.ReadFull(c, buf)
	if rerr != nil || string(buf) != msg {
		t.Fatalf("MLKEM768 echo err=%v got=%q", rerr, string(buf))
	}
	afterCli768, _ := appClient.Metrics(ivnp.NetworkNameIVNP)
	afterSrv768, _ := appServer.Metrics(ivnp.NetworkNameIVNP)
	if afterCli768.Garlic.NewSessionSentMLKEM768 <= beforeCli768.Garlic.NewSessionSentMLKEM768 ||
		afterSrv768.Garlic.NewSessionReceivedMLKEM768 <= beforeSrv768.Garlic.NewSessionReceivedMLKEM768 {
		t.Fatalf("expected ML-KEM-768 Garlic counters to increment: cli=%+v srv=%+v", afterCli768.Garlic, afterSrv768.Garlic)
	}
	t.Logf("Garlic ML-KEM-768 ({6,4} peer compat) stream + counters: OK (sent768=%d recv768=%d)",
		afterCli768.Garlic.NewSessionSentMLKEM768, afterSrv768.Garlic.NewSessionReceivedMLKEM768)
}

func verifyAllDatagrams(t *testing.T, ctx context.Context, srvDest, cliDest *ivnp.Destination, appServer, appClient *ivnp.Router) {
	t.Helper()

	// Datagram1 & Datagram2 (authenticated PacketConn).
	for _, tc := range []struct {
		proto string
		port  uint16
	}{
		{"ivnp_net-datagram1", 4001},
		{"ivnp_net-datagram2", 4002},
	} {
		sp, err := srvDest.ListenPacketContext(ctx, tc.proto, fmt.Sprintf(":%d", tc.port))
		if err != nil {
			t.Fatalf("%s server listen: %v", tc.proto, err)
		}
		defer sp.Close()
		cp, err := cliDest.ListenPacketContext(ctx, tc.proto, fmt.Sprintf(":%d", tc.port+100))
		if err != nil {
			t.Fatalf("%s client listen: %v", tc.proto, err)
		}
		defer cp.Close()

		done := make(chan error, 1)
		go func() {
			_ = sp.SetReadDeadline(time.Now().Add(20 * time.Second))
			buf := make([]byte, 2048)
			n, from, err := sp.ReadFrom(buf)
			if err != nil {
				done <- err
				return
			}
			_, werr := sp.WriteTo(buf[:n], from)
			done <- werr
		}()

		msg := "dg-echo-" + tc.proto
		target := ivnp.Addr{Hash: srvDest.Hash(), Port: tc.port}
		_ = cp.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := cp.WriteToAddr([]byte(msg), target); err != nil {
			t.Fatalf("%s write: %v", tc.proto, err)
		}
		reply := make([]byte, 2048)
		n, _, err := cp.ReadFrom(reply)
		if err != nil {
			t.Fatalf("%s read: %v", tc.proto, err)
		}
		if err := <-done; err != nil {
			t.Fatalf("%s server err: %v", tc.proto, err)
		}
		if string(reply[:n]) != msg {
			t.Fatalf("%s mismatch: got %q want %q", tc.proto, string(reply[:n]), msg)
		}
	}

	// Datagram3 (claimed-source UnauthPacketConn).
	{
		sp, err := srvDest.ListenUnauthPacketContext(ctx, "ivnp_net-datagram3", ":4003")
		if err != nil {
			t.Fatalf("dg3 server listen: %v", err)
		}
		defer sp.Close()
		cp, err := cliDest.ListenUnauthPacketContext(ctx, "ivnp_net-datagram3", ":4103")
		if err != nil {
			t.Fatalf("dg3 client listen: %v", err)
		}
		defer cp.Close()

		gotCh := make(chan string, 1)
		errCh := make(chan error, 1)
		go func() {
			_ = sp.SetReadDeadline(time.Now().Add(20 * time.Second))
			buf := make([]byte, 2048)
			n, meta, err := sp.ReadPacket(buf)
			if err != nil {
				errCh <- err
				return
			}
			if !meta.HasClaimedSource || meta.ClaimedSource != cliDest.Hash() {
				errCh <- fmt.Errorf("dg3 claimed source mismatch: has=%t hash=%x", meta.HasClaimedSource, meta.ClaimedSource[:4])
				return
			}
			gotCh <- string(buf[:n])
		}()
		_ = cp.SetWriteDeadline(time.Now().Add(20 * time.Second))
		if _, err := cp.WriteTo([]byte("dg3-hello"), ivnp.Addr{Hash: srvDest.Hash(), Port: 4003}); err != nil {
			t.Fatalf("dg3 write: %v", err)
		}
		select {
		case err := <-errCh:
			t.Fatalf("dg3 server err: %v", err)
		case got := <-gotCh:
			if got != "dg3-hello" {
				t.Fatalf("dg3 got %q want dg3-hello", got)
			}
		}
	}

	// Unbound Raw Datagram on explicit {6, 4} destinations must use classic X25519 NewSession.
	{
		rawCfg := ivnp.DefaultDestinationConfig(ivnp.WithCryptoTypes(ivnp.CryptoMLKEM768X25519, ivnp.CryptoX25519))
		rawSrv, err := appServer.NewDestination(ctx, rawCfg)
		if err != nil {
			t.Fatalf("raw srv dest: %v", err)
		}
		defer rawSrv.Close()
		rawCli, err := appClient.NewDestination(ctx, rawCfg)
		if err != nil {
			t.Fatalf("raw cli dest: %v", err)
		}
		defer rawCli.Close()
		beforeCli, _ := appClient.Metrics(ivnp.NetworkNameIVNP)
		beforeSrv, _ := appServer.Metrics(ivnp.NetworkNameIVNP)

		sp, err := rawSrv.ListenUnauthPacketContext(ctx, "ivnp_net-raw", ":4004")
		if err != nil {
			t.Fatalf("raw server listen: %v", err)
		}
		defer sp.Close()
		cp, err := rawCli.ListenUnauthPacketContext(ctx, "ivnp_net-raw", ":4104")
		if err != nil {
			t.Fatalf("raw client listen: %v", err)
		}
		defer cp.Close()

		gotCh := make(chan string, 1)
		errCh := make(chan error, 1)
		go func() {
			_ = sp.SetReadDeadline(time.Now().Add(20 * time.Second))
			buf := make([]byte, 2048)
			n, _, err := sp.ReadPacket(buf)
			if err != nil {
				errCh <- err
				return
			}
			gotCh <- string(buf[:n])
		}()
		_ = cp.SetWriteDeadline(time.Now().Add(20 * time.Second))
		if _, err := cp.WriteTo([]byte("unbound-raw-x25519"), ivnp.Addr{Hash: rawSrv.Hash(), Port: 4004}); err != nil {
			t.Fatalf("raw write: %v", err)
		}
		select {
		case err := <-errCh:
			t.Fatalf("raw server err: %v", err)
		case got := <-gotCh:
			if got != "unbound-raw-x25519" {
				t.Fatalf("raw got %q want unbound-raw-x25519", got)
			}
		}

		afterCli, _ := appClient.Metrics(ivnp.NetworkNameIVNP)
		afterSrv, _ := appServer.Metrics(ivnp.NetworkNameIVNP)
		cliIncremented := afterCli.Garlic.NewSessionSentX25519 > beforeCli.Garlic.NewSessionSentX25519
		srvIncremented := afterSrv.Garlic.NewSessionReceivedX25519 > beforeSrv.Garlic.NewSessionReceivedX25519
		if !cliIncremented || !srvIncremented {
			t.Fatalf("unbound raw datagram did not use X25519 NewSession: cliDelta=%d srvDelta=%d",
				afterCli.Garlic.NewSessionSentX25519-beforeCli.Garlic.NewSessionSentX25519,
				afterSrv.Garlic.NewSessionReceivedX25519-beforeSrv.Garlic.NewSessionReceivedX25519)
		}
	}

	t.Log("All 4 datagram protocols (Datagram1, Datagram2, Datagram3, Unbound Raw X25519): OK")
}

func verifyEncryptedLeaseSets(t *testing.T, ctx context.Context, appServer, appClient *ivnp.Router) {
	t.Helper()

	// 1. EncryptedLeaseSet2 with DH authorization.
	{
		dhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate DH key: %v", err)
		}
		var privArr, pubArr [32]byte
		copy(privArr[:], dhPriv.Bytes())
		copy(pubArr[:], dhPriv.PublicKey().Bytes())

		encID, err := ivnp.GenerateEncryptedIdentity()
		if err != nil {
			t.Fatalf("generate ELS2-DH identity: %v", err)
		}
		srvDH, err := appServer.NewDestination(ctx, ivnp.DefaultDestinationConfig(
			ivnp.WithIdentity(encID),
			ivnp.WithEncryptedLeaseSetDH(pubArr),
		))
		if err != nil {
			t.Fatalf("ELS2-DH server dest: %v", err)
		}
		defer srvDH.Close()
		ln, err := srvDH.ListenContext(ctx, ivnp.NetworkNameIVNP, ":7101")
		if err != nil {
			t.Fatalf("ELS2-DH listen: %v", err)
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

		rawID, err := foundation.DecodeI2PBase64(srvDH.Destination())
		if err != nil {
			t.Fatalf("decode ELS2-DH dest: %v", err)
		}
		authCfg := ivnp.DefaultDestinationConfig()
		authCfg.RemoteAccess = []ivnp.RemoteLeaseSetAccess{{
			Identity:  rawID,
			Kind:      ivnp.RemoteAuthDH,
			DHPrivate: privArr,
			DHPublic:  pubArr,
		}}
		cliAuth, err := appClient.NewDestination(ctx, authCfg)
		if err != nil {
			t.Fatalf("ELS2-DH auth client: %v", err)
		}
		defer cliAuth.Close()
		c, err := cliAuth.DialContext(ctx, ivnp.NetworkNameIVNP, net.JoinHostPort(srvDH.B32(), "7101"))
		if err != nil {
			t.Fatalf("ELS2-DH authorized dial failed: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		const msg = "els2-dh-secret-ok"
		_, _ = c.Write([]byte(msg))
		buf := make([]byte, len(msg))
		_, rerr := io.ReadFull(c, buf)
		_ = c.Close()
		if rerr != nil || string(buf) != msg {
			t.Fatalf("ELS2-DH echo err=%v got=%q", rerr, string(buf))
		}

		cliUnauth, err := appClient.NewDestination(ctx, ivnp.DefaultDestinationConfig())
		if err != nil {
			t.Fatalf("ELS2-DH unauth client: %v", err)
		}
		defer cliUnauth.Close()
		unauthCtx, cancelUnauth := context.WithTimeout(ctx, 5*time.Second)
		uc, uerr := cliUnauth.DialContext(unauthCtx, ivnp.NetworkNameIVNP, net.JoinHostPort(srvDH.B32(), "7101"))
		cancelUnauth()
		if uerr == nil {
			_ = uc.Close()
			t.Fatal("ELS2-DH unauthorized client unexpectedly connected")
		}
	}

	// 2. EncryptedLeaseSet2 with PSK authorization.
	{
		var psk [32]byte
		_, _ = rand.Read(psk[:])
		encID, err := ivnp.GenerateEncryptedIdentity()
		if err != nil {
			t.Fatalf("generate ELS2-PSK identity: %v", err)
		}
		srvPSK, err := appServer.NewDestination(ctx, ivnp.DefaultDestinationConfig(
			ivnp.WithIdentity(encID),
			ivnp.WithEncryptedLeaseSetPSK(psk),
		))
		if err != nil {
			t.Fatalf("ELS2-PSK server dest: %v", err)
		}
		defer srvPSK.Close()
		ln, err := srvPSK.ListenContext(ctx, ivnp.NetworkNameIVNP, ":7102")
		if err != nil {
			t.Fatalf("ELS2-PSK listen: %v", err)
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

		rawID, err := foundation.DecodeI2PBase64(srvPSK.Destination())
		if err != nil {
			t.Fatalf("decode ELS2-PSK dest: %v", err)
		}
		authCfg := ivnp.DefaultDestinationConfig()
		authCfg.RemoteAccess = []ivnp.RemoteLeaseSetAccess{{
			Identity: rawID,
			Kind:     ivnp.RemoteAuthPSK,
			PSK:      psk,
		}}
		cliAuth, err := appClient.NewDestination(ctx, authCfg)
		if err != nil {
			t.Fatalf("ELS2-PSK auth client: %v", err)
		}
		defer cliAuth.Close()
		c, err := cliAuth.DialContext(ctx, ivnp.NetworkNameIVNP, net.JoinHostPort(srvPSK.B32(), "7102"))
		if err != nil {
			t.Fatalf("ELS2-PSK authorized dial failed: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		const msg = "els2-psk-secret-ok"
		_, _ = c.Write([]byte(msg))
		buf := make([]byte, len(msg))
		_, rerr := io.ReadFull(c, buf)
		_ = c.Close()
		if rerr != nil || string(buf) != msg {
			t.Fatalf("ELS2-PSK echo err=%v got=%q", rerr, string(buf))
		}

		cliUnauth, err := appClient.NewDestination(ctx, ivnp.DefaultDestinationConfig())
		if err != nil {
			t.Fatalf("ELS2-PSK unauth client: %v", err)
		}
		defer cliUnauth.Close()
		unauthCtx, cancelUnauth := context.WithTimeout(ctx, 5*time.Second)
		uc, uerr := cliUnauth.DialContext(unauthCtx, ivnp.NetworkNameIVNP, net.JoinHostPort(srvPSK.B32(), "7102"))
		cancelUnauth()
		if uerr == nil {
			_ = uc.Close()
			t.Fatal("ELS2-PSK unauthorized client unexpectedly connected")
		}
	}

	t.Log("EncryptedLeaseSet2 (DH & PSK authorized + unauthorized rejection): OK")
}
