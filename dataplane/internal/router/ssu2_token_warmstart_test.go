package router

import (
	"context"
	"net"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

func TestSSU2TokenExportImportEnablesWarmRestartReconnect(t *testing.T) {
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	serverLocal, serverStatic, serverIntro := newSSU2TestLocal(t, serverConn.LocalAddr().String())
	serverPeers := newTransportTestPeers()
	serverMgr, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:        2,
		Peers:            serverPeers,
		StaticPrivate:    serverStatic,
		IntroKey:         serverIntro,
		HandshakeTimeout: 5 * time.Second,
		IdleTimeout:      30 * time.Second,
	})
	if err != nil {
		_ = serverConn.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := serverMgr.Start(ctx, TransportBindings{
		SSU2:      serverConn,
		LocalInfo: serverLocal,
		Clock:     WallClock{},
		HandleI2NPContext: func(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage, _ uint64, _ bool) error {
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = serverMgr.Close()
		_ = serverMgr.Wait()
	})

	// Cold client #1 connects and receives NewToken from server.
	clientLocal, clientStatic, clientIntro := newSSU2TestLocal(t, "127.0.0.1:1")
	clientPeers := newTransportTestPeers()
	if err := clientPeers.AdmitRouterInfo(serverLocal.Snapshot(), uint64(time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	sock1, err := NewConnectedUDPSocket(ConnectedUDPSocketConfig{MaxPeers: 4})
	if err != nil {
		t.Fatal(err)
	}
	mgr1, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:        2,
		Peers:            clientPeers,
		StaticPrivate:    clientStatic,
		IntroKey:         clientIntro,
		HandshakeTimeout: 5 * time.Second,
		IdleTimeout:      30 * time.Second,
		OutboundOnly:     true,
	})
	if err != nil {
		_ = sock1.Close()
		t.Fatal(err)
	}
	if err := mgr1.Start(ctx, TransportBindings{
		SSU2:      sock1,
		LocalInfo: clientLocal,
		Clock:     WallClock{},
		HandleI2NPContext: func(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage, _ uint64, _ bool) error {
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr1.EnsureSession(ctx, serverLocal.Hash()); err != nil {
		t.Fatalf("cold EnsureSession: %v", err)
	}

	var exported []SSU2TokenSnapshot
	waitForCondition(t, 2*time.Second, func() bool {
		exported = mgr1.ExportTokens(time.Now())
		return len(exported) == 1
	}, "client did not receive SSU2 NewToken from server")

	if exported[0].Peer != serverLocal.Hash() || exported[0].Token == 0 || exported[0].DestinationID == 0 {
		t.Fatalf("unexpected exported token: %+v", exported[0])
	}
	_ = mgr1.Close()
	_ = mgr1.Wait()

	// Warm client #2 restores exported token before Start and reconnects using cached token.
	sock2, err := NewConnectedUDPSocket(ConnectedUDPSocketConfig{MaxPeers: 4})
	if err != nil {
		t.Fatal(err)
	}
	mgr2, err := NewSSU2Manager(SSU2ManagerConfig{
		NetworkID:        2,
		Peers:            clientPeers,
		StaticPrivate:    clientStatic,
		IntroKey:         clientIntro,
		HandshakeTimeout: 5 * time.Second,
		IdleTimeout:      30 * time.Second,
		OutboundOnly:     true,
	})
	if err != nil {
		_ = sock2.Close()
		t.Fatal(err)
	}
	if admitted := mgr2.ImportTokens(exported, time.Now()); admitted != 1 {
		t.Fatalf("ImportTokens admitted = %d, want 1", admitted)
	}
	if err := mgr2.Start(ctx, TransportBindings{
		SSU2:      sock2,
		LocalInfo: clientLocal,
		Clock:     WallClock{},
		HandleI2NPContext: func(_ context.Context, _ foundation.Hash, _ foundation.I2NPMessage, _ uint64, _ bool) error {
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = mgr2.Close()
		_ = mgr2.Wait()
	})

	// Drop the server's previous session to force a fresh handshake from client #2.
	serverMgr.DropSession(clientLocal.Hash())

	if err := mgr2.EnsureSession(ctx, serverLocal.Hash()); err != nil {
		t.Fatalf("warm EnsureSession with imported SSU2 token: %v", err)
	}
	if !mgr2.HasSession(serverLocal.Hash()) {
		t.Fatal("warm client session not active")
	}
}
