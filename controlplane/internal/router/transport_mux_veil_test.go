package router

import (
	"context"
	"testing"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

func muxTestVeilPeer(t *testing.T, netID uint8, vquic, vtls, ntcp2, ssu2 bool) (*controlplanenetdb.Database, foundation.Hash) {
	t.Helper()
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: uint32(netID), Local: local, RouterVersion: "mux-veil-test"})
	if err != nil {
		t.Fatal(err)
	}
	pk := foundation.EncodeI2PBase64(make([]byte, 32))
	var addresses []PublishedAddress
	if vquic {
		addresses = append(addresses, PublishedAddress{Transport: "VQUIC", Cost: 3, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "pk", Value: pk},
			{Key: "port", Value: "14443"},
			{Key: "v", Value: "1"},
		}})
	}
	if vtls {
		addresses = append(addresses, PublishedAddress{Transport: "VTLS", Cost: 4, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "pk", Value: pk},
			{Key: "port", Value: "14444"},
			{Key: "v", Value: "1"},
		}})
	}
	if ntcp2 {
		addresses = append(addresses, PublishedAddress{Transport: "NTCP2", Cost: 5, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "i", Value: foundation.EncodeI2PBase64(make([]byte, 16))},
			{Key: "port", Value: "12345"},
			{Key: "s", Value: pk},
			{Key: "v", Value: "2"},
		}})
	}
	if ssu2 {
		addresses = append(addresses, PublishedAddress{Transport: "SSU2", Cost: 6, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "i", Value: pk},
			{Key: "port", Value: "12346"},
			{Key: "s", Value: pk},
			{Key: "v", Value: "2"},
		}})
	}
	if err = owner.ReplaceAddresses(addresses); err != nil {
		t.Fatal(err)
	}
	owner.SetReachability(ReachabilityReachable)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	database := controlplanenetdb.NewDatabase(foundation.Hash{}, 8)
	info := owner.Snapshot()
	if err = database.AdmitRouterInfo(info, false, info.Published); err != nil {
		t.Fatal(err)
	}
	return database, info.Hash()
}

func TestTransportMuxHeterogeneousProtocolSetsAndCascade(t *testing.T) {
	// 1. Local supports {VQUIC, VTLS, NTCP2}, peer only supports {VTLS} -> negotiates VTLS.
	dbVTLSOnly, peerVTLSOnly := muxTestVeilPeer(t, 77, false, true, false, false)
	vquicT := newMuxSessionTransport()
	vtlsT := newMuxSessionTransport()
	ntcp2T := newMuxSessionTransport()
	mux, err := NewTransportMux(TransportMuxConfig{
		Database: dbVTLSOnly,
		VQUIC:    vquicT,
		VTLS:     vtlsT,
		NTCP2:    ntcp2T,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !mux.CanSend(peerVTLSOnly) || !mux.CanBuildTunnel(peerVTLSOnly) || mux.UsableRemoteRouterInfos(time.Now()) != 1 {
		t.Fatal("expected VTLS-only dedicated peer to be usable and tunnel-buildable")
	}
	done := make(chan error, 1)
	go func() { done <- mux.EnsureSession(t.Context(), peerVTLSOnly) }()
	<-vtlsT.ensureStarted
	vtlsT.ensureRelease <- nil
	if err := <-done; err != nil {
		t.Fatalf("EnsureSession(VTLS-only peer): %v", err)
	}
	if !mux.HasSession(peerVTLSOnly) || !vtlsT.HasSession(peerVTLSOnly) {
		t.Fatal("expected VTLS session installed")
	}

	// 2. Local supports {VQUIC, VTLS, NTCP2}, peer supports {VQUIC, VTLS, NTCP2}.
	// Both VQUIC and VTLS fail with retryable errors -> automatically cascades to NTCP2!
	dbAll, peerAll := muxTestVeilPeer(t, 77, true, true, true, false)
	vquicFail := newMuxSessionTransport()
	vtlsFail := newMuxSessionTransport()
	ntcp2OK := newMuxSessionTransport()
	muxCascade, err := NewTransportMux(TransportMuxConfig{
		Database: dbAll,
		VQUIC:    vquicFail,
		VTLS:     vtlsFail,
		NTCP2:    ntcp2OK,
	})
	if err != nil {
		t.Fatal(err)
	}
	done2 := make(chan error, 1)
	go func() { done2 <- muxCascade.EnsureSession(t.Context(), peerAll) }()
	<-vquicFail.ensureStarted
	vquicFail.ensureRelease <- dataplane.RouterErrVQUICPeer
	<-vtlsFail.ensureStarted
	vtlsFail.ensureRelease <- dataplane.RouterErrVTLSPeer
	<-ntcp2OK.ensureStarted
	ntcp2OK.ensureRelease <- nil
	if err := <-done2; err != nil {
		t.Fatalf("EnsureSession cascade VQUIC->VTLS->NTCP2: %v", err)
	}
	if !ntcp2OK.HasSession(peerAll) {
		t.Fatal("expected NTCP2 fallback session after VQUIC and VTLS failures")
	}

	// 3. Public network (netId=2) peer with spoofed VTLS/VQUIC addresses must NEVER be considered usable by VTLS/VQUIC.
	dbPub, peerPub := muxTestVeilPeer(t, 2, true, true, false, false)
	muxPub, err := NewTransportMux(TransportMuxConfig{
		Database: dbPub,
		VQUIC:    newMuxSessionTransport(),
		VTLS:     newMuxSessionTransport(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if muxPub.CanSend(peerPub) || muxPub.CanBuildTunnel(peerPub) || muxPub.UsableRemoteRouterInfos(time.Now()) != 0 {
		t.Fatal("public netId=2 peer must never be usable via VTLS/VQUIC")
	}
}
