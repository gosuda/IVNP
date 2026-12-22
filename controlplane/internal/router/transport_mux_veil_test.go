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
			{Key: "v", Value: "2"},
		}})
	}
	if vtls {
		addresses = append(addresses, PublishedAddress{Transport: "VTLS", Cost: 4, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "pk", Value: pk},
			{Key: "port", Value: "14444"},
			{Key: "v", Value: "2"},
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

func TestTransportMuxVeilV2LegacyV1DowngradesToNTCP2AndSSU2(t *testing.T) {
	// Build a legacy Veil v=1 peer that also advertises NTCP2 (v=2) and SSU2 (v=2).
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 105, Local: local, RouterVersion: "legacy-v1-peer"})
	if err != nil {
		t.Fatal(err)
	}
	pk := foundation.EncodeI2PBase64(make([]byte, 32))
	if err := owner.ReplaceAddresses([]PublishedAddress{
		{Transport: "VQUIC", Cost: 3, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "pk", Value: pk},
			{Key: "port", Value: "14443"},
			{Key: "v", Value: "1"},
		}},
		{Transport: "VTLS", Cost: 4, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "pk", Value: pk},
			{Key: "port", Value: "14444"},
			{Key: "v", Value: "1"},
		}},
		{Transport: "NTCP2", Cost: 5, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "i", Value: foundation.EncodeI2PBase64(make([]byte, 16))},
			{Key: "port", Value: "12345"},
			{Key: "s", Value: pk},
			{Key: "v", Value: "2"},
		}},
		{Transport: "SSU2", Cost: 6, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "i", Value: pk},
			{Key: "port", Value: "12346"},
			{Key: "s", Value: pk},
			{Key: "v", Value: "2"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	owner.SetReachability(ReachabilityReachable)
	if err := owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	db := controlplanenetdb.NewDatabase(foundation.Hash{}, 8)
	info := owner.Snapshot()
	if err := db.AdmitRouterInfo(info, false, info.Published); err != nil {
		t.Fatal(err)
	}
	legacyPeer := info.Hash()

	// 1. Upgraded v=2 local node must skip legacy v=1 VQUIC/VTLS immediately and dial NTCP2 (zero Veil attempts).
	vquicMgr := newMuxSessionTransport()
	vtlsMgr := newMuxSessionTransport()
	ntcp2Mgr := newMuxSessionTransport()
	ssu2Mgr := newMuxSessionTransport()
	mux, err := NewTransportMux(TransportMuxConfig{
		Database: db,
		VQUIC:    vquicMgr,
		VTLS:     vtlsMgr,
		NTCP2:    ntcp2Mgr,
		SSU2:     ssu2Mgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !mux.CanSend(legacyPeer) || !mux.CanBuildTunnel(legacyPeer) {
		t.Fatal("legacy v=1 peer with NTCP2/SSU2 must remain usable via downgrade")
	}
	done := make(chan error, 1)
	go func() { done <- mux.EnsureSession(t.Context(), legacyPeer) }()
	select {
	case <-ntcp2Mgr.ensureStarted:
		ntcp2Mgr.ensureRelease <- nil
	case <-vquicMgr.ensureStarted:
		t.Fatal("v=2 node must not dial legacy v=1 VQUIC address")
	case <-vtlsMgr.ensureStarted:
		t.Fatal("v=2 node must not dial legacy v=1 VTLS address")
	}
	if err := <-done; err != nil {
		t.Fatalf("EnsureSession downgrade to NTCP2: %v", err)
	}
	if !ntcp2Mgr.HasSession(legacyPeer) {
		t.Fatal("expected NTCP2 session installed for legacy v=1 peer")
	}

	// 2. When NTCP2 fails, legacy v=1 peer cascades to SSU2.
	ntcp2Fail := newMuxSessionTransport()
	ssu2OK := newMuxSessionTransport()
	muxSSU2, err := NewTransportMux(TransportMuxConfig{
		Database: db,
		VQUIC:    newMuxSessionTransport(),
		VTLS:     newMuxSessionTransport(),
		NTCP2:    ntcp2Fail,
		SSU2:     ssu2OK,
	})
	if err != nil {
		t.Fatal(err)
	}
	doneSSU2 := make(chan error, 1)
	go func() { doneSSU2 <- muxSSU2.EnsureSession(t.Context(), legacyPeer) }()
	<-ntcp2Fail.ensureStarted
	ntcp2Fail.ensureRelease <- dataplane.RouterErrNTCP2Peer
	<-ssu2OK.ensureStarted
	ssu2OK.ensureRelease <- nil
	if err := <-doneSSU2; err != nil {
		t.Fatalf("EnsureSession downgrade NTCP2->SSU2: %v", err)
	}
	if !ssu2OK.HasSession(legacyPeer) {
		t.Fatal("expected SSU2 fallback session for legacy v=1 peer")
	}

	// 3. Veil-only legacy v=1 peer (no NTCP2/SSU2) is cleanly reported unusable.
	localV1Only, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	ownerV1Only, err := NewLocalRouterInfo(LocalRouterInfoConfig{NetworkID: 105, Local: localV1Only, RouterVersion: "v1-only"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ownerV1Only.ReleaseSensitive)
	if err := ownerV1Only.ReplaceAddresses([]PublishedAddress{
		{Transport: "VTLS", Cost: 4, Options: []MappingOption{
			{Key: "host", Value: "127.0.0.1"}, {Key: "pk", Value: pk}, {Key: "port", Value: "14444"}, {Key: "v", Value: "1"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	ownerV1Only.SetReachability(ReachabilityReachable)
	if err := ownerV1Only.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	dbV1Only := controlplanenetdb.NewDatabase(foundation.Hash{}, 8)
	v1OnlyInfo := ownerV1Only.Snapshot()
	if err := dbV1Only.AdmitRouterInfo(v1OnlyInfo, false, v1OnlyInfo.Published); err != nil {
		t.Fatal(err)
	}
	muxV1Only, err := NewTransportMux(TransportMuxConfig{
		Database: dbV1Only,
		VQUIC:    newMuxSessionTransport(),
		VTLS:     newMuxSessionTransport(),
		NTCP2:    newMuxSessionTransport(),
		SSU2:     newMuxSessionTransport(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if muxV1Only.CanSend(v1OnlyInfo.Hash()) || muxV1Only.CanBuildTunnel(v1OnlyInfo.Hash()) {
		t.Fatal("Veil-only legacy v=1 peer must not be usable by v=2 TransportMux")
	}
}
