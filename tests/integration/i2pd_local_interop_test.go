//go:build i2pdinterop

package integration

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp"
	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

type i2pdDirectReplyRoute struct {
	gateway foundation.Hash
}

func (r i2pdDirectReplyRoute) DatabaseLookupReplyRoute() (foundation.Hash, uint32, bool) {
	return r.gateway, 0, false
}

type i2pdInboundI2NP struct {
	source foundation.Hash
	msg    foundation.I2NPMessage
}

type i2pdDirectPeer struct {
	ntcp2    *dataplane.RouterNTCP2Manager
	ssu2     *dataplane.RouterSSU2Manager
	local    *controlplane.RouterLocalRouterInfo
	received <-chan i2pdInboundI2NP
}

type i2pdSAMEchoServer struct {
	b32     string
	hash    foundation.Hash
	control net.Conn
	accept  net.Conn
	done    chan error
}

// TestLocalI2PDInterop verifies direct wire interoperability between IVNP and a
// local isolated i2pd container (netId=109, zero external routing) across
// NTCP2, SSU2 with Retry and fragmentation, NetDB RouterInfo/LeaseSet2
// storage/lookup, 1-hop STBM tunnel builds, and ECIES-X25519-AEAD-Ratchet plus
// I2P Streaming over i2pd's SAM v3.1 bridge.
func TestLocalI2PDInterop(t *testing.T) {
	if os.Getenv("IVNP_I2PD_INTEROP") != "1" {
		t.Skip("set IVNP_I2PD_INTEROP=1 (or run scripts/i2pd-local-interop.sh) to run local isolated i2pd interop")
	}

	routerInfoPath := os.Getenv("IVNP_I2PD_ROUTER_INFO")
	if routerInfoPath == "" {
		t.Fatal("IVNP_I2PD_ROUTER_INFO must point to the running i2pd router.info file")
	}
	i2pdHost := envOrDefault("IVNP_I2PD_HOST", "198.51.101.2")
	samAddr := envOrDefault("IVNP_I2PD_SAM_ADDR", "198.51.101.2:17656")
	localHost := envOrDefault("IVNP_LOCAL_HOST", "198.51.101.1")
	netID := parseNetIDEnv(t, "IVNP_I2PD_NETID", 109)

	localIP, err := netip.ParseAddr(localHost)
	if err != nil {
		t.Fatalf("parse IVNP_LOCAL_HOST %q: %v", localHost, err)
	}

	i2pdWire, i2pdRI := loadAndVerifyI2PDRouterInfo(t, routerInfoPath, i2pdHost, netID)
	i2pdHash := i2pdRI.Hash()

	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()

	t.Run("ntcp2_handshake_and_i2np_exchange", func(t *testing.T) {
		peer := startDirectNTCP2Peer(t, ctx, localIP, netID, i2pdRI)

		openCtx, openCancel := context.WithTimeout(ctx, 20*time.Second)
		defer openCancel()
		if err := peer.ntcp2.EnsureSession(openCtx, i2pdHash); err != nil {
			t.Fatalf("establish direct NTCP2 session with i2pd: %v", err)
		}

		const replyToken uint32 = 0x11223344
		localSnapshot := peer.local.Snapshot()
		storeMsg := buildRouterInfoStoreMessage(t, localSnapshot, replyToken, peer.local.Hash(), 0x1001)
		if err := peer.ntcp2.Send(openCtx, i2pdHash, storeMsg); err != nil {
			t.Fatalf("send RouterInfo DatabaseStore over NTCP2: %v", err)
		}
		waitI2PDDeliveryStatus(t, openCtx, peer.received, i2pdHash, replyToken)

		replyStore := lookupI2PDDatabaseStore(t, openCtx, peer.ntcp2.Send, peer.received, i2pdHash, i2pdHash, controlplane.NetworkDatabaseRouterInfoLookup, peer.local.Hash(), foundation.I2NPStoreRouterInfo, 0x1002)
		gotRI := decompressAndVerifyRouterInfo(t, replyStore.Data)
		if gotRI.Hash() != i2pdHash {
			t.Fatalf("NTCP2 lookup returned RouterInfo hash %s, want %s", encodeHash(gotRI.Hash()), encodeHash(i2pdHash))
		}
	})

	t.Run("ssu2_retry_handshake_and_fragmented_i2np_roundtrip", func(t *testing.T) {
		peer := startDirectSSU2Peer(t, ctx, localIP, netID, i2pdRI)

		// Nine incompressible base64 padding options push the gzipped RouterInfo
		// DatabaseStore above the 1472-byte IPv4 SSU2 packet budget so both the
		// outbound store and the lookup reply exercise BlockFirstFragment and
		// BlockFollowOnFragment while staying below the 4096-byte RouterInfo ceiling.
		paddedRI := buildSignedRouterInfoFixture(t, localIP, 17998, netID, buildPaddingOptions(t, 9, 165))
		const replyToken uint32 = 0x22334455
		storeMsg := buildRouterInfoStoreMessage(t, paddedRI, replyToken, peer.local.Hash(), 0x2001)
		if len(storeMsg.Payload) <= 1450 {
			t.Fatalf("SSU2 DatabaseStore payload = %d bytes, want >1450 to force SSU2 fragmentation", len(storeMsg.Payload))
		}

		openCtx, openCancel := context.WithTimeout(ctx, 25*time.Second)
		defer openCancel()
		if err := peer.ssu2.EnsureSession(openCtx, i2pdHash); err != nil {
			t.Fatalf("establish direct SSU2 session (with Retry token) to i2pd: %v", err)
		}
		if err := peer.ssu2.Send(openCtx, i2pdHash, storeMsg); err != nil {
			t.Fatalf("send fragmented %d-byte DatabaseStore over SSU2: %v", len(storeMsg.Payload), err)
		}
		waitI2PDDeliveryStatus(t, openCtx, peer.received, i2pdHash, replyToken)

		replyStore := lookupI2PDDatabaseStore(t, openCtx, peer.ssu2.Send, peer.received, i2pdHash, paddedRI.Hash(), controlplane.NetworkDatabaseRouterInfoLookup, peer.local.Hash(), foundation.I2NPStoreRouterInfo, 0x2002)
		gotRI := decompressAndVerifyRouterInfo(t, replyStore.Data)
		if gotRI.Hash() != paddedRI.Hash() {
			t.Fatalf("SSU2 lookup returned RouterInfo hash %s, want %s", encodeHash(gotRI.Hash()), encodeHash(paddedRI.Hash()))
		}
	})

	t.Run("netdb_routerinfo_and_leaseset2_store_and_lookup", func(t *testing.T) {
		peer := startDirectNTCP2Peer(t, ctx, localIP, netID, i2pdRI)

		opCtx, opCancel := context.WithTimeout(ctx, 25*time.Second)
		defer opCancel()
		if err := peer.ntcp2.EnsureSession(opCtx, i2pdHash); err != nil {
			t.Fatalf("establish NTCP2 session for NetDB checks: %v", err)
		}

		subjectRI := buildSignedRouterInfoFixture(t, localIP, 17999, netID, nil)
		const riToken uint32 = 0x33445566
		riStoreMsg := buildRouterInfoStoreMessage(t, subjectRI, riToken, peer.local.Hash(), 0x3001)
		if err := peer.ntcp2.Send(opCtx, i2pdHash, riStoreMsg); err != nil {
			t.Fatalf("store subject RouterInfo in i2pd floodfill: %v", err)
		}
		waitI2PDDeliveryStatus(t, opCtx, peer.received, i2pdHash, riToken)

		riReply := lookupI2PDDatabaseStore(t, opCtx, peer.ntcp2.Send, peer.received, i2pdHash, subjectRI.Hash(), controlplane.NetworkDatabaseRouterInfoLookup, peer.local.Hash(), foundation.I2NPStoreRouterInfo, 0x3002)
		gotRI := decompressAndVerifyRouterInfo(t, riReply.Data)
		if gotRI.Hash() != subjectRI.Hash() || gotRI.Published != subjectRI.Published {
			t.Fatalf("RouterInfo round trip mismatch: got hash=%s published=%d, want hash=%s published=%d",
				encodeHash(gotRI.Hash()), gotRI.Published,
				encodeHash(subjectRI.Hash()), subjectRI.Published)
		}
		gotNetID, err := foundation.NetworkDatabaseNetID(gotRI)
		if err != nil || gotNetID != netID {
			t.Fatalf("stored RouterInfo netId = %d (err=%v), want %d", gotNetID, err, netID)
		}

		const wantLeaseTunnelID uint32 = 0x12345678
		ls2Hash, ls2Wire := buildSignedLeaseSet2Fixture(t, i2pdHash, wantLeaseTunnelID)
		const ls2Token uint32 = 0x44556677
		ls2StorePayload, err := foundation.NetworkDatabaseMarshalDatabaseStore(
			ls2Hash, foundation.I2NPStoreLeaseSet2, ls2Wire, ls2Token, peer.local.Hash(), 0,
		)
		if err != nil {
			t.Fatalf("marshal LeaseSet2 DatabaseStore: %v", err)
		}
		ls2StoreMsg := foundation.I2NPMessage{
			Header: foundation.I2NPHeader{
				Type:       foundation.I2NPDatabaseStore,
				ID:         0x3003,
				Expiration: uint64(time.Now().Add(time.Minute).UnixMilli()),
			},
			Payload: ls2StorePayload,
		}
		if err := peer.ntcp2.Send(opCtx, i2pdHash, ls2StoreMsg); err != nil {
			t.Fatalf("store LeaseSet2 in i2pd floodfill: %v", err)
		}
		waitI2PDDeliveryStatus(t, opCtx, peer.received, i2pdHash, ls2Token)

		ls2Reply := lookupI2PDDatabaseStore(t, opCtx, peer.ntcp2.Send, peer.received, i2pdHash, ls2Hash, controlplane.NetworkDatabaseLeaseSetLookup, peer.local.Hash(), foundation.I2NPStoreLeaseSet2, 0x3004)
		gotLS2, err := foundation.NetworkDatabaseParseLeaseSet2(ls2Reply.Data)
		if err != nil {
			t.Fatalf("parse returned LeaseSet2: %v", err)
		}
		valid, err := gotLS2.Verify()
		if err != nil || !valid {
			t.Fatalf("verify returned LeaseSet2: valid=%t err=%v", valid, err)
		}
		if gotLS2.Hash() != ls2Hash {
			t.Fatalf("returned LeaseSet2 hash = %s, want %s", foundation.B32(gotLS2.Hash()), foundation.B32(ls2Hash))
		}
		if _, err := gotLS2.SelectEncryptionKey(foundation.CryptoX25519); err != nil {
			t.Fatalf("returned LeaseSet2 missing X25519 key: %v", err)
		}
		leases := gotLS2.Leases()
		lease, ok, err := leases.Next()
		if err != nil || !ok {
			t.Fatalf("read first lease from returned LeaseSet2: ok=%t err=%v", ok, err)
		}
		if lease.Gateway != i2pdHash || lease.TunnelID != wantLeaseTunnelID {
			t.Fatalf("returned LeaseSet2 lease = (gateway=%s tunnel=%d), want (gateway=%s tunnel=%d)",
				encodeHash(lease.Gateway), lease.TunnelID,
				encodeHash(i2pdHash), wantLeaseTunnelID)
		}

		const wantPQLeaseTunnelID uint32 = 0x23456789
		pqLS2Hash, pqLS2Wire := buildSignedLeaseSet2FixtureWithTypes(t, i2pdHash, wantPQLeaseTunnelID, []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoX25519})
		const pqLS2Token uint32 = 0x55667788
		pqLS2StorePayload, err := foundation.NetworkDatabaseMarshalDatabaseStore(
			pqLS2Hash, foundation.I2NPStoreLeaseSet2, pqLS2Wire, pqLS2Token, peer.local.Hash(), 0,
		)
		if err != nil {
			t.Fatalf("marshal PQ LeaseSet2 DatabaseStore: %v", err)
		}
		pqLS2StoreMsg := foundation.I2NPMessage{
			Header: foundation.I2NPHeader{
				Type:       foundation.I2NPDatabaseStore,
				ID:         0x3005,
				Expiration: uint64(time.Now().Add(time.Minute).UnixMilli()),
			},
			Payload: pqLS2StorePayload,
		}
		if err := peer.ntcp2.Send(opCtx, i2pdHash, pqLS2StoreMsg); err != nil {
			t.Fatalf("store PQ {6,4} LeaseSet2 in i2pd floodfill: %v", err)
		}
		waitI2PDDeliveryStatus(t, opCtx, peer.received, i2pdHash, pqLS2Token)

		pqReply := lookupI2PDDatabaseStore(t, opCtx, peer.ntcp2.Send, peer.received, i2pdHash, pqLS2Hash, controlplane.NetworkDatabaseLeaseSetLookup, peer.local.Hash(), foundation.I2NPStoreLeaseSet2, 0x3006)
		gotPQLS2, err := foundation.NetworkDatabaseParseLeaseSet2(pqReply.Data)
		if err != nil {
			t.Fatalf("parse returned PQ LeaseSet2: %v", err)
		}
		if valid, verifyErr := gotPQLS2.Verify(); verifyErr != nil || !valid {
			t.Fatalf("verify returned PQ LeaseSet2: valid=%t err=%v", valid, verifyErr)
		}
		if key, keyErr := gotPQLS2.SelectEncryptionKey(foundation.CryptoMLKEM768X25519, foundation.CryptoX25519); keyErr != nil || key.Type != foundation.CryptoMLKEM768X25519 {
			t.Fatalf("returned PQ LeaseSet2 selected key = (%v, %v), want MLKEM768", key.Type, keyErr)
		}
	})

	router := startIsolatedIVNPRouter(t, ctx, localIP, netID, i2pdWire, i2pdHash)

	t.Run("one_hop_stbm_tunnel_build", func(t *testing.T) {
		readyCtx, readyCancel := context.WithTimeout(ctx, 60*time.Second)
		defer readyCancel()
		if err := router.WaitReady(readyCtx); err != nil {
			snap, _ := router.Metrics("")
			t.Fatalf("router WaitReady through i2pd failed: %v (metrics: routers=%d ff=%d ntcp2=%d ssu2=%d expIn=%d expOut=%d expInTO=%d expOutTO=%d)",
				err, snap.NetDB.Routers, snap.NetDB.Floodfills,
				snap.Transport.NTCP2Sessions, snap.Transport.SSU2Sessions,
				snap.Tunnel.ExploratoryInboundActive, snap.Tunnel.ExploratoryOutboundActive,
				snap.Tunnel.ExploratoryInboundTimeouts, snap.Tunnel.ExploratoryOutboundTimeouts)
		}

		snap, err := router.Metrics("")
		if err != nil {
			t.Fatalf("read router metrics: %v", err)
		}
		if snap.Tunnel.ExploratoryInboundActive < 1 || snap.Tunnel.ExploratoryOutboundActive < 1 {
			t.Fatalf("expected active 1-hop exploratory tunnels through i2pd, got in=%d out=%d",
				snap.Tunnel.ExploratoryInboundActive, snap.Tunnel.ExploratoryOutboundActive)
		}
		if snap.Tunnel.ExploratoryInboundSuccesses < 1 || snap.Tunnel.ExploratoryOutboundSuccesses < 1 {
			t.Fatalf("expected successful 1-hop STBM builds through i2pd, got in=%d out=%d",
				snap.Tunnel.ExploratoryInboundSuccesses, snap.Tunnel.ExploratoryOutboundSuccesses)
		}
		if snap.Transport.NTCP2Sessions+snap.Transport.SSU2Sessions < 1 {
			t.Fatalf("expected established transport session to i2pd, got ntcp2=%d ssu2=%d",
				snap.Transport.NTCP2Sessions, snap.Transport.SSU2Sessions)
		}
		t.Logf("1-hop STBM ready through i2pd: ntcp2=%d ssu2=%d expIn=%d expOut=%d",
			snap.Transport.NTCP2Sessions, snap.Transport.SSU2Sessions,
			snap.Tunnel.ExploratoryInboundActive, snap.Tunnel.ExploratoryOutboundActive)
	})

	t.Run("ecies_ratchet_and_streaming_64kib_roundtrip", func(t *testing.T) {
		destCtx, destCancel := context.WithTimeout(ctx, 60*time.Second)
		defer destCancel()
		dest, err := router.NewDestination(destCtx, ivnp.DefaultDestinationConfig(ivnp.WithHops(1, 1)))
		if err != nil {
			t.Fatalf("create 1-hop IVNP client destination through i2pd: %v", err)
		}
		defer func() {
			if closeErr := dest.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				t.Errorf("close IVNP destination: %v", closeErr)
			}
		}()

		samServer := startI2PDSAMEchoServer(t, ctx, samAddr)

		const payloadLen = 64 << 10
		payload := make([]byte, payloadLen)
		if _, err := rand.Read(payload); err != nil {
			t.Fatalf("generate 64 KiB stream payload: %v", err)
		}
		wantSum := sha256.Sum256(payload)

		targetAddr := net.JoinHostPort(samServer.b32, "8080")
		conn := dialStreamWithRetry(t, ctx, dest, targetAddr, 6)
		defer func() {
			_ = conn.Close()
		}()

		if err := conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
			t.Fatalf("set stream deadline: %v", err)
		}

		writeErrCh := make(chan error, 1)
		go func() {
			_, wErr := conn.Write(payload)
			writeErrCh <- wErr
		}()

		echoed := make([]byte, payloadLen)
		if _, err := io.ReadFull(conn, echoed); err != nil {
			t.Fatalf("read 64 KiB echoed stream payload from i2pd: %v", err)
		}
		if wErr := <-writeErrCh; wErr != nil {
			t.Fatalf("write 64 KiB stream payload to i2pd: %v", wErr)
		}

		gotSum := sha256.Sum256(echoed)
		if gotSum != wantSum || !bytes.Equal(echoed, payload) {
			t.Fatalf("64 KiB stream SHA-256 mismatch: got %x, want %x", gotSum, wantSum)
		}
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("close IVNP stream: %v", err)
		}

		select {
		case echoErr := <-samServer.done:
			if echoErr != nil && !errors.Is(echoErr, net.ErrClosed) {
				t.Fatalf("i2pd SAM echo server error: %v", echoErr)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for i2pd SAM echo server shutdown after stream close")
		}
		t.Logf("ECIES-X25519-AEAD-Ratchet + I2P Streaming 64 KiB round trip verified (sha256=%x)", gotSum)
	})

	t.Run("ecies_mlkem768_and_type5_ls2_interop", func(t *testing.T) {
		destCtx, destCancel := context.WithTimeout(ctx, 60*time.Second)
		defer destCancel()
		dest, err := router.NewDestination(destCtx, ivnp.DefaultDestinationConfig(ivnp.WithHops(1, 1)))
		if err != nil {
			t.Fatalf("create 1-hop IVNP client destination for PQ interop: %v", err)
		}
		defer func() {
			if closeErr := dest.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				t.Errorf("close IVNP destination: %v", closeErr)
			}
		}()

		samServer, supported := startI2PDSAMEchoServerWithEncType(t, ctx, samAddr, "ivnp-local-interop-pq", "6,5,4")
		if !supported {
			t.Skip("local i2pd build does not advertise ML-KEM SAM encType 6,5,4")
		}

		// Verify i2pd's published LeaseSet2 actually contains CryptoMLKEM768X25519
		// rather than silently ignoring type 6 and publishing X25519-only.
		probePeer := startDirectNTCP2Peer(t, ctx, localIP, netID, i2pdRI)
		probeCtx, probeCancel := context.WithTimeout(ctx, 25*time.Second)
		defer probeCancel()
		if err := probePeer.ntcp2.EnsureSession(probeCtx, i2pdHash); err != nil {
			t.Fatalf("establish NTCP2 session to inspect i2pd PQ LeaseSet2: %v", err)
		}
		ls2Reply := lookupI2PDDatabaseStore(t, probeCtx, probePeer.ntcp2.Send, probePeer.received, i2pdHash, samServer.hash, controlplane.NetworkDatabaseLeaseSetLookup, probePeer.local.Hash(), foundation.I2NPStoreLeaseSet2, 0x6001)
		samLS2, err := foundation.NetworkDatabaseParseLeaseSet2(ls2Reply.Data)
		if err != nil {
			t.Fatalf("parse i2pd SAM PQ LeaseSet2: %v", err)
		}
		if _, err := samLS2.SelectEncryptionKey(foundation.CryptoMLKEM768X25519); err != nil {
			t.Skipf("local i2pd published LeaseSet2 without CryptoMLKEM768X25519 (keys=%d): %v", samLS2.KeyCount(), err)
		}

		const payloadLen = 16 << 10
		payload := make([]byte, payloadLen)
		if _, err := rand.Read(payload); err != nil {
			t.Fatalf("generate PQ stream payload: %v", err)
		}
		wantSum := sha256.Sum256(payload)

		conn := dialStreamWithRetry(t, ctx, dest, net.JoinHostPort(samServer.b32, "8080"), 6)
		defer func() {
			_ = conn.Close()
		}()
		if err := conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
			t.Fatalf("set PQ stream deadline: %v", err)
		}
		writeErrCh := make(chan error, 1)
		go func() {
			_, wErr := conn.Write(payload)
			writeErrCh <- wErr
		}()
		echoed := make([]byte, payloadLen)
		if _, err := io.ReadFull(conn, echoed); err != nil {
			t.Fatalf("read echoed PQ stream payload from i2pd: %v", err)
		}
		if wErr := <-writeErrCh; wErr != nil {
			t.Fatalf("write PQ stream payload to i2pd: %v", wErr)
		}
		if gotSum := sha256.Sum256(echoed); gotSum != wantSum || !bytes.Equal(echoed, payload) {
			t.Fatalf("PQ stream SHA-256 mismatch: got %x, want %x", gotSum, wantSum)
		}
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("close IVNP PQ stream: %v", err)
		}
		select {
		case echoErr := <-samServer.done:
			if echoErr != nil && !errors.Is(echoErr, net.ErrClosed) {
				t.Fatalf("i2pd PQ SAM echo server error: %v", echoErr)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for i2pd PQ SAM echo server shutdown")
		}
		t.Logf("ECIES-MLKEM768 + type-5 mixed LS2 streaming round trip verified against i2pd")
	})
}

func encodeHash(hash foundation.Hash) string {
	return foundation.EncodeI2PBase64(hash[:])
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func parseNetIDEnv(t *testing.T, key string, fallback uint32) uint32 {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.ParseUint(raw, 10, 8)
	if err != nil || parsed == 0 {
		t.Fatalf("invalid %s=%q: %v", key, raw, err)
	}
	return uint32(parsed)
}

func loadAndVerifyI2PDRouterInfo(t *testing.T, path, wantHost string, wantNetID uint32) ([]byte, foundation.NetworkDatabaseRouterInfo) {
	t.Helper()
	wire, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read i2pd router.info %q: %v", path, err)
	}
	ri, err := foundation.NetworkDatabaseParseRouterInfo(wire)
	if err != nil {
		t.Fatalf("parse i2pd router.info: %v", err)
	}
	valid, err := ri.Verify()
	if err != nil || !valid {
		t.Fatalf("verify i2pd router.info Ed25519 signature: valid=%t err=%v", valid, err)
	}
	gotNetID, err := foundation.NetworkDatabaseNetID(ri)
	if err != nil {
		t.Fatalf("read i2pd netId: %v", err)
	}
	if gotNetID != wantNetID {
		t.Fatalf("i2pd router.info netId = %d, want %d", gotNetID, wantNetID)
	}
	if !foundation.NetworkDatabaseIsFloodfill(ri) {
		t.Fatal("i2pd router.info does not advertise floodfill capability")
	}

	var hasNTCP2, hasSSU2 bool
	addrs := ri.Addresses()
	for {
		addr, ok, nextErr := addrs.Next()
		if nextErr != nil {
			t.Fatalf("iterate i2pd RouterInfo addresses: %v", nextErr)
		}
		if !ok {
			break
		}
		hostBytes, hasHost, hostErr := addr.Options.LookupCanonical([]byte("host"))
		if hostErr != nil || !hasHost || string(hostBytes) != wantHost {
			continue
		}
		verBytes, hasVer, verErr := addr.Options.LookupCanonical([]byte("v"))
		if verErr != nil || !hasVer || string(verBytes) != "2" {
			continue
		}
		switch string(addr.TransportStyle) {
		case "NTCP2":
			hasNTCP2 = true
		case "SSU2":
			hasSSU2 = true
		}
	}
	if !hasNTCP2 || !hasSSU2 {
		t.Fatalf("i2pd router.info missing required transport addresses on host %s: ntcp2=%t ssu2=%t", wantHost, hasNTCP2, hasSSU2)
	}

	nowMillis := uint64(time.Now().UnixMilli())
	if !dataplane.RouterNTCP2PeerCapable(ri, nowMillis) {
		t.Fatal("i2pd router.info is not NTCP2 capable")
	}
	if !dataplane.RouterSSU2DirectPeerCapable(ri, nowMillis) {
		t.Fatal("i2pd router.info is not SSU2 direct capable")
	}
	return wire, ri
}

func startDirectNTCP2Peer(t *testing.T, ctx context.Context, localIP netip.Addr, netID uint32, i2pdRI foundation.NetworkDatabaseRouterInfo) i2pdDirectPeer {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: localIP.AsSlice()})
	if err != nil {
		t.Fatalf("listen direct NTCP2 TCP on %s: %v", localIP, err)
	}
	boundPort := listener.Addr().(*net.TCPAddr).Port

	localAddr, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		_ = listener.Close()
		t.Fatalf("generate local router identity: %v", err)
	}
	staticKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		_ = listener.Close()
		t.Fatalf("generate NTCP2 static key: %v", err)
	}
	staticIV := make([]byte, 16)
	if _, err := rand.Read(staticIV); err != nil {
		_ = listener.Close()
		t.Fatalf("generate NTCP2 static IV: %v", err)
	}

	database := controlplane.NetworkDatabaseNewDatabase(localAddr.Hash, 16)
	if err := database.AdmitRouterInfo(i2pdRI, false, uint64(time.Now().UnixMilli())); err != nil {
		_ = listener.Close()
		t.Fatalf("admit i2pd RouterInfo: %v", err)
	}

	owner, err := controlplane.RouterNewLocalRouterInfo(controlplane.RouterLocalRouterInfoConfig{
		Local:         localAddr,
		Database:      database,
		NetworkID:     netID,
		RouterVersion: "0.9.70",
		Reachability:  controlplane.RouterReachabilityReachable,
	})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("create local RouterInfo: %v", err)
	}
	if err := owner.ReplaceAddresses([]controlplane.RouterPublishedAddress{{
		Transport: "NTCP2",
		Cost:      3,
		Options: []controlplane.RouterMappingOption{
			{Key: "host", Value: localIP.String()},
			{Key: "i", Value: foundation.EncodeI2PBase64(staticIV)},
			{Key: "port", Value: strconv.Itoa(boundPort)},
			{Key: "s", Value: foundation.EncodeI2PBase64(staticKey.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}); err != nil {
		owner.ReleaseSensitive()
		_ = listener.Close()
		t.Fatalf("set local NTCP2 address: %v", err)
	}
	if err := owner.Publish(ctx); err != nil {
		owner.ReleaseSensitive()
		_ = listener.Close()
		t.Fatalf("publish local NTCP2 RouterInfo: %v", err)
	}

	manager, err := dataplane.RouterNewNTCP2Manager(dataplane.RouterNTCP2ManagerConfig{
		Peers:                      controlplane.RouterNewTransportPeerSource(database),
		StaticPrivate:              staticKey.Bytes(),
		StaticIV:                   staticIV,
		NetworkID:                  uint8(netID),
		HandshakeTimeout:           20 * time.Second,
		RequirePublicPeerAddresses: false,
	})
	if err != nil {
		owner.ReleaseSensitive()
		_ = listener.Close()
		t.Fatalf("create NTCP2 manager: %v", err)
	}

	received := make(chan i2pdInboundI2NP, 64)
	record := func(source foundation.Hash, msg foundation.I2NPMessage) {
		cloned := msg
		cloned.Payload = bytes.Clone(msg.Payload)
		select {
		case received <- i2pdInboundI2NP{source: source, msg: cloned}:
		default:
		}
	}

	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		LocalAddr: &net.TCPAddr{IP: localIP.AsSlice()},
	}
	mgrCtx, mgrCancel := context.WithCancel(ctx)
	if err := manager.Start(mgrCtx, dataplane.RouterTransportBindings{
		NTCP2: listener,
		DialStream: func(dialCtx context.Context, ep dataplane.RouterEndpoint) (net.Conn, error) {
			return dialer.DialContext(dialCtx, ep.Network, ep.Address)
		},
		LocalInfo: owner,
		Clock:     dataplane.RouterWallClock{},
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
			record(foundation.Hash{}, msg)
			return nil
		},
		HandleI2NPFrom: func(source foundation.Hash, msg foundation.I2NPMessage, _ uint64, _ bool) error {
			record(source, msg)
			return nil
		},
		HandleI2NPContext: func(_ context.Context, source foundation.Hash, msg foundation.I2NPMessage, _ uint64, _ bool) error {
			record(source, msg)
			return nil
		},
	}); err != nil {
		mgrCancel()
		owner.ReleaseSensitive()
		_ = listener.Close()
		t.Fatalf("start direct NTCP2 manager: %v", err)
	}

	t.Cleanup(func() {
		mgrCancel()
		if closeErr := manager.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("close direct NTCP2 manager: %v", closeErr)
		}
		if waitErr := manager.Wait(); waitErr != nil {
			t.Errorf("wait direct NTCP2 manager: %v", waitErr)
		}
		owner.ReleaseSensitive()
	})
	return i2pdDirectPeer{ntcp2: manager, local: owner, received: received}
}

func startDirectSSU2Peer(t *testing.T, ctx context.Context, localIP netip.Addr, netID uint32, i2pdRI foundation.NetworkDatabaseRouterInfo) i2pdDirectPeer {
	t.Helper()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP.AsSlice()})
	if err != nil {
		t.Fatalf("listen direct SSU2 UDP on %s: %v", localIP, err)
	}
	boundPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	localAddr, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("generate local SSU2 identity: %v", err)
	}
	staticKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("generate SSU2 static key: %v", err)
	}
	introKey := make([]byte, 32)
	if _, err := rand.Read(introKey); err != nil {
		_ = udpConn.Close()
		t.Fatalf("generate SSU2 intro key: %v", err)
	}

	database := controlplane.NetworkDatabaseNewDatabase(localAddr.Hash, 16)
	if err := database.AdmitRouterInfo(i2pdRI, false, uint64(time.Now().UnixMilli())); err != nil {
		_ = udpConn.Close()
		t.Fatalf("admit i2pd RouterInfo: %v", err)
	}

	owner, err := controlplane.RouterNewLocalRouterInfo(controlplane.RouterLocalRouterInfoConfig{
		Local:         localAddr,
		Database:      database,
		NetworkID:     netID,
		RouterVersion: "0.9.70",
		Reachability:  controlplane.RouterReachabilityReachable,
	})
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("create local SSU2 RouterInfo: %v", err)
	}
	if err := owner.ReplaceAddresses([]controlplane.RouterPublishedAddress{{
		Transport: "SSU2",
		Cost:      3,
		Options: []controlplane.RouterMappingOption{
			{Key: "host", Value: localIP.String()},
			{Key: "i", Value: foundation.EncodeI2PBase64(introKey)},
			{Key: "port", Value: strconv.Itoa(boundPort)},
			{Key: "s", Value: foundation.EncodeI2PBase64(staticKey.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}); err != nil {
		owner.ReleaseSensitive()
		_ = udpConn.Close()
		t.Fatalf("set local SSU2 address: %v", err)
	}
	if err := owner.Publish(ctx); err != nil {
		owner.ReleaseSensitive()
		_ = udpConn.Close()
		t.Fatalf("publish local SSU2 RouterInfo: %v", err)
	}

	manager, err := dataplane.RouterNewSSU2Manager(dataplane.RouterSSU2ManagerConfig{
		Peers:                      controlplane.RouterNewTransportPeerSource(database),
		StaticPrivate:              staticKey.Bytes(),
		IntroKey:                   introKey,
		NetworkID:                  uint8(netID),
		HandshakeTimeout:           20 * time.Second,
		IdleTimeout:                time.Minute,
		RequirePublicPeerAddresses: false,
		DisableIntroducers:         true,
		DisableRelayGrants:         true,
		DisablePeerTestHelper:      true,
	})
	if err != nil {
		owner.ReleaseSensitive()
		_ = udpConn.Close()
		t.Fatalf("create SSU2 manager: %v", err)
	}

	received := make(chan i2pdInboundI2NP, 64)
	mgrCtx, mgrCancel := context.WithCancel(ctx)
	if err := manager.Start(mgrCtx, dataplane.RouterTransportBindings{
		SSU2:      udpConn,
		LocalInfo: owner,
		Clock:     dataplane.RouterWallClock{},
		HandleI2NP: func(msg foundation.I2NPMessage, _ uint64, _ bool) error {
			cloned := msg
			cloned.Payload = bytes.Clone(msg.Payload)
			select {
			case received <- i2pdInboundI2NP{msg: cloned}:
			default:
			}
			return nil
		},
		HandleI2NPContext: func(_ context.Context, source foundation.Hash, msg foundation.I2NPMessage, _ uint64, _ bool) error {
			cloned := msg
			cloned.Payload = bytes.Clone(msg.Payload)
			select {
			case received <- i2pdInboundI2NP{source: source, msg: cloned}:
			default:
			}
			return nil
		},
	}); err != nil {
		mgrCancel()
		owner.ReleaseSensitive()
		_ = udpConn.Close()
		t.Fatalf("start direct SSU2 manager: %v", err)
	}

	t.Cleanup(func() {
		mgrCancel()
		if closeErr := manager.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("close direct SSU2 manager: %v", closeErr)
		}
		if waitErr := manager.Wait(); waitErr != nil {
			t.Errorf("wait direct SSU2 manager: %v", waitErr)
		}
		owner.ReleaseSensitive()
	})
	return i2pdDirectPeer{ssu2: manager, local: owner, received: received}
}

func buildPaddingOptions(t *testing.T, count, rawBytes int) []controlplane.RouterMappingOption {
	t.Helper()
	opts := make([]controlplane.RouterMappingOption, 0, count)
	buf := make([]byte, rawBytes)
	for i := range count {
		if _, err := rand.Read(buf); err != nil {
			t.Fatalf("generate padding option %d: %v", i, err)
		}
		opts = append(opts, controlplane.RouterMappingOption{
			Key:   fmt.Sprintf("pad%d", i),
			Value: foundation.EncodeI2PBase64(buf),
		})
	}
	return opts
}

func buildSignedRouterInfoFixture(t *testing.T, localIP netip.Addr, port int, netID uint32, extraOpts []controlplane.RouterMappingOption) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	localAddr, err := foundation.GenerateLocalRouterAddress()
	if err != nil {
		t.Fatalf("generate subject router identity: %v", err)
	}
	staticKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate subject static key: %v", err)
	}
	staticIV := make([]byte, 16)
	if _, err := rand.Read(staticIV); err != nil {
		t.Fatalf("generate subject static IV: %v", err)
	}
	owner, err := controlplane.RouterNewLocalRouterInfo(controlplane.RouterLocalRouterInfoConfig{
		Local:         localAddr,
		NetworkID:     netID,
		RouterVersion: "0.9.70",
		Reachability:  controlplane.RouterReachabilityReachable,
		Options:       extraOpts,
	})
	if err != nil {
		t.Fatalf("create subject LocalRouterInfo: %v", err)
	}
	defer owner.ReleaseSensitive()
	if err := owner.ReplaceAddresses([]controlplane.RouterPublishedAddress{{
		Transport: "NTCP2",
		Cost:      3,
		Options: []controlplane.RouterMappingOption{
			{Key: "host", Value: localIP.String()},
			{Key: "i", Value: foundation.EncodeI2PBase64(staticIV)},
			{Key: "port", Value: strconv.Itoa(port)},
			{Key: "s", Value: foundation.EncodeI2PBase64(staticKey.PublicKey().Bytes())},
			{Key: "v", Value: "2"},
		},
	}}); err != nil {
		t.Fatalf("replace subject RouterInfo addresses: %v", err)
	}
	if err := owner.Publish(t.Context()); err != nil {
		t.Fatalf("publish subject RouterInfo: %v", err)
	}
	return owner.Snapshot()
}

func buildSignedLeaseSet2Fixture(t *testing.T, gateway foundation.Hash, tunnelID uint32) (foundation.Hash, []byte) {
	return buildSignedLeaseSet2FixtureWithTypes(t, gateway, tunnelID, nil)
}

func buildSignedLeaseSet2FixtureWithTypes(t *testing.T, gateway foundation.Hash, tunnelID uint32, cryptoTypes []foundation.CryptoKeyType) (foundation.Hash, []byte) {
	t.Helper()
	dest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatalf("generate subject destination for LeaseSet2: %v", err)
	}
	defer dest.ReleaseSensitive()

	localLS2, err := controlplane.NetworkDatabaseNewLocalLeaseSet2WithTypes(dest, cryptoTypes)
	if err != nil {
		t.Fatalf("create LocalLeaseSet2: %v", err)
	}
	nowMillis := uint64(time.Now().UnixMilli())
	endMillis := uint64(time.Now().Add(8 * time.Minute).UnixMilli())
	if err := localLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{{
		Gateway:  gateway,
		TunnelID: tunnelID,
		EndDate:  endMillis,
	}}); err != nil {
		t.Fatalf("populate LeaseSet2 leases: %v", err)
	}
	buf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
	n, err := localLS2.MarshalTo(buf, nowMillis, dest.Sign)
	if err != nil {
		t.Fatalf("marshal signed LeaseSet2: %v", err)
	}
	wire := bytes.Clone(buf[:n])
	parsed, err := foundation.NetworkDatabaseParseLeaseSet2(wire)
	if err != nil {
		t.Fatalf("parse locally generated LeaseSet2: %v", err)
	}
	valid, err := parsed.Verify()
	if err != nil || !valid {
		t.Fatalf("verify locally generated LeaseSet2: valid=%t err=%v", valid, err)
	}
	return localLS2.Hash(), wire
}

func buildRouterInfoStoreMessage(t *testing.T, info foundation.NetworkDatabaseRouterInfo, replyToken uint32, replyGateway foundation.Hash, msgID uint32) foundation.I2NPMessage {
	t.Helper()
	compressed, err := foundation.NetworkDatabaseCompressRouterInfo(info.Bytes())
	if err != nil {
		t.Fatalf("compress RouterInfo: %v", err)
	}
	payload, err := foundation.NetworkDatabaseMarshalDatabaseStore(
		info.Hash(), foundation.I2NPStoreRouterInfo, compressed, replyToken, replyGateway, 0,
	)
	if err != nil {
		t.Fatalf("marshal RouterInfo DatabaseStore: %v", err)
	}
	return foundation.I2NPMessage{
		Header: foundation.I2NPHeader{
			Type:       foundation.I2NPDatabaseStore,
			ID:         msgID,
			Expiration: uint64(time.Now().Add(time.Minute).UnixMilli()),
		},
		Payload: payload,
	}
}

func buildDatabaseLookupMessage(t *testing.T, key foundation.Hash, kind controlplane.NetworkDatabaseLookupType, replyGateway foundation.Hash, msgID uint32) foundation.I2NPMessage {
	t.Helper()
	payload, err := controlplane.NetworkDatabaseBuildDatabaseLookup(key, kind, i2pdDirectReplyRoute{gateway: replyGateway}, nil)
	if err != nil {
		t.Fatalf("marshal DatabaseLookup: %v", err)
	}
	return foundation.I2NPMessage{
		Header: foundation.I2NPHeader{
			Type:       foundation.I2NPDatabaseLookup,
			ID:         msgID,
			Expiration: uint64(time.Now().Add(time.Minute).UnixMilli()),
		},
		Payload: payload,
	}
}

func waitI2PDDeliveryStatus(t *testing.T, ctx context.Context, received <-chan i2pdInboundI2NP, wantSource foundation.Hash, wantToken uint32) {
	t.Helper()
	for {
		select {
		case item := <-received:
			if item.source != wantSource || item.msg.Header.Type != foundation.I2NPDeliveryStatus {
				continue
			}
			status, err := foundation.I2NPParseDeliveryStatus(item.msg.Payload)
			if err != nil {
				t.Fatalf("parse DeliveryStatus from i2pd: %v", err)
			}
			if status.MessageID == wantToken {
				return
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for DeliveryStatus token %#x from i2pd: %v", wantToken, ctx.Err())
		}
	}
}

func lookupI2PDDatabaseStore(
	t *testing.T,
	ctx context.Context,
	sendFn func(context.Context, foundation.Hash, foundation.I2NPMessage) error,
	received <-chan i2pdInboundI2NP,
	i2pdHash foundation.Hash,
	wantKey foundation.Hash,
	lookupType controlplane.NetworkDatabaseLookupType,
	replyFrom foundation.Hash,
	wantType foundation.I2NPStoreType,
	baseMsgID uint32,
) foundation.I2NPDatabaseStoreMessage {
	t.Helper()
	// i2pd sends DeliveryStatus before inflating and inserting the stored record
	// into NetDB, so a lookup sent immediately after DeliveryStatus can race ahead
	// and receive a DatabaseSearchReply. Retry with a fresh I2NP ID until i2pd
	// serves the stored DatabaseStore.
	sendLookup := func(attempt uint32) {
		msg := buildDatabaseLookupMessage(t, wantKey, lookupType, replyFrom, baseMsgID+attempt)
		if err := sendFn(ctx, i2pdHash, msg); err != nil {
			t.Fatalf("send DatabaseLookup (attempt=%d key=%s): %v", attempt, encodeHash(wantKey), err)
		}
	}
	var attempt uint32
	sendLookup(attempt)
	retryTicker := time.NewTicker(250 * time.Millisecond)
	defer retryTicker.Stop()
	var searchReplies int
	for {
		select {
		case item := <-received:
			if item.source != i2pdHash {
				continue
			}
			if item.msg.Header.Type == foundation.I2NPDatabaseSearchReply {
				searchReplies++
				continue
			}
			if item.msg.Header.Type != foundation.I2NPDatabaseStore {
				continue
			}
			store, err := foundation.I2NPParseDatabaseStore(item.msg.Payload)
			if err != nil {
				t.Fatalf("parse DatabaseStore from i2pd: %v", err)
			}
			if store.Type == wantType && store.Key == wantKey {
				return store
			}
		case <-retryTicker.C:
			attempt++
			sendLookup(attempt)
		case <-ctx.Done():
			t.Fatalf("timed out waiting for DatabaseStore (type=%d key=%s attempts=%d searchReplies=%d) from i2pd: %v",
				wantType, encodeHash(wantKey), attempt+1, searchReplies, ctx.Err())
		}
	}
}

func decompressAndVerifyRouterInfo(t *testing.T, compressed []byte) foundation.NetworkDatabaseRouterInfo {
	t.Helper()
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("open gzip reader for RouterInfo: %v", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(reader, foundation.NetworkDatabaseMaxRouterInfoBytes+1))
	closeErr := reader.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		t.Fatalf("decompress RouterInfo: %v", err)
	}
	if len(raw) > foundation.NetworkDatabaseMaxRouterInfoBytes {
		t.Fatalf("decompressed RouterInfo exceeds limit: %d bytes", len(raw))
	}
	ri, err := foundation.NetworkDatabaseParseRouterInfo(raw)
	if err != nil {
		t.Fatalf("parse decompressed RouterInfo: %v", err)
	}
	valid, err := ri.Verify()
	if err != nil || !valid {
		t.Fatalf("verify decompressed RouterInfo signature: valid=%t err=%v", valid, err)
	}
	return ri
}

func startIsolatedIVNPRouter(t *testing.T, ctx context.Context, localIP netip.Addr, netID uint32, i2pdWire []byte, i2pdHash foundation.Hash) *ivnp.Router {
	t.Helper()
	netCfg := ivnp.NewDedicatedNetwork(
		"interop",
		netID,
		ivnp.WithParticipation(ivnp.ParticipationWarm),
		ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyAny),
		ivnp.WithIPRestriction(0),
		ivnp.WithBucketSubnetQuota(0),
		ivnp.WithDisableReseed(),
		ivnp.WithLeaseSetEncTypes(ivnp.CryptoMLKEM768X25519, ivnp.CryptoX25519),
		ivnp.WithListen(netip.AddrPortFrom(localIP, 0)),
		ivnp.WithExploratoryPool(ivnp.TunnelPoolConfig{
			Inbound:     ivnp.TunnelDirectionConfig{Hops: 1, Count: 2},
			Outbound:    ivnp.TunnelDirectionConfig{Hops: 1, Count: 2},
			RenewBefore: 180 * time.Second,
		}),
		ivnp.WithNetDBConfig(ivnp.NetDBConfig{
			DisableBucketSubnetQuota:  true,
			MinRouters:                1,
			RouterInfoFloodfillK:      1,
			LeaseSetFloodfillK:        1,
			ExplorationBootstrapDelay: 500 * time.Millisecond,
			ExplorationSteadyDelay:    3 * time.Second,
		}),
	)
	cfg := ivnp.NewRouterConfig(netCfg).With(
		ivnp.WithLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))),
	)
	router, err := ivnp.NewRouter(context.Background(), cfg)
	if err != nil {
		t.Fatalf("start isolated IVNP router: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := router.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("close isolated IVNP router: %v", closeErr)
		}
	})

	listenAddrs, err := router.ListenAddrs("")
	if err != nil {
		t.Fatalf("read IVNP listen addresses: %v", err)
	}
	if err := router.UpdateAdvertisedAddrs(ctx, "", listenAddrs); err != nil {
		t.Fatalf("advertise bound IVNP addresses %v: %v", listenAddrs, err)
	}
	importedHash, err := router.ImportRouterInfo(ctx, "", i2pdWire)
	if err != nil {
		t.Fatalf("import i2pd RouterInfo into IVNP router: %v", err)
	}
	if importedHash != i2pdHash {
		t.Fatalf("imported RouterInfo hash = %s, want %s", foundation.EncodeI2PBase64(importedHash[:]), foundation.EncodeI2PBase64(i2pdHash[:]))
	}
	return router
}

func startI2PDSAMEchoServer(t *testing.T, ctx context.Context, samAddr string) *i2pdSAMEchoServer {
	t.Helper()
	server, ok := startI2PDSAMEchoServerWithEncType(t, ctx, samAddr, "ivnp-local-interop-echo", "4")
	if !ok {
		t.Fatal("i2pd SAM rejected baseline i2cp.leaseSetEncType=4")
	}
	return server
}

func startI2PDSAMEchoServerWithEncType(t *testing.T, ctx context.Context, samAddr, sessionID, encType string) (*i2pdSAMEchoServer, bool) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	ctrlConn, err := dialer.DialContext(ctx, "tcp", samAddr)
	if err != nil {
		t.Fatalf("dial i2pd SAM control %s: %v", samAddr, err)
	}
	t.Cleanup(func() {
		_ = ctrlConn.Close()
	})
	_ = ctrlConn.SetDeadline(time.Now().Add(30 * time.Second))
	ctrlReader := bufio.NewReader(ctrlConn)

	samRoundTrip(t, ctrlConn, ctrlReader, "HELLO VERSION MIN=3.1 MAX=3.1", "HELLO REPLY RESULT=OK")
	createCmd := fmt.Sprintf(
		"SESSION CREATE STYLE=STREAM ID=%s DESTINATION=TRANSIENT SIGNATURE_TYPE=7 i2cp.leaseSetEncType=%s inbound.length=0 outbound.length=0",
		sessionID, encType,
	)
	if _, err := io.WriteString(ctrlConn, createCmd+"\n"); err != nil {
		t.Fatalf("write SAM command %q: %v", createCmd, err)
	}
	createLine, err := ctrlReader.ReadString('\n')
	if err != nil {
		t.Fatalf("read SAM reply for %q: %v", createCmd, err)
	}
	createLine = strings.TrimSpace(createLine)
	if !strings.HasPrefix(createLine, "SESSION STATUS RESULT=OK") {
		if encType != "4" {
			t.Logf("i2pd SAM SESSION CREATE encType=%s rejected: %s", encType, createLine)
			_ = ctrlConn.Close()
			return nil, false
		}
		t.Fatalf("SAM reply for %q = %q, want prefix %q", createCmd, createLine, "SESSION STATUS RESULT=OK")
	}

	namingReply := samRoundTrip(t, ctrlConn, ctrlReader, "NAMING LOOKUP NAME=ME", "NAMING REPLY RESULT=OK")
	pubDestB64 := extractSAMValue(t, namingReply, "VALUE")
	destIdentity, err := foundation.ParseDestination([]byte(pubDestB64))
	if err != nil {
		t.Fatalf("parse i2pd SAM public destination: %v", err)
	}
	destHash := destIdentity.Hash()
	destB32 := foundation.B32(destHash)
	_ = ctrlConn.SetDeadline(time.Time{})

	acceptConn, err := dialer.DialContext(ctx, "tcp", samAddr)
	if err != nil {
		t.Fatalf("dial i2pd SAM accept %s: %v", samAddr, err)
	}
	done := make(chan error, 1)
	var acceptStarted bool
	t.Cleanup(func() {
		_ = acceptConn.Close()
		if acceptStarted {
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
	})
	_ = acceptConn.SetDeadline(time.Now().Add(90 * time.Second))
	acceptReader := bufio.NewReader(acceptConn)
	samRoundTrip(t, acceptConn, acceptReader, "HELLO VERSION MIN=3.1 MAX=3.1", "HELLO REPLY RESULT=OK")
	samRoundTrip(t, acceptConn, acceptReader, "STREAM ACCEPT ID="+sessionID+" SILENT=false", "STREAM STATUS RESULT=OK")

	acceptStarted = true
	go func() {
		defer close(done)
		// First line after STREAM STATUS RESULT=OK carries the remote peer's
		// Base64 destination (plus optional SAM 3.2+ port fields). Subsequent
		// bytes read from acceptReader belong to the I2P stream payload.
		headerLine, readErr := acceptReader.ReadString('\n')
		if readErr != nil {
			done <- fmt.Errorf("read SAM accepted peer header: %w", readErr)
			return
		}
		if strings.TrimSpace(headerLine) == "" {
			done <- errors.New("empty SAM accepted peer destination line")
			return
		}
		_, copyErr := io.Copy(acceptConn, acceptReader)
		done <- copyErr
	}()

	return &i2pdSAMEchoServer{
		b32:     destB32,
		hash:    destHash,
		control: ctrlConn,
		accept:  acceptConn,
		done:    done,
	}, true
}

func samRoundTrip(t *testing.T, conn net.Conn, reader *bufio.Reader, command, wantPrefix string) string {
	t.Helper()
	if _, err := io.WriteString(conn, command+"\n"); err != nil {
		t.Fatalf("write SAM command %q: %v", command, err)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read SAM reply for %q: %v", command, err)
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, wantPrefix) {
		t.Fatalf("SAM reply for %q = %q, want prefix %q", command, line, wantPrefix)
	}
	return line
}

func extractSAMValue(t *testing.T, reply, key string) string {
	t.Helper()
	prefix := key + "="
	for _, field := range strings.Fields(reply) {
		if value, ok := strings.CutPrefix(field, prefix); ok {
			return strings.Trim(value, `"`)
		}
	}
	t.Fatalf("SAM reply %q missing field %s", reply, key)
	return ""
}

func dialStreamWithRetry(t *testing.T, ctx context.Context, dest *ivnp.Destination, address string, maxAttempts int) net.Conn {
	t.Helper()
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		attemptCtx, attemptCancel := context.WithTimeout(ctx, 20*time.Second)
		conn, err := dest.DialStream(attemptCtx, address)
		attemptCancel()
		if err == nil {
			return conn
		}
		lastErr = err
		t.Logf("DialStream %s attempt %d/%d failed: %v", address, attempt, maxAttempts, err)
		if attempt == maxAttempts {
			break
		}
		wait := time.NewTimer(time.Duration(attempt) * time.Second)
		select {
		case <-wait.C:
		case <-ctx.Done():
			wait.Stop()
			t.Fatalf("context done while retrying DialStream %s: %v (last err: %v)", address, ctx.Err(), lastErr)
		}
	}
	t.Fatalf("DialStream %s failed after %d attempts: %v", address, maxAttempts, lastErr)
	return nil
}
