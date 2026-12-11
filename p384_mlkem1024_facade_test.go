package ivnp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivnp"
)

func TestRootFacadeP384IdentityExportImportAndValidation(t *testing.T) {
	p384ID, err := ivnp.GenerateP384Identity()
	if err != nil {
		t.Fatalf("GenerateP384Identity: %v", err)
	}
	defer p384ID.ReleaseSensitive()

	if p384ID.SigningKeyType() != ivnp.SigningECDSASHA384P384 {
		t.Fatalf("SigningKeyType = %d, want %d", p384ID.SigningKeyType(), ivnp.SigningECDSASHA384P384)
	}
	exported, err := ivnp.ExportIdentity(p384ID)
	if err != nil {
		t.Fatalf("ExportIdentity(P-384): %v", err)
	}
	imported, err := ivnp.ImportIdentity(exported)
	if err != nil {
		t.Fatalf("ImportIdentity(P-384): %v", err)
	}
	defer imported.ReleaseSensitive()
	if imported.B32() != p384ID.B32() || !bytes.Equal(imported.Destination(), p384ID.Destination()) {
		t.Fatal("ExportIdentity/ImportIdentity altered P-384 destination")
	}

	pubAny, err := ivnp.ParseDestinationSigningKey(imported.Destination())
	if err != nil {
		t.Fatalf("ParseDestinationSigningKey(P-384): %v", err)
	}
	pubECDSA, ok := pubAny.(*ecdsa.PublicKey)
	if !ok || pubECDSA.Curve != elliptic.P384() {
		t.Fatalf("ParseDestinationSigningKey(P-384) = %T, want *ecdsa.PublicKey(P-384)", pubAny)
	}
	if _, err := ivnp.ParseDestinationPublicKey(imported.Destination()); !errors.Is(err, ivnp.ErrUnsupportedIdentity) {
		t.Fatalf("legacy ParseDestinationPublicKey(P-384) = %v, want ErrUnsupportedIdentity", err)
	}

	// Verify GenerateIdentityWithSigningType dispatches all 3 supported types and rejects unknown types.
	edID, err := ivnp.GenerateIdentityWithSigningType(ivnp.SigningEdDSASHA512Ed25519)
	if err != nil {
		t.Fatalf("GenerateIdentityWithSigningType(Ed25519): %v", err)
	}
	defer edID.ReleaseSensitive()
	if edPub, err := ivnp.ParseDestinationSigningKey(edID.Destination()); err != nil {
		t.Fatalf("ParseDestinationSigningKey(Ed25519): %v", err)
	} else if _, ok := edPub.(ed25519.PublicKey); !ok {
		t.Fatalf("ParseDestinationSigningKey(Ed25519) = %T, want ed25519.PublicKey", edPub)
	}

	redID, err := ivnp.GenerateIdentityWithSigningType(ivnp.SigningRedDSASHA512Ed25519)
	if err != nil {
		t.Fatalf("GenerateIdentityWithSigningType(Red25519): %v", err)
	}
	defer redID.ReleaseSensitive()
	if redID.SigningKeyType() != ivnp.SigningRedDSASHA512Ed25519 {
		t.Fatalf("Red25519 SigningKeyType = %d", redID.SigningKeyType())
	}

	p384ViaHelper, err := ivnp.GenerateIdentityWithSigningType(ivnp.SigningECDSASHA384P384)
	if err != nil {
		t.Fatalf("GenerateIdentityWithSigningType(P-384): %v", err)
	}
	defer p384ViaHelper.ReleaseSensitive()
	if p384ViaHelper.SigningKeyType() != ivnp.SigningECDSASHA384P384 {
		t.Fatalf("P-384 helper SigningKeyType = %d", p384ViaHelper.SigningKeyType())
	}

	if _, err := ivnp.GenerateIdentityWithSigningType(ivnp.SigningKeyType(99)); !errors.Is(err, ivnp.ErrUnsupportedIdentity) {
		t.Fatalf("GenerateIdentityWithSigningType(99) = %v, want ErrUnsupportedIdentity", err)
	}

	// Verify EncryptedLeaseSet2 and RemoteAccess reject P-384 fail-closed.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(ivnp.IVNPNetwork(
		ivnp.WithListen(netip.MustParseAddrPort("127.0.0.1:0")),
		ivnp.WithAdvertise(netip.MustParseAddrPort("127.0.0.1:0")),
		ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyAny),
		ivnp.WithDisableReseed(),
		ivnp.WithDisableNTCP2(),
		ivnp.WithDisableSSU2(),
		ivnp.WithDisableVTLS(),
	)).With(ivnp.WithLogger(logger)))
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer r.Close()

	var psk [32]byte
	psk[0] = 0x42
	if _, err := r.NewDestination(ctx, ivnp.DefaultDestinationConfig(
		ivnp.WithIdentity(p384ID),
		ivnp.WithEncryptedLeaseSetPSK(psk),
	)); !errors.Is(err, ivnp.ErrUnsupportedIdentity) {
		t.Fatalf("NewDestination(P-384 + ELS2) = %v, want ErrUnsupportedIdentity", err)
	}
	badRemoteCfg := ivnp.DefaultDestinationConfig()
	idStruct, err := p384ID.Identity()
	if err != nil {
		t.Fatal(err)
	}
	badRemoteCfg.RemoteAccess = []ivnp.RemoteLeaseSetAccess{{
		Identity: idStruct.Bytes(),
		Kind:     ivnp.RemoteAuthNone,
	}}
	if _, err := r.NewDestination(ctx, badRemoteCfg); !errors.Is(err, ivnp.ErrUnsupportedIdentity) {
		t.Fatalf("NewDestination(RemoteAccess P-384) = %v, want ErrUnsupportedIdentity", err)
	}

	// Verify WithCryptoTypes clones the caller slice defensively and rejects invalid/duplicate types.
	callerSlice := []ivnp.CryptoKeyType{ivnp.CryptoMLKEM1024X25519, ivnp.CryptoX25519}
	opt := ivnp.WithCryptoTypes(callerSlice...)
	callerSlice[0] = ivnp.CryptoKeyType(99)
	cfgFromOpt := ivnp.DefaultDestinationConfig(opt)
	if len(cfgFromOpt.Policy.CryptoTypes) != 2 || cfgFromOpt.Policy.CryptoTypes[0] != ivnp.CryptoMLKEM1024X25519 || cfgFromOpt.Policy.CryptoTypes[1] != ivnp.CryptoX25519 {
		t.Fatalf("WithCryptoTypes did not defensively clone caller slice: %v", cfgFromOpt.Policy.CryptoTypes)
	}
	for _, bad := range [][]ivnp.CryptoKeyType{
		{ivnp.CryptoKeyType(5)},
		{ivnp.CryptoMLKEM1024X25519, ivnp.CryptoMLKEM1024X25519},
	} {
		if _, err := r.NewDestination(ctx, ivnp.DefaultDestinationConfig(ivnp.WithCryptoTypes(bad...))); err == nil {
			t.Fatalf("NewDestination(WithCryptoTypes(%v)) succeeded, want validation error", bad)
		}
	}
}

func TestRootFacadeP384AndMLKEM1024OutboundPreferenceEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	newNode := func() *ivnp.Router {
		netCfg := ivnp.IVNPNetwork(
			ivnp.WithListen(netip.MustParseAddrPort("127.0.0.1:0")),
			ivnp.WithAdvertise(netip.MustParseAddrPort("127.0.0.1:0")),
			ivnp.WithDisableNTCP2(),
			ivnp.WithDisableSSU2(),
			ivnp.WithDisableVTLS(),
			ivnp.WithParticipation(ivnp.ParticipationContributor),
			ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyAny),
			ivnp.WithBucketSubnetQuota(0),
			ivnp.WithIPRestriction(0),
			ivnp.WithDisableReseed(),
			ivnp.WithNetDBConfig(ivnp.NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
		)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		return r
	}

	routerA := newNode()
	defer routerA.Close()
	routerB := newNode()
	defer routerB.Close()

	riA, err := routerA.ExportLocalRouterInfo(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatal(err)
	}
	riB, err := routerB.ExportLocalRouterInfo(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := routerA.ImportRouterInfo(ctx, ivnp.NetworkNameIVNP, riB); err != nil {
		t.Fatal(err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, ivnp.NetworkNameIVNP, riA); err != nil {
		t.Fatal(err)
	}
	if err := routerA.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := routerB.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}

	idA, err := ivnp.GenerateP384Identity()
	if err != nil {
		t.Fatal(err)
	}
	defer idA.ReleaseSensitive()
	idB, err := ivnp.GenerateP384Identity()
	if err != nil {
		t.Fatal(err)
	}
	defer idB.ReleaseSensitive()

	// Dest B advertises [MLKEM768, MLKEM1024, X25519] (ML-KEM-768 listed first).
	// Dest A configures [MLKEM1024, MLKEM768, X25519] via root facade WithCryptoTypes
	// so Dest A must negotiate ML-KEM-1024 outbound despite Dest B listing 768 first.
	destA, err := routerA.NewDestination(ctx, ivnp.DefaultDestinationConfig(
		ivnp.WithIdentity(idA),
		ivnp.WithCryptoTypes(ivnp.CryptoMLKEM1024X25519, ivnp.CryptoMLKEM768X25519, ivnp.CryptoX25519),
		ivnp.WithHopsOn(ivnp.NetworkNameIVNP, 1, 1),
		ivnp.WithTunnelsOn(ivnp.NetworkNameIVNP, ivnp.TunnelPoolConfig{
			Inbound:  ivnp.TunnelDirectionConfig{Count: 2, Backup: 1},
			Outbound: ivnp.TunnelDirectionConfig{Count: 2, Backup: 1},
		}),
	))
	if err != nil {
		t.Fatalf("NewDestination(A P-384): %v", err)
	}
	defer destA.Close()

	destB, err := routerB.NewDestination(ctx, ivnp.DefaultDestinationConfig(
		ivnp.WithIdentity(idB),
		ivnp.WithCryptoTypes(ivnp.CryptoMLKEM768X25519, ivnp.CryptoMLKEM1024X25519, ivnp.CryptoX25519),
		ivnp.WithHopsOn(ivnp.NetworkNameIVNP, 1, 1),
		ivnp.WithTunnelsOn(ivnp.NetworkNameIVNP, ivnp.TunnelPoolConfig{
			Inbound:  ivnp.TunnelDirectionConfig{Count: 2, Backup: 1},
			Outbound: ivnp.TunnelDirectionConfig{Count: 2, Backup: 1},
		}),
	))
	if err != nil {
		t.Fatalf("NewDestination(B P-384): %v", err)
	}
	defer destB.Close()

	// 1. Streaming over P-384 destinations (96-byte control signatures) + RemoteSigningPublicKey extraction.
	wantStream := []byte("p384-mlkem1024-stream-ok")
	ln, err := destB.ListenContext(ctx, ivnp.NetworkNameIVNP, ":9001")
	if err != nil {
		t.Fatalf("ListenContext: %v", err)
	}
	acceptErr := make(chan error, 1)
	acceptedPeerKey := make(chan *ecdsa.PublicKey, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			acceptErr <- aErr
			return
		}
		stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer func() {
			stopClose()
			_ = conn.Close()
		}()
		info, ok := ivnp.ConnInfo(conn)
		if !ok {
			acceptErr <- errors.New("ConnInfo returned false")
			return
		}
		pubAny, pubErr := info.RemoteSigningPublicKey()
		if pubErr != nil {
			acceptErr <- pubErr
			return
		}
		pubECDSA, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			acceptErr <- errors.New("RemoteSigningPublicKey did not return *ecdsa.PublicKey")
			return
		}
		acceptedPeerKey <- pubECDSA
		buf := make([]byte, len(wantStream))
		if _, rErr := io.ReadFull(conn, buf); rErr != nil {
			acceptErr <- rErr
			return
		}
		_, wErr := conn.Write(buf)
		acceptErr <- wErr
	}()
	acceptJoined := false
	defer func() {
		cancel()
		_ = ln.Close()
		if !acceptJoined {
			<-acceptErr
		}
	}()

	conn, err := destA.DialContext(ctx, ivnp.NetworkNameIVNP, net.JoinHostPort(destB.B32(), "9001"))
	if err != nil {
		t.Fatalf("DialContext(P-384 -> P-384): %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(wantStream); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}
	gotStream := make([]byte, len(wantStream))
	if _, err := io.ReadFull(conn, gotStream); err != nil {
		t.Fatalf("conn.Read: %v", err)
	}
	if !bytes.Equal(gotStream, wantStream) {
		t.Fatalf("stream echo = %q, want %q", gotStream, wantStream)
	}
	acceptJoined = true
	if err := <-acceptErr; err != nil {
		t.Fatalf("server accept error: %v", err)
	}

	wantPubA, err := ivnp.ParseDestinationSigningKey(destA.Destination())
	if err != nil {
		t.Fatal(err)
	}
	wantPubB, err := ivnp.ParseDestinationSigningKey(destB.Destination())
	if err != nil {
		t.Fatal(err)
	}
	if gotPeerA := <-acceptedPeerKey; !gotPeerA.Equal(wantPubA) {
		t.Fatal("server RemoteSigningPublicKey did not match client P-384 key")
	}
	cliInfo, ok := ivnp.ConnInfo(conn)
	if !ok {
		t.Fatal("client ConnInfo returned false")
	}
	gotPeerB, err := cliInfo.RemoteSigningPublicKey()
	if err != nil {
		t.Fatalf("client RemoteSigningPublicKey: %v", err)
	}
	gotPeerBECDSA, ok := gotPeerB.(*ecdsa.PublicKey)
	if !ok || !gotPeerBECDSA.Equal(wantPubB) {
		t.Fatalf("client RemoteSigningPublicKey = %T, want matching *ecdsa.PublicKey", gotPeerB)
	}
	if _, err := cliInfo.RemoteSigningKey(); !errors.Is(err, ivnp.ErrUnsupportedIdentity) {
		t.Fatalf("legacy RemoteSigningKey on P-384 stream = %v, want ErrUnsupportedIdentity", err)
	}

	// Verify outbound negotiated ML-KEM-1024 (type 7) rather than ML-KEM-768 (type 6).
	snapA, err := routerA.Metrics(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatal(err)
	}
	snapB, err := routerB.Metrics(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatal(err)
	}
	if snapA.Garlic.NewSessionSentMLKEM1024 == 0 || snapB.Garlic.NewSessionReceivedMLKEM1024 == 0 {
		t.Fatalf("expected outbound ML-KEM-1024 handshake: A=%+v B=%+v", snapA.Garlic, snapB.Garlic)
	}
	if snapA.Garlic.NewSessionSentMLKEM768 != 0 {
		t.Fatalf("outbound downgraded to ML-KEM-768 despite CryptoMLKEM1024X25519 preference: A=%+v", snapA.Garlic)
	}

	// 2. Datagram2 (authenticated, signed with 96-byte P-384 signature) echo between P-384 destinations.
	dgB, err := destB.ListenPacketContext(ctx, ivnp.NetworkNameIVNP+"-datagram2", ":9002")
	if err != nil {
		t.Fatalf("ListenPacketContext(B dg2): %v", err)
	}
	dgA, err := destA.ListenPacketContext(ctx, ivnp.NetworkNameIVNP+"-datagram2", ":0")
	if err != nil {
		_ = dgB.Close()
		t.Fatalf("ListenPacketContext(A dg2): %v", err)
	}
	defer dgA.Close()

	addrB, err := ivnp.ParseAddr(destB.B32() + ":9002")
	if err != nil {
		_ = dgB.Close()
		t.Fatal(err)
	}
	dgErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		n, fromAddr, rErr := dgB.ReadFrom(buf)
		if rErr != nil {
			dgErr <- rErr
			return
		}
		_, wErr := dgB.WriteTo(buf[:n], fromAddr)
		dgErr <- wErr
	}()
	dgJoined := false
	defer func() {
		_ = dgB.Close()
		if !dgJoined {
			<-dgErr
		}
	}()

	wantDG2 := []byte("p384-datagram2-authenticated")
	if _, err := dgA.WriteTo(wantDG2, addrB); err != nil {
		t.Fatalf("dgA.WriteTo: %v", err)
	}
	_ = dgA.SetReadDeadline(time.Now().Add(10 * time.Second))
	dgBuf := make([]byte, 512)
	n, _, err := dgA.ReadFrom(dgBuf)
	if err != nil {
		t.Fatalf("dgA.ReadPacket: %v", err)
	}
	if !bytes.Equal(dgBuf[:n], wantDG2) {
		t.Fatalf("datagram2 echo = %q, want %q", dgBuf[:n], wantDG2)
	}
	dgJoined = true
	if err := <-dgErr; err != nil {
		t.Fatalf("datagram2 responder error: %v", err)
	}
}

func TestDefaultIVNPNetworkNegotiatesMLKEM1024AndRejectsX25519Only(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	newNode := func() *ivnp.Router {
		netCfg := ivnp.IVNPNetwork(
			ivnp.WithListen(netip.MustParseAddrPort("127.0.0.1:0")),
			ivnp.WithAdvertise(netip.MustParseAddrPort("127.0.0.1:0")),
			ivnp.WithDisableNTCP2(),
			ivnp.WithDisableSSU2(),
			ivnp.WithDisableVTLS(),
			ivnp.WithParticipation(ivnp.ParticipationContributor),
			ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyAny),
			ivnp.WithBucketSubnetQuota(0),
			ivnp.WithIPRestriction(0),
			ivnp.WithDisableReseed(),
			ivnp.WithNetDBConfig(ivnp.NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
		)
		r, err := ivnp.NewRouter(ctx, ivnp.NewRouterConfig(netCfg).With(ivnp.WithLogger(logger)))
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		return r
	}

	routerA := newNode()
	defer routerA.Close()
	routerB := newNode()
	defer routerB.Close()

	riA, err := routerA.ExportLocalRouterInfo(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatal(err)
	}
	riB, err := routerB.ExportLocalRouterInfo(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := routerA.ImportRouterInfo(ctx, ivnp.NetworkNameIVNP, riB); err != nil {
		t.Fatal(err)
	}
	if _, err := routerB.ImportRouterInfo(ctx, ivnp.NetworkNameIVNP, riA); err != nil {
		t.Fatal(err)
	}
	if err := routerA.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := routerB.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}

	// 1. Default destinations on IVNPNetwork (no explicit WithCryptoTypes) must negotiate ML-KEM-1024 (type 7).
	destA, err := routerA.NewDestination(ctx, ivnp.DefaultDestinationConfig(
		ivnp.WithHopsOn(ivnp.NetworkNameIVNP, 1, 1),
	))
	if err != nil {
		t.Fatalf("NewDestination(A default): %v", err)
	}
	defer destA.Close()

	destB, err := routerB.NewDestination(ctx, ivnp.DefaultDestinationConfig(
		ivnp.WithHopsOn(ivnp.NetworkNameIVNP, 1, 1),
	))
	if err != nil {
		t.Fatalf("NewDestination(B default): %v", err)
	}
	defer destB.Close()

	ln, err := destB.ListenContext(ctx, ivnp.NetworkNameIVNP, ":9101")
	if err != nil {
		t.Fatalf("ListenContext: %v", err)
	}
	acceptDone := make(chan struct{})
	defer func() {
		_ = ln.Close()
		<-acceptDone
	}()
	go func() {
		defer close(acceptDone)
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	conn, err := destA.DialContext(ctx, ivnp.NetworkNameIVNP, net.JoinHostPort(destB.B32(), "9101"))
	if err != nil {
		t.Fatalf("DialContext(default IVNP): %v", err)
	}
	const msg = "default-ivnp-mlkem1024"
	if _, err := conn.Write([]byte(msg)); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	_ = conn.Close()
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", string(buf), msg)
	}

	snapA, err := routerA.Metrics(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatal(err)
	}
	snapB, err := routerB.Metrics(ivnp.NetworkNameIVNP)
	if err != nil {
		t.Fatal(err)
	}
	if snapA.Garlic.NewSessionSentMLKEM1024 == 0 || snapB.Garlic.NewSessionReceivedMLKEM1024 == 0 {
		t.Fatalf("expected ML-KEM-1024 default handshake: A=%+v B=%+v", snapA.Garlic, snapB.Garlic)
	}
	if snapA.Garlic.NewSessionSentMLKEM768 != 0 || snapA.Garlic.NewSessionSentX25519 != 0 {
		t.Fatalf("unexpected fallback from ML-KEM-1024 on default IVNP destinations: A=%+v", snapA.Garlic)
	}

	// 2. Default PQ-only [7, 6] IVNP client must fail-closed when dialing an X25519-only peer.
	destXOnly, err := routerB.NewDestination(ctx, ivnp.DefaultDestinationConfig(
		ivnp.WithCryptoTypes(ivnp.CryptoX25519),
		ivnp.WithHopsOn(ivnp.NetworkNameIVNP, 1, 1),
	))
	if err != nil {
		t.Fatalf("NewDestination(X25519-only): %v", err)
	}
	defer destXOnly.Close()
	lnX, err := destXOnly.ListenContext(ctx, ivnp.NetworkNameIVNP, ":9102")
	if err != nil {
		t.Fatalf("ListenContext(X25519-only): %v", err)
	}
	defer lnX.Close()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	c, dErr := destA.DialContext(dialCtx, ivnp.NetworkNameIVNP, net.JoinHostPort(destXOnly.B32(), "9102"))
	if dErr == nil {
		_ = c.Close()
		t.Fatal("default PQ-only IVNP client unexpectedly connected to X25519-only destination")
	}
	if errors.Is(dErr, context.DeadlineExceeded) {
		t.Fatalf("expected immediate fail-closed PQ rejection, got timeout: %v", dErr)
	}
}
