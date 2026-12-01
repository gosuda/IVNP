package sam

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/observability"
)

func TestEmbeddedServerLiveUDPIngressForwardingAndBinding(t *testing.T) {
	controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
	metrics := observability.NewRegistry()
	server, err := NewServer(ServerConfig{
		Address: "127.0.0.1:0", UDPAddress: "127.0.0.1:0", Controller: controller, Metrics: metrics,
		MaxDatagramBytes: 32768, SessionQueue: 4, MaxSessionQueueBytes: 128 << 10, MaxServerQueueBytes: 256 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close(); _ = server.Wait() }()

	receiver, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	control, reader := samDial(t, server.Addr().String())
	defer control.Close()
	_, _ = fmt.Fprintf(control, "SESSION CREATE STYLE=DATAGRAM ID=udp DESTINATION=TRANSIENT HOST=127.0.0.1 PORT=%d\n", receiver.LocalAddr().(*net.UDPAddr).Port)
	line := readSAMLine(t, reader)
	if !strings.Contains(line, "RESULT=OK DESTINATION=") {
		t.Fatal(line)
	}
	private := strings.Split(line, " DESTINATION=")[1]
	local, err := decodePrivateDestination(private)
	if err != nil {
		t.Fatal(err)
	}
	destination := string(local.Destination())
	local.ReleaseSensitive()

	sender, err := net.DialUDP("udp", nil, server.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	wire := []byte("3.3 udp " + destination + " FROM_PORT=4 TO_PORT=0\nhello")
	if _, err = sender.Write(wire); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4096)
	_ = receiver.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := receiver.ReadFromUDP(buffer)
	if err != nil {
		t.Fatal(err)
	}
	forwarded := string(buffer[:n])
	if !strings.Contains(forwarded, "\nFROM_PORT=4\nTO_PORT=0\n\nhello") || !strings.HasPrefix(forwarded, destination[:32]) {
		t.Fatalf("forwarded datagram = %q", forwarded)
	}

	// Key=value IDs, duplicate spacing, and a source IP different from the
	// control socket are rejected without reaching the destination route.
	for _, malformed := range [][]byte{
		[]byte("3.3 ID=udp " + destination + "\nbad"),
		[]byte("3.3  udp " + destination + "\nbad"),
		[]byte("3.3 udp " + destination + "\r\nbad"),
	} {
		_, _ = sender.Write(malformed)
	}
	wrongSource, bindErr := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.2")}, server.UDPAddr().(*net.UDPAddr))
	if bindErr == nil {
		_, _ = wrongSource.Write([]byte("3.3 udp " + destination + "\nbad"))
		_ = wrongSource.Close()
	}
	// Send a valid follow-up datagram on the same UDP socket; because the single
	// UDP read loop processes datagrams in arrival order, receiving this valid
	// datagram guarantees the preceding malformed packets were already rejected.
	if _, err = sender.Write([]byte("3.3 udp " + destination + " FROM_PORT=5 TO_PORT=0\nflush")); err != nil {
		t.Fatal(err)
	}
	_ = receiver.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = receiver.ReadFromUDP(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(buffer[:n]), "\n\nflush") {
		t.Fatalf("unexpected datagram before flush = %q", buffer[:n])
	}
	if got := metrics.Snapshot().SAM.UDPInvalid; got < 3 {
		t.Fatalf("SAM UDP invalid accounting = %d, want >= 3", got)
	}
}

func TestEmbeddedServerPrimaryRawChildUDPHeader(t *testing.T) {
	controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
	server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", UDPAddress: "127.0.0.1:0", Controller: controller, SessionQueue: 4})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close(); _ = server.Wait() }()
	receiver, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	control, reader := samDial(t, server.Addr().String())
	defer control.Close()
	_, _ = io.WriteString(control, "SESSION CREATE STYLE=PRIMARY ID=owner DESTINATION=TRANSIENT\n")
	line := readSAMLine(t, reader)
	if !strings.Contains(line, "RESULT=OK DESTINATION=") {
		t.Fatal(line)
	}
	local, err := decodePrivateDestination(strings.Split(line, " DESTINATION=")[1])
	if err != nil {
		t.Fatal(err)
	}
	destination := string(local.Destination())
	local.ReleaseSensitive()
	_, _ = fmt.Fprintf(control, "SESSION ADD STYLE=RAW ID=child HOST=127.0.0.1 PORT=%d PROTOCOL=18 LISTEN_PORT=7 HEADER=true\n", receiver.LocalAddr().(*net.UDPAddr).Port)
	if line = readSAMLine(t, reader); line != "SESSION STATUS RESULT=OK" {
		t.Fatal(line)
	}
	sender, err := net.DialUDP("udp", nil, server.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	_, _ = sender.Write([]byte("3.3 child " + destination + " FROM_PORT=8 TO_PORT=7 PROTOCOL=18\nraw"))
	buffer := make([]byte, 256)
	_ = receiver.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := receiver.ReadFromUDP(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buffer[:n]); got != "FROM_PORT=8\nTO_PORT=7\nPROTOCOL=18\n\nraw" {
		t.Fatalf("raw forwarding = %q", got)
	}

	// Control framing remains intact while the child forwards over UDP.
	_ = control.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err = bufio.NewReader(control).ReadByte(); err == nil {
		t.Fatal("raw UDP forwarding also wrote to PRIMARY control socket")
	}
}

func TestEmbeddedServerUDPQueuedByteBudgetBackpressure(t *testing.T) {
	controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
	server, err := NewServer(ServerConfig{
		Address: "127.0.0.1:0", UDPAddress: "127.0.0.1:0", Controller: controller,
		SessionQueue: 2, MaxSessionQueueBytes: 256, MaxServerQueueBytes: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close(); _ = server.Wait() }()
	control, reader := samDial(t, server.Addr().String())
	defer control.Close()
	_, _ = io.WriteString(control, "SESSION CREATE STYLE=RAW ID=budget DESTINATION=TRANSIENT PROTOCOL=18\n")
	line := readSAMLine(t, reader)
	if !strings.Contains(line, "RESULT=OK DESTINATION=") {
		t.Fatal(line)
	}
	local, err := decodePrivateDestination(strings.Split(line, " DESTINATION=")[1])
	if err != nil {
		t.Fatal(err)
	}
	destination := string(local.Destination())
	local.ReleaseSensitive()
	sender, err := net.DialUDP("udp", nil, server.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	_, _ = sender.Write([]byte("3.3 budget " + destination + "\nx"))
	_ = control.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if line, err = reader.ReadString('\n'); err == nil {
		t.Fatalf("over-budget UDP ingress reached route: %q", line)
	}
}

func TestTCPDatagramAndRawInvalidSizeReturnStatus(t *testing.T) {
	for _, style := range []string{"DATAGRAM", "RAW"} {
		t.Run(style, func(t *testing.T) {
			controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
			server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", Controller: controller, MaxDatagramBytes: 1024})
			if err != nil {
				t.Fatal(err)
			}
			if err = server.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = server.Close(); _ = server.Wait() }()
			control, reader := samDial(t, server.Addr().String())
			defer control.Close()
			_, _ = fmt.Fprintf(control, "SESSION CREATE STYLE=%s ID=bad-size DESTINATION=TRANSIENT\n", style)
			line := readSAMLine(t, reader)
			if !strings.Contains(line, "RESULT=OK DESTINATION=") {
				t.Fatal(line)
			}
			_, _ = fmt.Fprintf(control, "%s SEND ID=bad-size DESTINATION=invalid SIZE=1025\n", style)
			if line = readSAMLine(t, reader); line != style+" STATUS RESULT=I2P_ERROR MESSAGE=INVALID_SIZE" {
				t.Fatalf("invalid size status = %q", line)
			}
			_, _ = fmt.Fprintf(control, "%s SEND ID=bad-size DESTINATION=invalid SIZE=nope\n", style)
			if line = readSAMLine(t, reader); line != style+" STATUS RESULT=I2P_ERROR MESSAGE=INVALID_SIZE" {
				t.Fatalf("malformed size status = %q", line)
			}
			_, _ = fmt.Fprintf(control, "%s SEND ID=bad-size DESTINATION=invalid\n", style)
			if line = readSAMLine(t, reader); line != style+" STATUS RESULT=I2P_ERROR MESSAGE=INVALID_SIZE" {
				t.Fatalf("missing size status = %q", line)
			}
		})
	}
}

type blockingUDPController struct {
	loop     *loopController
	entered  chan struct{}
	canceled chan struct{}
}

func (c *blockingUDPController) CreateDestination(ctx context.Context, spec destination.DestinationSpec) (destination.DestinationEndpoint, error) {
	endpoint, err := c.loop.CreateDestination(ctx, spec)
	if err != nil {
		return nil, err
	}
	return &blockingUDPEndpoint{loopEndpoint: endpoint.(*loopEndpoint), entered: c.entered, canceled: c.canceled}, nil
}
func (c *blockingUDPController) DestroyDestination(_ context.Context, endpoint destination.DestinationEndpoint) error {
	return endpoint.Close()
}

type blockingUDPEndpoint struct {
	*loopEndpoint
	entered  chan struct{}
	canceled chan struct{}
}

func (e *blockingUDPEndpoint) SendMessage(ctx context.Context, _ dataplane.StreamingTunnelDelivery) error {
	select {
	case <-e.entered:
	default:
		close(e.entered)
	}
	<-ctx.Done()
	select {
	case <-e.canceled:
	default:
		close(e.canceled)
	}
	return ctx.Err()
}

func TestUDPBlockingDestinationSendCancelsAndWaitIsBounded(t *testing.T) {
	controller := &blockingUDPController{
		loop:     &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)},
		entered:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", UDPAddress: "127.0.0.1:0", Controller: controller, SessionQueue: 4})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	control, reader := samDial(t, server.Addr().String())
	_, _ = io.WriteString(control, "SESSION CREATE STYLE=RAW ID=blocking DESTINATION=TRANSIENT PROTOCOL=18\n")
	line := readSAMLine(t, reader)
	if !strings.Contains(line, "RESULT=OK DESTINATION=") {
		t.Fatal(line)
	}
	local, err := decodePrivateDestination(strings.Split(line, " DESTINATION=")[1])
	if err != nil {
		t.Fatal(err)
	}
	destination := string(local.Destination())
	local.ReleaseSensitive()
	sender, err := net.DialUDP("udp", nil, server.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sender.Write([]byte("3.3 blocking " + destination + "\nblocked"))
	select {
	case <-controller.entered:
	case <-time.After(time.Second):
		t.Fatal("destination send did not start")
	}
	_ = control.Close()
	_ = sender.Close()
	_ = server.Close()
	waited := make(chan struct{})
	go func() {
		_ = server.Wait()
		close(waited)
	}()
	select {
	case <-controller.canceled:
	case <-time.After(time.Second):
		t.Fatal("destination send context was not canceled")
	}
	select {
	case <-waited:
	case <-time.After(time.Second):
		t.Fatal("Server.Wait remained blocked after cancellation")
	}
}

func TestDatagramFrameUsesExactPayloadCapacity(t *testing.T) {
	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := &loopEndpoint{
		local:         local,
		controller:    &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)},
		subscriptions: make(map[destination.DestinationRoute]*loopSubscription),
	}
	defer endpoint.Close()
	payload := []byte("exact datagram")
	overhead := datagramOverhead(dataplane.DatagramProtocolDatagram1, endpoint, nil)
	session := &samSession{
		server:           &Server{config: ServerConfig{MaxDatagramBytes: overhead + len(payload)}},
		endpoint:         endpoint,
		datagramOverhead: overhead,
	}
	frame, lease, ok := session.datagramFrame(len(payload))
	if !ok {
		t.Fatal("exact-size datagram frame rejected")
	}
	defer lease.ReleaseSensitive()
	n, err := endpoint.MarshalDatagramV1To(frame, payload)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(frame) || len(frame) != overhead+len(payload) {
		t.Fatalf("framed length = %d, marshal length = %d, want %d", len(frame), n, overhead+len(payload))
	}
	if _, tooLarge, accepted := session.datagramFrame(len(payload) + 1); accepted {
		tooLarge.ReleaseSensitive()
		t.Fatal("oversized datagram frame accepted")
	}
}

func TestSAMHeaderEncoding(t *testing.T) {
	payload := []byte("payload")
	datagramWire, datagramLease, ok := datagramUDPWire("source", 0, 65535, payload)
	if !ok {
		t.Fatal("datagram UDP wire allocation failed")
	}
	if got, want := string(datagramWire), "source\nFROM_PORT=0\nTO_PORT=65535\n\npayload"; got != want {
		t.Fatalf("datagram UDP wire = %q, want %q", got, want)
	}
	datagramLease.ReleaseSensitive()

	rawWire, rawLease, ok := rawUDPWire(65535, 0, 255, payload)
	if !ok {
		t.Fatal("raw UDP wire allocation failed")
	}
	if got, want := string(rawWire), "FROM_PORT=65535\nTO_PORT=0\nPROTOCOL=255\n\npayload"; got != want {
		t.Fatalf("raw UDP wire = %q, want %q", got, want)
	}
	rawLease.ReleaseSensitive()

	datagramHeader, datagramHeaderLease, ok := datagramReceivedHeader("source", 1, 2, len(payload))
	if !ok {
		t.Fatal("datagram header allocation failed")
	}
	if got, want := string(datagramHeader), "DATAGRAM RECEIVED DESTINATION=source FROM_PORT=1 TO_PORT=2 SIZE=7\n"; got != want {
		t.Fatalf("datagram header = %q, want %q", got, want)
	}
	datagramHeaderLease.Release()

	rawHeader, rawHeaderLease, ok := rawReceivedHeader(18, 3, 4, len(payload))
	if !ok {
		t.Fatal("raw header allocation failed")
	}
	if got, want := string(rawHeader), "RAW RECEIVED PROTOCOL=18 FROM_PORT=3 TO_PORT=4 SIZE=7\n"; got != want {
		t.Fatalf("raw header = %q, want %q", got, want)
	}
	rawHeaderLease.Release()
}

func TestUDPPacketReleaseClearsLeasedPayload(t *testing.T) {
	lease, ok := pool.AcquireLease(4)
	if !ok {
		t.Fatal("payload lease allocation failed")
	}
	payload, _ := lease.Bytes(4)
	copy(payload, "data")
	alias := payload
	packet := udpPacket{payload: payload, lease: lease}
	packet.releasePayload()
	if packet.payload != nil || packet.lease != nil {
		t.Fatal("released packet retained payload ownership")
	}
	for i, value := range alias {
		if value != 0 {
			t.Fatalf("released payload byte %d = %d", i, value)
		}
	}
}

func TestParseUDPPacketAndSameSourceIPEdgeCases(t *testing.T) {
	expected := netip.MustParseAddr("127.0.0.1")
	if !sameSourceIP(expected, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000}) {
		t.Fatal("IPv4 UDPAddr rejected")
	}
	if !sameSourceIP(expected, &net.UDPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 9000}) {
		t.Fatal("IPv4-mapped IPv6 UDPAddr rejected")
	}
	if sameSourceIP(expected, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 9000}) {
		t.Fatal("mismatched UDPAddr accepted")
	}
	if !sameSourceIP(expected, testAddr("127.0.0.1:9000")) {
		t.Fatal("fallback non-UDPAddr rejected")
	}
	if sameSourceIP(expected, testAddr("127.0.0.2:9000")) {
		t.Fatal("mismatched fallback non-UDPAddr accepted")
	}
	if sameSourceIP(expected, nil) {
		t.Fatal("nil source accepted")
	}

	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	dest := string(local.Destination())
	controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
	endpoint := &loopEndpoint{local: local, controller: controller, subscriptions: make(map[destination.DestinationRoute]*loopSubscription)}
	server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", UDPAddress: "127.0.0.1:0", Controller: controller})
	if err != nil {
		t.Fatal(err)
	}
	overhead, prefix := datagramLayout(dataplane.DatagramProtocolDatagram1, endpoint, nil)
	dgSession := &samSession{
		server: server, id: "dg", style: styleDatagram, endpoint: endpoint,
		sourceIP: expected, protocol: dataplane.DatagramProtocolDatagram1,
		datagramOverhead: overhead, datagramPrefix: prefix,
	}
	rawSession := &samSession{
		server: server, id: "rw", style: styleRaw, endpoint: endpoint,
		sourceIP: expected, protocol: dataplane.DatagramProtocolRaw,
	}
	server.mu.Lock()
	server.sessions["dg"] = dgSession
	server.sessions["rw"] = rawSession
	server.mu.Unlock()
	source := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}

	for _, bad := range [][]byte{
		[]byte("3.4 dg " + dest + "\npayload"),
		[]byte("3.3 dg " + dest + " FROM_PORT=1 FROM_PORT=2\npayload"),
		[]byte("3.3 dg " + dest + " PROTOCOL=18\npayload"),
		[]byte("3.3 rw " + dest + " PROTOCOL=17\npayload"),
		[]byte("3.3 rw " + dest + " UNKNOWN=1\npayload"),
		[]byte("3.3 dg " + dest + " FROM_PORT=70000\npayload"),
		[]byte(" 3.3 dg " + dest + "\npayload"),
		[]byte("3.3 dg " + dest + " \npayload"),
		[]byte("3.3 dg\t" + dest + "\npayload"),
	} {
		if pkt, ok := server.parseUDPPacket(bad, source); ok {
			pkt.releasePayload()
			t.Fatalf("malformed UDP packet accepted: %q", bad)
		}
	}

	pkt, ok := server.parseUDPPacket([]byte("3.0 rw "+dest+" FROM_PORT=10 TO_PORT=20 PROTOCOL=18\nok"), source)
	if !ok {
		t.Fatal("valid 3.0 raw UDP packet rejected")
	}
	if pkt.fromPort != 10 || pkt.toPort != 20 || pkt.protocol != 18 || string(pkt.payload) != "ok" || string(pkt.targetBytes) != dest {
		pkt.releasePayload()
		t.Fatalf("parsed raw packet = %+v", pkt)
	}
	pkt.releasePayload()
}

func TestDatagramRawEncodingMatchesBase64(t *testing.T) {
	rawSource := make([]byte, 391)
	for i := range rawSource {
		rawSource[i] = byte(i * 31)
	}
	encodedSource := foundation.EncodeI2PBase64(rawSource)
	payload := []byte("hello-raw-b64")

	wantUDP, wantUDPLease, ok := datagramUDPWire(encodedSource, 11, 22, payload)
	if !ok {
		t.Fatal("datagramUDPWire failed")
	}
	defer wantUDPLease.ReleaseSensitive()
	gotUDP, gotUDPLease, ok := datagramUDPWireRaw(rawSource, 11, 22, payload)
	if !ok {
		t.Fatal("datagramUDPWireRaw failed")
	}
	defer gotUDPLease.ReleaseSensitive()
	if string(gotUDP) != string(wantUDP) {
		t.Fatalf("datagramUDPWireRaw mismatch: got %q, want %q", gotUDP, wantUDP)
	}

	wantHdr, wantHdrLease, ok := datagramReceivedHeader(encodedSource, 33, 44, len(payload))
	if !ok {
		t.Fatal("datagramReceivedHeader failed")
	}
	defer wantHdrLease.Release()
	gotHdr, gotHdrLease, ok := datagramReceivedHeaderRaw(rawSource, 33, 44, len(payload))
	if !ok {
		t.Fatal("datagramReceivedHeaderRaw failed")
	}
	defer gotHdrLease.Release()
	if string(gotHdr) != string(wantHdr) {
		t.Fatalf("datagramReceivedHeaderRaw mismatch: got %q, want %q", gotHdr, wantHdr)
	}
}

func TestParseCommandEdgeCases(t *testing.T) {
	cmd, err := parseCommand("PING", 64)
	if err != nil || cmd.verb != "PING" || cmd.values != nil {
		t.Fatalf("single-token parseCommand = %+v, %v", cmd, err)
	}
	cmd, err = parseCommand("  hello\tversion  ", 64)
	if err != nil || cmd.verb != "HELLO" || cmd.subverb != "VERSION" || cmd.values != nil {
		t.Fatalf("two-token parseCommand = %+v, %v", cmd, err)
	}
	cmd, err = parseCommand(`SESSION CREATE ID=s1 MSG="hello \"world\"" ESC=a\ b EMPTY=""`, 64)
	if err != nil || cmd.values["ID"] != "s1" || cmd.values["MSG"] != `hello "world"` || cmd.values["ESC"] != "a b" || cmd.values["EMPTY"] != "" {
		t.Fatalf("quoted parseCommand = %+v, %v", cmd, err)
	}
	for _, bad := range []string{
		"",
		`SESSION CREATE MSG="unclosed`,
		`SESSION CREATE MSG=trailing\`,
		`SESSION CREATE ID=a ID=b`,
		`SESSION CREATE A=1 B=2`,
	} {
		if _, err := parseCommand(bad, 1); err == nil {
			t.Fatalf("malformed command accepted: %q", bad)
		}
	}
}

func TestLazySessionAllocations(t *testing.T) {
	controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
	server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", Controller: controller})
	if err != nil {
		t.Fatal(err)
	}
	server.ctx = t.Context()
	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	endpoint := &loopEndpoint{local: local, controller: controller, subscriptions: make(map[destination.DestinationRoute]*loopSubscription)}
	control := &serverConnection{}

	checkSession := func(name string, s *samSession, wantChildren, wantAccept bool) {
		t.Helper()
		s.mu.Lock()
		hasChildren := s.children != nil
		hasAttachments := s.attachments != nil
		s.mu.Unlock()
		if hasChildren != wantChildren || (s.acceptRequests != nil) != wantAccept || hasAttachments {
			t.Fatalf("%s session allocations: children=%t (want %t), accept=%t (want %t), attachments=%t",
				name, hasChildren, wantChildren, s.acceptRequests != nil, wantAccept, hasAttachments)
		}
	}

	dg := newRootSession(server, "dg", styleDatagram, endpoint, control, 0, 0, 0, dataplane.DatagramProtocolDatagram1, dataplane.DatagramProtocolDatagram1, false, nil, nil)
	checkSession("DATAGRAM", dg, false, false)
	raw := newRootSession(server, "rw", styleRaw, endpoint, control, 0, 0, 0, dataplane.DatagramProtocolRaw, dataplane.DatagramProtocolRaw, false, nil, nil)
	checkSession("RAW", raw, false, false)
	primary := newRootSession(server, "pr", stylePrimary, endpoint, control, 0, 0, 0, 0, 0, false, nil, nil)
	checkSession("PRIMARY", primary, true, false)
	stream := newRootSession(server, "st", styleStream, endpoint, control, 0, 0, 0, 6, 6, false, nil, nil)
	checkSession("STREAM", stream, false, true)
}

func TestUDPShardsAvoidHOLBlockingAndPreserveFIFO(t *testing.T) {
	shards := min(4, parallelism.CPUs())
	// Pick a second session ID guaranteed to map to a distinct shard when shards >= 2.
	slowID := "slow-session"
	fastID := "fast-session-0"
	if shards >= 2 {
		slowShard := udpShardIndex(slowID, shards)
		for i := range 64 {
			candidate := fmt.Sprintf("fast-session-%d", i)
			if udpShardIndex(candidate, shards) != slowShard {
				fastID = candidate
				break
			}
		}
	}

	controller := &selectiveBlockingUDPController{
		loop:     &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)},
		entered:  make(chan struct{}),
		release:  make(chan struct{}),
		sent:     make(chan string, 8),
		blockNth: 1,
	}
	server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", UDPAddress: "127.0.0.1:0", Controller: controller, SessionQueue: 8})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(controller.release)
		_ = server.Close()
		_ = server.Wait()
	}()

	slowCtrl, slowReader := samDial(t, server.Addr().String())
	defer slowCtrl.Close()
	_, _ = fmt.Fprintf(slowCtrl, "SESSION CREATE STYLE=RAW ID=%s DESTINATION=TRANSIENT PROTOCOL=18\n", slowID)
	slowLine := readSAMLine(t, slowReader)
	slowLocal, err := decodePrivateDestination(strings.Split(slowLine, " DESTINATION=")[1])
	if err != nil {
		t.Fatal(err)
	}
	slowDest := string(slowLocal.Destination())
	slowLocal.ReleaseSensitive()

	fastReceiver, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer fastReceiver.Close()
	fastCtrl, fastReader := samDial(t, server.Addr().String())
	defer fastCtrl.Close()
	_, _ = fmt.Fprintf(fastCtrl, "SESSION CREATE STYLE=DATAGRAM2 ID=%s DESTINATION=TRANSIENT HOST=127.0.0.1 PORT=%d\n", fastID, fastReceiver.LocalAddr().(*net.UDPAddr).Port)
	fastLine := readSAMLine(t, fastReader)
	fastLocal, err := decodePrivateDestination(strings.Split(fastLine, " DESTINATION=")[1])
	if err != nil {
		t.Fatal(err)
	}
	fastDest := string(fastLocal.Destination())
	fastLocal.ReleaseSensitive()

	sender, err := net.DialUDP("udp", nil, server.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	if shards >= 2 {
		// Block the slow session's shard.
		if _, err = sender.Write([]byte("3.3 " + slowID + " " + slowDest + "\nblock")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-controller.entered:
		case <-time.After(time.Second):
			t.Fatal("slow session did not block")
		}
	}

	// Send 3 DATAGRAM2 packets to fastID while slowID's shard is blocked, verifying
	// both non-HOL-blocking and strict per-session FIFO SendMessage order + V2 in-place marshaling.
	for i := range 3 {
		msg := fmt.Sprintf("seq-%d", i)
		if _, err = sender.Write([]byte("3.3 " + fastID + " " + fastDest + "\n" + msg)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		select {
		case got := <-controller.sent:
			want := fmt.Sprintf("seq-%d", i)
			if got != want {
				t.Fatalf("FIFO send %d = %q, want %q", i, got, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("fast session packet %d blocked by slow shard", i)
		}
	}
	received := make(map[string]bool, 3)
	buf := make([]byte, 4096)
	for i := range 3 {
		_ = fastReceiver.SetReadDeadline(time.Now().Add(time.Second))
		n, _, readErr := fastReceiver.ReadFromUDP(buf)
		if readErr != nil {
			t.Fatalf("fast session UDP receive %d failed: %v", i, readErr)
		}
		_, body, ok := strings.Cut(string(buf[:n]), "\n\n")
		if !ok {
			t.Fatalf("malformed forwarded datagram %d: %q", i, buf[:n])
		}
		received[body] = true
	}
	for i := range 3 {
		want := fmt.Sprintf("seq-%d", i)
		if !received[want] {
			t.Fatalf("missing forwarded datagram %q (got %v)", want, received)
		}
	}
}

type selectiveBlockingUDPController struct {
	loop     *loopController
	entered  chan struct{}
	release  chan struct{}
	sent     chan string
	blockNth int
	created  int
}

func (c *selectiveBlockingUDPController) CreateDestination(ctx context.Context, spec destination.DestinationSpec) (destination.DestinationEndpoint, error) {
	endpoint, err := c.loop.CreateDestination(ctx, spec)
	if err != nil {
		return nil, err
	}
	c.created++
	if c.created == c.blockNth {
		return &releasableBlockingEndpoint{loopEndpoint: endpoint.(*loopEndpoint), entered: c.entered, release: c.release}, nil
	}
	return &recordingOrderedEndpoint{loopEndpoint: endpoint.(*loopEndpoint), sent: c.sent}, nil
}

func (c *selectiveBlockingUDPController) DestroyDestination(_ context.Context, endpoint destination.DestinationEndpoint) error {
	return endpoint.Close()
}

type recordingOrderedEndpoint struct {
	*loopEndpoint
	sent chan string
}

func (e *recordingOrderedEndpoint) SendMessage(ctx context.Context, d dataplane.StreamingTunnelDelivery) error {
	pkt, err := dataplane.DatagramParsePacket(d.Protocol, d.Payload)
	if err == nil {
		e.sent <- string(pkt.V2.Payload)
	}
	return e.loopEndpoint.SendMessage(ctx, d)
}

type releasableBlockingEndpoint struct {
	*loopEndpoint
	entered chan struct{}
	release chan struct{}
}

func (e *releasableBlockingEndpoint) SendMessage(ctx context.Context, _ dataplane.StreamingTunnelDelivery) error {
	select {
	case <-e.entered:
	default:
		close(e.entered)
	}
	select {
	case <-e.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func BenchmarkSAMFramingBuffers(b *testing.B) {
	const source = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-~"
	payload := make([]byte, 1024)
	session := &samSession{
		server:           &Server{config: ServerConfig{MaxDatagramBytes: 2048}},
		datagramOverhead: 512,
	}
	b.Run("datagram-frame", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			frame, lease, ok := session.datagramFrame(len(payload))
			if !ok {
				b.Fatal("frame allocation failed")
			}
			frame[0] = 1
			lease.ReleaseSensitive()
		}
	})
	b.Run("datagram-udp-header", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			wire, lease, ok := datagramUDPWire(source, 65535, 65535, payload)
			if !ok {
				b.Fatal("wire allocation failed")
			}
			lease.ReleaseSensitive()
			_ = wire
		}
	})
	b.Run("raw-udp-header", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			wire, lease, ok := rawUDPWire(65535, 65535, 255, payload)
			if !ok {
				b.Fatal("wire allocation failed")
			}
			lease.ReleaseSensitive()
			_ = wire
		}
	})
}

func BenchmarkParseUDPPacket(b *testing.B) {
	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	defer local.ReleaseSensitive()
	dest := string(local.Destination())
	controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
	endpoint := &loopEndpoint{local: local, controller: controller, subscriptions: make(map[destination.DestinationRoute]*loopSubscription)}
	server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", UDPAddress: "127.0.0.1:0", Controller: controller})
	if err != nil {
		b.Fatal(err)
	}
	overhead := datagramOverhead(dataplane.DatagramProtocolDatagram1, endpoint, nil)
	session := &samSession{
		server:           server,
		id:               "udp0",
		style:            styleDatagram,
		endpoint:         endpoint,
		sourceIP:         netip.MustParseAddr("127.0.0.1"),
		protocol:         dataplane.DatagramProtocolDatagram1,
		datagramOverhead: overhead,
	}
	server.mu.Lock()
	server.sessions[session.id] = session
	server.mu.Unlock()
	source := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41234}
	wire := []byte("3.3 udp0 " + dest + " FROM_PORT=1234 TO_PORT=5678\n" + strings.Repeat("a", 512))

	b.ReportAllocs()
	for b.Loop() {
		packet, ok := server.parseUDPPacket(wire, source)
		if !ok {
			b.Fatal("parseUDPPacket failed")
		}
		packet.releasePayload()
	}
}

func BenchmarkSameSourceIP(b *testing.B) {
	expected := netip.MustParseAddr("127.0.0.1")
	source := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41234}
	b.ReportAllocs()
	for b.Loop() {
		if !sameSourceIP(expected, source) {
			b.Fatal("sameSourceIP returned false")
		}
	}
}

func BenchmarkParseCommand(b *testing.B) {
	line := "DATAGRAM SEND ID=sess1 DESTINATION=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p SIZE=512 FROM_PORT=100 TO_PORT=200"
	b.ReportAllocs()
	for b.Loop() {
		cmd, err := parseCommand(line, 64)
		if err != nil || cmd.verb != "DATAGRAM" {
			b.Fatalf("parseCommand failed: %v", err)
		}
	}
}

func BenchmarkResolveAndSendUDPPacket(b *testing.B) {
	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	defer local.ReleaseSensitive()
	dest := string(local.Destination())
	noop := &noopSendEndpoint{loopEndpoint: &loopEndpoint{local: local}}
	server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", UDPAddress: "127.0.0.1:0", Controller: &loopController{}})
	if err != nil {
		b.Fatal(err)
	}
	overhead := datagramOverhead(dataplane.DatagramProtocolDatagram1, noop, nil)
	session := &samSession{
		server:           server,
		id:               "udp0",
		style:            styleDatagram,
		endpoint:         noop,
		ctx:              b.Context(),
		sourceIP:         netip.MustParseAddr("127.0.0.1"),
		protocol:         dataplane.DatagramProtocolDatagram1,
		datagramOverhead: overhead,
	}
	server.mu.Lock()
	server.sessions[session.id] = session
	server.mu.Unlock()
	source := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41234}
	wire := []byte("3.3 udp0 " + dest + " FROM_PORT=1234 TO_PORT=5678\n" + strings.Repeat("a", 512))

	b.ReportAllocs()
	for b.Loop() {
		packet, ok := server.parseUDPPacket(wire, source)
		if !ok {
			b.Fatal("parseUDPPacket failed")
		}
		server.sendUDPPacket(packet)
		packet.releasePayload()
	}
}

type noopSendEndpoint struct{ *loopEndpoint }

func (*noopSendEndpoint) SendMessage(context.Context, dataplane.StreamingTunnelDelivery) error {
	return nil
}

func BenchmarkInboundDatagramForward(b *testing.B) {
	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	defer local.ReleaseSensitive()
	endpoint := &loopEndpoint{local: local}
	frame := make([]byte, datagramOverhead(dataplane.DatagramProtocolDatagram1, endpoint, nil)+64)
	n, err := endpoint.MarshalDatagramV1To(frame, make([]byte, 64))
	if err != nil {
		b.Fatal(err)
	}
	delivery := dataplane.StreamingTunnelDelivery{
		From:     local.Hash(),
		FromPort: 100,
		ToPort:   200,
		Protocol: dataplane.DatagramProtocolDatagram1,
		Payload:  frame[:n],
	}
	server := &Server{udp: discardPacketConn{}}
	session := &samSession{
		server:    server,
		endpoint:  endpoint,
		protocol:  dataplane.DatagramProtocolDatagram1,
		udpTarget: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
	}

	b.ReportAllocs()
	for b.Loop() {
		session.forwardDatagram(delivery)
	}
}

type discardPacketConn struct{}

func (discardPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (discardPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}
func (discardPacketConn) Close() error                     { return nil }
func (discardPacketConn) LocalAddr() net.Addr              { return testAddr("discard") }
func (discardPacketConn) SetDeadline(time.Time) error      { return nil }
func (discardPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (discardPacketConn) SetWriteDeadline(time.Time) error { return nil }
