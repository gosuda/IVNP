package router

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"testing/synctest"

	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanegarlicecies "gosuda.org/ivnp/dataplane/internal/garlic/ecies"
	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	dataplanetunnel "gosuda.org/ivnp/dataplane/internal/tunnel"
	"gosuda.org/ivnp/foundation"
)

type dataPlaneTunnelSender struct {
	mu       sync.Mutex
	handle   func(context.Context, foundation.I2NPMessage) error
	messages []foundation.I2NPMessage
}

func (s *dataPlaneTunnelSender) Send(ctx context.Context, _ foundation.Hash, message foundation.I2NPMessage) error {
	copyMessage := foundation.I2NPMessage{Header: message.Header, Payload: append([]byte(nil), message.Payload...)}
	s.mu.Lock()
	s.messages = append(s.messages, copyMessage)
	handle := s.handle
	s.mu.Unlock()
	if handle == nil {
		return nil
	}
	return handle(ctx, copyMessage)
}

type dataPlaneControlCapture struct{ messages []ControlMessage }

func (*dataPlaneControlCapture) Accepts(message foundation.I2NPMessage) bool {
	return message.Header.Type == foundation.I2NPDatabaseStore
}
func (c *dataPlaneControlCapture) Enqueue(message ControlMessage) error {
	message.Message.Payload = append([]byte(nil), message.Message.Payload...)
	c.messages = append(c.messages, message)
	return nil
}

type dataPlaneReplyReservation func(context.Context, []byte) error

func (dataPlaneReplyReservation) Activate() error { return nil }
func (f dataPlaneReplyReservation) Send(ctx context.Context, packet []byte) error {
	return f(ctx, packet)
}
func (f dataPlaneReplyReservation) SendEstablished(ctx context.Context, packet []byte) error {
	return f(ctx, packet)
}
func (dataPlaneReplyReservation) Release() {}

type ratchetReceiverFixture struct {
	receiver              *GarlicReceiver
	local, remote         *dataplanegarlic.RatchetManager
	localHash, remoteHash foundation.Hash
	now                   uint64
	newSessionReply       []byte
	replies               [][]byte
	reserveErr            error
}

func newRatchetReceiverFixture(t *testing.T) *ratchetReceiverFixture {
	t.Helper()
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(local.ReleaseSensitive)
	remote, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remote.ReleaseSensitive)
	f := &ratchetReceiverFixture{localHash: local.Hash(), remoteHash: remote.Hash(), now: 1_000_000}
	f.local, err = dataplanegarlic.NewRatchetManager(local, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.local.ReleaseSensitive)
	f.remote, err = dataplanegarlic.NewRatchetManager(remote, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.remote.ReleaseSensitive)
	public := remote.X25519Public()
	packet, err := f.local.Encrypt(make([]byte, 2048), f.remoteHash, public[:], uint16(foundation.CryptoX25519), nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.remote.Receive(make([]byte, 2048), make([]byte, 2048), packet, f.now)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Candidate.Discard()
	if _, err := f.remote.CommitNew(result.Candidate, f.localHash, f.now); err != nil {
		t.Fatal(err)
	}
	f.newSessionReply = result.Reply
	f.receiver, err = NewGarlicReceiver(GarlicReceiverConfig{
		Service: NewService(Sinks{}), ReplyKeys: dataplanegarlic.NewReplyKeyRegistry(1), Now: func() uint64 { return f.now },
		Destinations: map[foundation.Hash]GarlicDestination{f.localHash: {
			Ratchet: f.local,
			ReserveRatchetReply: func(target foundation.Hash) (RatchetReplyReservation, error) {
				if target != f.remoteHash {
					t.Fatalf("reply target = %x, want %x", target, f.remoteHash)
				}
				if f.reserveErr != nil {
					return nil, f.reserveErr
				}
				return dataPlaneReplyReservation(func(_ context.Context, packet []byte) error {
					f.replies = append(f.replies, append([]byte(nil), packet...))
					return nil
				}), nil
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.receiver.ReleaseSensitive)
	return f
}

func (f *ratchetReceiverFixture) receive(packet []byte) error {
	payload := make([]byte, 4+len(packet))
	binary.BigEndian.PutUint32(payload, uint32(len(packet)))
	copy(payload[4:], packet)
	return f.receiver.HandleGarlic(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic}, Payload: payload})
}

func (f *ratchetReceiverFixture) establish(t *testing.T) {
	t.Helper()
	if err := f.receive(f.newSessionReply); err != nil {
		t.Fatal(err)
	}
	if len(f.replies) != 1 {
		t.Fatalf("NSR confirmations = %d, want 1", len(f.replies))
	}
	got, err := f.remote.Receive(make([]byte, 2048), nil, f.replies[0], f.now)
	if err != nil || got.NewSession || len(got.Payload) != 0 || got.Peer != f.localHash {
		t.Fatalf("NSR confirmation = %#v, %v", got, err)
	}
	f.replies = nil
}

func TestGarlicReceiverConfirmsNewSessionReplyWithoutApplicationTraffic(t *testing.T) {
	f := newRatchetReceiverFixture(t)
	f.establish(t)
}

func TestGarlicReceiverAcknowledgesRequestedMessages(t *testing.T) {
	for _, withClove := range []bool{false, true} {
		name := "ack-only"
		if withClove {
			name = "application-clove"
		}
		t.Run(name, func(t *testing.T) {
			f := newRatchetReceiverFixture(t)
			f.establish(t)
			var payload []byte
			delivered := false
			f.receiver.service.SetDestinationSink(func(from, to foundation.Hash, message foundation.I2NPMessage) error {
				data, err := foundation.I2NPParseData(message.Payload)
				if err != nil {
					return err
				}
				if from != f.remoteHash || to != f.localHash || !bytes.Equal(data.Data, []byte("message")) {
					t.Fatalf("delivered message = %x to %x: %x", from, to, message.Payload)
				}
				delivered = true
				return nil
			})
			if withClove {
				content := []byte("message")
				data := make([]byte, 4+len(content))
				binary.BigEndian.PutUint32(data, uint32(len(content)))
				copy(data[4:], content)
				var err error
				payload, err = appendRatchetGarlicClove(make([]byte, 256), dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryDestination, To: f.localHash}, foundation.I2NPMessage{
					Header: foundation.I2NPHeader{Type: foundation.I2NPData, ID: 1, Expiration: f.now + 1000}, Payload: data,
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			packet, err := f.remote.EncryptExisting(make([]byte, 512), f.localHash, payload, dataplanegarlic.RatchetOptions{ACKRequest: true}, f.now)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.receive(packet); err != nil {
				t.Fatal(err)
			}
			if delivered != withClove || len(f.replies) != 1 {
				t.Fatalf("delivered=%t replies=%d, want delivered=%t replies=1", delivered, len(f.replies), withClove)
			}
			got, err := f.remote.Receive(make([]byte, 512), nil, f.replies[0], f.now)
			if err != nil || len(got.ACKs) != 1 || got.ACKs[0] != (dataplanegarlic.RatchetACK{TagSet: 0, Message: 0}) || got.ReplyRequested {
				t.Fatalf("ratchet ACK = %#v, %v", got, err)
			}
			ackOnly, err := f.remote.EncryptExisting(make([]byte, 512), f.localHash, nil, dataplanegarlic.RatchetOptions{ACKs: got.ACKs}, f.now)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.receive(ackOnly); err != nil || len(f.replies) != 1 {
				t.Fatalf("ACK-only packet triggered a response: replies=%d error=%v", len(f.replies), err)
			}
		})
	}
}

func TestGarlicReceiverCompletesRekeyWithoutApplicationReply(t *testing.T) {
	f := newRatchetReceiverFixture(t)
	f.establish(t)
	packet, err := f.remote.EncryptExisting(make([]byte, 512), f.localHash, nil, dataplanegarlic.RatchetOptions{RequestDH: true}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.receive(packet); err != nil || len(f.replies) != 1 {
		t.Fatalf("rekey-only packet: replies=%d error=%v", len(f.replies), err)
	}
	if _, err := f.remote.Receive(make([]byte, 512), nil, f.replies[0], f.now); err != nil {
		t.Fatal(err)
	}
	packet, err = f.remote.EncryptExisting(make([]byte, 512), f.localHash, nil, dataplanegarlic.RatchetOptions{ACKRequest: true}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.receive(packet); err != nil || len(f.replies) != 2 {
		t.Fatalf("new tagset packet: replies=%d error=%v", len(f.replies), err)
	}
	got, err := f.remote.Receive(make([]byte, 512), nil, f.replies[1], f.now)
	if err != nil || len(got.ACKs) != 1 || got.ACKs[0] != (dataplanegarlic.RatchetACK{TagSet: 1, Message: 0}) {
		t.Fatalf("new tagset ACK = %#v, %v", got, err)
	}
}

func TestGarlicReceiverDeliversPayloadWhenACKAdmissionFails(t *testing.T) {
	f := newRatchetReceiverFixture(t)
	f.establish(t)
	delivered := false
	f.receiver.service.SetDestinationSink(func(_, _ foundation.Hash, message foundation.I2NPMessage) error {
		data, err := foundation.I2NPParseData(message.Payload)
		delivered = err == nil && bytes.Equal(data.Data, []byte("deliver despite overload"))
		return err
	})
	content := []byte("deliver despite overload")
	data := make([]byte, 4+len(content))
	binary.BigEndian.PutUint32(data, uint32(len(content)))
	copy(data[4:], content)
	payload, err := appendRatchetGarlicClove(make([]byte, 256), dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryDestination, To: f.localHash}, foundation.I2NPMessage{
		Header: foundation.I2NPHeader{Type: foundation.I2NPData, ID: 1, Expiration: f.now + 1000}, Payload: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	packet, err := f.remote.EncryptExisting(make([]byte, 512), f.localHash, payload, dataplanegarlic.RatchetOptions{ACKRequest: true}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.reserveErr = ErrRoutePreparationBusy
	if err := f.receive(packet); !errors.Is(err, ErrRoutePreparationBusy) || !delivered || len(f.replies) != 0 {
		t.Fatalf("overloaded ACK admission: delivered=%t replies=%d error=%v", delivered, len(f.replies), err)
	}
}

type dataPlaneDirectSender func(context.Context, dataplanestreamingtunnel.Delivery) error

func (f dataPlaneDirectSender) SendTunnel(ctx context.Context, delivery dataplanestreamingtunnel.Delivery) error {
	return f(ctx, delivery)
}

func TestRatchetGarlicClovesMatchI2PDCompactBlocks(t *testing.T) {
	const fixtureHex = "0b000d0001010203040000000aaabbcc" +
		"0b002c20" +
		"1111111111111111111111111111111111111111111111111111111111111111" +
		"14050607080000000bddee"
	fixture, err := hex.DecodeString(fixtureHex)
	if err != nil {
		t.Fatal(err)
	}
	cloves, err := parseRatchetGarlicCloves(fixture)
	if err != nil {
		t.Fatal(err)
	}
	ratchetGarlicClovesMatchI2PDCompactBlocksRejected := len(cloves) != 2 || cloves[0].Delivery.Type != dataplanegarlic.DeliveryLocal ||
		cloves[0].Message.Header.Type != foundation.I2NPDatabaseStore || cloves[0].Message.Header.ID != 0x01020304 ||
		cloves[0].Message.Header.Expiration != 10_000
	if !ratchetGarlicClovesMatchI2PDCompactBlocksRejected {
		ratchetGarlicClovesMatchI2PDCompactBlocksRejected = !bytes.Equal(cloves[0].Message.Payload, []byte{0xaa, 0xbb, 0xcc})
	}
	if ratchetGarlicClovesMatchI2PDCompactBlocksRejected {
		t.Fatalf("LeaseSet clove = %#v", cloves[0])
	}
	var destination foundation.Hash
	for index := range destination {
		destination[index] = 0x11
	}
	ratchetGarlicClovesMatchI2PDCompactBlocksRejected = cloves[1].Delivery.Type != dataplanegarlic.DeliveryDestination || cloves[1].Delivery.To != destination ||
		cloves[1].Message.Header.Type != foundation.I2NPData || cloves[1].Message.Header.ID != 0x05060708 ||
		cloves[1].Message.Header.Expiration != 11_000
	if !ratchetGarlicClovesMatchI2PDCompactBlocksRejected {
		ratchetGarlicClovesMatchI2PDCompactBlocksRejected = !bytes.Equal(cloves[1].Message.Payload, []byte{0xdd, 0xee})
	}
	if ratchetGarlicClovesMatchI2PDCompactBlocksRejected {
		t.Fatalf("Data clove = %#v", cloves[1])
	}

	encoded := make([]byte, len(fixture))
	first, err := appendRatchetGarlicClove(encoded, dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, cloves[0].Message)
	if err != nil {
		t.Fatal(err)
	}
	second, err := appendRatchetGarlicClove(encoded[len(first):], dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryDestination, To: destination}, cloves[1].Message)
	if err != nil {
		t.Fatal(err)
	}
	if got := encoded[:len(first)+len(second)]; !bytes.Equal(got, fixture) {
		t.Fatalf("compact blocks = %x, want %x", got, fixture)
	}
}

func TestDestinationDataUsesI2CPGzipHeader(t *testing.T) {
	payload := []byte("native-streaming-payload")
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	gzipPayload := compressed.Bytes()
	binary.BigEndian.PutUint16(gzipPayload[4:6], 1234)
	binary.BigEndian.PutUint16(gzipPayload[6:8], 5678)
	gzipPayload[9] = dataplanestreamingtunnel.ProtocolStreaming
	data := make([]byte, 4+len(gzipPayload))
	binary.BigEndian.PutUint32(data[:4], uint32(len(gzipPayload)))
	copy(data[4:], gzipPayload)
	protocol, fromPort, toPort, decoded, lease, err := parseDestinationData(data)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if protocol != dataplanestreamingtunnel.ProtocolStreaming || fromPort != 1234 || toPort != 5678 || !bytes.Equal(decoded, payload) {
		t.Fatalf("decoded Data = protocol %d ports %d/%d payload %q", protocol, fromPort, toPort, decoded)
	}

	encoded, err := marshalDestinationDataTo(make([]byte, 256), dataplanestreamingtunnel.Delivery{
		Protocol: dataplanestreamingtunnel.ProtocolStreaming, FromPort: 1234, ToPort: 5678, Payload: payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded[4:8], []byte{0x1f, 0x8b, 0x08, 0x00}) || encoded[13] != dataplanestreamingtunnel.ProtocolStreaming {
		t.Fatalf("I2CP gzip header = %x", encoded[4:14])
	}
	_, _, _, roundTrip, storedLease, err := parseDestinationData(encoded)
	if err != nil || !bytes.Equal(roundTrip, payload) {
		t.Fatalf("stored-block round trip = %q, %v", roundTrip, err)
	}
	storedLease.Release()
	if allocs := testing.AllocsPerRun(100, func() {
		_, _, _, _, l, _ := parseDestinationData(encoded)
		l.Release()
	}); allocs != 0 {
		t.Fatalf("stored-block parseDestinationData allocs = %v, want 0", allocs)
	}
	corrupted := append([]byte(nil), encoded...)
	corrupted[len(corrupted)-5] ^= 0xff
	if _, _, _, _, _, err = parseDestinationData(corrupted); !errors.Is(err, ErrGarlicPacket) {
		t.Fatalf("corrupted stored-block CRC error = %v, want %v", err, ErrGarlicPacket)
	}
}

func BenchmarkParseDestinationDataStoredBlock(b *testing.B) {
	payload := bytes.Repeat([]byte("ivnp-streaming-data-"), 64)
	encoded, err := marshalDestinationDataTo(make([]byte, 4+destinationDataHeaderLen+len(payload)), dataplanestreamingtunnel.Delivery{
		Protocol: dataplanestreamingtunnel.ProtocolStreaming, FromPort: 1234, ToPort: 5678, Payload: payload,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		_, _, _, _, lease, err := parseDestinationData(encoded)
		if err != nil {
			b.Fatal(err)
		}
		lease.Release()
	}
}

func BenchmarkParseDestinationDataCompressed(b *testing.B) {
	payload := bytes.Repeat([]byte("ivnp-streaming-data-"), 64)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(payload); err != nil {
		b.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		b.Fatal(err)
	}
	gzipPayload := compressed.Bytes()
	binary.BigEndian.PutUint16(gzipPayload[4:6], 1234)
	binary.BigEndian.PutUint16(gzipPayload[6:8], 5678)
	gzipPayload[9] = dataplanestreamingtunnel.ProtocolStreaming
	data := make([]byte, 4+len(gzipPayload))
	binary.BigEndian.PutUint32(data[:4], uint32(len(gzipPayload)))
	copy(data[4:], gzipPayload)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		_, _, _, _, lease, err := parseDestinationData(data)
		if err != nil {
			b.Fatal(err)
		}
		lease.Release()
	}
}

func TestHandleDestinationDataAcceptsDelayedStreamingSYN(t *testing.T) {
	clientDestination, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	serverDestination, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		clientDestination.ReleaseSensitive()
		serverDestination.ReleaseSensitive()
	})

	serverDestinations := NewDestinationManager()
	t.Cleanup(func() { _ = serverDestinations.Close() })
	serverSession, err := serverDestinations.Create(DestinationSessionConfig{
		Default: true,
		Streaming: dataplanestreamingtunnel.TunnelNetworkConfig{
			Destination: serverDestination,
			Sender: dataPlaneDirectSender(func(context.Context, dataplanestreamingtunnel.Delivery) error {
				return nil
			}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := serverSession.ListenI2P(context.Background(), ":80")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	serverHash := serverDestination.Hash()
	serverGarlic := dataplanegarlic.NewSessionManager(dataplanegarlic.SessionManagerConfig{})
	t.Cleanup(func() { _ = serverGarlic.Close() })
	receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
		Service: NewService(Sinks{}),
		Destinations: map[foundation.Hash]GarlicDestination{
			serverHash: {Sessions: serverGarlic},
		},
		ReplyKeys: dataplanegarlic.NewReplyKeyRegistry(1),
		Now:       func() uint64 { return 1_000 },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.ReleaseSensitive)

	clientIdentity, err := clientDestination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	clientRaw := append([]byte(nil), clientIdentity.Bytes()...)
	signatureLen, ok := clientDestination.SigningKeyType().SignatureLen()
	if !ok {
		t.Fatal("client signing type has no signature length")
	}
	options := make([]byte, 0, 2+len(clientRaw)+2+signatureLen)
	options = append(options, 0, 0)
	options = append(options, clientRaw...)
	options = append(options, 0x06, 0xc2)
	options = append(options, make([]byte, signatureLen)...)
	packet := dataplanestreaming.Packet{
		ReceiveStreamID: 1,
		Sequence:        0,
		NACKCount:       8,
		NACKs:           append([]byte(nil), serverHash[:]...),
		Flags: dataplanestreamingtunnel.FlagSynchronize | dataplanestreamingtunnel.FlagNoACK |
			dataplanestreamingtunnel.FlagDelayRequested | dataplanestreamingtunnel.FlagFromIncluded |
			dataplanestreamingtunnel.FlagMaxPacketSize | dataplanestreamingtunnel.FlagSignatureIncluded,
		Options: options,
	}
	wire := make([]byte, packet.EncodedLen())
	if _, err = packet.MarshalTo(wire); err != nil {
		t.Fatal(err)
	}
	signature, err := clientDestination.Sign(wire)
	if err != nil {
		t.Fatal(err)
	}
	signatureOffset := dataplanestreaming.HeaderLen + len(packet.NACKs) + 2 + len(clientRaw) + 2
	copy(wire[signatureOffset:signatureOffset+len(signature)], signature)

	data, err := marshalDestinationDataTo(make([]byte, foundation.I2NPI2PDMaxPayload), dataplanestreamingtunnel.Delivery{
		Protocol: dataplanestreamingtunnel.ProtocolStreaming,
		FromPort: 1234,
		ToPort:   80,
		Payload:  wire,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = receiver.HandleDestinationData(clientDestination.Hash(), serverHash, foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData},
		Payload: data,
	}, serverDestinations); err != nil {
		t.Fatal(err)
	}
	connection, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if connection == nil {
		t.Fatal("delayed SYN did not create a stream")
	}
}

func TestStreamingTunnelSenderReleasesScratchBeforeTunnelIO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const now = uint64(1_000)
		const blockedSends = 64
		entered := make(chan struct{}, blockedSends)
		release := make(chan struct{})
		unblockedProbe := make(chan struct{})
		var calls int
		var callsMu sync.Mutex
		bridge := &dataPlaneTunnelSender{handle: func(context.Context, foundation.I2NPMessage) error {
			callsMu.Lock()
			calls++
			current := calls
			callsMu.Unlock()
			if current <= blockedSends {
				entered <- struct{}{}
				<-release
				return nil
			}
			close(unblockedProbe)
			return nil
		}}
		runtime := dataplanetunnel.NewRuntime(dataplanetunnel.RuntimeConfig{Sender: bridge, Now: func() uint64 { return now }})
		const outboundID = uint32(91)
		circuit, err := runtime.RegisterOutbound(dataplanetunnel.OutboundCircuit{ID: outboundID, FirstHop: foundation.Hash{1}, NextTunnelID: 2})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { runtime.RemoveCircuit(circuit) })
		owner := foundation.Hash{1}
		remote := foundation.Hash{2}
		sender, err := NewPreparedRouteSender(PreparedRouteSenderConfig{
			Owner:   owner,
			Garlic:  dataplanegarlic.NewSessionManager(dataplanegarlic.SessionManagerConfig{}),
			Tunnels: runtime,
			Now:     func() uint64 { return now },
			NextID:  func() (uint32, error) { return 1, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(sender.ReleaseSensitive)
		if err := sender.InstallRoute(PreparedRoute{
			Owner:      owner,
			Remote:     remote,
			Generation: 1,
			KeyType:    foundation.CryptoX25519,
			KeyData:    bytes.Repeat([]byte{9}, 32),
			Circuit:    circuit,
			Gateway:    foundation.Hash{1},
			TunnelID:   3,
			Expires:    now + 1_000,
		}); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, blockedSends)
		for range blockedSends {
			go func() {
				done <- sender.SendRatchetReply(t.Context(), remote, []byte{0xaa})
			}()
		}
		for range blockedSends {
			<-entered
		}
		probeDone := make(chan error, 1)
		go func() {
			probeDone <- sender.SendRatchetReply(t.Context(), remote, []byte{0xbb})
		}()
		synctest.Wait()
		select {
		case <-unblockedProbe:
		default:
			close(release)
			t.Fatal("scratch remained held during tunnel I/O and blocked subsequent send")
		}
		if err := <-probeDone; err != nil {
			close(release)
			t.Fatal(err)
		}
		close(release)
		for range blockedSends {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestGarlicReceiverDeliversConcurrentNewSessionPayloads(t *testing.T) {
	const now = uint64(1_000_000)
	initiator, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	responder, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	initiatorHash, responderHash := initiator.Hash(), responder.Hash()
	responderKey := responder.X25519Public()
	left, err := dataplanegarlic.NewRatchetManager(initiator, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	right, err := dataplanegarlic.NewRatchetManager(responder, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		left.ReleaseSensitive()
		right.ReleaseSensitive()
		initiator.ReleaseSensitive()
		responder.ReleaseSensitive()
	})
	data, err := marshalDestinationDataTo(make([]byte, 256), dataplanestreamingtunnel.Delivery{
		From: initiatorHash, To: responderHash, Protocol: dataplanestreamingtunnel.ProtocolStreaming,
	})
	if err != nil {
		t.Fatal(err)
	}
	set := signedDataPlaneLeaseSet2(t, initiator, now)
	storePayload, err := foundation.NetworkDatabaseMarshalDatabaseStore(initiatorHash, foundation.I2NPStoreLeaseSet2, set, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	store := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 2, Expiration: now + 1_000}, Payload: storePayload}
	static := initiator.X25519Public()
	observed := foundation.Sum(static[:])
	if target, targetErr := ratchetReplyTarget([]dataplanegarlic.Clove{{Delivery: dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, Message: store}}, observed); targetErr != nil || target != initiatorHash {
		t.Fatalf("valid LS2 binding target = %x, %v", target, targetErr)
	}
	forgedPayload := append([]byte(nil), store.Payload...)
	forgedPayload[len(forgedPayload)-1] ^= 1
	forged := store
	forged.Payload = forgedPayload
	if _, targetErr := ratchetReplyTarget([]dataplanegarlic.Clove{{Delivery: dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, Message: forged}}, observed); !errors.Is(targetErr, ErrGarlicPacket) {
		t.Fatalf("forged LS2 binding error = %v, want %v", targetErr, ErrGarlicPacket)
	}
	newPacket := func(storeID, dataID uint32) []byte {
		t.Helper()
		packetStore := store
		packetStore.Header.ID = storeID
		message := foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPData, ID: dataID, Expiration: now + 1_000}, Payload: data}
		payload := make([]byte, 2*foundation.NetworkDatabaseMaxLeaseSetBytes)
		first, appendErr := appendRatchetGarlicClove(payload, dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, packetStore)
		if appendErr != nil {
			t.Fatal(appendErr)
		}
		second, appendErr := appendRatchetGarlicClove(payload[len(first):], dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryDestination, To: responderHash}, message)
		if appendErr != nil {
			t.Fatal(appendErr)
		}
		payload = payload[:len(first)+len(second)]
		packet, encryptErr := left.Encrypt(make([]byte, foundation.I2NPI2PDMaxPayload-4), responderHash, responderKey[:], uint16(foundation.CryptoX25519), payload, now)
		if encryptErr != nil {
			t.Fatal(encryptErr)
		}
		return packet
	}
	wrap := func(packet []byte) foundation.I2NPMessage {
		payload := make([]byte, 4+len(packet))
		binary.BigEndian.PutUint32(payload[:4], uint32(len(packet)))
		copy(payload[4:], packet)
		return foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic}, Payload: payload}
	}
	control := new(dataPlaneControlCapture)
	service := NewService(Sinks{Control: control})
	delivered := make([]uint32, 0, 2)
	service.SetDestinationSink(func(_ foundation.Hash, _ foundation.Hash, message foundation.I2NPMessage) error {
		delivered = append(delivered, message.Header.ID)
		return nil
	})
	var replyTarget foundation.Hash
	var reply []byte
	replies := 0
	admitReply := false
	receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
		Service: service, ReplyKeys: dataplanegarlic.NewReplyKeyRegistry(1), Now: func() uint64 { return now },
		Destinations: map[foundation.Hash]GarlicDestination{responderHash: {
			Ratchet: right,
			ReserveRatchetReply: func(target foundation.Hash) (RatchetReplyReservation, error) {
				if !admitReply {
					return nil, ErrRoutePreparationBusy
				}
				return dataPlaneReplyReservation(func(_ context.Context, packet []byte) error {
					replies++
					replyTarget, reply = target, append([]byte(nil), packet...)
					return nil
				}), nil
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	firstPacket := wrap(newPacket(2, 1))
	if err := receiver.HandleGarlic(firstPacket); !errors.Is(err, ErrRoutePreparationBusy) {
		t.Fatalf("reply admission failure = %v", err)
	}
	if right.Stats().Sessions != 0 || len(delivered) != 0 {
		t.Fatal("failed reservation committed or delivered a new session")
	}
	admitReply = true
	for _, message := range []foundation.I2NPMessage{wrap(newPacket(2, 1)), wrap(newPacket(4, 3))} {
		if err = receiver.HandleGarlic(message); err != nil {
			t.Fatal(err)
		}
		admitReply = false
	}
	if len(delivered) != 2 || delivered[0] != 1 || delivered[1] != 3 {
		t.Fatalf("delivered Data IDs = %v, want [1 3]", delivered)
	}
	if len(control.messages) != 2 {
		t.Fatalf("bundled LeaseSet handoffs = %d, want 2", len(control.messages))
	}
	if replies != 1 || replyTarget != initiatorHash || len(reply) == 0 {
		t.Fatalf("New Session replies = %d to %x with %d bytes, want one reply to %x", replies, replyTarget, len(reply), initiatorHash)
	}
	if stats := right.Stats(); stats.Sessions != 1 {
		t.Fatalf("responder sessions = %d, want 1", stats.Sessions)
	}
	if _, err = left.Receive(make([]byte, len(reply)), make([]byte, len(reply)), reply, now); err != nil {
		t.Fatalf("initiator did not transition to Existing Session: %v", err)
	}
	existing, err := left.EncryptExisting(make([]byte, foundation.I2NPI2PDMaxPayload-4), responderHash, []byte{11, 0, 0}, dataplanegarlic.RatchetOptions{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = right.Receive(make([]byte, len(existing)), make([]byte, len(existing)), existing, now); err != nil {
		t.Fatalf("responder rejected Existing Session: %v", err)
	}
}
func signedDataPlaneLegacyLeaseSet(t *testing.T, address foundation.LocalAddress, lease foundation.NetworkDatabaseLease) []byte {
	t.Helper()
	raw, err := foundation.DecodeI2PBase64(address.Destination)
	if err != nil {
		t.Fatal(err)
	}
	identity, _, err := foundation.ParseIdentity(raw)
	if err != nil {
		t.Fatal(err)
	}
	signing, rest := identity.SigningKeyParts()
	if len(rest) != 0 {
		t.Fatal("split fixture signing key")
	}
	unsigned := append(raw, address.EncryptionPublic[:]...)
	unsigned = append(unsigned, signing...)
	unsigned = append(unsigned, 1)
	unsigned = append(unsigned, lease.Gateway[:]...)
	unsigned = binary.BigEndian.AppendUint32(unsigned, lease.TunnelID)
	unsigned = binary.BigEndian.AppendUint64(unsigned, lease.EndDate)
	return append(unsigned, ed25519.Sign(address.SigningPrivate, unsigned)...)
}

func signedDataPlaneLeaseSet2(t *testing.T, destination *foundation.LocalDestination, now uint64) []byte {
	t.Helper()
	identity, err := destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	unsigned := append([]byte(nil), identity.Bytes()...)
	unsigned = binary.BigEndian.AppendUint32(unsigned, uint32(now/1000))
	unsigned = binary.BigEndian.AppendUint16(unsigned, 60)
	unsigned = append(unsigned, 0, 0, 0, 0, 1)
	unsigned = binary.BigEndian.AppendUint16(unsigned, uint16(foundation.CryptoX25519))
	unsigned = binary.BigEndian.AppendUint16(unsigned, 32)
	key := destination.X25519Public()
	unsigned = append(unsigned, key[:]...)
	unsigned = append(unsigned, 1)
	gateway := foundation.Hash{1}
	unsigned = append(unsigned, gateway[:]...)
	unsigned = binary.BigEndian.AppendUint32(unsigned, 1)
	unsigned = binary.BigEndian.AppendUint32(unsigned, uint32(now/1000)+60)
	signature, err := destination.Sign(append([]byte{byte(foundation.I2NPStoreLeaseSet2)}, unsigned...))
	if err != nil {
		t.Fatal(err)
	}
	return append(unsigned, signature...)
}

func TestLegacyGarlicSYNTeachesReceiverSenderLeaseSet(t *testing.T) {
	const now = uint64(1_000)
	senderAddress, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	stored := signedDataPlaneLegacyLeaseSet(t, senderAddress, foundation.NetworkDatabaseLease{
		Gateway: foundation.Hash{1}, TunnelID: 7, EndDate: now + 120_000,
	})
	var nextID uint32
	garlicSessions := dataplanegarlic.NewSessionManager(dataplanegarlic.SessionManagerConfig{})
	t.Cleanup(func() {
		if err := garlicSessions.Close(); err != nil {
			t.Error(err)
		}
	})
	sender, err := NewPreparedRouteSender(PreparedRouteSenderConfig{
		Owner:   senderAddress.Hash,
		Garlic:  garlicSessions,
		Tunnels: preparedTestWriter(func(context.Context, dataplanetunnel.CircuitToken, dataplanetunnel.Block) error { return nil }),
		Now:     func() uint64 { return now },
		NextID: func() (uint32, error) {
			nextID++
			return nextID, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sender.ReleaseSensitive)
	bundle, err := foundation.NetworkDatabaseMarshalDatabaseStore(senderAddress.Hash, foundation.I2NPStoreLeaseSet, stored, 0, foundation.Hash{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	syn := make([]byte, dataplanestreaming.HeaderLen)
	binary.BigEndian.PutUint16(syn[18:20], dataplanestreamingtunnel.FlagSynchronize)
	wire, err := sender.destinationCloveSetTo(make([]byte, foundation.I2NPI2PDMaxPayload), make([]byte, foundation.I2NPI2PDMaxPayload), dataplanestreamingtunnel.Delivery{
		From: senderAddress.Hash, To: foundation.Hash{2}, Protocol: dataplanestreamingtunnel.ProtocolStreaming, Payload: syn,
	}, now+60_000, &PreparedRoute{LocalLeaseSet: bundle})
	if err != nil {
		t.Fatal(err)
	}
	set, err := dataplanegarlic.ParseCloveSet(wire)
	if err != nil {
		t.Fatal(err)
	}
	cloves := set.Cloves()
	first, ok, err := cloves.Next()
	if err != nil || !ok || first.Delivery.Type != dataplanegarlic.DeliveryLocal || first.Message.Header.Type != foundation.I2NPDatabaseStore {
		t.Fatalf("first legacy SYN clove = %#v, %t, %v", first, ok, err)
	}

	control := new(dataPlaneControlCapture)
	service := NewService(Sinks{Control: control})
	service.SetDestinationSink(func(foundation.Hash, foundation.Hash, foundation.I2NPMessage) error { return nil })
	if err = service.HandleGarlicCloveSet(set, now, false); err != nil {
		t.Fatal(err)
	}
	if len(control.messages) != 1 {
		t.Fatalf("local LeaseSet handoffs = %d, want 1", len(control.messages))
	}
	store, err := foundation.I2NPParseDatabaseStore(control.messages[0].Message.Payload)
	if err != nil {
		t.Fatal(err)
	}
	received, err := foundation.NetworkDatabaseParseLeaseSet(store.Data)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := received.Verify()
	if err != nil || !valid || received.Destination.Hash() != senderAddress.Hash {
		t.Fatalf("receiver did not learn an authenticated sender LeaseSet: %v", err)
	}
}

func TestGarlicReceiverConstructorFailureDoesNotReturnSensitiveOwner(t *testing.T) {
	hash := foundation.Sum([]byte("invalid-garlic-destination"))
	receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
		Service: NewService(Sinks{}), ReplyKeys: dataplanegarlic.NewReplyKeyRegistry(1),
		Now: func() uint64 { return 1 }, StaticPrivate: bytes.Repeat([]byte{0x42}, 32),
		Destinations: map[foundation.Hash]GarlicDestination{hash: {}},
	})
	if !errors.Is(err, ErrDataPlaneConfig) || receiver != nil {
		t.Fatalf("NewGarlicReceiver partial failure = %#v, %v", receiver, err)
	}
}

func TestGarlicReceiverDestinationCapacityCanBeReused(t *testing.T) {
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	ratchet, err := dataplanegarlic.NewRatchetManager(local, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer ratchet.ReleaseSensitive()
	receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
		Service: NewService(Sinks{}), ReplyKeys: dataplanegarlic.NewReplyKeyRegistry(1), Now: func() uint64 { return 1 },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.ReleaseSensitive()
	const capacity = 256
	removals := make([]func(), 0, capacity)
	for index := range capacity {
		var hash foundation.Hash
		binary.BigEndian.PutUint32(hash[:4], uint32(index+1))
		remove, err := receiver.RegisterDestination(hash, GarlicDestination{Ratchet: ratchet})
		if err != nil {
			t.Fatalf("register destination %d: %v", index+1, err)
		}
		removals = append(removals, remove)
	}
	overflow := foundation.Hash{0xff}
	if _, err := receiver.RegisterDestination(overflow, GarlicDestination{Ratchet: ratchet}); !errors.Is(err, ErrDataPlaneConfig) {
		t.Fatalf("registration over maximum capacity: %v", err)
	}
	removals[0]()
	remove, err := receiver.RegisterDestination(overflow, GarlicDestination{Ratchet: ratchet})
	if err != nil {
		t.Fatalf("reuse removed destination slot: %v", err)
	}
	remove()
	remove()
	for _, remove := range removals {
		remove()
	}
	remove, err = receiver.RegisterDestination(local.Hash(), GarlicDestination{Ratchet: ratchet})
	if err != nil {
		t.Fatalf("registration after all destinations removed: %v", err)
	}
	receiver.ReleaseSensitive()
	remove()
	if _, ok := receiver.BandwidthSnapshot(local.Hash()); ok {
		t.Fatal("released receiver retained a destination")
	}
	if _, err := receiver.RegisterDestination(local.Hash(), GarlicDestination{Ratchet: ratchet}); !errors.Is(err, ErrDataPlaneConfig) {
		t.Fatalf("registration after receiver release: %v", err)
	}
}

func TestGarlicReceiverUnregisterWaitsForInflightAndReleasesStaticKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const now = uint64(1_800_000_000_000)
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer local.ReleaseSensitive()
		remote, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer remote.ReleaseSensitive()
		other, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer other.ReleaseSensitive()
		ratchet, err := dataplanegarlic.NewRatchetManager(local, dataplanegarlic.RatchetConfig{})
		if err != nil {
			t.Fatal(err)
		}
		defer ratchet.ReleaseSensitive()
		remoteRatchet, err := dataplanegarlic.NewRatchetManager(remote, dataplanegarlic.RatchetConfig{})
		if err != nil {
			t.Fatal(err)
		}
		defer remoteRatchet.ReleaseSensitive()
		otherRatchet, err := dataplanegarlic.NewRatchetManager(other, dataplanegarlic.RatchetConfig{})
		if err != nil {
			t.Fatal(err)
		}
		defer otherRatchet.ReleaseSensitive()

		// Establish an existing-session ratchet between local and remote.
		remotePub := remote.X25519Public()
		initPkt, err := ratchet.Encrypt(make([]byte, 2048), remote.Hash(), remotePub[:], uint16(foundation.CryptoX25519), nil, now)
		if err != nil {
			t.Fatal(err)
		}
		initRes, err := remoteRatchet.Receive(make([]byte, 2048), make([]byte, 2048), initPkt, now)
		if err != nil {
			t.Fatal(err)
		}
		defer initRes.Candidate.Discard()
		if _, err := remoteRatchet.CommitNew(initRes.Candidate, local.Hash(), now); err != nil {
			t.Fatal(err)
		}
		if _, err := ratchet.Receive(make([]byte, 2048), nil, initRes.Reply, now); err != nil {
			t.Fatal(err)
		}

		staticBytes := bytes.Repeat([]byte{0x42}, 32)
		private, err := ecdh.X25519().NewPrivateKey(staticBytes)
		if err != nil {
			t.Fatal(err)
		}
		inFlight := make(chan struct{})
		releaseInFlight := make(chan struct{})
		service := NewService(Sinks{})
		service.SetDestinationSink(func(_, _ foundation.Hash, _ foundation.I2NPMessage) error {
			close(inFlight)
			<-releaseInFlight
			return nil
		})
		receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
			Service: service, ReplyKeys: dataplanegarlic.NewReplyKeyRegistry(1),
			Now: func() uint64 { return now }, StaticPrivate: staticBytes,
		})
		if err != nil {
			t.Fatal(err)
		}
		remove, err := receiver.RegisterDestination(local.Hash(), GarlicDestination{Ratchet: ratchet})
		if err != nil {
			t.Fatal(err)
		}
		removeOther, err := receiver.RegisterDestination(other.Hash(), GarlicDestination{Ratchet: otherRatchet})
		if err != nil {
			t.Fatal(err)
		}

		dataBody := []byte{0, 0, 0, 4, 't', 'e', 's', 't'}
		clovePayload, err := appendRatchetGarlicClove(make([]byte, 256), dataplanegarlic.Delivery{
			Type: dataplanegarlic.DeliveryDestination, To: local.Hash(),
		}, foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 7, Expiration: now + 60_000},
			Payload: dataBody,
		})
		if err != nil {
			t.Fatal(err)
		}
		destPacket, err := remoteRatchet.EncryptExisting(make([]byte, 512), local.Hash(), clovePayload, dataplanegarlic.RatchetOptions{}, now)
		if err != nil {
			t.Fatal(err)
		}
		destOuterPayload := make([]byte, 4+len(destPacket))
		binary.BigEndian.PutUint32(destOuterPayload[:4], uint32(len(destPacket)))
		copy(destOuterPayload[4:], destPacket)
		destGarlic := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 1, Expiration: now + 60_000},
			Payload: destOuterPayload,
		}

		handleDone := make(chan error, 1)
		go func() {
			handleDone <- receiver.HandleGarlic(destGarlic)
		}()
		<-inFlight

		// Unregistering an unrelated destination must not wait for local's in-flight receive.
		removeOther()

		removeDone := make(chan struct{})
		go func() {
			remove()
			close(removeDone)
		}()
		synctest.Wait()
		select {
		case <-removeDone:
			close(releaseInFlight)
			t.Fatal("destination unregister returned during in-flight receive")
		default:
		}
		close(releaseInFlight)
		synctest.Wait()
		select {
		case <-removeDone:
		default:
			t.Fatal("destination unregister did not pass its in-flight barrier")
		}
		if err := <-handleDone; err != nil {
			t.Fatal(err)
		}
		if _, ok := receiver.BandwidthSnapshot(local.Hash()); ok {
			t.Fatal("unregistered destination remained visible in BandwidthSnapshot")
		}

		innerMessage := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 100, Expiration: now + 60_000},
			Payload: []byte{0, 0, 0, 0},
		}
		sealed, err := dataplanegarlicecies.SealRouterMessage(make([]byte, 4096), private.PublicKey().Bytes(), innerMessage, now, bytes.NewReader(bytes.Repeat([]byte{0x77}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		outerPayload := make([]byte, 4+len(sealed))
		binary.BigEndian.PutUint32(outerPayload[:4], uint32(len(sealed)))
		copy(outerPayload[4:], sealed)
		outerGarlic := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 2, Expiration: now + 60_000},
			Payload: outerPayload,
		}

		receiver.ReleaseSensitive()
		receiver.ReleaseSensitive()
		if _, err := receiver.RegisterDestination(local.Hash(), GarlicDestination{Ratchet: ratchet}); !errors.Is(err, ErrDataPlaneConfig) {
			t.Fatalf("RegisterDestination after ReleaseSensitive = %v, want %v", err, ErrDataPlaneConfig)
		}
		if err := receiver.HandleGarlic(outerGarlic); !errors.Is(err, ErrDataPlaneConfig) {
			t.Fatalf("HandleGarlic after ReleaseSensitive = %v, want %v", err, ErrDataPlaneConfig)
		}
	})
}

func TestGarlicReceiverClearsExpiredRatchetPlaintext(t *testing.T) {
	const sentAt = uint64(1_000_000)
	initiator, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(initiator.ReleaseSensitive)
	responder, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(responder.ReleaseSensitive)
	sender, err := dataplanegarlic.NewRatchetManager(initiator, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sender.ReleaseSensitive)
	recipient, err := dataplanegarlic.NewRatchetManager(responder, dataplanegarlic.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(recipient.ReleaseSensitive)
	public := responder.X25519Public()
	packet, err := sender.Encrypt(make([]byte, 2048), responder.Hash(), public[:], uint16(foundation.CryptoX25519), []byte("expired private payload"), sentAt)
	if err != nil {
		t.Fatal(err)
	}
	assertRejectedGarlicScratchCleared(t, GarlicDestination{Ratchet: recipient}, packet, sentAt+301_000)
}

func TestGarlicReceiverClearsRejectedLegacyPlaintext(t *testing.T) {
	tag, key := make([]byte, 32), make([]byte, 32)
	tag[0], key[0] = 7, 8
	sessions := dataplanegarlic.NewSessionManager(dataplanegarlic.SessionManagerConfig{})
	t.Cleanup(func() {
		if err := sessions.Close(); err != nil {
			t.Error(err)
		}
	})
	if !sessions.InboundTags().Put(tag, key, 10) {
		t.Fatal("failed to install inbound session tag")
	}
	packet, err := dataplanegarlic.EncryptExisting(make([]byte, 128), tag, key, []byte("private legacy payload"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Flip the preceding CBC block to change the key flag at plaintext byte 38 from 0 to 2.
	packet[32+16+6] ^= 2
	assertRejectedGarlicScratchCleared(t, GarlicDestination{Sessions: sessions}, packet, 1)
}

func assertRejectedGarlicScratchCleared(t *testing.T, destination GarlicDestination, packet []byte, now uint64) {
	t.Helper()
	hash := foundation.Hash{1}
	control := new(dataPlaneControlCapture)
	service := NewService(Sinks{Control: control})
	delivered := 0
	service.SetDestinationSink(func(foundation.Hash, foundation.Hash, foundation.I2NPMessage) error {
		delivered++
		return nil
	})
	receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
		Service: service, ReplyKeys: dataplanegarlic.NewReplyKeyRegistry(1),
		Now:          func() uint64 { return now },
		Destinations: map[foundation.Hash]GarlicDestination{hash: destination},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.ReleaseSensitive)
	payload := make([]byte, 4+len(packet))
	binary.BigEndian.PutUint32(payload, uint32(len(packet)))
	copy(payload[4:], packet)
	err = receiver.HandleGarlic(foundation.I2NPMessage{Header: foundation.I2NPHeader{Type: foundation.I2NPGarlic}, Payload: payload})
	if !errors.Is(err, ErrGarlicDestination) {
		t.Fatalf("rejected garlic error = %v, want %v", err, ErrGarlicDestination)
	}
	if delivered != 0 || len(control.messages) != 0 {
		t.Fatalf("rejected garlic delivered %d destination messages and %d control messages", delivered, len(control.messages))
	}
}

func TestGarlicReceiverNestedGarlicDeadlockFree(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := uint64(1_800_000_000_000)
		privateBytes := bytes.Repeat([]byte{0x42}, 32)
		private, err := ecdh.X25519().NewPrivateKey(privateBytes)
		if err != nil {
			t.Fatal(err)
		}

		innerMessage := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 100, Expiration: now + 60_000},
			Payload: []byte{0, 0, 0, 0},
		}

		wire := make([]byte, 4096)
		sealed, err := dataplanegarlicecies.SealRouterMessage(wire, private.PublicKey().Bytes(), innerMessage, now, bytes.NewReader(bytes.Repeat([]byte{0x77}, 32)))
		if err != nil {
			t.Fatal(err)
		}

		outerPayload := make([]byte, 4+len(sealed))
		binary.BigEndian.PutUint32(outerPayload[:4], uint32(len(sealed)))
		copy(outerPayload[4:], sealed)
		outerGarlic := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 1, Expiration: now + 60_000},
			Payload: outerPayload,
		}

		service := NewService(Sinks{})
		receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
			Service:       service,
			ReplyKeys:     dataplanegarlic.NewReplyKeyRegistry(1),
			Now:           func() uint64 { return now },
			StaticPrivate: privateBytes,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer receiver.ReleaseSensitive()

		nestedStarted := make(chan struct{})
		proceedInner := make(chan struct{})
		releaseDone := make(chan struct{})
		var dispatchCount int
		service.SetGarlicSink(func(source I2NPSource, msg foundation.I2NPMessage) error {
			dispatchCount++
			if dispatchCount == 1 {
				nestedStarted <- struct{}{}
				<-proceedInner
				return receiver.HandleGarlicFrom(source, msg)
			}
			return receiver.HandleGarlicFrom(source, msg)
		})

		handleErrCh := make(chan error, 1)
		go func() {
			handleErrCh <- receiver.HandleGarlic(outerGarlic)
		}()

		<-nestedStarted
		go func() {
			receiver.ReleaseSensitive()
			close(releaseDone)
		}()
		synctest.Wait()

		close(proceedInner)
		synctest.Wait()

		select {
		case <-releaseDone:
		default:
			t.Fatal("deadlock: ReleaseSensitive did not complete during nested garlic dispatch")
		}

		select {
		case <-handleErrCh:
		default:
			t.Fatal("deadlock: HandleGarlic did not complete during nested garlic dispatch")
		}
	})
}

// TestGarlicReceiverReleaseSensitiveReplyScratchRace exercises concurrent
// HandleGarlicFrom and ReleaseSensitive under -race: Put on the reply-scratch
// pool must not race the field reassignment/cleanup.
func TestGarlicReceiverReleaseSensitiveReplyScratchRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := uint64(1_000_000)
		registry := dataplanegarlic.NewReplyKeyRegistry(128)
		receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
			Service:   NewService(Sinks{}),
			ReplyKeys: registry,
			Now:       func() uint64 { return now },
		})
		if err != nil {
			t.Fatal(err)
		}

		tag := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
		_ = registry.RegisterGarlicReplyKey(dataplanegarlic.GarlicReplyKey{
			Tag:       tag,
			Key:       [32]byte{42},
			ExpiresAt: now + 10_000,
		})

		outer := make([]byte, 4+8+32)
		binary.BigEndian.PutUint32(outer[:4], uint32(8+32))
		copy(outer[4:12], tag[:])
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic},
			Payload: outer,
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = receiver.HandleGarlicFrom(I2NPSource{}, msg)
		}()
		go func() {
			defer wg.Done()
			receiver.ReleaseSensitive()
		}()
		wg.Wait()
		receiver.ReleaseSensitive()
	})
}

func TestGarlicReceiverDeliversLocalDataClovesToDestination(t *testing.T) {
	f := newRatchetReceiverFixture(t)
	f.establish(t)
	var gotFrom, gotTo foundation.Hash
	var gotBody []byte
	f.receiver.service.SetDestinationSink(func(from, to foundation.Hash, message foundation.I2NPMessage) error {
		data, err := foundation.I2NPParseData(message.Payload)
		if err != nil {
			return err
		}
		gotFrom, gotTo = from, to
		gotBody = append(gotBody[:0], data.Data...)
		return nil
	})
	content := []byte("i2pd-local-delivery-syn-ack")
	data := make([]byte, 4+len(content))
	binary.BigEndian.PutUint32(data, uint32(len(content)))
	copy(data[4:], content)
	payload, err := appendRatchetGarlicClove(make([]byte, 256), dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, foundation.I2NPMessage{
		Header: foundation.I2NPHeader{Type: foundation.I2NPData, ID: 77, Expiration: f.now + 1000}, Payload: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	packet, err := f.remote.EncryptExisting(make([]byte, 512), f.localHash, payload, dataplanegarlic.RatchetOptions{}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.receive(packet); err != nil {
		t.Fatalf("receive DeliveryLocal Data clove: %v", err)
	}
	if gotFrom != f.remoteHash || gotTo != f.localHash || !bytes.Equal(gotBody, content) {
		t.Fatalf("delivered = from %x to %x body %q, want from %x to %x body %q", gotFrom, gotTo, gotBody, f.remoteHash, f.localHash, content)
	}
}

func TestGarlicReceiverCorruptedTaggedPacketSkipsNewSessionRetry(t *testing.T) {
	f := newRatchetReceiverFixture(t)
	f.establish(t)

	content := []byte("tagged-auth-check")
	data := make([]byte, 4+len(content))
	binary.BigEndian.PutUint32(data, uint32(len(content)))
	copy(data[4:], content)
	payload, err := appendRatchetGarlicClove(make([]byte, 256), dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal}, foundation.I2NPMessage{
		Header: foundation.I2NPHeader{Type: foundation.I2NPData, ID: 91, Expiration: f.now + 1000}, Payload: data,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify Receive reports TagMatched=true on a corrupted existing-session packet.
	badDirect, err := f.remote.EncryptExisting(make([]byte, 512), f.localHash, payload, dataplanegarlic.RatchetOptions{}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	badDirect[len(badDirect)-1] ^= 0xff
	res, recvErr := f.local.Receive(make([]byte, 512), nil, badDirect, f.now)
	if recvErr == nil || !res.TagMatched {
		t.Fatalf("corrupted tagged Receive = (TagMatched=%t, err=%v), want (true, non-nil)", res.TagMatched, recvErr)
	}

	// Through HandleGarlic, a corrupted tagged packet must fail cleanly without
	// corrupting session state for subsequent valid traffic.
	badViaReceiver, err := f.remote.EncryptExisting(make([]byte, 512), f.localHash, payload, dataplanegarlic.RatchetOptions{}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	badViaReceiver[len(badViaReceiver)-1] ^= 0xff
	if !f.local.HasTag(badViaReceiver) {
		t.Fatal("expected live session tag before HandleGarlic")
	}
	if err := f.receive(badViaReceiver); !errors.Is(err, ErrGarlicDestination) {
		t.Fatalf("corrupted tagged HandleGarlic error = %v, want %v", err, ErrGarlicDestination)
	}

	delivered := false
	f.receiver.service.SetDestinationSink(func(_, _ foundation.Hash, _ foundation.I2NPMessage) error {
		delivered = true
		return nil
	})
	good, err := f.remote.EncryptExisting(make([]byte, 512), f.localHash, payload, dataplanegarlic.RatchetOptions{}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.receive(good); err != nil {
		t.Fatalf("subsequent valid packet failed: %v", err)
	}
	if !delivered {
		t.Fatal("subsequent valid packet was not delivered")
	}
}

func TestRatchetReplyTargetHandlesMixedType5AndMultipleLS2Cloves(t *testing.T) {
	buildLS2WithKeys := func(t *testing.T, dest *foundation.LocalDestination, types []foundation.CryptoKeyType) []byte {
		t.Helper()
		id, err := dest.Identity()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := dest.CryptoPublic(foundation.CryptoX25519)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 0, id.EncodedLen()+8+2+1+len(types)*36+1+40+64)
		buf = append(buf, id.Bytes()...)
		var hdr [8]byte
		binary.BigEndian.PutUint32(hdr[0:4], 1_000)
		binary.BigEndian.PutUint16(hdr[4:6], 600)
		buf = append(buf, hdr[:]...)
		buf = append(buf, 0, 0) // empty options
		buf = append(buf, byte(len(types)))
		for _, kt := range types {
			var k [4]byte
			binary.BigEndian.PutUint16(k[0:2], uint16(kt))
			binary.BigEndian.PutUint16(k[2:4], 32)
			buf = append(buf, k[:]...)
			buf = append(buf, pub[:]...)
		}
		buf = append(buf, 1) // 1 lease
		var lease [40]byte
		lease[0] = 1
		binary.BigEndian.PutUint32(lease[32:36], 9)
		binary.BigEndian.PutUint32(lease[36:40], 1_600)
		buf = append(buf, lease[:]...)
		toSign := append([]byte{3}, buf...)
		sig, err := dest.Sign(toSign)
		if err != nil {
			t.Fatal(err)
		}
		buf = append(buf, sig...)
		return buf
	}
	ls2Clove := func(t *testing.T, dest *foundation.LocalDestination, types []foundation.CryptoKeyType) dataplanegarlic.Clove {
		t.Helper()
		raw := buildLS2WithKeys(t, dest, types)
		store, err := foundation.NetworkDatabaseMarshalDatabaseStore(dest.Hash(), foundation.I2NPStoreLeaseSet2, raw, 0, foundation.Hash{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return dataplanegarlic.Clove{
			Delivery: dataplanegarlic.Delivery{Type: dataplanegarlic.DeliveryLocal},
			Message: foundation.I2NPMessage{
				Header:  foundation.I2NPHeader{Type: foundation.I2NPDatabaseStore, ID: 1, Expiration: 2_000_000},
				Payload: store,
			},
		}
	}

	other, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer other.ReleaseSensitive()
	sender, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer sender.ReleaseSensitive()
	senderPub, err := sender.CryptoPublic(foundation.CryptoX25519)
	if err != nil {
		t.Fatal(err)
	}
	observed := foundation.Sum(senderPub[:])

	// Two LS2 cloves: first belongs to an unrelated destination, second belongs
	// to sender with mixed type 5 + type 4. Must scan past the first clove.
	got, err := ratchetReplyTarget([]dataplanegarlic.Clove{
		ls2Clove(t, other, []foundation.CryptoKeyType{foundation.CryptoX25519}),
		ls2Clove(t, sender, []foundation.CryptoKeyType{foundation.CryptoMLKEM512X25519, foundation.CryptoX25519}),
	}, observed)
	if err != nil || got != sender.Hash() {
		t.Fatalf("ratchetReplyTarget(other + {5,4}) = %x, %v; want %x", got, err, sender.Hash())
	}

	got, err = ratchetReplyTarget([]dataplanegarlic.Clove{
		ls2Clove(t, sender, []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoMLKEM512X25519, foundation.CryptoX25519}),
	}, observed)
	if err != nil || got != sender.Hash() {
		t.Fatalf("ratchetReplyTarget({6,5,4}) = %x, %v; want %x", got, err, sender.Hash())
	}

	if _, err := ratchetReplyTarget([]dataplanegarlic.Clove{
		ls2Clove(t, sender, []foundation.CryptoKeyType{foundation.CryptoMLKEM512X25519}),
	}, observed); !errors.Is(err, ErrGarlicPacket) {
		t.Fatalf("ratchetReplyTarget({5} only) = %v, want ErrGarlicPacket", err)
	}
}
