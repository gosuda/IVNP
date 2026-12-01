package tunnel

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/packet"
	"gosuda.org/ivnp/internal/pool"
)

func TestGatewayRoundTripsDeliveryInstructions(t *testing.T) {
	var router, gateway [32]byte
	for i := range router {
		router[i] = byte(i + 1)
		gateway[i] = byte(255 - i)
	}
	blocks := []Block{
		{Delivery: DeliveryLocal, Last: true, Data: []byte("local")},
		{Delivery: DeliveryTunnel, Gateway: gateway, TunnelID: 7, Last: true, Data: []byte("tunnel")},
		{Delivery: DeliveryRouter, Gateway: router, Last: true, Data: []byte("router")},
	}
	buf := testPacketBuffer(t)
	defer buf.Release()
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, foundation.I2NPTunnelDataMessageLen)))
	if err := g.Encode(9, blocks, buf); err != nil {
		t.Fatal(err)
	}

	endpoint := NewEndpoint(4, 4096)
	got := make([]Block, len(blocks))
	payload, ok := buf.Payload()
	if !ok {
		t.Fatal("payload unavailable")
	}
	n, err := endpoint.Parse(payload, got, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(blocks) {
		t.Fatalf("deliveries = %d, want %d", n, len(blocks))
	}
	for i := range blocks {
		if got[i].Delivery != blocks[i].Delivery || got[i].TunnelID != blocks[i].TunnelID || got[i].Gateway != blocks[i].Gateway || !got[i].Last || !bytes.Equal(got[i].Data, blocks[i].Data) {
			t.Fatalf("delivery %d = %#v, want %#v", i, got[i], blocks[i])
		}
	}
	// The direct delivery remains a borrowed view into caller packet storage.
	// Its exact offset is not material to the public API, so mutate it to prove aliasing.
	got[0].Data[0] = 'L'
	payload, ok = buf.Payload()
	if !ok || !bytes.Contains(payload, []byte("Local")) {
		t.Fatal("unfragmented delivery did not alias packet storage")
	}
}

func TestGatewayFragmentsAndReassembles(t *testing.T) {
	message := bytes.Repeat([]byte("fragmented message "), 160)
	block := Block{Delivery: DeliveryTunnel, TunnelID: 11, Last: true, Data: message}
	buffers := make([]*packet.Buffer, 4)
	for index := range buffers {
		buffers[index] = testPacketBuffer(t)
	}
	for _, buf := range buffers {
		defer buf.Release()
	}
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, 4*foundation.I2NPTunnelDataMessageLen)))
	n, err := g.Fragment(13, block, buffers)
	if err != nil {
		t.Fatal(err)
	}
	if n < 2 {
		t.Fatalf("fragment count = %d, want at least 2", n)
	}

	endpoint := NewEndpoint(4, len(message))
	out := make([]Block, 1)
	for i := range n - 1 {
		payload, ok := buffers[i].Payload()
		if !ok {
			t.Fatalf("fragment %d payload unavailable", i)
		}
		if count, err := endpoint.Parse(payload, out, uint64(i)); err != nil || count != 0 {
			t.Fatalf("fragment %d = %d, %v", i, count, err)
		}
	}
	payload, ok := buffers[n-1].Payload()
	if !ok {
		t.Fatal("final fragment payload unavailable")
	}
	count, err := endpoint.Parse(payload, out, uint64(n))
	if err != nil || count != 1 {
		t.Fatalf("final fragment = %d, %v", count, err)
	}
	if got := out[0]; got.Delivery != block.Delivery || got.TunnelID != block.TunnelID || got.MessageID == 0 || !got.Last || !bytes.Equal(got.Data, message) {
		t.Fatalf("reassembled block = %#v, want generated nonzero message ID", got)
	}
}

func TestGatewayRejectsTruncatedAndOversizedBlocks(t *testing.T) {
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{1}, foundation.I2NPTunnelDataMessageLen)))
	buf := testPacketBuffer(t)
	defer buf.Release()
	if err := g.Encode(1, []Block{{Delivery: DeliveryLocal, Last: true, Data: bytes.Repeat([]byte{1}, maxBlockBytes)}}, buf); err == nil {
		t.Fatal("oversized block accepted")
	}
	endpoint := NewEndpoint(1, 1)
	if _, err := endpoint.Parse(make([]byte, foundation.I2NPTunnelDataMessageLen-1), nil, 0); err == nil {
		t.Fatal("truncated TunnelData accepted")
	}
}

func TestGatewayRejectsChecksumMismatch(t *testing.T) {
	buf := testPacketBuffer(t)
	defer buf.Release()
	if err := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, foundation.I2NPTunnelDataMessageLen))).Encode(
		1, []Block{{Delivery: DeliveryLocal, Last: true, Data: []byte("authenticated")}}, buf,
	); err != nil {
		t.Fatal(err)
	}
	payload, ok := buf.Payload()
	if !ok {
		t.Fatal("payload unavailable")
	}
	payload[len(payload)-1] ^= 1
	if _, err := NewEndpoint(1, 64).Parse(payload, make([]Block, 1), 0); err != ErrGatewayPayload {
		t.Fatalf("tampered payload error = %v, want %v", err, ErrGatewayPayload)
	}
}

func testPacketBuffer(t *testing.T) *packet.Buffer {
	t.Helper()
	buffer, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
	if !ok {
		t.Fatal("packet buffer acquisition failed")
	}
	return buffer
}

func TestBlockIteratorRejectsUnsupportedInstructionFlags(t *testing.T) {
	for _, payload := range [][]byte{
		{0x10, 0, 0},             // delay requested
		{0x04, 0, 0},             // extended options
		{0x01, 0, 0},             // reserved bit
		{0x80, 0, 0, 0, 1, 0, 0}, // follow-on fragment zero
	} {
		it := NewBlockIterator(payload)
		if _, _, err := it.Next(); err == nil {
			t.Fatalf("accepted unsupported instruction %x", payload[0])
		}
	}
}

type gatewayEntropyReader struct {
	chunk int
	err   error
}

func (r *gatewayEntropyReader) Read(dst []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.chunk > 0 && len(dst) > r.chunk {
		dst = dst[:r.chunk]
	}
	clear(dst)
	return len(dst), nil
}

func TestGatewayPreservesIVAndNormalizesPadding(t *testing.T) {
	reader := new(gatewayEntropyReader)
	buffer := testPacketBuffer(t)
	defer buffer.Release()
	message := []byte("combined entropy")
	if err := NewGateway(reader).Encode(7, []Block{{Delivery: DeliveryLocal, Last: true, Data: message}}, buffer); err != nil {
		t.Fatal(err)
	}
	payload, _ := buffer.Payload()
	if !bytes.Equal(payload[4:4+tunnelIVLen], make([]byte, tunnelIVLen)) {
		t.Fatal("nonzero padding normalization changed the supplied IV")
	}
	out := make([]Block, 1)
	if n, err := NewEndpoint(1, len(message)).Parse(payload, out, 0); err != nil || n != 1 || !bytes.Equal(out[0].Data, message) {
		t.Fatalf("zero-filled entropy did not produce valid nonzero padding: %d, %v", n, err)
	}
}

func TestGatewayCombinedEntropyHandlesShortReadsAndNoPadding(t *testing.T) {
	reader := &gatewayEntropyReader{chunk: 3}
	buffer := testPacketBuffer(t)
	defer buffer.Release()
	message := bytes.Repeat([]byte{0xa5}, maxBlockBytes-3)
	if err := NewGateway(reader).Encode(7, []Block{{Delivery: DeliveryLocal, Last: true, Data: message}}, buffer); err != nil {
		t.Fatal(err)
	}
	payload, _ := buffer.Payload()
	if payload[4+tunnelIVLen+tunnelChecksumLen] != 0 {
		t.Fatal("minimal frame padding did not leave the delimiter in place")
	}
	out := make([]Block, 1)
	if n, err := NewEndpoint(1, len(message)).Parse(payload, out, 0); err != nil || n != 1 || !bytes.Equal(out[0].Data, message) {
		t.Fatalf("short entropy reads corrupted a full frame: %d, %v", n, err)
	}
}

func TestGatewayPropagatesCombinedEntropyFailures(t *testing.T) {
	failure := errors.New("entropy unavailable")
	for _, test := range []struct {
		name   string
		reader io.Reader
		want   error
	}{
		{"empty", bytes.NewReader(nil), io.EOF},
		{"partial", bytes.NewReader(make([]byte, 15)), io.ErrUnexpectedEOF},
		{"failed", &gatewayEntropyReader{err: failure}, failure},
	} {
		t.Run(test.name, func(t *testing.T) {
			buffer := testPacketBuffer(t)
			defer buffer.Release()
			err := NewGateway(test.reader).Encode(7, []Block{{Delivery: DeliveryLocal, Last: true, Data: []byte{1}}}, buffer)
			if !errors.Is(err, test.want) {
				t.Fatalf("entropy failure = %v, want %v", err, test.want)
			}
		})
	}
}

func TestGatewayDefaultEntropyNonZeroPadding(t *testing.T) {
	g := NewGateway(nil)
	endpoint := NewEndpoint(4, 2048)
	out := make([]Block, 1)
	// Test multiple payload lengths to cover every paddingLen%8 remainder plus zero padding.
	lengths := []int{1, 2, 3, 4, 5, 6, 7, 8, 63, 64, maxBlockBytes - 3}
	for _, size := range lengths {
		msg := bytes.Repeat([]byte{0x42}, size)
		buf := testPacketBuffer(t)
		if err := g.Encode(9, []Block{{Delivery: DeliveryLocal, Last: true, Data: msg}}, buf); err != nil {
			buf.Release()
			t.Fatalf("Encode(size=%d): %v", size, err)
		}
		payload, _ := buf.Payload()
		padEnd := len(payload) - (3 + size) - 1
		padding := payload[4+tunnelIVLen+tunnelChecksumLen : padEnd]
		for i, b := range padding {
			if b == 0 {
				buf.Release()
				t.Fatalf("Encode(size=%d): zero byte in padding at %d", size, i)
			}
		}
		n, err := endpoint.Parse(payload, out, 0)
		if err != nil || n != 1 || !bytes.Equal(out[0].Data, msg) {
			buf.Release()
			t.Fatalf("Parse(size=%d) = (%d, %v)", size, n, err)
		}
		buf.Release()
	}
}

func TestEndpointMergedReassemblyOutOfOrderAndConflicts(t *testing.T) {
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, 8*foundation.I2NPTunnelDataMessageLen)))
	var gatewayHash foundation.Hash
	gatewayHash[0] = 0x33
	firstData := []byte("first-half-")
	secondData := []byte("second-half")

	bufFollow := testPacketBuffer(t)
	defer bufFollow.Release()
	if err := g.Encode(13, []Block{{FollowOn: true, MessageID: 700, Fragment: 1, Last: true, Data: secondData}}, bufFollow); err != nil {
		t.Fatal(err)
	}
	bufInit := testPacketBuffer(t)
	defer bufInit.Release()
	if err := g.Encode(13, []Block{{Delivery: DeliveryTunnel, Gateway: gatewayHash, TunnelID: 99, MessageID: 700, Last: false, Data: firstData}}, bufInit); err != nil {
		t.Fatal(err)
	}

	// Out-of-order: follow-on arrives before initial fragment.
	endpoint := NewEndpoint(4, 1024)
	out := make([]Block, 1)
	pFollow, _ := bufFollow.Payload()
	pInit, _ := bufInit.Payload()
	if n, err := endpoint.Parse(pFollow, out, 10); err != nil || n != 0 {
		t.Fatalf("follow-on first = (%d, %v)", n, err)
	}
	n, err := endpoint.Parse(pInit, out, 20)
	if err != nil || n != 1 {
		t.Fatalf("initial second = (%d, %v)", n, err)
	}
	got := out[0]
	if got.Delivery != DeliveryTunnel || got.Gateway != gatewayHash || got.TunnelID != 99 {
		t.Fatalf("reassembled delivery = %#v", got)
	}
	if got.MessageID != 700 || !got.Last || string(got.Data) != "first-half-second-half" {
		t.Fatalf("reassembled payload = %#v", got)
	}

	// Identical duplicate initial fragment succeeds and completes on follow-on.
	if n, err := endpoint.Parse(pInit, out, 30); err != nil || n != 0 {
		t.Fatalf("initial #1 = (%d, %v)", n, err)
	}
	if n, err := endpoint.Parse(pInit, out, 31); err != nil || n != 0 {
		t.Fatalf("duplicate identical initial = (%d, %v)", n, err)
	}
	if n, err := endpoint.Parse(pFollow, out, 32); err != nil || n != 1 || string(out[0].Data) != "first-half-second-half" {
		t.Fatalf("completion after duplicate initial = (%d, %q, %v)", n, out[0].Data, err)
	}

	// Conflicting metadata on duplicate initial fragment rejects and removes partial state.
	bufConflict := testPacketBuffer(t)
	defer bufConflict.Release()
	if err := g.Encode(13, []Block{{Delivery: DeliveryLocal, MessageID: 700, Last: false, Data: firstData}}, bufConflict); err != nil {
		t.Fatal(err)
	}
	pConflict, _ := bufConflict.Payload()
	if n, err := endpoint.Parse(pInit, out, 40); err != nil || n != 0 {
		t.Fatalf("initial before conflict = (%d, %v)", n, err)
	}
	if _, err := endpoint.Parse(pConflict, out, 41); !errors.Is(err, ErrFragment) {
		t.Fatalf("conflicting metadata error = %v, want ErrFragment", err)
	}
	endpoint.reasm.mu.Lock()
	remaining := len(endpoint.reasm.entries)
	endpoint.reasm.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("conflicting metadata retained %d entries, want 0", remaining)
	}
}

func BenchmarkGatewayEncodeDefaultEntropy(b *testing.B) {
	g := NewGateway(nil)
	blocks := []Block{{Delivery: DeliveryLocal, Last: true, Data: bytes.Repeat([]byte{0xab}, 64)}}
	b.ReportAllocs()
	for b.Loop() {
		buf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
		if !ok {
			b.Fatal("packet.Acquire failed")
		}
		if err := g.Encode(9, blocks, buf); err != nil {
			buf.Release()
			b.Fatal(err)
		}
		buf.Release()
	}
}

func BenchmarkEndpointParseLeasedFragmented(b *testing.B) {
	message := bytes.Repeat([]byte("fragmented tunnel payload "), 64)
	g := NewGateway(bytes.NewReader(bytes.Repeat([]byte{0x7f}, 4*foundation.I2NPTunnelDataMessageLen)))
	buffers := make([]*packet.Buffer, 4)
	for i := range buffers {
		buf, ok := packet.Acquire(0, foundation.I2NPTunnelDataMessageLen)
		if !ok {
			b.Fatal("packet.Acquire failed")
		}
		buffers[i] = buf
		defer buf.Release()
	}
	n, err := g.Fragment(13, Block{Delivery: DeliveryLocal, MessageID: 77, Last: true, Data: message}, buffers)
	if err != nil || n < 2 {
		b.Fatalf("Fragment = (%d, %v)", n, err)
	}
	payloads := make([][]byte, n)
	for i := range n {
		p, _ := buffers[i].Payload()
		payloads[i] = append([]byte(nil), p...)
	}
	endpoint := NewEndpoint(16, len(message)+64)
	out := make([]Block, 2)
	leases := make([]*pool.Lease, 2)
	b.ReportAllocs()
	for b.Loop() {
		for i := range n {
			count, err := endpoint.ParseLeased(payloads[i], out, leases, 100)
			if err != nil {
				b.Fatal(err)
			}
			for j := range count {
				if leases[j] != nil {
					leases[j].Release()
					leases[j] = nil
				}
			}
		}
	}
}
