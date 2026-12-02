package streamingtunnel

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/foundation"
)

type queuedDelivery struct {
	target   *TunnelNetwork
	delivery Delivery
}

// propertyTunnelMedium intercepts all streaming deliveries between two
// TunnelNetworks inside a synctest bubble so the test driver controls
// delivery, reordering, duplication, and packet loss deterministically.
type propertyTunnelMedium struct {
	mu    sync.Mutex
	peers map[foundation.Hash]*TunnelNetwork
	// +checklocks:mu
	queue []queuedDelivery
}

func newPropertyTunnelMedium() *propertyTunnelMedium {
	return &propertyTunnelMedium{
		peers: make(map[foundation.Hash]*TunnelNetwork),
	}
}

func (m *propertyTunnelMedium) register(hash foundation.Hash, network *TunnelNetwork) {
	m.mu.Lock()
	m.peers[hash] = network
	m.mu.Unlock()
}

func (m *propertyTunnelMedium) SendTunnel(_ context.Context, delivery Delivery) error {
	payloadCopy := append([]byte(nil), delivery.Payload...)
	delivery.Payload = payloadCopy
	m.mu.Lock()
	target := m.peers[delivery.To]
	if target != nil {
		m.queue = append(m.queue, queuedDelivery{target: target, delivery: delivery})
	}
	m.mu.Unlock()
	return nil
}

func (m *propertyTunnelMedium) len() int {
	m.mu.Lock()
	n := len(m.queue)
	m.mu.Unlock()
	return n
}

func (m *propertyTunnelMedium) pop(idx int) (queuedDelivery, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.queue) == 0 {
		return queuedDelivery{}, false
	}
	if idx < 0 || idx >= len(m.queue) {
		idx = 0
	}
	item := m.queue[idx]
	m.queue = append(m.queue[:idx], m.queue[idx+1:]...)
	return item, true
}

func (m *propertyTunnelMedium) duplicate(idx int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.queue) == 0 {
		return
	}
	item := m.queue[idx%len(m.queue)]
	dup := item
	dup.delivery.Payload = append([]byte(nil), item.delivery.Payload...)
	m.queue = append(m.queue, dup)
}

func (m *propertyTunnelMedium) reorder(i, j int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.queue) < 2 {
		return
	}
	a := i % len(m.queue)
	b := j % len(m.queue)
	m.queue[a], m.queue[b] = m.queue[b], m.queue[a]
}

func (m *propertyTunnelMedium) drop(idx int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.queue) == 0 {
		return
	}
	i := idx % len(m.queue)
	m.queue = append(m.queue[:i], m.queue[i+1:]...)
}

func (m *propertyTunnelMedium) drainAll(ctx context.Context) int {
	delivered := 0
	for {
		item, ok := m.pop(0)
		if !ok {
			return delivered
		}
		_ = item.target.HandleDelivery(ctx, item.delivery)
		delivered++
	}
}

func advanceVirtualClock(d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	<-timer.C
	synctest.Wait()
}

type streamingPropertyHarness struct {
	rng       *rand.Rand
	medium    *propertyTunnelMedium
	clientNet *TunnelNetwork
	serverNet *TunnelNetwork
	client    net.Conn
	server    net.Conn
	sentHash  [sha256.Size]byte
	totalSent int
}

func newStreamingPropertyHarness(t testing.TB) *streamingPropertyHarness {
	t.Helper()
	clientDest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(clientDest.ReleaseSensitive)

	serverDest, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(serverDest.ReleaseSensitive)

	medium := newPropertyTunnelMedium()
	cfg := func(dest *foundation.LocalDestination) TunnelNetworkConfig {
		return TunnelNetworkConfig{
			Destination:      dest,
			Sender:           medium,
			RetransmitAfter:  100 * time.Millisecond,
			MaxRetries:       12,
			HandshakeTimeout: 5 * time.Second,
			ReadQueue:        128,
		}
	}
	clientNet, err := NewTunnelNetwork(cfg(clientDest))
	if err != nil {
		t.Fatal(err)
	}
	serverNet, err := NewTunnelNetwork(cfg(serverDest))
	if err != nil {
		_ = clientNet.Close()
		t.Fatal(err)
	}
	medium.register(clientDest.Hash(), clientNet)
	medium.register(serverDest.Hash(), serverNet)

	listener, err := serverNet.ListenI2P(context.Background(), ":8080")
	if err != nil {
		_ = clientNet.Close()
		_ = serverNet.Close()
		t.Fatal(err)
	}

	acceptCh := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, aErr := listener.Accept()
		acceptErr <- aErr
		acceptCh <- conn
	}()

	dialCh := make(chan net.Conn, 1)
	dialErr := make(chan error, 1)
	go func() {
		conn, dErr := clientNet.DialI2P(context.Background(), serverNet.B32()+":8080")
		dialErr <- dErr
		dialCh <- conn
	}()

	// Pump handshake packets deterministically until both sides complete.
	for range 32 {
		synctest.Wait()
		if medium.drainAll(context.Background()) == 0 {
			break
		}
	}
	if err := <-dialErr; err != nil {
		t.Fatalf("DialI2P: %v", err)
	}
	if err := <-acceptErr; err != nil {
		t.Fatalf("Accept: %v", err)
	}
	_ = listener.Close()

	return &streamingPropertyHarness{
		rng:       rand.New(rand.NewPCG(0x57ea301, 0x9a0b402)),
		medium:    medium,
		clientNet: clientNet,
		serverNet: serverNet,
		client:    <-dialCh,
		server:    <-acceptCh,
	}
}

func (h *streamingPropertyHarness) checkBudgets(t testing.TB, step int) {
	t.Helper()
	for name, network := range map[string]*TunnelNetwork{"client": h.clientNet, "server": h.serverNet} {
		stats := network.Stats()
		if stats.Connections < 0 || stats.PendingPackets < 0 {
			t.Fatalf("step %d %s: negative stats %+v", step, name, stats)
		}
	}
}

func (h *streamingPropertyHarness) exerciseDeadlines(t testing.TB) {
	t.Helper()
	if err := h.server.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	var one [1]byte
	if _, err := h.server.Read(one[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired Read err = %v, want %v", err, os.ErrDeadlineExceeded)
	}
	if err := h.server.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear ReadDeadline: %v", err)
	}
	if err := h.client.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	if err := h.client.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("clear WriteDeadline: %v", err)
	}
}

func (h *streamingPropertyHarness) driveNetworkStep(ctx context.Context, step int) {
	n := h.medium.len()
	op := h.rng.IntN(100)
	switch {
	case n > 0 && op < 55:
		item, ok := h.medium.pop(h.rng.IntN(n))
		if ok {
			_ = item.target.HandleDelivery(ctx, item.delivery)
		}
	case n > 1 && op < 72:
		h.medium.reorder(h.rng.IntN(n), h.rng.IntN(n))
	case n > 0 && op < 84:
		h.medium.duplicate(h.rng.IntN(n))
	case n > 0 && op < 91:
		// Inject bounded packet loss (7%) so retransmissions recover cleanly.
		h.medium.drop(h.rng.IntN(n))
	default:
		advanceVirtualClock(time.Duration(25+h.rng.IntN(120)) * time.Millisecond)
	}
	synctest.Wait()
	_ = step
}

func TestTunnelNetworkStatefulProperty(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		h := newStreamingPropertyHarness(t)
		ctx := context.Background()

		// Prepare deterministic payload chunks and expected SHA-256 digest.
		const totalChunks = 24
		chunks := make([][]byte, totalChunks)
		sendHasher := sha256.New()
		for i := range totalChunks {
			size := 64 + h.rng.IntN(900)
			chunk := make([]byte, size)
			for j := range chunk {
				chunk[j] = byte(h.rng.Uint32())
			}
			chunks[i] = chunk
			sendHasher.Write(chunk)
			h.totalSent += len(chunk)
		}
		copy(h.sentHash[:], sendHasher.Sum(nil))

		h.exerciseDeadlines(t)

		writeDone := make(chan error, 1)
		go func() {
			for _, chunk := range chunks {
				if _, err := h.client.Write(chunk); err != nil {
					writeDone <- err
					return
				}
			}
			writeDone <- h.client.Close()
		}()

		recvHashCh := make(chan [sha256.Size]byte, 1)
		recvCountCh := make(chan int, 1)
		recvErrCh := make(chan error, 1)
		go func() {
			hasher := sha256.New()
			n, err := io.Copy(hasher, h.server)
			var digest [sha256.Size]byte
			copy(digest[:], hasher.Sum(nil))
			recvHashCh <- digest
			recvCountCh <- int(n)
			recvErrCh <- err
		}()

		// Phase 1: fault-injected chaotic network delivery (reorder, duplicate, drop, RTO ticks).
		for step := range 220 {
			h.driveNetworkStep(ctx, step)
			h.checkBudgets(t, step)
		}

		// Phase 2: heal the link and advance virtual time until stream + close drain completely.
		for range 120 {
			synctest.Wait()
			if h.medium.drainAll(ctx) == 0 {
				select {
				case err := <-recvErrCh:
					if err != nil {
						t.Fatalf("server io.Copy: %v", err)
					}
					goto drained
				default:
					advanceVirtualClock(150 * time.Millisecond)
				}
			}
		}
		t.Fatal("stream did not drain cleanly after healing")

	drained:
		if err := <-writeDone; err != nil {
			t.Fatalf("client write/close: %v", err)
		}
		gotCount := <-recvCountCh
		gotHash := <-recvHashCh
		if gotCount != h.totalSent {
			t.Fatalf("delivered byte count = %d, want %d", gotCount, h.totalSent)
		}
		if gotHash != h.sentHash {
			t.Fatalf("delivered SHA-256 = %x, want %x", gotHash, h.sentHash)
		}

		_ = h.server.Close()
		if err := h.clientNet.Close(); err != nil {
			t.Fatalf("clientNet.Close: %v", err)
		}
		if err := h.serverNet.Close(); err != nil {
			t.Fatalf("serverNet.Close: %v", err)
		}
		if stats := h.clientNet.Stats(); stats.Connections != 0 || stats.PendingPackets != 0 {
			t.Fatalf("clientNet post-close stats = %+v, want zero", stats)
		}
		if stats := h.serverNet.Stats(); stats.Connections != 0 || stats.PendingPackets != 0 {
			t.Fatalf("serverNet post-close stats = %+v, want zero", stats)
		}
	})
}
