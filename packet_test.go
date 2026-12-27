package ivnp

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

type packetTestInbox struct {
	messages chan *destination.ReceivedMessage
	done     chan struct{}
	once     sync.Once
}

func (s *packetTestInbox) Receive(ctx context.Context) (*destination.ReceivedMessage, error) {
	select {
	case m := <-s.messages:
		return m, nil
	case <-s.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (s *packetTestInbox) Close() error {
	s.once.Do(func() {
		close(s.done)
		for {
			select {
			case m := <-s.messages:
				m.Release()
			default:
				return
			}
		}
	})
	return nil
}

type packetTestEndpoint struct {
	hash    Hash
	inbox   *packetTestInbox
	prepare func(context.Context, Hash) error
}

func (e *packetTestEndpoint) Hash() Hash          { return e.hash }
func (e *packetTestEndpoint) B32() string         { return foundation.B32(e.hash) }
func (e *packetTestEndpoint) Destination() []byte { return nil }
func (e *packetTestEndpoint) DialI2P(context.Context, string) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (e *packetTestEndpoint) ListenI2P(context.Context, string) (net.Listener, error) {
	return nil, net.ErrClosed
}
func (e *packetTestEndpoint) SendMessage(context.Context, destination.Delivery) error {
	return nil
}
func (e *packetTestEndpoint) MarshalDatagramV1To(dst, payload []byte) (int, error) {
	return copy(dst, payload), nil
}
func (e *packetTestEndpoint) MarshalDatagramV2To(dst []byte, _ Hash, payload []byte) (int, error) {
	return copy(dst, payload), nil
}
func (e *packetTestEndpoint) MarshalDatagramV3To(dst, payload []byte) (int, error) {
	return dataplane.DatagramMarshalV3To(dst, e.hash, 3, foundation.Mapping{}, payload)
}
func (e *packetTestEndpoint) DatagramMaxPayload(uint8) (int, error) {
	return MaxSendDatagramSize, nil
}
func (e *packetTestEndpoint) Subscribe(destination.DestinationRoute, int) (destination.MessageSubscription, error) {
	return e.inbox, nil
}
func (e *packetTestEndpoint) SubscribeBounded(destination.DestinationRoute, int, int64, destination.ByteBudget) (destination.MessageSubscription, error) {
	return e.inbox, nil
}
func (e *packetTestEndpoint) PrepareDestination(ctx context.Context, target Hash) error {
	if e.prepare != nil {
		return e.prepare(ctx, target)
	}
	return nil
}
func (e *packetTestEndpoint) Close() error { return e.inbox.Close() }

func newPacketTestDestination(t *testing.T, prepare func(context.Context, Hash) error) (*Destination, *packetTestInbox) {
	t.Helper()
	inbox := &packetTestInbox{messages: make(chan *destination.ReceivedMessage, 16), done: make(chan struct{})}
	localHash := Hash{9}
	endpoint := &packetTestEndpoint{hash: localHash, inbox: inbox, prepare: prepare}
	ctx, cancel := context.WithCancel(context.Background())
	router := &Router{
		defaultNetwork: "i2p",
		packetBudget:   newPacketBudget(1 << 20),
		packetWrites:   make(chan struct{}, 1),
		ctx:            ctx,
		cancel:         cancel,
	}
	dest := &Destination{
		endpoints: map[string]destination.DestinationEndpoint{"i2p": endpoint},
		nets:      []string{"i2p"},
		owner:     router,
		ctx:       ctx,
		cancel:    cancel,
		hash:      localHash,
		b32:       endpoint.B32(),
		resources: make(map[io.Closer]struct{}),
	}
	t.Cleanup(func() {
		if err := dest.Close(); err != nil {
			t.Error(err)
		}
		cancel()
	})
	return dest, inbox
}

func packetTestListen(t *testing.T, prepare func(context.Context, Hash) error) (*PacketConn, *packetTestInbox) {
	t.Helper()
	dest, inbox := newPacketTestDestination(t, prepare)
	conn, err := dest.ListenPacket("udp", ":8000")
	if err != nil {
		t.Fatal(err)
	}
	return conn, inbox
}

func packetTestListenUnauth(t *testing.T, network string) (*UnauthPacketConn, *packetTestInbox) {
	t.Helper()
	dest, inbox := newPacketTestDestination(t, nil)
	conn, err := dest.ListenUnauthPacket(network, ":8000")
	if err != nil {
		t.Fatal(err)
	}
	return conn, inbox
}

func packetTestEnqueue(local Addr, protocol uint8, inbox *packetTestInbox, from Hash, payload []byte) {
	inbox.messages <- destination.NewReceivedMessage(destination.Delivery{From: from, To: local.Hash, FromPort: 42, ToPort: local.Port, Protocol: protocol, Payload: append([]byte(nil), payload...)}, nil)
}

func TestPacketReadDiscardsForgeryAndConsumesTruncatedMessage(t *testing.T) {
	key, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer key.ReleaseSensitive()
	identity, err := key.Identity()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		c, inbox := packetTestListen(t, nil)
		local := c.LocalAddr().(Addr)
		encode := func(target Hash, payload string) []byte {
			b := make([]byte, MaxSendDatagramSize)
			n, err := dataplane.DatagramMarshalV2To(b, target, identity, 2, foundation.Mapping{}, foundation.OfflineSignature{}, []byte(payload), key.Sign)
			if err != nil {
				t.Fatal(err)
			}
			return b[:n]
		}
		valid := encode(local.Hash, "payload")
		forged := append([]byte(nil), valid...)
		forged[len(forged)-1] ^= 1
		packetTestEnqueue(local, 19, inbox, Hash{}, forged)
		packetTestEnqueue(local, 19, inbox, Hash{}, encode(Hash{8}, "wrong target"))
		packetTestEnqueue(local, 19, inbox, Hash{7}, valid)
		packetTestEnqueue(local, 19, inbox, Hash{}, valid)
		packetTestEnqueue(local, 19, inbox, key.Hash(), encode(local.Hash, ""))
		if err = c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		p := make([]byte, 3)
		n, addr, err := c.ReadFrom(p)
		if n != 3 || string(p) != "pay" || !errors.Is(err, ErrMessageTruncated) {
			t.Fatalf("truncated read = %d %q %v", n, p, err)
		}
		if addr != (Addr{Hash: key.Hash(), Port: 42}) {
			t.Fatalf("verified source = %v", addr)
		}
		n, addr, err = c.ReadFrom(nil)
		if n != 0 || err != nil || addr != (Addr{Hash: key.Hash(), Port: 42}) {
			t.Fatalf("empty next message = %d %v %v", n, addr, err)
		}
	})
}

func TestUnsignedPacketClaimsNeverBecomeAuthenticatedSources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			network  string
			protocol uint8
		}{
			{network: "raw", protocol: 18},
			{network: "datagram3", protocol: 20},
		} {
			c, inbox := packetTestListenUnauth(t, tc.network)
			local := c.LocalAddr()
			payload := []byte("raw")
			if tc.protocol == 20 {
				b := make([]byte, 100)
				n, err := dataplane.DatagramMarshalV3To(b, Hash{}, 3, foundation.Mapping{}, payload)
				if err != nil {
					t.Fatal(err)
				}
				payload = b[:n]
			}
			packetTestEnqueue(local, tc.protocol, inbox, Hash{99}, payload)
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 20)
			n, meta, err := c.ReadPacket(b)
			if err != nil || string(b[:n]) != "raw" || meta.ClaimedSource != (Hash{}) || meta.HasClaimedSource != (tc.protocol == 20) || meta.FromPort != 42 {
				t.Fatalf("protocol %d: %q %+v %v", tc.protocol, b[:n], meta, err)
			}
		}
	})
}

func TestPacketReadDeadlineUpdateWakesBlockedReceive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := packetTestListen(t, nil)
		result := make(chan error, 1)
		go func() { _, _, err := c.ReadFrom(nil); result <- err }()
		synctest.Wait()
		if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		err := <-result
		var networkError net.Error
		if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &networkError) || !networkError.Timeout() {
			t.Fatalf("read deadline = %v", err)
		}
	})
}

func TestPacketExtendedDeadlineDoesNotCancelPendingReceive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, inbox := packetTestListenUnauth(t, "raw")
		local := c.LocalAddr()
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { _, _, err := c.ReadPacket(nil); result <- err }()
		synctest.Wait()
		if err := c.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		observation := time.NewTimer(2 * time.Second)
		defer observation.Stop()
		<-observation.C
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("cleared deadline interrupted receive: %v", err)
		default:
		}
		packetTestEnqueue(local, 18, inbox, Hash{}, nil)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	})
}

func TestPacketWriteDeadlineCancelsPendingRoutePreparation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		c, _ := packetTestListen(t, func(ctx context.Context, _ Hash) error {
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		})
		result := make(chan error, 1)
		go func() { _, err := c.WriteTo([]byte("pending"), Addr{Hash: Hash{4}, Port: 9}); result <- err }()
		<-entered
		if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("route preparation deadline = %v", err)
		}
		if err := c.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.WriteTo(make([]byte, MaxSendDatagramSize+1), Addr{Hash: Hash{4}, Port: 9}); !errors.Is(err, ErrMessageTooLarge) {
			t.Fatalf("oversize write before route preparation = %v", err)
		}
	})
}

func TestPacketCloseWakesPendingRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := packetTestListen(t, nil)
		done := make(chan error, 1)
		go func() { _, _, err := c.ReadFrom(nil); done <- err }()
		synctest.Wait()
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read after close = %v", err)
		}
		if err := c.SetReadDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("deadline after close = %v", err)
		}
	})
}

func TestPacketReadFromAddrAndWriteToAddr(t *testing.T) {
	key, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer key.ReleaseSensitive()
	identity, err := key.Identity()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		c, inbox := packetTestListen(t, nil)
		local := c.LocalAddr().(Addr)
		b := make([]byte, MaxSendDatagramSize)
		n, err := dataplane.DatagramMarshalV2To(b, local.Hash, identity, 2, foundation.Mapping{}, foundation.OfflineSignature{}, []byte("typed-msg"), key.Sign)
		if err != nil {
			t.Fatal(err)
		}
		packetTestEnqueue(local, 19, inbox, key.Hash(), b[:n])

		buf := make([]byte, 32)
		gotN, from, err := c.ReadFromAddr(buf)
		if err != nil || gotN != len("typed-msg") || string(buf[:gotN]) != "typed-msg" {
			t.Fatalf("ReadFromAddr = %d %q %v", gotN, buf[:gotN], err)
		}
		if from != (Addr{Hash: key.Hash(), Port: 42}) {
			t.Fatalf("ReadFromAddr source = %v, want %v", from, Addr{Hash: key.Hash(), Port: 42})
		}

		// Truncated ReadFromAddr still reports verified source.
		packetTestEnqueue(local, 19, inbox, key.Hash(), b[:n])
		small := make([]byte, 4)
		gotN, from, err = c.ReadFromAddr(small)
		if gotN != 4 || string(small) != "type" || !errors.Is(err, ErrMessageTruncated) {
			t.Fatalf("truncated ReadFromAddr = %d %q %v", gotN, small, err)
		}
		if from != (Addr{Hash: key.Hash(), Port: 42}) {
			t.Fatalf("truncated ReadFromAddr source = %v", from)
		}

		// WriteToAddr writes directly without net.Addr boxing.
		wrote, err := c.WriteToAddr([]byte("reply"), local)
		if err != nil || wrote != len("reply") {
			t.Fatalf("WriteToAddr = %d %v", wrote, err)
		}
	})
}

func TestPacketDeadlineRearmAndConcurrentReaders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, inbox := packetTestListenUnauth(t, "raw")
		local := c.LocalAddr()

		// Two concurrent readers blocked; a past deadline wakes both.
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				_, _, err := c.ReadPacket(nil)
				errs <- err
			}()
		}
		synctest.Wait()

		// Extend deadline forward, advance past old 1s deadline: neither wakes early.
		if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		firstWait := time.NewTimer(1500 * time.Millisecond)
		defer firstWait.Stop()
		<-firstWait.C
		synctest.Wait()
		select {
		case err := <-errs:
			t.Fatalf("extended deadline woke reader early: %v", err)
		default:
		}

		// Advance past extended 3s deadline: both readers time out.
		secondWait := time.NewTimer(2 * time.Second)
		defer secondWait.Stop()
		<-secondWait.C
		synctest.Wait()
		for i := range 2 {
			err := <-errs
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("reader %d err = %v, want os.ErrDeadlineExceeded", i, err)
			}
		}

		// Clear deadline after expiry: a subsequent read succeeds when data arrives.
		if err := c.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			var p [8]byte
			n, _, err := c.ReadPacket(p[:])
			if err == nil && string(p[:n]) != "after" {
				err = errors.New("unexpected payload")
			}
			done <- err
		}()
		synctest.Wait()
		packetTestEnqueue(local, 18, inbox, Hash{}, []byte("after"))
		if err := <-done; err != nil {
			t.Fatalf("read after deadline rearm = %v", err)
		}
	})
}

func TestPacketOwnerCancelWakesPendingRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dest, _ := newPacketTestDestination(t, nil)
		c, err := dest.ListenPacket("udp", ":8000")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, _, readErr := c.ReadFromAddr(nil)
			done <- readErr
		}()
		synctest.Wait()
		dest.mu.Lock()
		cancelDest := dest.cancel
		dest.mu.Unlock()
		cancelDest()
		synctest.Wait()
		if readErr := <-done; !errors.Is(readErr, net.ErrClosed) {
			t.Fatalf("read after owner cancel = %v, want net.ErrClosed", readErr)
		}
		if setErr := c.SetReadDeadline(time.Time{}); !errors.Is(setErr, net.ErrClosed) {
			t.Fatalf("SetReadDeadline after owner cancel = %v, want net.ErrClosed", setErr)
		}
	})
}

func TestPacketByteBudgetConcurrent(t *testing.T) {
	budget := newPacketBudget(1000)
	if budget.TryReserve(-1) {
		t.Fatal("negative reservation succeeded")
	}
	if budget.TryReserve(1001) {
		t.Fatal("over-limit reservation succeeded")
	}
	if !budget.TryReserve(0) {
		t.Fatal("zero reservation failed")
	}
	if !budget.TryReserve(600) {
		t.Fatal("600 reservation failed")
	}
	if budget.TryReserve(401) {
		t.Fatal("401 reservation over remaining succeeded")
	}
	if !budget.TryReserve(400) {
		t.Fatal("400 reservation failed")
	}
	// Release more than used is safely ignored (no underflow).
	budget.Release(2000)
	if budget.TryReserve(1) {
		t.Fatal("underflowed release incorrectly freed budget")
	}
	budget.Release(1000)
	if !budget.TryReserve(1000) {
		t.Fatal("full reservation after release failed")
	}
	budget.Release(1000)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if budget.TryReserve(100) {
					budget.Release(100)
				}
			}
		}()
	}
	wg.Wait()
	if !budget.TryReserve(1000) {
		t.Fatal("budget leaked after concurrent reserve/release")
	}
}

func TestParseAddrCases(t *testing.T) {
	h := Hash{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	lower := Addr{Hash: h, Port: 8080}.String()
	got, err := ParseAddr(lower)
	if err != nil || got != (Addr{Hash: h, Port: 8080}) {
		t.Fatalf("ParseAddr(%q) = %v, %v", lower, got, err)
	}
	upper := strings.ToUpper(lower)
	got, err = ParseAddr(upper)
	if err != nil || got != (Addr{Hash: h, Port: 8080}) {
		t.Fatalf("ParseAddr(%q) = %v, %v", upper, got, err)
	}
	got, err = ParseAddr(":00080")
	if err != nil || got != (Addr{Port: 80}) {
		t.Fatalf("ParseAddr(:00080) = %v, %v", got, err)
	}

	// Non-canonical trailing bits on 52nd B32 character must be rejected.
	nonCanonBytes := []byte(lower)
	if nonCanonBytes[51] == 'a' {
		nonCanonBytes[51] = 'b'
	} else {
		nonCanonBytes[51] ^= 1
	}
	nonCanon := string(nonCanonBytes)
	if _, err := ParseAddr(nonCanon); !errors.Is(err, ErrAddressInvalid) {
		t.Fatalf("ParseAddr(non-canonical %q) = %v, want ErrAddressInvalid", nonCanon, err)
	}

	for _, bad := range []string{
		"",
		" :80",
		":80 ",
		"example.i2p:80",
		"[::1]:80",
		"a:b:80",
		":",
		":65536",
		":-1",
		":80a",
		strings.Repeat("a", 51) + ".b32.i2p:80",
		strings.Repeat("a", 52) + ".b32.i2x:80",
		strings.Repeat("1", 52) + ".b32.i2p:80",
	} {
		if _, err := ParseAddr(bad); !errors.Is(err, ErrAddressInvalid) {
			t.Fatalf("ParseAddr(%q) = %v, want ErrAddressInvalid", bad, err)
		}
	}
}

type mockBinaryAddrConn struct {
	mockNetConn
	lh Hash
	lp uint16
	rh Hash
	rp uint16
}

func (m *mockBinaryAddrConn) LocalAddrBinary() (foundation.Hash, uint16)  { return m.lh, m.lp }
func (m *mockBinaryAddrConn) RemoteAddrBinary() (foundation.Hash, uint16) { return m.rh, m.rp }

func TestWrapStreamBinaryAddrFastPath(t *testing.T) {
	localHash := Hash{0x11}
	remoteHash := Hash{0x22}
	conn := &mockBinaryAddrConn{
		mockNetConn: mockNetConn{closed: make(chan struct{})},
		lh:          localHash,
		lp:          1234,
		rh:          remoteHash,
		rp:          5678,
	}
	d := &Destination{
		ctx:       context.Background(),
		resources: make(map[io.Closer]struct{}),
	}
	wrapped, err := d.wrapStream(conn, "stream", "i2p")
	if err != nil {
		t.Fatalf("wrapStream(binaryAddrConn) = %v", err)
	}
	defer func() { _ = wrapped.Close() }()
	if wrapped.LocalAddr() != (Addr{Hash: localHash, Port: 1234}) {
		t.Fatalf("LocalAddr = %v", wrapped.LocalAddr())
	}
	if wrapped.RemoteAddr() != (Addr{Hash: remoteHash, Port: 5678}) {
		t.Fatalf("RemoteAddr = %v", wrapped.RemoteAddr())
	}
}

type benchPacketSub struct {
	from     Hash
	to       Hash
	toPort   uint16
	protocol uint8
	template []byte
	buf      []byte
	msg      destination.ReceivedMessage
}

func (s *benchPacketSub) Receive(ctx context.Context) (*destination.ReceivedMessage, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	copy(s.buf, s.template)
	s.msg = destination.ReceivedMessage{
		Delivery: destination.Delivery{
			From:     s.from,
			To:       s.to,
			FromPort: 42,
			ToPort:   s.toPort,
			Protocol: s.protocol,
			Payload:  s.buf[:len(s.template)],
		},
	}
	return &s.msg, nil
}

func (s *benchPacketSub) TryReceive() (*destination.ReceivedMessage, bool, error) {
	copy(s.buf, s.template)
	s.msg = destination.ReceivedMessage{
		Delivery: destination.Delivery{
			From:     s.from,
			To:       s.to,
			FromPort: 42,
			ToPort:   s.toPort,
			Protocol: s.protocol,
			Payload:  s.buf[:len(s.template)],
		},
	}
	return &s.msg, true, nil
}

func (s *benchPacketSub) Close() error { return nil }

type benchPacketEndpoint struct {
	packetTestEndpoint
	sub destination.MessageSubscription
}

func (e *benchPacketEndpoint) SubscribeBounded(destination.DestinationRoute, int, int64, destination.ByteBudget) (destination.MessageSubscription, error) {
	return e.sub, nil
}

func (e *benchPacketEndpoint) Close() error { return nil }

func newBenchPacketConn(b *testing.B, network string, sub destination.MessageSubscription) (*PacketConn, *UnauthPacketConn, *Destination) {
	b.Helper()
	localHash := Hash{9}
	endpoint := &benchPacketEndpoint{
		packetTestEndpoint: packetTestEndpoint{hash: localHash},
		sub:                sub,
	}
	ctx, cancel := context.WithCancel(context.Background())
	router := &Router{
		defaultNetwork: "i2p",
		packetBudget:   newPacketBudget(1 << 20),
		packetWrites:   make(chan struct{}, 16),
		ctx:            ctx,
		cancel:         cancel,
	}
	dest := &Destination{
		endpoints: map[string]destination.DestinationEndpoint{"i2p": endpoint},
		nets:      []string{"i2p"},
		owner:     router,
		ctx:       ctx,
		cancel:    cancel,
		hash:      localHash,
		b32:       endpoint.B32(),
		resources: make(map[io.Closer]struct{}),
	}
	b.Cleanup(func() {
		_ = dest.Close()
		cancel()
	})
	if network == "raw" || network == "datagram3" {
		uc, err := dest.ListenUnauthPacket(network, ":8000")
		if err != nil {
			b.Fatal(err)
		}
		return nil, uc, dest
	}
	pc, err := dest.ListenPacket(network, ":8000")
	if err != nil {
		b.Fatal(err)
	}
	return pc, nil, dest
}

func BenchmarkParseAddr(b *testing.B) {
	h := Hash{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	lowerAddr := Addr{Hash: h, Port: 8080}.String()
	upperAddr := strings.ToUpper(lowerAddr)
	b.Run("LowercaseB32", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := ParseAddr(lowerAddr); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("UppercaseB32", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := ParseAddr(upperAddr); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("PortOnly", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := ParseAddr(":8080"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkPacketSocketWriteTo(b *testing.B) {
	sub := &benchPacketSub{}
	pc, _, dest := newBenchPacketConn(b, "udp", sub)
	target := Addr{Hash: dest.hash, Port: 9000}
	var targetNet net.Addr = target
	payload := make([]byte, 512)
	b.Run("WriteToAddr", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := pc.WriteToAddr(payload, target); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("WriteTo", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := pc.WriteTo(payload, targetNet); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("WriteToAddrWithDeadline", func(b *testing.B) {
		if err := pc.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			if _, err := pc.WriteToAddr(payload, target); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkPacketSocketReadPacket(b *testing.B) {
	payload := []byte("benchmark-datagram-payload-0123456789")
	sub := &benchPacketSub{
		from:     Hash{1},
		to:       Hash{9},
		toPort:   8000,
		protocol: 18,
		template: payload,
		buf:      make([]byte, len(payload)),
	}
	_, uc, _ := newBenchPacketConn(b, "raw", sub)
	dst := make([]byte, 128)
	b.Run("NoDeadline", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := uc.ReadPacket(dst); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("WithDeadline", func(b *testing.B) {
		if err := uc.SetReadDeadline(time.Now().Add(time.Hour)); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := uc.ReadPacket(dst); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkPacketSocketReadFrom(b *testing.B) {
	key, err := foundation.GenerateLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	defer key.ReleaseSensitive()
	identity, err := key.Identity()
	if err != nil {
		b.Fatal(err)
	}
	raw := make([]byte, MaxSendDatagramSize)
	n, err := dataplane.DatagramMarshalV2To(raw, Hash{9}, identity, 2, foundation.Mapping{}, foundation.OfflineSignature{}, []byte("hello"), key.Sign)
	if err != nil {
		b.Fatal(err)
	}
	sub := &benchPacketSub{
		from:     key.Hash(),
		to:       Hash{9},
		toPort:   8000,
		protocol: 19,
		template: raw[:n],
		buf:      make([]byte, n),
	}
	pc, _, _ := newBenchPacketConn(b, "udp", sub)
	dst := make([]byte, 128)
	b.Run("ReadFromAddr", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := pc.ReadFromAddr(dst); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ReadFrom", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := pc.ReadFrom(dst); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkPacketByteBudget(b *testing.B) {
	budget := newPacketBudget(1 << 20)
	b.ReportAllocs()
	for b.Loop() {
		if !budget.TryReserve(1024) {
			b.Fatal("TryReserve failed")
		}
		budget.Release(1024)
	}
}
