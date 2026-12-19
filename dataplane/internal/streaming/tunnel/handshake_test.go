package streamingtunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

type handshakeFeedbackRecorder struct {
	TunnelSender
	established int
	timedOut    int
}

func (f *handshakeFeedbackRecorder) PrepareHandshake(context.Context, foundation.Hash) (HandshakeFeedback, error) {
	return f, nil
}

func (f *handshakeFeedbackRecorder) Established() { f.established++ }
func (f *handshakeFeedbackRecorder) NoResponse()  { f.timedOut++ }

type blockingPrepObserver struct {
	TunnelSender
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (o *blockingPrepObserver) PrepareHandshake(ctx context.Context, _ foundation.Hash) (HandshakeFeedback, error) {
	if o.calls.Add(1) == 1 {
		close(o.started)
	}
	select {
	case <-o.release:
		return &handshakeFeedbackRecorder{TunnelSender: o.TunnelSender}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type handshakeSendFunc func(context.Context, Delivery) error

func (f handshakeSendFunc) SendTunnel(ctx context.Context, delivery Delivery) error {
	return f(ctx, delivery)
}

func TestUnansweredHandshakeBoundsAndReleasesConnection(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		retries    int
		retransmit time.Duration
		want       time.Duration
	}{
		{name: "handshake budget", want: DefaultHandshakeTimeout},
		{name: "retry budget", retries: 1, retransmit: time.Second, want: time.Second},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, err := foundation.GenerateLegacyLocalDestination()
				if err != nil {
					t.Fatal(err)
				}
				feedback := new(handshakeFeedbackRecorder)
				var network *TunnelNetwork
				var connection *tunnelConn
				sends := 0
				sender := handshakeSendFunc(func(context.Context, Delivery) error {
					sends++
					network.mu.RLock()
					for _, candidate := range network.byID {
						connection = candidate
					}
					network.mu.RUnlock()
					return nil
				})
				feedback.TunnelSender = sender
				network, err = NewTunnelNetwork(TunnelNetworkConfig{Destination: local, Sender: sender, HandshakeObserver: feedback, MaxRetries: scenario.retries, RetransmitAfter: scenario.retransmit})
				if err != nil {
					t.Fatal(err)
				}
				defer network.Close()
				started := time.Now()
				_, err = network.DialI2P(t.Context(), net.JoinHostPort(foundation.B32(foundation.Hash{1}), "80"))
				var timeout net.Error
				if !errors.As(err, &timeout) || !timeout.Timeout() {
					t.Fatalf("silent SYN = %v; want timeout", err)
				}
				if elapsed := time.Since(started); elapsed != scenario.want {
					t.Fatalf("handshake lasted %v; want %v", elapsed, scenario.want)
				}
				synctest.Wait()
				if feedback.timedOut != 1 || feedback.established != 0 {
					t.Fatalf("feedback = %+v", feedback)
				}
				if connection == nil {
					t.Fatal("SYN never reached sender")
				}
				if !connection.isDone() || connection.retryDue() != 0 || connection.pendingCount != 0 || len(connection.coldState.synchronize) != 0 { // +checklocksignore
					t.Fatal("failed handshake retained connection or retry packet ownership")
				}
				if network.Stats().Connections != 0 {
					t.Fatal("failed handshake remained registered")
				}
				sent := sends
				<-time.After(2 * DefaultHandshakeTimeout)
				synctest.Wait()
				if sends != sent {
					t.Fatalf("abandoned handshake sent %d more packets", sends-sent)
				}
			})
		})
	}
}

func TestCanceledHandshakeDoesNotReportRouteFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		feedback := new(handshakeFeedbackRecorder)
		sender := &blockingTunnelSender{started: make(chan struct{})}
		feedback.TunnelSender = sender
		network, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: local, Sender: sender, HandshakeObserver: feedback})
		if err != nil {
			t.Fatal(err)
		}
		defer network.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := network.DialI2P(ctx, net.JoinHostPort(foundation.B32(foundation.Hash{1}), "80"))
			result <- err
		}()
		<-sender.started
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled SYN = %v", err)
		}
		synctest.Wait()
		if feedback.timedOut != 0 {
			t.Fatal("caller cancellation penalized route")
		}
		if network.Stats().Connections != 0 {
			t.Fatal("canceled handshake remained registered")
		}
	})
}

func TestSignedResetRejectsHandshakeWithoutReplyStreamID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, time.Second)
		feedback := &handshakeFeedbackRecorder{TunnelSender: fabric}
		client.handshakeObserver = feedback
		client.sender = handshakeSendFunc(func(ctx context.Context, delivery Delivery) error {
			packet, err := dataplanestreaming.Parse(delivery.Payload)
			if err != nil {
				return err
			}
			wire, err := server.signedControl(Packet{SendStreamID: packet.ReceiveStreamID, Flags: FlagReset | FlagSignatureIncluded | FlagFromIncluded}, controlOptions{includeFrom: true})
			if err != nil {
				return err
			}
			_ = client.HandleDelivery(ctx, Delivery{From: server.localHash, To: client.localHash, FromPort: delivery.ToPort, ToPort: delivery.FromPort, Protocol: ProtocolStreaming, Payload: wire})
			return nil
		})
		feedback.TunnelSender = client.sender
		started := time.Now()
		_, err := client.DialI2P(t.Context(), net.JoinHostPort(server.B32(), "80"))
		if !errors.Is(err, ErrTunnelReset) {
			t.Fatalf("signed rejection = %v, want ErrTunnelReset", err)
		}
		if time.Since(started) >= time.Second || feedback.timedOut != 0 {
			t.Fatalf("rejected handshake waited %s and reported %d silent route failures", time.Since(started), feedback.timedOut)
		}
	})
}

func TestSignedResetDoesNotRequireMatchingReplyStreamID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, time.Second)
		connection := client.newConn(1, 2, server.localHash, server.localIdentity, 1234, 80, true)
		if err := client.register(connection); err != nil {
			t.Fatal(err)
		}
		wire, err := server.signedControl(Packet{SendStreamID: 1, ReceiveStreamID: 99, Flags: FlagReset | FlagSignatureIncluded}, controlOptions{})
		if err != nil {
			t.Fatal(err)
		}
		delivery := Delivery{From: server.localHash, To: client.localHash, FromPort: 80, ToPort: 1234, Protocol: ProtocolStreaming, Payload: wire}
		wire[len(wire)-1] ^= 1
		if err := client.HandleDelivery(t.Context(), delivery); !errors.Is(err, ErrTunnelSignature) {
			t.Fatalf("forged reset = %v, want ErrTunnelSignature", err)
		}
		wire[len(wire)-1] ^= 1
		if err := client.HandleDelivery(t.Context(), delivery); !errors.Is(err, ErrTunnelReset) {
			t.Fatalf("signed reset = %v, want ErrTunnelReset", err)
		}
		if _, err := connection.Read(make([]byte, 1)); !errors.Is(err, ErrTunnelReset) {
			t.Fatalf("reset stream read = %v, want ErrTunnelReset", err)
		}
	})
}

func TestInboundSYNPreparationRunsOffDeliveryWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, time.Second)
		observer := &blockingPrepObserver{
			TunnelSender: fabric,
			started:      make(chan struct{}),
			release:      make(chan struct{}),
		}
		server.handshakeObserver = observer
		listener, err := server.ListenI2P(t.Context(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		synDeliveries := make(chan Delivery, 8)
		client.sender = handshakeSendFunc(func(ctx context.Context, delivery Delivery) error {
			if packet, parseErr := dataplanestreaming.Parse(delivery.Payload); parseErr == nil && packet.Flags&FlagSynchronize != 0 && packet.SendStreamID == 0 {
				synDeliveries <- delivery
			}
			return fabric.SendTunnel(ctx, delivery)
		})
		dialResult := make(chan error, 1)
		go func() {
			_, err := client.DialI2P(t.Context(), net.JoinHostPort(server.B32(), "80"))
			dialResult <- err
		}()
		synDelivery := <-synDeliveries
		<-observer.started
		// A retransmitted SYN arriving while route preparation is still in
		// flight must dedup against the pending preparation, not spawn a
		// second handshake or block the delivery worker.
		if err := server.HandleDelivery(t.Context(), synDelivery); err != nil {
			t.Fatalf("retransmitted SYN during preparation = %v", err)
		}
		if got := observer.calls.Load(); got != 1 {
			t.Fatalf("PrepareHandshake calls = %d, want 1", got)
		}
		close(observer.release)
		inbound, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer inbound.Close()
		if err := <-dialResult; err != nil {
			t.Fatalf("dial after async preparation = %v", err)
		}
		payload := []byte("async prep")
		if _, err := inbound.(net.Conn).Write(payload); err != nil {
			t.Fatal(err)
		}
	})
}

func TestEstablishedStreamOutlivesHandshakeAndCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		client, server := newTunnelNetworkPair(t, fabric, time.Second)
		feedback := new(handshakeFeedbackRecorder)
		feedback.TunnelSender = fabric
		client.handshakeObserver = feedback
		listener, err := server.ListenI2P(t.Context(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		outbound, err := client.DialI2P(ctx, net.JoinHostPort(server.B32(), "80"))
		if err != nil {
			t.Fatal(err)
		}
		inbound, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		<-time.After(2 * DefaultHandshakeTimeout)
		payload := []byte("still connected")
		if _, err := outbound.Write(payload); err != nil {
			t.Fatal(err)
		}
		received := make([]byte, len(payload))
		if _, err := io.ReadFull(inbound, received); err != nil {
			t.Fatal(err)
		}
		if string(received) != string(payload) {
			t.Fatalf("received %q", received)
		}
		if feedback.established != 1 || feedback.timedOut != 0 {
			t.Fatalf("feedback = %+v", feedback)
		}
	})
}

func TestBlockedHandshakeSendCancelsWithoutPeerPenalty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		sender := &blockingTunnelSender{started: make(chan struct{})}
		feedback := &handshakeFeedbackRecorder{TunnelSender: sender}
		network, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: local, Sender: sender, HandshakeObserver: feedback, HandshakeTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer network.Close()
		_, err = network.DialI2P(t.Context(), net.JoinHostPort(foundation.B32(foundation.Hash{1}), "80"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked send = %v", err)
		}
		synctest.Wait()
		if feedback.timedOut != 0 {
			t.Fatal("unsent SYN penalized peer")
		}
		if network.Stats().Connections != 0 {
			t.Fatal("blocked handshake remained registered")
		}
	})
}

func TestCallerHandshakeDeadlineDoesNotPenalizePeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		sender := discardTunnelSender{}
		feedback := &handshakeFeedbackRecorder{TunnelSender: sender}
		network, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: local, Sender: sender, HandshakeObserver: feedback})
		if err != nil {
			t.Fatal(err)
		}
		defer network.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err = network.DialI2P(ctx, net.JoinHostPort(foundation.B32(foundation.Hash{1}), "80"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("caller deadline = %v", err)
		}
		synctest.Wait()
		if feedback.timedOut != 0 {
			t.Fatal("caller deadline penalized peer")
		}
		if network.Stats().Connections != 0 {
			t.Fatal("expired handshake remained registered")
		}
	})
}

func TestCallerDeadlineAfterSilentRetriesReportsRouteFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		sender := discardTunnelSender{}
		feedback := &handshakeFeedbackRecorder{TunnelSender: sender}
		network, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: local, Sender: sender, HandshakeObserver: feedback, RetransmitAfter: 250 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		defer network.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		_, err = network.DialI2P(ctx, net.JoinHostPort(foundation.B32(foundation.Hash{1}), "80"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("caller deadline = %v", err)
		}
		synctest.Wait()
		if feedback.timedOut != 1 {
			t.Fatalf("silent retries feedback = %+v; want timedOut=1", feedback)
		}
		if network.Stats().Connections != 0 {
			t.Fatal("expired handshake remained registered")
		}
	})
}

type routeSilentRecorder struct {
	TunnelSender
	mu      sync.Mutex
	drop    bool
	reports []foundation.Hash
}

func (r *routeSilentRecorder) SendTunnel(ctx context.Context, delivery Delivery) error {
	r.mu.Lock()
	drop := r.drop
	r.mu.Unlock()
	if drop {
		return nil
	}
	return r.TunnelSender.SendTunnel(ctx, delivery)
}

func (r *routeSilentRecorder) ReportRouteSilent(remote foundation.Hash) {
	r.mu.Lock()
	r.reports = append(r.reports, remote)
	r.mu.Unlock()
}

func (r *routeSilentRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reports)
}

func TestEstablishedStreamReportsRouteSilentOnConsecutiveRTOs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		recorder := &routeSilentRecorder{TunnelSender: fabric}
		clientLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		serverLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		client, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:     clientLocal,
			Sender:          recorder,
			RetransmitAfter: 250 * time.Millisecond,
			MaxRetries:      4,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:     serverLocal,
			Sender:          fabric,
			RetransmitAfter: 250 * time.Millisecond,
			MaxRetries:      4,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		fabric.mu.Lock()
		fabric.networks[client.localHash] = client
		fabric.networks[server.localHash] = server
		fabric.mu.Unlock()

		listener, err := server.ListenI2P(t.Context(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		outbound, err := client.DialI2P(t.Context(), net.JoinHostPort(server.B32(), "80"))
		if err != nil {
			t.Fatal(err)
		}
		defer outbound.Close()
		inbound, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer inbound.Close()

		// Blackhole outbound data frames after the handshake succeeded.
		recorder.mu.Lock()
		recorder.drop = true
		recorder.mu.Unlock()

		if _, err := outbound.Write([]byte("blackholed-payload")); err != nil {
			t.Fatal(err)
		}
		// After the first RTO (retry #1), a single drop must not report route silence yet.
		<-time.After(300 * time.Millisecond)
		synctest.Wait()
		if got := recorder.count(); got != 0 {
			t.Fatalf("ReportRouteSilent calls after 1st RTO = %d, want 0", got)
		}
		// After the second consecutive RTO (retry #2), route silence must be reported.
		<-time.After(700 * time.Millisecond)
		synctest.Wait()
		if got := recorder.count(); got < 1 {
			t.Fatalf("ReportRouteSilent calls after 2nd RTO = %d, want >= 1", got)
		}
	})
}

func TestSequentialGracefulCloseDeliversFinalACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		recorder := &routeSilentRecorder{TunnelSender: fabric}
		clientLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		serverLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		client, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:     clientLocal,
			Sender:          recorder,
			RetransmitAfter: 250 * time.Millisecond,
			MaxRetries:      4,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:     serverLocal,
			Sender:          fabric,
			RetransmitAfter: 250 * time.Millisecond,
			MaxRetries:      4,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		fabric.mu.Lock()
		fabric.networks[client.localHash] = client
		fabric.networks[server.localHash] = server
		fabric.mu.Unlock()

		listener, err := server.ListenI2P(t.Context(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		outbound, err := client.DialI2P(t.Context(), net.JoinHostPort(server.B32(), "80"))
		if err != nil {
			t.Fatal(err)
		}
		inbound, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}

		deadline := time.Now().Add(500 * time.Millisecond)
		_ = outbound.SetDeadline(deadline)
		_ = inbound.SetDeadline(deadline)

		if err := inbound.Close(); err != nil {
			t.Fatalf("inbound.Close = %v", err)
		}
		if err := outbound.Close(); err != nil {
			t.Fatalf("outbound.Close = %v (final CLOSE ACK dropped)", err)
		}
		synctest.Wait()
		if got := recorder.count(); got != 0 {
			t.Fatalf("ReportRouteSilent calls during graceful close = %d, want 0", got)
		}
	})
}

func TestBareCloseRetransmitsDoNotReportRouteSilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		recorder := &routeSilentRecorder{TunnelSender: fabric}
		clientLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		serverLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		client, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:     clientLocal,
			Sender:          recorder,
			RetransmitAfter: 250 * time.Millisecond,
			MaxRetries:      4,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:     serverLocal,
			Sender:          fabric,
			RetransmitAfter: 250 * time.Millisecond,
			MaxRetries:      4,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		fabric.mu.Lock()
		fabric.networks[client.localHash] = client
		fabric.networks[server.localHash] = server
		fabric.mu.Unlock()

		listener, err := server.ListenI2P(t.Context(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()

		outbound, err := client.DialI2P(t.Context(), net.JoinHostPort(server.B32(), "80"))
		if err != nil {
			t.Fatal(err)
		}
		inbound, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer inbound.Close()

		// Blackhole outbound CLOSE frames so CLOSE retransmits past retry #2.
		recorder.mu.Lock()
		recorder.drop = true
		recorder.mu.Unlock()

		_ = outbound.SetWriteDeadline(time.Now().Add(1500 * time.Millisecond))
		_ = outbound.Close()
		synctest.Wait()
		if got := recorder.count(); got != 0 {
			t.Fatalf("ReportRouteSilent calls on bare CLOSE retries = %d, want 0", got)
		}
	})
}

func TestTunnelNetworkCloseWithPendingAbortOnFailureDoesNotDeadlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		sender := handshakeSendFunc(func(context.Context, Delivery) error { return nil })
		network, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination: local,
			Sender:      sender,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Schedule a paced abortOnFailure request so it stays queued inside
		// maintain()'s sendSchedule until Close() hits case <-n.done: and
		// finishes it with net.ErrClosed outside outboundMu.
		conn := network.newConn(101, 0, foundation.Hash{2}, foundation.Identity{}, 2, 80, true)
		conn.mu.Lock()
		conn.nextPacedNano = network.now() + int64(time.Minute)
		conn.mu.Unlock()
		result := network.acquireCompletion()
		network.outbound <- sendRequest{
			connection:     conn,
			wire:           []byte{2},
			ctx:            t.Context(),
			result:         result,
			abortOnFailure: true,
		}
		synctest.Wait()

		if err := network.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := <-result.value; !errors.Is(got, net.ErrClosed) {
			t.Fatalf("pending request error on Close = %v, want %v", got, net.ErrClosed)
		}
		result.release()
		if !conn.isDone() {
			t.Fatal("abortOnFailure request did not abort connection on Close")
		}
	})
}

type lazyPathHandshakeFeedback struct {
	TunnelSender
	established atomic.Bool
	onEstablish func()
}

func (f *lazyPathHandshakeFeedback) PrepareHandshake(context.Context, foundation.Hash) (HandshakeFeedback, error) {
	return f, nil
}

func (f *lazyPathHandshakeFeedback) Established() {
	if f.onEstablish != nil {
		f.onEstablish()
	}
	f.established.Store(true)
}
func (f *lazyPathHandshakeFeedback) NoResponse() {}
func (f *lazyPathHandshakeFeedback) ConnectionPath() destination.ConnectionPath {
	if f.established.Load() {
		return destination.ConnectionPathDirect
	}
	return destination.ConnectionPathUnknown
}

func TestDialLegPinnedRefreshesConnectionPathAfterEstablished(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		clientLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		serverLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		fb := &lazyPathHandshakeFeedback{TunnelSender: fabric}
		client, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:       clientLocal,
			Sender:            fabric,
			HandshakeObserver: fb,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination: serverLocal,
			Sender:      fabric,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		fabric.mu.Lock()
		fabric.networks[client.localHash] = client
		fabric.networks[server.localHash] = server
		fabric.mu.Unlock()

		ln, err := server.ListenI2P(t.Context(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		conn, err := client.DialI2P(t.Context(), net.JoinHostPort(server.B32(), "80"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		inConn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer inConn.Close()

		var gotPath destination.ConnectionPath
		client.mu.RLock()
		for _, c := range client.byID {
			gotPath = destination.ConnectionPath(c.path.Load())
		}
		client.mu.RUnlock()
		if gotPath != destination.ConnectionPathDirect {
			t.Fatalf("connection path after Established() = %v, want %v", gotPath, destination.ConnectionPathDirect)
		}
	})
}

func TestDialLegPinnedWaitsForEstablishedCallbackBeforeReturning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		clientLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		serverLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		entered := make(chan struct{})
		release := make(chan struct{})
		fb := &lazyPathHandshakeFeedback{
			TunnelSender: fabric,
			onEstablish: func() {
				close(entered)
				<-release
			},
		}
		client, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:       clientLocal,
			Sender:            fabric,
			HandshakeObserver: fb,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination: serverLocal,
			Sender:      fabric,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		fabric.mu.Lock()
		fabric.networks[client.localHash] = client
		fabric.networks[server.localHash] = server
		fabric.mu.Unlock()

		ln, err := server.ListenI2P(t.Context(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		type dialResult struct {
			conn net.Conn
			err  error
		}
		dialDone := make(chan dialResult, 1)
		go func() {
			c, dialErr := client.DialI2P(t.Context(), net.JoinHostPort(server.B32(), "80"))
			dialDone <- dialResult{conn: c, err: dialErr}
		}()

		<-entered
		synctest.Wait()
		select {
		case res := <-dialDone:
			if res.conn != nil {
				_ = res.conn.Close()
			}
			t.Fatal("DialI2P returned before HandshakeFeedback.Established() completed")
		default:
		}
		close(release)

		res := <-dialDone
		if res.err != nil {
			t.Fatal(res.err)
		}
		defer res.conn.Close()
		inConn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer inConn.Close()

		var gotPath destination.ConnectionPath
		client.mu.RLock()
		for _, c := range client.byID {
			gotPath = destination.ConnectionPath(c.path.Load())
		}
		client.mu.RUnlock()
		if gotPath != destination.ConnectionPathDirect {
			t.Fatalf("connection path after Established() = %v, want %v", gotPath, destination.ConnectionPathDirect)
		}
	})
}

var (
	errUnexpectedSingleLegPrepare = errors.New("unexpected single-leg PrepareHandshake")
	errMultiLegZeroFailed         = errors.New("leg0 failed")
	errMultiLegOneCanceled        = errors.New("leg1 canceled")
)

type multiLegTestObserver struct {
	plan MultiLegPlan
}

func (o *multiLegTestObserver) PrepareHandshake(context.Context, foundation.Hash) (HandshakeFeedback, error) {
	return nil, errUnexpectedSingleLegPrepare
}

func (o *multiLegTestObserver) PrepareMultiLeg(context.Context, foundation.Hash, string) (MultiLegPlan, error) {
	return o.plan, nil
}

type multiLegTestFeedback struct {
	send        func(context.Context, Delivery) error
	established atomic.Int32
	canceled    atomic.Int32
}

func (f *multiLegTestFeedback) SendTunnel(ctx context.Context, d Delivery) error {
	return f.send(ctx, d)
}
func (f *multiLegTestFeedback) Established() { f.established.Add(1) }
func (f *multiLegTestFeedback) NoResponse()  {}
func (f *multiLegTestFeedback) Cancel()      { f.canceled.Add(1) }

func TestMultiLegDialRetainsSynLeaseSendsACKAndPrefersLaunchedLeg(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
		clientLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		serverLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		var ackSent atomic.Int32
		countingSender := handshakeSendFunc(func(ctx context.Context, d Delivery) error {
			if pkt, err := dataplanestreaming.ParseWithLimit(d.Payload, MaxPacketSize); err == nil && pkt.Flags&FlagSynchronize == 0 {
				ackSent.Add(1)
			}
			return fabric.SendTunnel(ctx, d)
		})

		// Leg 0 fails on "netA", Leg 1 stays busy reading synWire until released
		// after SYN-ACK arrives from Leg 2 (verifying synLease stays retained
		// across schedWG.Wait), and Leg 2 succeeds on "netA".
		leg1Started := make(chan struct{})
		releaseLeg1 := make(chan struct{})
		leg0 := &multiLegTestFeedback{
			send: func(context.Context, Delivery) error { return errMultiLegZeroFailed },
		}
		leg1 := &multiLegTestFeedback{
			send: func(_ context.Context, d Delivery) error {
				close(leg1Started)
				<-releaseLeg1
				// Read payload bytes after SYN-ACK has already settled the conn.
				_ = len(d.Payload)
				return errMultiLegOneCanceled
			},
		}
		leg2 := &multiLegTestFeedback{
			send: func(ctx context.Context, d Delivery) error {
				<-leg1Started
				return fabric.SendTunnel(ctx, d)
			},
		}
		obs := &multiLegTestObserver{
			plan: MultiLegPlan{
				Legs: []MultiLegDial{
					{Network: "netA", Feedback: leg0, After: 0},
					{Network: "netB", Feedback: leg1, After: 0},
					{Network: "netA", Feedback: leg2, After: 10 * time.Millisecond},
				},
			},
		}

		client, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:       clientLocal,
			Sender:            countingSender,
			HandshakeObserver: obs,
			NetworkName:       "netA",
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		serverSender := handshakeSendFunc(func(ctx context.Context, d Delivery) error {
			d.InboundNetwork = "netA"
			return fabric.SendTunnel(ctx, d)
		})
		server, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination: serverLocal,
			Sender:      serverSender,
			NetworkName: "netA",
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		fabric.mu.Lock()
		fabric.networks[client.localHash] = client
		fabric.networks[server.localHash] = server
		fabric.mu.Unlock()

		ln, err := server.ListenI2P(t.Context(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		dialDone := make(chan error, 1)
		var outConn net.Conn
		go func() {
			var dialErr error
			outConn, dialErr = client.DialI2P(t.Context(), net.JoinHostPort(server.B32(), "80"))
			dialDone <- dialErr
		}()

		// Let leg0 fail, leg1 block, leg2 launch and establish SYN-ACK.
		<-leg1Started
		<-time.After(15 * time.Millisecond)
		synctest.Wait()
		// Now release leg1 so schedWG.Wait() finishes and synLease releases.
		close(releaseLeg1)
		if err := <-dialDone; err != nil {
			t.Fatalf("multi-leg DialI2P: %v", err)
		}
		defer outConn.Close()
		inConn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer inConn.Close()
		synctest.Wait()

		if leg2.established.Load() != 1 {
			t.Fatalf("leg2 established = %d, want 1 (must pick launched && !failed leg over failed leg0)", leg2.established.Load())
		}
		if leg0.established.Load() != 0 || leg0.canceled.Load() != 1 {
			t.Fatalf("failed leg0 established=%d canceled=%d, want 0/1", leg0.established.Load(), leg0.canceled.Load())
		}
		if ackSent.Load() == 0 {
			t.Fatal("multi-leg DialI2P did not send post-establishment ACK")
		}
	})
}

type fastPathTestObserver struct {
	TunnelSender
	tryHits      atomic.Int32
	prepareCalls atomic.Int32
}

func (o *fastPathTestObserver) TryPreparedHandshake(foundation.Hash) (HandshakeFeedback, bool) {
	o.tryHits.Add(1)
	return &handshakeFeedbackRecorder{TunnelSender: o.TunnelSender}, true
}

func (o *fastPathTestObserver) PrepareHandshake(ctx context.Context, _ foundation.Hash) (HandshakeFeedback, error) {
	o.prepareCalls.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestFastHandshakeObserverAdmitsBurstSYNsWithoutQueueDrop(t *testing.T) {
	fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
	clientLocal, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer clientLocal.ReleaseSensitive()
	serverLocal, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer serverLocal.ReleaseSensitive()

	client, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: clientLocal, Sender: fabric})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	observer := &fastPathTestObserver{TunnelSender: fabric}
	server, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: serverLocal, Sender: fabric, HandshakeObserver: observer})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	fabric.mu.Lock()
	fabric.networks[client.localHash] = client
	fabric.networks[server.localHash] = server
	fabric.mu.Unlock()

	ln, err := server.ListenStream(t.Context(), ":80")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Exceed maxInboundSYNPrepPerPeer (2) with 12 concurrent SYNs from the same peer.
	const burst = 12
	var wg sync.WaitGroup
	dialErrs := make(chan error, burst)
	for range burst {
		wg.Go(func() {
			conn, dialErr := client.DialStream(t.Context(), ln.Addr().String(), 0)
			if dialErr != nil {
				dialErrs <- dialErr
				return
			}
			_ = conn.Close()
		})
	}
	acceptedCh := make(chan struct{}, burst)
	acceptErrCh := make(chan error, 1)
	go func() {
		for range burst {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				acceptErrCh <- acceptErr
				return
			}
			_ = conn.Close()
			acceptedCh <- struct{}{}
		}
	}()
	for i := range burst {
		select {
		case <-acceptedCh:
		case dialErr := <-dialErrs:
			_ = ln.Close()
			wg.Wait()
			t.Fatalf("burst DialStream failed before Accept[%d]: %v", i, dialErr)
		case acceptErr := <-acceptErrCh:
			wg.Wait()
			t.Fatalf("Accept[%d]: %v", i, acceptErr)
		}
	}
	wg.Wait()
	close(dialErrs)
	for dialErr := range dialErrs {
		t.Fatalf("burst DialStream failed: %v", dialErr)
	}
	if got := observer.prepareCalls.Load(); got != 0 {
		t.Fatalf("PrepareHandshake called %d times, want 0 when TryPreparedHandshake succeeds", got)
	}
	if got := observer.tryHits.Load(); got < burst {
		t.Fatalf("TryPreparedHandshake hits = %d, want >= %d", got, burst)
	}
}

type rotatingHandshakeFeedback struct {
	TunnelSender
	rotations atomic.Int32
	noResp    atomic.Int32
}

func (f *rotatingHandshakeFeedback) PrepareHandshake(context.Context, foundation.Hash) (HandshakeFeedback, error) {
	return f, nil
}
func (f *rotatingHandshakeFeedback) Established()  {}
func (f *rotatingHandshakeFeedback) NoResponse()   { f.noResp.Add(1) }
func (f *rotatingHandshakeFeedback) RotateSilent() { f.rotations.Add(1) }

func TestSilentRouteRotatorRotatesOutboundAndCapsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer local.ReleaseSensitive()

		var sendTimes []time.Time
		sender := handshakeSendFunc(func(context.Context, Delivery) error {
			sendTimes = append(sendTimes, time.Now())
			return nil
		})
		feedback := &rotatingHandshakeFeedback{TunnelSender: sender}
		network, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:       local,
			Sender:            sender,
			HandshakeObserver: feedback,
			Profile:           DedicatedStreamingProfile(),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer network.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
		defer cancel()
		_, err = network.DialI2P(ctx, net.JoinHostPort(foundation.B32(foundation.Hash{7}), "80"))
		if err == nil {
			t.Fatal("silent dial unexpectedly succeeded")
		}
		if got := feedback.rotations.Load(); got == 0 {
			t.Fatal("RotateSilent was never invoked during consecutive silent SYN retries")
		}
		// Verify no inter-SYN gap exceeded 6s (+1s tolerance for scheduler/timer rounding).
		for i := 1; i < len(sendTimes); i++ {
			gap := sendTimes[i].Sub(sendTimes[i-1])
			if gap > 7*time.Second {
				t.Fatalf("SYN retransmit gap[%d] = %v, want <= 6s capped backoff during active rotation", i, gap)
			}
		}
	})
}

func TestSilentRouteRotatorRotatesOnDuplicateInboundSYNs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		serverLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer serverLocal.ReleaseSensitive()
		clientLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer clientLocal.ReleaseSensitive()

		// Drop all server SYN-ACKs so the client's SYN retransmissions keep
		// arriving at the server while the server's SYN-ACK remains unacked.
		dropSender := handshakeSendFunc(func(context.Context, Delivery) error { return nil })
		feedback := &rotatingHandshakeFeedback{TunnelSender: dropSender}
		server, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:       serverLocal,
			Sender:            dropSender,
			HandshakeObserver: feedback,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		ln, err := server.ListenStream(t.Context(), ":80")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		clientSender := handshakeSendFunc(func(ctx context.Context, d Delivery) error {
			return server.HandleDelivery(ctx, d)
		})
		client, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination: clientLocal,
			Sender:      clientSender,
			Profile:     DedicatedStreamingProfile(),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		_, _ = client.DialStream(ctx, ln.Addr().String(), 0)
		synctest.Wait()

		if got := feedback.rotations.Load(); got == 0 {
			t.Fatal("server did not call RotateSilent on repeated duplicate SYNs while SYN-ACK remained unacked")
		}
	})
}
