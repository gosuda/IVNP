package streamingtunnel

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	dataplanestreaming "gosuda.org/ivnp/dataplane/internal/streaming"
	"gosuda.org/ivnp/foundation"
)

// TestDefaultProfileBurstSYNDropsOnSingleDeliveryShard reproduces the root
// cause of TestFastHandshakeObserverAdmitsBurstSYNsWithoutQueueDrop hanging at
// ln.Accept(): under the default StreamingProfile (profile.SendQueue == 0),
// deliveryCapacity is ceil(128 / GOMAXPROCS). Because dispatchDelivery hashes
// every packet for a peer onto a single shard with a non-blocking send, a burst
// of concurrent SYNs from one client overflows that single shard and fails
// DialStream with ErrTunnelBackpressure before reaching the server.
//
// In handshake_test.go:1084, the test loops on ln.Accept() before waiting for
// dialErrs, turning those dropped SYNs into an indefinite hang.
func TestDefaultProfileBurstSYNDropsOnSingleDeliveryShard(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		burst := t.Draw("burst", gen.IntRange(2, 16))
		useDedicated := t.Draw("dedicated_profile", gen.Bool())
		t.CoverBool("dedicated_profile", 20, 20, useDedicated)

		var profile StreamingProfile
		if useDedicated {
			profile = DedicatedStreamingProfile()
		}

		homun.SyncTest(t, func(t *homun.T) {
			fabric := &streamFabric{networks: make(map[foundation.Hash]*TunnelNetwork)}
			clientLocal, err := foundation.GenerateLegacyLocalDestination()
			if err != nil {
				t.Fatalf("client dest: %v", err)
			}
			defer clientLocal.ReleaseSensitive()
			serverLocal, err := foundation.GenerateLegacyLocalDestination()
			if err != nil {
				t.Fatalf("server dest: %v", err)
			}
			defer serverLocal.ReleaseSensitive()

			client, err := NewTunnelNetwork(TunnelNetworkConfig{
				Destination: clientLocal,
				Sender:      fabric,
				Profile:     profile,
			})
			if err != nil {
				t.Fatalf("client network: %v", err)
			}
			defer client.Close()

			observer := &fastPathTestObserver{TunnelSender: fabric}
			server, err := NewTunnelNetwork(TunnelNetworkConfig{
				Destination:       serverLocal,
				Sender:            fabric,
				HandshakeObserver: observer,
				Profile:           profile,
			})
			if err != nil {
				t.Fatalf("server network: %v", err)
			}
			defer server.Close()

			fabric.mu.Lock()
			fabric.networks[client.localHash] = client
			fabric.networks[server.localHash] = server
			fabric.mu.Unlock()

			ln, err := server.ListenStream(t.Context(), ":80")
			if err != nil {
				t.Fatalf("ListenStream: %v", err)
			}
			defer ln.Close()

			accepted := make(chan struct{}, burst)
			acceptDone := make(chan struct{})
			go func() {
				defer close(acceptDone)
				for range burst {
					conn, acceptErr := ln.Accept()
					if acceptErr != nil {
						return
					}
					accepted <- struct{}{}
					_ = conn.Close()
				}
			}()

			dialCtx, dialCancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer dialCancel()

			var wg sync.WaitGroup
			dialErrs := make(chan error, burst)
			for range burst {
				wg.Go(func() {
					conn, dialErr := client.DialStream(dialCtx, ln.Addr().String(), 0)
					if dialErr != nil {
						dialErrs <- dialErr
						return
					}
					_ = conn.Close()
				})
			}
			wg.Wait()
			close(dialErrs)

			// Drain accepted connections briefly without ever hanging on Accept.
			deadline := time.NewTimer(250 * time.Millisecond)
			defer deadline.Stop()
			gotAccepted := 0
			for gotAccepted < burst {
				select {
				case <-accepted:
					gotAccepted++
				case <-deadline.C:
					gotAccepted = -1 - gotAccepted
				}
				if gotAccepted < 0 {
					gotAccepted = -(gotAccepted + 1)
					break
				}
			}
			_ = ln.Close()
			<-acceptDone

			var firstErr error
			errCount := 0
			for dialErr := range dialErrs {
				errCount++
				if firstErr == nil {
					firstErr = dialErr
				}
			}
			if errCount > 0 || gotAccepted < burst {
				t.FailureID("streaming:default_profile_shard_burst_drop")
				t.Fatalf("burst=%d dedicated=%t gomaxprocs=%d clientShardCap=%d accepted=%d dialErrs=%d firstErr=%v tryHits=%d prepareCalls=%d",
					burst, useDedicated, runtime.GOMAXPROCS(0), cap(client.deliveryQueues[0]),
					gotAccepted, errCount, firstErr, observer.tryHits.Load(), observer.prepareCalls.Load())
			}
		})
	}, homun.WithChecks(24), homun.WithWorkers(1), homun.WithPropID("tunnel_burst_syn_shard_drop"))
}

// TestEvictedInboundSYNRegistersAfterCancel checks that an inbound SYN whose
// preparation context was canceled by permit eviction (evictOldestInboundSYNLocked)
// does not still call finishSynchronize, register the connection, send SYN-ACK
// on n.ctx, and enqueue it on the listener.
func TestEvictedInboundSYNRegistersAfterCancel(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		evictedIndex := t.Draw("evicted_index", gen.IntRange(0, maxInboundSYNPrep-1))
		_ = evictedIndex

		homun.SyncTest(t, func(t *homun.T) {
			ctxCanceledObserved := make(chan struct{})
			releaseEvicted := make(chan struct{})
			var targetHash foundation.Hash
			var honestHash foundation.Hash
			var honestReady atomic.Bool
			var releasedOnce sync.Once

			observer := &cancelRaceObserver{
				TunnelSender: discardTunnelSender{},
				onPrepare: func(ctx context.Context, remote foundation.Hash) (HandshakeFeedback, error) {
					if honestReady.Load() && remote == honestHash {
						return &handshakeFeedbackRecorder{TunnelSender: discardTunnelSender{}}, nil
					}
					<-ctx.Done()
					if honestReady.Load() && remote == targetHash {
						close(ctxCanceledObserved)
						<-releaseEvicted
						// Simulate PrepareHandshake returning (feedback, nil) just as eviction canceled ctx.
						return &handshakeFeedbackRecorder{TunnelSender: discardTunnelSender{}}, nil
					}
					return nil, ctx.Err()
				},
			}

			local, err := foundation.GenerateLegacyLocalDestination()
			if err != nil {
				t.Fatalf("server dest: %v", err)
			}
			server, err := NewTunnelNetwork(TunnelNetworkConfig{
				Destination:       local,
				Sender:            discardTunnelSender{},
				HandshakeObserver: observer,
			})
			if err != nil {
				t.Fatalf("NewTunnelNetwork: %v", err)
			}
			defer func() {
				releasedOnce.Do(func() { close(releaseEvicted) })
				_ = server.Close()
			}()
			listener, err := server.ListenI2P(t.Context(), ":80")
			if err != nil {
				t.Fatalf("ListenI2P: %v", err)
			}
			defer listener.Close()

			attackers := make([]*TunnelNetwork, maxInboundSYNPrep)
			for i := range attackers {
				attackers[i] = miningNewSYNPeer(t.TB())
			}
			targetHash = attackers[0].localHash

			for _, attacker := range attackers {
				if err := server.HandleDelivery(t.Context(), miningSYNFrom(t.TB(), attacker, server, 1)); err != nil {
					t.Fatalf("attacker SYN admission: %v", err)
				}
				homun.Settle()
			}

			honest := miningNewSYNPeer(t.TB())
			honestHash = honest.localHash
			honestReady.Store(true)
			if err := server.HandleDelivery(t.Context(), miningSYNFrom(t.TB(), honest, server, 1)); err != nil {
				t.Fatalf("honest SYN admission: %v", err)
			}
			homun.Settle()

			// Wait until attackers[0]'s context has definitely been canceled by eviction.
			select {
			case <-ctxCanceledObserved:
			default:
				t.Fatalf("expected attackers[0] prep context to be canceled on eviction")
			}

			// Now let the evicted PrepareHandshake return (feedback, nil).
			releasedOnce.Do(func() { close(releaseEvicted) })
			homun.Settle()

			var acceptedPeers []foundation.Hash
			for {
				select {
				case conn := <-listener.(*tunnelListener).incoming:
					tc := conn.(*tunnelConn)
					acceptedPeers = append(acceptedPeers, tc.peer)
					tc.abort(false)
				default:
					goto doneAccept
				}
			}
		doneAccept:
			for _, p := range acceptedPeers {
				if p == targetHash {
					t.FailureID("streaming:evicted_syn_registered_after_cancel")
					t.Fatalf("evicted inbound SYN from %x was still registered and queued after ctx cancellation (accepted=%d)", targetHash[:4], len(acceptedPeers))
				}
			}
		})
	}, homun.WithChecks(4), homun.WithWorkers(1), homun.WithPropID("tunnel_evicted_syn_cancel_race"))
}

// TestDuplicateSYNBackpressureAbortsEstablishedConn verifies that a duplicate
// SYN arriving for an established inbound connection when the outbound queue is
// transiently full must not abort the live connection (contradicting the comment
// on queueProtocolOwned at tunnel.go:3679-3683).
func TestDuplicateSYNBackpressureAbortsEstablishedConn(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		streamID := t.Draw("stream_id", gen.UintRange[uint32](1, 1000))
		fillCount := t.Draw("fill_count", gen.IntRange(1, DefaultTunnelSendQueue))
		_ = fillCount

		serverLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatalf("server dest: %v", err)
		}
		defer serverLocal.ReleaseSensitive()
		peerLocal, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatalf("peer dest: %v", err)
		}
		defer peerLocal.ReleaseSensitive()

		// Build a minimal server network without background maintain so we can
		// deterministically fill outbound to capacity.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		serverID, err := serverLocal.Identity()
		if err != nil {
			t.Fatalf("server id: %v", err)
		}
		peerID, err := peerLocal.Identity()
		if err != nil {
			t.Fatalf("peer id: %v", err)
		}
		raw := append([]byte(nil), serverID.Bytes()...)
		serverHash := serverID.Hash()
		peerHash := peerID.Hash()
		server := &TunnelNetwork{
			epoch:              time.Now(),
			localHash:          serverHash,
			localIdentity:      serverID,
			localRaw:           raw,
			sign:               serverLocal.Sign,
			localSignatureSize: 64,
			sender:             discardTunnelSender{},
			acceptCapacity:     8,
			readCapacity:       8,
			retransmit:         time.Second,
			maxRetries:         4,
			handshakeTimeout:   time.Second,
			listeners:          make(map[uint16]*tunnelListener),
			byID:               make(map[uint32]*tunnelConn),
			outboundPorts:      make(map[uint16]int),
			inboundPorts:       make(map[uint16]int),
			inboundPeers:       make(map[foundation.Hash]int),
			inbound:            make(map[inboundKey]*tunnelConn),
			synPending:         make(map[inboundKey]*inboundSYNPrep),
			synPeerPending:     make(map[foundation.Hash]int),
			ctx:                ctx,
			cancel:             cancel,
			done:               make(chan struct{}),
			outbound:           make(chan sendRequest, 2),
			retryUpdates:       make(chan *tunnelConn, 4),
			cleanup:            make(chan struct{}, 1),
		}
		peerNet := &TunnelNetwork{
			epoch:              time.Now(),
			localHash:          peerHash,
			localIdentity:      peerID,
			sign:               peerLocal.Sign,
			localSignatureSize: 64,
		}
		peerNet.localRaw = append([]byte(nil), peerID.Bytes()...)

		conn := server.newConn(101, streamID, peerHash, peerID, 80, 1234, false)
		key := inboundKey{from: peerHash, id: streamID}
		if err := server.registerInbound(ctx, key, nil, conn); err != nil {
			t.Fatalf("registerInbound: %v", err)
		}
		defer func() {
			conn.closeApplication()
			conn.abort(false)
			conn.drainReads()
			for len(server.outbound) > 0 {
				req := <-server.outbound
				req.lease.release()
			}
		}()

		// Fill outbound queue so duplicate SYN's sendSynchronize hits ErrTunnelBackpressure.
		for range cap(server.outbound) {
			server.outbound <- sendRequest{}
		}

		synWire, err := peerNet.signedControl(dataplanestreaming.Packet{
			ReceiveStreamID: streamID,
			Flags:           FlagSynchronize | FlagNoACK,
		}, controlOptions{includeFrom: true, includeMax: true})
		if err != nil {
			t.Fatalf("signedControl: %v", err)
		}
		err = server.HandleDelivery(ctx, Delivery{
			From:     peerHash,
			To:       serverHash,
			FromPort: 1234,
			ToPort:   80,
			Protocol: ProtocolStreaming,
			Payload:  synWire,
		})
		if !errors.Is(err, ErrTunnelBackpressure) {
			t.Fatalf("HandleDelivery duplicate SYN err = %v, want ErrTunnelBackpressure", err)
		}
		if conn.isDone() {
			t.FailureID("streaming:dup_syn_backpressure_aborts_live_conn")
			t.Fatalf("transient outbound ErrTunnelBackpressure on duplicate SYN aborted established stream (streamID=%d)", streamID)
		}
	}, homun.WithChecks(8), homun.WithWorkers(1), homun.WithPropID("tunnel_dup_syn_backpressure_abort"))
}

// TestInboundSYNPermitLifecycleAndRotation exercises permit bounding,
// duplicate SYN dedup while pending, oldest-entry eviction, and silent-route
// rotation after syncRetries >= 2 under homun.SyncTest.
func TestInboundSYNPermitLifecycleAndRotation(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		samePeerSYNs := t.Draw("same_peer_syns", gen.IntRange(1, 5))
		duplicateRetransmits := t.Draw("dup_retransmits", gen.IntRange(1, 4))
		t.CoverBool("exceeds_per_peer_cap", 20, 20, samePeerSYNs > maxInboundSYNPrepPerPeer)
		t.CoverBool("rotates_after_two_retries", 20, 20, duplicateRetransmits >= 2)

		homun.SyncTest(t, func(t *homun.T) {
			observer := newStallingPrepObserver(discardTunnelSender{})
			server, listener := miningNewSYNServer(t.TB(), observer)
			attacker := miningNewSYNPeer(t.TB())
			observer.stall(attacker.localHash)

			for id := uint32(1); id <= uint32(samePeerSYNs); id++ {
				err := server.HandleDelivery(t.Context(), miningSYNFrom(t.TB(), attacker, server, id))
				if int(id) <= maxInboundSYNPrepPerPeer && err != nil {
					t.Fatalf("SYN %d within per-peer budget failed: %v", id, err)
				}
				if int(id) > maxInboundSYNPrepPerPeer && !errors.Is(err, ErrTunnelBackpressure) {
					t.Fatalf("SYN %d beyond per-peer budget = %v, want ErrTunnelBackpressure", id, err)
				}
			}
			// Duplicate SYN for stream 1 while preparation is still pending must dedup cleanly.
			if err := server.HandleDelivery(t.Context(), miningSYNFrom(t.TB(), attacker, server, 1)); err != nil {
				t.Fatalf("duplicate pending SYN err = %v, want nil", err)
			}
			homun.Settle()

			calls, _ := observer.snapshot()
			wantCalls := min(samePeerSYNs, maxInboundSYNPrepPerPeer)
			if calls[attacker.localHash] != wantCalls {
				t.Fatalf("PrepareHandshake calls = %d, want %d", calls[attacker.localHash], wantCalls)
			}

			// Verify honest peer with a rotating feedback gets RotateSilent after syncRetries >= 2.
			rotFeedback := &rotatingHandshakeFeedback{TunnelSender: discardTunnelSender{}}
			rotObserver := &cancelRaceObserver{
				TunnelSender: discardTunnelSender{},
				onPrepare: func(context.Context, foundation.Hash) (HandshakeFeedback, error) {
					return rotFeedback, nil
				},
			}
			local2, err := foundation.GenerateLegacyLocalDestination()
			if err != nil {
				t.Fatalf("server2 dest: %v", err)
			}
			server2, err := NewTunnelNetwork(TunnelNetworkConfig{
				Destination:       local2,
				Sender:            discardTunnelSender{},
				HandshakeObserver: rotObserver,
			})
			if err != nil {
				t.Fatalf("server2: %v", err)
			}
			defer server2.Close()
			ln2, err := server2.ListenI2P(t.Context(), ":80")
			if err != nil {
				t.Fatalf("ln2: %v", err)
			}
			defer ln2.Close()

			honest := miningNewSYNPeer(t.TB())
			if err := server2.HandleDelivery(t.Context(), miningSYNFrom(t.TB(), honest, server2, 77)); err != nil {
				t.Fatalf("honest SYN: %v", err)
			}
			homun.Settle()
			for range duplicateRetransmits {
				if err := server2.HandleDelivery(t.Context(), miningSYNFrom(t.TB(), honest, server2, 77)); err != nil {
					t.Fatalf("honest duplicate SYN: %v", err)
				}
				homun.Settle()
			}
			// Initial SYN-ACK gives syncRetries=1; first dup gives 2; second dup observes >= 2 and rotates.
			if duplicateRetransmits >= 2 && rotFeedback.rotations.Load() == 0 {
				t.Fatalf("expected RotateSilent after %d duplicate SYNs, got 0", duplicateRetransmits)
			}
			if duplicateRetransmits < 2 && rotFeedback.rotations.Load() != 0 {
				t.Fatalf("unexpected RotateSilent after only %d duplicate SYNs: %d", duplicateRetransmits, rotFeedback.rotations.Load())
			}
			_ = listener
		})
	}, homun.WithChecks(12), homun.WithWorkers(1), homun.WithStrictCoverage(), homun.WithPropID("tunnel_syn_permit_and_rotation"))
}

// TestInboundSYNCloseRaceDoesNotPanic exercises concurrent HandleDelivery SYNs
// and Close() without leaking permits or panicking.
func TestInboundSYNCloseRaceDoesNotPanic(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		count := t.Draw("syn_count", gen.IntRange(1, 10))
		observer := newStallingPrepObserver(discardTunnelSender{})
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatalf("server dest: %v", err)
		}
		server, err := NewTunnelNetwork(TunnelNetworkConfig{
			Destination:       local,
			Sender:            discardTunnelSender{},
			HandshakeObserver: observer,
		})
		if err != nil {
			t.Fatalf("server: %v", err)
		}
		ln, err := server.ListenI2P(t.Context(), ":80")
		if err != nil {
			_ = server.Close()
			t.Fatalf("listen: %v", err)
		}
		peers := make([]*TunnelNetwork, count)
		for i := range peers {
			peers[i] = miningNewSYNPeer(t.TB())
			observer.stall(peers[i].localHash)
		}
		var wg sync.WaitGroup
		for i, peer := range peers {
			delivery := miningSYNFrom(t.TB(), peer, server, uint32(i+1))
			wg.Go(func() {
				_ = server.HandleDelivery(context.Background(), delivery)
			})
		}
		_ = ln.Close()
		_ = server.Close()
		wg.Wait()
		server.mu.RLock()
		pending := len(server.synPending)
		running := server.synRunning
		server.mu.RUnlock()
		if pending != 0 || running != 0 {
			t.Fatalf("after Close() synPending=%d synRunning=%d, want 0/0", pending, running)
		}
	}, homun.WithChecks(10), homun.WithWorkers(1), homun.WithPropID("tunnel_syn_close_race"))
}

type cancelRaceObserver struct {
	TunnelSender
	onPrepare func(ctx context.Context, remote foundation.Hash) (HandshakeFeedback, error)
}

func (o *cancelRaceObserver) PrepareHandshake(ctx context.Context, remote foundation.Hash) (HandshakeFeedback, error) {
	return o.onPrepare(ctx, remote)
}

func miningNewSYNServer(tb testing.TB, observer HandshakeObserver) (*TunnelNetwork, *tunnelListener) {
	tb.Helper()
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		tb.Fatal(err)
	}
	server, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: local, Sender: discardTunnelSender{}, HandshakeObserver: observer})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = server.Close() })
	listener, err := server.ListenI2P(tb.Context(), ":80")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = listener.Close() })
	return server, listener.(*tunnelListener)
}

func miningNewSYNPeer(tb testing.TB) *TunnelNetwork {
	tb.Helper()
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		tb.Fatal(err)
	}
	peer, err := NewTunnelNetwork(TunnelNetworkConfig{Destination: local, Sender: discardTunnelSender{}})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = peer.Close() })
	return peer
}

func miningSYNFrom(tb testing.TB, peer, server *TunnelNetwork, streamID uint32) Delivery {
	tb.Helper()
	packet := Packet{ReceiveStreamID: streamID, Flags: FlagSynchronize | FlagNoACK}
	wire, err := peer.signedControl(packet, controlOptions{includeFrom: true, includeMax: true})
	if err != nil {
		tb.Fatal(err)
	}
	return Delivery{From: peer.localHash, To: server.localHash, FromPort: 1234, ToPort: 80, Protocol: ProtocolStreaming, Payload: wire}
}

func TestDuplicateSYNOnResetOrClosedStreamReturnsClosed(t *testing.T) {
	t.Parallel()
	server, listener := miningNewSYNServer(t, nil)
	peer := miningNewSYNPeer(t)
	syn := miningSYNFrom(t, peer, server, 4242)
	pkt, err := dataplanestreaming.ParseWithLimit(syn.Payload, server.effectiveMaxPacketSize())
	if err != nil {
		t.Fatalf("parse SYN failed: %v", err)
	}
	if err := server.handleSynchronize(t.Context(), syn, pkt); err != nil {
		t.Fatalf("initial SYN failed: %v", err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	tc := conn.(*tunnelConn)
	tc.mu.Lock()
	tc.reset = true
	tc.mu.Unlock()
	if err := server.handleSynchronize(t.Context(), syn, pkt); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("duplicate SYN on reset stream = %v, want net.ErrClosed", err)
	}
	tc.mu.Lock()
	tc.reset = false
	tc.coldState.localReset = true
	tc.mu.Unlock()
	if err := server.handleSynchronize(t.Context(), syn, pkt); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("duplicate SYN on locally reset stream = %v, want net.ErrClosed", err)
	}
	tc.abort(false)
	if err := tc.resendInboundSynchronize(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("resendInboundSynchronize on aborted stream = %v, want net.ErrClosed", err)
	}
}

func TestResendInboundSynchronizeDoesNotRearmEstablishedStream(t *testing.T) {
	t.Parallel()
	server, listener := miningNewSYNServer(t, nil)
	peer := miningNewSYNPeer(t)
	syn := miningSYNFrom(t, peer, server, 5151)
	pkt, err := dataplanestreaming.ParseWithLimit(syn.Payload, server.effectiveMaxPacketSize())
	if err != nil {
		t.Fatalf("parse SYN failed: %v", err)
	}
	if err := server.handleSynchronize(t.Context(), syn, pkt); err != nil {
		t.Fatalf("initial SYN failed: %v", err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	tc := conn.(*tunnelConn)
	defer tc.abort(false)
	tc.mu.Lock()
	tc.releaseSynchronizeLocked()
	tc.coldState.handshakeFeedback = nil
	retriesBefore := tc.coldState.syncRetries
	tc.mu.Unlock()
	if err := tc.resendInboundSynchronize(t.Context()); err != nil {
		t.Fatalf("resendInboundSynchronize on established stream = %v", err)
	}
	tc.mu.Lock()
	synLen := len(tc.coldState.synchronize)
	retriesAfter := tc.coldState.syncRetries
	tc.mu.Unlock()
	if synLen != 0 || retriesAfter != retriesBefore {
		t.Fatalf("established stream re-armed synchronize len=%d retries=%d (want 0, %d)", synLen, retriesAfter, retriesBefore)
	}
}
