package router

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/stateful"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
)

type vquicWirePacket struct {
	pn        uint64
	wire      []byte
	sentFrom  netip.AddrPort
	delivered bool
}

type vquicRXHarness struct {
	mgr           *VQUICManager
	egress        *vquicEgressRing
	sess          *vquicSession
	peerSend      *dataplanevquic.PacketCipher
	parsed        dataplanevquic.ParsedFrames
	dispatch      chan vquicDispatchItem
	localCID      [dataplanevquic.ConnIDLen]byte
	nextPN        uint64
	deliveredPNs  map[uint64]int
	sent          []vquicWirePacket
	delayedBuffer []vquicWirePacket
}

func newVQUICRXHarness(initialRemote netip.AddrPort) *vquicRXHarness {
	var key [32]byte
	for i := range key {
		key[i] = byte(0x31 + i)
	}
	peerSend, err := dataplanevquic.NewPacketCipher(0x1303, key, false)
	if err != nil {
		panic(err)
	}
	recvCipher, err := dataplanevquic.NewPacketCipher(0x1303, key, false)
	if err != nil {
		panic(err)
	}
	sendCipher, err := dataplanevquic.NewPacketCipher(0x1303, key, false)
	if err != nil {
		panic(err)
	}
	egress := newVQUICEgressRing(128, 16)
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		NetworkID:     105,
		StaticPrivate: make([]byte, 32),
		IdleTimeout:   5 * time.Minute,
		Keepalive:     20 * time.Second,
	})
	if err != nil {
		panic(err)
	}
	mgr.runtimeState.Store(&vquicRuntimeState{egressRing: egress})
	localCID := [dataplanevquic.ConnIDLen]byte{1, 2, 3, 4, 5, 6, 7, 8}
	nowNano := mgr.nowNano()
	sess := &vquicSession{
		peer:             foundation.Hash{7},
		localCID:         localCID,
		remote:           initialRemote,
		sendCipher:       sendCipher,
		recvCipher:       recvCipher,
		lastActivityNano: nowNano,
		inFlight:         make([]vquicInFlightEntry, vquicInFlightInitialCap),
		reassembly:       make(map[uint32]*vquicReassemblyEntry),
	}
	return &vquicRXHarness{
		mgr:          mgr,
		egress:       egress,
		sess:         sess,
		peerSend:     peerSend,
		dispatch:     make(chan vquicDispatchItem, 32),
		localCID:     localCID,
		nextPN:       1,
		deliveredPNs: make(map[uint64]int),
	}
}

func (h *vquicRXHarness) close() {
	h.drainEgress()
	for len(h.dispatch) > 0 {
		item := <-h.dispatch
		item.lease.ReleaseSensitive()
	}
	h.sess.close()
	h.peerSend.Wipe()
}

func (h *vquicRXHarness) drainEgress() {
	var batch [16]vquicEgressPacket
	for {
		n := h.egress.popBatch(batch[:])
		if n == 0 {
			return
		}
		for i := range n {
			if batch[i].lease != nil {
				batch[i].lease.Release()
				batch[i].lease = nil
			}
		}
	}
}

func (h *vquicRXHarness) buildPacket(from netip.AddrPort) vquicWirePacket {
	pn := h.nextPN
	h.nextPN++
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], pn)
	payload := dataplanevquic.AppendI2NPSingleFrame(nil, msg[:])
	wire, err := dataplanevquic.BuildShortHeaderPacketTo(nil, h.localCID, pn, 2, h.peerSend.KeyPhase(), payload, h.peerSend)
	if err != nil {
		panic(err)
	}
	return vquicWirePacket{pn: pn, wire: wire, sentFrom: from}
}

func (h *vquicRXHarness) deliver(wire []byte, from netip.AddrPort) ([]uint64, netip.AddrPort) {
	pktCopy := append([]byte(nil), wire...)
	h.mgr.processShortHeaderPacketForSession(h.sess, pktCopy, from, &h.parsed, h.dispatch)
	h.drainEgress()
	var got []uint64
	for len(h.dispatch) > 0 {
		item := <-h.dispatch
		data, ok := item.lease.Bytes(item.n)
		if ok && len(data) == 8 {
			pn := binary.BigEndian.Uint64(data)
			got = append(got, pn)
			h.deliveredPNs[pn]++
		}
		item.lease.ReleaseSensitive()
	}
	h.sess.mu.Lock()
	remote := h.sess.remote
	h.sess.mu.Unlock()
	return got, remote
}

type vquicRXModel struct {
	phase                   int
	deliveredInCurrentPhase int
	remote                  netip.AddrPort
	largestRecvPN           uint64
	hasRecv                 bool
	seen                    map[uint64]bool
	sentCount               int
	delayedCount            int
}

func TestVQUICShortHeaderKeyPhaseReplayAndMigrationStateful(t *testing.T) {
	t.Parallel()

	initialRemote := netip.MustParseAddrPort("198.51.100.10:4433")
	migratedRemotes := []netip.AddrPort{
		initialRemote,
		netip.MustParseAddrPort("198.51.100.11:5544"),
		netip.MustParseAddrPort("198.51.100.12:6655"),
	}
	attackerRemote := netip.MustParseAddrPort("203.0.113.99:9999")

	type sendRes struct {
		pn        uint64
		sentFrom  netip.AddrPort
		delivered []uint64
		remote    netip.AddrPort
	}

	sendFresh := stateful.StaticRule("SendFresh", 5, gen.IntRange(0, len(migratedRemotes)-1),
		func(h *vquicRXHarness, addrIdx int) sendRes {
			from := migratedRemotes[addrIdx]
			pkt := h.buildPacket(from)
			pkt.delivered = true
			h.sent = append(h.sent, pkt)
			got, curRemote := h.deliver(pkt.wire, from)
			return sendRes{pn: pkt.pn, delivered: got, remote: curRemote}
		},
		func(m *vquicRXModel, addrIdx int, res sendRes) error {
			m.sentCount++
			if len(res.delivered) != 1 || res.delivered[0] != res.pn {
				return fmt.Errorf("phase=%d pn=%d delivered=%v, want [%d]", m.phase, res.pn, res.delivered, res.pn)
			}
			m.seen[res.pn] = true
			m.deliveredInCurrentPhase++
			if !m.hasRecv || res.pn > m.largestRecvPN {
				m.hasRecv = true
				m.largestRecvPN = res.pn
				m.remote = migratedRemotes[addrIdx]
			}
			if res.remote != m.remote {
				return fmt.Errorf("remote=%v, want %v", res.remote, m.remote)
			}
			return nil
		},
	)

	bufferPacket := stateful.StaticRule("BufferPacket", 2, gen.IntRange(0, len(migratedRemotes)-1),
		func(h *vquicRXHarness, addrIdx int) uint64 {
			pkt := h.buildPacket(migratedRemotes[addrIdx])
			h.delayedBuffer = append(h.delayedBuffer, pkt)
			return pkt.pn
		},
		func(m *vquicRXModel, _ int, _ uint64) error {
			m.delayedCount++
			return nil
		},
	)

	rotatePhase := stateful.Rule("RotateKeyPhase", 3,
		func(_ vquicRXModel) homun.Gen[struct{}] { return gen.Const(struct{}{}) },
		func(h *vquicRXHarness, _ struct{}) error {
			next, err := h.peerSend.NextKeyPhase()
			if err != nil {
				return err
			}
			h.peerSend.Wipe()
			h.peerSend = next
			return nil
		},
		func(m *vquicRXModel, _ struct{}, err error) error {
			if err != nil {
				return err
			}
			m.phase++
			m.deliveredInCurrentPhase = 0
			return nil
		},
		stateful.RuleOpts[vquicRXModel, struct{}]{
			// RFC 9001 Section 6.2: an endpoint must not initiate another key update
			// until at least one packet from the current phase has been received.
			Pre: func(m vquicRXModel, _ struct{}) bool { return m.deliveredInCurrentPhase > 0 },
		},
	)

	deliverDelayed := stateful.Rule("DeliverDelayed", 2,
		func(m vquicRXModel) homun.Gen[int] { return gen.IntRange(0, max(m.delayedCount-1, 0)) },
		func(h *vquicRXHarness, idx int) sendRes {
			pkt := h.delayedBuffer[idx]
			h.delayedBuffer = append(h.delayedBuffer[:idx], h.delayedBuffer[idx+1:]...)
			pkt.delivered = true
			h.sent = append(h.sent, pkt)
			got, curRemote := h.deliver(pkt.wire, pkt.sentFrom)
			return sendRes{pn: pkt.pn, sentFrom: pkt.sentFrom, delivered: got, remote: curRemote}
		},
		func(m *vquicRXModel, _ int, res sendRes) error {
			m.delayedCount--
			m.sentCount++
			// Delayed packets older than the current phase by >=2 rotations may fail decryption,
			// but if delivered they must never duplicate or regress sess.remote to a stale peer address.
			if len(res.delivered) > 1 {
				return fmt.Errorf("delayed pn=%d delivered %d times", res.pn, len(res.delivered))
			}
			if len(res.delivered) == 1 {
				if m.seen[res.pn] {
					return fmt.Errorf("delayed pn=%d duplicated", res.pn)
				}
				m.seen[res.pn] = true
				if !m.hasRecv || res.pn > m.largestRecvPN {
					m.hasRecv = true
					m.largestRecvPN = res.pn
					m.remote = res.sentFrom
					if res.remote != m.remote {
						return fmt.Errorf("new largest delayed pn=%d remote=%v, want %v", res.pn, res.remote, m.remote)
					}
				} else if res.remote != m.remote {
					return fmt.Errorf("out-of-order pn=%d (< largest %d) changed remote to %v, want %v", res.pn, m.largestRecvPN, res.remote, m.remote)
				}
			}
			return nil
		},
		stateful.RuleOpts[vquicRXModel, int]{
			Pre: func(m vquicRXModel, _ int) bool { return m.delayedCount > 0 },
		},
	)

	type replayArgs struct {
		idx   int
		spoof bool
	}
	replayPacket := stateful.Rule("ReplayPacket", 4,
		func(m vquicRXModel) homun.Gen[replayArgs] {
			return homun.Custom(func(s *homun.Source) replayArgs {
				return replayArgs{
					idx:   s.Draw(gen.IntRange(0, max(m.sentCount-1, 0))),
					spoof: s.Draw(gen.Bool()),
				}
			})
		},
		func(h *vquicRXHarness, a replayArgs) sendRes {
			pkt := h.sent[a.idx]
			from := pkt.sentFrom
			if a.spoof {
				from = attackerRemote
			}
			got, curRemote := h.deliver(pkt.wire, from)
			return sendRes{pn: pkt.pn, delivered: got, remote: curRemote}
		},
		func(m *vquicRXModel, a replayArgs, res sendRes) error {
			if len(res.delivered) != 0 {
				return fmt.Errorf("replayed pn=%d (spoof=%t) delivered %v, want []", res.pn, a.spoof, res.delivered)
			}
			if res.remote != m.remote {
				return fmt.Errorf("replayed pn=%d (spoof=%t) hijacked remote to %v, want %v", res.pn, a.spoof, res.remote, m.remote)
			}
			return nil
		},
		stateful.RuleOpts[vquicRXModel, replayArgs]{
			Pre: func(m vquicRXModel, _ replayArgs) bool { return m.sentCount > 0 },
		},
	)

	stateful.Run(t, stateful.Config[*vquicRXHarness, vquicRXModel]{
		MaxSteps: 30,
		NewSUT:   func() *vquicRXHarness { return newVQUICRXHarness(initialRemote) },
		CloseSUT: func(h *vquicRXHarness) { h.close() },
		NewModel: func() vquicRXModel {
			return vquicRXModel{
				remote: initialRemote,
				seen:   make(map[uint64]bool),
			}
		},
		Actions: []stateful.ActionSpec[*vquicRXHarness, vquicRXModel]{
			sendFresh,
			rotatePhase,
			bufferPacket,
			deliverDelayed,
			replayPacket,
		},
		AfterStep: func(t *homun.T, _ *vquicRXHarness, m vquicRXModel) {
			t.Classify("reached_phase_2_plus", m.phase >= 2)
			t.Target(float64(m.phase*10 + len(m.seen)))
		},
	}, homun.WithChecks(60), homun.WithPropID("vquic_short_header_keyphase_replay_migration"))
}

func TestVQUICDeadPeerKeepaliveDoesNotPreventIdleTimeout(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		keepaliveSec := t.Draw("keepalive_sec", gen.IntRange(5, 20))
		idleSec := t.Draw("idle_sec", gen.IntRange(keepaliveSec*2+5, keepaliveSec*5+10))
		t.Cover("idle_exceeds_freshness", 50, idleSec > 25)

		homun.SyncTest(t, func(t *homun.T) {
			var key [32]byte
			for i := range key {
				key[i] = byte(0x55 + i)
			}
			sendCipher, err := dataplanevquic.NewPacketCipher(0x1303, key, false)
			if err != nil {
				t.Fatalf("NewPacketCipher: %v", err)
			}
			egress := newVQUICEgressRing(128, 16)
			mgr, err := NewVQUICManager(VQUICManagerConfig{
				NetworkID:     105,
				StaticPrivate: make([]byte, 32),
				IdleTimeout:   time.Duration(idleSec) * time.Second,
				Keepalive:     time.Duration(keepaliveSec) * time.Second,
			})
			if err != nil {
				sendCipher.Wipe()
				t.Fatalf("NewVQUICManager: %v", err)
			}
			mgr.runtimeState.Store(&vquicRuntimeState{ctx: t.Context(), egressRing: egress})

			peer := foundation.Hash{9}
			nowNano := mgr.nowNano()
			sess := &vquicSession{
				peer:              peer,
				localCID:          [dataplanevquic.ConnIDLen]byte{9, 8, 7, 6, 5, 4, 3, 2},
				remote:            netip.MustParseAddrPort("198.51.100.20:4433"),
				sendCipher:        sendCipher,
				lastActivityNano:  nowNano,
				nextKeepaliveNano: nowNano + int64(time.Duration(keepaliveSec)*time.Second),
				inFlight:          make([]vquicInFlightEntry, vquicInFlightInitialCap),
				reassembly:        make(map[uint32]*vquicReassemblyEntry),
			}
			mgr.mu.Lock()
			mgr.sessionsByPeer[peer] = sess
			mgr.sessionsByCID[sess.localCID] = sess
			mgr.mu.Unlock()
			defer func() {
				var batch [16]vquicEgressPacket
				for {
					n := egress.popBatch(batch[:])
					if n == 0 {
						break
					}
					for i := range n {
						if batch[i].lease != nil {
							batch[i].lease.Release()
						}
					}
				}
				sess.close()
			}()

			// Advance virtual time in 5s steps while blackholing all peer replies.
			// Keepalive FramePing frames are emitted, but with zero peer replies the
			// session must lose freshness past 25s and be reaped by idleTimeout.
			for elapsed := 5; elapsed <= idleSec+10; elapsed += 5 {
				homun.Advance(5 * time.Second)
				mgr.maintainSession(sess, mgr.nowNano())
				var batch [16]vquicEgressPacket
				for {
					n := egress.popBatch(batch[:])
					if n == 0 {
						break
					}
					for i := range n {
						if batch[i].lease != nil {
							batch[i].lease.Release()
						}
					}
				}
				if elapsed >= 25 && elapsed < idleSec {
					if mgr.HasFreshSession(peer, vquicPunchFreshnessWindow) {
						t.Fatalf("dead peer still reported fresh after %ds (keepalive=%ds idle=%ds)", elapsed, keepaliveSec, idleSec)
					}
				}
			}

			if mgr.HasSession(peer) {
				t.Fatalf("dead peer session survived past idleTimeout=%ds (keepalive=%ds)", idleSec, keepaliveSec)
			}
		})
	}, homun.WithChecks(40), homun.WithPropID("vquic_dead_peer_keepalive_idle_timeout"))
}

func TestVQUICReplayFloorCutoffSurvivesRangeEvictionAndMerge(t *testing.T) {
	t.Parallel()

	initialRemote := netip.MustParseAddrPort("198.51.100.30:4433")
	h := newVQUICRXHarness(initialRemote)
	defer h.close()

	const evictedRanges = 3
	disjointCount := vquicMaxACKRanges + evictedRanges
	packets := make([]vquicWirePacket, 0, disjointCount*2)
	for range disjointCount * 2 {
		packets = append(packets, h.buildPacket(initialRemote))
	}

	// Deliver odd PNs (1, 3, 5, ...) to exceed vquicMaxACKRanges and evict the oldest
	// three singleton ranges ([1,1], [3,3], [5,5]), advancing replayFloorPN to 6.
	for i := 0; i < len(packets); i += 2 {
		pkt := packets[i]
		got, _ := h.deliver(pkt.wire, initialRemote)
		if len(got) != 1 || got[0] != pkt.pn {
			t.Fatalf("fresh odd pn=%d delivered %v, want [%d]", pkt.pn, got, pkt.pn)
		}
	}

	wantFloor := uint64(evictedRanges * 2) // evicted [5,5] -> replayFloorPN = 6
	h.sess.mu.Lock()
	gotRanges := len(h.sess.ackRanges)
	gotFloor := h.sess.replayFloorPN
	h.sess.mu.Unlock()
	if gotRanges != vquicMaxACKRanges {
		t.Fatalf("len(ackRanges) = %d, want %d", gotRanges, vquicMaxACKRanges)
	}
	if gotFloor != wantFloor {
		t.Fatalf("replayFloorPN = %d, want %d", gotFloor, wantFloor)
	}

	// Replaying evicted PNs and delivering old gaps below replayFloorPN must be rejected.
	for idx := range evictedRanges*2 - 1 {
		pkt := packets[idx]
		if got, _ := h.deliver(pkt.wire, initialRemote); len(got) != 0 {
			t.Fatalf("packet pn=%d below replayFloorPN=%d unexpectedly accepted: %v", pkt.pn, wantFloor, got)
		}
	}

	// Fill all remaining even gaps >= replayFloorPN so all retained ranges coalesce into 1 range.
	for i := int(wantFloor) - 1; i < len(packets); i += 2 {
		pkt := packets[i]
		got, _ := h.deliver(pkt.wire, initialRemote)
		if len(got) != 1 || got[0] != pkt.pn {
			t.Fatalf("gap even pn=%d delivered %v, want [%d]", pkt.pn, got, pkt.pn)
		}
	}

	h.sess.mu.Lock()
	mergedRanges := len(h.sess.ackRanges)
	mergedFloor := h.sess.replayFloorPN
	h.sess.mu.Unlock()
	if mergedRanges != 1 {
		t.Fatalf("after merging gaps len(ackRanges) = %d, want 1", mergedRanges)
	}
	if mergedFloor != wantFloor {
		t.Fatalf("after merging gaps replayFloorPN = %d, want %d", mergedFloor, wantFloor)
	}

	// Even with ackRanges collapsed to 1, replaying evicted PNs or old gaps below replayFloorPN
	// must remain permanently rejected.
	for idx := range evictedRanges*2 - 1 {
		pkt := packets[idx]
		if got, _ := h.deliver(pkt.wire, initialRemote); len(got) != 0 {
			t.Fatalf("after range merge, replayed pn=%d below replayFloorPN=%d unexpectedly accepted: %v", pkt.pn, wantFloor, got)
		}
	}
}
