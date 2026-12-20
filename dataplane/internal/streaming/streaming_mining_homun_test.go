package streaming

import (
	"bytes"
	"math"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/stateful"
)

// TestStreamingPacketFlagsExhaustiveRoundTrip exhaustively enumerates all 16
// combinations of the core State control flags (SYN, CLOSE, RESET, NoACK)
// crossed with stream ID zero/nonzero and verifies Packet marshal/parse fidelity.
func TestStreamingPacketFlagsExhaustiveRoundTrip(t *testing.T) {
	homun.Exhaust(t, func(t *homun.T) {
		syn := t.Draw("syn", gen.Bool())
		fin := t.Draw("close", gen.Bool())
		rst := t.Draw("reset", gen.Bool())
		noAck := t.Draw("no_ack", gen.Bool())
		hasSendID := t.Draw("has_send_id", gen.Bool())
		hasPayload := t.Draw("has_payload", gen.Bool())

		var flags uint16
		if syn {
			flags |= FlagSynchronize
		}
		if fin {
			flags |= FlagClose
		}
		if rst {
			flags |= FlagReset
		}
		if noAck {
			flags |= FlagNoACK
		}
		var sendID uint32
		if hasSendID {
			sendID = 11
		}
		var payload []byte
		if hasPayload {
			payload = []byte{0xde, 0xad, 0xbe, 0xef}
		}

		pkt := Packet{
			SendStreamID:    sendID,
			ReceiveStreamID: 22,
			Sequence:        7,
			AckThrough:      3,
			NACKs:           []byte{0, 0, 0, 5},
			NACKCount:       1,
			ResendDelay:     2,
			Flags:           flags,
			Options:         []byte{0x01, 0x02},
			Payload:         payload,
		}
		n := pkt.EncodedLen()
		if n < HeaderLen {
			t.Fatalf("EncodedLen() = %d, want >= %d", n, HeaderLen)
		}
		buf := make([]byte, n)
		written, err := pkt.MarshalTo(buf)
		if err != nil || written != n {
			t.Fatalf("MarshalTo() = %d, %v (want %d, nil)", written, err, n)
		}
		got, err := Parse(buf[:written])
		if err != nil {
			t.Fatalf("Parse() failed for flags=%#x: %v", flags, err)
		}
		headerMatch := got.Flags == flags && got.SendStreamID == sendID &&
			got.ReceiveStreamID == 22 && got.Sequence == 7 && got.AckThrough == 3 &&
			got.NACKCount == 1 && got.ResendDelay == 2
		bodyMatch := bytes.Equal(got.NACKs, pkt.NACKs) &&
			bytes.Equal(got.Options, pkt.Options) &&
			bytes.Equal(got.Payload, payload)
		if !headerMatch || !bodyMatch {
			t.Fatalf("roundtrip mismatch for flags=%#x: got=%+v want=%+v", flags, got, pkt)
		}
	}, homun.WithChecks(256), homun.WithPropID("streaming_packet_flags_exhaust"))
}

// TestStreamingStateFlagsExhaustiveTransitions exhaustively enumerates every
// combination of (initial Status, core control flags, sendStreamID zero/match)
// and verifies State.OnPacket transition invariants.
func TestStreamingStateFlagsExhaustiveTransitions(t *testing.T) {
	homun.Exhaust(t, func(t *homun.T) {
		status := Status(t.Draw("status", gen.IntRange(int(New), int(Reset))))
		syn := t.Draw("syn", gen.Bool())
		fin := t.Draw("close", gen.Bool())
		rst := t.Draw("reset", gen.Bool())
		noAck := t.Draw("no_ack", gen.Bool())
		mismatchRecv := t.Draw("mismatch_recv", gen.Bool())

		var flags uint16
		if syn {
			flags |= FlagSynchronize
		}
		if fin {
			flags |= FlagClose
		}
		if rst {
			flags |= FlagReset
		}
		if noAck {
			flags |= FlagNoACK
		}

		s := NewState(10, 20)
		s.Status = status
		seq, _ := s.OnSend(false)
		_ = seq

		recvID := uint32(10)
		if mismatchRecv {
			recvID = 99
		}
		action := s.OnPacket(Packet{
			SendStreamID:    20,
			ReceiveStreamID: recvID,
			Sequence:        1,
			AckThrough:      0,
			Flags:           flags,
		})

		if status == Reset || status == Closed {
			if s.Status != status || action != (Action{}) {
				t.Fatalf("terminal status %d mutated to %d action=%+v", status, s.Status, action)
			}
			return
		}
		if mismatchRecv {
			if !action.SendReset || s.Status != status {
				t.Fatalf("mismatch recvID did not request reset: status=%d action=%+v", s.Status, action)
			}
			return
		}
		if rst {
			if s.Status != Reset || action.SendReset {
				t.Fatalf("RST did not enter Reset: status=%d action=%+v", s.Status, action)
			}
			return
		}
		if fin && (s.Status != Closing || !action.SendClose) {
			t.Fatalf("CLOSE did not enter Closing: status=%d action=%+v", s.Status, action)
		}
		if !fin && syn && status == New && s.Status != Open {
			t.Fatalf("SYN from New did not enter Open: status=%d", s.Status)
		}
	}, homun.WithChecks(512), homun.WithPropID("streaming_state_flags_exhaust"))
}

// TestStreamingPacketArbitraryFlagsAndLimits checks ParseWithLimit/MarshalToWithLimit
// invariants across arbitrary 16-bit flags, NACK counts, options, and payloads.
func TestStreamingPacketArbitraryFlagsAndLimits(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		flags := t.Draw("flags", gen.Uint16())
		nackCount := t.Draw("nack_count", gen.IntRange(0, 12))
		optLen := t.Draw("opt_len", gen.IntRange(0, 128))
		payloadLen := t.Draw("payload_len", gen.IntRange(0, 2048))
		extended := t.Draw("extended", gen.Bool())
		t.CoverBool("extended_limit", 20, 20, extended)

		limit := MaxPacketSize
		if extended {
			limit = MaxExtendedPacketSize
		}
		nacks := make([]byte, nackCount*4)
		for i := range nacks {
			nacks[i] = byte(i + 1)
		}
		opts := make([]byte, optLen)
		payload := make([]byte, payloadLen)
		pkt := Packet{
			SendStreamID:    t.Draw("send_id", gen.Uint32()),
			ReceiveStreamID: t.Draw("recv_id", gen.Uint32()),
			Sequence:        t.Draw("seq", gen.Uint32()),
			AckThrough:      t.Draw("ack", gen.Uint32()),
			ResendDelay:     t.Draw("resend_delay", gen.Byte()),
			Flags:           flags,
			NACKs:           nacks,
			Options:         opts,
			Payload:         payload,
		}
		size := pkt.EncodedLenWithLimit(limit)
		if size < HeaderLen {
			t.Fatalf("EncodedLenWithLimit(%d) = %d", limit, size)
		}
		dst := make([]byte, size)
		n, err := pkt.MarshalToWithLimit(dst, limit)
		if err != nil || n != size {
			t.Fatalf("MarshalToWithLimit = %d, %v", n, err)
		}
		parsed, err := ParseWithLimit(dst[:n], limit)
		if err != nil {
			t.Fatalf("ParseWithLimit failed: %v", err)
		}
		if parsed.Flags != flags || int(parsed.NACKCount) != nackCount || len(parsed.Options) != optLen || len(parsed.Payload) != payloadLen {
			t.Fatalf("parsed mismatch: got=%+v", parsed)
		}
		// Short buffer must fail cleanly.
		if _, err := pkt.MarshalToWithLimit(dst[:size-1], limit); err == nil {
			t.Fatalf("MarshalToWithLimit accepted short dst (%d < %d)", size-1, size)
		}
	}, homun.WithChecks(200), homun.WithSwarm(), homun.WithStrictCoverage(), homun.WithPropID("streaming_packet_limits"))
}

type streamModel struct {
	status   Status
	inflight []uint32
	nextSeq  uint32
}

// TestStreamingStateStatefulAndLiveness drives streaming.State with stateful.Run
// and verifies window bounds, terminal monotonicity, and a LivenessSpec.
func TestStreamingStateStatefulAndLiveness(t *testing.T) {
	type sendOut struct {
		seq uint32
		ok  bool
	}
	actions := []stateful.ActionSpec[*State, streamModel]{
		stateful.StaticRule("Send", 5, gen.Bool(),
			func(s *State, noAck bool) sendOut {
				seq, ok := s.OnSend(noAck)
				return sendOut{seq: seq, ok: ok}
			},
			func(m *streamModel, noAck bool, out sendOut) error {
				canSend := m.status == Open && len(m.inflight) < MaxWindow
				if out.ok && !canSend {
					return homun.WithFailureID("state:sent_when_disallowed", errUnexpectedSend)
				}
				if out.ok {
					if out.seq != m.nextSeq {
						return homun.WithFailureID("state:seq_mismatch", errSeqMismatch)
					}
					m.nextSeq++
					if !noAck {
						m.inflight = append(m.inflight, out.seq)
					}
				}
				return nil
			},
		),
		stateful.StaticRule("Recv", 5, gen.Uint16(),
			func(s *State, rawFlags uint16) Action {
				var flags uint16
				if rawFlags&1 != 0 {
					flags |= FlagSynchronize
				}
				if rawFlags&2 != 0 {
					flags |= FlagClose
				}
				if rawFlags&4 != 0 {
					flags |= FlagReset
				}
				if rawFlags&8 != 0 {
					flags |= FlagNoACK
				}
				return s.OnPacket(Packet{
					SendStreamID:    2,
					ReceiveStreamID: 1,
					Sequence:        uint32(rawFlags >> 4),
					AckThrough:      uint32((rawFlags >> 8) & 0xff),
					Flags:           flags,
				})
			},
			func(m *streamModel, rawFlags uint16, _ Action) error {
				if m.status == Reset || m.status == Closed {
					return nil
				}
				if rawFlags&4 != 0 {
					m.status = Reset
					return nil
				}
				if rawFlags&1 != 0 && m.status == New {
					m.status = Open
				}
				if rawFlags&2 != 0 {
					m.status = Closing
				}
				if rawFlags&8 == 0 {
					through := uint32((rawFlags >> 8) & 0xff)
					kept := m.inflight[:0]
					for _, seq := range m.inflight {
						if sequenceBeforeOrEqual(seq, through) {
							continue
						}
						kept = append(kept, seq)
					}
					m.inflight = kept
				}
				return nil
			},
		),
		stateful.StaticRule("Ack", 3, gen.UintRange[uint32](0, 64),
			func(s *State, through uint32) struct{} {
				s.Acknowledge(through)
				return struct{}{}
			},
			func(m *streamModel, through uint32, _ struct{}) error {
				kept := m.inflight[:0]
				for _, seq := range m.inflight {
					if sequenceBeforeOrEqual(seq, through) {
						continue
					}
					kept = append(kept, seq)
				}
				m.inflight = kept
				return nil
			},
		),
		stateful.NoArgRule("Loss", 2,
			func(s *State) uint16 {
				s.OnLoss()
				return s.Window()
			},
			func(m *streamModel, w uint16) error {
				if w != MinWindow {
					return homun.WithFailureID("state:loss_window", errLossWindow)
				}
				return nil
			},
		),
	}

	stateful.Run(t, stateful.Config[*State, streamModel]{
		Init: func(*homun.T) (*State, streamModel) {
			s := NewState(1, 2)
			return &s, streamModel{status: New}
		},
		Actions:  actions,
		MaxSteps: 40,
		CheckInvariant: func(s *State, m streamModel) error {
			if s.Status != m.status {
				return homun.WithFailureID("state:status_drift", errStatusDrift)
			}
			if int(s.inflightCount) != len(m.inflight) {
				return homun.WithFailureID("state:inflight_drift", errInflightDrift)
			}
			if w := s.Window(); w < MinWindow || w > MaxWindow {
				return homun.WithFailureID("state:window_bounds", errWindowBounds)
			}
			return nil
		},
		Liveness: []stateful.LivenessSpec[*State, streamModel]{
			{
				Name:        "reset_forbids_send",
				WithinSteps: 1,
				When:        func(s *State, _ streamModel) bool { return s.Status == Reset },
				Hold:        func(s *State, _ streamModel) bool { return !s.CanSend() },
			},
		},
	}, homun.WithChecks(120), homun.WithSwarm(), homun.WithPropID("streaming_state_stateful"))
}

// TestRTOEstimatorOverflowClampsToMinRTO checks whether a very large RTT sample
// overflows int64 arithmetic in RTOEstimator.Observe/baseRTO and collapses RTO
// down to MinRTO (100ms) instead of saturating at MaxRTO (60s).
func TestRTOEstimatorOverflowClampsToMinRTO(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		sample := time.Duration(t.Draw("sample_ns", gen.IntRange[int64](1, math.MaxInt64/2)))
		wide := t.Draw("wide_margin", gen.Bool())
		t.CoverBool("wide_margin", 20, 20, wide)

		est := NewRTOEstimatorWithOptions(InitialRTO, MinRTO, wide)
		est.Observe(sample)
		if sample >= MaxRTO && est.RTO() != MaxRTO {
			t.FailureID("streaming:rto_observe_overflow")
			t.Fatalf("Observe(sample=%d ns, wide=%t) produced RTO=%v (srtt=%d rttvar=%d), want MaxRTO=%v",
				sample, wide, est.RTO(), est.SRTT(), est.RTTVAR(), MaxRTO)
		}
		if est.RTO() < MinRTO || est.RTO() > MaxRTO {
			t.Fatalf("RTO %v outside [%v, %v]", est.RTO(), MinRTO, MaxRTO)
		}
	}, homun.WithChecks(200), homun.WithStrictCoverage(), homun.WithPropID("streaming_rto_overflow"))
}

// TestCongestionWindowAndRTOSoftening checks CongestionWindow monotonicity and
// bounds plus RTOEstimator Backoff/ResetBackoff/SoftenForMigration invariants.
func TestCongestionWindowAndRTOSoftening(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		initW := t.Draw("init_w", gen.UintRange[uint16](0, 64))
		maxW := t.Draw("max_w", gen.UintRange[uint16](0, 512))
		gentle := t.Draw("gentle", gen.Bool())
		cw := NewCongestionWindowWithConfig(CongestionWindowConfig{
			InitialWindow: initW,
			MaxWindow:     maxW,
			GentleBackoff: gentle,
		})
		effMax := max(maxW, MinWindow)
		if maxW == 0 {
			effMax = MaxWindow
		}
		if cw.Window() < MinWindow || cw.Window() > effMax {
			t.Fatalf("initial cwnd=%d outside [%d, %d]", cw.Window(), MinWindow, effMax)
		}
		acks := t.Draw("acks", gen.UintRange[uint16](0, 1024))
		cw.Acknowledge(acks)
		if cw.Window() > effMax {
			t.Fatalf("cwnd=%d exceeded effMax=%d after %d acks", cw.Window(), effMax, acks)
		}
		beforeFR := cw.Window()
		cw.FastRecovery()
		if cw.Window() > beforeFR || cw.Window() < MinWindow {
			t.Fatalf("FastRecovery cwnd=%d invalid (before=%d gentle=%t)", cw.Window(), beforeFR, gentle)
		}
		cw.Loss()
		if cw.Window() != MinWindow {
			t.Fatalf("Loss cwnd=%d, want %d", cw.Window(), MinWindow)
		}

		// RTO invariants for realistic RTT samples (1µs..120s).
		sample := time.Duration(t.Draw("rtt_us", gen.IntRange[int64](1, 120_000_000))) * time.Microsecond
		minRTO := time.Duration(t.Draw("min_rto_ms", gen.IntRange[int64](1, 500))) * time.Millisecond
		wide := t.Draw("wide", gen.Bool())
		rto := NewRTOEstimatorWithOptions(InitialRTO, minRTO, wide)
		rto.Observe(sample)
		base := rto.RTO()
		rto.Backoff()
		if rto.RTO() < base || rto.RTO() > MaxRTO {
			t.Fatalf("Backoff RTO=%v invalid (base=%v)", rto.RTO(), base)
		}
		rto.ResetBackoff()
		if rto.RTO() != base {
			t.Fatalf("ResetBackoff RTO=%v != base=%v", rto.RTO(), base)
		}
		rto.SoftenForMigration()
		if rto.RTO() < minRTO || rto.RTO() > MaxRTO {
			t.Fatalf("SoftenForMigration RTO=%v outside [%v, %v]", rto.RTO(), minRTO, MaxRTO)
		}
	}, homun.WithChecks(250), homun.WithSwarm(), homun.WithPropID("streaming_cwnd_rto_invariants"))
}

func TestRTOSoftenForMigrationCapsRTTVARAndRespectsWideMargin(t *testing.T) {
	t.Parallel()
	rto := NewRTOEstimatorWithOptions(InitialRTO, MinRTO, true)
	rto.Observe(time.Millisecond)
	for range 100 {
		rto.SoftenForMigration()
		if rto.RTTVAR() < 0 || rto.RTTVAR() > MaxRTO {
			t.Fatalf("RTTVAR=%v outside [0, %v]", rto.RTTVAR(), MaxRTO)
		}
		if rto.RTO() < MinRTO || rto.RTO() > MaxRTO {
			t.Fatalf("RTO=%v outside [%v, %v]", rto.RTO(), MinRTO, MaxRTO)
		}
	}
	wideRTO := NewRTOEstimatorWithOptions(InitialRTO, time.Millisecond, true)
	wideRTO.Observe(time.Millisecond)
	wideRTO.SoftenForMigration()
	// wideMargin floor is 25ms, so SRTT (1ms) + 25ms = 26ms.
	if wideRTO.RTO() < 26*time.Millisecond {
		t.Fatalf("wideMargin SoftenForMigration RTO=%v, want >= 26ms", wideRTO.RTO())
	}
}

type staticErr string

func (e staticErr) Error() string { return string(e) }

const (
	errUnexpectedSend staticErr = "sent when disallowed"
	errSeqMismatch    staticErr = "sequence mismatch"
	errLossWindow     staticErr = "loss did not reset window to MinWindow"
	errStatusDrift    staticErr = "status drift"
	errInflightDrift  staticErr = "inflight drift"
	errWindowBounds   staticErr = "window out of bounds"
)
