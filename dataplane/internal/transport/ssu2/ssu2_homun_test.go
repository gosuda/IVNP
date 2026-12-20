package ssu2

import (
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/stateful"
	"gosuda.org/ivnp/cryptography"
)

type ackOracle struct {
	accepted map[uint32]bool
	rejected map[uint32]bool
}

func TestSSU2ACKTrackerMonotonicReplayFilter(t *testing.T) {
	t.Parallel()

	// Seed 64 disjoint even packets [10, 12, ..., 136] and exercise ObserveNew on
	// below-window PNs, gap merges, and replays to verify replay-filter monotonicity:
	// once ObserveNew(pn) returns false, no subsequent call for pn may ever return true.
	seedDisjoint := stateful.StaticRule("SeedFullDisjointRanges", 2, gen.UintRange[uint32](4, 20),
		func(tr *ACKTracker, base uint32) []uint32 {
			accepted := make([]uint32, 0, MaxACKRanges)
			for i := range uint32(MaxACKRanges) {
				pn := base + i*2
				if tr.ObserveNew(pn) {
					accepted = append(accepted, pn)
				}
			}
			return accepted
		},
		func(m *ackOracle, base uint32, accepted []uint32) error {
			for _, pn := range accepted {
				if m.rejected[pn] {
					return fmt.Errorf("pn=%d was previously rejected by ObserveNew but later accepted", pn)
				}
				m.accepted[pn] = true
			}
			for i := range uint32(MaxACKRanges) {
				pn := base + i*2
				if !m.accepted[pn] {
					m.rejected[pn] = true
				}
			}
			return nil
		},
	)

	observeOne := stateful.StaticRule("ObservePN", 8, gen.UintRange[uint32](0, 160),
		func(tr *ACKTracker, pn uint32) bool {
			return tr.ObserveNew(pn)
		},
		func(m *ackOracle, pn uint32, isNew bool) error {
			if isNew {
				if m.accepted[pn] {
					return fmt.Errorf("replay accepted: pn=%d already accepted earlier", pn)
				}
				if m.rejected[pn] {
					return fmt.Errorf("non-monotonic replay filter: pn=%d previously returned false, now returned true", pn)
				}
				m.accepted[pn] = true
			} else {
				m.rejected[pn] = true
			}
			return nil
		},
	)

	stateful.Run(t, stateful.Config[*ACKTracker, ackOracle]{
		MaxSteps: 40,
		NewSUT:   func() *ACKTracker { return &ACKTracker{} },
		NewModel: func() ackOracle {
			return ackOracle{
				accepted: make(map[uint32]bool),
				rejected: make(map[uint32]bool),
			}
		},
		Actions: []stateful.ActionSpec[*ACKTracker, ackOracle]{seedDisjoint, observeOne},
	}, homun.WithChecks(120), homun.WithSwarm())
}

func TestSSU2PacketBlockAndSessionConfirmedInvariants(t *testing.T) {
	t.Parallel()

	intro := make([]byte, 32)
	for i := range intro {
		intro[i] = byte(i + 1)
	}
	defer clear(intro)

	homun.Check(t, func(t *homun.T) {
		chosen := t.Choose("mode",
			homun.Case("short_header", func(t *homun.T) {
				// ParseShortHeader for SessionConfirmed must enforce index < total.
				index := t.Draw("index", gen.UintRange[uint8](0, 14))
				total := t.Draw("total", gen.UintRange[uint8](1, 15))
				hdr := ShortHeader{
					DestinationID: 0x1122334455667788,
					PacketNumber:  0,
					Type:          SessionConfirmed,
					Fragment:      (index << 4) | total,
				}
				var raw [ShortHeaderLen]byte
				if mErr := hdr.MarshalTo(raw[:]); mErr != nil {
					t.Fatalf("MarshalTo: %v", mErr)
				}
				_, pErr := ParseShortHeader(raw[:])
				if index >= total && pErr == nil {
					t.FailureID("ssu2:short_header_index_ge_total")
					t.Fatalf("ParseShortHeader accepted invalid SessionConfirmed fragment index=%d >= total=%d (byte=%#02x)",
						index, total, hdr.Fragment)
				}
			}),
			homun.Case("follow_on_block", func(t *homun.T) {
				// BlockFollowOnFragment bit 7 is reserved (must be 0) and fragment number (bits 6..1) must be 1..63.
				fragByte := t.Draw("frag_byte", gen.UintRange[uint8](0, 255))
				blockData := []byte{fragByte, 0, 0, 0, 1, 0xaa}
				wireBlock := append([]byte{byte(BlockFollowOnFragment), 0, byte(len(blockData))}, blockData...)
				it := NewBlockIterator(wireBlock)
				_, _, bErr := it.Next()
				fragNum := (fragByte >> 1) & 0x3f
				reservedSet := fragByte&0x80 != 0
				if (reservedSet || fragNum == 0) && bErr == nil {
					t.FailureID("ssu2:follow_on_reserved_or_zero_frag")
					t.Fatalf("BlockFollowOnFragment accepted invalid fragByte=%#02x (reserved=%t fragNum=%d)",
						fragByte, reservedSet, fragNum)
				}
			}),
			homun.Case("confirmed_split", func(t *homun.T) {
				// BuildSessionConfirmedFragments must handle tight maxPacket cleanly without corrupting
				// initiator Noise state when retrying with a valid maxPacket.
				maxPacket := t.Draw("max_packet", gen.IntRange(MinPacketLen, 72))
				extraLen := t.Draw("extra_len", gen.IntRange(0, 64))
				rng := t.RandReader()
				static, sErr := ecdh.X25519().GenerateKey(rng)
				if sErr != nil {
					t.Fatalf("GenerateKey(responder): %v", sErr)
				}
				clientStatic, cErr := ecdh.X25519().GenerateKey(rng)
				if cErr != nil {
					t.Fatalf("GenerateKey(client): %v", cErr)
				}
				staticPriv := static.Bytes()
				defer clear(staticPriv)
				clientPriv := clientStatic.Bytes()
				defer clear(clientPriv)

				initiator, initErr := NewInitiator(static.PublicKey().Bytes(), intro, 10, 20, 2)
				if initErr != nil {
					t.Fatalf("NewInitiator: %v", initErr)
				}
				defer initiator.ReleaseSensitive()
				dtPayload := handshakeDateTimePayload(t.TB(), 1_750_000_000)
				req, reqErr := initiator.BuildSessionRequest(make([]byte, MaxIPv4PacketLen), dtPayload, 1, 1)
				if reqErr != nil {
					t.Fatalf("BuildSessionRequest: %v", reqErr)
				}
				responder, _, _, prsErr := ParseSessionRequest(append([]byte(nil), req...), staticPriv, intro, 2)
				if prsErr != nil {
					t.Fatalf("ParseSessionRequest: %v", prsErr)
				}
				defer responder.ReleaseSensitive()
				created, crErr := responder.BuildSessionCreated(make([]byte, MaxIPv4PacketLen), dtPayload, 2)
				if crErr != nil {
					t.Fatalf("BuildSessionCreated: %v", crErr)
				}
				if _, _, pcrErr := initiator.ParseSessionCreated(created); pcrErr != nil {
					t.Fatalf("ParseSessionCreated: %v", pcrErr)
				}
				// Build a valid SessionConfirmed payload: RouterInfo block (3B header + 2+extraLen data).
				riData := make([]byte, 2+extraLen)
				riData[0] = 0
				riData[1] = 1
				confirmedPayload := make([]byte, 3+len(riData))
				confirmedPayload[0] = byte(BlockRouterInfo)
				confirmedPayload[1] = byte(len(riData) >> 8)
				confirmedPayload[2] = byte(len(riData))
				copy(confirmedPayload[3:], riData)

				pkts, bErr := initiator.BuildSessionConfirmedFragments(clientPriv, confirmedPayload, maxPacket)
				if bErr != nil {
					// If a tight maxPacket was rejected, retrying with MaxIPv4PacketLen MUST still succeed
					// and decrypt cleanly on the responder (failed build must not corrupt initiator Noise state!).
					t.FailureID("ssu2:confirmed_failed_split_corrupts_state")
					pkts, bErr = initiator.BuildSessionConfirmedFragments(clientPriv, confirmedPayload, MaxIPv4PacketLen)
					if bErr != nil {
						t.Fatalf("retry BuildSessionConfirmedFragments(MaxIPv4PacketLen) after tight maxPacket=%d extraLen=%d failed: %v",
							maxPacket, extraLen, bErr)
					}
				}
				reasm := NewConfirmedReassembler(responder)
				var complete bool
				for _, pkt := range pkts {
					var addErr error
					_, _, complete, addErr = reasm.Add(append([]byte(nil), pkt...))
					if addErr != nil {
						t.FailureID("ssu2:confirmed_reassembly_failed_after_retry")
						t.Fatalf("ConfirmedReassembler.Add failed (maxPacket=%d extraLen=%d): %v", maxPacket, extraLen, addErr)
					}
				}
				if !complete {
					t.Fatalf("ConfirmedReassembler did not complete for %d fragments", len(pkts))
				}
			}),
			homun.Case("out_of_session_same_id", func(t *homun.T) {
				// parseOutOfSession must reject SameConnectionID(DestinationID, SourceID) symmetrically with buildOutOfSession.
				connID := t.Draw("conn_id", gen.UintRange[uint64](1, 1000))
				dtPayload := handshakeDateTimePayload(t.TB(), 1_750_000_000)
				hdr := LongHeader{
					DestinationID: connID,
					SourceID:      connID,
					PacketNumber:  1,
					Type:          TokenRequest,
					Version:       Version,
					NetworkID:     2,
				}
				// Seal using the exact out-of-session wire format with DestinationID == SourceID.
				total := LongHeaderLen + len(dtPayload) + PacketTagLen
				pkt := make([]byte, total)
				if mErr := hdr.MarshalTo(pkt[:LongHeaderLen]); mErr != nil {
					t.Fatalf("MarshalTo: %v", mErr)
				}
				var nonce [cryptography.ChaChaNonceSize]byte
				binary.LittleEndian.PutUint64(nonce[4:], uint64(hdr.PacketNumber))
				if _, sErr := cryptography.SealChaCha20Poly1305To(pkt[LongHeaderLen:total], intro, nonce[:], dtPayload, pkt[:LongHeaderLen]); sErr != nil {
					t.Fatalf("SealChaCha20Poly1305To: %v", sErr)
				}
				if mErr := maskHeaderExtension(pkt[16:LongHeaderLen], intro); mErr != nil {
					t.Fatalf("maskHeaderExtension: %v", mErr)
				}
				if pErr := ProtectHeader(pkt, intro, intro, 0); pErr != nil {
					t.Fatalf("ProtectHeader: %v", pErr)
				}
				if _, _, parseErr := parseOutOfSession(pkt, intro, TokenRequest, 2); parseErr == nil || !errors.Is(parseErr, ErrHandshake) {
					t.FailureID("ssu2:out_of_session_same_conn_id")
					t.Fatalf("parseOutOfSession accepted SameConnectionID=%d: err=%v, want ErrHandshake", connID, parseErr)
				}
			}),
		)
		t.CoverOneOf("mode", 15, chosen, "short_header", "follow_on_block", "confirmed_split", "out_of_session_same_id")
	}, homun.WithChecks(200), homun.WithSwarm(), homun.WithMaxFailures(4), homun.WithStrictCoverage())
}
