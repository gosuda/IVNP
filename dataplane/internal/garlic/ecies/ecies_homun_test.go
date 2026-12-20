package garlicecies

import (
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
)

type eciesZombieFixture struct {
	aDest *foundation.LocalDestination
	bDest *foundation.LocalDestination
}

func TestECIESZombieSessionStaleNSRAndPostTerminationBlocks(t *testing.T) {
	t.Parallel()

	homun.CheckWithFixture(t, func(_ testing.TB) (*eciesZombieFixture, func()) {
		aDest, err := foundation.GenerateLocalDestination()
		if err != nil {
			panic(err)
		}
		bDest, err := foundation.GenerateLocalDestination()
		if err != nil {
			aDest.ReleaseSensitive()
			panic(err)
		}
		fx := &eciesZombieFixture{aDest: aDest, bDest: bDest}
		return fx, func() {
			fx.aDest.ReleaseSensitive()
			fx.bDest.ReleaseSensitive()
		}
	}, func(t *homun.T, fx *eciesZombieFixture) {
		chosen := t.Choose("mode",
			homun.Case("half_expired_zombie_retained", func(t *homun.T) {
				// Half-expired zombie session: one-way traffic keeps s.outbound alive past s.inbound.expires
				// (while still within 120s of creation). When the peer sends a recovery New Session,
				// CommitNewSession must NOT return NewSessionRetained and discard the recovery session.
				lifeMs := t.Draw("life_ms", gen.UintRange[uint64](10_000, 50_000))
				aDest, bDest := fx.aDest, fx.bDest

				cfg := RatchetConfig{TagLookahead: 4, SessionLifetime: lifeMs}
				a, err := NewRatchetManager(aDest, cfg)
				if err != nil {
					t.Fatalf("NewRatchetManager(a): %v", err)
				}
				defer a.ReleaseSensitive()
				b, err := NewRatchetManager(bDest, cfg)
				if err != nil {
					t.Fatalf("NewRatchetManager(b): %v", err)
				}
				defer b.ReleaseSensitive()

				now := uint64(1_800_000_000_000)
				_ = establishRatchet(t.TB(), a, b, aDest.Hash(), bDest.Hash(), now)

				// Advance half a lifetime and send one-way A -> B so A's outbound extends past A's inbound expiry.
				t1 := now + lifeMs/2 + 1_000
				wire1, err := a.EncryptExisting(make([]byte, 2048), bDest.Hash(), clove("ping1"), RatchetOptions{}, t1)
				if err != nil {
					t.Fatalf("EncryptExisting(t1): %v", err)
				}
				if _, err = b.Receive(make([]byte, 2048), make([]byte, 2048), wire1, t1); err != nil {
					t.Fatalf("Receive(t1): %v", err)
				}

				// Advance past A's original inbound expiry (t2 > now + lifeMs) while A's outbound is still alive (t2 < t1 + lifeMs)
				// and t2 - now < 120s (within recentSession confirmation grace).
				t2 := now + lifeMs + 1_000
				// Trigger checkLocked / inbound tag expiration on A via Receive/EncryptExisting.
				_, _ = a.EncryptExisting(make([]byte, 2048), bDest.Hash(), clove("ping2"), RatchetOptions{}, t2)
				// Also test B (responder) whose inbound was renewed at t1 while outbound expired at now+lifeMs!
				bPub := ratchetPublic(t.TB(), b)
				nsWireB, err := a.Encrypt(make([]byte, 2048), bDest.Hash(), bPub, 4, clove("recover-b"), t2)
				if err != nil {
					t.Fatalf("a.Encrypt recovery NS to B: %v", err)
				}
				recB, err := b.Receive(make([]byte, 2048), make([]byte, 2048), nsWireB, t2)
				if err != nil {
					t.Fatalf("b.Receive recovery NS: %v", err)
				}
				if recB.NewSession && recB.Candidate != nil {
					statusB, cErr := b.CommitNewSession(recB.Candidate, recB.Peer, t2)
					if cErr != nil {
						t.Fatalf("b.CommitNewSession: %v", cErr)
					}
					if statusB == NewSessionRetained {
						t.FailureID("ecies:half_expired_zombie_retained")
						t.Fatalf("b.CommitNewSession returned NewSessionRetained on half-expired zombie session (outbound expired, lifeMs=%d, t2-now=%d)",
							lifeMs, t2-now)
					}
				}

				// Now B initiates a fresh recovery New Session to A at t2.
				aPub := ratchetPublic(t.TB(), a)
				nsWire, err := b.Encrypt(make([]byte, 2048), aDest.Hash(), aPub, 4, clove("recover"), t2)
				if err != nil {
					t.Fatalf("b.Encrypt recovery NS: %v", err)
				}
				rec, err := a.Receive(make([]byte, 2048), make([]byte, 2048), nsWire, t2)
				if err != nil {
					t.Fatalf("a.Receive recovery NS: %v", err)
				}
				if !rec.NewSession || rec.Candidate == nil {
					t.Fatalf("expected NewSession Candidate on recovery, got %#v", rec)
				}
				status, err := a.CommitNewSession(rec.Candidate, rec.Peer, t2)
				if err != nil {
					t.Fatalf("CommitNewSession: %v", err)
				}
				if status == NewSessionRetained {
					t.FailureID("ecies:half_expired_zombie_retained")
					t.Fatalf("CommitNewSession returned NewSessionRetained on half-expired zombie session (lifeMs=%d, t2-now=%d)",
						lifeMs, t2-now)
				}
			}),
			homun.Case("stale_nsr_overwrites_newer", func(t *homun.T) {
				// Out-of-order NSR: initiator sends NS#1 then NS#2 before receiving any reply.
				// Responder processes NS#1 (emits NSR#1) then NS#2 (emits NSR#2, replacing responder session).
				// Network reorders replies: NSR#2 arrives at initiator FIRST, then stale NSR#1 arrives SECOND.
				// Stale NSR#1 must NOT overwrite the newer I2 session and break A -> B communication!
				a, b, aHash, bHash, now := ratchetPair(t.TB())
				defer a.ReleaseSensitive()
				defer b.ReleaseSensitive()
				bPub := ratchetPublic(t.TB(), b)

				ns1, err := a.Encrypt(make([]byte, 2048), bHash, bPub, 4, clove("ns1"), now)
				if err != nil {
					t.Fatalf("Encrypt(ns1): %v", err)
				}
				ns2, err := a.Encrypt(make([]byte, 2048), bHash, bPub, 4, clove("ns2"), now+1_000)
				if err != nil {
					t.Fatalf("Encrypt(ns2): %v", err)
				}

				rec1, err := b.Receive(make([]byte, 2048), make([]byte, 2048), ns1, now)
				if err != nil || !rec1.NewSession || rec1.Candidate == nil {
					t.Fatalf("b.Receive(ns1): %v", err)
				}
				if _, err = b.CommitNewSession(rec1.Candidate, rec1.Peer, now); err != nil {
					t.Fatalf("CommitNewSession(ns1): %v", err)
				}
				nsr1 := append([]byte(nil), rec1.Reply...)

				// Advance past recentSession grace (125s) so B installs R2 while A's pending NS#1 is still alive.
				t2 := now + 125_000
				rec2, err := b.Receive(make([]byte, 2048), make([]byte, 2048), ns2, t2)
				if err != nil || !rec2.NewSession || rec2.Candidate == nil {
					t.Fatalf("b.Receive(ns2): %v", err)
				}
				st2, err := b.CommitNewSession(rec2.Candidate, rec2.Peer, t2)
				if err != nil || st2 != NewSessionReplaced {
					t.Fatalf("CommitNewSession(ns2): status=%v err=%v", st2, err)
				}
				nsr2 := append([]byte(nil), rec2.Reply...)

				// Deliver NSR#2 FIRST, then stale NSR#1 SECOND.
				if _, err = a.Receive(make([]byte, 2048), make([]byte, 1), nsr2, t2); err != nil {
					t.Fatalf("a.Receive(nsr2): %v", err)
				}
				_, _ = a.Receive(make([]byte, 2048), make([]byte, 1), nsr1, t2)

				// Now A sends an Existing Session message to B: B MUST be able to decrypt it!
				msg, err := a.EncryptExisting(make([]byte, 2048), bHash, clove("after-reordered-nsr"), RatchetOptions{}, t2+1_000)
				if err != nil {
					t.Fatalf("a.EncryptExisting: %v", err)
				}
				t.FailureID("ecies:stale_nsr_overwrites_newer_initiator")
				if _, err = b.Receive(make([]byte, 2048), make([]byte, 2048), msg, t2+1_000); err != nil {
					t.Fatalf("b.Receive failed after stale NSR#1 arrived after NSR#2 (peer=%x): %v", aHash[:4], err)
				}
			}),
			homun.Case("post_termination_nextkey", func(t *homun.T) {
				// Existing session block parser must reject blocks appearing after Padding (e.g. [Termination][Padding][NextKey]).
				var payload []byte
				payload = append(payload, ratchetTermination, 0, 1, 0)      // Termination (1 byte reason=0)
				payload = append(payload, ratchetPadding, 0, 1, 0)          // Padding (1 byte)
				payload = append(payload, ratchetNextKey, 0, 3, 0x02, 0, 0) // Valid 3B NextKey (flags=0x02) illegally placed after Padding!
				_, parseErr := parseExistingBlocks(0, 0, payload, nil, nil)
				if parseErr == nil {
					t.FailureID("ecies:blocks_after_padding_accepted")
					t.Fatalf("parseExistingBlocks accepted illegal block following Padding ([Termination][Padding][NextKey])")
				}
			}),
		)
		t.CoverOneOf("mode", 25, chosen, "half_expired_zombie_retained", "stale_nsr_overwrites_newer", "post_termination_nextkey")
	}, homun.WithChecks(60), homun.WithSwarm(), homun.WithMaxFailures(3), homun.WithStrictCoverage())
}
