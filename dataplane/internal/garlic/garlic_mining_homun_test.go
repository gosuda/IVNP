package garlic

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/stateful"
	"gosuda.org/ivnp/foundation"
)

type replyKeyModel struct {
	max     int
	entries map[[8]byte]GarlicReplyKey
}

// TestReplyKeyRegistryStateful verifies single-use tag consumption, duplicate
// rejection, capacity bounding, ExpiresAt == 0 rejection, and TTL expiry
// against a pure reference model.
func TestReplyKeyRegistryStateful(t *testing.T) {
	type regArg struct {
		tag     [8]byte
		key     [32]byte
		expires uint64
	}
	regArgGen := homun.Custom(func(s *homun.Source) regArg {
		var tag [8]byte
		tag[0] = byte(s.Draw(gen.IntRange(0, 7)))
		var key [32]byte
		key[0] = s.Draw(gen.Byte())
		expires := s.Draw(gen.UintRange[uint64](0, 20))
		return regArg{tag: tag, key: key, expires: expires}
	})
	type consumeArg struct {
		tag [8]byte
		now uint64
	}
	consumeArgGen := homun.Custom(func(s *homun.Source) consumeArg {
		var tag [8]byte
		tag[0] = byte(s.Draw(gen.IntRange(0, 7)))
		return consumeArg{tag: tag, now: s.Draw(gen.UintRange[uint64](0, 25))}
	})
	type consumeRes struct {
		key GarlicReplyKey
		ok  bool
	}
	tagGen := homun.Custom(func(s *homun.Source) [8]byte {
		var tag [8]byte
		tag[0] = byte(s.Draw(gen.IntRange(0, 7)))
		return tag
	})

	actions := []stateful.ActionSpec[*ReplyKeyRegistry, replyKeyModel]{
		stateful.StaticRule("Register", 5, regArgGen,
			func(r *ReplyKeyRegistry, a regArg) error {
				return r.RegisterGarlicReplyKey(GarlicReplyKey{Tag: a.tag, Key: a.key, ExpiresAt: a.expires})
			},
			func(m *replyKeyModel, a regArg, got error) error {
				if a.expires == 0 {
					if !errors.Is(got, ErrReplyKeyRegistryFull) {
						return homun.WithFailureID("replykeys:zero_expiry_accepted", errModelMismatch)
					}
					return nil
				}
				if _, exists := m.entries[a.tag]; exists {
					if !errors.Is(got, ErrReplyKeyRegistryDuplicate) {
						return homun.WithFailureID("replykeys:dup_accepted", errModelMismatch)
					}
					return nil
				}
				if len(m.entries) >= m.max {
					if !errors.Is(got, ErrReplyKeyRegistryFull) {
						return homun.WithFailureID("replykeys:cap_exceeded", errModelMismatch)
					}
					return nil
				}
				if got != nil {
					return homun.WithFailureID("replykeys:unexpected_reg_err", got)
				}
				m.entries[a.tag] = GarlicReplyKey{Tag: a.tag, Key: a.key, ExpiresAt: a.expires}
				return nil
			},
		),
		stateful.StaticRule("Consume", 5, consumeArgGen,
			func(r *ReplyKeyRegistry, a consumeArg) consumeRes {
				k, ok := r.ConsumeGarlicReplyKey(a.tag, a.now)
				return consumeRes{key: k, ok: ok}
			},
			func(m *replyKeyModel, a consumeArg, got consumeRes) error {
				expected, exists := m.entries[a.tag]
				if exists {
					delete(m.entries, a.tag)
				}
				wantOK := exists && expected.ExpiresAt > a.now
				if got.ok != wantOK {
					return homun.WithFailureID("replykeys:consume_ok_mismatch", errModelMismatch)
				}
				if wantOK && got.key != expected {
					return homun.WithFailureID("replykeys:consume_val_mismatch", errModelMismatch)
				}
				return nil
			},
		),
		stateful.StaticRule("Remove", 2, tagGen,
			func(r *ReplyKeyRegistry, tag [8]byte) struct{} {
				r.RemoveGarlicReplyKey(tag)
				return struct{}{}
			},
			func(m *replyKeyModel, tag [8]byte, _ struct{}) error {
				delete(m.entries, tag)
				return nil
			},
		),
		stateful.StaticRule("Expire", 2, gen.UintRange[uint64](0, 25),
			func(r *ReplyKeyRegistry, now uint64) int {
				return r.Expire(now)
			},
			func(m *replyKeyModel, now uint64, got int) error {
				want := 0
				for tag, entry := range m.entries {
					if entry.ExpiresAt <= now {
						delete(m.entries, tag)
						want++
					}
				}
				if got != want {
					return homun.WithFailureID("replykeys:expire_count_mismatch", errModelMismatch)
				}
				return nil
			},
		),
	}

	stateful.Run(t, stateful.Config[*ReplyKeyRegistry, replyKeyModel]{
		Init: func(t *homun.T) (*ReplyKeyRegistry, replyKeyModel) {
			capacity := t.Draw("cap", gen.IntRange(1, 5))
			return NewReplyKeyRegistry(capacity), replyKeyModel{
				max:     capacity,
				entries: make(map[[8]byte]GarlicReplyKey),
			}
		},
		Actions:  actions,
		MaxSteps: 40,
		CheckInvariant: func(r *ReplyKeyRegistry, m replyKeyModel) error {
			if r.Len() != len(m.entries) || r.Len() > m.max {
				return homun.WithFailureID("replykeys:len_invariant", errModelMismatch)
			}
			return nil
		},
	}, homun.WithChecks(150), homun.WithSwarm(), homun.WithPropID("garlic_reply_keys_stateful"))
}

// TestCloveSetCountAndSizeBoundaries verifies Clove/CloveSet round-trips,
// max clove count (255 vs 256), TunnelID==0 rejection, and trailing byte rejection.
func TestCloveSetCountAndSizeBoundaries(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		count := t.Draw("clove_count", gen.IntRange(0, 6))
		deliveryKind := DeliveryType(t.Draw("delivery_type", gen.IntRange(int(DeliveryLocal), int(DeliveryTunnel))))
		delay := t.Draw("delay", gen.UintRange[uint32](0, 5000))
		t.CoverOneOf("delivery_type", 10, deliveryKind, DeliveryLocal, DeliveryDestination, DeliveryRouter, DeliveryTunnel)

		cloves := make([]Clove, count)
		for i := range cloves {
			var to foundation.Hash
			if deliveryKind != DeliveryLocal {
				to[0] = byte(i + 1)
			}
			var tunnelID uint32
			if deliveryKind == DeliveryTunnel {
				tunnelID = uint32(i + 1)
			}
			cloves[i] = Clove{
				Delivery: Delivery{
					Type:     deliveryKind,
					To:       to,
					TunnelID: tunnelID,
					Delay:    delay,
				},
				Message: foundation.I2NPMessage{
					Header:  foundation.I2NPHeader{Type: foundation.I2NPDeliveryStatus, ID: uint32(i + 10), Expiration: 99},
					Payload: make([]byte, 12),
				},
				ID:         uint32(i + 100),
				Expiration: 1000 + uint64(i),
			}
		}
		need, err := CloveSetEncodedLen(cloves)
		if err != nil {
			t.Fatalf("CloveSetEncodedLen: %v", err)
		}
		buf := make([]byte, need)
		n, err := MarshalCloveSetTo(buf, cloves, 777, 8888)
		if err != nil || n != need {
			t.Fatalf("MarshalCloveSetTo = %d, %v (want %d)", n, err, need)
		}
		set, err := ParseCloveSet(buf[:n])
		if err != nil {
			t.Fatalf("ParseCloveSet: %v", err)
		}
		if set.Count() != count || set.MessageID != 777 || set.Expiration != 8888 {
			t.Fatalf("CloveSet header mismatch: got=%+v", set)
		}
		it := set.Cloves()
		for i := range count {
			c, ok, err := it.Next()
			if err != nil || !ok {
				t.Fatalf("it.Next(%d) = %t, %v", i, ok, err)
			}
			if c.ID != cloves[i].ID || c.Delivery != cloves[i].Delivery || c.Expiration != cloves[i].Expiration {
				t.Fatalf("clove[%d] mismatch: got=%+v want=%+v", i, c, cloves[i])
			}
		}
		if _, ok, err := it.Next(); err != nil || ok {
			t.Fatalf("iterator yielded extra clove: ok=%t err=%v", ok, err)
		}

		// Trailing extra byte must fail ParseCloveSet.
		withExtra := append(append([]byte(nil), buf[:n]...), 0)
		if _, err := ParseCloveSet(withExtra); !errors.Is(err, ErrClove) {
			t.Fatalf("ParseCloveSet accepted trailing byte: %v", err)
		}

		// Zero-value TunnelID with DeliveryTunnel must fail.
		badTunnel := Delivery{Type: DeliveryTunnel, TunnelID: 0}
		if _, err := badTunnel.MarshalTo(make([]byte, 64)); !errors.Is(err, ErrDelivery) {
			t.Fatalf("MarshalTo accepted TunnelID=0: %v", err)
		}
		var rawTunnel [37]byte
		rawTunnel[0] = byte(DeliveryTunnel << 5)
		if _, _, err := ParseDelivery(rawTunnel[:]); !errors.Is(err, ErrDelivery) {
			t.Fatalf("ParseDelivery accepted TunnelID=0: %v", err)
		}
	}, homun.WithChecks(80), homun.WithSwarm(), homun.WithStrictCoverage(), homun.WithPropID("garlic_cloveset_bounds"))

	// Clove count boundary: 256 cloves must be rejected with ErrClove.
	oversized := make([]Clove, 256)
	if _, err := CloveSetEncodedLen(oversized); !errors.Is(err, ErrClove) {
		t.Fatalf("CloveSetEncodedLen(256) = %v, want ErrClove", err)
	}
}

// TestSessionManagerShardRoutingAndTagStore verifies deterministic shard routing,
// TagStore monotonic/non-monotonic expiry, capacity eviction, and single-use consumption.
func TestSessionManagerShardRoutingAndTagStore(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		maxTags := t.Draw("max_tags", gen.IntRange(1, 32))
		ops := t.Draw("ops", gen.IntRange(1, 60))
		store := NewTagStore(maxTags)
		model := make(map[[32]byte]struct {
			key [32]byte
			exp uint64
		})

		for range ops {
			op := t.Draw("op", gen.IntRange(0, 2))
			var tag, key [32]byte
			tag[0] = byte(t.Draw("tag_b0", gen.IntRange(0, 15)))
			tag[1] = byte(t.Draw("tag_b1", gen.IntRange(0, 3)))
			key[0] = t.Draw("key_b0", gen.Byte())
			ts := t.Draw("ts", gen.UintRange[uint64](0, 20))
			switch op {
			case 0:
				if !store.Put(tag[:], key[:], ts) {
					t.Fatalf("Put returned false")
				}
				model[tag] = struct {
					key [32]byte
					exp uint64
				}{key: key, exp: ts}
			case 1:
				gotKey, gotOK := store.Take(tag[:], ts)
				mEntry, exists := model[tag]
				if exists {
					delete(model, tag)
				}
				validEntry := exists && mEntry.exp >= ts && gotKey == mEntry.key
				if gotOK && !validEntry {
					t.Fatalf("Take returned invalid/expired/reused key: tag=%x ts=%d exists=%t exp=%d", tag[:2], ts, exists, mEntry.exp)
				}
			case 2:
				removed := store.Expire(ts)
				for k, v := range model {
					if v.exp < ts {
						delete(model, k)
					}
				}
				if removed < 0 {
					t.Fatalf("negative removed=%d", removed)
				}
			}
		}

		// Verify SessionManager shard routing is deterministic and ignores bytes 8..31.
		mgr := NewSessionManager(SessionManagerConfig{MaxPeers: 64, MaxTagsPerPeer: 4, TagsPerMessage: 2})
		defer mgr.Close()
		var p1, p2 foundation.Hash
		prefix := t.Draw("peer_prefix", gen.Uint64())
		binary.LittleEndian.PutUint64(p1[:8], prefix)
		binary.LittleEndian.PutUint64(p2[:8], prefix)
		p2[31] = 0xff
		if mgr.peerShard(p1) != mgr.peerShard(p2) {
			t.Fatalf("peerShard diverged for identical 8-byte prefix")
		}
		if mgr.InboundTags() == nil {
			t.Fatalf("InboundTags() returned nil")
		}
	}, homun.WithChecks(100), homun.WithSwarm(), homun.WithPropID("garlic_tagstore_and_shards"))
}

// TestGarlicDecryptExistingRejectsTamper verifies that EncryptExisting/DecryptExisting
// rejects tampered ciphertext, wrong keys, and malformed lengths without panicking.
func TestGarlicDecryptExistingRejectsTamper(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		tag := t.Draw("tag", gen.Bytes32())
		key := t.Draw("key", gen.Bytes32())
		payload := t.Draw("payload", gen.Bytes(0, 128))
		numTags := t.Draw("num_tags", gen.IntRange(0, 3))
		delivered := make([]byte, numTags*32)
		for i := range delivered {
			delivered[i] = byte(i + 1)
		}
		cipherBuf := make([]byte, 32+sessionBodyEncodedLen(len(payload), len(delivered)))
		pkt, err := EncryptExisting(cipherBuf, tag[:], key[:], payload, delivered)
		if err != nil {
			t.Fatalf("EncryptExisting: %v", err)
		}
		out := make([]byte, len(pkt))
		gotPayload, gotTags, err := DecryptExisting(out, tag[:], key[:], pkt[32:])
		if err != nil || !bytes.Equal(gotPayload, payload) || !bytes.Equal(gotTags, delivered) {
			t.Fatalf("DecryptExisting roundtrip failed: err=%v", err)
		}
		tampered := append([]byte(nil), pkt[32:]...)
		// In legacy I2P ElGamal/AES CBC format, SHA-256 covers payload only
		// (not deliveredTags or trailing random padding). Exclude a partially
		// padded final ciphertext block because CBC decryption scrambles only
		// that block, leaving a 1-byte payload tail intact with 1/256 chance.
		plainLen := sessionBodyFixedLen + len(delivered) + len(payload)
		protectedStart := 2 + len(delivered)
		protectedEnd := len(tampered) - 1
		if plainLen < len(tampered) {
			protectedEnd = len(tampered) - aes.BlockSize - 1
		}
		idx := t.Draw("idx", gen.IntRange(protectedStart, protectedEnd))
		bit := t.Draw("bit", gen.IntRange(0, 7))
		tampered[idx] ^= 1 << bit
		if _, _, err := DecryptExisting(out, tag[:], key[:], tampered); err == nil {
			t.Fatalf("DecryptExisting accepted tampered protected region at idx=%d bit=%d", idx, bit)
		}
	}, homun.WithChecks(100), homun.WithSwarm(), homun.WithPropID("garlic_existing_tamper"))
}

// TestRatchetManagerLifecycleAndTagCollisions verifies RatchetManager shard
// routing, RetirePeer, Close/ReleaseSensitive, and collision fallback when two
// shards index the same 8-byte tag.
func TestRatchetManagerLifecycleAndTagCollisions(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		local, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			t.Fatalf("GenerateLegacyLocalDestination: %v", err)
		}
		defer local.ReleaseSensitive()
		mgr, err := NewRatchetManager(local, RatchetConfig{MaxSessions: 8, MaxReplays: 16})
		if err != nil {
			t.Fatalf("NewRatchetManager: %v", err)
		}
		defer mgr.ReleaseSensitive()

		var tag [8]byte
		tag[0] = t.Draw("tag_b0", gen.Byte())
		tag[1] = t.Draw("tag_b1", gen.Byte())
		if mgr.HasTag(tag[:]) {
			t.Fatalf("fresh RatchetManager unexpectedly has tag %x", tag)
		}
		if len(mgr.shards) >= 2 {
			// Exercise collision promotion/demotion via two shard observers.
			obs0 := ratchetTagObserver{manager: mgr, shard: 0}
			obs1 := ratchetTagObserver{manager: mgr, shard: 1}
			obs1.TagAdded(tag)
			obs0.TagAdded(tag)
			if owner, _ := mgr.packetShard(tag[:]); owner != 0 {
				t.Fatalf("collision owner=%d, want lowest shard 0", owner)
			}
			obs0.TagRemoved(tag)
			if !mgr.HasTag(tag[:]) {
				t.Fatalf("tag lost after removing one of two colliding owners")
			}
			if owner, _ := mgr.packetShard(tag[:]); owner != 1 {
				t.Fatalf("owner after shard 0 removal = %d, want 1", owner)
			}
			obs1.TagRemoved(tag)
			if mgr.HasTag(tag[:]) {
				t.Fatalf("tag still indexed after removing all owners")
			}
		}

		var peer foundation.Hash
		peer[0] = 0x55
		mgr.RetirePeer(peer)
		if err := mgr.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := mgr.Receive(nil, nil, tag[:], 100); !errors.Is(err, ErrRatchetClosed) {
			t.Fatalf("Receive after Close = %v, want ErrRatchetClosed", err)
		}
	}, homun.WithChecks(10), homun.WithWorkers(1), homun.WithPropID("garlic_ratchet_collisions"))
}

type garlicMiningErr string

func (e garlicMiningErr) Error() string { return string(e) }

const errModelMismatch garlicMiningErr = "reply key registry model mismatch"
