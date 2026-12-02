package garlicecies

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"testing"

	"gosuda.org/ivnp/foundation"
)

type propertyTagObserver struct {
	tags map[SessionTag]struct{}
}

func newPropertyTagObserver() *propertyTagObserver {
	return &propertyTagObserver{tags: make(map[SessionTag]struct{})}
}

func (o *propertyTagObserver) TagAdded(tag SessionTag) {
	o.tags[tag] = struct{}{}
}

func (o *propertyTagObserver) TagRemoved(tag SessionTag) {
	delete(o.tags, tag)
}

type propertyPeer struct {
	mgr     *RatchetManager
	obs     *propertyTagObserver
	hash    foundation.Hash
	pub     [32]byte
	maxTags int
	maxSess int
}

type queuedRatchetPacket struct {
	from    int
	to      int
	payload []byte
	packet  []byte
}

type ratchetPropertyHarness struct {
	rng      *rand.Rand
	peers    []*propertyPeer
	queue    []queuedRatchetPacket
	dstBuf   []byte
	plainBuf []byte
	replyBuf []byte
	now      uint64
}

func newRatchetPropertyHarness(t testing.TB) *ratchetPropertyHarness {
	t.Helper()
	const peerCount = 4
	peers := make([]*propertyPeer, peerCount)
	for i := range peerCount {
		local, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatalf("generate local destination %d: %v", i, err)
		}
		var priv [32]byte
		if err := local.CopyCryptoPrivate(foundation.CryptoX25519, priv[:]); err != nil {
			t.Fatalf("copy x25519 private %d: %v", i, err)
		}
		ecdhPriv, err := ecdh.X25519().NewPrivateKey(priv[:])
		clear(priv[:])
		if err != nil {
			t.Fatalf("new x25519 private %d: %v", i, err)
		}
		var pub [32]byte
		copy(pub[:], ecdhPriv.PublicKey().Bytes())

		cfg := RatchetConfig{
			CryptoTypes:      []uint16{4},
			MaxSessions:      4,
			TagLookahead:     16,
			InitialTagWindow: 8,
			SessionLifetime:  120_000,
			ReplayLifetime:   60_000,
		}
		budget, err := InboundTagBudget(cfg.MaxSessions, cfg.TagLookahead, cfg.InitialTagWindow)
		if err != nil {
			t.Fatalf("budget %d: %v", i, err)
		}
		obs := newPropertyTagObserver()
		mgr, err := NewRatchetManagerWithTagObserver(local, cfg, obs)
		if err != nil {
			t.Fatalf("new manager %d: %v", i, err)
		}
		peers[i] = &propertyPeer{
			mgr:     mgr,
			obs:     obs,
			hash:    local.Hash(),
			pub:     pub,
			maxTags: budget,
			maxSess: cfg.MaxSessions,
		}
	}
	return &ratchetPropertyHarness{
		rng:      rand.New(rand.NewPCG(0x5a7c4e7, 0x900d5eed)),
		peers:    peers,
		dstBuf:   make([]byte, 4096),
		plainBuf: make([]byte, 4096),
		replyBuf: make([]byte, 4096),
		now:      1_800_000_000_000,
	}
}

func (h *ratchetPropertyHarness) releaseAll() {
	for _, p := range h.peers {
		p.mgr.ReleaseSensitive()
	}
}

func (h *ratchetPropertyHarness) makeClove(step int) []byte {
	buf := make([]byte, 3+16)
	buf[0] = ratchetGarlicClove
	binary.BigEndian.PutUint16(buf[1:3], 16)
	binary.LittleEndian.PutUint64(buf[3:11], uint64(step))
	binary.LittleEndian.PutUint64(buf[11:19], h.rng.Uint64())
	return buf
}

func (h *ratchetPropertyHarness) pickPair() (int, int) {
	n := len(h.peers)
	from := h.rng.IntN(n)
	to := (from + 1 + h.rng.IntN(n-1)) % n
	return from, to
}

func (h *ratchetPropertyHarness) seedSessions(t testing.TB) {
	t.Helper()
	n := len(h.peers)
	for i := range n {
		j := (i + 1) % n
		payload := h.makeClove(i)
		pkt, err := h.peers[i].mgr.EncryptWithScratch(h.dstBuf, h.plainBuf, h.peers[j].hash, h.peers[j].pub[:], 4, payload, h.now)
		if err != nil {
			t.Fatalf("initial encrypt %d->%d: %v", i, j, err)
		}
		res, err := h.peers[j].mgr.Receive(h.dstBuf, h.replyBuf, pkt, h.now)
		if err != nil {
			t.Fatalf("initial receive %d->%d: %v", i, j, err)
		}
		if res.Candidate != nil {
			if _, err := h.peers[j].mgr.CommitNewSession(res.Candidate, res.Peer, h.now); err != nil {
				t.Fatalf("initial commit %d->%d: %v", i, j, err)
			}
		}
		if len(res.Reply) > 0 {
			if _, err := h.peers[i].mgr.Receive(h.dstBuf, h.replyBuf, res.Reply, h.now); err != nil {
				t.Fatalf("initial reply %d<-%d: %v", i, j, err)
			}
		}
	}
}

func (h *ratchetPropertyHarness) checkInvariants(t testing.TB, step int) {
	t.Helper()
	for i, p := range h.peers {
		stats := p.mgr.Stats()
		if stats.Sessions < 0 || stats.Sessions > p.maxSess {
			t.Fatalf("step %d peer %d: sessions=%d out of [0,%d]", step, i, stats.Sessions, p.maxSess)
		}
		if stats.Pending < 0 || stats.Pending > p.maxSess {
			t.Fatalf("step %d peer %d: pending=%d out of [0,%d]", step, i, stats.Pending, p.maxSess)
		}
		if stats.InboundTags < 0 || stats.InboundTags > p.maxTags {
			t.Fatalf("step %d peer %d: inboundTags=%d out of [0,%d]", step, i, stats.InboundTags, p.maxTags)
		}
		if len(p.obs.tags) != stats.InboundTags+stats.Pending {
			t.Fatalf("step %d peer %d: observer tags=%d, want inbound(%d)+pending(%d)", step, i, len(p.obs.tags), stats.InboundTags, stats.Pending)
		}
	}
}

func (h *ratchetPropertyHarness) stepEncrypt(t testing.TB, step int) {
	t.Helper()
	from, to := h.pickPair()
	payload := h.makeClove(step)
	pkt, err := h.peers[from].mgr.EncryptWithScratch(h.dstBuf, h.plainBuf, h.peers[to].hash, h.peers[to].pub[:], 4, payload, h.now)
	if err != nil {
		if !errors.Is(err, ErrRatchet) && !errors.Is(err, ErrRatchetTagExhausted) {
			t.Fatalf("step %d: unexpected encrypt error: %v", step, err)
		}
		return
	}
	h.queue = append(h.queue, queuedRatchetPacket{
		from:    from,
		to:      to,
		payload: payload,
		packet:  append([]byte(nil), pkt...),
	})
}

func (h *ratchetPropertyHarness) stepRequestDH(t testing.TB, step int) {
	t.Helper()
	from, to := h.pickPair()
	if !h.peers[from].mgr.HasPeer(h.peers[to].hash) {
		return
	}
	payload := h.makeClove(step)
	opts := RatchetOptions{RequestDH: true, ACKRequest: h.rng.IntN(2) == 0}
	pkt, err := h.peers[from].mgr.EncryptExistingWithScratch(h.dstBuf, h.plainBuf, h.peers[to].hash, payload, opts, h.now)
	if err != nil {
		if !errors.Is(err, ErrRatchetNoSession) && !errors.Is(err, ErrRatchetExpired) && !errors.Is(err, ErrRatchetTagExhausted) {
			t.Fatalf("step %d: unexpected EncryptExisting error: %v", step, err)
		}
		return
	}
	h.queue = append(h.queue, queuedRatchetPacket{
		from:    from,
		to:      to,
		payload: payload,
		packet:  append([]byte(nil), pkt...),
	})
}

func (h *ratchetPropertyHarness) stepReceive(t testing.TB, step int) {
	t.Helper()
	if len(h.queue) == 0 {
		return
	}
	idx := 0
	if h.rng.IntN(2) == 0 {
		idx = h.rng.IntN(len(h.queue))
	}
	item := h.queue[idx]
	h.queue = append(h.queue[:idx], h.queue[idx+1:]...)

	ownedBefore := h.peers[item.to].mgr.OwnsTag(item.packet)
	var res RatchetResult
	err := h.peers[item.to].mgr.ReceiveInto(&res, h.dstBuf, h.replyBuf, item.packet, h.now)
	if ownedBefore && !res.TagMatched {
		t.Fatalf("step %d: packet with live tag did not report TagMatched=true (err=%v)", step, err)
	}
	if err != nil {
		return
	}
	if len(item.payload) > 0 && !bytes.HasPrefix(res.Payload, item.payload) {
		t.Fatalf("step %d: delivered payload prefix mismatch", step)
	}
	h.handleCandidate(item.to, res.Candidate, res.Peer)
	if len(res.Reply) > 0 {
		h.queue = append(h.queue, queuedRatchetPacket{
			from:   item.to,
			to:     item.from,
			packet: append([]byte(nil), res.Reply...),
		})
	}
}

func (h *ratchetPropertyHarness) handleCandidate(peerIdx int, cand *NewSessionCandidate, peer foundation.Hash) {
	if cand == nil {
		return
	}
	if h.rng.IntN(6) == 0 {
		cand.Discard()
		return
	}
	if _, err := h.peers[peerIdx].mgr.CommitNewSession(cand, peer, h.now); err != nil {
		cand.Discard()
	}
}

func (h *ratchetPropertyHarness) stepCorruptTagged(t testing.TB, step int) {
	t.Helper()
	idx := -1
	for i, item := range h.queue {
		if h.peers[item.to].mgr.OwnsTag(item.packet) && len(item.packet) > ratchetTagLen+1 {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	item := h.queue[idx]
	h.queue = append(h.queue[:idx], h.queue[idx+1:]...)
	corrupted := append([]byte(nil), item.packet...)
	corrupted[len(corrupted)-1] ^= 0xff

	res, err := h.peers[item.to].mgr.Receive(h.dstBuf, h.replyBuf, corrupted, h.now)
	if err == nil {
		t.Fatalf("step %d: corrupted tagged packet authenticated", step)
	}
	if !res.TagMatched {
		t.Fatalf("step %d: corrupted tagged packet did not set TagMatched=true (err=%v)", step, err)
	}
	if h.peers[item.to].mgr.OwnsTag(corrupted) {
		t.Fatalf("step %d: corrupted tag was not burned", step)
	}
	res2, err2 := h.peers[item.to].mgr.Receive(h.dstBuf, h.replyBuf, corrupted, h.now)
	if err2 == nil || res2.TagMatched {
		t.Fatalf("step %d: burned tag replay got TagMatched=%t err=%v", step, res2.TagMatched, err2)
	}
}

func (h *ratchetPropertyHarness) stepDropOrReorder() {
	if len(h.queue) == 0 {
		return
	}
	if h.rng.IntN(2) == 0 {
		idx := h.rng.IntN(len(h.queue))
		h.queue = append(h.queue[:idx], h.queue[idx+1:]...)
		return
	}
	if len(h.queue) >= 2 {
		i := h.rng.IntN(len(h.queue))
		j := h.rng.IntN(len(h.queue))
		h.queue[i], h.queue[j] = h.queue[j], h.queue[i]
	}
}

func (h *ratchetPropertyHarness) stepRetire(t testing.TB, step int) {
	t.Helper()
	from, to := h.pickPair()
	h.peers[from].mgr.RetirePeer(h.peers[to].hash)
	if h.peers[from].mgr.HasPeer(h.peers[to].hash) {
		t.Fatalf("step %d: peer %d still present after RetirePeer", step, to)
	}
}

func (h *ratchetPropertyHarness) runStep(t testing.TB, step int) {
	t.Helper()
	if h.rng.IntN(8) == 0 {
		h.now += uint64(100 + h.rng.IntN(2000))
	}
	op := h.rng.IntN(100)
	switch {
	case op < 35:
		h.stepEncrypt(t, step)
	case op < 50:
		h.stepRequestDH(t, step)
	case op < 75:
		h.stepReceive(t, step)
	case op < 85:
		h.stepCorruptTagged(t, step)
	case op < 92:
		h.stepDropOrReorder()
	default:
		h.stepRetire(t, step)
	}
	if len(h.queue) > 64 {
		h.queue = h.queue[len(h.queue)-32:]
	}
	h.checkInvariants(t, step)
}

func (h *ratchetPropertyHarness) verifyCleanDrain(t testing.TB) {
	t.Helper()
	n := len(h.peers)
	for i, p := range h.peers {
		p.mgr.ReleaseSensitive()
		p.mgr.ReleaseSensitive()
		stats := p.mgr.Stats()
		if stats.Sessions != 0 || stats.Pending != 0 || stats.InboundTags != 0 {
			t.Fatalf("peer %d post-release stats=%+v, want zero", i, stats)
		}
		if len(p.obs.tags) != 0 {
			t.Fatalf("peer %d post-release observer retained %d tags", i, len(p.obs.tags))
		}
		if _, err := p.mgr.EncryptExistingWithScratch(h.dstBuf, h.plainBuf, h.peers[(i+1)%n].hash, nil, RatchetOptions{}, h.now); !errors.Is(err, ErrRatchetClosed) {
			t.Fatalf("peer %d EncryptExisting after ReleaseSensitive = %v, want ErrRatchetClosed", i, err)
		}
		if _, err := p.mgr.Receive(h.dstBuf, h.replyBuf, h.dstBuf[:64], h.now); !errors.Is(err, ErrRatchetClosed) {
			t.Fatalf("peer %d Receive after ReleaseSensitive = %v, want ErrRatchetClosed", i, err)
		}
	}
}

func TestRatchetManagerStatefulProperty(t *testing.T) {
	t.Parallel()

	h := newRatchetPropertyHarness(t)
	defer h.releaseAll()

	h.seedSessions(t)
	h.checkInvariants(t, 0)

	const totalSteps = 500
	for step := 1; step <= totalSteps; step++ {
		h.runStep(t, step)
	}
	h.verifyCleanDrain(t)
}
