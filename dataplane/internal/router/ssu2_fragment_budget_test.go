package router

import (
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/foundation"
)

const ssu2TestFragmentChunk = 1200

func newSSU2FragmentTestSession(pool *atomic.Int64) *ssu2TransportSession {
	return &ssu2TransportSession{fragments: make(map[uint32]*ssu2FragmentAssembly), fragmentPool: pool}
}

func ssu2TestFirstFragment(id uint32, now time.Time) []byte {
	first := make([]byte, foundation.I2NPTransportHeaderLen+ssu2TestFragmentChunk)
	first[0] = byte(foundation.I2NPData)
	binary.BigEndian.PutUint32(first[1:5], id)
	binary.BigEndian.PutUint32(first[5:9], uint32(now.Add(time.Hour).Unix()))
	return first
}

func ssu2TestFollowOn(id uint32, number uint8, last bool) []byte {
	fragment := make([]byte, 5+ssu2TestFragmentChunk)
	fragment[0] = number << 1
	if last {
		fragment[0] |= 1
	}
	binary.BigEndian.PutUint32(fragment[1:5], id)
	return fragment
}

// addSSU2TestFragment holds the lifetime read lock that the receive path
// holds around addFragment.
func addSSU2TestFragment(s *ssu2TransportSession, kind uint8, data []byte, now time.Time) (foundation.I2NPMessage, bool, error) {
	s.lifetimeMu.RLock()
	defer s.lifetimeMu.RUnlock()
	return s.addFragment(kind, data, now)
}

func ssu2HeldFragmentBytes(s *ssu2TransportSession) (held, accounted int) {
	s.fragmentMu.Lock()
	defer s.fragmentMu.Unlock()
	for _, assembly := range s.fragments {
		held += assembly.size
	}
	return held, s.fragmentBytes
}

// One authenticated peer that never sends the final fragment of its messages
// must not pin more than the per-session reassembly budget.
func TestSSU2FragmentReassemblyIsCappedPerSession(t *testing.T) {
	var pool atomic.Int64
	s := newSSU2FragmentTestSession(&pool)
	now := time.Now()
	refused := 0
	for id := uint32(1); id <= ssu2MaxFragmentedMessages; id++ {
		if _, _, err := addSSU2TestFragment(s, dataplanessu2.BlockFirstFragment, ssu2TestFirstFragment(id, now), now); err != nil {
			refused++
			continue
		}
		for number := uint8(2); number <= 52; number++ {
			if _, _, err := addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, ssu2TestFollowOn(id, number, false), now); err != nil {
				refused++
				break
			}
		}
	}
	held, accounted := ssu2HeldFragmentBytes(s)
	if held > ssu2MaxFragmentBytesPerSession {
		t.Fatalf("session pins %d reassembly bytes, cap is %d", held, ssu2MaxFragmentBytesPerSession)
	}
	if refused == 0 {
		t.Fatal("no fragment was refused after the per-session budget was spent")
	}
	if held != accounted || int64(held) != pool.Load() {
		t.Fatalf("reassembly accounting drifted: held=%d session=%d pool=%d", held, accounted, pool.Load())
	}
	s.ReleaseSensitive()
	if pool.Load() != 0 {
		t.Fatalf("released session kept %d bytes charged to the global pool", pool.Load())
	}
}

// Duplicate or new follow-on fragments must not extend an incomplete
// message past its lifetime, which runs from the first fragment received.
func TestSSU2FragmentReassemblyExpiresFromCreation(t *testing.T) {
	var pool atomic.Int64
	s := newSSU2FragmentTestSession(&pool)
	start := time.Now()
	const id = 7
	if _, _, err := addSSU2TestFragment(s, dataplanessu2.BlockFirstFragment, ssu2TestFirstFragment(id, start), start); err != nil {
		t.Fatal(err)
	}
	if _, _, err := addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, ssu2TestFollowOn(id, 2, false), start); err != nil {
		t.Fatal(err)
	}
	refresh := start.Add(ssu2FragmentLifetime - time.Second)
	if _, _, err := addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, ssu2TestFollowOn(id, 2, false), refresh); err != nil {
		t.Fatal(err)
	}
	if _, _, err := addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, ssu2TestFollowOn(id, 3, false), refresh); err != nil {
		t.Fatal(err)
	}
	s.expireFragments(start.Add(ssu2FragmentLifetime + time.Second))
	s.fragmentMu.Lock()
	remaining := len(s.fragments)
	s.fragmentMu.Unlock()
	if remaining != 0 {
		t.Fatalf("refreshed message outlived its creation lifetime: %d assemblies remain", remaining)
	}
	if held, accounted := ssu2HeldFragmentBytes(s); held != 0 || accounted != 0 || pool.Load() != 0 {
		t.Fatalf("expiry did not release reassembly bytes: held=%d session=%d pool=%d", held, accounted, pool.Load())
	}
}

// Reassembly across all sessions shares one global budget, and every exit
// path returns what a message held.
func TestSSU2FragmentReassemblyHonorsGlobalBudgetAndReleases(t *testing.T) {
	var pool atomic.Int64
	pool.Store(ssu2MaxFragmentBytes - ssu2TestFragmentChunk/2)
	s := newSSU2FragmentTestSession(&pool)
	now := time.Now()
	if _, _, err := addSSU2TestFragment(s, dataplanessu2.BlockFirstFragment, ssu2TestFirstFragment(1, now), now); !errors.Is(err, ErrSSU2Session) {
		t.Fatalf("fragment beyond the global budget: err=%v, want ErrSSU2Session", err)
	}
	if got := pool.Load(); got != ssu2MaxFragmentBytes-ssu2TestFragmentChunk/2 {
		t.Fatalf("refused fragment changed the global pool to %d", got)
	}
	if held, accounted := ssu2HeldFragmentBytes(s); held != 0 || accounted != 0 {
		t.Fatalf("refused fragment stayed resident: held=%d session=%d", held, accounted)
	}

	pool.Store(0)
	if _, _, err := addSSU2TestFragment(s, dataplanessu2.BlockFirstFragment, ssu2TestFirstFragment(2, now), now); err != nil {
		t.Fatal(err)
	}
	message, complete, err := addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, ssu2TestFollowOn(2, 1, true), now)
	if err != nil || !complete || len(message.Payload) != 2*ssu2TestFragmentChunk {
		t.Fatalf("complete message: complete=%v len=%d err=%v", complete, len(message.Payload), err)
	}
	if held, accounted := ssu2HeldFragmentBytes(s); held != 0 || accounted != 0 || pool.Load() != 0 {
		t.Fatalf("completed message kept reassembly bytes: held=%d session=%d pool=%d", held, accounted, pool.Load())
	}

	if _, _, err = addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, ssu2TestFollowOn(3, 1, false), now); err != nil {
		t.Fatal(err)
	}
	conflicting := ssu2TestFollowOn(3, 1, false)
	conflicting[5] = 1
	if _, _, err = addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, conflicting, now); !errors.Is(err, ErrSSU2Peer) {
		t.Fatalf("conflicting fragment: err=%v, want ErrSSU2Peer", err)
	}
	if held, accounted := ssu2HeldFragmentBytes(s); held != 0 || accounted != 0 || pool.Load() != 0 {
		t.Fatalf("rejected message kept reassembly bytes: held=%d session=%d pool=%d", held, accounted, pool.Load())
	}
}

func TestSSU2ForEachI2NPFragmentBounds(t *testing.T) {
	msg := foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 7, Expiration: uint64(time.Now().Add(time.Hour).UnixMilli())},
		Payload: make([]byte, 200),
	}
	var scratch [dataplanessu2.MaxIPv4PacketLen]byte
	for maxPacket := dataplanessu2.MinPacketLen; maxPacket <= 44; maxPacket++ {
		err := forEachSSU2I2NPFragment(scratch[:], msg, maxPacket, func([]byte, bool) error { return nil })
		if !errors.Is(err, ErrSSU2Session) {
			t.Fatalf("forEachSSU2I2NPFragment(maxPacket=%d) = %v, want ErrSSU2Session", maxPacket, err)
		}
	}
	// With maxPacket=45 (maxFirst=1, maxNext=5), a 700-byte payload requires
	// >127 follow-on fragments and must reject before 7-bit number wraparound.
	bigMsg := msg
	bigMsg.Payload = make([]byte, 700)
	err := forEachSSU2I2NPFragment(scratch[:], bigMsg, 45, func([]byte, bool) error { return nil })
	if !errors.Is(err, foundation.I2NPErrPayloadTooLarge) {
		t.Fatalf("forEachSSU2I2NPFragment(>127 frags) = %v, want I2NPErrPayloadTooLarge", err)
	}
}

func TestSSU2AddFragmentOutOfOrderWaitsForAllParts(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var pool atomic.Int64
	s := newSSU2FragmentTestSession(&pool)

	if _, complete, err := addSSU2TestFragment(s, dataplanessu2.BlockFirstFragment, ssu2TestFirstFragment(99, now), now); err != nil || complete {
		t.Fatalf("first fragment: complete=%v err=%v", complete, err)
	}
	// Deliver last fragment (number 4) before 1..3.
	if _, complete, err := addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, ssu2TestFollowOn(99, 4, true), now); err != nil || complete {
		t.Fatalf("last fragment early: complete=%v err=%v", complete, err)
	}
	for num := uint8(1); num <= 2; num++ {
		if _, complete, err := addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, ssu2TestFollowOn(99, num, false), now); err != nil || complete {
			t.Fatalf("fragment %d: complete=%v err=%v", num, complete, err)
		}
	}
	msg, complete, err := addSSU2TestFragment(s, dataplanessu2.BlockFollowOnFragment, ssu2TestFollowOn(99, 3, false), now)
	if err != nil || !complete {
		t.Fatalf("completing fragment 3: complete=%v err=%v", complete, err)
	}
	if want := 5 * ssu2TestFragmentChunk; len(msg.Payload) != want {
		t.Fatalf("reassembled len = %d, want %d", len(msg.Payload), want)
	}
	if held, accounted := ssu2HeldFragmentBytes(s); held != 0 || accounted != 0 || pool.Load() != 0 {
		t.Fatalf("completed message kept reassembly bytes: held=%d session=%d pool=%d", held, accounted, pool.Load())
	}
}

func TestSSU2InstallSessionCapsNonCanonicalSessions(t *testing.T) {
	mgr := &SSU2Manager{
		started:        true,
		ctx:            t.Context(),
		maxSessions:    4,
		sessionsByID:   make(map[uint64]*ssu2TransportSession),
		sessionsByPeer: make(map[foundation.Hash]*ssu2TransportSession),
	}
	peer := foundation.Hash{0xaa}
	canonical := &ssu2TransportSession{peer: peer, receiveID: 1, inbound: false}
	mgr.mu.Lock()
	if displaced, ok := mgr.installSessionLocked(canonical); !ok || displaced != nil {
		mgr.mu.Unlock()
		t.Fatalf("install canonical = %v, %v", displaced, ok)
	}
	// Repeated non-canonical inbound sessions for the same peer must replace
	// the single prior non-canonical slot instead of growing sessionsByID unboundedly.
	for id := uint64(2); id <= 10; id++ {
		nonCanonical := &ssu2TransportSession{peer: peer, receiveID: id, inbound: true}
		displaced, ok := mgr.installSessionLocked(nonCanonical)
		if !ok {
			mgr.mu.Unlock()
			t.Fatalf("install non-canonical %d failed", id)
		}
		if id > 2 && displaced == nil {
			mgr.mu.Unlock()
			t.Fatalf("install non-canonical %d did not replace prior non-canonical session", id)
		}
		if len(mgr.sessionsByID) != 2 {
			mgr.mu.Unlock()
			t.Fatalf("len(sessionsByID) = %d after id=%d, want 2", len(mgr.sessionsByID), id)
		}
	}
	// Fill remaining slots with other peers up to maxSessions, then verify a new
	// peer's non-canonical install cannot push sessionsByID past maxSessions.
	for i := byte(1); i <= 2; i++ {
		other := &ssu2TransportSession{peer: foundation.Hash{i}, receiveID: 100 + uint64(i), inbound: false}
		if _, ok := mgr.installSessionLocked(other); !ok {
			mgr.mu.Unlock()
			t.Fatalf("install other peer %d failed", i)
		}
	}
	if len(mgr.sessionsByID) != mgr.maxSessions {
		mgr.mu.Unlock()
		t.Fatalf("len(sessionsByID) = %d, want %d", len(mgr.sessionsByID), mgr.maxSessions)
	}
	overflow := &ssu2TransportSession{peer: foundation.Hash{1}, receiveID: 999, inbound: true}
	if _, ok := mgr.installSessionLocked(overflow); ok {
		mgr.mu.Unlock()
		t.Fatal("non-canonical install exceeded maxSessions")
	}
	mgr.mu.Unlock()
}
