package router

import (
	"fmt"
	"hash/maphash"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/internal/simnet"
)

// sendSSU2TokenRequests sends count TokenRequests from conn and returns how
// many Retry packets came back.
func sendSSU2TokenRequests(t *testing.T, net_ *simnet.Network, conn *simnet.UDPConn, target ssu2HalfOpenTarget, firstID uint64, count int) int {
	t.Helper()
	payload := ssu2HalfOpenPayload(t)
	for index := range count {
		id := firstID + uint64(index)*2
		packet, err := dataplanessu2.BuildTokenRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), target.intro, id, id+1, 0, payload, 2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = conn.WriteTo(packet, target.addr); err != nil {
			t.Fatal(err)
		}
		net_.Advance(time.Millisecond)
	}
	retries := 0
	reply := make([]byte, dataplanessu2.MaxIPv4PacketLen)
	for {
		if err := conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		n, _, err := conn.ReadFrom(reply)
		if err != nil {
			return retries
		}
		if _, _, err = dataplanessu2.ParseRetry(reply[:n], target.intro, 2); err == nil {
			retries++
		}
	}
}

// TestSSU2RetryRateLimitedPerSource sends a burst of TokenRequests from one
// source, as a reflection attack with a spoofed victim address would. Only a
// small number of Retry packets may go back to that source per window, while
// another source and the same source in a later window are still answered.
func TestSSU2RetryRateLimitedPerSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net_ := newSSU2SimNetwork(t)
		bobConn := newSSU2SimConn(t, net_, "bob")
		victimConn := newSSU2SimConn(t, net_, "victim")
		carolConn := newSSU2SimConn(t, net_, "carol")
		bob, bobStatic, bobIntro := newSSU2TestLocal(t, bobConn.LocalAddr().String())
		bobManager, err := NewSSU2Manager(SSU2ManagerConfig{NetworkID: 2, Peers: newTransportTestPeers(), StaticPrivate: bobStatic, IntroKey: bobIntro})
		if err != nil {
			t.Fatal(err)
		}
		startSSU2SimManager(t, t.Context(), bobManager, bobConn, bob, nil)
		t.Cleanup(func() { closeSSU2LiveManager(t, bobManager) })
		target := newSSU2HalfOpenTarget(t, bobConn, bobStatic, bobIntro)

		const burst = 3 * ssu2MaxRetriesPerSource
		if got := sendSSU2TokenRequests(t, net_, victimConn, target, 1000, burst); got != ssu2MaxRetriesPerSource {
			t.Fatalf("Retry packets reflected to one source = %d of %d TokenRequests, want %d", got, burst, ssu2MaxRetriesPerSource)
		}
		initiator, err := dataplanessu2.NewInitiator(target.static, target.intro, 7000, 7001, 2)
		if err != nil {
			t.Fatal(err)
		}
		defer initiator.ReleaseSensitive()
		request, err := initiator.BuildSessionRequest(make([]byte, dataplanessu2.MaxIPv4PacketLen), ssu2HalfOpenPayload(t), 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = victimConn.WriteTo(request, target.addr); err != nil {
			t.Fatal(err)
		}
		if err = victimConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, _, err = victimConn.ReadFrom(make([]byte, dataplanessu2.MaxIPv4PacketLen)); err == nil {
			t.Fatal("a token-less SessionRequest drew a Retry after the source used its budget")
		}
		// Ensure the unrelated source does not randomly share victim's 1/1024
		// hash slot (slot collisions intentionally fail closed; tested in
		// TestSSU2RetryLimiterCollisionDoesNotResetWindow).
		victimPrefix, ok := ssu2InboundSourceKey(victimConn.LocalAddr())
		if !ok {
			t.Fatal("victim source prefix invalid")
		}
		victimKey, ok := ssu2RetryKeyFromPrefix(victimPrefix)
		if !ok {
			t.Fatal("victim retry key invalid")
		}
		bobManager.mu.Lock()
		seed := bobManager.retryLimits.seed
		bobManager.mu.Unlock()
		victimSlot := maphash.Comparable(seed, victimKey) % ssu2RetryLimiterSlots
		for attempt := 0; ; attempt++ {
			carolPrefix, ok := ssu2InboundSourceKey(carolConn.LocalAddr())
			if !ok {
				t.Fatal("carol source prefix invalid")
			}
			carolKey, ok := ssu2RetryKeyFromPrefix(carolPrefix)
			if !ok {
				t.Fatal("carol retry key invalid")
			}
			if maphash.Comparable(seed, carolKey)%ssu2RetryLimiterSlots != victimSlot {
				break
			}
			carolConn = newSSU2SimConn(t, net_, fmt.Sprintf("carol-%d", attempt))
		}
		if got := sendSSU2TokenRequests(t, net_, carolConn, target, 5000, 1); got != 1 {
			t.Fatalf("Retry packets to an unrelated source = %d, want 1", got)
		}
		net_.Advance(2 * time.Second)
		if got := sendSSU2TokenRequests(t, net_, victimConn, target, 9000, 1); got != 1 {
			t.Fatalf("Retry packets to the source in a later window = %d, want 1", got)
		}
	})
}

func TestSSU2RetryLimiterCollisionDoesNotResetWindow(t *testing.T) {
	var limiter ssu2RetryLimiter
	limiter.seed = maphash.MakeSeed()
	now := time.Unix(1_700_000_000, 0)

	victim := netip.MustParsePrefix("198.51.100.1/32")
	victimKey, ok := ssu2RetryKeyFromPrefix(victim)
	if !ok {
		t.Fatal("victim key invalid")
	}
	victimSlot := maphash.Comparable(limiter.seed, victimKey) % ssu2RetryLimiterSlots

	// Find a distinct IPv4 source that collides into the exact same slot.
	var collider netip.Prefix
	for i := 1; i < 100_000; i++ {
		cand := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		key, _ := ssu2RetryKeyFromPrefix(cand)
		if maphash.Comparable(limiter.seed, key)%ssu2RetryLimiterSlots == victimSlot {
			collider = cand
			break
		}
	}
	if !collider.IsValid() {
		t.Fatal("failed to find colliding prefix")
	}

	for i := range ssu2MaxRetriesPerSource {
		if !limiter.allow(victim, now) {
			t.Fatalf("victim attempt %d denied before per-source cap", i+1)
		}
	}
	if limiter.allow(victim, now) {
		t.Fatal("victim exceeded per-source Retry cap")
	}

	// Colliding spoofed source in the same window must fail closed and must not
	// reset the victim's slot counter.
	if limiter.allow(collider, now) {
		t.Fatal("colliding source in exhausted slot was allowed")
	}
	if limiter.allow(victim, now) {
		t.Fatal("victim Retry cap was reset by hash-colliding source")
	}

	// Advancing to the next window resets the slot cleanly.
	if !limiter.allow(victim, now.Add(ssu2RetryWindow)) {
		t.Fatal("victim remained blocked in next window")
	}
}

func TestSSU2RetryLimiterGlobalCap(t *testing.T) {
	var limiter ssu2RetryLimiter
	now := time.Unix(1_700_000_000, 0)

	allowed := 0
	for i := range ssu2RetryGlobalBurst * 4 {
		src := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		if limiter.allow(src, now) {
			allowed++
		}
	}
	if allowed != ssu2RetryGlobalBurst {
		t.Fatalf("global Retry burst allowed = %d, want %d", allowed, ssu2RetryGlobalBurst)
	}

	// Half a second later, roughly half the sustained global rate refills.
	later := now.Add(500 * time.Millisecond)
	refilled := 0
	for i := range ssu2RetryGlobalBurst {
		src := netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		if limiter.allow(src, later) {
			refilled++
		}
	}
	wantRefill := ssu2RetryGlobalRate / 2
	if refilled != wantRefill {
		t.Fatalf("global Retry refill after 500ms = %d, want %d", refilled, wantRefill)
	}
}
