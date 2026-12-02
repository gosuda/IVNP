package ivnp

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

func advancePacketVirtualClock(d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	<-timer.C
	synctest.Wait()
}

type packetPropertyHarness struct {
	rng      *rand.Rand
	conn     *PacketConn
	inbox    *packetTestInbox
	local    Addr
	sender   Hash
	identity foundation.Identity
	sign     func([]byte) ([]byte, error)
	queued   [][]byte
	readDead bool
	wDead    bool
}

func newPacketPropertyHarness(t *testing.T) *packetPropertyHarness {
	t.Helper()
	key, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.ReleaseSensitive)
	identity, err := key.Identity()
	if err != nil {
		t.Fatal(err)
	}
	conn, inbox := packetTestListen(t, nil)
	return &packetPropertyHarness{
		rng:      rand.New(rand.NewPCG(0x9ac3e71, 0x50c3e72)),
		conn:     conn,
		inbox:    inbox,
		local:    conn.LocalAddr().(Addr),
		sender:   key.Hash(),
		identity: identity,
		sign:     key.Sign,
	}
}

func (h *packetPropertyHarness) encodeDatagram2(t testing.TB, payload []byte) []byte {
	t.Helper()
	buf := make([]byte, MaxSendDatagramSize)
	n, err := dataplane.DatagramMarshalV2To(buf, h.local.Hash, h.identity, 2, foundation.Mapping{}, foundation.OfflineSignature{}, payload, h.sign)
	if err != nil {
		t.Fatalf("DatagramMarshalV2To: %v", err)
	}
	return buf[:n]
}

func (h *packetPropertyHarness) stepWrite(t testing.TB, step int) {
	t.Helper()
	size := h.rng.IntN(256)
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(step + i)
	}
	target := Addr{Hash: h.sender, Port: uint16(1000 + h.rng.IntN(50))}
	n, err := h.conn.WriteToAddr(payload, target)
	if h.wDead {
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("step %d: expired write err=%v, want ErrDeadlineExceeded", step, err)
		}
		return
	}
	if err != nil || n != len(payload) {
		t.Fatalf("step %d: WriteToAddr = (%d, %v), want (%d, nil)", step, n, err, len(payload))
	}
}

func (h *packetPropertyHarness) stepEnqueue(t testing.TB, step int) {
	t.Helper()
	if len(h.queued) >= 8 {
		return
	}
	size := 4 + h.rng.IntN(64)
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(step*7 + i)
	}
	wire := h.encodeDatagram2(t, payload)
	packetTestEnqueue(h.local, 19, h.inbox, Hash{}, wire)
	h.queued = append(h.queued, payload)
}

func (h *packetPropertyHarness) stepRead(t testing.TB, step int) {
	t.Helper()
	if len(h.queued) == 0 && !h.readDead {
		// Exercise bounded timeout on empty inbox without blocking forever.
		if err := h.conn.SetReadDeadline(time.Now().Add(15 * time.Millisecond)); err != nil {
			t.Fatalf("step %d: SetReadDeadline: %v", step, err)
		}
		var buf [64]byte
		_, _, err := h.conn.ReadFromAddr(buf[:])
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("step %d: empty ReadFromAddr err=%v, want ErrDeadlineExceeded", step, err)
		}
		if err := h.conn.SetReadDeadline(time.Time{}); err != nil {
			t.Fatalf("step %d: clear ReadDeadline: %v", step, err)
		}
		return
	}
	if h.readDead {
		var buf [64]byte
		_, _, err := h.conn.ReadFromAddr(buf[:])
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("step %d: expired ReadFromAddr err=%v, want ErrDeadlineExceeded", step, err)
		}
		return
	}
	want := h.queued[0]
	h.queued = h.queued[1:]
	bufLen := len(want)
	truncated := h.rng.IntN(4) == 0 && len(want) > 2
	if truncated {
		bufLen = len(want) - 2
	}
	buf := make([]byte, bufLen)
	n, from, err := h.conn.ReadFromAddr(buf)
	if truncated {
		if !errors.Is(err, ErrMessageTruncated) || n != bufLen || !bytes.Equal(buf[:n], want[:bufLen]) {
			t.Fatalf("step %d: truncated ReadFromAddr = (%d, %v), want (%d, ErrMessageTruncated)", step, n, err, bufLen)
		}
	} else if err != nil || n != len(want) || !bytes.Equal(buf[:n], want) {
		t.Fatalf("step %d: ReadFromAddr = (%d, %v), want (%d, nil)", step, n, err, len(want))
	}
	if from != (Addr{Hash: h.sender, Port: 42}) {
		t.Fatalf("step %d: ReadFromAddr source = %v, want %v", step, from, Addr{Hash: h.sender, Port: 42})
	}
}

func (h *packetPropertyHarness) stepDeadline(t testing.TB, step int) {
	t.Helper()
	var deadline time.Time
	expired := false
	switch h.rng.IntN(3) {
	case 0:
		deadline = time.Time{}
	case 1:
		deadline = time.Now().Add(time.Hour)
	default:
		deadline = time.Now().Add(-time.Second)
		expired = true
	}
	switch h.rng.IntN(3) {
	case 0:
		if err := h.conn.SetDeadline(deadline); err != nil {
			t.Fatalf("step %d: SetDeadline: %v", step, err)
		}
		h.readDead, h.wDead = expired, expired
	case 1:
		if err := h.conn.SetReadDeadline(deadline); err != nil {
			t.Fatalf("step %d: SetReadDeadline: %v", step, err)
		}
		h.readDead = expired
	default:
		if err := h.conn.SetWriteDeadline(deadline); err != nil {
			t.Fatalf("step %d: SetWriteDeadline: %v", step, err)
		}
		h.wDead = expired
	}
}

func (h *packetPropertyHarness) runStep(t testing.TB, step int) {
	t.Helper()
	op := h.rng.IntN(100)
	switch {
	case op < 30:
		h.stepWrite(t, step)
	case op < 55:
		h.stepEnqueue(t, step)
	case op < 80:
		h.stepRead(t, step)
	case op < 95:
		h.stepDeadline(t, step)
	default:
		advancePacketVirtualClock(10 * time.Millisecond)
	}
}

func TestPacketSocketStatefulProperty(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		h := newPacketPropertyHarness(t)
		for step := range 250 {
			h.runStep(t, step)
		}

		// Clear deadlines and drain queued packets so two readers block cleanly.
		if err := h.conn.SetDeadline(time.Time{}); err != nil {
			t.Fatalf("clear deadlines: %v", err)
		}
		h.readDead, h.wDead = false, false
		for len(h.queued) > 0 {
			h.stepRead(t, 250)
		}

		// Verify Close unblocks concurrent blocked readers immediately with net.ErrClosed.
		readErrs := make(chan error, 2)
		for range 2 {
			go func() {
				var buf [64]byte
				_, _, err := h.conn.ReadFromAddr(buf[:])
				readErrs <- err
			}()
		}
		synctest.Wait()

		if err := h.conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := h.conn.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}

		for i := range 2 {
			if err := <-readErrs; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("blocked reader %d after Close = %v, want net.ErrClosed", i, err)
			}
		}

		if _, err := h.conn.WriteToAddr([]byte("closed"), Addr{Hash: h.sender, Port: 1}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("WriteToAddr after Close = %v, want net.ErrClosed", err)
		}
		if _, _, err := h.conn.ReadFromAddr(make([]byte, 16)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ReadFromAddr after Close = %v, want net.ErrClosed", err)
		}
	})
}
