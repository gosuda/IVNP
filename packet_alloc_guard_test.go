//go:build !race

package ivnp

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

func newAllocGuardPacketConn(tb testing.TB, network string, sub destination.MessageSubscription) (*PacketConn, *UnauthPacketConn, *Destination) {
	tb.Helper()
	localHash := Hash{9}
	endpoint := &benchPacketEndpoint{
		packetTestEndpoint: packetTestEndpoint{hash: localHash},
		sub:                sub,
	}
	ctx, cancel := context.WithCancel(context.Background())
	router := &Router{
		defaultNetwork: "i2p",
		packetBudget:   newPacketBudget(1 << 20),
		packetWrites:   make(chan struct{}, 16),
		ctx:            ctx,
		cancel:         cancel,
	}
	dest := &Destination{
		endpoints: map[string]destination.DestinationEndpoint{"i2p": endpoint},
		nets:      []string{"i2p"},
		owner:     router,
		ctx:       ctx,
		cancel:    cancel,
		hash:      localHash,
		b32:       endpoint.B32(),
		resources: make(map[io.Closer]struct{}),
	}
	tb.Cleanup(func() {
		_ = dest.Close()
		cancel()
	})
	if network == "raw" || network == "datagram3" {
		uc, err := dest.ListenUnauthPacket(network, ":8000")
		if err != nil {
			tb.Fatal(err)
		}
		return nil, uc, dest
	}
	pc, err := dest.ListenPacket(network, ":8000")
	if err != nil {
		tb.Fatal(err)
	}
	return pc, nil, dest
}

func TestPacketConnZeroAllocGuard(t *testing.T) {
	t.Run("ParseAddr", func(t *testing.T) {
		h := Hash{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
		lower := Addr{Hash: h, Port: 8080}.String()
		upper := strings.ToUpper(lower)

		allocs := testing.AllocsPerRun(100, func() {
			if _, err := ParseAddr(lower); err != nil {
				t.Fatal(err)
			}
			if _, err := ParseAddr(upper); err != nil {
				t.Fatal(err)
			}
			if _, err := ParseAddr(":8080"); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("ParseAddr allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("WriteToAddr", func(t *testing.T) {
		sub := &benchPacketSub{}
		pc, _, dest := newAllocGuardPacketConn(t, "udp", sub)
		target := Addr{Hash: dest.hash, Port: 9000}
		payload := make([]byte, 512)

		if _, err := pc.WriteToAddr(payload, target); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			if _, err := pc.WriteToAddr(payload, target); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("WriteToAddr allocs/run = %.2f, want 0", allocs)
		}

		if err := pc.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		deadlineAllocs := testing.AllocsPerRun(100, func() {
			if _, err := pc.WriteToAddr(payload, target); err != nil {
				t.Fatal(err)
			}
		})
		if deadlineAllocs != 0 {
			t.Fatalf("WriteToAddr (active deadline) allocs/run = %.2f, want 0", deadlineAllocs)
		}
	})

	t.Run("ReadFromAddr", func(t *testing.T) {
		key, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer key.ReleaseSensitive()
		identity, err := key.Identity()
		if err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, MaxSendDatagramSize)
		n, err := dataplane.DatagramMarshalV2To(raw, Hash{9}, identity, 2, foundation.Mapping{}, foundation.OfflineSignature{}, []byte("hello"), key.Sign)
		if err != nil {
			t.Fatal(err)
		}
		sub := &benchPacketSub{
			from:     key.Hash(),
			to:       Hash{9},
			toPort:   8000,
			protocol: 19,
			template: raw[:n],
			buf:      make([]byte, n),
		}
		pc, _, _ := newAllocGuardPacketConn(t, "udp", sub)
		dst := make([]byte, 128)
		if _, _, err := pc.ReadFromAddr(dst); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			if _, _, err := pc.ReadFromAddr(dst); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("ReadFromAddr allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("ReadPacketUnauth", func(t *testing.T) {
		payload := []byte("zero-alloc-raw-datagram-payload")
		sub := &benchPacketSub{
			from:     Hash{1},
			to:       Hash{9},
			toPort:   8000,
			protocol: 18,
			template: payload,
			buf:      make([]byte, len(payload)),
		}
		_, uc, _ := newAllocGuardPacketConn(t, "raw", sub)
		dst := make([]byte, 128)
		if _, _, err := uc.ReadPacket(dst); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			if _, _, err := uc.ReadPacket(dst); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("ReadPacket allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("SessionWriteToAddr", func(t *testing.T) {
		sub := &benchPacketSub{}
		pc, _, dest := newAllocGuardPacketConn(t, "session", sub)
		target := Addr{Hash: dest.hash, Port: 9000}
		payload := make([]byte, 1280)

		if _, err := pc.WriteToAddr(payload, target); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			if _, err := pc.WriteToAddr(payload, target); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("Session WriteToAddr allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("SessionReadFromAddr", func(t *testing.T) {
		payload := make([]byte, 1280)
		payload[0] = 0x60 // IPv6 version nibble
		sub := &benchPacketSub{
			from:     Hash{7},
			to:       Hash{9},
			toPort:   8000,
			protocol: 241,
			template: payload,
			buf:      make([]byte, len(payload)),
		}
		pc, _, _ := newAllocGuardPacketConn(t, "session", sub)
		dst := make([]byte, 1500)
		if _, _, err := pc.ReadFromAddr(dst); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(100, func() {
			if _, _, err := pc.ReadFromAddr(dst); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("Session ReadFromAddr allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("SessionReadBatchAddr", func(t *testing.T) {
		payload := make([]byte, 1280)
		payload[0] = 0x60
		sub := &benchPacketSub{
			from:     Hash{7},
			to:       Hash{9},
			toPort:   8000,
			protocol: 241,
			template: payload,
			buf:      make([]byte, len(payload)),
		}
		pc, _, _ := newAllocGuardPacketConn(t, "session", sub)
		const batchN = 16
		bufs := make([][]byte, batchN)
		for i := range bufs {
			bufs[i] = make([]byte, 1500)
		}
		sizes := make([]int, batchN)
		addrs := make([]Addr, batchN)
		if n, err := pc.ReadBatchAddr(bufs, sizes, addrs); err != nil || n != batchN {
			t.Fatalf("warmup ReadBatchAddr = (%d, %v), want (%d, nil)", n, err, batchN)
		}
		allocs := testing.AllocsPerRun(100, func() {
			n, err := pc.ReadBatchAddr(bufs, sizes, addrs)
			if err != nil || n != batchN {
				t.Fatalf("ReadBatchAddr = (%d, %v), want (%d, nil)", n, err, batchN)
			}
		})
		if allocs != 0 {
			t.Fatalf("Session ReadBatchAddr allocs/run = %.2f, want 0", allocs)
		}
	})
}
