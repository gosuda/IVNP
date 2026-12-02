//go:build !race

package sam

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

func TestSAMHotPathZeroAllocGuard(t *testing.T) {
	t.Run("parseUDPPacket", func(t *testing.T) {
		local, err := foundation.GenerateLocalDestination()
		if err != nil {
			t.Fatal(err)
		}
		defer local.ReleaseSensitive()
		dest := string(local.Destination())
		controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
		endpoint := &loopEndpoint{
			local:         local,
			controller:    controller,
			subscriptions: make(map[destination.DestinationRoute]*loopSubscription),
		}
		server, err := NewServer(ServerConfig{
			Address:    "127.0.0.1:0",
			UDPAddress: "127.0.0.1:0",
			Controller: controller,
		})
		if err != nil {
			t.Fatal(err)
		}
		overhead := datagramOverhead(dataplane.DatagramProtocolDatagram1, endpoint, nil)
		session := &samSession{
			server:           server,
			id:               "udp0",
			style:            styleDatagram,
			endpoint:         endpoint,
			sourceIP:         netip.MustParseAddr("127.0.0.1"),
			protocol:         dataplane.DatagramProtocolDatagram1,
			datagramOverhead: overhead,
		}
		server.mu.Lock()
		server.sessions[session.id] = session
		server.mu.Unlock()

		source := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41234}
		wire := []byte("3.3 udp0 " + dest + " FROM_PORT=1234 TO_PORT=5678\n" + strings.Repeat("a", 512))

		// Warm slab pool lease once before measuring.
		for range 8 {
			pkt, ok := server.parseUDPPacket(wire, source)
			if !ok {
				t.Fatal("warmup parseUDPPacket failed")
			}
			pkt.releasePayload()
		}

		allocs := testing.AllocsPerRun(100, func() {
			pkt, ok := server.parseUDPPacket(wire, source)
			if !ok {
				t.Fatal("parseUDPPacket failed")
			}
			pkt.releasePayload()
		})
		if allocs != 0 {
			t.Fatalf("parseUDPPacket allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("sameSourceIP", func(t *testing.T) {
		expectedV4 := netip.MustParseAddr("127.0.0.1")
		sourceV4 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41234}
		expectedV6 := netip.MustParseAddr("::1")
		sourceV6 := &net.UDPAddr{IP: net.IPv6loopback, Port: 41234}

		allocs := testing.AllocsPerRun(100, func() {
			if !sameSourceIP(expectedV4, sourceV4) {
				t.Fatal("sameSourceIP v4 mismatch")
			}
			if !sameSourceIP(expectedV6, sourceV6) {
				t.Fatal("sameSourceIP v6 mismatch")
			}
		})
		if allocs != 0 {
			t.Fatalf("sameSourceIP allocs/run = %.2f, want 0", allocs)
		}
	})
}
