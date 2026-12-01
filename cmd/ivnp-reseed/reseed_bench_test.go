package main

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

func makeBenchPeers(n int) []PeerRecord {
	now := time.Now()
	peers := make([]PeerRecord, n)
	raw := make([]byte, 800)
	for i := range n {
		var h foundation.Hash
		binary.BigEndian.PutUint64(h[0:8], uint64(i)*0x9e3779b97f4a7c15+1)
		binary.BigEndian.PutUint64(h[8:16], uint64(i)*0xbf58476d1ce4e5b9+3)
		binary.BigEndian.PutUint64(h[16:24], uint64(i)*0x94d049bb133111eb+5)
		binary.BigEndian.PutUint64(h[24:32], uint64(i+7))
		ip := netip.AddrFrom4([4]byte{byte(1 + (i/250)%220), byte(1 + i%250), byte(1 + (i/7)%250), byte(1 + i%200)})
		peers[i] = PeerRecord{
			Hash:        h,
			Raw:         raw,
			PublishedAt: now.Add(-time.Hour),
			IsFloodfill: i%3 == 0,
			IPv4:        []netip.Addr{ip},
			TCPPorts:    []uint16{uint16(10000 + i%40000)},
			Ports:       []uint16{uint16(10000 + i%40000)},
			HasNTCP2:    true,
			HasSSU2:     true,
			Score:       float64(50 + i%50),
			Stats: PeerStats{
				TotalProbes:   10,
				SuccessProbes: 10,
				WinProbes:     10,
				WinSuccess:    10,
				WinStart:      now.Add(-time.Hour),
				FirstSeen:     now.Add(-48 * time.Hour),
				LastSeen:      now.Add(-time.Minute),
				EWMARTT:       time.Duration(20+i%200) * time.Millisecond,
				IsReachable:   true,
			},
		}
	}
	return peers
}

func BenchmarkLeadingZerosXOR(b *testing.B) {
	peers := makeBenchPeers(64)
	sink := 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		sink += leadingZerosXOR(peers[i&63].Hash, peers[(i+17)&63].Hash)
	}
	if sink < 0 {
		b.Fatal("negative")
	}
}

func BenchmarkCoverageGapLZ(b *testing.B) {
	peers := makeBenchPeers(1024)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if gap := coverageGapLZ(peers); gap < 0 {
			b.Fatal("negative gap")
		}
	}
}

func BenchmarkSelectDiversePeers(b *testing.B) {
	peers := makeBenchPeers(2000)
	cfg := DefaultSelectorConfig()
	cfg.TargetCount = 256
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		sel, _ := SelectDiversePeersWithStats(peers, cfg)
		if len(sel) != 256 {
			b.Fatalf("selected = %d, want 256", len(sel))
		}
	}
}

func BenchmarkBuildSU3(b *testing.B) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	privKey, err := initSigningKey("bench-su3-seed-phrase", seedKDFHKDF, "reseed@ivnp.test", logger)
	if err != nil {
		b.Fatalf("initSigningKey: %v", err)
	}
	peers := makeBenchPeers(100)
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		data, err := BuildSU3(peers, "reseed@ivnp.test", privKey, now)
		if err != nil || len(data) == 0 {
			b.Fatalf("BuildSU3: %v", err)
		}
	}
}

func BenchmarkRenderDashboard(b *testing.B) {
	stats := DetailedStatsResponse{
		Version:   "bench",
		NetworkID: 2,
		Package: PackageStats{
			PeerCount: 100,
			GateLevel: "strict",
		},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := RenderDashboard(io.Discard, stats); err != nil {
			b.Fatalf("RenderDashboard: %v", err)
		}
	}
}

func BenchmarkCalculateStats(b *testing.B) {
	store := NewPeerStore()
	peers := makeBenchPeers(1000)
	store.mu.Lock()
	for i := range peers {
		rec := peers[i]
		store.peers[rec.Hash] = &rec
	}
	store.mu.Unlock()

	srv := NewReseedServer(ServerConfig{
		NetworkID:     2,
		CacheDuration: 10 * time.Minute,
		SignerID:      "reseed@ivnp.test",
	}, store)
	srv.SetSigningMaterial([]byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"), []byte("-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n"))

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resp := srv.calculateStats()
		if resp.TotalIndexed != 1000 {
			b.Fatalf("TotalIndexed = %d", resp.TotalIndexed)
		}
	}
}

func BenchmarkProberProbeSingle(b *testing.B) {
	store := NewPeerStore()
	peers := makeBenchPeers(1000)
	store.mu.Lock()
	for i := range peers {
		rec := peers[i]
		store.peers[rec.Hash] = &rec
	}
	store.mu.Unlock()

	prober := NewProber(store, 4)
	prober.SetDialer(func(_ context.Context, _, _ string) (time.Duration, error) {
		return 20 * time.Millisecond, nil
	})
	targetHash := peers[500].Hash
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		ok, _ := prober.ProbeSingle(ctx, targetHash)
		if !ok {
			b.Fatal("expected probe success")
		}
	}
}
