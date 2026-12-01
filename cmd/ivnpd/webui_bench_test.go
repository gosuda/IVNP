package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/state"
)

func BenchmarkHistoryRecentBuilds(b *testing.B) {
	var ring historyRing
	now := time.Now().UnixMilli()
	for i := range historyCapacity {
		ring.add(historySample{
			T:              now - int64((historyCapacity-i)*5000),
			BuildSuccesses: uint64(i * 3),
			BuildFailures:  uint64(i),
		})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		_, s, f := ring.recentBuilds(now, uint64(historyCapacity*3+5), uint64(historyCapacity+1))
		if s == 0 && f == 0 {
			b.Fatal("unexpected zero deltas")
		}
	}
}

func BenchmarkConfigFieldViews(b *testing.B) {
	cfg := state.ConfigurationDefaultOperating()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		views := configFieldViews(&cfg, &cfg, &cfg)
		if len(views) == 0 {
			b.Fatal("empty config views")
		}
	}
}

func BenchmarkSetSecurityHeaders(b *testing.B) {
	cfg := state.ConfigurationDefaultOperating()
	clearStoragePaths(&cfg)
	cfg.NTCP2.Enabled = false
	cfg.SSU2.Enabled = false
	cfg.HTTPProxy.Enabled = false
	cfg.SOCKS5.Enabled = false
	cfg.SAM.Enabled = false
	cfg.Control.Enabled = false
	cfg.Metrics.Enabled = false
	cfg.AddressBook.Enabled = false
	cfg.Reseed.Enabled = false
	cfg.Reseed.Endpoints = nil
	cfg.Reseed.PriorityEndpoints = nil

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := &WebUIServer{logger: logger}
	// Populate via Start? No, benchmark setSecurityHeaders directly on a header map.
	rec := httptest.NewRecorder()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		clear(rec.Header())
		server.setSecurityHeaders(rec)
	}
}

func BenchmarkWebUIHandleNetDB(b *testing.B) {
	cfg := state.ConfigurationDefaultOperating()
	clearStoragePaths(&cfg)
	cfg.Network.ID = 105
	cfg.Network.Profile = state.ConfigurationNetworkProfileDedicated
	cfg.NTCP2.Enabled = true
	cfg.NTCP2.Bind = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
	cfg.NTCP2.Advertised = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
	cfg.SSU2.Enabled = false
	cfg.Reseed.Endpoints = nil
	cfg.Reseed.PriorityEndpoints = nil
	cfg.HTTPProxy.Enabled = false
	cfg.SOCKS5.Enabled = false
	cfg.SAM.Enabled = false
	cfg.Control.Enabled = false
	cfg.Metrics.Enabled = false
	cfg.AddressBook.Enabled = false
	cfg.Tunnel.DisableIPRestriction = true
	cfg.NetDB.DisableBucketSubnetQuota = true

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	sub, err := node.NewSubsystem(cfg, node.Options{Logger: logger, Embedded: true})
	if err != nil {
		b.Fatalf("node.NewSubsystem: %v", err)
	}
	if err := sub.Start(context.Background()); err != nil {
		_ = sub.Close()
		b.Fatalf("sub.Start: %v", err)
	}
	defer func() { _ = sub.Close() }()

	srv, err := NewWebUIServer(WebUIConfig{ListenAddress: "127.0.0.1:0"}, sub, logger, nil)
	if err != nil {
		b.Fatalf("NewWebUIServer: %v", err)
	}
	handler := srv.withNode(srv.handleNetDB)

	b.Run("NoQuery", func(b *testing.B) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:7070/api/netdb?limit=50", nil)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("status = %d", rec.Code)
			}
		}
	})
	b.Run("WithQuery", func(b *testing.B) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:7070/api/netdb?limit=50&q=ntcp2", nil)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("status = %d", rec.Code)
			}
		}
	})
}
