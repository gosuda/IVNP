package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/state"
)

func TestPeerStoreSaveToFileConcurrentWithRecordProbeResult(t *testing.T) {
	store := NewPeerStoreForNetwork(2)
	hashes := make([]foundation.Hash, 0, 8)
	for i := range 8 {
		ip := fmt.Sprintf("198.%d.100.10", 51+i)
		ri, raw := buildSignedTestRouterInfo(t, 2, "NTCP2", ip, uint16(12000+i), map[string]string{
			"s": foundation.EncodeI2PBase64(make([]byte, 32)),
			"i": foundation.EncodeI2PBase64(make([]byte, 16)),
			"v": "2",
		})
		if _, added := store.AddOrUpdate(ri, raw); !added {
			t.Fatalf("failed to add test peer %d", i)
		}
		hashes = append(hashes, ri.Hash())
	}

	outPath := filepath.Join(t.TempDir(), "reseed-peers.json")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 80 {
			store.RecordProbeResult(hashes[i%len(hashes)], i%3 != 0, time.Duration(10+i)*time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for range 20 {
			if err := store.SaveToFile(outPath); err != nil {
				t.Errorf("SaveToFile: %v", err)
				return
			}
		}
	}()
	wg.Wait()
}

func TestActiveCrawlerHarvestConcurrent(t *testing.T) {
	cfg := state.ConfigurationDefaultOperatingForProfile(state.ConfigurationNetworkProfileDedicated)
	cfg.DataDir = ""
	cfg.StateDir = ""
	cfg.StatePath = ""
	cfg.KeyPath = ""
	cfg.AddressBook.PrivateHostsPath = ""
	cfg.AddressBook.UserHostsPath = ""
	cfg.AddressBook.HostsPath = ""
	cfg.AddressBook.StatePath = ""
	cfg.Network.ID = 105
	cfg.NTCP2.Enabled = true
	cfg.NTCP2.Bind = state.ConfigurationEndpoint{Host: "127.0.0.1", Port: 0}
	cfg.SSU2.Enabled = false
	cfg.VTLS.Enabled = false
	cfg.VQUIC.Enabled = false
	cfg.Reseed.Enabled = false
	cfg.Reseed.Endpoints = nil
	cfg.Reseed.PriorityEndpoints = nil
	cfg.HTTPProxy.Enabled = false
	cfg.SOCKS5.Enabled = false
	cfg.SAM.Enabled = false
	cfg.Control.Enabled = false
	cfg.Metrics.Enabled = false
	cfg.AddressBook.Enabled = false

	sub, err := node.NewSubsystem(cfg, node.Options{
		Logger:                    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Embedded:                  true,
		DisableClientDestinations: true,
	})
	if err != nil {
		t.Fatalf("node.NewSubsystem: %v", err)
	}
	if err := sub.Start(t.Context()); err != nil {
		_ = sub.Close()
		t.Fatalf("node.Start: %v", err)
	}
	defer func() { _ = sub.Close() }()

	for i := range 4 {
		ip := fmt.Sprintf("203.%d.113.10", 1+i)
		_, raw := buildSignedTestRouterInfo(t, 105, "NTCP2", ip, uint16(13000+i), map[string]string{
			"s": foundation.EncodeI2PBase64(make([]byte, 32)),
			"i": foundation.EncodeI2PBase64(make([]byte, 16)),
			"v": "2",
		})
		if _, err := sub.ImportRouterInfo(t.Context(), raw); err != nil {
			t.Fatalf("ImportRouterInfo %d: %v", i, err)
		}
	}

	store := NewPeerStoreForNetwork(105)
	crawler := NewActiveCrawler(store)

	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for range 15 {
				_ = crawler.Harvest(sub)
			}
		})
	}
	wg.Wait()
	if store.Len() == 0 {
		t.Fatal("expected ActiveCrawler.Harvest to admit peers into store")
	}
}

func TestInspectSU3ArchiveRejectsHugeContentLength(t *testing.T) {
	buf := make([]byte, su3HeaderLen+su3RSASignatureLen+64)
	copy(buf[:7], []byte{'I', '2', 'P', 's', 'u', '3', 0})
	buf[13] = 4
	buf[15] = 4
	// Set content length to MaxUint64 (would wrap to -1 when cast directly to signed int).
	binary.BigEndian.PutUint64(buf[16:24], ^uint64(0))
	if _, _, err := InspectSU3Archive(buf); !errors.Is(err, errInvalidSU3Bounds) {
		t.Fatalf("InspectSU3Archive(MaxUint64) error = %v, want %v", err, errInvalidSU3Bounds)
	}
}
