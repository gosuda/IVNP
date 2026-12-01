package addressbook

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

func generateUniqueDestinations(tb testing.TB, count int) []string {
	tb.Helper()
	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		tb.Fatal(err)
	}
	defer local.ReleaseSensitive()
	baseRaw, err := foundation.DecodeI2PBase64(local.Destination())
	if err != nil {
		tb.Fatal(err)
	}
	raw := make([]byte, len(baseRaw))
	copy(raw, baseRaw)
	dests := make([]string, count)
	for i := range count {
		binary.BigEndian.PutUint64(raw[:8], uint64(i+1))
		dests[i] = foundation.EncodeI2PBase64(raw)
	}
	return dests
}

func buildHostsPayload(names, dests []string) []byte {
	var buf bytes.Buffer
	buf.Grow(len(names) * 550)
	for i := range names {
		buf.WriteString(names[i])
		buf.WriteByte('=')
		buf.WriteString(dests[i])
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func BenchmarkResolveDestinationHit(b *testing.B) {
	const numHosts = 10_000
	dests := generateUniqueDestinations(b, numHosts)
	names := make([]string, numHosts)
	for i := range numHosts {
		names[i] = fmt.Sprintf("service-%05d.i2p", i)
	}
	payload := buildHostsPayload(names, dests)
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(payload)),
			Request:    request,
		}, nil
	})}
	service, err := NewService(Config{
		Subscriptions:    []string{"https://feed.example/hosts.txt"},
		HTTPClient:       client,
		RequestTimeout:   5 * time.Second,
		MaxEntries:       100_000,
		MaxFileBytes:     32 << 20,
		MaxResponseBytes: 32 << 20,
	})
	if err != nil {
		b.Fatal(err)
	}
	if err := service.refresh(context.Background()); err != nil {
		b.Fatal(err)
	}

	ctx := context.Background()
	target := names[numHosts/2]
	upperAlt := strings.ToUpper(target) + ".ALT"
	b32 := "shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p"

	b.Run("lowercase_i2p", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			got, err := service.ResolveDestination(ctx, target)
			if err != nil || len(got) == 0 {
				b.Fatalf("ResolveDestination(%q) = %q, %v", target, got, err)
			}
		}
	})

	b.Run("uppercase_alt_i2p", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			got, err := service.ResolveDestination(ctx, upperAlt)
			if err != nil || len(got) == 0 {
				b.Fatalf("ResolveDestination(%q) = %q, %v", upperAlt, got, err)
			}
		}
	})

	b.Run("b32_i2p", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			got, err := service.ResolveDestination(ctx, b32)
			if err != nil || got != b32 {
				b.Fatalf("ResolveDestination(%q) = %q, %v", b32, got, err)
			}
		}
	})
}

func BenchmarkParseHostLines10k(b *testing.B) {
	const numHosts = 10_000
	dests := generateUniqueDestinations(b, numHosts)
	names := make([]string, numHosts)
	for i := range numHosts {
		names[i] = fmt.Sprintf("host-%05d.i2p", i)
	}
	payload := buildHostsPayload(names, dests)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		entries, err := parseSubscriptionHosts(bytes.NewReader(payload), 16<<20, 100_000)
		if err != nil {
			b.Fatal(err)
		}
		if entries == nil {
			b.Fatal("nil entries")
		}
	}
}

func BenchmarkRefresh304ShortCircuit(b *testing.B) {
	const numHosts = 10_000
	dests := generateUniqueDestinations(b, numHosts)
	names := make([]string, numHosts)
	for i := range numHosts {
		names[i] = fmt.Sprintf("host-%05d.i2p", i)
	}
	payload1 := buildHostsPayload(names[:8000], dests[:8000])
	payload2 := buildHostsPayload(names[2000:], dests[2000:])
	sub1 := "https://feed1.example/hosts.txt"
	sub2 := "https://feed2.example/hosts.txt"
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("If-None-Match") != "" {
			return &http.Response{
				StatusCode: http.StatusNotModified,
				Header:     make(http.Header),
				Body:       http.NoBody,
				Request:    request,
			}, nil
		}
		header := make(http.Header)
		if request.URL.Host == "feed1.example" {
			header.Set("ETag", "tag-1")
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     header,
				Body:       io.NopCloser(bytes.NewReader(payload1)),
				Request:    request,
			}, nil
		}
		header.Set("ETag", "tag-2")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     header,
			Body:       io.NopCloser(bytes.NewReader(payload2)),
			Request:    request,
		}, nil
	})}
	statePath := filepath.Join(b.TempDir(), "addressbook.json")
	service, err := NewService(Config{
		StatePath:        statePath,
		Subscriptions:    []string{sub1, sub2},
		HTTPClient:       client,
		RequestTimeout:   5 * time.Second,
		MaxEntries:       100_000,
		MaxFileBytes:     32 << 20,
		MaxResponseBytes: 32 << 20,
	})
	if err != nil {
		b.Fatal(err)
	}
	if err := service.refresh(context.Background()); err != nil {
		b.Fatal(err)
	}
	stat, err := os.Stat(statePath)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := service.refresh(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(stat.Size()), "state_bytes")
}

func BenchmarkSaveState(b *testing.B) {
	const numHosts = 10_000
	dests := generateUniqueDestinations(b, numHosts)
	names := make([]string, numHosts)
	for i := range numHosts {
		names[i] = fmt.Sprintf("host-%05d.i2p", i)
	}
	sub1 := "https://feed1.example/hosts.txt"
	sub2 := "https://feed2.example/hosts.txt"

	legacyEntries := make(map[string]string, numHosts)
	legacyOwners := make(map[string]string, numHosts)
	legacySrc1 := make(map[string]string, 8000)
	legacySrc2 := make(map[string]string, 8000)

	entries := make(map[string]uint32, numHosts)
	owners := make(map[string]uint8, numHosts)
	src1 := make(map[string]uint32, 8000)
	src2 := make(map[string]uint32, 8000)

	for i := range 8000 {
		id := uint32(i)
		legacySrc1[names[i]] = dests[i]
		legacyEntries[names[i]] = dests[i]
		legacyOwners[names[i]] = sub1

		src1[names[i]] = id
		entries[names[i]] = id
		owners[names[i]] = 0
	}
	for i := 2000; i < numHosts; i++ {
		id := uint32(i)
		legacySrc2[names[i]] = dests[i]
		src2[names[i]] = id
		if _, exists := entries[names[i]]; !exists {
			legacyEntries[names[i]] = dests[i]
			legacyOwners[names[i]] = sub2
			entries[names[i]] = id
			owners[names[i]] = 1
		}
	}

	legacy := persistedStateLegacy{
		Version: 3,
		Entries: legacyEntries,
		Owners:  legacyOwners,
		Sources: map[string]map[string]string{sub1: legacySrc1, sub2: legacySrc2},
		ETag:    map[string]string{sub1: "tag-1", sub2: "tag-2"},
	}
	st := persistedState{
		Destinations: dests,
		OwnerURLs:    []string{sub1, sub2},
		Entries:      entries,
		Owners:       owners,
		Sources:      map[string]map[string]uint32{sub1: src1, sub2: src2},
		ETag:         map[string]string{sub1: "tag-1", sub2: "tag-2"},
	}

	b.Run("v3_legacy", func(b *testing.B) {
		path := filepath.Join(b.TempDir(), "state_v3.json")
		data, err := json.Marshal(legacy)
		if err != nil {
			b.Fatal(err)
		}
		if err := writeStateBytes(path, data, 32<<20); err != nil {
			b.Fatal(err)
		}
		stat, err := os.Stat(path)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			raw, err := json.Marshal(legacy)
			if err != nil {
				b.Fatal(err)
			}
			if err := writeStateBytes(path, raw, 32<<20); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(stat.Size()), "disk_bytes")
	})

	b.Run("v4_dedup", func(b *testing.B) {
		path := filepath.Join(b.TempDir(), "state_v4.json")
		if err := saveState(path, st, 32<<20); err != nil {
			b.Fatal(err)
		}
		stat, err := os.Stat(path)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if err := saveState(path, st, 32<<20); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(stat.Size()), "disk_bytes")
	})
}
