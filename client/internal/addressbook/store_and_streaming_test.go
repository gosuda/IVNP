package addressbook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

func TestPersistedStateV3ToV4UpgradeRoundTrip(t *testing.T) {
	destA := newDestinationString(t)
	destB := newDestinationString(t)
	destShared := newDestinationString(t)
	sub1 := "https://sub1.example/hosts.txt"
	sub2 := "https://sub2.example/hosts.txt"
	statePath := filepath.Join(t.TempDir(), "addressbook.json")

	legacyV3 := persistedStateLegacy{
		Version: 3,
		Entries: map[string]string{
			"alpha.i2p":  destA,
			"beta.i2p":   destB,
			"shared.i2p": destShared,
		},
		Owners: map[string]string{
			"alpha.i2p":  sub1,
			"beta.i2p":   sub2,
			"shared.i2p": sub1,
		},
		Sources: map[string]map[string]string{
			sub1: {"alpha.i2p": destA, "shared.i2p": destShared},
			sub2: {"beta.i2p": destB, "shared.i2p": destShared},
		},
		ETag:     map[string]string{sub1: `W/"tag-1"`, sub2: `"tag-2"`},
		Modified: map[string]string{sub1: "Mon, 01 Jan 2025 00:00:00 GMT"},
	}
	rawV3, err := json.Marshal(legacyV3)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, rawV3, 0o600); err != nil {
		t.Fatal(err)
	}

	service, err := NewService(Config{
		StatePath:     statePath,
		Subscriptions: []string{sub1, sub2},
		MaxEntries:    100,
		MaxFileBytes:  1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"alpha.i2p": destA, "beta.i2p": destB, "shared.i2p": destShared} {
		got, resErr := service.ResolveDestination(context.Background(), name)
		if resErr != nil || got != want {
			t.Fatalf("v3 load ResolveDestination(%q) = (%q, %v), want %q", name, got, resErr, want)
		}
	}

	upgradedBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(upgradedBytes) {
		t.Fatalf("upgraded state file is not valid JSON: %s", upgradedBytes)
	}
	var upgraded persistedState
	if err := json.Unmarshal(upgradedBytes, &upgraded); err != nil {
		t.Fatalf("unmarshal upgraded v4: %v", err)
	}
	if upgraded.Version != persistedStateVersion {
		t.Fatalf("upgraded version = %d, want %d", upgraded.Version, persistedStateVersion)
	}
	if len(upgraded.Destinations) != 3 {
		t.Fatalf("deduplicated destinations = %d, want 3", len(upgraded.Destinations))
	}
	if upgraded.ETag[sub1] != `W/"tag-1"` || upgraded.ETag[sub2] != `"tag-2"` {
		t.Fatalf("escaped etags mismatch: %#v", upgraded.ETag)
	}

	// Second restart with v4 file must not rewrite unchanged file.
	past := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(statePath, past, past); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewService(Config{
		StatePath:     statePath,
		Subscriptions: []string{sub1, sub2},
		MaxEntries:    100,
		MaxFileBytes:  1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"alpha.i2p": destA, "beta.i2p": destB, "shared.i2p": destShared} {
		got, resErr := restarted.ResolveDestination(context.Background(), name)
		if resErr != nil || got != want {
			t.Fatalf("v4 restart ResolveDestination(%q) = (%q, %v), want %q", name, got, resErr, want)
		}
	}
	stat, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !stat.ModTime().Equal(past) {
		t.Fatalf("clean v4 restart rewrote file: mtime=%v want=%v", stat.ModTime(), past)
	}

	// Reordering subscriptions must preserve URL-based ownership rather than numeric index.
	reordered, err := NewService(Config{
		StatePath:     statePath,
		Subscriptions: []string{sub2, sub1},
		MaxEntries:    100,
		MaxFileBytes:  1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, resErr := reordered.ResolveDestination(context.Background(), "alpha.i2p"); resErr != nil || got != destA {
		t.Fatalf("reordered alpha.i2p = (%q, %v)", got, resErr)
	}

	// Removing sub1 must drop sub1-owned alpha.i2p while keeping sub2-owned beta.i2p.
	sub2Only, err := NewService(Config{
		StatePath:     statePath,
		Subscriptions: []string{sub2},
		MaxEntries:    100,
		MaxFileBytes:  1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, resErr := sub2Only.ResolveDestination(context.Background(), "alpha.i2p"); !errors.Is(resErr, ErrNotFound) {
		t.Fatalf("removed owner entry alpha.i2p resolved: %v", resErr)
	}
	if got, resErr := sub2Only.ResolveDestination(context.Background(), "beta.i2p"); resErr != nil || got != destB {
		t.Fatalf("retained owner entry beta.i2p = (%q, %v)", got, resErr)
	}
}

func TestPersistedStateV1AndV2BackwardCompatibility(t *testing.T) {
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			dest := newDestinationString(t)
			sub := "https://legacy.example/hosts.txt"
			statePath := filepath.Join(t.TempDir(), "addressbook.json")
			raw, err := json.Marshal(persistedStateLegacy{
				Version: version,
				Entries: map[string]string{"legacy.i2p": dest},
				Sources: map[string]map[string]string{sub: {"legacy.i2p": dest}},
				ETag:    map[string]string{sub: "legacy-tag"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(statePath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			service, err := NewService(Config{
				StatePath:     statePath,
				Subscriptions: []string{sub},
				MaxEntries:    100,
				MaxFileBytes:  1 << 20,
			})
			if err != nil {
				t.Fatal(err)
			}
			if got, resErr := service.ResolveDestination(context.Background(), "legacy.i2p"); resErr != nil || got != dest {
				t.Fatalf("v%d ResolveDestination = (%q, %v)", version, got, resErr)
			}
			loaded, err := loadState(statePath, 1<<20, 100)
			if err != nil {
				t.Fatalf("load upgraded state: %v", err)
			}
			if loaded.Version != persistedStateVersion {
				t.Fatalf("upgraded version = %d, want %d", loaded.Version, persistedStateVersion)
			}
		})
	}
}

func TestPersistedStateV4ValidationRejectsCorruptIndices(t *testing.T) {
	validDest := newDestinationString(t)
	validSub := "https://valid.example/hosts.txt"

	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "dest_id_out_of_range_in_entries",
			raw:  fmt.Sprintf(`{"version":4,"destinations":[%q],"entries":{"a.i2p":1}}`, validDest),
		},
		{
			name: "dest_id_high_bit_uint32_in_entries",
			raw:  fmt.Sprintf(`{"version":4,"destinations":[%q],"entries":{"a.i2p":2147483648}}`, validDest),
		},
		{
			name: "dest_id_out_of_range_in_sources",
			raw:  fmt.Sprintf(`{"version":4,"destinations":[%q],"sources":{%q:{"a.i2p":2}}}`, validDest, validSub),
		},
		{
			name: "dest_id_high_bit_uint32_in_sources",
			raw:  fmt.Sprintf(`{"version":4,"destinations":[%q],"sources":{%q:{"a.i2p":2147483648}}}`, validDest, validSub),
		},
		{
			name: "owner_idx_out_of_range",
			raw:  fmt.Sprintf(`{"version":4,"destinations":[%q],"owner_urls":[%q],"entries":{"a.i2p":0},"owners":{"a.i2p":1}}`, validDest, validSub),
		},
		{
			name: "owner_idx_high_bit_uint8_out_of_range",
			raw:  fmt.Sprintf(`{"version":4,"destinations":[%q],"owner_urls":[%q],"entries":{"a.i2p":0},"owners":{"a.i2p":255}}`, validDest, validSub),
		},
		{
			name: "invalid_owner_url",
			raw:  fmt.Sprintf(`{"version":4,"destinations":[%q],"owner_urls":["http://insecure.example/hosts.txt"],"entries":{"a.i2p":0},"owners":{"a.i2p":0}}`, validDest),
		},
		{
			name: "invalid_destination",
			raw:  `{"version":4,"destinations":["not-a-destination"],"entries":{"a.i2p":0}}`,
		},
		{
			name: "unnormalized_entry_name",
			raw:  fmt.Sprintf(`{"version":4,"destinations":[%q],"entries":{"UPPER.i2p":0}}`, validDest),
		},
		{
			name: "unsupported_future_version",
			raw:  `{"version":5}`,
		},
		{
			name: "zero_version",
			raw:  `{"version":0}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadState(path, 1<<20, 100); !errors.Is(err, ErrConfig) {
				t.Fatalf("loadState(%s) err = %v, want ErrConfig", tc.name, err)
			}
		})
	}
}

func TestPersistedStateV4DiskSizeShrinkage(t *testing.T) {
	const numHosts = 10_000
	dests := generateUniqueDestinations(t, numHosts)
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

	v4Entries := make(map[string]uint32, numHosts)
	v4Owners := make(map[string]uint8, numHosts)
	v4Src1 := make(map[string]uint32, 8000)
	v4Src2 := make(map[string]uint32, 8000)

	for i := range 8000 {
		legacySrc1[names[i]] = dests[i]
		legacyEntries[names[i]] = dests[i]
		legacyOwners[names[i]] = sub1

		v4Src1[names[i]] = uint32(i)
		v4Entries[names[i]] = uint32(i)
		v4Owners[names[i]] = 0
	}
	for i := 2000; i < numHosts; i++ {
		legacySrc2[names[i]] = dests[i]
		v4Src2[names[i]] = uint32(i)
		if _, ok := legacyEntries[names[i]]; !ok {
			legacyEntries[names[i]] = dests[i]
			legacyOwners[names[i]] = sub2
			v4Entries[names[i]] = uint32(i)
			v4Owners[names[i]] = 1
		}
	}

	v3Bytes, err := json.Marshal(persistedStateLegacy{
		Version: 3,
		Entries: legacyEntries,
		Owners:  legacyOwners,
		Sources: map[string]map[string]string{sub1: legacySrc1, sub2: legacySrc2},
	})
	if err != nil {
		t.Fatal(err)
	}
	v4Bytes, err := marshalPersistedState(persistedState{
		Version:      persistedStateVersion,
		Destinations: dests,
		OwnerURLs:    []string{sub1, sub2},
		Entries:      v4Entries,
		Owners:       v4Owners,
		Sources:      map[string]map[string]uint32{sub1: v4Src1, sub2: v4Src2},
	})
	if err != nil {
		t.Fatal(err)
	}
	const defaultMaxFileBytes = 8 << 20
	if len(v3Bytes) <= defaultMaxFileBytes {
		t.Fatalf("expected v3 fixture to exceed 8 MiB, got %d bytes", len(v3Bytes))
	}
	if len(v4Bytes) >= defaultMaxFileBytes {
		t.Fatalf("v4 size = %d bytes, want < %d bytes (8 MiB)", len(v4Bytes), defaultMaxFileBytes)
	}
	if len(v3Bytes)/len(v4Bytes) < 2 {
		t.Fatalf("expected >= 2x disk shrinkage: v3=%d v4=%d", len(v3Bytes), len(v4Bytes))
	}
}

type countingZeroReader struct {
	payload []byte
	pos     int
	read    int64
}

func (r *countingZeroReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := 0
	for n < len(p) {
		copied := copy(p[n:], r.payload[r.pos:])
		n += copied
		r.pos = (r.pos + copied) % len(r.payload)
	}
	r.read += int64(n)
	return n, nil
}

func TestStreamingParseHostLinesLimitsAndErrors(t *testing.T) {
	dest1 := newDestinationString(t)
	dest2 := newDestinationString(t)
	line1 := "one.i2p=" + dest1 + "\n"
	line2 := "two.i2p=" + dest2 + "\n"

	// Exact maxBytes succeeds.
	if parsed, err := parseSubscriptionHosts(strings.NewReader(line1), int64(len(line1)), 10); err != nil || parsed.len() != 1 {
		t.Fatalf("exact maxBytes = (%d, %v), want (1, nil)", parsed.len(), err)
	}

	// maxBytes+1 fails with ErrConfig.
	if _, err := parseSubscriptionHosts(strings.NewReader(line1), int64(len(line1)-1), 10); !errors.Is(err, ErrConfig) {
		t.Fatalf("oversized subscription err = %v, want ErrConfig", err)
	}

	// Oversized infinite stream stops at maxBytes+1 without buffering the world.
	const limit int64 = 128 << 10
	infinite := &countingZeroReader{payload: []byte(line1)}
	if _, err := parseSubscriptionHosts(infinite, limit, 100_000); !errors.Is(err, ErrConfig) {
		t.Fatalf("infinite stream err = %v, want ErrConfig", err)
	}
	if infinite.read > limit+1 {
		t.Fatalf("streaming parser read %d bytes, want <= %d", infinite.read, limit+1)
	}

	// MaxEntries enforced strictly, while trailing duplicates in skipInvalid mode are skipped.
	body := line1 + "one.i2p=" + dest2 + "\n"
	if parsed, err := parseSubscriptionHosts(strings.NewReader(body), 1<<20, 1); err != nil || parsed.len() != 1 {
		t.Fatalf("duplicate after maxEntries in skipInvalid = (%d, %v), want (1, nil)", parsed.len(), err)
	}
	if _, err := parseSubscriptionHosts(strings.NewReader(line1+line2), 1<<20, 1); !errors.Is(err, ErrConfig) {
		t.Fatalf("exceeding maxEntries err = %v, want ErrConfig", err)
	}

	// Strict mode rejects duplicates.
	if _, err := parseHosts(strings.NewReader(body), 1<<20, 10); !errors.Is(err, ErrName) {
		t.Fatalf("strict duplicate err = %v, want ErrName", err)
	}

	// Chunked reads (1 byte at a time) + CRLF + no trailing newline + comments.
	chunkedInput := "# comment\r\n  ONE.I2P.ALT = " + dest1 + " \r\n\r\ntwo.i2p=" + dest2
	parsed, err := parseSubscriptionHosts(iotest.OneByteReader(strings.NewReader(chunkedInput)), 1<<20, 10)
	if err != nil || parsed.len() != 2 {
		t.Fatalf("chunked parse = (%d, %v), want (2, nil)", parsed.len(), err)
	}
	if parsed.name(0) != "one.i2p" || string(parsed.destBytes(parsed.entries[0].destID)) != dest1 {
		t.Fatalf("chunked entry 0 mismatch: %q", parsed.name(0))
	}
	if parsed.name(1) != "two.i2p" || string(parsed.destBytes(parsed.entries[1].destID)) != dest2 {
		t.Fatalf("chunked entry 1 mismatch: %q", parsed.name(1))
	}

	// Underlying read error propagates cleanly.
	readBoom := errors.New("boom")
	if _, err := parseSubscriptionHosts(iotest.ErrReader(readBoom), 1<<20, 10); !errors.Is(err, readBoom) {
		t.Fatalf("read error = %v, want %v", err, readBoom)
	}
}

func TestParseHostLinesSkipsOversizedLineAndRejectsOversizedBase64(t *testing.T) {
	dest1 := newDestinationString(t)
	dest2 := newDestinationString(t)
	oversizedLine := "bad.i2p=" + strings.Repeat("A", (1<<20)+1024) + "\n"
	feed := "first.i2p=" + dest1 + "\n" + oversizedLine + "second.i2p=" + dest2 + "\n"

	// Subscription feed skips the >1 MiB malformed line and parses subsequent valid entries.
	parsed, err := parseSubscriptionHosts(strings.NewReader(feed), 4<<20, 10)
	if err != nil {
		t.Fatalf("parseSubscriptionHosts with >1 MiB line failed: %v", err)
	}
	if parsed.len() != 2 {
		t.Fatalf("parsed.len() = %d, want 2", parsed.len())
	}
	if parsed.name(0) != "first.i2p" || string(parsed.destBytes(parsed.entries[0].destID)) != dest1 {
		t.Fatalf("entry 0 = (%q, len=%d), want first.i2p", parsed.name(0), len(parsed.destBytes(parsed.entries[0].destID)))
	}
	if parsed.name(1) != "second.i2p" || string(parsed.destBytes(parsed.entries[1].destID)) != dest2 {
		t.Fatalf("entry 1 = (%q, len=%d), want second.i2p", parsed.name(1), len(parsed.destBytes(parsed.entries[1].destID)))
	}

	// Trailing oversized line without newline is also skipped cleanly in subscription mode.
	trailingFeed := "first.i2p=" + dest1 + "\n" + strings.TrimSuffix(oversizedLine, "\n")
	parsed, err = parseSubscriptionHosts(strings.NewReader(trailingFeed), 4<<20, 10)
	if err != nil || parsed.len() != 1 || parsed.name(0) != "first.i2p" {
		t.Fatalf("trailing oversized line = (%d, %v), want (1, nil)", parsed.len(), err)
	}

	// Strict local hosts mode rejects an oversized line with ErrName.
	if _, err = parseHosts(strings.NewReader(feed), 4<<20, 10); !errors.Is(err, ErrName) {
		t.Fatalf("strict oversized line err = %v, want ErrName", err)
	}

	// Oversized line that exceeds total maxBytes returns ErrConfig even when skipInvalid is true.
	if _, err = parseSubscriptionHosts(strings.NewReader(feed), 512<<10, 10); !errors.Is(err, ErrConfig) {
		t.Fatalf("oversized line exceeding maxBytes err = %v, want ErrConfig", err)
	}

	// Oversized base64 destination is rejected before allocating decode/encode buffers.
	var validator destValidator
	defer validator.release()
	oversizedDest := bytes.Repeat([]byte("A"), maxEncodedIdentityBytes+4)
	if validator.validateBase64(oversizedDest) {
		t.Fatal("validateBase64 accepted destination exceeding maxEncodedIdentityBytes")
	}
	if validator.decodeBuf != nil || validator.encodeBuf != nil {
		t.Fatalf("validateBase64 allocated buffers before length check: decode=%d encode=%d", cap(validator.decodeBuf), cap(validator.encodeBuf))
	}
	if validator.isCanonicalString(string(oversizedDest)) {
		t.Fatal("isCanonicalString accepted destination exceeding maxEncodedIdentityBytes")
	}
	if validator.inBuf != nil || validator.decodeBuf != nil {
		t.Fatalf("isCanonicalString allocated buffers before length check: in=%d decode=%d", cap(validator.inBuf), cap(validator.decodeBuf))
	}
}

func TestRefresh304ShortCircuitSkipsRewriteAndPublish(t *testing.T) {
	dest1 := newDestinationString(t)
	dest2 := newDestinationString(t)
	sub1 := "https://feed1.example/hosts.txt"
	sub2 := "https://feed2.example/hosts.txt"
	var phase atomic.Int32

	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch phase.Load() {
		case 0:
			header := make(http.Header)
			if request.URL.Host == "feed1.example" {
				header.Set("ETag", "e1")
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader("one.i2p=" + dest1 + "\n")), Request: request}, nil
			}
			header.Set("ETag", "e2")
			return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader("two.i2p=" + dest2 + "\n")), Request: request}, nil
		case 1:
			return &http.Response{StatusCode: http.StatusNotModified, Header: make(http.Header), Body: http.NoBody, Request: request}, nil
		default:
			if request.URL.Host == "feed1.example" {
				return &http.Response{StatusCode: http.StatusNotModified, Header: make(http.Header), Body: http.NoBody, Request: request}, nil
			}
			return &http.Response{StatusCode: http.StatusInternalServerError, Header: make(http.Header), Body: http.NoBody, Request: request}, nil
		}
	})}

	statePath := filepath.Join(t.TempDir(), "state.json")
	service, err := NewService(Config{
		StatePath:        statePath,
		Subscriptions:    []string{sub1, sub2},
		HTTPClient:       client,
		RequestTimeout:   time.Second,
		MaxEntries:       100,
		MaxFileBytes:     1 << 20,
		MaxResponseBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.refresh(context.Background()); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}

	past := time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(statePath, past, past); err != nil {
		t.Fatal(err)
	}
	snapBefore := service.current.Load()

	// Phase 1: all subscriptions return 304 -> skip saveState and publish.
	phase.Store(1)
	if err := service.refresh(context.Background()); err != nil {
		t.Fatalf("all-304 refresh: %v", err)
	}
	if service.current.Load() != snapBefore {
		t.Fatal("all-304 refresh replaced immutable snapshot")
	}
	stat, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !stat.ModTime().Equal(past) {
		t.Fatalf("all-304 refresh rewrote state file: mtime=%v want=%v", stat.ModTime(), past)
	}

	// Phase 2: one 304 + one 500 -> zero delta, still skip saveState and publish, return error.
	phase.Store(2)
	if err := service.refresh(context.Background()); err == nil {
		t.Fatal("304+500 refresh succeeded, want error")
	}
	if service.current.Load() != snapBefore {
		t.Fatal("304+500 refresh replaced immutable snapshot")
	}
	stat, err = os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !stat.ModTime().Equal(past) {
		t.Fatalf("304+500 refresh rewrote state file: mtime=%v want=%v", stat.ModTime(), past)
	}
}

func TestResolveDestinationZeroAllocsAndPrivateHostIsolation(t *testing.T) {
	privateDest := newDestinationString(t)
	remoteDest := newDestinationString(t)
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "privatehosts.txt")
	statePath := filepath.Join(dir, "state.json")

	// Include a 60-char non-b32 .i2p name to verify b32 fast-path does not hijack ordinary hostnames.
	sixtyCharName := strings.Repeat("a", 56) + ".i2p"
	if len(sixtyCharName) != b32HostLen {
		t.Fatalf("sixtyCharName len = %d, want %d", len(sixtyCharName), b32HostLen)
	}
	if err := os.WriteFile(privatePath, []byte("secret.i2p="+privateDest+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	feedBody := "public.i2p=" + remoteDest + "\n" + sixtyCharName + "=" + remoteDest + "\n"
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(feedBody)),
			Request:    request,
		}, nil
	})}
	service, err := NewService(Config{
		PrivateHostsPath: privatePath,
		StatePath:        statePath,
		Subscriptions:    []string{"https://feed.example/hosts.txt"},
		HTTPClient:       client,
		RequestTimeout:   time.Second,
		MaxEntries:       100,
		MaxFileBytes:     1 << 20,
		MaxResponseBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Private destination must never leak into persisted remote addressbook.json.
	persistedBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(persistedBytes, []byte(privateDest)) {
		t.Fatal("privatehosts.txt destination leaked into addressbook.json")
	}

	ctx := context.Background()
	for _, query := range []string{"public.i2p", "PUBLIC.I2P.ALT", "  public.i2p  ", sixtyCharName} {
		got, resErr := service.ResolveDestination(ctx, query)
		if resErr != nil || got != remoteDest {
			t.Fatalf("ResolveDestination(%q) = (%q, %v)", query, got, resErr)
		}
	}
	if got, resErr := service.ResolveDestination(ctx, remoteDest); resErr != nil || got != remoteDest {
		t.Fatalf("ResolveDestination(raw base64) = (%q, %v)", got, resErr)
	}
	if _, resErr := service.ResolveDestination(ctx, strings.Repeat("!", minCanonicalBase64Len)); !errors.Is(resErr, ErrName) {
		t.Fatalf("ResolveDestination(invalid long) = %v, want ErrName", resErr)
	}
	upperB32 := "SHX5VQSW7USDAUNYZR2QMES2FQ37OUMYBPUDRD4JJJ4E4VK4UUSA.B32.I2P"
	if got, resErr := service.ResolveDestination(ctx, upperB32); resErr != nil || got != strings.ToLower(upperB32) {
		t.Fatalf("ResolveDestination(upper b32) = (%q, %v)", got, resErr)
	}

	// Verify 0 allocations on cache hits and lowercase .b32.i2p.
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"lowercase_i2p", "public.i2p"},
		{"uppercase_alt_i2p", "PUBLIC.I2P.ALT"},
		{"padded_i2p", "  public.i2p  "},
		{"lowercase_b32", "shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p"},
	} {
		allocs := testing.AllocsPerRun(200, func() {
			got, resErr := service.ResolveDestination(ctx, tc.input)
			if resErr != nil || got == "" {
				t.Fatalf("ResolveDestination(%q) = (%q, %v)", tc.input, got, resErr)
			}
		})
		if allocs != 0 {
			t.Fatalf("ResolveDestination(%s) allocs = %.1f, want 0", tc.name, allocs)
		}
	}
}

func TestNormalizeNameParityWithSlowPath(t *testing.T) {
	inputs := []string{
		"",
		"   ",
		".i2p",
		"a.i2p",
		"A.I2P",
		"  A.I2P.ALT  ",
		"sub.domain.i2p",
		"SUB.DOMAIN.I2P.ALT",
		"xn--bcher-kva.i2p",
		"XN--BCHER-KVA.I2P.ALT",
		"a--b.i2p",
		"xn--a--b.i2p",
		"xn--.i2p",
		"-a.i2p",
		"a-.i2p",
		"a..b.i2p",
		"..i2p",
		"a.-b.i2p",
		"a-.b.i2p",
		"bad name.i2p",
		"bad_name.i2p",
		"example.com",
		strings.Repeat("a", 63) + ".i2p",
		strings.Repeat("a", 64) + ".i2p",
		strings.Repeat("a", 63) + ".i2p.alt",
		strings.Repeat("a", 64) + ".i2p.alt",
		"\u00A0reg.i2p\u00A0",
		"\u212A.i2p",
		strings.Repeat("\u212A", 63) + ".i2p",
	}

	for _, in := range inputs {
		got, gotErr := normalizeName(in)
		var slowBuf [maxNameLen]byte
		slowLen, _, slowErr := normalizeNameSlowInto(in, &slowBuf)
		want := ""
		if slowErr == nil {
			want = string(slowBuf[:slowLen])
		}
		if (gotErr != nil) != (slowErr != nil) || got != want {
			t.Fatalf("normalizeName(%q) = (%q, %v), slow = (%q, %v)", in, got, gotErr, want, slowErr)
		}
		var byteBuf [maxNameLen]byte
		byteLen, byteErr := normalizeNameBytesInto([]byte(in), &byteBuf)
		byteGot := ""
		if byteErr == nil {
			byteGot = string(byteBuf[:byteLen])
		}
		if (byteErr != nil) != (slowErr != nil) || byteGot != want {
			t.Fatalf("normalizeNameBytesInto(%q) = (%q, %v), slow = (%q, %v)", in, byteGot, byteErr, want, slowErr)
		}
	}
}
