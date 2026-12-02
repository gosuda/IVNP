//go:build !race

package addressbook

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAddressBookZeroAllocGuard(t *testing.T) {
	const numHosts = 512
	dests := generateUniqueDestinations(t, numHosts)
	names := make([]string, numHosts)
	for i := range numHosts {
		names[i] = fmt.Sprintf("service-%04d.i2p", i)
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
		MaxEntries:       10_000,
		MaxFileBytes:     4 << 20,
		MaxResponseBytes: 4 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	lower := names[numHosts/2]
	upperAlt := strings.ToUpper(lower) + ".ALT"
	b32 := "shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p"

	t.Run("LowercaseHit", func(t *testing.T) {
		allocs := testing.AllocsPerRun(100, func() {
			got, rErr := service.ResolveDestination(ctx, lower)
			if rErr != nil || len(got) == 0 {
				t.Fatalf("ResolveDestination(%q) = %q, %v", lower, got, rErr)
			}
		})
		if allocs != 0 {
			t.Fatalf("ResolveDestination(lowercase) allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("UppercaseAltHit", func(t *testing.T) {
		allocs := testing.AllocsPerRun(100, func() {
			got, rErr := service.ResolveDestination(ctx, upperAlt)
			if rErr != nil || len(got) == 0 {
				t.Fatalf("ResolveDestination(%q) = %q, %v", upperAlt, got, rErr)
			}
		})
		if allocs != 0 {
			t.Fatalf("ResolveDestination(uppercase .ALT) allocs/run = %.2f, want 0", allocs)
		}
	})

	t.Run("B32Passthrough", func(t *testing.T) {
		allocs := testing.AllocsPerRun(100, func() {
			got, rErr := service.ResolveDestination(ctx, b32)
			if rErr != nil || got != b32 {
				t.Fatalf("ResolveDestination(%q) = %q, %v", b32, got, rErr)
			}
		})
		if allocs != 0 {
			t.Fatalf("ResolveDestination(b32) allocs/run = %.2f, want 0", allocs)
		}
	})
}
