package addressbook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMultiSubscription304PreservesPerSourceSnapshot(t *testing.T) {
	firstDestination := newDestinationString(t)
	secondDestination := newDestinationString(t)
	addedDestination := newDestinationString(t)
	var phase atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/first":
			if request.Header.Get("If-None-Match") == "first-v1" {
				writer.WriteHeader(http.StatusNotModified)
				return
			}
			writer.Header().Set("ETag", "first-v1")
			_, _ = fmt.Fprintf(writer, "first.i2p=%s\n", firstDestination)
		case "/second":
			if phase.Load() == 0 {
				writer.Header().Set("ETag", "second-v1")
				_, _ = fmt.Fprintf(writer, "second.i2p=%s\n", secondDestination)
				return
			}
			writer.Header().Set("ETag", "second-v2")
			_, _ = fmt.Fprintf(writer, "second.i2p=%s\nadded.i2p=%s\n", secondDestination, addedDestination)
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()
	service, err := NewService(Config{
		StatePath: filepath.Join(t.TempDir(), "state.json"), Subscriptions: []string{server.URL + "/first", server.URL + "/second"}, HTTPClient: server.Client(),
		RequestTimeout: time.Second, MaxEntries: 100, MaxFileBytes: 1 << 20, MaxResponseBytes: 1 << 20, MaxRedirects: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = service.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	phase.Store(1)
	if err = service.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, lookupErr := service.ResolveDestination(context.Background(), "first.i2p"); lookupErr != nil || got != firstDestination {
		t.Fatalf("304 source = %q, %v", got, lookupErr)
	}
	if got, lookupErr := service.ResolveDestination(context.Background(), "added.i2p"); lookupErr != nil || got != addedDestination {
		t.Fatalf("updated source = %q, %v", got, lookupErr)
	}
}

// +checklocksignore
func TestPersistedSourcesAreFilteredToCurrentHTTPSSubscriptions(t *testing.T) {
	currentDestination := newDestinationString(t)
	staleDestination := newDestinationString(t)
	statePath := filepath.Join(t.TempDir(), "state.json")
	current := "https://current.example/hosts.txt"
	removed := "https://removed.example/hosts.txt"
	persisted := persistedState{
		Destinations: []string{currentDestination, staleDestination},
		Entries:      map[string]uint32{"current.i2p": 0, "stale.i2p": 1},
		Sources: map[string]map[string]uint32{
			current: {"current.i2p": 0},
			removed: {"stale.i2p": 1},
		},
		ETag:     map[string]string{current: "current-tag", removed: "stale-tag"},
		Modified: map[string]string{removed: "yesterday"},
	}
	if err := saveState(statePath, persisted, 1<<20); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(Config{StatePath: statePath, Subscriptions: []string{current}, MaxEntries: 100, MaxFileBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if got, lookupErr := service.ResolveDestination(context.Background(), "current.i2p"); lookupErr != nil || got != currentDestination {
		t.Fatalf("current source = %q, %v", got, lookupErr)
	}
	if _, lookupErr := service.ResolveDestination(context.Background(), "stale.i2p"); !errors.Is(lookupErr, ErrNotFound) {
		t.Fatalf("removed source remained resolvable: %v", lookupErr)
	}
	if service.remote.presentSourceCount() != 1 || !service.remote.sources[0].present || service.remote.etag[0] != "current-tag" || service.remote.modified[0] != "" {
		t.Fatalf("filtered state = sources %#v etag %#v modified %#v", service.remote.sources, service.remote.etag, service.remote.modified)
	}
	readded, err := NewService(Config{StatePath: statePath, Subscriptions: []string{removed}, MaxEntries: 100, MaxFileBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if _, lookupErr := readded.ResolveDestination(context.Background(), "stale.i2p"); !errors.Is(lookupErr, ErrNotFound) {
		t.Fatalf("removed source snapshot resurrected when subscription was re-added: %v", lookupErr)
	}

	localOnly, err := NewService(Config{StatePath: statePath, MaxEntries: 100, MaxFileBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if _, lookupErr := localOnly.ResolveDestination(context.Background(), "current.i2p"); !errors.Is(lookupErr, ErrNotFound) {
		t.Fatalf("local-only service loaded remote state: %v", lookupErr)
	}
	if localOnly.remote.presentSourceCount() != 0 || len(localOnly.remote.entries) != 0 {
		t.Fatalf("local-only persisted remote = %#v %#v", localOnly.remote.sources, localOnly.remote.entries)
	}
}

// +checklocksignore
func TestPersistedNonHTTPSSourceIsNeverAuthoritative(t *testing.T) {
	destination := newDestinationString(t)
	statePath := filepath.Join(t.TempDir(), "state.json")
	insecure := "http://removed.example/hosts.txt"
	if err := saveState(statePath, persistedState{
		Destinations: []string{destination},
		Entries:      map[string]uint32{"stale.i2p": 0},
		Sources:      map[string]map[string]uint32{insecure: {"stale.i2p": 0}},
		ETag:         map[string]string{insecure: "stale-tag"},
	}, 1<<20); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(Config{
		StatePath:     statePath,
		Subscriptions: []string{"https://current.example/hosts.txt"},
		MaxEntries:    100,
		MaxFileBytes:  1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, lookupErr := service.ResolveDestination(context.Background(), "stale.i2p"); !errors.Is(lookupErr, ErrNotFound) {
		t.Fatalf("insecure persisted source remained resolvable: %v", lookupErr)
	}
	if service.remote.presentSourceCount() != 0 || len(service.remote.entries) != 0 || service.remote.etag[0] != "" {
		t.Fatalf("insecure persisted state loaded: sources=%#v remote=%#v etag=%#v", service.remote.sources, service.remote.entries, service.remote.etag)
	}
}

func TestSubscriptionKeepsFirstSeenBinding(t *testing.T) {
	legit, attacker, added := newDestinationString(t), newDestinationString(t), newDestinationString(t)
	feed := "https://feed.example/hosts.txt"
	var body atomic.Pointer[string]
	serve := func(value string) { body.Store(&value) }
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(*body.Load())), Request: request}, nil
	})}
	var logs bytes.Buffer
	statePath := filepath.Join(t.TempDir(), "state.json")
	config := Config{
		StatePath: statePath, Subscriptions: []string{feed}, HTTPClient: client, Logger: slog.New(slog.NewTextHandler(&logs, nil)),
		RequestTimeout: time.Second, MaxEntries: 100, MaxFileBytes: 1 << 20, MaxResponseBytes: 1 << 20,
	}
	service, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(service *Service, name, want, step string) {
		t.Helper()
		if got, lookupErr := service.ResolveDestination(context.Background(), name); lookupErr != nil || got != want {
			t.Fatalf("%s: %s resolved to the wrong destination (err %v)", step, name, lookupErr)
		}
	}
	refresh := func(step string) {
		t.Helper()
		if refreshErr := service.refresh(context.Background()); refreshErr != nil {
			t.Fatalf("%s: refresh: %v", step, refreshErr)
		}
	}

	serve("bank.i2p=" + legit + "\n")
	refresh("first fetch")
	resolve(service, "bank.i2p", legit, "first fetch")

	serve("bank.i2p=" + attacker + "\nadded.i2p=" + added + "\n")
	refresh("re-pointed fetch")
	resolve(service, "bank.i2p", legit, "re-pointed fetch")
	resolve(service, "added.i2p", added, "re-pointed fetch")
	if report := logs.String(); !strings.Contains(report, "conflicts=1") || !strings.Contains(report, "bank.i2p") {
		t.Fatalf("re-pointed fetch: conflict not logged: %q", report)
	}

	serve("added.i2p=" + added + "\n")
	refresh("omitted fetch")
	serve("bank.i2p=" + attacker + "\n")
	refresh("re-added fetch")
	resolve(service, "bank.i2p", legit, "re-added fetch")

	restarted, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	resolve(restarted, "bank.i2p", legit, "restart")

	config.Subscriptions = []string{"https://other.example/hosts.txt"}
	unsubscribed, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, lookupErr := unsubscribed.ResolveDestination(context.Background(), "bank.i2p"); !errors.Is(lookupErr, ErrNotFound) {
		t.Fatalf("binding outlived its subscription: %v", lookupErr)
	}
}

func TestCleanRestartSkipsRedundantStateRewrite(t *testing.T) {
	feed := "https://feed.example/hosts.txt"
	dest := newDestinationString(t)
	statePath := filepath.Join(t.TempDir(), "state.json")
	if err := saveState(statePath, persistedState{
		Destinations: []string{dest},
		OwnerURLs:    []string{feed},
		Entries:      map[string]uint32{"clean.i2p": 0},
		Owners:       map[string]uint8{"clean.i2p": 0},
		Sources:      map[string]map[string]uint32{feed: {"clean.i2p": 0}},
		ETag:         map[string]string{feed: "v1"},
	}, 1<<20); err != nil {
		t.Fatal(err)
	}
	past := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(statePath, past, past); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(Config{
		StatePath:     statePath,
		Subscriptions: []string{feed},
		MaxEntries:    100,
		MaxFileBytes:  1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, lookupErr := service.ResolveDestination(context.Background(), "clean.i2p"); lookupErr != nil || got != dest {
		t.Fatalf("ResolveDestination() = %q, %v", got, lookupErr)
	}
	stat, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !stat.ModTime().Equal(past) {
		t.Fatalf("clean restart rewrote unchanged state file: mtime=%v want=%v", stat.ModTime(), past)
	}
}
