package netdb

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"gosuda.org/ivnp/foundation"
)

func TestExplorationTargetStaysInSelectedBucket(t *testing.T) {
	var local foundation.Hash
	for _, bucket := range []int{0, 7, 8, BucketCount - 1} {
		target, err := explorationTarget(local, bucket, bytes.NewReader(bytes.Repeat([]byte{0xff}, foundation.HashLength)))
		if err != nil {
			t.Fatal(err)
		}
		if got := distanceBucket(local, target); got != bucket {
			t.Fatalf("bucket %d target distance = %d", bucket, got)
		}
		for bit := range bucket {
			byteIndex, mask := bit/8, byte(1<<(7-bit%8))
			if target[byteIndex]&mask != local[byteIndex]&mask {
				t.Fatalf("bucket %d changed prefix bit %d", bucket, bit)
			}
		}
	}
}

func TestExplorerFillsConfiguredWindowInOneMaintenancePass(t *testing.T) {
	for _, test := range []struct {
		name       string
		aggressive bool
		want       int
	}{
		{name: "steady", want: explorerSteadyMaxInflight},
		{name: "bootstrap", aggressive: true, want: explorerBootstrapMaxInflight},
	} {
		t.Run(test.name, func(t *testing.T) {
			database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
			addRequestTestFloodfill(database, requestTestHash(0x80))
			sender := new(requestTestSender)
			now := uint64(100)
			requests, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(0x81), tunnel: 7, viaTunnel: true}, RequestManagerConfig{
				Capacity: 16, MaxCandidates: 1, TimeoutMillis: 1000, Now: func() uint64 { return now },
				Rand: bytes.NewReader(bytes.Repeat([]byte{1}, 128)),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer requests.Close()
			explorer, err := NewExplorer(ExplorerConfig{
				Table: database.Routers(), Requests: requests, Now: func() uint64 { return now },
				Rand:       bytes.NewReader(bytes.Repeat([]byte{2}, explorerBootstrapMaxInflight*foundation.HashLength)),
				Aggressive: func() bool { return test.aggressive },
			})
			if err != nil {
				t.Fatal(err)
			}
			if err = explorer.Maintain(context.Background()); err != nil {
				t.Fatal(err)
			}
			if explorer.Inflight() != test.want {
				t.Fatalf("inflight = %d, want %d", explorer.Inflight(), test.want)
			}
			requests.active.Wait()
			if sent := len(sender.snapshot()); sent != test.want {
				t.Fatalf("exploration lookups sent = %d, want %d", sent, test.want)
			}
		})
	}
}

func TestExplorerDoesNotBackoffBucketOnNoFloodfill(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	sender := new(requestTestSender)
	now := uint64(100)
	requests, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(0x81), tunnel: 7, viaTunnel: true}, RequestManagerConfig{
		Capacity: 16, MaxCandidates: 1, TimeoutMillis: 1000, Now: func() uint64 { return now },
		Rand: bytes.NewReader(bytes.Repeat([]byte{1}, 128)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer requests.Close()
	explorer, err := NewExplorer(ExplorerConfig{
		Table: database.Routers(), Requests: requests, Now: func() uint64 { return now },
		Rand: bytes.NewReader(bytes.Repeat([]byte{2}, 2*explorerBootstrapMaxInflight*foundation.HashLength)),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Empty NetDB: Maintain returns nil without deferring bucket 0.
	if err = explorer.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if explorer.failures[0] != 0 || explorer.nextAt[0] != 0 || explorer.cursor != 0 {
		t.Fatalf("empty-table Maintain penalized bucket 0: failures=%d nextAt=%d cursor=%d", explorer.failures[0], explorer.nextAt[0], explorer.cursor)
	}
	// As soon as a floodfill arrives at the same timestamp, bucket 0 is explored immediately.
	addRequestTestFloodfill(database, requestTestHash(0x80))
	if err = explorer.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !explorer.hasPending(0) || explorer.Inflight() != explorerSteadyMaxInflight {
		t.Fatalf("bucket 0 not explored immediately after floodfill arrived: pending0=%v inflight=%d", explorer.hasPending(0), explorer.Inflight())
	}
}

func TestExplorerAppliesBackoffWhenFloodfillSendFails(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(0x80))
	sender := &requestTestSender{err: errors.New("transport dial failed")}
	now := uint64(100)
	requests, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(0x81), tunnel: 7, viaTunnel: true}, RequestManagerConfig{
		Capacity: 16, MaxCandidates: 1, TimeoutMillis: 1000, Now: func() uint64 { return now },
		Rand: bytes.NewReader(bytes.Repeat([]byte{1}, 128)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer requests.Close()
	explorer, err := NewExplorer(ExplorerConfig{
		Table: database.Routers(), Requests: requests, Now: func() uint64 { return now },
		Rand: bytes.NewReader(bytes.Repeat([]byte{2}, 2*explorerBootstrapMaxInflight*foundation.HashLength)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = explorer.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	requests.active.Wait()
	if err = explorer.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if explorer.failures[0] == 0 || explorer.nextAt[0] <= now {
		t.Fatalf("send failure did not apply backoff to bucket 0: failures=%d nextAt=%d now=%d", explorer.failures[0], explorer.nextAt[0], now)
	}
}

func TestExplorerQuiescesAfterDryCompletionsAndWakesOnInterval(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(0x80))
	sender := &requestTestSender{err: errors.New("no new peers")}
	now := uint64(1_000)
	requests, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(0x81), tunnel: 7, viaTunnel: true}, RequestManagerConfig{
		Capacity: 16, MaxCandidates: 1, TimeoutMillis: 1000, Now: func() uint64 { return now },
		Rand: bytes.NewReader(bytes.Repeat([]byte{1}, 256)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer requests.Close()
	explorer, err := NewExplorer(ExplorerConfig{
		Table: database.Routers(), Requests: requests, Now: func() uint64 { return now },
		Rand:              bytes.NewReader(bytes.Repeat([]byte{2}, 32*foundation.HashLength)),
		IdleRouterTarget:  1,
		IdleCheckInterval: 60_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Two full steady windows (8 dry completions) put explorer into quiescence.
	for range 2 {
		if err = explorer.Maintain(context.Background()); err != nil {
			t.Fatal(err)
		}
		requests.active.Wait()
	}
	if err = explorer.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	beforeQuiescent := len(sender.snapshot())
	now += 30_000
	if err = explorer.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	requests.active.Wait()
	if got := len(sender.snapshot()); got != beforeQuiescent {
		t.Fatalf("quiescent explorer sent %d lookups, want 0 new (total %d)", got-beforeQuiescent, beforeQuiescent)
	}
	// After IdleCheckInterval elapses, explorer wakes for another sweep.
	now += 31_000
	if err = explorer.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	requests.active.Wait()
	if got := len(sender.snapshot()); got <= beforeQuiescent {
		t.Fatalf("explorer did not wake after idle interval: total=%d before=%d", got, beforeQuiescent)
	}
}

func TestExplorerAlternatesRouterInfoLookupsUntilMinFloodfillTarget(t *testing.T) {
	database := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)
	addRequestTestFloodfill(database, requestTestHash(0x80))
	sender := new(requestTestSender)
	now := uint64(1_000)
	requests, err := NewRequestManager(database, sender, requestTestRoute{gateway: requestTestHash(0x81), tunnel: 7, viaTunnel: true}, RequestManagerConfig{
		Capacity: 16, MaxCandidates: 1, TimeoutMillis: 1000, Now: func() uint64 { return now },
		Rand: bytes.NewReader(bytes.Repeat([]byte{1}, 256)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer requests.Close()

	explorer, err := NewExplorer(ExplorerConfig{
		Table: database.Routers(), Requests: requests, Now: func() uint64 { return now },
		Rand:               bytes.NewReader(bytes.Repeat([]byte{3}, 32*foundation.HashLength)),
		MinFloodfillTarget: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = explorer.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	requests.active.Wait()
	sent := sender.snapshot()
	var riCount, expCount int
	for _, msg := range sent {
		parsed, parseErr := foundation.I2NPParseDatabaseLookup(msg.Payload)
		if parseErr != nil {
			t.Fatalf("parse lookup: %v", parseErr)
		}
		switch LookupType(parsed.LookupType()) {
		case RouterInfoLookup:
			riCount++
		case ExplorationLookup:
			expCount++
		}
	}
	if riCount == 0 || expCount == 0 {
		t.Fatalf("below MinFloodfillTarget: RouterInfoLookup=%d ExplorationLookup=%d, want both > 0", riCount, expCount)
	}

	// Once floodfill count meets MinFloodfillTarget, subsequent sweeps emit only ExplorationLookup.
	addRequestTestFloodfill(database, requestTestHash(0x82))
	addRequestTestFloodfill(database, requestTestHash(0x83))
	now += 2_000
	requests.Expire(now)
	before := len(sender.snapshot())
	if err = explorer.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	requests.active.Wait()
	after := sender.snapshot()[before:]
	if len(after) == 0 {
		t.Fatal("expected steady-state exploration lookups after reaching MinFloodfillTarget")
	}
	for _, msg := range after {
		parsed, parseErr := foundation.I2NPParseDatabaseLookup(msg.Payload)
		if parseErr != nil {
			t.Fatalf("parse steady lookup: %v", parseErr)
		}
		if LookupType(parsed.LookupType()) != ExplorationLookup {
			t.Fatalf("lookup type = %d after reaching MinFloodfillTarget, want ExplorationLookup (%d)", parsed.LookupType(), ExplorationLookup)
		}
	}
}
