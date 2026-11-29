package netdb

import (
	"context"
	"sync/atomic"
	"testing"

	"gosuda.org/ivnp/foundation"
)

type countingLeaseSetSender struct {
	calls atomic.Int32
}

func (s *countingLeaseSetSender) Send(_ context.Context, _ RouterRef, _ foundation.I2NPMessage) error {
	s.calls.Add(1)
	return nil
}

type staticInboundLeases struct {
	leases []foundation.NetworkDatabaseLease
}

func (s staticInboundLeases) CurrentInboundLeases(uint64) []foundation.NetworkDatabaseLease {
	return s.leases
}

func TestLeaseSetPublisherLocalOnlyStoresUnpublishedWithoutFloodfillSends(t *testing.T) {
	now := uint64(1_700_000_000_000)
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	ls2, err := NewLocalLeaseSet2(local)
	if err != nil {
		t.Fatal(err)
	}
	database := NewDatabase(foundation.Hash{1}, DefaultBucketCapacity)
	sender := new(countingLeaseSetSender)
	var confirmedCalls atomic.Int32
	leases := staticInboundLeases{leases: []foundation.NetworkDatabaseLease{{
		Gateway:  foundation.Hash{9},
		TunnelID: 42,
		EndDate:  now + 300_000,
	}}}
	publisher, err := NewLeaseSetPublisher(LeaseSetPublisherConfig{
		Local2:        ls2,
		Database:      database,
		InboundLeases: leases,
		Sender:        sender,
		Sign:          local.Sign,
		Now:           func() uint64 { return now },
		Random:        func() uint32 { return 1 },
		LocalOnly:     true,
		OnConfirmed:   func() { confirmedCalls.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewLeaseSetPublisher(LocalOnly): %v", err)
	}
	defer publisher.Close()

	if !publisher.LocalOnly() || publisher.Confirmed() || !publisher.NeedsInitialConfirmation() {
		t.Fatalf("initial LocalOnly state: localOnly=%v confirmed=%v needsInitial=%v",
			publisher.LocalOnly(), publisher.Confirmed(), publisher.NeedsInitialConfirmation())
	}

	sent, err := publisher.Maintain(context.Background())
	if err != nil {
		t.Fatalf("Maintain(LocalOnly): %v", err)
	}
	if sent != 0 || sender.calls.Load() != 0 {
		t.Fatalf("LocalOnly publisher sent %d (calls=%d) to floodfills, want 0", sent, sender.calls.Load())
	}
	if !publisher.Confirmed() || publisher.NeedsInitialConfirmation() || confirmedCalls.Load() != 1 {
		t.Fatalf("post-Maintain LocalOnly state: confirmed=%v needsInitial=%v onConfirmed=%d",
			publisher.Confirmed(), publisher.NeedsInitialConfirmation(), confirmedCalls.Load())
	}
	if _, _, ok := database.StoredLeaseSet(local.Hash()); !ok {
		t.Fatal("LocalOnly LeaseSet2 was not stored in local Database for SYN bundling")
	}
	if _, _, leaked := database.StoredPublishedLeaseSet(local.Hash(), now); leaked {
		t.Fatal("LocalOnly LeaseSet2 was marked published and leaked to floodfill lookups")
	}
}
