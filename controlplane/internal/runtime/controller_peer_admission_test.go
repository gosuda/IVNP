package noderuntime

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/controlplane/internal/router"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/state"
)

type serializedAdmissionTransport struct {
	firstEntered  chan struct{}
	secondEntered chan struct{}
	releaseFirst  chan struct{}
	seen          atomic.Uint32
	mu            sync.Mutex
	calls         []dataplane.RouterPeerAdmissionFunc
}

func (t *serializedAdmissionTransport) Start(context.Context, dataplane.RouterTransportBindings) error {
	return nil
}

func (t *serializedAdmissionTransport) Close() error { return nil }
func (t *serializedAdmissionTransport) Wait() error  { return nil }
func (t *serializedAdmissionTransport) Send(context.Context, foundation.Hash, foundation.I2NPMessage) error {
	return nil
}
func (t *serializedAdmissionTransport) Status() dataplane.RouterTransportStatus {
	return dataplane.RouterTransportStatus{}
}

func (t *serializedAdmissionTransport) SetPeerAdmission(fn dataplane.RouterPeerAdmissionFunc) {
	switch t.seen.Add(1) {
	case 1:
		close(t.firstEntered)
		<-t.releaseFirst
	case 2:
		close(t.secondEntered)
	}
	t.mu.Lock()
	t.calls = append(t.calls, fn)
	t.mu.Unlock()
}

func (t *serializedAdmissionTransport) lastCall() dataplane.RouterPeerAdmissionFunc {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls[len(t.calls)-1]
}

func TestControllerUpdatePeerAdmissionSerializesTransportPropagation(t *testing.T) {
	transport := &serializedAdmissionTransport{
		firstEntered:  make(chan struct{}),
		secondEntered: make(chan struct{}),
		releaseFirst:  make(chan struct{}),
	}
	d := &Controller{started: true, transport: transport}
	var firstCalls, secondCalls atomic.Int32
	first := dataplane.RouterPeerAdmissionFunc(func(context.Context, dataplane.RouterPeerAdmission) error {
		firstCalls.Add(1)
		return nil
	})
	second := dataplane.RouterPeerAdmissionFunc(func(context.Context, dataplane.RouterPeerAdmission) error {
		secondCalls.Add(1)
		return nil
	})
	firstDone := make(chan error, 1)
	secondDone := make(chan error, 1)

	go func() { firstDone <- d.UpdatePeerAdmission(first) }()
	<-transport.firstEntered
	go func() { secondDone <- d.UpdatePeerAdmission(second) }()
	for range 1000 {
		select {
		case <-transport.secondEntered:
			t.Fatal("second transport update entered before the first finished")
		default:
			runtime.Gosched()
		}
	}
	close(transport.releaseFirst)
	select {
	case <-transport.secondEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("second transport update did not enter after the first finished")
	}
	if err := <-firstDone; err != nil {
		t.Fatalf("first update: %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second update: %v", err)
	}
	if err := transport.lastCall()(context.Background(), dataplane.RouterPeerAdmission{}); err != nil {
		t.Fatalf("invoke final transport admission: %v", err)
	}
	if firstCalls.Load() != 0 || secondCalls.Load() != 1 {
		t.Fatalf("final transport admission calls = (%d, %d), want (0, 1)", firstCalls.Load(), secondCalls.Load())
	}
	d.mu.Lock()
	admitPeer := d.admitPeer
	d.mu.Unlock()
	if err := admitPeer(context.Background(), dataplane.RouterPeerAdmission{}); err != nil {
		t.Fatalf("invoke final controller admission: %v", err)
	}
	if firstCalls.Load() != 0 || secondCalls.Load() != 2 {
		t.Fatalf("final controller admission calls = (%d, %d), want (0, 2)", firstCalls.Load(), secondCalls.Load())
	}
}

func signedAdmissionRouterInfo(t *testing.T, netID uint32) []byte {
	t.Helper()
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := router.NewLocalRouterInfo(router.LocalRouterInfoConfig{NetworkID: netID, Local: local, RouterVersion: "admission-test"})
	if err != nil {
		t.Fatal(err)
	}
	pk := foundation.EncodeI2PBase64(make([]byte, 32))
	addresses := []router.PublishedAddress{
		{Transport: "VQUIC", Cost: 3, Options: []router.MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "pk", Value: pk},
			{Key: "port", Value: "14443"},
			{Key: "v", Value: "2"},
		}},
		{Transport: "NTCP2", Cost: 5, Options: []router.MappingOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "i", Value: foundation.EncodeI2PBase64(make([]byte, 16))},
			{Key: "port", Value: "12345"},
			{Key: "s", Value: pk},
			{Key: "v", Value: "2"},
		}},
	}
	if err = owner.ReplaceAddresses(addresses); err != nil {
		t.Fatal(err)
	}
	owner.SetReachability(router.ReachabilityReachable)
	if err = owner.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), owner.Snapshot().Bytes()...)
}

func TestImportRouterInfoAdmitsAnyEnabledTransport(t *testing.T) {
	const netID = 77
	cfg := daemonTestConfig(t)
	cfg.Network.ID = netID
	cfg.Network.Profile = state.ConfigurationNetworkProfileDirect
	cfg.NTCP2.Enabled = true
	cfg.SSU2.Enabled = false
	cfg.VTLS.Enabled = false
	cfg.VQUIC.Enabled = true
	d := &Controller{
		started:  true,
		database: netdb.NewDatabase(foundation.Hash{}, 4),
		config:   cfg,
		clock:    dataplane.RouterWallClock{},
	}
	denyVQUIC := errors.New("vquic denied")
	var seen []dataplane.RouterPeerTransport
	d.admitPeer = func(_ context.Context, req dataplane.RouterPeerAdmission) error {
		seen = append(seen, req.Transport)
		if req.Transport == dataplane.RouterPeerTransportNTCP2 {
			return nil
		}
		return denyVQUIC
	}

	if _, err := d.ImportRouterInfo(context.Background(), signedAdmissionRouterInfo(t, netID)); err != nil {
		t.Fatalf("ImportRouterInfo with NTCP2 admitted: %v", err)
	}
	if len(seen) != 2 || seen[0] != dataplane.RouterPeerTransportVQUIC || seen[1] != dataplane.RouterPeerTransportNTCP2 {
		t.Fatalf("admission transports = %v, want [VQUIC NTCP2]", seen)
	}
}
