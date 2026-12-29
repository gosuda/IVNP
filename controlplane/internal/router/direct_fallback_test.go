package router

import (
	"bytes"
	"errors"
	"testing"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
)

func installConfirmedDirectRoute(t testing.TB, sender *StreamingTunnelSender, remote, gateway foundation.Hash, tunnelID uint32) dataplane.RouterPreparedRouteReceipt {
	t.Helper()
	token, err := sender.tunnels.RegisterOutbound(dataplane.TunnelOutboundCircuit{
		ID: 99, Owner: sender.owner, FirstHop: gateway, NextTunnelID: tunnelID, ExpiresAt: 100_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.tunnels.RemoveCircuit(token) })
	keyLen, ok := foundation.CryptoX25519.LeaseSetPublicKeyLen()
	if !ok {
		t.Fatal("X25519 lease-set key length unavailable")
	}
	sender.remoteMu.Lock()
	generation := sender.generation
	sender.remoteMu.Unlock()
	receipt, err := sender.execution.InstallConfirmedRouteWithReceipt(dataplane.RouterPreparedRoute{
		KeyData: bytes.Repeat([]byte{7}, keyLen), LocalLeaseSet: []byte{1},
		Circuit: token, Generation: generation, Expires: 100_000, PathExpires: 100_000,
		TunnelID: tunnelID, KeyType: foundation.CryptoX25519, Direct: true,
		Owner: sender.owner, Remote: remote, Gateway: gateway,
	})
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestClearPromotedPathEvidenceClearsLiveInstallation(t *testing.T) {
	t.Parallel()
	sender, _, _ := routeControlFixture(t, nil)
	remote, gateway := foundation.Hash{41}, foundation.Hash{42}
	const tunnelID = 77
	receipt := installConfirmedDirectRoute(t, sender, remote, gateway, tunnelID)
	sender.recordDirectFailure(remote)
	if err := sender.clearPromotedPathEvidence(remote, gateway, tunnelID, receipt); err != nil {
		t.Fatalf("clearPromotedPathEvidence() err = %v", err)
	}
	if sender.isDirectFailed(remote, 1_000) {
		t.Fatal("live confirmed promotion did not clear directFailed")
	}
}

func TestClearPromotedPathEvidenceRejectsRetiredInstallation(t *testing.T) {
	t.Parallel()
	sender, _, _ := routeControlFixture(t, nil)
	remote, gateway := foundation.Hash{43}, foundation.Hash{44}
	const tunnelID = 78
	receipt := installConfirmedDirectRoute(t, sender, remote, gateway, tunnelID)
	sender.recordDirectFailure(remote)
	if !sender.execution.RetireUnresponsiveRoute(receipt) {
		t.Fatal("RetireUnresponsiveRoute() = false")
	}
	err := sender.clearPromotedPathEvidence(remote, gateway, tunnelID, receipt)
	if !errors.Is(err, dataplane.RouterErrPreparedRouteMissing) {
		t.Fatalf("clearPromotedPathEvidence() err = %v, want RouterErrPreparedRouteMissing", err)
	}
	if !sender.isDirectFailed(remote, 1_000) {
		t.Fatal("retired confirmed promotion cleared fresh directFailed evidence")
	}
}
