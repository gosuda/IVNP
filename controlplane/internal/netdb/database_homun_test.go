package netdb

import (
	"bytes"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
)

type databaseLSFixture struct {
	dest    *foundation.LocalDestination
	id      foundation.Identity
	encKey  []byte
	signKey []byte
}

func TestDatabaseLeaseSetVersionConsistencyAcrossLS1AndLS2(t *testing.T) {
	t.Parallel()

	homun.CheckWithFixture(t, func(_ testing.TB) (*databaseLSFixture, func()) {
		dest, err := foundation.GenerateLegacyLocalDestination()
		if err != nil {
			panic(err)
		}
		id, err := dest.Identity()
		if err != nil {
			dest.ReleaseSensitive()
			panic(err)
		}
		encFirst, encRest := id.CryptoKeyParts()
		encKey := append(append([]byte(nil), encFirst...), encRest...)
		signFirst, signRest := id.SigningKeyParts()
		signKey := append(append([]byte(nil), signFirst...), signRest...)
		fx := &databaseLSFixture{
			dest:    dest,
			id:      id,
			encKey:  encKey,
			signKey: signKey,
		}
		return fx, func() {
			clear(fx.encKey)
			clear(fx.signKey)
			fx.dest.ReleaseSensitive()
		}
	}, func(t *homun.T, fx *databaseLSFixture) {
		const baseSec = uint64(1_750_000_000)
		ls1OffsetSec := t.Draw("ls1_offset_sec", gen.UintRange[uint64](60, 240))
		ls1SubSecMs := t.Draw("ls1_subsec_ms", gen.OneOfGen(
			gen.Const(uint64(0)),
			gen.UintRange[uint64](1, 999),
		))
		ls2ExtraSec := t.Draw("ls2_extra_sec", gen.OneOfGen(
			gen.Const(uint64(0)),
			gen.UintRange[uint64](1, 120),
		))
		ls2PubDelaySec := t.Draw("ls2_pub_delay_sec", gen.UintRange[uint64](1, 30))
		t.Cover("same_second_nonzero_ms", 20, ls2ExtraSec == 0 && ls1SubSecMs > 0)

		now1 := baseSec * 1000
		ls1End := (baseSec+ls1OffsetSec)*1000 + ls1SubSecMs
		now2 := (baseSec + ls2PubDelaySec) * 1000
		ls2End := (baseSec+ls1OffsetSec+ls2ExtraSec)*1000 + ls1SubSecMs

		db := NewDatabase(foundation.Hash{}, DefaultBucketCapacity)

		localLS1, err := NewLocalLeaseSet(fx.id)
		if err != nil {
			t.Fatalf("NewLocalLeaseSet: %v", err)
		}
		if err := localLS1.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
			{Gateway: foundation.Hash{1}, TunnelID: 10, EndDate: ls1End},
		}); err != nil {
			t.Fatalf("ReplaceInboundLeases LS1: %v", err)
		}
		snap1, ok := localLS1.Snapshot(now1)
		if !ok {
			t.Fatalf("localLS1.Snapshot failed")
		}
		ls1Buf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n1, err := snap1.MarshalLegacy(ls1Buf, fx.encKey, fx.signKey, fx.dest.Sign)
		if err != nil {
			t.Fatalf("MarshalLegacy LS1: %v", err)
		}
		ls1Wire := append([]byte(nil), ls1Buf[:n1]...)

		if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
			Key:  fx.dest.Hash(),
			Type: foundation.I2NPStoreLeaseSet,
			Data: ls1Wire,
		}, false, now1); err != nil {
			t.Fatalf("store LS1: %v", err)
		}

		localLS2, err := NewLocalLeaseSet2(fx.dest)
		if err != nil {
			t.Fatalf("NewLocalLeaseSet2: %v", err)
		}
		if err := localLS2.ReplaceInboundLeases([]foundation.NetworkDatabaseLease{
			{Gateway: foundation.Hash{2}, TunnelID: 20, EndDate: ls2End},
		}); err != nil {
			t.Fatalf("ReplaceInboundLeases LS2: %v", err)
		}
		ls2Buf := make([]byte, foundation.NetworkDatabaseMaxLeaseSetBytes)
		n2, err := localLS2.MarshalTo(ls2Buf, now2, fx.dest.Sign)
		if err != nil {
			t.Fatalf("localLS2.MarshalTo: %v", err)
		}
		ls2Wire := append([]byte(nil), ls2Buf[:n2]...)

		if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
			Key:  fx.dest.Hash(),
			Type: foundation.I2NPStoreLeaseSet2,
			Data: ls2Wire,
		}, false, now2); err != nil {
			t.Fatalf("store newer LS2 after LS1: %v", err)
		}

		storedType, storedWire, ok := db.StoredPublishedLeaseSet(fx.dest.Hash(), now2)
		if !ok || storedType != foundation.I2NPStoreLeaseSet2 {
			t.Fatalf("newer LS2 (end=%d) silently dropped after older LS1 (end=%d): ok=%t type=%v", ls2End, ls1End, ok, storedType)
		}
		if !bytes.Equal(storedWire, ls2Wire) {
			t.Fatalf("stored LS2 wire mismatch")
		}

		// Storing the older LS1 again must not downgrade the active newer LS2.
		if err := db.HandleDatabaseStore(foundation.I2NPDatabaseStoreMessage{
			Key:  fx.dest.Hash(),
			Type: foundation.I2NPStoreLeaseSet,
			Data: ls1Wire,
		}, false, now2+1000); err != nil {
			t.Fatalf("re-store stale LS1: %v", err)
		}
		typeAfter, storedAfter, ok := db.StoredPublishedLeaseSet(fx.dest.Hash(), now2+1000)
		if !ok || typeAfter != foundation.I2NPStoreLeaseSet2 || !bytes.Equal(storedAfter, ls2Wire) {
			t.Fatalf("stale LS1 downgraded active LS2: ok=%t type=%v", ok, typeAfter)
		}
	}, homun.WithChecks(60), homun.WithSwarm(), homun.WithStrictCoverage())
}
