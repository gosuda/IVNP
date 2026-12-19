package securestore

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
)

func cloneRouterAddress(addr foundation.LocalRouterAddress) foundation.LocalRouterAddress {
	addr.RouterIdentity = append([]byte(nil), addr.RouterIdentity...)
	addr.SigningPublic = append([]byte(nil), addr.SigningPublic...)
	addr.SigningPrivate = append([]byte(nil), addr.SigningPrivate...)
	return addr
}

func cloneLocalAddress(addr foundation.LocalAddress) foundation.LocalAddress {
	addr.Destination = append([]byte(nil), addr.Destination...)
	addr.SigningPublic = append([]byte(nil), addr.SigningPublic...)
	addr.SigningPrivate = append([]byte(nil), addr.SigningPrivate...)
	return addr
}

func sameEncryptedLeaseSetPolicies(left, right map[string]EncryptedLeaseSetPolicy) bool {
	if len(left) != len(right) {
		return false
	}
	for name, lp := range left {
		rp, ok := right[name]
		if !ok ||
			!bytes.Equal(lp.Secret, rp.Secret) ||
			!slices.Equal(lp.DHClients, rp.DHClients) ||
			!slices.Equal(lp.PSKClients, rp.PSKClients) {
			return false
		}
	}
	return true
}

func sameFullBundle(left, right Bundle) bool {
	return sameBundle(left, right) &&
		bytes.Equal(left.VTLSStaticPrivate, right.VTLSStaticPrivate) &&
		bytes.Equal(left.VQUICStaticPrivate, right.VQUICStaticPrivate) &&
		left.VTLSShortID == right.VTLSShortID &&
		left.VQUICShortID == right.VQUICShortID &&
		sameEncryptedLeaseSetPolicies(left.EncryptedLeaseSetPolicies, right.EncryptedLeaseSetPolicies)
}

type secureStoreFixture struct {
	baseBundle  Bundle
	serviceAddr foundation.LocalAddress
}

func TestSecureStoreSaveLoadRoundTripAndMemoryParity(t *testing.T) {
	t.Parallel()

	homun.CheckWithFixture(t, func(_ testing.TB) (*secureStoreFixture, func()) {
		seedStore := NewMemoryStore()
		baseBundle, err := seedStore.LoadOrCreate()
		if err != nil {
			_ = seedStore.Close()
			panic(err)
		}
		_ = seedStore.Close()
		serviceAddr, err := foundation.GenerateLocalAddress()
		if err != nil {
			baseBundle.ReleaseSensitive()
			panic(err)
		}
		fx := &secureStoreFixture{baseBundle: baseBundle, serviceAddr: serviceAddr}
		return fx, func() {
			clear(fx.serviceAddr.Destination)
			clear(fx.serviceAddr.SigningPublic)
			clear(fx.serviceAddr.SigningPrivate)
			clear(fx.serviceAddr.EncryptionPublic[:])
			clear(fx.serviceAddr.EncryptionPrivate[:])
			fx.baseBundle.ReleaseSensitive()
		}
	}, func(t *homun.T, fx *secureStoreFixture) {
		veilMode := t.Draw("veil_mode", gen.IntRange(0, 3)) // 0=none, 1=vtls-only, 2=vquic-only, 3=both
		setShortIDs := t.Draw("set_short_ids", gen.Bool())
		clientCount := t.Draw("els_client_count", gen.OneOfGen(
			gen.IntRange(0, 4),
			gen.IntRange(5, 8),
		))
		maxDests := 4
		tightLimit := t.Draw("tight_limit", gen.OneOfGen(
			gen.Const(0),
			gen.IntRange(1, 96),
		)) // 0 = default limit; >0 = near plaintext len

		t.CoverOneOf("veil_mode", 10, veilMode, 0, 1, 2, 3)
		t.Cover("asymmetric_veil_keys", 30, veilMode == 1 || veilMode == 2)
		t.Cover("els_clients_over_max_dests", 25, clientCount > maxDests)
		t.CoverBool("tight_state_limit", 30, 30, tightLimit > 0)

		bundle := Bundle{
			Router:                    cloneRouterAddress(fx.baseBundle.Router),
			NTCP2StaticPrivate:        append([]byte(nil), fx.baseBundle.NTCP2StaticPrivate...),
			NTCP2StaticIV:             append([]byte(nil), fx.baseBundle.NTCP2StaticIV...),
			SSU2StaticPrivate:         append([]byte(nil), fx.baseBundle.SSU2StaticPrivate...),
			SSU2IntroKey:              append([]byte(nil), fx.baseBundle.SSU2IntroKey...),
			Destinations:              map[string]foundation.LocalAddress{"svc": cloneLocalAddress(fx.serviceAddr)},
			DestinationPrivate:        map[string][]byte{},
			EncryptedLeaseSetPolicies: map[string]EncryptedLeaseSetPolicy{},
		}
		defer bundle.ReleaseSensitive()
		if veilMode == 1 || veilMode == 3 {
			vtlsKey, err := ecdh.X25519().GenerateKey(t.RandReader())
			if err != nil {
				t.Fatalf("generate vtls key: %v", err)
			}
			vtlsKeyBytes := vtlsKey.Bytes()
			defer clear(vtlsKeyBytes)
			bundle.VTLSStaticPrivate = append([]byte(nil), vtlsKeyBytes...)
		}
		if veilMode == 2 || veilMode == 3 {
			vquicKey, err := ecdh.X25519().GenerateKey(t.RandReader())
			if err != nil {
				t.Fatalf("generate vquic key: %v", err)
			}
			vquicKeyBytes := vquicKey.Bytes()
			defer clear(vquicKeyBytes)
			bundle.VQUICStaticPrivate = append([]byte(nil), vquicKeyBytes...)
		}
		if setShortIDs {
			bundle.VTLSShortID = [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
			bundle.VQUICShortID = [8]byte{8, 7, 6, 5, 4, 3, 2, 1}
		}
		if clientCount > 0 {
			clients := make([][32]byte, clientCount)
			for i := range clients {
				clients[i][0] = byte(i + 1)
			}
			bundle.EncryptedLeaseSetPolicies["svc"] = EncryptedLeaseSetPolicy{
				Secret:    []byte("secret"),
				DHClients: clients,
			}
		}

		maxStateBytes := DefaultMaxStateBytes
		if tightLimit > 0 {
			probe := NewMemoryStore()
			defer func() { _ = probe.Close() }()
			probe.MaxDestinations = max(maxDests, clientCount)
			if encoded, encErr := probe.encodeBundle(bundle); encErr == nil {
				// Explore sizes straddling [len(plaintext), len(plaintext)+headerSize+16+16].
				maxStateBytes = len(encoded) + tightLimit
				clear(encoded)
			}
		}

		dir := t.TempDir()
		fileStore, storeErr := NewStore(filepath.Join(dir, "state.enc"), filepath.Join(dir, "master.key"))
		if storeErr != nil {
			t.Fatalf("NewStore: %v", storeErr)
		}
		defer func() { _ = fileStore.Close() }()
		fileStore.MaxDestinations = maxDests
		fileStore.MaxStateBytes = maxStateBytes

		memStore := NewMemoryStore()
		defer func() { _ = memStore.Close() }()
		memStore.MaxDestinations = maxDests
		memStore.MaxStateBytes = maxStateBytes

		fileErr := fileStore.Save(bundle)
		memErr := memStore.Save(bundle)
		t.CoverBool("save_succeeded", 10, 40, fileErr == nil)

		if (fileErr == nil) != (memErr == nil) {
			t.Fatalf("Save parity mismatch (veilMode=%d shortIDs=%t clients=%d maxStateBytes=%d): fileErr=%v memErr=%v",
				veilMode, setShortIDs, clientCount, maxStateBytes, fileErr, memErr)
		}
		if fileErr != nil {
			// Failed initial Save must not leave an orphaned master key that bricks LoadOrCreate.
			if _, statErr := os.Stat(fileStore.MasterKeyPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("failed initial Save (err=%v) left orphaned master key file (statErr=%v)", fileErr, statErr)
			}
			return
		}

		loadedFile, loadFileErr := fileStore.Load()
		if loadFileErr != nil {
			t.Fatalf("file Store.Load failed after Save succeeded (veilMode=%d shortIDs=%t clients=%d): %v",
				veilMode, setShortIDs, clientCount, loadFileErr)
		}
		defer loadedFile.ReleaseSensitive()
		if !sameFullBundle(bundle, loadedFile) {
			t.Fatalf("file Store Save->Load altered bundle (veilMode=%d shortIDs=%t clients=%d)",
				veilMode, setShortIDs, clientCount)
		}

		loadedMem, loadMemErr := memStore.Load()
		if loadMemErr != nil {
			t.Fatalf("memory Store.Load failed after Save succeeded: %v", loadMemErr)
		}
		defer loadedMem.ReleaseSensitive()
		if !sameFullBundle(bundle, loadedMem) {
			t.Fatalf("memory Store Save->Load altered bundle (veilMode=%d shortIDs=%t clients=%d)",
				veilMode, setShortIDs, clientCount)
		}
	}, homun.WithChecks(150), homun.WithSwarm(), homun.WithStrictCoverage())
}
