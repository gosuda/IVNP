package securestore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/foundation"
)

func TestLoadOrCreatePersistsRouterAndLegacyDestinationIdentityMaterial(t *testing.T) {
	store := testStore(t)
	first, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	service, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	first.Destinations["service"] = service
	if err := store.Save(first); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	routerIdentity, err := loaded.Router.Identity()
	if err != nil {
		t.Fatal(err)
	}
	if routerIdentity.SigningKeyType() != foundation.SigningEdDSASHA512Ed25519 || routerIdentity.CryptoKeyType() != foundation.CryptoX25519 {
		t.Fatal("reloaded router identity is not Ed25519/X25519")
	}
	serviceIdentity, err := loaded.Destinations["service"].Identity()
	if err != nil {
		t.Fatal(err)
	}
	if serviceIdentity.SigningKeyType() != foundation.SigningEdDSASHA512Ed25519 || serviceIdentity.CryptoKeyType() != foundation.CryptoElGamal {
		t.Fatal("reloaded destination is not legacy Ed25519/ElGamal")
	}
	if !sameBundle(first, loaded) {
		t.Fatal("saved identity material changed after reload")
	}
	reloaded, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	if !sameBundle(first, reloaded) {
		t.Fatal("LoadOrCreate regenerated existing identity material")
	}
}

func TestStateCiphertextAndModesProtectPrivateMaterial(t *testing.T) {
	store := testStore(t)
	bundle, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := os.ReadFile(store.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range [][]byte{
		bundle.Router.SigningPrivate,
		bundle.Router.X25519Private[:],
		bundle.NTCP2StaticPrivate,
		bundle.SSU2StaticPrivate,
		bundle.SSU2IntroKey,
	} {
		if bytes.Contains(ciphertext, private) {
			t.Fatal("state ciphertext exposes private material")
		}
	}
	for _, path := range []string{store.StatePath, store.MasterKeyPath} {
		file, err := store.openPrivateFile(path)
		if err != nil {
			t.Fatalf("private state file %s: %v", path, err)
		}
		file.Close()
	}
}

func TestLoadRejectsCorruptionWrongKeyAndTruncationWithoutRegeneration(t *testing.T) {
	store := testStore(t)
	if _, err := store.LoadOrCreate(); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(store.StatePath)
	if err != nil {
		t.Fatal(err)
	}

	corrupt := append([]byte(nil), original...)
	corrupt[len(corrupt)-1] ^= 1
	if err := os.WriteFile(store.StatePath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadOrCreate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("LoadOrCreate(corrupt) error = %v, want invalid state", err)
	}
	if got, err := os.ReadFile(store.StatePath); err != nil || !bytes.Equal(got, corrupt) {
		t.Fatal("corrupt state was replaced")
	}

	if err := os.WriteFile(store.StatePath, original[:headerSize-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadOrCreate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("LoadOrCreate(truncated) error = %v, want invalid state", err)
	}

	if err := os.WriteFile(store.StatePath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	wrongKey := bytes.Repeat([]byte{0x5a}, masterKeySize)
	if err := os.WriteFile(store.MasterKeyPath, wrongKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Load(wrong key) error = %v, want invalid state", err)
	}
}

func TestLoadOrCreateRejectsOldStateVersionWithoutRegeneration(t *testing.T) {
	store := testStore(t)
	if _, err := store.LoadOrCreate(); err != nil {
		t.Fatal(err)
	}
	oldVersion, err := os.ReadFile(store.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	oldVersion[len(stateMagic)] = stateVersion - 1
	if err := os.WriteFile(store.StatePath, oldVersion, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadOrCreate(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("LoadOrCreate(old version) error = %v, want invalid state", err)
	}
	if got, err := os.ReadFile(store.StatePath); err != nil || !bytes.Equal(got, oldVersion) {
		t.Fatal("old-version state was replaced")
	}
}

func TestSavePersistsUpdatedStateAcrossReopen(t *testing.T) {
	store := testStore(t)
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	bundle, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bundle.ReleaseSensitive)
	identity := bundle.Router
	bundle.NTCP2StaticIV[0] ^= 1
	if err := store.Save(bundle); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewStore(store.StatePath, store.MasterKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	loaded, err := reopened.Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(loaded.ReleaseSensitive)
	if !bytes.Equal(loaded.NTCP2StaticIV, bundle.NTCP2StaticIV) {
		t.Fatalf("reopened static IV = %x, want %x", loaded.NTCP2StaticIV, bundle.NTCP2StaticIV)
	}
	if !sameRouterAddress(loaded.Router, identity) {
		t.Fatal("saving the updated IV changed the router identity")
	}
}

func TestSaveRejectsBoundsAndMismatchedIdentityKeys(t *testing.T) {
	store := testStore(t)
	store.MaxDestinations = 1
	bundle, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	first, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	second, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Destinations["one"] = first
	bundle.Destinations["two"] = second
	if err := store.Save(bundle); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Save(over destination limit) error = %v", err)
	}

	delete(bundle.Destinations, "two")
	bundle.Router.SigningPrivate[0] ^= 1
	if err := store.Save(bundle); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Save(mismatched signing key) error = %v", err)
	}
	bundle.Router.SigningPrivate[0] ^= 1
	bundle.Router.X25519Private[16] ^= 1
	if err := store.Save(bundle); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Save(mismatched X25519 key) error = %v", err)
	}

	bundle.Router.X25519Private[16] ^= 1
	store.MaxNameBytes = 3
	bundle.Destinations["long"] = first
	if err := store.Save(bundle); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Save(overlong name) error = %v", err)
	}

	store.MaxNameBytes = DefaultMaxNameBytes
	delete(bundle.Destinations, "long")
	corruptLegacy := first
	corruptLegacy.EncryptionPrivate[0] ^= 1
	bundle.Destinations["one"] = corruptLegacy
	if err := store.Save(bundle); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Save(mismatched ElGamal private key) error = %v", err)
	}
}

func TestLoadOrCreateRejectsOrphanedStateOrKey(t *testing.T) {
	t.Run("key without state", func(t *testing.T) {
		store := testStore(t)
		if _, err := store.LoadOrCreate(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(store.StatePath); err != nil {
			t.Fatal(err)
		}
		if _, err := store.LoadOrCreate(); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("LoadOrCreate(orphan key) error = %v, want invalid state", err)
		}
		if _, err := os.Stat(store.StatePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("orphaned key caused state regeneration")
		}
	})
	t.Run("state without key", func(t *testing.T) {
		store := testStore(t)
		if _, err := store.LoadOrCreate(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(store.MasterKeyPath); err != nil {
			t.Fatal(err)
		}
		if _, err := store.LoadOrCreate(); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("LoadOrCreate(orphan state) error = %v, want invalid state", err)
		}
	})
}

func TestLoadRejectsSwappedAndOversizeState(t *testing.T) {
	store := testStore(t)
	if _, err := store.LoadOrCreate(); err != nil {
		t.Fatal(err)
	}
	replaced := store.StatePath + ".replaced"
	if err := os.Rename(store.StatePath, replaced); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(replaced, store.StatePath); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("Load accepted a symlink-swapped state path")
	}
	if err := os.Remove(store.StatePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replaced, store.StatePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.StatePath, make([]byte, store.maxStateBytes()+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Load(oversize) error = %v, want invalid state", err)
	}
}

func TestSaveAndDecodeRejectZeroElGamalPrivateKeyOnLegacyAddress(t *testing.T) {
	store := NewMemoryStore()
	t.Cleanup(func() { _ = store.Close() })

	bundle, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bundle.ReleaseSensitive)

	legacy, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Destinations["legacy"] = legacy

	encoded, err := store.encodeBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)

	// Zeroing EncryptionPrivate on a legacy LocalAddress must fail Save.
	zeroLegacy := legacy
	zeroLegacy.EncryptionPrivate = cryptography.ElGamalPrivateKey{}
	bundle.Destinations["legacy"] = zeroLegacy
	if err := store.Save(bundle); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("Save(zero ElGamalPrivateKey) = %v, want ErrInvalidBundle", err)
	}

	// Zeroing the serialized 256-byte ElGamalPrivateKey in encoded state must fail decodeBundle.
	idx := bytes.Index(encoded, legacy.EncryptionPrivate[:])
	if idx < 0 {
		t.Fatal("encoded bundle does not contain legacy ElGamalPrivateKey")
	}
	tampered := append([]byte(nil), encoded...)
	defer clear(tampered)
	clear(tampered[idx : idx+cryptography.ElGamalPrivateKeySize])
	if _, err := store.decodeBundle(tampered); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("decodeBundle(zero ElGamalPrivateKey) = %v, want ErrInvalidState", err)
	}
}

func TestDecodeBundleRejectsTruncatedDestinationAddressPolicies(t *testing.T) {
	store := NewMemoryStore()
	t.Cleanup(func() { _ = store.Close() })

	bundle, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bundle.ReleaseSensitive)

	legacy, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Destinations["app"] = legacy
	// Drop Veil material so the DestinationAddressPolicies section sits directly at the tail.
	clear(bundle.VTLSStaticPrivate)
	clear(bundle.VQUICStaticPrivate)
	bundle.VTLSStaticPrivate = nil
	bundle.VQUICStaticPrivate = nil
	bundle.VTLSShortID = [8]byte{}
	bundle.VQUICShortID = [8]byte{}

	base, err := store.encodeBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(base)

	// Strip the trailing 2-byte addressPolicyCount (0) and append a truncated entry:
	// addressPolicyCount=1, nameLen=3, name="app", followed by 0 or 1 bytes (missing 2-byte count).
	prefix := base[:len(base)-2]
	for _, trailing := range [][]byte{{}, {0x00}} {
		truncated := make([]byte, 0, len(prefix)+2+1+len("app")+len(trailing))
		truncated = append(truncated, prefix...)
		truncated = binary.BigEndian.AppendUint16(truncated, 1)
		truncated = append(truncated, byte(len("app")))
		truncated = append(truncated, "app"...)
		truncated = append(truncated, trailing...)
		if _, err := store.decodeBundle(truncated); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("decodeBundle(truncated address policy, trailing=%d) = %v, want ErrInvalidState", len(trailing), err)
		}
		clear(truncated)
	}
}

func TestEncodeBundlePreallocatesExactCapacity(t *testing.T) {
	store := NewMemoryStore()
	t.Cleanup(func() { _ = store.Close() })

	bundle, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bundle.ReleaseSensitive)

	legacy, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	modern, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(modern.ReleaseSensitive)
	modernPrivate := make([]byte, modern.PrivateEncodedLen())
	if _, err := modern.MarshalPrivateTo(modernPrivate); err != nil {
		t.Fatal(err)
	}
	defer clear(modernPrivate)

	remote, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	remoteID, err := remote.Identity()
	if err != nil {
		t.Fatal(err)
	}

	bundle.Destinations["legacy"] = legacy
	bundle.DestinationPrivate["modern"] = modernPrivate
	bundle.EncryptedLeaseSetPolicies["modern"] = EncryptedLeaseSetPolicy{
		Secret:     []byte("secret"),
		PSKClients: [][32]byte{{1}},
	}
	bundle.DestinationAddressPolicies["modern"] = []RemoteELSAuthorization{{
		Identity: append([]byte(nil), remoteID.Bytes()...),
		Secret:   []byte("remote-secret"),
		Kind:     RemoteELSAuthorizationPSK,
		PSK:      [32]byte{2},
	}}

	assertExactCapacity := func(name string, b Bundle) {
		t.Helper()
		store.MaxStateBytes = DefaultMaxStateBytes
		encoded, encErr := store.encodeBundle(b)
		if encErr != nil {
			t.Fatalf("%s: encodeBundle() = %v", name, encErr)
		}
		exactLen := len(encoded)
		wantCap := cap(make([]byte, 0, exactLen))
		gotCap := cap(encoded)
		clear(encoded)
		if gotCap != wantCap {
			t.Fatalf("%s: cap(encoded) = %d, want %d for len %d (growslice occurred)", name, gotCap, wantCap, exactLen)
		}

		// MaxStateBytes == exactLen must succeed, exactLen - 1 must fail.
		store.MaxStateBytes = exactLen - 1
		if _, encErr := store.encodeBundle(b); !errors.Is(encErr, ErrInvalidBundle) {
			t.Fatalf("%s: encodeBundle with MaxStateBytes=%d = %v, want ErrInvalidBundle", name, exactLen-1, encErr)
		}
		store.MaxStateBytes = exactLen
		exactEncoded, encErr := store.encodeBundle(b)
		if encErr != nil {
			t.Fatalf("%s: encodeBundle with MaxStateBytes=%d = %v", name, exactLen, encErr)
		}
		clear(exactEncoded)
		store.MaxStateBytes = DefaultMaxStateBytes
	}

	assertExactCapacity("populated_with_veil", bundle)

	// Pad secret so len(encoded) lands 4 bytes past a power-of-two Go size class (4096 + 4 = 4100),
	// where a 4-byte under-allocation would force growslice from 4096 to 8192.
	encodedNow, err := store.encodeBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	curLen := len(encodedNow)
	clear(encodedNow)
	targetLen := 4100
	if curLen >= targetLen {
		targetLen = 8196
	}
	pad := targetLen - curLen
	policy := bundle.EncryptedLeaseSetPolicies["modern"]
	policy.Secret = append(policy.Secret, make([]byte, pad)...)
	bundle.EncryptedLeaseSetPolicies["modern"] = policy
	assertExactCapacity("size_class_boundary_plus_4", bundle)
}

func TestStoreRejectsOversizedRemoteELSIdentity(t *testing.T) {
	store := testStore(t)
	bundle, err := store.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	dest, err := foundation.GenerateLocalAddress()
	if err != nil {
		t.Fatal(err)
	}
	bundle.Destinations["svc"] = dest

	// Construct a valid CertificateHashCash identity whose wire length is 65536
	// (> uint16 max 65535). Store.Save must reject it with ErrInvalidBundle
	// rather than silently truncating uint16(len(policy.Identity)) to 0.
	const certPayloadLen = 65536 - foundation.IdentityBaseLength - 3
	oversized := make([]byte, foundation.IdentityBaseLength+3+certPayloadLen)
	oversized[foundation.IdentityBaseLength] = byte(foundation.CertificateHashCash)
	binary.BigEndian.PutUint16(oversized[foundation.IdentityBaseLength+1:foundation.IdentityBaseLength+3], uint16(certPayloadLen))
	if _, consumed, parseErr := foundation.ParseIdentity(oversized); parseErr != nil || consumed != len(oversized) {
		t.Fatalf("ParseIdentity(oversized) = consumed %d/%d, err %v", consumed, len(oversized), parseErr)
	}
	bundle.DestinationAddressPolicies["svc"] = []RemoteELSAuthorization{{
		Identity: oversized,
		Kind:     RemoteELSAuthorizationPSK,
		PSK:      [32]byte{1},
	}}
	if saveErr := store.Save(bundle); !errors.Is(saveErr, ErrInvalidBundle) {
		t.Fatalf("Save(oversized RemoteELSAuthorization.Identity) = %v, want ErrInvalidBundle", saveErr)
	}
}

func testStore(t *testing.T) *Store {
	t.Helper()
	store, err := NewStore(filepath.Join(t.TempDir(), "state", "router.bin"), filepath.Join(t.TempDir(), "keys", "master.bin"))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func sameBundle(left, right Bundle) bool {
	sameBundleRejected := !sameRouterAddress(left.Router, right.Router) || !bytes.Equal(left.NTCP2StaticPrivate, right.NTCP2StaticPrivate) || !bytes.Equal(left.NTCP2StaticIV, right.NTCP2StaticIV) || !bytes.Equal(left.SSU2StaticPrivate, right.SSU2StaticPrivate) || !bytes.Equal(left.SSU2IntroKey, right.SSU2IntroKey)
	if !sameBundleRejected {
		sameBundleRejected = len(left.Destinations) != len(right.Destinations)
	}
	if sameBundleRejected {
		return false
	}
	for name, address := range left.Destinations {
		other, ok := right.Destinations[name]
		if !ok || !sameAddress(address, other) {
			return false
		}
	}
	return true
}

func sameRouterAddress(left, right foundation.LocalRouterAddress) bool {
	return bytes.Equal(left.RouterIdentity, right.RouterIdentity) && left.Hash == right.Hash && bytes.Equal(left.SigningPublic, right.SigningPublic) && bytes.Equal(left.SigningPrivate, right.SigningPrivate) && left.X25519Public == right.X25519Public && left.X25519Private == right.X25519Private
}

func sameAddress(left, right foundation.LocalAddress) bool {
	return bytes.Equal(left.Destination, right.Destination) && left.Hash == right.Hash && bytes.Equal(left.SigningPublic, right.SigningPublic) && bytes.Equal(left.SigningPrivate, right.SigningPrivate) && left.EncryptionPublic == right.EncryptionPublic && left.EncryptionPrivate == right.EncryptionPrivate
}
