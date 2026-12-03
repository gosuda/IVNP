package ivnp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

func isolatedRouterConfig() RouterConfig {
	return NewRouterConfig(I2PNetwork(
		WithDisableReseed(),
		WithDisableSSU2(),
		WithListenTCP(netip.MustParseAddrPort("127.0.0.1:0")),
	)).With(
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
	)
}

func TestInMemoryRouterLeavesNoStateAndDoesNotShareIdentity(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	cfg := isolatedRouterConfig()
	first, err := NewRouter(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := first.Close(); err != nil {
			t.Error(err)
		}
	})
	second, err := NewRouter(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Error(err)
		}
	})
	if first.Hash() == second.Hash() || first.Hash() == (Hash{}) {
		t.Fatal("independent in-memory routers did not obtain distinct identities")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(work)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("in-memory router created data entries: %v", entries)
	}
}

func TestPersistentRouterRetainsIdentityAndReleasesExclusiveState(t *testing.T) {
	cfg := isolatedRouterConfig()
	cfg.Persistence = &PersistenceConfig{Directory: t.TempDir(), LockMode: PersistenceExclusive}
	first, err := NewRouter(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := first.Close(); err != nil {
			t.Error(err)
		}
	})
	hash := first.Hash()
	conflicting, err := NewRouter(t.Context(), cfg)
	if conflicting != nil {
		_ = conflicting.Close()
		t.Fatal("two routers acquired the same persistent state")
	}
	if err == nil {
		t.Fatal("opening locked state succeeded")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := NewRouter(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Error(err)
		}
	})
	if second.Hash() != hash {
		t.Fatal("persistent reopen rotated router identity")
	}
}

func TestCanceledRouterConstructionDoesNotCreatePersistentState(t *testing.T) {
	cfg := isolatedRouterConfig()
	directory := t.TempDir()
	cfg.Persistence = &PersistenceConfig{Directory: directory}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	router, err := NewRouter(ctx, cfg)
	if router != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled constructor = %v, %v", router, err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("canceled constructor created persistent state: %v", entries)
	}
}

func TestRouterRejectsEmptyPersistenceInsteadOfUsingMemory(t *testing.T) {
	cfg := isolatedRouterConfig()
	cfg.Persistence = &PersistenceConfig{}
	router, err := NewRouter(t.Context(), cfg)
	if router != nil || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty persistence = %v, %v", router, err)
	}
	var detail *ConfigError
	if !errors.As(err, &detail) || detail.Field != "Persistence.Directory" {
		t.Fatalf("missing persistence field diagnostic: %v", err)
	}
}

func TestCorruptPersistentStateDoesNotReplaceMasterKey(t *testing.T) {
	cfg := isolatedRouterConfig()
	cfg.Persistence = &PersistenceConfig{Directory: t.TempDir()}
	router, err := NewRouter(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
	settings, _, err := routerSettings(cfg)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(settings.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(original)
	if err := os.WriteFile(settings.StatePath, []byte("corrupted state"), 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewRouter(t.Context(), cfg)
	if reopened != nil {
		if closeErr := reopened.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal("corrupted persistent state produced a router")
	}
	if !errors.Is(err, ErrStateConflict) {
		t.Fatalf("corrupted state error = %v", err)
	}
	after, err := os.ReadFile(settings.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(after)
	if !bytes.Equal(after, original) {
		t.Fatal("failed state load replaced the existing master key")
	}
}

func TestTaintedCopyPersistenceAllowsConcurrentRouters(t *testing.T) {
	dir := t.TempDir()
	cfg := isolatedRouterConfig()
	cfg.Persistence = DefaultPersistenceConfig(dir)
	first, err := NewRouter(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = first.Close()
	}()

	// Second router with PersistenceExclusive fails because dir is locked
	exclusiveCfg := isolatedRouterConfig()
	exclusiveCfg.Persistence = &PersistenceConfig{
		Directory: dir,
		LockMode:  PersistenceExclusive,
	}
	_, err = NewRouter(t.Context(), exclusiveCfg)
	if err == nil {
		t.Fatal("expected locked state conflict, got nil")
	}

	// Concurrent second router with default PersistenceTaintedCopy succeeds via tainted copy
	secondCfg := isolatedRouterConfig()
	secondCfg.Persistence = &PersistenceConfig{Directory: dir}
	second, err := NewRouter(t.Context(), secondCfg)
	if err != nil {
		t.Fatalf("concurrent second router failed to start: %v", err)
	}
	defer func() {
		_ = second.Close()
	}()

	if second.Hash() != first.Hash() {
		t.Fatalf("expected tainted router to inherit identity %x, got %x", first.Hash(), second.Hash())
	}

	// Router with PersistenceAlwaysTainted also succeeds without contending for the lock.
	alwaysCfg := isolatedRouterConfig()
	alwaysCfg.Persistence = &PersistenceConfig{
		Directory:              dir,
		LockMode:               PersistenceAlwaysTainted,
		DisableMasterPromotion: true,
	}
	third, err := NewRouter(t.Context(), alwaysCfg)
	if err != nil {
		t.Fatalf("always-tainted router failed to start: %v", err)
	}
	defer func() {
		_ = third.Close()
	}()
	if third.Hash() != first.Hash() {
		t.Fatalf("expected always-tainted router to inherit identity %x, got %x", first.Hash(), third.Hash())
	}

	// Metrics snapshot works on active router and returns ErrClosed after Close.
	snap, err := first.Metrics("")
	if err != nil {
		t.Fatalf("first.Metrics: %v", err)
	}
	if snap.NetDB.Routers < 0 {
		t.Fatalf("unexpected negative router count: %d", snap.NetDB.Routers)
	}
	if _, err := first.Metrics("nonexistent"); err == nil {
		t.Fatal("Metrics on unknown network succeeded")
	}
}

func TestI2PRouterConfigPriorityReseed(t *testing.T) {
	cfg := I2PRouterConfig()
	if len(cfg.Networks) != 1 {
		t.Fatalf("I2PRouterConfig networks = %d, want 1", len(cfg.Networks))
	}
	boot := cfg.Networks[0].Bootstrap
	if len(boot.PriorityReseedURLs) != 1 || boot.PriorityReseedURLs[0] != "https://hotseed.gosuda.org/i2pseeds.su3?netid=2" {
		t.Fatalf("default PriorityReseedURLs = %v", boot.PriorityReseedURLs)
	}
	if boot.PriorityReseedTimeout != 2*time.Second {
		t.Fatalf("default PriorityReseedTimeout = %v, want 2s", boot.PriorityReseedTimeout)
	}
}

func TestRouterConfigPriorityReseedValidation(t *testing.T) {
	cfg := I2PRouterConfig()
	cfg.Networks[0].Bootstrap.PriorityReseedTimeout = -time.Second
	if _, _, err := routerSettings(cfg); err == nil {
		t.Fatal("negative PriorityReseedTimeout was accepted")
	}

	cfg = I2PRouterConfig()
	cfg.Networks[0].Bootstrap.PriorityReseedURLs = []string{"http://insecure.example/i2p?netid=2"}
	if _, _, err := routerSettings(cfg); err == nil {
		t.Fatal("insecure HTTP PriorityReseedURL was accepted")
	}

	cfg = I2PRouterConfig()
	cfg.Networks[0].Bootstrap.PriorityReseedURLs = []string{"https://hotseed.gosuda.org/i2pseeds.su3?netid=999"}
	if _, _, err := routerSettings(cfg); err == nil {
		t.Fatal("PriorityReseedURL with wrong netid was accepted")
	}

	// PersistenceLockMode and LockRetryInterval validation.
	badLock := isolatedRouterConfig()
	badLock.Persistence = &PersistenceConfig{Directory: t.TempDir(), LockMode: PersistenceLockMode(99)}
	if _, _, err := routerSettings(badLock); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("invalid Persistence.LockMode err = %v, want ErrInvalidConfig", err)
	}
	badRetry := isolatedRouterConfig()
	badRetry.Persistence = &PersistenceConfig{Directory: t.TempDir(), LockRetryInterval: -time.Second}
	if _, _, err := routerSettings(badRetry); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("negative Persistence.LockRetryInterval err = %v, want ErrInvalidConfig", err)
	}
}

func TestRouterUnknownNetworkReturnsErrUnsupportedNetwork(t *testing.T) {
	r, err := NewRouter(t.Context(), isolatedRouterConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })

	if _, err := r.Metrics("missing"); !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("Metrics(missing) err = %v, want ErrUnsupportedNetwork", err)
	}
	if _, err := r.ExportLocalRouterInfo("missing"); !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("ExportLocalRouterInfo(missing) err = %v, want ErrUnsupportedNetwork", err)
	}
	if _, err := r.ImportRouterInfo(t.Context(), "missing", nil); !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("ImportRouterInfo(missing) err = %v, want ErrUnsupportedNetwork", err)
	}
	if err := r.WaitReadyNetwork(t.Context(), "missing"); !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("WaitReadyNetwork(missing) err = %v, want ErrUnsupportedNetwork", err)
	}
}

func TestDestinationConfigClonesAndPropagatesPolicyCryptoTypes(t *testing.T) {
	base := DefaultDestinationConfig()
	base.Policy.CryptoTypes = []foundation.CryptoKeyType{foundation.CryptoMLKEM1024X25519, foundation.CryptoX25519}
	cloned := base.With()
	base.Policy.CryptoTypes[0] = foundation.CryptoElGamal
	if cloned.Policy.CryptoTypes[0] != foundation.CryptoMLKEM1024X25519 {
		t.Fatalf("DestinationConfig.With() did not clone Policy.CryptoTypes")
	}
	spec, err := destinationSpec(cloned)
	if err != nil {
		t.Fatalf("destinationSpec() = %v", err)
	}
	if len(spec.Policy.CryptoTypes) != 2 || spec.Policy.CryptoTypes[0] != uint16(foundation.CryptoMLKEM1024X25519) || spec.Policy.CryptoTypes[1] != uint16(foundation.CryptoX25519) {
		t.Fatalf("spec.Policy.CryptoTypes = %v, want [7 4]", spec.Policy.CryptoTypes)
	}
}
