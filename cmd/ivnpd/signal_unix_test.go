//go:build !windows

package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"gosuda.org/ivnp/state"
)

func TestReloadConfigLogLevelHonorsOverride(t *testing.T) {
	t.Parallel()
	configPath := filepath.Join(t.TempDir(), "ivnp.conf")
	if err := os.WriteFile(configPath, []byte("[log]\nlevel = warn\n"), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	level := new(slog.LevelVar)
	level.Set(slog.LevelInfo)
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: level}))
	var mu sync.Mutex

	reloadConfigLogLevel(configPath, level, logger, nil, &mu)
	if got := level.Level(); got != slog.LevelWarn {
		t.Fatalf("level without override = %v, want warn", got)
	}

	override := func(cfg *state.ConfigurationOperating) {
		applyConfigOverrides(cfg, "", "debug", "", false, false, false, false)
	}
	reloadConfigLogLevel(configPath, level, logger, override, &mu)
	if got := level.Level(); got != slog.LevelDebug {
		t.Fatalf("level with -log-level debug override = %v, want debug", got)
	}
}
