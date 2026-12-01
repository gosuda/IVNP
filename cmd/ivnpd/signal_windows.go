//go:build windows

package main

import (
	"context"
	"log/slog"
	"sync"

	"gosuda.org/ivnp/state"
)

func registerConfigReloadSignal(_ context.Context, _ string, _ *slog.LevelVar, _ *slog.Logger, _ func(*state.ConfigurationOperating), _ *sync.Mutex) {
	// SIGHUP is not supported on Windows.
}
