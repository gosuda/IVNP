//go:build !windows

package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"gosuda.org/ivnp/state"
)

func registerConfigReloadSignal(ctx context.Context, configPath string, level *slog.LevelVar, logger *slog.Logger, overrideConfig func(*state.ConfigurationOperating), configMu *sync.Mutex) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		defer signal.Stop(hup)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				reloadConfigLogLevel(configPath, level, logger, overrideConfig, configMu)
			}
		}
	}()
}

func reloadConfigLogLevel(configPath string, level *slog.LevelVar, logger *slog.Logger, overrideConfig func(*state.ConfigurationOperating), configMu *sync.Mutex) {
	if configMu != nil {
		configMu.Lock()
		defer configMu.Unlock()
	}
	logger.Info("reloading configuration", "path", configPath)
	reloaded, err := state.ConfigurationLoadOperating(configPath)
	if err != nil {
		logger.Error("failed to reload configuration", "error", err)
		return
	}
	if overrideConfig != nil {
		overrideConfig(&reloaded)
	}
	if reloaded.Log.Level != "" && level != nil {
		setLoggerLevel(level, reloaded.Log.Level)
		logger.Info("log level updated", "level", reloaded.Log.Level)
	}
}
