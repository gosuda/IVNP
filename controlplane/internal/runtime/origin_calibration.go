package noderuntime

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"log/slog"
	"net"
	"strings"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/netaddr"
	"gosuda.org/ivnp/state"
)

const (
	originCalibrationStartupMin  = 2 * time.Second
	originCalibrationStartupMax  = 8 * time.Second
	originCalibrationIntervalMin = 60 * time.Hour // 72h - 12h
	originCalibrationIntervalMax = 84 * time.Hour // 72h + 12h
	originCalibrationCooldown    = 5 * time.Minute
)

type originCalibrationTarget struct {
	fallbackAddr string
	sni          string
	profile      *dataplane.RouterOriginProfile
}

type originCalibrationKey struct {
	fallbackAddr string
	sni          string
}

type originCalibrationConfig struct {
	startupMin  time.Duration
	startupMax  time.Duration
	intervalMin time.Duration
	intervalMax time.Duration
	cooldown    time.Duration
	refreshFn   func(context.Context, originCalibrationTarget) error
}

func resolveCalibrationSNI(policy dataplane.VeilSNIServerPolicy, kind dataplane.VeilTransportKind) string {
	var fbHost string
	if host, _, err := net.SplitHostPort(strings.TrimSpace(policy.FallbackAddr)); err == nil {
		fbHost = host
	}
	if fbSNI, ok := normalizeCalibrationHostname(fbHost); ok && policy.AllowsHost(fbSNI, kind) {
		return fbSNI
	}
	for _, raw := range policy.CustomSNIs {
		if customSNI, ok := normalizeCalibrationHostname(raw); ok && policy.AllowsHost(customSNI, kind) {
			return customSNI
		}
	}
	for slotID := range uint16(dataplane.VeilMaxSNISlots) {
		if !policy.Slots.Has(slotID) {
			continue
		}
		if prof, ok := dataplane.VeilLookupSNISlot(slotID); ok {
			if slotSNI, ok := normalizeCalibrationHostname(prof.Host); ok && policy.AllowsHost(slotSNI, kind) {
				return slotSNI
			}
		}
	}
	if fbSNI, ok := normalizeCalibrationHostname(fbHost); ok {
		return fbSNI
	}
	return ""
}

func buildOriginCalibrationTargets(
	cfg state.ConfigurationOperating,
	options ControllerOptions,
	deterministic bool,
	vtlsMgr *dataplane.RouterVTLSManager,
	vtlsPolicy dataplane.VeilSNIServerPolicy,
	vquicMgr *dataplane.RouterVQUICManager,
	vquicPolicy dataplane.VeilSNIServerPolicy,
) []originCalibrationTarget {
	if deterministic || options.Transport != nil || !dataplane.RouterIsNativeSocketRuntime(options.SocketRuntime) || options.DisableOriginCalibration {
		return nil
	}

	profiles := make(map[originCalibrationKey]*dataplane.RouterOriginProfile, 2)
	targets := make([]originCalibrationTarget, 0, 2)

	addTarget := func(tr state.ConfigurationTransport, policy dataplane.VeilSNIServerPolicy, kind dataplane.VeilTransportKind, set func(*dataplane.RouterOriginProfile)) {
		if !isOriginCalibrationTransportEligible(cfg, options, tr) {
			return
		}
		fallbackAddr, _, _, ok := netaddr.ParsePublicHostPort(policy.FallbackAddr)
		if !ok {
			return
		}
		sni := resolveCalibrationSNI(policy, kind)
		if sni == "" {
			return
		}
		key := originCalibrationKey{fallbackAddr: fallbackAddr, sni: sni}
		profile, exists := profiles[key]
		if !exists {
			profile = &dataplane.RouterOriginProfile{}
			profiles[key] = profile
			targets = append(targets, originCalibrationTarget{
				fallbackAddr: fallbackAddr,
				sni:          sni,
				profile:      profile,
			})
		}
		set(profile)
	}

	if vtlsMgr != nil {
		addTarget(cfg.VTLS, vtlsPolicy, dataplane.VeilTransportVTLS, vtlsMgr.SetOriginProfile)
	}
	if vquicMgr != nil {
		addTarget(cfg.VQUIC, vquicPolicy, dataplane.VeilTransportVQUIC, vquicMgr.SetOriginProfile)
	}
	return targets
}

func isOriginCalibrationTransportEligible(cfg state.ConfigurationOperating, options ControllerOptions, tr state.ConfigurationTransport) bool {
	if !tr.Enabled || tr.OutboundOnly {
		return false
	}
	if isLoopbackOrLocalhostHost(tr.Bind.Host) {
		return false
	}
	if tr.Advertised.Host != "" {
		return hasPublicAdvertisedEndpoint(tr)
	}
	enableAutoNAT := !options.Embedded || options.AutoNAT
	return enableAutoNAT && requirePublicPeerAddresses(cfg.Network)
}

func hasPublicAdvertisedEndpoint(tr state.ConfigurationTransport) bool {
	host := strings.TrimSpace(tr.Advertised.Host)
	if host == "" {
		return false
	}
	clean := strings.TrimRight(host, ".")
	if clean == "" || netaddr.IsLocalhostName(clean) {
		return false
	}
	if netaddr.IsIPLiteral(host) || netaddr.IsIPLiteral(clean) {
		if clean != host {
			return false
		}
		ip, ok := netaddr.Parse(host)
		return ok && netaddr.IsPublicUnicast(ip)
	}
	return true
}

func isLoopbackOrLocalhostHost(raw string) bool {
	host := strings.TrimSpace(raw)
	if host == "" {
		return false
	}
	if netaddr.IsLoopbackHost(host) {
		return true
	}
	return netaddr.IsLocalhostName(host)
}

func normalizeCalibrationHostname(raw string) (string, bool) {
	clean := strings.TrimRight(strings.TrimSpace(raw), ".")
	if clean == "" || netaddr.IsIPLiteral(clean) || netaddr.IsLocalhostName(clean) {
		return "", false
	}
	return ascii.Lower(clean), true
}

func (d *Controller) runOriginCalibrationLoop() {
	runOriginCalibrationLoopWithConfig(
		d.ctx,
		d.originCalibrationTargets,
		d.originCalibrationWake,
		d.logger,
		originCalibrationConfig{
			startupMin:  originCalibrationStartupMin,
			startupMax:  originCalibrationStartupMax,
			intervalMin: originCalibrationIntervalMin,
			intervalMax: originCalibrationIntervalMax,
			cooldown:    originCalibrationCooldown,
			refreshFn: func(ctx context.Context, target originCalibrationTarget) error {
				return target.profile.Refresh(ctx, target.fallbackAddr, target.sni, d.socketControl)
			},
		},
	)
}

func (d *Controller) requestOriginCalibration() {
	if d == nil || d.originCalibrationWake == nil {
		return
	}
	select {
	case d.originCalibrationWake <- struct{}{}:
	default:
	}
}

func runOriginCalibrationLoopWithConfig(
	ctx context.Context,
	targets []originCalibrationTarget,
	wake <-chan struct{},
	logger *slog.Logger,
	cfg originCalibrationConfig,
) {
	if len(targets) == 0 || cfg.refreshFn == nil {
		return
	}
	timer := time.NewTimer(randomJitterDuration(cfg.startupMin, cfg.startupMax))
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}

	runPass := func() {
		for _, target := range targets {
			if ctx.Err() != nil {
				return
			}
			if err := cfg.refreshFn(ctx, target); err != nil && ctx.Err() == nil && logger != nil {
				logger.Debug("veil origin profile calibration failed", "fallback", target.fallbackAddr, "sni", target.sni, "error", err)
			}
		}
	}

	// Drain any wake queued during startup jitter since the initial pass runs now.
	select {
	case <-wake:
	default:
	}

	runPass()
	lastAttempt := time.Now()
	nextPeriodic := lastAttempt.Add(randomJitterDuration(cfg.intervalMin, cfg.intervalMax))
	pendingWake := false

	for {
		if ctx.Err() != nil {
			return
		}
		nextDue := nextPeriodic
		if pendingWake {
			cooldownDue := lastAttempt.Add(cfg.cooldown)
			if cooldownDue.Before(nextDue) {
				nextDue = cooldownDue
			}
		}
		timer.Reset(max(0, time.Until(nextDue)))

		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			pendingWake = false
			runPass()
			lastAttempt = time.Now()
			nextPeriodic = lastAttempt.Add(randomJitterDuration(cfg.intervalMin, cfg.intervalMax))
		case <-wake:
			timer.Stop()
			if time.Since(lastAttempt) < cfg.cooldown {
				pendingWake = true
				continue
			}
			pendingWake = false
			runPass()
			lastAttempt = time.Now()
			nextPeriodic = lastAttempt.Add(randomJitterDuration(cfg.intervalMin, cfg.intervalMax))
		}
	}
}

func randomJitterDuration(minD, maxD time.Duration) time.Duration {
	if maxD <= minD {
		return max(0, minD)
	}
	span := uint64(maxD - minD)
	var b [8]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return minD + time.Duration(span/2)
	}
	return minD + time.Duration(binary.LittleEndian.Uint64(b[:])%(span+1))
}
