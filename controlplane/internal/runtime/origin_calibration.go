package noderuntime

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"log/slog"
	"net"
	"strconv"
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
	cache        *dataplane.VeilOriginProfileCache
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
		if customSNI, ok := normalizeCalibrationHostname(raw); ok {
			return customSNI
		}
	}
	for slotID := range uint16(dataplane.VeilMaxSNISlots) {
		if !policy.Slots.Has(slotID) {
			continue
		}
		if prof, ok := dataplane.VeilLookupSNISlot(slotID); ok && prof.MatchesTransport(kind) {
			if slotSNI, ok := normalizeCalibrationHostname(prof.Host); ok {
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

	caches := make(map[originCalibrationKey]*dataplane.VeilOriginProfileCache, 2)
	targets := make([]originCalibrationTarget, 0, 2)

	addTarget := func(tr state.ConfigurationTransport, policy dataplane.VeilSNIServerPolicy, kind dataplane.VeilTransportKind, set func(*dataplane.VeilOriginProfileCache)) {
		if !isOriginCalibrationTransportEligible(cfg, options, tr) {
			return
		}
		fallbackAddr, ok := validatePublicFallbackAddr(policy.FallbackAddr)
		if !ok {
			return
		}
		sni := resolveCalibrationSNI(policy, kind)
		if sni == "" {
			return
		}
		key := originCalibrationKey{fallbackAddr: fallbackAddr, sni: sni}
		cache, exists := caches[key]
		if !exists {
			cache = &dataplane.VeilOriginProfileCache{}
			caches[key] = cache
			targets = append(targets, originCalibrationTarget{
				fallbackAddr: fallbackAddr,
				sni:          sni,
				cache:        cache,
			})
		}
		set(cache)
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
	if tr.Advertised.Host != "" && isLoopbackOrLocalhostHost(tr.Advertised.Host) {
		return false
	}
	if !requirePublicPeerAddresses(cfg.Network) && !hasPublicAdvertisedEndpoint(tr) && options.Embedded {
		return false
	}
	return true
}

func hasPublicAdvertisedEndpoint(tr state.ConfigurationTransport) bool {
	host := strings.TrimSpace(tr.Advertised.Host)
	if host == "" {
		return false
	}
	if ip, ok := netaddr.Parse(host); ok {
		return netaddr.IsPublicUnicast(ip)
	}
	if netaddr.IsIPLiteral(host) {
		return false
	}
	clean := strings.TrimRight(host, ".")
	return clean != "" && !isCalibrationLocalhost(clean)
}

func isLoopbackOrLocalhostHost(raw string) bool {
	host := strings.TrimSpace(raw)
	if host == "" {
		return false
	}
	if netaddr.IsLoopbackHost(host) {
		return true
	}
	clean := strings.TrimRight(host, ".")
	return isCalibrationLocalhost(clean)
}

func validatePublicFallbackAddr(addr string) (string, bool) {
	target := strings.TrimSpace(addr)
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return "", false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", false
	}
	cleanHost := strings.TrimRight(host, ".")
	if cleanHost == "" || isCalibrationLocalhost(cleanHost) {
		return "", false
	}
	if netaddr.IsIPLiteral(host) {
		ip, ok := netaddr.Parse(host)
		if !ok || !netaddr.IsPublicUnicast(ip) {
			return "", false
		}
	}
	return target, true
}

func normalizeCalibrationHostname(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	clean := strings.TrimRight(trimmed, ".")
	if clean == "" || netaddr.IsIPLiteral(trimmed) || netaddr.IsIPLiteral(clean) || isCalibrationLocalhost(clean) {
		return "", false
	}
	return ascii.Lower(clean), true
}

func isCalibrationLocalhost(host string) bool {
	return ascii.EqualFold(host, "localhost") || ascii.HasSuffixFold(host, ".localhost")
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
				return target.cache.Refresh(ctx, target.fallbackAddr, target.sni, d.socketControl, true)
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

	lastAttempt := time.Now()
	runPass()

	for {
		timer.Reset(randomJitterDuration(cfg.intervalMin, cfg.intervalMax))
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			lastAttempt = time.Now()
			runPass()
		case <-wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if time.Since(lastAttempt) < cfg.cooldown {
				continue
			}
			lastAttempt = time.Now()
			runPass()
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
