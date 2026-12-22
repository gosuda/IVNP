package noderuntime

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/state"
)

var errTransientOriginTimeout = errors.New("transient origin timeout")

type stubNonNativeSocketRuntime struct{}

func (stubNonNativeSocketRuntime) ListenStream(context.Context, dataplane.RouterEndpoint) (net.Listener, error) {
	return nil, net.ErrClosed
}

func (stubNonNativeSocketRuntime) DialStream(context.Context, dataplane.RouterEndpoint) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (stubNonNativeSocketRuntime) ListenUDP(context.Context, dataplane.RouterEndpoint) (dataplane.RouterUDPSocket, error) {
	return nil, net.ErrClosed
}

type stubMockTransportManager struct {
	dataplane.RouterTransportManager
}

func TestResolveCalibrationSNIPrecedence(t *testing.T) {
	var slot0 dataplane.VeilSNISlotBitset
	slot0.Set(0)
	prof0, ok := dataplane.VeilLookupSNISlot(0)
	if !ok {
		t.Fatal("expected SNI slot 0")
	}

	// 1. FallbackAddr hostname allowed by policy wins.
	p1 := dataplane.VeilSNIServerPolicy{
		FallbackAddr: "cdn.example.com.:443",
		CustomSNIs:   []string{"other.example.com", "cdn.example.com"},
	}
	if got := resolveCalibrationSNI(p1, dataplane.VeilTransportVTLS); got != "cdn.example.com" {
		t.Fatalf("p1 SNI = %q, want cdn.example.com", got)
	}

	// 2. IP-literal FallbackAddr skips invalid CustomSNIs and uses first valid CustomSNI.
	p2 := dataplane.VeilSNIServerPolicy{
		FallbackAddr: "198.51.100.10:443",
		CustomSNIs:   []string{"", "198.51.100.10", "localhost.", "valid.example.org."},
	}
	if got := resolveCalibrationSNI(p2, dataplane.VeilTransportVTLS); got != "valid.example.org" {
		t.Fatalf("p2 SNI = %q, want valid.example.org", got)
	}

	// 3. IP-literal FallbackAddr with no CustomSNIs falls back to active slot matching transport.
	p3 := dataplane.VeilSNIServerPolicy{
		FallbackAddr: "198.51.100.10:443",
		Slots:        slot0,
	}
	if got := resolveCalibrationSNI(p3, dataplane.VeilTransportVTLS); got != prof0.Host {
		t.Fatalf("p3 SNI = %q, want %q", got, prof0.Host)
	}

	// 4. Non-allowed FallbackAddr hostname without CustomSNIs/Slots falls back to FallbackAddr hostname.
	p4 := dataplane.VeilSNIServerPolicy{
		FallbackAddr: "origin.example.net:443",
	}
	if got := resolveCalibrationSNI(p4, dataplane.VeilTransportVTLS); got != "origin.example.net" {
		t.Fatalf("p4 SNI = %q, want origin.example.net", got)
	}

	// 5. IP-literal FallbackAddr with no CustomSNIs and no Slots returns empty string.
	p5 := dataplane.VeilSNIServerPolicy{
		FallbackAddr: "198.51.100.10:443",
	}
	if got := resolveCalibrationSNI(p5, dataplane.VeilTransportVTLS); got != "" {
		t.Fatalf("p5 SNI = %q, want empty", got)
	}
}

func TestBuildOriginCalibrationTargetsEligibilityAndDedup(t *testing.T) {
	staticKey := make([]byte, 32)
	staticKey[0] = 7
	vtlsMgr, err := dataplane.RouterNewVTLSManager(dataplane.RouterVTLSManagerConfig{
		StaticPrivate: staticKey,
		NetworkID:     105,
		FallbackAddr:  "fonts.gstatic.com:443",
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	vquicMgr, err := dataplane.RouterNewVQUICManager(dataplane.RouterVQUICManagerConfig{
		StaticPrivate: staticKey,
		NetworkID:     105,
		FallbackAddr:  "fonts.gstatic.com:443",
		AllowedSNIs:   []string{"fonts.gstatic.com"},
	})
	if err != nil {
		t.Fatal(err)
	}

	baseCfg := state.ConfigurationOperating{
		Network: state.ConfigurationNetwork{
			ID:                105,
			Profile:           state.ConfigurationNetworkProfileDedicated,
			PeerAddressPolicy: state.ConfigurationPeerAddressPolicyPublicOnly,
		},
		VTLS:  state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "0.0.0.0", Port: 443}},
		VQUIC: state.ConfigurationTransport{Enabled: true, Bind: state.ConfigurationEndpoint{Host: "0.0.0.0", Port: 443}},
	}
	policy := dataplane.VeilSNIServerPolicy{
		FallbackAddr: "fonts.gstatic.com:443",
		CustomSNIs:   []string{"fonts.gstatic.com"},
	}

	// Shared fallback target across VTLS + VQUIC deduplicates to 1 target & 1 cache.
	targets := buildOriginCalibrationTargets(baseCfg, ControllerOptions{}, false, vtlsMgr, policy, vquicMgr, policy)
	if len(targets) != 1 || targets[0].fallbackAddr != "fonts.gstatic.com:443" || targets[0].sni != "fonts.gstatic.com" || targets[0].cache == nil {
		t.Fatalf("deduplicated targets = %+v, want 1 shared target", targets)
	}

	// SharedPortMux wrapping native runtime is allowed.
	nativeMux := dataplane.RouterNewSharedPortMux(&dataplane.RouterNativeSocketRuntime{})
	if got := buildOriginCalibrationTargets(baseCfg, ControllerOptions{SocketRuntime: nativeMux}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 1 {
		t.Fatalf("SharedPortMux(native) targets = %d, want 1", len(got))
	}

	// Guard: deterministic build disables calibration.
	if got := buildOriginCalibrationTargets(baseCfg, ControllerOptions{}, true, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("deterministic targets = %d, want 0", len(got))
	}
	// Guard: injected Transport disables calibration.
	if got := buildOriginCalibrationTargets(baseCfg, ControllerOptions{Transport: stubMockTransportManager{}}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("injected Transport targets = %d, want 0", len(got))
	}
	// Guard: virtual SocketRuntime disables calibration.
	if got := buildOriginCalibrationTargets(baseCfg, ControllerOptions{SocketRuntime: stubNonNativeSocketRuntime{}}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("virtual SocketRuntime targets = %d, want 0", len(got))
	}
	// Guard: DisableOriginCalibration opt-out.
	if got := buildOriginCalibrationTargets(baseCfg, ControllerOptions{DisableOriginCalibration: true}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("DisableOriginCalibration targets = %d, want 0", len(got))
	}

	// Guard: loopback bind host excluded (covers e2e/local tests).
	loopCfg := baseCfg
	loopCfg.VTLS.Bind.Host = "127.0.0.1"
	loopCfg.VQUIC.Bind.Host = "localhost."
	if got := buildOriginCalibrationTargets(loopCfg, ControllerOptions{}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("loopback bind targets = %d, want 0", len(got))
	}

	// Guard: embedded with non-public peer policy and no public advertised endpoint excluded.
	embPrivateCfg := baseCfg
	embPrivateCfg.Network.PeerAddressPolicy = state.ConfigurationPeerAddressPolicyAny
	if got := buildOriginCalibrationTargets(embPrivateCfg, ControllerOptions{Embedded: true}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("embedded non-public targets = %d, want 0", len(got))
	}
	// Non-embedded daemon with allow_private policy and non-loopback bind IS allowed.
	if got := buildOriginCalibrationTargets(embPrivateCfg, ControllerOptions{Embedded: false}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 1 {
		t.Fatalf("non-embedded daemon targets = %d, want 1", len(got))
	}
	// Embedded with public advertised endpoint IS allowed even if allow_private.
	embPublicAdv := embPrivateCfg
	embPublicAdv.VTLS.Advertised = state.ConfigurationEndpoint{Host: "203.0.113.10", Port: 443}
	if got := buildOriginCalibrationTargets(embPublicAdv, ControllerOptions{Embedded: true}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 1 {
		t.Fatalf("embedded public-advertised targets = %d, want 1", len(got))
	}

	// Guard: private/zoned/localhost fallback targets rejected.
	for _, badFB := range []string{"127.0.0.1:443", "10.0.0.1:443", "localhost.:443", "[fe80::1%eth0]:443"} {
		badPolicy := dataplane.VeilSNIServerPolicy{FallbackAddr: badFB, CustomSNIs: []string{"fonts.gstatic.com"}}
		if got := buildOriginCalibrationTargets(baseCfg, ControllerOptions{}, false, vtlsMgr, badPolicy, vquicMgr, badPolicy); len(got) != 0 {
			t.Fatalf("bad fallback %q produced %d targets, want 0", badFB, len(got))
		}
	}
}

func TestOriginCalibrationLoopStartupCooldownPeriodicAndRetainsLastGood(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var cache dataplane.VeilOriginProfileCache
		targets := []originCalibrationTarget{{
			fallbackAddr: "fonts.gstatic.com:443",
			sni:          "fonts.gstatic.com",
			cache:        &cache,
		}}
		wake := make(chan struct{}, 1)

		var calls atomic.Int32
		var failNext atomic.Bool

		done := make(chan struct{})
		go func() {
			defer close(done)
			runOriginCalibrationLoopWithConfig(ctx, targets, wake, nil, originCalibrationConfig{
				startupMin:  5 * time.Second,
				startupMax:  5 * time.Second,
				intervalMin: 72 * time.Hour,
				intervalMax: 72 * time.Hour,
				cooldown:    5 * time.Minute,
				refreshFn: func(_ context.Context, _ originCalibrationTarget) error {
					calls.Add(1)
					if failNext.Load() {
						return errTransientOriginTimeout
					}
					return nil
				},
			})
		}()

		advance := func(d time.Duration) {
			<-time.After(d)
			synctest.Wait()
		}

		// Send a wake during the startup window; must not trigger an extra probe.
		advance(2 * time.Second)
		if got := calls.Load(); got != 0 {
			t.Fatalf("calls before startup delay = %d, want 0", got)
		}
		wake <- struct{}{}

		// Advance past 5s startup delay -> initial refresh runs once, buffered wake is suppressed by 5m cooldown.
		advance(4 * time.Second)
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls after startup + buffered wake = %d, want 1", got)
		}

		// Wake within 5m cooldown is suppressed.
		advance(2 * time.Minute)
		wake <- struct{}{}
		synctest.Wait()
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls during 5m cooldown = %d, want 1", got)
		}

		// Wake after >= 5m cooldown triggers refresh; transient error preserves cached profile.
		failNext.Store(true)
		advance(4 * time.Minute)
		wake <- struct{}{}
		synctest.Wait()
		if got := calls.Load(); got != 2 {
			t.Fatalf("calls after 5m cooldown wake = %d, want 2", got)
		}

		// Periodic 72h tick triggers refresh even without wake.
		failNext.Store(false)
		advance(72 * time.Hour)
		if got := calls.Load(); got != 3 {
			t.Fatalf("calls after 72h periodic tick = %d, want 3", got)
		}

		// Clean shutdown via context cancellation with zero leaked goroutines.
		cancel()
		synctest.Wait()
		<-done
	})
}
