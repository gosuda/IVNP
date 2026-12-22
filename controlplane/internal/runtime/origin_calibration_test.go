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
		DBVersion:    dataplane.VeilSNIDBVersion,
		FallbackAddr: "198.51.100.10:443",
		Slots:        slot0,
	}
	if got := resolveCalibrationSNI(p3, dataplane.VeilTransportVTLS); got != prof0.Host {
		t.Fatalf("p3 SNI = %q, want %q", got, prof0.Host)
	}

	// 4. Deprecated slot (slot 1 oscdn.apple.com) is skipped in favor of active slot 2 (mesu.apple.com).
	var deprecatedAndActive dataplane.VeilSNISlotBitset
	deprecatedAndActive.Set(1)
	deprecatedAndActive.Set(2)
	prof2, ok := dataplane.VeilLookupSNISlot(2)
	if !ok {
		t.Fatal("expected SNI slot 2")
	}
	pDeprecated := dataplane.VeilSNIServerPolicy{
		DBVersion:    dataplane.VeilSNIDBVersion,
		FallbackAddr: "198.51.100.10:443",
		Slots:        deprecatedAndActive,
	}
	if got := resolveCalibrationSNI(pDeprecated, dataplane.VeilTransportVTLS); got != prof2.Host {
		t.Fatalf("deprecated+active slot SNI = %q, want active slot %q", got, prof2.Host)
	}

	// 5. TCP-only slot (slot 0) is skipped for VQUIC in favor of a QUIC-capable slot (slot 10).
	var tcpAndQuic dataplane.VeilSNISlotBitset
	tcpAndQuic.Set(0)
	tcpAndQuic.Set(10)
	prof10, ok := dataplane.VeilLookupSNISlot(10)
	if !ok {
		t.Fatal("expected SNI slot 10")
	}
	pQuic := dataplane.VeilSNIServerPolicy{
		DBVersion:    dataplane.VeilSNIDBVersion,
		FallbackAddr: "198.51.100.10:443",
		Slots:        tcpAndQuic,
	}
	if got := resolveCalibrationSNI(pQuic, dataplane.VeilTransportVQUIC); got != prof10.Host {
		t.Fatalf("VQUIC slot SNI = %q, want QUIC slot %q", got, prof10.Host)
	}

	// 6. Non-allowed FallbackAddr hostname without CustomSNIs/Slots falls back to FallbackAddr hostname.
	p4 := dataplane.VeilSNIServerPolicy{
		FallbackAddr: "origin.example.net:443",
	}
	if got := resolveCalibrationSNI(p4, dataplane.VeilTransportVTLS); got != "origin.example.net" {
		t.Fatalf("p4 SNI = %q, want origin.example.net", got)
	}

	// 7. IP-literal FallbackAddr with no CustomSNIs and no Slots returns empty string.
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

	// Shared fallback target across VTLS + VQUIC deduplicates to 1 target & 1 profile.
	targets := buildOriginCalibrationTargets(baseCfg, ControllerOptions{}, false, vtlsMgr, policy, vquicMgr, policy)
	if len(targets) != 1 || targets[0].fallbackAddr != "fonts.gstatic.com:443" || targets[0].sni != "fonts.gstatic.com" || targets[0].profile == nil {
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

	// Guard: unadvertised embedded node without AutoNAT (e.g. default IVNPNetwork()) is excluded.
	if got := buildOriginCalibrationTargets(baseCfg, ControllerOptions{Embedded: true, AutoNAT: false}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("unadvertised embedded without AutoNAT targets = %d, want 0", len(got))
	}
	// Embedded node with AutoNAT enabled on PublicOnly IS eligible.
	if got := buildOriginCalibrationTargets(baseCfg, ControllerOptions{Embedded: true, AutoNAT: true}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 1 {
		t.Fatalf("embedded with AutoNAT + PublicOnly targets = %d, want 1", len(got))
	}

	// Guard: private-policy node without public Advertised endpoint is excluded (both embedded and non-embedded).
	privatePolicyCfg := baseCfg
	privatePolicyCfg.Network.PeerAddressPolicy = state.ConfigurationPeerAddressPolicyAny
	if got := buildOriginCalibrationTargets(privatePolicyCfg, ControllerOptions{Embedded: true}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("embedded private-policy unadvertised targets = %d, want 0", len(got))
	}
	if got := buildOriginCalibrationTargets(privatePolicyCfg, ControllerOptions{Embedded: false}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("non-embedded private-policy unadvertised targets = %d, want 0", len(got))
	}
	// Guard: explicit private LAN Advertised endpoint is excluded.
	lanAdvCfg := baseCfg
	lanAdvCfg.VTLS.Advertised = state.ConfigurationEndpoint{Host: "192.168.1.5", Port: 443}
	lanAdvCfg.VQUIC.Advertised = state.ConfigurationEndpoint{Host: "10.0.0.5", Port: 443}
	if got := buildOriginCalibrationTargets(lanAdvCfg, ControllerOptions{Embedded: false}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 0 {
		t.Fatalf("private LAN advertised targets = %d, want 0", len(got))
	}
	// Explicit public Advertised endpoint IS eligible even under PeerAddressPolicyAny / Embedded.
	pubAdvCfg := privatePolicyCfg
	pubAdvCfg.VTLS.Advertised = state.ConfigurationEndpoint{Host: "203.0.113.10", Port: 443}
	if got := buildOriginCalibrationTargets(pubAdvCfg, ControllerOptions{Embedded: true}, false, vtlsMgr, policy, vquicMgr, policy); len(got) != 1 {
		t.Fatalf("embedded public-advertised targets = %d, want 1", len(got))
	}

	// Guard: private/zoned/localhost/trailing-dot-IP/non-canonical-port fallback targets rejected.
	for _, badFB := range []string{
		"127.0.0.1:443",
		"127.0.0.1.:443",
		"10.0.0.1:443",
		"localhost.:443",
		"[fe80::1%eth0]:443",
		"fonts.gstatic.com:+443",
		"fonts.gstatic.com:0443",
	} {
		badPolicy := dataplane.VeilSNIServerPolicy{FallbackAddr: badFB, CustomSNIs: []string{"fonts.gstatic.com"}}
		if got := buildOriginCalibrationTargets(baseCfg, ControllerOptions{}, false, vtlsMgr, badPolicy, vquicMgr, badPolicy); len(got) != 0 {
			t.Fatalf("bad fallback %q produced %d targets, want 0", badFB, len(got))
		}
	}
}

func TestOriginCalibrationLoopStartupDeferredCooldownAndPeriodic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var profile dataplane.RouterOriginProfile
		targets := []originCalibrationTarget{{
			fallbackAddr: "fonts.gstatic.com:443",
			sni:          "fonts.gstatic.com",
			profile:      &profile,
		}}
		wake := make(chan struct{}, 1)

		var calls atomic.Int32
		var failNext atomic.Bool
		var lastSuccessCall atomic.Int32

		done := make(chan struct{})
		go func() {
			defer close(done)
			runOriginCalibrationLoopWithConfig(ctx, targets, wake, nil, originCalibrationConfig{
				startupMin:  5 * time.Second,
				startupMax:  5 * time.Second,
				intervalMin: 72 * time.Hour,
				intervalMax: 72 * time.Hour,
				cooldown:    5 * time.Minute,
				refreshFn: func(_ context.Context, target originCalibrationTarget) error {
					n := calls.Add(1)
					if target.profile == nil || target.profile.Calibrated() {
						return errTransientOriginTimeout
					}
					if failNext.Load() {
						return errTransientOriginTimeout
					}
					lastSuccessCall.Store(n)
					return nil
				},
			})
		}()

		advance := func(d time.Duration) {
			<-time.After(d)
			synctest.Wait()
		}

		// 1. Before startup delay: 0 calls; a wake queued during startup is coalesced into the initial pass.
		advance(2 * time.Second)
		if got := calls.Load(); got != 0 {
			t.Fatalf("calls before startup delay = %d, want 0", got)
		}
		wake <- struct{}{}

		// 2. Startup refresh fails (e.g. cold boot offline); NotifyNetworkChange fires 1m later.
		failNext.Store(true)
		advance(3 * time.Second)
		if got := calls.Load(); got != 1 || lastSuccessCall.Load() != 0 {
			t.Fatalf("after failed startup: calls=%d lastSuccess=%d, want 1/0", got, lastSuccessCall.Load())
		}

		// 3. Burst of wakes within the 5m cooldown defers rather than firing immediately or dropping.
		failNext.Store(false)
		advance(1 * time.Minute)
		wake <- struct{}{}
		synctest.Wait()
		advance(1 * time.Minute)
		wake <- struct{}{}
		synctest.Wait()
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls during 5m cooldown burst = %d, want 1", got)
		}

		// 4. Once remaining 3m of cooldown elapses, the deferred trailing refresh runs automatically!
		advance(3 * time.Minute)
		if got := calls.Load(); got != 2 || lastSuccessCall.Load() != 2 {
			t.Fatalf("after deferred cooldown expiry: calls=%d lastSuccess=%d, want 2/2", got, lastSuccessCall.Load())
		}

		// 5. Wake after >= 5m cooldown runs immediately; transient failure does not stall loop.
		failNext.Store(true)
		advance(6 * time.Minute)
		wake <- struct{}{}
		synctest.Wait()
		if got := calls.Load(); got != 3 || lastSuccessCall.Load() != 2 {
			t.Fatalf("after cooldown wake failure: calls=%d lastSuccess=%d, want 3/2", got, lastSuccessCall.Load())
		}

		// 6. Periodic 72h tick fires cleanly even without wakes.
		failNext.Store(false)
		advance(72 * time.Hour)
		if got := calls.Load(); got != 4 || lastSuccessCall.Load() != 4 {
			t.Fatalf("after 72h periodic tick: calls=%d lastSuccess=%d, want 4/4", got, lastSuccessCall.Load())
		}

		// Clean shutdown via context cancellation with zero leaked goroutines.
		cancel()
		synctest.Wait()
		<-done
	})
}
