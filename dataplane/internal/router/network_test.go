package router

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
)

type stubVirtualSocketRuntime struct{}

func (stubVirtualSocketRuntime) ListenStream(context.Context, Endpoint) (net.Listener, error) {
	return nil, net.ErrClosed
}

func (stubVirtualSocketRuntime) DialStream(context.Context, Endpoint) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (stubVirtualSocketRuntime) ListenUDP(context.Context, Endpoint) (UDPSocket, error) {
	return nil, net.ErrClosed
}

func TestHardenedTCPConfigAndNativeRuntimeDetection(t *testing.T) {
	var lc net.ListenConfig
	lc.SetMultipathTCP(true)
	hardenedLC := hardenTCPListenConfig(lc)
	if hardenedLC.MultipathTCP() {
		t.Fatal("hardenTCPListenConfig did not disable MultipathTCP")
	}
	if hardenedLC.KeepAlive != -1 {
		t.Fatalf("hardenTCPListenConfig KeepAlive = %v, want -1", hardenedLC.KeepAlive)
	}
	if !lc.MultipathTCP() || lc.KeepAlive != 0 {
		t.Fatal("hardenTCPListenConfig mutated caller ListenConfig")
	}

	calledControl := false
	controlFn := func(string, string, syscall.RawConn) error {
		calledControl = true
		return nil
	}
	explicitLC := net.ListenConfig{
		KeepAlive: 30 * time.Second,
		Control:   controlFn,
	}
	explicitLC.SetMultipathTCP(true)
	hardenedExplicitLC := hardenTCPListenConfig(explicitLC)
	if hardenedExplicitLC.MultipathTCP() {
		t.Fatal("hardenTCPListenConfig must disable MultipathTCP even with explicit KeepAlive")
	}
	if hardenedExplicitLC.KeepAlive != 30*time.Second {
		t.Fatalf("hardenTCPListenConfig overwrote explicit KeepAlive: got %v", hardenedExplicitLC.KeepAlive)
	}
	if hardenedExplicitLC.Control == nil {
		t.Fatal("hardenTCPListenConfig dropped caller Control hook")
	}
	_ = hardenedExplicitLC.Control("", "", nil)
	if !calledControl {
		t.Fatal("hardenTCPListenConfig did not preserve caller Control hook")
	}

	kaConfigLC := net.ListenConfig{
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 20 * time.Second},
	}
	hardenedKAConfigLC := hardenTCPListenConfig(kaConfigLC)
	if !hardenedKAConfigLC.KeepAliveConfig.Enable || hardenedKAConfigLC.KeepAlive != 0 {
		t.Fatalf("hardenTCPListenConfig altered explicit KeepAliveConfig: %+v KeepAlive=%v", hardenedKAConfigLC.KeepAliveConfig, hardenedKAConfigLC.KeepAlive)
	}

	var d net.Dialer
	d.SetMultipathTCP(true)
	hardenedD := hardenTCPDialer(d)
	if hardenedD.MultipathTCP() {
		t.Fatal("hardenTCPDialer did not disable MultipathTCP")
	}
	if hardenedD.KeepAlive != -1 {
		t.Fatalf("hardenTCPDialer KeepAlive = %v, want -1", hardenedD.KeepAlive)
	}

	explicitD := net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 45 * time.Second,
		Control:   controlFn,
	}
	explicitD.SetMultipathTCP(true)
	hardenedExplicitD := hardenTCPDialer(explicitD)
	if hardenedExplicitD.MultipathTCP() {
		t.Fatal("hardenTCPDialer must disable MultipathTCP even with explicit KeepAlive")
	}
	if hardenedExplicitD.KeepAlive != 45*time.Second || hardenedExplicitD.Timeout != 5*time.Second || hardenedExplicitD.Control == nil {
		t.Fatalf("hardenTCPDialer altered explicit dialer settings: %+v", hardenedExplicitD)
	}

	kaConfigD := net.Dialer{
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 25 * time.Second},
	}
	hardenedKAConfigD := hardenTCPDialer(kaConfigD)
	if !hardenedKAConfigD.KeepAliveConfig.Enable || hardenedKAConfigD.KeepAlive != 0 {
		t.Fatalf("hardenTCPDialer altered explicit KeepAliveConfig: %+v KeepAlive=%v", hardenedKAConfigD.KeepAliveConfig, hardenedKAConfigD.KeepAlive)
	}

	var nilNative *NativeSocketRuntime
	var nilMux *SharedPortMux
	nativeMux := NewSharedPortMux(&NativeSocketRuntime{})
	virtualMux := NewSharedPortMux(stubVirtualSocketRuntime{})
	if !IsNativeSocketRuntime(nil) {
		t.Fatal("IsNativeSocketRuntime(nil) = false, want true")
	}
	if IsNativeSocketRuntime(nilNative) {
		t.Fatal("IsNativeSocketRuntime(typed-nil *NativeSocketRuntime) = true, want false")
	}
	if IsNativeSocketRuntime(nilMux) {
		t.Fatal("IsNativeSocketRuntime(typed-nil *SharedPortMux) = true, want false")
	}
	if !IsNativeSocketRuntime(&NativeSocketRuntime{}) {
		t.Fatal("IsNativeSocketRuntime(&NativeSocketRuntime{}) = false, want true")
	}
	if !IsNativeSocketRuntime(nativeMux) {
		t.Fatal("IsNativeSocketRuntime(SharedPortMux(native)) = false, want true")
	}
	if IsNativeSocketRuntime(stubVirtualSocketRuntime{}) {
		t.Fatal("IsNativeSocketRuntime(virtual) = true, want false")
	}
	if IsNativeSocketRuntime(virtualMux) {
		t.Fatal("IsNativeSocketRuntime(SharedPortMux(virtual)) = true, want false")
	}

	// NativeSocketControl extracts Dialer.Control through SharedPortMux and handles nil/virtual runtimes.
	if NativeSocketControl(nil) != nil || NativeSocketControl(nilNative) != nil || NativeSocketControl(nilMux) != nil || NativeSocketControl(stubVirtualSocketRuntime{}) != nil {
		t.Fatal("NativeSocketControl returned non-nil for nil/virtual runtime")
	}
	ctrlRT := &NativeSocketRuntime{Dialer: net.Dialer{Control: controlFn}}
	ctrlMux := NewSharedPortMux(ctrlRT)
	if extracted := NativeSocketControl(ctrlMux); extracted == nil {
		t.Fatal("NativeSocketControl(SharedPortMux(ctrlRT)) = nil, want control hook")
	} else {
		calledControl = false
		_ = extracted("", "", nil)
		if !calledControl {
			t.Fatal("extracted NativeSocketControl did not invoke underlying hook")
		}
	}

	var nilOrigin *OriginProfile
	if nilOrigin.Calibrated() {
		t.Fatal("nil OriginProfile.Calibrated() = true, want false")
	}
	if err := nilOrigin.Refresh(t.Context(), "example.com:443", "example.com", nil); err == nil {
		t.Fatal("nil OriginProfile.Refresh succeeded, want error")
	}
}

func TestNativeSocketRuntimeUsesStandardSockets(t *testing.T) {
	runtime := &NativeSocketRuntime{}
	listener, err := runtime.ListenStream(context.Background(), Endpoint{Network: "tcp", Address: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()
	conn, err := runtime.DialStream(context.Background(), Endpoint{Network: "tcp", Address: listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case server := <-accepted:
		server.Close()
	case err := <-acceptErr:
		t.Fatal(err)
	}

	packet, err := runtime.ListenUDP(context.Background(), Endpoint{Network: "udp4", Address: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if packet.LocalAddr() == nil {
		t.Fatal("packet listener has no local address")
	}
}
