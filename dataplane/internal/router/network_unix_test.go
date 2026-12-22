//go:build unix

package router

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func getTCPConnKeepAlive(t *testing.T, conn net.Conn) int {
	t.Helper()
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("conn type = %T, want *net.TCPConn", conn)
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var val int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		val, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE)
	}); err != nil {
		t.Fatalf("raw.Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("getsockopt(SO_KEEPALIVE): %v", sockErr)
	}
	return val
}

func TestNativeSocketRuntimeDisablesKernelKeepAliveByDefault(t *testing.T) {
	rt := &NativeSocketRuntime{}
	ln, err := rt.ListenStream(t.Context(), Endpoint{Network: "tcp4", Address: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("ListenStream: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			acceptErr <- aErr
			return
		}
		accepted <- c
	}()

	clientConn, err := rt.DialStream(t.Context(), Endpoint{Network: "tcp4", Address: ln.Addr().String()})
	if err != nil {
		t.Fatalf("DialStream: %v", err)
	}
	defer clientConn.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
		defer serverConn.Close()
	case err = <-acceptErr:
		t.Fatalf("Accept: %v", err)
	}

	if got := getTCPConnKeepAlive(t, clientConn); got != 0 {
		t.Fatalf("default dialed TCPConn SO_KEEPALIVE = %d, want 0", got)
	}
	if got := getTCPConnKeepAlive(t, serverConn); got != 0 {
		t.Fatalf("default accepted TCPConn SO_KEEPALIVE = %d, want 0", got)
	}
}

func TestNativeSocketRuntimePreservesExplicitKeepAlive(t *testing.T) {
	rt := &NativeSocketRuntime{
		Dialer:       net.Dialer{KeepAlive: 30 * time.Second},
		ListenConfig: net.ListenConfig{KeepAlive: 30 * time.Second},
	}
	ln, err := rt.ListenStream(context.Background(), Endpoint{Network: "tcp4", Address: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("ListenStream: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			acceptErr <- aErr
			return
		}
		accepted <- c
	}()

	clientConn, err := rt.DialStream(t.Context(), Endpoint{Network: "tcp4", Address: ln.Addr().String()})
	if err != nil {
		t.Fatalf("DialStream: %v", err)
	}
	defer clientConn.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
		defer serverConn.Close()
	case err = <-acceptErr:
		t.Fatalf("Accept: %v", err)
	}

	if got := getTCPConnKeepAlive(t, clientConn); got == 0 {
		t.Fatal("explicit KeepAlive dialed TCPConn SO_KEEPALIVE = 0, want non-zero")
	}
	if got := getTCPConnKeepAlive(t, serverConn); got == 0 {
		t.Fatal("explicit KeepAlive accepted TCPConn SO_KEEPALIVE = 0, want non-zero")
	}
}

func TestNativeSocketRuntimePreservesExplicitKeepAliveConfig(t *testing.T) {
	kaCfg := net.KeepAliveConfig{Enable: true, Idle: 20 * time.Second, Interval: 5 * time.Second, Count: 3}
	rt := &NativeSocketRuntime{
		Dialer:       net.Dialer{KeepAliveConfig: kaCfg},
		ListenConfig: net.ListenConfig{KeepAliveConfig: kaCfg},
	}
	ln, err := rt.ListenStream(t.Context(), Endpoint{Network: "tcp4", Address: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("ListenStream: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			acceptErr <- aErr
			return
		}
		accepted <- c
	}()

	clientConn, err := rt.DialStream(t.Context(), Endpoint{Network: "tcp4", Address: ln.Addr().String()})
	if err != nil {
		t.Fatalf("DialStream: %v", err)
	}
	defer clientConn.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
		defer serverConn.Close()
	case err = <-acceptErr:
		t.Fatalf("Accept: %v", err)
	}

	if got := getTCPConnKeepAlive(t, clientConn); got == 0 {
		t.Fatal("KeepAliveConfig.Enable dialed TCPConn SO_KEEPALIVE = 0, want non-zero")
	}
	if got := getTCPConnKeepAlive(t, serverConn); got == 0 {
		t.Fatal("KeepAliveConfig.Enable accepted TCPConn SO_KEEPALIVE = 0, want non-zero")
	}
}
