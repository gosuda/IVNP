//go:build linux

package router

import (
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func getSocketProtocol(t *testing.T, raw syscall.RawConn) int {
	t.Helper()
	var proto int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		proto, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
	}); err != nil {
		t.Fatalf("raw.Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("getsockopt(SO_PROTOCOL): %v", sockErr)
	}
	return proto
}

func TestNativeSocketRuntimeUsesPlainIPProtoTCPOnLinux(t *testing.T) {
	rt := &NativeSocketRuntime{}
	ln, err := rt.ListenStream(t.Context(), Endpoint{Network: "tcp4", Address: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("ListenStream: %v", err)
	}
	defer ln.Close()

	tcpLn, ok := ln.(*net.TCPListener)
	if !ok {
		t.Fatalf("listener type = %T, want *net.TCPListener", ln)
	}
	lnRaw, err := tcpLn.SyscallConn()
	if err != nil {
		t.Fatalf("TCPListener.SyscallConn: %v", err)
	}
	if proto := getSocketProtocol(t, lnRaw); proto != unix.IPPROTO_TCP {
		t.Fatalf("listener SO_PROTOCOL = %d, want IPPROTO_TCP (%d)", proto, unix.IPPROTO_TCP)
	}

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

	for name, conn := range map[string]net.Conn{"client": clientConn, "server": serverConn} {
		tc, ok := conn.(*net.TCPConn)
		if !ok {
			t.Fatalf("%s conn type = %T, want *net.TCPConn", name, conn)
		}
		raw, err := tc.SyscallConn()
		if err != nil {
			t.Fatalf("%s SyscallConn: %v", name, err)
		}
		if proto := getSocketProtocol(t, raw); proto != unix.IPPROTO_TCP {
			t.Fatalf("%s conn SO_PROTOCOL = %d, want IPPROTO_TCP (%d)", name, proto, unix.IPPROTO_TCP)
		}
	}
}
