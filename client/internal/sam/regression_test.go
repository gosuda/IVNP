package sam

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"

	"gosuda.org/ivnp/foundation"
)

func TestDisabledUDPRejectsHostAndPortWithoutPanic(t *testing.T) {
	controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
	server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", Controller: controller})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close(); _ = server.Wait() }()

	control, reader := samDial(t, server.Addr().String())
	defer control.Close()
	_, _ = io.WriteString(control, "SESSION CREATE STYLE=DATAGRAM ID=no-udp DESTINATION=TRANSIENT HOST=127.0.0.1 PORT=9999\n")
	if line := readSAMLine(t, reader); line != "SESSION STATUS RESULT=I2P_ERROR MESSAGE=INVALID_OPTION" {
		t.Fatalf("disabled-UDP HOST+PORT reply = %q, want INVALID_OPTION", line)
	}
}

func TestStreamCommandRejectedOnRootControlSocket(t *testing.T) {
	controller := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
	server, err := NewServer(ServerConfig{Address: "127.0.0.1:0", Controller: controller})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close(); _ = server.Wait() }()

	control, reader := samDial(t, server.Addr().String())
	defer control.Close()
	_, _ = io.WriteString(control, "SESSION CREATE STYLE=STREAM ID=root-stream DESTINATION=TRANSIENT\n")
	if line := readSAMLine(t, reader); !strings.HasPrefix(line, "SESSION STATUS RESULT=OK DESTINATION=") {
		t.Fatalf("SESSION CREATE reply = %q", line)
	}
	_, _ = io.WriteString(control, "STREAM CONNECT ID=root-stream DESTINATION="+foundation.B32(foundation.Hash{1})+"\n")
	if line := readSAMLine(t, reader); line != "STREAM STATUS RESULT=I2P_ERROR MESSAGE=SESSION_ACTIVE" {
		t.Fatalf("STREAM on root control socket = %q, want SESSION_ACTIVE", line)
	}
	_, _ = io.WriteString(control, "PING keepalive\n")
	if line := readSAMLine(t, reader); line != "PONG keepalive" {
		t.Fatalf("root control socket closed after rejected STREAM: %q", line)
	}
}

func TestStreamAcceptUnblocksWhenAcceptLoopExitsEarly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipeListener := newSAMPipeListener()
		loop := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
		controller := &fifoController{loop: loop, endpoint: make(chan *fifoEndpoint, 1)}
		server, err := NewServer(ServerConfig{
			Address: "127.0.0.1:0", Controller: controller, SessionQueue: 4,
			Listen: func(context.Context, string, string) (net.Listener, error) { return pipeListener, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = server.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close(); _ = server.Wait() }()

		control, controlReader := pipeListener.dial(t)
		defer control.Close()
		_, _ = io.WriteString(control, "SESSION CREATE STYLE=STREAM ID=early-exit DESTINATION=TRANSIENT\n")
		if line := readSAMLine(t, controlReader); !strings.HasPrefix(line, "SESSION STATUS RESULT=OK DESTINATION=") {
			t.Fatalf("SESSION CREATE = %q", line)
		}
		endpoint := <-controller.endpoint

		first, firstReader := pipeListener.dial(t)
		defer first.Close()
		_, _ = io.WriteString(first, "STREAM ACCEPT ID=early-exit\n")
		synctest.Wait()

		_ = endpoint.listener.Close()
		if line := readSAMLine(t, firstReader); line != "STREAM STATUS RESULT=I2P_ERROR" {
			t.Fatalf("first STREAM ACCEPT after listener close = %q, want I2P_ERROR", line)
		}

		// Subsequent STREAM ACCEPT after acceptLoop has exited must return immediately instead of hanging.
		second, secondReader := pipeListener.dial(t)
		defer second.Close()
		_, _ = io.WriteString(second, "STREAM ACCEPT ID=early-exit\n")
		if line := readSAMLine(t, secondReader); line != "STREAM STATUS RESULT=I2P_ERROR" {
			t.Fatalf("subsequent STREAM ACCEPT after acceptLoop exit = %q, want I2P_ERROR", line)
		}
	})
}

func TestStreamForwardAndAcceptAreMutuallyExclusive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipeListener := newSAMPipeListener()
		loop := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
		controller := &fifoController{loop: loop, endpoint: make(chan *fifoEndpoint, 1)}
		server, err := NewServer(ServerConfig{
			Address: "127.0.0.1:0", Controller: controller, SessionQueue: 4, AllowLoopbackForward: true,
			Listen: func(context.Context, string, string) (net.Listener, error) { return pipeListener, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = server.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close(); _ = server.Wait() }()

		control, controlReader := pipeListener.dial(t)
		defer control.Close()
		_, _ = io.WriteString(control, "SESSION CREATE STYLE=STREAM ID=mutex-stream DESTINATION=TRANSIENT\n")
		if line := readSAMLine(t, controlReader); !strings.HasPrefix(line, "SESSION STATUS RESULT=OK DESTINATION=") {
			t.Fatalf("SESSION CREATE = %q", line)
		}
		<-controller.endpoint

		forwardConn, forwardReader := pipeListener.dial(t)
		defer forwardConn.Close()
		_, _ = io.WriteString(forwardConn, "STREAM FORWARD ID=mutex-stream HOST=127.0.0.1 PORT=12345\n")
		if line := readSAMLine(t, forwardReader); line != "STREAM STATUS RESULT=OK" {
			t.Fatalf("STREAM FORWARD = %q, want OK", line)
		}

		acceptConn, acceptReader := pipeListener.dial(t)
		defer acceptConn.Close()
		_, _ = io.WriteString(acceptConn, "STREAM ACCEPT ID=mutex-stream\n")
		if line := readSAMLine(t, acceptReader); line != "STREAM STATUS RESULT=I2P_ERROR" {
			t.Fatalf("STREAM ACCEPT while FORWARD active = %q, want I2P_ERROR", line)
		}
	})
}
