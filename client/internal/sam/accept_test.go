package sam

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

type fifoController struct {
	loop     *loopController
	endpoint chan *fifoEndpoint
}

func (c *fifoController) CreateDestination(ctx context.Context, spec destination.DestinationSpec) (destination.DestinationEndpoint, error) {
	base, err := c.loop.CreateDestination(ctx, spec)
	if err != nil {
		return nil, err
	}
	endpoint := &fifoEndpoint{loopEndpoint: base.(*loopEndpoint), listener: newFIFOListener()}
	c.endpoint <- endpoint
	return endpoint, nil
}
func (c *fifoController) DestroyDestination(_ context.Context, endpoint destination.DestinationEndpoint) error {
	return endpoint.Close()
}

type fifoEndpoint struct {
	*loopEndpoint
	listener *fifoListener
}

func (e *fifoEndpoint) ListenI2P(context.Context, string) (net.Listener, error) {
	return e.listener, nil
}
func (e *fifoEndpoint) Close() error {
	_ = e.listener.Close()
	return e.loopEndpoint.Close()
}

type fifoListener struct {
	incoming chan net.Conn
	done     chan struct{}
	once     sync.Once
}

func newFIFOListener() *fifoListener {
	return &fifoListener{incoming: make(chan net.Conn, 4), done: make(chan struct{})}
}
func (l *fifoListener) Accept() (net.Conn, error) {
	select {
	case connection := <-l.incoming:
		return connection, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *fifoListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *fifoListener) Addr() net.Addr { return testAddr("fifo") }

type testAddr string

func (a testAddr) Network() string { return "test" }
func (a testAddr) String() string  { return string(a) }

type metadataConn struct {
	net.Conn
	remote []byte
	from   uint16
	to     uint16
}

func (c *metadataConn) RemoteDestination() []byte { return c.remote }
func (c *metadataConn) LocalI2PPort() uint16      { return c.to }
func (c *metadataConn) RemoteI2PPort() uint16     { return c.from }

func TestStreamAcceptAttachmentsAreFIFO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		listener := newSAMPipeListener()
		loop := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
		controller := &fifoController{loop: loop, endpoint: make(chan *fifoEndpoint, 1)}
		server, err := NewServer(ServerConfig{
			Address: "127.0.0.1:0", Controller: controller, SessionQueue: 4,
			Listen: func(context.Context, string, string) (net.Listener, error) {
				return listener, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = server.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close(); _ = server.Wait() }()
		control, controlReader := listener.dial(t)
		defer control.Close()
		_, _ = io.WriteString(control, "SESSION CREATE STYLE=STREAM ID=fifo DESTINATION=TRANSIENT\n")
		if line := readSAMLine(t, controlReader); line[:24] != "SESSION STATUS RESULT=OK" {
			t.Fatal(line)
		}
		endpoint := <-controller.endpoint

		firstAttachment, firstReader := listener.dial(t)
		defer firstAttachment.Close()
		_, _ = io.WriteString(firstAttachment, "STREAM ACCEPT ID=fifo\n")
		synctest.Wait()
		server.mu.RLock()
		session := server.sessions["fifo"]
		server.mu.RUnlock()
		if session == nil || session.acceptAdmissions.Load() < 1 {
			t.Fatal("first FIFO accept request was not admitted")
		}
		secondAttachment, secondReader := listener.dial(t)
		defer secondAttachment.Close()
		_, _ = io.WriteString(secondAttachment, "STREAM ACCEPT ID=fifo\n")
		synctest.Wait()
		if session.acceptAdmissions.Load() < 2 {
			t.Fatal("second FIFO accept request was not admitted")
		}

		firstSAM, firstPeer := net.Pipe()
		secondSAM, secondPeer := net.Pipe()
		defer firstPeer.Close()
		defer secondPeer.Close()
		endpoint.listener.incoming <- &metadataConn{Conn: firstSAM, remote: []byte("FIRST"), from: 11, to: 21}
		endpoint.listener.incoming <- &metadataConn{Conn: secondSAM, remote: []byte("SECOND"), from: 12, to: 22}
		if line := readSAMLine(t, firstReader); line != "STREAM STATUS RESULT=OK" {
			t.Fatal(line)
		}
		if line := readSAMLine(t, firstReader); line != "FIRST FROM_PORT=11 TO_PORT=21" {
			t.Fatalf("first attachment = %q", line)
		}
		if line := readSAMLine(t, secondReader); line != "STREAM STATUS RESULT=OK" {
			t.Fatal(line)
		}
		if line := readSAMLine(t, secondReader); line != "SECOND FROM_PORT=12 TO_PORT=22" {
			t.Fatalf("second attachment = %q", line)
		}
	})
}

func TestStreamAcceptDeadFirstAttachmentDoesNotConsumeInbound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		listener := newSAMPipeListener()
		loop := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
		controller := &fifoController{loop: loop, endpoint: make(chan *fifoEndpoint, 1)}
		server, err := NewServer(ServerConfig{
			Address: "127.0.0.1:0", Controller: controller, SessionQueue: 4,
			Listen: func(context.Context, string, string) (net.Listener, error) {
				return listener, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = server.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close(); _ = server.Wait() }()
		control, controlReader := listener.dial(t)
		defer control.Close()
		_, _ = io.WriteString(control, "SESSION CREATE STYLE=STREAM ID=dead-first DESTINATION=TRANSIENT\n")
		if line := readSAMLine(t, controlReader); line[:24] != "SESSION STATUS RESULT=OK" {
			t.Fatal(line)
		}
		endpoint := <-controller.endpoint

		first, _ := listener.dial(t)
		_, _ = io.WriteString(first, "STREAM ACCEPT ID=dead-first\n")
		synctest.Wait()
		server.mu.RLock()
		session := server.sessions["dead-first"]
		server.mu.RUnlock()
		if session == nil || session.acceptAdmissions.Load() < 1 {
			t.Fatal("dead accept request was not admitted")
		}
		_ = first.Close()
		synctest.Wait()
		if session.acceptCancellations.Load() < 1 {
			t.Fatal("dead accept request was not canceled")
		}

		second, secondReader := listener.dial(t)
		defer second.Close()
		_, _ = io.WriteString(second, "STREAM ACCEPT ID=dead-first\n")
		inbound, peer := net.Pipe()
		defer peer.Close()
		endpoint.listener.incoming <- &metadataConn{Conn: inbound, remote: []byte("LIVE"), from: 31, to: 41}
		if line := readSAMLine(t, secondReader); line != "STREAM STATUS RESULT=OK" {
			t.Fatal(line)
		}
		if line := readSAMLine(t, secondReader); line != "LIVE FROM_PORT=31 TO_PORT=41" {
			t.Fatalf("second attachment = %q", line)
		}
	})
}

func TestAcceptRingWraparoundZeroesPoppedSlots(t *testing.T) {
	ring := newAcceptRing(3)
	for round := range 4 {
		ch1, ch2 := make(chan acceptResult), make(chan acceptResult)
		ring.push(acceptRequest{ctx: t.Context(), result: ch1})
		ring.push(acceptRequest{ctx: t.Context(), result: ch2})
		if ring.len() != 2 {
			t.Fatalf("round %d len = %d, want 2", round, ring.len())
		}
		firstHead := ring.head
		if got := ring.pop(); got.result != ch1 {
			t.Fatalf("round %d first pop mismatch", round)
		}
		if ring.buf[firstHead].ctx != nil || ring.buf[firstHead].result != nil {
			t.Fatalf("round %d popped slot retained pointers", round)
		}
		ch3 := make(chan acceptResult)
		ring.push(acceptRequest{ctx: t.Context(), result: ch3})
		if ring.len() != 2 {
			t.Fatalf("round %d len after wrap push = %d, want 2", round, ring.len())
		}
		if got := ring.pop(); got.result != ch2 {
			t.Fatalf("round %d second pop mismatch", round)
		}
		if got := ring.pop(); got.result != ch3 {
			t.Fatalf("round %d third pop mismatch", round)
		}
		if ring.len() != 0 {
			t.Fatalf("round %d final len = %d, want 0", round, ring.len())
		}
	}
	for i, slot := range ring.buf {
		if slot.ctx != nil || slot.result != nil {
			t.Fatalf("slot %d retained pointer after drain", i)
		}
	}
}

func TestStreamAcceptPreservesPipelinedApplicationBytes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		listener := newSAMPipeListener()
		loop := &loopController{endpoints: make(map[foundation.Hash]*loopEndpoint)}
		controller := &fifoController{loop: loop, endpoint: make(chan *fifoEndpoint, 1)}
		server, err := NewServer(ServerConfig{
			Address: "127.0.0.1:0", Controller: controller, SessionQueue: 4,
			Listen: func(context.Context, string, string) (net.Listener, error) {
				return listener, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = server.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close(); _ = server.Wait() }()

		control, controlReader := listener.dial(t)
		defer control.Close()
		_, _ = io.WriteString(control, "SESSION CREATE STYLE=STREAM ID=pipe DESTINATION=TRANSIENT\n")
		if line := readSAMLine(t, controlReader); line[:24] != "SESSION STATUS RESULT=OK" {
			t.Fatal(line)
		}
		endpoint := <-controller.endpoint

		attachment, attachReader := listener.dial(t)
		defer attachment.Close()
		const payload = "HELLO_PIPELINED_WORLD"
		go func() {
			_, _ = io.WriteString(attachment, "STREAM ACCEPT ID=pipe SILENT=true\n"+payload)
		}()
		synctest.Wait()

		server.mu.RLock()
		session := server.sessions["pipe"]
		server.mu.RUnlock()
		if session == nil || session.acceptAdmissions.Load() < 1 {
			t.Fatal("pipelined STREAM ACCEPT request was not admitted")
		}
		if session.acceptCancellations.Load() != 0 {
			t.Fatalf("pipelined bytes canceled STREAM ACCEPT: cancellations=%d", session.acceptCancellations.Load())
		}

		inbound, peer := net.Pipe()
		defer peer.Close()
		endpoint.listener.incoming <- &metadataConn{Conn: inbound, remote: []byte("PEER"), from: 51, to: 61}

		if line := readSAMLine(t, attachReader); line != "STREAM STATUS RESULT=OK" {
			t.Fatalf("STREAM ACCEPT reply = %q, want STREAM STATUS RESULT=OK", line)
		}
		got := make([]byte, len(payload))
		if _, err = io.ReadFull(peer, got); err != nil {
			t.Fatalf("ReadFull pipelined payload: %v", err)
		}
		if string(got) != payload {
			t.Fatalf("relayed pipelined payload = %q, want %q", string(got), payload)
		}

		// Verify reverse direction stays intact after handing off buffered bytes.
		const reply = "PONG_BACK"
		go func() {
			_, _ = io.WriteString(peer, reply)
		}()
		gotReply := make([]byte, len(reply))
		if _, err = io.ReadFull(attachReader, gotReply); err != nil {
			t.Fatalf("ReadFull reverse reply: %v", err)
		}
		if string(gotReply) != reply {
			t.Fatalf("reverse payload = %q, want %q", string(gotReply), reply)
		}
	})
}
