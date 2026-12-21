package frontend

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPProxyKeepAliveReuseAndStaleRetry(t *testing.T) {
	var dials atomic.Int32
	var closeAfterFirst atomic.Bool

	network := &testNetwork{dial: func(_ context.Context, _ string) (net.Conn, error) {
		dialNum := dials.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			served := 0
			for {
				req, err := http.ReadRequest(reader)
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
				served++
				if dialNum == 1 && served == 1 && closeAfterFirst.Load() {
					_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					return
				}
				if req.Close {
					_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
					return
				}
				_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}
		}()
		return client, nil
	}}

	proxy, err := NewHTTPProxy(HTTPProxyConfig{Network: network, ListenAddress: "127.0.0.1:0", Outproxies: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = proxy.Close()
		_ = proxy.Wait()
	})

	doRaw := func(raw string) *http.Response {
		t.Helper()
		conn, err := net.Dial("tcp", proxy.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, raw); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	// Sequential GETs to the same origin reuse a single outbound stream.
	reqGET := "GET http://" + testB32 + "/a HTTP/1.1\r\nHost: " + testB32 + "\r\n\r\n"
	for range 3 {
		resp := doRaw(reqGET)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET status = %d, want 200", resp.StatusCode)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials after 3 sequential GETs = %d, want 1", got)
	}

	// POST is non-retryable and must always dial a fresh outbound stream (never borrow).
	reqPOST := "POST http://" + testB32 + "/submit HTTP/1.1\r\nHost: " + testB32 + "\r\nContent-Length: 4\r\n\r\ndata"
	resp := doRaw(reqPOST)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST status = %d, want 200", resp.StatusCode)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("dials after POST = %d, want 2 (fresh dial)", got)
	}

	// Requests with Authorization never pool or borrow.
	reqAuth := "GET http://" + testB32 + "/secret HTTP/1.1\r\nHost: " + testB32 + "\r\nAuthorization: Basic abc\r\n\r\n"
	resp = doRaw(reqAuth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("auth GET status = %d, want 200", resp.StatusCode)
	}
	if got := dials.Load(); got != 3 {
		t.Fatalf("dials after Authorization GET = %d, want 3", got)
	}

	// Verify transparent single retry when a pooled stream goes stale.
	dials.Store(0)
	closeAfterFirst.Store(true)
	proxy2, err := NewHTTPProxy(HTTPProxyConfig{Network: network, ListenAddress: "127.0.0.1:0", Outproxies: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy2.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = proxy2.Close()
		_ = proxy2.Wait()
	}()
	doRaw2 := func(raw string) *http.Response {
		t.Helper()
		conn, err := net.Dial("tcp", proxy2.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, raw); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	if resp := doRaw2(reqGET); resp.StatusCode != http.StatusOK {
		t.Fatalf("first stale-test GET status = %d, want 200", resp.StatusCode)
	}
	if resp := doRaw2(reqGET); resp.StatusCode != http.StatusOK {
		t.Fatalf("retried GET after stale pooled conn = %d, want 200", resp.StatusCode)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("dials after stale retry = %d, want 2", got)
	}
}

func TestHTTPProxyKeepAliveOriginIsolationAndExclusions(t *testing.T) {
	if got := normalizePoolHost("Example.B32.I2P."); got != "example.b32.i2p" {
		t.Fatalf("normalizePoolHost(.i2p.) = %q", got)
	}
	if got := normalizePoolHost("Example.I2P.:8080"); got != "example.i2p:8080" {
		t.Fatalf("normalizePoolHost(.i2p.:port) = %q", got)
	}
	rawBase64 := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-~"
	if got := normalizePoolHost(rawBase64); got != rawBase64 {
		t.Fatalf("normalizePoolHost corrupted case-sensitive base64 destination: %q", got)
	}
	if got := normalizePoolHost(rawBase64 + ":80"); got != rawBase64+":80" {
		t.Fatalf("normalizePoolHost corrupted case-sensitive base64:port: %q", got)
	}

	// AllowRemote disables pooling completely.
	var dials atomic.Int32
	network := &testNetwork{dial: func(_ context.Context, _ string) (net.Conn, error) {
		dials.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			req, err := http.ReadRequest(reader)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
			if !req.Close {
				_, _ = io.WriteString(server, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
				return
			}
			_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
		}()
		return client, nil
	}}
	proxy, err := NewHTTPProxy(HTTPProxyConfig{
		Network:       network,
		ListenAddress: "127.0.0.1:0",
		AllowRemote:   true,
		Outproxies:    []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = proxy.Close()
		_ = proxy.Wait()
	})

	reqGET := "GET http://" + testB32 + "/r HTTP/1.1\r\nHost: " + testB32 + "\r\n\r\n"
	for range 2 {
		conn, err := net.Dial("tcp", proxy.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, reqGET); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		conn.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("AllowRemote GET status = %d, want 200 (Connection: close required)", resp.StatusCode)
		}
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("AllowRemote dials = %d, want 2", got)
	}
}

func TestHTTPProxyKeepAliveRejectsTrailingSmuggledBytesAndWWWAuth(t *testing.T) {
	var dials atomic.Int32
	network := &testNetwork{dial: func(_ context.Context, _ string) (net.Conn, error) {
		n := dials.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			req, err := http.ReadRequest(reader)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
			switch n {
			case 1:
				// Response with extra trailing bytes left in reader buffer must never be pooled.
				_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA")
			case 2:
				// Response with WWW-Authenticate must never be pooled.
				_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 2\r\n\r\nok")
			default:
				_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}
		}()
		return client, nil
	}}
	proxy, err := NewHTTPProxy(HTTPProxyConfig{Network: network, ListenAddress: "127.0.0.1:0", Outproxies: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = proxy.Close()
		_ = proxy.Wait()
	})

	reqGET := "GET http://" + testB32 + "/x HTTP/1.1\r\nHost: " + testB32 + "\r\n\r\n"
	for i := range 3 {
		conn, err := net.Dial("tcp", proxy.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, reqGET); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		conn.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("req %d status = %d, want 200", i, resp.StatusCode)
		}
	}
	if got := dials.Load(); got != 3 {
		t.Fatalf("dials = %d, want 3 (neither trailing-bytes nor WWW-Authenticate response may be pooled)", got)
	}
}

type parallelIdleCloseConn struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	closed  atomic.Bool
}

func (c *parallelIdleCloseConn) Close() error {
	if !c.closed.Swap(true) {
		select {
		case c.entered <- struct{}{}:
		default:
		}
		<-c.release
	}
	return c.Conn.Close()
}

func TestHTTPProxyKeepAliveCookiePartitionAndParallelIdleClose(t *testing.T) {
	var dials atomic.Int32
	network := &testNetwork{dial: func(_ context.Context, _ string) (net.Conn, error) {
		dials.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			for {
				req, err := http.ReadRequest(reader)
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_ = req.Body.Close()
				_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}
		}()
		return client, nil
	}}

	proxy, err := NewHTTPProxy(HTTPProxyConfig{Network: network, ListenAddress: "127.0.0.1:0", Outproxies: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = proxy.Close()
		_ = proxy.Wait()
	})

	doRaw := func(raw string) {
		t.Helper()
		conn, err := net.Dial("tcp", proxy.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, raw); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	reqAlice := "GET http://" + testB32 + "/a HTTP/1.1\r\nHost: " + testB32 + "\r\nCookie: sid=alice\r\n\r\n"
	reqAnon := "GET http://" + testB32 + "/a HTTP/1.1\r\nHost: " + testB32 + "\r\n\r\n"
	reqBob := "GET http://" + testB32 + "/a HTTP/1.1\r\nHost: " + testB32 + "\r\nCookie: sid=bob\r\n\r\n"

	doRaw(reqAlice)
	doRaw(reqAlice) // reuses Alice's pooled stream
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials after 2 Alice requests = %d, want 1", got)
	}
	doRaw(reqAnon) // cookie-less must NOT reuse Alice's authenticated stream
	if got := dials.Load(); got != 2 {
		t.Fatalf("dials after cookie-less request = %d, want 2", got)
	}
	doRaw(reqBob) // Bob must NOT reuse Alice's or anon's stream
	if got := dials.Load(); got != 3 {
		t.Fatalf("dials after Bob request = %d, want 3", got)
	}

	// Verify cross-origin isolation on lazy expiry (requesting other.i2p must
	// NOT synchronously trigger CLOSE on expired a.i2p connections), same-key
	// async teardown, and concurrent closeIdlePool barrier synchronization.
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	proxy2, err := NewHTTPProxy(HTTPProxyConfig{Network: network, ListenAddress: "127.0.0.1:0", Outproxies: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	keyA := httpPoolKey{urlHost: "a.i2p", reqHost: "a.i2p", dest: "d"}
	baseTime := time.Now()
	for i := range 3 {
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c2.Close() })
		bc := &parallelIdleCloseConn{Conn: c1, entered: entered, release: release}
		proxy2.putIdleConn(keyA, bc, baseTime.Add(time.Duration(i)*time.Millisecond))
	}
	// Requesting an unrelated origin must NOT close a.i2p's expired streams.
	if got := proxy2.getIdleConn(httpPoolKey{urlHost: "other.i2p", reqHost: "other.i2p", dest: "other"}, baseTime.Add(httpProxyIdleTTL+time.Second)); got != nil {
		t.Fatalf("unexpected idle conn for other host: %v", got)
	}
	select {
	case <-entered:
		t.Fatal("unrelated origin getIdleConn triggered cross-destination CLOSE timing oracle")
	default:
	}
	// Requesting keyA itself prunes keyA's expired streams asynchronously.
	if got := proxy2.getIdleConn(keyA, baseTime.Add(httpProxyIdleTTL+time.Second)); got != nil {
		t.Fatalf("expected nil for expired keyA conn, got %v", got)
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for range 3 {
		select {
		case <-entered:
		case <-timer.C:
			t.Fatal("expired keyA idle connections were not closed concurrently in background")
		}
	}
	close(release)
	proxy2.closeIdlePool()

	// Verify concurrent closeIdlePool callers BOTH block until all parked idle
	// teardown goroutines finish (Wait() barrier invariant).
	entered2 := make(chan struct{}, 2)
	release2 := make(chan struct{})
	proxy3, err := NewHTTPProxy(HTTPProxyConfig{Network: network, ListenAddress: "127.0.0.1:0", Outproxies: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c2.Close() })
	proxy3.putIdleConn(keyA, &parallelIdleCloseConn{Conn: c1, entered: entered2, release: release2}, time.Now())

	firstDone := make(chan struct{})
	go func() {
		proxy3.closeIdlePool()
		close(firstDone)
	}()
	select {
	case <-entered2:
	case <-time.After(time.Second):
		t.Fatal("first closeIdlePool did not start teardown")
	}
	secondDone := make(chan struct{})
	go func() {
		proxy3.closeIdlePool()
		close(secondDone)
	}()
	// Neither closeIdlePool caller may return before release2 unblocks teardown.
	select {
	case <-secondDone:
		t.Fatal("second closeIdlePool returned before idle teardown completed")
	default:
	}
	close(release2)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first closeIdlePool did not complete after release")
	}
	select {
	case <-secondDone:
	case <-time.After(time.Second):
		t.Fatal("second closeIdlePool did not complete after release")
	}
}

func TestHTTPProxyKeepAliveExcludesSetCookieAndMutatingMethods(t *testing.T) {
	var dials atomic.Int32
	var postSawClose atomic.Bool
	network := &testNetwork{dial: func(_ context.Context, _ string) (net.Conn, error) {
		n := dials.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			req, err := http.ReadRequest(reader)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
			switch n {
			case 1:
				// POST login returning Set-Cookie must send Connection: close and never pool.
				if req.Close {
					postSawClose.Store(true)
				}
				_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nSet-Cookie: sid=alice\r\nContent-Length: 2\r\n\r\nok")
			case 2:
				// GET returning Set-Cookie must also never pool into the cookieless bucket.
				_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nSet-Cookie: tracker=v1\r\nContent-Length: 2\r\n\r\nok")
			default:
				_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}
		}()
		return client, nil
	}}
	proxy, err := NewHTTPProxy(HTTPProxyConfig{Network: network, ListenAddress: "127.0.0.1:0", Outproxies: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = proxy.Close()
		_ = proxy.Wait()
	})
	doRaw := func(raw string) {
		t.Helper()
		conn, err := net.Dial("tcp", proxy.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, raw); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	doRaw("POST http://" + testB32 + "/login HTTP/1.1\r\nHost: " + testB32 + "\r\nContent-Length: 4\r\n\r\nuser")
	if !postSawClose.Load() {
		t.Fatal("POST request did not set Connection: close")
	}
	// Follow-up cookieless GET must dial fresh (not reuse POST's stream), and its
	// Set-Cookie response must also not pool.
	doRaw("GET http://" + testB32 + "/public HTTP/1.1\r\nHost: " + testB32 + "\r\n\r\n")
	doRaw("GET http://" + testB32 + "/public HTTP/1.1\r\nHost: " + testB32 + "\r\n\r\n")
	if got := dials.Load(); got != 3 {
		t.Fatalf("dials = %d, want 3 (neither POST nor Set-Cookie GET may pool)", got)
	}
}

type flushOrderResponseWriter struct {
	header  http.Header
	status  int
	flushed int
	onFlush func()
}

func (w *flushOrderResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *flushOrderResponseWriter) WriteHeader(status int) { w.status = status }
func (w *flushOrderResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return len(p), nil
}

func (w *flushOrderResponseWriter) Flush() {
	w.flushed++
	if w.onFlush != nil {
		w.onFlush()
	}
}

func TestHTTPProxyKeepAlivePoolsBeforeFlushingResponse(t *testing.T) {
	network := &testNetwork{dial: func(_ context.Context, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			reader := bufio.NewReader(server)
			req, err := http.ReadRequest(reader)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
			_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			// Keep the server half open so the proxy pools client cleanly.
			_, _ = reader.ReadByte()
		}()
		return client, nil
	}}
	proxy, err := NewHTTPProxy(HTTPProxyConfig{Network: network, ListenAddress: "127.0.0.1:0", Outproxies: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := proxy.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = proxy.Close()
		_ = proxy.Wait()
	})

	idleAtFlush := -1
	writer := &flushOrderResponseWriter{
		onFlush: func() {
			proxy.poolMu.Lock()
			idleAtFlush = proxy.idleTotal
			proxy.poolMu.Unlock()
		},
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+testB32+"/order", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = testB32
	proxy.serveHTTP(writer, req)
	if writer.status != http.StatusOK {
		t.Fatalf("status = %d, want 200", writer.status)
	}
	if writer.flushed != 1 {
		t.Fatalf("Flush calls = %d, want 1", writer.flushed)
	}
	if idleAtFlush != 1 {
		t.Fatalf("idleTotal at client Flush() = %d, want 1 (pool must receive conn before response flush)", idleAtFlush)
	}
}
