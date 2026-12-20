package frontend

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func BenchmarkHTTPProxySequentialKeepAlive(b *testing.B) {
	const simulatedDialRTT = 5 * time.Millisecond
	network := &testNetwork{dial: func(ctx context.Context, _ string) (net.Conn, error) {
		select {
		case <-time.After(simulatedDialRTT):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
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
		b.Fatal(err)
	}
	if err := proxy.Start(context.Background()); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		_ = proxy.Close()
		_ = proxy.Wait()
	})

	reqRaw := "GET http://" + testB32 + "/index.html HTTP/1.1\r\nHost: " + testB32 + "\r\n\r\n"
	addr := proxy.Addr().String()

	// Warm up one request.
	doOne := func() {
		conn, dialErr := net.Dial("tcp", addr)
		if dialErr != nil {
			b.Fatal(dialErr)
		}
		defer conn.Close()
		if _, wErr := io.WriteString(conn, reqRaw); wErr != nil {
			b.Fatal(wErr)
		}
		resp, rErr := http.ReadResponse(bufio.NewReader(conn), nil)
		if rErr != nil {
			b.Fatal(rErr)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	}
	doOne()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		doOne()
	}
}
