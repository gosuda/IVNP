package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"time"

	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/netaddr"
)

func listenHardenedTCP(addr string) (net.Listener, error) {
	lc := net.ListenConfig{KeepAlive: -1}
	lc.SetMultipathTCP(false)
	return lc.Listen(context.Background(), "tcp", addr)
}

var errPprofNotLoopback = errors.New("-pprof must bind a loopback address such as 127.0.0.1:6060, [::1]:6060, or localhost:6060")

// validatePprofAddr accepts only loopback IP literals and "localhost", so the
// profiling endpoints are never reachable from another host.
func validatePprofAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: %v", errPprofNotLoopback, err)
	}
	if ascii.EqualFold(host, "localhost") || netaddr.IsLoopbackHost(host) {
		return nil
	}
	return errPprofNotLoopback
}

// newPprofServer serves the profiling endpoints except /debug/pprof/cmdline,
// which would reveal process arguments such as -seed-phrase.
func newPprofServer(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/cmdline", http.NotFound)
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
}

func bindPprofListener(addr string) (net.Listener, error) {
	if err := validatePprofAddr(addr); err != nil {
		return nil, err
	}
	listener, err := listenHardenedTCP(addr)
	if err != nil {
		return nil, err
	}
	bound, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !bound.IP.IsLoopback() {
		_ = listener.Close()
		return nil, fmt.Errorf("%w: bound %s", errPprofNotLoopback, listener.Addr())
	}
	return listener, nil
}

// servePprof binds srv.Addr, refuses to serve when the bound address is not
// loopback (for example when "localhost" resolves elsewhere), and serves srv.
func servePprof(srv *http.Server) error {
	listener, err := bindPprofListener(srv.Addr)
	if err != nil {
		return err
	}
	return srv.Serve(listener)
}
