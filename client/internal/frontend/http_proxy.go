package frontend

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/interfaces/stream"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/ingress"
	"gosuda.org/ivnp/internal/netaddr"
)

const (
	defaultHTTPProxyAddress       = "127.0.0.1:4444"
	defaultMaxConnections         = 64
	defaultMaxHeaderBytes         = 32 << 10
	defaultMaxRequestBytes        = 8 << 20
	defaultOutproxyWarmupInterval = 5 * time.Minute
	defaultOutproxyWarmupRetry    = 30 * time.Second
	defaultOutproxyWarmupTimeout  = 30 * time.Second
	maxHTTPCloseTeardownTimeout   = 2 * time.Second
	maxHTTPOutproxies             = 16
	httpProxyMaxIdlePerKey        = 4
	httpProxyMaxTotalIdle         = 32
	httpProxyIdleTTL              = 30 * time.Second
	i2pHTTPUserAgent              = "MYOB/6.66 (AN/ON)"
	outproxyHTTPUserAgent         = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
	defaultHTTPOutproxy           = "exit.stormycloud.i2p"
)

// HTTPProxyConfig configures the local HTTP proxy and outproxy connections.
type HTTPProxyConfig struct {
	Network                     stream.StreamNetwork
	Resolver                    DestinationResolver
	ListenAddress               string
	AllowRemote                 bool
	MaxConnections              int
	MaxHeaderBytes              int
	MaxRequestBytes             int64
	ReadHeaderTimeout           time.Duration
	ReadTimeout                 time.Duration
	WriteTimeout                time.Duration
	IdleTimeout                 time.Duration
	DialTimeout                 time.Duration
	Outproxies                  []string
	OutproxyWarmupInterval      time.Duration
	OutproxyWarmupRetryInterval time.Duration
	OutproxyWarmupTimeout       time.Duration
	OutproxyWarmupReady         func() bool
	Listen                      func(context.Context, string, string) (net.Listener, error)
	PanicReporter               ingress.Reporter
}

type httpPoolKey struct {
	urlHost    string
	reqHost    string
	dest       string
	cookieHash [32]byte
}

type idleHTTPConn struct {
	conn      net.Conn
	expiresAt time.Time
}

// HTTPProxy proxies HTTP requests to I2P destinations or through configured outproxies.
type HTTPProxy struct {
	config       HTTPProxyConfig
	server       server
	nextOutproxy atomic.Uint64
	poolMu       sync.Mutex
	// +checklocks:poolMu
	idlePool map[httpPoolKey][]idleHTTPConn
	// +checklocks:poolMu
	idleByDest map[string]int
	// +checklocks:poolMu
	idleTotal int
	// +checklocks:poolMu
	poolClosed bool
	// +checklocks:poolMu
	reapTimer *time.Timer
	// +checklocks:poolMu
	reapDue time.Time
	// +checklocks:poolMu
	reapGen     uint64
	teardownSem chan struct{}
	closeWG     sync.WaitGroup
}

func NewHTTPProxy(config HTTPProxyConfig) (*HTTPProxy, error) {
	if config.Network == nil {
		return nil, fmt.Errorf("%w: stream network", ErrInvalidConfig)
	}
	if config.ListenAddress == "" {
		config.ListenAddress = defaultHTTPProxyAddress
	}
	if config.MaxConnections == 0 {
		config.MaxConnections = defaultMaxConnections
	}
	if config.MaxHeaderBytes == 0 {
		config.MaxHeaderBytes = defaultMaxHeaderBytes
	}
	if config.MaxRequestBytes == 0 {
		config.MaxRequestBytes = defaultMaxRequestBytes
	}
	if config.ReadHeaderTimeout == 0 {
		config.ReadHeaderTimeout = 10 * time.Second
	}
	if config.ReadTimeout == 0 {
		config.ReadTimeout = 30 * time.Second
	}
	if config.WriteTimeout == 0 {
		config.WriteTimeout = 3 * time.Minute
	}
	if config.IdleTimeout == 0 {
		config.IdleTimeout = 30 * time.Second
	}
	if config.DialTimeout == 0 {
		config.DialTimeout = 2 * time.Minute
	}
	if config.OutproxyWarmupInterval == 0 {
		config.OutproxyWarmupInterval = defaultOutproxyWarmupInterval
	}
	if config.OutproxyWarmupRetryInterval == 0 {
		config.OutproxyWarmupRetryInterval = defaultOutproxyWarmupRetry
	}
	if config.OutproxyWarmupTimeout == 0 {
		config.OutproxyWarmupTimeout = defaultOutproxyWarmupTimeout
	}
	outproxies, err := normalizeHTTPOutproxies(config.Outproxies)
	if err != nil {
		return nil, fmt.Errorf("%w: outproxies", ErrInvalidConfig)
	}
	config.Outproxies = outproxies
	newHTTPProxyRejected := config.MaxConnections < 1 || config.MaxHeaderBytes < 1024 || config.MaxRequestBytes < 1 || config.ReadHeaderTimeout < 1 || config.ReadTimeout < 1 || config.WriteTimeout < 1 || config.IdleTimeout < 1
	if !newHTTPProxyRejected {
		newHTTPProxyRejected = config.DialTimeout < 1 || config.OutproxyWarmupInterval < 1 || config.OutproxyWarmupRetryInterval < 1 || config.OutproxyWarmupTimeout < 1
	}
	if newHTTPProxyRejected {
		return nil, fmt.Errorf("%w: proxy bounds", ErrInvalidConfig)
	}
	proxy := &HTTPProxy{
		config:      config,
		teardownSem: make(chan struct{}, httpProxyMaxTotalIdle),
	}
	proxy.server.onClose = proxy.closeIdlePool
	return proxy, nil
}

func (p *HTTPProxy) Start(ctx context.Context) error {
	if p == nil {
		return net.ErrClosed
	}
	httpServer := &http.Server{
		Handler: recoverHTTP(p.config.PanicReporter, func(w http.ResponseWriter, request *http.Request) {
			p.server.serveActivity(func() {
				p.serveHTTP(w, request)
			})
		}),
		ReadHeaderTimeout: p.config.ReadHeaderTimeout,
		ReadTimeout:       p.config.ReadTimeout,
		WriteTimeout:      p.config.WriteTimeout,
		IdleTimeout:       p.config.IdleTimeout,
		MaxHeaderBytes:    p.config.MaxHeaderBytes,
		BaseContext: func(net.Listener) context.Context {
			return p.server.runningContext()
		},
		ConnState: p.server.connState,
	}
	return p.server.start(ctx, p.config.ListenAddress, p.config.AllowRemote, p.config.MaxConnections, p.config.Listen, func(listener net.Listener) {
		defer p.closeIdlePool()
		if len(p.config.Outproxies) != 0 {
			p.server.goServeActivity(func() {
				p.warmOutproxyLoop(p.server.runningContext())
			})
		}
		_ = httpServer.Serve(listener)
	})
}

func (p *HTTPProxy) Close() error {
	if p == nil {
		return nil
	}
	return p.server.close()
}

func (p *HTTPProxy) Wait() error {
	if p == nil {
		return net.ErrClosed
	}
	return p.server.wait()
}

func (p *HTTPProxy) Addr() net.Addr {
	if p == nil {
		return nil
	}
	return p.server.addr()
}

func (p *HTTPProxy) serveHTTP(w http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodConnect {
		p.serveConnect(w, request)
		return
	}
	if !request.URL.IsAbs() || !ascii.EqualFold(request.URL.Scheme, "http") {
		rejectHTTP(w, request, "only HTTP absolute-form requests are supported", http.StatusBadRequest)
		return
	}
	if request.ContentLength > p.config.MaxRequestBytes {
		rejectHTTP(w, request, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	port := uint16(80)
	if raw := request.URL.Port(); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || parsed == 0 {
			rejectHTTP(w, request, "invalid proxy target", http.StatusBadRequest)
			return
		}
		port = uint16(parsed)
	}
	host := request.URL.Hostname()
	if address, err := p.resolveAddress(request.Context(), host, port); err == nil {
		p.forwardDirectRequest(w, request, address)
		return
	}
	if strings.HasSuffix(normalizeProxyHost(host), ".i2p") || !validClearnetHost(host) {
		rejectHTTP(w, request, "invalid I2P target", http.StatusBadRequest)
		return
	}
	p.forwardOutproxyRequest(w, request)
}

func (p *HTTPProxy) serveConnect(w http.ResponseWriter, request *http.Request) {
	host, rawPort, err := net.SplitHostPort(request.Host)
	port, parseErr := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || parseErr != nil || port == 0 {
		rejectHTTP(w, request, "invalid proxy target", http.StatusBadRequest)
		return
	}
	if address, resolveErr := p.resolveAddress(request.Context(), host, uint16(port)); resolveErr == nil {
		p.forwardDirectRequest(w, request, address)
		return
	}
	if strings.HasSuffix(normalizeProxyHost(host), ".i2p") || !validClearnetHost(host) {
		rejectHTTP(w, request, "invalid I2P target", http.StatusBadRequest)
		return
	}
	p.forwardOutproxyConnect(w, request)
}

func (p *HTTPProxy) resolveAddress(ctx context.Context, host string, port uint16) (string, error) {
	normalized := normalizeProxyHost(host)
	if strings.HasSuffix(normalized, ".b32.i2p") {
		if address, err := targetAddress(normalized, port); err == nil {
			return address, nil
		}
	} else if address, err := targetAddress(host, port); err == nil {
		return address, nil
	}
	if p.config.Resolver == nil || !strings.HasSuffix(normalized, ".i2p") {
		return "", ErrI2PTarget
	}
	destination, err := p.config.Resolver.ResolveDestination(ctx, normalized)
	if err != nil {
		return "", ErrI2PTarget
	}
	return targetAddress(destination, port)
}

func (p *HTTPProxy) forwardDirectRequest(w http.ResponseWriter, request *http.Request, address string) {
	if request.Method == http.MethodConnect {
		ctx, cancel := context.WithTimeout(request.Context(), p.config.DialTimeout)
		outbound, err := p.config.Network.DialI2P(ctx, address)
		cancel()
		if err != nil {
			rejectHTTP(w, request, "I2P destination unavailable", http.StatusBadGateway)
			return
		}
		defer outbound.Close()
		defer p.capOutboundCloseDeadline(outbound)
		stop := context.AfterFunc(p.server.runningContext(), func() { _ = outbound.Close() })
		defer stop()
		p.relayDirectConnect(w, request, outbound)
		return
	}
	p.forwardDirectHTTP(w, request, address)
}

func (p *HTTPProxy) forwardDirectHTTP(w http.ResponseWriter, request *http.Request, address string) {
	// Evaluate pooling eligibility before mutating headers or wrapping
	// request.Body in MaxBytesReader. Only safe, idempotent, empty-body
	// requests (GET/HEAD/OPTIONS) may use or populate the keep-alive pool;
	// mutating methods (POST/PUT/DELETE/PATCH) always close outbound streams
	// so state/auth transitions never enter the GET pool.
	safeMethod := request.Method == http.MethodGet || request.Method == http.MethodHead || request.Method == http.MethodOptions
	emptyBody := request.ContentLength == 0 && len(request.TransferEncoding) == 0 && (request.Body == nil || request.Body == http.NoBody)
	cleanHeaders := len(request.Header.Values("Expect")) == 0 &&
		len(request.Header.Values("Upgrade")) == 0 &&
		len(request.Header.Values("Authorization")) == 0 &&
		!hasConnectionToken(request.Header, "upgrade")
	allowKeepAlive := !p.config.AllowRemote && safeMethod && emptyBody && cleanHeaders
	retryable := allowKeepAlive

	request.Close = !allowKeepAlive
	removeHopByHopHeaders(request.Header)
	request.Header.Del("Proxy-Authorization")
	removeForwardingHeaders(request.Header)
	scrubIdentifyingHeaders(request)
	request.Header.Set("User-Agent", i2pHTTPUserAgent)
	if request.Body != nil && request.Body != http.NoBody {
		request.Body = http.MaxBytesReader(w, request.Body, p.config.MaxRequestBytes)
	}

	poolKey := httpPoolKey{
		urlHost:    normalizePoolHost(request.URL.Hostname()),
		reqHost:    normalizePoolHost(request.Host),
		dest:       address,
		cookieHash: hashRequestCookies(request.Header),
	}

	for attempt := range 2 {
		var (
			outbound net.Conn
			reused   bool
		)
		if retryable && attempt == 0 {
			outbound = p.getIdleConn(poolKey, time.Now())
			reused = outbound != nil
		}
		if outbound == nil {
			ctx, cancel := context.WithTimeout(request.Context(), p.config.DialTimeout)
			var err error
			outbound, err = p.config.Network.DialI2P(ctx, address)
			cancel()
			if err != nil {
				rejectHTTP(w, request, "I2P destination unavailable", http.StatusBadGateway)
				return
			}
		}

		stop := context.AfterFunc(p.server.runningContext(), func() { _ = outbound.Close() })
		err := outbound.SetDeadline(time.Now().Add(p.config.ReadTimeout))
		if err == nil {
			err = request.Write(outbound)
		}
		var (
			responseReader = acquireProxyReader(outbound)
			response       *http.Response
		)
		if err == nil {
			response, err = http.ReadResponse(responseReader, request)
		}
		if err != nil {
			releaseProxyReader(responseReader)
			stop()
			p.discardOutbound(outbound)
			if reused && request.Context().Err() == nil && p.server.runningContext().Err() == nil {
				continue
			}
			rejectHTTP(w, request, "I2P destination unavailable", http.StatusBadGateway)
			return
		}

		hasWWWAuth := len(response.Header.Values("WWW-Authenticate")) > 0
		hasSetCookie := len(response.Header.Values("Set-Cookie")) > 0
		hasRespUpgrade := len(response.Header.Values("Upgrade")) > 0
		hasRawCLAndTE := len(response.Header.Values("Content-Length")) > 0 && len(response.TransferEncoding) > 0
		tail := deferredTailResponseWriter{w: w, response: response}
		_, copyErr := io.Copy(&tail, response.Body)
		closeErr := response.Body.Close()
		buffered := responseReader.Buffered()
		releaseProxyReader(responseReader)

		explicitFraming := response.ContentLength >= 0 ||
			(len(response.TransferEncoding) == 1 && response.TransferEncoding[0] == "chunked") ||
			response.StatusCode == http.StatusNoContent ||
			response.StatusCode == http.StatusNotModified ||
			request.Method == http.MethodHead
		conflictingFraming := (response.ContentLength >= 0 && len(response.TransferEncoding) > 0) || hasRawCLAndTE
		statusPoolable := response.StatusCode >= 200 &&
			(response.StatusCode < 400 || (retryable && response.StatusCode == http.StatusNotFound))
		canPool := allowKeepAlive &&
			statusPoolable &&
			response.ProtoAtLeast(1, 1) &&
			!response.Close &&
			!hasWWWAuth &&
			!hasSetCookie &&
			!hasRespUpgrade &&
			!conflictingFraming &&
			explicitFraming &&
			copyErr == nil &&
			closeErr == nil &&
			buffered == 0

		stopped := stop()
		if canPool && stopped && outbound.SetDeadline(time.Time{}) == nil {
			// Return the idle outbound stream before releasing the final byte
			// (or headers for an empty body) to the client so an immediate
			// follow-up request on a new connection observes the parked stream
			// regardless of response body size.
			p.putIdleConn(poolKey, outbound, time.Now())
			tail.finish()
			return
		}
		if copyErr != nil && !tail.wroteHeader {
			p.discardOutbound(outbound)
			rejectHTTP(w, request, "I2P destination unavailable", http.StatusBadGateway)
			return
		}
		if copyErr == nil {
			tail.finish()
		} else {
			flushHTTPResponse(w)
		}
		p.discardOutbound(outbound)
		return
	}
}

func hashRequestCookies(header http.Header) [32]byte {
	values := header.Values("Cookie")
	if len(values) == 0 {
		return [32]byte{}
	}
	h := sha256.New()
	for _, v := range values {
		h.Write([]byte(strings.TrimSpace(v)))
		h.Write([]byte{0})
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func (p *HTTPProxy) discardOutbound(outbound net.Conn) {
	if outbound == nil {
		return
	}
	p.capOutboundCloseDeadline(outbound)
	_ = outbound.Close()
}

// +checklocks:p.poolMu
func (p *HTTPProxy) decDestIdleLocked(dest string) {
	if p.idleByDest == nil {
		return
	}
	if n := p.idleByDest[dest] - 1; n <= 0 {
		delete(p.idleByDest, dest)
	} else {
		p.idleByDest[dest] = n
	}
}

// +checklocks:p.poolMu
func (p *HTTPProxy) sweepExpiredKeyLocked(key httpPoolKey, now time.Time, toClose *[]net.Conn) {
	list := p.idlePool[key]
	if len(list) == 0 {
		return
	}
	keep := 0
	for _, entry := range list {
		if !now.Before(entry.expiresAt) {
			*toClose = append(*toClose, entry.conn)
			p.idleTotal--
			p.decDestIdleLocked(key.dest)
			continue
		}
		list[keep] = entry
		keep++
	}
	if keep == 0 {
		delete(p.idlePool, key)
	} else {
		clear(list[keep:])
		p.idlePool[key] = list[:keep]
	}
}

// +checklocks:p.poolMu
func (p *HTTPProxy) sweepExpiredIdleLocked(now time.Time, toClose *[]net.Conn) {
	for key := range p.idlePool {
		p.sweepExpiredKeyLocked(key, now, toClose)
	}
}

// +checklocks:p.poolMu
func (p *HTTPProxy) rearmReapTimerLocked(now time.Time) {
	if p.poolClosed || p.idleTotal == 0 {
		if p.reapTimer != nil {
			p.reapTimer.Stop()
			p.reapTimer = nil
			p.reapDue = time.Time{}
		}
		return
	}
	var earliest time.Time
	for _, list := range p.idlePool {
		if len(list) == 0 {
			continue
		}
		if earliest.IsZero() || list[0].expiresAt.Before(earliest) {
			earliest = list[0].expiresAt
		}
	}
	if earliest.IsZero() {
		return
	}
	if p.reapTimer != nil && p.reapDue.Equal(earliest) {
		return
	}
	if p.reapTimer != nil {
		p.reapTimer.Stop()
	}
	delay := max(earliest.Sub(now), time.Millisecond)
	p.reapDue = earliest
	p.reapGen++
	gen := p.reapGen
	p.reapTimer = time.AfterFunc(delay, func() {
		p.reapExpiredIdle(gen)
	})
}

func (p *HTTPProxy) reapExpiredIdle(gen uint64) {
	var toClose []net.Conn
	now := time.Now()
	p.poolMu.Lock()
	if p.poolClosed || p.reapGen != gen {
		p.poolMu.Unlock()
		return
	}
	p.reapTimer = nil
	p.reapDue = time.Time{}
	p.sweepExpiredIdleLocked(now, &toClose)
	if len(toClose) > 0 {
		p.closeWG.Add(len(toClose))
	}
	p.rearmReapTimerLocked(now)
	p.poolMu.Unlock()
	if len(toClose) > 0 {
		p.spawnIdleTeardown(toClose)
	}
}

func (p *HTTPProxy) spawnIdleTeardown(conns []net.Conn) {
	for _, conn := range conns {
		if p.teardownSem != nil {
			select {
			case p.teardownSem <- struct{}{}:
				go func(c net.Conn) {
					defer func() {
						<-p.teardownSem
						p.closeWG.Done()
					}()
					p.discardOutbound(c)
				}(conn)
				continue
			default:
			}
		}
		// Teardown semaphore saturated (or zero-value struct): close
		// synchronously so concurrent teardown goroutines stay <= 32.
		p.discardOutbound(conn)
		p.closeWG.Done()
	}
}

func (p *HTTPProxy) getIdleConn(key httpPoolKey, now time.Time) net.Conn {
	var (
		picked  net.Conn
		toClose []net.Conn
	)
	p.poolMu.Lock()
	if !p.poolClosed && len(p.idlePool) > 0 {
		// Prune expired entries strictly for the requested key so unrelated
		// destinations and cookie partitions never suffer synchronous CLOSE
		// timing side channels on another origin's request path.
		p.sweepExpiredKeyLocked(key, now, &toClose)
		if list := p.idlePool[key]; len(list) > 0 {
			last := len(list) - 1
			picked = list[last].conn
			list[last] = idleHTTPConn{}
			p.idleTotal--
			p.decDestIdleLocked(key.dest)
			if last == 0 {
				delete(p.idlePool, key)
			} else {
				p.idlePool[key] = list[:last]
			}
		}
		if picked != nil || len(toClose) > 0 {
			p.rearmReapTimerLocked(now)
		}
		if len(toClose) > 0 {
			p.closeWG.Add(len(toClose))
		}
	}
	p.poolMu.Unlock()
	if len(toClose) > 0 {
		p.spawnIdleTeardown(toClose)
	}
	return picked
}

func (p *HTTPProxy) putIdleConn(key httpPoolKey, conn net.Conn, now time.Time) {
	var toClose []net.Conn
	p.poolMu.Lock()
	if p.poolClosed {
		p.poolMu.Unlock()
		p.discardOutbound(conn)
		return
	}
	p.sweepExpiredKeyLocked(key, now, &toClose)
	if list := p.idlePool[key]; len(list) >= httpProxyMaxIdlePerKey {
		toClose = append(toClose, list[0].conn)
		copy(list, list[1:])
		list[len(list)-1] = idleHTTPConn{}
		p.idlePool[key] = list[:len(list)-1]
		p.idleTotal--
		p.decDestIdleLocked(key.dest)
	}
	// Never evict an unrelated destination's or cookie partition's parked
	// connection when global or per-destination limits are reached: close the
	// newly finished connection instead so one origin cannot observe or churn
	// another origin's keep-alive pool.
	if p.idleTotal >= httpProxyMaxTotalIdle || p.idleByDest[key.dest] >= httpProxyMaxIdlePerKey {
		toClose = append(toClose, conn)
	} else {
		if p.idlePool == nil {
			p.idlePool = make(map[httpPoolKey][]idleHTTPConn)
		}
		if p.idleByDest == nil {
			p.idleByDest = make(map[string]int)
		}
		p.idlePool[key] = append(p.idlePool[key], idleHTTPConn{
			conn:      conn,
			expiresAt: now.Add(httpProxyIdleTTL),
		})
		p.idleTotal++
		p.idleByDest[key.dest]++
	}
	p.rearmReapTimerLocked(now)
	if len(toClose) > 0 {
		p.closeWG.Add(len(toClose))
	}
	p.poolMu.Unlock()
	if len(toClose) > 0 {
		p.spawnIdleTeardown(toClose)
	}
}

func (p *HTTPProxy) closeIdlePool() {
	var toClose []net.Conn
	p.poolMu.Lock()
	if !p.poolClosed {
		p.poolClosed = true
		p.reapGen++
		if p.reapTimer != nil {
			p.reapTimer.Stop()
			p.reapTimer = nil
			p.reapDue = time.Time{}
		}
		for _, list := range p.idlePool {
			for _, entry := range list {
				toClose = append(toClose, entry.conn)
			}
		}
		clear(p.idlePool)
		p.idlePool = nil
		clear(p.idleByDest)
		p.idleByDest = nil
		p.idleTotal = 0
		if len(toClose) > 0 {
			p.closeWG.Add(len(toClose))
		}
	}
	p.poolMu.Unlock()
	if len(toClose) > 0 {
		p.spawnIdleTeardown(toClose)
	}
	p.closeWG.Wait()
}

func hasConnectionToken(header http.Header, token string) bool {
	for _, raw := range header.Values("Connection") {
		for name := range strings.SplitSeq(raw, ",") {
			if ascii.EqualFold(strings.TrimSpace(name), token) {
				return true
			}
		}
	}
	return false
}

func normalizePoolHost(raw string) string {
	trimmed := ascii.TrimSpace(raw)
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		normHost := strings.TrimSuffix(ascii.Lower(host), ".")
		if strings.HasSuffix(normHost, ".i2p") {
			return net.JoinHostPort(normHost, port)
		}
		return trimmed
	}
	norm := strings.TrimSuffix(ascii.Lower(trimmed), ".")
	if strings.HasSuffix(norm, ".i2p") {
		return norm
	}
	return trimmed
}

func (p *HTTPProxy) forwardOutproxyRequest(w http.ResponseWriter, request *http.Request) {
	outbound, err := p.dialOutproxy(request.Context())
	if err != nil {
		rejectHTTP(w, request, "I2P outproxy unavailable", http.StatusBadGateway)
		return
	}
	defer outbound.Close()
	defer p.capOutboundCloseDeadline(outbound)
	stop := context.AfterFunc(p.server.runningContext(), func() { _ = outbound.Close() })
	defer stop()
	p.exchangeHTTP(w, request, outbound, true)
}

func (p *HTTPProxy) forwardOutproxyConnect(w http.ResponseWriter, request *http.Request) {
	outbound, err := p.dialOutproxy(request.Context())
	if err != nil {
		rejectHTTP(w, request, "I2P outproxy unavailable", http.StatusBadGateway)
		return
	}
	defer outbound.Close()
	defer p.capOutboundCloseDeadline(outbound)
	stop := context.AfterFunc(p.server.runningContext(), func() { _ = outbound.Close() })
	defer stop()
	if err = outbound.SetDeadline(time.Now().Add(p.config.ReadTimeout)); err != nil {
		rejectHTTP(w, request, "I2P outproxy unavailable", http.StatusBadGateway)
		return
	}
	request.Header.Del("Proxy-Authorization")
	removeForwardingHeaders(request.Header)
	if _, err = fmt.Fprintf(outbound, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n", request.Host, request.Host, outproxyHTTPUserAgent); err != nil {
		rejectHTTP(w, request, "I2P outproxy unavailable", http.StatusBadGateway)
		return
	}
	outproxyReader := acquireProxyReader(outbound)
	defer func() {
		releaseProxyReader(outproxyReader)
	}()
	response, err := http.ReadResponse(outproxyReader, request)
	if err != nil {
		rejectHTTP(w, request, "I2P outproxy unavailable", http.StatusBadGateway)
		return
	}
	if response.StatusCode != http.StatusOK {
		defer response.Body.Close()
		_ = writeHTTPResponse(w, response)
		return
	}
	if err = outbound.SetDeadline(time.Time{}); err != nil {
		rejectHTTP(w, request, "I2P outproxy unavailable", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		rejectHTTP(w, request, "connection hijacking unavailable", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err = buffered.Flush(); err != nil {
		return
	}
	rightConn := detachReaderConn(outbound, outproxyReader)
	releaseProxyReader(outproxyReader)
	outproxyReader = nil
	leftReader := detachReader(client, buffered.Reader)
	buffered = nil
	relayConnections(client, rightConn, leftReader)
}

func (p *HTTPProxy) relayDirectConnect(w http.ResponseWriter, request *http.Request, outbound net.Conn) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		rejectHTTP(w, request, "connection hijacking unavailable", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}
	leftReader := detachReader(client, buffered.Reader)
	buffered = nil
	relayConnections(client, outbound, leftReader)
}

func (p *HTTPProxy) exchangeHTTP(w http.ResponseWriter, request *http.Request, outbound net.Conn, outproxy bool) {
	// Bound teardown Close() on exit so a peer that already disappeared cannot
	// hold this proxy handler goroutine for the full ReadTimeout.
	defer p.capOutboundCloseDeadline(outbound)
	request.Close = true
	removeHopByHopHeaders(request.Header)
	request.Header.Del("Proxy-Authorization")
	removeForwardingHeaders(request.Header)
	scrubIdentifyingHeaders(request)
	if outproxy {
		request.Header.Set("User-Agent", outproxyHTTPUserAgent)
	} else {
		request.Header.Set("User-Agent", i2pHTTPUserAgent)
	}
	request.Body = http.MaxBytesReader(w, request.Body, p.config.MaxRequestBytes)
	if err := outbound.SetDeadline(time.Now().Add(p.config.ReadTimeout)); err != nil {
		rejectHTTP(w, request, "I2P destination unavailable", http.StatusBadGateway)
		return
	}
	var err error
	if outproxy {
		err = request.WriteProxy(outbound)
	} else {
		err = request.Write(outbound)
	}
	if err != nil {
		rejectHTTP(w, request, "I2P destination unavailable", http.StatusBadGateway)
		return
	}
	responseReader := acquireProxyReader(outbound)
	defer releaseProxyReader(responseReader)
	response, err := http.ReadResponse(responseReader, request)
	if err != nil {
		rejectHTTP(w, request, "I2P destination unavailable", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	_ = writeHTTPResponse(w, response)
}

func (p *HTTPProxy) capOutboundCloseDeadline(outbound net.Conn) {
	_ = outbound.SetWriteDeadline(time.Now().Add(min(p.config.ReadTimeout, maxHTTPCloseTeardownTimeout)))
}

type deferredTailResponseWriter struct {
	w           http.ResponseWriter
	response    *http.Response
	wroteHeader bool
	hasLast     bool
	last        [1]byte
}

func (d *deferredTailResponseWriter) writeHeader() {
	if d.wroteHeader {
		return
	}
	d.wroteHeader = true
	removeHopByHopHeaders(d.response.Header)
	dst := d.w.Header()
	for name, values := range d.response.Header {
		dst[name] = values
	}
	dst.Set("Connection", "close")
	d.w.WriteHeader(d.response.StatusCode)
}

func (d *deferredTailResponseWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if d.hasLast {
		d.writeHeader()
		if _, err := d.w.Write(d.last[:]); err != nil {
			d.hasLast = false
			return 0, err
		}
	}
	if len(p) > 1 {
		d.writeHeader()
		if n, err := d.w.Write(p[:len(p)-1]); err != nil {
			d.hasLast = false
			return n, err
		}
	}
	d.last[0] = p[len(p)-1]
	d.hasLast = true
	return len(p), nil
}

func (d *deferredTailResponseWriter) finish() {
	d.writeHeader()
	if d.hasLast {
		d.hasLast = false
		_, _ = d.w.Write(d.last[:])
	}
	flushHTTPResponse(d.w)
}

func writeHTTPResponse(w http.ResponseWriter, response *http.Response) error {
	removeHopByHopHeaders(response.Header)
	dst := w.Header()
	for name, values := range response.Header {
		dst[name] = values
	}
	dst.Set("Connection", "close")
	w.WriteHeader(response.StatusCode)
	_, copyErr := io.Copy(w, response.Body)
	flushHTTPResponse(w)
	return copyErr
}

func flushHTTPResponse(w http.ResponseWriter) {
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (p *HTTPProxy) dialOutproxy(parent context.Context) (net.Conn, error) {
	if len(p.config.Outproxies) == 0 {
		return nil, ErrI2PTarget
	}
	ctx, cancel := context.WithTimeout(parent, p.config.DialTimeout)
	defer cancel()
	start := int(p.nextOutproxy.Add(1)-1) % len(p.config.Outproxies)
	var lastErr error
	for offset := range len(p.config.Outproxies) {
		host := p.config.Outproxies[(start+offset)%len(p.config.Outproxies)]
		address, err := p.resolveAddress(ctx, host, 80)
		if err != nil {
			lastErr = err
			continue
		}
		connection, err := p.config.Network.DialI2P(ctx, address)
		if err == nil {
			return connection, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = ErrI2PTarget
	}
	return nil, lastErr
}

func (p *HTTPProxy) warmOutproxyLoop(ctx context.Context) {
	delay := time.Duration(0)
	for {
		if delay != 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			return
		}
		if p.config.OutproxyWarmupReady != nil && !p.config.OutproxyWarmupReady() {
			delay = p.config.OutproxyWarmupRetryInterval
			continue
		}
		if p.warmOutproxies(ctx) {
			delay = p.config.OutproxyWarmupInterval
		} else {
			delay = p.config.OutproxyWarmupRetryInterval
		}
	}
}

func (p *HTTPProxy) warmOutproxies(parent context.Context) bool {
	allReady := true
	for _, host := range p.config.Outproxies {
		ctx, cancel := context.WithTimeout(parent, p.config.OutproxyWarmupTimeout)
		address, err := p.resolveAddress(ctx, host, 80)
		var connection net.Conn
		if err == nil {
			connection, err = p.config.Network.DialI2P(ctx, address)
		}
		cancel()
		if connection != nil {
			_ = connection.Close()
		}
		if err != nil {
			allReady = false
		}
		if parent.Err() != nil {
			return false
		}
	}
	return allReady
}

func normalizeHTTPOutproxies(configured []string) ([]string, error) {
	if configured == nil {
		configured = []string{defaultHTTPOutproxy}
	}
	outproxies := make([]string, 0, len(configured))
	for _, candidate := range configured {
		candidate = normalizeProxyHost(candidate)
		if !validI2PProxyName(candidate) {
			return nil, ErrInvalidConfig
		}
		for _, existing := range outproxies {
			if existing == candidate {
				return nil, ErrInvalidConfig
			}
		}
		outproxies = append(outproxies, candidate)
	}
	if len(outproxies) > maxHTTPOutproxies {
		return nil, ErrInvalidConfig
	}
	return outproxies, nil
}

func normalizeProxyHost(host string) string {
	return strings.TrimSuffix(ascii.Lower(ascii.TrimSpace(host)), ".")
}

func validI2PProxyName(host string) bool {
	return strings.HasSuffix(host, ".i2p") && validDNSName(host)
}

func validClearnetHost(host string) bool {
	trimmed := ascii.TrimSpace(host)
	if _, isIP := netaddr.Parse(trimmed); isIP {
		return true
	}
	normalized := normalizeProxyHost(trimmed)
	if netaddr.IsIPLiteral(normalized) {
		return false
	}
	return validDNSName(normalized)
}

func validDNSName(host string) bool {
	if len(host) < 1 || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !validDNSCharacter(character) {
				return false
			}
		}
	}
	return true
}

func validDNSCharacter(character rune) bool {
	isLetter := character >= 'a' && character <= 'z'
	isDigit := character >= '0' && character <= '9'
	return isLetter || isDigit || character == '-'
}

func removeHopByHopHeaders(header http.Header) {
	for _, raw := range header.Values("Connection") {
		for name := range strings.SplitSeq(raw, ",") {
			if name = strings.TrimSpace(name); name != "" {
				header.Del(name)
			}
		}
	}
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(name)
	}
}

func removeForwardingHeaders(header http.Header) {
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Server"} {
		header.Del(name)
	}
}

// scrubIdentifyingHeaders applies the Java I2P HTTP client tunnel defaults
// (sendReferer and sendAccept off) to a request bound for an eepsite or an
// outproxy. Accept-Language, Accept-Charset, and every other Accept-* header
// except Accept-Encoding are dropped, because they reveal the user's locale.
// A Referer survives only when it names the request's own scheme, host, and
// port, and then only as its path and query, so a page on one site never
// learns which site or eepsite linked to it.
func scrubIdentifyingHeaders(request *http.Request) {
	for name := range request.Header {
		if strings.HasPrefix(name, "Accept-") && name != "Accept-Encoding" {
			delete(request.Header, name)
		}
	}
	referers := request.Header.Values("Referer")
	request.Header.Del("Referer")
	if len(referers) != 1 {
		return
	}
	referer, err := url.Parse(strings.TrimSpace(referers[0]))
	if err != nil || !referer.IsAbs() || referer.User != nil || !sameHTTPOrigin(referer, request.URL) {
		return
	}
	relative := url.URL{Path: referer.Path, RawPath: referer.RawPath, RawQuery: referer.RawQuery}
	if relative.Path == "" {
		relative.Path = "/"
	}
	request.Header.Set("Referer", relative.RequestURI())
}

func sameHTTPOrigin(a, b *url.URL) bool {
	hostA, okA := ascii.LowerStrict(strings.TrimSuffix(ascii.TrimSpace(a.Hostname()), "."))
	hostB, okB := ascii.LowerStrict(strings.TrimSuffix(ascii.TrimSpace(b.Hostname()), "."))
	if !okA || !okB {
		return false
	}
	return ascii.EqualFold(a.Scheme, b.Scheme) &&
		hostA == hostB &&
		effectiveHTTPPort(a) == effectiveHTTPPort(b)
}

func effectiveHTTPPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if ascii.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func rejectHTTP(w http.ResponseWriter, request *http.Request, message string, status int) {
	request.Close = true
	w.Header().Set("Connection", "close")
	http.Error(w, message, status)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}
