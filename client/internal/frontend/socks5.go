package frontend

import (
	"bufio"
	"context"
	"io"
	"net"
	"time"

	"gosuda.org/ivnp/interfaces/stream"
	"gosuda.org/ivnp/internal/ingress"
)

const defaultSOCKS5Address = "127.0.0.1:4447"

var (
	socks5AuthOK     = [2]byte{5, 0}
	socks5AuthReject = [2]byte{5, 0xff}
	socks5ReplyOK    = [10]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	socks5ReplyHost  = [10]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0}
	socks5ReplyCmd   = [10]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}
	socks5ReplyAddr  = [10]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0}
)

// SOCKS5Config configures the local SOCKS5 proxy listener.
type SOCKS5Config struct {
	Network           stream.StreamNetwork
	ListenAddress     string
	AllowRemote       bool
	MaxConnections    int
	MaxHandshakeBytes int
	HandshakeTimeout  time.Duration
	DialTimeout       time.Duration
	Listen            func(context.Context, string, string) (net.Listener, error)
	PanicReporter     ingress.Reporter
}

// SOCKS5Proxy forwards SOCKS5 CONNECT requests to I2P destinations.
type SOCKS5Proxy struct {
	config SOCKS5Config
	server server
}

func NewSOCKS5Proxy(config SOCKS5Config) (*SOCKS5Proxy, error) {
	if config.Network == nil {
		return nil, ErrInvalidConfig
	}
	if config.ListenAddress == "" {
		config.ListenAddress = defaultSOCKS5Address
	}
	if config.MaxConnections == 0 {
		config.MaxConnections = defaultMaxConnections
	}
	if config.MaxHandshakeBytes == 0 {
		config.MaxHandshakeBytes = 1024
	}
	if config.HandshakeTimeout == 0 {
		config.HandshakeTimeout = 10 * time.Second
	}
	if config.DialTimeout == 0 {
		config.DialTimeout = 30 * time.Second
	}
	if config.MaxConnections < 1 || config.MaxHandshakeBytes < minSOCKS5HandshakeBytes || config.HandshakeTimeout < 1 || config.DialTimeout < 1 {
		return nil, ErrInvalidConfig
	}
	return &SOCKS5Proxy{config: config}, nil
}

func (p *SOCKS5Proxy) Start(ctx context.Context) error {
	if p == nil {
		return net.ErrClosed
	}
	return p.server.start(ctx, p.config.ListenAddress, p.config.AllowRemote, p.config.MaxConnections, p.config.Listen, p.serve)
}

func (p *SOCKS5Proxy) Close() error {
	if p == nil {
		return nil
	}
	return p.server.close()
}

func (p *SOCKS5Proxy) Wait() error {
	if p == nil {
		return net.ErrClosed
	}
	return p.server.wait()
}

func (p *SOCKS5Proxy) Addr() net.Addr {
	if p == nil {
		return nil
	}
	return p.server.addr()
}

func (p *SOCKS5Proxy) serve(listener net.Listener) {
	var delay time.Duration
	for {
		connection, err := listener.Accept()
		if err != nil {
			if temporary, ok := err.(interface{ Temporary() bool }); !ok || !temporary.Temporary() {
				return
			}
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else {
				delay *= 2
				if delay > time.Second {
					delay = time.Second
				}
			}
			timer := time.NewTimer(delay)
			select {
			case <-p.server.runningContext().Done():
				if !timer.Stop() {
					<-timer.C
				}
				return
			case <-timer.C:
			}
			continue
		}
		delay = 0
		p.server.goServeActivity(func() {
			p.serveConnection(connection)
		})
	}
}
func (p *SOCKS5Proxy) serveConnection(connection net.Conn) {
	defer func() {
		if recovered := recover(); recovered != nil {
			_ = ingress.Report(recovered, p.config.PanicReporter, ingress.BoundaryClientConnection, connection.RemoteAddr())
		}
	}()
	defer connection.Close()
	outbound, leftReader, ok := p.negotiateSOCKS5(connection)
	if !ok {
		return
	}
	defer outbound.Close()
	stop := context.AfterFunc(p.server.runningContext(), func() { _ = outbound.Close() })
	defer stop()
	relayConnections(connection, outbound, leftReader)
}

func (p *SOCKS5Proxy) negotiateSOCKS5(connection net.Conn) (net.Conn, io.Reader, bool) {
	if err := connection.SetDeadline(time.Now().Add(p.config.HandshakeTimeout)); err != nil {
		return nil, nil, false
	}
	reader := acquireProxyReader(connection)
	defer releaseProxyReader(reader)

	var scratch [256]byte
	greeting, err := reader.Peek(2)
	if err != nil || greeting[0] != 5 || greeting[1] == 0 || int(greeting[1])+2 > p.config.MaxHandshakeBytes {
		return nil, nil, false
	}
	nMethods := int(greeting[1])
	_, _ = reader.Discard(2)
	peekedMethods, err := reader.Peek(nMethods)
	if err != nil {
		return nil, nil, false
	}
	noAuth := false
	for _, method := range peekedMethods {
		if method == 0 {
			noAuth = true
			break
		}
	}
	_, _ = reader.Discard(nMethods)
	if !noAuth {
		_, _ = connection.Write(socks5AuthReject[:])
		return nil, nil, false
	}
	if _, err := connection.Write(socks5AuthOK[:]); err != nil {
		return nil, nil, false
	}

	reqHeader, err := reader.Peek(4)
	if err != nil || reqHeader[0] != 5 || reqHeader[2] != 0 {
		return nil, nil, false
	}
	cmd := reqHeader[1]
	addrType := reqHeader[3]
	_, _ = reader.Discard(4)
	if cmd != 1 {
		p.reply(connection, 7)
		return nil, nil, false
	}
	if addrType != 3 {
		p.reply(connection, 8)
		return nil, nil, false
	}
	hostLenByte, err := reader.ReadByte()
	if err != nil || int(hostLenByte)+7 > p.config.MaxHandshakeBytes || hostLenByte == 0 {
		return nil, nil, false
	}
	hostLen := int(hostLenByte)
	hostAndPort, err := reader.Peek(hostLen + 2)
	if err != nil {
		return nil, nil, false
	}
	copy(scratch[:hostLen], hostAndPort[:hostLen])
	port := uint16(hostAndPort[hostLen])<<8 | uint16(hostAndPort[hostLen+1])
	_, _ = reader.Discard(hostLen + 2)
	address, err := targetAddressBytes(scratch[:hostLen], port)
	if err != nil {
		p.reply(connection, 4)
		return nil, nil, false
	}

	ctx, cancel := context.WithTimeout(p.server.runningContext(), p.config.DialTimeout)
	defer cancel()
	if err := connection.SetReadDeadline(time.Now().Add(p.config.DialTimeout)); err != nil {
		return nil, nil, false
	}
	watchDone := make(chan struct{})
	go func(r *bufio.Reader) {
		defer close(watchDone)
		if _, err := r.Peek(1); err != nil {
			cancel()
		}
	}(reader)
	outbound, err := p.config.Network.DialI2P(ctx, address)
	_ = connection.SetReadDeadline(time.Now())
	<-watchDone
	if resetErr := connection.SetDeadline(time.Now().Add(p.config.HandshakeTimeout)); resetErr != nil {
		if outbound != nil {
			_ = outbound.Close()
		}
		return nil, nil, false
	}
	if err != nil {
		p.reply(connection, 4)
		return nil, nil, false
	}
	if !p.reply(connection, 0) {
		_ = outbound.Close()
		return nil, nil, false
	}
	return outbound, detachReader(connection, reader), true
}

func (p *SOCKS5Proxy) reply(connection net.Conn, code byte) bool {
	var frame []byte
	switch code {
	case 0:
		frame = socks5ReplyOK[:]
	case 4:
		frame = socks5ReplyHost[:]
	case 7:
		frame = socks5ReplyCmd[:]
	case 8:
		frame = socks5ReplyAddr[:]
	default:
		buf := [10]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}
		frame = buf[:]
	}
	if _, err := connection.Write(frame); err != nil {
		return false
	}
	return connection.SetDeadline(time.Time{}) == nil
}

const minSOCKS5HandshakeBytes = len("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p") + 7
