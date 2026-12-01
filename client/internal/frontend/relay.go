package frontend

import (
	"bufio"
	"io"
	"net"
	"sync"

	"gosuda.org/ivnp/internal/relay"
)

const proxyReaderSize = 4096

type zeroFillReader struct{}

func (zeroFillReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

var (
	zeroFillSource  io.Reader = zeroFillReader{}
	proxyReaderPool           = sync.Pool{
		New: func() any {
			return bufio.NewReaderSize(nil, proxyReaderSize)
		},
	}
)

func acquireProxyReader(r io.Reader) *bufio.Reader {
	reader := proxyReaderPool.Get().(*bufio.Reader)
	reader.Reset(r)
	return reader
}

func releaseProxyReader(reader *bufio.Reader) {
	if reader == nil {
		return
	}
	reader.Reset(zeroFillSource)
	_, _ = reader.Peek(reader.Size())
	reader.Reset(nil)
	proxyReaderPool.Put(reader)
}

type prefixReader struct {
	prefix []byte
	conn   net.Conn
}

func (r *prefixReader) Read(p []byte) (int, error) {
	if len(r.prefix) > 0 {
		n := copy(p, r.prefix)
		clear(r.prefix[:n])
		r.prefix = r.prefix[n:]
		if len(r.prefix) == 0 {
			r.prefix = nil
		}
		return n, nil
	}
	return r.conn.Read(p)
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		clear(c.prefix[:n])
		c.prefix = c.prefix[n:]
		if len(c.prefix) == 0 {
			c.prefix = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func detachReader(conn net.Conn, reader *bufio.Reader) io.Reader {
	if reader == nil {
		return conn
	}
	n := reader.Buffered()
	if n == 0 {
		return conn
	}
	peeked, _ := reader.Peek(n)
	staged := make([]byte, len(peeked))
	copy(staged, peeked)
	return &prefixReader{prefix: staged, conn: conn}
}

func detachReaderConn(conn net.Conn, reader *bufio.Reader) net.Conn {
	if reader == nil {
		return conn
	}
	n := reader.Buffered()
	if n == 0 {
		return conn
	}
	peeked, _ := reader.Peek(n)
	staged := make([]byte, len(peeked))
	copy(staged, peeked)
	return &prefixConn{Conn: conn, prefix: staged}
}

func relayConnections(left, right net.Conn, leftReader io.Reader) {
	_ = relay.Bidirectional(left, right, leftReader)
	_ = left.Close()
	_ = right.Close()
}
