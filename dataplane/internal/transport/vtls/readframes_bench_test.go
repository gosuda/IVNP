package vtls

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

type sliceReadConn struct {
	data []byte
	pos  int
}

func (c *sliceReadConn) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, net.ErrClosed
	}
	n := copy(p, c.data[c.pos:])
	c.pos += n
	return n, nil
}
func (c *sliceReadConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *sliceReadConn) Close() error                     { return nil }
func (c *sliceReadConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *sliceReadConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *sliceReadConn) SetDeadline(time.Time) error      { return nil }
func (c *sliceReadConn) SetReadDeadline(time.Time) error  { return nil }
func (c *sliceReadConn) SetWriteDeadline(time.Time) error { return nil }

type captureConn struct {
	buf bytes.Buffer
}

func (c *captureConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (c *captureConn) Write(p []byte) (int, error)      { return c.buf.Write(p) }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkVTLSReadFrames(b *testing.B) {
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	const frameCount = 64
	const frameLen = 1024
	capConn := &captureConn{}
	writer, err := newSession(capConn, veil.CipherSuiteAES128GCM, veil.GroupX25519, secret, secret)
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, frameLen)
	for i := range payload {
		payload[i] = byte(i)
	}
	ctx := context.Background()
	for range frameCount {
		if err := writer.WriteFrameContext(ctx, FrameI2NP, payload); err != nil {
			b.Fatal(err)
		}
	}
	if err := writer.CloseWrites(FrameKeepalive); err != nil {
		b.Fatal(err)
	}
	<-writer.writeDone
	_ = writer.Close()
	wire := append([]byte(nil), capConn.buf.Bytes()...)

	b.SetBytes(int64(frameCount * frameLen))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		rc := &sliceReadConn{data: wire}
		reader, err := newSession(rc, veil.CipherSuiteAES128GCM, veil.GroupX25519, secret, secret)
		if err != nil {
			b.Fatal(err)
		}
		count := 0
		_ = reader.ReadFrames(func(_ byte, data []byte) error {
			if len(data) != frameLen {
				b.Fatalf("len = %d, want %d", len(data), frameLen)
			}
			count++
			return nil
		})
		_ = reader.Close()
		if count != frameCount {
			b.Fatalf("read %d frames, want %d", count, frameCount)
		}
	}
}
