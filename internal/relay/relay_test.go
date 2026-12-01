package relay

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type panicReadReader struct {
	writeBytes []byte
}

func (p panicReadReader) Read(dst []byte) (int, error) {
	copy(dst, p.writeBytes)
	panic("source read panic")
}

type plainReader struct {
	data        []byte
	off         int
	eofWithData bool
}

func (r *plainReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	if r.eofWithData && r.off >= len(r.data) {
		return n, io.EOF
	}
	return n, nil
}

type plainWriter struct {
	buf bytes.Buffer
}

func (w *plainWriter) Write(p []byte) (int, error) {
	return w.buf.Write(p)
}

type shortWriter struct {
	delta int
}

func (w shortWriter) Write(p []byte) (int, error) {
	return len(p) + w.delta, nil
}

var (
	errUnexpectedReadFallback  = errors.New("unexpected Read fallback")
	errUnexpectedWriteFallback = errors.New("unexpected Write fallback")
)

type writerToSource struct {
	data   []byte
	called bool
}

func (s *writerToSource) Read([]byte) (int, error) {
	return 0, errUnexpectedReadFallback
}

func (s *writerToSource) WriteTo(w io.Writer) (int64, error) {
	s.called = true
	n, err := w.Write(s.data)
	return int64(n), err
}

type readerFromDest struct {
	buf    bytes.Buffer
	called bool
}

func (d *readerFromDest) Write([]byte) (int, error) {
	return 0, errUnexpectedWriteFallback
}

func (d *readerFromDest) ReadFrom(r io.Reader) (int64, error) {
	d.called = true
	return d.buf.ReadFrom(r)
}

type dummyAddr struct{}

func (dummyAddr) Network() string { return "pipe" }
func (dummyAddr) String() string  { return "pipe" }

type duplexPipeConn struct {
	r               *io.PipeReader
	w               *io.PipeWriter
	closeWriteCount atomic.Int32
}

func newDuplexPipePair() (*duplexPipeConn, *duplexPipeConn) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &duplexPipeConn{r: r1, w: w2}, &duplexPipeConn{r: r2, w: w1}
}

func (c *duplexPipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *duplexPipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *duplexPipeConn) CloseWrite() error {
	c.closeWriteCount.Add(1)
	return c.w.Close()
}
func (c *duplexPipeConn) Close() error                     { return errors.Join(c.r.Close(), c.w.Close()) }
func (c *duplexPipeConn) LocalAddr() net.Addr              { return dummyAddr{} }
func (c *duplexPipeConn) RemoteAddr() net.Addr             { return dummyAddr{} }
func (c *duplexPipeConn) SetDeadline(time.Time) error      { return nil }
func (c *duplexPipeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *duplexPipeConn) SetWriteDeadline(time.Time) error { return nil }

func TestBidirectionalContainedSurvivesPanickingRecoverCallback(t *testing.T) {
	leftA, leftB := net.Pipe()
	rightA, rightB := net.Pipe()
	defer leftA.Close()
	defer leftB.Close()
	defer rightA.Close()
	defer rightB.Close()

	err := BidirectionalContained(leftB, rightB, panicReadReader{}, func(any) error {
		panic("recover callback panic")
	})
	if !errors.Is(err, ErrRecoveredPanic) {
		t.Fatalf("BidirectionalContained error = %v, want %v", err, ErrRecoveredPanic)
	}
}

func TestBidirectionalCopiesBothDirectionsAndHalfCloses(t *testing.T) {
	leftClient, leftProxy := newDuplexPipePair()
	rightProxy, rightServer := newDuplexPipePair()
	defer leftClient.Close()
	defer rightServer.Close()

	clientPayload := bytes.Repeat([]byte("client-to-server-"), 2500)
	serverPayload := bytes.Repeat([]byte("server-to-client-"), 2500)

	var (
		gotAtServer []byte
		gotAtClient []byte
		errServer   error
		errClient   error
		wg          sync.WaitGroup
	)
	wg.Go(func() {
		var readWG sync.WaitGroup
		readWG.Go(func() {
			gotAtClient, errClient = io.ReadAll(leftClient)
		})
		if _, err := leftClient.Write(clientPayload); err != nil {
			t.Errorf("leftClient.Write: %v", err)
		}
		_ = leftClient.CloseWrite()
		readWG.Wait()
	})
	wg.Go(func() {
		var readWG sync.WaitGroup
		readWG.Go(func() {
			gotAtServer, errServer = io.ReadAll(rightServer)
		})
		if _, err := rightServer.Write(serverPayload); err != nil {
			t.Errorf("rightServer.Write: %v", err)
		}
		_ = rightServer.CloseWrite()
		readWG.Wait()
	})

	if err := Bidirectional(leftProxy, rightProxy, nil); err != nil {
		t.Fatalf("Bidirectional() = %v, want nil", err)
	}
	wg.Wait()

	if errServer != nil {
		t.Fatalf("server read error: %v", errServer)
	}
	if errClient != nil {
		t.Fatalf("client read error: %v", errClient)
	}
	if !bytes.Equal(gotAtServer, clientPayload) {
		t.Fatalf("server received %d bytes, want %d matching client payload", len(gotAtServer), len(clientPayload))
	}
	if !bytes.Equal(gotAtClient, serverPayload) {
		t.Fatalf("client received %d bytes, want %d matching server payload", len(gotAtClient), len(serverPayload))
	}
	if leftProxy.closeWriteCount.Load() != 1 || rightProxy.closeWriteCount.Load() != 1 {
		t.Fatalf("CloseWrite counts = (%d, %d), want (1, 1)", leftProxy.closeWriteCount.Load(), rightProxy.closeWriteCount.Load())
	}
}

func TestCopyStreamFastPathsSkipBufferPool(t *testing.T) {
	var poolCalls int
	testPool := &sync.Pool{
		New: func() any {
			poolCalls++
			return new(buffer)
		},
	}

	wt := &writerToSource{data: []byte("writer-to-fast-path")}
	dst := &plainWriter{}
	n, err := copyStream(dst, wt, testPool)
	if err != nil || n != int64(len(wt.data)) || !wt.called || dst.buf.String() != string(wt.data) {
		t.Fatalf("WriterTo path: n=%d err=%v called=%t got=%q", n, err, wt.called, dst.buf.String())
	}

	rf := &readerFromDest{}
	src := &plainReader{data: []byte("reader-from-fast-path")}
	n, err = copyStream(rf, src, testPool)
	if err != nil || n != int64(len(src.data)) || !rf.called || rf.buf.String() != string(src.data) {
		t.Fatalf("ReaderFrom path: n=%d err=%v called=%t got=%q", n, err, rf.called, rf.buf.String())
	}

	if poolCalls != 0 {
		t.Fatalf("fast paths borrowed from pool %d times, want 0", poolCalls)
	}
}

func TestCopyStreamSemanticsAndHighWaterClear(t *testing.T) {
	if bufferSize != 16<<10 {
		t.Fatalf("bufferSize = %d, want %d", bufferSize, 16<<10)
	}

	// Short write returns io.ErrShortWrite and preserves written count.
	n, err := copyStream(shortWriter{delta: -2}, &plainReader{data: []byte("abcdef")}, &buffers)
	if !errors.Is(err, io.ErrShortWrite) || n != 4 {
		t.Fatalf("short write = (%d, %v), want (4, io.ErrShortWrite)", n, err)
	}

	// Invalid write results (> nr or < 0) return errInvalidWrite with 0 written.
	if n, err := copyStream(shortWriter{delta: 1}, &plainReader{data: []byte("abcd")}, &buffers); !errors.Is(err, errInvalidWrite) || n != 0 {
		t.Fatalf("overflow write = (%d, %v), want (0, errInvalidWrite)", n, err)
	}
	if n, err := copyStream(shortWriter{delta: -10}, &plainReader{data: []byte("abcd")}, &buffers); !errors.Is(err, errInvalidWrite) || n != 0 {
		t.Fatalf("negative write = (%d, %v), want (0, errInvalidWrite)", n, err)
	}

	// Data returned alongside io.EOF is fully written with nil error.
	dst := &plainWriter{}
	n, err = copyStream(dst, &plainReader{data: []byte("eof-with-data"), eofWithData: true}, &buffers)
	if err != nil || n != 13 || dst.buf.String() != "eof-with-data" {
		t.Fatalf("data+EOF = (%d, %v, %q)", n, err, dst.buf.String())
	}

	// Zero-byte EOF copy clears 0 bytes.
	zeroBuf := new(buffer)
	for i := range zeroBuf {
		zeroBuf[i] = 0xbb
	}
	zeroPool := &sync.Pool{New: func() any { return zeroBuf }}
	dst.buf.Reset()
	if n, err := copyStream(dst, &plainReader{}, zeroPool); err != nil || n != 0 {
		t.Fatalf("zero copy = (%d, %v)", n, err)
	}
	if zeroBuf[0] != 0xbb || zeroBuf[len(zeroBuf)-1] != 0xbb {
		t.Fatalf("zero-byte copy unexpectedly cleared scratch buffer")
	}

	// Short copy clears only bytes up to highWater on normal exit.
	sentinel := new(buffer)
	for i := range sentinel {
		sentinel[i] = 0xaa
	}
	sentinelPool := &sync.Pool{New: func() any { return sentinel }}
	dst.buf.Reset()
	payload := []byte("0123456789abcdef")
	n, err = copyStream(dst, &plainReader{data: payload}, sentinelPool)
	if err != nil || n != int64(len(payload)) || !bytes.Equal(dst.buf.Bytes(), payload) {
		t.Fatalf("short copy = (%d, %v)", n, err)
	}
	for i := range len(payload) {
		if sentinel[i] != 0 {
			t.Fatalf("sentinel[%d] = %#x after copy, want 0", i, sentinel[i])
		}
	}
	if sentinel[len(payload)] != 0xaa || sentinel[len(sentinel)-1] != 0xaa {
		t.Fatalf("short copy cleared beyond highWater (%d)", len(payload))
	}
}

func TestCopyStreamPanicClearsFullBuffer(t *testing.T) {
	sentinel := new(buffer)
	for i := range sentinel {
		sentinel[i] = 0x55
	}
	sentinelPool := &sync.Pool{New: func() any { return sentinel }}

	defer func() {
		if recover() == nil {
			t.Fatal("expected panic from panicReadReader")
		}
		for i, v := range sentinel {
			if v != 0 {
				t.Fatalf("sentinel[%d] = %#x after panic, want 0", i, v)
			}
		}
	}()
	_, _ = copyStream(&plainWriter{}, panicReadReader{writeBytes: []byte("secret-before-panic")}, sentinelPool)
}

func BenchmarkCopyStreamZero(b *testing.B) {
	var src plainReader
	var dst plainWriter
	b.ReportAllocs()
	for b.Loop() {
		src.off = 0
		_, _ = copyStream(&dst, &src, &buffers)
	}
}

func BenchmarkCopyStreamShort(b *testing.B) {
	src := plainReader{data: bytes.Repeat([]byte("x"), 128)}
	var dst plainWriter
	b.ReportAllocs()
	for b.Loop() {
		src.off = 0
		dst.buf.Reset()
		_, _ = copyStream(&dst, &src, &buffers)
	}
}

func BenchmarkCopyStreamWriterTo(b *testing.B) {
	src := writerToSource{data: bytes.Repeat([]byte("x"), 128)}
	var dst plainWriter
	b.ReportAllocs()
	for b.Loop() {
		dst.buf.Reset()
		_, _ = copyStream(&dst, &src, &buffers)
	}
}
