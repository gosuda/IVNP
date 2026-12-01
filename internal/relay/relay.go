// Package relay provides full-duplex stream proxying between network connections.
package relay

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

const bufferSize = 16 << 10

type buffer [bufferSize]byte

var buffers = sync.Pool{New: func() any { return new(buffer) }}

var (
	ErrRecoveredPanic = errors.New("relay: recovered copy panic")
	errInvalidWrite   = errors.New("invalid write result")
)

type result struct {
	direction uint8
	err       error
}

// Bidirectional forwards data in both directions between left and right using pooled buffers.
// When one direction reaches EOF, the corresponding writer is half-closed.
func Bidirectional(left, right net.Conn, leftReader io.Reader) error {
	return BidirectionalContained(left, right, leftReader, nil)
}

// BidirectionalContained forwards data with an optional panic recovery callback for copy workers.
func BidirectionalContained(left, right net.Conn, leftReader io.Reader, recoverPanic func(any) error) error {
	if leftReader == nil {
		leftReader = left
	}

	done := make(chan result, 2)
	go copyDirection(done, 0, right, leftReader, recoverPanic)
	go copyDirection(done, 1, left, right, recoverPanic)
	first := <-done
	if first.err != nil {
		_ = left.Close()
		_ = right.Close()
		second := <-done
		return errors.Join(first.err, second.err)
	}
	if first.direction == 0 {
		closeWrite(right)
	} else {
		closeWrite(left)
	}
	second := <-done
	if second.err != nil && !errors.Is(second.err, net.ErrClosed) {
		_ = left.Close()
		_ = right.Close()
		return second.err
	}
	if second.direction == 0 {
		closeWrite(right)
	} else {
		closeWrite(left)
	}
	return nil
}

func copyDirection(done chan<- result, direction uint8, destination net.Conn, source io.Reader, recoverPanic func(any) error) {
	var copyErr error
	defer func() {
		if value := recover(); value != nil {
			copyErr = fmt.Errorf("%w: %v", ErrRecoveredPanic, value)
		}
		done <- result{direction: direction, err: copyErr}
	}()
	defer func() {
		if value := recover(); value != nil {
			if recoverPanic != nil {
				copyErr = recoverPanic(value)
			} else {
				copyErr = fmt.Errorf("%w: %v", ErrRecoveredPanic, value)
			}
		}
	}()

	_, copyErr = copyStream(destination, source, &buffers)
}

func copyStream(destination io.Writer, source io.Reader, pool *sync.Pool) (written int64, err error) {
	if wt, ok := source.(io.WriterTo); ok {
		return wt.WriteTo(destination)
	}
	if rf, ok := destination.(io.ReaderFrom); ok {
		return rf.ReadFrom(source)
	}

	scratch := pool.Get().(*buffer)
	highWater := 0
	completed := false
	defer func() {
		if completed {
			clear(scratch[:highWater])
		} else {
			clear(scratch[:])
		}
		pool.Put(scratch)
	}()

	buf := scratch[:]
	for {
		nr, er := source.Read(buf)
		if nr > 0 {
			slice := buf[:nr]
			highWater = max(highWater, nr)
			nw, ew := destination.Write(slice)
			if nw < 0 || nr < nw {
				nw = 0
				if ew == nil {
					ew = errInvalidWrite
				}
			}
			written += int64(nw)
			if ew != nil {
				err = ew
				break
			}
			if nr != nw {
				err = io.ErrShortWrite
				break
			}
		}
		if er != nil {
			if er != io.EOF {
				err = er
			}
			break
		}
	}
	completed = true
	return written, err
}

func closeWrite(connection net.Conn) {
	if closer, ok := connection.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
		return
	}
	_ = connection.Close()
}
