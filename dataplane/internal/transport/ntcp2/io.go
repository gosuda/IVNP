package ntcp2

import (
	"encoding/binary"
	"io"
	"math"

	"gosuda.org/ivnp/cryptography"
	"gosuda.org/ivnp/internal/pool"
	"gosuda.org/ivnp/internal/wire"
)

const smallStackFrameCap = 256

// WriteFrame encrypts and writes one complete NTCP2 data frame. It owns only a
// stack or pooled temporary frame; the Direction remains single-goroutine-owned.
func (d *Direction) WriteFrame(writer io.Writer, plaintext []byte) error {
	if len(plaintext) > MaxPlaintextFrame {
		return ErrFrameTooLarge
	}
	totalLen := FrameLengthLen + len(plaintext) + FrameTagLen
	if totalLen <= smallStackFrameCap {
		var stackBuf [smallStackFrameCap]byte
		encoded, err := d.SealTo(stackBuf[:totalLen], plaintext)
		if err != nil {
			return err
		}
		return writeFullFrame(writer, encoded)
	}
	lease, ok := pool.AcquireLease(totalLen)
	if !ok {
		return ErrFrameTooLarge
	}
	defer lease.Release()
	buf, ok := lease.Bytes(totalLen)
	if !ok {
		return ErrFrameLength
	}
	encoded, err := d.SealTo(buf, plaintext)
	if err != nil {
		return err
	}
	return writeFullFrame(writer, encoded)
}

// WriteFrameInPlace seals plaintext already positioned at
// frame[FrameLengthLen : FrameLengthLen+plaintextLen] in place and writes the
// complete encrypted frame to writer without acquiring an intermediate buffer.
func (d *Direction) WriteFrameInPlace(writer io.Writer, frame []byte, plaintextLen int) error {
	encoded, err := d.SealInPlace(frame, plaintextLen)
	if err != nil {
		return err
	}
	return writeFullFrame(writer, encoded)
}

func writeFullFrame(writer io.Writer, encoded []byte) error {
	for len(encoded) > 0 {
		n, err := writer.Write(encoded)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		encoded = encoded[n:]
	}
	return nil
}

// ReadFrame reads, authenticates, and decrypts exactly one NTCP2 data frame
// into dst. When len(dst) >= frameLen (e.g. MaxEncryptedFrame), ciphertext is
// read directly into dst and decrypted in place with zero pool acquisitions.
// The frame length is decoded once, so SipHash state cannot desync.
func (d *Direction) ReadFrame(reader io.Reader, dst []byte) ([]byte, error) {
	if d == nil || d.released {
		return nil, cryptography.ErrSensitiveReleased
	}
	if d.nonce >= math.MaxUint64-1 {
		return nil, ErrNonceExhausted
	}
	if _, err := io.ReadFull(reader, d.headerBuf[:]); err != nil {
		return nil, err
	}
	frameLen := int(uint16(d.headerBuf[0])<<8 | uint16(d.headerBuf[1]) ^ d.sip.nextMask())
	if frameLen < MinEncryptedFrame || frameLen > MaxEncryptedFrame {
		return nil, ErrFrameLength
	}
	plainLen := frameLen - FrameTagLen
	if len(dst) < plainLen {
		return nil, wire.ErrShortBuffer
	}
	clear(d.nonceBuf[:4])
	binary.LittleEndian.PutUint64(d.nonceBuf[4:], d.nonce)
	if len(dst) >= frameLen {
		encrypted := dst[:frameLen]
		if _, err := io.ReadFull(reader, encrypted); err != nil {
			return nil, err
		}
		plaintext, err := d.cipher.OpenTo(dst[:plainLen], d.nonceBuf[:], encrypted, nil)
		if err != nil {
			return nil, err
		}
		d.nonce++
		return plaintext, nil
	}
	lease, ok := pool.AcquireLease(frameLen)
	if !ok {
		return nil, ErrFrameLength
	}
	defer lease.Release()
	encrypted, ok := lease.Bytes(frameLen)
	if !ok {
		return nil, ErrFrameLength
	}
	if _, err := io.ReadFull(reader, encrypted); err != nil {
		return nil, err
	}
	plaintext, err := d.cipher.OpenTo(dst[:plainLen], d.nonceBuf[:], encrypted, nil)
	if err != nil {
		return nil, err
	}
	d.nonce++
	return plaintext, nil
}
