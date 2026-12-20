// Package filesystemstore provides atomic file writes and bounded file reads.
package filesystemstore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
)

var (
	ErrTooLarge          = errors.New("fsstore: content exceeds configured maximum")
	ErrInvalidFile       = errors.New("fsstore: not a regular file")
	ErrUnsafePermissions = errors.New("fsstore: unsafe ownership or permissions")
	ErrLocked            = errors.New("fsstore: file is locked")
)

type atomicTempFile interface {
	Name() string
	Chmod(os.FileMode) error
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

type atomicWriteFS interface {
	CreatePrivate(path string) (atomicTempFile, error)
	Remove(path string) error
	Rename(from, to string) error
	SyncDir(dir string) error
}

type osAtomicWriteFS struct{}

func (osAtomicWriteFS) CreatePrivate(path string) (atomicTempFile, error) {
	file, err := CreatePrivate(path)
	if err != nil {
		return nil, err
	}
	return file, nil
}

func (osAtomicWriteFS) Remove(path string) error {
	return os.Remove(path)
}

// WriteAtomic writes data to a temporary file and atomically renames it to path.
func WriteAtomic(path string, data []byte, mode os.FileMode, max int) error {
	return writeAtomicWithFS(osAtomicWriteFS{}, path, data, mode, max)
}

func writeAtomicWithFS(fs atomicWriteFS, path string, data []byte, mode os.FileMode, max int) error {
	if max >= 0 && len(data) > max {
		return ErrTooLarge
	}
	dir := filepath.Dir(path)
	file, err := createTemporaryWithFS(fs, dir)
	if err != nil {
		return err
	}
	temporary := file.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = fs.Remove(temporary)
		}
	}()
	if _, err = file.Write(data); err == nil {
		err = file.Chmod(mode)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = fs.Rename(temporary, path); err != nil {
		return err
	}
	renamed = true
	return fs.SyncDir(dir)
}

// OpenRegular opens a file without following symlinks and checks that it is a regular file.
func OpenRegular(path string) (*os.File, os.FileInfo, error) {
	return OpenRegularFile(path, os.O_RDONLY)
}

// OpenRegularFile opens an existing regular file without following symlinks.
// flag must be os.O_RDONLY or os.O_RDWR.
func OpenRegularFile(path string, flag int) (*os.File, os.FileInfo, error) {
	if flag != os.O_RDONLY && flag != os.O_RDWR {
		return nil, nil, os.ErrInvalid
	}
	file, err := openRegular(path, flag)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		file.Close()
		return nil, nil, ErrInvalidFile
	}
	return file, info, nil
}

func ReadBounded(path string, maxBytes int64) ([]byte, error) {
	file, info, err := OpenRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return ReadBoundedFileInfo(file, info, maxBytes)
}

// ReadBoundedFile reads file contents up to maxBytes bytes.
func ReadBoundedFile(file *os.File, maxBytes int64) ([]byte, error) {
	return ReadBoundedFileInfo(file, nil, maxBytes)
}

// ReadBoundedFileInfo reads file contents up to maxBytes bytes, reusing info
// when provided to avoid an extra fstat syscall.
func ReadBoundedFileInfo(file *os.File, info os.FileInfo, maxBytes int64) ([]byte, error) {
	if info == nil {
		var err error
		info, err = file.Stat()
		if err != nil {
			return nil, err
		}
	}
	if !info.Mode().IsRegular() {
		return nil, ErrInvalidFile
	}
	size := info.Size()
	if maxBytes >= 0 && size > maxBytes {
		return nil, ErrTooLarge
	}
	if maxBytes < 0 || maxBytes == math.MaxInt64 {
		data, err := io.ReadAll(file)
		if err != nil {
			clear(data[:cap(data)])
			return nil, err
		}
		return data, nil
	}
	limit := maxBytes + 1
	if limit > int64(math.MaxInt) {
		return readAllBounded(file, maxBytes, limit)
	}
	initialCap := min(max(size, 0), maxBytes) + 1
	buf := make([]byte, 0, int(initialCap))
	for {
		if len(buf) == cap(buf) {
			if int64(len(buf)) >= limit {
				break
			}
			nextCap := max(int64(cap(buf))*2, 512)
			if nextCap <= int64(cap(buf)) || nextCap > limit {
				nextCap = limit
			}
			grown := make([]byte, len(buf), int(nextCap))
			copy(grown, buf)
			clear(buf[:cap(buf)])
			buf = grown
		}
		end := min(cap(buf), int(limit))
		n, err := file.Read(buf[len(buf):end])
		buf = buf[:len(buf)+n]
		if int64(len(buf)) > maxBytes {
			clear(buf[:cap(buf)])
			return nil, ErrTooLarge
		}
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			clear(buf[:cap(buf)])
			return nil, err
		}
	}
	if int64(len(buf)) > maxBytes {
		clear(buf[:cap(buf)])
		return nil, ErrTooLarge
	}
	return buf, nil
}

func readAllBounded(r io.Reader, maxBytes, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		clear(data[:cap(data)])
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		clear(data[:cap(data)])
		return nil, ErrTooLarge
	}
	return data, nil
}

func createTemporaryWithFS(fs atomicWriteFS, dir string) (atomicTempFile, error) {
	for range 100 {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, err
		}
		file, err := fs.CreatePrivate(filepath.Join(dir, ".ivnp-"+hex.EncodeToString(random[:])))
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return file, err
	}
	return nil, os.ErrExist
}
