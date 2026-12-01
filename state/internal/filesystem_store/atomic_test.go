package filesystemstore

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicRoundTripAndBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "router.info")
	if err := WriteAtomic(path, []byte("state"), 0600, 8); err != nil {
		t.Fatal(err)
	}
	data, err := ReadBounded(path, 8)
	if err != nil || !bytes.Equal(data, []byte("state")) {
		t.Fatalf("ReadBounded=%q err=%v", data, err)
	}
	if err := WriteAtomic(path, []byte("oversize"), 0600, 4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("WriteAtomic bound=%v", err)
	}
	data, err = ReadBounded(path, 8)
	if err != nil || string(data) != "state" {
		t.Fatalf("rejected replacement changed prior state: %q, error %v", data, err)
	}
}

func TestReadBoundedRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state")
	if err := os.WriteFile(target, []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "state-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBounded(link, 8); err == nil {
		t.Fatal("ReadBounded accepted a symlink")
	}
}

func TestCreatePrivateDoesNotReplaceExistingSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	file, err := CreatePrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.Write([]byte("original")); err != nil {
		t.Fatal(err)
	}
	if err := SyncCreated(file); err != nil {
		t.Fatal(err)
	}
	other, err := CreatePrivate(path)
	if other != nil {
		other.Close()
	}
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("exclusive creation = %v, want exists", err)
	}
	data, err := ReadBounded(path, 32)
	if err != nil || string(data) != "original" {
		t.Fatalf("existing secret changed: %q, %v", data, err)
	}
}

func TestReadBoundedFileBoundaryAndGrowth(t *testing.T) {
	dir := t.TempDir()
	emptyPath := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadBounded(emptyPath, 0); err != nil || len(data) != 0 {
		t.Fatalf("ReadBounded(empty, 0) = %q, %v", data, err)
	}

	growPath := filepath.Join(dir, "grow")
	if err := os.WriteFile(growPath, []byte("ab"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, staleInfo, err := OpenRegular(growPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	// Append after Stat to verify ReadBoundedFileInfo grows boundedly past staleInfo.Size().
	if err := os.WriteFile(growPath, []byte("abcdefghij"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := ReadBoundedFileInfo(file, staleInfo, 10)
	if err != nil || string(data) != "abcdefghij" {
		t.Fatalf("ReadBoundedFileInfo(grown within bound) = %q, %v", data, err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBoundedFileInfo(file, staleInfo, 9); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("ReadBoundedFileInfo(grown over bound) = %v, want ErrTooLarge", err)
	}
}

type failAfterPartialReader struct {
	payload []byte
	sent    bool
	err     error
}

func (r *failAfterPartialReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, r.payload)
		return n, nil
	}
	return 0, r.err
}

func TestReadBoundedFileMaxIntBoundsAndErrorPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	content := []byte("bounded-secret-payload")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, limit := range []int64{-1, math.MaxInt32, math.MaxInt64 - 1, math.MaxInt64} {
		data, err := ReadBounded(path, limit)
		if err != nil || !bytes.Equal(data, content) {
			t.Fatalf("ReadBounded(limit=%d) = %q, %v; want %q, nil", limit, data, err, content)
		}
	}

	// Verify read error paths on closed files when FileInfo is pre-supplied.
	file, info, err := OpenRegular(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{-1, 64, math.MaxInt64} {
		if data, readErr := ReadBoundedFileInfo(file, info, limit); readErr == nil || data != nil {
			t.Fatalf("ReadBoundedFileInfo(closed, limit=%d) = %q, %v; want nil, error", limit, data, readErr)
		}
	}

	// Exercise the 32-bit-safe readAllBounded fallback directly on 64-bit hosts.
	got, err := readAllBounded(bytes.NewReader(content), int64(len(content)), int64(len(content))+1)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("readAllBounded(exact) = %q, %v", got, err)
	}
	if got, err := readAllBounded(bytes.NewReader(content), int64(len(content)-1), int64(len(content))); !errors.Is(err, ErrTooLarge) || got != nil {
		t.Fatalf("readAllBounded(over) = %q, %v; want nil, ErrTooLarge", got, err)
	}
	readErr := errors.New("read failed")
	if got, err := readAllBounded(&failAfterPartialReader{payload: content[:4], err: readErr}, int64(len(content)), int64(len(content))+1); !errors.Is(err, readErr) || got != nil {
		t.Fatalf("readAllBounded(error) = %q, %v; want nil, %v", got, err, readErr)
	}
}
