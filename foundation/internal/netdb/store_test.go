package netdb

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation/internal/i2np"
	foundation "gosuda.org/ivnp/foundation/internal/identity"
)

func TestCompressRouterInfoPreservesWireBytesAcrossReuse(t *testing.T) {
	raw := bytes.Repeat([]byte("signed RouterInfo encoding"), 80)
	var reference bytes.Buffer
	writer, err := gzip.NewWriterLevel(&reference, gzip.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	writer.Header.ModTime = time.Unix(0, 0)
	writer.Header.OS = 255
	if _, err = writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	first, err := CompressRouterInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, reference.Bytes()) {
		t.Fatal("compression changed the deterministic wire encoding")
	}
	if _, err = CompressRouterInfo(bytes.Repeat([]byte{0xff}, MaxRouterInfoBytes)); err != nil {
		t.Fatal(err)
	}
	second, err := CompressRouterInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, reference.Bytes()) || !bytes.Equal(second, reference.Bytes()) {
		t.Fatal("compressor reuse overwrote an owned result or retained previous input")
	}
	first[0] ^= 0xff
	if !bytes.Equal(second, reference.Bytes()) {
		t.Fatal("compression results alias one another")
	}
	reader, err := gzip.NewReader(bytes.NewReader(second))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := io.ReadAll(reader)
	if err = errors.Join(err, reader.Close()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatal("decompressed bytes differ from the original RouterInfo")
	}
}

func TestCompressRouterInfoConcurrentOwnership(t *testing.T) {
	var workers sync.WaitGroup
	for id := range 16 {
		workers.Go(func() {
			raw := bytes.Repeat([]byte{byte(id)}, 512+id)
			for range 8 {
				compressed, err := CompressRouterInfo(raw)
				if err != nil {
					t.Error(err)
					return
				}
				reader, err := gzip.NewReader(bytes.NewReader(compressed))
				if err != nil {
					t.Error(err)
					return
				}
				decoded, err := io.ReadAll(reader)
				if err = errors.Join(err, reader.Close()); err != nil {
					t.Error(err)
					return
				}
				if !bytes.Equal(decoded, raw) {
					t.Errorf("worker %d received another compression's bytes", id)
					return
				}
			}
		})
	}
	workers.Wait()
}

func TestCompressRouterInfoRejectsInvalidSize(t *testing.T) {
	for _, raw := range [][]byte{nil, make([]byte, MaxRouterInfoBytes+1)} {
		if _, err := CompressRouterInfo(raw); !errors.Is(err, ErrInvalidDatabaseStore) {
			t.Fatalf("compression of %d bytes returned %v", len(raw), err)
		}
		if _, err := CompressRouterInfoTo(make([]byte, 1024), raw); !errors.Is(err, ErrInvalidDatabaseStore) {
			t.Fatalf("CompressRouterInfoTo of %d bytes returned %v", len(raw), err)
		}
	}
}

func TestCompressRouterInfoToMatchesCompressRouterInfo(t *testing.T) {
	raw := bytes.Repeat([]byte("signed RouterInfo encoding"), 80)
	want, err := CompressRouterInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	var dst [512]byte
	got, err := CompressRouterInfoTo(dst[:], raw)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("CompressRouterInfoTo() = %d bytes, %v; want %d bytes", len(got), err, len(want))
	}
	if _, err := CompressRouterInfoTo(dst[:len(want)-1], raw); !errors.Is(err, foundation.ErrDestinationSmall) {
		t.Fatalf("CompressRouterInfoTo(small) = %v, want ErrDestinationSmall", err)
	}
}

func TestMarshalDatabaseStoreRejectsZeroKeyAndRoundTrips(t *testing.T) {
	if _, err := MarshalDatabaseStore(foundation.Hash{}, i2np.StoreLeaseSet2, []byte{1, 2, 3}, 0, foundation.Hash{}, 0); !errors.Is(err, i2np.ErrMalformed) {
		t.Fatalf("MarshalDatabaseStore(zero key) = %v, want ErrMalformed", err)
	}
	key := foundation.Hash{1, 2, 3}
	gateway := foundation.Hash{4, 5, 6}
	payload, err := MarshalDatabaseStore(key, i2np.StoreRouterInfo, []byte("compressed"), 42, gateway, 99)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := i2np.ParseDatabaseStore(payload)
	if err != nil {
		t.Fatal(err)
	}
	headerOK := parsed.Key == key && parsed.Type == i2np.StoreRouterInfo && parsed.ReplyToken == 42
	replyOK := parsed.ReplyGateway == gateway && parsed.ReplyTunnelID == 99 && string(parsed.Data) == "compressed"
	if !headerOK || !replyOK {
		t.Fatalf("parsed DatabaseStore mismatch: %+v", parsed)
	}
}

func BenchmarkCompressRouterInfoReuse(b *testing.B) {
	raw := bytes.Repeat([]byte("signed RouterInfo encoding"), 80)
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	for b.Loop() {
		if _, err := CompressRouterInfo(raw); err != nil {
			b.Fatal(err)
		}
	}
}
