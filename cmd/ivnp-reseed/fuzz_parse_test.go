package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"testing"
)

func minimalSU3Seed() []byte {
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	if w, err := zw.Create("routerInfo-seed.dat"); err == nil {
		_, _ = w.Write([]byte{0})
	}
	_ = zw.Close()

	zipBytes := zipBuf.Bytes()
	out := make([]byte, su3HeaderLen+len(zipBytes)+su3RSASignatureLen)
	copy(out[:7], []byte{'I', '2', 'P', 's', 'u', '3', 0})
	binary.BigEndian.PutUint64(out[16:24], uint64(len(zipBytes)))
	copy(out[su3HeaderLen:], zipBytes)
	return out
}

func FuzzInspectSU3Archive(f *testing.F) {
	f.Add([]byte("SU3data"))
	f.Add(make([]byte, su3HeaderLen+su3RSASignatureLen))
	f.Add(minimalSU3Seed())
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		_, _, _ = InspectSU3Archive(data)
	})
}
