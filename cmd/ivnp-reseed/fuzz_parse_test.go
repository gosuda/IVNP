package main

import (
	"testing"
)

func FuzzInspectSU3Archive(f *testing.F) {
	f.Add([]byte("SU3data"))
	f.Add(make([]byte, su3HeaderLen+su3RSASignatureLen))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		_, _, _ = InspectSU3Archive(data)
	})
}
