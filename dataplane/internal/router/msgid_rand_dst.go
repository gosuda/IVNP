//go:build dst || synctest

package router

import (
	"crypto/rand"
	"encoding/binary"
)

// RandomMessageID draws public non-zero I2NP message IDs directly from
// crypto/rand under DST/synctest builds to preserve deterministic replay.
func RandomMessageID() (uint32, error) {
	var value [4]byte
	for {
		if _, err := rand.Read(value[:]); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint32(value[:])
		if id != 0 {
			return id, nil
		}
	}
}
