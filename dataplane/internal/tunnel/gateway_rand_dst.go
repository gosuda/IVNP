//go:build dst || synctest

package tunnel

import (
	"crypto/rand"
	"io"
)

func fillGatewayFrame(prefix []byte) error {
	if _, err := io.ReadFull(rand.Reader, prefix); err != nil {
		return err
	}
	normalizeNonZero(prefix[tunnelIVLen+tunnelChecksumLen:])
	return nil
}

func fillGatewayMessageID(dst []byte) error {
	return readNonZero(rand.Reader, dst)
}
