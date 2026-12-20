package natpmp

import (
	"testing"
)

func FuzzParseNATPMPResponse(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0})
	f.Add([]byte{0, 128, 0, 0, 0, 0, 0, 1, 192, 0, 2, 1})
	f.Add([]byte{0, 129, 0, 0, 0, 0, 0, 1, 0x04, 0xd2, 0x04, 0xd2, 0, 0, 0, 120})
	f.Add([]byte{0, 130, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, opcode := range []byte{0, 1, 2} {
			_ = validateResponse(data, opcode)
			_ = isOtherNATPMPResponse(data, opcode)
		}
	})
}
