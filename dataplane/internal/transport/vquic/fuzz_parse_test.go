package vquic

import (
	"testing"
)

func FuzzParseVQUICPacket(f *testing.F) {
	f.Add([]byte{0x01})
	f.Add([]byte{0x0b, 4, 192, 0, 2, 1, 0x12, 0x34, 0x01})
	f.Add([]byte{0x0b, 6, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x04, 0xd2, 0})
	f.Add(AppendClientAuthFrame(nil, make([]byte, 64)))
	f.Add([]byte{FrameClientAuth, 0x00, 0x00})
	f.Add([]byte{FrameClientAuth, 0x01, 0x01})
	f.Add(append(AppendClientAuthFrame(nil, make([]byte, 8)), AppendClientAuthFrame(nil, make([]byte, 8))...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		_, _ = ParseFrames(data)
		var out ParsedFrames
		_ = ParseFramesInto(data, &out, false)
	})
}
