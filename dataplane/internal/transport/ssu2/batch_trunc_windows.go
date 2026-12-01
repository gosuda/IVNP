//go:build windows

package ssu2

const msgPartial = 0x8000

func datagramTruncated(flags int) bool {
	return flags&msgPartial != 0
}
