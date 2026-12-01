//go:build unix

package ssu2

import (
	"syscall"
)

func datagramTruncated(flags int) bool {
	return flags&syscall.MSG_TRUNC != 0
}
