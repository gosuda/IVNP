//go:build !unix && !windows

package ssu2

func datagramTruncated(int) bool {
	return false
}
