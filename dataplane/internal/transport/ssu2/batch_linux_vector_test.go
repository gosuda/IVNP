//go:build linux && (amd64 || arm64)

package ssu2

import (
	"syscall"
	"testing"
)

func TestIsUnsupportedVectorErrno(t *testing.T) {
	for _, err := range []error{syscall.ENOSYS, syscall.EOPNOTSUPP, syscall.EINVAL} {
		if !isUnsupportedVectorErrno(err) {
			t.Errorf("isUnsupportedVectorErrno(%v) = false, want true", err)
		}
	}
	for _, err := range []error{nil, syscall.EAGAIN, syscall.EBADF, syscall.ECONNREFUSED} {
		if isUnsupportedVectorErrno(err) {
			t.Errorf("isUnsupportedVectorErrno(%v) = true, want false", err)
		}
	}
}
