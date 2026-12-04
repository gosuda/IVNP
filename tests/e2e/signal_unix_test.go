//go:build e2e && !windows

package e2e_test

import (
	"os"
	"syscall"
)

func stopDaemonGraceful(proc *os.Process) (expectCleanExit bool, err error) {
	return true, proc.Signal(syscall.SIGTERM)
}
