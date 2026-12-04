//go:build e2e && windows

package e2e_test

import (
	"os"
)

func stopDaemonGraceful(proc *os.Process) (expectCleanExit bool, err error) {
	return false, proc.Kill()
}
