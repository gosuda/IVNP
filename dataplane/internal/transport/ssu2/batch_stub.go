//go:build !linux || (!amd64 && !arm64)

package ssu2

import (
	"syscall"
)

// Portable builds have no kernel vector path: every socket (native or
// simulated) uses the shared per-datagram implementation.

type udpGROState struct{}

func (*udpGROState) wipe() {}

func newUDPGROState() *udpGROState { return nil }

func enableUDPGRO(syscall.RawConn) bool { return false }

func newBatchState(count int) any { return newBatchStatePortable(count) }

func enableKernelDropAccounting(syscall.RawConn) bool { return false }

func probeUDPGSO(syscall.RawConn) bool { return false }

func readBatch(c *UDPBatchConn, b *Batch) (int, error) {
	return readBatchPortable(c, b)
}

func writeBatchPrefix(c *UDPBatchConn, b *Batch, count int) (int, error) {
	return writeBatchPrefixPortable(c, b, count)
}

func writeConnectedBatchRange(w *ConnectedBatchWriter, b *Batch, start, end int) (int, error) {
	return writeConnectedBatchRangePortable(w, b, start, end)
}

func usesKernelVector() bool { return false }
