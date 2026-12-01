//go:build !arm64 && !ppc64 && !ppc64le && !s390x

package parallelism

// CacheLineSize is the CPU cache line size in bytes for padding hot concurrent structures.
const CacheLineSize = 64

// CacheLinePad prevents false sharing between adjacent fields on different cache lines.
type CacheLinePad [CacheLineSize]byte
