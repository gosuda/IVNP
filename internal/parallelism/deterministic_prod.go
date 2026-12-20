//go:build !dst && !synctest

package parallelism

// Deterministic reports whether the build targets deterministic simulation or
// synctest execution, where multi-worker fan-outs collapse to single workers.
func Deterministic() bool { return false }
