# Contributing to IVNP

Contributions to IVNP take two forms: operating network infrastructure and contributing code or documentation. Both directly strengthen the overlay.

---

## Running a Node

Operating a stable IVNP router is one of the highest-impact contributions you can make to the project, with no code changes required. Every reachable relay and floodfill expands Kademlia NetDB keyspace coverage, increases tunnel hop diversity, adds SSU2 NAT traversal capacity, and reduces bootstrap concentration across both `ivnp_net` (`netId = 105`) and public I2P (`netId = 2`).

- **[Node Deployment Guide](docs/node-deployment.md)**: Production setup for the recommended dual-homed (`i2p` + `ivnp_net`) topology and lightweight `ivnp_net`-only nodes, including SLSA v1.0 L2 binary and GHCR container verification, graceful transit tunnel drain, port `443` co-hosting and SNI reverse-proxy recipes, collapsible Linux isolation configurations, per-release hash-desynchronized auto-updates, and key backup procedures.
- **[Reseed Server Manual](cmd/ivnp-reseed/README.md)**: Reference for operating a standalone or dual-homed SU3 reseed server (`cmd/ivnp-reseed`).

### Contributing a Default Reseed Server

Bootstrap decentralization depends on independent reseed operators. If you operate a stable `ivnp-reseed` instance with reliable uptime and want to strengthen IVNP's decentralization, open a pull request to add your reseed node to the default bootstrap set. See [Becoming a Default Reseed Server](docs/node-deployment.md#becoming-a-default-reseed-server) for the exact certificate, endpoint, and test checklist.

---

## Contributing Code and Documentation

### Architectural Invariants

IVNP enforces a 10-layer unidirectional dependency graph (`L0` through `L9`) verified automatically by [`architecture/architecture_test.go`](architecture/architecture_test.go). Review [AGENTS.md](AGENTS.md) and [docs/architecture.md](docs/architecture.md) before modifying subsystem boundaries:

- Higher layers may import lower layers; lower layers never import higher layers.
- Cross-subsystem imports must target the canonical subsystem root package, never `internal/` packages of another subsystem.
- Only `controlplane` resolves peers, prepares routes, and mutates routing policy; `dataplane` executes installed sessions and circuits without importing control, client, node, or persistent-state packages.
- Wire parsers in `internal/wire` and `foundation` must operate without heap allocations over caller-owned buffers, and sensitive cryptographic key buffers must be wiped on release.
- Non-test files must not import `"unsafe"` outside the explicit allowlist in `architecture/architecture_test.go`.
- Use `internal/netaddr` instead of `net.ParseIP`, `internal/ascii` for strict ASCII hostname/scheme/token checks, and `internal/bounds` instead of direct `io.ReadAll` (enforced by `architecture/architecture_test.go`).

### Sibling-Path Symmetry & Testing Conventions

When fixing a security, concurrency, boundary, or error-handling defect on one code path, audit and test its symmetric counterpart in the same pull request (for example: `Encrypt`/`Decrypt`, `LocalRouterInfo` `*AndPublish`/`ReleaseSensitive`, `VQUIC`/`SSU2` Peer Test and AutoNAT, `upnp.Describe`/`soap.callResponse`, and `controlplane/internal/reseed`/`cmd/ivnp-reseed`).

Follow the `Red -> Symmetry -> Green` cycle and role-based test filenames defined in [docs/testing-and-simulation.md](docs/testing-and-simulation.md): `<subject>_test.go`, `<subject>_homun_test.go`, `<subject>_alloc_guard_test.go`, and `fuzz_parse_test.go`. Do not add new `*_mining_homun_test.go` or version-numbered test files.

### Pre-Submission Verification

Requires **Go 1.27+**. Run the full verification suite before opening a pull request:

```sh
# 1. Canonical import formatting
go run gosuda.org/ivnp/tools/importformatter -write

# 2. Unit, architecture, and race tests
go test -race ./...

# 3. Static lock and atomic analysis
go vet -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./...

# 4. Project linter
gojgp lint ./...
```

See [docs/testing-and-simulation.md](docs/testing-and-simulation.md) for deterministic multi-router simulation tests (`internal/simnet`, `tools/dstoverlay`) and live integration test targets.

### Documentation Synchronization

When a change modifies public Go APIs (`gosuda.org/ivnp`), INI configuration keys, CLI flags, wire formats, protocol state machines, or operational defaults, update the corresponding documentation under [`docs/`](docs/README.md), [`README.md`](README.md), or [`cmd/ivnp-reseed/README.md`](cmd/ivnp-reseed/README.md) in the same pull request. Keep commit messages concise and factual using Conventional Commits (`feat:`, `fix:`, `refactor:`, `perf:`, `docs:`, `test:`).
