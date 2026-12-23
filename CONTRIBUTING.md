# Contributing to IVNP

If you're planning a large architectural change or a new wire option, open an issue first so we can agree on the design before you spend time writing code. Small bug fixes and doc improvements can go straight to a pull request.

## Running infrastructure

You don't need to write Go to help. Operating a stable reachable relay or floodfill improves NetDB coverage and tunnel hop diversity on both `ivnp_net` (`netId = 105`) and public I2P (`netId = 2`).

- [Node Deployment Guide](docs/node-deployment.md) covers dual-homed (`i2p` + `ivnp_net`) and `ivnp_net`-only setups.
- [cmd/ivnp-reseed/README.md](cmd/ivnp-reseed/README.md) covers running a standalone reseed server.

If you run a reliable `ivnp-reseed` instance and want it added to the default bootstrap list, follow the checklist in [Becoming a Default Reseed Server](docs/node-deployment.md#becoming-a-default-reseed-server) and open a PR.

## Codebase rules

IVNP enforces a 10-layer dependency graph (`L0`-`L9`) in [architecture/architecture_test.go](architecture/architecture_test.go). Read [docs/architecture.md](docs/architecture.md) before moving types across subsystems.

The main import and safety rules checked in CI:

- Lower layers can't import higher layers. Cross-subsystem imports must go through the target subsystem's root package, never its `internal/` directory.
- `dataplane` executes installed sessions and circuits; it cannot import `controlplane`, `client`, `node`, or `state`.
- Don't import `"unsafe"` in non-test files outside the allowlist in `architecture/architecture_test.go`.
- Don't call `net.ParseIP` or `io.ReadAll` directly in production code. Use `internal/netaddr` for IP parsing and SSRF checks, `internal/bounds` for bounded reads, and `internal/ascii` for ASCII hostname/token checks.

Two other invariants to keep in mind when touching wire or crypto code: parsers in `internal/wire` and `foundation` must not heap-allocate over caller-owned buffers, and sensitive key buffers must be wiped on release.

## Tests and bug fixes

For bug fixes, start with a deterministic regression test that reproduces the failure before changing production code. Then check the symmetric path in the same PR: if you fix a bug in `Encrypt`, check `Decrypt`; if you fix something in `VQUIC`, check `SSU2` (and likewise across `controlplane/internal/reseed` vs `cmd/ivnp-reseed`, or `upnp.Describe` vs `soap.callResponse`).

Test files are grouped by role (unit/regression in `<subject>_test.go`, property/chaos tests using `homun` in `<subject>_homun_test.go`, non-race allocation checks in `<subject>_alloc_guard_test.go`, and parser fuzzers in `fuzz_parse_test.go`). See [docs/testing-and-simulation.md](docs/testing-and-simulation.md) for how deterministic simulation (`simnet`) and integration tests are run.

## Local checks

Requires Go 1.27+. Install `checklocks` and `gojgp` if you don't have them yet (exact pinned versions are in `.github/workflows/ci.yml`), then run:

```sh
go run gosuda.org/ivnp/tools/importformatter -write
go test -race ./...
go vet -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./...
gojgp lint ./...
```

## Docs and commits

Update the relevant doc under [docs/](docs/README.md), [README.md](README.md), or [cmd/ivnp-reseed/README.md](cmd/ivnp-reseed/README.md) in the same PR whenever you change public APIs, INI keys, CLI flags, wire formats, or defaults. We use Conventional Commits (`feat:`, `fix:`, `refactor:`, `perf:`, `docs:`, `test:`).
