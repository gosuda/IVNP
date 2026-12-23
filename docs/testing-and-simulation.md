# Testing, Simulation, and Verification

Every CI workflow in IVNP is event-driven (there are no scheduled cron runs). Local checks catch races, hot-path allocations, lock bugs, and layer violations in seconds; heavier deterministic simulation, `i2pd` interop, and 32-node mesh suites run automatically on `main` and release tags, and you can run all of them locally.

## Local checks

Install `checklocks` and `gojgp` once if you don't already have them (pinned versions are in `.github/workflows/ci.yml`):

```sh
go install gvisor.dev/gvisor/tools/checklocks/cmd/checklocks@v0.0.0-20261024223036-c3e0783a533c
go install github.com/gosuda/JustGoodPractices/cmd/gojgp@v1.3.0
```

Then run the standard suite from the repo root:

```sh
go test -race -count=1 ./...
go test -count=1 -run 'ZeroAlloc|AllocGuard|NoScan|LayoutGuard|GoldenWireVectors' ./...
go test -tags leakcheck -count=1 -run 'LeakCheck|Leak|ActiveLeases' \
  ./internal/pool ./dataplane/internal/streaming/tunnel ./dataplane/internal/tunnel \
  ./dataplane/internal/transport/vtls ./dataplane/internal/router
go run gosuda.org/ivnp/tools/importformatter -write
go vet ./...
go vet -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./...
go vet -tags integration -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./...
go vet -tags i2pdinterop -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./tests/integration
go vet -tags e2e -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./tests/e2e
GOOS=windows go vet -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./...
GOOS=windows go vet -tags e2e -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./tests/e2e
gojgp lint ./...
```

If you change anything under `cmd/ivnpd/webui`, run type checks and rebuild the static bundle embedded by `cmd/ivnpd/webui_server.go`:

```sh
npm --prefix cmd/ivnpd/webui run check
npm --prefix cmd/ivnpd/webui run build
```

A few notes on what those checks cover:

- The architecture tests (`go test ./architecture/...`, included in `go test ./...`) verify L0-L9 import directionality, subsystem root encapsulation, no `dataplane -> state` imports, no subsystem import aliases, the `"unsafe"` allowlist (with leading `structs.HostLayout` on ABI structs), and bans on direct `net.ParseIP` and `io.ReadAll` calls in non-test code.
- `checklocks` verifies `// +checklocks*` mutex/atomic annotations across Linux, build-tagged suites, and `GOOS=windows`.
- `tools/importformatter` collapses imports into a single sorted `import (...)` block with no blank lines.

## Allocation guards, leak checks, property tests, and wire vectors

Shared CI runners have too much CPU jitter for wall-clock `ns/op` assertions, so we check structural invariants instead:

- Non-race allocation and layout guards (`ZeroAlloc|AllocGuard|NoScan|LayoutGuard`): Tests checking `testing.AllocsPerRun == 0` use `//go:build !race` so race instrumentation doesn't cause false failures while non-race builds guard hot paths (route sends, tunnel build crypto, streaming writes/NACKs, packet sockets, X25519/Elligator2/ElGamal, transport framing). Companion `reflect` tests verify zero GC pointers and bounded sizes on dense structs like `ReplayRing`, `CircuitToken`, and `ecies.inboundTagTable`.
- Slab lease leak detection (`-tags leakcheck`): Enables an atomic `pool.ActiveLeases()` counter compiled out of normal builds. Tests verify leases return to baseline across error branches, cancellations, timeouts, and early closes.
- Property, chaos, and differential tests (`homun`): Dense data structures and concurrent state machines use `homun` (`homun/gen`, `homun/stateful`, `homun/sched`, `homun/chaos`, `homun/sim`) for seeded property and fault-injection tests. Differential oracles feed 5000 to 10000 seeded operations into both a simple `map`/slice reference model and the production structure (e.g. `inboundTagTable`, streaming `pending`/`reordered` rings across `uint32` wraparound, `vquicSession` deque, `netdb.Table` bucket ordering) and assert step-by-step equivalence. Stateful suites inject randomized sends, drops, reorders, duplicates, deadlines, clock steps, and closes while checking for panics, deadlocks, refcount/budget leaks, secret zeroing, and SHA-256 stream integrity.
- Golden wire vectors (`testdata/`): Offline binary fixtures and transcripts verify Java I2P and `i2pd` compatibility in under a second across NTCP2, SSU2 (including `i2pd-2.50.0-router.info`, regenerable via `go test ./dataplane/internal/router -run '^TestSSU2RouterInfoGoldenFormats$' -update-ssu2-golden`), ECIES + ML-KEM hybrids, NetDB/blinding/SU3, STBM/VTBM and 1024-byte tunnels, I2NP, Garlic cloves, and Streaming/Datagrams.

## Deterministic simulation testing (DST)

The DST suite (`//go:build dst || synctest`) runs multi-router meshes inside Go `testing/synctest` virtual-time bubbles over `internal/simnet`. A 16-router mesh bootstraps, builds 3-hop ECIES tunnels, publishes `LeaseSet2`, and completes streaming and `Datagram2` transfers in seconds of wall time with reproducible replay.

Generate the runtime compiler overlay first, then run with single-P scheduling and pinned entropy:

```sh
overlay=$(mktemp /tmp/ivnp-dst-overlay.XXXXXX.json)
go run ./tools/dstoverlay -write "$overlay"
GODEBUG=asyncpreemptoff=1,cryptocustomrand=1 GOGC=off \
  go test -tags=dst -overlay="$overlay" -run '^TestSim|^TestDeterministic' .
GODEBUG=asyncpreemptoff=1,cryptocustomrand=1 GOGC=off \
  go test -tags=dst -race -overlay="$overlay" -run '^TestSim|^TestDeterministic' .
rm -f "$overlay"
```

### Why `tools/dstoverlay` exists

In stock Go, contended `sync.Mutex` and `sync.RWMutex` waits aren't marked durably blocked inside a `synctest` bubble, so the virtual clock stalls whenever a background goroutine contends on a lock. `tools/dstoverlay` patches ten `GOROOT/src` files via `-overlay` and adds `sync/dst_marker.go` (referenced by `sim_main_test.go` so forgetting `-overlay` fails at compile time):

| Patched file | What changes |
| --- | --- |
| `runtime/sema.go`, `internal/sync/mutex.go`, `sync/rwmutex.go` | Routes contended bubble mutex waits through `runtime_SemacquireWaitGroup` (durably blocked), disables wall-clock starvation handoff, and isolates semaphore treap randomness |
| `runtime/select.go`, `runtime/time.go` | Routes `select` pollorder and same-tick timer tie-breaks through bubble-local RNGs instead of global `cheaprand()` |
| `runtime/synctest.go`, `runtime/rand.go` | Resets bubble PRNGs (`"ivnp-dst-replay-v1"`), flushes `sync.Pool`, and zeroes `pp.schedtick` on bubble entry |
| `runtime/mgcscavenge.go`, `runtime/proc.go` | Disables background scavenger wakes, `sysmon`, and P retakes (`GODEBUG=asyncpreemptoff=1` disables signal preemption) |
| `crypto/internal/randutil/randutil.go` | Turns `MaybeReadByte` into a no-op so signing doesn't pull random 1-byte reads from `crypto/rand.Reader` |

`sim_main_test.go` pins `GOMAXPROCS(1)`, and `simnet.PinSessionEntropyTest` pins both `crypto/rand.Reader` and Go's internal FIPS DRBG (including `crypto/mlkem`) via `testing/cryptotest.SetGlobalRandom`. `simnet.Network` schedules TCP and UDP packets on a `(dueTime, seq)` min-heap with per-edge latency, jitter, Gilbert-Elliott burst loss, duplication, corruption, partitions, and router crashes.

`sim_dst_test.go` tests multi-router meshes (`TestDeterministicRouterMesh`, `TestDeterministicRouterMesh16`) and chaos failure models (`TestSimChaosFailureModels`). `sim_nat_dst_test.go` runs `TestDSTNATPairwiseMatrix10x10` across all 100 ordered pairs of 10 RFC 4787 NAT archetypes (`PublicStatic`, `PortForwardedStatic`, `FullCone`, `AddrRestrictedCone`, `PortRestrictedCone`, `CGNATDoubleCone`, `SymmetricEDM`, `MultiWAN`, `OutboundOnly`, `UDPBlocked`) under default `IVNPNetwork()` `PeerAddressPolicyPublicOnly`, verifying path classification, mid-stream upgrades, 75s keepalives past a 30s NAT TTL, glare, WAN handover, and VQUIC Peer Test matrices.

## E2E mesh, `i2pd` container interop, and live tests

### Multi-node `ivnp_net` E2E (`scripts/e2e.sh`)

```sh
./scripts/e2e.sh
./scripts/e2e.sh -race
IVNP_E2E_FULL_RELAYS=30 ./scripts/e2e.sh
```

`tests/e2e` (`//go:build e2e`) boots a real loopback `ivnp_net` (`netId = 105`) cluster over OS sockets with `/16` subnet limits disabled, combining embedded routers with two compiled `ivnpd` daemons (`ivnpd-0` on defaults + proxies + WebUI; `ivnpd-1` with `lease_set_enc_types = 7,4`). `IVNP_E2E_FULL_RELAYS` scales from 6 to 37 full relays (24 to 55 nodes total; default 14 relays = 32 nodes).

`TestE2EFullMesh` walks through eight phases:

1. `RouterInfoAndSNIv2Audit`: verifies Veil v2 (`v=2`, `SNIDBVersion = 3`) auto-pinning, shared TCP/UDP ports, provider diversity >= 3, no retired or TCP-only demoted slots on dual-stack relays, and zero Veil leakage on the dual-homed node's public `netId = 2` `RouterInfo`.
2. `ClusterConvergence`: waits for every embedded router and both `ivnpd` daemons to converge.
3. `ActiveProbeFallback`: sends unauthenticated TLS 1.3 and 3-packet QUIC v1 probes to verify transparent TCP splicing and UDP full-flow fallback relay.
4. `NonPQVeilHandshakes`: connects over VTLS and VQUIC to a relay pinned to `dns.quad9.net` (`FlagServerPQ == false`) and checks classic `X25519` counters.
5. `CoreApplicationFeatures`: tests 2-hop 256 KiB streaming, 8 concurrent streams, `Reset()`, outbound-only clients, `DirectFirst`, `ML-KEM-1024` default and `{6, 4}` `ML-KEM-768` compatibility, all four datagram protocols, and `EncryptedLeaseSet2` DH/PSK allow and deny paths.
6. `DaemonsEndToEnd`: exercises SAM v3.3 between both `ivnpd` processes, HTTP/SOCKS5 proxies to an embedded eepsite, `/metrics` (< 32768 B), health endpoints, and WebUI `/api/*` routes.
7. `ClusterMetricsAudit`: checks aggregate PQ/X25519 handshakes, transit forwarding, and zero recovered panics.
8. `GracefulShutdownAndLeakCheck`: drains a relay, shuts down all processes and routers, audits `WARN`/`ERROR` logs, and verifies goroutines return near baseline.

`tests/e2e/nat_test.go` (`TestE2ENATTraversal`) runs rootless OS `*net.UDPConn` + `SharedPortMux` NAT checks through loopback `SafeNATTable` proxies, covering Cone-to-Cone hole punching, Public-to-Symmetric reverse-connect, Symmetric-to-Symmetric relay isolation, and VQUIC Peer Test over `SharedPortMux`.

### Local isolated `i2pd` interop (`scripts/i2pd-local-interop.sh`)

```sh
./scripts/i2pd-local-interop.sh
```

Runs `tests/integration/i2pd_local_interop_test.go` (`//go:build i2pdinterop`) against a pinned `purplei2p/i2pd:release-3.0.0.1` container on an `--internal` Docker subnet (`198.51.101.0/24`, chosen to sit outside `i2pd`'s reserved-range bogon filter; `netId = 109`, remote reseed off, no internet). It validates `i2pd`'s `router.info` and tests direct NTCP2 I2NP exchange, SSU2 Retry + fragmented `RouterInfo` round-trip, floodfill `RouterInfo`/`LeaseSet2` store and lookup, 1-hop exploratory STBM tunnels through `i2pd`, and a 64 KiB SHA-256 ECIES/Streaming transfer against `i2pd`'s SAM v3.1 bridge.

### Live public I2P integration (`-tags integration`)

Opt-in tests under `tests/integration/` hit public I2P (`netId = 2`):

- `TestAcquireStableRouterInfo` + `TestStableRouterSSU2Interop`: HTTPS reseed bootstrap and pinned-hash SSU2 round-trip.
- `TestInMemoryDaemonFetchesPublicEepsite` (`IVNP_LIVE_MEMORY_EEPSITE=1`): runs `ivnpd -memory` and fetches `http://i2p-projekt.i2p/` through the HTTP proxy.
- `TestLiveI2PRoundTrip` (`IVNP_LIVE_ROUNDTRIP=1`): dual-router B32 streaming, HTTP GET/POST, `Datagram2`, and `Datagram3`.
- `TestHTTPProxyCompletesI2PChallengeRoundTrip`: HTTP proxy challenge-response against an external SAM bridge:

```sh
IVNP_EEPSITE_PROXY=http://127.0.0.1:4444 IVNP_SAM_ADDRESS=127.0.0.1:7656 \
  go test -tags=integration -run '^TestHTTPProxyCompletesI2PChallengeRoundTrip$' \
  -count=1 -timeout=12m ./tests/integration
```

## CI gates

All workflows resolve the Go version from `go.mod`:

| Gate | Trigger | Scope |
| --- | --- | --- |
| PR CI (`ci.yml`) | `pull_request`, `push: [main]`, `merge_group` | `importformatter`, `go vet`, `checklocks` (Linux + build tags + `GOOS=windows`), `gojgp lint`, `go test -race ./...`, non-race `ZeroAlloc`/`NoScan`/`GoldenWireVectors`, `-tags leakcheck`, 5-target cross-compile, 10-seed DST, native Windows build + state/SSU2 tests |
| Main CI (`ci.yml`) | `push: [main]`, `merge_group` | Everything in PR CI, plus 10 more DST seeds (20 total) and 3-seed `-tags dst -race`, `scripts/i2pd-local-interop.sh`, and 32-node `scripts/e2e.sh` |
| Pre-Release CI (`release.yml`) | `push: tags: ['v*']` (fast dry-run on release PRs) | 50-seed DST, parallel 30s runs across all 15 `Fuzz*` targets, OS-socket `-race -count=5`, native `darwin/arm64` `-race`, live I2P smoke (1 retry). Release `build`, `publish-containers`, and `publish` run on GitHub-hosted `ubuntu-24.04` so SLSA v1.0 L2 `--deny-self-hosted-runners` holds. |

Manual `workflow_dispatch` workflows cover native `macOS / arm64`, live round-trip, in-memory eepsite, and SSU2 interop. `sumdb-register.yml` registers `main` commits and `v*` tags in `proxy.golang.org` and `sum.golang.org`.

## Test conventions by layer

Test files are split by role:

- `<subject>_test.go`: behavior contracts, boundary tables, and fixed regressions.
- `<subject>_homun_test.go`: `homun` property, stateful, scheduling, and fault-injection suites.
- `<subject>_alloc_guard_test.go`: non-race (`//go:build !race`) `ZeroAlloc`, `AllocGuard`, `NoScan`, and `LayoutGuard` checks.
- `fuzz_parse_test.go`: parser `Fuzz*` targets (every `go test ./...` replays all `f.Add(...)` and `testdata/fuzz/` seeds automatically).

Avoid `time.Sleep` for synchronization in unit or property tests; inject clocks, channels, `testing/synctest`, or `homun/sched`.

| Layer | What usually breaks | Main oracles |
| --- | --- | --- |
| L0 (`internal/*`) | Hot-path allocs, integer overflow, slab leaks, races | Boundary tables, `ZeroAlloc`/`NoScan`, `-tags leakcheck`, `homun/gen`, `homun/sched` |
| L1 (`cryptography`) | Timing leaks, missed secret wipes, `Encrypt`/`Decrypt` drift | Round-trip pairs, `ZeroAlloc`, zeroization checks, RFC vectors |
| L2 (`foundation`, `observability`) | Malformed wire panics, allocs, Java/`i2pd` wire drift | `GoldenWireVectors`, `ZeroAlloc`, `Fuzz*`, `homun/gen` |
| L3 (`state`, `interfaces`) | Crash corruption, symlink/perm bypasses, config bugs | `homun/sim`, Unix/Windows security regressions, config `Fuzz*` |
| L4 (`dataplane`) | Ring wraparound, races, lease leaks, deadlocks | Differential oracles, `homun/stateful`, `checklocks`, `ZeroAlloc`/`leakcheck`, `GoldenWireVectors` |
| L5 (`controlplane`) | SSRF, async state skew, hostile replies, sibling drift | `homun/chaos`, `homun/sched`, `homun/stateful`, `-tags dst` |
| L6 (`client`) | Unicode case-folding (`U+212A`), proxy/SAM parse bugs, oversizing | Adversarial boundary tests, `Fuzz*`, `homun/gen` |
| L7-L9 (`node`, root, `cmd`, `tools`) | Shutdown races, CLI exit codes, multi-node regressions | `homun/sched`, goroutine leak checks, `scripts/e2e.sh`, `i2pd` interop |

When fixing a bug, write a fixed-input regression test first, check the symmetric sibling path in the same change (crypto/wire inverses, `*AndPublish`/`ReleaseSensitive`, transport quartet `NTCP2`/`SSU2`/`VTLS`/`VQUIC`, `upnp.Describe`/`soap.callResponse`, `controlplane/internal/reseed` vs `cmd/ivnp-reseed`), fix IP/ASCII/bounded-read defects via `internal/{netaddr,ascii,bounds}`, and run the layer's gates.
