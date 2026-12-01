# Verification, Simulation & Tooling

This document specifies the verification gates, static analysis tools, deterministic simulation testing (DST) infrastructure, and live-network integration suites used across **IVNP** (`gosuda.org/ivnp`).

---

## 1. Standard Test Suite, Race Detection & Static Analysis

Run the unit test suite, race detector, canonical import formatter, lock analyzer, and static linter from the repository root:

```sh
go test ./...
go test -race ./...
go run gosuda.org/ivnp/tools/importformatter -write
go vet ./...
go vet -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./...
gojgp lint ./...
```

### 1.1 Architectural Boundary Verification (`architecture/architecture_test.go`)

`go test ./architecture/...` runs three structural enforcement tests over the module AST and package graph:

1. **`TestImportLayersAreAcyclic`**: Executes `go list -test -json ./...` and verifies that every internal import satisfies the 10-layer unidirectional DAG (`L0` through `L9`):
   - Lower layers never import higher layers (`importedLayer <= importerLayer`).
   - Cross-subsystem imports pass exclusively through each subsystem's root facade package (`controlplane`, `dataplane`, `client`, `node`, `foundation`, `observability`, `state`, `cryptography`).
   - `dataplane` (`L4`) never imports persistent control state (`state`, `L3`).
2. **`TestPublicImportsUseCanonicalPathsWithoutAliases`**: Parses every `.go` file in the repository and rejects package import aliases on canonical subsystem root paths.
3. **`TestUnsafeImportsAreRestrictedAndABIStructsUseHostLayout`**: Rejects `"unsafe"` imports in non-test files outside the explicit OS-boundary allowlist (`dataplane/internal/transport/ssu2/batch_linux_vector.go` and `state/internal/filesystem_store/secure_windows.go`), and verifies that fixed-size kernel ABI structs declared in unsafe files (`mmsghdr`) embed `structs.HostLayout` as their first field.

### 1.2 Static Lock & Atomic Verification (`checklocks`)

`go vet -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./...` runs gVisor's SSA lock and atomic analyzer across every package. CI runs `checklocks` across default Linux builds, `-tags integration`, and `GOOS=windows` targets. It verifies lock acquisition/release balance across all control-flow paths and enforces `// +checklocks:`, `// +checklocksread:`, `// +checklocksexclude:`, and `// +checklocksreadany` field/method guards on concurrent state machines (`Controller`, `destinationRuntime`, `MigrationCoordinator`, `DomainRouteTable`, `SSU2Manager`, `ssu2TransportSession`, `NTCP2Manager`, `VTLSManager`, `VQUICManager`, `vtls.Session`, `ntcp2.Session`, `PreparedRouteSender`, `TagStore`, `Reassembler`, `Conn`, `tunnelConn`, `BuildManager`, `CreatorBudget`, `Health`, `PairedPoolMaintainer`, `WebUIServer`, `ActiveCrawler`, and `simnet.Network`).

### 1.3 Canonical Import Formatter (`tools/importformatter/main.go`)

`go run gosuda.org/ivnp/tools/importformatter -write` rewrites Go source files so that all imports appear in a single `import (...)` block without blank lines or comment-interrupted subgroups, sorted in standard `gofmt` order.

### 1.4 Embedded WebUI Verification (`cmd/ivnpd/webui`)

When modifying the SvelteKit frontend under `cmd/ivnpd/webui`, run type/accessibility checks and rebuild the static bundle embedded by `cmd/ivnpd/webui_server.go` (`//go:embed all:webui/build`):

```sh
npm --prefix cmd/ivnpd/webui run check
npm --prefix cmd/ivnpd/webui run build
```

### 1.5 Golden Protocol Wire Fixtures (`testdata/`)

Signed binary wire fixtures verify cross-implementation parsing and version-token boundaries without live network dependencies:

- **Java I2P NetDB / I2NP / Tunnel / Garlic Corpora**: `foundation/internal/i2np/testdata/java-fda1ced/`, `foundation/internal/netdb/testdata/java-fda1ced/`, `controlplane/internal/tunnel/testdata/java-fda1ced/`, and `dataplane/internal/garlic/testdata/java-fda1ced/`.
- **Native `i2pd` & SSU2 Format Fixtures (`dataplane/internal/router/testdata/`)**: `i2pd-2.50.0-router.info` and `ssu2-formats/` (`manifest.json` plus 12 signed `*.router.info` blobs exercised by `TestSSU2RouterInfoGoldenFormats`) cover legacy `"SSU"` (`v="2"`, `v="1,2"`, `router.version` `0.9.55` to `0.9.56`), canonical `"SSU2"` (`v="2"`, `v="2,3"`, IPv4/IPv6, unpublished `caps="4"`/`"46"` with introducers, `router.version` `0.9.64` to `0.9.70`), mixed SSU1+SSU2 records, and rejected SSU1 or non-matching version tokens (`v="12"`, `v="3"`). Regenerate fixtures deterministically with `go test ./dataplane/internal/router -run '^TestSSU2RouterInfoGoldenFormats$' -update-ssu2-golden`.

---

## 2. Deterministic Simulation Testing (`internal/simnet`, `tools/dstoverlay`, `sim_*.go`)

IVNP includes a full-stack deterministic simulation suite (`//go:build dst || synctest`) that boots multi-router I2P meshes inside Go's `testing/synctest` virtual-time bubble. A 16-router mesh completes bootstrap, Kademlia NetDB discovery, 3-hop ECIES tunnel building, `LeaseSet2` publication, and end-to-end streaming / `Datagram2` transfers in seconds of wall-clock time with deterministic replay.

### 2.1 Running the Deterministic Simulation Suite

Build the Go runtime source overlay first with `tools/dstoverlay`, then run the `dst`-tagged test binary with single-processor scheduling and pinned entropy:

```sh
overlay=$(mktemp /tmp/ivnp-dst-overlay.XXXXXX.json)
go run ./tools/dstoverlay -write "$overlay"
GODEBUG=asyncpreemptoff=1,cryptocustomrand=1 GOGC=off \
  go test -tags=dst -overlay="$overlay" -run '^TestSim|^TestDeterministic' .
rm -f "$overlay"
```

### 2.2 Runtime Compiler Overlay (`tools/dstoverlay/main.go`)

Stock Go `sync.Mutex` and `sync.RWMutex` contention waits are not marked as durably blocked inside a `testing/synctest` bubble, which would stall the virtual clock whenever a background goroutine contends on a lock. `tools/dstoverlay` generates a Go compiler `-overlay` JSON patching ten files in `GOROOT/src` and adding one marker file:

| Patched `GOROOT/src` File | Runtime Modification | Purpose in `synctest` Bubble |
| :--- | :--- | :--- |
| `runtime/sema.go` | Exposes `internal_sync_runtime_SemacquireWaitGroup` (`waitReasonSynctestWaitGroupWait`) and routes `semaRoot.queue` treap tickets through `ivnpSemaRand()` | Marks mutex contention as durably blocked and isolates semaphore treap priorities from unrelated `cheaprand()` callers |
| `runtime/select.go` | Routes `selectgo` pollorder shuffles through `ivnpSelectRandn()` | Isolates `select` case ordering inside a bubble from heap profiling, stack unwinding, and spinlock `cheaprand()` draws |
| `runtime/time.go` | Routes fake-timer tie-breaking (`t.rand`) through `ivnpTimerRand()` | Keeps same-instant virtual timer firing order independent of `cheaprand()` activity |
| `runtime/synctest.go` | Calls `ivnpResetBubbleRand()` and resets `pp.schedtick = 0` at bubble start | Resets bubble-scoped PRNG streams, flushes `sync.Pool` caches, and zeroes scheduler tick counters before each simulation |
| `runtime/mgcscavenge.go` | Makes `(*scavengerState).wake` a no-op | Prevents wall-clock scavenger wakes from injecting `bgscavenge` onto the run queue |
| `internal/sync/mutex.go` | Routes contended waits inside bubbles through `runtime_SemacquireWaitGroup(&m.sema, true)` and disables wall-clock starvation handoff | Prevents non-durable lock waits and `runtime_nanotime()` starvation transitions |
| `sync/rwmutex.go` | Routes contended reader/writer waits inside bubbles through `runtime_SemacquireWaitGroup` | Lets the virtual clock advance while goroutines wait on `sync.RWMutex` |
| `sync/dst_marker.go` | Adds `const DurableMutexOverlay = true` | Referenced by `sim_main_test.go` (`var _ = sync.DurableMutexOverlay`) so compiling without `-overlay` fails at compile time |
| `runtime/rand.go` | Seeds the runtime RNG with `"ivnp-dst-replay-v1"` and routes bubble `runtime.rand()` calls to `ivnpBubbleRand.chacha8` | Makes map iteration seeds and bubble PRNG state reproducible across processes and test orderings |
| `runtime/proc.go` | Skips spawning `sysmon` and makes `retake` return `0` | Eliminates wall-clock background thread scheduling and P retakes (`GODEBUG=asyncpreemptoff=1` disables signal preemption) |
| `crypto/internal/randutil/randutil.go` | Turns `MaybeReadByte` into a no-op | Prevents non-deterministic 1-byte reads from `crypto/rand.Reader` during ECDSA/RSA/Ed25519 signing |

### 2.3 Virtual Network Engine (`internal/simnet`) & Simulation Harness (`sim_*.go`)

1. **Process & Entropy Pinning (`sim_main_test.go`, `sim_harness_test.go`)**:
   - `TestMain` verifies `GODEBUG=asyncpreemptoff=1,cryptocustomrand=1` and pins `runtime.GOMAXPROCS(1)` so runnable goroutines execute in deterministic runqueue order.
   - `simnet.PinSessionEntropy(seed)` replaces `crypto/rand.Reader` with a deterministic `ChaCha8` stream, while `foundation.SetDeterministicRandomSource` and `dataplane.SetDeterministicSeeds` seed router identities, tunnel build records, and streaming ISSNs.
2. **Min-Heap Link Scheduler (`internal/simnet/network.go`)**:
   - `simnet.Network` implements in-memory `net.Listener`, `net.Conn`, and `net.PacketConn` endpoints (`ListenStream`, `DialStreamContext`, `ListenPacket`).
   - Every TCP segment and UDP datagram is scheduled on a deterministic min-heap ordered by `(dueTime, seq)`, supporting per-link latency, jitter, uniform drop rates, Gilbert-Elliott 2-state Markov burst loss (`BurstLossConfig`), packet duplication, byte corruption, asymmetric blackholes, and abrupt router crashes.
3. **Simulation Scenarios (`sim_dst_test.go`)**:
   - `TestDeterministicRouterMesh` and `TestDeterministicRouterMesh16`: Multi-router mesh bootstrap, 3-hop tunnel formation, and end-to-end streaming and `Datagram2` delivery.
   - `TestSimChaosFailureModels`: Exercises streaming and tunnel recovery under Gilbert-Elliott burst packet loss, duplicate/corrupted UDP frames, asymmetric link partitions, and mid-transfer transit router crashes.

---

## 3. Live Network Integration Tests (`tests/integration`)

Live integration tests (`//go:build integration`) verify end-to-end interoperability against running I2P routers and public eepsites:

```sh
IVNP_EEPSITE_PROXY=http://127.0.0.1:4444 IVNP_SAM_ADDRESS=127.0.0.1:7656 \
  go test -tags=integration -run '^TestHTTPProxyCompletesI2PChallengeRoundTrip$' \
  -count=1 -timeout=12m ./tests/integration
```

## 4. CI Workflows and Triggers

No workflow runs on a cron schedule. Routine verification executes on every pull request, push to `main`, and merge group across three Depot jobs:

- **`Test, vet, lint` (`depot-ubuntu-24.04`)**: Runs `tools/importformatter`, `go vet ./...`, `checklocks`, `gojgp lint ./...`, `go test -count=1 ./...`, `CGO_ENABLED=0` cross-compilation (`linux/arm64`, `darwin/arm64`, `windows/amd64`, `windows/arm64`), `linux/arm64` SSU2 test compilation, and `-tags integration` compile verification.
- **`DST (10 seeds)` (`depot-ubuntu-24.04`)**: Generates the durable-sync overlay once and executes all ten simulation seeds (`1, 16, 42, 67, 1982, 1992, 2002, 2012, 2022, 2026`) in a single job.
- **`Windows / amd64` (`depot-windows-2025`)**: Builds all packages natively on Windows and runs the Windows state security regressions alongside portable SSU2 transport tests.

Native macOS verification (`depot-macos-latest`), live I2P round-trip tests (`live-i2p-roundtrip.yml`), in-memory eepsite fetches (`in-memory-eepsite.yml`), and pinned-router SSU2 interop (`ssu2-interop.yml`) run on demand via `workflow_dispatch`. `sumdb-register.yml` registers every `main` commit and every `v*` release tag in `proxy.golang.org` and `sum.golang.org`. Every workflow resolves its Go toolchain version from `go.mod`.
