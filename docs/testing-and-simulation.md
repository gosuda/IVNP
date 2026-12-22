# Verification, Simulation & Tooling

This document specifies the verification gates, static analysis tools, structural test suites, deterministic simulation testing (DST) infrastructure, multi-node loopback end-to-end (`tests/e2e`) mesh verification, local isolated `i2pd` container interop, and live-network integration suites used across **IVNP** (`gosuda.org/ivnp`). All CI gates are strictly event-driven with zero scheduled (`cron`) workflows.

---

## 1. Standard Test Suite, Race Detection & Static Analysis

Run the race-enabled unit test suite, non-race allocation and golden vector guards, slab lease leak detector, canonical import formatter, lock analyzer, and static linter from the repository root:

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

### 1.1 Architectural Boundary Verification (`architecture/architecture_test.go`)

`go test ./architecture/...` runs five structural enforcement tests over the module AST and package graph:

1. **`TestImportLayersAreAcyclic`**: Executes `go list -test -json ./...` and verifies that every internal import satisfies the 10-layer unidirectional DAG (`L0` through `L9`):
   - Lower layers never import higher layers (`importedLayer <= importerLayer`).
   - Cross-subsystem imports pass exclusively through each subsystem's root facade package (`controlplane`, `dataplane`, `client`, `node`, `foundation`, `observability`, `state`, `cryptography`).
   - `dataplane` (`L4`) never imports persistent control state (`state`, `L3`).
2. **`TestPublicImportsUseCanonicalPathsWithoutAliases`**: Parses every `.go` file in the repository and rejects package import aliases on canonical subsystem root paths.
3. **`TestUnsafeImportsAreRestrictedAndABIStructsUseHostLayout`**: Rejects `"unsafe"` imports in non-test files outside the explicit OS-boundary allowlist (`dataplane/internal/transport/ssu2/batch_linux_vector.go` and `state/internal/filesystem_store/secure_windows.go`), and verifies that fixed-size kernel ABI structs declared in unsafe files (`mmsghdr`) embed `structs.HostLayout` as their first field.
4. **`TestLegacyNetParseIPIsForbidden`**: Rejects calls to `net.ParseIP` (resolving import aliases and forbidding dot imports of `"net"`) in all non-test `.go` files so callers use `netip.ParseAddr` or `gosuda.org/ivnp/internal/netaddr`.
5. **`TestDirectIOReadAllIsRestricted`**: Rejects direct `io.ReadAll` and `io/ioutil.ReadAll` calls (resolving import aliases and forbidding dot imports) in all non-test `.go` files so callers use `gosuda.org/ivnp/internal/bounds.ReadAll` or `ReadAllClear`.

### 1.2 Static Lock & Atomic Verification (`checklocks`)

`go vet -vettool="$(go env GOPATH)/bin/checklocks" -inferred=false ./...` runs gVisor's SSA lock and atomic analyzer across every package. CI runs `checklocks` across default Linux builds, `-tags integration`, `-tags i2pdinterop ./tests/integration`, `-tags e2e ./tests/e2e`, and `GOOS=windows` targets (including `-tags e2e ./tests/e2e`). It verifies lock acquisition and release balance across all control-flow paths and enforces `// +checklocks:`, `// +checklocksread:`, `// +checklocksexclude:`, and `// +checklocksreadany` field and method guards on concurrent state machines (`Controller`, `destinationRuntime`, `MigrationCoordinator`, `DomainRouteTable`, `SSU2Manager`, `ssu2TransportSession`, `NTCP2Manager`, `VTLSManager`, `VQUICManager`, `vtls.Session`, `ntcp2.Session`, `PreparedRouteSender`, `TagStore`, `Reassembler`, `Conn`, `tunnelConn`, `BuildManager`, `CreatorBudget`, `Health`, `PairedPoolMaintainer`, `WebUIServer`, `ActiveCrawler`, and `simnet.Network`).

### 1.3 Canonical Import Formatter (`tools/importformatter/main.go`)

`go run gosuda.org/ivnp/tools/importformatter -write` rewrites Go source files so that all imports appear in a single `import (...)` block without blank lines or comment-interrupted subgroups, sorted in standard `gofmt` order.

### 1.4 Embedded WebUI Verification (`cmd/ivnpd/webui`)

When modifying the SvelteKit frontend under `cmd/ivnpd/webui`, run type and accessibility checks and rebuild the static bundle embedded by `cmd/ivnpd/webui_server.go` (`//go:embed all:webui/build`):

```sh
npm --prefix cmd/ivnpd/webui run check
npm --prefix cmd/ivnpd/webui run build
```

---

## 2. Structural Invariant Suites & Offline Golden Wire Vectors

To detect memory regressions, ring-buffer edge bugs, slab lease leaks, and wire incompatibilities deterministically on every pull request without shared-runner CPU timing noise, IVNP enforces five specialized test categories.

### 2.1 Deterministic Allocation & `noscan` Layout Guards (Non-Race)

Rather than asserting noisy `ns/op` wall-clock thresholds in CI, PR CI runs a dedicated non-race pass (`go test -count=1 -run 'ZeroAlloc|AllocGuard|NoScan|LayoutGuard|GoldenWireVectors' ./...`). Tests enforcing `testing.AllocsPerRun == 0` carry `//go:build !race` so race-detector instrumentation never causes false positives while non-race builds enforce strict zero-allocation invariants on hot paths (`PreparedRouteSender`, `BuildManager`, short build record crypto, `LookupResponder`, `StreamingTunnel` writes and out-of-order NACKs, `MigrationCoordinator`, `AddressBook.ResolveDestination`, SAM UDP parsing, `PacketConn`, `X25519`/`Elligator2`/`ElGamal`, and transport framing). Companion `reflect`-based `NoScan` and `LayoutGuard` tests assert zero GC-scanned pointers and bounded struct sizes on high-density pointer-free types (`ReplayRing`, `ntcp2ReplayRing`, `ssu2RetryLimiter`, `ssu2SentSlot`, `ecies.inboundTagTable`, `CircuitToken`, and migration slabs).

### 2.2 Slab Lease Leak Detector (`-tags leakcheck`)

`internal/pool/leakcheck_enabled.go` (`//go:build leakcheck`) activates an atomic acquire/release counter (`pool.ActiveLeases() int64`) compiled out of default builds (`internal/pool/leakcheck_disabled.go`, zero production cost). Tests in `internal/pool`, `dataplane/internal/streaming/tunnel`, `dataplane/internal/tunnel`, `dataplane/internal/transport/vtls`, and `dataplane/internal/router` assert that `pool.ActiveLeases()` returns to its exact baseline across error branches, cancellations, timeouts, and early-close paths.

### 2.3 Differential Oracle & Stateful Property Suites

High-density data-oriented structures and concurrent state machines are checked against reference models and randomized event sequences:

- **Differential Oracles**: Feed identical seeded sequences of 5,000 to 10,000 random operations into both a simple `map`/slice reference implementation and the production DOD structure, asserting step-by-step equivalence (`ecies.inboundTagTable`, `streaming/tunnel` `pending`/`reordered` rings including `uint32` wraparound across `0xFFFFFFF0 -> 0x10`, `vquicSession` circular deque, `ssu2SentSlot` bitmask, `PeerProfiles` ring, `netdb` IP byte parser, and `netdb.Table` bucket-local Kademlia ordering).
- **Stateful Property Suites**: Inject randomized `Send`, `Receive`, `Drop`, `Reorder`, `Duplicate`, `ACK`, `SetDeadline`, `Retire`, `ClockAdvance`, and `Close` sequences into `TunnelNetwork`, `vquicSession`, `ssu2TransportSession`, `ecies.RatchetManager`, `DomainRouteTable`, `MigrationCoordinator`, and `packetSocket`, checking four invariants: zero panics/deadlocks/goroutine leaks, zero negative byte-budget or refcount leaks, immediate unblocking and sensitive-buffer zeroization on `Close()`/`ReleaseSensitive()`, and exact SHA-256 stream integrity under loss and reordering.

### 2.4 Golden Protocol Wire Vector Suite (`testdata/`)

Signed binary wire fixtures and deterministic transcript vectors verify cross-implementation Java I2P and `i2pd` compatibility offline in under one second across eight protocol areas:

1. **NTCP2**: Noise XK Msg1/2/3 transcripts, AES-CBC ephemeral key obfuscation, SipHash-2-4 frame length masking, and TLV block framing (`dataplane/internal/transport/ntcp2/testdata/`).
2. **SSU2**: Long/Short header dual ChaCha20 masking, Retry token HMAC, SessionRequest/Created/Confirmed (including multi-fragment delivery), Data/ACK ranges, Relay/PeerTest signature preimages (`dataplane/internal/transport/ssu2/testdata/`), and signed RouterInfo format fixtures (`dataplane/internal/router/testdata/i2pd-2.50.0-router.info` and `ssu2-formats/manifest.json`, regenerable via `go test ./dataplane/internal/router -run '^TestSSU2RouterInfoGoldenFormats$' -update-ssu2-golden`).
3. **ECIES-X25519-AEAD-Ratchet & PQ Hybrids**: Bound/Unbound NewSession, NewSessionReply, ExistingSession, DH ratchet `NextKey`, and ML-KEM-768/1024 hybrid transcripts (`dataplane/internal/garlic/ecies/testdata/`).
4. **NetDB Wire, Blinding & SU3**: RouterInfo, LeaseSet2, EncryptedLeaseSet2 (Red25519 blinding, UTC daily routing keys, DH/PSK client authorization), MetaLeaseSet, and SU3 RSA-4096 signatures (`foundation/internal/netdb/testdata/`).
5. **Tunnel Build & Framing**: STBM (218-byte) and VTBM (528-byte) request/reply encryption and layered decryption, 1024-byte dual-IV AES-256-CBC transforms, and 64-fragment reassembly (`controlplane/internal/tunnel/testdata/`).
6. **I2NP Framing**: Standard, short, and transport headers plus message payload parsers (`foundation/internal/i2np/testdata/java-fda1ced/`).
7. **Garlic Cloves**: Clove delivery instructions and clove-set marshaling (`dataplane/internal/garlic/testdata/java-fda1ced/`).
8. **Streaming & Datagrams**: SYN/ACK/NACK/Reset/Close wire headers and Datagram1/2/3/Raw framing including offline signature binding preimages.

---

## 3. Deterministic Simulation Testing (`internal/simnet`, `tools/dstoverlay`, `sim_*.go`)

IVNP includes a full-stack deterministic simulation suite (`//go:build dst || synctest`) that boots multi-router I2P meshes inside Go's `testing/synctest` virtual-time bubble. A 16-router mesh completes bootstrap, Kademlia NetDB discovery, 3-hop ECIES tunnel building, `LeaseSet2` publication, and end-to-end streaming and `Datagram2` transfers in seconds of wall-clock time with reproducible replay.

### 3.1 Running the Deterministic Simulation Suite

Build the Go runtime source overlay first with `tools/dstoverlay`, then run the `dst`-tagged test binary with single-processor scheduling and pinned entropy (optionally adding `-race` for virtual-time race verification):

```sh
overlay=$(mktemp /tmp/ivnp-dst-overlay.XXXXXX.json)
go run ./tools/dstoverlay -write "$overlay"
GODEBUG=asyncpreemptoff=1,cryptocustomrand=1 GOGC=off \
  go test -tags=dst -overlay="$overlay" -run '^TestSim|^TestDeterministic' .
GODEBUG=asyncpreemptoff=1,cryptocustomrand=1 GOGC=off \
  go test -tags=dst -race -overlay="$overlay" -run '^TestSim|^TestDeterministic' .
rm -f "$overlay"
```

### 3.2 Runtime Compiler Overlay (`tools/dstoverlay/main.go`)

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

### 3.3 Virtual Network Engine (`internal/simnet`) & Simulation Harness (`sim_*.go`)

1. **Process & Entropy Pinning (`sim_main_test.go`, `sim_harness_test.go`)**:
   - `TestMain` verifies `GODEBUG=asyncpreemptoff=1,cryptocustomrand=1` and pins `runtime.GOMAXPROCS(1)` so runnable goroutines execute in deterministic runqueue order.
   - `simnet.PinSessionEntropyTest(tb, seed)` pins both `crypto/rand.Reader` and Go's internal cryptographic DRBG (including `crypto/mlkem`) via `testing/cryptotest.SetGlobalRandom` (with `simnet.PinSessionEntropy(seed)` as fallback for `TestMain` callers), while `foundation.SetDeterministicRandomSource` and `dataplane.SetDeterministicSeeds` seed router identities, tunnel build records, and streaming ISSNs.
2. **Min-Heap Link Scheduler (`internal/simnet/network.go`)**:
   - `simnet.Network` implements in-memory `net.Listener`, `net.Conn`, and `net.PacketConn` endpoints (`ListenStream`, `DialStreamContext`, `ListenPacket`).
   - Every TCP segment and UDP datagram is scheduled on a deterministic min-heap ordered by `(dueTime, seq)`, supporting per-link latency, jitter, uniform drop rates, Gilbert-Elliott 2-state Markov burst loss (`BurstLossConfig`), packet duplication, byte corruption, asymmetric blackholes, and abrupt router crashes.
3. **Simulation Scenarios (`sim_dst_test.go`)**:
   - `TestDeterministicRouterMesh` and `TestDeterministicRouterMesh16`: Multi-router mesh bootstrap, 3-hop tunnel formation, and end-to-end streaming and `Datagram2` delivery.
   - `TestSimChaosFailureModels`: Exercises streaming and tunnel recovery under Gilbert-Elliott burst packet loss, duplicate/corrupted UDP frames, asymmetric link partitions, and mid-transfer transit router crashes.

---

## 4. End-to-End Mesh Suite (`tests/e2e`), Isolated `i2pd` Interop & Live Integration (`tests/integration`)

IVNP verifies full-stack runtime behavior across three layers: an isolated loopback multi-node `ivnp_net` end-to-end suite (`tests/e2e`), a container-isolated `i2pd` interoperability suite on every `main` commit, and opt-in public-network smoke suites prior to release.

### 4.1 Multi-Node `ivnp_net` Full-Feature E2E Suite (`scripts/e2e.sh`, `-tags e2e`)

`tests/e2e` (`//go:build e2e`) boots a real loopback `ivnp_net` (`netId=105`) mesh over OS sockets with `/16` subnet limits disabled (`BucketSubnetQuota=0`, `IPRestriction=0`, `PeerAddressPolicyAny`), combining embedded `ivnp.Router` instances and two compiled `cmd/ivnpd` daemon processes (`ivnpd-0` with default PQ settings plus HTTP/SOCKS5 proxies and WebUI, and `ivnpd-1` with `lease_set_enc_types = 7,4`).

In addition to `TestE2EFullMesh`, `tests/e2e/nat_test.go` (`TestE2ENATTraversal`) runs rootless real-OS `*net.UDPConn` + `SharedPortMux` NAT traversal verification through `simnet.SafeNATTable` loopback NAT proxies, validating mid-stream `PortRestrictedCone <-> PortRestrictedCone` hole punching (with unsolicited packet drop proof, 64 KiB bidirectional SHA-256 stream integrity, `<= 2` pinhole budget, and 2nd-stream route reuse), `Public -> SymmetricEDM` reverse-connect with `0` pinholes, `SymmetricEDM <-> SymmetricEDM` relayed-only isolation with `0` punch attempts, and `VQUICPeerTestOverSharedPortMuxAndNAT` (proving `Public -> PeerTestOK` over `SharedPortMux` with `0` HTTP/3 UDP fallback proxy hits and `PortRestrictedCone -> PeerTestFirewalled` via 2-Bob quorum publishing `'U'`).

In deterministic simulation (`sim_nat_dst_test.go`, `-tags dst`), `TestDSTNATPairwiseMatrix10x10` exercises all 100 ordered pairs across 10 RFC 4787 virtual NAT archetypes (`PublicStatic`, `PortForwardedStatic`, `FullCone`, `AddrRestrictedCone`, `PortRestrictedCone`, `CGNATDoubleCone`, `SymmetricEDM`, `MultiWAN`, `OutboundOnly`, `UDPBlocked`) over `internal/simnet/nat.go` under default `IVNPNetwork()` `PeerAddressPolicyPublicOnly`, verifying exact path classification, 64 KiB SHA-256 mid-stream upgrades, 75s idle keepalive survival past 30s NAT `MappingTTL`, packet/conntrack budgets, plus dedicated fault and Peer Test suites (`TestDSTNATImpairedWANPunch`, `TestDSTNATSynchronizedGlare`, `TestDSTNATForceRebindAndWANHandover`, `TestDSTNATDisabledHairpinning`, `TestDSTNATPathPrivacyIsolation`, `TestDSTNATVQUICPeerTestMatrix`, and `TestDSTNATVQUICPeerTestMixedRolloutFallback`).

```sh
./scripts/e2e.sh
./scripts/e2e.sh -race
IVNP_E2E_FULL_RELAYS=30 ./scripts/e2e.sh
```

`IVNP_E2E_FULL_RELAYS` sets the full-relay count between `6` and `37` (`24` to `55` total nodes; default `14` for `32` total nodes: `6` floodfills, `14` full relays, `6` specialized relays, `4` edge nodes, and `2` `ivnpd` daemons). `TestE2EFullMesh` executes eight ordered phases:

1. **`RouterInfoAndSNIv2Audit`**: Verifies Veil v2 (`v=2`, `SNIDBVersion = 3`) unified VTLS/VQUIC auto-pinning (`dv`, `pq=1`, identical `sc`/`sb`/`sni`, shared TCP/UDP ports, zero retired slots `{1, 9, 12, 30, 39}`, zero TCP-only demoted slots `{13, 15, 33, 35, 37, 46}` on dual-stack nodes, provider diversity >= 3), zero listener addresses on the outbound-only client, and zero Veil metadata leakage on the dual-homed node's public `netId=2` `RouterInfo`.
2. **`ClusterConvergence`**: Waits for every embedded router (`WaitReadyNetwork`) and both `ivnpd` daemons (`/readyz` and `/metrics`) to converge across Kademlia exploration and floodfill replication.
3. **`ActiveProbeFallback`**: Probes the fallback relay with an unauthenticated TLS 1.3 `ClientHello` over VTLS and a 3-packet unauthenticated QUIC v1 flow (Initial, Handshake, 1-RTT Short Header) over VQUIC, verifying transparent TCP splicing and UDP full-flow relay to local mock targets.
4. **`NonPQVeilHandshakes`**: Establishes direct VTLS and VQUIC sessions against a relay pinned to `dns.quad9.net` (`FlagServerPQ == false`), asserting classic `X25519` negotiation and counter increments on both client and server.
5. **`CoreApplicationFeatures`**: Exercises 2-hop 256 KiB streaming with SHA-256 integrity, `CloseWrite()`, and `ConnInfo`; 8 concurrent multi-hop streams; abortive `Reset()` (`ErrStreamReset`); outbound-only client streaming; `DirectFirst` streaming; default `ML-KEM-1024` Garlic negotiation on `ivnp_net` plus `{6, 4}` peer `ML-KEM-768` compatibility counters; all four datagram protocols (`Datagram1`, `Datagram2`, `Datagram3`, and unbound `Raw` on explicit `{6, 4}` destinations verifying classic X25519 NewSession); and `EncryptedLeaseSet2` DH and PSK authorization (both authorized access and unauthorized rejection).
6. **`DaemonsEndToEnd`**: Verifies SAM v3.3 between `ivnpd-0` (default PQ) and `ivnpd-1` (explicit `i2cp.leaseSetEncType=6,5,4` type-5 filtering plus INI `7,4` `ML-KEM-1024` reception), HTTP proxy and SOCKS5 proxy fetches against an embedded eepsite, `/metrics` (`< 32768 B` with all 10 PQ/X25519 counters), `/healthz`/`/livez`/`/readyz`/`/varz`, and WebUI `/api/*` JSON endpoints.
7. **`ClusterMetricsAudit`**: Aggregates metrics across all embedded routers and both `ivnpd` daemons, asserting non-zero VTLS/VQUIC PQ and X25519 handshakes, non-zero Garlic `ML-KEM-768`/`ML-KEM-1024`/`X25519` counters, active participating transit forwarding, and zero recovered panics.
8. **`GracefulShutdownAndLeakCheck`**: Stops `ivnpd` processes cleanly (`SIGTERM` on Unix), drains a relay, closes all embedded routers in parallel, audits embedded `WARN`/`ERROR` logs, and checks that `runtime.NumGoroutine()` returns near baseline.

### 4.2 Local Isolated `i2pd` Container Interop (`scripts/i2pd-local-interop.sh`, `-tags i2pdinterop`)

`scripts/i2pd-local-interop.sh` runs `tests/integration/i2pd_local_interop_test.go` against a pinned `purplei2p/i2pd:release-3.0.0.1` container attached to an `--internal` Docker bridge subnet (`198.51.101.0/24`, outside `i2pd`'s `IsInReservedRange` bogon list, host gateway `198.51.101.1`, container `198.51.101.2`, `netId=109`, disabled remote reseed via mounted `i2pd.conf`, zero external internet routing):

```sh
./scripts/i2pd-local-interop.sh
```

The suite verifies `i2pd`'s signed `router.info` (Ed25519 signature, `netId=109`, floodfill capability, published NTCP2 and SSU2 addresses) and executes five compatibility scenarios:

1. **NTCP2 Handshake & I2NP Exchange**: Establishes a direct NTCP2 Noise XK session from IVNP to `i2pd`, sends a `DatabaseStore` with a reply token, receives `i2pd`'s `DeliveryStatus`, and completes a `DatabaseLookup` round-trip.
2. **SSU2 Retry Handshake & Fragmented I2NP Round-Trip**: Establishes a direct SSU2 session with Retry-token validation and exchanges a >1450-byte gzipped `RouterInfo` `DatabaseStore` and `DatabaseLookup` reply across `BlockFirstFragment` and `BlockFollowOnFragment`.
3. **NetDB `RouterInfo` & `LeaseSet2` Store/Lookup**: Stores a signed `RouterInfo` and a signed `LeaseSet2` into the `i2pd` floodfill, waits for `DeliveryStatus` confirmations, and queries both records back via `DatabaseLookup`, checking signatures, hashes, and lease contents.
4. **1-Hop STBM Tunnel Builds**: Boots an embedded IVNP `Router` (`netId=109`, `ParticipationWarm`, no public reseed), imports `i2pd`'s `RouterInfo`, and waits for 1-hop exploratory inbound and outbound STBM tunnels to reach readiness through `i2pd`.
5. **ECIES-X25519-AEAD-Ratchet & I2P Streaming**: Creates a transient Ed25519/X25519 `STREAM` echo destination on `i2pd`'s SAM v3.1 bridge (`198.51.101.2:17656`), dials it from an IVNP 1-hop client destination via `dest.DialStream`, transfers 64 KiB of random bytes, and verifies exact SHA-256 round-trip integrity.

### 4.3 Public Live-Network Integration Suites (`-tags integration`)

Live integration tests (`//go:build integration`) verify end-to-end interoperability against the public I2P network (`netId=2`):

- `TestAcquireStableRouterInfo` + `TestStableRouterSSU2Interop`: Bootstraps NetDB via HTTPS reseed and runs an exact-hash SSU2 round-trip against a pinned public router.
- `TestInMemoryDaemonFetchesPublicEepsite` (`IVNP_LIVE_MEMORY_EEPSITE=1`): Runs `ivnpd -memory`, waits for WebUI readiness, and fetches `http://i2p-projekt.i2p/` through the local HTTP proxy.
- `TestLiveI2PRoundTrip` (`IVNP_LIVE_ROUNDTRIP=1`): Exercises dual-router B32 streaming, HTTP eepsite GET/POST, `Datagram2`, and `Datagram3` over live I2P.
- `TestHTTPProxyCompletesI2PChallengeRoundTrip`: Verifies HTTP proxy challenge-response delivery against an external SAM bridge:

```sh
IVNP_EEPSITE_PROXY=http://127.0.0.1:4444 IVNP_SAM_ADDRESS=127.0.0.1:7656 \
  go test -tags=integration -run '^TestHTTPProxyCompletesI2PChallengeRoundTrip$' \
  -count=1 -timeout=12m ./tests/integration
```

---

## 5. Zero-Cron 3-Gate CI Architecture (`.github/workflows/`)

No workflow runs on a `cron` schedule. Verification is organized into three strictly event-driven gates across `.github/workflows/ci.yml` and `.github/workflows/release.yml`, with every workflow resolving its Go toolchain version from `go.mod`:

| Gate | Workflow & Trigger | Runner(s) | Verification Scope |
| :--- | :--- | :--- | :--- |
| **Gate 1: PR CI** | `ci.yml` (`pull_request`, `push: [main]`, `merge_group`, `workflow_dispatch`) | `depot-ubuntu-24.04`, `depot-windows-2025` | `test` (`importformatter`, `go vet`, `checklocks` across default/`integration`/`i2pdinterop`/`e2e`/`GOOS=windows`, `gojgp lint`, full `go test -race -count=1 ./...`, non-race `ZeroAlloc`/`NoScan`/`GoldenWireVectors` guards, `-tags leakcheck` slab leak suite, 5-target cross-compile, `integration`/`i2pdinterop`/`e2e` compile checks including Windows `e2e`); `dst` (10 deterministic seeds); `windows` (native Windows build + state security & SSU2 regressions). |
| **Gate 2: Main CI** | `ci.yml` (`push: [main]`, `merge_group`, `workflow_dispatch` with `main_gate=true`) | `depot-ubuntu-24.04`, `ubuntu-24.04` | All Gate 1 jobs plus `dst-main` (10 additional seeds `101..1010` for 20 total seeds on `main` + 3-seed `-tags dst -race` sweep), `i2pd-local-interop` (`scripts/i2pd-local-interop.sh` against isolated `purplei2p/i2pd:release-3.0.0.1`), and `e2e-mesh` (`scripts/e2e.sh` 32-node `ivnp_net` full-feature E2E suite). |
| **Gate 3: Pre-Release CI** | `release.yml` (`push: tags: ['v*']`, `workflow_dispatch`; fast dry-run on `pull_request` touching release files) | `depot-ubuntu-24.04`, `depot-macos-latest`, `ubuntu-24.04` (SLSA L2 build/publish) | `pre-release-dst-fuzz` (50-seed DST sweep, parallel 30s time-boxed runs across all 15 `Fuzz*` targets, OS-socket `-race -count=5` stress, non-blocking benchmark baseline summary; 2-seed DST + 2-target 2s fuzz dry-run on PRs); `pre-release-macos` (native `darwin/arm64` build + `-race` tests); `pre-release-live-smoke` (on `v*` tags: pinned-router SSU2 interop + in-memory daemon public eepsite fetch with 1-retry public-peer flake isolation). Release artifact `build`, `publish-containers`, and `publish` remain on GitHub-hosted `ubuntu-24.04` runners so SLSA v1.0 Build Level 2 `--deny-self-hosted-runners` attestation verification holds. |

Additional on-demand workflows (`workflow_dispatch`) cover manual native `macOS / arm64` verification in `ci.yml` (`inputs.macos`), live I2P round-trip tests (`live-i2p-roundtrip.yml`), in-memory eepsite fetches (`in-memory-eepsite.yml`), and pinned-router SSU2 interop (`ssu2-interop.yml`). `sumdb-register.yml` registers every `main` commit and `v*` release tag in `proxy.golang.org` and `sum.golang.org`.

---

## 6. Testing Strategy & Layer Contract Matrix

This section defines the consistent verification contract applied to new features, refactors, and defect fixes across all ten layers.

### 6.1 Layer-to-Oracle Matrix (L0 through L9)

Select the cheapest stable test boundary with enough fidelity to prove each contract, pairing each layer with its required test oracles:

| Layer | Primary Failure Modes | Required Oracles |
| :--- | :--- | :--- |
| **L0** (`internal/*`) | Heap allocations on hot paths, integer overflow, slab leaks, concurrency races | Boundary table tests, `ZeroAlloc`/`NoScan`, `-tags leakcheck`, `homun/gen` and `homun/sched` |
| **L1** (`cryptography`) | Non-constant-time paths, missing secret wiping, `Encrypt`/`Decrypt` asymmetry | Symmetric round-trip pairs, `ZeroAlloc`, zeroization checks, RFC/standard vectors |
| **L2** (`foundation`, `observability`) | Malformed wire panics, heap allocations, Java I2P/`i2pd` incompatibilities | `GoldenWireVectors`, `ZeroAlloc`, parser `Fuzz*` targets, `homun/gen` |
| **L3** (`state`, `interfaces`) | Crash corruption, unsafe permissions/symlinks, config parsing bypasses | `homun/sim` crash consistency, Unix/Windows security regressions, config `Fuzz*` |
| **L4** (`dataplane`) | Ring wraparound, races, lease leaks, protocol deadlocks | Differential oracles vs simple reference models, `homun/stateful`, `checklocks`, `ZeroAlloc`/`leakcheck`, `GoldenWireVectors` |
| **L5** (`controlplane`) | SSRF, async state skew, hostile HTTP/UDP replies, sibling-path drift | `homun/chaos`, `homun/sched`, `homun/stateful`, DST (`-tags dst`) |
| **L6** (`client`) | Unicode case-folding bypasses, proxy/SAM parse errors, oversized bodies | Adversarial boundary tests (`U+212A`, oversizing, mutations), parser `Fuzz*`, `homun/gen` |
| **L7 to L9** (`node`, root, `cmd`, `tools`) | Shutdown races, CLI exit-code drift, multi-node regressions | `homun/sched`, goroutine leak audits, 32-node E2E (`scripts/e2e.sh`), `i2pd` interop |

### 6.2 Role-Based Test File Naming

Organize test files by verification role rather than campaign or release version:

- `<subject>_test.go`: Observable behavior contracts, boundary tables, and fixed defect regressions.
- `<subject>_homun_test.go`: `homun` property (`gen`), stateful model (`stateful`), scheduling (`sched`), and fault-injection (`chaos`/`sim`) suites. Do not add new `*_mining_homun_test.go` or version-numbered test files.
- `<subject>_alloc_guard_test.go`: Non-race (`//go:build !race`) `ZeroAlloc`, `AllocGuard`, `NoScan`, and `LayoutGuard` tests.
- `fuzz_parse_test.go`: Parser `Fuzz*` targets crossing trust boundaries. Every `go test ./...` run replays all `f.Add(...)` seeds and `testdata/fuzz/` entries automatically on PR CI; Gate 3 runs bounded exploration across all 15 targets.

### 6.3 `Red -> Symmetry -> Green` Bug-Fix Cycle

1. **Red**: Add a minimal fixed-input regression test in `<subject>_test.go` reproducing the failure before modifying production code.
2. **Symmetry**: Check the sibling-path pairs listed in `AGENTS.md` (crypto/wire inverses, `*AndPublish`/`ReleaseSensitive`, `NTCP2`/`SSU2`/`VTLS`/`VQUIC`, `Describe`/`SOAP`, `reseed`/`ivnp-reseed`) and add matching boundary tests on each counterpart.
3. **Shared Primitives**: When the defect involves IP normalization/SSRF, ASCII validation/case-folding, or bounded reading/overflow arithmetic, fix it through `internal/netaddr`, `internal/ascii`, or `internal/bounds` rather than adding another local check.
4. **Green**: Run the affected layer's checks (`-race`, `ZeroAlloc`, `checklocks`, `gojgp`, and DST where applicable) and promote every fuzz discovery to a fixed regression seed.

### 6.4 Determinism & CI Budgets

Unit and property tests must never rely on `time.Sleep` for synchronization; inject clocks, channels, `testing/synctest`, or `homun/sched`. Keep default `homun` seeds deterministic and fast so Gate 1 stays responsive, reserve multi-seed DST+race, `i2pd` interop, and 32-node E2E for Gate 2, and keep time-boxed fuzz exploration, 50-seed DST, and live network smoke checks in Gate 3.
