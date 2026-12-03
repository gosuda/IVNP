# Changelog

This file records the observable changes of each `IVNP` release. The release workflow [`.github/workflows/release.yml`](.github/workflows/release.yml) publishes curated notes from `docs/releases/<tag>.md` when present and otherwise extracts the matching section from this file. A tag containing a hyphen (such as `v0.8.1-rc.1`) publishes a pre-release.

## [v0.11.0] - 2026-12-04

This minor release promotes FIPS 203 post-quantum hybrid cryptography across both end-to-end garlic encryption (defaulting published LeaseSet2 encryption keys to `{6, 4}` with outbound ML-KEM preference) and Veil obfuscation transports (RFC 10024 `X25519MLKEM768` over `VTLS` TCP and 2-datagram MTU-safe `VQUIC` UDP), upgrades the built-in Veil SNI catalog to `SNIDBVersion = 2` with unified per-node auto-pinning and full VQUIC active-probe fallback flow relaying, adds per-suite Prometheus metrics, and fixes a streaming simultaneous-close FIN-ACK drop race and HTTP proxy response buffering delay found during 32-to-48-node `ivnp_net` dogfooding.

### Post-Quantum Garlic Encryption & LeaseSet2 Defaults
- **LeaseSet2 type-5 parsing, outbound ML-KEM preference & ECIES/SAM hardening (`foundation`, `dataplane/internal/garlic`, `dataplane/internal/router`, `controlplane/internal/router`, `client/internal/sam`)**: Added `CryptoMLKEM512X25519` (`5`) wire recognition (`LeaseSetPublicKeyLen` = 32 bytes) so remote LeaseSet2 records advertising type 5 parse without rejecting the whole record; switched outbound garlic encryption selection to prefer ML-KEM hybrid keys in `{6, 7, 4}` order (`ML-KEM-768`, `ML-KEM-1024`, then `X25519`); fixed ECIES ML-KEM handshake framing and `KeysAndCert` handling; updated SAM v3.3 session handling to filter unsupported type-5 requests cleanly; and expanded hermetic `i2pd` container interoperability tests.
- **Default `{6, 4}` LeaseSet2 publication & operator overrides (`controlplane`, `state`, `config.go`)**: Changed default published LeaseSet2 encryption keys for embedded routers and `ivnpd` from X25519-only (`{4}`) to `{6, 4}` (`ML-KEM-768` hybrid with `X25519` fallback) while keeping inbound decryption active for `{7, 6, 4}`. Added `[router] lease_set_enc_types` INI configuration (`state/internal/configuration/operating.go`) and `DestinationPolicy.CryptoTypes` in the root Go API (`config.go`) for per-router or per-destination suite overrides.

### Veil SNI Catalog v2, Unified Node Auto-Pinning & VQUIC Fallback Relay
- **SNI catalog `SNIDBVersion = 2` (`dataplane/internal/transport/veil`)**: Added `FlagServerPQ` across 42 live port-443 `X25519MLKEM768` origins, tombstoned 5 broken or TLS 1.2 slots (`1`, `9`, `12`, `30`, `39`) with `FlagDeprecated` and `DeprecatedInVersion = 2`, split multi-CDN cohorts so every active cohort passes bidirectional cross-SNI certificate verification, fixed `ActiveInVersion` filtering, and upgraded `AutoPinServerPolicy` to 4-tier PQ-first provider-balanced cohort selection.
- **Unified per-node VTLS and VQUIC pinning (`controlplane`, `node`, `dataplane/internal/router`)**: Derived one shared node seed from the canonical primary `RouterHash` (`Controller.VeilNodeSeed`) across VTLS, VQUIC, and multi-Veil `SharedPortMux` siblings so TCP and UDP listeners on one host advertise matching vendor cohorts; respected explicit `SNISlots` and `FallbackAddr` overrides; suppressed auto-pinning on `OutboundOnly` transports; and emitted a single warning per transport on non-443 Veil ports.
- **VQUIC active-probe fallback flow relay (`dataplane/internal/transport/vquic`, `dataplane/internal/router`)**: Added `UDPFallbackProxy.HasFlow` and `VQUICManager.forwardExistingFallback` across direct `VQUICManager` and `SharedPortMux` sockets so follow-up QUIC Handshake, 0-RTT, small Initial ACK, and 1-RTT Short Header packets reuse the active upstream fallback flow without opening fresh fallback slots on concurrent teardown.

### VTLS & VQUIC Post-Quantum `X25519MLKEM768` Transport Handshakes
- **VTLS TCP `X25519MLKEM768` (`0x11ec`) (`dataplane/internal/transport/{veil,vtls}`, `dataplane/internal/router`)**: Implemented RFC 10024 hybrid ML-KEM-768 + X25519 key exchange (`1120 B` `ServerHello` key share: `1088 B` ML-KEM-768 ciphertext plus `32 B` X25519 public key) gated by `veil.ServerAllowsPQForSNI` (`FlagServerPQ`) so IVNP servers match the real fallback origin's group and `ServerHello` size without downgrading authenticated PQ clients. Published `pq=1` capability option in Veil RouterInfo addresses.
- **VQUIC UDP 2-datagram MTU-safe `X25519MLKEM768` (`dataplane/internal/transport/vquic`, `dataplane/internal/router`)**: Split PQ server handshake flights cleanly across two MTU-safe UDP datagrams (Initial `<= 1232 B` plus Handshake), added spoof-, reorder-, and saturation-resistant multi-candidate client handshake state (`maxClientCandidateInitials = 3`, `maxClientCandidateHandshakes = 4`, `maxServerFlightDatagramBytes = 2048`), and hardened `VQUICManager.inboundBySCID` with bounded `completedReply` retransmit caching and restoration checks.

### Streaming Simultaneous Close, HTTP Proxy Flushing & Observability
- **Streaming simultaneous-close FIN-ACK preservation (`dataplane/internal/streaming/tunnel`)**: Upgraded `allowClosed` for peer `FlagClose` ACKs across `tunnelConn.handle`, `sendACKWithDelay`, and `Close` so queued peer FIN-ACKs drain across graceful `finishClose -> abort(false)` teardown instead of being dropped in `handleOutboundRequest`/`runDeliveryRequest`. Added `tunnelConnState.localReset` (zero hot-struct padding impact) so local `Reset()`, `abort(true)`, and remote `FlagReset` windows block post-reset ACKs.
- **HTTP proxy response flushing & bounded teardown (`client/internal/frontend/http_proxy.go`)**: Flushed `http.ResponseWriter` immediately in `writeHTTPResponse` and `rejectHTTP`, and capped outbound teardown write deadlines to `min(ReadTimeout, 2s)` (`maxHTTPCloseTeardownTimeout`) across `exchangeHTTP` and `forwardOutproxyConnect`. Hoisted `m.nowNano()` outside `m.mu.Lock()` in `VQUICManager.handleInboundFinished`.
- **Per-suite PQ Prometheus counters (`observability/internal/registry`)**: Added 10 counters covering Garlic ECIES new-session sent/received (`x25519`, `mlkem768`, `mlkem1024`) and VTLS/VQUIC negotiated handshakes (`x25519`, `x25519mlkem768`) while raising the Prometheus scratch buffer pool cap to accommodate the expanded metric surface.

## [v0.10.6] - 2026-12-02

This patch release aligns both `VTLS` (TCP) and `VQUIC` (UDP) wire fingerprints to real Google Chrome 158 (`BoringSSL` / `QUICHE`) captures backed by deterministic golden JA4 tests, enables high-throughput dedicated-network (`netId != 2`) defaults across `VQUIC`, `SSU2`, `VTLS`, and `Streaming` without altering public I2P (`netId == 2`) compatibility, hardens dedicated reseed and small-mesh peer filtering, and fixes three high-load data-plane protocol bugs.

### Chrome 158 Wire Fingerprint Alignment & Golden Verification
- **VTLS & VQUIC Chrome 158 fingerprints (`dataplane/internal/transport/{veil,vtls,vquic}`, `dataplane/internal/router/{vquic_manager.go,shared_port_mux.go}`)**: Aligned `VTLS` to Chrome 158 TCP JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99` and `VQUIC` to Chrome 158 QUIC JA4 `q13d0312h3_55b375c5d22e_178839b6cec1` with FIPS 203 `X25519MLKEM768` (`0x11ec`), ALPS (`0x44cd`), `trust_anchors` (`0xca34`), ECH GREASE (`0xfe0d`), ECDSA P-256 (`0x0403`) bound certificates (with Ed25519 fallback for legacy `v0.10.5` peers), `1250B` x 2 `SCID = 0` QUIC Initial flights, Chrome 158's 13 shuffled QUIC transport parameters, bounded `vquic.InitialAssembler` multi-packet reassembly and active-probe fallback, exclusive `SharedPortMux` 0-byte-DCID remote claiming, and canonical `veil.ComputeJA4` golden tests.

### Dedicated-Network High-Throughput Tuning & Data-Plane Fixes
- **Transports & streaming (`dataplane/internal/{router,transport,streaming}`)**: Added handshake RTT seeding, RFC 9002 PTO probes, WAN pacing, and priority/BDP-bounded queues to `VQUIC`; fixed the SSU2 `MarshalACKRanges` >16,321-packet off-by-one and `borrowDispatchBatch` saturation deadlock, sharded SSU2 `authQueues` by `DestinationID`, and added a dedicated-network (`netId != 2`) fast SSU2 reliability profile while keeping `netId == 2` untouched; tightened `VTLS` userspace write buffering (`64` frames / `512 KiB`, `maxBatchRecords = 1`) preserving `16,383B` records; and added `DedicatedStreamingProfile`, `ackDeliveryQueues`, and a `lastAckAdvanceNano` guard against false `ReportRouteSilent` teardowns.
- **Peer filtering, dial resilience & control-plane isolation (`cmd/ivnp-reseed`, `controlplane/internal/{tunnel,router}`)**: Added dedicated reseed unroutable/stale (`24h`) filtering and TCP reachability probing, fixed small-mesh `selectDiverseHops` livelock, raised `transportPeerSetupTimeout` to `14s` with terminal shared-timeout failure and raced fallback transport pairs, offloaded participating transit tunnel builds off the serial `ControlQueue` onto a bounded `Router` worker pool, rotated outbound build reply routes across live inbound tunnels, and retired unresponsive relayed inbound reply tunnels after consecutive outbound build timeouts.

## [v0.10.5] - 2026-12-02

This patch release completes a full-stack Data-Oriented Design (DOD), memory, GC `noscan`, and hot-path optimization pass across layers L0 through L9 without custom assembly or new `"unsafe"` imports, hardens all subsystems against findings from four independent adversarial reviews, and establishes a zero-cron 3-Gate CI pipeline with offline I2P Golden Wire Vectors, structural invariant guards, slab lease leak detection, and hermetic local `i2pd` container interoperability testing.

### Core Primitives, Cryptography, Observability & State (L0 through L3)
- **Pools, framing & cache-line padding (`internal/{parallelism,pool,packet,wire,relay}`)**: Added `CacheLineSize`/`CacheLinePad` (`64 B` / `128 B`), aligned `internal/pool` to 10 I2P-tuned co-located `slabN` classes with unpooled backing cleanup, compacted `packet.Buffer` to `56 B`, inlined `wire.Cursor` bounds, and routed `internal/relay` strictly through pooled `16 KiB` wiped buffers without `io.WriterTo`/`io.ReaderFrom` stdlib bypasses.
- **Pure-Go cryptography (`cryptography`)**: Implemented unsaturated 5x51-bit `field25519` limbs (`X25519` 2.5x to 3.5x faster), single-exponentiation `Elligator2` (`fieldInvSqrt`, ~5x faster) with stack-only `GenerateElligator2X25519Raw`, zero-allocation constant-time `DecryptElGamal`, cached ML-KEM-768/1024 handles, stack-confined `XORChaCha20Stream`, and zero-value/released key guards.
- **Foundation, observability & state (`foundation`, `observability`, `state`, `interfaces`)**: Hoisted Base32/I2P-Base64 codecs with overlap-safe `DecodeI2PBase64To` and `DecodedI2PBase64Len`, tracked `canonical` state for `Mapping.LookupCanonical`, switched `CompressRouterInfo` to gzip level 6, replaced `ReadMemStats` in `observability.Registry` with `TryLock`-serialized `runtime/metrics.Read` (including tiny allocations) and zero-allocation Prometheus rendering, and hardened `state` ElGamal key validation, truncated policy checks, exact `encodeBundle` sizing, and 32-bit `ReadBoundedFile` bounds.

### Data Plane & Transports (L4)
- **Zero-pointer (`noscan`) layouts & arena storage (`dataplane`)**: Converted `veil.ReplayRing`, `ntcp2ReplayRing`, `ssu2RetryLimiter`, `ssu2SetupPacket`, `ssu2SentSlot`, `ecies.inboundTagTable`, and `tunnel.CircuitToken` (16 B) to `noscan` layouts; removed dead SSU2/garlic scratch buffers; and migrated `tunnel.Runtime` to chunked `noscan` slot arenas with 2-slot CAS `LayerCipher` and pooled `ChaCha8` padding.
- **Transport, garlic & streaming hot paths (`dataplane/internal/{router,transport,garlic,streaming}`)**: Reduced SSU2 header masking from 6 to 2 ChaCha20 calls, hardened `ssu2RetryLimiter` with fail-closed per-slot windows and a global Retry token cap, converted VQUIC `inFlight` tracking to a sorted circular deque gated at `vquicInFlightMaxCap` with CID refresh and close unregistration, moved ECIES AEAD/`NewSession` off the shard lock with `inFlight` draining and `RatchetResult.TagMatched`, added `SharedPortMux` startup direct-delivery drain and async VQUIC workers, migrated `streaming/tunnel` queues to SoA rings with `ReleaseSensitive` cleanup on `Close`/`Reset`/`TunnelNetwork.Close`, prevented post-migration grace retransmits from blaming loss on newly active paths, added `DomainRouteTable.EvictionGen()`, detached VTLS `ReadFrames` into wiped pool leases with a `4 MiB` write cap, fixed 64-byte-aligned SHA-256 wiping in `noise`, and moved internal transport timers to monotonic epochs.

### Control Plane, Client Services, Node & CLI (L5 through L9)
- **NetDB, tunnel pools & builders (`controlplane`)**: Rebuilt `netdb.Table` on dense SoA arrays with 48 B inline `leaseSlots`, bucket-local Kademlia, `PeerAtEndpoint` 3-way collision recovery, and `HasUsableTransportPeers` fallback scanning; moved `PeerProfiles` to a 32 B inline hot map; switched `tunnel.Pool` lookups to lock-free `poolView` snapshots; added generation-guarded `BuildManager` timer recovery; removed `reflect` from `replyRouterInfoSeeds`; and streamed NetDB persistence under `netdbSaveMu`.
- **Services, roaming & daemons (`client`, `node`, `cmd`, `gosuda.org/ivnp`)**: Added deduplicated `noscan` `addressbook` arena, streaming `ReadSlice` parser, HTTP 304 short-circuit, and v4 store with unsigned bounds; migrated `MigrationCoordinator` to a flat `noscan` slab synced with `DomainRouteTable.EvictionGen()`; made `packetSocket` (`ReadFromAddr`/`WriteToAddr`/`ParseAddr`) zero-allocation; added sharded SAM UDP workers, pooled detached `bufio.Reader`s, and pipelined `STREAM ACCEPT` preservation; optimized `ivnpd` WebUI SSE and `/api/netdb`; and hardened `ivnp-reseed` eviction tracking, O(K log K) coverage gap scoring, single-buffer SU3 packaging, and canceled rate-limiter rollbacks.

### Zero-Cron 3-Gate CI, Structural Guards & I2P Compatibility Shield
- **Zero-Cron 3-Gate CI (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `docs/testing-and-simulation.md`)**: Promoted full `-race`, non-race `ZeroAlloc`/`NoScan`/`GoldenWireVectors` guards, and `-tags leakcheck` to PR CI; added Main CI jobs for 20-seed DST, 3-seed `-tags dst -race`, and hermetic local `purplei2p/i2pd:release-3.0.0.1` container interop (`scripts/i2pd-local-interop.sh`, `tests/integration/i2pd_local_interop_test.go`); and wired Pre-Release gates (50-seed DST, parallel 10x30s fuzzing, OS-socket `-race -count=5` stress, native `darwin/arm64`, and 1-retry live I2P smoke) before SLSA v1.0 L2 release builds.
- **Regression & protocol shields**: Added zero-overhead `-tags leakcheck` slab lease leak detection (`internal/pool.ActiveLeases`), 5 differential oracle suites (including streaming `uint32` wraparound), 5 stateful property suites, 17 `ZeroAllocGuard`/`NoScanLayoutGuard` suites, and 9-package offline Golden Wire Vector suites (`testdata/vectors/*.json`) spanning NTCP2, SSU2, ECIES + ML-KEM-768/1024, NetDB/ELS2, Reseed SU3, STBM/VTBM, Tunnel 1024B/1028B framing, Streaming, and Datagrams.

## [v0.10.4] - 2026-12-02

This patch release adds exact-host reverse-proxied WebUI access (`-webui-allowed-hosts`) in `ivnpd`, resolves concurrency, lock-ordering, lifecycle, and memory-hygiene bugs identified across layers L0 through L9 via cross-package mutex-graph analysis and static lock audits, and expands `checklocks` annotation and CI coverage across Linux, Windows, and integration build tags.

### Public API, Node Lifecycle & Roaming (`gosuda.org/ivnp`, `node`)
- **Stream listener and dial lifecycle (`stream_facade.go`, `node/embedded.go`, `node/internal/runtime/node.go`)**: Fixed a permanent close deadlock in `mergedListener.feed` caused by registering the exit `defer` after the accept loop, tracked losing-leg dial drains in `Destination.operations`, aligned `:0` ephemeral ports across multi-network listeners, preserved non-adjacent `DialSequential` ordering, fixed a `Daemon.Wait` vs. `Start` `WaitGroup` race, and synchronized `EmbeddedRouter.NewDestinationDomainAsync` against `Close()`.
- **Migration coordinator hardening (`node/internal/runtime/migration_coordinator.go`)**: Stopped inbound and leg handshakes from unconditionally hijacking active streams without `NotifyPathMigrated`, enforced `downUntil` suppression across `handlePrepared`, `handleEstablished`, and stale `handleInbound`, fixed duplicate preparation cancellation in `domainLegFeedback`, removed retired members in `BeforeRelease`, and guarded `Start`/`Stop` lifecycle transitions.
- **Validation & error hygiene (`config.go`, `networks.go`, `packet.go`, `facade.go`)**: Rejected RFC 1918 / ULA private `Advertised` addresses under public profiles, rejected empty-prefix packet suffixes (such as `"-datagram2"`), cloned nested slices in `RouterConfig.With` and `WithDialPolicy`, wrapped `ErrUnknownNetwork`/`ErrUnsupportedNetwork` consistently, and added consistent nil-receiver guards.

### Control Plane (`controlplane`)
- **Controller lock ordering & publication lifecycle (`controlplane/internal/runtime`, `controlplane/internal/netdb`, `controlplane/internal/router`)**: Enforced the acyclic `destinationMu -> mu -> {stateMu, clientRuntimesMu}` hierarchy across `Controller` store/bundle mutations, master promotion, and `netdbSaveLoop`; made `enqueueDestinationPublication` non-blocking to prevent worker self-deadlock; fixed `LeaseSetPublisher.HandleDeliveryStatus` cross-publisher lock inversion; fixed `confirmedPublication` token leaks and in-place slice zeroing races; added synchronization to `RouterInfoPublisher` and `streamingHandshakeFeedback`; prevented `Router.Close` before `Start` from creating an unstoppable router; and synchronized `natMappingPublisher.AddressesForAllSockets` against `Close()`.
- **Direct-first handshake ordering (`controlplane/internal/router/route_control.go`, `direct_fallback.go`, `reply_control.go`)**: Prioritized connected direct `Lease[0]` in `rankedLeases2`, aligned `NewSessionReply` with connected direct reply routes, and awaited async `ControlQueue` ingestion in `PrepareHandshake` so 1-hop direct `SYN-ACK` packets do not overtake 2-hop relayed `NewSessionReply` packets.
- **Residual edge-case fixes (`controlplane/internal/tunnel`, `controlplane/internal/netdb`, `controlplane/internal/reseed`, `controlplane/internal/nat/upnp`)**: Fixed `uint8` underflow peer quarantine in `PeerProfiles`, saturated per-key flood counters in `StoreFlooder`, processed all expired health probes without early exit, rejected signing after `LocalRouterInfo.ReleaseSensitive`, returned `ErrNoRouterInfos` from `reseed.Client.FetchAny` when zero peers are admitted, and wiped derived ECIES/ELS keys.

### Data Plane & Transports (`dataplane`)
- **Streaming & routing core (`dataplane/internal/streaming`, `dataplane/internal/router`, `dataplane/internal/tunnel`, `dataplane/internal/garlic`)**: Retained `synLease` across `dialMultiLeg` schedule workers, unlocked `TunnelNetwork.outboundMu` before calling `finish`/`abort` on shutdown, honored `io.Writer` across transient chunk send errors in `tunnelConn.Write`, cleaned up inbound `FlagReset` state via `abort(false)`, drained retiring slots and blocked post-retire re-installs in `DomainRouteTable`, fixed `SSU2Manager` session/ABA/callback races and `VQUICManager`/`SharedPortMux` close-drain slab lease leaks, pinned `CircuitToken` in `tunnel.Runtime.HandleGatewayContext`, and checked destination buffer capacity before advancing outbound ECIES ratchet tags.
- **Transports (`dataplane/internal/transport/{vtls,ntcp2,vquic,veil,ssu2,noise}`)**: Split `recvCipherMu` and `writeGateMu` in `vtls.Session` to prevent `ReadFrames` handler close deadlocks and write-queue slab leaks, added `readMu` to `ntcp2.Session` and pre-read padding length validation, cleared `aead`/`hpBlock` in `Wipe()` and fixed `AppendACKRanges` count precomputation in `vquic`, wiped intermediate TLS 1.3 and SSU2 handshake keys, fixed OS-specific `MSG_TRUNC` flags and Linux IPv4-mapped `Unmap()` in `ssu2`, and preserved transcript hashes for aliased buffers in `noise.SymmetricState`.

### Client Services, CLI, Observability & `checklocks` (`client`, `cmd`, `observability`, `state`, `internal`)
- **Reverse-proxied WebUI & daemon lifecycle (`cmd/ivnpd`, `cmd/ivnp-reseed`, `client/internal/{sam,frontend,addressbook}`)**: Added `-webui-allowed-hosts` with fail-closed listener isolation, default-port `sameOriginRequest` canonicalization, bounded per-frame SSE write deadlines, `WebUIServer` `lifecycleMu` and shutdown detachment, cross-platform atomic config writes, `ivnp-reseed` `PeerStore.SaveToFile` snapshot copying and `ActiveCrawler` locking, `SAM` `STREAM FORWARD`/`ACCEPT`/UDP shutdown and protocol fixes, and `HTTPProxy`/`SOCKS5Proxy` remote-close cancellation.
- **Observability, memory hygiene & CI (`observability`, `state`, `foundation`, `internal`, `.github/workflows/ci.yml`)**: Computed `TransportSnapshot.Sessions` without lost updates, removed shared mutable `zeroRegistryState` cross-contamination, added `+115` `// +checklocks` annotations across the repository (1,507 total), and expanded CI `checklocks` verification to `-tags integration` and `GOOS=windows`.

## [v0.10.3] - 2026-12-01

This patch release fixes a simultaneous ECIES `NewSession` glare split-brain deadlock where two destinations dialing each other concurrently on a cold ratchet session could each overwrite their responder session with their own initiator session, leaving both peers on disjoint tag sets until idle session expiry.

### Data Plane Reliability
- **Deterministic simultaneous `NewSession` glare convergence (`dataplane/internal/garlic/ecies/ratchet.go`)**: Tracked monotonic per-shard sequence numbers and session initiator role on `RatchetManager`. When `receiveReplyLocked` receives a `NewSessionReply` for a peer that already has a live responder session committed after the local `NewSession` was created, the peer retains the responder session if it is already confirmed or if `bytes.Compare(localOwner, peer) > 0`, and otherwise installs the initiator session and sends confirmation. Both peers converge on a single shared session across all arrival orderings.

## [v0.10.2] - 2026-12-01

This patch release fixes an excessive reseed polling loop on small overlays (`< 150` usable peers, such as `netId = 105`) where successful reseed fetches reset `reseedNext` to zero and caused maintenance ticks to re-fetch `/i2pseeds.su3` roughly once per second.

### Control Plane Reliability
- **Prime-interval anti-resonance reseed cooldown (`controlplane/internal/router/runtime.go`)**: Replaced immediate zero-cooldown resets after successful reseed fetches with prime-second escalating cooldowns (`67s`, `137s`, `277s`, `557s`, `1117s`, `1801s` cap when usable peers remain below `reseedBootstrapMinimum`; `61s` through `3593s` on failures) combined with a deterministic local-router-hash phase offset (`< 313s`) to prevent fleet-wide resonance while remaining deterministic in simulation tests. Net-new peer discovery resets the low-peer ladder to the `67s` tier so newly growing overlays converge quickly without flooding reseed servers.

## [v0.10.1] - 2026-12-01

This patch release fixes a shutdown data race in `controlplane/internal/router.TransportMux` between `Wait()` (`setupWG.Wait`) and concurrent `PrepareSession()` (`acquireSetupAttempt` calling `setupWG.Add(1)`).

### Control Plane Reliability
- **TransportMux shutdown ordering (`controlplane/internal/router/transport_mux.go`)**: Calls `cancelAllSetups()` before closing child transport managers in `Close()` and before waiting on `setupWG` in `Wait()`, establishing a happens-before boundary under `setupMu` so no new setup attempt can call `setupWG.Add(1)` concurrently with `setupWG.Wait()`.

## [v0.10.0] - 2026-12-01

This minor release adds per-network dial schedules with fast-fail advancement, scoped multi-network port groups (`WithPortGroup`), resolved listener inspection (`ListenAddrs`), runtime advertised-address re-signing (`UpdateAdvertisedAddrs`), abortive stream reset (`ErrStreamReset`), lock-free latency/loss observability and proactive tunnel backup promotion, trust-boundary-safe cross-network live stream roaming (`MigrationDomain` with pluggable `RoutePolicy`), and OS network-transition and socket-binding hooks (`WithSocketControl`, `NotifyNetworkChange`).

### Multi-Network Dial Schedules, Scoped Port Groups & Stream Reset
- **Declarative dial schedules (`networks.go`, `config.go`, `stream_facade.go`)**: Added `DialLeg{Network, After}`, `DialAdvanceMode` (`DialAdvanceTimer`, `DialAdvanceFastFail`), `DialPolicy.Legs` / `DialPolicy.Advance`, and `WithDialSchedule(advance, legs...)` so callers can race simultaneous primary legs (for example `"lan"` and `"ivnp_net"` at `0ms`) and stagger fallback legs (for example `"i2p"` at `100ms`), waking subsequent offset groups immediately on `DialAdvanceFastFail` when every leg in an earlier group fails.
- **Scoped port sharing & listener inspection (`networks.go`, `facade.go`, `dataplane`, `controlplane`)**: Added `WithPortGroup(group)` (strictly mutually exclusive with `WithSharedPorts()`) to share one TCP/UDP port across a named subset of networks while keeping other networks on independent ports, added deterministic `FallbackPriority` tie-breaking in TCP and UDP `SharedPortMux` (prioritizing explicit `FallbackAddr`), added `TransportKind`, `TransportAddr`, and `(*Router).ListenAddrs(network)`, and made `WithTunnelsOn` merge field-by-field with `WithHopsOn` and `WithPathPolicyOn` regardless of option order.
- **Abortive stream reset (`errors.go`, `stream_facade.go`, `dataplane/internal/streaming/tunnel`)**: Added `ErrStreamReset` and `Reset()` on embedded streams so abortive teardown immediately unblocks readers and writers with `ErrStreamReset`, sends `FlagReset`, and releases stream resources cleanly. Added RFC 6598 CGNAT (`100.64.0.0/10`) awareness to direct-fallback probing.

### Tunnel Telemetry, Backup Promotion & Atomic Route Continuity
- **Observability & peer RTT (`observability`, `controlplane/internal/tunnel`, `controlplane/internal/router`)**: Expanded `observability.Registry` to 15 lock-free domains with `Streaming` (packets sent, retransmits, EWMA RTT), `Route` (migrations, failovers, upgrades, responder switches), and `Tunnel` probe counters/EWMA RTT. Added transport RTT EWMA tracking in `PeerProfiles`, composite RTT+loss ranking in `StreamingTunnelSender.rankedLeases2`, parallel 1-hop `RaceOverprovision` builds for dedicated/client destinations, and proactive `PromoteFasterBackup` with a `>= 60s` inbound promotion cooldown.
- **In-place route refresh & atomic LS2 prefixing (`dataplane/internal/garlic`, `dataplane/internal/router`, `controlplane/internal/router`)**: Added `RatchetManager.EncryptWithNewSessionPrefix` to prepend a `DatabaseStore(LeaseSet2)` clove atomically under the ratchet lock only when opening a `NewSession`, added lock-free `PreparedRouteSender.UpdateLocalLeaseSet` with `PathExpires` separation so local `LeaseSet2` refreshes update active routes in place without dropping streaming connections, and moved the ECIES `NewSessionReply` barrier into L4 (`PreparedRouteSender`) with `ReleaseSensitive()` cancellation safety.

### Trust-Boundary-Safe Cross-Network Roaming (`MigrationDomain` & `RoutePolicy`)
- **Fail-closed domain policy & pluggable route selection (`route_policy.go`, `interfaces/destination`, `facade.go`)**: Added `MigrationDomain`, `WithMigrationDomain(name, networks...)`, `WithRoutePolicy(policy)`, `PathCandidateSnapshot`, opaque `RouteDecision` (`KeepCurrentRoute()`, `MigrateTo(idx)`), `RoutePolicy` / `RoutePolicyFunc`, and four validated presets (`BalancedRoutePolicy`, `LowestLatencyRoutePolicy`, `PreferNetworkOrderRoutePolicy`, `FailoverOnlyRoutePolicy`). Networks never roam across trust boundaries unless explicitly placed in the same `MigrationDomain`, and `DialNetwork` / `DialContext` streams remain pinned to their requested network.
- **L4/L5/L7 roaming runtime (`dataplane/internal/router`, `controlplane/internal/runtime`, `node/internal/runtime`, `stream_facade.go`)**: Added L4 `DomainRouteTable`, L5 `DestinationAttachment` / `AttachedDestination`, and L7 `MigrationCoordinator` + `DomainEndpoint` sharing one `TunnelNetwork` and one `tunnelConn` across domain members (deduplicating simultaneous multi-leg `SYN` handshakes, executing responder return-path switching with debounce and post-migration settling guard, softening streaming RTO on migration, and updating `StreamInfo.Network`, `StreamInfo.Path`, and `StreamInfo.Migrations` live).

### OS Network-Change & Multi-Interface Hooks
- **Socket binding (`networks.go`, `dataplane/internal/router`, `controlplane/internal/runtime`)**: Added `SocketControlFunc` and `WithSocketControl(fn)` propagating to TCP listeners/dialers, UDP listeners, outbound-only connected UDP sockets (`DialUDPWithContext`), and default reseed HTTP clients, with pointer-identity validation preventing shared-socket conflicts across distinct callbacks.
- **Dynamic address updates & network transitions (`facade.go`, `controlplane/internal/netdb`, `controlplane/internal/router`, `controlplane/internal/runtime`, `node/internal/runtime`)**: Added `(*Router).UpdateAdvertisedAddrs(ctx, network, addrs)` backed by atomic single-lock `LocalRouterInfo.ReplaceContactsAndPublish` and `natMappingPublisher.SetEndpointOverrides` (preserving active SSU2 introducers across NAT refreshes), plus `NetworkChangeKind` (`NetworkChangeUp`, `NetworkChangeDown`, `NetworkChangeTopology`), `NetworkChangeEvent`, and `(*Router).NotifyNetworkChange(ctx, ev)` to reset stale transport sessions and prepared routes without closing listeners, force-replace relayed tunnels, apply bounded `30s` soft-suppression on down networks, and trigger immediate domain re-evaluation without waiting for streaming RTO expiry.

## [v0.9.1] - 2026-12-01

This patch release fixes clean-room VCS stamping order in `.github/workflows/release.yml` so `ivnp-reseed` container binaries build before `dist/` is created, publishing the full `v0.9.x` release artifact set (reproducible `ivnpd` binaries + SLSA v1.0 Build Level 2 multi-arch GHCR images for `ivnpd` and `ivnp-reseed`).

### Release Pipeline
- **Clean-room `ivnp-reseed` build order (`.github/workflows/release.yml`)**: Runs `scripts/repro-build.sh ./cmd/ivnp-reseed` (Build A and clean-room Build B) before creating `dist/` or `container-*/` directories inside the checkout so Go `-buildvcs=true` stamps identical clean release tags on both builds.

## [v0.9.0] - 2026-12-01

This minor release adds graceful participating transit tunnel draining on shutdown across `controlplane`, `node`, the public `gosuda.org/ivnp` Go API, `ivnpd`, and `ivnp-reseed`, introduces per-network transport and Veil SNI/fallback controls in `cmd/ivnp-reseed`, adds relaxed loopback fallback limits for single-port `:443` HTTPS co-hosting, ships SLSA v1.0 Build Level 2 multi-architecture Distroless container images on GitHub Container Registry (GHCR), and adds contributor and white-label production node deployment documentation.

### Graceful Transit Tunnel Drain
- **Control plane & observability (`controlplane`, `observability`, `state`)**:
  - Added `[router] graceful_shutdown_timeout` (`0s..15m`), `BuildManager.SetDraining` / `ActiveParticipatingCount`, `LocalRouterInfo.SetNoTransit`, `Controller.BeginDrain` / `Drain(ctx)`, and Prometheus gauges `ivnp_router_draining` and `ivnp_tunnel_participating_active`.
  - Draining routers reject new participating tunnel builds politely (`code 30`, `TUNNEL_REJECT_BANDWIDTH`), republish non-transit capabilities (`K`/`H`), keep active participating tunnels forwarding until natural expiry, and exit immediately once active participating tunnels reach `0`.
- **Client Control API, Public Go API, and CLI (`client`, `node`, `gosuda.org/ivnp`, `cmd/ivnpd`, `cmd/ivnp-reseed`)**:
  - Exposed `(*Router).Drain(ctx)` in `gosuda.org/ivnp`, `POST /drain` and `draining` / `participating_tunnels` on Control API `/status` and `/readyz` (HTTP `503` while draining), `-graceful-shutdown` / `-healthcheck` flags in `ivnpd`, and `-graceful-shutdown` (`RESEED_GRACEFUL_SHUTDOWN`) plus VCS-backed `-version` stamping in `ivnp-reseed`. A second `SIGINT`/`SIGTERM` aborts an active drain immediately.

### Single-Port `:443` Co-Hosting, SNI Proxy & Per-Network Controls
- **Loopback fallback policy (`dataplane/internal/transport/veil`, `dataplane/internal/router`)**:
  - Added `DefaultLocalFallbackPolicy` (4 MiB / 60s DoS bounds) automatically selected when a VTLS or VQUIC fallback address is a literal loopback endpoint (`127.0.0.0/8` or `::1`), enabling co-hosted HTTPS services (such as local reseed servers serving ~1 MiB SU3 bundles) to share port `443` via built-in VTLS fallback while keeping the strict 96 KiB anti-open-proxy cutoff on all remote fallback targets.
- **Per-network transport & SNI overrides (`cmd/ivnp-reseed`, `networks.go`)**:
  - Added per-network `-net-disable-transports`, `-net-vtls-sni`, `-net-vtls-fallback`, `-net-vquic-sni`, `-net-vquic-fallback` flags and `RESEED_NET_<ID>_*` environment variables so operators can disable `NTCP2`/`SSU2`/`VQUIC` and pin explicit SNI hostnames independently per `netId` behind an L4 SNI reverse proxy.
  - Added `OfficialIVNPReseedURLs()` in `networks.go` to streamline onboarding community reseed servers via pull requests.

### SLSA v1.0 L2 GHCR Container Release Pipeline & Deployment Guide
- **Multi-arch Distroless GHCR images (`cmd/ivnpd/Dockerfile`, `cmd/ivnp-reseed/Dockerfile`, `.github/workflows/release.yml`)**:
  - Packages clean-room reproducibility-verified `linux/amd64` and `linux/arm64` binaries into digest-pinned `gcr.io/distroless/static-debian12:nonroot` images published to `ghcr.io/gosuda/ivnpd` and `ghcr.io/gosuda/ivnp-reseed` with SemVer release-linked tags and Sigstore SLSA v1.0 Build Level 2 OCI referrer attestations verified inline via `gh attestation verify oci://...`.
- **Contributor and node deployment docs (`CONTRIBUTING.md`, `docs/node-deployment.md`)**:
  - Added white-labeled production deployment recipes for recommended dual-homed (`i2p` + `ivnp_net`) and lightweight `ivnp_net`-only nodes, port `443` co-hosting and SNI reverse-proxy configs, collapsible Linux isolation configurations (zero capabilities, `RootDirectory`, custom seccomp allowlist, eBPF SSRF filter, enforcing AppArmor), per-release random-salt hash-desynchronized auto-updates, and a default reseed server PR onboarding checklist.

## [v0.8.2] - 2026-12-01

This release adds opt-in bounded transit participation, dual-stack IPv6 transport binding, environment variable parity for router advertisement flags, and public-I2P-aligned floodfill K and Sybil bounds to the dedicated-network crawler in `cmd/ivnp-reseed`.

### Dedicated Reseed & Dual-Homed Floodfill (`cmd/ivnp-reseed`)
- **Opt-in bounded dedicated transit (`cmd/ivnp-reseed/main.go`, `cmd/ivnp-reseed/dedicated.go`)**:
  - Added `-dedicated-transit`, `-dedicated-max-transit-tunnels` (default `256`), `-dedicated-max-transit-bps` (default `4 MiB/s`), and `-dedicated-max-sessions` (default `64`) flags with matching `RESEED_DEDICATED_*` environment variables so a single `ivnp-reseed` deployment can co-host a dedicated floodfill and bounded transit router while keeping transit strictly disabled on public `netId = 2`.
- **Dual-stack IPv6 sockets and router env parity (`cmd/ivnp-reseed/main.go`, `cmd/ivnp-reseed/dedicated.go`, `cmd/ivnp-reseed/advertise_test.go`)**:
  - Added `-router-ipv6` (`RESEED_ROUTER_IPV6`) to bind embedded transports on `[::]` and added `RESEED_ROUTER_PORT` and `RESEED_ROUTER_ADVERTISE_PORT` environment variable fallbacks matching `-router-port` and `-router-advertise-port`.
- **Public-aligned dedicated NetDB and tunnel defaults (`cmd/ivnp-reseed/dedicated.go`, `cmd/ivnp-reseed/dedicated_reseed_test.go`)**:
  - Initialized dedicated crawler routers from `ConfigurationDefaultOperatingForProfile(Dedicated)` and aligned floodfill replication and Sybil bounds with public I2P (`RouterInfoFloodfillK = 5`, `LeaseSetFloodfillK = 4`, `BucketSubnetQuota = 2`, `IPRestriction = 2`) while retaining `MinRouters = 1` and `Hops = 1` for initial bootstrap resilience.

## [v0.8.1] - 2026-11-30

This release fixes a deterministic test race in `ConnectedUDPSocket` idle-sweep verification, stamps `ivnpd -version` automatically from Go VCS build info, and introduces a reproducible SLSA v1.0 Build Level 2 release pipeline publishing prebuilt `ivnpd` binaries with checksums and Sigstore provenance attestations.

### CI & Daemon Build Reliability
- **Deterministic `ConnectedUDPSocket` idle-sweep test (`dataplane/internal/router/connected_udp_test.go`)**:
  - Drains echoed loopback UDP replies from `echo2` and `echo3` via `ReadMsgUDPAddrPort` before advancing the synthetic test clock past `IdleTimeout`, eliminating a race where a late `readPeerLoop` packet could stamp `lastUsed` with the advanced timestamp.
- **Automatic VCS version stamping (`cmd/ivnpd/main.go`, `cmd/ivnpd/main_test.go`)**:
  - Resolves `ivnpd -version` from `runtime/debug.ReadBuildInfo().Main.Version` when `-ldflags "-X main.version=..."` is unset, so clean tagged builds and `go install gosuda.org/ivnp/cmd/ivnpd@v0.8.1` report the exact release tag without impure build flags.

### Reproducible SLSA v1.0 L2 Release Pipeline & Prebuilt Binaries
- **Deterministic build script (`scripts/repro-build.sh`)**:
  - Scrubs ambient environment variables (`env -i`), pins the Go toolchain from `go.mod`, sets `CGO_ENABLED=0`, `-trimpath`, `-mod=readonly`, `-pgo=off`, `-buildvcs=true`, `-ldflags="-s -w -buildid="`, and locks per-OS microarchitecture levels (`GOAMD64` / `GOARM64`).
- **SLSA v1.0 Build Level 2 GitHub Actions release workflow (`.github/workflows/release.yml`)**:
  - Cross-compiles six static `ivnpd` archives (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `windows/arm64`) with embedded WebUI assets on GitHub-hosted `ubuntu-24.04` runners.
  - Verifies clean-room byte-for-byte binary reproducibility inside every matrix build job by cloning `HEAD` and tags into a fresh workspace with an empty `GOCACHE` and asserting identical SHA-256 digests.
  - Packages reproducible `.tar.gz` and `.zip` archives using `SOURCE_DATE_EPOCH`, publishes `SHA256SUMS` and `ivnpd-<tag>.sigstore.json`, generates SLSA v1.0 Build Level 2 provenance via `actions/attest-build-provenance`, verifies every subject with `gh attestation verify --deny-self-hosted-runners`, and appends direct attestation record links to the published release notes.
- **Release notes system (`CHANGELOG.md`, `docs/releases/`, `scripts/extract-release-notes.sh`)**:
  - Prefers curated `docs/releases/<tag>.md` notes when present, falls back to extracting the matching `CHANGELOG.md` section, and rewrites relative Markdown links to target the built commit on GitHub.

## [v0.8.0] - 2026-11-30

This release streamlines the embedded `gosuda.org/ivnp` Go API with a unified multi-network configuration model, automatic router network and profile inheritance on destinations, a dedicated `gosuda.org/ivnp/veil` sub-facade, and bidirectional network/tunnel policy controls across L3, L4, L5, and L8.

### Public Go API & Veil Sub-Facade
- Unified router configuration on `RouterConfig.Networks` with required-primary `NewRouterConfig(primary, extra...)`, symmetric `I2PNetwork`/`IVNPNetwork` and `I2PRouterConfig`/`IVNPRouterConfig` presets, and composable `RouterOption` modifiers (`WithAllNetworks`, `WithNetwork`, `WithPersistence`, `WithSharedPorts`).
- Made `DefaultDestinationConfig(opts...)` inherit all configured router networks (`DefaultNetwork` first; restrict with `WithNetworks(...)`) and each network's `NetworkProfile` tunnel defaults automatically, removing `IVNPDestinationConfig`.
- Added `Destination.ListenStream`/`ListenNetwork`, `ivnp.ConnInfo(conn)`, `StreamInfo.RemoteSigningKey()`, `ParseDestinationPublicKey`, and `CloseWrite()` on streams; replaced `Router.Node()` with `Router.Metrics(network)`.
- Moved advanced Veil SNI catalog, class mask, slot bitset, and fallback policy helpers into the L8 sub-facade [`gosuda.org/ivnp/veil`](veil/veil.go).
- Replaced `WithListenAddress`/`WithAdvertisedAddress` with `WithListen`/`WithListenTCP`/`WithListenUDP` and `WithAdvertise`/`WithAdvertiseTCP`/`WithAdvertiseUDP` with order-independent `SharePort` propagation.

### Policy Neutrality & Bidirectional Safety Guards
- Removed `netId = 2` default-network priority in `resolveDefaultNetwork` and ensured exact bound network names take precedence over generic `"ivnp"`/`"stream"` aliases.
- Made `PeerAddressPolicy` (`WithPeerAddressPolicy`), `VeilPolicy` (`WithAllowVeil`/`WithDisallowVeil`), `TunnelPolicy.ZeroHop` (`WithAllowZeroHop`/`WithDisallowZeroHop`), and default destination bandwidth (`WithDefaultBandwidth`) bidirectionally configurable on any network while preserving public-I2P fail-safe defaults and dedicated throughput profiles.

## [v0.7.0] - 2026-11-30

This release adds opt-in per-destination `PathPolicy` (`PathRelayed`, `PathDirectFirst`, `PathDirectOutbound`), dataplane probe-route Happy Eyeballs dialing, manual `RouterInfo` bootstrap APIs in `ivnpd` and `cmd/ivnp-reseed`, and live dedicated `netId = 105` reseed crawling.

- Added `PathMode` (`PathRelayed`, `PathDirectFirst`, `PathDirectOutbound`), `DestinationOption` modifiers (`WithHops`, `WithDirectFirst`, `WithDirectOutbound`, and `~On` variants), and auxiliary 0-hop direct circuits with relayed backup fallback.
- Added manual peer registration (`POST /peers/import`, `POST /router-info`) and signed local `RouterInfo` export (`GET /router-info`) to both `ivnpd` Control/WebUI APIs and `cmd/ivnp-reseed` (`-admin-listen`).
- Enabled live dedicated floodfill crawling (`-dedicated-crawl`) in `cmd/ivnp-reseed` sharing `-router-port` via `SharedPortMux` and defaulted `IVNPNetwork()` to `OfficialIVNPReseedURL`.

## [v0.6.0] - 2026-11-29

This release fixes SSU2 interoperability with public Java I2P and `i2pd` routers behind NAT, introduces `NetworkProfileClient` outbound-only mode, zero-hop private tunnels, persistent SSU2 `NewToken` warm starts, and cold-start/bootstrap optimizations.

- Published canonical `"SSU2"` transport styles with unpublished address-family `caps` and added 12 signed SSU2 golden wire fixtures.
- Added `NetworkProfileClient` (`0-hop out / 1-hop in`), `ConnectedUDPSocket` outbound-only SSU2 mode, `DestinationConfig.DialOnly`, and persistent `ssu2.tokens` warm reconnects.
- Parallelized NetDB loading, NAT/reseed ingestion, and exploratory tunnel provisioning; rejected legacy 528-byte `VariableTunnelBuild` transit requests while retaining 218-byte `ShortTunnelBuild` (Proposal 157).
