# Subsystem Code Reference: Layers L6 to L9 (Client Services, Node, Root API & CLI)

This document provides a code-level structural reference for Layers **L6** (`client`), **L7** (`node`), **L8** (root package `gosuda.org/ivnp`), and **L9** (`cmd/ivnpd`, `cmd/ivnp-reseed`, `architecture`, `tests/e2e`, `tests/integration`, `tools/*`, and `sim_*.go`).

---

## 1. Layer L6: Client Services (`client/`)

`client/client_subsystem.go` re-exports four internal service packages:

### 1.1 `client/internal/addressbook`

| File | Primary Types & Functions | Code Mechanics & Invariants |
| :--- | :--- | :--- |
| `arena.go`, `service.go` | `Service`, `Config`, `snapshot`, `destStore`, `remoteState` | Implements `destination.DestinationResolver`; stores a pointer-free `noscan` open-addressed `snapshot` over contiguous `nameArena` and deduplicated `destArena` strings in `atomic.Pointer[snapshot]` so `.i2p` and `.b32.i2p` `ResolveDestination` hits are lock-free and zero-allocation |
| `bootstrap.go` | `defaultBootstrapHosts`, `ensureBootstrapHostsFile` | Seeds 6 built-in `.i2p` hosts (`reg.i2p`, `identiguy.i2p`, `stats.i2p`, `exit.stormycloud.i2p`, `i2p-projekt.i2p`, `zzz.i2p`) and writes initial `0600` `hosts.txt` if missing |
| `hosts.go` | `parseHosts`, `parseSubscriptionHosts`, `normalizeName`, `canonicalDestination` | Streams `name=dest` lines through `bufio.Scanner` with `byteLimitReader`, strips `#` comments, normalizes `.i2p` / `.i2p.alt` labels (`<= 67` chars) with zero-alloc ASCII fast paths, and verifies canonical base32/base64 destinations using a reusable `destValidator`. `parseHosts` (local files) rejects the whole file on a malformed line, a duplicate name, or a `#!` mutation command (`ErrMutation`); `parseSubscriptionHosts` (remote feeds) skips such lines and keeps the first entry for a duplicated name |
| `subscription.go` | `refresh`, `mergeRefreshState`, `subscriptionURL` | Fetches up to 32 remote subscriptions concurrently via `parallelism.Workers`, sends conditional `ETag` / `If-Modified-Since` headers, short-circuits merge/save/publish when zero feeds changed (HTTP `304`), and blocks cross-origin redirects (`sameSubscriptionOrigin`). A subscription that fails to fetch keeps its last good snapshot while the remaining feeds merge and publish, then schedules an early retry after `RetryInterval`. First-seen subscription ownership is retained for as long as the binding subscription stays configured; later feed entries that re-point a bound name are ignored and logged at `WARN` |
| `store.go` | `persistedState`, `loadState`, `saveState` | Persists deduplicated `Version: 4` state (unique `Destinations` table, `OwnerURLs`, and integer-indexed `Entries`, `Owners`, and per-subscription `Sources`) via `state.FilesystemStoreWriteAtomic` (`0600`) and re-sanitizes all entries on load. Version 1, 2, and 3 files load transparently and upgrade to v4 |

### 1.2 `client/internal/frontend`

| File | Primary Types & Functions | Code Mechanics & Invariants |
| :--- | :--- | :--- |
| `server.go` | `server`, `trackedListener`, `trackedConn` | Enforces loopback binding unless `AllowRemote` is set; bounds concurrent connections with `sem chan struct{}` and tracks active sockets for forced teardown on `Close()` |
| `control.go` | `Control`, `ControlConfig` | Loopback management HTTP server (`127.0.0.1:7650` in `DefaultOperating`, `127.0.0.1:7657` standalone fallback); requires constant-time SHA-256 `BearerToken` auth; serves `GET /readyz`, `GET /status`, `POST /drain`, `GET /destinations`, `GET/POST /router-info`, and `POST /peers/import` |
| `http_proxy.go` | `HTTPProxy`, `HTTPProxyConfig` | Loopback HTTP/CONNECT proxy (`127.0.0.1:4444`); strips hop-by-hop, `X-Forwarded-*`, and locale-revealing `Accept-*` headers, and forwards a `Referer` only as the path and query of a same-origin URL (`scrubIdentifyingHeaders`); routes `.i2p` hosts directly (`User-Agent: MYOB/6.66 (AN/ON)`) and clearnet hosts across round-robin `Outproxies` with 5-minute `warmOutproxyLoop` |
| `socks5.go` | `SOCKS5Proxy`, `SOCKS5Config` | Loopback SOCKS5 `CONNECT` proxy (`127.0.0.1:4447`); requires `ATYP = 0x03` (domain name); runs a background `reader.Peek(1)` goroutine during `DialI2P` to cancel aborted client dials |
| `target.go`, `relay.go` | `targetAddress`, `relayConnections` | Validates 52-char `.b32.i2p` and base64 targets; wraps `internal/relay.BidirectionalContained` with `BoundaryClientConnection` panic recovery |

### 1.3 `client/internal/sam`

| File | Primary Types & Functions | Code Mechanics & Invariants |
| :--- | :--- | :--- |
| `server.go`, `budget.go` | `Server`, `ServerConfig`, `byteBudget` | Manages TCP listener (`127.0.0.1:7656`), UDP socket (`127.0.0.1:7655`), session registry (`MaxSessions = 128`), and two-level `byteBudget` (`4 MiB` per session, `64 MiB` server-wide) |
| `command.go`, `protocol.go` | `command`, `parseCommand`, `dispatch` | Tokenizes SAM v3.3 lines (with `\"` and `\\` escapes), negotiates `HELLO VERSION` (`IVNP_PREPARE=1`), and dispatches `PING`, `DEST GENERATE`, `NAMING LOOKUP`, `SESSION`, `STREAM`, `DATAGRAM`, and `RAW` commands |
| `private_destination.go` | `parsePrivateDestination`, `parseLeaseSetPolicy` | Parses `TRANSIENT` or private base64 keys, SAM v3.3 offline signatures (when the 32B signing key slot is all zeros), and `i2cp.leaseSet*` options (`leaseSetType`, `leaseSetEncType`, `leaseSetAuthType`, `dh`/`psk` client keys) |
| `session.go` | `session`, `subsession` | Owns root `DestinationEndpoint` and demultiplexes `PRIMARY` subsessions (`SESSION ADD` / `SESSION REMOVE`) by `(LISTEN_PROTOCOL, LISTEN_PORT)` |
| `stream.go`, `accept.go` | `handleStreamConnect`, `acceptIncomingLoop`, `acceptLoop` | Two-stage FIFO `STREAM ACCEPT` matcher that immediately evicts canceled client sockets (`removeAcceptWaiter`), plus loopback-only `STREAM FORWARD` |
| `datagram.go`, `udp.go` | `handleDatagramSend`, `receiveLoop`, `udpReadLoop` | Marshals and verifies `Datagram1`, `Datagram2`, `Datagram3`, and `Raw` packets over TCP or UDP port `7655` (enforcing `sameSourceIP` between UDP sender and TCP control socket) |
| `network.go` | `Network` | External SAM v3.1-v3.3 client implementing `DialI2P` and `ListenI2P` with 1-minute `PING ivnp-keepalive` |

---

## 2. Layer L7: Node Lifecycle (`node/`)

- **`node/internal/runtime/node.go` (`Daemon`)**:
  - Embeds `*controlplane.Controller` and owns the ordered slice `services []nodeService` (`addressBook`, `sam`, `control`, `httpProxy`, `socks5`) plus `metricsServer`, exposing bound listener state via `ServiceListeners()`.
  - `newAddressBookTransport`: Custom `http.RoundTripper` that routes `.i2p` subscription URLs over `core.DialI2P` (after resolving the host via `AddressBook`) and clearnet `https://` URLs over `net.Dialer`.
  - `startProxyDestination`: When running in embedded/in-memory mode with `HTTPProxy` or `SOCKS5` enabled, automatically provisions the `"default"` client destination so proxy listeners can dial immediately.
- **`node/embedded.go` (`EmbeddedRouter`, `NetworkSpec`)**:
  - Hosts multiple isolated `*controlplane.Controller` instances keyed by network name (`contexts map[string]*controlplane.Controller`) and tracks active `*DomainEndpoint` / `*MigrationCoordinator` instances (`NewDestinationDomainAsync`) so `EmbeddedRouter.Close()` drains all domain coordinators before releasing controllers and wiping keys.
  - Exposes `NewDestinationOn(ctx, network, spec)`, `NewDestinationAsyncOn(ctx, network, spec)`, `NewDestinationDomainAsync(ctx, domainName, networks, specs, policy)`, `ListenAddrs(network)`, `UpdateAdvertisedAddrs(ctx, network, addrs)`, and `NotifyNetworkChange(ctx, kind, networks, resetConnections)`.
- **`node/internal/runtime/migration_coordinator.go` (`MigrationCoordinator`, `DomainEndpoint`)**:
  - Owns one shared L4 `TunnelNetwork` and one L4 `DomainRouteTable` across a `MigrationDomain`'s attached member networks.
  - Runs a single event-driven control loop fed by bounded non-blocking telemetry, route-failure, route-prepared, handshake-established, and OS network-change channels (`MaxRemotes` LRU-bounded), invoking the pluggable `RoutePolicy`, warming standby member routes, executing debounced responder return-path switches (with a `500ms` post-migration settling guard preventing ping-pong), enforcing `30s` bounded down-network soft-suppression with emergency lift, and recording migration counters once on the target network's registry.

---

## 3. Layer L8: Root Module Facade (`gosuda.org/ivnp` & `gosuda.org/ivnp/veil`)

Root package files reside at the repository root alongside the optional `veil/` sub-facade:

| File | Primary Types & Functions | Code Mechanics & Invariants |
| :--- | :--- | :--- |
| `facade.go` | `Router`, `Destination`, `Identity`, `SigningKeyType`, `CryptoKeyType`, `GenerateIdentity`, `GenerateEncryptedIdentity`, `GenerateP384Identity`, `GenerateIdentityWithSigningType`, `ImportIdentity`, `ExportIdentity`, `NewRouter`, `NewDestination`, `Metrics`, `ListenAddrs`, `UpdateAdvertisedAddrs`, `NotifyNetworkChange` | `Router` wraps `*node.EmbeddedRouter` and shared `packetBudget` (`64 MiB`). Re-exports signing (`SigningECDSASHA384P384`, `SigningEdDSASHA512Ed25519`, `SigningRedDSASHA512Ed25519`) and encryption (`CryptoX25519`, `CryptoMLKEM768X25519`, `CryptoMLKEM1024X25519`) key types so callers never need to import `foundation`. `NewRouter` and `NewDestination` accept variadic `RouterOption` and `DestinationOption` modifiers; `NewDestination` generates one shared `foundation.LocalDestination`, validates `MigrationDomains` fail-closed across trust boundaries, and wires `DomainEndpoint`s alongside standalone network endpoints |
| `config.go` | `RouterConfig`, `RouterOption`, `DestinationConfig`, `DestinationOption`, `PersistenceConfig` (`PersistenceLockMode`), `DialPolicy` | Validates multi-network `RouterConfig.Networks` (defaulting unqualified operations to `Networks[0]`); provides `WithAllNetworks`, `WithNetwork`, `WithPersistence`, `WithLogger`, `WithLimits`, `WithResolver`, `WithDefaultNetwork`, `WithSharedPorts`, profile-inheriting `DefaultDestinationConfig()`, composable `WithTunnelsOn`, `WithDialSchedule`, `WithMigrationDomain`, `WithRoutePolicy`, `WithCryptoTypes`, and explicit tunnel presets; enforces P-384 `DestinationPublicLS2`-only policy fail-closed; isolates state files under `<DataDir>/<netName>/router.{state,keys}` |
| `networks.go` | `NetworkConfig`, `NetworkProfile`, `PeerAddressPolicy`, `PolicyOverride`, `PortGroup`, `SocketControlFunc`, `TransportKind`, `TransportAddr`, `DialLeg`, `DialAdvanceMode`, `NetworkChangeKind`, `NetworkChangeEvent`, `I2PNetwork`, `IVNPNetwork`, `I2PRouterConfig`, `IVNPRouterConfig`, `NewRouterConfig`, `NewNetwork`, `NewDedicatedNetwork`, `NewDirectNetwork`, `NewClientNetwork`, `Participation`, `PeerAdmissionFunc` | Functional options (`WithNetworkProfile`, `WithPeerAddressPolicy`, `WithAllowVeil`/`WithDisallowVeil`, `WithListen`/`WithListenTCP`/`WithListenUDP`, `WithAdvertise`/`WithAdvertiseTCP`/`WithAdvertiseUDP`, `WithSharedPort`, `WithPortGroup`, `WithSocketControl`, `WithDisableVTLS`/`WithDisableVQUIC`, `WithDefaultBandwidth`, `WithAllowZeroHop`/`WithDisallowZeroHop`, `WithAutoNAT`, `WithPeerSeeds`, `WithReseedURLs`, `WithTrustedReseedCerts`, `WithNetDBConfig`, `WithTunnelTiming`, `WithIPRestriction`, `WithPeerAdmission`, `WithParticipation`) and admission combinators (`AdmitPeers`, `RejectPeers`, `ChainAdmission`); validates `PortGroup` and `SocketControl` pointer-identity compatibility fail-closed |
| `route_policy.go` | `MigrationDomain`, `PathCandidateSnapshot`, `RouteDecision`, `KeepCurrentRoute`, `MigrateTo`, `RoutePolicy`, `RoutePolicyFunc`, `BalancedRoutePolicyConfig`, `DefaultBalancedRoutePolicyConfig`, `BalancedRoutePolicy`, `LowestLatencyRoutePolicy`, `PreferNetworkOrderRoutePolicy`, `FailoverOnlyRoutePolicy` | Defines the pluggable route-selection contract, opaque `RouteDecision`, and four validated built-in roaming policy presets |
| `veil/veil.go` | `SNIClassMask`, `SNISlotBitset`, `SNIProviderMask`, `AutoPinServerPolicy`, `DefaultSNIDatabase` | Dedicated L8 sub-facade exposing Veil (`VTLS`/`VQUIC`) SNI catalog and policy tuning without crowding root `gosuda.org/ivnp` |
| `addr.go`, `errors.go` | `Addr`, `ParseAddr`, `NameResolver` | Implements `net.Addr` (`"<52-char-b32>.b32.i2p:<port>"`) and defines sentinel errors (`ErrInvalidConfig`, `ErrIdentityInUse`, `ErrResourceLimit`, `ErrPeerDenied`, `ErrStreamReset`) |
| `stream_facade.go` | `Dialer`, `ListenConfig`, `StreamInfo`, `ConnInfo`, `ParseDestinationPublicKey`, `ParseDestinationSigningKey`, `streamConn`, `mergedListener` | Implements `DialStream`/`DialNetwork`, `ListenStream`/`ListenNetwork` (fail-closed on single domain members), `DialHappyEyeballs` (`250ms` leg stagger), `DialParallel`, `DialSequential`, declarative `DialLeg` schedules (`DialAdvanceFastFail`, single-`tunnelConn` domain `MultiLegPlan`), live `ConnInfo(conn)` (with `Network`, `Path`, `Migrations`, `RemoteSigningKey()`, `RemoteSigningPublicKey()`), `CloseWrite()`, abortive `Reset()`, and multi-network `mergedListener` |
| `packet.go`, `packet_io.go` | `PacketConn`, `UnauthPacketConn`, `UnauthPacket`, `packetSocket` | Segregates authenticated (`Datagram1`, `Datagram2`) and unauthenticated (`Raw`, `Datagram3`) sockets via `packetSourceClass`; exposes zero-allocation `ReadFromAddr` / `WriteToAddr` alongside `net.PacketConn`; uses reusable socket-owned deadline timers and lock-free `packetByteBudget`; allocates ephemeral ports in `49152..65535` |

---

## 4. Layer L9: CLI Binaries, Tooling & Simulation (`cmd/`, `tools/`, `sim_*`)

### 4.1 `cmd/ivnpd` (Standalone Daemon & WebUI)
- **`main.go`, `signal_unix.go`, `signal_windows.go`**: Parses CLI flags (`-config`, `-memory`, `-webui`, `-webui-listen`, `-webui-auth`, `-webui-token`, `-webui-allowed-hosts`, `-webui-remote-write`, `-webui-show-peers`, `-http-proxy`, `-socks5`, `-data-dir`, `-log-level`, `-log-format`, `-test-config`, `-pidfile`, `-graceful-shutdown`, `-healthcheck`, `-version`), falls back to `IVNPD_WEBUI_TOKEN` when `-webui-token` is empty (on every WebUI bind address, loopback included), manages PID files, runs the in-process node restart supervisor, and reloads `log.level` on `SIGHUP`.
- **`webui_server.go`, `webui_api.go`, `webui_config.go`, `webui_config_schema.go`, `webui_history.go`**: Serves the embedded SvelteKit app (`cmd/ivnpd/webui/build`), computes startup SHA-256 CSP hashes for inline scripts (`inlineScriptCSPHashes`), enforces constant-time Bearer token, same-origin, write-policy, and peer-visibility checks, and implements `/api/status`, `/api/metrics`, `/api/history`, `/api/tunnels`, `/api/netdb`, `/api/peers`, `/api/destinations`, `/api/config` (`GET`, `PATCH`), `/api/config/rollback`, `/api/actions/{reseed,tunnel-probe,restart,log}`, and 1-second `/api/events` SSE streaming.

### 4.2 `cmd/ivnp-reseed` (Autonomous Indexer & SU3 Server)
- **`crawler.go`**: Runs an embedded floodfill `node.Subsystem`, harvests verified `RouterInfo`s every `4s`, records tunnel participation, and executes deficit-weighted prefix-tree exploration (`TreeExplore`).
- **`prober.go`**: Token-bucket rate-limited (`8.0/s`, burst `16`) TCP reachability prober (`1500ms` timeout, exponential failure backoff up to `2h`). Only a completed TCP connection to an advertised address marks a peer reachable; SSU2-only peers are never probed and stay unchecked. Only public global unicast addresses are dialed (never private, loopback, link-local, CGNAT, ULA, multicast, or reserved ranges), with at most `4` distinct targets per peer per probe.
- **`store.go` & `selector.go`**: `PeerStore` (`MaxStorePeers = 2500`, persisted to `peers.gob`) with an incremental `bySubnet16` (`/16` IPv4) contention index in which probe-verified peers outrank unchecked ones and capacity eviction never removes a probe-verified peer, plus 4-stage `SelectPeers` (relaxation gate -> subnet filter -> $O(K \cdot N)$ Max-Min XOR `farthestPointSample` -> 256-bucket stratification).
- **`packager.go`, `server.go`, `dashboard.go` & `web/`**: Derives deterministic RSA-4096 keys via a versioned seed KDF (legacy `HKDF-SHA512` by default, or `argon2id-v2` salted with the signer ID) and `filippo.io/keygen.RSA`, builds signed SU3 archives on each epoch, and serves `/i2pseeds.su3`, `/net/<id>/i2pseeds.su3`, `/reseed-rsa.crt`, `/stats` (including `dedicated_networks` and `/stats?netid=<id>`), `/health`, and the embedded multi-network HTML dashboard (`dashboard.go`, `web/{index.html,styles.css,app.js}`) from listeners with read, write, and idle deadlines and a `16 KiB` header limit (`newPublicHTTPServer`).

### 4.3 `tools/` & Root Simulation Suite (`sim_*.go`)
- **`tools/importformatter/main.go`**: AST rewriter consolidating all imports into a single canonical `import (...)` block per file.
- **`tools/dstoverlay/main.go`**: Generates a Go compiler `-overlay` JSON patching `GOROOT/src` (`runtime/sema.go`, `runtime/select.go`, `runtime/time.go`, `runtime/synctest.go`, `runtime/mgcscavenge.go`, `internal/sync/mutex.go`, `sync/rwmutex.go`, `runtime/rand.go`, `runtime/proc.go`, `crypto/internal/randutil/randutil.go`, and `sync/dst_marker.go`) so contended mutex locks, fake timers, semaphore treaps, and `select` shuffles behave deterministically inside `testing/synctest` bubbles.
- **`tools/snidb-sync/` (`main.go`, `probe.go`, `reconcile.go`, `codegen.go`)**: Audits `dataplane/internal/transport/veil/sni_db_catalog.go` against live TCP 443 TLS 1.3 (`X25519MLKEM768`) and UDP 443 RFC 9001 QUIC v1 Initial endpoints, verifies bidirectional TCP and QUIC cross-SNI parity for every multi-host cohort, guards against mixed-ECMP PQ flapping, and writes formatted append-only catalog updates (`-check`, `-write`, `-candidates`, `-bump-version`, `-allow-quic-promotion`).
- **`sim_main_test.go`, `sim_harness_test.go`, `sim_dst_test.go`**: Boots 2-node, 9-node, and 16-node `ivnp.Router` meshes over `internal/simnet` virtual links, testing end-to-end streaming, `Datagram2`, Gilbert-Elliott burst loss, duplicate/tampered UDP packets, asymmetric blackholes, and abrupt transit router crashes.
