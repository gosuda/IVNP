# Subsystem Reference: Layers L6 to L9

Code map for L6 (`client`), L7 (`node`), L8 (root `gosuda.org/ivnp` and `veil`), and L9 (`cmd/*`, `tools/*`, `sim_*.go`).

## Layer L6: `client/`

`client/client_subsystem.go` re-exports `addressbook`, `registration`, `frontend`, and `sam`. `client/internal/registration/regi2p.go` is small and self-contained: it generates `reg.i2p` `#!sig=` authentication strings. The three service packages are below.

### `client/internal/addressbook`

| File | Key symbols | What it does |
| --- | --- | --- |
| `arena.go`, `service.go` | `Service`, `snapshot` | Implements `DestinationResolver` with a pointer-free `noscan` open-addressed snapshot stored in `atomic.Pointer[snapshot]` for lock-free, zero-alloc lookups |
| `bootstrap.go` | `defaultBootstrapHosts` | Seeds 6 built-in `.i2p` hosts (`reg.i2p`, `identiguy.i2p`, `stats.i2p`, `exit.stormycloud.i2p`, `i2p-projekt.i2p`, `zzz.i2p`) and writes `0600` `hosts.txt` if missing |
| `hosts.go` | `parseHosts`, `parseSubscriptionHosts`, `normalizeName` | Streams `name=dest` lines with bounded reads and ASCII normalization (`<= 67` chars). Local files reject malformed lines, duplicates, or `#!` mutations (`ErrMutation`); remote feeds skip bad lines and keep the first binding |
| `subscription.go` | `refresh`, `mergeRefreshState` | Fetches up to 32 feeds concurrently with `ETag` / `If-Modified-Since`, skips disk writes on all-304 refreshes, blocks cross-origin redirects, keeps last-good snapshots on failure, and ignores attempts to re-point an already-bound name |
| `store.go` | `persistedState`, `loadState`, `saveState` | Atomic `0600` `Version: 4` deduplicated store; upgrades v1-v3 files transparently on load |

### `client/internal/frontend`

| File | Key symbols | What it does |
| --- | --- | --- |
| `server.go` | `trackedListener`, `trackedConn` | Enforces loopback binding unless `AllowRemote` is set, caps concurrency, and tracks open sockets for forced teardown on `Close()` |
| `control.go` | `Control`, `ControlConfig` | Management HTTP server (`127.0.0.1:7650` in `DefaultOperating`, `7657` fallback) with constant-time SHA-256 `BearerToken` auth for `/readyz`, `/status`, `/drain`, `/destinations`, `/router-info`, and `/peers/import` |
| `http_proxy.go` | `HTTPProxy` | Loopback HTTP/CONNECT proxy (`127.0.0.1:4444`); scrubs hop-by-hop, `X-Forwarded-*`, and locale `Accept-*` headers, reduces same-origin `Referer` to path+query, routes `.i2p` directly (`MYOB/6.66 (AN/ON)`) and clearnet across round-robin `Outproxies` with 5m warmup |
| `socks5.go` | `SOCKS5Proxy` | Loopback SOCKS5 `CONNECT` (`127.0.0.1:4447`), domain addressing (`ATYP = 0x03`) only; cancels in-flight I2P dials if the client disconnects |
| `target.go`, `relay.go` | `targetAddress`, `relayConnections` | Validates 52-char `.b32.i2p` and base64 targets; wraps `internal/relay.BidirectionalContained` with panic recovery |

### `client/internal/sam`

| File | Key symbols | What it does |
| --- | --- | --- |
| `server.go`, `budget.go` | `Server`, `byteBudget` | Loopback TCP `7656` + UDP `7655`, `MaxSessions = 128`, 4 MiB per-session / 64 MiB global byte budget |
| `command.go`, `protocol.go` | `command`, `parseCommand`, `dispatch` | SAM v3.3 tokenizer (`\"` and `\\`), `HELLO VERSION` (`IVNP_PREPARE=1`), command routing |
| `private_destination.go` | `parsePrivateDestination`, `parseLeaseSetPolicy` | `TRANSIENT` or private base64 keys, SAM v3.3 offline signatures (all-zero 32B signing slot), and `i2cp.leaseSet*` options |
| `session.go` | `session`, `subsession` | Root `DestinationEndpoint` plus `PRIMARY` subsessions keyed by `(LISTEN_PROTOCOL, LISTEN_PORT)` |
| `stream.go`, `accept.go` | `handleStreamConnect`, `acceptIncomingLoop` | Two-stage FIFO `STREAM ACCEPT` matcher dropping canceled waiters immediately, plus loopback-only `STREAM FORWARD` |
| `datagram.go`, `udp.go` | `handleDatagramSend`, `udpReadLoop` | `Datagram1/2/3` and `Raw` over TCP or UDP `7655` (verifying UDP source IP matches the TCP control socket) |
| `network.go` | `Network` | External SAM v3.1-v3.3 client (`DialI2P`, `ListenI2P`, 1m `PING ivnp-keepalive`) |

## Layer L7: `node/`

- `node/internal/runtime/node.go` (`Daemon`): embeds `*controlplane.Controller`, runs ordered startup and reverse teardown across `addressBook`, `sam`, `control`, `httpProxy`, `socks5`, and `metricsServer`, routes `.i2p` addressbook fetches over `core.DialI2P`, and creates the `"default"` client destination in embedded/memory proxy mode.
- `node/embedded.go` (`EmbeddedRouter`, `NetworkSpec`): manages multiple named `*controlplane.Controller` instances and tears down all active `*DomainEndpoint` / `*MigrationCoordinator` handles before releasing controllers and wiping keys.
- `node/internal/runtime/migration_coordinator.go` (`MigrationCoordinator`, `DomainEndpoint`): owns one shared L4 `TunnelNetwork` and `DomainRouteTable` per `MigrationDomain`. A single event-driven control loop handles telemetry, route failures, prepared routes, and OS network changes (`MaxRemotes` LRU-bounded). It calls `RoutePolicy`, warms standby routes, debounces responder return-path switches with a 500ms settling guard, applies 30s soft-suppression on down networks (with emergency lift), and logs migration counters once on the target network.

## Layer L8: root package (`gosuda.org/ivnp`) and `veil/`

| File | Key symbols | What it does |
| --- | --- | --- |
| `facade.go` | `Router`, `Destination`, `Identity`, `SigningKeyType`, `CryptoKeyType`, `NewRouter`, `NewDestination` | Wraps `*node.EmbeddedRouter` and 64 MiB `packetBudget`; re-exports key enums so callers don't import `foundation`; validates `MigrationDomains` across trust boundaries |
| `config.go` | `RouterConfig`, `DestinationConfig`, `PersistenceConfig`, `DialPolicy` | Multi-network validation (`Networks[0]` default), profile-inheriting `DefaultDestinationConfig()`, P-384 `DestinationPublicLS2`-only check, per-network `<DataDir>/<netName>/router.{state,keys}` |
| `networks.go` | `NetworkConfig`, `NetworkProfile`, `I2PNetwork`, `IVNPNetwork`, `I2PRouterConfig`, `IVNPRouterConfig`, `Participation` | Functional options, `AdmitPeers`/`RejectPeers`/`ChainAdmission`, and `PortGroup` / `SocketControl` compatibility checks |
| `route_policy.go` | `MigrationDomain`, `PathCandidateSnapshot`, `RouteDecision`, `RoutePolicy` | Pluggable roaming contract and four preset policies (`Balanced`, `LowestLatency`, `PreferNetworkOrder`, `FailoverOnly`) |
| `veil/veil.go` | `SNIClassMask`, `SNISlotBitset`, `SNIProviderMask`, `AutoPinServerPolicy`, `DefaultSNIDatabase` | Separate L8 sub-facade for Veil SNI catalog and policy controls |
| `addr.go`, `errors.go` | `Addr`, `ParseAddr`, `NameResolver`, sentinel errors | `net.Addr` (`<52-char-b32>.b32.i2p:<port>`) and public error values (`ErrInvalidConfig`, `ErrIdentityInUse`, `ErrResourceLimit`, `ErrPeerDenied`, `ErrStreamReset`) |
| `stream_facade.go` | `Dialer`, `ListenConfig`, `StreamInfo`, `ConnInfo`, `mergedListener` | `DialStream`/`DialNetwork`, `ListenStream`/`ListenNetwork` (rejects single domain members), Happy Eyeballs (250ms), parallel/sequential/scheduled dialing, live `ConnInfo`, `CloseWrite()`, `Reset()` |
| `packet.go`, `packet_io.go` | `PacketConn`, `UnauthPacketConn`, `UnauthPacket` | Compile-time split between signed (`Datagram1`/`2`) and unsigned (`Raw`/`Datagram3`) sockets, zero-alloc `ReadFromAddr`/`WriteToAddr`, reusable deadline timers, ephemeral ports `49152..65535` |

## Layer L9: binaries, tools, and simulation (`cmd/`, `tools/`, `sim_*`)

- `cmd/ivnpd/`: daemon CLI (`main.go`, `signal_{unix,windows}.go`) with `-memory` mode, `IVNPD_WEBUI_TOKEN` fallback, PID file, restart supervisor, and `SIGHUP` log-level reload. The embedded SvelteKit WebUI (`webui_server.go`, `webui_api.go`, `webui_config*.go`, `webui_history.go`) computes startup SHA-256 CSP hashes, enforces Bearer, Origin, write-policy, and peer-visibility rules, keeps a 60m telemetry history ring, patches `ivnp.conf` atomically with `.bak` rollback, and streams 1s `/api/events` SSE.
- `cmd/ivnp-reseed/`: embedded floodfill crawler (`crawler.go`), token-bucket TCP prober (`prober.go`: 8.0/s burst 16, 1.5s timeout, public unicast only, max 4 targets/peer), `PeerStore` and 4-stage `SelectPeers` (`store.go`, `selector.go`), and deterministic RSA-4096 SU3 packager, HTTP server, embedded dashboard, and loopback pprof (`packager.go`, `server.go`, `dashboard.go`, `pprof.go`, `web/`) binding hardened TCP listeners with deadlines and a 16 KiB header cap.
- `tools/`: `importformatter` (canonical single-block import rewriter), `dstoverlay` (`GOROOT/src` `-overlay` generator for deterministic `synctest` replay), and `snidb-sync` (live TCP 443 TLS 1.3 and UDP 443 QUIC v1 auditor and append-only generator for `veil/sni_db_catalog.go`).
- `sim_main_test.go`, `sim_harness_test.go`, `sim_dst_test.go`, `sim_nat_dst_test.go`: deterministic multi-router and 10x10 RFC 4787 NAT matrix simulations inside `testing/synctest` bubbles over `internal/simnet`.
