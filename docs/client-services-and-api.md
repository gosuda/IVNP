# Client Services, Public API & Simulation

This document covers Layers L6 through L9 of IVNP: the root embedded Go library (`gosuda.org/ivnp`), node lifecycle (`node`), client protocols (`client`: SAM v3.3, HTTP/HTTPS-CONNECT proxy, SOCKS5 proxy, AddressBook, and Control API), the `ivnpd` daemon and WebUI, and the deterministic simulation testing (`DST`) harness.

---

## 1. Root Embedded Go API (`gosuda.org/ivnp`, L8)

### 1.1 Ownership Hierarchy: `Router` vs. `Destination` (`facade.go`)

`gosuda.org/ivnp` separates router infrastructure from application identities:

- **`ivnp.Router`**: Created via `NewRouter(ctx, cfg, opts...)` using `NewRouterConfig(primary, extra...)` or the symmetric official presets `I2PRouterConfig(opts...)` and `IVNPRouterConfig(opts...)`. `RouterOption` modifiers (`WithAllNetworks`, `WithNetwork`, `WithPersistence`, `WithPersistenceConfig`, `WithLogger`, `WithLimits`, `WithResolver`, `WithDefaultNetwork`, `WithSharedPorts`) apply through `I2PRouterConfig`, `IVNPRouterConfig`, `(RouterConfig).With(opts...)`, or `NewRouter`. When `DefaultNetwork` is omitted, unqualified operations select `Networks[0]`. `Router` owns local NTCP2/SSU2/VTLS/VQUIC sockets, NetDB state, exploratory tunnel pools, and a shared packet memory budget (`Limits.PacketQueueBytes`, default `64 MiB`). `NewRouter` starts local workers immediately and exposes `WaitReady`, `WaitReadyNetwork(ctx, name)`, `WaitReadyAll(ctx)`, `Drain(ctx)`, `ListenAddrs(name)`, `UpdateAdvertisedAddrs(ctx, name, addrs)`, `NotifyNetworkChange(ctx, ev)`, `ExportLocalRouterInfo(name)`, `ImportRouterInfo(ctx, name, raw)`, and `Metrics(name)` directly on `Router`.
- **`ivnp.Destination`**: Created via `router.NewDestination(ctx, destCfg, opts...)`. Owns a private `Identity` (`type Identity = foundation.LocalDestination`, generated via Proposal 144 zero-ElGamal-math `GenerateIdentity`, `GenerateEncryptedIdentity`, `GenerateP384Identity`, `GenerateIdentityWithSigningType`, `ImportIdentity`, and `ExportIdentity`, cloned and wiped on `Close()`), dedicated inbound and outbound client tunnel pools, a private `RequestManager` for tunneled `LeaseSet` lookups, a `GarlicRatchetManager`, and all child `net.Conn`, `net.Listener`, and packet sockets. ECDSA P-384 (`SigningECDSASHA384P384`, SigType 2) identities are supported for public `LeaseSet2` destinations (`DestinationPublicLS2`); `EncryptedLeaseSet2` and `RemoteAccess` blinding require Ed25519 or Red25519 per Proposal 123.
  - **Network & Profile Inheritance**: Leaving `DestinationConfig.Networks` empty inherits every network configured on the `Router` in preference order (`DefaultNetwork` first); pass `WithNetworks(...)` to bind a subset. Leaving `DestinationConfig.Tunnels` zero-valued (the default of `DefaultDestinationConfig()`) inherits each bound network's `NetworkProfile` tunnel defaults automatically, with per-network overrides via `DestinationConfig.NetworkTunnels`.
  - **Readiness Modes (`DestinationConfig.ReadyMode`)**: `ReadyAnyNetwork` (zero-value default) returns as soon as at least one bound network reaches tunnel and LeaseSet readiness while remaining bound networks converge in the background (matching blocking semantics for single-network destinations); `ReadyBlocking` waits for every bound network; `ReadyAsync` returns immediately after registering endpoints so subsequent dials wait within their own context deadline.
  - **Local-Only Destinations (`DestinationConfig.DialOnly`)**: Signs and stores the `LeaseSet2` exclusively in the local NetDB without publishing to remote floodfills. Outbound ECIES `NewSession` / `SYN` garlic cloves still bundle the local `LeaseSet2` so peers can reply.

### 1.2 Multi-Network Contexts, Private Presets & Peer Admission (`networks.go`, `config.go`)

`RouterConfig.Networks` allows a single `Router` to run isolated I2P protocol contexts side by side (for example, the public `netId = 2` network alongside a private `netId = 42` overlay):

| `Participation` Mode | Router Capabilities | `MaxTransitTunnels` / Bandwidth | Floodfill | RouterInfo Publish | Intended Deployment |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ParticipationClient` | `KHU` | `0` / `0` | `false` | Local only (`DisableRouterInfoPublish`) | Outbound-only end-user client apps |
| `ParticipationOnDemand` | `KHU` | `0` / `0` | `false` | Published to floodfills | Client-only embedded processes (default for `IVNPNetwork`) |
| `ParticipationLight` | `M` (`128 KiB/s` default) | `8` / `128 KiB/s` (via `TransitLimits`) | `false` | Published to floodfills | Light opt-in transit contributors |
| `ParticipationWarm` | `NOP` | `2048` (configurable) | `false` | Published to floodfills | Long-running transit routers (default for `I2PNetwork`) |
| `ParticipationContributor` | `NOPf` | `2048` (configurable) | `true` | Published to floodfills | Floodfill and transit routers (default for `NewDedicatedNetwork` / `NewDirectNetwork`) |

| Network Profile Preset | Constructor (`networks.go`) | Destination Preset (`config.go`) | Default Hops / Count | Transport & Keepalive | Subnet Quota & IP Diversity | NetDB Readiness / Publication `K` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `NetworkProfilePublic` (`"public"`) | `NewNetwork(name, id, opts...)` / `I2PNetwork(opts...)` | `DefaultDestinationConfig()` (inherits profile) | `2` exploratory, `3` client (`2+0` tunnels; `0-hop` blocked unless `WithAllowZeroHop`) | Listen NTCP2+SSU2 (`256` sessions) | `/16` K-bucket quota `2`; `IPRestriction = 2` | `MinRouters = 50`, `RouterInfoK = 5`, `LeaseSetK = 4` |
| `NetworkProfileDedicated` (`"dedicated"`) | `NewDedicatedNetwork(name, id, opts...)` | `DedicatedDestinationConfig()` | `1` exploratory, `1` client (`2+0` tunnels) | Listen NTCP2+SSU2 (`256` sessions) | `/16` K-bucket quota `16`; `IPRestriction = 2` | `MinRouters = 2`, `RouterInfoK = 2`, `LeaseSetK = 2` |
| `NetworkProfileDirect` (`"direct"`) | `NewDirectNetwork(name, id, opts...)` | `DirectDestinationConfig()` | `0-hop` exploratory, `0-hop` client (`1+1` tunnels) | Listen NTCP2+SSU2 (`256` sessions) | Subnet quota disabled; `IPRestriction = 0` | `MinRouters = 1`, `RouterInfoK = 1`, `LeaseSetK = 1` |
| `NetworkProfileClient` (`"client"`) | `NewClientNetwork(name, id, opts...)` | `ClientDestinationConfig()` | Asymmetric `0-hop out / 1-hop in` (`1+1` tunnels) | Outbound-only NTCP2 (`45s` keepalive) + Connected-UDP SSU2 (`22s` keepalive), `16` sessions, zero wildcard listeners | Subnet quota disabled; `IPRestriction = 0` | `MinRouters = 1`, `RouterInfoK = 1`, `LeaseSetK = 1`, no RI floodfill publish |

Per-network behavior can be customized via `WithNetworkProfile`, `WithPeerAddressPolicy(PeerAddressPolicy)`, `WithAllowVeil()`, `WithDisallowVeil()`, `WithListen`, `WithListenTCP`, `WithListenUDP`, `WithAdvertise`, `WithAdvertiseTCP`, `WithAdvertiseUDP`, `WithSharedPort`, `WithPortGroup(group)`, `WithSocketControl(fn)`, `WithAutoNAT`, `WithOutboundOnly`, `WithVTLS`, `WithVQUIC`, `WithDisableVTLS`, `WithDisableVQUIC`, `WithDisableNTCP2`, `WithDisableSSU2`, `WithDefaultBandwidth(BandwidthLimit)`, `WithPeerSeeds`, `WithReseedURLs(urls...)`, `WithPriorityReseedURLs(urls...)`, `WithDisableReseed()`, `WithTrustedReseedCerts`, `WithNetDBConfig(NetDBConfig)`, `WithBucketSubnetQuota(quota)`, `WithTunnelTiming(maintenanceInterval, probeTimeout, failureThreshold)`, `WithIPRestriction(mode)`, `WithAllowZeroHop()`, `WithDisallowZeroHop()`, `WithExploratoryPool`, `WithParticipation`, `WithTransitLimits(TransitLimits)`, and `WithPeerAdmission(fn)` (using `AdmitPeers(hashes...)`, `RejectPeers(hashes...)`, and `ChainAdmission(checks...)`). All four profile-defaulted safety guards (`PeerAddressPolicy`, `VeilPolicy`, `TunnelPolicy.ZeroHop`, and `Bandwidth`) are bidirectionally configurable on any network. When `WithSharedPort()` (or `RouterConfig.SharedPorts`) is enabled, bind and advertised addresses synchronize across TCP (`NTCP2`/`VTLS`) and UDP (`SSU2`/`VQUIC`) pairs regardless of option order; `WithPortGroup(group)` shares one TCP/UDP port across a named subset of networks (mutually exclusive with `WithSharedPorts()`). `WithSocketControl(fn)` (`SocketControlFunc`) injects OS-level socket control hooks (such as Android `Network.bindSocket(fd)` or `SO_BINDTODEVICE`) into TCP listeners/dialers, UDP listeners, outbound-only connected UDP sockets, and default reseed HTTP clients; distinct callbacks sharing a port group or identical non-zero bind address fail closed with `ErrInvalidConfig`. `Router.ListenAddrs(name)` returns resolved `[]TransportAddr` (`TransportKind`: `TransportNTCP2`, `TransportSSU2`, `TransportVTLS`, `TransportVQUIC`), `Router.UpdateAdvertisedAddrs(ctx, name, addrs)` atomically re-signs and republishes the local `RouterInfo` while preserving active SSU2 introducers, and `Router.NotifyNetworkChange(ctx, NetworkChangeEvent)` reacts immediately to OS interface transitions (`NetworkChangeUp`, `NetworkChangeDown`, `NetworkChangeTopology`) by resetting stale transport sessions/prepared routes (when `ResetConnections: true`), forcing relayed tunnel replacement, and triggering immediate domain re-evaluation. Advanced Veil SNI database, class masks, slot bitsets, and fallback policy types live in `gosuda.org/ivnp/veil`. Per-destination overrides can also set `DestinationConfig.Bandwidth` (`*BandwidthLimit`). Dedicated, direct, and client networks default to unlimited destination bandwidth while public I2P (`netId = 2`) retains the `1 MiB/s` (`2 MiB` burst) default.

For E2E `LeaseSet2` encryption defaults, `IVNPNetwork`, `NewDedicatedNetwork`, `NewDirectNetwork`, and `NewClientNetwork` (as well as `WithNetworkProfile` for `dedicated`, `direct`, or `client`) default to post-quantum-only `{CryptoMLKEM1024X25519 (7), CryptoMLKEM768X25519 (6)}`, while `I2PNetwork` and `NewNetwork` (`NetworkProfilePublic`) keep `{6, 4}` for public I2P interoperability. Use `WithLeaseSetEncTypes(types...)` to override the network-wide default (for example, `WithLeaseSetEncTypes(CryptoMLKEM768X25519, CryptoX25519)` for legacy `i2pd` interoperability) or `WithCryptoTypes(types...)` per destination.

For the official IVNP dual-homed deployment, `IVNPNetwork(opts...)` builds the `netId = 105` (`"ivnp_net"`) context with `PeerAddressPolicyPublicOnly` (overrideable with `WithPeerAddressPolicy(PeerAddressPolicyAny)` for loopback or private testbeds), `VQUIC + VTLS + NTCP2 + SSU2`, deterministic SNI class auto-pinning, `SharePort: true`, client-safe `ParticipationOnDemand` (relays opt into `WithParticipation(ParticipationContributor)`), and the official reseed URL (`OfficialIVNPReseedURL = "https://hotseed.gosuda.org/i2pseeds.su3?netid=105"`, clearable via `WithDisableReseed()` or `WithReseedURLs()`). `IVNPRouterConfig(opts...)` composes `IVNPNetwork()` (`105`) and `I2PNetwork(WithParticipation(ParticipationOnDemand))` (`2`) over one shared TCP port and one shared UDP port (`WithSharedPorts()`); customize both contexts uniformly via `WithAllNetworks(...)` or individually via `WithNetwork(name, ...)`. Pairing it with `DefaultDestinationConfig(opts...)` automatically inherits both router networks (`["ivnp_net", "i2p"]`) and their respective tunnel profiles (`1-hop` on `"ivnp_net"`, `3-hop` on `"i2p"`), so `dest.DialStream(ctx, addr)` runs Happy Eyeballs (`"ivnp_net"` first, `"i2p"` hedged after `250ms`) while `dest.ListenStream(ctx, ":8080")` accepts from both overlays.

#### Destination Options and Per-Destination Path Policy (`config.go`, `interfaces/destination`)

`DefaultDestinationConfig` (which inherits router networks and per-network profile tunnel pools) and explicit tunnel-shape presets (`DedicatedDestinationConfig`, `DirectDestinationConfig`, and `ClientDestinationConfig`) all accept variadic `DestinationOption` modifiers, and `(DestinationConfig).With(opts...)` derives an updated copy without mutating the original `NetworkTunnels` map:

| Option | Effect |
| :--- | :--- |
| `WithIdentity(id)` / `WithReadyMode(mode)` | Sets a persistent `*Identity` and readiness wait mode (`ReadyAnyNetwork`, `ReadyBlocking`, or `ReadyAsync`) |
| `WithHops(in, out)` / `WithHopsOn(net, in, out)` | Sets inbound and outbound hop counts (`0` selects `ZeroHop: true`, `1..7` selects relayed hops); unspecified counts and `RenewBefore` inherit the bound network's profile defaults |
| `WithPathPolicy(p)` / `WithPathPolicyOn(net, p)` | Sets `TunnelPoolConfig.Path` (`PathMode`, `FallbackDelay`, `FailureTTL`) |
| `WithDirectFirst(delay...)` / `WithDirectFirstOn(net, delay...)` | Sets `PathDirectFirst`: maintains an auxiliary local 0-hop circuit pair alongside relayed backups, publishes `Lease[0] = local router hash` ahead of `Lease[1..] = relayed gateways` in standard `LeaseSet2`, and races 0-hop direct against relayed fallback after `FallbackDelay` (default `250ms`) |
| `WithDirectOutbound(delay...)` / `WithDirectOutboundOn(net, delay...)` | Sets `PathDirectOutbound`: publishes only relayed inbound leases in local `LeaseSet2` while attempting a 0-hop direct outbound path with Happy Eyeballs fallback when dialing peers that publish a reachable direct lease |
| `WithNetworks`, `WithTunnels`, `WithTunnelsOn`, `WithBandwidthLimit`, `WithDialPolicy`, `WithDialSchedule`, `WithMigrationDomain`, `WithRoutePolicy`, `WithDialOnly`, `WithCryptoTypes`, `WithEncryptedLeaseSetDH`, `WithEncryptedLeaseSetPSK` | Declarative setters for bound networks, tunnel pools (field-by-field composable with `WithHopsOn` and `WithPathPolicyOn`), bandwidth shaping, dial orchestration and schedules (`DialLeg`, `DialAdvanceFastFail`), live cross-network roaming domains (`MigrationDomain`) and pluggable `RoutePolicy`, local-only `DialOnly`, ordered E2E `LeaseSet2` and outbound encryption preferences (`CryptoMLKEM1024X25519`, `CryptoMLKEM768X25519`, `CryptoX25519`), and DH/PSK `EncryptedLeaseSet2` authorization |

Path-policy validation applies uniformly without public-network special cases: any network whose router disallows 0-hop (default on `NetworkProfilePublic`/`netId = 2`, or explicitly enforced via `WithDisallowZeroHop()`) rejects `PathDirectFirst` and `PathDirectOutbound` at `NewDestination`, and both modes require relayed inbound fallback (`Inbound.ZeroHop == false`). Inspect established stream metadata via `ivnp.ConnInfo(conn)` (`StreamInfo{Network, Path, Migrations, LocalAddr, RemoteAddr, RemoteDestination}`), where `Network`, `Path`, and `Migrations` reflect live roaming state, and extract a peer's verified signing public key directly via `info.RemoteSigningPublicKey()` or `ivnp.ParseDestinationSigningKey(raw)` (returning `ed25519.PublicKey` or `*ecdsa.PublicKey`; legacy Ed25519-only helpers `info.RemoteSigningKey()` and `ivnp.ParseDestinationPublicKey(raw)` remain available) without importing `foundation`. See [Private Networks, Presets & Parameter Tuning Guide](private-networks-and-presets.md) for the complete raw parameter matrix and deployment recipes.

### 1.3 Stream Dialing, Dial Schedules, Live Roaming & Merged Listeners (`stream_facade.go`, `route_policy.go`)

When a `Destination` is bound to multiple networks (`DestinationConfig.Networks`), it uses the exact same cryptographic identity and `.b32.i2p` address on every network.

- **Network String Selection & Convenience Helpers**:
  - `dest.DialStream(ctx, addr)` and `dest.ListenStream(ctx, addr)` operate across all bound networks in preference order; generic network strings (`""`, `"tcp"`, `"tcp4"`, `"tcp6"`, `"stream"`, `"ivnp"`, `"ivnp-stream"`) behave identically when they do not match an explicit bound network name.
  - `dest.DialNetwork(ctx, netName, addr)` and exact bound network strings (`"<netName>"` or `"<netName>-stream"`, such as `"i2p"` or `"private_mesh-stream"`) pin outbound streams to that single network context (never migrating even when `netName` belongs to a `MigrationDomain`). Calling `ListenNetwork` or `ListenContext` directly on a single member of a `MigrationDomain` fails closed with `ErrInvalidConfig`; callers listen across the unified destination via `ListenStream`. Exact bound network names take precedence over generic aliases.
- **Dialing Strategies (`DialStrategy`) & Per-Network Schedules (`DialLeg`)**:
  - `DialHappyEyeballs` (default): Starts the primary bound network immediately and staggers each subsequent network leg by `FallbackDelay * i` (`DefaultHappyEyeballsDelay = 250ms`). The first leg to establish a stream cancels the remaining legs and closes any late-arriving connections via `drainDialResults`.
  - `DialParallel`: Dials all candidate networks simultaneously (`delay = 0`).
  - `DialSequential`: Attempts candidate networks one by one in preference order.
  - **Declarative Schedule (`WithDialSchedule(advance, legs...)`)**: Groups `DialLeg{Network, After}` entries by `After` offset (allowing simultaneous legs at `0ms` plus staggered fallback legs). Under `DialAdvanceFastFail`, if every leg in an offset group fails before the next group's timer expires, the next group starts immediately. Legs belonging to the same `MigrationDomain` share a single streaming `tunnelConn` and `localID` (`MultiLegPlan`), preventing duplicate `Accept()` deliveries on the responder.
  - Callers can inspect live winning network context, direct vs. relayed `ConnectionPath`, migration count (`Migrations`), local/remote `Addr`, authenticated `RemoteDestination` wire bytes, and typed `RemoteSigningPublicKey()` (`ed25519.PublicKey` or `*ecdsa.PublicKey`, alongside Ed25519-only `RemoteSigningKey()`) via `ivnp.ConnInfo(conn)`, half-close outbound streams via `CloseWrite()`, and trigger abortive teardown (`FlagReset`) via `Reset()` (surfacing `ErrStreamReset`).
- **Cross-Network Live Stream Roaming (`MigrationDomain` & `RoutePolicy`)**:
  - Networks never roam across trust boundaries by default. Adding `WithMigrationDomain(name, netA, netB, ...)` pairs compatible bound networks into a single `MigrationDomain` backed by one shared `TunnelNetwork`, L4 `DomainRouteTable`, and L7 `MigrationCoordinator`. Disjointness, `>= 2` member count, bound-network membership, and trust-boundary policy compatibility are validated fail-closed in `NewDestination`.
  - Route switching is driven by `RoutePolicy` (`SelectRoute(currentIdx int, candidates []PathCandidateSnapshot) RouteDecision`, adaptable via `RoutePolicyFunc`). `RouteDecision` is opaque (`KeepCurrentRoute()` / `MigrateTo(idx)`), and four validated presets are built in: `BalancedRoutePolicy(cfg)` (`DefaultBalancedRoutePolicyConfig()`), `LowestLatencyRoutePolicy(hysteresis)`, `PreferNetworkOrderRoutePolicy(hysteresis)`, and `FailoverOnlyRoutePolicy()`.
- **Merged Multi-Network Listeners (`mergedListener`)**:
  - Calling `dest.ListenStream(ctx, ":8080")` on a multi-network destination opens one listener per `MigrationDomain` plus one per standalone bound network and fans accepted connections into a unified channel. If one network context experiences a failure, healthy networks continue accepting streams; `Accept()` surfaces a terminal error only when all sub-listeners have exited.

### 1.4 Type-Safe Authenticated vs. Unauthenticated Packet Sockets (`packet.go`, `packet_io.go`)

IVNP enforces a compile-time boundary between authenticated and unauthenticated datagram protocols:

| Constructor & Return Type | Implements `net.PacketConn` | Accepted Network Strings | Wire Protocol |
| :--- | :--- | :--- | :--- |
| `dest.ListenPacketContext` -> `*PacketConn` | **Yes** | `"udp"`, `"packet"`, `"datagram"`, `"datagram2"`, `"<net>-datagram2"` | `Datagram2` (Protocol `19`, target-bound & replay-resistant) |
| `dest.ListenPacketContext` -> `*PacketConn` | **Yes** | `"packet1"`, `"datagram1"`, `"<net>-datagram1"` | `Datagram1` (Protocol `17`, legacy signed) |
| `dest.ListenUnauthPacketContext` -> `*UnauthPacketConn` | **No** | `"meta"`, `"packet3"`, `"datagram3"`, `"<net>-datagram3"` | `Datagram3` (Protocol `20`, 32B claimed source hash; reuses `ExistingSession`, recommended for high-rate UDP) |
| `dest.ListenUnauthPacketContext` -> `*UnauthPacketConn` | **No** | `"raw"`, `"udp-raw"`, `"<net>-raw"` | `Raw` (Protocol `18`, 0B header; per-packet unbound X25519 for sender unlinkability) |

Passing a raw or `datagram3` network string to `ListenPacket` fails with an explicit constructor error. `*PacketConn` also exposes typed zero-allocation companion methods `ReadFromAddr(p []byte) (int, Addr, error)` and `WriteToAddr(p []byte, target Addr) (int, error)` alongside `net.PacketConn` so callers can avoid `net.Addr` interface boxing on datagram hot paths. `UnauthPacketConn.ReadPacket(p)` returns `UnauthPacket{ClaimedSource Hash, HasClaimedSource bool, FromPort uint16}`, making it impossible to pass an unverified sender hash to code expecting a verified `net.Addr`.

---

## 2. Node Lifecycle & Observability (`node` L7, `observability` L2)

### 2.1 Coordinated Startup & Reverse Shutdown (`node/internal/runtime/node.go`)

`node.Subsystem` (`Daemon`) composes `controlplane.Controller` with all enabled L6 client services:

1. **Startup Order (`Start(ctx)`)**:
   - Starts `controlplane.Controller` (transport listeners, NAT discovery, initial reseed, exploratory tunnels).
   - In embedded/memory mode with HTTP or SOCKS5 proxies enabled, initializes the `"default"` client destination (`startProxyDestination`).
   - Starts services sequentially: `addressBook` -> `sam` -> `control` -> `httpProxy` -> `socks5` -> `metricsServer`.
   - If any service fails to start, `closeResources` tears down already-started components in reverse order.
2. **Shutdown Order (`Close()`)**:
   - Stops `metricsServer`, closes `socks5` -> `httpProxy` -> `control` -> `sam` -> `addressBook` (forcibly closing any tracked active client connections via `trackedListener`), and finally closes `controlplane.Controller`.

### 2.2 Observability Endpoints (`observability/internal/registry/http.go`)

| Endpoint | Auth Required | Response Format & Semantics |
| :--- | :--- | :--- |
| `GET /metrics` | Bearer token (if configured) | Prometheus text format `0.0.4` (zero-reflection pooled formatter across 15 metric domains + Go runtime stats) |
| `GET /varz` | Bearer token (if configured) | Indented JSON snapshot of all atomic counters, gauges, and process memory metrics; it carries the same counters as `/metrics`, so `RequireBearer` does not exempt it |
| `GET /healthz`, `GET /livez` | Public on allowed listener | HTTP `200` (`HealthOK` / `HealthDegraded`) or `503` (`HealthUnavailable`) |
| `GET /readyz` | Public on allowed listener | HTTP `200` when `ManagementStatus.Ready == true`, else `503 Service Unavailable` |

---

## 3. Client Services (`client`, L6)

### 3.1 SAM v3.3 Bridge (`client/internal/sam`)

`sam.Server` binds loopback TCP (`127.0.0.1:7656`) and UDP (`127.0.0.1:7655`) listeners and implements SAM v3.1 through v3.3:

- **Handshake & Extensions**: `HELLO VERSION MIN=3.1 MAX=3.3` replies `HELLO REPLY RESULT=OK VERSION=3.3 IVNP_PREPARE=1`. When `IVNP_PREPARE=<target>` is passed to `SESSION CREATE`, the server runs `PrepareDestination` concurrently with tunnel readiness.
- **Session Styles**: `STREAM`, `DATAGRAM` (proto 17), `DATAGRAM2` (proto 19), `DATAGRAM3` (proto 20), `RAW` (proto 18 or custom `PROTOCOL=0..255` excluding `0, 6, 17, 19, 20`), and `PRIMARY` (multiplexing subsessions via `SESSION ADD` and `SESSION REMOVE` keyed by `(LISTEN_PROTOCOL, LISTEN_PORT)`).
- **Offline Signatures & LeaseSet Policy**: Parses SAM v3.3 offline signature blocks when the 32-byte private signing key slot is all zeros, and supports `i2cp.leaseSetType=3|5`, `i2cp.leaseSetEncType` (accepts up to 8 comma-separated encryption types, intersects with `{6, 7, 4}` preserving client order, and inherits router defaults when omitted; mixed lists including type `4` retain outbound PQ fallback while promoting type `7` when listed first, and PQ-only lists omitting type `4` enforce fail-closed outbound PQ), `i2cp.leaseSetAuthType=0|1|2`, `i2cp.leaseSetClient.dh.<n>`, and `i2cp.leaseSetClient.psk.<n>`.
- **FIFO `STREAM ACCEPT` & Loopback UDP Verification**:
  - `acceptIncomingLoop` and `acceptLoop` match inbound I2P streams to waiting `STREAM ACCEPT` sockets in strict FIFO order while evicting canceled client sockets immediately.
  - UDP datagrams arriving on `127.0.0.1:7655` must originate from the exact same loopback IP address as the session's TCP control socket (`sameSourceIP`) and are accounted against per-session (`4 MiB`) and server-wide (`64 MiB`) byte budgets.

### 3.2 HTTP / HTTPS-CONNECT Proxy (`client/internal/frontend/http_proxy.go`)

`HTTPProxy` (`127.0.0.1:4444`) handles both `.i2p` eepsite requests and clearnet outproxy forwarding:

- **Direct `.i2p` Requests**: Resolves `.b32.i2p`, raw base64, or named `.i2p` hosts (via `AddressBook`), strips hop-by-hop and `X-Forwarded-*` headers, normalizes `User-Agent` to `"MYOB/6.66 (AN/ON)"`, and relays HTTP or `CONNECT` streams over `Network.DialI2P`. Eligible safe, idempotent, empty-body HTTP/1.1 `GET`, `HEAD`, and `OPTIONS` requests (excluding `Set-Cookie` responses and `Upgrade`/`CONNECT` traffic) reuse bounded idle `.i2p` streams (`httpProxyMaxIdlePerKey = 4`, `httpProxyMaxTotalIdle = 32`, `httpProxyIdleTTL = 30s`) partitioned by `(urlHost, reqHost, dest, cookieHash)` without cross-origin eviction, swept by a proactive earliest-expiry reaper and joined under a unified `closeWG` teardown barrier on `Close()`/`Wait()`.
- **Clearnet Outproxy Forwarding**: Non-`.i2p` hosts passing `validClearnetHost` round-robin across configured `Outproxies` (default `exit.stormycloud.i2p`), normalize `User-Agent` to `"Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"`, and tunnel HTTP or `CONNECT` requests through port `80` of the outproxy. Both HTTP paths apply the Java I2P client tunnel defaults to request headers: `Accept-Language`, `Accept-Charset`, and every other `Accept-*` header except `Accept-Encoding` are removed, and a `Referer` is forwarded only when its scheme, host, and port match the request target, reduced to its path and query (any other `Referer` is dropped). A background loop (`warmOutproxyLoop`) warms outproxy LeaseSets and tunnels every `5m`.

### 3.3 SOCKS5 Proxy & Lock-Free AddressBook

- **`SOCKS5Proxy` (`127.0.0.1:4447`, `socks5.go`)**: Accepts SOCKS5 `CONNECT` (`0x01`) requests with domain addressing (`ATYP = 0x03`), monitoring the client socket with `reader.Peek(1)` during `DialI2P` so client disconnects cancel in-flight I2P dials immediately.
- **`AddressBookService` (`client/internal/addressbook`)**: Stores merged hostname maps in an `atomic.Pointer[snapshot]` so `ResolveDestination` is lock-free. Precedence runs from highest to lowest: `PrivateHostsPath` -> `UserHostsPath` -> `HostsPath` -> `defaultBootstrapHosts` (`reg.i2p`, `identiguy.i2p`, `stats.i2p`, `exit.stormycloud.i2p`, `i2p-projekt.i2p`, `zzz.i2p`) -> remote subscriptions (`RefreshInterval = 12h`, conditional `If-None-Match` / `If-Modified-Since`, same-origin redirect enforcement). As in the Java I2P addressbook, a subscription can add names but cannot re-point one that is already bound: the first-seen destination stays until the subscription that supplied it is removed, even if the feed later drops or changes the entry. Conflicting entries are ignored and logged. Signed `changedest` records are not supported, so an operator changes a bound name through `privatehosts.txt` or `userhosts.txt`.

### 3.4 Authenticated Control API (`client/internal/frontend/control.go`)

When `[control] enabled = true` is configured in `ivnp.conf`, `frontend.Control` serves Bearer-authenticated operational endpoints (default `127.0.0.1:7657` in `ControlConfig`, `127.0.0.1:7650` in `ivnp.conf`):

| Method & Path | Purpose |
| :--- | :--- |
| `GET /readyz`, `GET /status` | Readiness probe (`200` when ready, `503` while starting or draining) and full `ManagementStatus` JSON (`draining`, `readiness.participating_tunnels`) |
| `POST /drain` | Initiates graceful transit tunnel drain (stops admitting new participating builds while keeping existing tunnels alive) and returns `{"draining": true, "participating_tunnels": N}` |
| `GET /destinations` | Active local destinations and `.b32.i2p` addresses |
| `GET /router-info` | Exports the local node's signed `RouterInfo` as raw `.dat` bytes (`application/octet-stream`) or JSON (`?format=json` / `Accept: application/json`). Pass `?hash=<i2p-b64\|hex\|b32>` to export a known peer from NetDB |
| `POST /peers/import`, `POST /router-info` | Manually verifies and imports one raw `.dat` `RouterInfo` (`<= 64 KiB`) or up to `64` base64 entries (`{"router_info_base64":"..."}` or `{"router_infos_base64":[...]}`) into NetDB and wakes tunnel maintenance and exploration |

---

## 4. `ivnpd` Web Console & REST/SSE API (`cmd/ivnpd`)

`ivnpd` embeds a compiled SvelteKit application (`cmd/ivnpd/webui/build`) served on `127.0.0.1:7070` (`webui_server.go`, `webui_api.go`, `webui_config.go`, `webui_config_schema.go`, `webui_history.go`). At startup, `inlineScriptCSPHashes` computes SHA-256 Content-Security-Policy hashes for every embedded inline script. The frontend exposes URL-addressable operational views (`/`, `/tunnels/`, `/tunnels/[id]/`, `/peers/[b32]/`, `/destinations/`, `/destinations/[name]/`, `/network/`, `/settings/`) with a global `⌘K` / `/` command palette.

| Method & Path | Purpose |
| :--- | :--- |
| `GET /api/status` | Router state, readiness breakdown, `unmet_conditions`, client `capabilities`, router hash, uptime, reachability, transports, reseed counters, and per-service `listening` state |
| `GET /api/metrics` | Structured bandwidth, tunnel, NetDB, transport, proxy, and Go runtime counters |
| `GET /api/history` | 60-minute ring buffer (`720` samples at `5s` intervals) of bandwidth, tunnel, NetDB, and heap telemetry retained across node restarts |
| `GET /api/tunnels` | Active exploratory and client tunnels with 10-minute build window deltas (`recent_build_successes`, `recent_build_failures`) and policy-gated hop/gateway `.b32.i2p` identities |
| `GET /api/netdb?limit=N&q=...` | Searchable `RouterInfo` entries in the local NetDB with total `matched` count (returns aggregate NetDB totals only with `matched: 0` and empty `routers` unless accessed over direct local loopback on a loopback-only listener, or `-webui-show-peers` is enabled) |
| `GET /api/peers?b32=...` | Batch lookup of up to `64` comma-separated `.b32.i2p` router identities with `PeerProfileSnapshot` tunnel build latency and outcome histories (requires direct local loopback access on a loopback-only listener, or `-webui-show-peers`) |
| `GET /api/router-info` | Exports the local router's signed `RouterInfo` (raw `.dat` or `?format=json`). Optional `?hash=<i2p-b64\|hex\|b32>` exports a NetDB peer (requires direct local loopback access on a loopback-only listener, or `-webui-show-peers`) |
| `POST /api/peers/import`, `POST /api/router-info` | Manually verifies and imports one raw `.dat` `RouterInfo` or up to `64` JSON base64 `RouterInfo` entries into NetDB (requires direct local loopback access on a loopback-only listener, or `-webui-remote-write`) |
| `GET /api/destinations` | Active local destinations, `.b32.i2p` addresses, and token-bucket bandwidth snapshots |
| `GET /api/config`, `PATCH /api/config` | Read the schema-driven configuration descriptor (`fields`, SHA-256 `revision`, `running` vs. on-disk `value`, `pending` restart flags) or atomically patch modified INI keys with `<config>.bak` backup (`0600`) and live `log.level` application |
| `POST /api/config/rollback` | Atomically swap `<config>.bak` and `ivnp.conf` after revision and parser validation |
| `POST /api/actions/reseed` | Trigger an immediate SU3 reseed pass |
| `POST /api/actions/tunnel-probe` | Trigger an immediate tunnel health probe pass |
| `POST /api/actions/restart` | Schedule an in-process router restart supervised by `main.go` while keeping the WebUI listener online |
| `GET /api/actions/log` | Most recent `50` administrative actions (`reseed`, `probe`, `restart`, `config`, `rollback`), newest first |
| `GET /api/events` | 1-second Server-Sent Events (`text/event-stream`) telemetry stream |
| `GET /healthz`, `GET /livez`, `GET /readyz` | Router liveness and client readiness probes; exempt from the bearer token |
| `GET /varz` | The `/api/metrics` JSON document; requires the bearer token whenever `/api/*` does |

Every request passes the listener's access policy before any handler runs. The policy follows the bind address and `-webui-allowed-hosts`, not `-webui-auth`:

- **Loopback bind** (`127.0.0.0/8`, `::1`, `localhost`): only loopback TCP peers are served, and the `Host` header must name a loopback address, `localhost`, or an exact entry configured in `-webui-allowed-hosts` (wildcards, schemes, paths, ports, IPv6 zones, unspecified IPs, and multicast IPs are rejected). This DNS-rebinding check stays in force with `-webui-auth=false`. Adding any non-loopback host to `-webui-allowed-hosts` enforces a `>= 16`-byte bearer token on `/api/*` and `/varz` unless `-webui-auth=false` is explicitly set (for example when delegating authentication to an authenticating reverse proxy).
- **Reverse-proxied listener isolation**: once any non-loopback host is configured in `-webui-allowed-hosts`, every request on that listener is classified as remote because a local TCP/TLS reverse proxy shares the loopback peer address and can forward client-controlled `Host` headers. Configuration edits, rollbacks, peer imports, and restarts require `-webui-remote-write`, and peer `.b32.i2p` identities require `-webui-show-peers`. On a loopback-only listener without external `-webui-allowed-hosts`, direct local requests retain local privileges while requests carrying forwarding headers (`Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`) are classified as remote.
- **Non-loopback bind with a token**: `/api/*` and `/varz` require `Authorization: Bearer <token>` (or `?token=` on `/api/events`); the `Host` header is unrestricted unless `-webui-allowed-hosts` is set, in which case non-loopback `Host` headers must match an entry in `-webui-allowed-hosts` exactly.
- **Non-loopback bind with `-webui-auth=false`**: without `-webui-allowed-hosts`, the `Host` header must be `localhost` or an IP literal so a page served from a rebound DNS name is rejected; when `-webui-allowed-hosts` is set, non-loopback `Host` headers must match an entry in `-webui-allowed-hosts` exactly. Use a token (or `-webui-allowed-hosts` behind an authenticating proxy) to reach the console through a DNS name.

The `/healthz`, `/livez`, and `/readyz` probes skip only the token check; the client and `Host` checks above apply to them as well. State-changing requests must also carry an `Origin` whose canonical host and port (applying default ports `80` for `http` and `443` for `https`) match `Host`, when an `Origin` is present.

---

## 5. Deterministic Simulation Testing (`internal/simnet`, `tools/dstoverlay`, `sim_*.go`)

IVNP includes a full-stack deterministic simulation suite (`//go:build dst || synctest`) that boots multi-router meshes inside Go's `testing/synctest` virtual-time bubble:

1. **Compiler Runtime Overlay (`tools/dstoverlay/main.go`)**:
   - Generates a Go build `-overlay` JSON file patching `GOROOT/src`:
     - Routes contended `sync.Mutex` and `sync.RWMutex` waits inside a `synctest` bubble through `runtime_SemacquireWaitGroup(addr, true)` (`waitReasonSynctestWaitGroupWait`) and disables wall-clock mutex starvation handoff so mutex contention is recognized as durably blocked by the virtual clock.
     - Pins `runtime/rand.go` (`"ivnp-dst-replay-v1"`) and resets dedicated bubble-scoped PRNG streams (`ivnpSelectRandn`, `ivnpSemaRand`, `ivnpTimerRand`, and `ivnpBubbleRand.chacha8`), `sync.Pool` caches, and `pp.schedtick` at the start of every `synctest` bubble.
     - Skips spawning `sysmon` in `runtime/proc.go`, disables background scavenger wakes in `runtime/mgcscavenge.go`, and makes `randutil.MaybeReadByte` a no-op.
     - Defines `sync.DurableMutexOverlay = true` so `sim_main_test.go` refuses to compile if `-overlay` was omitted.
2. **Entropy & Virtual Link Scheduling (`internal/simnet`)**:
   - `PinSessionEntropyTest(tb, seed)` pins both `crypto/rand.Reader` and Go's internal cryptographic DRBG (including `crypto/mlkem`) via `testing/cryptotest.SetGlobalRandom`, while `foundation.SetDeterministicRandomSource` and `dataplane.SetDeterministicSeeds` seed router identities, tunnel build records, and streaming ISSNs.
   - `simnet.Network` schedules every virtual TCP segment and UDP datagram on a deterministic min-heap (`(dueTime, seq)`), supporting configurable per-link latency, jitter, packet drop rates, Gilbert-Elliott 2-state Markov burst loss (`BurstLossConfig`), packet duplication, network partitions, and mid-flight router crashes (`TestDeterministicRouterMesh`, `TestDeterministicRouterMesh16`, `TestSimChaosFailureModels`).
