# Client Services and Public API

Layers L6 through L9 (see [Architecture](architecture.md)): the embedded Go library (`gosuda.org/ivnp`), node lifecycle (`node`), SAM v3.3 and local proxies (`client`), the Control API, and the `ivnpd` Web Console.

## Embedded Go library (`gosuda.org/ivnp`)

The root package separates router infrastructure (`*ivnp.Router`) from application endpoints (`*ivnp.Destination`).

### `Router` and `Destination`

Build a router with `NewRouter(ctx, cfg, opts...)` using `NewRouterConfig(primary, extra...)` or the official presets `I2PRouterConfig(opts...)` and `IVNPRouterConfig(opts...)`. `RouterOption` modifiers (`WithAllNetworks`, `WithNetwork`, `WithPersistence`, `WithPersistenceConfig`, `WithLogger`, `WithLimits`, `WithResolver`, `WithDefaultNetwork`, `WithSharedPorts`) apply on the presets, on `(RouterConfig).With(...)`, or in `NewRouter`. When `DefaultNetwork` is unset, unqualified calls use `Networks[0]`.

`NewRouter` starts transport sockets, NetDB, exploratory tunnel pools (router-owned tunnels used for NetDB queries and tunnel building; see [Control Plane and NetDB](controlplane-and-netdb.md)), and a shared packet memory budget (`Limits.PacketQueueBytes`, default 64 MiB). The returned `*Router` exposes `Drain`, `ListenAddrs`, `UpdateAdvertisedAddrs`, `NotifyNetworkChange`, `ExportLocalRouterInfo`, `ImportRouterInfo`, `Metrics`, and three exploratory-pool readiness waits: `WaitReady` checks the default network only, `WaitReadyNetwork` checks one named network (`""` selects `DefaultNetwork`), and `WaitReadyAll` checks every configured network. Router readiness checks only the router's inbound/outbound exploratory tunnel pair, never client `Destination` tunnels or `LeaseSet` publication. You don't need to call `Router.WaitReady` before `NewDestination` in any `ReadyMode` unless you specifically want router-level readiness first.

Call `router.NewDestination(ctx, destCfg, opts...)` to create an application endpoint with its own private identity (`GenerateIdentity`, `GenerateEncryptedIdentity`, `GenerateP384Identity`, `GenerateIdentityWithSigningType`, `ImportIdentity`, `ExportIdentity`), client tunnel pools, private lookup queue, and ECIES session ratchet. Identities are cloned on admission and wiped on `Close()`. ECDSA P-384 (`SigningECDSASHA384P384`) works for public `LeaseSet2` destinations (`DestinationPublicLS2`); `EncryptedLeaseSet2` blinding requires Ed25519 or Red25519 per Proposal 123 (see [Control Plane and NetDB](controlplane-and-netdb.md)).

```go
router, err := ivnp.NewRouter(ctx, ivnp.IVNPRouterConfig())
if err != nil {
	return err
}
defer router.Close()

dest, err := router.NewDestination(ctx, ivnp.DefaultDestinationConfig())
if err != nil {
	return err
}
defer dest.Close()

conn, err := dest.DialStream(ctx, remoteB32+":8080")
```

Four `DestinationConfig` defaults worth knowing up front:

- Leaving `Networks` empty binds every network on the `Router` (`DefaultNetwork` first); pass `WithNetworks(...)` for a subset. Leaving `Tunnels` zero-valued (as `DefaultDestinationConfig()` does) inherits each bound network's profile tunnel defaults, with per-network overrides via `WithTunnelsOn`.
- `ReadyMode` defaults to `ReadyAnyNetwork`, returning once any bound network has an active inbound/outbound client tunnel pair and at least one floodfill `LeaseSet` confirmation while background waves keep replicating up to `LeaseSetFloodfillK`. Remaining networks converge in the background. Use `ReadyBlocking` to wait for every bound network, or `ReadyAsync` to return right away.
- Whenever an outbound dial or packet send runs on a network whose local readiness has not converged yet (under `ReadyAsync`, or on a background sibling network under `ReadyAnyNetwork`), it waits within its call context or deadline for a local client tunnel pair and local `LeaseSet2`, without waiting for floodfill confirmation or remote peer publication. Listeners (`ListenStream`, `ListenPacket`) return immediately regardless of readiness. Call `dest.WaitReady(ctx)` to wait across every bound network concurrently, or `dest.WaitReadyNetwork(ctx, network)` for one bound network (`""` selects `DefaultNetwork` if bound, else `dest.Networks()[0]`), before expecting peers on an unconverged network to resolve a listener. Note that `dest.WaitReady` waits on all bound networks, whereas `router.WaitReady` checks only the default network.
- Setting `DialOnly: true` (valid only with `DestinationPublicLS2`, not encrypted LeaseSets) keeps `LeaseSet2` in the local NetDB without uploading it to floodfills. Local storage satisfies `ReadyAnyNetwork`, `ReadyBlocking`, `dest.WaitReady`, and `dest.WaitReadyNetwork` once the client tunnel pair is active. Remote peers cannot look up or dial a `DialOnly` destination, while outbound handshakes still bundle the local `LeaseSet2` inline so peers can reply (see [Garlic, Streaming, and Datagrams](garlic-streaming-and-datagrams.md)).

### Multi-network contexts, participation modes, and presets

One `Router` can host isolated `netId` contexts side by side (e.g. `ivnp_net` on 105 alongside public `i2p` on 2, or a private LAN mesh).

| `Participation` mode | Router caps | Transit limit | Floodfill | RI floodfill publish | Typical use |
| --- | --- | --- | --- | --- | --- |
| `ParticipationClient` | `KHU` | 0 | No | Local only | Outbound-only client apps |
| `ParticipationOnDemand` | `KHU` | 0 | No | Yes | Embedded client processes (default for `IVNPNetwork`) |
| `ParticipationLight` | `M` | 8 tunnels, 128 KiB/s | No | Yes | Light opt-in transit contributors |
| `ParticipationWarm` | `NOP` | 2048 (configurable) | No | Yes | Long-running transit routers (default for `I2PNetwork`) |
| `ParticipationContributor` | `NOPf` | 2048 (configurable) | Yes | Yes | Floodfill + transit (default for `NewDedicatedNetwork` / `NewDirectNetwork`) |

| Network preset | Constructor | Default tunnels | Transport & keepalive | Subnet / IP rules | NetDB readiness & K |
| --- | --- | --- | --- | --- | --- |
| `public` | `NewNetwork` / `I2PNetwork` | 2-hop expl, 3-hop client (2+0; 0-hop blocked) | Listen NTCP2+SSU2 (256 sessions) | `/16` quota 2, `IPRestriction = 2` | `MinRouters = 50`, RI K=5, LS K=4 |
| `dedicated` | `NewDedicatedNetwork` | 1-hop expl, 1-hop client (2+0) | Listen NTCP2+SSU2 (256 sessions) | `/16` quota 16, `IPRestriction = 2` | `MinRouters = 2`, RI K=2, LS K=2 |
| `direct` | `NewDirectNetwork` | 0-hop expl, 0-hop client (1+1) | Listen NTCP2+SSU2 (256 sessions) | Quota off, `IPRestriction = 0` | `MinRouters = 1`, RI K=1, LS K=1 |
| `client` | `NewClientNetwork` | 0-hop out / 1-hop in (1+1) | Outbound-only NTCP2 (45s KA) + Connected-UDP SSU2 (22s KA), 16 sessions, zero listeners | Quota off, `IPRestriction = 0` | `MinRouters = 1`, RI K=1, LS K=1, no RI publish |

Profile-defaulted safety guards (`PeerAddressPolicy`, `WithAllowVeil`/`WithDisallowVeil`, `WithAllowZeroHop`/`WithDisallowZeroHop`, and `WithDefaultBandwidth`) can be overridden in either direction on any network. Other `NetworkOption` helpers configure listen/advertise addresses (`WithListen*`, `WithAdvertise*`, `WithSharedPort`, `WithPortGroup`), transports (`WithOutboundOnly`, `WithVTLS`, `WithVQUIC`, `WithDisable*`), bootstrap (`WithPeerSeeds`, `WithReseedURLs`, `WithDisableReseed`, `WithTrustedReseedCerts`), NetDB/tunnel tuning (`WithNetDBConfig`, `WithBucketSubnetQuota`, `WithTunnelTiming`, `WithIPRestriction`, `WithExploratoryPool`), participation and access control (`WithParticipation`, `WithTransitLimits`, `WithPeerAdmission`, `WithPartitionKey` for cryptographically isolated Veil-only partitions), and OS socket hooks (`WithSocketControl` for Android `Network.bindSocket` or `SO_BINDTODEVICE`, rejecting distinct callbacks on the same port group or non-zero bind address). Runtime peer admission changes and immediate peer eviction are exposed on `Router` via `UpdatePeerAdmission(network, fn)` and `DisconnectPeer(network, peer)`. Advanced Veil SNI catalog and fallback types live in `gosuda.org/ivnp/veil`.

Destination bandwidth defaults to unlimited on `dedicated`, `direct`, and `client`, and 1 MiB/s (2 MiB burst) on public I2P. LeaseSet2 encryption defaults to PQ-only `{7, 6}` (`MLKEM1024`, `MLKEM768`) on `IVNPNetwork`, `dedicated`, `direct`, and `client`, and `{6, 4}` (`MLKEM768`, `X25519`) on public `I2PNetwork`; override network-wide with `WithLeaseSetEncTypes` or per destination with `WithCryptoTypes`.

`IVNPNetwork` creates the `netId = 105` (`"ivnp_net"`) context with `PeerAddressPolicyPublicOnly`, VQUIC + VTLS + NTCP2 + SSU2, SNI auto-pinning, `SharePort: true`, `ParticipationOnDemand`, and `OfficialIVNPReseedURLs()` (`hotseed.gosuda.org` plus the built-in IPv4 and IPv6 dedicated reseed endpoints). `IVNPRouterConfig` pairs `IVNPNetwork()` with `I2PNetwork(WithParticipation(ParticipationOnDemand))` on one shared TCP/UDP port. Paired with `DefaultDestinationConfig()`, dials race `"ivnp_net"` first and `"i2p"` after 250ms while listeners accept from both. See [Private Networks & Presets](private-networks-and-presets.md) for the full parameter matrix and recipes.

### Destination options, dialing, roaming, and packet sockets

`DefaultDestinationConfig` and the explicit presets (`DedicatedDestinationConfig`, `DirectDestinationConfig`, `ClientDestinationConfig`) accept `DestinationOption` modifiers:

- Identity and crypto: `WithIdentity`, `WithReadyMode`, `WithDialOnly`, `WithNetworks`, `WithBandwidthLimit`, `WithCryptoTypes`, `WithEncryptedLeaseSetDH`, `WithEncryptedLeaseSetPSK`.
- Tunnels and direct-first pathing: `WithHops` / `WithHopsOn`, `WithTunnels` / `WithTunnelsOn`, `WithPathPolicy`, `WithDirectFirst(delay...)` (auxiliary 0-hop circuit pair publishing `Lease[0] = local router` ahead of relayed gateways, racing direct vs. relayed after 250ms), and `WithDirectOutbound(delay...)` (relayed-only inbound `LeaseSet2`, racing direct outbound dials when peers advertise one). Any network disallowing 0-hop rejects both direct modes at `NewDestination`, and both require relayed inbound fallback.
- Dial orchestration and roaming: `WithDialPolicy`, `WithDialSchedule(advance, legs...)`, `WithMigrationDomain(name, netA, netB, ...)`, `WithRoutePolicy`, `WithOnPeerPathChanged`.

A multi-network `Destination` keeps the same `.b32.i2p` address across every bound network. `dest.DialStream` and `dest.ListenStream` span all bound networks (generic strings `""`, `"tcp"`, `"tcp4"`, `"tcp6"`, `"stream"`, `"ivnp"`, `"ivnp-stream"` do the same). `dest.DialNetwork(ctx, netName, addr)` pins an outbound stream to one network so it never migrates; calling `ListenNetwork` on a single member of a `MigrationDomain` returns `ErrInvalidConfig` (use `ListenStream`).

Dial strategies include `DialHappyEyeballs` (default, 250ms stagger, drains/closes late winners), `DialParallel`, `DialSequential`, and declarative `WithDialSchedule(advance, legs...)` grouping `DialLeg{Network, After}` entries (under `DialAdvanceFastFail`, a failing group advances immediately). Legs inside one `MigrationDomain` share a single `tunnelConn` and `localID` so the peer sees one `Accept()`. `ivnp.ConnInfo(conn)` exposes live `(Network, Path, Migrations, LocalAddr, RemoteAddr, RemoteDestination, RemoteSigningPublicKey())`, and streams support `CloseWrite()` and abortive `Reset()` (`ErrStreamReset`). Live roaming is opt-in via `WithMigrationDomain` and driven by `RoutePolicy` (`BalancedRoutePolicy`, `LowestLatencyRoutePolicy`, `PreferNetworkOrderRoutePolicy`, `FailoverOnlyRoutePolicy`, or `RoutePolicyFunc`). `ListenStream` opens a `mergedListener` across domains and standalone networks, staying up as long as any sub-listener is healthy.

Datagram sockets are split at compile time between signed and unsigned protocols:

| Constructor & return type | `net.PacketConn` | Network strings | Wire protocol |
| --- | --- | --- | --- |
| `ListenPacketContext` -> `*PacketConn` | Yes | `"udp"`, `"packet"`, `"datagram"`, `"datagram2"`, `"<net>-datagram2"` | `Datagram2` (proto 19, target-bound) |
| `ListenPacketContext` -> `*PacketConn` | Yes | `"packet1"`, `"datagram1"`, `"<net>-datagram1"` | `Datagram1` (proto 17, legacy signed) |
| `ListenPacketContext` -> `*PacketConn` | Yes | `"session"`, `"session-packet"`, `"<net>-session"` | Session Datagram (proto 241, ECIES-authenticated raw payload; unreliable on VQUIC `ExistingSession`) |
| `ListenUnauthPacketContext` -> `*UnauthPacketConn` | No | `"meta"`, `"packet3"`, `"datagram3"`, `"<net>-datagram3"` | `Datagram3` (proto 20, 32B claimed hash; reuses `ExistingSession`) |
| `ListenUnauthPacketContext` -> `*UnauthPacketConn` | No | `"raw"`, `"udp-raw"`, `"<net>-raw"` | `Raw` (proto 18, 0B header; per-packet unbound X25519) |

Passing `"raw"` or `"datagram3"` to `ListenPacket` returns an error. `*PacketConn` also provides zero-alloc `ReadFromAddr` / `WriteToAddr`. `UnauthPacketConn.ReadPacket` returns `UnauthPacket{ClaimedSource, HasClaimedSource, FromPort}` so unverified sender hashes can't be passed where a verified `net.Addr` is expected.

Callers using datagrams or VPN tunnels without a stream `net.Conn` can inspect active routes via `dest.PeerRouteInfo(network, remote)` and `dest.PeerRoutes(network)`. Each returned `PeerRouteInfo` reports the path mode, next-hop transport, unreliable datagram status, hop count, recommended payload size, RTT, and last activity. Passing an empty `network` to `PeerRouteInfo` checks each `MigrationDomain`'s active network first before scanning bound networks in preference order. Passing an empty `network` to `PeerRoutes` lists active routes across all bound networks.

`RecommendedPayload` targets `ProtocolSessionDatagram` (241): 1074 bytes on shaped VQUIC links to stay inside the 1250-byte shaped UDP ceiling with ACK piggybacking, and 1280 bytes on unshaped VQUIC, stream transports, and relayed tunnels. Shaped VQUIC still accepts 1280-byte IPv6 payloads as single unreliable datagrams up to 1452 bytes. `Datagram3` (20) uses 34 bytes for its own header and retains ECIES `NextKey` blocks. On relayed routes, `SRTT` and `LastActivity` reflect per-route end-to-end telemetry rather than the shared first-hop relay session.

`WithOnPeerPathChanged(fn)` runs `fn(PeerRouteInfo)` on a single destination-owned goroutine when route installation, direct promotion, failover re-preparation, a Veil transport session install for an active next hop, or a `MigrationDomain` switch changes a peer's route summary. Events coalesce per `(network, remote)` up to 256 pending peers, and callback panics are recovered. Avoid calling `Destination.Close` or `Router.Close` synchronously from inside `fn`, because closing waits for the dispatcher goroutine to exit.

## Node lifecycle and observability (`node`, `observability`)

`node.Subsystem` (`Daemon`) starts `controlplane.Controller`, provisions the `"default"` client destination in embedded/memory mode when proxies are on, and starts `addressBook -> sam -> control -> httpProxy -> socks5 -> metricsServer` sequentially, rolling back in reverse on error. `Close()` tears down in exact reverse order and closes tracked active client connections before stopping the controller.

Observability endpoints:

- `GET /metrics`: Prometheus text `0.0.4` across 15 domains plus Go runtime stats (Bearer-protected if configured).
- `GET /varz`: JSON snapshot of the same counters (also Bearer-protected when configured).
- `GET /healthz`, `GET /livez`, `GET /readyz`: HTTP 200 or 503 health/readiness probes (exempt from Bearer auth).

## Client services (`client`)

### SAM v3.3 bridge

Listens on loopback TCP (`127.0.0.1:7656`) and UDP (`127.0.0.1:7655`) implementing SAM v3.1-v3.3:

- `HELLO VERSION MIN=3.1 MAX=3.3` replies `HELLO REPLY RESULT=OK VERSION=3.3 IVNP_PREPARE=1`. Passing `IVNP_PREPARE=<target>` on `SESSION CREATE` runs `PrepareDestination` while tunnels build.
- Supports `STREAM`, `DATAGRAM` (17), `DATAGRAM2` (19), `DATAGRAM3` (20), `RAW` (18 or custom `PROTOCOL=0..255` excluding 0, 6, 17, 19, 20, 240, 241), and `PRIMARY` subsessions keyed by `(LISTEN_PROTOCOL, LISTEN_PORT)`.
- Supports SAM v3.3 offline signatures (all-zero 32B signing key slot) and `i2cp.leaseSetType=3|5`, `i2cp.leaseSetEncType` (up to 8 types intersected with `{6, 7, 4}` preserving order), `i2cp.leaseSetAuthType=0|1|2`, and `i2cp.leaseSetClient.{dh,psk}.<n>`.
- `STREAM ACCEPT` matches waiters in strict FIFO order and drops canceled sockets immediately. UDP datagrams on port 7655 must come from the same loopback IP as the session's TCP control socket and count against 4 MiB per-session / 64 MiB server-wide budgets.

### HTTP proxy, SOCKS5 proxy, and AddressBook

`HTTPProxy` (`127.0.0.1:4444`) handles `.i2p` eepsites and clearnet outproxies:

- `.i2p` requests resolve through AddressBook, strip hop-by-hop and `X-Forwarded-*` headers, set `User-Agent: MYOB/6.66 (AN/ON)`, and reuse idle streams (up to 4 per origin/cookie key, 32 total, 30s TTL) for safe idempotent empty-body HTTP/1.1 `GET`/`HEAD`/`OPTIONS` requests (excluding `Set-Cookie` responses and `Upgrade`/`CONNECT`).
- Clearnet requests round-robin across `Outproxies` (default `exit.stormycloud.i2p`), set a Firefox 128 `User-Agent`, and tunnel HTTP or `CONNECT` over port 80; a background loop warms outproxy tunnels every 5m.
- Both paths follow Java I2P header scrubbing: `Accept-Language`, `Accept-Charset`, and every `Accept-*` except `Accept-Encoding` are dropped, and `Referer` is sent only on same-origin requests reduced to path and query.

`SOCKS5Proxy` (`127.0.0.1:4447`) accepts `CONNECT` (`0x01`) with domain addressing (`ATYP = 0x03`) and cancels in-flight I2P dials immediately if the client drops its TCP connection.

`AddressBookService` resolves hostnames lock-free in precedence order: `PrivateHostsPath -> UserHostsPath -> HostsPath -> defaultBootstrapHosts` (`reg.i2p`, `identiguy.i2p`, `stats.i2p`, `exit.stormycloud.i2p`, `i2p-projekt.i2p`, `zzz.i2p`) `->` remote subscriptions (12h refresh, ETag/If-Modified-Since, same-origin redirects). Subscriptions can add new names but cannot hijack an existing binding; conflicts are logged and ignored, and signed `changedest` records aren't supported (override bound names via `privatehosts.txt` or `userhosts.txt`).

### Authenticated Control API

Enabled via `[control] enabled = true` (default `127.0.0.1:7650` in `ivnp.conf`, `127.0.0.1:7657` standalone fallback), requiring a Bearer token:

| Route | Purpose |
| --- | --- |
| `GET /readyz`, `GET /status` | Readiness (`200`/`503`) and `ManagementStatus` JSON (`draining`, `readiness.participating_tunnels`) |
| `POST /drain` | Stops accepting new transit builds while letting active tunnels finish; returns `{"draining": true, "participating_tunnels": N}` |
| `GET /destinations` | Active local destinations and `.b32.i2p` addresses |
| `GET /router-info` | Exports local signed `RouterInfo` (`.dat` or `?format=json`), or a known peer via `?hash=<i2p-b64\|hex\|b32>` |
| `POST /peers/import`, `POST /router-info` | Imports one raw `.dat` (`<= 64 KiB`) or up to 64 JSON base64 `RouterInfo` entries into NetDB |

## `ivnpd` Web Console and REST/SSE API (`cmd/ivnpd`)

`ivnpd` serves an embedded SvelteKit console on `127.0.0.1:7070` with startup SHA-256 CSP hashes for inline scripts, views for tunnels, peers, destinations, network, and settings, and a `⌘K` / `/` command palette.

| Route | Purpose |
| --- | --- |
| `GET /api/status` | Router state, readiness breakdown, `unmet_conditions`, capabilities, hash, uptime, reachability, transports, reseed counts, and listener states |
| `GET /api/metrics` | Structured bandwidth, tunnel, NetDB, transport, proxy, and Go runtime counters |
| `GET /api/history` | 60-minute ring buffer (720 samples at 5s) preserved across in-process restarts |
| `GET /api/tunnels` | Active tunnels, 10m build deltas, and policy-gated hop `.b32.i2p` IDs |
| `GET /api/netdb?limit=N&q=...` | Searchable NetDB entries (returns aggregate totals only unless accessed locally on a loopback-only listener or `-webui-show-peers` is set) |
| `GET /api/peers?b32=...` | Batch lookup of up to 64 `.b32.i2p` peers with build latency/outcome history (same visibility gate) |
| `GET /api/router-info` | Local `.dat` / JSON `RouterInfo`, or `?hash=...` peer export (same visibility gate) |
| `POST /api/peers/import`, `POST /api/router-info` | Import 1 raw `.dat` or up to 64 JSON base64 `RouterInfo` entries (requires local loopback access or `-webui-remote-write`) |
| `GET /api/destinations` | Local destinations, `.b32.i2p` addresses, and bandwidth snapshots |
| `GET /api/config`, `PATCH /api/config` | Read config schema (`fields`, SHA-256 `revision`, running vs. disk values, pending-restart flags) or atomically patch `ivnp.conf` with a `0600` `<config>.bak` backup and live `log.level` reload |
| `POST /api/config/rollback` | Atomically swap `<config>.bak` and `ivnp.conf` after revision and parser checks |
| `POST /api/actions/{reseed,tunnel-probe,restart}` | Trigger reseed, tunnel probe, or supervised in-process restart while keeping the WebUI up |
| `GET /api/actions/log` | Last 50 admin actions, newest first |
| `GET /api/events` | 1s Server-Sent Events stream |
| `GET /healthz`, `/livez`, `/readyz`, `/varz` | Health probes (token-exempt) and `/varz` JSON metrics (token-protected whenever `/api/*` is) |

### Access policy and DNS-rebinding checks

Access rules follow the bind address and `-webui-allowed-hosts`, not `-webui-auth`:

- Loopback bind (`127.0.0.0/8`, `::1`, `localhost`): serves only loopback TCP peers, and `Host` must be a loopback IP, `localhost`, or an exact entry in `-webui-allowed-hosts` (wildcards, schemes, paths, ports, zones, unspecified, and multicast IPs are rejected at startup). This check stays active even with `-webui-auth=false`. Adding any non-loopback host to `-webui-allowed-hosts` requires a `>= 16`-byte bearer token unless `-webui-auth=false` is explicitly set (e.g. behind an authenticating reverse proxy).
- Reverse-proxied listeners: once any non-loopback host is in `-webui-allowed-hosts`, every request on that listener is treated as remote because a local reverse proxy shares loopback peer IPs. Config writes, rollbacks, peer imports, and restarts then require `-webui-remote-write`, and peer `.b32.i2p` details require `-webui-show-peers`. On a pure loopback listener, direct local calls keep local privileges while requests carrying `Forwarded` or `X-Forwarded-*` headers are treated as remote.
- Non-loopback bind with a token: `/api/*` and `/varz` require `Authorization: Bearer <token>` (or `?token=` on `/api/events`); if `-webui-allowed-hosts` is set, non-loopback `Host` headers must match it.
- Non-loopback bind with `-webui-auth=false`: without `-webui-allowed-hosts`, `Host` must be `localhost` or an IP literal so rebound DNS names are rejected.

Health probes (`/healthz`, `/livez`, `/readyz`) skip only the bearer token check; peer and `Host` checks still apply. State-changing requests carrying an `Origin` header must match `Host` (normalized with default ports 80/443).

For the deterministic multi-router simulation suite, see [Testing, Simulation, and Verification](testing-and-simulation.md).
