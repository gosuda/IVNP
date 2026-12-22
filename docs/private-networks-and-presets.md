# Private Networks, Presets & Parameter Tuning Guide

IVNP treats every overlay network as an explicit protocol context identified by a 1-byte `netId` (`1..255`). The public I2P network (`netId = 2`) and a private mesh (`netId = 42` or `netId = 88`) execute the exact same NTCP2, SSU2, I2NP, ECIES-X25519-AEAD-Ratchet, I2P Streaming, and Datagram2 state machines. They differ only in their baseline operating profile (`public`, `dedicated`, `direct`, or `client`), bootstrap trust anchors, and peer admission policies.

This guide explains why public anonymity defaults stall small or single-subnet deployments, how the four built-in presets configure every underlying parameter, which preset fits real-world workloads (such as an end-user zero-listener client app, a local clipboard-sync sidecar, or a multi-site service mesh), and how to override individual raw parameters in Go or `ivnp.conf`.

---

## 1. Why Public I2P Defaults Stall Small and Local Networks

The `public` profile (`netId = 2`) is calibrated for an untrusted global overlay containing tens of thousands of routers across thousands of autonomous systems. Its eclipse-resistance and anonymity invariants intentionally reject the topology of a 2-to-20 node private mesh or an office LAN:

```
Public I2P Assumptions (netId = 2)             Private / LAN Mesh Reality
────────────────────────────────────────────   ────────────────────────────────────────────
• Thousands of distinct /16 IPv4 prefixes      • All nodes share 192.168.1.0/24 or 10.0.0.0/16
• 50+ routers required before WaitReady()      • 2 to 10 nodes total (e.g., laptop + desktop + NAS)
• 3-hop tunnels with strict /16 hop diversity  • 1-hop or 2-hop tunnels across identical subnets
• 4 to 5 independent floodfills confirm stores • Every node acts as floodfill; K = 1 or K = 2
• Public SU3 reseed servers & .i2p outproxies  • Offline / air-gapped or private peer seeds
```

Running a small private network with unadjusted `public` settings triggers five deterministic failure modes:

1. **Kademlia K-Bucket `/16` Subnet Quota Rejection (`BucketSubnetQuota = 2`)**:
   In `controlplane/internal/netdb`, each Kademlia bucket and the SU3 reseed ingestion filter (`Reseed.BucketSubnetQuota = 2`) admit at most 2 routers sharing the same IPv4 `/16` or IPv6 `/48` prefix. On a home Wi-Fi network (`192.168.1.0/24`), a corporate VLAN (`10.20.0.0/16`), or a cloud VPC (`172.16.0.0/16`), every host shares one `/16` prefix. The 3rd node is silently dropped from the routing table.
2. **Tunnel Hop IP Diversity Exhaustion (`IPRestriction = 2`)**:
   The tunnel participant selector (`controlplane/internal/tunnel/netdb_source.go`) enforces two constraints by default: no two hops in a tunnel may share an IPv4 `/16` (or IPv6 `/32`) subnet, and no router hash may appear twice in the same tunnel. Building a 3-hop tunnel requires 3 distinct remote routers on 3 distinct `/16` subnets. A 2-node mesh or a single-subnet LAN has zero valid candidate paths and fails every tunnel build.
3. **Two-Node 1-Hop Self-Relay Deadlock (`OBEP == IBGW`)**:
   In a 2-node mesh (`Node A` and `Node B`), `Node A`'s 1-hop outbound tunnel uses `Node B` as its Outbound Endpoint (`OBEP = B`), while `Node B`'s 1-hop inbound tunnel uses `Node A` as its Inbound Gateway (`IBGW = A`). When `Node A` sends a message to `Node B`'s destination, `Node B` (acting as `OBEP`) must forward the `TunnelGateway` frame to `Node A` (acting as `IBGW`), which then encrypts and delivers the 1024-byte `TunnelData` frame back to `Node B` (the Inbound Endpoint, `IBEP`). Similarly, when `Node A` builds a 1-hop outbound tunnel through `Node B`, `Node B` must send the build reply back to `Node A`'s inbound gateway (`Node B` itself) without attempting to dial a transport session to its own router hash (`controlplane/internal/router/transport_mux.go`).
4. **Unreachable Readiness and Floodfill Confirmation Quorums**:
   Under `public` defaults, `NetDB.MinRouters = 50` blocks `Router.WaitReady` until 50 peers are known, and `LeaseSetFloodfillK = 4` requires 4 independent floodfill `DeliveryStatus` confirmations before `Router.NewDestination` returns. A 2-node or 3-node cluster waits until its context deadline expires.
5. **External Clearnet & Public Overlay Contamination**:
   Public defaults enable clearnet SU3 reseed fetching from `reseed.i2p-projekt.de` (hardcoded to `netId = 2`), `.i2p` hosts.txt subscriptions (`reg.i2p`, `stats.i2p`), and public HTTP outproxies (`exit.stormycloud.i2p`). On an isolated network, these background tasks generate continuous DNS/HTTPS failures or reject archives due to `netId` mismatches.

---

## 2. Choosing a Preset: Realistic Deployment Scenarios

IVNP provides four profiles (`NetworkProfilePublic`, `NetworkProfileDedicated`, `NetworkProfileDirect`, and `NetworkProfileClient`) paired with matching network and destination constructors in `gosuda.org/ivnp`:

| Decision Axis | `client` (`NetworkProfileClient`) | `direct` (`NetworkProfileDirect`) | `dedicated` (`NetworkProfileDedicated`) | `public` (`NetworkProfilePublic`) |
| :--- | :--- | :--- | :--- | :--- |
| **Target Scale** | End-user desktop/mobile apps connecting through 1+ private or public relays | `2` to `30` nodes (often on one LAN/VPC or personal device group) | `3` to `200+` nodes across multiple subnets, sites, or cloud regions | Global public I2P network (`netId = 2`) or large untrusted overlays (`200+` nodes) |
| **Listening OS Ports** | **Zero** (`OutboundOnly` NTCP2 + Connected-UDP SSU2; zero OS firewall popups) | TCP + UDP listeners | TCP + UDP listeners | TCP + UDP listeners |
| **Default Tunnel Topology** | **Asymmetric `0-hop out / 1-hop in`** (`1+1` tunnels, 1 relay hop) | **`0-hop / 0-hop`** direct mesh (`1+1` tunnels) | `1-hop / 1-hop` (`2+0` tunnels) | `3-hop / 3-hop` (`2+0` client; `0-hop` blocked by default) |
| **Participation & Relay Load** | `ParticipationClient` (`0` transit, `0` floodfill, no RI floodfill publish) | `ParticipationContributor` (floodfill + transit) | `ParticipationContributor` (floodfill + transit) | `ParticipationWarm` (transit, no floodfill) |
| **Same-Subnet (`/16` / `/24`) Compatibility** | **Native**: quotas and hop IP restrictions disabled (`0`) | **Native**: `/16` bucket quotas and hop IP restrictions disabled (`0`) | **Up to 16 peers per `/16`** in NetDB; distinct `/16` hops unless `WithIPRestriction(0)` | **Max 2 peers per `/16`** per K-bucket; distinct `/16` per hop |
| **Minimum Viable Cluster** | **1 relay + 1+ clients** (`MinRouters = 1`, `FloodfillK = 1`) | **2 nodes** (`MinRouters = 1`, `FloodfillK = 1`) | **3 nodes** (`MinRouters = 2`, `FloodfillK = 2`) | **50+ nodes** (`MinRouters = 50`, `FloodfillK = 4..5`) |
| **Keepalive & Failure Detection** | NTCP2 `45s` / SSU2 `22s` keepalives; `5s` maintenance, `10s` probe timeout | `3s` maintenance, `5s` probe timeout, `2` failures | `5s` maintenance, `10s` probe timeout, `2` failures | `60s` maintenance, `60s` probe timeout, `2` failures |
| **Network Constructor** | `ivnp.NewClientNetwork(name, netID, opts...)` | `ivnp.NewDirectNetwork(name, netID, opts...)` | `ivnp.NewDedicatedNetwork(name, netID, opts...)` | `ivnp.NewNetwork(name, netID, opts...)` / `ivnp.I2PNetwork()` |
| **Destination Constructor** | `ivnp.DefaultDestinationConfig()` (or explicit `ivnp.ClientDestinationConfig()`) | `ivnp.DefaultDestinationConfig()` (or explicit `ivnp.DirectDestinationConfig()`) | `ivnp.DefaultDestinationConfig()` (or explicit `ivnp.DedicatedDestinationConfig()`) | `ivnp.DefaultDestinationConfig()` |
| **Default E2E LeaseSet2 Encryption** | **`{7, 6}` PQ-only** (`ML-KEM-1024`, `ML-KEM-768`; overridable via `WithLeaseSetEncTypes` / `[router] lease_set_enc_types`) | **`{7, 6}` PQ-only** (`ML-KEM-1024`, `ML-KEM-768`) | **`{7, 6}` PQ-only** (`ML-KEM-1024`, `ML-KEM-768`) | **`{6, 4}`** (`ML-KEM-768`, `X25519` for public I2P interop) |

### Scenario A: Clipboard & File-Sync Sidecar Across Personal Devices (`direct`)

Suppose you are building a cross-platform desktop sidecar that synchronizes clipboard buffers, screenshots, and local terminal sessions between a developer's MacBook, a Linux workstation, and a home Mini-PC:

- **Topology realities**: Often only 2 devices are awake at the same time. At home or in the office, both devices sit on the same `192.168.1.0/24` Wi-Fi network. When the laptop lid opens, clipboard sync must resume within a few seconds rather than waiting minutes for stale tunnel expiry.
- **Why `direct` fits**:
  - `MinRouters = 1` and `LeaseSetFloodfillK = 1` allow a 2-device mesh (`MacBook` + `Workstation`) to reach `WaitReady` and confirm `LeaseSet2` publication with zero external infrastructure.
  - `DisableBucketSubnetQuota = true` and `DisableIPRestriction = true` allow all devices to share `192.168.1.0/24` or `127.0.0.1` (during local multi-instance development).
  - `DirectDestinationConfig()` builds `0-hop` client tunnels (`ZeroHop: true`, `Count = 1` active + `Backup = 1` standby per direction), eliminating tunnel build round trips and AES-CBC hop overhead on trusted direct meshes.
  - `MaintenanceInterval = 3s` and `ProbeTimeout = 5s` detect dead tunnels after Wi-Fi roaming or sleep/wake within `6 to 10 seconds`.

### Scenario B: Office LAN Microservices & Air-Gapped Lab Clusters (`direct`)

Suppose an engineering team runs internal gRPC services, build artifact caches, or telemetry collectors across 10 machines on an isolated `10.10.0.0/16` corporate subnet:

- **Topology realities**: Every machine has a `10.10.x.y` address (a single `/16` prefix). Outbound internet access is blocked at the firewall. Services address each other by cryptographic `.b32.i2p` identities so credentials and endpoints remain portable across DHCP leases or container IP changes.
- **Why `direct` fits**:
  - Public reseed, outproxies, and `.i2p` addressbook polling are disabled automatically (`Reseed.Enabled = false`, `Outproxies = []`, `Subscriptions = nil`), preventing air-gapped log noise and outbound connection attempts.
  - Every node enables `Floodfill = true` and `Transit = true` (`ParticipationContributor`), forming a flat, self-healing DHT across the LAN without dedicated infrastructure servers.
  - Pairing `NewDirectNetwork` with `WithPeerAdmission(AdmitPeers(allowedHashes...))` rejects any unapproved host on the office VLAN immediately after cryptographic `RouterInfo` verification during the NTCP2/SSU2 handshake.

### Scenario C: Multi-Site Dedicated Overlay & Federated Infrastructure (`dedicated`)

Suppose an organization operates a private overlay (`netId = 42`) connecting 12 routers distributed across 4 cloud regions (`us-east`, `eu-central`, `ap-northeast`, and an on-premise data center) with a private `ivnp-reseed` server:

- **Topology realities**: Nodes span multiple public `/16` networks, though a single region may host 4 to 8 nodes in the same subnet. The operator wants resilience against single-node floodfill failure (`K = 2`) and wants tunnel hops placed across distinct `/16` regions when possible.
- **Why `dedicated` fits**:
  - `BucketSubnetQuota = 16` (up from `2` in `public`) lets up to 16 regional nodes share a `/16` per K-bucket while still bounding subnet floods.
  - `MinRouters = 2`, `RouterInfoFloodfillK = 2`, and `LeaseSetFloodfillK = 2` require at least two peers to confirm publications, preventing a single restarting node from blackholing `LeaseSet2` lookups.
  - `DedicatedDestinationConfig()` maintains `2` active 1-hop tunnels per direction (`Inbound.Count = 2`, `Outbound.Count = 2`) for higher aggregate bandwidth and multi-path distribution.
  - If all nodes in a test environment happen to share one `/16` cloud VPC, add `ivnp.WithIPRestriction(0)` to relax tunnel hop subnet separation while keeping all other `dedicated` parameters intact.

### Scenario D: Dual-Homed Hybrid Overlay (`direct` + `public` with Happy Eyeballs)

Suppose a desktop collaboration app or P2P git remote helper wants LAN-speed transfers when two teammates are on their private `direct` mesh (`netId = 88`), but also wants reachability over the public I2P network (`netId = 2`) when one teammate is traveling without direct UDP/TCP reachability:

- **How IVNP handles this**:
  - Configure `ivnp.NewRouterConfig(directNet, publicNet)`. Because `directNet` (`"lan"`) is listed first, `DefaultNetwork` selects `"lan"` automatically without manual override.
  - Bind a single `Destination` to `Networks: []string{"lan", "i2p"}` with zero-value `Tunnels` (so `"lan"` inherits `0-hop` and `"i2p"` inherits `3-hop`) and default `ReadyMode: ReadyAnyNetwork` (returns as soon as `"lan"` is ready while `"i2p"` converges in the background). Both networks share the exact same `.b32.i2p` address.
  - When dialing with `dest.DialStream(ctx, addr)`, `Destination.DialContext` runs `DialHappyEyeballs`: it dials `"lan"` (`direct`) at `t = 0ms` and staggers `"i2p"` (`public`) by `250ms`. If the local mesh connects first, the public dial is canceled immediately.

### Scenario E: End-User Desktop or Mobile App Behind Corporate Firewalls (`client`)

Suppose you ship an end-user application where every user gets a cryptographic `.b32.i2p` virtual address on a private overlay (`netId = 95`) backed by one or more operator-managed relay servers:

- **Topology realities**: Corporate networks block inbound ports and frequently drop outbound UDP. Opening a wildcard `0.0.0.0` listener triggers macOS Application Firewall and Windows Defender Firewall prompts. Clients must not relay third-party transit traffic or spam NetDB background lookups.
- **Why `client` fits**:
  - `NewClientNetwork` enables `OutboundOnly = true` on both NTCP2 and SSU2. NTCP2 runs dial-only with zero TCP listeners, and SSU2 uses `ConnectedUDPSocket` (per-peer `net.DialUDP` sockets, zero wildcard UDP binds). If outbound UDP is blocked, `TransportMux` falls back to outbound NTCP2 automatically.
  - `ParticipationClient` sets `Transit = false`, `Floodfill = false`, and `DisableRouterInfoPublish = true`: clients never upload their `RouterInfo` to floodfills, never solicit introducers or run PeerTest helper roles, and drop rejected transit builds locally.
  - Asymmetric `0-hop out / 1-hop in` tunnels use the relay as the client's Inbound Gateway (`IBGW`). Inbound connections addressed to the client's `.b32.i2p` address arrive over the client's existing outbound-initiated relay session, kept alive by SSU2 (`22s`) and NTCP2 (`45s`) `BlockPadding` keepalives.
  - Outbound-only callers that never accept inbound streams can set `DestinationConfig{DialOnly: true}` to skip `LeaseSet2` floodfill publication completely while still bundling their local `LeaseSet2` inside outbound ECIES `SYN` cloves.
  - Users who want to contribute bounded relay capacity can opt into `WithParticipation(ivnp.ParticipationLight)` (hard-capped at `8` transit tunnels and `128 KiB/s` by default, tunable via `WithTransitLimits`).

---

## 3. Complete Raw Parameter Matrix

The table below lists every parameter affected by `NetworkProfile` (`state/internal/configuration/operating.go`, `networks.go`, and `config.go`), its INI configuration key, its Go API surface, and its exact raw values across all four presets.

### 3.1 Router, NetDB, Tunnel & Reseed Parameters (`state.Operating` & `ivnp.NetworkConfig`)

| Domain | Parameter (`state.Operating` Field) | INI Key (`ivnp.conf`) | Go Option / Field (`gosuda.org/ivnp`) | `public` Default | `dedicated` Preset | `direct` Preset | `client` Preset | Valid Override Range |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Network** | `Network.ID` | `[network] id` | `NetworkConfig.NetworkID` | `2` | Caller-supplied (`1..255`) | Caller-supplied (`1..255`) | Caller-supplied (`1..255`) | `1..255` |
| **Network** | `Network.Profile` | `[network] profile` | `WithNetworkProfile(p)` | `"public"` | `"dedicated"` | `"direct"` | `"client"` | `"public"`, `"dedicated"`, `"direct"`, `"client"` |
| **Network** | `Network.PeerAddressPolicy` | `[network] peer_address_policy` | `WithPeerAddressPolicy(p)` | `"public"` (global unicast only) | `"any"` (allows private/loopback) | `"any"` | `"any"` | `"public"`, `"any"` (empty = profile default) |
| **Network** | `Network.VeilPolicy` | `[network] allow_veil` | `WithAllowVeil()`, `WithDisallowVeil()` | Denied by default | Allowed | Allowed | Allowed | `bool` (INI) / `PolicyAllow`, `PolicyDeny` |
| **Transport** | `NTCP2/SSU2.OutboundOnly` | `[ntcp2/ssu2] outbound_only` | `TransportConfig.OutboundOnly` / `WithOutboundOnly()` | `false` | `false` | `false` | `true` (zero listeners) | `bool` (forbids `advertise`) |
| **Transport** | `NTCP2/SSU2.Keepalive` | `[ntcp2/ssu2] keepalive` | `TransportConfig.Keepalive` | `0s` (disabled) | `0s` | `0s` | `45s` (NTCP2) / `22s` (SSU2) | `0s` or `1s..10m` |
| **Transport** | `NTCP2/SSU2.MaxSessions` | `[ntcp2/ssu2] max_sessions` | `TransportConfig.MaxSessions` | `256` | `256` | `256` | `16` | `1..65536` |
| **Router Role** | `Router.Floodfill` | `[router] floodfill` | `WithParticipation(...)` | `false` (`ParticipationWarm`) | `true` (`ParticipationContributor`) | `true` (`ParticipationContributor`) | `false` (`ParticipationClient`) | `bool` |
| **Router Role** | `Router.Transit` | `[router] transit` | `WithParticipation(...)` | `true` (`ParticipationWarm`) | `true` (`ParticipationContributor`) | `true` (`ParticipationContributor`) | `false` (`ParticipationClient`) | `bool` |
| **Router Role** | `Router.DisableRouterInfoPublish` | `[router] publish_router_info` | `ParticipationClient` | `false` (publishes) | `false` | `false` | `true` (local only) | `bool` |
| **Router Role** | `Router.MaxTransitTunnels` | `[router] max_transit_tunnels` | `WithTransitLimits(TransitLimits)` | `0` (`2048` default) | `0` (`2048` default) | `0` (`2048` default) | `0` (`8` in `ParticipationLight`) | `0..65536` |
| **Router Role** | `Router.MaxTransitBandwidthBytesPerSecond` | `[router] max_transit_bandwidth_bytes_per_second` | `WithTransitLimits(TransitLimits)` | `0` (uncapped) | `0` | `0` | `0` (`128 KiB/s` in `ParticipationLight`) | `0..1 GiB/s` |
| **Router** | `Router.LeaseSetEncTypes` | `[router] lease_set_enc_types` | `WithLeaseSetEncTypes(...)` / `NetworkConfig.LeaseSetEncTypes` | empty (`{6, 4}`) | `[7, 6]` | `[7, 6]` | `[7, 6]` | `1..3` unique values from `{4, 6, 7}` |
| **NetDB** | `NetDB.BucketCapacity` | `[netdb] bucket_capacity` | `(fixed at 24 in embedded)` | `24` | `24` | `24` | `24` | `5..1024` (INI) |
| **NetDB** | `NetDB.BucketSubnetQuota` | `[netdb] bucket_subnet_quota` | `WithBucketSubnetQuota(q)` | `2` (per `/16` IPv4, `/48` IPv6) | `16` | `0` (disabled) | `0` (disabled) | `0..1024` (INI) / `0..64` (Go) |
| **NetDB** | `NetDB.MinRouters` | `[netdb] min_routers` | `NetDBConfig.MinRouters` | `50` | `2` | `1` | `1` | `1..10000` (INI) / `1..1000` (Go) |
| **NetDB** | `NetDB.RouterInfoFloodfillK` | `[netdb] router_info_floodfill_k` | `NetDBConfig.RouterInfoFloodfillK` | `5` | `2` | `1` | `1` | `1..16` |
| **NetDB** | `NetDB.LeaseSetFloodfillK` | `[netdb] lease_set_floodfill_k` | `NetDBConfig.LeaseSetFloodfillK` | `4` | `2` | `1` | `1` | `1..16` |
| **NetDB** | `NetDB.ExplorationBootstrapDelay` | `[netdb] exploration_bootstrap_delay` | `NetDBConfig.ExplorationBootstrapDelay` | `1s` | `500ms` | `500ms` | `1s` | `100ms..10m` |
| **NetDB** | `NetDB.ExplorationSteadyDelay` | `[netdb] exploration_steady_delay` | `NetDBConfig.ExplorationSteadyDelay` | `5s` | `5s` | `3s` | `30s` | `100ms..10m` (INI) / `1s..1h` (Go) |
| **NetDB** | `NetDB.BootstrapRouterInfoPaths` | `[netdb] bootstrap_router_info_files` | `WithPeerSeeds(rawRouterInfos...)` | `nil` | `nil` | `nil` | `nil` | Up to `64` file paths (INI) |
| **Tunnel** | `Tunnel.Hops` / `ZeroHop` / `OutboundZeroHop` / `ZeroHopPolicy` | `[tunnel] hops`, `outbound_zero_hop`, `allow_zero_hop` (`allow_zero_hop_on_public` alias) | `TunnelDirectionConfig{Hops, ZeroHop}`, `WithAllowZeroHop()`, `WithDisallowZeroHop()` | `3` (INI) / `2` (Go exploratory); `0-hop` blocked by default | `1` (`0-hop` allowed) | `0` (`ZeroHop: true`) | `1` in / `0` out (`OutboundZeroHop: true`) | `0..7` |
| **Tunnel** | `Tunnel.IPRestriction` | `[tunnel] ip_restriction` | `WithIPRestriction(mode)` | `2` (`/16` IPv4, `/32` IPv6) | `2` (`/16` IPv4, `/32` IPv6) | `0` (disabled) | `0` (disabled) | `0..4` (`0` disables) |
| **Tunnel** | `Tunnel.ExploratoryInboundTarget` / `OutboundTarget` | `[tunnel] exploratory_inbound_target` / `outbound_target` | `Exploratory.Inbound/Outbound.Count` | `4` (INI) / `4` (Go) | `2` | `2` | `1` | `1..16` |
| **Tunnel** | `Tunnel.ClientInboundTarget` / `OutboundTarget` | `[tunnel] client_inbound_target` / `outbound_target` | `DestinationConfig.Tunnels` | `2` | `2` | `2` (INI) / `1+1` (Go) | `1` (INI) / `1+1` (Go) | `1..16` |
| **Tunnel** | `Tunnel.Lifetime` / `RenewBefore` | `[tunnel] lifetime`, `renew_before` | `Exploratory.RenewBefore` | `10m` / `210s` | `10m` / `180s` (Go) | `10m` / `180s` (Go) | `10m` / `180s` (Go) | `10m` / `1s..9m59s` |
| **Tunnel** | `Tunnel.MaintenanceInterval` | `[tunnel] maintenance_interval` | `WithTunnelTiming(maint, ...)` | `1m` (`60s`) | `5s` | `3s` | `5s` | `1s..10m` (INI) / `100ms..10m` (Go) |
| **Tunnel** | `Tunnel.ProbeTimeout` / `ProbeFailureThreshold` | `[tunnel] probe_timeout`, `probe_failure_threshold` | `WithTunnelTiming(..., probe, threshold)` | `1m` / `2` | `10s` / `2` | `5s` / `2` | `10s` / `2` | `500ms..2m` (Go) / `1..255` (INI), `1..16` (Go) |
| **Tunnel** | `Tunnel.BandwidthRateBytesPerSecond` / `BandwidthBurstBytes` / `DisableBandwidthLimit` | `[tunnel] bandwidth_rate_bytes_per_second`, `bandwidth_burst_bytes` | `WithDefaultBandwidth(BandwidthLimit)` | `1 MiB/s` / `2 MiB` | Unlimited (`0`) | Unlimited (`0`) | Unlimited (`0`) | `0` (`unlimited`) or `1 KiB..1 GiB` |
| **Reseed** | `Reseed.Enabled` | `[reseed] enabled` | `(auto-enabled when ReseedURLs != nil)` | `true` | `false` | `false` | `false` | `bool` |
| **Services** | `HTTPProxy.Outproxies` / `AddressBook.Subscriptions` | `[http_proxy] outproxies`, `[addressbook] subscriptions` | `(daemon only)` | Public defaults | Disabled | Disabled | Disabled | List |

### 3.2 Destination Presets (`ivnp.DestinationConfig` in `config.go`)

In the embedded Go API, `RouterConfig` controls router-level exploratory tunnels and NetDB parameters, while each `Destination` owns its client tunnel pool (`DestinationConfig.Tunnels`). `DefaultDestinationConfig()` leaves both `Networks` and `Tunnels` zero-valued so every destination automatically inherits all router networks (ordered with `DefaultNetwork` first; pass `WithNetworks(...)` to bind a subset) and each bound network's `Profile` tunnel defaults:

| Field | `DefaultDestinationConfig()` (inherits profile) | `DedicatedDestinationConfig()` (explicit 1-hop) | `DirectDestinationConfig()` (explicit 0-hop) | `ClientDestinationConfig()` (explicit 1-in / 0-out) | Valid Bounds (`config.go`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `Policy.Kind` | `DestinationPublicLS2` | `DestinationPublicLS2` | `DestinationPublicLS2` | `DestinationPublicLS2` | `DestinationPublicLS2`, `DestinationEncryptedLS2` |
| `Tunnels.Inbound` | Inherits profile (`3-hop` on `public`, `1-hop` on `dedicated`/`client`, `0-hop` on `direct`) | `Hops: 1`, `Count: 2` | `ZeroHop: true`, `Count: 1, Backup: 1` | `Hops: 1`, `Count: 1, Backup: 1` | `Hops: 0..7` (`ZeroHop: true` for `0`), `Count + Backup <= 16` |
| `Tunnels.Outbound` | Inherits profile (`3-hop` on `public`, `1-hop` on `dedicated`, `0-hop` on `direct`/`client`) | `Hops: 1`, `Count: 2` | `ZeroHop: true`, `Count: 1, Backup: 1` | `ZeroHop: true`, `Count: 1, Backup: 1` | `Hops: 0..7` (`ZeroHop: true` for `0`), `Count + Backup <= 16` |
| `Tunnels.Path` | `PathRelayed` | `PathRelayed` | `PathRelayed` | `PathRelayed` | `PathRelayed`, `PathDirectFirst`, `PathDirectOutbound` (`Inbound.ZeroHop == false`; `FallbackDelay <= 30s`, `FailureTTL <= 1h`) |
| `Tunnels.RenewBefore` | Inherits profile (`210s` on `public`, `180s` otherwise) | `180s` (`3m00s`) | `180s` (`3m00s`) | `180s` (`3m00s`) | `1s..9m59s` |
| `ReadyMode` | `ReadyAnyNetwork` | `ReadyAnyNetwork` | `ReadyAnyNetwork` | `ReadyAnyNetwork` | `ReadyAnyNetwork`, `ReadyBlocking`, `ReadyAsync` |
| `PacketQueue` | `64` pkts / `1 MiB` | `64` pkts / `1 MiB` | `64` pkts / `1 MiB` | `64` pkts / `1 MiB` | `MaxPackets > 0`, `MaxBytes >= MaxReceiveDatagramSize` |
| `Bandwidth` | `nil` (inherits network default) | `nil` (inherits network default) | `nil` (inherits network default) | `nil` (inherits network default) | `BandwidthLimit{Unlimited: true}` or `1 KiB..1 GiB` per-direction TX/RX token buckets |

All destination presets accept variadic `DestinationOption` modifiers (`WithIdentity`, `WithReadyMode`, `WithNetworks`, `WithHops(1, 0)` for single-relay asymmetric routing without exposing router IPs in `LeaseSet2`, `WithDirectOutbound` to keep `LeaseSet2` relay-only while attempting 0-hop direct dials, and `WithDirectFirst` / `WithDirectFirstOn(network, delay...)` for bidirectional 0-hop direct-first Happy Eyeballs with automatic relayed fallback). `IVNPNetwork()` defaults to `PeerAddressPolicyPublicOnly` (public-internet SSRF protection), `OfficialIVNPReseedURL` (`https://hotseed.gosuda.org/i2pseeds.su3?netid=105`), and client-safe `ParticipationOnDemand`; pass `WithPeerAddressPolicy(PeerAddressPolicyAny)` and `WithDisableReseed()` for offline, loopback, or private-LAN meshes, and `WithParticipation(ParticipationContributor)` on dedicated relays.

---

## 4. Detailed Parameter Mechanics & Tuning Guide

Every preset applies its baseline values first (`DefaultOperatingForProfile`), and then applies any explicit INI keys or Go `NetworkOption` overrides on top. You never lose fine-grained control by choosing a preset.

### 4.1 Network Identity & Peer Admission (`netId`, `AdmitPeer`, `EncryptedLeaseSet`)

- **`netId` Isolation (`[network] id` / `NetworkConfig.NetworkID`)**:
  Every `RouterInfo` carries a `"netId"` mapping option, and both NTCP2 (Noise prologue / frame validation) and SSU2 verify that peers advertise the local context's `netId`. Pick a consistent integer in `1..255` (excluding `2`, which is reserved for public I2P) for all nodes in your private mesh.
- **Transport-Layer Peer Allowlists (`WithPeerAdmission` / `AdmitPeers`)**:
  Because `netId` is a 1-byte public integer (`1..255`), `netId` alone prevents accidental cross-talk with public I2P routers, not deliberate connection attempts from an unauthorized host that knows your IP and `netId`. To enforce cryptographic membership at the transport boundary, configure `WithPeerAdmission`:
  - `ivnp.AdmitPeers(allowedHashes...)`: Admits only peers whose verified 32-byte SHA-256 `IdentHash` is in the allowlist.
  - `ivnp.RejectPeers(blockedHashes...)`: Denies specific router identity hashes.
  - `ivnp.ChainAdmission(fn1, fn2, ...)`: Evaluates admission checks in order until one returns an error.
  - Custom `PeerAdmissionFunc`: Inspects `PeerAdmission{Network, NetworkID, Transport, Direction, Remote, Peer, RouterInfo}` synchronously before a session is installed.
- **Peer Dial Address Policy (`[network] peer_address_policy` / `WithPeerAddressPolicy`)**:
  Transports dial only IP literal hosts from a peer's `RouterInfo`; hostnames are never resolved. By default, `public`, `netId = 2`, and the official internet-facing `IVNPNetwork()` preset (`netId = 105`) enforce `PeerAddressPolicyPublicOnly` (skipping RFC 1918 private, loopback, link-local, CGNAT `100.64.0.0/10`, `0.0.0.0/8`, unique local `fc00::/7`, multicast, unspecified, and IPv4-mapped forms on both direct dials and SSU2 relay introductions), while `NewDedicatedNetwork`, `NewDirectNetwork`, and `NewClientNetwork` default to `PeerAddressPolicyAny` so LAN, VPC, and loopback meshes operate without extra flags. Any network can override this policy in either direction: pass `WithPeerAddressPolicy(PeerAddressPolicyPublicOnly)` (`peer_address_policy = public`) on an internet-facing `dedicated` overlay for SSRF defense without downgrading its dedicated throughput profile, or pass `WithPeerAddressPolicy(PeerAddressPolicyAny)` (`peer_address_policy = any`) on a `public` or `IVNPNetwork()` testbed to permit loopback and private peer addresses.
- **Destination-Layer Access Control (`DestinationEncryptedLS2`)**:
  Even inside a shared `dedicated` network, a sensitive service destination can hide its `LeaseSet2` behind blinded `Red25519` keys and two-layer ChaCha20 encryption (`DestinationPolicy{Kind: DestinationEncryptedLS2, ClientAuth: ClientAuthDH}` or `ClientAuthPSK`), so only authorized client destinations can decrypt its inbound tunnel gateways.

### 4.2 NetDB Subnet Quotas, Readiness & Floodfill Quorum (`[netdb]` / `WithNetDBConfig`)

- **`bucket_subnet_quota` (`NetDBConfig.BucketSubnetQuota` / `DisableBucketSubnetQuota`)**:
  Controls how many routers sharing the same IPv4 `/16` or IPv6 `/48` prefix can occupy a single Kademlia K-bucket (`controlplane/internal/netdb/kbucket.go`).
  - Set to `0` (`DisableBucketSubnetQuota: true`, default in `direct`) whenever nodes run on a flat LAN (`192.168.x.x`, `10.x.x.x`), Docker bridge, or loopback interface.
  - Set to `8..16` (default `16` in `dedicated`) when nodes are distributed across public networks but multiple nodes may co-locate in the same cloud region `/16`.
- **`min_routers` (`NetDBConfig.MinRouters`)**:
  Minimum number of non-local peers in the NetDB before the control plane reports NetDB readiness (`Router.WaitReady`) and transitions the explorer from `ExplorationBootstrapDelay` to `ExplorationSteadyDelay`.
  - In a `2-node` cluster, `min_routers` **must** be `1` (`direct` default). Setting `min_routers = 2` on a 2-node cluster causes `WaitReady` to block forever because each node only sees 1 remote peer.
  - In a `N-node` cluster (`N >= 3`), set `min_routers` to `min(N-1, 4)` so nodes wait for initial mesh connectivity before declaring readiness.
- **`router_info_floodfill_k` and `lease_set_floodfill_k`**:
  Number of closest floodfill routers (by Kademlia XOR distance to the daily routing key) targeted during `DatabaseStore` publication (`controlplane/internal/netdb/publication.go`, `router_publication.go`).
  - In a `2-node` cluster, set both to `1` (`direct` default).
  - In a `3 to 10 node` cluster, `2` (`dedicated` default) ensures every `LeaseSet2` resides on at least two peers.
  - In a `20+ node` cluster, increase to `3` or `4` via `WithNetDBConfig(NetDBConfig{RouterInfoFloodfillK: 3, LeaseSetFloodfillK: 3})`.
- **`exploration_bootstrap_delay` and `exploration_steady_delay`**:
  Controls how frequently `controlplane/internal/netdb/explorer.go` issues iterative Kademlia lookups for random keys to discover new peers. Lowering `exploration_bootstrap_delay` to `250ms..500ms` accelerates initial mesh convergence when nodes boot sequentially.

### 4.3 Tunnel Hops, IP Restriction & Probe Timing (`[tunnel]` / `WithIPRestriction`, `WithTunnelTiming`)

- **`ip_restriction` (`WithIPRestriction(mode)`)**:
  Controls subnet prefix separation between hops within a single tunnel (`controlplane/internal/tunnel/netdb_source.go`):
  - `0`: Disabled (`direct` default). Hops may share any IP subnet (including identical `127.0.0.1` loopback IP addresses on different ports), though a multi-hop tunnel still requires distinct router identity hashes per hop.
  - `1`: Distinct IPv4 `/8` or IPv6 `/16` per hop.
  - `2`: Distinct IPv4 `/16` or IPv6 `/32` per hop (`public` and `dedicated` default).
  - `3`: Distinct IPv4 `/24` or IPv6 `/48` per hop.
  - `4`: Distinct IPv4 `/32` or IPv6 `/64` (exact IP address) per hop. Use `WithIPRestriction(4)` in a `dedicated` cluster when all nodes share a `/24` LAN subnet (`192.168.1.10`, `192.168.1.11`, `192.168.1.12`) and you want 2-hop tunnels that forbid two routers on the exact same host IP from participating in the same tunnel.
- **`hops` (`TunnelDirectionConfig.Hops`)**:
  A `K-hop` tunnel requires at least `K` distinct remote transit routers in the NetDB.
  - `0-hop` (`direct` default): Direct peer-to-peer tunnels without intermediate transit hops.
  - `1-hop` (`dedicated` default): Works with as few as `2` total nodes in the network (`1` remote peer).
  - `2-hop`: Requires at least `3` total nodes in the network (`2` distinct remote transit peers).
  - `3-hop`: Requires at least `4` total nodes in the network (`3` distinct remote transit peers).
- **`maintenance_interval`, `probe_timeout`, and `probe_failure_threshold` (`WithTunnelTiming`)**:
  `PairedPoolMaintainer` (`controlplane/internal/tunnel/pool.go`) ticks every `maintenance_interval` to replenish expiring tunnels and send loopback health probes (`Outbound -> Inbound`) across active tunnels. If a probe is not echoed within `probe_timeout` for `probe_failure_threshold` consecutive checks, the tunnel is evicted and rebuilt immediately.
  - For laptop sidecars or Wi-Fi meshes where nodes roam or sleep (`direct`), `3s` maintenance + `5s` probe timeout + `2` failures replaces broken paths in `< 10s`.
  - For WAN overlays with transcontinental RTTs (`dedicated`), `5s` maintenance + `10s` probe timeout avoids false-positive evictions during transient congestion.

### 4.4 Bootstrap Mechanisms: Static Peer Seeds vs. Private Reseed Server

Private networks never contact public I2P reseed servers unless explicitly configured. You can seed a private network using three methods:

1. **In-Memory / Programmatic Peer Seeds (`WithPeerSeeds`, `Router.ImportRouterInfo`, and HTTP Management APIs)**:
   - Export a node's signed `RouterInfo` wire bytes at runtime via `router.ExportLocalRouterInfo("mesh")` and import them into peers via `WithPeerSeeds(riBytes...)` at startup or `router.ImportRouterInfo(ctx, "mesh", riBytes)` dynamically (for example, after discovering a peer over mDNS, Bluetooth LE, QR code, or a coordination API).
   - On standalone `ivnpd` nodes, extract `RouterInfo` bytes via `GET /router-info` (Control API) or `GET /api/router-info` (WebUI API) and register peers live via `POST /peers/import` or `POST /api/peers/import` without restarting the daemon.
2. **Static `RouterInfo` Files on Disk (`[netdb] bootstrap_router_info_files`)**:
   - In `ivnp.conf`, list up to 64 comma-separated paths to `.dat` `RouterInfo` files. On startup, the control plane verifies each file's cryptographic signature and `netId` before admitting it into the NetDB.
3. **Private `ivnp-reseed` HTTPS Server (`WithReseedURLs` + `WithTrustedReseedCerts`)**:
   - For larger `dedicated` deployments (`10+` nodes), run `cmd/ivnp-reseed` configured with `-dedicated-netids <id>` (which runs an isolated dedicated floodfill crawler sharing `-router-port` when `-dedicated-crawl` is enabled, plus an optional `-admin-listen` API for manual `POST /admin/peers/import` and `GET /admin/router-info`).
   - Configure nodes with `WithReseedURLs("https://reseed.internal.example/i2pseeds.su3?netid=42")` and `WithTrustedReseedCerts(privateRootCertPEM)`. Every reseed URL must include the exact `?netid=<NetworkID>` query string (`networks.go:validateBootstrap`), preventing accidental cross-network seeding.

---

## 5. End-to-End Configuration Recipes

### 5.1 Recipe 1: Clipboard Synchronization Sidecar (`direct` Profile in Go)

This example shows how two desktop sidecar processes (such as a MacBook and a Linux workstation on `192.168.1.0/24`) form a closed 2-node `direct` mesh (`netId = 88`), enforce a mutual router hash allowlist, and exchange clipboard updates over authenticated `Datagram2` packets (for small text snippets) and I2P streaming connections (for large image/file payloads).

```go
package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"gosuda.org/ivnp"
)

type SidecarNodeConfig struct {
	DataDir          string
	BindAddr         netip.AddrPort // e.g., 0.0.0.0:19110
	AdvertisedAddr   netip.AddrPort // e.g., 192.168.1.10:19110
	PeerRouterInfos  [][]byte       // Signed RouterInfo bytes of paired user devices
	AllowedPeerHosts []ivnp.Hash    // IdentHashes of the user's paired devices
}

func startClipboardSidecar(ctx context.Context, sc SidecarNodeConfig) (*ivnp.Router, *ivnp.Destination, error) {
	// Build a "direct" network context (netId = 88):
	// - /16 subnet quota disabled (0) and hop IP restriction disabled (0)
	// - MinRouters = 1, FloodfillK = 1 (2 devices suffice; no 3rd-party server needed)
	// - 0-hop exploratory tunnels, 3s maintenance, 5s probe timeout
	cfg := ivnp.NewRouterConfig(ivnp.NewDirectNetwork(
		"clipsync",
		88,
		ivnp.WithListen(sc.BindAddr),
		ivnp.WithAdvertise(sc.AdvertisedAddr),
		ivnp.WithPeerSeeds(sc.PeerRouterInfos...),
		ivnp.WithPeerAdmission(ivnp.AdmitPeers(sc.AllowedPeerHosts...)),
	)).With(ivnp.WithPersistence(sc.DataDir))

	router, err := ivnp.NewRouter(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}

	if err := router.WaitReady(ctx); err != nil {
		_ = router.Close()
		return nil, nil, err
	}

	// DirectDestinationConfig uses 0-hop client tunnels (1 active + 1 backup).
	dest, err := router.NewDestination(ctx, ivnp.DirectDestinationConfig(
		ivnp.WithNetworks("clipsync"),
	))
	if err != nil {
		_ = router.Close()
		return nil, nil, err
	}

	return router, dest, nil
}

// broadcastClipboardText sends an authenticated, replay-resistant Datagram2
// payload to a paired device's .b32.i2p destination on port 7701.
func broadcastClipboardText(dest *ivnp.Destination, targetB32 string, text []byte) error {
	pktConn, err := dest.ListenPacket("clipsync-datagram2", ":0")
	if err != nil {
		return err
	}
	defer pktConn.Close()

	targetAddr, err := ivnp.ParseAddr(net.JoinHostPort(targetB32, "7701"))
	if err != nil {
		return err
	}
	_ = pktConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = pktConn.WriteTo(text, targetAddr)
	return err
}

// sendLargeClipboardImage streams a multi-megabyte image or file to a paired
// device over a reliability-controlled I2P streaming connection on port 7702.
func sendLargeClipboardImage(ctx context.Context, dest *ivnp.Destination, targetB32 string, r io.Reader) error {
	conn, err := dest.DialContext(ctx, "clipsync", net.JoinHostPort(targetB32, "7702"))
	if err != nil {
		return err
	}
	defer conn.Close()

	_, err = io.Copy(conn, r)
	return err
}
```

> [!TIP]
> **Dynamic Device Pairing without Pre-Shared Files**: When pairing a new device on the same LAN (for example, via mDNS discovery or a local QR code), call `rawRI, err := router.ExportLocalRouterInfo("clipsync")` on each side, exchange `rawRI` over the pairing channel, and call `peerHash, err := router.ImportRouterInfo(ctx, "clipsync", remoteRawRI)` at runtime. Both routers immediately schedule an NTCP2/SSU2 handshake and converge without restarting.

### 5.1b Recipe 1b: End-User Zero-Listener App (`client` Profile in Go)

This example runs an embedded end-user client that opens zero listening TCP/UDP ports, skips `RouterInfo` floodfill uploads (`ParticipationClient`), persists `netdb.routers` and `ssu2.tokens` across restarts, and both dials remote services and accepts inbound connections at its `.b32.i2p` address through an operator relay:

```go
cfg := ivnp.NewRouterConfig(
	ivnp.NewClientNetwork("appnet", 95,
		ivnp.WithPeerSeeds(relayRouterInfoBytes...),
	),
)
cfg.Persistence = ivnp.DefaultPersistenceConfig(appStateDir)

router, err := ivnp.NewRouter(ctx, cfg)
if err != nil {
	return err
}
defer router.Close()

// Zero-value Tunnels inherits asymmetric 0-hop out / 1-hop in from NetworkProfileClient.
// Set DialOnly: true if this destination only initiates outbound streams and never calls Listen.
dest, err := router.NewDestination(ctx, ivnp.DestinationConfig{})
if err != nil {
	return err
}
defer dest.Close()

conn, err := dest.DialStream(ctx, net.JoinHostPort(serverB32, "443"))
```

### 5.2 Recipe 2: Multi-Site Dedicated Overlay with Custom Overrides (`dedicated` Profile in Go)

This example configures a node in an 8-node `dedicated` cluster (`netId = 42`) where nodes use `2-hop` client tunnels for intra-cluster relay privacy, relax tunnel IP restrictions to `4` (distinct `/32` host IPs rather than `/16` subnets so multiple nodes in one VPC `/16` can form multi-hop chains), and require `K = 3` floodfill confirmations.

```go
package main

import (
	"context"
	"net/netip"
	"time"

	"gosuda.org/ivnp"
)

func buildDedicatedClusterRouter(ctx context.Context, bind, advertised netip.AddrPort, reseedCert []byte) (*ivnp.Router, *ivnp.Destination, error) {
	cfg := ivnp.NewRouterConfig(ivnp.NewDedicatedNetwork(
		"corp_mesh",
		42,
		ivnp.WithListen(bind),
		ivnp.WithAdvertise(advertised),
		// Seed from an internal ivnp-reseed server (?netid=42 is mandatory):
		ivnp.WithBootstrap(ivnp.BootstrapConfig{
			ReseedURLs:    []string{"https://reseed.corp.internal/i2pseeds.su3?netid=42"},
			ReseedTimeout: 15 * time.Second,
			TrustedCerts:  [][]byte{reseedCert},
		}),
		// Override NetDB readiness and floodfill quorum for an 8-node cluster:
		ivnp.WithNetDBConfig(ivnp.NetDBConfig{
			BucketSubnetQuota:    32,
			MinRouters:           3,
			RouterInfoFloodfillK: 3,
			LeaseSetFloodfillK:   3,
		}),
		// Allow hops in the same /16 cloud VPC as long as each hop has a distinct IP (/32):
		ivnp.WithIPRestriction(4),
		ivnp.WithTunnelTiming(5*time.Second, 8*time.Second, 2),
	))

	router, err := ivnp.NewRouter(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}

	// Start from DedicatedDestinationConfig and override client tunnels to 2 hops:
	destCfg := ivnp.DedicatedDestinationConfig(
		ivnp.WithNetworks("corp_mesh"),
		ivnp.WithHops(2, 2),
	)

	dest, err := router.NewDestination(ctx, destCfg)
	if err != nil {
		_ = router.Close()
		return nil, nil, err
	}
	return router, dest, nil
}
```

### 5.3 Recipe 3: Dual-Homed Hybrid Destination (`direct` + `public` with Happy Eyeballs)

A single `Router` and `Destination` can bridge a low-latency `direct` mesh (`"lan"`, `netId = 88`) and the public I2P overlay (`"i2p"`, `netId = 2`):

```go
cfg := ivnp.NewRouterConfig(
	ivnp.NewDirectNetwork("lan", 88,
		ivnp.WithListen(lanBind),
		ivnp.WithAdvertise(lanAdv),
		ivnp.WithPeerSeeds(lanPeerSeeds...),
	),
	ivnp.I2PNetwork(),
)

router, err := ivnp.NewRouter(ctx, cfg)
if err != nil {
	return err
}
defer router.Close()

// DefaultDestinationConfig inherits both router networks (["lan", "i2p"]) and
// each network's profile tunnel defaults (0-hop on "lan", 3-hop on "i2p").
dest, err := router.NewDestination(ctx, ivnp.DefaultDestinationConfig())
if err != nil {
	return err
}
defer dest.Close()

// Merged listener accepts streams arriving from either "lan" or "i2p":
ln, err := dest.ListenStream(ctx, ":8080")

// Multi-network dial starts "lan" at t=0ms and staggers "i2p" by 250ms:
conn, err := dest.DialStream(ctx, net.JoinHostPort(remoteB32, "8080"))
if err == nil {
	// Inspect whether "lan" or "i2p" won the race:
	if info, ok := ivnp.ConnInfo(conn); ok {
		_ = info.Network
	}
}
```

### 5.4 Recipe 4: Standalone Daemon (`ivnpd`) INI Configurations

#### Direct Office / LAN Mesh (`ivnp.conf`)

Use `profile = direct` when running `ivnpd` on an office LAN, home lab, or 2-to-30 node local cluster seeded from static `RouterInfo` files:

```ini
[paths]
data_dir = /var/lib/ivnp-lan

[network]
id = 88
profile = direct ; Enables floodfill+transit, disables /16 quotas & IP restrictions, sets 0-hop & K=1

[ntcp2]
enabled = true
bind_host = 0.0.0.0
bind_port = 19110
advertise_host = 192.168.1.10
advertise_port = 19110

[ssu2]
enabled = true
bind_host = 0.0.0.0
bind_port = 19110
advertise_host = 192.168.1.10
advertise_port = 19110

[netdb]
bootstrap_router_info_files = /etc/ivnp-lan/peers/node-b.dat, /etc/ivnp-lan/peers/node-c.dat

[sam]
enabled = true
listen_host = 127.0.0.1
listen_port = 7656
udp_host = 127.0.0.1
udp_port = 7655
```

#### Dedicated Multi-Site Overlay (`ivnp.conf` with Custom Raw Overrides)

Use `profile = dedicated` when running `ivnpd` across a multi-site private overlay with a private `ivnp-reseed` server and custom NetDB / tunnel overrides:

```ini
[paths]
data_dir = /var/lib/ivnp-dedicated

[network]
id = 42
profile = dedicated ; Baseline: floodfill=true, transit=true, quota=16, min_routers=2, K=2, hops=1

[ntcp2]
enabled = true
bind_host = 0.0.0.0
bind_port = 19220
advertise_host = 203.0.113.15
advertise_port = 19220

[ssu2]
enabled = true
bind_host = 0.0.0.0
bind_port = 19220
advertise_host = 203.0.113.15
advertise_port = 19220

[netdb]
; Override baseline dedicated values for a 10-node cluster in a shared /16 VPC:
min_routers = 3
bucket_subnet_quota = 0
router_info_floodfill_k = 3
lease_set_floodfill_k = 3
exploration_bootstrap_delay = 250ms
exploration_steady_delay = 3s

[tunnel]
hops = 2
ip_restriction = 4 ; Require distinct /32 host IPs per hop, allowing shared /16 subnet
maintenance_interval = 5s
probe_timeout = 8s
probe_failure_threshold = 2

[reseed]
enabled = true
endpoints = https://reseed.internal.example/i2pseeds.su3?netid=42
trusted_cert_files = /etc/ivnp-dedicated/reseed-ca.crt
bucket_subnet_quota = 0
bucket_admit_limit = 32
verify_anchor_count = 3
merge_wait = 1s
```

Validate any `ivnp.conf` file before starting the daemon:

```sh
ivnpd -config /etc/ivnp-dedicated/ivnp.conf -test-config
```

---

## 6. Official IVNP Dedicated Network (`netId = 105`), Single-Port Multiplexing & VTLS/VQUIC

The official IVNP dedicated overlay network uses `netId = 105` (`NetworkIDIVNP`, context handle `NetworkNameIVNP = "ivnp_net"`, testnet `NetworkIDIVNPTestnet = 106`). Dedicated, direct, and client overlays (`netId != 2`) can enable **VTLS** (RFC 8446 TLS 1.3 TCP) and **VQUIC** (RFC 9000/9001 QUIC v1 UDP) alongside or instead of NTCP2 and SSU2. See [VTLS & VQUIC Protocol Specification](vtls-vquic-spec.md) for wire layouts, versioned class-bitset SNI pinning, two-gear anti-open-proxy fallback throttling, and `SharedPortMux` demultiplexing.

Routers in the same dedicated network do not need identical transport subsets. `TransportMux` intersects each peer's advertised protocols with the local router's enabled transports (priority `VQUIC > VTLS > NTCP2/SSU2`), so a `{VTLS}`-only router, a `{VQUIC}`-only router, and an `{NTCP2, SSU2}` router interoperate through any peer that shares at least one transport with them.

### Official Dual-Homed IVNP Preset (`IVNPRouterConfig` + `DefaultDestinationConfig`)

`IVNPRouterConfig(opts...)` composes `IVNPNetwork()` (`ivnp_net`, `netId = 105`, `VQUIC + VTLS + NTCP2 + SSU2` with deterministic SNI class auto-pinning) and `I2PNetwork(WithParticipation(ParticipationOnDemand))` (`i2p`, `netId = 2`, `NTCP2 + SSU2` only with zero VTLS/VQUIC leakage) over **one shared TCP port and one shared UDP port** (`WithSharedPorts()`). `DefaultDestinationConfig()` inherits both router networks (`["ivnp_net", "i2p"]`) and each network's profile defaults using `ReadyAnyNetwork` and `DialHappyEyeballs`:

```go
bind := netip.MustParseAddrPort("0.0.0.0:443")
adv := netip.MustParseAddrPort("203.0.113.10:443")

// Runs ivnp_net (netId=105: VQUIC+VTLS+NTCP2+SSU2) and public i2p (netId=2: NTCP2+SSU2)
// on ONE shared TCP port (443) and ONE shared UDP port (443):
cfg := ivnp.IVNPRouterConfig(
	ivnp.WithAllNetworks(
		ivnp.WithListen(bind),
		ivnp.WithAdvertise(adv),
	),
	ivnp.WithNetwork(ivnp.NetworkNameIVNP, ivnp.WithPeerSeeds(ivnpSeedRouterInfos...)),
)

router, err := ivnp.NewRouter(ctx, cfg)
if err != nil {
	return err
}
defer router.Close()

// Inherits both networks (ivnp_net 1-hop + public i2p 3-hop) with one .b32.i2p identity:
dest, err := router.NewDestination(ctx, ivnp.DefaultDestinationConfig())
if err != nil {
	return err
}
defer dest.Close()

// DialStream races ivnp_net first and hedges public i2p after 250ms (Happy Eyeballs):
conn, err := dest.DialStream(ctx, net.JoinHostPort(remoteB32, "8080"))
```

### Custom Dedicated Network & Explicit SNI Bitset Policy (Go API)

When `SNIs`, `SNIClasses`, and non-zero `SNISlots` are omitted (and `DisableAutoPin` is false), each relay deterministically auto-pins one cross-SNI-verified, PQ-preferred cohort (`1..4` hosts) and one `FallbackAddr` from a shared node seed (`SHA256("ivnp-veil-node-seed-v2" || routerHash)`) across both `VTLS` and `VQUIC`. Operators can override class masks, denied providers, or one-shot MITM bypass explicitly:

```go
// Import "gosuda.org/ivnp/veil" for explicit SNI class and provider masks.
bind := netip.MustParseAddrPort("0.0.0.0:14443")
adv := netip.MustParseAddrPort("203.0.113.10:14443")
netCfg := ivnp.IVNPNetwork(
	ivnp.WithSharedPort(),
	ivnp.WithParticipation(ivnp.ParticipationContributor),
	ivnp.WithVTLS(ivnp.VeilTransportConfig{
		TransportConfig: ivnp.TransportConfig{
			Enabled:    true,
			Bind:       bind,
			Advertised: adv,
		},
		SNIClasses:      veil.SNIClassUpdateApple | veil.SNIClassUpdateMS,
		DeniedProviders: veil.SNIProviderGoogle, // Neutral per-provider mask
		AllowMITMBypass: true,
		ShortID:         "0102030405060708",
	}),
	ivnp.WithVQUIC(ivnp.VeilTransportConfig{
		TransportConfig: ivnp.TransportConfig{
			Enabled:    true,
			Bind:       bind,
			Advertised: adv,
		},
		SNIClasses: veil.SNIClassWebAssets | veil.SNIClassDevRegistry,
		ShortID:    "0102030405060708",
	}),
)
```

### INI Configuration (`[vtls]`, `[vquic]` & `share_port`)

```ini
[network]
id = 105
profile = dedicated

[ntcp2]
enabled = true
bind_host = 0.0.0.0
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true

[ssu2]
enabled = true
bind_host = 0.0.0.0
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true

[vtls]
enabled = true
bind_host = 0.0.0.0
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true
auto_pin_sni = true
; Optional explicit overrides:
; sni_classes = update-apple,update-ms
; sni_slots = 0,1,2,3
; denied_providers = google
; allow_mitm_bypass = false
short_id = 0102030405060708

[vquic]
enabled = true
bind_host = 0.0.0.0
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true
auto_pin_sni = true
short_id = 0102030405060708
```

By default, enabling `[vtls]` or `[vquic]` on `netId = 2` or `profile = public` fails validation (`ErrInvalidOperating` / `ErrInvalidConfig`) so public `netId = 2` `RouterInfo` records never leak `VTLS` or `VQUIC` addresses. Operators can override this policy in either direction via `[network] allow_veil = true|false` in INI or `WithAllowVeil()` / `WithDisallowVeil()` in Go (for example, enabling Veil on a private `public`-profile mesh or forbidding Veil on a strict NTCP2/SSU2-only `dedicated` network).
