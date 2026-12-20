# ivnp-reseed

Autonomous I2P network indexer and SU3 reseed server (`gosuda.org/ivnp/cmd/ivnp-reseed`). `ivnp-reseed` runs an embedded floodfill router, crawls the live I2P DHT with deficit-weighted prefix exploration across all 256 K-buckets, verifies peer reachability via token-bucket TCP probing, selects maximally diverse peer subsets using Max-Min XOR farthest-point sampling, and serves RSA-4096 / SHA-512 signed `.su3` bootstrap archives.

---

## Architecture

```
[I2P Network (netId=2)]
       │ (Passive floodfill stores + active DHT prefix-tree lookups)
       ▼
┌───────────────────────────────────────────────────────────────────┐
│ Embedded Floodfill Router (NTCP2 / SSU2, Tainted-Copy State)      │
│ - HarvestLoop (4s ticker): imports verified RouterInfos           │
│ - Records confirmed tunnel build participation (+15 pt bonus)     │
│ - Deficit-weighted DHT prefix exploration across 256 K-buckets    │
└───────────────────────────────┬───────────────────────────────────┘
                                │
                                ▼
┌───────────────────────────────────────────────────────────────────┐
│ Bounded PeerStore (Cap: 5,000 routers, atomic reseed-peers.json)  │
│ - /16 IPv4 contention; unchecked peers never evict verified ones  │
│ - EWMA RTT, rolling 3h probe window, and composite quality score  │
└───────────────────────────────┬───────────────────────────────────┘
                                │ Prober (8.0 probes/s, burst 16, 1.5s timeout)
                                ▼
┌───────────────────────────────────────────────────────────────────┐
│ 4-Stage Diverse Peer Selector (up to -target peers, default 1024) │
│ 1. Hard qualification gate (v2 transport, >=85% probe rate,       │
│    >=24h uptime, <24h RouterInfo age) with 4-step relaxation      │
│ 2. Subnet (/16 IPv4, /48 IPv6) uniqueness filter                  │
│ 3. Max-Min XOR Farthest-Point Sampling (50% floodfill quota first)│
│ 4. 256-bucket stratification for partial bundle readers           │
└───────────────────────────────┬───────────────────────────────────┘
                                │
                                ▼
┌───────────────────────────────────────────────────────────────────┐
│ Epoch SU3 Archive (single RSA-4096 / SHA-512 SU3 archive)         │
│ - Raw PKCS#1 v1.5 SHA-512 signature (I2P SU3 ContentType 3)       │
│ - Served over HTTP with ETag caching and live HTML dashboard      │
└───────────────────────────────────────────────────────────────────┘
```

### Core Mechanisms

1. **Embedded Floodfill Crawler (`crawler.go`)**: Runs an embedded `node.Subsystem` in floodfill and tainted-copy mode with transit participation and client destinations disabled (`Router.Transit = false`, `DisableClientDestinations: true`, `RouterLimit = MaxStorePeers` = `5000`). In addition to active iterative lookups, it passively receives unsolicited `DatabaseStore` publications from the network and rewards peers that accept exploratory tunnel hops (`RecordTunnelBuildResult`).
2. **Deficit-Weighted Prefix Exploration (`TreeExplore`)**: On every pass, the crawler inspects peer counts across all 256 `Hash[0]` K-buckets (`categorizeDeficits`):
   - Empty buckets (`dist[b] == 0`) receive 4-way quadrant subdivision queries (`branchMask = 0xC0`, `[0x00, 0x40, 0x80, 0xC0]`).
   - Severe deficit buckets (`reachableDist[b] == 0`) receive 2-way half-space subdivision queries (`branchMask = 0x80`, `[0x00, 0x80]`).
   - Moderate deficit (`reachableDist[b] == 1`) and minor deficit (`reachableDist[b] < 4`) buckets receive single uniform full-bucket lookups (`branchMask = 0x00`).
3. **Dual Exploration Budget (`DynamicExplorationBudget`)**:
   - **Expansion Mode** (`Reachable < 1024`): Launches `24` concurrent exploration queries per pass and prioritizes newcomer and sparse-bucket probing.
   - **Maintenance Mode** (`Reachable >= 1024`): Launches `8` repair queries per pass and applies exponential probe backoff (`3m * 2^(fails-1)`, capped at `30m`) to unresponsive peers.
4. **Max-Min XOR Farthest-Point Sampling (`selector.go`)**: Rather than drawing fixed counts per prefix, `farthestPointSample` runs greedy farthest-point sampling across the full 256-bit XOR keyspace ($O(K \cdot N)$). Each pick maximizes the minimum XOR distance to all already-selected peers, filling the 50% floodfill quota first and then drawing from the full qualified pool up to `-target` peers (default `1024`).
5. **Hard Qualification Gate & Relaxation Ladder**: Candidates must advertise a dialable NTCP2 or SSU2 address, publish a `RouterInfo` within the client's 24-hour reseed window (`±2m` clock skew), and pass the qualification ladder (`gateStrict`: $\ge 85\%$ probe success and $\ge 24\text{h}$ uptime -> `gateNoUptime` -> `gateCumulativeRate` -> `gateReachable`). Every level requires probe-verified reachability, so peers that advertise only SSU2 endpoints never qualify. If fewer than `-min-bundle-peers` qualify, the server retains the previous epoch's archive.
6. **Probe-Verified Reachability (`prober.go`)**: A peer counts as reachable only after the prober completes a TCP connection to one of its advertised NTCP2 (or unclassified) addresses. Appearing in the NetDB, admission to the store, and re-publication never mark a peer reachable, and a re-published `RouterInfo` with different addresses must be probed again. `ivnp-reseed` has no SSU2 handshake probe, so peers that advertise only SSU2 endpoints stay unchecked: they are never probed, never reachable, and never selected for a bundle. Advertised addresses are untrusted, so the prober rejects zoned addresses (`ip.Zone() != ""`) before unmapping and dials only public global unicast addresses: private (RFC 1918), loopback, link-local, carrier-grade NAT (`100.64.0.0/10`), ULA (`fc00::/7`), multicast, reserved, NAT64, deprecated IPv4-compatible (`::/96`), discard-only (`100::/64`), Teredo (`2001::/32`), 6to4 (`2002::/16`), and IPv4-mapped forms of these are never dialed. Each probe dials at most `4` distinct `ip:port` targets per peer (`maxProbeDialsPerPeer`), however many addresses the `RouterInfo` lists.
7. **Sybil & Eclipse Contention Bounds (`store.go`)**: `PeerStore` rejects zoned addresses and unmaps IPv4-mapped IPv6 addresses during `extractRouterAddresses`, maintaining an incremental `bySubnet16` (`/16` IPv4) contention index. Within a group, probe-verified peers outrank unchecked peers, unchecked peers the prober can verify outrank SSU2-only peers, and peers with repeated probe failures rank last; floodfill status, tunnel participation, and score only break ties inside a tier (`compareRetention`). A newly admitted peer evicts group members that no longer top any group they belong to (`evictDominatedLocked`, `PruneRedundant`). Capacity eviction removes only peers that are not probe-verified; when none qualify, the newcomer is refused. Bundle selection enforces at most one router per `/16` IPv4 subnet and `/48` IPv6 prefix. The `RouterInfo` `family` option is self-declared and unverified, so it forms no contention group and does not limit selection; it appears only in dashboard and package statistics.
8. **Epoch-Aligned SU3 Packaging (`packager.go`, `server.go`)**: Every refresh interval (`10m` default), `ivnp-reseed` signs a single RSA-4096 / SHA-512 SU3 archive of up to `-target` peers (`routerInfo-<i2pbase64>.dat` entries). `InspectSU3Archive` caps archive iteration at `16384` total ZIP entries, `4096` matching entries, `maxDedicatedSeedFileBytes` per entry, and `64 MiB` total decompressed bytes, incrementing `peerCount` only after `NetworkDatabaseParseRouterInfo` succeeds.

---

## HTTP Endpoints

| Method | Endpoint | Content-Type | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | `text/html; charset=utf-8` | Real-time web dashboard with Public I2P and Dedicated IVNP network tabs, 256-bucket keyspace heatmaps, relay capacity meters, and client setup guides (zero external network origins, strict `script-src 'self'` CSP) |
| `GET`, `HEAD` | `/assets/styles.css`, `/assets/app.js` | `text/css`, `application/javascript` | Embedded dashboard stylesheet and script served with ETag (`If-None-Match`) and `immutable` caching when `?v=<hash>` matches the asset hash (`max-age=300` otherwise) |
| `GET` | `/stats` | `application/json` | Operational telemetry (`DetailedStatsResponse`: primary network metrics plus `dedicated_networks` aggregate telemetry when configured; `/stats?netid=<primary>` returns the same payload) |
| `GET` | `/stats?netid=<id>` | `application/json` | Dedicated network aggregate telemetry (`DedicatedNetworkStats`: archive state, relay/transit limits, transport peer counts, keyspace coverage) for a configured dedicated network ID |
| `GET` | `/i2pseeds.su3?netid=2` | `application/octet-stream` | Standard I2P SU3 reseed archive for the primary network (RSA-4096 / SHA-512 signed ZIP of `routerInfo-<hash>.dat` files) |
| `GET` | `/i2pseeds.su3?netid=<id>` | `application/octet-stream` | Co-served dedicated IVNP network SU3 archive when `<id>` is listed in `-dedicated-netids` (`Cache-Control: private`) |
| `GET` | `/net/<id>/i2pseeds.su3` | `application/octet-stream` | Path-scoped alias for a co-served dedicated IVNP network SU3 archive (`<id> != 2`, `Cache-Control: private`) |
| `GET` | `/reseed-rsa.crt` | `application/x-x509-ca-cert` | X.509 PEM certificate for SU3 verification (alias: `/reseed.crt`) |
| `GET` | `/reseed-rsa.pub.pem` | `text/plain` | 4096-bit RSA public key in PKIX PEM format (alias: `/reseed.pub`) |
| `GET` | `/health` | `text/plain` | Container liveness probe (returns `OK\n`, HTTP `200`) |

Primary `/i2pseeds.su3` responses set `Cache-Control: public, max-age=<interval>` (default `600`), while dedicated `/i2pseeds.su3?netid=<id>` and `/net/<id>/i2pseeds.su3` responses set `Cache-Control: private, max-age=<interval>`. Both include an `ETag` header and return `304 Not Modified` on matching `If-None-Match` headers (including weak `W/` tags). Configured networks whose initial archive is still building return `503 Service Unavailable`. Certificate and public key endpoints set `Cache-Control: public, max-age=86400`.

Every `-listen` server bounds slow and oversized clients: request headers must arrive within `10s` and the full request within `30s`, each response must finish within `60s`, idle keep-alive connections close after `120s`, and request headers are limited to `16 KiB` (larger requests receive `431 Request Header Fields Too Large`). The listeners have no concurrent connection cap; deploy behind a reverse proxy or firewall rule when one is needed.

---

## SU3 Wire Format (`/i2pseeds.su3`)

- **Container Header**: 40-byte I2P SU3 header (`Magic = "I2Psu3\x00"`, `FileType = 0` [ZIP], `ContentType = 3` [Reseed], `SignatureType = 0x0006` [RSA-SHA512-4096], `SignatureLength = 512`).
- **Signature Calculation**: Raw PKCS#1 v1.5 block-type-1 signature over the 64-byte `SHA-512` digest of `header || version || signerID || zipPayload` without an ASN.1 `DigestInfo` prefix, matching Java I2P (`NONEwithRSA`), `i2pd`, and IVNP.
- **Inner Payload**: Deflate-compressed ZIP archive containing up to `-target` (default `1024`) verified `routerInfo-<i2pbase64>.dat` files (44-character I2P Base64 encoding) stratified across `Hash[0]` buckets.

---

## Peer Scoring Model (`store.go`)

Each stored peer is evaluated on a composite quality scale:

$$\text{Score} = S_{\text{probe}} + S_{\text{latency}} + S_{\text{floodfill}} + S_{\text{recency}} + S_{\text{dualstack}} + S_{\text{tunnel}} - P_{\text{fails}}$$

```go
// 1. Bayesian / Laplace-Smoothed Probe Reliability (0 to 40 pts)
smoothedRatio := float64(SuccessProbes+1) / float64(TotalProbes+2)
score += smoothedRatio * 40.0

// 2. Hyperbolic EWMA RTT Score (0 to 25 pts)
if IsReachable && EWMARTT > 0 {
	score += 25.0 / (1.0 + (float64(EWMARTT.Milliseconds()) / 200.0))
}

// 3. Accessible Floodfill Bonus (+25 pts)
if IsFloodfill {
	score += 25.0
}

// 4. RouterInfo Publication Recency (0 to 10 pts, linear decay over 24h)
if hoursOld < 24.0 {
	score += (1.0 - (hoursOld / 24.0)) * 10.0
}

// 5. Dual-Stack IPv4 + IPv6 Reachability (+5 pts)
if len(IPv4) > 0 && len(IPv6) > 0 {
	score += 5.0
}

// 6. Confirmed Tunnel Build Participation (+15 pts)
if TunnelBuildAccepted {
	score += 15.0
}

// 7. Consecutive Timeout Penalty (-15 pts per consecutive failure)
score -= float64(ConsecutiveFails) * 15.0
```

---

## CLI Reference

```
Usage of ivnp-reseed:
  -listen string
        HTTP reseed server listen address(es), comma-separated (default ":8080")
  -data-dir string
        Base persistent data directory (default "/data")
  -temp-dir string
        Temporary directory for tainted copy state (default os.TempDir())
  -peers-file string
        Path to peer cache file (default "<data-dir>/reseed-peers.json")
  -target int
        Target number of diverse reachable peers in store (default 1024)
  -min-bundle-peers int
        Minimum qualified peers required to publish a new SU3 bundle pool (default 10)
  -min-probe-rate float
        Minimum rolling probe success rate for strict qualification (default 0.85)
  -interval duration
        Refresh interval for harvesting, probing, and packaging (default 10m0s)
  -netid uint
        I2P network ID (must be in 1..255; out-of-range values exit with code 2, default 2)
  -dedicated-netids string
        Comma-separated dedicated IVNP network IDs (1..255, != 2, != -netid)
        co-served on /i2pseeds.su3?netid=<id> and /net/<id>/i2pseeds.su3
        with isolated peer stores (env RESEED_DEDICATED_NETIDS)
  -dedicated-seed-dir string
        Directory containing per-network net-<id>/*.dat (or *.info) signed
        RouterInfo seed files for dedicated IVNP networks
        (default "<data-dir>/dedicated-seeds", env RESEED_DEDICATED_SEED_DIR)
  -dedicated-crawl
        Run isolated embedded floodfill crawler router(s) for -dedicated-netids
        sharing -router-port via SharedPortMux (default true, env RESEED_DEDICATED_CRAWL;
        disabled when -no-router is set)
  -dedicated-transit
        Allow bounded transit tunnel participation on dedicated crawler routers for
        -dedicated-netids; the primary public crawler always disables transit
        (default false, env RESEED_DEDICATED_TRANSIT)
  -dedicated-max-transit-tunnels int
        Maximum participating transit tunnels per dedicated crawler when -dedicated-transit
        is enabled (default 256, 0 uses router default 2048; env RESEED_DEDICATED_MAX_TRANSIT_TUNNELS)
  -dedicated-max-transit-bps int
        Aggregate transit bandwidth limit in bytes/sec per dedicated crawler when
        -dedicated-transit is enabled (default 4194304 [4 MiB/s], 0 uncapped;
        env RESEED_DEDICATED_MAX_TRANSIT_BPS)
  -dedicated-max-sessions int
        Maximum transport sessions per transport on dedicated crawler routers
        (default 64, env RESEED_DEDICATED_MAX_SESSIONS)
  -admin-listen string
        Separate authenticated HTTP admin listener for manual peer import and
        RouterInfo export (for example 127.0.0.1:8081; disabled when empty,
        env RESEED_ADMIN_LISTEN)
  -admin-token string
        Bearer token for -admin-listen (required >= 16 bytes when bound to a
        non-loopback address, env RESEED_ADMIN_TOKEN)
  -signer-id string
        SU3 signer common name (default "reseed@ivnp.network", env RESEED_SIGNER_ID)
  -seed-phrase string
        Deterministic RSA-4096 signing key seed phrase (env RESEED_SEED_PHRASE preferred;
        the flag has no default, so usage output never prints the phrase)
  -seed-kdf string
        Seed phrase key derivation: hkdf-sha512 (legacy, unstretched) or argon2id-v2
        (stretched, salted with -signer-id); changing it changes the signing key
        (default "hkdf-sha512", env RESEED_SEED_KDF)
  -router-port int
        Port for embedded router NTCP2/SSU2 transports (default 0 for random/ephemeral,
        env RESEED_ROUTER_PORT)
  -router-advertise-host string
        Public host or IP advertised in the embedded router's RouterInfo so remote
        routers can establish inbound connections (env RESEED_ROUTER_ADVERTISE_HOST).
        Requires -router-port.
  -router-advertise-port int
        Public port advertised when NAT port forwarding maps an external port to a
        different internal -router-port (default: same as -router-port,
        env RESEED_ROUTER_ADVERTISE_PORT)
  -router-ipv6
        Enable dual-stack IPv4+IPv6 sockets ([::]) on embedded router(s)
        (default false, env RESEED_ROUTER_IPV6)
  -net-disable-transports string
        Per-network disabled transports as <netid>:<transport> pairs, comma-separated
        (for example 105:ntcp2,105:ssu2; env RESEED_NET_DISABLE_TRANSPORTS or
        per-network RESEED_NET_<ID>_DISABLE_TRANSPORTS)
  -net-vtls-sni string
        Per-network forced VTLS SNI as <netid>:<host> pairs, comma-separated
        (disables auto-pinning; env RESEED_NET_VTLS_SNI or RESEED_NET_<ID>_VTLS_SNI)
  -net-vtls-fallback string
        Per-network VTLS fallback host:port as <netid>:<addr> pairs
        (env RESEED_NET_VTLS_FALLBACK or RESEED_NET_<ID>_VTLS_FALLBACK)
  -net-vquic-sni string
        Per-network forced VQUIC SNI as <netid>:<host> pairs, comma-separated
        (disables auto-pinning; env RESEED_NET_VQUIC_SNI or RESEED_NET_<ID>_VQUIC_SNI)
  -net-vquic-fallback string
        Per-network VQUIC fallback host:port as <netid>:<addr> pairs
        (env RESEED_NET_VQUIC_FALLBACK or RESEED_NET_<ID>_VQUIC_FALLBACK)
  -graceful-shutdown duration
        Graceful transit tunnel drain timeout on shutdown (0s..15m;
        env RESEED_GRACEFUL_SHUTDOWN; second signal aborts drain immediately)
  -no-router
        Disable embedded router (offline replay/test mode)
  -pprof string
        Optional loopback address (for example 127.0.0.1:6060, [::1]:6060, or
        localhost:6060) for net/http/pprof profiling. Non-loopback addresses,
        including :6060 and 0.0.0.0:6060, are rejected at startup with exit code 2.
        /debug/pprof/cmdline is not served, so process arguments such as
        -seed-phrase are never exposed through it.
  -healthcheck string
        Query health endpoint URL and exit 0 (healthy) or 1 (unhealthy)
  -once
        Run a single harvesting and packaging pass and exit
  -version
        Print version and exit
```

---

## Deterministic Signing Key & State Persistence

| Environment Variable | CLI Flag | Purpose |
| :--- | :--- | :--- |
| `RESEED_SIGNER_ID` | `-signer-id` | SU3 signer Common Name (for example, `reseed@ivnp.network`) |
| `RESEED_SEED_PHRASE` | `-seed-phrase` | Seed phrase used to derive the RSA-4096 signing key deterministically: the `-seed-kdf` derivation turns it into a 64-byte secret for `filippo.io/keygen.RSA(4096, secret)`. Pass via environment variable so the phrase does not appear in process argument tables. A non-empty `-seed-phrase` takes precedence over the variable. |
| `RESEED_SEED_KDF` | `-seed-kdf` | Versioned seed phrase derivation, `hkdf-sha512` (default) or `argon2id-v2`. See [Seed Phrase Derivation Versions](#seed-phrase-derivation-versions). |
| `RESEED_DEDICATED_NETIDS` | `-dedicated-netids` | Comma-separated dedicated IVNP network IDs co-served alongside the primary public network (`1..255`, excluding `2`). |
| `RESEED_DEDICATED_SEED_DIR` | `-dedicated-seed-dir` | Root directory containing `net-<id>/*.dat` signed `RouterInfo` files for dedicated IVNP networks. |
| `RESEED_DEDICATED_CRAWL` | `-dedicated-crawl` | Enable isolated embedded floodfill crawler routers for `-dedicated-netids` sharing `-router-port` (`true` by default unless `-no-router` is set). |
| `RESEED_DEDICATED_TRANSIT` | `-dedicated-transit` | Allow bounded transit tunnel participation on dedicated crawler routers (`false` by default; primary public `netId = 2` crawler always keeps transit disabled). |
| `RESEED_DEDICATED_MAX_TRANSIT_TUNNELS` | `-dedicated-max-transit-tunnels` | Maximum participating transit tunnels per dedicated crawler when `-dedicated-transit` is enabled (default `256`). |
| `RESEED_DEDICATED_MAX_TRANSIT_BPS` | `-dedicated-max-transit-bps` | Aggregate transit bandwidth cap in bytes/sec per dedicated crawler when `-dedicated-transit` is enabled (default `4194304`, 4 MiB/s). |
| `RESEED_DEDICATED_MAX_SESSIONS` | `-dedicated-max-sessions` | Per-transport session cap on dedicated crawler routers (default `64`). |
| `RESEED_ROUTER_PORT` | `-router-port` | Shared TCP/UDP port for embedded router transports (`0` for ephemeral). |
| `RESEED_ROUTER_ADVERTISE_HOST` | `-router-advertise-host` | Public host or IP advertised in embedded `RouterInfo` records (requires `-router-port`). |
| `RESEED_ROUTER_ADVERTISE_PORT` | `-router-advertise-port` | External port advertised when NAT forwards a different port to `-router-port`. |
| `RESEED_ROUTER_IPV6` | `-router-ipv6` | Enable dual-stack IPv4+IPv6 sockets (`[::]`) on embedded router(s) (`false` by default). |
| `RESEED_NET_DISABLE_TRANSPORTS` / `RESEED_NET_<ID>_DISABLE_TRANSPORTS` | `-net-disable-transports` | Disable individual transports per network (`ntcp2`, `ssu2`, `vtls`, `vquic`); at least one transport must remain enabled per network. |
| `RESEED_NET_VTLS_SNI` / `RESEED_NET_<ID>_VTLS_SNI` | `-net-vtls-sni` | Force explicit VTLS SNI hostname(s) per dedicated network (`netId != 2`), disabling SNI auto-pinning for that context. |
| `RESEED_NET_VTLS_FALLBACK` / `RESEED_NET_<ID>_VTLS_FALLBACK` | `-net-vtls-fallback` | Set VTLS fallback `host:port` per dedicated network (literal loopback targets use relaxed local-origin bounds). |
| `RESEED_NET_VQUIC_SNI` / `RESEED_NET_<ID>_VQUIC_SNI` | `-net-vquic-sni` | Force explicit VQUIC SNI hostname(s) per dedicated network (`netId != 2`), disabling SNI auto-pinning for that context. |
| `RESEED_NET_VQUIC_FALLBACK` / `RESEED_NET_<ID>_VQUIC_FALLBACK` | `-net-vquic-fallback` | Set VQUIC fallback `host:port` per dedicated network. |
| `RESEED_GRACEFUL_SHUTDOWN` | `-graceful-shutdown` | Graceful transit tunnel drain timeout (`0s..15m`) before stopping embedded routers on `SIGTERM`/`SIGINT`. |
| `RESEED_ADMIN_LISTEN` | `-admin-listen` | Separate HTTP admin listener for manual peer import and `RouterInfo` export (disabled when empty). |
| `RESEED_ADMIN_TOKEN` | `-admin-token` | Bearer token for `-admin-listen` (mandatory `>= 16` bytes for non-loopback binds). |

### Dedicated IVNP Network Co-Serving, Live Crawling & Manual Bootstrap Admin API

`ivnp-reseed` can serve signed SU3 archives for one or more dedicated IVNP networks (for example, the official IVNP dedicated network `netId = 105` or testnet `106`, including peers advertising `VTLS`, `VQUIC`, `NTCP2`, or `SSU2` addresses) from the same server instance while maintaining strict isolation from public I2P (`netId = 2`):

1. **Isolated Dedicated Floodfill Crawler (`-dedicated-crawl=true`)**: When `-dedicated-netids 105` runs alongside the embedded router, `DedicatedNetworkRunner` launches an isolated floodfill `node.Subsystem` per dedicated `netId` sharing the same `-router-port` TCP/UDP port via `SharedPortMux` (with `VTLS`, `VQUIC`, `NTCP2`, and `SSU2` enabled on the dedicated context and strictly `NTCP2`/`SSU2` on public `netId = 2`). Each runner preloads `<dedicated-seed-dir>/net-<id>/*.dat`, harvests newly discovered verified NetDB peers carrying dialable transport addresses, prunes records older than `24h`, runs rate-limited TCP reachability probes (`1500ms` timeout, excluding peers after `2` consecutive failures), and self-anchors its own signed `RouterInfo` when `-router-advertise-host` is set.
2. **SU3 Packaging, Isolated Peer Stores & Aggregate Telemetry**: On startup, on every `-interval` pass, and immediately after a manual admin import, `DedicatedNetworkRunner.Refresh` verifies signatures and exact `netId` equality, filters out unroutable (`transports=[]`), stale (`> 24h`), and repeatedly unreachable peers, deduplicates by router hash, signs `<data-dir>/i2pseeds-net<id>.su3`, and publishes it on `/i2pseeds.su3?netid=<id>` and `/net/<id>/i2pseeds.su3` with `Cache-Control: private`. The primary public store (`NewPeerStoreForNetwork(2)`) rejects any `RouterInfo` with `netId != 2` or any `VTLS`/`VQUIC` address. The web dashboard (`/`) and `/stats` (`dedicated_networks` array and `/stats?netid=<id>`) display aggregate operational counters (archive size, peer and floodfill counts, transport counts, transit capacity, and keyspace bucket totals) in dedicated network tabs while never exposing peer IP addresses, router hashes, Veil SNI hostnames, or ShortIDs.
3. **Separate Admin Listener (`-admin-listen`) for Initial Network Bootstrap**: Bind `-admin-listen 127.0.0.1:8081` (or a non-loopback address with `-admin-token` of at least `16` bytes) to manually extract signed `RouterInfo` records or register bootstrap nodes without touching the public reseed listener:

| Method & Endpoint | Description |
| :--- | :--- |
| `GET /admin/router-info` | Exports the embedded router's signed `RouterInfo` as raw `.dat` bytes or JSON (`?format=json`). Optional `?netid=<id>` selects a dedicated crawler (omitted uses primary `-netid`); optional `?hash=<i2p-b64\|hex\|b32>` exports a known peer |
| `GET /admin/peers` | Lists indexed peers (`hash`, `b32`, `floodfill`, `transports`, `published_at`, `reachable`) for the primary or `?netid=<id>` dedicated network |
| `POST /admin/peers/import`, `POST /admin/router-info` | Manually registers one raw `.dat` `RouterInfo` or up to `64` JSON base64 entries (`{"router_info_base64":"..."}` or `{"router_infos_base64":[...]}`). Auto-routes by the signed `RouterInfo`'s `netId` (or validates against `?netid=<id>`), persists dedicated peers under `<dedicated-seed-dir>/net-<id>/`, imports into the live NetDB, and immediately republishes `i2pseeds-net<id>.su3` |
| `POST /admin/refresh` | Triggers an immediate repackage for `?netid=<id>` (or all configured networks when omitted) |

```sh
# Extract the reseed node's own netId=105 RouterInfo:
curl -fsS "http://127.0.0.1:8081/admin/router-info?netid=105" -o reseed-net105.dat

# Register a newly launched ivnpd node into netId=105 and republish i2pseeds-net105.su3 immediately:
curl -fsS -X POST --data-binary @node1.dat "http://127.0.0.1:8081/admin/peers/import?netid=105"
```

When `RESEED_SEED_PHRASE` is set, `ivnp-reseed` reproduces the exact same RSA-4096 private key and X.509 certificate in memory on every restart; no private key file is ever written to disk. If no seed phrase is provided, `ivnp-reseed` generates an ephemeral keypair at startup.

`ivnp-reseed` reads `RESEED_SEED_PHRASE` only after flag parsing and then removes it from its own process environment, so the phrase never appears in flag usage or error output and is not inherited through the environment by anything the process starts later.

### Seed Phrase Derivation Versions

The signing certificate is public, so anyone can test seed phrase guesses offline by deriving a key and comparing it to the published public key. The derivation therefore determines how expensive each guess is.

| `-seed-kdf` | Derivation | Guess cost | Phrase requirement |
| :--- | :--- | :--- | :--- |
| `hkdf-sha512` (default) | `HKDF-SHA512` with the global salt `"ivnp-reseed"` and info `"reseed-rsa-4096"` | One RSA-4096 key generation (well under one second per core); no salt separates deployments | None enforced; a warning is logged at startup |
| `argon2id-v2` | `Argon2id` (`t=3`, `m=64 MiB`, `p=4`) salted with `"ivnp-reseed/argon2id-v2/signer:" + signer ID` | One Argon2id evaluation plus one RSA-4096 key generation per guess and per signer ID | At least `32` characters after whitespace normalization |

`hkdf-sha512` remains the default because changing the derivation changes the signing key, and every client that pins the existing certificate would reject the new one. Each version's algorithm and parameters are fixed; a stronger derivation will be added as a new version rather than by changing an existing one.

The phrase length floor is not an entropy measurement. Generate the phrase from a cryptographic random source, for example `openssl rand -base64 32` (256 bits), rather than choosing words by hand. With `argon2id-v2`, the signer ID is part of the salt, so changing `-signer-id` also changes the signing key; choose a signer ID unique to your deployment.

**Migrating an existing deployment to `argon2id-v2`:**

1. Generate a new random phrase of at least `32` characters.
2. Derive the new certificate offline, for example `RESEED_SEED_KDF=argon2id-v2 RESEED_SEED_PHRASE="<new phrase>" ivnp-reseed -once -no-router -data-dir <scratch dir> -signer-id <your signer id>`, and take `reseed-rsa.crt` from the scratch directory.
3. Distribute the new certificate to client reseed certificate stores (Java I2P, `i2pd`, IVNP) under your signer ID and wait until clients carry it. A client trusts one certificate per signer ID, so coordinate the cutover or publish the new key under a new signer ID.
4. Restart the production server with `RESEED_SEED_KDF=argon2id-v2` and the new phrase. Keep the old phrase until no client depends on the old certificate.

New deployments should start with `RESEED_SEED_KDF=argon2id-v2`.

Persistent artifacts in `-data-dir` (`reseed-peers.json`, `i2pseeds.su3`, `reseed-rsa.crt`, `reseed-rsa.pub.pem`) are written through `state.FilesystemStoreWriteAtomic`: each write goes to an exclusively created, randomly named `.ivnp-<hex>` file in the same directory (opened with `O_EXCL|O_NOFOLLOW`), is `fsync`ed, and is renamed over the target, so a symlink planted in `-data-dir` is never followed. Stale `<name>.tmp` files left by earlier releases are removed on startup.

> [!WARNING]
> **Back Up `RESEED_SEED_PHRASE` Securely**:
> Downstream routers (Java I2P, `i2pd`, and IVNP) authenticate reseed bundles by pinning the signer's X.509 certificate. Losing or omitting `RESEED_SEED_PHRASE` causes `ivnp-reseed` to generate a new keypair on restart, which will cause clients pinning your previous certificate to reject new `.su3` downloads.

---

## Deployment

### Standalone Binary

```bash
go build -trimpath -o /usr/local/bin/ivnp-reseed ./cmd/ivnp-reseed

# Run behind NAT with port forwarding configured on port 39898:
RESEED_SIGNER_ID="reseed@example.org" \
RESEED_SEED_KDF="argon2id-v2" \
RESEED_SEED_PHRASE="<output of: openssl rand -base64 32>" \
  ivnp-reseed -listen ":8080,:8443" -data-dir /var/lib/ivnp-reseed \
  -router-port 39898 -router-advertise-host reseed.example.org
```

### Docker (Distroless)

```bash
docker build -f cmd/ivnp-reseed/Dockerfile -t ivnp-reseed .

docker run -d \
  --name ivnp-reseed \
  --restart unless-stopped \
  -p 8080:8080 \
  -v ivnp_reseed_data:/data \
  -e RESEED_SIGNER_ID="reseed@ivnp.network" \
  -e RESEED_SEED_KDF="argon2id-v2" \
  -e RESEED_SEED_PHRASE="<saved output of: openssl rand -base64 32>" \
  ivnp-reseed
```

### Installing the Signer Certificate on Clients

Download the public certificate from `/reseed-rsa.crt` and place it into the client router's reseed certificate store using the filename `<signer_id_with_at_replaced_by_at_>` (for example, `reseed_at_ivnp.network.crt`):

- **Java I2P (`i2p.i2p`)**: `~/.i2p/certificates/reseed/` or `/var/lib/i2p/i2p-config/certificates/reseed/`
- **i2pd (`C++`)**: `~/.i2pd/certificates/reseed/` or `/var/lib/i2pd/certificates/reseed/`
- **IVNP**: `controlplane/internal/reseed/certs/`
