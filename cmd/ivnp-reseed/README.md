# ivnp-reseed

`ivnp-reseed` (`gosuda.org/ivnp/cmd/ivnp-reseed`) is a standalone I2P DHT crawler and SU3 reseed HTTP server. It runs an embedded floodfill router, explores all 256 Kademlia prefix buckets, probes advertised NTCP2 addresses over TCP, picks a diverse peer subset across XOR keyspace, and serves RSA-4096 / SHA-512 signed `.su3` bundles.

Before publishing a new server's certificate, set `RESEED_SEED_KDF=argon2id-v2` and back up `RESEED_SEED_PHRASE`. Downstream routers pin your X.509 cert; if you lose the seed phrase, the server generates a new keypair on restart and every client pinning the old cert will reject your bundles.

## How crawling, probing, and selection work

The crawler embeds a `node.Subsystem` in floodfill and tainted-copy mode with transit tunnels and client destinations turned off (`RouterLimit = 5000`). Because it advertises floodfill, it receives unsolicited `DatabaseStore` messages passively while running a 4-second harvest loop to import verified `RouterInfo` records into the peer store (capped at `5000` routers, persisted to `reseed-peers.json`). Peers that accept exploratory tunnel hops also get a scoring boost.

Each active crawl pass looks at peer counts across all 256 `Hash[0]` buckets:

- Empty buckets get 4-way quadrant lookups (`branchMask = 0xC0`, targets `0x00`, `0x40`, `0x80`, `0xC0`).
- Buckets with zero reachable peers get 2-way half-space lookups (`branchMask = 0x80`, targets `0x00`, `0x80`).
- Buckets with fewer than 4 reachable peers get a single uniform lookup (`branchMask = 0x00`).

Concurrency scales with how full the store is. Below `1024` reachable peers it runs `24` concurrent exploration queries per pass and prioritizes newcomers and sparse buckets. Once it reaches `1024`, it drops to `8` repair queries per pass and backs off unresponsive peers exponentially (`3m * 2^(fails-1)`, capped at `30m`).

### Reachability probing and Sybil protection

Showing up in the NetDB never marks a peer reachable. The prober dials advertised NTCP2 (or unclassified) addresses over TCP under a token bucket (`8.0` probes/s, burst `16`, `1.5s` timeout), trying at most `4` distinct `ip:port` targets per peer no matter how many addresses its `RouterInfo` lists. If a peer republishes with different addresses, it loses verified status until probed again.

We don't implement an SSU2 handshake probe yet, so SSU2-only peers stay unchecked and never make it into a bundle.

Because advertised addresses come from untrusted routers, the prober rejects zoned IPs (`ip.Zone() != ""`) before unmapping and only dials public global unicast addresses. Private RFC 1918 ranges, loopback, link-local, CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), multicast, reserved ranges, NAT64, deprecated IPv4-compatible (`::/96`), discard-only (`100::/64`), Teredo (`2001::/32`), 6to4 (`2002::/16`), and IPv4-mapped equivalents are all ignored.

To limit Sybil flooding, the peer store tracks `/16` IPv4 contention groups (after rejecting zoned IPs and unmapping IPv4-mapped IPv6). Within a `/16`, probe-verified peers outrank unchecked verifiable peers, which outrank SSU2-only peers, with repeatedly failing peers last. Floodfill status, tunnel participation, and quality score only break ties inside a tier. When the 5000-peer cap is reached, capacity eviction only drops unverified peers; if every stored peer is verified, newcomers are turned away. We ignore the `RouterInfo` `family` option for contention and selection because it's self-declared and unverified; it's only shown in dashboard stats.

### Bundle selection and SU3 format

Every `-interval` (default `10m`), the server selects up to `-target` (default `1024`) peers and signs one epoch archive. Candidates must advertise a dialable NTCP2 or SSU2 address, have a `RouterInfo` timestamp within the 24-hour client reseed window (`±2m` clock skew), and clear a 4-level fallback gate:

1. At least `85%` rolling 3h probe success and `>= 24h` uptime
2. Drop the 24h uptime requirement
3. Fall back to cumulative probe success rate
4. Any currently probe-verified peer

Every level still requires TCP probe verification. If fewer than `-min-bundle-peers` (default `10`) qualify, the server keeps serving the previous epoch's archive instead of publishing a tiny bundle.

Selection allows at most one router per `/16` IPv4 subnet and `/48` IPv6 prefix. From there, it runs greedy farthest-point sampling over 256-bit XOR distance: each pick maximizes the minimum XOR distance to peers already chosen, filling a 50% floodfill quota first and then the remaining slots. Entries are ordered across all 256 `Hash[0]` buckets so clients that stop reading early still see an even spread of the keyspace.

The archive uses the standard 40-byte I2P SU3 header (`Magic = "I2Psu3\x00"`, `FileType = 0` ZIP, `ContentType = 3` Reseed, `SignatureType = 0x0006` RSA-SHA512-4096, `SignatureLength = 512`). The signature is a raw PKCS#1 v1.5 block-type-1 signature over the 64-byte `SHA-512` digest of `header || version || signerID || zipPayload` with no ASN.1 `DigestInfo` prefix, matching Java I2P (`NONEwithRSA`), `i2pd`, and IVNP. Entries inside the ZIP are named `routerInfo-<i2pbase64>.dat` (44-character I2P Base64). When reading bundles back for inspection, the server caps scanning at `16384` ZIP entries, `4096` matching entries, `64 KiB` per seed file, and `64 MiB` total decompressed bytes, counting a peer only after its `RouterInfo` parses cleanly.

### Peer scoring

Tie-breaking and probe ordering use a simple additive score in `store.go`:

```go
// Laplace-smoothed probe success rate (0 to 40 pts)
smoothedRatio := float64(SuccessProbes+1) / float64(TotalProbes+2)
score += smoothedRatio * 40.0

// Lower EWMA RTT scores higher (0 to 25 pts)
if IsReachable && EWMARTT > 0 {
	score += 25.0 / (1.0 + (float64(EWMARTT.Milliseconds()) / 200.0))
}

if IsFloodfill {
	score += 25.0
}
if hoursOld < 24.0 {
	score += (1.0 - (hoursOld / 24.0)) * 10.0
}
if len(IPv4) > 0 && len(IPv6) > 0 {
	score += 5.0
}
if TunnelBuildAccepted {
	score += 15.0
}
score -= float64(ConsecutiveFails) * 15.0
```

## HTTP endpoints

| Method | Path | Content-Type | Notes |
| --- | --- | --- | --- |
| `GET` | `/` | `text/html; charset=utf-8` | Live dashboard (Public I2P + Dedicated IVNP tabs, 256-bucket heatmaps, relay meters). No external origins, `script-src 'self'` CSP. |
| `GET`, `HEAD` | `/assets/styles.css`, `/assets/app.js` | `text/css`, `application/javascript` | Embedded assets with `ETag` and `immutable` caching when `?v=<hash>` matches (`max-age=300` otherwise). |
| `GET` | `/stats` | `application/json` | Primary network telemetry plus aggregate `dedicated_networks` stats when configured. `/stats?netid=<primary>` returns the same JSON. |
| `GET` | `/stats?netid=<id>` | `application/json` | Aggregate telemetry for one configured dedicated network. |
| `GET` | `/i2pseeds.su3?netid=2` | `application/octet-stream` | Primary network signed SU3 bundle. |
| `GET` | `/i2pseeds.su3?netid=<id>` | `application/octet-stream` | Dedicated network SU3 bundle when `<id>` is in `-dedicated-netids` (`Cache-Control: private`). |
| `GET` | `/net/<id>/i2pseeds.su3` | `application/octet-stream` | Path-scoped alias for a dedicated network bundle (`<id> != 2`, `Cache-Control: private`). |
| `GET` | `/reseed-rsa.crt` | `application/x-x509-ca-cert` | Signer X.509 PEM certificate (alias `/reseed.crt`). |
| `GET` | `/reseed-rsa.pub.pem` | `text/plain` | 4096-bit RSA public key in PKIX PEM format (alias `/reseed.pub`). |
| `GET` | `/health` | `text/plain` | Returns `OK\n` (HTTP `200`). |

Primary bundles carry `Cache-Control: public, max-age=<interval>` (default `600`); dedicated bundles carry `Cache-Control: private, max-age=<interval>`. Both support `ETag` and `If-None-Match` (including weak `W/` tags) returning `304 Not Modified`, and return `503 Service Unavailable` until the first archive finishes building. Certificate endpoints send `Cache-Control: public, max-age=86400`.

Each `-listen` server sets `10s` header read timeout, `30s` total request read timeout, `60s` write timeout, `120s` idle keep-alive timeout, and a `16 KiB` header cap (`431` above that). There's no built-in concurrent connection cap, so put a reverse proxy or firewall limit in front of exposed listeners.

## Dedicated IVNP networks and the admin API

One `ivnp-reseed` process can serve public I2P (`netId = 2`) alongside dedicated networks like `ivnp_net` (`105`) or testnet (`106`) with completely separate peer stores.

With `-dedicated-netids 105` and `-dedicated-crawl=true` (default unless `-no-router` is set), the server starts an isolated floodfill `node.Subsystem` per dedicated `netId`, sharing `-router-port` through `SharedPortMux`. Dedicated contexts enable `VTLS`, `VQUIC`, `NTCP2`, and `SSU2`, while the public `netId = 2` context stays strictly on `NTCP2`/`SSU2` and rejects any `RouterInfo` with `netId != 2` or any `VTLS`/`VQUIC` address.

Each dedicated runner loads `<dedicated-seed-dir>/net-<id>/*.dat`, harvests verified peers with dialable transports, drops records older than 24h, runs rate-limited TCP probes (1.5s timeout, excluding peers after 2 consecutive failures), and self-anchors its own signed `RouterInfo` when `-router-advertise-host` is set. On startup, every `-interval`, and right after a manual admin import, it checks signatures and `netId` equality, deduplicates by router hash, signs `<data-dir>/i2pseeds-net<id>.su3`, and serves it with `Cache-Control: private`. Public telemetry (`/`, `/stats`, `/stats?netid=<id>`) only exposes aggregate counts for dedicated networks, never peer IPs, router hashes, Veil SNIs, or ShortIDs.

To bootstrap a fresh dedicated network or inspect peers without exposing anything on the public port, bind `-admin-listen` (e.g. `127.0.0.1:8081`; non-loopback binds require `-admin-token` of at least `16` bytes):

| Route | Behavior |
| --- | --- |
| `GET /admin/router-info` | Exports the embedded router's signed `RouterInfo` as raw `.dat` bytes or JSON (`?format=json`). Accepts `?netid=<id>` and `?hash=<i2p-b64\|hex\|b32>`. |
| `GET /admin/peers` | Lists indexed peers (`hash`, `b32`, `floodfill`, `transports`, `published_at`, `reachable`) for the primary or `?netid=<id>` network. |
| `POST /admin/peers/import`, `POST /admin/router-info` | Imports one raw `.dat` `RouterInfo` or up to `64` JSON base64 entries (`{"router_info_base64":"..."}` or `{"router_infos_base64":[...]}`). Auto-routes by signed `netId` (or checks `?netid=<id>`), writes dedicated seeds under `<dedicated-seed-dir>/net-<id>/`, injects into live NetDB, and republishes `i2pseeds-net<id>.su3`. |
| `POST /admin/refresh` | Repackages `?netid=<id>` right away, or all configured networks if omitted. |

```sh
curl -fsS "http://127.0.0.1:8081/admin/router-info?netid=105" -o reseed-net105.dat
curl -fsS -X POST --data-binary @node1.dat "http://127.0.0.1:8081/admin/peers/import?netid=105"
```

## Signing keys and state persistence

When `RESEED_SEED_PHRASE` is set, `ivnp-reseed` deterministically derives the same RSA-4096 private key and X.509 certificate in memory on every restart via `filippo.io/keygen.RSA(4096, secret)` and never writes a private key to disk. Without a seed phrase, it generates an ephemeral keypair on startup.

The binary reads `RESEED_SEED_PHRASE` after flag parsing and immediately unsets it from its own environment so it won't leak into error output or child processes. Use the environment variable rather than `-seed-phrase` so the secret doesn't show up in `/proc/<pid>/cmdline`.

### Seed phrase derivation versions

Because the signing cert is public, anyone can test seed phrase guesses offline by deriving a key and checking it against the published public key.

| `-seed-kdf` | Derivation | Offline guess cost | Phrase floor |
| --- | --- | --- | --- |
| `hkdf-sha512` (default) | `HKDF-SHA512`, global salt `"ivnp-reseed"`, info `"reseed-rsa-4096"` | One RSA-4096 keygen (sub-second per core); shared salt | None enforced (logs a startup warning) |
| `argon2id-v2` | `Argon2id` (`t=3`, `m=64 MiB`, `p=4`), salt `"ivnp-reseed/argon2id-v2/signer:" + signer ID` | One Argon2id pass plus one RSA-4096 keygen per guess and signer ID | At least `32` chars after whitespace normalization |

`hkdf-sha512` remains the default so existing deployments don't silently rotate keys and break pinned clients. Existing version parameters are frozen; stronger KDFs will be added under new version names.

The 32-character floor isn't an entropy check. Generate the phrase with `openssl rand -base64 32` instead of picking words by hand. Under `argon2id-v2`, `-signer-id` is part of the salt, so changing `-signer-id` changes the key.

To migrate an existing server to `argon2id-v2`:

1. Generate a new random phrase (`openssl rand -base64 32`).
2. Derive the new cert offline in a scratch directory:
   `RESEED_SEED_KDF=argon2id-v2 RESEED_SEED_PHRASE="<new phrase>" ivnp-reseed -once -no-router -data-dir <scratch> -signer-id <signer-id>`
3. Ship the new `reseed-rsa.crt` to client cert stores (Java I2P, `i2pd`, IVNP). Clients pin one cert per signer ID, so either coordinate the cutover or use a fresh signer ID.
4. Restart production with `RESEED_SEED_KDF=argon2id-v2` and the new phrase, keeping the old phrase archived until clients have updated.

Files in `-data-dir` (`reseed-peers.json`, `i2pseeds.su3`, `reseed-rsa.crt`, `reseed-rsa.pub.pem`) are written atomically via `O_EXCL|O_NOFOLLOW` temp files, `fsync`, and rename so symlinks in `-data-dir` are never followed.

## CLI flags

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

Any non-empty CLI flag overrides the matching `RESEED_*` environment variable. You must leave at least one transport enabled per network.

## Running `ivnp-reseed`

Build and run directly on a host with port `39898` forwarded:

```bash
go build -trimpath -buildvcs=false -ldflags="-buildid=" -o /usr/local/bin/ivnp-reseed ./cmd/ivnp-reseed

RESEED_SIGNER_ID="reseed@example.org" \
RESEED_SEED_KDF="argon2id-v2" \
RESEED_SEED_PHRASE="<output of: openssl rand -base64 32>" \
  ivnp-reseed -listen ":8080,:8443" -data-dir /var/lib/ivnp-reseed \
  -router-port 39898 -router-advertise-host reseed.example.org
```

Or with Docker:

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

To trust your server from a client router, download `/reseed-rsa.crt` and name it `<signer_id_with_at_replaced_by_at_>.crt` (e.g. `reseed_at_ivnp.network.crt`):

- Java I2P: `~/.i2p/certificates/reseed/` or `/var/lib/i2p/i2p-config/certificates/reseed/`
- `i2pd`: `~/.i2pd/certificates/reseed/` or `/var/lib/i2pd/certificates/reseed/`
- IVNP: `controlplane/internal/reseed/certs/`
