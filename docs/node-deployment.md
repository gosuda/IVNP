# IVNP Node Deployment Guide

This guide covers production deployment of IVNP relay, floodfill, and reseed nodes on Linux servers. Running an always-on router is a substantial contribution to the project: each reachable node widens Kademlia NetDB coverage, increases tunnel path diversity, adds SSU2 NAT traversal capacity, and reduces reliance on a small set of bootstrap anchors.

Two production topologies are documented below:

1. **Dual-Homed (`i2p` + `ivnp_net`) [Recommended]**: Serves both public I2P (`netId = 2`) and the official IVNP dedicated overlay (`netId = 105`) from a single server.
2. **Dedicated `ivnp_net` Only (`netId = 105`)**: Lightweight single-network floodfill and transit node sized for constrained hosts (256 to 512 MiB RAM, 1 vCPU).

All examples use RFC 5737 documentation IP addresses (`203.0.113.10`, `198.51.100.20`) and generic hostnames (`example.org`, `example.com`). Replace these placeholders with your server's public addresses, hostnames, and generated secrets.

---

## Topology Comparison & Resource Sizing

Choose the topology that fits your host memory budget and operational goals:

| Topology | Networks Served | Transports | Recommended Host Budget | Typical Live RAM | Binary / Runtime |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Dual-Homed (`i2p` + `ivnp_net`)** *(Recommended)* | `netId = 2` + `netId = 105` | `NTCP2`, `SSU2` (`i2p`); `VTLS`, `VQUIC`, `NTCP2`, `SSU2` (`ivnp_net`) | >= 1 GiB RAM, 1 to 2 vCPU | ~120 to 180 MiB (`ivnp-reseed`) or ~140 to 220 MiB (two `ivnpd` units) | Prebuilt `ivnpd`, `ghcr.io/gosuda/ivnpd`, or `ghcr.io/gosuda/ivnp-reseed` |
| **Dedicated `ivnp_net` Only** | `netId = 105` | `VTLS`, `VQUIC`, `NTCP2`, `SSU2` (single shared port) | >= 384 MiB RAM, 1 vCPU | ~10 to 30 MiB (low load), capped at 180 to 220 MiB | Prebuilt static `ivnpd` binary or `ghcr.io/gosuda/ivnpd` |

> [!NOTE]
> Both topologies enable public-I2P-aligned Sybil and eclipse protections (`bucket_subnet_quota = 2`, `ip_restriction = 2`, `router_info_floodfill_k = 5`, `lease_set_floodfill_k = 4`), restrict outbound peer dials to global unicast space (`peer_address_policy = public`), default to `100 Mbps` (`max_transit_bandwidth_bytes_per_second = 12500000`) and `4096` participating transit tunnels (`max_transit_tunnels = 4096`), and enable 10-minute graceful transit tunnel draining on shutdown (`graceful_shutdown_timeout = 10m`). Operators on heavily constrained 256 to 512 MiB hosts can lower these transit caps to match their NIC and memory budget.

---

## Prebuilt Binaries & GHCR Images (SLSA v1.0 Level 2 Verified)

Every GitHub Release publishes reproducible static `ivnpd` archives (`linux/amd64`, `linux/arm64`, and other platforms) alongside multi-architecture Distroless container images on GitHub Container Registry (`ghcr.io/gosuda/ivnpd` and `ghcr.io/gosuda/ivnp-reseed`), all backed by Sigstore SLSA v1.0 Build Level 2 attestations.

### Static Binary Installation

```sh
VERSION="v0.18.0"
ARCH="linux-amd64" # or linux-arm64
ARCHIVE="ivnpd-${VERSION}-${ARCH}.tar.gz"
BASE="https://github.com/gosuda/IVNP/releases/download/${VERSION}"

curl -fsSLO "${BASE}/${ARCHIVE}"
curl -fsSLO "${BASE}/SHA256SUMS"
curl -fsSLO "${BASE}/ivnpd-${VERSION}.sigstore.json"

# 1. Verify SHA-256 digest
grep " ${ARCHIVE}\$" SHA256SUMS | sha256sum -c -

# 2. Verify SLSA v1.0 Build Level 2 provenance (requires GitHub CLI `gh`)
gh attestation verify "${ARCHIVE}" \
  --bundle "ivnpd-${VERSION}.sigstore.json" \
  --repo gosuda/IVNP \
  --signer-workflow gosuda/IVNP/.github/workflows/release.yml \
  --source-ref "refs/tags/${VERSION}" \
  --deny-self-hosted-runners

# 3. Install binary and create dedicated service user
tar -xzf "${ARCHIVE}"
install -m 0755 "ivnpd-${VERSION}-${ARCH}/ivnpd" /usr/local/bin/ivnpd
/usr/local/bin/ivnpd -version

useradd --system --no-create-home --home-dir /var/lib/ivnp --shell /usr/sbin/nologin ivnp
install -d -o ivnp -g ivnp -m 0750 /etc/ivnp /var/lib/ivnp /var/lib/ivnp/tmp
```

### Container Image Verification (GHCR)

Verify the OCI provenance of `ghcr.io/gosuda/ivnpd` or `ghcr.io/gosuda/ivnp-reseed` directly against GitHub Attestations before pulling:

```sh
VERSION="v0.18.0"
gh attestation verify "oci://ghcr.io/gosuda/ivnp-reseed:${VERSION}" \
  --repo gosuda/IVNP \
  --signer-workflow gosuda/IVNP/.github/workflows/release.yml \
  --source-ref "refs/tags/${VERSION}" \
  --deny-self-hosted-runners
```

### One-Command Docker Node (`scripts/ivnpd-docker.py`)

`scripts/ivnpd-docker.py` installs the [Option 2](#option-2-dedicated-ivnp_net-only-deployment-netid--105) topology as a Docker container and keeps it current. It verifies the GHCR image attestation, writes a `0600` config, starts the container with the resource limits of the hardened systemd unit, and arms a delayed update timer. The script is one file that uses the Python 3.11+ standard library. It needs Docker, a logged-in `gh`, and systemd user services; run `sudo loginctl enable-linger "$USER"` once so the timer runs without a login session.

```sh
python3 scripts/ivnpd-docker.py install
python3 scripts/ivnpd-docker.py check
```

| Command | Effect |
| :--- | :--- |
| `install` | Verifies the release with `gh attestation verify`, pulls the image, writes `<dir>/data/ivnp.conf` if missing, validates it with `ivnpd -test-config`, starts the container, copies the script to `<dir>/bin`, and enables `ivnpd-updater.timer`. A rerun keeps the existing config and container. |
| `update` | Run by the timer. Applies the newest stable release after the rollout delay below, with attestation, `-test-config` preflight, graceful drain, health wait, and rollback. `--dry-run` reports the decision; `--force` skips the delay and the failed-release guard. |
| `check` | Prints PASS or FAIL for restart policy, boot enablement, lingering, timer state, `/healthz`, `network_id` 105, `/readyz` (`ready`, `floodfill_advertised`, `router_reachable`), log hygiene, and presence in the `netid=105` reseed archive and stats. Exits 1 on any failure. |
| `uninstall` | Disables the timer, stops a running updater, drains and removes the containers, and keeps the data directory. |

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `--dir` (all commands) | `~/.local/share/ivnpd` | Node home: `data/` (config, router identity), `updater/` (rollout salt, failed-release tag, swap marker), `bin/`. |
| `--port` (`install`) | `14443` | Shared TCP and UDP port for all four transports. The container runs unprivileged without capabilities, so preflight rejects ports below `net.ipv4.ip_unprivileged_port_start` (1024 by default). Lower that sysctl to 443 first to use port 443. |
| `--advertise-host` (`install`) | none | Public IPv4 to publish in `RouterInfo`. Set it only when the router answers neither NAT-PMP nor UPnP, and forward `--port` to the host yourself. |
| `--tag` (`install`) | latest stable | Release to install, for example `v0.13.0`. |

Design points:

- The container uses `--network host` so that NAT-PMP and UPnP discovery reach the router. Without `advertise_host`, the node learns the public IPv4 from the gateway, maps the port, and republishes `RouterInfo` when the address changes.
- The control API listens on `127.0.0.1:7650` with a generated bearer token, and metrics on `127.0.0.1:19090`. The image `HEALTHCHECK` is disabled because it probes port 9090 of the host under host networking; the updater polls `/healthz` on 19090 instead.
- Update timing follows the [binary updater](#automated-updates--fleet-desynchronization): a release must be 4 hours old plus a per-release offset in `[0, 24h)` derived from a random local salt. The timer fires every 6 hours with up to 6 hours of random delay.
- The updater writes `<dir>/updater/swap-in-progress` before it stops the running container. A run that finds the marker after a crash or reboot restores the previous container. If the replacement container is already running, that run waits for `/healthz` first: it keeps a healthy replacement, and rolls back to the previous container and records the release as failed when the check fails. A container that you stopped by hand, without a marker, stays stopped. After a host reboot during a swap, the node stays down until the next timer run (at most 6 hours between runs plus 6 hours of random delay).
- Back up `<dir>/data/state/router.keys`, `<dir>/data/state/router.state`, and `<dir>/data/ivnp.conf`; they hold the RouterHash identity.
- The script installs a user unit named `ivnpd-updater`, the same name as the binary updater's system unit. Do not run it on a host that already runs the binary updater: both timers would run, and the host would carry a binary node and a container node on `ivnp_net`.
- The timer runs the copied script through the `python3` that is on `PATH` when you run `install`. Preflight rejects a `python3` older than 3.11, because the script needs `datetime.UTC` and ISO timestamps that end in `Z`.

---

## Option 1 (Recommended): Dual-Homed Deployment (`i2p` + `ivnp_net`)

A dual-homed node strengthens both public I2P (`netId = 2`) and `ivnp_net` (`netId = 105`) from one server while keeping NetDB tables, tunnel pools, and `RouterInfo` records strictly isolated between networks. Choose **Method A** (dual-instance `ivnpd`) to contribute full transit and floodfill routing on both networks, or **Method B** (`cmd/ivnp-reseed` container) to share a single TCP/UDP port across both networks and optionally serve signed SU3 reseed bundles.

### Method A: Dual-Instance `ivnpd` (Full Transit + Floodfill on Both Overlays)

Each `ivnpd` process manages one network context. Running two systemd template instances (`ivnpd@ivnp_net` and `ivnpd@i2p`) from the same static binary contributes full floodfill and bounded transit routing to both overlays with zero build toolchain on the host.

1. Create isolated state directories:

```sh
install -d -o ivnp -g ivnp -m 0750 \
  /etc/ivnp \
  /var/lib/ivnp/ivnp_net /var/lib/ivnp/ivnp_net/tmp \
  /var/lib/ivnp/i2p /var/lib/ivnp/i2p/tmp
```

2. Write `/etc/ivnp/ivnp_net.conf` (`chown ivnp:ivnp`, `chmod 0600`):

```ini
[paths]
data_dir = /var/lib/ivnp/ivnp_net
temp_dir = /var/lib/ivnp/ivnp_net/tmp

[network]
id = 105
profile = dedicated
ipv4 = true
ipv6 = true
peer_address_policy = public

[router]
floodfill = true
transit = true
max_transit_tunnels = 4096
max_transit_bandwidth_bytes_per_second = 12500000
graceful_shutdown_timeout = 10m

[netdb]
bucket_capacity = 16
bucket_subnet_quota = 2
lookup_capacity = 32
min_routers = 1
router_info_floodfill_k = 5
lease_set_floodfill_k = 4

[tunnel]
hops = 1
ip_restriction = 2
exploratory_inbound_target = 2
exploratory_outbound_target = 2
exploratory_pool_capacity = 6
build_pending_capacity = 24
maintenance_interval = 5s
probe_timeout = 10s
probe_failure_threshold = 2

[ntcp2]
enabled = true
bind_host = ::
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true
max_sessions = 256
idle_timeout = 5m

[ssu2]
enabled = true
bind_host = ::
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true
max_sessions = 256
idle_timeout = 5m

[vtls]
enabled = true
bind_host = ::
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true
auto_pin_sni = true
max_sessions = 256
idle_timeout = 5m

[vquic]
enabled = true
bind_host = ::
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true
auto_pin_sni = true
max_sessions = 256
idle_timeout = 5m

[reseed]
enabled = true
endpoints = https://hotseed.gosuda.org/i2pseeds.su3?netid=105
timeout = 30s
verify_anchor_count = 1

[sam]
enabled = false

[addressbook]
enabled = false

[http_proxy]
enabled = false

[socks5]
enabled = false

[control]
enabled = true
listen_host = 127.0.0.1
listen_port = 7650
bearer_token = <REPLACE_WITH_OPENSSL_RAND_HEX_24>
max_connections = 8

[metrics]
enabled = true
listen_host = 127.0.0.1
listen_port = 9090
max_connections = 8

[log]
level = info
format = text
```

3. Write `/etc/ivnp/i2p.conf` (`chown ivnp:ivnp`, `chmod 0600`) for public I2P (`netId = 2`, NTCP2 + SSU2 only, on a separate port such as `14443`):

```ini
[paths]
data_dir = /var/lib/ivnp/i2p
temp_dir = /var/lib/ivnp/i2p/tmp

[network]
id = 2
profile = public
ipv4 = true
ipv6 = true
peer_address_policy = public

[router]
floodfill = true
transit = true
max_transit_tunnels = 4096
max_transit_bandwidth_bytes_per_second = 12500000
graceful_shutdown_timeout = 10m

[ntcp2]
enabled = true
bind_host = ::
bind_port = 14443
advertise_host = 203.0.113.10
advertise_port = 14443
max_sessions = 256
idle_timeout = 10m

[ssu2]
enabled = true
bind_host = ::
bind_port = 14443
advertise_host = 203.0.113.10
advertise_port = 14443
max_sessions = 256
idle_timeout = 10m

[sam]
enabled = false

[addressbook]
enabled = false

[http_proxy]
enabled = false

[socks5]
enabled = false

[control]
enabled = true
listen_host = 127.0.0.1
listen_port = 7651
bearer_token = <REPLACE_WITH_SECOND_OPENSSL_RAND_HEX_24>
max_connections = 8

[metrics]
enabled = true
listen_host = 127.0.0.1
listen_port = 9091
max_connections = 8

[log]
level = info
format = text
```

4. Validate both configuration files before starting the services:

```sh
sudo -u ivnp /usr/local/bin/ivnpd -config /etc/ivnp/ivnp_net.conf -test-config
sudo -u ivnp /usr/local/bin/ivnpd -config /etc/ivnp/i2p.conf -test-config
```

### Method B: Single-Port Dual-Homed Floodfill and Reseed Container (`ghcr.io/gosuda/ivnp-reseed`)

To run both `netId = 2` (floodfill crawler, `Transit = false`) and `netId = 105` (floodfill + bounded transit via `RESEED_DEDICATED_TRANSIT=true`) on **one shared TCP/UDP port** via `SharedPortMux` and serve signed SU3 reseed bundles, deploy the SLSA-verified Distroless image `ghcr.io/gosuda/ivnp-reseed`.

1. Generate a deterministic SU3 signing seed phrase and an admin bearer token (store both in an encrypted password manager; `RESEED_SEED_PHRASE` is never written to disk):

```sh
openssl rand -base64 32   # RESEED_SEED_PHRASE (>= 32 chars for argon2id-v2)
openssl rand -hex 24      # RESEED_ADMIN_TOKEN (>= 16 bytes for non-loopback binds)
```

2. Launch the container with explicit cgroup limits and a 660-second stop timeout matching the 10-minute graceful transit drain:

```sh
docker run -d \
  --name ivnp-reseed \
  --restart unless-stopped \
  --stop-timeout 660 \
  --memory 450m \
  --memory-swap 578m \
  --memory-reservation 256m \
  --cpus 0.6 \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8080:8080/tcp \
  -p 127.0.0.1:8081:8081/tcp \
  -p 14443:14443/tcp \
  -p 14443:14443/udp \
  -v ivnp_reseed_data:/data \
  -e RESEED_SIGNER_ID="reseed@example.org" \
  -e RESEED_SEED_KDF="argon2id-v2" \
  -e RESEED_SEED_PHRASE="<SAVED_SEED_PHRASE>" \
  -e RESEED_DEDICATED_NETIDS="105" \
  -e RESEED_DEDICATED_TRANSIT="true" \
  -e RESEED_DEDICATED_MAX_TRANSIT_TUNNELS="4096" \
  -e RESEED_DEDICATED_MAX_TRANSIT_BPS="12500000" \
  -e RESEED_DEDICATED_MAX_SESSIONS="256" \
  -e RESEED_ROUTER_PORT="14443" \
  -e RESEED_ROUTER_ADVERTISE_HOST="203.0.113.10" \
  -e RESEED_ROUTER_IPV6="true" \
  -e RESEED_GRACEFUL_SHUTDOWN="10m" \
  -e RESEED_ADMIN_LISTEN="0.0.0.0:8081" \
  -e RESEED_ADMIN_TOKEN="<SAVED_ADMIN_TOKEN>" \
  -e GOMEMLIMIT="320MiB" \
  -e GOGC="75" \
  ghcr.io/gosuda/ivnp-reseed:v0.18.0
```

Per-network transport controls are also available via `RESEED_NET_<ID>_DISABLE_TRANSPORTS` (for example `RESEED_NET_105_DISABLE_TRANSPORTS=ntcp2,ssu2`), `RESEED_NET_<ID>_VTLS_SNI`, `RESEED_NET_<ID>_VTLS_FALLBACK`, `RESEED_NET_<ID>_VQUIC_SNI`, and `RESEED_NET_<ID>_VQUIC_FALLBACK`. Public endpoints (`/`, `/stats`, `/health`, `/i2pseeds.su3?netid=2`) keep public `netId = 2` counts isolated from aggregate `dedicated_networks` telemetry and never expose dedicated peer IPs, router hashes, Veil SNIs, or ShortIDs. See [`cmd/ivnp-reseed/README.md`](../cmd/ivnp-reseed/README.md) for all flags and admin API routes.

---

## Option 2: Dedicated `ivnp_net` Only Deployment (`netId = 105`)

For lightweight VPS instances (256 to 512 MiB RAM, 1 vCPU), run a single prebuilt `ivnpd` binary dedicated to `ivnp_net` (`netId = 105`). Under steady low-to-moderate load, resident cgroup memory sits near 10 to 30 MiB while serving all four transports (`VTLS`, `VQUIC`, `NTCP2`, `SSU2`) on one shared port.

1. Write `/etc/ivnp/ivnp.conf` (`chown ivnp:ivnp`, `chmod 0600`):

```ini
[paths]
data_dir = /var/lib/ivnp
temp_dir = /var/lib/ivnp/tmp

[network]
id = 105
profile = dedicated
ipv4 = true
ipv6 = true
peer_address_policy = public

[router]
floodfill = true
transit = true
max_transit_tunnels = 4096
max_transit_bandwidth_bytes_per_second = 12500000
graceful_shutdown_timeout = 10m

[netdb]
bucket_capacity = 8
bucket_subnet_quota = 2
lookup_capacity = 16
min_routers = 1
router_info_floodfill_k = 5
lease_set_floodfill_k = 4

[tunnel]
hops = 1
ip_restriction = 2
exploratory_inbound_target = 2
exploratory_outbound_target = 2
exploratory_pool_capacity = 4
build_pending_capacity = 16
maintenance_interval = 5s
probe_timeout = 10s
probe_failure_threshold = 2

[ntcp2]
enabled = true
bind_host = ::
bind_port = 443
advertise_host = 198.51.100.20
advertise_port = 443
share_port = true
max_sessions = 256
idle_timeout = 5m

[ssu2]
enabled = true
bind_host = ::
bind_port = 443
advertise_host = 198.51.100.20
advertise_port = 443
share_port = true
max_sessions = 256
idle_timeout = 5m

[vtls]
enabled = true
bind_host = ::
bind_port = 443
advertise_host = 198.51.100.20
advertise_port = 443
share_port = true
auto_pin_sni = true
max_sessions = 256
idle_timeout = 5m

[vquic]
enabled = true
bind_host = ::
bind_port = 443
advertise_host = 198.51.100.20
advertise_port = 443
share_port = true
auto_pin_sni = true
max_sessions = 256
idle_timeout = 5m

[reseed]
enabled = true
endpoints = https://hotseed.gosuda.org/i2pseeds.su3?netid=105
timeout = 30s
verify_anchor_count = 1

[sam]
enabled = false

[addressbook]
enabled = false

[http_proxy]
enabled = false

[socks5]
enabled = false

[control]
enabled = true
listen_host = 127.0.0.1
listen_port = 7650
bearer_token = <REPLACE_WITH_OPENSSL_RAND_HEX_24>
max_connections = 8

[metrics]
enabled = true
listen_host = 127.0.0.1
listen_port = 9090
max_connections = 8

[log]
level = info
format = text
```

2. Validate the configuration (`ivnpd` rejects config files writable by group or other):

```sh
sudo -u ivnp /usr/local/bin/ivnpd -config /etc/ivnp/ivnp.conf -test-config
```

---

## Port Selection, Co-Hosting on `:443`, and SNI Reverse Proxies

Port `443` with `SharedPorts` (`share_port = true` and `net.ipv4.ip_unprivileged_port_start = 443` or `CAP_NET_BIND_SERVICE`) is strongly recommended for production Veil (`VTLS`/`VQUIC`) relays because all catalog fallback origins serve HTTPS and HTTP/3 on `:443`. Non-443 ports (such as `14443`, `24443`, or `39898`) remain supported across all four transports (`VTLS`, `VQUIC`, `NTCP2`, `SSU2`) by updating `bind_port`, `advertise_port`, and firewall rules, and listening Veil transports emit a one-time `WARN` log when bound or advertised on a non-443 port. When multiple Veil networks share a port via `SharedPortMux`, `node` injects a shared `VeilNodeSeed` so every Veil context on that host auto-pins to the same SNI cohort and fallback origin.

If you want to serve **both** your HTTPS reseed endpoint (or an existing website) **and** your IVNP router on port `443`, choose between two architectures:

| Architecture | Front Door on `:443` | Tradeoffs |
| :--- | :--- | :--- |
| **Pattern A: Built-in `SharedPortMux` + Loopback `VTLS` Fallback** | `ivnp-reseed` or `ivnpd` directly on `[::]:443` (TCP + UDP) | Zero external L4 proxy required. Authenticated `NTCP2`, `SSU2`, `VQUIC`, and `VTLS` sessions dispatch to their respective networks, while unauthenticated HTTPS traffic (`https://reseed.example.org/...`) splices transparently to a local loopback TLS terminator (`127.0.0.1:8443`). Literal loopback fallback addresses (`127.0.0.1` / `[::1]`) automatically use `DefaultLocalFallbackPolicy` (4 MiB / 60s DoS bounds without the 96 KiB remote-probe cutoff) so ~1 MiB SU3 archives transfer cleanly. Tradeoff: the local HTTPS proxy sees `127.0.0.1` as the peer IP. |
| **Pattern B: L4 SNI Reverse Proxy Front Door (HAProxy / nginx `stream`)** | HAProxy or nginx `stream` (`ssl_preread`) on `[::]:443` (TCP) | Best when port `443` already hosts web services or when you need real client IPs and HTTP/2 rate limiting on the reseed server. Route `SNI == reseed.example.org` to your HTTPS backend and `SNI == relay.example.com` (unterminated TCP pass-through) to `ivnpd` / `ivnp-reseed` in VTLS-only mode (`ntcp2` and `ssu2` disabled, `sni` forced, `auto_pin_sni = false`, `advertise_port = 443`). UDP `:443` remains free for `VQUIC` / `SSU2` if your web proxy does not bind HTTP/3. |

<details>
<summary>Pattern A configuration: Co-hosting Reseed HTTPS + Dual-Homed Node directly on :443 via loopback fallback</summary>

1. Configure your local TLS-terminating reverse proxy (Caddy or nginx with ACME TLS certificates for `reseed.example.org`) to listen on `127.0.0.1:8443` and reverse-proxy HTTP to `127.0.0.1:8080`.
2. Run `ivnp-reseed` on port `443` (host network or `-p 443:443/tcp -p 443:443/udp`) with loopback fallback enabled for `netId = 105`:

```sh
-e RESEED_ROUTER_PORT="443" \
-e RESEED_ROUTER_ADVERTISE_HOST="203.0.113.10" \
-e RESEED_NET_105_VTLS_SNI="reseed.example.org" \
-e RESEED_NET_105_VTLS_FALLBACK="127.0.0.1:8443"
```

When using `ivnpd` instead of `ivnp-reseed`, set the same fallback fields under `[vtls]`:

```ini
[vtls]
enabled = true
bind_host = ::
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true
sni = reseed.example.org
auto_pin_sni = false
fallback = 127.0.0.1:8443
```

</details>

<details>
<summary>Pattern B configuration: Behind an L4 SNI reverse proxy (VTLS-only, NTCP2/SSU2 disabled, forced SNI)</summary>

1. Configure `ivnpd` (`/etc/ivnp/ivnp.conf`) to disable `NTCP2`, `SSU2`, and `VQUIC` (or keep `VQUIC` on UDP `443` if free), bind `VTLS` on loopback `127.0.0.1:10443`, advertise `443`, force an explicit SNI matching your proxy rule, and point `fallback` to your local HTTPS backend so active probes receive a genuine certificate:

```ini
[ntcp2]
enabled = false

[ssu2]
enabled = false

[vquic]
enabled = false

[vtls]
enabled = true
bind_host = 127.0.0.1
bind_port = 10443
advertise_host = 203.0.113.10
advertise_port = 443
sni = relay.example.com
auto_pin_sni = false
fallback = 127.0.0.1:8443
max_sessions = 64
idle_timeout = 5m
```

For `cmd/ivnp-reseed`, the equivalent per-network environment variables for `netId = 105` are:

```sh
RESEED_NET_105_DISABLE_TRANSPORTS="ntcp2,ssu2,vquic"
RESEED_NET_105_VTLS_SNI="relay.example.com"
RESEED_NET_105_VTLS_FALLBACK="127.0.0.1:8443"
```

2. Route TCP `:443` by SNI without terminating TLS for `relay.example.com`:

```nginx
# /etc/nginx/nginx.conf (stream block)
stream {
    map $ssl_preread_server_name $sni_upstream {
        reseed.example.org  127.0.0.1:8443;   # Local HTTPS terminator -> ivnp-reseed :8080
        relay.example.com   127.0.0.1:10443;  # Raw TCP pass-through -> ivnpd VTLS
        default             127.0.0.1:8443;
    }

    server {
        listen 443;
        listen [::]:443;
        ssl_preread on;
        proxy_pass $sni_upstream;
    }
}
```

```haproxy
# /etc/haproxy/haproxy.cfg (L4 TCP SNI pass-through; optional non-TLS NTCP2 fallback)
frontend tcp_443
    bind *:443
    bind :::443 v6only
    mode tcp
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.ssl_hello_type 1 }
    use_backend https_reseed if { req.ssl_sni -i reseed.example.org }
    use_backend ivnp_vtls    if { req.ssl_sni -i relay.example.com }
    default_backend https_reseed

backend https_reseed
    mode tcp
    server local_tls 127.0.0.1:8443 send-proxy-v2

backend ivnp_vtls
    mode tcp
    server local_vtls 127.0.0.1:10443
```

</details>

---

## Linux Isolation & Host Hardening Configurations

Because `ivnpd` is a static Go binary (`CGO_ENABLED=0`) with no dynamic libraries or child processes, it isolates cleanly using native Linux kernel primitives with near-zero RAM overhead (scoring `1.0 OK` on `systemd-analyze security`). Expand each section below to apply the isolation layers.

<details>
<summary>1. Kernel sysctl tuning and firewall rules (zero-capability port 443 bind + UDP buffers)</summary>

Create `/etc/sysctl.d/99-ivnp.conf` to permit unprivileged binding on port `443` (eliminating `CAP_NET_BIND_SERVICE`), cap `nf_conntrack` memory on small VPS hosts, and size socket buffers for UDP (`SSU2` / `VQUIC`):

```ini
# /etc/sysctl.d/99-ivnp.conf
net.ipv4.ip_unprivileged_port_start = 443
net.core.rmem_max = 1048576
net.core.wmem_max = 1048576
# On >= 1 GiB hosts, raise rmem_max/wmem_max to 4194304.
# On small <= 512 MiB hosts, bound conntrack table size:
net.netfilter.nf_conntrack_max = 16384
```

Apply sysctl settings and open only your chosen transport ports:

```sh
sysctl --system

# UFW example (adjust ports if not using 443 / 14443)
ufw allow 443/tcp
ufw allow 443/udp
ufw allow 14443/tcp
ufw allow 14443/udp
```

```nft
# nftables inet filter input chain rules
tcp dport 443 accept
udp dport 443 accept
# Add 14443/tcp and 14443/udp when running dual-instance i2p alongside ivnp_net
```

</details>

<details>
<summary>2. Minimal empty RootDirectory layout and enforcing AppArmor 4.0 profile</summary>

Prepare an empty chroot tree containing only mount-point stubs so `ivnpd` cannot see host binaries, shells, or `/etc/passwd`:

```sh
mkdir -p \
  /var/lib/ivnp-root/usr/local/bin \
  /var/lib/ivnp-root/etc/ivnp \
  /var/lib/ivnp-root/etc/ssl/certs \
  /var/lib/ivnp-root/var/lib/ivnp \
  /var/lib/ivnp-root/proc \
  /var/lib/ivnp-root/sys \
  /var/lib/ivnp-root/dev \
  /var/lib/ivnp-root/tmp
chmod 1777 /var/lib/ivnp-root/tmp
touch \
  /var/lib/ivnp-root/usr/local/bin/ivnpd \
  /var/lib/ivnp-root/etc/ssl/certs/ca-certificates.crt \
  /var/lib/ivnp-root/etc/resolv.conf \
  /var/lib/ivnp-root/etc/hosts
```

Write `/etc/apparmor.d/ivnpd` (AppArmor 4.0 on Debian 13 / Ubuntu 24.04+; use `abi <abi/3.0>` on older kernels):

```apparmor
abi <abi/4.0>,
include <tunables/global>

profile ivnpd flags=(attach_disconnected) {
  # Binary mapping only; deny all child exec transitions
  /usr/local/bin/ivnpd mr,
  deny /** x,

  # Standard pseudo-devices inside PrivateDevices
  /dev/null rw,
  /dev/urandom r,

  # Read-only config, CA bundle, and DNS resolver
  /etc/ivnp/ r,
  /etc/ivnp/*.conf r,
  /etc/ssl/certs/ r,
  /etc/ssl/certs/ca-certificates.crt r,
  /etc/resolv.conf r,
  /etc/hosts r,

  # Writable persistent router state
  /var/lib/ivnp/ r,
  /var/lib/ivnp/** rwk,

  # Minimal Go runtime /proc and /sys reads
  /proc/@{pid}/** r,
  /proc/sys/net/** r,
  /sys/kernel/mm/transparent_hugepage/hpage_pmd_size r,
  /sys/fs/cgroup/** r,

  # Go internal signals (SIGURG preemption) and systemd shutdown signals
  signal (send, receive) peer=ivnpd,
  signal (receive) set=(term, int, hup, kill, cont) peer=unconfined,

  # Allow writing stdout/stderr logs to inherited systemd-journald stream fd only
  unix (send) type=stream peer=(label=unconfined),

  # IPv4 and IPv6 TCP/UDP sockets only (no raw/packet/new unix)
  network inet stream,
  network inet dgram,
  network inet6 stream,
  network inet6 dgram,

  # Deny ptrace, mount, and all Linux capabilities
  deny ptrace,
  deny mount,
  deny umount,
  deny capability,
}
```

Load and verify the profile:

```sh
apparmor_parser -r /etc/apparmor.d/ivnpd
aa-status | grep ivnpd
```

</details>

<details>
<summary>3. Hardened systemd unit (single-network ivnpd.service and dual-instance ivnpd@.service)</summary>

Single-network `/etc/systemd/system/ivnpd.service` (note `TimeoutStopSec=660s` so the 10-minute graceful transit drain finishes cleanly before systemd escalates to `SIGKILL`):

```ini
[Unit]
Description=IVNP Dedicated Network Floodfill Router (netId=105)
After=network-online.target chrony.service apparmor.service
Wants=network-online.target

[Service]
Type=simple
User=ivnp
Group=ivnp
Environment=GOMEMLIMIT=140MiB
Environment=GOGC=50
Environment=GOMAXPROCS=1
ExecStart=/usr/local/bin/ivnpd -config /etc/ivnp/ivnp.conf -webui=false -http-proxy=false -socks5=false
Restart=on-failure
RestartSec=5s
TimeoutStopSec=660s

# cgroup v2 resource limits
MemoryAccounting=yes
MemoryHigh=180M
MemoryMax=220M
MemorySwapMax=128M
CPUAccounting=yes
CPUQuota=75%
TasksMax=256
LimitNOFILE=4096
OOMPolicy=kill

# Zero capabilities, user namespace, and minimal empty RootDirectory
AmbientCapabilities=
CapabilityBoundingSet=
PrivateUsers=yes
PrivateIPC=yes
RemoveIPC=yes
RootDirectory=/var/lib/ivnp-root
MountAPIVFS=yes
BindReadOnlyPaths=/usr/local/bin/ivnpd /etc/ivnp /etc/ssl/certs/ca-certificates.crt /etc/resolv.conf /etc/hosts
BindPaths=/var/lib/ivnp

NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
DevicePolicy=closed
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectProc=invisible
ProcSubset=pid
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_INET AF_INET6
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
UMask=0077

# Kernel eBPF SSRF egress/ingress filter (blocks RFC1918, CGNAT, link-local, ULA)
# Ensure /etc/resolv.conf uses public DNS resolvers when enabling IPAddressDeny.
IPAddressDeny=10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 fc00::/7 fe80::/10
IPAddressAllow=localhost

# Strict Go runtime seccomp allowlist
SystemCallArchitectures=native
SystemCallFilter=@basic-io @io-event @network-io @signal @sync tgkill flock futex futex_waitv clone clone3 rseq execve exit exit_group restart_syscall getpid gettid getuid geteuid getgid getegid sched_yield sched_getaffinity nanosleep clock_nanosleep clock_gettime gettimeofday mmap munmap mprotect madvise brk arch_prctl prctl set_tid_address set_robust_list getrlimit prlimit64 getrandom openat fstat newfstatat statx statfs fstatfs getdents64 fcntl ioctl ftruncate renameat renameat2 unlinkat mkdirat fchmod fchmodat readlinkat getcwd pipe2 uname sysinfo umask faccessat faccessat2 dup dup2 dup3

# Enforcing AppArmor MAC profile
AppArmorProfile=ivnpd

[Install]
WantedBy=multi-user.target
```

For **Option 1 Method A (dual-instance `ivnpd@ivnp_net` + `ivnpd@i2p`)**, save the same unit as `/etc/systemd/system/ivnpd@.service`, change `ExecStart` to `-config /etc/ivnp/%i.conf`, increase `MemoryHigh`/`MemoryMax` and `GOMEMLIMIT` for the public I2P instance, and enable both instances:

```sh
systemctl daemon-reload
systemctl enable --now ivnpd@ivnp_net.service ivnpd@i2p.service
```

</details>

---

## Automated Updates & Fleet Desynchronization

If every node checks for updates at a shared wall-clock hour (for example `04:00 UTC`) or upgrades immediately when a tag is published, new releases trigger synchronized restarts across the overlay. That simultaneous churn drops participating transit tunnels and momentarily thins NetDB floodfill quorum.

To preserve overall network availability and soften restart impact without a central coordinator, the updater uses **per-release deterministic hash rollout** paired with a native randomized daily/periodic systemd timer and `graceful_shutdown_timeout = 10m`:

- **No host-ID fingerprinting**: On first run, the updater generates an independent 32-byte random salt (`/var/cache/ivnp/rollout.salt`, mode `0600`) rather than reading `/etc/machine-id` or the router's `RouterHash`.
- **Fresh permutation on every release**: For each stable tag, the updater computes `rollout_offset = SHA-256(rollout_salt || ":" || tag)[:8] mod 86400` (`0` to `24h`) and requires `release_age >= 14400s (4h soak) + rollout_offset` before upgrading.
- **Natural canary ramp and zero phase-locking**: Two nodes that happen to upgrade near the same minute on `v0.9.0` receive independent offsets on `v0.9.1`, adjacent Kademlia XOR floodfills scatter across the full 24-hour rollout window, and early adopters act as an automatic canary before the rest of the fleet upgrades.
- **Graceful transit drain on restart**: When `systemctl restart` sends `SIGTERM`, `ivnpd` rejects new participating builds politely (`code 30`) while letting active participating tunnels expire naturally (up to 10 minutes, exiting immediately once active participating tunnels reach `0`).

Expand the section below for the self-contained Python 3 updater script and systemd timer.

<details>
<summary>Automated updater script (/usr/local/sbin/ivnpd-updater) and randomized systemd timer</summary>

1. Create `/usr/local/sbin/ivnpd-updater` (`chmod 0755`):

```python
#!/usr/bin/env python3
"""Unattended updater for prebuilt ivnpd releases with per-release hash rollout, soak, checksum, preflight, and rollback."""

import argparse
import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

REPO = os.environ.get("IVNPD_REPO", "gosuda/IVNP")
ARCH = os.environ.get("IVNPD_ARCH", "linux-amd64")
BIN_PATH = os.environ.get("IVNPD_BIN", "/usr/local/bin/ivnpd")
PREV_PATH = os.environ.get("IVNPD_PREV", "/usr/local/bin/ivnpd.prev")
CACHE_DIR = os.environ.get("IVNPD_CACHE_DIR", "/var/cache/ivnp")
RUN_USER = os.environ.get("IVNPD_USER", "ivnp")
SOAK_SECONDS = int(os.environ.get("IVNPD_SOAK_SECONDS", "14400"))
ROLLOUT_WINDOW = int(os.environ.get("IVNPD_ROLLOUT_WINDOW", "86400"))
HEALTH_TIMEOUT = int(os.environ.get("IVNPD_HEALTH_TIMEOUT", "30"))
SERVICES = os.environ.get("IVNPD_SERVICES", "ivnpd.service").split()
CONFIGS = os.environ.get("IVNPD_CONFIGS", "/etc/ivnp/ivnp.conf").split()
HEALTH_URLS = os.environ.get("IVNPD_HEALTH_URLS", "http://127.0.0.1:9090/healthz").split()
FAILED_TAG_FILE = os.path.join(CACHE_DIR, "failed-release.tag")
SALT_FILE = os.path.join(CACHE_DIR, "rollout.salt")


def log(msg: str) -> None:
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[{ts}] ivnpd-updater: {msg}", flush=True)


def http_get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "ivnpd-updater/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status} for {url}")
        return resp.read()


def load_or_create_salt() -> str:
    if os.path.exists(SALT_FILE):
        salt = open(SALT_FILE, encoding="utf-8").read().strip()
        if len(salt) >= 32:
            return salt
    salt = secrets.token_hex(32)
    fd = os.open(SALT_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(salt + "\n")
    return salt


def rollout_offset_seconds(salt: str, tag: str) -> int:
    if ROLLOUT_WINDOW <= 0:
        return 0
    digest = hashlib.sha256(f"{salt}:{tag}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % ROLLOUT_WINDOW


def current_version() -> str:
    if not os.path.exists(BIN_PATH):
        return ""
    out = subprocess.run([BIN_PATH, "-version"], capture_output=True, text=True, timeout=10)
    return out.stdout.strip() if out.returncode == 0 else ""


def latest_stable_release() -> tuple[str, float, dict[str, str]]:
    data = json.loads(http_get(f"https://api.github.com/repos/{REPO}/releases/latest"))
    if data.get("draft") or data.get("prerelease"):
        raise RuntimeError("latest release is draft or prerelease")
    tag = str(data["tag_name"]).strip()
    if "-" in tag:
        raise RuntimeError(f"skipping hyphenated prerelease tag {tag}")
    published = dt.datetime.fromisoformat(data["published_at"].replace("Z", "+00:00"))
    age_s = (dt.datetime.now(dt.timezone.utc) - published).total_seconds()
    assets = {a["name"]: a["browser_download_url"] for a in data.get("assets", [])}
    return tag, age_s, assets


def parse_checksum(manifest: str, filename: str) -> str:
    for line in manifest.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].lstrip("*") == filename:
            return parts[0].lower()
    raise RuntimeError(f"{filename} not found in SHA256SUMS")


def wait_healthy(timeout_s: int) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        ok = all(
            subprocess.run(["systemctl", "is-active", "--quiet", svc]).returncode == 0
            for svc in SERVICES
        )
        if ok:
            for url in HEALTH_URLS:
                try:
                    with urllib.request.urlopen(url, timeout=3) as resp:
                        if resp.status != 200:
                            ok = False
                            break
                except Exception:
                    ok = False
                    break
        if ok:
            time.sleep(5)
            return all(
                subprocess.run(["systemctl", "is-active", "--quiet", svc]).returncode == 0
                for svc in SERVICES
            )
        time.sleep(2)
    return False


def restart_services() -> None:
    # systemctl restart waits for graceful_shutdown_timeout (TimeoutStopSec=660s).
    subprocess.run(["systemctl", "restart", *SERVICES], check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true", help="check latest release without installing")
    parser.add_argument("--force", action="store_true", help="bypass soak, rollout window, and failed-tag guard")
    args = parser.parse_args()

    os.makedirs(CACHE_DIR, mode=0o755, exist_ok=True)
    salt = load_or_create_salt()
    cur = current_version()
    tag, age_s, assets = latest_stable_release()
    offset_s = rollout_offset_seconds(salt, tag)
    required_age = SOAK_SECONDS + offset_s
    log(
        f"current={cur or 'none'} latest={tag} age={int(age_s)}s "
        f"soak={SOAK_SECONDS}s rollout_offset={offset_s}s required={required_age}s"
    )

    if cur == tag:
        log("already running latest stable release")
        return 0
    if not args.force and os.path.exists(FAILED_TAG_FILE):
        if open(FAILED_TAG_FILE, encoding="utf-8").read().strip() == tag:
            log(f"skipping previously failed release {tag}")
            return 0
    if not args.force and age_s < required_age:
        log(f"release {tag} scheduled in {int(required_age - age_s)}s; deferring")
        return 0
    if args.dry_run:
        log(f"dry-run: eligible to update {cur or 'none'} -> {tag}")
        return 0

    archive_name = f"ivnpd-{tag}-{ARCH}.tar.gz"
    if archive_name not in assets or "SHA256SUMS" not in assets:
        raise RuntimeError(f"release {tag} missing {archive_name} or SHA256SUMS")

    expected_sha = parse_checksum(http_get(assets["SHA256SUMS"]).decode("utf-8"), archive_name)
    stage_dir = tempfile.mkdtemp(prefix="ivnpd-stage-", dir=CACHE_DIR)
    # Allow RUN_USER to traverse the temporary staging directory during -test-config
    # preflight; stage_dir holds only the public release archive and binary.
    os.chmod(stage_dir, 0o755)
    try:
        archive_path = os.path.join(stage_dir, archive_name)
        log(f"downloading {archive_name} into disk cache {stage_dir}")
        with urllib.request.urlopen(
            urllib.request.Request(assets[archive_name], headers={"User-Agent": "ivnpd-updater/2.0"}),
            timeout=120,
        ) as resp, open(archive_path, "wb") as out:
            h = hashlib.sha256()
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                out.write(chunk)
                h.update(chunk)
        got_sha = h.hexdigest().lower()
        if got_sha != expected_sha:
            raise RuntimeError(f"SHA-256 mismatch: got {got_sha}, want {expected_sha}")
        log(f"verified SHA-256 {got_sha}")

        staged_bin = os.path.join(stage_dir, "ivnpd")
        with tarfile.open(archive_path, "r:gz") as tf:
            member = next((m for m in tf.getmembers() if m.isfile() and os.path.basename(m.name) == "ivnpd"), None)
            if member is None:
                raise RuntimeError("ivnpd binary not found in archive")
            src = tf.extractfile(member)
            if src is None:
                raise RuntimeError("failed to extract ivnpd binary")
            with src, open(staged_bin, "wb") as dst:
                shutil.copyfileobj(src, dst)
        os.chmod(staged_bin, 0o755)

        ver_check = subprocess.run([staged_bin, "-version"], capture_output=True, text=True, timeout=15)
        if ver_check.returncode != 0 or ver_check.stdout.strip() != tag:
            raise RuntimeError(f"unexpected -version output: {ver_check.stdout.strip()!r}")

        for conf in CONFIGS:
            preflight = subprocess.run(
                [staged_bin, "-config", conf, "-test-config"],
                user=RUN_USER,
                group=RUN_USER,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if preflight.returncode != 0:
                raise RuntimeError(f"-test-config failed for {conf}: {preflight.stderr.strip()}")
        log("preflight -version and -test-config passed")

        if os.path.exists(BIN_PATH):
            tmp_prev = PREV_PATH + ".new"
            shutil.copy2(BIN_PATH, tmp_prev)
            os.replace(tmp_prev, PREV_PATH)
        tmp_bin = BIN_PATH + ".new"
        shutil.copy2(staged_bin, tmp_bin)
        os.chmod(tmp_bin, 0o755)
        os.replace(tmp_bin, BIN_PATH)
        log(f"installed {BIN_PATH} ({tag}); draining and restarting {', '.join(SERVICES)}")

        restart_services()
        if wait_healthy(HEALTH_TIMEOUT):
            if os.path.exists(FAILED_TAG_FILE):
                os.remove(FAILED_TAG_FILE)
            log(f"update to {tag} succeeded and passed health check")
            return 0

        log(f"health check failed after updating to {tag}; rolling back")
        with open(FAILED_TAG_FILE, "w", encoding="utf-8") as f:
            f.write(tag + "\n")
        if os.path.exists(PREV_PATH):
            tmp_rb = BIN_PATH + ".rb"
            shutil.copy2(PREV_PATH, tmp_rb)
            os.chmod(tmp_rb, 0o755)
            os.replace(tmp_rb, BIN_PATH)
            restart_services()
        return 1
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        log(f"error: {exc}")
        sys.exit(1)
```

2. Install the systemd service and randomized timer (re-randomized daily across `[0, 24h)` or every 6 hours with `RandomizedDelaySec`; the per-release salt hash enforces the exact 24-hour rollout window independently of poll cadence):

```sh
chmod 0755 /usr/local/sbin/ivnpd-updater
install -d -m 0755 /var/cache/ivnp

cat <<'EOF' > /etc/systemd/system/ivnpd-updater.service
[Unit]
Description=IVNP Prebuilt Release Auto-Updater
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
MemoryMax=96M
TimeoutStartSec=900s
# For Option 1 Method A (dual-instance), uncomment and adjust:
# Environment="IVNPD_SERVICES=ivnpd@ivnp_net.service ivnpd@i2p.service"
# Environment="IVNPD_CONFIGS=/etc/ivnp/ivnp_net.conf /etc/ivnp/i2p.conf"
# Environment="IVNPD_HEALTH_URLS=http://127.0.0.1:9090/healthz http://127.0.0.1:9091/healthz"
ExecStart=/usr/local/sbin/ivnpd-updater
EOF

cat <<'EOF' > /etc/systemd/system/ivnpd-updater.timer
[Unit]
Description=IVNP Randomized Release Check (per-release hash rollout)

[Timer]
OnCalendar=*-*-* 00/6:00:00 UTC
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now ivnpd-updater.timer
/usr/local/sbin/ivnpd-updater --dry-run
```

If you prefer strictly one GitHub API request per day per host, replace `OnCalendar=*-*-* 00/6:00:00 UTC` / `RandomizedDelaySec=6h` with `OnCalendar=daily` and `RandomizedDelaySec=24h`.

</details>

---

## Becoming a Default Reseed Server

Operating a reliable public `ivnp-reseed` node strengthens IVNP's bootstrap decentralization by eliminating single-operator trust and availability bottlenecks. If you plan to run a stable, long-lived reseed server and want it included in IVNP's default bootstrap set, open a pull request on GitHub with the following checklist:

1. **Deterministic signing key**: Run `ivnp-reseed` with `RESEED_SEED_KDF=argon2id-v2`, a unique `-signer-id` (for example `reseed@example.org`), and a randomly generated `RESEED_SEED_PHRASE` (`>= 32` characters) stored in encrypted offline backup.
2. **Public HTTPS availability**: Serve `/i2pseeds.su3?netid=105` (and `/i2pseeds.su3?netid=2` if dual-homed), `/reseed-rsa.crt`, and `/health` over HTTPS with a valid public TLS certificate and steady uptime.
3. **Add your X.509 certificate**: Export `GET /reseed-rsa.crt` and commit it under [`controlplane/internal/reseed/certs/`](../controlplane/internal/reseed/certs/) using the filename `<signer_id_with_at_replaced_by_at_>.crt` (for example `reseed_at_example.org.crt`).
4. **Register your HTTPS endpoint**:
   - For `ivnp_net` (`netId = 105`), append `https://<your-host>/i2pseeds.su3?netid=105` to `defaultIVNPReseedURLs` in [`networks.go`](../networks.go).
   - For public I2P (`netId = 2`), append `https://<your-host>/i2pseeds.su3?netid=2` to `defaultReseedEndpoints` in [`state/internal/configuration/operating.go`](../state/internal/configuration/operating.go).
5. **Verify before opening the PR**: Run `go test -race ./controlplane/internal/reseed/...` to verify that the embedded certificate parses cleanly and meets SU3 RSA-4096 validation rules.

---

## Verification & Operational Hygiene

### Verify Node Health, Drain, and Isolation

After starting `ivnpd`, verify liveness, readiness, and kernel confinement:

```sh
# 1. Local liveness probe (metrics listener)
curl -fsS http://127.0.0.1:9090/healthz

# 2. Readiness, RouterHash, and active tunnel counts (control listener)
TOKEN="$(awk -F= '/^bearer_token/{gsub(/[[:space:]]/,"",$2); print $2}' /etc/ivnp/ivnp.conf)"
curl -fsS -H "Authorization: Bearer ${TOKEN}" http://127.0.0.1:7650/readyz

# 3. Optional: initiate graceful transit drain via Control API before manual maintenance
curl -fsS -X POST -H "Authorization: Bearer ${TOKEN}" http://127.0.0.1:7650/drain

# 4. Verify 0 capabilities, AppArmor enforce mode, and zero denials
PID="$(systemctl show -p MainPID --value ivnpd.service)"
cat "/proc/${PID}/attr/current"
grep -E '^(CapEff|CapBnd|NoNewPrivs|Seccomp):' "/proc/${PID}/status"
dmesg -T | grep "pid=${PID}" | grep -iE 'apparmor|seccomp|type=1326' || echo "No denials"

# 5. Systemd exposure score
systemd-analyze security ivnpd.service | tail -n 10
```

Expected steady-state indicators:
- `/healthz` returns `{"status":"ok"}`.
- `/readyz` returns HTTP `200` with `"ready": true`, `"floodfill_advertised": true`, `"router_reachable": true`, and active exploratory tunnels. During graceful drain, `/readyz` returns HTTP `503` with `"draining": true` and the remaining `"participating_tunnels"` count.
- `CapEff` and `CapBnd` are `0000000000000000`, `NoNewPrivs` is `1`, `Seccomp` is `2`, and `/proc/<PID>/attr/current` reports `ivnpd (enforce)`.

### Backing Up Router Identity

IVNP stores router identity and static transport keys inside an encrypted bundle. Restoring a node with the same RouterHash requires **both** files from `<data_dir>/state/`:

- `router.keys`: 32-byte symmetric encryption key.
- `router.state`: Encrypted router identity, static NTCP2/SSU2/VTLS/VQUIC keys, and local state.

Back up both files to encrypted offline storage with `0600` permissions whenever you commission a long-lived floodfill node. For `cmd/ivnp-reseed`, also back up `RESEED_SEED_PHRASE` separately; losing it rotates the RSA-4096 SU3 signing key on restart and causes clients pinning your previous certificate to reject new bundles.
