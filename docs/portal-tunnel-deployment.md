# Deploying IVNP through Portal Tunnel

[Portal Tunnel](https://github.com/gosuda/portal-tunnel) (`portal`) publishes loopback-bound local services to the public Internet through self-hosted or community relays without inbound port forwarding, firewall rules, DNS API credentials, or external TLS reverse proxies. This standalone reference documents which IVNP services and P2P router transports are compatible with Portal Tunnel (`v2.8.0+`), why specific wire-level boundaries apply, and how to deploy `ivnp-reseed`, `ivnpd` WebUI, and NAT-bypassed `ivnpd` P2P routers safely.

> [!NOTE]
> Direct deployment on a host with a public IP and open TCP/UDP ports ([Node Deployment Guide](node-deployment.md)) is the recommended production topology for IVNP relays, floodfills, and reseed servers. Use Portal Tunnel only as a constrained fallback when direct inbound port forwarding is unavailable, because relay hops cap concurrent TCP bridges (`128`), prevent inbound `SSU2`/`VQUIC` UDP traffic, and concentrate routers behind a shared relay IP.

All examples use RFC 5737 documentation IP addresses (`203.0.113.10`) and generic hostnames (`portal.example.com`, `example.org`). Replace them with your relay URL, resolved public IP, and generated secrets.

---

## Surface & Transport Compatibility Matrix

Portal Tunnel offers three relay transport modes: **HTTPS stream** (default, port `443`), **dedicated raw TCP** (`--tcp`, requires relay `TCP_ENABLED=true` and `MIN_PORT..MAX_PORT`), and **UDP datagram relay** (`--udp`, requires relay `UDP_ENABLED=true`, QUIC backhaul on `443/udp`, and `MIN_PORT..MAX_PORT`). Each IVNP surface maps to these modes according to its wire protocol and packet-size constraints:

| IVNP Component / Transport | Local Bind | Portal HTTPS (`:443`) | Portal Raw TCP (`--tcp`) | Portal UDP (`--udp`) | Operational Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ivnp-reseed` HTTP Server** (`/`, `/stats`, `/health`, `/reseed-rsa.crt`, `/i2pseeds.su3`) | `127.0.0.1:8080` | **Supported** | Not needed | N/A | Works on any Portal relay. Serves public HTTPS SU3 bundles directly to IVNP, Java I2P, and `i2pd` clients without nginx or Caddy. Do not enable `--cache`. |
| **`ivnpd` Web Console** (`/`, `/api/*`, `/api/events`, `/healthz`, `/varz`) | `127.0.0.1:7070` | **Supported** | Not needed | N/A | Requires `-webui-allowed-hosts <public-host>` so loopback-bound `ivnpd` accepts the Portal hostname while rejecting unlisted hosts. Protect with `IVNPD_WEBUI_TOKEN` and/or Portal `--auth`, plus `--hide`. |
| **`ivnpd` Control API** (`/readyz`, `/status`, `POST /drain`, `/peers/import`) | `127.0.0.1:7650` | **Supported (restricted)** | Not needed | N/A | Keep loopback-only unless remote operations are required. Always pair `[control] bearer_token` with Portal `--auth` and `--hide`. |
| **`ivnpd` Metrics & Probes** (`/metrics`, `/healthz`, `/livez`, `/readyz`) | `127.0.0.1:9090` | **Supported (restricted)** | Not needed | N/A | Protect with Portal `--auth` and `--hide` if exposed outside localhost. |
| **`ivnp-reseed` Admin API** (`/admin/*`) | `127.0.0.1:8081` | **Supported (restricted)** | Not needed | N/A | Keep loopback-only in normal operation. If tunneled, set `-admin-token` (`>= 16` bytes) plus Portal `--auth` and `--hide`. |
| **`NTCP2` Router Transport** (`netId = 2` and `105`) | `127.0.0.1:<port>` | **Incompatible** | **Supported** | N/A | Noise XK obfuscated TCP (non-TLS). Requires a Portal relay with `TCP_ENABLED=true`. |
| **`VTLS` Router Transport** (`netId = 105`) | `127.0.0.1:<port>` | **Incompatible** | **Supported** | N/A | Cannot use Portal HTTPS `:443` (see below). Shares one `--tcp` lease port with `NTCP2` via `share_port = true` (`SharedPortMux`). |
| **`SSU2` Router Transport** (`netId = 2` and `105`) | Outbound UDP | N/A | N/A | **Incompatible** | Exceeds Portal's `1238`-byte UDP datagram cap (see below). Keep `[ssu2] outbound_only = true` so direct outbound UDP works behind NAT without Portal. |
| **`VQUIC` Router Transport** (`netId = 105`) | Outbound UDP | N/A | N/A | **Incompatible** | Exceeds Portal's `1238`-byte UDP datagram cap (see below). Keep `[vquic] outbound_only = true` or disable inbound `VQUIC`. |
| **HTTP Proxy (`:4444`), SOCKS5 (`:4447`), SAM v3.3 (`:7656/:7655`)** | `127.0.0.1` | **Do not expose** | **Do not expose** | **Do not expose** | Local client bridges (unauthenticated by default). Exposing them creates an open I2P/outproxy/SAM relay. |

### Wire-Level Boundaries

Two protocol invariants determine why `VTLS`, `SSU2`, and `VQUIC` behave differently across Portal modes:

1. **Why `VTLS` requires `--tcp` instead of Portal HTTPS (`:443`)**: On port `443`, a Portal relay inspects the TLS `ClientHello` SNI and forwards the raw stream to the `portal` client with a TLS channel-binding header. The `portal` client (`sdk/listener.go`) always terminates TLS locally (via Keyless TLS or Local TLS) before proxying plaintext bytes to the upstream target. Because `VTLS` authenticates peers using a Veil HMAC carried inside `ClientHello.legacy_session_id` and completes its own non-ratcheting TLS 1.3 handshake, terminating TLS inside `portal` breaks `VTLS`. Portal's raw TCP mode (`--tcp`) forwards untouched TCP bytes with zero TLS termination, allowing both `VTLS` and `NTCP2` to operate behind `SharedPortMux`.
2. **Why `SSU2` and `VQUIC` must not use Portal `--udp`**: Portal relays UDP datagrams over a QUIC DATAGRAM backhaul capped at `1238` payload bytes in both directions (leaving room for a 5-byte flow ID and QUIC framing inside a 1280-byte minimum packet); larger datagrams are dropped whole. IVNP's `SSU2` enforces a `1280`-byte minimum network MTU (`1252`-byte IPv4 UDP payloads up to `1472` bytes), and `VQUIC` sends `1347`-byte 1-RTT packets (`1320`-byte plaintext target + `11`-byte header + `16`-byte AEAD tag, `max_udp_payload_size = 1452`). Tunneling `SSU2` or `VQUIC` over Portal `--udp` causes silent packet loss during handshakes and tunnel forwarding. Instead, set `outbound_only = true` on `[ssu2]` and `[vquic]` so the router dials peers directly over local NAT egress UDP while accepting inbound connections over Portal `--tcp`.

---

## Prerequisites & Relay Capability Check

Install the `portal` CLI (`v2.8.0+`) using the official installer documented in [gosuda/portal-tunnel](https://github.com/gosuda/portal-tunnel) and verify the installed version:

```sh
portal version
```

Before deploying against a specific Portal relay (such as your self-hosted relay `https://portal.example.com`), inspect its admission mode, Local TLS support, and raw TCP capability:

```sh
# 1. Relay health, admission mode, and Local TLS support
curl -fsS https://portal.example.com/api/healthz
curl -fsS https://portal.example.com/sdk/domain

# 2. Check whether raw TCP (--tcp) is enabled on the relay ("supports_tcp": true)
curl -fsS https://portal.example.com/discovery
```

Key fields in `/sdk/domain` and `/discovery`:
- `approval_mode`: `"auto"` admits registrations immediately; `"manual"` holds new identities until approved in the relay's `/admin` UI.
- `namespaces` containing `"local-tls-v1"` with `"tenant_certificate_issuance": true`: the relay supports `--tls-auto` (tunnel-owned canonical TLS certificates where the relay never holds signing authority for the tenant certificate).
- `supports_tcp: true` in `/discovery`: required for **Topology 3** (P2P router `NTCP2`/`VTLS`). **Topology 1** (`ivnp-reseed` HTTPS) and **Topology 2** (`ivnpd` WebUI) work on every Portal relay regardless of `supports_tcp`.

> [!IMPORTANT]
> **Identity Security and Public Listing**:
> - Always pass an explicit `--identity-path` outside any Git repository (for example `/var/lib/portal-tunnel/ivnp-reseed.json`, mode `0600`). The default `identity.json` in the working directory contains secp256k1 private key material and must never be committed or printed.
> - By default, registered hostnames appear on participating relays and are enumerable via `portal list`. Pass `--hide` (or `hide = true` in `portal agent`) for private management interfaces (`ivnpd` WebUI, Control API, Metrics).
> - Portal runs a MITM self-probe automatically, but defaults to warning-only mode. Add `--ban-mitm` (`ban_mitm = true`) to fail closed if a relay terminates tenant TLS.

---

## Topology 1: Public Reseed Server (`ivnp-reseed`) over Portal HTTPS

Exposing `ivnp-reseed` over Portal HTTPS publishes a standards-compliant HTTPS reseed server for both public I2P (`netId = 2`) and dedicated `ivnp_net` (`netId = 105`) from any machine behind NAT, without port `80`/`443` forwarding, nginx, Caddy, or ACME DNS provider tokens. The embedded floodfill crawler does not require an open inbound router port to crawl outbound and build valid RSA-4096 signed `.su3` archives.

### 1. Start `ivnp-reseed` on Loopback

Generate and back up a deterministic SU3 seed phrase (`>= 32` characters for `argon2id-v2`):

```sh
openssl rand -base64 32
```

Run `ivnp-reseed` bound exclusively to `127.0.0.1:8080` (and keep `-admin-listen` on loopback `127.0.0.1:8081` if manual peer import is needed):

```sh
RESEED_SIGNER_ID="reseed@example.org" \
RESEED_SEED_KDF="argon2id-v2" \
RESEED_SEED_PHRASE="<SAVED_SEED_PHRASE>" \
  ivnp-reseed \
    -listen "127.0.0.1:8080" \
    -admin-listen "127.0.0.1:8081" \
    -data-dir /var/lib/ivnp-reseed \
    -dedicated-netids "105" \
    -graceful-shutdown 10m
```

Verify local readiness before opening the tunnel:

```sh
curl -fsS http://127.0.0.1:8080/health
curl -fsS http://127.0.0.1:8080/reseed-rsa.crt | head -n 3
```

### 2. Publish over Portal HTTPS

Expose `127.0.0.1:8080` through your chosen relay with a stable DNS label (`--name`) and an identity path outside the repository:

```sh
mkdir -p /var/lib/portal-tunnel && chmod 0700 /var/lib/portal-tunnel

portal expose 127.0.0.1:8080 \
  --name ivnp-reseed \
  --identity-path /var/lib/portal-tunnel/ivnp-reseed.json \
  --relays https://portal.example.com \
  --discovery=false \
  --ban-mitm
```

When the relay supports `local-tls-v1` (`tenant_certificate_issuance: true` in `/sdk/domain`), add `--tls-auto` to obtain a tunnel-owned ACME certificate whose private key never leaves the local host:

```sh
portal expose 127.0.0.1:8080 \
  --name ivnp-reseed \
  --identity-path /var/lib/portal-tunnel/ivnp-reseed.json \
  --relays https://portal.example.com \
  --discovery=false \
  --tls-auto \
  --ban-mitm
```

Do not pass `--cache`: `ivnp-reseed` serves dynamic HTML/JSON telemetry (`/`, `/stats`) and rotates signed `.su3` bundles every epoch, and `--cache` requires `--serve` (static files) and delegates TLS termination to the relay.

### 3. Verify Public HTTPS Reseed Endpoints

Wait for the log line starting with `service ready at` carrying `public_url`, then verify the public endpoints:

```sh
PUBLIC="https://ivnp-reseed.portal.example.com"

curl -fsS "${PUBLIC}/health"
curl -fsS "${PUBLIC}/stats" | head -c 300
curl -fsS "${PUBLIC}/reseed-rsa.crt" -o reseed_at_example.org.crt
curl -fsSI "${PUBLIC}/i2pseeds.su3?netid=105"
```

Configure downstream `ivnpd` nodes to bootstrap from this reseed endpoint by pinning the downloaded certificate (`chmod 0600`) and pointing `[reseed] endpoints` at the Portal HTTPS URL:

```ini
[reseed]
enabled = true
endpoints = https://ivnp-reseed.portal.example.com/i2pseeds.su3?netid=105
trusted_cert_files = /etc/ivnp/certs/reseed_at_example.org.crt
timeout = 30s
verify_anchor_count = 1
```

If you operate a long-lived public reseed node and want it added to IVNP's default bootstrap set, follow [Becoming a Default Reseed Server](node-deployment.md#becoming-a-default-reseed-server).

---

## Topology 2: Remote `ivnpd` Web Console (`:7070`) over Portal HTTPS

By default, `ivnpd` binds its embedded Web Console to `127.0.0.1:7070` and rejects any non-loopback `Host` header (`403 host mismatch`) to block DNS-rebinding attacks. Because Portal Tunnel forwards the public `Host` header (`ivnp-ui.portal.example.com`) to `127.0.0.1:7070`, pass `-webui-allowed-hosts` to allow exact public hostnames while keeping `ivnpd` bound strictly to loopback.

### Security Model for Reverse-Proxied WebUI

When `-webui-allowed-hosts` includes any non-loopback hostname on a loopback-bound listener:

- **Exact hostname matching**: Wildcards (`*.portal.example.com`), schemes, paths, ports, IPv6 zones, unspecified IPs, and multicast IPs are rejected at startup. On a multi-tenant Portal relay, exact host matching prevents another tenant's subdomain or a DNS-rebinding page from targeting your loopback WebUI.
- **Fail-closed authentication**: Unless `-webui-auth=false` is explicitly set, `ivnpd` enforces a Bearer token of at least `16` bytes on `/api/*` and `/varz` (auto-generating and logging one if `IVNPD_WEBUI_TOKEN` and `-webui-token` are empty).
- **Fail-closed listener isolation**: Because a local TCP/TLS proxy shares the `127.0.0.1` peer address and can forward client-controlled `Host` headers without injecting `X-Forwarded-*` headers, configuring any non-loopback host in `-webui-allowed-hosts` classifies every request on that WebUI listener as remote. Configuration edits, rollbacks, peer imports, and router restarts remain blocked unless `-webui-remote-write` is explicitly enabled, and peer `.b32.i2p` identities remain hidden unless `-webui-show-peers` is explicitly enabled. For local administrative operations while keeping the remote WebUI read-only, use the loopback Control API (`127.0.0.1:7650`) or edit `ivnp.conf` directly on the host.

### 1. Start `ivnpd` with `-webui-allowed-hosts`

Generate a Bearer token and start `ivnpd` bound exclusively to `127.0.0.1:7070`:

```sh
export IVNPD_WEBUI_TOKEN="$(openssl rand -hex 24)"

ivnpd \
  -config /etc/ivnp/ivnp.conf \
  -webui-listen 127.0.0.1:7070 \
  -webui-allowed-hosts ivnp-ui.portal.example.com
```

Add `-webui-remote-write` only if you want to edit `ivnp.conf`, import peers, or trigger restarts remotely. Add `-webui-show-peers` only if you want remote viewers to inspect peer `.b32.i2p` identities.

### 2. Expose with Portal (`--hide`, `--ban-mitm`, and Optional Portal `--auth`)

Option A: **Defense-in-depth (`IVNPD_WEBUI_TOKEN` + Portal `--auth` + `--hide`)**:

```sh
portal expose 127.0.0.1:7070 \
  --name ivnp-ui \
  --hide \
  --ban-mitm \
  --auth credential \
  --identity-path /var/lib/portal-tunnel/ivnp-ui.json \
  --relays https://portal.example.com \
  --discovery=false
```

Portal also supports `--auth siwe`, `--auth oidc`, `--auth saml`, and `--auth email`. When delegating authentication exclusively to Portal's `--auth` gateway so visitors do not enter a second token in the WebUI, pass `-webui-auth=false` to `ivnpd` while keeping `-webui-allowed-hosts ivnp-ui.portal.example.com` active.

Option B: **WebUI Bearer token only (`IVNPD_WEBUI_TOKEN` + `--hide`)**:

```sh
portal expose 127.0.0.1:7070 \
  --name ivnp-ui \
  --hide \
  --ban-mitm \
  --identity-path /var/lib/portal-tunnel/ivnp-ui.json \
  --relays https://portal.example.com \
  --discovery=false
```

### 3. Verify Remote WebUI Isolation

```sh
PUBLIC="https://ivnp-ui.portal.example.com"

# 1. Liveness probe succeeds (200 OK)
curl -fsS "${PUBLIC}/healthz"

# 2. Unauthenticated API call is rejected (401 Unauthorized)
curl -s -o /dev/null -w '%{http_code}\n' "${PUBLIC}/api/status"

# 3. Authenticated API call returns status with config_writable: false and peer_identities: false
curl -fsS -H "Authorization: Bearer ${IVNPD_WEBUI_TOKEN}" "${PUBLIC}/api/status"

# 4. Live SSE metrics stream
curl -fsS --max-time 3 "${PUBLIC}/api/events?token=${IVNPD_WEBUI_TOKEN}" | head -n 4
```

### Control API (`:7650`) and Metrics (`:9090`)

If remote operators need headless access to `[control]` (`127.0.0.1:7650`) or `[metrics]` (`127.0.0.1:9090`), expose them on separate `--hide` leases protected by Portal `--auth` (and `[control] bearer_token`). Never expose `:4444` (HTTP proxy), `:4447` (SOCKS5), or `:7656`/`:7655` (SAM v3.3) to public Portal relays.

---

## Topology 3: NAT-Bypassed IVNP Router (`NTCP2` + `VTLS`) over Portal Raw TCP (`--tcp`)

When a host sits behind CGNAT or a restricted firewall without inbound port forwarding, `ivnpd` can still accept inbound `NTCP2` and `VTLS` connections through a Portal relay that advertises `"supports_tcp": true` in `/discovery`.

### Constraints and Sizing

- **Relay requirement**: The selected Portal relay must run with `TCP_ENABLED=true` and an open `MIN_PORT..MAX_PORT` range published through its container and host firewall. Verify `"supports_tcp": true` in `GET https://portal.example.com/discovery` before starting.
- **Connection cap**: Portal limits each lease to `128` concurrent TCP bridges on both the relay (`defaultLeaseBridgeLimit = 128`) and the SDK proxy (`maxTCPConnections = 128`). Size `max_sessions` across enabled TCP transports so their sum stays below `128` (for example `48` on `[ntcp2]` and `48` on `[vtls]`, or `64` on single-transport).
- **IP literal requirement in `ivnp.conf`**: `ivnpd` requires `advertise_host` to be a literal IP address (`netip.ParseAddr`), not a DNS name. Resolve the relay's public IPv4 address (`dig +short portal.example.com A`) before writing `ivnp.conf`. (`ivnp-reseed`'s `-router-advertise-host` accepts either an IP or hostname.)
- **Keep UDP transports outbound-only**: Do not attach `--udp` for `SSU2` or `VQUIC` (see [Wire-Level Boundaries](#wire-level-boundaries)). Set `[ssu2] outbound_only = true` and `[vquic] outbound_only = true` so the router still establishes outbound UDP sessions directly through local NAT.
- **Subnet diversity**: Remote peers see the Portal relay's public IP in your `RouterInfo`. Avoid placing multiple floodfill routers behind the same Portal relay IP, because IVNP's `/16` NetDB subnet quota (`bucket_subnet_quota = 2`) and tunnel hop diversity (`ip_restriction = 2`) treat same-subnet routers as one contention group.

### 1. Allocate a Stable Raw TCP Port

Use a persistent `--identity-path` outside the repository so the relay preserves your assigned TCP port across brief reconnects (5-minute reservation grace):

```sh
portal expose 127.0.0.1:14443 \
  --tcp \
  --name ivnp-node \
  --hide \
  --identity-path /var/lib/portal-tunnel/ivnp-node.json \
  --relays https://portal.example.com \
  --discovery=false
```

Watch for the readiness log line `raw transport endpoints allocated` containing `tcp_addr` (for example `portal.example.com:50003`), and resolve the relay's public IPv4 address:

```sh
dig +short portal.example.com A
# Example output: 203.0.113.10
```

### 2. Configure `ivnpd` for Single-Port `NTCP2` + `VTLS` Behind Portal TCP

Write `/etc/ivnp/ivnp-portal.conf` (`chmod 0600`), binding `NTCP2` and `VTLS` together on `127.0.0.1:14443` via `share_port = true`, advertising the Portal relay's IP and allocated TCP port, and keeping `SSU2` and `VQUIC` outbound-only:

```ini
[paths]
data_dir = /var/lib/ivnp
temp_dir = /var/lib/ivnp/tmp

[network]
id = 105
profile = dedicated
ipv4 = true
ipv6 = false
peer_address_policy = public

[router]
floodfill = false
transit = true
max_transit_tunnels = 128
max_transit_bandwidth_bytes_per_second = 2097152
graceful_shutdown_timeout = 10m

[ntcp2]
enabled = true
bind_host = 127.0.0.1
bind_port = 14443
advertise_host = 203.0.113.10
advertise_port = 50003
share_port = true
max_sessions = 48
idle_timeout = 5m

[vtls]
enabled = true
bind_host = 127.0.0.1
bind_port = 14443
advertise_host = 203.0.113.10
advertise_port = 50003
share_port = true
auto_pin_sni = true
max_sessions = 48
idle_timeout = 5m

[ssu2]
enabled = true
outbound_only = true

[vquic]
enabled = true
outbound_only = true

[reseed]
enabled = true
endpoints = https://hotseed.gosuda.org/i2pseeds.su3?netid=105
timeout = 30s
verify_anchor_count = 1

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

Validate and start `ivnpd`:

```sh
ivnpd -config /etc/ivnp/ivnp-portal.conf -test-config
ivnpd -config /etc/ivnp/ivnp-portal.conf -webui=false -http-proxy=false -socks5=false
```

For public I2P (`netId = 2`), use `[network] id = 2` and `profile = public`, enable `[ntcp2]` (`bind_host = 127.0.0.1`, `advertise_host` = relay IP, `advertise_port` = allocated TCP port, `max_sessions = 64`), keep `[ssu2] outbound_only = true`, and leave `[vtls]` and `[vquic]` disabled.

### 3. Verify Inbound TCP Reachability

Confirm that the allocated public TCP port accepts connections and that `ivnpd` reports `router_reachable: true`:

```sh
# 1. External TCP reachability to the allocated relay port
nc -vz 203.0.113.10 50003

# 2. Local Control API readiness check
TOKEN="$(awk -F= '/^bearer_token/{gsub(/[[:space:]]/,"",$2); print $2}' /etc/ivnp/ivnp-portal.conf)"
curl -fsS -H "Authorization: Bearer ${TOKEN}" http://127.0.0.1:7650/readyz
```

If the Portal tunnel stays offline past the relay's 5-minute port reservation window and receives a new TCP port on reconnect, update `advertise_port` in `ivnp.conf` and restart `ivnpd` so published `RouterInfo` records match the new port.

---

## Persistent Multi-Tunnel Operation with `portal agent`

For always-on hosts, run `portal agent` with a dedicated `config.toml` instead of foreground `portal expose` commands. Use a distinct `service_name`, `state_dir`, and loopback `control_addr` if another Portal agent already manages unrelated tunnels on the same machine.

```toml
# /etc/portal-tunnel/ivnp-agent.toml
[agent]
control_addr = "127.0.0.1:4019"
service_name = "portal-agent-ivnp"
state_dir = "/var/lib/portal-tunnel/ivnp-agent"

# Topology 1: Public ivnp-reseed HTTPS endpoint
[[tunnels]]
id = "ivnp-reseed"
name = "ivnp-reseed"
target = "127.0.0.1:8080"
relays = ["https://portal.example.com"]
discovery = false
tls_auto = true
ban_mitm = true
description = "IVNP SU3 reseed server"
tags = ["ivnp", "reseed"]

# Topology 2: Hidden ivnpd Web Console (requires -webui-allowed-hosts on ivnpd)
[[tunnels]]
id = "ivnp-webui"
name = "ivnp-ui"
target = "127.0.0.1:7070"
relays = ["https://portal.example.com"]
discovery = false
hide = true
ban_mitm = true
description = "IVNP operations console"
tags = ["ivnp", "admin"]

# Topology 3 (optional): Raw TCP lease for NTCP2 + VTLS (requires relay supports_tcp=true)
# [[tunnels]]
# id = "ivnp-p2p"
# name = "ivnp-node"
# target = "127.0.0.1:14443"
# tcp = true
# relays = ["https://portal.example.com"]
# discovery = false
# hide = true
```

Run in the foreground (for systemd or container supervision) or install as a managed per-user OS service:

```sh
# Foreground supervision (non-TTY logs; use inside systemd ExecStart)
portal agent run --foreground --config /etc/portal-tunnel/ivnp-agent.toml

# Or install and start as a managed user service (systemd user unit / launchd)
portal agent run --config /etc/portal-tunnel/ivnp-agent.toml

# Interactive TUI dashboard (run from an interactive terminal)
portal agent dashboard --state-dir /var/lib/portal-tunnel/ivnp-agent

# Restart or stop every tunnel owned by this agent config
portal agent restart --config /etc/portal-tunnel/ivnp-agent.toml
portal agent stop --config /etc/portal-tunnel/ivnp-agent.toml
```

Back up `/var/lib/portal-tunnel/ivnp-agent` alongside IVNP's `<data_dir>/state/router.{keys,state}` and `RESEED_SEED_PHRASE` in encrypted offline storage (`0600`) so restarts preserve both Portal tunnel identities and IVNP cryptographic identities.
