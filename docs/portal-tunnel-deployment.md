# Deploying IVNP through Portal Tunnel

If you have a public IP and can open TCP and UDP ports directly, use [Node Deployment Guide](node-deployment.md) instead. [Portal Tunnel](https://github.com/gosuda/portal-tunnel) (`portal` v2.8.0+) is a fallback for hosts behind CGNAT or firewalls where inbound port forwarding isn't available. It caps each raw TCP lease at 128 concurrent bridges, can't carry inbound `SSU2` or `VQUIC` UDP traffic, and puts routers behind the relay's shared IP.

All examples below use documentation IP `203.0.113.10` and `portal.example.com` / `example.org`. Swap in your relay URL, resolved public IP, and generated secrets.

## What works over Portal Tunnel (and what doesn't)

Portal supports three relay modes: HTTPS stream (`:443`), dedicated raw TCP (`--tcp`, needs relay `TCP_ENABLED=true`), and UDP relay (`--udp`, needs `UDP_ENABLED=true`).

| Service / transport | Local bind | Portal HTTPS (`:443`) | Portal raw TCP (`--tcp`) | Portal UDP (`--udp`) | Notes |
| --- | --- | --- | --- | --- | --- |
| `ivnp-reseed` HTTP (`/`, `/stats`, `/health`, `/reseed-rsa.crt`, `/i2pseeds.su3`) | `127.0.0.1:8080` | Yes | Not needed | N/A | Works on any relay without nginx or Caddy. Don't pass `--cache`. |
| `ivnpd` Web Console (`/`, `/api/*`, `/api/events`, `/healthz`, `/varz`) | `127.0.0.1:7070` | Yes | Not needed | N/A | Needs `-webui-allowed-hosts <public-host>`. Protect with `IVNPD_WEBUI_TOKEN` and/or Portal `--auth`, plus `--hide`. |
| `ivnpd` Control API (`:7650`), Metrics (`:9090`), `ivnp-reseed` Admin (`:8081`) | `127.0.0.1` | Yes (restricted) | Not needed | N/A | Keep loopback-only unless needed remotely; pair bearer tokens with `--auth` and `--hide`. |
| `NTCP2` (`netId = 2`, `105`) | `127.0.0.1:<port>` | No | Yes | N/A | Non-TLS Noise XK TCP; requires relay `TCP_ENABLED=true`. |
| `VTLS` (`netId = 105`) | `127.0.0.1:<port>` | No | Yes | N/A | Shares one `--tcp` port with `NTCP2` via `share_port = true`. |
| `SSU2` (`netId = 2`, `105`) | Outbound UDP | N/A | N/A | No | Exceeds Portal's 1238-byte UDP cap. Set `outbound_only = true`. |
| `VQUIC` (`netId = 105`) | Outbound UDP | N/A | N/A | No | Exceeds Portal's 1238-byte UDP cap. Set `outbound_only = true` or disable inbound `VQUIC`. |
| HTTP Proxy (`:4444`), SOCKS5 (`:4447`), SAM (`:7656`/`:7655`) | `127.0.0.1` | Never | Never | Never | Unauthenticated local bridges; exposing them creates an open relay. |

### Wire-level boundaries

`VTLS` needs `--tcp` instead of Portal HTTPS (`:443`) because `portal` terminates TLS locally on port 443 before forwarding plaintext bytes to your loopback socket. `VTLS` authenticates peers via an HMAC inside `ClientHello.legacy_session_id` and runs its own TLS 1.3 handshake, so terminating TLS in `portal` breaks it. `--tcp` passes raw TCP bytes untouched so `VTLS` and `NTCP2` can share one port.

`SSU2` and `VQUIC` can't run over `--udp` because Portal's QUIC DATAGRAM backhaul drops any UDP payload larger than 1238 bytes whole. `SSU2` uses a 1280-byte minimum MTU (1252-1472 B IPv4 UDP payloads) and `VQUIC` sends 1347-byte 1-RTT packets (`max_udp_payload_size = 1452`), so `--udp` silently drops handshakes and tunnel traffic. Keep `outbound_only = true` on `[ssu2]` and `[vquic]` so outbound UDP still works directly over local NAT while inbound sessions arrive on Portal `--tcp`.

## Checking your Portal relay first

Install `portal` (v2.8.0+) from [gosuda/portal-tunnel](https://github.com/gosuda/portal-tunnel) and inspect what your relay supports:

```sh
portal version
curl -fsS https://portal.example.com/api/healthz
curl -fsS https://portal.example.com/sdk/domain
curl -fsS https://portal.example.com/discovery
```

In `/sdk/domain`, check `approval_mode` (`"auto"` registers immediately; `"manual"` waits for approval in the relay's `/admin` UI) and whether `namespaces` includes `"local-tls-v1"` with `"tenant_certificate_issuance": true` (which enables `--tls-auto`, keeping the ACME private key on your machine). In `/discovery`, check `"supports_tcp": true` if you need Topology 3 (raw TCP `NTCP2`/`VTLS`); Topologies 1 and 2 work on any relay.

A few `portal` defaults to watch out for before exposing anything:

- Always pass `--identity-path` outside any Git repo (e.g. `/var/lib/portal-tunnel/ivnp-reseed.json`, mode `0600`). The default `identity.json` in the current directory holds a secp256k1 private key.
- Registered names show up in `portal list` unless you pass `--hide` (`hide = true` in `portal agent`). Always hide management consoles.
- Portal's MITM self-probe only warns by default; pass `--ban-mitm` (`ban_mitm = true`) to fail closed if a relay terminates tenant TLS.

## Topology 1: Public `ivnp-reseed` over Portal HTTPS

`ivnp-reseed` doesn't need an open inbound router port to crawl outbound and publish signed RSA-4096 `.su3` bundles for both public I2P (2) and `ivnp_net` (105).

Generate and back up a `RESEED_SEED_PHRASE` (`openssl rand -base64 32`), then start `ivnp-reseed` bound strictly to loopback:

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

curl -fsS http://127.0.0.1:8080/health
curl -fsS http://127.0.0.1:8080/reseed-rsa.crt | head -n 3
```

Next, publish `127.0.0.1:8080` through Portal. Include `--tls-auto` if the relay advertises `local-tls-v1` with `tenant_certificate_issuance: true`, and don't pass `--cache` since `/`, `/stats`, and `.su3` bundles rotate dynamically.

```sh
mkdir -p /var/lib/portal-tunnel && chmod 0700 /var/lib/portal-tunnel

portal expose 127.0.0.1:8080 \
  --name ivnp-reseed \
  --identity-path /var/lib/portal-tunnel/ivnp-reseed.json \
  --relays https://portal.example.com \
  --discovery=false \
  --tls-auto \
  --ban-mitm
```

Once `service ready at` logs `public_url`, check the public endpoints:

```sh
PUBLIC="https://ivnp-reseed.portal.example.com"

curl -fsS "${PUBLIC}/health"
curl -fsS "${PUBLIC}/stats" | head -c 300
curl -fsS "${PUBLIC}/reseed-rsa.crt" -o reseed_at_example.org.crt
curl -fsSI "${PUBLIC}/i2pseeds.su3?netid=105"
```

Point downstream `ivnpd` nodes at it by installing `reseed_at_example.org.crt` (`0600`) and adding:

```ini
[reseed]
enabled = true
endpoints = https://ivnp-reseed.portal.example.com/i2pseeds.su3?netid=105
trusted_cert_files = /etc/ivnp/certs/reseed_at_example.org.crt
timeout = 30s
verify_anchor_count = 1
```

To add a long-lived public reseed server to IVNP's default bootstrap set, see [Becoming a Default Reseed Server](node-deployment.md#becoming-a-default-reseed-server).

## Topology 2: Remote `ivnpd` Web Console (`:7070`) over Portal HTTPS

Loopback-bound `ivnpd` rejects non-loopback `Host` headers (`403 host mismatch`) to block DNS rebinding. Because Portal forwards the public hostname (`ivnp-ui.portal.example.com`) to `127.0.0.1:7070`, pass `-webui-allowed-hosts` with the exact hostname (wildcards, schemes, paths, and ports are rejected).

Whenever `-webui-allowed-hosts` contains a non-loopback host, `ivnpd` turns on two fail-closed guards automatically:

- It enforces a bearer token of at least 16 bytes on `/api/*` and `/varz` (auto-generating one if `IVNPD_WEBUI_TOKEN` and `-webui-token` are empty), unless you pass `-webui-auth=false` to rely solely on Portal `--auth`.
- Every request on that listener is treated as remote because a local reverse proxy shares `127.0.0.1` as its TCP peer. Config edits, rollbacks, peer imports, and restarts stay blocked unless you pass `-webui-remote-write`, and peer `.b32.i2p` identities stay hidden unless you pass `-webui-show-peers`.

Start `ivnpd`:

```sh
export IVNPD_WEBUI_TOKEN="$(openssl rand -hex 24)"

ivnpd \
  -config /etc/ivnp/ivnp.conf \
  -webui-listen 127.0.0.1:7070 \
  -webui-allowed-hosts ivnp-ui.portal.example.com
```

Expose it hidden behind Portal. Drop `--auth credential` if you only want `IVNPD_WEBUI_TOKEN`, or swap in another Portal auth provider (`siwe`, `oidc`, `saml`, `email`):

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

Check that unauthenticated calls return `401` and authenticated calls show read-only isolation:

```sh
PUBLIC="https://ivnp-ui.portal.example.com"

curl -fsS "${PUBLIC}/healthz"
curl -s -o /dev/null -w '%{http_code}\n' "${PUBLIC}/api/status"
curl -fsS -H "Authorization: Bearer ${IVNPD_WEBUI_TOKEN}" "${PUBLIC}/api/status"
curl -fsS --max-time 3 "${PUBLIC}/api/events?token=${IVNPD_WEBUI_TOKEN}" | head -n 4
```

If you also need remote access to `[control]` (`:7650`) or `[metrics]` (`:9090`), put them on separate `--hide` leases with Portal `--auth` and `[control] bearer_token`. Never expose `:4444`, `:4447`, `:7656`, or `:7655`.

## Topology 3: NAT-bypassed `NTCP2` + `VTLS` router over Portal `--tcp`

On a relay advertising `"supports_tcp": true`, `ivnpd` can accept inbound `NTCP2` and `VTLS` over one raw TCP lease:

- Portal caps each lease at 128 concurrent TCP bridges on both the relay and client proxy. Keep total TCP `max_sessions` below 128 (e.g. 48 on `[ntcp2]` + 48 on `[vtls]`, or 64 single-transport).
- `ivnp.conf` requires `advertise_host` to be a literal IP address, not a hostname. Resolve the relay's public IPv4 first (`dig +short portal.example.com A`).
- Keep `[ssu2]` and `[vquic]` on `outbound_only = true` instead of `--udp`.
- Don't stack multiple floodfills behind the same Portal relay IP; `/16` NetDB subnet quotas and tunnel hop diversity treat them as one contention group.

Allocate a persistent TCP port. Keeping the same `--identity-path` lets the relay hold your assigned port across brief reconnects for 5 minutes:

```sh
portal expose 127.0.0.1:14443 \
  --tcp \
  --name ivnp-node \
  --hide \
  --identity-path /var/lib/portal-tunnel/ivnp-node.json \
  --relays https://portal.example.com \
  --discovery=false

dig +short portal.example.com A
```

Note `tcp_addr` from `raw transport endpoints allocated` (e.g. port `50003`) and write `/etc/ivnp/ivnp-portal.conf` (`chmod 0600`):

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

For public I2P (`netId = 2`), use `id = 2`, `profile = public`, `[ntcp2]` with `max_sessions = 64`, `[ssu2] outbound_only = true`, and leave `[vtls]` and `[vquic]` off.

Validate, start, and verify:

```sh
ivnpd -config /etc/ivnp/ivnp-portal.conf -test-config
ivnpd -config /etc/ivnp/ivnp-portal.conf -webui=false -http-proxy=false -socks5=false

nc -vz 203.0.113.10 50003
curl -fsS -H "Authorization: Bearer <YOUR_BEARER_TOKEN>" http://127.0.0.1:7650/readyz
```

If the tunnel stays offline past the 5-minute reservation window and receives a different port on reconnect, update `advertise_port` in `/etc/ivnp/ivnp-portal.conf` and restart `ivnpd`.

## Always-on operation with `portal agent`

For long-running hosts, manage your tunnels under one `portal agent` config. Pick a distinct `service_name`, `state_dir`, and `control_addr` if another Portal agent already runs on the host:

```toml
# /etc/portal-tunnel/ivnp-agent.toml
[agent]
control_addr = "127.0.0.1:4019"
service_name = "portal-agent-ivnp"
state_dir = "/var/lib/portal-tunnel/ivnp-agent"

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

# Optional raw TCP lease for NTCP2 + VTLS (requires relay supports_tcp=true):
# [[tunnels]]
# id = "ivnp-p2p"
# name = "ivnp-node"
# target = "127.0.0.1:14443"
# tcp = true
# relays = ["https://portal.example.com"]
# discovery = false
# hide = true
```

```sh
# Foreground (for systemd ExecStart or containers)
portal agent run --foreground --config /etc/portal-tunnel/ivnp-agent.toml

# Managed per-user OS service (systemd user / launchd)
portal agent run --config /etc/portal-tunnel/ivnp-agent.toml

portal agent dashboard --state-dir /var/lib/portal-tunnel/ivnp-agent
portal agent restart --config /etc/portal-tunnel/ivnp-agent.toml
portal agent stop --config /etc/portal-tunnel/ivnp-agent.toml
```

Back up `/var/lib/portal-tunnel/ivnp-agent` alongside `<data_dir>/state/router.{keys,state}` and `RESEED_SEED_PHRASE` (`0600`, encrypted offline) so restarts keep both Portal and IVNP identities intact.
