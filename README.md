# IVNP

[![Go Reference](https://badge-api.gosuda.org/badge.svg?label=Go&message=Reference&style=old-school&size=200&letterSpacing=0&labelColor=292724&color=007d9c&labelTextColor=ffffff&textColor=ffffff)](https://pkg.go.dev/gosuda.org/ivnp)

IVNP is an I2P network router and application stack written in Go. It operates either as a standalone daemon (`ivnpd`) with built-in proxy and management services, or as an in-memory embedded Go library (`gosuda.org/ivnp`) that exposes standard `net.Conn`, `net.Listener`, and `net.PacketConn` primitives over destination-owned garlic circuits.

Requires **Go 1.27+**.

---

## Capabilities at a Glance

- **Dual Execution Model**: Run a persistent network router daemon via `ivnpd`, or embed a zero-disk-footprint router directly inside a Go process via `ivnp.NewRouter`.
- **Modern I2P Transport & Crypto Stack**: Full implementations of **NTCP2** (TCP with AES-256-CBC ephemeral key obfuscation and SipHash-2-4 frame length masking) and **SSU2** (UDP with ChaCha20 header protection, stateless retry tokens, persisted `NewToken` warm reconnects, 7-message peer testing, introducer hole punching, and outbound-only per-peer connected UDP sockets with zero wildcard listeners), plus dedicated-network (`netId != 2`) non-ratcheting **VTLS** (TLS 1.3 TCP) and **VQUIC** (QUIC v1 UDP) transports inspired by XTLS's REALITY with zero added Go dependencies, active-probe fallback splicing/proxying, a session-affinity timing-aware SNI picker, and heterogeneous protocol-set negotiation across any subset of `{VQUIC, VTLS, SSU2, NTCP2}`.
- **Post-Quantum & Ratchet End-to-End Sessions**: `ECIES-X25519-AEAD-Ratchet` (`Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256`) alongside FIPS-203 **ML-KEM-768** and **ML-KEM-1024** hybrid post-quantum LeaseSet2 encryption (`CryptoKeyType` 6 and 7), with zero-ElGamal-math Proposal 144 destination key generation.
- **Blinded & Authorized LeaseSets**: Full support for `LeaseSet2`, `MetaLeaseSet`, local-only `DialOnly` LeaseSet2, and two-layer ChaCha20 `EncryptedLeaseSet` with RedDSA (`Red25519`) daily key blinding and per-client Diffie-Hellman (`DH`) or Pre-Shared Key (`PSK`) access control.
- **Multi-Network Contexts, Client Mode & Happy Eyeballs**: Bind a single `ivnp.Destination` identity across the public I2P network (`netId=2`), private meshes (`direct` with `0-hop` tunnels, `dedicated` with `1-hop` tunnels), and zero-listener end-user client contexts (`client` with `0-hop out / 1-hop in`, `ParticipationClient`, and NAT-preserving keepalives). Unqualified stream dials (`DialStream`) race candidate networks using staggered Happy Eyeballs (`250ms` fallback delay), while `Listen` multiplexes accepted streams across all bound networks.
- **Compile-Time Datagram Authentication Separation**: `Destination.ListenPacket` serves only cryptographically authenticated protocols (`Datagram1` and target-bound `Datagram2`) and implements `net.PacketConn`. Unauthenticated protocols (`Raw` and `Datagram3`) require `Destination.ListenUnauthPacket`, preventing callers from mistaking a spoofable source hash for a verified `net.Addr`.
- **Complete Client Protocol Suite**: Built-in **SAM v3.3** bridge (`STREAM`, `DATAGRAM`, `DATAGRAM2`, `DATAGRAM3`, `RAW`, `PRIMARY` subsessions, and offline signatures), **HTTP/HTTPS-CONNECT** eepsite and outproxy gateway, **SOCKS5** proxy, and a lock-free **AddressBook** resolver with conditional ETag subscriptions.
- **Strict Layered Architecture & Zero-Allocation Wire Codecs**: Enforced 10-layer unidirectional dependency graph (`L0` through `L9`) backed by `wire.Cursor` zero-copy parsers, power-of-two slab pools, and deterministic `testing/synctest` network simulation (`internal/simnet`).

---

## Standalone Daemon (`ivnpd`)

### Install and Run

```sh
go install gosuda.org/ivnp/cmd/ivnpd@latest
ivnpd -config ivnp.conf
```

Or run directly from a source checkout:

```sh
go run ./cmd/ivnpd -config ivnp.conf
```

To run an ephemeral daemon in memory without writing configuration, keys, or NetDB state to disk:

```sh
ivnpd -memory
```

### Default Local Endpoints

| Service | Default Bind Address | Protocol / Purpose |
| :--- | :--- | :--- |
| **Web Console** | `http://127.0.0.1:7070` | Operational console, SSE telemetry, 60-minute history, object views, and schema-driven INI editor |
| **HTTP Proxy** | `127.0.0.1:4444` | `.i2p` eepsite proxy and clearnet outproxy forwarding (`HTTP` and `CONNECT`) |
| **SOCKS5 Proxy** | `127.0.0.1:4447` | SOCKS5 `CONNECT` proxy for `.b32.i2p` and base64 destinations (enable with `-socks5`) |
| **SAM v3.3 Bridge** | `127.0.0.1:7656` (TCP) / `7655` (UDP) | Simple Anonymous Messaging v3.1-v3.3 control and datagram sockets |
| **Control API** | `127.0.0.1:7650` | Bearer-authenticated JSON status and readiness endpoints (`/readyz`, `/status`, `/destinations`; opt-in) |
| **Metrics & Probes** | `127.0.0.1:9090` | Dedicated Prometheus `/metrics` and `/healthz`, `/livez`, `/readyz` listener (opt-in; `/healthz`, `/livez`, `/readyz`, `/varz` are also served on `:7070`, where `/varz` requires the WebUI token when one is set) |

### Daemon Configuration & Flags

On first start with the default `-config ivnp.conf` path, `ivnpd` creates `ivnp.conf` (`0600`) if absent and stores AES-256-GCM encrypted router state (`router.state`), master keys (`router.keys`), and NetDB snapshots under `./data`. On Unix-like systems, `ivnpd` refuses to load a configuration file or a `[reseed] trusted_cert_files` entry that is group- or world-writable (any mode bit in `0o022`); fix such a file with `chmod go-w`.

```ini
[paths]
data_dir = /var/lib/ivnp

[network]
id = 2
profile = public ; public | dedicated | direct | client

[router]
floodfill = false
transit = true

[http_proxy]
enabled = true
listen_host = 127.0.0.1
listen_port = 4444
outproxies = exit.stormycloud.i2p

[sam]
enabled = true
listen_host = 127.0.0.1
listen_port = 7656
udp_host = 127.0.0.1
udp_port = 7655
```

Common CLI flags:
- `-config <path>`: Path to INI configuration file (default `ivnp.conf`).
- `-memory`: Run in-memory without reading or writing persistent state on disk.
- `-data-dir <dir>`: Override `[paths] data_dir`.
- `-webui=false` / `-webui-listen <addr:port>`: Disable or rebind the embedded WebUI server.
- `-webui-auth` / `-webui-token <secret>`: Require Bearer authentication on `/api/*` and `/varz` (or set `IVNPD_WEBUI_TOKEN`). `-webui-auth=false` drops only the token: a loopback listener still serves only loopback clients and loopback `Host` names, and a non-loopback listener then accepts only `localhost` or IP-literal `Host` headers.
- `-webui-remote-write`: Permit WebUI configuration writes, rollbacks, and router restarts from non-loopback clients.
- `-webui-show-peers`: Expose peer router `.b32.i2p` identities in `/api/tunnels` and `/api/peers` when the WebUI listener is not loopback-bound.
- `-http-proxy` / `-socks5`: Enable or disable proxy listeners from the command line.
- `-log-level <debug|info|warn|error>` / `-log-format <text|json>`: Configure structured logging (`SIGHUP` reloads `log.level` at runtime on Unix).
- `-test-config`: Validate configuration syntax and security invariants, then exit.

---

## Embedded Go Library (`gosuda.org/ivnp`)

```sh
go get gosuda.org/ivnp
```

`ivnp.NewRouter` starts local router infrastructure in memory by default (`cfg.Persistence == nil`). A `Router` owns transport listeners, NetDB state, and exploratory tunnels; it never creates an implicit application identity. Application traffic flows through explicit `ivnp.Destination` instances.

### Stream Listener and Client Dialing

```go
package main

import (
	"context"
	"fmt"
	"net"
	"time"

	"gosuda.org/ivnp"
)

func runService(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	cfg := ivnp.DefaultRouterConfig()
	router, err := ivnp.NewRouter(ctx, cfg)
	if err != nil {
		return err
	}
	defer router.Close()

	// NewDestination builds inbound/outbound client tunnels and confirms
	// LeaseSet2 publication before returning.
	dest, err := router.NewDestination(ctx, ivnp.DefaultDestinationConfig())
	if err != nil {
		return err
	}
	defer dest.Close()

	listener, err := dest.ListenContext(ctx, "i2p", ":8080")
	if err != nil {
		return err
	}
	defer listener.Close()

	fmt.Println("Listening on:", net.JoinHostPort(dest.B32(), "8080"))

	// Dial a remote .b32.i2p address directly over I2P streaming:
	conn, err := dest.DialContext(ctx, "i2p", net.JoinHostPort(dest.B32(), "8080"))
	if err != nil {
		return err
	}
	defer conn.Close()

	return nil
}
```

### Multi-Network Overlays, Private Presets, Client Mode, and Happy Eyeballs

A single `Router` can host independent I2P network contexts (such as the public `netId=2` network alongside a private `netId=42` mesh). Preset constructors (`NewDedicatedNetwork` for 3 to 200+ node dedicated overlays, `NewDirectNetwork` for 2+ node `0-hop` low-latency direct meshes, and `NewClientNetwork` for zero-listener outbound-only end-user clients using `0-hop out / 1-hop in` tunnels) configure participation, tunnel pools, subnet quotas, keepalives, and NetDB confirmation thresholds automatically. A `Destination` bound to multiple networks shares one cryptographic identity and `.b32.i2p` address across all of them:

```go
bind := netip.MustParseAddrPort("0.0.0.0:19111")
cfg := ivnp.NewRouterConfig(
	ivnp.NewDirectNetwork("private_mesh", 42,
		ivnp.WithListenAddress(bind, bind),
		ivnp.WithPeerSeeds(meshSeedRouterInfos...),
		ivnp.WithPeerAdmission(ivnp.AdmitPeers(allowedPeerHashes...)),
	),
	ivnp.DefaultI2PNetwork(),
)
cfg.DefaultNetwork = "private_mesh"

router, err := ivnp.NewRouter(ctx, cfg)
if err != nil {
	return err
}
defer router.Close()

// Zero-value Tunnels inherits per-network profile defaults ("private_mesh": 0-hop, "i2p": 3-hop).
// Default ReadyMode (ReadyAnyNetwork) returns as soon as the fastest bound network is ready.
dest, err := router.NewDestination(ctx, ivnp.DestinationConfig{
	Networks: []string{"private_mesh", "i2p"},
})
if err != nil {
	return err
}
defer dest.Close()
```

Calling `dest.DialStream(ctx, addr)` (or `dest.DialContext(ctx, "stream", addr)`) runs `DialHappyEyeballs` across all bound networks, starting `"private_mesh"` immediately and staggering `"i2p"` by `250ms`. Calling `dest.DialNetwork(ctx, "private_mesh", addr)` targets a single named network, and `dest.ListenContext(ctx, "stream", ":8080")` returns a merged listener accepting connections from any bound network.

### Authenticated vs. Unauthenticated Datagrams

IVNP separates authenticated datagrams from spoofable datagrams at the type level:

```go
// Authenticated Datagram2 (protocol 19, target-bound and replay-resistant):
// Implements standard net.PacketConn.
pktConn, err := dest.ListenPacketContext(ctx, "datagram2", ":9000")
if err != nil {
	return err
}
defer pktConn.Close()

// Unauthenticated Datagram3 (protocol 20) or Raw (protocol 18):
// Returns *ivnp.UnauthPacketConn so callers explicitly handle unverified sources.
rawConn, err := dest.ListenUnauthPacketContext(ctx, "datagram3", ":9001")
if err != nil {
	return err
}
defer rawConn.Close()
```

---

## Architecture & Subsystem Hierarchy

IVNP enforces a strict 10-layer unidirectional Directed Acyclic Graph (DAG). Every package belongs to one layer (`L0` through `L9`). Higher layers may import lower layers, but lower layers never import higher layers, and cross-subsystem imports must pass exclusively through each subsystem's root facade package.

```
┌────────────────────────────────────────────────────────────────────────────┐
│ L9  CLI & Integration Tests   cmd/ivnpd, cmd/ivnp-reseed, tests/, sim_*    │
├────────────────────────────────────────────────────────────────────────────┤
│ L8  Root Module Facade        gosuda.org/ivnp (Router, Destination, Conn)  │
├────────────────────────────────────────────────────────────────────────────┤
│ L7  Node Lifecycle            node (Daemon, EmbeddedRouter, NetworkSpec)   │
├────────────────────────────────────────────────────────────────────────────┤
│ L6  Client Services           client (SAM v3.3, HTTP, SOCKS5, AddressBook) │
├────────────────────────────────────────────────────────────────────────────┤
│ L5  Control Plane             controlplane (NetDB, Tunnels, Reseed, NAT)   │
├────────────────────────────────────────────────────────────────────────────┤
│ L4  Data Plane                dataplane (NTCP2, SSU2, Garlic, Streaming)   │
├────────────────────────────────────────────────────────────────────────────┤
│ L3  Domain Interfaces & State interfaces/{destination,stream}, state       │
├────────────────────────────────────────────────────────────────────────────┤
│ L2  Foundation & Telemetry    foundation (Identity, I2NP, NetDB),          │
│                               observability (Registry, Prometheus, Health) │
├────────────────────────────────────────────────────────────────────────────┤
│ L1  Cryptography              cryptography (X25519, Elligator2, ML-KEM,    │
│                               ChaCha20-Poly1305, ElGamal, Streebog)        │
├────────────────────────────────────────────────────────────────────────────┤
│ L0  Internal Utilities        internal/{wire,pool,packet,ingress,          │
│                               parallelism,relay,simnet}                    │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## Documentation Suite

Detailed architectural guides, codebase maps, and wire-level protocol references live under [`docs/`](docs/README.md):

| Document | Contents |
| :--- | :--- |
| [**Documentation Index**](docs/README.md) | Reading guide and cross-reference map for the IVNP documentation suite |
| [**Architecture & Design Invariants**](docs/architecture.md) | L0-L9 layered DAG rules, plane separation, `CircuitToken` lifetime draining, zero-allocation wire parsing, slab pooling, and encrypted state persistence |
| [**Codebase & Subsystem Guide**](docs/codebase-guide.md) | Package-by-package and file-by-file directory reference across all 10 layers, key types, and subsystem facades |
| [**Protocols, Wire Formats & Cryptography**](docs/protocols-and-cryptography.md) | `cryptography` and `foundation`: Elligator2, X25519, Red25519 blinding, ML-KEM-768/1024 hybrids, `KeysAndCert` wire layout, `RouterInfo`, `LeaseSet2`, `EncryptedLeaseSet`, and I2NP headers |
| [**Transports & Tunnels**](docs/transports-and-tunnels.md) | NTCP2, SSU2, dedicated-network VTLS/VQUIC overview, header protection, NAT hole punching, peer test, 1024-byte AES-256-CBC tunnel framing, gateway fragmentation, endpoint reassembly, and STBM/VTBM tunnel builds |
| [**VTLS & VQUIC Protocol Specification**](docs/vtls-vquic-spec.md) | Dedicated-network (`netId != 2`) XTLS's REALITY-inspired TLS 1.3 (TCP) and QUIC v1 (UDP) wire specification, active-probe fallback, curated SNI catalog, session-affinity timing-aware picker, and multi-network `ivnp-reseed` segregation |
| [**Garlic, Streaming & Datagrams**](docs/garlic-streaming-and-datagrams.md) | `ECIES-X25519-AEAD-Ratchet` state machine, two-phase `NewSession` commit, I2P Streaming TCB, congestion control, and Datagram1/Raw/Datagram2/Datagram3 codecs |
| [**Control Plane & NetDB**](docs/controlplane-and-netdb.md) | Split Kademlia XOR NetDB, floodfill operations, iterative lookups, confirmed publication, paired tunnel pool maintenance, SU3 reseed verification, and UPnP/NAT-PMP port mapping |
| [**Client Services & Public API**](docs/client-services-and-api.md) | Root Go API (`gosuda.org/ivnp`), SAM v3.3 server/client, HTTP & SOCKS5 proxies, AddressBook, and `ivnpd` WebUI REST/SSE API |
| [**Private Networks, Presets & Tuning Guide**](docs/private-networks-and-presets.md) | `public`, `dedicated`, `direct`, and `client` presets, complete raw parameter matrices, realistic deployment scenarios (end-user zero-listener apps, clipboard-sync sidecars, LAN meshes, multi-site overlays), and Go/INI tuning recipes |
| [**Verification, Simulation & Tooling**](docs/testing-and-simulation.md) | Standard test/lint commands, architectural DAG checks, deterministic simulation testing (`simnet` & `dstoverlay`), and live network integration tests |
| [**Subsystem Reference: L0-L3 (Utilities, Crypto, Foundation & State)**](docs/subsystems-l0-l3-foundation-and-state.md) | Code-level reference for `internal/*`, `cryptography`, `foundation`, `observability`, `interfaces/*`, and `state` (`router.state` binary bundle layout) |
| [**Subsystem Reference: L4 (`dataplane`)**](docs/subsystems-l4-dataplane.md) | Code-level walkthrough of `DataPlane`, `Service`, 64-shard Bloom replay filter, `GarlicReceiver`, `NTCP2Manager`, `SSU2Manager` worker loops, and 64-shard `tunnel.Runtime` |
| [**Subsystem Reference: L5 (`controlplane`)**](docs/subsystems-l5-controlplane.md) | Code-level walkthrough of `Controller`, isolated `destinationRuntime`, `StreamingTunnelSender`, OBEP `replyRouterInfoSeeds`, NetDB, and STBM/VTBM tunnel builders |
| [**Subsystem Reference: L6-L9 (Services, Node, Root API & CLI)**](docs/subsystems-l6-l9-services-node-and-cli.md) | Code-level walkthrough of `client`, `node`, root `gosuda.org/ivnp` files, `cmd/ivnpd`, `cmd/ivnp-reseed`, and `tools/dstoverlay` |
| [**Reseed Server Manual (`ivnp-reseed`)**](cmd/ivnp-reseed/README.md) | Autonomous DHT crawler, TCP prober, Max-Min XOR peer selector, deterministic RSA-4096 SU3 packager, and HTTP server |

---

## License

[MIT](LICENSE)

---

[![Built with Depot](https://depot.dev/badges/built-with-depot.svg)](https://depot.dev?utm_source=gosuda)
