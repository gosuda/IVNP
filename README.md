# IVNP

[![Go Reference](https://badge-api.gosuda.org/badge.svg?label=Go&message=Reference&style=old-school&size=200&letterSpacing=0&labelColor=292724&color=007d9c&labelTextColor=ffffff&textColor=ffffff)](https://pkg.go.dev/gosuda.org/ivnp)
[![SLSA L2 Attested](https://badge-api.gosuda.org/badge.svg?label=SLSA+L2&message=ATTESTED&style=old-school&size=200&labelColor=24292f&color=1dc99a&labelTextColor=ffffff&textColor=161b22)](https://github.com/gosuda/IVNP/attestations)

IVNP is an I2P router and networking stack written in Go. Run it as a standalone daemon (`ivnpd`) or embed it directly in a Go application (`gosuda.org/ivnp`) behind standard `net.Conn`, `net.Listener`, and `net.PacketConn` interfaces.

Requires **Go 1.27+**.

---

## Highlights

- **Daemon or Library**: Run a persistent router with `ivnpd`, or start an in-memory router inside your own process with `ivnp.NewRouter`.
- **Public I2P & Dedicated Overlays**: Supports standard I2P (`NTCP2`, `SSU2`) alongside dedicated-network `VTLS` (TLS 1.3) and `VQUIC` (QUIC v1) transports on `ivnp_net` (`netId = 105`) and private meshes.
- **Modern Cryptography**: `ECIES-X25519-AEAD-Ratchet`, hybrid post-quantum `ML-KEM-768`/`ML-KEM-1024` LeaseSet2 keys, and blinded `EncryptedLeaseSet` (DH and PSK authorization).
- **Multi-Network Destinations**: Bind one `.b32.i2p` identity across `ivnp_net`, public `i2p`, and custom networks with Happy Eyeballs dialing and live roaming.
- **Built-In Client Services**: Embedded Web Console, SAM v3.3 bridge, HTTP/HTTPS-CONNECT and SOCKS5 proxies, AddressBook, and Prometheus metrics.

---

## Standalone Daemon (`ivnpd`)

### Install and Run

Install from source with Go:

```sh
go install gosuda.org/ivnp/cmd/ivnpd@latest
ivnpd -config ivnp.conf
```

Or run ephemerally in memory without touching disk:

```sh
ivnpd -memory
```

Prebuilt static binaries (SLSA v1.0 Level 2 attested with `SHA256SUMS` and Sigstore bundles) are published on [GitHub Releases](https://github.com/gosuda/IVNP/releases), and multi-architecture Distroless container images are published at `ghcr.io/gosuda/ivnpd` and `ghcr.io/gosuda/ivnp-reseed`.

### Default Local Endpoints

| Service | Default Address | Purpose |
| :--- | :--- | :--- |
| **Web Console** | `http://127.0.0.1:7070` | Status dashboard, live telemetry, tunnel inspection, and config editor |
| **HTTP Proxy** | `127.0.0.1:4444` | `.i2p` eepsite and clearnet outproxy gateway |
| **SOCKS5 Proxy** | `127.0.0.1:4447` | SOCKS5 `CONNECT` proxy (enable with `-socks5`) |
| **SAM v3.3** | `127.0.0.1:7656` (TCP) / `7655` (UDP) | SAM v3.1-v3.3 bridge for streams and datagrams |
| **Control & Metrics** | `127.0.0.1:7650` / `9090` | Opt-in Control API (`/readyz`, `/drain`) and Prometheus `/metrics` |

Run `ivnpd -help` for all flags, or see the [Node Deployment Guide](docs/node-deployment.md) for INI configuration, verification commands, and relay/floodfill hardening.

---

## Embedded Go Library (`gosuda.org/ivnp`)

```sh
go get gosuda.org/ivnp
```

`ivnp.NewRouter` runs in memory by default. Create explicit `ivnp.Destination` endpoints to listen and dial:

```go
package main

import (
	"context"
	"fmt"
	"net"
	"time"

	"gosuda.org/ivnp"
)

func run(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	// IVNPRouterConfig joins both ivnp_net (netId=105) and public i2p (netId=2).
	// Use ivnp.I2PRouterConfig() for public I2P only.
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

	ln, err := dest.ListenStream(ctx, ":8080")
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Println("Listening on:", net.JoinHostPort(dest.B32(), "8080"))

	conn, err := dest.DialStream(ctx, net.JoinHostPort(dest.B32(), "8080"))
	if err != nil {
		return err
	}
	defer conn.Close()

	return nil
}
```

See [Client Services & Public API](docs/client-services-and-api.md) for authenticated vs. unauthenticated datagrams (`ListenPacket` / `ListenUnauthPacket`), dial schedules, and live roaming, and [Private Networks & Presets](docs/private-networks-and-presets.md) for custom meshes and tuning.

---

## Documentation

Full guides and wire specifications live under [`docs/`](docs/README.md):

| Document | Scope |
| :--- | :--- |
| [**Node Deployment Guide**](docs/node-deployment.md) | Relay/floodfill setup, SLSA verification, INI options, and isolation hardening |
| [**Client Services & Public API**](docs/client-services-and-api.md) | Go library (`gosuda.org/ivnp`), SAM v3.3, proxies, AddressBook, and WebUI API |
| [**Private Networks & Presets**](docs/private-networks-and-presets.md) | `public`, `dedicated`, `direct`, and `client` profiles, custom meshes, and tuning |
| [**Architecture & Codebase**](docs/architecture.md) | L0-L9 layered DAG, plane separation, memory pools, and [package map](docs/codebase-guide.md) |
| [**Protocols & Transports**](docs/transports-and-tunnels.md) | NTCP2, SSU2, [VTLS/VQUIC spec](docs/vtls-vquic-spec.md), [Garlic/Streaming/Datagrams](docs/garlic-streaming-and-datagrams.md), and [NetDB](docs/controlplane-and-netdb.md) |
| [**Testing & Simulation**](docs/testing-and-simulation.md) | Verification commands, deterministic simulation (`simnet`), multi-node E2E (`tests/e2e`), and integration tests |
| [**Reseed Server (`ivnp-reseed`)**](cmd/ivnp-reseed/README.md) | Autonomous crawler, prober, SU3 signer, and multi-network reseed HTTP server |

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines and verification checks, or support the network by operating a relay or floodfill ([docs/node-deployment.md](docs/node-deployment.md)).

## License

[MIT](LICENSE)

---

[![Built with Depot](https://depot.dev/badges/built-with-depot.svg)](https://depot.dev?utm_source=gosuda)
