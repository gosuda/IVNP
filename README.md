# IVNP

[![Go Reference](https://badge-api.gosuda.org/badge.svg?label=Go&message=Reference&style=old-school&size=200&letterSpacing=0&labelColor=292724&color=007d9c&labelTextColor=ffffff&textColor=ffffff)](https://pkg.go.dev/gosuda.org/ivnp)
[![SLSA L2 Attested](https://badge-api.gosuda.org/badge.svg?label=SLSA+L2&message=ATTESTED&style=old-school&size=200&labelColor=24292f&color=1dc99a&labelTextColor=ffffff&textColor=161b22)](https://github.com/gosuda/IVNP/attestations)

IVNP is an I2P router and networking library written in Go (requires Go 1.27+). You can run it as a standalone daemon (`ivnpd`) or embed a router inside your own Go binary behind `net.Conn`, `net.Listener`, and `net.PacketConn`.

By default, a router joins both `ivnp_net` (`netId = 105`) and public I2P (`netId = 2`). Public I2P uses standard NTCP2 and SSU2. Dedicated networks like `ivnp_net` also enable VTLS (TLS 1.3) and VQUIC (QUIC v1). End-to-end traffic runs over ECIES-X25519-AEAD-Ratchet with hybrid ML-KEM-768/ML-KEM-1024 LeaseSet2 keys, plus optional blinded `EncryptedLeaseSet` authorization when you want private services. One `.b32.i2p` identity can attach to multiple networks at the same time and race dials across them.

## Running `ivnpd`

```sh
go install gosuda.org/ivnp/cmd/ivnpd@latest
ivnpd -config ivnp.conf
```

If you just want to try it without touching disk:

```sh
ivnpd -memory
```

Prebuilt static binaries (with `SHA256SUMS` and Sigstore SLSA v1.0 L2 attestations) are on [GitHub Releases](https://github.com/gosuda/IVNP/releases), and multi-arch Distroless images are at `ghcr.io/gosuda/ivnpd` and `ghcr.io/gosuda/ivnp-reseed`.

Local listeners default to loopback:

| Service | Default | Notes |
| --- | --- | --- |
| Web Console | `http://127.0.0.1:7070` | Dashboard and config editor |
| HTTP Proxy | `127.0.0.1:4444` | `.i2p` proxy and optional clearnet outproxy |
| SOCKS5 Proxy | `127.0.0.1:4447` | Off by default (`-socks5` to enable) |
| SAM v3.3 | `127.0.0.1:7656` (TCP), `7655` (UDP) | SAM v3.1-v3.3 bridge |
| Control / Metrics | `127.0.0.1:7650`, `9090` | Opt-in `/readyz`, `/drain`, and Prometheus `/metrics` |

Run `ivnpd -help` for all flags. If you plan to run a public relay or floodfill, check [docs/node-deployment.md](docs/node-deployment.md).

## Embedding in Go

```sh
go get gosuda.org/ivnp
```

`ivnp.NewRouter` stays completely in memory unless you pass a state directory. Create a `Destination` to open listeners or dial peers:

```go
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"

	"gosuda.org/ivnp"
)

func main() {
	ctx := context.Background()

	// Joins ivnp_net (105) and public I2P (2). Use ivnp.I2PRouterConfig() for public I2P only.
	router, err := ivnp.NewRouter(ctx, ivnp.IVNPRouterConfig())
	if err != nil {
		log.Fatal(err)
	}
	defer router.Close()

	dest, err := router.NewDestination(ctx, ivnp.DefaultDestinationConfig())
	if err != nil {
		log.Fatal(err)
	}
	defer dest.Close()

	ln, err := dest.ListenStream(ctx, ":8080")
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	fmt.Println("listening on", net.JoinHostPort(dest.B32(), "8080"))

	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}(conn)
	}
}
```

Dialing a remote destination is `dest.DialStream(ctx, "<b32>.b32.i2p:8080")`. Authenticated and unauthenticated datagrams (`ListenPacket` / `ListenUnauthPacket`), dial policies, and live roaming are in [docs/client-services-and-api.md](docs/client-services-and-api.md).

One thing that trips people up: public I2P defaults stall on small 2-20 node clusters because of `/16` subnet limits and floodfill quorum thresholds. Use the presets in [docs/private-networks-and-presets.md](docs/private-networks-and-presets.md) if you're standing up a private mesh.

## Docs

Everything is indexed in [docs/README.md](docs/README.md):

- [Node Deployment](docs/node-deployment.md)
- [Client Services & Public API](docs/client-services-and-api.md)
- [Private Networks & Presets](docs/private-networks-and-presets.md)
- [Architecture](docs/architecture.md) and [Codebase Guide](docs/codebase-guide.md)
- [Protocols & Crypto](docs/protocols-and-cryptography.md), [Transports & Tunnels](docs/transports-and-tunnels.md), [VTLS & VQUIC Spec](docs/vtls-vquic-spec.md), [Garlic & Streaming](docs/garlic-streaming-and-datagrams.md), [Control Plane & NetDB](docs/controlplane-and-netdb.md)
- [Testing & Simulation](docs/testing-and-simulation.md)
- [Reseed Server (`ivnp-reseed`)](cmd/ivnp-reseed/README.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for code guidelines and local checks. Running a stable relay, floodfill, or reseed node also helps the network directly.

## License

[MIT](LICENSE)

[![Built with Depot](https://depot.dev/badges/built-with-depot.svg)](https://depot.dev?utm_source=gosuda)
