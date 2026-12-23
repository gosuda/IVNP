# IVNP Docs

If you're deploying a relay or floodfill, start with [Node Deployment](node-deployment.md). If you're embedding IVNP in a Go app, start with [Client Services & Public API](client-services-and-api.md), and read [Private Networks & Presets](private-networks-and-presets.md) if you're running a small private cluster instead of joining public I2P.

## Operations and usage

- [Node Deployment](node-deployment.md): dual-homed (`i2p` + `ivnp_net`) and `ivnp_net`-only relays, port 443 sharing, release verification, and Linux sandboxing.
- [Portal Tunnel Deployment](portal-tunnel-deployment.md): fallback topology when you can't open inbound ports directly.
- [Private Networks & Presets](private-networks-and-presets.md): why public I2P defaults stall 2-20 node networks, plus working Go and `ivnp.conf` recipes for `public`, `dedicated`, and `direct`.
- [Client Services & Public API](client-services-and-api.md): `gosuda.org/ivnp` Go API, SAM v3.3, HTTP/SOCKS5 proxies, AddressBook, `ivnpd` config, and WebUI routes.
- [Reseed Server (`ivnp-reseed`)](../cmd/ivnp-reseed/README.md): standalone floodfill crawler and SU3 HTTP server.

## Protocols and architecture

- [Architecture & Design Invariants](architecture.md): L0-L9 layering, why control and data planes are split, `CircuitToken` draining, lookup privacy isolation, and encrypted disk state.
- [Codebase Guide](codebase-guide.md): where each package and file lives.
- [Protocols & Cryptography](protocols-and-cryptography.md): L1 crypto primitives and L2 wire formats (`RouterInfo`, LeaseSets, I2NP).
- [Transports & Tunnels](transports-and-tunnels.md): NTCP2, SSU2 (including PeerTest and hole punching), and 1024-byte multi-hop tunnel crypto and building.
- [VTLS & VQUIC Spec](vtls-vquic-spec.md): wire spec for `ivnp_net` (`netId = 105`, testnet `106`) and dedicated networks, active-probe fallback, SNI catalog, and `SharedPortMux`.
- [Garlic, Streaming & Datagrams](garlic-streaming-and-datagrams.md): ECIES-X25519-AEAD-Ratchet, ML-KEM-768/1024 hybrids, I2P Streaming, and Datagrams (protocols 17-20).
- [Control Plane & NetDB](controlplane-and-netdb.md): Kademlia NetDB, floodfill publication, `EncryptedLeaseSet` auth, tunnel pool bootstrap, SU3 reseed, and NAT mapping.
- [Testing & Simulation](testing-and-simulation.md): local checks, deterministic simulation (`simnet` / `dstoverlay`), 32-node E2E, and `i2pd` container interop.

## Deep-dive subsystem references

These four pages document internal structs, lock boundaries, and call paths for contributors working inside a layer:

- [Layers L0-L3](subsystems-l0-l3-foundation-and-state.md): `internal/*`, `cryptography`, `foundation`, `observability`, `interfaces/*`, `state`
- [Layer L4 (`dataplane`)](subsystems-l4-dataplane.md): transports, `SharedPortMux`, replay caches, tunnel runtime, garlic ratchets, streaming
- [Layer L5 (`controlplane`)](subsystems-l5-controlplane.md): `Controller`, per-destination runtimes, route preparation, NetDB, tunnel builders
- [Layers L6-L9](subsystems-l6-l9-services-node-and-cli.md): `client`, `node`, root facade, `cmd/*`, `tools/*`
