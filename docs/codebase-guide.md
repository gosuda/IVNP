# Codebase Guide

If you're tracking down a bug or adding a feature in `gosuda.org/ivnp`, start at the subsystem root file (`<subsystem>/<subsystem>_subsystem.go`) to see its exported boundary before jumping into `internal/`. Everything below is ordered from L0 at the bottom up to L9 binaries and tests; imports only flow upward.

## L0: `internal/`

These packages only import the Go standard library and exist so higher layers don't duplicate low-level plumbing.

- `internal/wire`: Zero-alloc binary `Cursor` reader and fixed-capacity `Writer`.
- `internal/pool` and `internal/packet`: Slab-backed byte leases with `ReleaseSensitive()` wiping, plus a single-owner `Buffer` that reserves leading headroom for in-place framing.
- `internal/ingress`: Recovers and reports panics at network and worker boundaries so a malformed datagram can't take down the router.
- `internal/netaddr`: IP normalization, public-unicast checks, and the SSRF floor (`IsDialableUnicast`).
- `internal/relay`: Copies between two `net.Conn`s over pooled scratch buffers, bypassing `io.WriterTo`/`io.ReaderFrom` so stdlib internals don't hold onto plaintext, then wipes the buffers on exit.
- `internal/parallelism`, `internal/ascii`, `internal/bounds`: Worker sizing and cache-line padding, strict ASCII case helpers, and bounded reads / overflow-safe math.
- `internal/simnet`: Discrete-event virtual network for deterministic simulation (usable inside `testing/synctest` bubbles or regular tests). Runs a link scheduler with latency, jitter, and burst loss alongside in-memory TCP, UDP, and virtual NATs.

## L1: `cryptography/`

Stateless crypto primitives and the `Sensitive` wiping interface (`sensitive.go`).

Curve25519 scalar multiplication (`x25519.go`, `field25519.go`) stores keys as value arrays over constant-time 5x51-bit limbs. `chacha.go` provides stateful `ChaCha20Poly1305` and stack-bound AEAD helpers, `elligator.go` handles constant-time Elligator2 encoding for NTCP2/SSU2/ECIES, and `mlkem.go` wraps FIPS-203 ML-KEM-768 and ML-KEM-1024 hybrids. `elgamal.go` stays around for legacy I2P compatibility. The GOST files (`streebog*.go`, `curve.go`) sit here as standalone primitives, though `foundation` rejects GOST key types before calling into them.

## L2: `foundation/` and `observability/`

`foundation/` owns the I2P wire formats and identity layer:

- `foundation/internal/identity/`: `Hash`, `KeysAndCert`, canonical `Mapping`, multi-algorithm signature verification, Red25519 blinding for `EncryptedLeaseSet`, `OfflineSignature`, Base64/`.b32.i2p` codecs, and `LocalDestination`.
- `foundation/internal/i2np/`: Standard, transport, and legacy I2NP header codecs plus message payloads.
- `foundation/internal/netdb/`: Parsers and serializers for `RouterInfo`, `LeaseSet`, `LeaseSet2`, `EncryptedLeaseSet`, and `MetaLeaseSet`, along with deterministic gzip compression for `DatabaseStore`.

`observability/` (`observability/internal/registry/`) holds the atomic metrics registry, Prometheus `/metrics` output, health endpoints (`/healthz`, `/livez`, `/readyz`, `/varz`), Bearer auth middleware, and `slog` redaction helpers.

## L3: `interfaces/` and `state/`

`interfaces/destination/` and `interfaces/stream/` hold the shared interfaces that keep `dataplane`, `controlplane`, and `client` decoupled.

`state/` owns configuration and disk persistence:
- `state/internal/configuration/` parses the INI config (rejecting duplicates and unknown sections) and enforces loopback/token checks on the `Operating` schema.
- `state/internal/filesystem_store/` handles safe atomic writes, OS file locking, symlink/hard-link rejection, and owner-only permissions on Unix and Windows.
- `state/internal/secure_store/` holds the `.ivnp.lock` advisory lock and reads/writes AES-256-GCM encrypted `router.state` and `router.keys`.

## L4: `dataplane/`

Active transport I/O, tunnel forwarding, garlic sessions, streaming, and datagrams live here. `dataplane` never imports `controlplane`, `client`, `node`, or `state`.

- `dataplane/internal/transport/noise/`: Shared Noise symmetric state over ChaCha20-Poly1305 and SHA-256.
- `dataplane/internal/transport/ntcp2/` and `ssu2/`: Public I2P transports. NTCP2 runs Noise XK with AES-256-CBC ephemeral obfuscation and SipHash-2-4 frame lengths; SSU2 handles dual-ChaCha20 header masking, stateless retry tokens, fragmented `SessionConfirmed`, `ACKTracker`, PeerTest/relay/hole-punch, and Linux `recvmmsg`/`sendmmsg` batching.
- `dataplane/internal/transport/veil/`, `vtls/`, and `vquic/`: Dedicated-network Veil v2 transports over TLS 1.3 (TCP) and QUIC v1 (UDP), including `X25519MLKEM768`, client proof-of-possession, active-probe fallback proxying, origin TLS calibration, and the generated SNI catalog.
- `dataplane/internal/tunnel/`: Double-IV AES-256-CBC `LayerCipher`, 1028-byte tunnel fragmentation/reassembly, and the 64-shard circuit runtime.
- `dataplane/internal/garlic/` and `garlic/ecies/`: ECIES-X25519-AEAD-Ratchet and ML-KEM hybrids, single-use reply keys, router Noise-N garlic, and legacy ElGamal fallback.
- `dataplane/internal/streaming/` and `streaming/tunnel/`: The I2P Streaming TCB, congestion control, selective NACK fast retransmit, and pacing over destination tunnels.
- `dataplane/internal/datagram/`: Codecs for `Raw`, `V1`, `V2`, and `V3` datagrams.
- `dataplane/internal/router/`: I2NP `Service` and replay caches, `GarlicReceiver`, `DestinationManager`, `PreparedRouteSender`, `SharedPortMux`, and the transport managers (`ntcp2_manager.go`, `vtls_manager.go`, `ssu2_*.go`, `vquic_*.go`).

## L5: `controlplane/`

Policy, NetDB, tunnel building, reseed, NAT, and destination lifecycle sit above the dataplane.

- `controlplane/internal/netdb/` maintains the Kademlia routing table, SubDB-isolated `Database` (separating public, per-destination private, and local LeaseSets), iterative lookups, floodfill handling, and disk persistence.
- `controlplane/internal/tunnel/` builds 218-byte `ShortTunnelBuild` requests (with inbound fake-record tamper checks), profiles peers for hop selection, and maintains outbound/inbound tunnel pools.
- `controlplane/internal/reseed/` parses and verifies RSA-4096 SU3 bundles against embedded signer certs before admitting peers into NetDB.
- `controlplane/internal/nat/` implements NAT-PMP and UPnP IGD port mapping.
- `controlplane/internal/router/` owns the control-plane router state machine, lookup privacy tagging (`control_dispatch.go`), `StreamingTunnelSender` route coalescing and rotation (`route_control.go`), reply ordering gates (`reply_control.go`), `TransportMux`, and hole-punch coordination.
- `controlplane/internal/runtime/` runs the top-level `Controller`, Veil origin self-calibration, and per-destination runtime lifecycle.

## L6: `client/`

Application-facing protocols and naming:

- `client/internal/addressbook/` resolves `.i2p` hostnames across private, user, and subscription host tables.
- `client/internal/registration/` generates `reg.i2p` `#!sig=` authentication strings.
- `client/internal/frontend/` runs the Control API (`127.0.0.1:7650`), HTTP/CONNECT proxy (`127.0.0.1:4444`), and SOCKS5 proxy (`127.0.0.1:4447`).
- `client/internal/sam/` implements the SAM v3.3 server (`7656` TCP / `7655` UDP) with `STREAM`, `DATAGRAM`, `DATAGRAM2`, `DATAGRAM3`, `RAW`, and `PRIMARY` subsessions, plus the client adapter.

## L7 and L8: `node/`, root facade, and `veil/`

`node/` wires startup and reverse teardown for both the standalone `Daemon` (`node/internal/runtime/node.go`) and `EmbeddedRouter` (`node/embedded.go`), which can host multiple named network contexts in one process.

The root package (`gosuda.org/ivnp`) exposes the public Go API: `Router` and `Destination` in `facade.go`, network profiles and policies in `config.go` / `networks.go`, dialing in `stream_facade.go`, and the split `PacketConn` / `UnauthPacketConn` types in `packet.go` / `packet_io.go`. `veil/veil.go` is an optional sub-facade for callers configuring Veil SNI catalogs and fallback policy directly.

## L9: Binaries, tests, and tooling

- `cmd/ivnpd/`: Router daemon CLI, `-memory` mode, restart supervisor, `SIGHUP` log-level reload, and the embedded SvelteKit WebUI (`webui/`).
- `cmd/ivnp-reseed/`: Standalone floodfill crawler and SU3 reseed server.
- `architecture/`: Automated tests that enforce the L0-to-L9 import DAG.
- `tests/e2e/` and `tests/integration/`: Multi-node loopback mesh tests (`//go:build e2e`), container-based `i2pd` interop (`//go:build i2pdinterop`), and live public I2P checks (`//go:build integration`).
- `sim_*_test.go`: Deterministic multi-router simulation running inside `testing/synctest` bubbles.
- `tools/`: `importformatter`, `dstoverlay` (generates the `GOROOT/src` overlay for deterministic `synctest` replay), and `snidb-sync` (audits live TLS 1.3 / QUIC v1 origins and updates `dataplane/internal/transport/veil/sni_db_catalog.go`).
- `scripts/` and `.github/workflows/release.yml`: Test runners, reproducible static builds (`repro-build.sh`), and the GitHub Actions release workflow.
