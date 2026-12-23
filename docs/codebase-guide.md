# Codebase Guide

Where things live in `gosuda.org/ivnp`, ordered from L0 at the bottom to L9 at the top. If you're tracking down a bug or adding a feature, start with the subsystem root file (`<subsystem>/<subsystem>_subsystem.go`) to see its exported surface before diving into `<subsystem>/internal/`.

## L0: `internal/`

Stdlib-only packages with zero internal dependencies:

- `internal/wire`: `Cursor` zero-allocation binary reader and `Writer` fixed-capacity serializer.
- `internal/pool`: `Lease` co-located slab pool across 10 I2P-aligned size classes (256 B to 64 KiB) with `ReleaseSensitive()` wiping.
- `internal/packet`: Single-owner `Buffer` pairing a `pool.Lease` with leading headroom for in-place `Push`, `Append`, and `Consume`.
- `internal/ingress`: Panic containment (`Recover`, `Report`, `ErrRecoveredPanic`) across all 10 network/worker boundaries.
- `internal/parallelism`: `CPUs()`, `Workers(work)`, and architecture-specific cache-line padding (64 B on amd64/386/riscv64, 128 B on arm64/ppc64/s390x).
- `internal/relay`: Bidirectional `net.Conn` copying over pooled 64 KiB scratch buffers (bypassing `io.WriterTo`/`io.ReaderFrom` so stdlib buffers don't retain plaintext, wiping buffers on exit, and propagating `CloseWrite`).
- `internal/netaddr`: Zero-alloc IP normalization, public-unicast checks, SSRF floor (`IsDialableUnicast`), and loopback helpers.
- `internal/ascii`: Strict ASCII validation, trimming, lowercasing, and case-folding helpers that avoid Unicode traps like `U+212A`.
- `internal/bounds`: Bounded `io.Reader` reads (`ReadAll`, `ReadAllClear`) and overflow-safe integer/ratio arithmetic.
- `internal/simnet` (`//go:build dst || synctest`): Virtual network engine for deterministic simulation. Includes entropy pinning (`entropy_dst.go`), a min-heap discrete-event link scheduler with latency/jitter/Gilbert-Elliott burst loss (`simnet.go`), in-memory TCP with SYN retries and reordering (`tcp.go`), UDP (`udp.go`), and virtual NAT archetypes (`nat.go`).

## L1: `cryptography/`

Stateless primitives and the `Sensitive` wiping interface (`sensitive.go`):

- `chacha.go`: Stateful `ChaCha20Poly1305` plus zero-alloc stack-bound AEAD and raw ChaCha20 helpers.
- `x25519.go` and `field25519.go`: `X25519PrivateKey` value-stored scalar/public arrays over constant-time 5x51-bit Curve25519 limbs and RFC 7748 Montgomery ladder.
- `elligator.go`: Constant-time Elligator2 encode/decode and zero-alloc key generation for NTCP2, SSU2, and ECIES.
- `elgamal.go`: Legacy I2P 2048-bit MODP Group 14 ElGamal encrypt/decrypt with subgroup checks.
- `mlkem.go`: FIPS-203 `MLKEMPublicKey` and `MLKEMPrivateKey` wrappers for `MLKEM768X25519` (type 6) and `MLKEM1024X25519` (type 7).
- `streebog.go`, `streebog_tables.go`, `curve.go`: GOST R 34.11-2012 hashing and GOST R 34.10-2012 verification. Left as standalone L1 primitives; `foundation` refuses GOST types before calling into `curve.go`.

## L2: `foundation/` and `observability/`

`foundation/` holds all I2P wire structures and identity codecs:

- `foundation/internal/identity/`: `Hash`, `Certificate`, signing/crypto key type registries, 384-byte `KeysAndCert` identity alignment, canonical `Mapping`, multi-algorithm signature verification (`signature.go`), Red25519 and daily `EncryptedLeaseSet` blinding (`encrypted_signing.go`), `OfflineSignature`, I2P Base64 / `.b32.i2p` codecs, and `LocalDestination`.
- `foundation/internal/i2np/`: 16-byte standard, 9-byte transport, and 5-byte legacy I2NP headers, plus payload codecs for NetDB, tunnel, garlic, and delivery messages.
- `foundation/internal/netdb/`: Zero-copy parsers and serializers for `RouterInfo`, `LeaseSet`, `LeaseSet2`, `EncryptedLeaseSet`, `MetaLeaseSet`, and deterministic level-6 gzip `DatabaseStore` compression.

`observability/` (`observability/internal/registry/`) owns the lock-free `atomic.Uint64` metrics registry across all router domains, zero-reflection Prometheus `/metrics`, `/healthz`/`/livez`/`/readyz`/`/varz`, constant-time Bearer auth middleware, and `slog` redaction helpers.

## L3: `interfaces/` and `state/`

- `interfaces/destination/` and `interfaces/stream/`: Shared Go interfaces decoupling `dataplane`, `controlplane`, and `client`.
- `state/internal/configuration/`: Zero-dep INI parser (1 MiB / 4096-entry caps, rejects duplicates and unknown sections), `Operating` schema, defaults, and loopback/token security checks.
- `state/internal/filesystem_store/`: Symlink/reparse-point and hard-link rejection, Unix `0600`/`0700` and Windows owner-only DACLs, atomic temp-file writes, and OS file locking.
- `state/internal/secure_store/`: `.ivnp.lock` advisory lock and AES-256-GCM encrypted `router.state` / `router.keys` persistence with round-trip keypair validation.

## L4: `dataplane/`

All active transport I/O, tunnel execution, garlic sessions, streaming, and datagrams live here. `dataplane` never imports `controlplane`, `client`, `node`, or `state`.

- `dataplane/internal/transport/noise/`: Shared Noise symmetric state over ChaCha20-Poly1305 and SHA-256.
- `dataplane/internal/transport/ntcp2/`: Noise XK handshake with AES-256-CBC ephemeral obfuscation, SipHash-2-4 frame length masking, zero-alloc TLV block parsing, and `Session` write queueing.
- `dataplane/internal/transport/ssu2/`: Short/long headers with dual ChaCha20 masking, stateless retry tokens, fragmented `SessionConfirmed`, TLV blocks, 64-range `ACKTracker` (also the data-phase replay filter), PeerTest/relay/hole-punch, path validation, and Linux `recvmmsg`/`sendmmsg` + `UDP_GRO`/`UDP_SEGMENT` batching (`batch*.go`).
- `dataplane/internal/transport/veil/`: Shared Veil v2 layer: 32-byte ClientHello auth tokens, TLS 1.3 helpers, RFC 8446 Exporter client proof-of-possession, SSRF-hardened origin TLS calibration, JA4 fingerprinting, the generated SNI catalog (`sni_db_catalog.go`), shared `SNIPicker`, and two-gear fallback throttling.
- `dataplane/internal/transport/vtls/` and `vquic/`: RFC 8446 TLS 1.3 TCP transport and RFC 9000/9001 QUIC v1 UDP transport, including multi-packet Initial reassembly, 2-datagram `X25519MLKEM768` server flights, `FrameClientAuth`, Key Phase / `KeyUpdate` rotation, and active-probe fallback proxying.
- `dataplane/internal/tunnel/`: Double-IV AES-256-CBC `LayerCipher`, 1028-byte gateway fragmentation and slab-backed endpoint reassembly, and the 64-shard `noscan` circuit runtime with 16-byte `CircuitToken` draining.
- `dataplane/internal/garlic/` and `garlic/ecies/`: ECIES-X25519-AEAD-Ratchet and ML-KEM-768/1024 hybrid handshakes, two-phase `NewSessionCandidate` commits, growing receive tag windows, DH ratcheting, single-use reply keys, Noise-N router garlic, plus legacy ElGamal/AES compatibility.
- `dataplane/internal/streaming/` and `streaming/tunnel/`: 22-byte streaming codec, Jacobson/Karels RTO, Reno/CUBIC congestion control, `net.Conn`/`net.Listener` TCB implementation, SYN target-hash replay checks, selective NACK fast retransmit, and min-heap pacing.
- `dataplane/internal/datagram/`: `Raw` (18), `V1` (17), target-bound `V2` (19), and `V3` (20) codecs.
- `dataplane/internal/router/`: Top-level `DataPlane` coordinator, isolated control/bulk replay caches, `ControlQueue`, `GarlicReceiver` (with I2CP 10-byte gzip framing), `PreparedRouteSender`, transport managers (`ntcp2_manager.go`, `ssu2_manager.go`, `vtls_manager.go`, `vquic_manager.go` + VQUIC punch/PeerTest/NAT/migration files), `SharedPortMux`, and established-only vs. control-capable senders.

## L5: `controlplane/`

Policy, NetDB, tunnel building, reseed, NAT, and destination lifecycle:

- `controlplane/internal/netdb/`: Split Kademlia `b=4` `Table` with subnet diversity quotas and Java `RejectTrimmer`, daily UTC routing keys, SubDB-isolated `Database` (separating public, per-destination private, and local LeaseSets), local record builders including two-layer `EncryptedLeaseSet` DH/PSK encryption, iterative lookups, exploration, floodfill responder/flooder, `DeliveryStatus` confirmation, and atomic disk persistence.
- `controlplane/internal/tunnel/`: 218-byte ECIES `ShortTunnelBuild` (`Noise_N`) and legacy 528-byte `VariableTunnelBuild` builders, inbound fake-record tamper checks, peer profiling with SipHash-2-4 hop tiering and `/16`/family diversity, sticky outbound pools, `PairedPoolMaintainer` bootstrap ordering, and health probing.
- `controlplane/internal/reseed/`: SU3 parser, raw PKCS#1 v1.5 RSA-4096 SHA-512 verifier, 18 embedded signer certs (`certs/*.crt`), and eclipse-resistant two-phase ingestion.
- `controlplane/internal/nat/`: RFC 6886 NAT-PMP (`natpmp/`) and UPnP IGD SSDP/SOAP (`upnp/`).
- `controlplane/internal/router/`: Control-plane router state machine, synchronous lookup privacy tagging (`control_dispatch.go`), `StreamingTunnelSender` route coalescing and silent-lease rotation (`route_control.go`), reply ordering gates (`reply_control.go`), `TransportMux`, `DirectPunchCoordinator`, and `TransitSessionConnector`.
- `controlplane/internal/runtime/`: Top-level `Controller`, Veil origin self-calibration (`origin_calibration.go`), per-destination `destinationRuntime`, tainted-copy master promotion, adaptive NAT renewal, and OBEP `RouterInfo` seeding.

## L6 to L8: `client/`, `node/`, root facade, and `veil/`

- `client/internal/addressbook/`: Lock-free `atomic.Pointer` hostname resolver (`PrivateHosts`, `UserHosts`, `Hosts`, bootstrap hosts, ETag subscriptions) and atomic store.
- `client/internal/registration/`: `reg.i2p` `#!sig=` generator.
- `client/internal/frontend/`: Connection-limited listeners, Bearer-authenticated Control API (`127.0.0.1:7650`), HTTP/HTTPS-CONNECT eepsite and outproxy gateway (`127.0.0.1:4444`), and SOCKS5 proxy (`127.0.0.1:4447`).
- `client/internal/sam/`: SAM v3.3 server (`127.0.0.1:7656` TCP / `7655` UDP) supporting `STREAM`, `DATAGRAM`, `DATAGRAM2`, `DATAGRAM3`, `RAW`, `PRIMARY` subsessions, offline signatures, and byte budgets, plus the external SAM client adapter (`network.go`).
- `node/`: `Daemon` (`node/internal/runtime/node.go`, forward startup and reverse teardown) and `EmbeddedRouter` (`node/embedded.go`, managing multiple named network contexts in one process).
- Root package (`gosuda.org/ivnp`): `facade.go` (`Router`, `Destination`, identity constructors/exports, `WaitReady`, `Metrics`), `config.go` and `networks.go` (profiles, participation modes, peer policies, `I2PNetwork`/`IVNPNetwork`), `stream_facade.go` (`Dialer`, Happy Eyeballs/parallel/sequential dialing, `ConnInfo`, `mergedListener`), `packet.go`/`packet_io.go` (compile-time split `PacketConn` vs `UnauthPacketConn`), `addr.go`, and `errors.go`.
- `veil/veil.go`: Optional public sub-facade for Veil SNI catalog, class masks, slot bitsets, provider masks, and fallback helpers.

## L9: Binaries, tests, tools, and scripts

- `cmd/ivnpd/`: Daemon CLI, `-memory` mode, PID file, restart supervisor, `SIGHUP` log-level reload, and embedded SvelteKit WebUI (`webui_server.go`, `webui_api.go`, `webui_config*.go`, `webui/`).
- `cmd/ivnp-reseed/`: Standalone floodfill DHT crawler, TCP prober, Max-Min XOR selector, RSA-4096 SU3 packager, and HTTP server.
- `architecture/`: Automated layer DAG and import-rule tests.
- `tests/e2e/`: 24-to-55 node loopback `ivnp_net` full-feature mesh suite (`//go:build e2e`, `scripts/e2e.sh`).
- `tests/integration/`: Isolated `i2pd` container interop (`//go:build i2pdinterop`, `scripts/i2pd-local-interop.sh`) and live public I2P tests (`//go:build integration`).
- `sim_main_test.go`, `sim_harness_test.go`, `sim_dst_test.go`, `sim_nat_dst_test.go`: Deterministic multi-router simulation inside `testing/synctest` bubbles.
- `tools/`: `importformatter` (canonical single-block Go import formatter), `dstoverlay` (`GOROOT/src` `-overlay` generator for `synctest` replay), and `snidb-sync` (live TLS 1.3 and QUIC v1 auditor and append-only generator for `veil/sni_db_catalog.go`).
- `scripts/` and `.github/workflows/release.yml`: `e2e.sh`, `i2pd-local-interop.sh`, `repro-build.sh` (environment-scrubbed static builder), `extract-release-notes.sh`, and the GitHub Actions release pipeline with clean-room reproducibility verification and SLSA v1.0 Build Level 2 attestations.
