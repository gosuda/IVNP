# Subsystem Code Reference: Layers L0 to L3 (Utilities, Crypto, Foundation & State)

This document provides a code-level structural reference for Layers **L0** (`internal/*`), **L1** (`cryptography`), **L2** (`foundation`, `observability`), and **L3** (`interfaces/*`, `state`). It details the concrete Go structs, method signatures, memory layouts, and concurrency invariants implemented in each package.

---

## 1. Layer L0: Internal Utilities (`internal/`)

### 1.1 `internal/wire` (`cursor.go`)

`wire` provides the zero-allocation binary reading and writing primitives used by every wire parser in IVNP.

```go
type Cursor struct {
	buf []byte
	off int
}

type Writer struct {
	buf []byte
	off int
}
```

- **Reader Contract (`Cursor`)**:
  - `NewCursor(buf []byte) Cursor` initializes `off = 0`.
  - `ReadU8()`, `ReadU16()`, `ReadU32()`, and `ReadU64()` decode big-endian integers via `binary.BigEndian` and advance `off`. If `len(buf) - off` is smaller than the integer width, they return `(0, ErrShortBuffer)` without advancing `off`.
  - `ReadBytes(n int) ([]byte, error)` returns `(nil, ErrLargeField)` if `n < 0` and `(nil, ErrShortBuffer)` if `n > len(buf) - off`. Otherwise it advances `off += n` and returns the subslice `c.buf[start:c.off]`. Callers treat the returned slice as an immutable view into `buf` unless they explicitly copy it.
- **Writer Contract (`Writer`)**:
  - `NewWriter(dst []byte) Writer` wraps a pre-sized destination slice `dst`.
  - `Reserve(n int) ([]byte, error)` validates `0 <= n <= len(w.buf) - w.off`, advances `w.off += n`, and returns `w.buf[start:w.off]` for in-place serialization (for example, AEAD sealing or cryptographic signing directly into the output buffer).
  - `Put(src []byte)` calls `Reserve(len(src))` and copies `src`.

### 1.2 `internal/pool` (`slab.go`)

`pool` eliminates heap allocations on hot packet and decompression paths using 10 I2P-aligned slab classes:

| Class Index (`1..10`) | Slab Capacity | Typical Protocol Consumers |
| :--- | :--- | :--- |
| `1` | `256 B` | Short Tunnel Build records (`218 B`), small I2NP control messages |
| `2` | `512 B` | `Identity` (`391 B`), `LeaseSet2` headers |
| `3` | `1,088 B` | `TunnelData` (`1,028 B`), `LeaseSet2` payloads |
| `4` | `1,536 B` | SSU2 and VQUIC UDP datagrams (`1,280..1,472 B`) |
| `5` | `2,048 B` | Multi-block garlic payloads, streaming segments |
| `6` | `4,224 B` | `RouterInfo` (`<= 4,097 B`), I2P Streaming packets (`<= 3,072 B`) |
| `7`..`10` | `8 KiB`..`64 KiB` | NTCP2 frames (`<= 65,535 B`), multi-record tunnel builds, datagrams |

- **Co-Located Single-Allocation `Lease` (`leaseSlabs [10]sync.Pool`)**:
  - Putting a value-type `[]byte` into `sync.Pool` allocates a 24-byte slice header on the heap to satisfy the `any` interface conversion. `pool.AcquireLease(n)` pools `*Lease` pointers embedded inside single-allocation `slabN { lease Lease; data [N]byte }` structs (`ptrSpan = 8 B`, co-locating the header and backing array).
  - `AcquireLease(0)` returns a shared immutable `&emptyLease` sentinel without allocating.
  - For requests with `n > 65536`, `AcquireLease` returns an unpooled `&Lease{buf: make([]byte, n)}` (`class == 0`) that is garbage-collected after `Release()`.
  - `Lease.ReleaseSensitive()` calls `clear(l.buf[:cap(l.buf)])` before returning `l` to `leaseSlabs[l.class-1]`, and `Lease.ReleaseSensitiveBytes(used int)` clears the dirty prefix `l.buf[:min(used, cap(l.buf))]` when the caller tracked its exact high-water write offset.

### 1.3 `internal/packet` (`buffer.go`)

`packet.Buffer` wraps a `pool.Lease` with explicit head and tail cursors so protocol layers can prepend headers without shifting payload bytes:

```
Slab Backing Array: b.buf[0 : b.limit]
┌───────────────────────────┬───────────────────────────┬───────────────────────────┐
│ Unused Headroom           │ Prepended Header          │ Appended Payload          │
│ b.buf[0 : b.start]        │ b.buf[b.start : b.reserved│ b.buf[b.reserved : b.end] │
└───────────────────────────┴───────────────────────────┴───────────────────────────┘
                            ▲                           ▲                           ▲
                         b.start                   b.reserved                     b.end
```

- `Acquire(reserved, payloadCapacity int) (*Buffer, bool)` initializes `b.start = reserved` and `b.end = reserved`.
- `Push(n int)` decrements `b.start -= n` into the reserved prefix and returns `b.buf[b.start : b.start+n]`.
- `Append(n int)` increments `b.end += n` into the payload region and returns `b.buf[oldEnd : b.end]`.
- `Consume(n int)` advances `b.start += n` toward `b.end` for sequential reading.

### 1.4 `internal/ingress`, `internal/parallelism`, `internal/relay`, `internal/simnet`

- **`internal/ingress/recover.go`**: `Recover(errp *error, reporter Reporter, boundary Boundary, peer net.Addr)` catches panics inside `defer`, formats `ErrRecoveredPanic`, captures `debug.Stack()`, and invokes `reporter.ReportRecoveredPanic(Panic{...})` inside a secondary panic guard.
- **`internal/parallelism/`**: `CPUs()` returns `max(runtime.GOMAXPROCS(0), 1)`; `Workers(work)` returns `min(CPUs(), work)` for `work > 0`; `CacheLineSize` (`64` on amd64/386/riscv64, `128` on arm64/ppc64/s390x) and `CacheLinePad` pad sharded locks and hot atomic counters without `"unsafe"`.
- **`internal/relay/relay.go`**: `BidirectionalContained` spawns two goroutines copying `leftReader -> right` and `right -> left` strictly through pooled `64 KiB` (`[65536]byte`) arrays (never delegating to `io.WriterTo`/`io.ReaderFrom` so stdlib unpooled buffers cannot retain plaintext), wiping the full `scratch[:]` buffer whenever `Read` was invoked and propagating half-close via `CloseWrite()` when one direction hits `io.EOF`.
- **`internal/simnet/` (`//go:build dst || synctest`)**: Implements `Network`, `Host`, `UDPConn`, `TCPConn`, and `TCPListener` over a deterministic min-heap event queue (`eventHeap` ordered by `(due, seq)`). Each directed link `(from, to)` owns a private PCG PRNG seeded with `SHA256(seed || from.As16() || to.As16())`.

---

## 2. Layer L1: Cryptography (`cryptography/`)

All L1 files reside directly in `cryptography/`:

| File | Primary Types & Functions | Key Implementation Details |
| :--- | :--- | :--- |
| `sensitive.go` | `Sensitive`, `ErrSensitiveReleased` | Common interface (`ReleaseSensitive()`) implemented by all stateful key/cipher structs |
| `chacha.go` | `ChaCha20Poly1305`, `SealChaCha20Poly1305To`, `OpenChaCha20Poly1305To`, `XORChaCha20Stream`, `NewChaCha20Stream` | Zero-allocation AEAD sealing/opening into `dst[:0]` and stack-confined ChaCha20 XOR (`XORChaCha20Stream`); stateless RFC 8439 Poly1305 authenticator with stack cipher/MAC wiping |
| `x25519.go` | `X25519PrivateKey`, `InitX25519PrivateKey`, `GenerateX25519PrivateKey` | Stores `[32]byte` `scalar` and precomputed `[32]byte` `public`; supports caller-stack `InitX25519PrivateKey` and executes zero-allocation `PublicKey` and `ECDH` via `x25519ScalarBaseMult` / `x25519ScalarMult`, zeroing both arrays on `ReleaseSensitive()` |
| `field25519.go` | `field25519` (unsaturated 5x51-bit limbs), `fieldInvSqrt`, `x25519ScalarMult`, `x25519ScalarBaseMult` | Constant-time radix-$2^{51}$ $\mathbb{F}_{2^{255}-19}$ arithmetic with carry-free `add`/`sub`, parallel carry reduction in `feMul`/`feSquare`/`feMulA24`, and RFC 7748 Montgomery ladder |
| `elligator.go` | `EncodeElligator2`, `DecodeElligator2`, `GenerateElligator2X25519`, `GenerateElligator2X25519Raw` | Single-exponentiation constant-time encode/decode (`fieldInvSqrt`) and stack-only `GenerateElligator2X25519Raw` (`0 allocs/op`) wiping ineligible candidate scalars immediately |
| `elgamal.go` | `ElGamalPublicKey`, `ElGamalPrivateKey`, `EncryptElGamal`, `DecryptElGamal` | 2048-bit MODP Group 14; 222B plaintext -> 514B ciphertext (`0x00 \|\| a[256] \|\| 0x00 \|\| b[256]`); `DecryptElGamal` runs zero-allocation constant-time `filippo.io/bigmod` exponentiation into stack buffers |
| `mlkem.go` | `MLKEMPublicKey`, `MLKEMPrivateKey`, `GenerateMLKEM`, `Encapsulate` | FIPS-203 ML-KEM-768 (type 6) and ML-KEM-1024 (type 7); caches validated encapsulation handles on `MLKEMPublicKey` and decapsulation handles alongside the 64-byte seed on `MLKEMPrivateKey` (cleared on `ReleaseSensitive()`) |
| `streebog.go`, `curve.go` | `Sum256`, `Sum512`, `Verify256`, `Verify512` | Table-driven GOST R 34.11-2012 hash and GOST R 34.10-2012 Weierstrass curve verification |

---

## 3. Layer L2: Foundation & Observability (`foundation/`, `observability/`)

### 3.1 `foundation` Facade & Internal Packages

`foundation` re-exports three internal packages through `foundation/identity.go` and `foundation/network_wire.go`:

1. **`foundation/internal/identity`**:
   - `Identity` (`types.go`): Zero-copy view (`raw []byte`, `cert Certificate`) over a 384+ byte `KeysAndCert` structure.
   - `Mapping`, `MappingIterator`, `ParseCanonicalMapping` (`types.go`): Zero-copy single-pass parser enforcing strict ascending byte order of keys and early-exit `LookupCanonical(key)` lookup.
   - `LocalDestination` (`address_generator.go`): Thread-safe (`sync.RWMutex`) key container supporting Ed25519, Red25519, ECDSA P-384 (`SigningECDSASHA384P384`, 96-byte public key and 96-byte signature with 0-byte `KeyCert` overflow), X25519, ElGamal, and `OfflineSignature` transient signing keys, advertising capability bitmask `0x07` (`CryptoMLKEM1024X25519`, `CryptoMLKEM768X25519`, `CryptoX25519`), and exposing typed public keys via `SigningPublicKey()` (`signature.go` provides `ParseSigningPublicKey()` with curve validation for Ed25519/Red25519 and ECDSA P-256/P-384/P-521). Package-level I2P Base64 (`DecodeI2PBase64To`) and lowercase Base32 (`B32`) encodings avoid per-call encoding allocation.
2. **`foundation/internal/i2np`**:
   - `Header` and `Message` (`i2np.go`): Parsers and serializers for 16-byte standard headers (`Parse`, `ParseWire`, `ParseUnchecked`), 9-byte transport headers (`ParseTransport`), and typed message structs (`DatabaseStore`, `DatabaseLookup`, `DatabaseSearchReply`, `DeliveryStatus`, `TunnelData`, `TunnelGateway`, `VariableTunnelBuild`, `ShortTunnelBuild`).
3. **`foundation/internal/netdb`**:
   - `RouterInfo`, `RouterAddress` (`structures.go`): Zero-copy parsers (`ParseRouterInfo`) separated from `Verify()`, with trusted iteration over pre-validated address blocks.
   - `LeaseSet`, `LeaseSet2`, `EncryptedLeaseSet`, `MetaLeaseSet` (`structures.go`, `extended.go`): Zero-copy parsers and prefixed signature verifiers (`0x03`, `0x05`, `0x07`).
   - `CompressRouterInfo` & `CompressRouterInfoTo` (`store.go`): Deterministic `gzip.DefaultCompression` (level 6, O(1) `deflateFast` reset) serializer using pooled writers (`ModTime = Unix(0,0)`, `OS = 255`).

### 3.2 `observability` (`observability/internal/registry`)

`observability.Registry` (`registry.go`) stores all telemetry counters and gauges as cache-line-isolated lock-free `atomic.Uint64` fields (`parallelism.CacheLinePad` separating hot RX, TX, SSU2, garlic, tunnel, and streaming domains) organized into 15 domain structs (`Lifecycle`, `Reseed`, `Transport`, `NetDB`, `Tunnel`, `Admission`, `Proxy`, `Control`, `Bootstrap`, `Publication`, `SAM`, `Garlic`, `SSU2`, `Streaming`, `Route`). `processSample` sits at offset 0 (`ptrSpan = 8 B`) and refreshes via STW-free `runtime/metrics.Read` (`250ms` cache window), while `TransportBytes()` exposes RX/TX byte totals without sampling process memory. `Tunnel` tracks probe attempts, successes, failures, participating forwarded/dropped counters, and microsecond EWMA probe RTT; `Streaming` tracks packets sent, retransmissions, and microsecond EWMA RTT; `Route` tracks total migrations, failovers, and upgrades (each accounted once on the target network's registry).

- **Nil-Receiver Safety**: Every metric accessor on `*Registry` checks `if r == nil` and returns zero values, allowing subsystems in unit tests to record metrics with a `nil` registry without branching or panicking.
- **Zero-Reflection Exposition (`http.go`)**: `NewHandler` writes Prometheus text format `0.0.4` using precomputed static metric prefixes and pooled `28 KiB` byte slices (`strconv.AppendUint`).

---

## 4. Layer L3: Domain Interfaces & State (`interfaces/`, `state/`)

### 4.1 `interfaces/destination` & `interfaces/stream`

`interfaces/destination/destination_interface.go` defines the capability-segregated endpoint hierarchy and roaming value types used between `dataplane`, `controlplane`, `client`, `node`, and root `ivnp`:

- **Base Interface**: `DestinationEndpoint` (`Hash`, `B32`, `Destination`, `DialI2P`, `ListenI2P`, `SendMessage`, `MarshalDatagramV1To`, `Subscribe`, `Close`).
- **Extension Interfaces**:
  - `ModernDatagramEndpoint`: `MarshalDatagramV2To`, `MarshalDatagramV3To`.
  - `DatagramPayloadEndpoint`: `DatagramMaxPayload(protocol uint8) (int, error)`.
  - `StreamDestinationEndpoint`: `DialStream(ctx, address, localPort)`, `ListenStream(ctx, address)`.
  - `BoundedDestinationEndpoint`: `SubscribeBounded(route, maxPackets, maxBytes, budget)`.
  - `ReadyDestinationEndpoint`: `WaitReady(ctx)`.
  - `PreparingDestinationEndpoint`: `PrepareDestination(ctx, target Hash)`.
  - `ConnectionState`: `ConnectionState() (network string, path ConnectionPath, migrations uint64)` reporting live post-migration connection metadata.
- **Route Policy & Roaming Value Types**: `PathCandidateSnapshot` (per-network RTT EWMA, packet loss rate, active/backup tunnel counts, route readiness, cooldown/suppression flags), opaque `RouteDecision` (`KeepCurrentRoute()`, `MigrateTo(idx)`), `RoutePolicy` / `RoutePolicyFunc`, `MigrationDomainConfig`, and `DestinationSpec.RoutePolicy`.

### 4.2 `state` Subsystem (`state/internal/*`)

#### INI Configuration Parser (`state/internal/configuration/config.go`, `operating.go`)
- `Parse(text)` enforces `maxConfigBytes = 1 MiB` and `maxConfigEntries = 4096`, strips `#` and `;` comments outside double-quoted strings, and rejects duplicate `(section, key)` pairs.
- `DefaultOperatingForProfile(profile)` and `[network] profile` (`public`, `dedicated`, `direct`, `client`) initialize baseline topology defaults before applying explicit INI key overrides across `[netdb]` (`bucket_subnet_quota`, `min_routers`, `router_info_floodfill_k`, `lease_set_floodfill_k`, `exploration_bootstrap_delay`, `exploration_steady_delay`, `bootstrap_router_info_files` up to `64` files), `[tunnel]` (`ip_restriction`, `hops`, `outbound_zero_hop`, `allow_zero_hop`, `probe_timeout`, `probe_failure_threshold`), and `[reseed]` (`trusted_cert_files`, `bucket_subnet_quota`, `bucket_admit_limit`, `verify_anchor_count`, and `netid=<network.id>` URL query validation).
- `ParseOperating` and `LoadOperating` enforce loopback-only binding and reject `bearer_token` on `http_proxy`, `socks5`, and `sam` (including `sam` `udp_host`), require a `16..4096` byte `bearer_token` on `control` and any non-loopback `metrics` listener, and require `0600` file permissions whenever any `bearer_token` is present in `ivnp.conf`. On Unix-like systems, `LoadOperating` also rejects a configuration file whose mode grants group or other write access (`mode & 0o022`), and the control-plane runtime applies the same check to every `[reseed] trusted_cert_files` entry before reading it. Windows keeps its existing DACL ownership checks.

#### Encrypted State Bundle Wire Format (`state/internal/secure_store/state.go`)

`router.state` encrypts the serialized `Bundle` with **AES-256-GCM** using the 32-byte key from `router.keys` and the 5-byte header `"IVNP\x02"` as Additional Authenticated Data (AAD):

```
Outer File (router.state):
┌───────────────────┬───────────────┬───────────────────────────┬──────────────────────────────────────┐
│ Magic "IVNP" (4B) │ Version 0x02  │ GCM Nonce (12B)           │ AES-256-GCM Ciphertext + 16B Tag     │
└───────────────────┴───────────────┴───────────────────────────┴──────────────────────────────────────┘
◄─────────── AAD (5B) ─────────────►

Inner Plaintext Bundle Layout:
1. Router Keys:
   identityLen[2, BE] || routerIdentity[N] || ed25519Private[64] || x25519Private[32]
2. Transport Static Keys:
   ntcp2StaticPriv[32] || ntcp2StaticIV[16] || ssu2StaticPriv[32] || ssu2IntroKey[32]
3. Legacy Named Destinations (Sorted by Name):
   count[2, BE] || (nameLen[1] || name || b64Len[2, BE] || b64 || ed25519Priv[64] || elgamalPriv[256])*
4. Optional Extension 1 - EncryptedLeaseSet Policies:
   count[2, BE] || (nameLen[1] || name || secretLen[2] || secret || mode[1] || clientCount[2] || keys[32*K])*
5. Optional Extension 2 - Modern LocalDestination Private Material:
   count[2, BE] || (nameLen[1] || name || privLen[2, BE] || localDestinationPrivateBytes[privLen])*
6. Optional Extension 3 - Remote EncryptedLeaseSet Access Policies:
   count[2, BE] || (nameLen[1] || name || count[2] || (identLen[2] || ident || secret || kind[1] || dh/psk)*)*
7. Optional Extension 4 - Veil Transport Static Keys & Short IDs (84 bytes):
   "VEIL"[4] || vtlsStaticPriv[32] || vtlsShortID[8] || vquicStaticPriv[32] || vquicShortID[8]
```
