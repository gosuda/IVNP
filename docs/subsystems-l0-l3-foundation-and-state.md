# Subsystem Reference: Layers L0 to L3

Internal types, layouts, and contracts across L0 (`internal/*`), L1 (`cryptography`), L2 (`foundation`, `observability`), and L3 (`interfaces/*`, `state`).

## Layer L0: `internal/`

### `internal/wire` (`cursor.go`)

Binary parsing and serialization across the whole stack sit on two zero-allocation structs:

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

- `Cursor`: `ReadU8`, `ReadU16`, `ReadU32`, and `ReadU64` decode big-endian integers and return `(0, ErrShortBuffer)` without advancing `off` on truncation. `ReadBytes(n)` returns `ErrLargeField` for `n < 0`, `ErrShortBuffer` if `n` exceeds remaining bytes, and otherwise returns a subslice directly into `buf` with zero copies. Callers treat returned slices as immutable views.
- `Writer`: wraps a caller-owned fixed-capacity slice. `Reserve(n)` advances `off` and hands back an `n`-byte slice for in-place AEAD sealing or signing; `Put(src)` copies into `Reserve(len(src))`. It never calls `append`.

### `internal/pool` (`slab.go`) and `internal/packet` (`buffer.go`)

`pool.Lease` pools buffers across 10 I2P-aligned `sync.Pool` size classes (`leaseSlabs [10]sync.Pool`):

| Class | Capacity | Main users |
| --- | --- | --- |
| 1 | 256 B | Short Tunnel Build records (218 B), small control messages |
| 2 | 512 B | `Identity` (391 B), `LeaseSet2` headers |
| 3 | 1088 B | `TunnelData` (1028 B), `LeaseSet2` payloads |
| 4 | 1536 B | SSU2 and VQUIC UDP datagrams (1280-1472 B) |
| 5 | 2048 B | Garlic payloads, streaming segments |
| 6 | 4224 B | `RouterInfo` (<= 4097 B), public Streaming packets (<= 3072 B) |
| 7-10 | 8 KiB to 64 KiB | NTCP2 frames (<= 65535 B), multi-record builds, datagrams |

Putting a value `[]byte` into `sync.Pool` boxes a 24-byte slice header on the heap. `AcquireLease` avoids that by pooling `*Lease` pointers embedded inside single-allocation `slabN { lease Lease; data [N]byte }` structs (`ptrSpan = 8 B`). `AcquireLease(0)` returns a shared `&emptyLease` sentinel; requests above 64 KiB fall back to an unpooled allocation (`class == 0`) collected on `Release()`. `ReleaseSensitive()` zeroes the full backing capacity, and `ReleaseSensitiveBytes(used)` zeroes only the written prefix up to `used` when the caller tracked its high-water offset.

`packet.Buffer` wraps a `pool.Lease` with `start`, `reserved`, `end`, and `limit` offsets. `Acquire(reserved, payloadCapacity)` sets `start = end = reserved`. `Push(n)` backs `start` into leading headroom to prepend headers, `Append(n)` extends `end` for payload writes, and `Consume(n)` advances `start` during reads.

### Other L0 packages

- `internal/ingress/recover.go`: `Recover(errp, reporter, boundary, peer)` converts panics into `ErrRecoveredPanic`, records `debug.Stack()`, and invokes `ReportRecoveredPanic` inside a nested panic guard.
- `internal/parallelism/`: `CPUs()`, `Workers(work)`, and `CacheLineSize` / `CacheLinePad` (64 B on amd64/386/riscv64, 128 B on arm64/ppc64/s390x) without `"unsafe"`.
- `internal/relay/relay.go`: `BidirectionalContained` copies between two connections over pooled 64 KiB scratch arrays, bypassing `io.WriterTo`/`io.ReaderFrom` so stdlib buffers don't retain plaintext, wiping the scratch buffer on exit whenever `Read` ran, and propagating `CloseWrite()` on clean EOF.
- `internal/netaddr`, `internal/ascii`, `internal/bounds`: IP normalization and SSRF checks, strict ASCII case-folding/trimming (avoiding `U+212A`), and bounded `io.Reader` reads plus checked/saturating arithmetic.
- `internal/simnet/` (`//go:build dst || synctest`): virtual `Network`, `Host`, `UDPConn`, `TCPConn`, `TCPListener`, and NAT tables scheduled on a `(due, seq)` min-heap with per-link PCG PRNGs seeded from `SHA256(seed || from || to)`.

## Layer L1: `cryptography/`

| File | Key types / functions | Notes |
| --- | --- | --- |
| `sensitive.go` | `Sensitive`, `ErrSensitiveReleased` | `ReleaseSensitive()` contract across stateful key/cipher holders |
| `chacha.go` | `ChaCha20Poly1305`, `SealChaCha20Poly1305To`, `OpenChaCha20Poly1305To`, `XORChaCha20Stream`, `NewChaCha20Stream` | Zero-alloc AEAD into `dst[:0]`; stateless stack-bound AEAD and counter-1 ChaCha20 XOR wiping stack state on return |
| `x25519.go` | `X25519PrivateKey`, `InitX25519PrivateKey`, `GenerateX25519PrivateKey` | Value-stored `[32]byte` scalar + precomputed pubkey; zero-alloc `PublicKey` and `ECDH`; zeroes both arrays on release |
| `field25519.go` | `field25519`, `fieldInvSqrt`, `x25519ScalarMult`, `x25519ScalarBaseMult` | Constant-time unsaturated 5x51-bit limbs mod `2^255 - 19` and RFC 7748 Montgomery ladder |
| `elligator.go` | `EncodeElligator2`, `DecodeElligator2`, `GenerateElligator2X25519`, `GenerateElligator2X25519Raw` | Single-exponentiation constant-time codec (`fieldInvSqrt`); stack-only `GenerateElligator2X25519Raw` (`0 allocs/op`) wipes ineligible candidates immediately |
| `elgamal.go` | `ElGamalPublicKey`, `ElGamalPrivateKey`, `EncryptElGamal`, `DecryptElGamal` | MODP Group 14 (222 B -> 514 B); `DecryptElGamal` runs zero-alloc constant-time `filippo.io/bigmod` into stack buffers |
| `mlkem.go` | `MLKEMPublicKey`, `MLKEMPrivateKey`, `GenerateMLKEM`, `Encapsulate` | FIPS-203 ML-KEM-768 (type 6) and ML-KEM-1024 (type 7); caches validated encaps/decaps handles alongside 64 B seed, cleared on release |
| `streebog.go`, `curve.go` | `Sum256`, `Sum512`, `Verify256`, `Verify512` | Standalone GOST R 34.11-2012 and GOST R 34.10-2012 primitives (not dispatched by `foundation`) |

## Layer L2: `foundation/` and `observability/`

`foundation` re-exports three internal packages through `foundation/identity.go` and `foundation/network_wire.go`:

- `foundation/internal/identity`: `Identity` (zero-copy raw view + `Certificate`), canonical `Mapping` / `MappingIterator` / `LookupCanonical`, `LocalDestination` (`sync.RWMutex`-guarded Ed25519, Red25519, ECDSA P-384, X25519, ElGamal, and `OfflineSignature` keys, capability mask `0x07`, typed `SigningPublicKey()`), and zero-alloc `DecodeI2PBase64To` / `B32`.
- `foundation/internal/i2np`: 16-byte standard (`Parse`, `ParseWire`, `ParseUnchecked`), 9-byte transport (`ParseTransport`), and 5-byte legacy headers plus typed NetDB, tunnel, garlic, and delivery message structs.
- `foundation/internal/netdb`: zero-copy `RouterInfo`, `RouterAddress`, `LeaseSet`, `LeaseSet2`, `EncryptedLeaseSet`, and `MetaLeaseSet` parsers separated from `Verify()`, plus deterministic level-6 gzip `CompressRouterInfo` / `CompressRouterInfoTo` (`ModTime = Unix(0,0)`, `OS = 255`).

`observability.Registry` (`observability/internal/registry/registry.go`) stores all metrics as cache-line-padded `atomic.Uint64` fields across 15 domain structs (lifecycle, reseed, transport, NetDB, tunnel, admission, proxy, control, bootstrap, publication, SAM, garlic, SSU2, streaming, and route). `processSample` sits at offset 0 (`ptrSpan = 8 B`) and refreshes via STW-free `runtime/metrics.Read` on a 250ms cache window (`TransportBytes()` skips process sampling). Every method on `*Registry` is nil-receiver safe so tests can pass a `nil` registry cleanly. `http.go` writes Prometheus text `0.0.4` using static prefixes and pooled 28 KiB buffers (`strconv.AppendUint`, zero reflection).

## Layer L3: `interfaces/` and `state/`

### Domain interfaces (`interfaces/destination`, `interfaces/stream`)

- `interfaces/destination/destination_interface.go` defines `DestinationEndpoint` (identity, `DialI2P`, `ListenI2P`, `SendMessage`, `MarshalDatagramV1To`, `Subscribe`, `Close`) alongside capability extensions (`ModernDatagramEndpoint`, `DatagramPayloadEndpoint`, `StreamDestinationEndpoint`, `BoundedDestinationEndpoint`, `ReadyDestinationEndpoint`, `PreparingDestinationEndpoint`, and `ConnectionState` for post-migration metadata) plus roaming types (`PathCandidateSnapshot`, opaque `RouteDecision`, `RoutePolicy`, `MigrationDomainConfig`).
- `interfaces/stream/stream_interface.go` defines `StreamNetwork`, `Dialer`, `ListenerConfig`, and shared stream sentinel errors used by client bridges and the root facade.

### Configuration and encrypted state (`state/internal/*`)

`state/internal/configuration` parses INI files up to 1 MiB / 4096 entries (`#` and `;` comments outside quotes, no duplicate `(section, key)` pairs). `DefaultOperatingForProfile` applies profile baselines (`public`, `dedicated`, `direct`, `client`) before INI overrides across `[netdb]`, `[tunnel]`, and `[reseed]` (including `bootstrap_router_info_files` up to 64 files and `netid=<network.id>` URL checks). `LoadOperating` enforces loopback-only binding on `http_proxy`, `socks5`, and `sam` (including `udp_host`), requires a 16-4096 byte `bearer_token` on `control` and non-loopback `metrics`, requires `0600` whenever any `bearer_token` is present, and on Unix rejects group/world-writable (`mode & 0o022`) `ivnp.conf` and `[reseed] trusted_cert_files`.

`state/internal/secure_store/state.go` encrypts `router.state` with AES-256-GCM using the 32-byte key in `router.keys` and the 5-byte header `"IVNP\x02"` as AAD (`"IVNP"[4] || 0x02[1] || nonce[12] || ciphertext + tag[16]`). The plaintext bundle contains seven sections in order:

1. Router keys: `identityLen[2] || routerIdentity || ed25519Priv[64] || x25519Priv[32]`
2. Transport static keys: `ntcp2Priv[32] || ntcp2IV[16] || ssu2Priv[32] || ssu2IntroKey[32]`
3. Legacy named destinations (sorted): `count[2] || (nameLen[1] || name || b64Len[2] || b64 || ed25519Priv[64] || elgamalPriv[256])*`
4. Optional extension 1 (ELS2 policies): `count[2] || (nameLen[1] || name || secretLen[2] || secret || mode[1] || clientCount[2] || keys[32*K])*`
5. Optional extension 2 (modern `LocalDestination` private material): `count[2] || (nameLen[1] || name || privLen[2] || privBytes)*`
6. Optional extension 3 (remote ELS2 access policies): `count[2] || (nameLen[1] || name || count[2] || (identLen[2] || ident || secret || kind[1] || dh/psk)*)*`
7. Optional extension 4 (Veil static keys and ShortIDs, 84 bytes): `"VEIL"[4] || vtlsPriv[32] || vtlsShortID[8] || vquicPriv[32] || vquicShortID[8]`
