# Architecture and Design Invariants

IVNP splits the router into ten dependency layers (`L0` through `L9`) enforced in CI by `architecture/architecture_test.go`. If you try to import upward, bypass a subsystem root facade, or pull persistent state into the data plane, the build fails on the architecture test rather than relying on code review.

## Layer hierarchy

Every package maps to a number from 0 to 9 in `architecture/architecture_test.go`. A package at layer N can only import packages at layer N or lower.

| Layer | Packages | Role |
| --- | --- | --- |
| L9 | `cmd/ivnpd`, `cmd/ivnp-reseed`, `tests/e2e`, `tests/integration` | Binaries, reseed server, E2E and integration suites |
| L8 | `gosuda.org/ivnp` (root), `veil` | Public embedded Go API |
| L7 | `node` | Coordinated daemon startup/shutdown and multi-network `EmbeddedRouter` |
| L6 | `client` | SAM v3.3, HTTP/SOCKS5 proxies, control API, AddressBook |
| L5 | `controlplane` | Kademlia NetDB, floodfill, tunnel pool policy, STBM/VTBM building, SU3 reseed, NAT-PMP/UPnP |
| L4 | `dataplane` | NTCP2, SSU2, VTLS, VQUIC, 1024-byte tunnels, ECIES ratchet, streaming, datagrams |
| L3 | `interfaces/destination`, `interfaces/stream`, `state` | Shared domain interfaces, INI config parser, AES-256-GCM state store |
| L2 | `foundation`, `observability` | Identities, certificates, I2NP and NetDB wire codecs, metrics, health probes |
| L1 | `cryptography` | Constant-time Curve25519 math, Elligator2, X25519, ML-KEM, ElGamal, Streebog, secret wiping |
| L0 | `internal/*` | Stdlib-only utilities: wire cursors, slab pools, packet buffers, panic boundaries, IP/ASCII/bounds helpers, `simnet` |

Each subsystem (`cryptography`, `foundation`, `observability`, `state`, `dataplane`, `controlplane`, `client`, `node`) exposes one root facade package and hides everything else under `<subsystem>/internal/...`. `architecture/architecture_test.go` checks five rules on top of that layout:

- No cross-subsystem imports into another subsystem's `internal/` tree.
- No import aliases on canonical subsystem root paths (exported symbols carry subsystem prefixes like `dataplane.TunnelCircuitToken` so they don't collide).
- `dataplane` (L4) cannot import `state` (L3). Disk persistence and config parsing stay in `controlplane` and `node`.
- `"unsafe"` in non-test code is limited to Linux `recvmmsg`/`sendmmsg` vector I/O (`dataplane/internal/transport/ssu2/batch_linux_vector.go`) and Windows DACL handling (`state/internal/filesystem_store/secure_windows.go`), and kernel ABI structs in those files must embed `structs.HostLayout` first.
- `net.ParseIP` and direct `io.ReadAll` / `io/ioutil.ReadAll` calls are banned in production code in favor of `netip.ParseAddr` / `internal/netaddr` and `internal/bounds.ReadAll`.

## Why control plane and data plane are separated

The easiest way to stall an overlay router is letting a bulk forwarding worker block on a NetDB lookup or an unestablished TCP/UDP handshake. A burst of traffic to dead peers will fill the worker pool and starve ACKs and keepalives on healthy links.

IVNP avoids this structurally by keeping NetDB, peer discovery, `EncryptedLeaseSet` decryption, hop selection, and transport dialing in `controlplane` (L5), while `dataplane` (L4) executes only already-installed sessions, circuits, and route snapshots.

Transport sends split along the same line. Control operations (DHT lookups, tunnel builds, session setup) send through `controlplane/internal/router.TransportMux`, which resolves `RouterInfo` and dials missing sessions behind a 64-slot handshake cap. Bulk tunnel traffic and transit forwarding send through `dataplane/internal/router.EstablishedSender`, which only checks live authenticated sessions and drops the packet immediately if none exists.

## Circuit lifetimes and reference-counted draining

I2P tunnel IDs are 32-bit integers chosen per hop, which creates an ABA problem on teardown. If maintenance expires a tunnel and reuses its numeric ID while a worker goroutine is still halfway through AES-256-CBC on the old circuit, keying removal on raw `uint32` can wipe the wrong key schedule or corrupt in-flight packets.

`dataplane/internal/tunnel/circuits.go` hands back a 16-byte pointer-free `CircuitToken{gen, id, runtimeID}` whenever a circuit is installed:

1. Circuits live in 64 cache-line-padded shards (`tunnelID & 63`) backed by chunked hot/cold arenas, starting with `refs = 1` and a monotonic generation number.
2. Packet workers hold the shard `RLock` only long enough to look up the slot and increment `refs`, then release the lock before running AES-256-CBC or writing to the socket.
3. Policy teardown calls `RemoveCircuitToken(token)`, which deletes the table entry only if both `runtimeID` and `generation` match, marks the slot retired, and drops the table's ref.
4. Once the last in-flight packet finishes and `refs` hits zero, the runtime wipes all `LayerCipher` key schedules (`ReleaseSensitive`), frees any endpoint fragment reassembly slabs, and returns the slot to the shard free list.

Outbound destination routes (`PreparedRoute` in `dataplane/internal/router/prepared_routes.go`) follow the same refcounted drain when `InstallRoute` swaps in a fresh snapshot.

## Control ingress queueing and lookup privacy

Control messages (`DatabaseStore`, `DatabaseLookup`, `DatabaseSearchReply`, tunnel builds) need signature checks, gzip decompression, or X25519 work. Handing them off to `ControlQueue` (`dataplane/internal/router/control_queue.go`) keeps transport receive loops from stalling. The queue enforces both a global cap (256 items, 4 MiB) and a per-source cap (32 items, 512 KiB) isolated per direct authenticated peer, per local destination, for transit, and for exploratory traffic. Reservations stay held until the handler finishes (up to a 30s timeout), not just while queued.

Queueing control replies asynchronously introduces a privacy bug if you aren't careful. Suppose a local destination issues a `DatabaseLookup` for a remote service, the `DatabaseStore` reply sits in `ControlQueue` while the 3-second lookup attempt times out, and the worker only checks pending lookups after dequeueing. Seeing no active lookup, it would treat the reply as an unsolicited floodfill store and publish it publicly, letting third parties probe which destinations this router recently contacted.

`controlplane/internal/router/control_dispatch.go` prevents that at ingress before queueing:

- Router/exploratory unencrypted `DatabaseStore` messages are checked synchronously against pending lookup state at enqueue time. Client inbound tunnels drop unencrypted outer `DatabaseStore` and `DatabaseSearchReply` frames outright.
- Expected replies, replies unwrapped through an authenticated one-time ECIES reply key bound to `(owner, lookupKey)`, and sender-bound Garlic LeaseSet cloves are tagged private immediately. Client and exploratory tunnels also drop router-authority messages (`DatabaseLookup`, transit builds, `TunnelData`, `TunnelGateway`, router Noise-N garlic) so they can't poke at floodfill or transit state.
- Every destination owns an isolated private SubDB (capped at 256 entries and 1 MiB) tagged with a generation number captured at ingress, so queued replies can't survive a destination restart under the same identity.
- Floodfill responders and store flooders read only `publishedLeases`. Client lookups read `localLeases` (keeping unpublished and public `netId = 2` cross-destination entries isolated) and then the caller's own private SubDB, never falling through to `publishedLeases` or another destination's SubDB.

## Wire codecs, slab pools, and secret wiping

Binary codecs across `foundation`, `dataplane`, and `controlplane` use `wire.Cursor` and `wire.Writer` (`internal/wire/cursor.go`). `Cursor` returns subslices directly from caller-owned input with zero heap allocations, and `Writer` writes into a fixed-capacity caller slice (returning `ErrShortBuffer` rather than growing). NetDB parsers validate framing, bounds, and canonical option sorting before running any signature check, so cheap filters (`netId`, timestamps, duplicate versions) reject junk before paying for Ed25519, RedDSA, or RSA verification.

Hot packet buffers come from `internal/pool/slab.go` (`pool.Lease`) and `internal/packet/buffer.go` (`packet.Buffer`). `pool.Lease` maintains 10 I2P-aligned `sync.Pool` size classes from 256 B up to 64 KiB (matching 1028 B `TunnelData`, 1472 B SSU2/VQUIC datagrams, and 4097 B `RouterInfo` buffers), co-locating the header and byte array in a single allocation and pooling `*pool.Lease` pointers to avoid slice-header boxing. Calling `Lease.ReleaseSensitive()` wipes the full backing buffer before returning it to the pool. `packet.Buffer` wraps a `pool.Lease` with leading headroom so transport and tunnel layers can prepend headers (`Push`) and append payloads (`Append`) in place.

Stateful cryptographic objects implement `cryptography.Sensitive` (`ReleaseSensitive()`):

- `X25519PrivateKey` stores raw `[32]byte` scalar and public key arrays, runs stack-allocated 5x51-bit `field25519` scalar multiplication (`InitX25519PrivateKey` allocates zero bytes), and zeroes both arrays on release.
- `MLKEMPrivateKey` keeps the 64-byte FIPS-203 seed and cached decapsulation key until release, wiping intermediate shared secrets on `Decapsulate`.
- `ChaCha20Poly1305` zeroes its 32-byte key on release, and the stateless helpers wipe stack cipher state before returning.

## Panic containment

Every network-facing goroutine boundary wraps execution in `defer ingress.Recover(...)` (`internal/ingress/recover.go`), covering NTCP2/VTLS handshakes and frame loops, SSU2 and VQUIC UDP workers, SOCKS5/client stream relays, HTTP proxy/control/metrics/WebUI handlers, and SAM TCP/UDP workers. A panic turns into `ErrRecoveredPanic`, records the stack trace and increments `ReportRecoveredPanic`, and kills only that connection or packet handler instead of crashing the router.

## Encrypted disk state and tainted-copy startup

Persistent router identity and destination keys live in `state/internal/secure_store` and `state/internal/filesystem_store`.

`router.keys` (`0600`) holds the 32-byte master key and is cleared from memory right after each `Load` or `Save`. `router.state` begins with `"IVNP" || 0x02 || nonce[12]` followed by an AES-256-GCM ciphertext authenticated with `"IVNP\x02"` as AAD. The serialized bundle contains router Ed25519/X25519 keys, NTCP2 and SSU2 static keys, optional Veil VTLS/VQUIC static keys and ShortIDs (in the `"VEIL"` tail extension), and named destination keys and `EncryptedLeaseSet` policies. Both `Load` and `Save` validate keypair consistency, including a live ElGamal encrypt/decrypt round-trip for legacy destinations.

File writes go to a random `.ivnp-<hex>` temp file, `fsync`, atomic rename, and parent directory `fsync`. Unix enforces `O_NOFOLLOW | O_NONBLOCK`, owner UID, `Nlink == 1`, and `0600`/`0700` modes; Windows opens with `FILE_FLAG_OPEN_REPARSE_POINT`, rejects reparse points, alternate data streams, and hard links, and sets an owner-only protected DACL.

`Store.AcquireLock()` takes a non-blocking exclusive OS lock (`flock` / `LockFileEx`) on `.ivnp.lock`. If another process already owns the state directory and `TaintedCopy` is enabled, `controlplane.Controller` clones the state into a `0700` `ivnp-tainted-*` temporary directory with fresh ephemeral transport keys so the process can boot anyway, then polls `.ivnp.lock` every 15s and promotes itself to master in place if the lock becomes free.
