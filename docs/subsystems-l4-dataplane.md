# Subsystem Code Reference: Layer L4 (`dataplane`)

This document provides a code-level walkthrough of Layer **L4 (`dataplane`)**, tracing its public gateway (`dataplane/dataplane_subsystem.go`), central data-plane coordinator (`dataplane/internal/router`), transport managers (`NTCP2Manager`, `SSU2Manager`, `VTLSManager`, `VQUICManager`), sharded circuit runtime (`dataplane/internal/tunnel`), sharded ECIES ratchet manager (`dataplane/internal/garlic`), and tunnel-backed streaming engine (`dataplane/internal/streaming/tunnel`).

---

## 1. Data-Plane Coordinator (`dataplane/internal/router`)

### 1.1 `DataPlane` & `Service` Composition (`data_plane.go`, `router.go`)

`DataPlane` (`dataplane/internal/router/data_plane.go`) wires the core execution components of L4 together without any dependency on L5 (`controlplane`):

```
DataPlane
 ├── service: *Service                   (I2NP expiration check + sharded 8-way set-associative replay caches)
 ├── tunnels: *tunnel.Runtime            (64-shard circuit table + AES-256-CBC layer execution)
 ├── destinations: *DestinationManager   (Local DestinationSession registry + route tables)
 ├── replyKeys: *garlic.ReplyKeyRegistry (4096-entry single-use 8B tag store for lookup/build replies)
 ├── garlic: *GarlicReceiver             (Dispatches ReplyKey, Router Noise-N, and Destination ECIES)
 └── streaming: *streamingtunnel.TunnelNetwork (I2P Streaming TCBs over destination tunnels)
```

### 1.2 I2NP Ingress & Set-Associative Replay Cache (`router.go`)

When an I2NP message arrives from NTCP2, SSU2, VTLS, VQUIC, a tunnel endpoint, or a decrypted garlic clove, `Service.HandleFrom(ctx, msg, src)` executes three steps:

1. **Clock Skew Validation**: Rejects messages whose `Header.Expiration` falls outside `[now - 60s, now + 180s]` (`pastSkew = 60s`, `futureSkew = 180s`).
2. **Isolated Control & Bulk Sharded Set-Associative Replay Caches (`replayFilter`)**:
   - Partitioned across cache-line-padded mutex-guarded shards (`replayShard`) sized to a power of two via `nextPowerOfTwo(max(parallelism.Workers(totalSets), 1))` (capped at `totalSets`), with separate `replay` (control) and `bulkReplay` (`I2NPTunnelData`, `I2NPTunnelGateway`, `I2NPGarlic`) tables so sustained bulk traffic never evicts control-plane replay entries.
   - Each 8-way set (`replaySetWays = 8`) holds 8 epoch-tagged 48-bit fingerprints (`replayTagBits = 48`) in a 64-byte cache line ($P_{\text{FP}} \le 8/2^{48} \approx 2.8 \times 10^{-14}$), eliminating Bloom-filter false-positive saturation at any throughput. Public I2P defaults to `65,536` entries per cache (`replayDefaultControlEntries`, `replayDefaultBulkEntries`, `512 KiB` each); dedicated profiles configure `131,072` control (`1 MiB`) and `262,144` bulk (`2 MiB`) entries.
   - `TunnelData` entries key directly on `(TunnelID, 16-byte IV, MessageID, Expiration)` without hashing the encrypted 1008-byte payload; `ExistingSession` garlic destination `I2NPData` cloves bypass redundant global I2NP replay checks (`dispatchAuthenticatedDestinationClove`) because single-use ECIES `SessionTag` consumption already enforces exact replay defense.
3. **Sink Dispatch with Provenance (`InboundSource`)**:
   - Preserves `InboundSource{Peer: foundation.Hash, Authenticated: bool, FromGarlic: bool}` and `DatabaseLookupSource` across delivery to `Sinks.Database`, `Sinks.Garlic`, `Sinks.TunnelBuild`, `Sinks.TunnelData`, and `Sinks.DeliveryStatus`.

### 1.3 `GarlicReceiver` Dispatch Pipeline (`data_plane.go`)

When `Service` routes an `I2NPGarlic` (type 11) message to `GarlicReceiver.HandleFrom`, decryption proceeds in strict priority order:

```
Inbound I2NPGarlic Payload
       │
       ├─ 1. First 8 bytes in ReplyKeyRegistry?
       │     └──► OpenOneTimeReplyExistingSession (Lookup / TunnelBuild replies)
       │
       ├─ 2. Router-Targeted Garlic?
       │     └──► garlicecies.OpenRouterMessage (Noise_N_25519_ChaChaPoly_SHA256)
       │
       └─ 3. Destination-Targeted Garlic (DestinationSession.Receive):
             ├─ a) Matches 8B tag in RatchetManager? -> Open ExistingSession
             ├─ b) Valid Elligator2 NewSessionCandidate?
             │     ├─ Extract bundled DatabaseStore(LeaseSet2) from cloves
             │     ├─ Verify leaseSetMatchesRatchetStatic(LS2, candidate.StaticPublic)
             │     ├─ ReserveInboundReply (holds follow-up app traffic until NSR sends)
             │     └─ CommitNew(candidate) (or RetainNew if LS2 arrives separately)
             ├─ c) Legacy ElGamal/AES fallback (ReceiveNew / DecryptExisting)
             └─ d) Confine every clove to the receiving Destination
                   ├─ DESTINATION(to = self) and Local Data ──► Destination sink
                   ├─ Local DatabaseStore(LeaseSet, reply token 0) ──► control, PrivateStore
                   ├─ Local DeliveryStatus ──► dropped
                   └─ ROUTER, TUNNEL, DESTINATION(other), other Local ──► rejected
```

Garlic decrypted with a hosted Destination's keys can be produced by any peer that knows the Destination's public encryption key, so it never acts with router authority (`destinationCloveDelivery` in `router.go`). It cannot forward to routers or tunnels, reach another local Destination, or enter the router `Garlic`, `TunnelData`, `TunnelGateway`, or control sinks. The one exception is the sender's bundled LeaseSet, which control stores as an unpublished entry: it serves the reply route but is never returned in lookup replies, flooded, or acknowledged. Router-key garlic keeps full router dispatch.

---

## 2. Destination Sessions & Prepared Route Execution (`dataplane/internal/router`)

### 2.1 `DestinationSession` & `PreparedRouteSender` (`destination.go`, `prepared_routes.go`, `prepared_sender.go`)

Each active local destination in L4 is represented by a `DestinationSession`:

- **Cryptographic State**: Holds the destination's `foundation.LocalDestination`, its sharded `*garlic.RatchetManager` (configured with ML-KEM-768 and ML-KEM-1024 private keys when post-quantum hybrid capabilities are enabled), and legacy ElGamal `SessionManager`/`TagStore`.
- **Installed Circuits**: Tracks the set of owned inbound and outbound `tunnel.CircuitToken` installations.
- **`PreparedRouteSender`**: Stores reference-counted `PreparedRoute` snapshots (`preparedRouteEntry`) installed by L5 (`InstallRoute`, `InstallRouteWithReceipt`, or `InstallConfirmedRoute`):

```go
type PreparedRoute struct {
	Owner          foundation.Hash
	Remote         foundation.Hash
	Generation     uint64
	KeyType        foundation.CryptoKeyType
	KeyData        []byte
	LegacyKey      cryptography.ElGamalPublicKey
	Legacy         bool
	Gateway        foundation.Hash
	TunnelID       uint32
	Circuit        dataplanetunnel.CircuitToken
	Expires        uint64
	PathExpires    uint64
	LocalLeaseSet  []byte
	LocalLeaseSet2 bool
	Direct         bool
}
```

When an application sends a streaming packet or datagram to a remote destination hash, `PreparedRouteSender` (`SendTunnel` / `SendTunnelWithReceipt` / `SendRatchetReply`) first awaits any peer-specific L4 `RatchetReplyBarrier` (released immediately on `ReleaseSensitive()` so teardown never deadlocks), acquires `routesMu.RLock()` via `acquireRoute`, updates `route.used.Store(s.routeClock.Add(1))`, increments `route.active` and `route.activeCount` (`entry.acquire()`), releases `routesMu.RUnlock()`, encrypts the I2CP-gzipped `I2NPData` message via `RatchetManager.EncryptWithNewSessionPrefix` (atomically prepending a `DatabaseStore(LeaseSet2)` clove under the ratchet shard lock only when opening a `NewSession`, or bundling in-payload whenever the local `LeaseSet2` generation advanced, using packed atomic `flightState` and disjoint ChaCha20-Poly1305 sealing on established sessions), and injects the resulting `I2NPGarlic` block directly into `tunnels.SendBlockPrepared(ctx, route.Circuit, block)`. `SendTunnelWithReceipt` returns the active `PreparedRouteReceipt` from the same route lookup without a second lock acquisition. `InstallRouteWithReceipt` returns the installation's `PreparedRouteReceipt` atomically under `routesMu`, eliminating `InstallRoute -> RouteReceipt` TOCTOU windows. `RetireUnresponsiveRoute` checks `entry.activeCount.Load() == 0` after detaching under `routesMu.Lock()` to wipe idle entries synchronously without occupying `retiring` slots or spawning draining goroutines, while keeping async draining whenever an admitted write is still active. `PreparedRouteSender.UpdateLocalLeaseSet` atomically swaps the active local `LeaseSet2` snapshot (`localLeaseSetSnapshot{raw, leaseSet2, generation, expires}`) in place without disturbing established routes or streams, computing effective expiry from `min(route.PathExpires, snap.expires)`.

- **Cross-Network `DomainRouteTable` (`domain_route_table.go`)**: When a destination belongs to a `MigrationDomain`, a bounded L4 `DomainRouteTable` (`SendTunnel`) sits below a single shared `TunnelNetwork` and routes each `(remote, delivery.PinnedNetwork)` directly to the active member network's `*PreparedRouteSender` (or to the pinned member when `PinnedNetwork` is set), exposing `InstallSlot`, `SetActiveNetwork`, `ActiveNetwork`, `HasSlot`, `EvictionGen`, `RetireRemoteSlot`, `RetireSlot`, and `RetireAll` plus non-blocking `OnSendFailure` hooks. `DestinationSession` supports `ExternalStreaming`, `NetworkName`, and `BeforeRelease` so domain members share one streaming owner cleanly.

### 2.2 Bounded Subscriptions & Bandwidth Limiting (`destination.go`, `destination_bandwidth.go`)

- **Demultiplexing by `(Protocol, ToPort)`**: Inbound destination payloads are parsed by `parseDestinationData` (`data_plane.go`), which validates the 10-byte I2CP gzip header (magic `1f 8b`, method `08`, and zero flags), checks the trailer CRC-32 and ISIZE, takes a zero-allocation slice fast path on single uncompressed DEFLATE stored blocks (`0x01 || LE16(len) || LE16(^len)`), and allocates a fresh per-message `flate.NewReader(bytes.NewReader(deflate))` only on compressed fallback (preventing `flate`'s 32 KiB sliding-window history from leaking across destinations) before dispatching to `SubscribeBounded(DestinationRoute{Protocol, ToPort}, maxPackets, maxBytes, budget)`. Exact `(Protocol, ToPort)` subscriptions take precedence over wildcard port (`ToPort = 0`) or wildcard protocol (`Protocol = 0`) subscriptions.
- **`DestinationBandwidthLimiter`**: Enforces independent TX and RX token-bucket rate limits (`bytesPerSecond`, `burstBytes`) on destination egress and ingress (`nil` when unlimited, which is the default on dedicated, direct, and client profiles). Small inbound streaming ACKs and ratchet control replies (`<= 192` bytes) are exempt from inbound limiter drops so reverse-direction ACKs cannot stall outbound congestion control.

---

## 3. Transport Managers, Socket Runtime & Multiplexing (`NTCP2`, `SSU2`, `VTLS`, `VQUIC`)

All four transport managers (`NTCP2Manager`, `SSU2Manager`, `VTLSManager`, `VQUICManager`) publish lock-free copy-on-write session map snapshots for read-heavy dispatch, isolate inbound pending handshakes from outbound dial budgets with per-source caps of `4` (`NTCP2Manager` and `VTLSManager` via `inboundPendingTracker` per non-loopback IPv4 `/32` or IPv6 `/64` with loopback exempt, `VQUICManager` via `inboundPendingCountsLocked` with completed-reply isolation and loopback exempt, and `SSU2Manager` via `admitInboundLocked` / `ssu2InboundSourceKey` with oldest-entry eviction at `maxPending`), implement `SessionResetter` (`ResetSessions()`), which drops stale peer connections and outbound sessions without closing listening sockets during OS network transitions, and cancel losing pending outbound dials whenever a canonical preferred inbound session installs (`preferInboundSession`). On crossed-dial replacement within the `3s` session-creation grace window (`crossedDialGrace`, `ssu2CrossedDrainTTL`, `ntcp2CrossedDialGrace`, `vtlsCrossedDialGrace`), `VQUIC` atomically migrates complete un-ACKed/queued I2NP frames onto the winning session and drains early 1-RTT packets ahead of live traffic (`vquic_migration.go`, see `docs/vtls-vquic-spec.md`), `VTLS` and `NTCP2` seal displaced outbound writes via `CloseWrites` (emitting `FrameClose` or `BlockTermination` as the final outbound frame while keeping the read half open to drain; non-glare replacements close directly), and `SSU2` retains the freshly displaced opposite-direction session in `sessionsByID` as the peer's single non-canonical drain slot bounded by `ssu2CrossedDrainTTL` (`3s`) with keepalives suppressed (and swept by `DropSession`) while routing new sends to the canonical winner. Pinned `SessionSender` handles reject sends on retired or displaced sessions with `ErrSessionUnavailable` (including pre-enqueue `VTLS` write-closed failures, `NTCP2` `ErrWriteClosed`, and first-fragment `SSU2` displacement onto a live replacement), while `EstablishedSender` and manager `Send()` methods (`sendPreparedSession`) re-borrow a distinct replacement session once on pre-delivery `ErrSessionUnavailable` without adding allocations or lock work to the cached viable fast path. `NativeSocketRuntime` accepts an optional `SocketControl` callback wired into TCP listeners/dialers, UDP listeners, and outbound-only `ConnectedUDPSocket` (`DialUDPWithContext` with socket-owned dial cancellation and `DropAllPeers()`), hardens TCP listeners and dialers (`SetMultipathTCP(false)` and `KeepAlive = -1` unless explicitly configured by callers), and exposes `IsNativeSocketRuntime` and `NativeSocketControl` (recursively unwrapping `*SharedPortMux`). `VTLSManager.SetOriginProfile` and `VQUICManager.SetOriginProfile` attach opaque lock-free `*router.OriginProfile` handles (`dataplane.RouterOriginProfile`) for origin-calibrated server flights. `SharedPortMux` (TCP and UDP) uses deterministic `FallbackPriority` tie-breaking so an explicit `FallbackAddr` beats auto-pinned defaults regardless of registration order, `veil_auth.go` unifies Veil v2 (`v=2`) RFC 8446 Section 7.5 TLS Exporter client proof-of-possession signing and single-parse verification across `VTLSManager`, `VQUICManager`, and `VQUIC` hole punching (with fail-closed startup when no signer is available), and `transport_inspection.go` defines `TransportKind` (`ntcp2`, `ssu2`, `vtls`, `vquic`) and `TransportAddr`.

### 3.1 `NTCP2Manager` (`ntcp2_manager.go`)

- **Outbound Dial Coalescing (`dialing map[foundation.Hash]*ntcp2DialAttempt`)**: Multiple callers requesting a session to the same peer hash wait on a single in-flight `ntcp2DialAttempt.done` channel rather than opening parallel TCP connections.
- **Ephemeral Key Replay Cache**: Tracks a 4096-entry circular buffer and hash map (`ntcp2ReplayEntries = 4096`) of observed 32-byte AES-obfuscated `X` values within the `±120s` clock skew window.
- **Crossed-Connection Resolution (`preferInboundSession`)**: If an inbound handshake completes for a peer that already has an active outbound session (or vice versa), both routers compare `bytes.Compare(local[:], peer[:])` so both sides keep the connection initiated by the lower router hash.
- **Idle Tracking Without Syscall Churn (`ntcp2IdleConn`)**: Wraps the underlying `net.Conn` and updates an `atomic.Int64` last-activity timestamp on reads and writes rather than calling `SetDeadline` on every frame.

### 3.2 `SSU2Manager` (`ssu2_manager.go`, `ssu2_setup_queue.go`, `ssu2_introduction.go`, `ssu2_send_mutex.go`)

`SSU2Manager` manages all UDP sessions over a single `UDPBatchConn` (`recvmmsg`/`sendmmsg` on `linux/amd64` and `linux/arm64`) using seven specialized worker loops:

| Worker Loop | Queue / Trigger | Responsibility |
| :--- | :--- | :--- |
| `readLoop` | `UDPBatchConn.ReadBatch` | Reads 8 batches of 32 datagrams; classifies each packet via `establishedPacket` into `authQueue` or `setupQueue` |
| `setupLoop` | `setupQueue` (bounded) | Handles `TokenRequest`, `Retry`, `SessionRequest`, `SessionCreated`, `SessionConfirmed`, `PeerTest`, `Relay*`, and `HolePunch` |
| `authLoop` | `authQueue` | Decrypts established `Data` packets in place, updates `ACKTracker`, processes control blocks, and groups I2NP messages into per-peer `ssu2DispatchBatch`es |
| `dispatchLoop` | `dispatchQueues` | Delivers authenticated I2NP messages to `Service.HandleFrom` (`ssu2DispatchStall = 4s` timeout guard) |
| `ackLoop` | `1ms` coalesce timer | Batches pending ACK ranges (`ACKTracker`) into outbound `Data` packets |
| `egressLoop` | `egressQueue` (`128` slots, `112` bulk permits) | Shuffles independent relay/peer-test packets via CSPRNG Fisher-Yates (`shuffleRelaySlots`, across bulk gaps) and flushes vector batches via `WriteBatchPrefix` |
| `retransmitLoop` | `1s` ticker + sub-second `dueTimer` | Schedules exact `sentAt + rto` wakeup deadlines (`retransmitAndNextDue`) for RFC 6298 RTO retransmission (`max 5` retries, `maxRTO = 1m`), 3-NACK fast retransmit, congestion window + MTU probing (`1280..1500`), and fragment/challenge expiry |

---

## 4. Sharded Circuit Runtime (`dataplane/internal/tunnel`)

### 4.1 64-Shard Table & Lock-Free Transform Execution (`circuits.go`, `runtime.go`)

`tunnel.Runtime` stores creator and participating transit circuits across `circuitShards = 64` cache-line-padded shards indexed by `tunnelID & 63`, splitting each shard into chunked inbound and outbound hot/cold slot arenas (`circuitChunkSize = 8` slots per fixed chunk so slot pointers never move on growth; `inboundIdx`, `outboundIdx`, `inboundCold`, and `outboundCold` are pointer-free `noscan` storage, and participating circuits set `participating: true`):

```go
type circuitShard struct {
	mu           sync.RWMutex
	inboundIdx   map[uint32]uint32
	inboundHot   []*[circuitChunkSize]inboundCircuitHot
	inboundCold  []*[circuitChunkSize]inboundCircuitCold
	inboundFree  []uint32
	inboundLen   uint32
	outboundIdx  map[uint32]uint32
	outboundHot  []*[circuitChunkSize]outboundCircuitHot
	outboundCold []*[circuitChunkSize]outboundCircuitCold
	outboundFree []uint32
	outboundLen  uint32
	_            parallelism.CacheLinePad
}
```

- **16-Byte Installation Tokens (`CircuitToken`)**: `CircuitToken` is a pointer-free 16-byte value (`{gen uint64; id uint32; runtimeID uint32}`) identifying one specific circuit installation rather than a reusable 32-bit wire tunnel ID.
- **Minimal Lock Hold Time**: Every hot-path method (`SendBlock`, `SendBlockPrepared`, `HandleGatewayContext`, `HandleContext`) acquires `shard.mu.RLock()`, resolves the slot index from `outboundIdx` or `inboundIdx` to a stable chunk slot pointer, verifies `hot.gen == token.gen` (when token-addressed), increments `hot.refs`, and **immediately releases `shard.mu.RUnlock()`**.
- **In-Place Layer Encryption**: Up to `inlineTransformCap = 3` double-IV AES-256-CBC transforms live inline inside each hot slot (`inlineTransforms`). All layer transforms (`LayerCipher.Transform` via `NewLayerEncryptor` / `NewLayerDecryptor`), gateway block encoding, endpoint reassembly, and `Sender` network writes execute with zero locks held on the circuit shard.
- **Reference-Counted Key Wiping & Slot Recycling**: When the control plane removes or replaces a circuit, `retireInboundLocked` / `retireOutboundLocked` marks the cold slot retired and drops the table's base reference (`hot.refs.Add(-1)`). The last worker goroutine to finish using the circuit (`refs == 0`) runs `hot.wipeSensitive()` (zeroing all `LayerCipher` key schedules via `ReleaseSensitive()` and draining any pending `Endpoint` fragments) and recycles the slot index onto `inboundFree` / `outboundFree`.

---

## 5. Sharded ECIES Ratchet & Tunnel Streaming (`dataplane/internal/garlic`, `dataplane/internal/streaming`)

### 5.1 Sharded `garlic.RatchetManager` (`dataplane/internal/garlic/ratchet.go`)

To prevent lock contention when a destination communicates with many concurrent peers, `garlic.RatchetManager` partitions `garlicecies.RatchetManager` instances across `parallelism.Workers(maxSessions)` shards:

- Outbound encryption (`Seal`, `HasSession`, `NeedsBundledLeaseSet`) hashes the target peer's first byte (`peer[0] % len(shards)`) and locks only that shard.
- Inbound `ExistingSession` decryption (`Open`) must look up the 8-byte session tag before the sender's identity is known. Each shard notifies the parent `garlic.RatchetManager` of newly derived and retired tags through the `garlicecies.TagObserver` interface (`TagAdded`, `TagRemoved`), maintaining a 64-way sharded `tagShards [64]ratchetTagShard` (`map[[8]byte]uint16`, indexed by `tag[0] & 63`) that routes 8-byte tags directly to their owning shard.
- Packets without an indexed tag are New Session candidates. They route by the decoded X25519 ephemeral key (`garlicecies.NewSessionKey`), not by raw bytes, so every Elligator2 encoding of one key reaches the same shard and its replay cache.

### 5.2 Tunnel-Backed Streaming Engine (`dataplane/internal/streaming/tunnel/tunnel.go`, `multileg.go`)

`TunnelNetwork` bridges `DestinationSession` (or `DomainRouteTable`) garlic delivery to standard `net.Conn` and `net.Listener` interfaces:

- **Connection Table**: Demultiplexes inbound `ProtocolStreaming (6)` packets by `(localPort, remotePort, ReceiveStreamID, SendStreamID)` and tags deliveries with `Delivery.InboundNetwork`. When an inbound `SYN` arrives, `InboundHandshakeObserver.PrepareInboundHandshake(ctx, remote, inboundNetwork)` ensures the responder replies over the arrival network.
- **Single-Connection Multi-Leg Dialing (`MultiLegDialer`, `DialPinned`)**: `dialMultiLeg` schedules `MultiLegPlan` offset groups over a single `tunnelConn` and `localID` (with optional `FastFailAdvance`), so simultaneous legs across a `MigrationDomain` deduplicate naturally on the responder. `DialPinned` pins a connection to one network so domain migrations never switch it.
- **Live Migration, Softening & Abortive Reset**: `NotifyPathMigrated(remote, newNetwork, newPath)` updates live `ConnectionState()` (`network`, `path`, `migrations`), softens RTO backoff (`SoftenForMigration()`), and enters a short migration grace window before reporting route silence. `(*tunnelConn).Reset()` transmits `FlagReset` immediately and wakes blocked readers/writers with `ErrTunnelReset` (mapped to `ivnp.ErrStreamReset` at L8).
- **Network-Wide Event Loop (`TunnelNetwork.maintain`)**: A single `TunnelNetwork`-level `maintain()` goroutine coordinates connection outbound queues, `sendSchedule` (pacing min-heap), `retrySchedule` (RTO retransmission min-heap), delayed ACK timers (`delayedACKTimeout`, `2ms` on `DedicatedStreamingProfile`), packet/RTT telemetry reporting (`RouteTelemetryObserver` + `observability.Registry`), and `Close` / `Reset` transitions across active `tunnelConn` instances.
