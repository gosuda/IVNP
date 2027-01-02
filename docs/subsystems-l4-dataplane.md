# Subsystem Reference: Layer L4 (`dataplane`)

Layer L4 (`dataplane`) owns active transport I/O, tunnel execution, garlic sessions, streaming, and datagrams without importing `controlplane` or `state`. External callers enter strictly through `dataplane/dataplane_subsystem.go`.

## Data-plane coordinator (`dataplane/internal/router`)

`DataPlane` (`data_plane.go`) wires together six components:

- `service` (`*Service`): I2NP expiration checks and isolated control/bulk replay caches.
- `tunnels` (`*tunnel.Runtime`): 64-shard circuit table and AES-256-CBC layer transforms.
- `destinations` (`*DestinationManager`): active local `DestinationSession` registry and route tables.
- `replyKeys` (`*garlic.ReplyKeyRegistry`): 4096-entry single-use 8-byte tag table for lookup and tunnel-build replies.
- `garlic` (`*GarlicReceiver`): dispatches reply-key, router Noise-N, and destination ECIES decryption.
- `streaming` (`*streamingtunnel.TunnelNetwork`): I2P Streaming TCBs over destination tunnels.

### I2NP ingress and replay caches (`router.go`)

`Service.HandleFrom(ctx, msg, src)` checks clock skew (`[now - 60s, now + 180s]`), filters replays, and dispatches to `Sinks.{Database,Garlic,TunnelBuild,TunnelData,DeliveryStatus}` while keeping `InboundSource` provenance intact.

Control traffic (`replay`) and bulk traffic (`bulkReplay`: `I2NPTunnelData`, `I2NPTunnelGateway`, `I2NPGarlic`) use separate tables so bulk load never evicts control replay entries. Each table is a power-of-two array of cache-line-padded shards containing 8-way sets of 48-bit epoch-tagged fingerprints in one 64-byte cache line (false-positive rate <= `8 / 2^48`, avoiding Bloom filter saturation). Public I2P allocates 65536 entries per table (512 KiB each); dedicated profiles use 131072 control (1 MiB) and 262144 bulk (2 MiB). `TunnelData` hashes `(TunnelID, 16B IV, MessageID, Expiration)` rather than the 1008-byte ciphertext, and authenticated `ExistingSession` destination `I2NPData` cloves bypass global replay checking because single-use ECIES tag consumption already blocks replays.

### `GarlicReceiver` dispatch order and clove confinement (`data_plane.go`)

Inbound `I2NPGarlic` (type 11) messages try three paths in order:

1. First 8 bytes match `ReplyKeyRegistry` -> `OpenOneTimeReplyExistingSession`.
2. Router-targeted garlic -> `garlicecies.OpenRouterMessage` (`Noise_N_25519_ChaChaPoly_SHA256`).
3. Destination-targeted garlic (`DestinationSession.Receive`): first try an 8-byte tag in `RatchetManager` (`ExistingSession`); otherwise try Elligator2 `NewSessionCandidate` (verifying any bundled `LeaseSet2` matches `candidate.StaticPublic` before reserving the reply gate and calling `CommitNew` / `RetainNew`); finally fall back to legacy ElGamal/AES.

Because anyone who knows a hosted destination's public key can craft garlic for it, `destinationCloveDelivery` strips router authority from destination-decrypted cloves. Only `DESTINATION(to = self)` / local `Data` enters the destination sink, and local `DatabaseStore(LeaseSet, replyToken = 0)` goes to control as a private unpublished store. `DeliveryStatus` is dropped; `ROUTER`, `TUNNEL`, `DESTINATION(other)`, and all other local control cloves are rejected. Router-key garlic keeps full router dispatch.

## Destination sessions and `PreparedRouteSender`

Each active destination in L4 is a `DestinationSession` owning its `LocalDestination`, sharded `*garlic.RatchetManager`, legacy ElGamal state, `CircuitToken`s, and a `PreparedRouteSender` (`prepared_routes.go`, `prepared_sender.go`).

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

On `SendTunnel` / `SendTunnelWithReceipt` / `SendRatchetReply`, `PreparedRouteSender` waits on any peer `RatchetReplyBarrier` (released immediately on `ReleaseSensitive()`), takes `routesMu.RLock()` just long enough to bump `route.used` and `activeCount`, encrypts the I2CP-gzipped `I2NPData` payload via `RatchetManager.EncryptWithNewSessionPrefix` (prepending a `DatabaseStore(LeaseSet2)` clove under the shard lock on `NewSession` or bundling in-payload whenever the local `LeaseSet2` generation advanced), and submits the `I2NPGarlic` block to `tunnels.SendBlockPrepared`.

`InstallRouteWithReceipt` and `InstallConfirmedRouteWithReceipt` return the installation's `PreparedRouteReceipt` atomically under `routesMu`. `RetireUnresponsiveRoute` wipes idle entries (`activeCount == 0`) synchronously instead of spawning draining goroutines, and `UpdateLocalLeaseSet` swaps the active local `LeaseSet2` snapshot in place. For multi-network roaming (`MigrationDomain`), a bounded `DomainRouteTable` (`domain_route_table.go`) sits below one shared `TunnelNetwork` and forwards each `(remote, PinnedNetwork)` to the active member's `*PreparedRouteSender` with non-blocking `OnSendFailure` hooks.

Inbound destination payloads (`parseDestinationData`) validate the 10-byte I2CP gzip header, CRC-32, and ISIZE, taking a zero-alloc slice fast path on single uncompressed DEFLATE stored blocks and creating a fresh `flate.NewReader` on compressed fallback to keep 32 KiB sliding-window state isolated per message. Subscriptions match exact `(Protocol, ToPort)` ahead of wildcard port or protocol. `DestinationBandwidthLimiter` applies independent TX/RX token buckets (`nil` when unlimited), exempting small inbound ACKs and ratchet replies (`<= 192 B`) from drops.

## Transport managers, `NativeSocketRuntime`, and `SharedPortMux`

`NTCP2Manager`, `SSU2Manager`, `VTLSManager`, and `VQUICManager` follow five operational rules:

- Read-heavy dispatch reads lock-free copy-on-write session map snapshots.
- Inbound pending handshakes have their own budget isolated from outbound dials, capped at 4 inbound pending per non-loopback IPv4 `/32` or IPv6 `/64` (loopback exempt).
- `ResetSessions()` drops stale peer connections without closing listening sockets during OS network changes.
- A dial whose last waiter leaves (such as the losing side of Happy Eyeballs) never leaves the peer holding a session this side lacks. VTLS and NTCP2 close the TCP socket, SSU2 installs its session as it sends `SessionConfirmed`, and VQUIC commits its outbound dial at `ClientFinished`.
- Within the 3s crossed-dial grace window, when the inbound side wins the hash tie-breaker (`preferInboundSession`), it cancels losing outbound dials and drains displaced sessions cleanly: VQUIC migrates complete un-ACKed/queued I2NP frames onto the winner and drains early 1-RTT packets (`vquic_migration.go`); VTLS and NTCP2 call `CloseWrites` to send `FrameClose`/`BlockTermination` while letting reads finish; SSU2 keeps the displaced session in `sessionsByID` as a single 3s drain slot with keepalives off. Pinned `SessionSender` handles fail with `ErrSessionUnavailable` on displaced sessions, while `EstablishedSender` and manager `Send()` re-borrow a live replacement once on pre-delivery displacement.

On VQUIC (`vquic_manager.go`), `ClientFinished` is the point of no return because it carries `FrameRouterInfo`/`FrameClientAuth` (or the `RICacheTicket` flight) that causes the peer to install its session. If the last waiter leaves before `confirmDial`, an unconfirmed foreground dial cancels and removes itself from `m.dialing[peer]` without sending `ClientFinished`. Right before sending `ClientFinished`, `confirmDial` checks under `m.mu` that the manager is open, `UpdatePeerAdmission` and `ResetSessions` epochs still match, and the dial is still the active entry in `m.dialing[peer]`. If any check fails, the dial aborts without sending `ClientFinished`; otherwise `confirmDial` marks it confirmed so later waiter departure still finishes the handshake. Dial timeouts, `DisconnectPeer`, `ResetSessions`, crossed-dial displacement, and `Close` still cancel a confirmed dial. When a `RICacheTicket` attempt fails (the peer rejected the ticket without installing a session; see [VTLS and VQUIC Specification](vtls-vquic-spec.md#session-lifecycle-rotation-and-ricacheticket-elision)), `unconfirmDialForRetry` clears the confirmation mark and checks remaining waiters before launching a full-`RouterInfo` retry. Foreground dials with zero remaining waiters abandon instead of starting a second handshake, while background make-before-break rotation dials still retry.

### Socket runtime, multiplexing, and Veil auth

- `NativeSocketRuntime` wires optional `SocketControl` hooks into TCP, UDP, and `ConnectedUDPSocket`, disables MPTCP (`SetMultipathTCP(false)`) and default kernel TCP keepalives (`KeepAlive = -1`), and unwraps `*SharedPortMux`.
- `SharedPortMux` multiplexes VTLS + NTCP2 on one TCP socket and VQUIC + SSU2 on one UDP socket, using deterministic `FallbackPriority` tie-breaking so an explicit `FallbackAddr` beats auto-pinned defaults regardless of registration order.
- `veil_auth.go` centralizes Veil v2 RFC 8446 Section 7.5 client PoP signing and single-parse verification across `VTLSManager`, `VQUICManager`, and VQUIC hole punching.

### `NTCP2Manager` and `SSU2Manager`

`NTCP2Manager` (`ntcp2_manager.go`) coalesces concurrent dials per peer hash, keeps a 4096-entry ephemeral `X` replay ring (`±120s`), tie-breaks crossed dials via `bytes.Compare(local[:], peer[:])`, and tracks idle time via `atomic.Int64` timestamps in `ntcp2IdleConn` instead of calling `SetDeadline` per frame.

`SSU2Manager` (`ssu2_manager.go`) runs seven worker loops over one `UDPBatchConn`:

| Loop | Queue / trigger | Role |
| --- | --- | --- |
| `readLoop` | `UDPBatchConn.ReadBatch` | Reads 8 batches of 32 datagrams and splits established data from setup traffic |
| `setupLoop` | `setupQueue` | `TokenRequest`, `Retry`, `SessionRequest/Created/Confirmed`, `PeerTest`, `Relay*`, `HolePunch` |
| `authLoop` | `authQueue` | In-place AEAD open, `ACKTracker` update, control blocks, per-peer `ssu2DispatchBatch` grouping |
| `dispatchLoop` | `dispatchQueues` | Delivers I2NP messages to `Service.HandleFrom` (4s stall guard) |
| `ackLoop` | 1ms coalesce timer | Flushes pending ACK ranges into outbound `Data` packets |
| `egressLoop` | `egressQueue` (128 slots, 112 bulk permits) | CSPRNG Fisher-Yates shuffles relay/peer-test packets across bulk gaps and flushes via `WriteBatchPrefix` |
| `retransmitLoop` | 1s ticker + sub-second `dueTimer` | Exact `sentAt + rto` wakeups (max 5 retries, 1m max RTO), 3-NACK fast retransmit, MTU probing (1280-1500 B), fragment/challenge expiry |

## 64-shard circuit runtime (`dataplane/internal/tunnel`)

`tunnel.Runtime` partitions circuits across 64 cache-line-padded shards (`tunnelID & 63`). Each shard stores inbound and outbound slots in fixed 8-slot chunks (`circuitChunkSize = 8`) to keep slot pointers stable on growth, with pointer-free (`noscan`) index maps and cold metadata:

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

Hot paths (`SendBlock`, `SendBlockPrepared`, `HandleGatewayContext`, `HandleContext`) hold `shard.mu.RLock()` only to resolve the slot pointer, check `hot.gen == token.gen`, and bump `hot.refs`, then unlock immediately. Up to 3 double-IV AES-256-CBC transforms live inline in `inlineTransforms`; all layer crypto, gateway framing, endpoint reassembly, and socket writes run unlocked. On teardown, the shard marks the cold slot retired and drops the table's ref; the last worker hitting `refs == 0` wipes all `LayerCipher` schedules, frees pending `Endpoint` fragment leases, and returns the slot index to the free list.

## Sharded ECIES ratchet and tunnel streaming

`garlic.RatchetManager` (`dataplane/internal/garlic/ratchet.go`) partitions `garlicecies.RatchetManager` across `Workers(maxSessions)` shards. Outbound operations hash `peer[0] % len(shards)`. Inbound `ExistingSession` packets carry no sender hash, so shards publish tag changes via `TagObserver` into a 64-shard tag table (`tagShards [64]ratchetTagShard`, indexed by `tag[0] & 63`). Packets without a matching tag route by their decoded X25519 ephemeral key (`garlicecies.NewSessionKey`), mapping all eight Elligator2 encodings of one key to the same shard and replay cache.

`TunnelNetwork` (`dataplane/internal/streaming/tunnel/tunnel.go`, `multileg.go`) demuxes `ProtocolStreaming (6)` by `(localPort, remotePort, ReceiveStreamID, SendStreamID)` and stamps `InboundNetwork` for `PrepareInboundHandshake`. `dialMultiLeg` schedules `MultiLegPlan` offset groups over one `tunnelConn` and `localID` (with optional `FastFailAdvance`) for domain deduplication on the responder; `DialPinned` locks a stream to one network. `NotifyPathMigrated` updates live `ConnectionState()`, softens RTO backoff, and enters a short migration grace window. A single `TunnelNetwork.maintain()` goroutine services all active `tunnelConn` queues, pacing and retry heaps, delayed ACK timers, and telemetry observers.
