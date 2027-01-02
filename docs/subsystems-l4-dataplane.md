# Subsystem Reference: Layer L4 (`dataplane`)

Layer L4 (`dataplane`) owns active transport I/O, tunnel execution, garlic sessions, streaming, and datagrams. It never imports `controlplane` or `state`; outside callers enter through `dataplane/dataplane_subsystem.go`.

## Data-plane components

`dataplane/internal/router` provides the core data-plane runtime components that L5 wires onto `Controller`:

- `Service` (`router.go`): I2NP expiration checks and split control/bulk replay caches.
- `tunnel.Runtime`: 64-shard circuit runtime and AES-256-CBC layer transforms.
- `DestinationManager`: active local `DestinationSession` registry and destination delivery dispatch.
- `garlic.ReplyKeyRegistry`: quota-isolated single-use 8-byte tag table for lookup and tunnel-build replies (default public profile scales dynamically with build, lookup, and destination limits).
- `GarlicReceiver` (`data_plane.go`): dispatches reply-key, destination ECIES, router Noise-N, and legacy ElGamal decryption.
- `streamingtunnel.TunnelNetwork`: I2P Streaming TCBs running over destination tunnels.

### I2NP ingress and replay caches

`Service.HandleI2NPFrom` and `Service.HandleI2NPFromContext` enforce clock skew (`[now - 60s, now + 180s]`), check replays, and hand messages to the matching sink while preserving `I2NPSource` provenance.

Control traffic and bulk traffic (`I2NPTunnelData`, `I2NPTunnelGateway`, `I2NPGarlic`) use separate replay tables so a burst of tunnel data can't evict control replay entries. Each table is a power-of-two array of cache-line-padded shards with 8-way sets of 48-bit epoch-tagged fingerprints (false-positive rate <= `8 / 2^48`, without Bloom filter saturation). Public I2P uses 65536 entries per table (512 KiB each); dedicated profiles use 131072 control and 262144 bulk. `TunnelData` hashes `(TunnelID, 16B IV, MessageID, Expiration)` instead of hashing the full 1008-byte ciphertext. Authenticated `ExistingSession` destination `I2NPData` cloves skip the global replay cache because single-use ECIES tag consumption already rejects duplicates.

### `GarlicReceiver` dispatch and clove confinement

Inbound `I2NPGarlic` (type 11) messages are tried in order by `GarlicReceiver.HandleGarlicFrom`:

1. If the first 8 bytes match `ReplyKeyRegistry`, decrypt via `OpenOneTimeReplyExistingSession`.
2. Next, check destination `Ratchet.LookupTaggedShard` and `TryReceiveTaggedOnShard` for an `ExistingSession` or NewSessionReply tag match.
3. Otherwise try router-targeted Noise-N via `garlicecies.OpenRouterMessageWithKey`.
4. Otherwise try destination `Ratchet.Receive` for Elligator2 `NewSession` handshakes (verifying any bundled `LeaseSet2` matches the candidate static key before reserving a reply gate and committing).
5. Finally, fall back to legacy ElGamal/AES (`destination.Sessions.Receive`).

Because anyone holding a hosted destination's public key can send garlic to it, destination-decrypted cloves lose all router authority. Only `DESTINATION(to = self)` / local `Data` enters the destination sink, and local `DatabaseStore(LeaseSet, replyToken = 0)` goes to the control plane as a private unpublished store. `DeliveryStatus` is dropped; `ROUTER`, `TUNNEL`, `DESTINATION(other)`, and other local control cloves are rejected. Router-key garlic keeps full router dispatch.

## Destination sessions and `PreparedRouteSender`

Each hosted destination registers a `GarlicDestination` on `GarlicReceiver` (holding its ECIES `RatchetManager` and legacy ElGamal sessions), a `DestinationSession` on `DestinationManager` (holding its `stream`, `sender`, and `routes`), and a `PreparedRouteSender` owned by L5's `StreamingTunnelSender`.

A `PreparedRoute` snapshots everything L4 needs to encrypt and transmit without consulting L5: destination hashes, policy generation, remote crypto key (or legacy ElGamal key), outbound gateway/tunnel/circuit, route expiry (`Expires` and `PathExpires`), an optional bundled `LocalLeaseSet`, and whether the path is `Direct`.

When `SendTunnel`, `SendTunnelWithReceipt`, or `SendTunnelOnRoute` runs, `PreparedRouteSender` first waits on any peer `RatchetReplyBarrier` (whereas `SendRatchetReply` delivers the reply that completes the barrier and skips waiting). It then takes a brief read lock on the route table to bump route recency and active send count, encrypts the I2CP-gzipped `I2NPData` payload via `RatchetManager.EncryptWithNewSessionPrefix`, and passes the `I2NPGarlic` block to `tunnels.SendBlockPrepared`. On a `NewSession` message (or whenever the local `LeaseSet2` generation advances), it bundles the local `DatabaseStore(LeaseSet2)` clove automatically.

Route installation and retirement avoid blocking unrelated destinations:

- `InstallRouteWithReceipt` and `InstallConfirmedRouteWithReceipt` return the installation's `PreparedRouteReceipt` atomically under the route lock. `InstallRouteWithReceiptDeferred` returns a retirement closure when a displaced route still has in-flight sends, so control-plane callers can drain the old snapshot after releasing their own mutex.
- `RetireUnresponsiveRoute` wipes idle entries synchronously instead of spawning a goroutine, and `BeginRelease` closes the shutdown signal and aborts active reply barriers before teardown waits on workers.
- `UpdateLocalLeaseSet` swaps the local `LeaseSet2` snapshot in place without invalidating active peer routes.
- For multi-network roaming (`MigrationDomain`), `DomainRouteTable` sits below one shared `TunnelNetwork` and routes each `(remote, PinnedNetwork)` to the active member's `PreparedRouteSender` with non-blocking failure callbacks.

On the inbound destination path, I2CP gzip framing validates the 10-byte header, CRC-32, and ISIZE. Single uncompressed DEFLATE stored blocks take a zero-alloc slice fast path. Compressed payloads allocate a fresh `flate.NewReader` so 32 KiB sliding-window state does not carry across messages.

Destination subscriptions match exact `(Protocol, ToPort)` ahead of wildcard port (`ToPort == 0`) for the same protocol. When configured, `DestinationBandwidthLimiter` applies independent TX/RX token buckets and exempts small inbound ACKs and ratchet replies (`<= 192 B`).

## Transport managers, `NativeSocketRuntime`, and `SharedPortMux`

`NTCP2Manager`, `SSU2Manager`, `VTLSManager`, and `VQUICManager` share a common set of operational invariants:

- Hot-path dispatch reads lock-free copy-on-write session map snapshots.
- Inbound pending handshakes have their own budget separate from outbound dials, capped at 4 pending per IPv4 `/32` or IPv6 `/64` (loopback is exempt on NTCP2, VTLS, and VQUIC).
- `ResetSessions()` drops stale peer connections and pending handshakes during OS network changes without closing listening sockets.
- When a dial's last waiter cancels (for instance, the losing leg of Happy Eyeballs), the peer is not left holding an orphaned session. VTLS and NTCP2 close the TCP socket, SSU2 installs its session as it sends `SessionConfirmed`, and VQUIC commits at `ClientFinished` (`confirmDial` / `unconfirmDialForRetry` in `vquic_handshake.go`; see [VTLS and VQUIC Specification](vtls-vquic-spec.md#session-lifecycle-rotation-and-ricacheticket-elision) for `RICacheTicket` retry rules).
- Within the 3s crossed-dial grace window, when the inbound side wins the hash tie-breaker, it cancels the losing outbound dial and drains the displaced session cleanly. VQUIC migrates complete queued/un-ACKed I2NP frames onto the winner and drains early 1-RTT packets; VTLS and NTCP2 half-close with `FrameClose`/`BlockTermination` while letting reads finish; SSU2 keeps one 3s drain slot in `sessionsByID` with keepalives off. Pinned `SessionSender` handles return `ErrSessionUnavailable` on displacement, while `EstablishedSender` and manager `Send()` re-borrow a live replacement once before delivery.

`NativeSocketRuntime` wires optional `SocketControl` hooks into TCP, UDP, and `ConnectedUDPSocket`, turns off MPTCP and Go's default 15s TCP keepalives, and unwraps `SharedPortMux`. `SharedPortMux` runs VTLS + NTCP2 on one TCP port and VQUIC + SSU2 on one UDP port, using `FallbackPriority` so an explicit `FallbackAddr` beats auto-pinned defaults regardless of registration order. `veil_auth.go` shares Veil v2 client PoP signing and verification across `VTLSManager`, `VQUICManager`, and VQUIC hole punching.

### `NTCP2Manager` and `SSU2Manager`

`NTCP2Manager` (`ntcp2_manager.go`) coalesces dials per peer hash, keeps a 4096-entry ephemeral `X` replay ring (`±120s`), breaks crossed-dial ties by comparing router hashes, and tracks idle time with atomic timestamps instead of calling `SetDeadline` per frame.

`SSU2Manager` (`ssu2_*.go`) splits its work across dedicated loops over one `UDPBatchConn`:

| Loop | Queue / trigger | Role |
| --- | --- | --- |
| `readLoop` | `UDPBatchConn.ReadBatch` | Reads 8 batches of 32 datagrams and splits established data from setup traffic |
| `setupLoop` | `setupQueue` | `TokenRequest`, `Retry`, `SessionRequest/Created/Confirmed`, `PeerTest`, `Relay*`, `HolePunch` |
| `authLoop` | `authQueues` | Opens AEAD into a worker plaintext buffer (keeping raw packets immutable for fallback), updates `ACKTracker`, handles control blocks, and groups I2NP batches |
| `dispatchLoop` | `dispatchQueues` | Delivers I2NP messages to `Service.HandleI2NPFromContext` (4s stall guard) |
| `ackLoop` | 1ms coalesce timer | Flushes pending ACK ranges into outbound `Data` packets |
| `egressLoop` | `egressQueue` (128 slots, 112 bulk permits) | Shuffles independent relay/peer-test packets across bulk gaps and flushes via `WriteBatchPrefix` |
| `retransmitLoop` | 1s ticker + sub-second `dueTimer` | Paced RTO (max 5 retries, 1m cap) and coalesced fast retransmit (8 fast / 2 RTO per pass), MTU probing, and fragment/path expiry |

## 64-shard circuit runtime (`dataplane/internal/tunnel`)

`tunnel.Runtime` shards circuits across 64 cache-line-padded tables (`tunnelID & 63`). Each shard stores inbound and outbound entries in fixed 8-slot chunks so slot pointers stay stable across growth, with pointer-free (`noscan`) index maps and separate cold metadata:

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

Hot paths (`SendBlock`, `SendBlockPrepared`, `HandleGatewayContext`, `HandleContext`) hold the shard read lock only long enough to look up the slot, check its generation against the `CircuitToken`, and increment its refcount. Up to 3 double-IV AES-256-CBC transforms sit inline in the hot slot; layer crypto, gateway framing, endpoint reassembly, and socket writes all run unlocked. On teardown, the shard marks the cold slot retired and drops the table reference. When the last in-flight worker drops the refcount to zero, it wipes the `LayerCipher` key schedules, frees pending fragment leases, and returns the slot index to the free list.

## Sharded ECIES ratchet and tunnel streaming

`garlic.RatchetManager` splits ECIES state across `Workers(maxSessions)` shards. Outbound sends hash `binary.LittleEndian.Uint64(peer[:8]) % uint64(len(shards))`. Because inbound `ExistingSession` packets carry no sender hash, shards publish tag changes through `TagObserver` into a 64-shard tag table indexed by `tag[0] & 63`. Packets without a matching tag route by their decoded X25519 ephemeral key so all eight Elligator2 encodings of one key hit the same shard and replay cache.

`TunnelNetwork` (`dataplane/internal/streaming/tunnel/`) demuxes `ProtocolStreaming (6)` by `(localPort, remotePort, ReceiveStreamID, SendStreamID)` and stamps `InboundNetwork` for inbound handshakes. Multi-leg dialing runs offset groups over one `tunnelConn` and `localID` so the responder can deduplicate legs across domains; `DialPinned` locks a stream to one network. `NotifyPathMigrated` updates `ConnectionState()`, softens RTO backoff, and enters a short migration grace window. A single maintenance goroutine drives all active connection queues, pacing and retry heaps, delayed ACK timers, and telemetry observers.
