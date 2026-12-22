# Garlic, Streaming & Datagrams

This document specifies IVNP's end-to-end destination protocols in Layer L4 (`dataplane`): the `ECIES-X25519-AEAD-Ratchet` session engine (including post-quantum ML-KEM hybrids), the I2P Streaming protocol (`Protocol 6`), and the four I2P Datagram protocols (`Protocols 17..20`).

---

## 1. ECIES-X25519-AEAD-Ratchet (`dataplane/internal/garlic`)

End-to-end garlic sessions between destinations (and anonymous Noise-N garlic wrappers between routers) are implemented in `dataplane/internal/garlic/ecies` and coordinated by `dataplane/internal/garlic`.

### 1.1 Supported Handshake Suites (`handshake.go`, `hybrid.go`)

| LeaseSet2 Key Type | Suite Constant | Noise Protocol Name |
| :--- | :--- | :--- |
| `4` (`CryptoX25519`) | Standard ECIES | `Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256` |
| `6` (`CryptoMLKEM768X25519`) | PQ Hybrid 768 | `Noise_IKhfselg2_25519+MLKEM768_ChaChaPoly_SHA256` |
| `7` (`CryptoMLKEM1024X25519`) | PQ Hybrid 1024 | `Noise_IKhfselg2_25519+MLKEM1024_ChaChaPoly_SHA256` |

Default `LeaseSet2` encryption key types depend on the network profile. Public `I2PNetwork` (`netId = 2`) and `NetworkProfilePublic` advertise `{CryptoMLKEM768X25519 (6), CryptoX25519 (4)}` by default (matching Proposal 169 anonymity-set conventions while maintaining legacy X25519 interoperability), accepting inbound `NewSession` packets in `{6, 7, 4}` order and selecting outbound keys in `{6, 7, 4}` priority. Private and dedicated profiles (`NetworkProfileDedicated`, `NetworkProfileDirect`, `NetworkProfileClient`, including `IVNPNetwork` `netId = 105`) default to post-quantum-only `{CryptoMLKEM1024X25519 (7), CryptoMLKEM768X25519 (6)}` (`[7, 6]`), preferring `ML-KEM-1024` with `ML-KEM-768` fallback and failing closed against X25519-only peers.

Callers may override per-destination keys via `ivnp.WithCryptoTypes(...)` / `DestinationPolicy.CryptoTypes` (ephemeral embedded destinations, using root-exported `ivnp.CryptoMLKEM1024X25519`, `ivnp.CryptoMLKEM768X25519`, and `ivnp.CryptoX25519` without importing `foundation`) or router-wide defaults via `ivnp.WithLeaseSetEncTypes(...)` or `[router] lease_set_enc_types` (comma-separated values without spaces, e.g. `7,6` or `6,4`). On outbound negotiations, mixed policies containing `CryptoX25519` keep all supported suites `{6, 7, 4}` available while promoting `CryptoMLKEM1024X25519` ahead of `CryptoMLKEM768X25519` whenever type 7 is preferred (preventing silent PQ-to-X25519 downgrades and preserving SAM `i2cp.leaseSetEncType` interoperability); PQ-only policies that omit `CryptoX25519` enforce fail-closed outbound PQ selection and reject legacy ElGamal LS1 and unbound `CryptoX25519`. Unbound one-way datagrams (`ProtocolRaw` / `!repliable`) continue using the remote `CryptoX25519` key when present and permitted by outbound policy because unbound messages receive no `NewSessionReply` ciphertext; on PQ-only `[7, 6]` profiles, unbound one-way `ProtocolRaw` datagrams still rely on classical X25519 `es` DH confidentiality (while carrying ML-KEM-1024 `e1` framing overhead, since there is no NSR), so use `Datagram2` or `Datagram3` for post-quantum datagram confidentiality. Per-suite handshake telemetry is exported via `ivnp_garlic_ecies_new_session_{sent,received}_{x25519,mlkem768,mlkem1024}_total`.

### 1.2 Handshake Message Formats: New Session (NS) & New Session Reply (NSR)

```mermaid
sequenceDiagram
    participant Alice as Alice (Initiator)
    participant Bob as Bob (Responder)

    Note over Alice,Bob: Pre-Message: MixHash(nil), MixHash(BobStaticPub)
    Alice->>Bob: 1. NewSession (NS): Elg2(e)[32B] || [AEAD(ML-KEM EncapsKey)] || AEAD(AliceStaticPub)[48B] || AEAD(DateTime + Cloves)
    Note over Bob: Two-Phase Candidate Validation:<br/>Verify bundled LeaseSet2 matches AliceStaticPub before CommitNew
    Bob->>Alice: 2. NewSessionReply (NSR): ReplyTag[8B] || Elg2(re)[32B] || [AEAD(ML-KEM Ciphertext)] || EmptyTag[16B] || AEAD(Cloves)
    Note over Alice,Bob: Split chaining key into directional TagSets (AB and BA)
    Alice->>Bob: 3. ExistingSession (ES): SessionTag[8B] || ChaCha20-Poly1305(Cloves, nonce=tagIndex, AD=SessionTag)
```

1. **New Session (`NS`)**:
   - Alice generates an Elligator2-encodable X25519 ephemeral keypair (`GenerateElligator2X25519`), writes the 32-byte representative `elg2`, calls `MixHash(elg2)`, and mixes `ECDH(e, rs)`.
   - For post-quantum hybrid suites (`HybridInitiator`), Alice generates an ephemeral FIPS-203 ML-KEM encapsulation key (`1184B` for ML-KEM-768, `1568B` for ML-KEM-1024) and encrypts it with `EncryptAndHash`.
   - **Static Key Section (48 bytes)**: For bound sessions, Alice encrypts her 32-byte static X25519 public key (`s`) and mixes `ECDH(s, rs)`. For unbound one-shot messages (`BuildUnboundNewSession`), Alice encrypts 32 zero bytes without performing a second DH.
   - **Payload Section**: Encrypted via `EncryptAndHash`. `ParseNewSession` enforces that the payload begins with a 7-byte `BlockDateTime` (`0x00`) within `-300s..+120s` of local clock time.
2. **New Session Reply (`NSR`)**:
   - From the NS chaining key `ck`, Bob derives an 8-byte `ReplyTag` via `HKDF(ck, "", "SessionReplyTags")` followed by `HKDF(tagSetKey, "", "SessionTagKeyGen")[:8]`.
   - Bob calls `MixHash(replyTag)`, writes his 32-byte Elligator2-encoded ephemeral public key `re`, calls `MixHash(re)`, and mixes `ECDH(re, e)`.
   - For post-quantum hybrid suites, Bob encapsulates against Alice's ML-KEM key, encrypts the ciphertext (`1088B` or `1568B`) via `EncryptAndHash`, and calls `MixKey(kemSharedSecret)`.
   - Bob mixes `ECDH(re, s)`, writes a 16-byte empty key-section tag (`EncryptAndHash(nil)`), splits the chaining key via `splitWithRoot` into `(splitRoot, abKey, baKey)`, and seals the NSR payload with a key derived via `HKDF(baKey, "", "AttachPayloadKDF")` using the handshake hash `h` as AD.

### 1.3 Two-Phase Inbound `NewSession` Commit & Reply Ordering Gate

A subtle vulnerability in naive ECIES implementations occurs if an unauthenticated or replayed `NewSession` packet immediately overwrites an active peer session or pollutes the global tag table before the sender's identity is verified. IVNP prevents this with three mechanisms in `dataplane/internal/garlic/ecies/ratchet.go` and `dataplane/internal/router/data_plane.go`:

1. **Two-Phase `NewSessionCandidate`**:
   - `ReceiveNewSessionCandidate` decrypts the inbound `NewSession` and verifies its `DateTime` block **without mutating any session or tag table state**.
   - `GarlicReceiver` inspects the decrypted garlic cloves (`pendingCloves`, up to 16) for a bundled `DatabaseStore` carrying the peer's `LeaseSet2`.
   - Only after `leaseSetMatchesRatchetStatic` confirms that the signed `LeaseSet2` advertises the exact X25519 static key from the NS handshake does `GarlicReceiver` invoke `CommitNew(candidate)` (or `RetainNew(candidate)` when an existing session is still within its retention window: `unconfirmedNewSessionBurstAge = 1s` before the session is confirmed by a `NewSessionReply` or `ExistingSession` packet, and `newSessionRestartAge = 2m` once confirmed).
2. **New Session Replay Cache**:
   - Each authenticated `NewSession` reserves its ephemeral key, decoded from the Elligator2 representative (`garlicecies.NewSessionKey`). The two unused high bits and the second representative `1/(2r)` give every key eight byte-distinct encodings; all of them map to one reservation and are rejected with `ErrRatchetReplay`.
   - A reservation lasts for `max(ReplayLifetime, DateTime acceptance)`, where the `DateTime` block is accepted from 300 s before to 120 s after local time. A replay is therefore rejected for as long as its timestamp would still validate.
   - Reservations sit in eight expiry buckets (`replay_filter.go`), each covering one sixth of the longest reservation, so expiry releases whole buckets without scanning live keys and a key may stay reserved up to one bucket span past its deadline. The cache holds at most `MaxReplays` keys per Destination (default `16384`, split evenly across ratchet shards). When it is full, further `NewSession` packets are refused with `ErrRatchetReplayFull` before any DH work until reservations expire; live reservations are never evicted.
3. **Inbound Reply Ordering Gate (`ReserveInboundReply` / `ReserveRatchetReply`)**:
   - When an inbound NS commits and requires a `NewSessionReply`, `ReserveInboundReply` installs a reservation gate (`ratchetReplyHoldTimeout = 5s`).
   - Any concurrent outbound application packets for that peer wait on `gate.done` until the NSR frame has been dispatched (`ReleaseRatchetReply: true`), guaranteeing that the remote initiator receives the NSR handshake completion before receiving `ExistingSession` tags derived from it.
4. **Simultaneous `NewSession` Glare Convergence**:
   - When two destinations with no active session send `NewSession` packets to each other concurrently, both peers commit a responder session before either `NewSessionReply` arrives.
   - `RatchetManager` allocates monotonic per-shard sequence numbers under `m.mu` before unlocked `NewSession` cryptography (`encrypt` -> `finishEncryptNew`) and on committed responder sessions (`CommitNewSession`). In `finishReceiveReply`, a session `old` for `pending.peer` is eligible for retention only when `sessionLive(old, now)` holds (not terminated, `old.expires >= now`, and both `old.inbound` and `old.outbound` tagsets remain non-nil and unexpired) and `old.seq > pending.seq`. Under those conditions, the peer retains `old` whenever `old.initiator` is true (preventing a delayed stale `NewSessionReply` from downgrading a newer initiator session), `old.confirmed` is true, or `bytes.Compare(m.owner[:], pending.peer[:]) > 0`; otherwise the lexicographically smaller local destination hash installs its initiator session and requests a confirmation reply (`ReplyRequested: true`).
   - When the peer retains `old`, `adoptGlareInboundLocked` best-effort transfers the discarded initiator session's inbound tagset onto the tail of `old.inbound.previous` (`glareDrain = true`, `glareInboundDrainLife = 10s`) whenever `MaxInboundTags` permits (without evicting live sessions or confirmed DH-ratchet previous sets, and wiping `windowScratch` immediately on exit). While draining, `glareDrain` tagsets keep their pre-derived `InitialTagWindow` without deriving speculative lookahead tags or failing authenticated packets on tag exhaustion, and `finishReceiveExisting` delivers decrypted in-flight peer replies (such as a streaming `SYN-ACK`) while suppressing `NextKey` DH mutations, `ACKs`, `ACKRequests`, `ReplyRequested`, `Terminated`, `confirmed`, and session expiry extension. Both peers deterministically converge on the same canonical tag set without waiting for a streaming RTO retransmission.

### 1.4 Symmetric & DH Ratchets and Single-Use Tag Consumption (`ratchet.go`, `ratchet_window.go`)

- **TagSet Initialization (`newTagSet`)**: Derives `rootKey` and `tagKey` via `"KDFDHRatchetStep"`, then `"TagAndKeyGenKeys"` and `"STInitialization"` to produce `(nextRoot, tagChain, tagConstant, keyChain)`.
- **Per-Message Ratchet (`deriveEntry`)**: Advances `tagChain` with `"SessionTagKeyGen"` to produce an 8-byte `SessionTag`, and steps `keyChain` with `"SymmetricRatchet"` to produce a 32-byte message key (`ChaCha20-Poly1305` with 12-byte nonce `0x00000000 || LE64(index)` and the 8-byte tag as AD).
- **Growing Circular Receive Window (`receiveTags`)**: A new receive tagset pre-derives `DefaultInitialTagWindow = 64` tags on public profiles (or `InitialTagWindow = 256` with `TagLookahead = 1024` on dedicated/direct throughput profiles, sized above `DedicatedStreamingProfile`'s 512-packet congestion window so burst loss and RTO waves cannot overrun the initial receive window before `highWater` advances). Its forward window grows with the indices the peer uses, up to `TagLookahead` (`DefaultTagLookahead = 512` on public), and the ring (`2*window + 1` slots) grows geometrically with a bounded per-manager free list (`maxReceiveTagPool = 16`, best-fit selection and smallest-eviction replacement) so steady-state DH rotations reuse wiped ring slices without reallocating. Growth only takes free budget. When `MaxInboundTags` is unset, `InboundTagBudget` derives the Destination's budget from `MaxSessions` as `MaxSessions*2*initialWindow + 4*lookahead` (34816 tags for the default 256 sessions), so every shard can hold its share of `MaxSessions` at the initial window.
- **Session Admission and Eviction**: Installing a session, from an authenticated bound `NewSession` or from the `NewSessionReply` to a local `NewSession`, never fails for lack of capacity. When a shard is at its share of `MaxSessions` or its tag budget is short, it evicts terminated sessions first, then unconfirmed sessions, then the least recently used session (the earliest idle expiry). Before evicting sibling sessions or shrinking a rotated window, an inbound DH replacement reclaims oldest superseded entries on its own `previous` chain first.
- **Single-Use Tag Consumption**: When an `ExistingSession` packet matches an 8-byte tag in `Open`, the tag is **removed from the lookup index before AEAD tag verification runs**. If the ciphertext is corrupted or tampered with, the packet fails immediately and can never be replayed or fall through to Elligator2 `NewSession` trial decryption.
- **Automatic DH Ratchet (`NextKey` block `0x07`)**: Initiated automatically after `automaticDHRatchetMessages = 4096` messages (or on explicit `RequestDH`), exchanging fresh X25519 keys (`XDHRatchetTagSet`) and keeping at most `maxPreviousInboundSets = 2` replaced inbound tagsets alive for up to `previousSetLife = 3m` to absorb reordered packets without exhausting `MaxInboundTags`.
- **Sharded `RatchetManager` (`garlic/ratchet.go`)**: Partitions peer sessions across `parallelism.Workers(maxSessions)` shards while maintaining a 64-way sharded tag index (`tagShards [64]ratchetTagShard`) via `TagObserver` callbacks so inbound 8-byte tag lookups route directly to the owning shard.

### 1.5 One-Time Reply Tags, Router Garlic & I2CP Gzip Framing

- **`ReplyKeyRegistry` (`reply_keys.go`, `one_time_reply.go`)**: Stores up to `4096` single-use `(8B tag, 32B key)` pairs (`TTL = 2m`) for encrypted `DatabaseLookup` and `ShortTunnelBuild` replies. `OpenOneTimeReplyExistingSession` opens the reply with zero nonce and the 8-byte tag as AD, permitting only `DatabaseStore`, `DatabaseSearchReply`, `TunnelBuildReply`, and `ShortTunnelBuildReply` cloves.
- **Anonymous Router Garlic (`router_message.go`)**: Encrypts router-to-router garlic cloves (such as paired inbound tunnel builds sent to an IBGW) using one-shot `Noise_N_25519_ChaChaPoly_SHA256` (`SealRouterMessage` / `OpenRouterMessage`, `routerMessageMaxSkew = 5m`).
- **I2CP 10-Byte Gzip Payload Framing (`dataplane/internal/router/data_plane.go`)**: Application payloads carried inside destination `I2NPData` (type 20) cloves use the standard I2CP RFC 1952 gzip header overlay (`0x1f 0x8b || 0x08 || 0x00 || fromPort[2, BE] || toPort[2, BE] || 0x02 || protocol[1]`, followed by raw DEFLATE payload, CRC32, and uncompressed `ISIZE` up to `foundation.I2NPI2PDMaxPayload = 65535`).

---

## 2. I2P Streaming Protocol (`dataplane/internal/streaming`)

I2P Streaming (`ProtocolStreaming = 6`) provides reliable, ordered, congestion-controlled byte streams (`net.Conn` and `net.Listener`) over destination garlic sessions.

### 2.1 22-Byte Streaming Packet Wire Format (`packet.go`, `encode.go`)

```
Offset   0                   4                   8                   12
         ┌───────────────────┬───────────────────┬───────────────────┬───────────────────┐
         │ SendStreamID (4B) │ RecvStreamID (4B) │ SequenceNum (4B)  │ AckThrough (4B)   │
         ├─────────┬─────────┴───────────────────┴─────────┬─────────┼───────────────────┤
         │NACKCnt1B│ NACKs (4B × NACKCount)                │ResendDly│ Flags (2B, BE)    │
         ├─────────┴─────────┬─────────────────────────────┴─────────┴───────────────────┤
         │ OptionsLen(2B,BE) │ Options (Variable, Canonical Order)   │ Payload (<=3050B) │
         └───────────────────┴───────────────────────────────────────┴───────────────────┘
```

#### Flags & Canonical Option Order

Options are serialized and parsed in bit-order of the `Flags` field (`MaxPacketSize = 3072` on public I2P, `MaxExtendedPacketSize = 15360` on dedicated profiles, `HeaderLen = 22`):

| Flag Bit | Mask | Constant | Option Wire Field (If Present) |
| :--- | :--- | :--- | :--- |
| Bit 0 | `0x0001` | `FlagSynchronize` | None (initiates stream) |
| Bit 1 | `0x0002` | `FlagClose` | None (graceful half-close / FIN) |
| Bit 2 | `0x0004` | `FlagReset` | None (abrupt termination / RST) |
| Bit 3 | `0x0008` | `FlagSignatureIncluded` | `Signature[sigLen]` (last field in options; computed with signature bytes zeroed) |
| Bit 5 | `0x0020` | `FlagFromIncluded` | `From[Identity.EncodedLen()]` |
| Bit 6 | `0x0040` | `FlagDelayRequested` | `DelayRequested[2B, BE]` (milliseconds; `>= 60000` signals choke) |
| Bit 7 | `0x0080` | `FlagMaxPacketSize` | `MaxPacketSize[2B, BE]` (public local `3050`, dedicated local `15338`, peer fallback `1730`, min `512`) |
| Bit 10 | `0x0400` | `FlagNoACK` | None (`AckThrough` field ignored) |
| Bit 11 | `0x0800` | `FlagOfflineSignature` | `Expires[4B] \|\| TransientType[2B] \|\| TransientPubKey \|\| MasterSig` |

### 2.2 SYN Target-Hash Replay Protection (`tunnel/tunnel.go`)

Because a `SYN` packet carries the initiator's `From` identity and signature, a malicious destination could replay an intercepted `SYN` packet to a third destination unless the signature binds the intended recipient. Per the I2P streaming specification:

- When building an outbound `SYN` (`SendStreamID == 0`), `hashToNACKs(targetHash)` packs the 32-byte `foundation.Hash` of the remote destination into **8 four-byte NACK words** (`NACKCount = 8`) before signing the packet.
- On the responder, `nacksMatchHash(pkt.NACKs, localHash)` verifies that an inbound `SYN` contains the local destination's exact 32-byte hash in its NACK list and verifies the control signature (`verifyControl`, supporting `OfflineSignature` via `verifyTransient`) before allocating a stream.
- Inbound `SYN` processing checks `FastHandshakeObserver.TryPreparedHandshake(remote)` first; when a confirmed, usable route to `remote` is already installed, the stream finishes inline without consuming an asynchronous preparation slot. Otherwise it acquires one of `maxInboundSYNPrep = 8` preparation permits and runs `HandshakeObserver.PrepareHandshake` off the delivery worker, so the control plane prepares the reply route while the handshake completes. A retransmitted `SYN` for a pending `(From, ReceiveStreamID)` pair is deduplicated against the pending preparation, and repeated duplicate `SYN`s while the server's `SYN-ACK` remains unacknowledged trigger `SilentRouteRotator.RotateSilent()` once `syncRetries >= 2` so the reply path rotates away from a stale inbound lease.
- Permits are bounded per remote destination and evictable, because route preparation for a peer without a resolvable LeaseSet can block for the whole handshake timeout. One `From` destination holds at most `maxInboundSYNPrepPerPeer = 2` permits; further `SYN`s from it return `ErrTunnelBackpressure` and rely on the initiator's retransmission. When all permits are held, a new `SYN` cancels the oldest pending preparation and takes its permit, so stalled peers cannot block new inbound streams. Evicted preparations count against `maxInboundSYNPrepRunning = 16` until they observe cancellation; beyond that bound new `SYN`s are refused with `ErrTunnelBackpressure`.
- **Direct-First Happy Eyeballs Path Racing (`DirectFallbackDialer`)**: When a destination enables `PathDirectFirst` or `PathDirectOutbound`, `StreamingTunnelSender.PrepareDirectFallback` installs two transient probe routes via `PreparedRouteSender.InstallProbeRoute` without displacing the active route table: a 0-hop direct probe targeting the peer's `Lease[0]` gateway and a relayed fallback probe targeting a distinct relayed gateway in `Lease[1..]`. `TunnelNetwork.dialDirectFallback` launches the primary leg at `t = 0` and starts the fallback leg either immediately on a synchronous primary transport failure or after `FallbackDelay` (default `250ms`). A shared atomic winner gate promotes only the first winning probe via `PromoteProbeRoute` and retires the losing probe via `RetireProbeRoute` with drain-before-wipe key clearing. When the relayed leg beats a blocked direct leg, the sender caches the remote destination in `directFailed` for `FailureTTL` (default `2m`) so subsequent dials skip straight to the relayed path. On standalone `PathDirectFirst` destinations on dedicated Veil networks, `onRelayedEstablished` triggers `DirectPunchCoordinator.MaybeStartPunch` over reserved protocol `240` (`ProtocolDirectControl`) to perform mid-stream Public-to-NAT reverse-connect or Cone-to-Cone VQUIC hole punching, upgrading active connections via `PromoteDirectRoute` and `TunnelNetwork.NotifyPathMigrated` (see [VTLS & VQUIC Specification Section 10](vtls-vquic-spec.md#10-vquic-passive-nat-observation-coordinated-hole-punching--3-party-peer-test)).

### 2.3 TCB State Machine, RTO, Congestion Control & Pacing (`state.go`, `reliability.go`, `tunnel.go`)

```mermaid
stateDiagram-v2
    [*] --> StateClosed
    StateClosed --> StateSynSent: Outbound Dial (Send SYN)
    StateClosed --> StateSynReceived: Inbound SYN (Send SYN+ACK)
    StateSynSent --> StateEstablished: Recv SYN+ACK
    StateSynReceived --> StateEstablished: Recv ACK / Data
    StateEstablished --> StateFinWait: Local Close (Send CLOSE)
    StateEstablished --> StateCloseWait: Recv CLOSE
    StateCloseWait --> StateClosed: Local Close (Send CLOSE)
    StateFinWait --> StateClosed: Recv CLOSE + ACK
    StateSynSent --> StateReset: Recv RESET / MaxResends
    StateSynReceived --> StateReset: Recv RESET / MaxResends
    StateEstablished --> StateReset: Recv RESET / MaxResends
```

- **Jacobson/Karels `RTOEstimator`**: `InitialRTO = 9s` (public) or `1.5s` (dedicated profile), `MinRTO = 100ms` (public) or `50ms` (dedicated profile), `MaxRTO = 60s`. `Observe(sample)` ignores retransmitted packets (Karn's rule), seeds initial `SRTT` from the un-retransmitted `SYN`/`SYN-ACK` handshake flight, and updates `SRTT`, `RTTVAR`, and `RTO = clamp(SRTT + max(4*RTTVAR, floorMargin), minRTO, 60s)`, where `floorMargin` is `max(SRTT/4, 10ms)` on public I2P and `max(3*SRTT/4, 25ms)` when `WideRTOMargin` is enabled on dedicated profiles (absorbing single-hop TCP/TLS record retransmissions without spurious Streaming timeouts). Timeout expiration doubles `RTO` up to `60s` (`Backoff()`), or caps at `6s` (`BackoffCapped(6s)`) while `SilentRouteRotator` actively rotates outbound handshake routes. Whenever an ACK acknowledges previously unacknowledged data, `ResetBackoff()` restores the base Jacobson/Karels `RTO` (RFC 6298 Section 5.3) without feeding ambiguous retransmitted RTT samples into `SRTT`/`RTTVAR`.
- **`CongestionWindow` & Dedicated `StreamingProfile`**:
  - Public I2P (`StreamingProfile{}` zero value) uses `MaxPacketSize = 3072` (`3050` B payload), `InitialWindow = 3`, `MinWindow = 1`, `MaxWindow = 128`, `ReadQueue = 256`, `SendQueue = 128`, `MaxResends = 8`, immediate per-packet ACKs, and Reno `0.5` `FastRecovery()`.
  - Dedicated networks (`DedicatedStreamingProfile()`) stay 100% wire-compatible with I2P Streaming protocol `6` while raising local defaults to `MaxExtendedPacketSize = 15360` (`15338` B payload, automatically negotiated down to `min(local, peer)` via `FlagMaxPacketSize` when interoperating with `3050` B or `1730` B peers), `InitialWindow = 32`, `MaxWindow = 512`, `ReadQueue = 1024`, `SendQueue = 512` (with per-peer delivery shard capacity `>= 1024` and a dedicated high-priority `ackDeliveryQueues` lane so bare ACKs never block behind bulk data writes), delayed/piggybacked ACKs (`8` in-order packets or `2ms` timer, cleared whenever outbound data piggybacks `AckThrough`), opt-in RFC 9438 CUBIC congestion avoidance (`Cubic: true` on `netId != 2`, while public `netId == 2` keeps Reno), gentle `0.7` `FastRecovery()` (including first-retry RTO recovery before collapsing to `MinWindow` on repeated loss), `InitialRTO = 1.5s`, `MinRTO = 50ms`, `MaxRetries = 10`, `WideRTOMargin = true`, and `SoftBackpressure` (emitting standard `FlagDelayRequested` pause options and parking contiguous reordered chunks for `Read()` drain instead of sending `RESET` to slow readers).
- **Selective NACKs, RFC 6582 Recovery & Pooled Receives**: Out-of-order packets within `MaxWindow` of `recvNext` are buffered in the `reordered` ring. Outbound ACKs list up to `min(MaxWindow, 255)` missing sequence numbers (bounded by the 1-byte wire `NACKCount`) in the `NACKs` array. When processing inbound ACKs in `acknowledgeWithRTTLocked`, the sender builds a stack-local 2048-bit (`[32]uint64`) NACK lookup bitset (`nackBits`) for `O(1)` gap membership checks across spans up to 2048 packets. When an unacknowledged outbound packet accumulates `3` NACK reports (`pending.nacks == 3`), `maintain()` triggers an immediate fast retransmit and enters `FastRecovery()` at most once per recovery flight (`inRecovery` / `recoverySeq`). Delivered receive chunks are backed by `pool.Lease` slabs released when `Read()` finishes consuming each chunk.
- **Bounded Pipelined Writes & Quantum Pacing**: Rather than bursting a full window into a tunnel at once or stalling `Write()` on every single segment, `Write()` pipelines up to `min(cwnd, max(2 * paceQuantum, 16))` segments into the bounded outbound queue while `maintain()` enforces three-tier pacing-heap caps and schedules outbound data packets on a min-heap (`sendSchedule`) using quantum pacing bursts spaced by `clamp(rtt / (cwnd * 8), 25µs, 10ms)` on public networks (or unpaced below `2ms` RTT with no `25µs` floor when `DisableMinPaceFloor` is enabled on dedicated profiles), dispatching due requests immediately upon enqueue when the schedule permits and clearing any pre-RTT pacing timestamp when the handshake completes. Bare ACKs are marked unpaced and expendable so receiver-side acknowledgments never stall behind pacing or abort the connection under transient send-queue pressure, and outbound data writes piggyback selective `NACKs` alongside `AckThrough` within `peerMaxPayloadSize`.
- **Per-Peer Inbound Stream Cap**: Each inbound stream can buffer up to `ReadQueue` (default `256`) delivered chunks plus `MaxWindow = 128` reordered packets of up to `MaxPacketSize = 3072` bytes, about 1.18 MB. One remote `From` destination holds at most `maxInboundStreamsPerPeer = 32` registered inbound streams, which bounds that peer's buffered data to about 38 MB at the default read queue. A `SYN` for a new stream beyond the cap returns `ErrTunnelBackpressure` before route preparation and allocates no stream; the initiator's retransmission succeeds once one of its streams closes. A retransmitted `SYN` for an already registered stream is still answered. Streams in graceful half-close count until they are released.

---

## 3. I2P Datagram Protocols (`dataplane/internal/datagram`)

IVNP supports all four I2P datagram protocols (`MaxSendDatagramSize = 32768`, `MaxReceiveDatagramSize = 62690`):

| Protocol Number | Name | Root Constructor | Source Identity | Signature & Replay Properties |
| :--- | :--- | :--- | :--- | :--- |
| `17` | **Datagram1** (`V1`) | `Destination.ListenPacket` (`*PacketConn`) | Full `Identity` (`391+` B) | Signs `Payload` directly (or `SHA256(Payload)` for legacy DSA-SHA1). Does **not** bind recipient hash; vulnerable to cross-destination replay. |
| `18` | **Raw** (`Raw`) | `Destination.ListenUnauthPacket` (`*UnauthPacketConn`) | None (`0` B overhead) | Zero header, unauthenticated payload. Encrypts every packet with an unbound X25519 `NewSession` to preserve sender unlinkability. |
| `19` | **Datagram2** (`V2`) | `Destination.ListenPacket` (`*PacketConn`) | Full `Identity` (`391+` B) | Signs `targetDestHash[32] \|\| Flags[2] \|\| [Options] \|\| [OfflineSig] \|\| Payload`. Prevents cross-destination replay and supports offline transient keys. |
| `20` | **Datagram3** (`V3`) | `Destination.ListenUnauthPacket` (`*UnauthPacketConn`) | 32-byte `Hash` (`34+` B) | Unsigned at datagram layer; reuses established `ECIES-X25519-AEAD-Ratchet` `ExistingSession` state without per-packet `LeaseSet2` bundling or Ed25519 signing. Recommended for high-rate, low-latency datagrams. |

### `Datagram2` (Protocol 19) Wire Layout (`modern.go`)

```
┌───────────────────────────┬──────────────────┬──────────────────┬──────────────────┬─────────┬───────────┐
│ From Identity (391+ B)    │ Flags (2B, BE)   │ [Options]        │ [OfflineSig]     │ Payload │ Signature │
│                           │ Low nibble = 0x2 │ If flags & 0x10  │ If flags & 0x20  │         │ (64B Ed)  │
└───────────────────────────┴──────────────────┴──────────────────┴──────────────────┴─────────┴───────────┘
```

When `PacketConn` receives a `Datagram2` delivery, `V2.VerifyTargetAt(localDestinationHash, time.Now())` reconstructs the preimage prefixed with the local destination's 32-byte `Hash`, checks any `OfflineSignature` expiration against current time, verifies the signature, and confirms that `V2.From.Hash() == delivery.From`.
