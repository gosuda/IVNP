# Garlic, Streaming, and Datagrams

End-to-end destination protocols in Layer L4 (`dataplane`): `ECIES-X25519-AEAD-Ratchet` (with post-quantum ML-KEM hybrids), I2P Streaming (`Protocol 6`), and the I2P Datagram protocols (`17..20`, plus session-authenticated `241`).

## ECIES-X25519-AEAD-Ratchet

### Suites and defaults

| LeaseSet2 key type | Suite | Noise protocol |
| --- | --- | --- |
| 4 (`CryptoX25519`) | Classic ECIES | `Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256` |
| 6 (`CryptoMLKEM768X25519`) | PQ Hybrid 768 | `Noise_IKhfselg2_25519+MLKEM768_ChaChaPoly_SHA256` |
| 7 (`CryptoMLKEM1024X25519`) | PQ Hybrid 1024 | `Noise_IKhfselg2_25519+MLKEM1024_ChaChaPoly_SHA256` |

Public I2P (`netId = 2`, `NetworkProfilePublic`) advertises `{6, 4}` (`MLKEM768` + `X25519`) by default to match Proposal 169 anonymity-set conventions while keeping X25519 interoperability. Inbound `NewSession` packets try `{6, 7, 4}` and outbound dials prefer `{6, 7, 4}`. Dedicated, direct, and client profiles (including `ivnp_net`, `netId = 105`) default to PQ-only `{7, 6}` (`MLKEM1024` + `MLKEM768`) and fail closed against X25519-only peers.

Override per destination with `ivnp.WithCryptoTypes(...)` (using `ivnp.CryptoMLKEM1024X25519`, `ivnp.CryptoMLKEM768X25519`, `ivnp.CryptoX25519`) or router-wide via `ivnp.WithLeaseSetEncTypes(...)` / `[router] lease_set_enc_types` (comma-separated without spaces, e.g. `7,6` or `6,4`). Mixed policies containing `CryptoX25519` keep `{6, 7, 4}` open while promoting `MLKEM1024` ahead of `MLKEM768` when type 7 is preferred; PQ-only policies reject legacy ElGamal LS1 and unbound `CryptoX25519`.

Unbound one-way datagrams (`ProtocolRaw`) never receive a `NewSessionReply` ciphertext. Even on a `{7, 6}` profile they still rely on classical X25519 `es` DH confidentiality (while paying ML-KEM-1024 `e1` framing overhead). Use `Datagram2` or `Datagram3` if you need post-quantum datagram confidentiality. Per-suite handshake counts are exported as `ivnp_garlic_ecies_new_session_{sent,received}_{x25519,mlkem768,mlkem1024}_total`.

### Handshake flow

Both sides initialize with `MixHash(nil)` and `MixHash(BobStaticPub)`.

1. `NewSession` (NS): Alice generates an Elligator2-encodable ephemeral X25519 key, writes the 32-byte representative `elg2`, calls `MixHash(elg2)`, and mixes `ECDH(e, rs)`. Hybrid suites next seal an ephemeral FIPS-203 ML-KEM encapsulation key (1184 B for 768, 1568 B for 1024) via `EncryptAndHash`. Bound sessions seal Alice's 32-byte static X25519 public key (48 B) and mix `ECDH(s, rs)`; unbound one-shot sends seal 32 zero bytes with no second DH. The payload must begin with a 7-byte `BlockDateTime` (`0x00`) within `-300s..+120s` of local time.
2. `NewSessionReply` (NSR): From the NS chaining key `ck`, Bob derives an 8-byte `ReplyTag` via `"SessionReplyTags"` and `"SessionTagKeyGen"`, mixes `replyTag` and his Elligator2 ephemeral `re`, and mixes `ECDH(re, e)`. Hybrid suites encapsulate against Alice's ML-KEM key, seal the ciphertext (1088 B or 1568 B), and mix the KEM shared secret. Bob then mixes `ECDH(re, s)`, writes a 16-byte empty key-section tag (`EncryptAndHash(nil)`), splits `ck` into `(splitRoot, abKey, baKey)`, and seals the NSR payload under `HKDF(baKey, "", "AttachPayloadKDF")` with handshake hash `h` as AD.
3. `ExistingSession` (ES): `sessionTag[8] || ChaCha20Poly1305(cloves, nonce = 0x00000000 || LE64(tagIndex), AD = sessionTag)`.

### Session admission, replay defense, and glare

`dataplane/internal/garlic/ecies/ratchet.go` and `dataplane/internal/router/data_plane.go` guard `NewSession` handling against both untrusted overwrites and handshake ordering races:

- `ReceiveNewSessionCandidate` decrypts the NS and validates `DateTime` without touching any session or tag table. `GarlicReceiver` scans up to 16 decrypted cloves for a bundled `LeaseSet2` and checks that its advertised X25519 static key matches the NS before committing (or retaining an existing session inside its retention window: 1s unconfirmed, 2m confirmed).
- Every decoded NS ephemeral key reserves a single canonical slot covering all eight byte-distinct Elligator2 encodings (the two high padding bits plus the second representative `1/(2r)`). Reservations last `max(ReplayLifetime, DateTime acceptance)` (`-300s..+120s`) across eight expiry buckets (default 16384 per destination, split across shards). When full, new NS packets fail with `ErrRatchetReplayFull` before any DH work instead of evicting live reservations.
- When an inbound NS needs an NSR, `ReserveInboundReply` holds concurrent outbound packets for that peer for up to 5s until the NSR dispatches. That keeps `ExistingSession` tags from arriving ahead of the NSR that creates them.
- When both destinations have no session and send `NewSession` at the same time, both commit responder sessions before either `NSR` arrives. Monotonic per-shard sequence numbers resolve the glare when `NSR` lands: an existing live responder session newer than the pending initiator stays active if it is already an initiator, already confirmed, or the local destination hash is lexicographically greater than the peer's. Otherwise the lower hash installs its initiator session and asks for confirmation. When the existing session wins, the discarded initiator's inbound tagset moves best-effort onto a 10s drain chain (`glareDrain`) so in-flight peer replies like a streaming `SYN-ACK` still decrypt and deliver without mutating DH or confirmation state.

### Outbound recovery after route silence

When the router retires a silent route, `RefreshOutbound` keeps the peer’s receive tags but stops using that session for sends. Each write on the replacement route starts a `NewSession` until the peer responds. Preparing a packet does not confirm delivery. If the local send fails or the packet is lost, the next write still takes the handshake path. The manager divides `MaxSessions` among shards. Pending handshakes share the slots in their shard and expire after `ReplayLifetime`. One recovering peer can use at most half the slots in its own shard, rounded up. For example, if 16 total slots are split evenly across two shards, each shard has eight slots and can retain at most four recovery attempts per peer. Other peers’ pending handshakes or expired attempts can leave fewer attempts available for replies. Once the peer reaches its limit or the shard’s pending table fills, each new write replaces that peer’s oldest recovery attempt. If the table is full and the peer has no recovery attempt to replace, the write fails rather than reusing the old session.

An `ExistingSession` packet that arrives before the first recovery write still delivers its payload but does not enable sends. If the peer kept its session, an `ExistingSession` packet that arrives after a recovery write and is accepted on that session enables sends again, even after the pending handshake expires. If the peer restarted, a `NewSessionReply` to any still-pending handshake started after the refresh installs the replacement. A reply to a handshake started before the refresh does not end recovery.

### Tag windows and DH ratcheting

Each tagset derives `(nextRoot, tagChain, tagConstant, keyChain)` via `"KDFDHRatchetStep"`, `"TagAndKeyGenKeys"`, and `"STInitialization"`, stepping `"SessionTagKeyGen"` for 8-byte tags and `"SymmetricRatchet"` for 32-byte keys.

Receive tagsets pre-derive 64 tags on public profiles, or 256 tags with 1024 lookahead on dedicated/direct profiles (large enough that burst loss inside a 512-packet streaming window won't overrun `highWater`). The circular receive ring grows geometrically up to `TagLookahead` (512 public) and recycles wiped ring slices through a 16-entry free list during DH rotations. Default `InboundTagBudget` is `MaxSessions*2*initialWindow + 4*lookahead` (34816 tags for 256 sessions). Installing an authenticated session never fails for lack of room: a shard reclaims superseded entries on its own `previous` chain first, then evicts terminated, unconfirmed, and LRU sessions.

Matching an 8-byte `ExistingSession` tag **removes the tag from the lookup index before AEAD verification runs**. A tampered ciphertext fails immediately and can't be replayed or fall through to Elligator2 trial decryption. DH ratcheting (`NextKey` block `0x07`) runs automatically every 4096 messages, keeping at most 2 previous inbound sets alive for 3m to absorb reordered packets.

### Reply keys and router garlic

Encrypted `DatabaseLookup` and `ShortTunnelBuild` replies use `ReplyKeyRegistry` (4096 entries, 2m TTL, zero nonce, 8-byte tag as AD), accepting only `DatabaseStore`, `DatabaseSearchReply`, `TunnelBuildReply`, and `ShortTunnelBuildReply` cloves. Router-to-router garlic (such as inbound tunnel builds sent to an IBGW) uses one-shot `Noise_N_25519_ChaChaPoly_SHA256` with a 5m clock skew window. Application payloads inside destination `I2NPData` (type 20) cloves use the 10-byte I2CP gzip header overlay (`0x1f 0x8b 0x08 0x00 || fromPort[2] || toPort[2] || 0x02 || proto[1]`, raw DEFLATE, CRC32, `ISIZE <= 65535`).

## I2P Streaming (`Protocol 6`)

I2P Streaming provides `net.Conn` and `net.Listener` over destination garlic (`dataplane/internal/streaming`).

Fixed header layout: `SendStreamID[4] || RecvStreamID[4] || SeqNum[4] || AckThrough[4] || NACKCount[1] || NACKs[4*NACKCount] || ResendDelay[1] || Flags[2, BE] || OptionsLen[2, BE] || Options || Payload`. Options appear in `Flags` bit order (`MaxPacketSize = 3072` public, `15360` dedicated):

| Bit | Mask | Flag | Option field |
| --- | --- | --- | --- |
| 0 | `0x0001` | `FlagSynchronize` | None |
| 1 | `0x0002` | `FlagClose` | None (FIN) |
| 2 | `0x0004` | `FlagReset` | None (RST) |
| 3 | `0x0008` | `FlagSignatureIncluded` | `Signature[sigLen]` (last option; signed with signature bytes zeroed) |
| 5 | `0x0020` | `FlagFromIncluded` | `From[Identity.EncodedLen()]` |
| 6 | `0x0040` | `FlagDelayRequested` | `DelayRequested[2, BE]` ms (`>= 60000` signals choke) |
| 7 | `0x0080` | `FlagMaxPacketSize` | `MaxPacketSize[2, BE]` (3050 public, 15338 dedicated, 1730 fallback, 512 min) |
| 10 | `0x0400` | `FlagNoACK` | None (`AckThrough` ignored) |
| 11 | `0x0800` | `FlagOfflineSignature` | `Expires[4] \|\| TransientType[2] \|\| TransientPubKey \|\| MasterSig` |

### SYN handling and direct-first racing

Because `SYN` includes the initiator's signed `From` identity, an intercepted `SYN` could be replayed to a different destination unless the signature binds the recipient. Outbound `SYN` (`SendStreamID == 0`) packs the target destination's 32-byte hash into 8 four-byte NACK words before signing; responders check that `NACKs` matches their own hash and verify the signature (including `OfflineSignature`) before allocating a stream.

When an inbound `SYN` arrives, an already-confirmed route finishes inline via `TryPreparedHandshake`. Otherwise the responder acquires one of 8 async preparation permits (capped at 2 per `From`, returning `ErrTunnelBackpressure` above that). If all 8 permits are busy, a new `SYN` cancels the oldest pending preparation so one unresolvable peer can't wedge accepts (evicted workers count against a 16-worker running cap until they exit). Duplicate `SYN`s while `SYN-ACK` is unacknowledged rotate the reply route after 2 retries. Each remote `From` is capped at 32 concurrent inbound streams (~38 MB worst-case buffering at default queue sizes).

On `PathDirectFirst` or `PathDirectOutbound` destinations, `PrepareDirectFallback` installs two transient probe routes (0-hop direct to `Lease[0]` and relayed fallback to a distinct gateway in `Lease[1..]`). The dialer fires direct at `t = 0` and fallback after 250ms (or immediately on synchronous direct failure), promoting the first winner and draining/retiring the loser. If relayed wins against a blocked direct leg, the peer is cached in `directFailed` for 2m. A successful direct promotion clears that evidence only while its exact confirmed installation remains active, so a concurrent retirement cannot erase a newer failure mark. On dedicated Veil networks, established relayed streams on standalone `PathDirectFirst` destinations trigger `DirectPunchCoordinator` over protocol 240 for mid-stream reverse-connect or Cone hole punching (see [VQUIC passive NAT observation, hole punching, and peer test](vtls-vquic-spec.md#vquic-passive-nat-observation-hole-punching-and-peer-test)).

### RTO, congestion control, and pacing

TCB transitions follow standard TCP states (`Closed -> SynSent/SynReceived -> Established -> FinWait/CloseWait -> Closed`, or `Reset` on `RST` / max resends).

`RTOEstimator` follows Jacobson/Karels with Karn's rule (ignoring retransmitted RTT samples), seeding `SRTT` from the un-retransmitted `SYN`/`SYN-ACK` and computing `clamp(SRTT + max(4*RTTVAR, floorMargin), minRTO, 60s)`. `floorMargin` is `max(SRTT/4, 10ms)` on public I2P and `max(3*SRTT/4, 25ms)` on dedicated profiles (`WideRTOMargin`) to absorb single-hop TCP/TLS retransmissions. Timeouts double RTO up to 60s (capped at 6s while actively rotating silent handshake routes), and fresh ACK progress resets backoff without polluting `SRTT`.

Public and dedicated profiles share wire-identical protocol 6 while tuning window and queue sizes:

| Setting | Public (`StreamingProfile{}`) | Dedicated (`DedicatedStreamingProfile()`) |
| --- | --- | --- |
| Max packet / payload | 3072 B / 3050 B | 15360 B / 15338 B (negotiated via `FlagMaxPacketSize`) |
| Congestion window | 3..128 (Reno, 0.5 fast recovery) | 32..512 (opt-in RFC 9438 CUBIC, 0.7 fast recovery) |
| Read / send queues | 256 / 128 | 1024 / 512 + dedicated `ackDeliveryQueues` lane |
| Initial / min RTO, max retries | 9s / 100ms, 8 | 1.5s / 50ms, 10 |
| ACKs & slow-reader handling | Immediate ACKs | Delayed/piggybacked (8 pkts or 2ms); `SoftBackpressure` (`FlagDelayRequested`) |

Outbound ACKs carry up to `min(MaxWindow, 255)` missing sequence numbers; ACK processing builds a stack 2048-bit NACK bitset for `O(1)` gap lookups and fast-retransmits at 3 NACKs (at most once per recovery flight). `Write()` pipelines segments onto a min-heap pacing schedule (`clamp(rtt / (cwnd*8), 25us, 10ms)` public; unpaced below 2ms RTT on dedicated). Bare ACKs are unpaced and expendable so receiver ACKs never stall or reset a connection under send-queue pressure. Delivered chunks remain on `pool.Lease` slabs until `Read()` consumes them.

## I2P Datagrams (`Protocols 17..20, 241`)

Max send size is 32768 B; max receive size is 62690 B. The Go API separates signed protocols (`*PacketConn`) from unsigned ones (`*UnauthPacketConn`) at compile time:

| Proto | Name | Constructor | Sender ID | Auth and replay properties |
| --- | --- | --- | --- | --- |
| 17 | `Datagram1` (`V1`) | `ListenPacket` (`*PacketConn`) | Full `Identity` (391+ B) | Signs `Payload` directly (`SHA256(Payload)` for DSA-SHA1); does not bind target hash, so vulnerable to cross-destination replay |
| 18 | `Raw` | `ListenUnauthPacket` (`*UnauthPacketConn`) | None (0 B) | Unauthenticated; every packet uses an unbound X25519 `NewSession` for sender unlinkability |
| 19 | `Datagram2` (`V2`) | `ListenPacket` (`*PacketConn`) | Full `Identity` (391+ B) | Signs `targetDestHash[32] \|\| Flags[2] \|\| [Options] \|\| [OfflineSig] \|\| Payload`; prevents cross-destination replay and supports offline keys |
| 20 | `Datagram3` (`V3`) | `ListenUnauthPacket` (`*UnauthPacketConn`) | 32-byte `Hash` (34+ B) | Unsigned at datagram layer; reuses established ECIES `ExistingSession` without per-packet `LeaseSet2` bundling or Ed25519 signing |
| 241 | `SessionDatagram` | `ListenPacket` (`*PacketConn`) | Bound ECIES session (0 B wire header) | Authenticated by the established ECIES-X25519-AEAD ratchet session (rejects legacy ElGamal routes and unbound senders); `NewSession` and LeaseSet refreshes travel reliably while `ExistingSession` payloads use VQUIC RFC 9221 unreliable datagrams when supported |

`Datagram2` wire layout: `From[391+ B] || Flags[2, BE] (low nibble 0x2) || [Options if flags&0x10] || [OfflineSig if flags&0x20] || Payload || Signature`. On receive, `PacketConn` verifies the target-prefixed signature, checks any offline key expiry, and confirms the signed sender identity matches the delivery sender hash.
