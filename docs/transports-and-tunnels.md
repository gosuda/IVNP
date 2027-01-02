# Transports and Tunnels

Point-to-point router transports and the 1024-byte tunnel datapath live in `dataplane` (L4). Tunnel building, hop selection, and pool policy sit above them in `controlplane` (L5). Public I2P runs NTCP2 over TCP and SSU2 over UDP; dedicated networks can also turn on VTLS and VQUIC.

## Noise XK state machine

NTCP2 and SSU2 share `noise.SymmetricState` in `dataplane/internal/transport/noise` over `ChaCha20-Poly1305` and `SHA-256`. `Initialize` pads the protocol name to 32 bytes (or hashes it if longer) for `h` and `ck`, then resets the nonce. `MixHash` folds `SHA256(h || data)` into `h`, `MixKey` runs 2-output HKDF-SHA256 over `(ck, dh)` to advance `ck` and rekey the cipher, and `EncryptAndHash`/`DecryptAndHash` seal or open with nonce `0x00000000 || LE64(nonce)` and AD `h` before hashing the ciphertext into `h`.

## NTCP2 (`dataplane/internal/transport/ntcp2`)

NTCP2 uses `Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`, starting with `MixHash(nil)` and `MixHash(BobStaticPub)`:

1. Message 1 (`SessionRequest`): The initiator encrypts its 32-byte X25519 ephemeral key `X` in place with AES-256-CBC under the responder's router hash and published 16-byte `i` IV. The second 16-byte ciphertext block becomes the CBC IV for Message 2. When legacy-padding checks are on, the initiator avoids padding lengths that would land Message 1 on 288 bytes (the old NTCP1 boundary). It mixes `X` and `ECDH(e, rs)`, seals the 16-byte options block, and mixes the trailing cleartext padding into `h`.
2. Message 2 (`SessionCreated`): The responder decrypts `X`, checks it against a 4096-entry ephemeral replay ring, and verifies `NetworkID` plus `±120s` clock skew. After reading the initiator's padding, it generates ephemeral `Y`, mixes `Y` and `ECDH(e, re)`, encrypts `Y` with AES-256-CBC under the saved Message 1 IV, and seals `SessionCreatedOptions` followed by padding.
3. Message 3 (`SessionConfirmed`): Part 1 is 48 bytes sealing the initiator's static X25519 public key at `nonce = 1`. Both peers mix `ECDH(s, re)`. Part 2 seals the first payload frame at `nonce = 0`, which must start with `BlockRouterInfo`.

Once Message 3 finishes, `ck` splits via `"ask" || 0x01` and `"siphash"` into directional ChaCha20-Poly1305 keys and SipHash-2-4 frame-length obfuscators. Each data frame leads with a 2-byte big-endian ciphertext length (`16..65535`) XORed with `uint16(iv)` after stepping `iv = sipHash24(k0, k1, iv)`.

Outbound frames queue through a bounded `writeQueue` (32 entries, 256 KiB cap) drained by `writeLoop`, which writes pooled slab leases directly to TCP and coalesces small ready frames up to 32 KiB per write. AEAD plaintexts carry TLV blocks (`type[1] || len[2, BE] || data`) up to 65519 bytes: `DateTime`, `Options`, `RouterInfo`, `I2NP` (with a 9-byte transport header), `Termination`, and optional trailing `Padding`.

### Connection limits and TCP defaults

`NTCP2Manager` coalesces concurrent dials to the same peer hash and caps active sessions at 256 (64 pending). If two routers dial each other at the same time, both compare their 32-byte hashes lexicographically so they keep the same side. Passing a nil listener puts NTCP2 into outbound-only mode with no listening socket.

Go enables 15-second kernel TCP keepalives by default on zero-value dialers and listeners, and Go 1.24 enabled Linux Multipath TCP (`IPPROTO_MPTCP`) by default on `net.ListenConfig`. IVNP disables both (`SetMultipathTCP(false)`, `KeepAlive = -1`) on TCP listeners and dialers unless a caller explicitly requests kernel keepalive. Relay profiles with `Keepalive == 0` rely on `IdleTimeout = 10m` rather than 15-second kernel probes. When `Keepalive` is enabled (`45s` for TCP in `NetworkProfileClient`, `22s` for UDP), idle sessions send padded `BlockPadding` frames on a centered Normal jitter schedule in `[0.50*B, 1.20*B]`.

Outbound dialing in NTCP2 and SSU2 only accepts IP literals and never resolves hostnames out of a `RouterInfo`. Under `RequirePublicPeerAddresses` (the `public` profile), both reject private, loopback, link-local, CGNAT, multicast, unspecified, and IPv4-mapped non-public addresses. That same policy checks SSU2 relay-introduced endpoints, `PeerReachable`, and `InspectPeer`.

## SSU2 (`dataplane/internal/transport/ssu2`)

SSU2 runs `Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256` over UDP.

| Header | Length | Packet types | Layout |
| --- | --- | --- | --- |
| `ShortHeader` | 16 B | `Data (6)`, `SessionConfirmed (2)` | `DestConnID[8] \|\| PacketNumber[4, BE] \|\| Type[1] \|\| Frag[1] \|\| Flags[2]` |
| `LongHeader` | 32 B | `SessionRequest (0)`, `SessionCreated (1)`, `PeerTest (7)`, `Retry (9)`, `TokenRequest (10)`, `HolePunch (11)` | `DestConnID[8] \|\| PacketNumber[4, BE] \|\| Type[1] \|\| Ver[1] \|\| NetID[1] \|\| Flags[1] \|\| SourceConnID[8] \|\| Token[8]` |

`ProtectHeader` uses the final 24 bytes of the UDP datagram (AEAD ciphertext and tag) as two 12-byte ChaCha20 nonces: the first 12 bytes mask `DestConnID` under `headerKey1`, and the last 12 bytes mask bytes `8..16` under `headerKey2` at counter 1. `SessionRequest` and `SessionCreated` mask bytes `16..64` (`SourceID || Token || EphemeralKey`) with `headerKey2` and a zero nonce; out-of-session packets mask bytes `16..32` with the intro key and a zero nonce.

### Retry tokens and fragmented `SessionConfirmed`

The responder unmasks the header onto the stack and checks the 8-byte `Token` before doing any X25519 math. Missing or invalid tokens draw a stateless `Retry` carrying an HMAC-SHA256 token bound to `(remoteAddrPort, destConnID, srcConnID, timeBucket)`. Tokenless requests are rate-limited to 16 retries/s per IPv4 address or IPv6 `/64` in a fixed 1024-slot table. Unexpired peer-issued `NewToken` leases persist to `StateDir/ssu2.tokens` (`0600`, SHA-256 verified) so warm restarts skip the `Retry` round-trip.

Inbound and outbound pending handshakes keep separate `MaxPending` budgets (default 64) so inbound floods can't starve outbound dials. Half-open inbound entries time out after 5s (or `HandshakeTimeout` if shorter) and are capped at 4 per source `/32` or `/64`. When the inbound table is full, a valid new request evicts the oldest half-open entry.

Post-quantum `RouterInfo` payloads often exceed one UDP MTU, so `SessionConfirmed` splits into up to 15 fragments (`ShortHeader` byte 13 holds `(fragIdx << 4) | totalFrags`) and reassembles out of order in `ConfirmedReassembler`. If an initiator reuses a cached `NewToken` whose receive CID already belongs to an established session, the unauthenticated `SessionRequest` does not disturb the live session. The pending entry only intercepts packets from its own endpoint and replaces the occupant once `SessionConfirmed` authenticates the same router hash.

### Address publishing

Published addresses always use the `"SSU2"` style rather than legacy `"SSU"`. When an NTCP2 or SSU2 address has no static `host`/`port` (firewalled or `OutboundOnly`), the publisher adds family `caps` (`"4"`, `"6"`, or `"46"`) so Java I2P and `i2pd` responders can match the IP family and find the intro key `i`. Once a static or NAT-mapped `host`/`port` comes up, those family-only caps are dropped.

### Packet pipeline and congestion control

`SSU2Manager` keeps handshakes and gzip decompression off the established-session ACK path:

- `readLoop` reads batches via `recvmmsg` on `linux/amd64` and `linux/arm64` and tracks `SO_RXQ_OVFL` drops. Under `SharedPortMux`, the mux hands slabs directly to `SSU2Manager` and skips `readLoop`.
- Established data packets shard by `DestinationID` into `authQueues` (512 per worker). `authLoop` opens AEAD into a worker plaintext buffer (keeping the raw datagram immutable if decryption fails and falls back to handshake handling), updates `ACKTracker`, and emits non-blocking immediate ACKs on `ImmediateACK` or every 12 packets with a 1ms coalesce tail. Decrypted messages go to per-peer `dispatchQueues` (512-batch lazy pool, tail-drop on saturation) for `dispatchLoop`.
- Handshakes and out-of-session packets go to `setupQueue` and `setupLoop`.
- `egressLoop` drains 128 egress slots (112 bulk permits plus 16 reserved for ACKs, relays, and handshakes). It Fisher-Yates shuffles independent relay and peer-test packets across bulk slots to break timing correlation, then flushes via `sendmmsg` (and Linux `UDP_SEGMENT` GSO where supported). Per-destination send errors fail only the offending slot and continue writing the rest of the batch.

ACK matching uses an open-addressed `O(1)` packet-number hash table with a per-session random salt. Public and dedicated networks share identical wire framing but tune congestion control differently:

| Parameter | Public (`netId == 2`) | Dedicated (`netId != 0, 2`) |
| --- | --- | --- |
| Initial / max window | 3 * MTU / 1 MiB | 16 * MTU / 4 MiB |
| Initial / min RTO | 1s / 1s floor | 400ms / 50ms floor |
| Fast retransmit / RTO | 0.5x (3 * MTU floor) / 0.5x first RTO, 2 * MTU persistent | 0.7x (8 * MTU floor) / 0.5x (8 * MTU floor) |
| Tracked packets per session | 512 | Up to 2048 |

Dynamic retransmit buffer growth across all sessions caps out at 64 MiB globally. Fast retransmit counts distinct higher newly acknowledged packets, so a single coalesced ACK can trigger recovery right away. Each `retransmitLoop` pass caps a session at 8 fast retransmits and 2 RTO probes spaced by `rto` (prioritizing slots with the highest attempt count). That way a blackholed peer still evicts on the 5-RTO schedule without stalling sibling sessions.

On public sessions, fast retransmit and the first RTO timeout halve `cwnd` down to a `3 * MTU` floor rather than `2 * MTU`. A 3-cell `TunnelData` Garlic burst needs 3 MTUs to leave in one flight; dropping straight to `2 * MTU` on a single packet loss stalled participating transit sends past their 500ms timeout. `cwnd` only collapses to `2 * MTU` after consecutive RTOs expire with zero intervening ACKs, and keeping `ssthresh >= 3 * MTU` lets slow start bounce back to 3 cells on the first clean ACK.

Inbound I2NP fragmentation reassembly caps out at 64 concurrent messages per session, `4 * maxI2NP` bytes per session, 16 MiB globally, and a 30s deadline measured from the first fragment. Later fragments don't extend that deadline.

### PeerTest, introducers, and outbound-only UDP

Alice, Bob, and Charlie run the 7-message signed `PeerTest` exchange to classify reachability as `PeerTestOK`, `PeerTestFirewalled`, or `PeerTestSymmetricNAT` (which requires at least two consistent port-translated observations).

Firewalled routers advertise up to 3 introducers (`ih0..2`, `itag0..2`, `iexp0..2`). Acting as Bob, a router caps in-flight relay forwards at `MaxPending` total and 4 per source `/32` or `/64`, and caches Alice's compressed `RouterInfo` up to `MaxSessions`. When Alice sends a signed `RelayRequest`, Bob forwards her `RouterInfo` and a reliable `RelayIntro` to Charlie. Charlie punches a hole (`HolePunch`) toward Alice's apparent `IP:port` and returns a signed `RelayResponse` carrying an address token through Bob so Alice can start `SessionRequest`. Charlie rejects `RelayIntro` requests that lack a granted tag, carry disallowed endpoints, repeat a nonce within `2 * MaxClockSkew`, or exceed the per-introducer rate cap.

With `OutboundOnly = true`, client routers open zero wildcard `0.0.0.0` UDP sockets, which avoids OS inbound firewall prompts. `ConnectedUDPSocket` lazily dials per-peer `net.DialUDP` sockets and uses `ConnectedBatchWriter` (omitting the destination address on `sendmmsg`/GSO to avoid `EISCONN`). It drops unsolicited handshakes, PeerTests, and HolePunches, and turns off introducer roles. When `Keepalive > 0`, idle sessions send padded `BlockPadding` probes (5-96 B) with `ImmediateACK` on the jitter schedule to keep NAT bindings alive in 1 RTT.

## Multi-hop and zero-hop tunnels (`dataplane/internal/tunnel`)

Every `TunnelData` (type 18) message is 1028 bytes: `tunnelID[4, BE] || iv[16] || checksum[4] || nonZeroPadding[0..1003] || 0x00[1] || deliveryBlocks[1..1003]`. The checksum is `SHA256(deliveryBlocks || iv)[:4]` and is checked in constant time at the endpoint.

`LayerCipher` runs double-IV AES-256-CBC over the 1024-byte body using an AES-256 `ivBlock`:

1. AES-ECB encrypt (or decrypt) the 16-byte IV with `ivBlock`.
2. AES-256-CBC encrypt (or decrypt) the 1008-byte body with the hop's layer key and that updated IV.
3. AES-ECB encrypt (or decrypt) the 16-byte IV a second time with `ivBlock` so adjacent hops can't correlate IVs.

On inbound tunnels, transit hops encrypt forward and the creator (IBEP) decrypts in reverse hop order. On outbound tunnels, the creator (OBGW) pre-decrypts in reverse hop order, transit hops encrypt forward, and the final hop (OBEP) recovers the delivery blocks and verifies the checksum.

### Fragmentation and zero-hop delivery

One 1024-byte frame holds up to 1003 bytes of delivery blocks. Larger I2NP messages split into up to 64 fragments (`FirstFragment` + `FollowOnFragment`). Unfragmented blocks pass through zero-copy without locking. Fragmented messages land in the endpoint's embedded `Reassembler` (128 concurrent message IDs, 45s TTL, 64-bit `seen`/`terminal` bitmasks over pooled leases), which tolerates out-of-order delivery and rejects conflicting duplicates with `ErrFragment`.

When `ZeroHop = true` (default both ways on `direct`, outbound on `client`, disabled on `public` unless `allow_zero_hop = true`), `sendBlock` skips fragmentation and AES-256-CBC and delivers the I2NP frame directly to the target gateway or peer. Control-plane route preparation runs `EnsureSession` beforehand so `dataplane` never initiates dials on its own.

### Participating transit forwarding

When transit pacing is active (default 128 KiB/s under `ParticipationLight`), participating IBGW, intermediate, and OBEP frames pass through a lock-free GCRA limiter that drops excess transit packets instead of backpressuring transport readers. Sharded async transit workers keep slow peer writes off transport read loops and batch multi-fragment IBGW writes atomically.

Production defaults to `min(4, max(2, CPUs/2))` transit workers (up to 16; deterministic simulation pins this to 1). Each shard queues up to 256 items (2 MiB), with tighter per-peer and OBEP caps, a 500ms send timeout, and exponential stall cooldowns from 500ms to 16s. Rate-limit and async drops increment `ivnp_tunnel_participating_dropped_total`.

## Short Tunnel Build (`controlplane/internal/tunnel`)

IVNP builds exploratory and client tunnels with 218-byte `ShortTunnelBuild` records (Proposal 157, I2NP type 25; replies via type 26). Participating transit admission rejects legacy 528-byte `VariableTunnelBuild` (type 23) requests without installing a circuit, either returning reply code 30 or dropping silently when `DropRejectedTransit` is set.

Each 218-byte record carries `toPeer[16] (SHA256(hopIdent)[:16]) || ephemeralPub[32] || ChaCha20Poly1305(154B plaintext)[170]`. The 154-byte plaintext holds receive/next tunnel IDs, next hop hash, IBGW/OBEP flags, layer encryption type (`0` = AES-256-CBC), request/expiration timestamps, send message ID, canonical `Mapping` options, and random padding.

For each hop, `shortBuildSymmetricState` runs `Noise_N_25519_ChaChaPoly_SHA256` over `hopStaticPub`, `ephemeralPub`, and `ECDH(e, hopStaticPub)` to seal the 154-byte plaintext at `nonce = 0`, then derives keys from `ck`:

- `ck, ReplyKey = HKDF(ck, "", "SMTunnelReplyKey")`
- `ck, LayerKey = HKDF(ck, "", "SMTunnelLayerKey")`
- OBEP: `ck, IVKey = HKDF(ck, "", "TunnelLayerIVKey")`, `ck, GarlicKey = HKDF(ck, "", "RGarlicKeyAndTag")`, `GarlicTag = ck[:8]`
- Non-OBEP: `IVKey = ck`

Each hop opens its slot, seals its 202-byte reply under `ReplyKey` at `nonce = recordIndex`, and transforms every other slot `j` with ChaCha20 at counter 1 (`nonce[4:12] = LE64(j)`).

To catch hops that tamper with slots they don't own during inbound builds, `StartInbound` allocates `max(4, len(Hops)+1)` slots and places a synthetic fake record in one unused slot. It records the fake record's SHA-256 digest and pre-transforms that slot with the first `N-1` hops' reply keys. Those `N-1` hops cancel the pre-transform out as the build traverses the tunnel, and the final hop applies its reply key. When the build returns to the creator, it strips the final hop's reply key and compares the SHA-256; any mismatch aborts with `ErrBuildFakeRecord`.

## Dedicated-network VTLS and VQUIC

On dedicated networks (`netId != 2`, non-public profiles), routers can enable VTLS (TLS 1.3 over TCP) and VQUIC (QUIC v1 over UDP). Both implement Veil v2 with client proof-of-possession, RFC 10024 `X25519MLKEM768` where the target SNI's real origin negotiates it, active-probe fallback proxying, and single-port multiplexing via `SharedPortMux`. Wire formats, HKDF labels, SNI catalog rules, fallback limits, and VQUIC NAT/PeerTest flows live in [VTLS and VQUIC Protocol Specification](vtls-vquic-spec.md).

`TransportMux` intersects local and remote transports in priority order (`VQUIC > VTLS > NTCP2/SSU2`) with Happy Eyeballs fallback (1.0s-1.4s jittered stagger between VQUIC and VTLS, 2s on public I2P). Veil `v=2` is a hard cutover, so `v=1` Veil addresses are ignored and mixed-version peers fall back to `NTCP2` or `SSU2`. Multi-hop tunnel selection tracks 8 transport/family bits (`{NTCP2, SSU2, VTLS, VQUIC} x {IPv4, IPv6}`) to match compatible adjacent hops. VTLS and VQUIC stay off on `netId == 2` or `profile == public` unless explicitly opted in with `WithAllowVeil()` or `[network] allow_veil = true`.
