# Transports and Tunnels

Point-to-point router transports live in `dataplane` (L4), along with the 1024-byte tunnel datapath. Tunnel building, hop selection, and pool policy sit above that in `controlplane` (L5). Public I2P networks use NTCP2 over TCP and SSU2 over UDP; dedicated networks can also enable VTLS and VQUIC.

## Noise XK state machine

NTCP2 and SSU2 share `noise.SymmetricState` in `dataplane/internal/transport/noise`, parameterized with `ChaCha20-Poly1305` and `SHA-256`. `Initialize` sets `h` to `pad32(protocolName)` (or `SHA256(protocolName)` when longer than 32 bytes), copies `h` into `ck`, and zeroes the nonce. `MixHash` updates `h = SHA256(h || data)`, `MixKey` runs 2-output HKDF-SHA256 over `(ck, dh)` to advance `ck` and rekey the cipher, and `EncryptAndHash`/`DecryptAndHash` seal or open with nonce `0x00000000 || LE64(nonce)` and AD `h` before folding the ciphertext into `h`.

## NTCP2 (`dataplane/internal/transport/ntcp2`)

NTCP2 implements `Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`, beginning with `MixHash(nil)` and `MixHash(BobStaticPub)`.

1. Message 1 (`SessionRequest`): The initiator encrypts its 32-byte X25519 ephemeral key `X` in place with AES-256-CBC using the responder's 32-byte router hash as key and the responder's published 16-byte `i` option as IV. The second 16-byte ciphertext block carries forward as the CBC IV for Message 2. With legacy-padding checks enabled, the initiator avoids padding sizes that would make Message 1 exactly 288 bytes (the legacy NTCP1 boundary). It mixes `X` and `ECDH(e, rs)`, seals the 16-byte options block (`NetworkID`, `Version = 2`, `PaddingLength`, `Message3Part2Length`, `Timestamp`), appends cleartext padding, and mixes that padding into `h`.
2. Message 2 (`SessionCreated`): The responder decrypts `X` and checks it against a 4096-entry ephemeral replay ring, then verifies `NetworkID` and `±120s` clock skew. After reading the initiator's padding, it generates ephemeral `Y`, mixes `Y` and `ECDH(e, re)`, and encrypts `Y` with AES-256-CBC under its router hash and the retained Message 1 IV block. It finishes by sealing `SessionCreatedOptions` and appending padding.
3. Message 3 (`SessionConfirmed`): Part 1 is 48 bytes sealing the initiator's 32-byte static X25519 public key at `nonce = 1`. Both sides then mix `ECDH(s, re)`. Part 2 seals the first payload frame at `nonce = 0`, which must begin with `BlockRouterInfo`.

After Message 3 completes, the chaining key splits into directional ChaCha20-Poly1305 keys and directional SipHash-2-4 states via `HMAC-SHA256(temp, "ask" || 0x01)` and `"siphash"`. Each data frame starts with a 2-byte big-endian ciphertext length (`16..65535`) XORed with `uint16(iv)` after stepping `iv = sipHash24(k0, k1, iv)`.

Outbound writes queue through a bounded `writeQueue` of 32 entries (256 KiB cap) drained by `writeLoop`, handing pooled slab leases directly to TCP and coalescing small ready frames up to 32 KiB per write. AEAD plaintexts hold up to 65519 bytes of TLV blocks (`type[1] || len[2, BE] || data`): `DateTime (0)`, `Options (1)`, `RouterInfo (2)`, `I2NP (3)` carrying a 9-byte transport header plus body, `Termination (4)`, and `Padding (254)` as the final block.

### Connection limits and TCP defaults

`NTCP2Manager` deduplicates concurrent dials per peer hash and caps sessions at 256 (64 pending). On simultaneous dials between two routers, both compare their 32-byte router hashes lexicographically and keep the same side. Passing a nil listener puts NTCP2 into outbound-only mode with no listening TCP sockets.

When `Keepalive` is enabled, idle sessions emit padded `BlockPadding` frames (0-96 B) scheduled with centered Normal jitter in `[0.50*B, 1.20*B]` around the configured base interval `B`. In `NetworkProfileClient`, TCP transports (`NTCP2` and `VTLS`) use `45s`, while UDP transports (`SSU2` and `VQUIC`) use `22s`.

Go 1.24+ turns on Linux Multipath TCP (`IPPROTO_MPTCP`) and 15-second kernel TCP keepalives on zero-value `net.ListenConfig` and `net.Dialer`. We turn both off (`SetMultipathTCP(false)`, `KeepAlive = -1`) on all TCP listeners and dialers unless a caller opts into kernel keepalive. Relay profiles with `Keepalive == 0` rely on `IdleTimeout = 10m` rather than 15-second kernel probes.

Outbound dialing in both NTCP2 and SSU2 accepts IP literals only and never resolves hostnames from a `RouterInfo`. Under `RequirePublicPeerAddresses` (`public` profile), both transports reject non-public addresses: private, loopback, link-local, CGNAT `100.64.0.0/10`, `0.0.0.0/8`, ULA `fc00::/7`, multicast, unspecified, and their IPv4-mapped forms. That same check applies to SSU2 relay-introduced endpoints as well as `PeerReachable` and `InspectPeer`.

## SSU2 (`dataplane/internal/transport/ssu2`)

SSU2 runs `Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256` over UDP with dual-ChaCha20 header masking, selective ACKs, PeerTest reachability checks, and introducer-assisted hole punching.

| Header | Length | Packet types | Layout |
| --- | --- | --- | --- |
| `ShortHeader` | 16 B | `Data (6)`, `SessionConfirmed (2)` | `DestConnID[8] \|\| PacketNumber[4, BE] \|\| Type[1] \|\| Frag[1] \|\| Flags[2]` |
| `LongHeader` | 32 B | `SessionRequest (0)`, `SessionCreated (1)`, `PeerTest (7)`, `Retry (9)`, `TokenRequest (10)`, `HolePunch (11)` | `DestConnID[8] \|\| PacketNumber[4, BE] \|\| Type[1] \|\| Ver[1] \|\| NetID[1] \|\| Flags[1] \|\| SourceConnID[8] \|\| Token[8]` |

`ProtectHeader` uses the final 24 bytes of the UDP datagram (high-entropy AEAD ciphertext and tag) as two 12-byte ChaCha20 nonces: the first 12 bytes mask `DestConnID` under `headerKey1`, and the last 12 bytes mask bytes `8..16` under `headerKey2` at counter 1. For `SessionRequest` and `SessionCreated`, bytes `16..64` (`SourceID || Token || EphemeralKey`) are masked with `headerKey2` and a zero nonce. Out-of-session packets (`TokenRequest`, `Retry`, `PeerTest`, `HolePunch`) mask bytes `16..32` with the intro key and a zero nonce.

### Retry tokens and fragmented `SessionConfirmed`

Before doing any X25519 work, the responder unmasks the header onto the stack and verifies the 8-byte `Token`. Missing or invalid tokens draw a stateless `Retry (9)` carrying an HMAC-SHA256 token bound to `(remoteAddrPort, destConnID, srcConnID, timeBucket)`. Unauthenticated `TokenRequest` and tokenless `SessionRequest` packets are rate-limited to 16 retries/s per IPv4 address or IPv6 `/64` in a fixed 1024-slot table.

Inbound and outbound pending handshakes keep separate `MaxPending` budgets (default 64) so inbound floods can't starve outbound dials. Inbound half-open handshakes expire after 5s, or `HandshakeTimeout` if shorter, capped at 4 per IPv4 address or IPv6 `/64`; when that cap is full, a valid new request evicts the oldest half-open entry.

Signed `RouterInfo` payloads with PQ keys often exceed one UDP MTU, so `SessionConfirmed` fragments into up to 15 pieces with `ShortHeader` byte 13 encoding `(fragIdx << 4) | totalFrags`, reassembled out of order by `ConfirmedReassembler`. If an initiator reuses a cached `NewToken` and hits a responder receive CID that belongs to an established session, the unauthenticated `SessionRequest` leaves the live session untouched. The pending handshake only intercepts packets from its own endpoint and replaces the established session after `SessionConfirmed` only if both authenticate the same router hash.

### Address publishing

Published addresses always use the canonical `"SSU2"` style rather than legacy `"SSU"`. Whenever an NTCP2 or SSU2 address lacks a static `host`/`port` (firewalled or `OutboundOnly`), the publisher attaches `caps` (`"4"`, `"6"`, or `"46"`) so Java I2P and `i2pd` responders can match IP family and locate the intro key `i`. Once a static or NAT-mapped `host`/`port` becomes active, family-only caps are removed.

### Packet pipeline and congestion profiles

`SSU2Manager` keeps handshakes and gzip decompression off the established-session ACK path:

- `readLoop` reads batches via `recvmmsg` on `linux/amd64` and `linux/arm64` and tracks `SO_RXQ_OVFL` drops. When `SharedPortMux` is active, it hands slabs directly to `SSU2Manager` and bypasses `readLoop`.
- Established data packets shard by `DestinationID` into `authQueues` (512 per worker) and pass through `authLoop`, which opens AEAD in place, updates `ACKTracker`, and triggers immediate ACKs on `ImmediateACK` or every 12 packets with a 1ms tail. Decrypted messages go to per-peer `dispatchQueues` (512-batch lazy pool, tail-drop on saturation) for `dispatchLoop`.
- Handshake and out-of-session packets (`TokenRequest`, `Retry`, `SessionRequest/Created/Confirmed`, `PeerTest`, `Relay`, `HolePunch`) go to `setupQueue` and `setupLoop`.
- `egressLoop` drains 128 egress slots (112 bulk permits plus 16 reserved for ACKs, relays, and handshakes), Fisher-Yates shuffles independent relay and peer-test packets across bulk slots to break timing correlation, and flushes via `sendmmsg` with Linux `UDP_SEGMENT` GSO where supported.

ACK matching uses an open-addressed `O(1)` packet-number hash table with a per-session random salt. Public and dedicated networks share identical SSU2 wire framing but tune congestion control differently:

| Parameter | Public (`netId == 2`) | Dedicated (`netId != 0, 2`) |
| --- | --- | --- |
| Initial / max window | 3 * MTU / 1 MiB | 16 * MTU / 4 MiB |
| Initial / min RTO | 1s / 1s floor | 400ms / 50ms floor |
| Fast-retransmit / timeout | 0.5 backoff (3 * MTU floor) / 2 * MTU persistent floor | 0.7 backoff / 0.5 backoff (8 * MTU floor) |
| Tracked packets per session | 512 | Up to 2048 |

Dynamic retransmit buffer growth across all sessions is capped globally at 64 MiB. On public sessions, fast retransmit and an initial RTO timeout halve `cwnd` down to a `3 * MTU` floor so a 3-cell `TunnelData` burst fits in one flight, and only collapse to `2 * MTU` once consecutive RTOs expire with zero intervening ACKs. Keeping `ssthresh` at least `3 * MTU` lets slow start recover from `2 * MTU` back to 3 cells on the first post-recovery ACK.

Inbound I2NP fragmentation reassembly allows at most 64 concurrent messages per session, `4 * maxI2NP` bytes per session, 16 MiB globally, and a 30s deadline measured from the first fragment. Later fragments don't extend that deadline.

### PeerTest, introducers, and outbound-only UDP

Alice, Bob, and Charlie run the 7-message signed `PeerTest` exchange (`"PeerTestValidate" || bobHash [|| aliceHash]`) to classify reachability as `PeerTestOK`, `PeerTestFirewalled`, or `PeerTestSymmetricNAT` (requiring at least two consistent port-translated observations).

Firewalled routers maintain up to 3 introducers (`iexp0..2`, `ihost0..2`, `ikey0..2`, `iport0..2`, `itag0..2`). Acting as Bob, a router caps in-flight relay forwards at `MaxPending` total and 4 per source IPv4 or IPv6 `/64` (reject code 3), caching Alice's compressed `RouterInfo` up to `MaxSessions` (256). When Alice sends a signed `RelayRequest`, Bob forwards Alice's `RouterInfo` and `RelayIntro` to Charlie; Charlie sends `HolePunch (11)` to Alice's apparent `IP:port` and returns a signed `RelayResponse` carrying an address token through Bob, after which Alice starts `SessionRequest`. Charlie rejects `RelayIntro` from peers without an active granted tag (code 64), rejects multicast, broadcast, or disallowed non-public endpoints (code 65), drops duplicate nonces within `2*MaxClockSkew`, and returns code 66 if one introducer exceeds `MaxPending` forwards per `HandshakeTimeout`.

With `OutboundOnly = true`, client routers open zero wildcard `0.0.0.0` UDP sockets, avoiding OS inbound firewall prompts. `ConnectedUDPSocket` lazily dials per-peer `net.DialUDP` sockets using `ConnectedBatchWriter` (`sendmmsg`/GSO with no destination address to avoid `EISCONN`), drops unsolicited handshakes, PeerTests, and HolePunches, and disables introducer roles. When `Keepalive > 0` (`22s` in `NetworkProfileClient`), idle sessions send padded `BlockPadding` packets (5-96 B) with `ImmediateACK` (`header.Fragment = 1`) on the same `[0.50*B, 1.20*B]` jitter schedule, refreshing NAT mappings in 1 RTT. Unexpired peer-issued `NewToken` leases persist to `StateDir/ssu2.tokens` (`0600`, SHA-256 verified) so warm restarts reconnect in 1 RTT without a `Retry` round-trip.

## Multi-hop and zero-hop tunnels (`dataplane/internal/tunnel`)

Every `TunnelData` (type 18) message is 1028 bytes: `tunnelID[4, BE] || iv[16] || checksum[4] || nonZeroPadding[0..1003] || 0x00[1] || deliveryBlocks[1..1003]`. The checksum is `SHA256(deliveryBlocks || iv)[:4]` and is verified in constant time at the endpoint.

`LayerCipher` runs double-IV AES-256-CBC over the 1024-byte body using an AES-256 `ivBlock`:

1. AES-ECB encrypt (or decrypt) the 16-byte IV with `ivBlock`.
2. AES-256-CBC encrypt (or decrypt) the 1008-byte body with the hop's layer key and that updated IV.
3. AES-ECB encrypt (or decrypt) the 16-byte IV a second time with `ivBlock` to prevent cross-hop IV correlation.

On inbound tunnels, each transit hop encrypts forward and the creator (IBEP) decrypts in reverse hop order. On outbound tunnels, the creator (OBGW) pre-decrypts in reverse hop order, transit hops encrypt forward, and the final hop (OBEP) recovers the plaintext delivery blocks and checks the checksum.

### Fragmentation and zero-hop delivery

One 1024-byte frame holds up to 1003 bytes of delivery blocks. Larger I2NP messages split into up to 64 fragments:

- `FirstFragment`: `flag[1]` (`(deliveryType << 5) | 0x08` if fragmented) `|| [tunnelID[4]] || [toHash[32]] || msgID[4] || size[2] || frag0`.
- `FollowOnFragment`: `flag[1]` (`0x80 | (fragNum[1..63] << 1) | isLast`) `|| msgID[4] || size[2] || fragN`.

Unfragmented blocks pass through zero-copy without locking. Fragmented messages go into the endpoint's embedded `Reassembler` (128 concurrent message IDs, 45s TTL, 64-bit `seen`/`terminal` bitmasks over pooled leases), which handles out-of-order arrival and rejects conflicting duplicates with `ErrFragment`.

When `ZeroHop = true` (default both ways on `direct`, outbound on `client`, blocked on `public`/`netId = 2` unless `allow_zero_hop = true`), `sendBlock` skips fragmentation and AES-256-CBC and delivers the I2NP frame directly to the target gateway or peer. Control-plane route preparation calls `EnsureSession` beforehand so `dataplane` never dials on its own.

### Participating transit forwarding

When transit bandwidth pacing is active (default 128 KiB/s under `ParticipationLight`), participating IBGW, intermediate, and OBEP frames pass through a lock-free GCRA limiter that drops excess transit packets rather than backpressuring transport readers. Sharded async transit workers keep slow peer writes off transport read loops and batch multi-fragment IBGW writes atomically.

Production defaults to `min(4, max(2, CPUs/2))` workers and can be configured up to 16; deterministic simulation pins this to 1. Each shard queues up to 256 items (2 MiB cap), with per-peer caps of 64 items / 512 KiB (24 items / 256 KiB for OBEP deliveries), a 500ms send timeout, and exponential stall cooldowns from 500ms to 16s. Rate-limit and async transit drops increment `ivnp_tunnel_participating_dropped_total`.

## Short Tunnel Build (`controlplane/internal/tunnel`)

IVNP builds exploratory and client tunnels with 218-byte `ShortTunnelBuild` records (I2NP type 25, Proposal 157; replies via type 26 `OutboundTunnelBuildReply`). Participating transit admission rejects legacy 528-byte `VariableTunnelBuild` (type 23) requests without installing any circuit, sealing reply code 30 or dropping silently when `DropRejectedTransit` is set.

Each 218-byte request record packs `toPeer[16] (SHA256(hopIdent)[:16]) || ephemeralPub[32] || ChaCha20Poly1305(154B plaintext)[170]`. The 154-byte plaintext holds `ReceiveTunnelID[4]`, `NextTunnelID[4]`, `NextIdent[32]`, `Flags[1]` (bit 7 = IBGW, bit 6 = OBEP), `Unused[2]`, `LayerEncType[1]` (`0` = AES-256-CBC), `RequestTime[4]` (minutes), `Expiration[4]` (seconds), `SendMessageID[4]`, canonical `Mapping` options, and random padding.

For each hop, `shortBuildSymmetricState` runs `Noise_N_25519_ChaChaPoly_SHA256`, mixes `hopStaticPub`, `ephemeralPub`, and `ECDH(e, hopStaticPub)`, seals the 154-byte plaintext at `nonce = 0`, and derives hop keys from `ck`:

- `ck, ReplyKey = HKDF(ck, "", "SMTunnelReplyKey")`
- `ck, LayerKey = HKDF(ck, "", "SMTunnelLayerKey")`
- OBEP: `ck, IVKey = HKDF(ck, "", "TunnelLayerIVKey")`, `ck, GarlicKey = HKDF(ck, "", "RGarlicKeyAndTag")`, `GarlicTag = ck[:8]`.
- Non-OBEP: `IVKey = ck`.

Each hop decrypts its own slot, seals its 202-byte reply under `ReplyKey` at `nonce = recordIndex`, and transforms every other slot `j` with ChaCha20 at counter 1 (`nonce[4:12] = LE64(j)`).

To catch hops that tamper with slots they don't own during inbound builds, `StartInbound` allocates `max(4, len(Hops)+1)` slots, puts a synthetic fake record into one unused slot, records its SHA-256 digest, and pre-transforms that slot with the first `N-1` hops' reply keys. Those `N-1` hops cancel the pre-transform out as the build traverses the tunnel, and the final hop applies its reply key. When the build comes back to the creator, it strips the final hop's reply key and checks the SHA-256, aborting with `ErrBuildFakeRecord` if anything changed.

## Dedicated-network VTLS and VQUIC

On dedicated networks (`netId != 2`, non-public profiles), routers can enable VTLS (TLS 1.3 over TCP) and VQUIC (QUIC v1 over UDP). Both run Veil v2 with mutual client proof-of-possession, RFC 10024 `X25519MLKEM768` key exchange where the target SNI's real origin negotiates it, active-probe fallback proxying, and single-port multiplexing via `SharedPortMux`. Wire formats, HKDF labels, SNI catalog rules, fallback limits, and VQUIC NAT/PeerTest flows are documented in [VTLS and VQUIC Protocol Specification](vtls-vquic-spec.md).

`TransportMux` intersects local and remote transports in priority order (`VQUIC > VTLS > NTCP2/SSU2`) with Happy Eyeballs fallback: a 1.0s-1.4s jittered stagger between VQUIC and VTLS, and 2s on public I2P. Veil `v=2` is a hard cutover, so `v=1` Veil addresses are ignored and mixed-version peers fall back to `NTCP2` or `SSU2`. Multi-hop tunnel selection tracks 8 transport/family bits (`{NTCP2, SSU2, VTLS, VQUIC} x {IPv4, IPv6}`) to pair compatible adjacent hops. VTLS and VQUIC stay disabled on `netId == 2` or `profile == public` unless explicitly opted in with `WithAllowVeil()` or `[network] allow_veil = true`.
