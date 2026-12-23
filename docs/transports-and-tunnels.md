# Transports and Tunnels

Point-to-point transports (NTCP2 over TCP, SSU2 over UDP, plus dedicated-network VTLS and VQUIC) and 1024-byte tunnel execution live in `dataplane` (L4). Tunnel building, hop selection, and pool policy live in `controlplane` (L5).

## Noise XK state machine

NTCP2 and SSU2 share `noise.SymmetricState` (`dataplane/internal/transport/noise`) over `ChaCha20-Poly1305` and `SHA-256`. `Initialize` sets `h` to `pad32(protocolName)` (or `SHA256(protocolName)` if longer than 32 bytes), sets `ck = h`, and zeroes `nonce`. `MixHash` folds data into `h = SHA256(h || data)`, `MixKey` runs 2-output HKDF-SHA256 on `(ck, dh)` to update `ck` and rekey the cipher, and `EncryptAndHash`/`DecryptAndHash` seal or open using nonce `0x00000000 || LE64(nonce)` with `h` as AD before mixing the ciphertext into `h`.

## NTCP2 (TCP, `dataplane/internal/transport/ntcp2`)

NTCP2 runs `Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`, starting with `MixHash(nil)` and `MixHash(BobStaticPub)`.

1. Message 1 (`SessionRequest`): Alice encrypts her 32-byte X25519 ephemeral key `X` in place with AES-256-CBC using Bob's 32-byte router hash as key and Bob's published 16-byte `i` option as IV. The second 16-byte ciphertext block becomes the CBC IV for Message 2. When legacy-padding checks are on, Alice avoids padding lengths that would make Message 1 exactly 288 bytes (the old NTCP1 boundary). She mixes `X` and `ECDH(e, rs)`, seals the 16-byte options block (`NetworkID`, `Version = 2`, `PaddingLength`, `Message3Part2Length`, `Timestamp`), appends cleartext padding, and mixes the padding into `h`.
2. Message 2 (`SessionCreated`): Bob decrypts `X`, rejects replays via a 4096-entry ephemeral ring, verifies `NetworkID` and `±120s` clock skew, reads the padding, generates ephemeral `Y`, mixes `Y` and `ECDH(e, re)`, encrypts `Y` with AES-256-CBC under his router hash and the retained Message 1 IV block, seals `SessionCreatedOptions`, and appends padding.
3. Message 3 (`SessionConfirmed`): Part 1 (48 bytes) seals Alice's 32-byte static X25519 public key at `nonce = 1`. Both peers mix `ECDH(s, re)`. Part 2 seals Alice's first payload frame at `nonce = 0`, which must begin with `BlockRouterInfo`.

Once Message 3 finishes, the chaining key splits into directional ChaCha20-Poly1305 keys and directional SipHash-2-4 states derived via `HMAC-SHA256(temp, "ask" || 0x01)` and `"siphash"`. Each data frame starts with a 2-byte big-endian ciphertext length (`16..65535`) XORed with `uint16(iv)` after advancing `iv = sipHash24(k0, k1, iv)`.

Outbound writes pass through a bounded `writeQueue` (32 entries, 256 KiB) drained by `writeLoop`, handing pooled slab leases straight through without copying and coalescing small ready frames up to 32 KiB per TCP write. Inside the AEAD plaintext (up to 65519 bytes), TLV blocks (`type[1] || len[2, BE] || data`) carry `DateTime (0)`, `Options (1)`, `RouterInfo (2)`, `I2NP (3)` (9-byte transport header + body), `Termination (4)`, and `Padding (254)` (must be last).

### Connection policy and TCP socket hardening

`NTCP2Manager` deduplicates concurrent dials per peer hash and caps sessions at 256 (64 pending). When two routers dial each other simultaneously, both compare their 32-byte router hashes lexicographically and keep the same connection. Passing a nil listener puts NTCP2 into outbound-only mode with zero listening TCP sockets. When `Keepalive` is set (45s in `NetworkProfileClient`, matching `VTLS.Keepalive = 45s` and `VQUIC.Keepalive = 22s`), idle sessions send padded `BlockPadding` frames (0-96 B) scheduled with centered Normal jitter in `[0.50*B, 1.20*B]` around the configured base interval `B` (with session-center drift and a `0.50*B` minimum idle guard).

Go 1.24+ turns on Linux Multipath TCP (`IPPROTO_MPTCP`) and 15s kernel TCP keepalives by default on zero-value `net.ListenConfig` and `net.Dialer`. IVNP explicitly disables both (`SetMultipathTCP(false)`, `KeepAlive = -1`) across all TCP listeners and dialers unless a caller opts into kernel keepalive; relay profiles with `Keepalive == 0` rely on `IdleTimeout = 10m` instead of 15-second kernel probes.

Outbound dialing in both NTCP2 and SSU2 only accepts IP literals and never DNS-resolves hostnames from a `RouterInfo`. Under `RequirePublicPeerAddresses` (`public` profile), both transports skip non-public unicast ranges (private, loopback, link-local, CGNAT `100.64.0.0/10`, `0.0.0.0/8`, ULA `fc00::/7`, multicast, unspecified, and IPv4-mapped forms), including on SSU2 relay-introduced peers. `PeerReachable` and `InspectPeer` apply the same filter up front.

## SSU2 (UDP, `dataplane/internal/transport/ssu2`)

SSU2 runs `Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256` over UDP with dual-ChaCha20 header masking, selective ACKs, RFC 6298 retransmission, PeerTest, and introducer-assisted hole punching.

### Wire headers and header masking

| Header | Length | Packet types | Layout |
| --- | --- | --- | --- |
| `ShortHeader` | 16 B | `Data (6)`, `SessionConfirmed (2)` | `DestConnID[8] \|\| PacketNumber[4, BE] \|\| Type[1] \|\| Frag[1] \|\| Flags[2]` |
| `LongHeader` | 32 B | `SessionRequest (0)`, `SessionCreated (1)`, `PeerTest (7)`, `Retry (9)`, `TokenRequest (10)`, `HolePunch (11)` | `DestConnID[8] \|\| PacketNumber[4, BE] \|\| Type[1] \|\| Ver[1] \|\| NetID[1] \|\| Flags[1] \|\| SourceConnID[8] \|\| Token[8]` |

`ProtectHeader` uses the final 24 bytes of the UDP datagram (high-entropy AEAD ciphertext/tag) as two 12-byte ChaCha20 nonces: the first 12 bytes mask `DestConnID` under `headerKey1`, and the last 12 bytes mask bytes `8..16` under `headerKey2` (counter 1). For `SessionRequest` and `SessionCreated`, bytes `16..64` (`SourceID || Token || EphemeralKey`) are masked with `headerKey2` and a zero nonce; for out-of-session packets (`TokenRequest`, `Retry`, `PeerTest`, `HolePunch`), bytes `16..32` are masked with the intro key and a zero nonce.

### Retry tokens, half-open limits, and fragmented `SessionConfirmed`

Before doing X25519 work, the responder unmasks the header onto the stack and verifies the 8-byte `Token`. Missing or invalid tokens trigger a stateless `Retry (9)` carrying an HMAC-SHA256 token bound to `(remoteAddrPort, destConnID, srcConnID, timeBucket)`. Unauthenticated `TokenRequest` and tokenless `SessionRequest` packets are rate-limited to 16 retries/s per IPv4 address or IPv6 `/64` in a fixed 1024-slot hashed table.

Inbound and outbound pending handshakes each have their own `MaxPending` budget (default 64) so inbound floods can't starve outbound dials. Inbound half-open handshakes expire after 5s (or `HandshakeTimeout` if shorter), capped at 4 per IPv4 address or IPv6 `/64`; when full, a valid new request evicts the oldest half-open entry.

Because a signed `RouterInfo` plus PQ keys can exceed one UDP MTU, `SessionConfirmed` splits into up to 15 fragments (`ShortHeader` byte 13 carries `(fragIdx << 4) | totalFrags`) reassembled out of order by `ConfirmedReassembler`. If an initiator reuses a cached `NewToken` and therefore reuses a responder receive CID belonging to an established session, the unauthenticated `SessionRequest` leaves that live session untouched. The pending handshake only intercepts packets from its own endpoint and replaces the established session after `SessionConfirmed` only if both authenticate the same router hash.

Published addresses always use the canonical `"SSU2"` style rather than legacy `"SSU"`. Whenever an NTCP2 or SSU2 address lacks a static `host`/`port` (firewalled or `OutboundOnly`), the publisher attaches `caps` (`"4"`, `"6"`, or `"46"`) so Java I2P and `i2pd` responders can match IP family and locate the intro key `i`. Once a static or NAT-mapped `host`/`port` is active, family-only caps are stripped.

### Pipeline stages and public vs. dedicated profiles

`SSU2Manager` keeps expensive handshakes and gzip decompression off the established-session ACK path:

- `readLoop` reads batches via `recvmmsg` on `linux/amd64` and `linux/arm64` (tracking `SO_RXQ_OVFL` drops; bypassed when `SharedPortMux` delivers slabs directly).
- Established data packets route to `DestinationID`-sharded `authQueues` (512 per worker) -> `authLoop` (in-place AEAD open, `ACKTracker`, immediate ACK on `ImmediateACK` or every 12 packets with a 1ms tail) -> per-peer `dispatchQueues` (512-batch lazy pool, tail-drop on saturation) -> `dispatchLoop`.
- Handshake and out-of-session packets (`TokenRequest`, `Retry`, `SessionRequest/Created/Confirmed`, `PeerTest`, `Relay`, `HolePunch`) go to `setupQueue` -> `setupLoop`.
- `egressLoop` drains 128 egress slots (112 bulk permits, 16 reserved for ACKs/relays/handshakes), Fisher-Yates shuffles independent relay and peer-test packets across bulk slots to break timing correlation, and flushes via `sendmmsg` (with Linux `UDP_SEGMENT` GSO and independent read/write fallback flags).

ACK matching uses an open-addressed `O(1)` packet-number hash table with a per-session random salt. Public and dedicated networks keep identical SSU2 wire framing while using different congestion parameters:

| Parameter | Public (`netId == 2`) | Dedicated (`netId != 2`) |
| --- | --- | --- |
| Initial / max window | 3 * MTU / 1 MiB | 16 * MTU / 4 MiB |
| Initial / min RTO | Standard / 1s floor | 400ms / 50ms floor |
| Fast-retransmit / timeout reset | Standard / 1 * MTU | 0.7 backoff / 8 * MTU floor |
| Tracked packets per session | 512 | Up to 2048 (64 MiB global cap) |

Inbound I2NP fragmentation reassembly allows at most 64 concurrent messages per session, `4 * maxI2NP` bytes per session, 16 MiB globally, and a 30s deadline from the first fragment (later fragments don't extend it).

### PeerTest, introducer relays, and outbound-only UDP

Alice, Bob, and Charlie run the 7-message signed `PeerTest` exchange (`"PeerTestValidate" || bobHash [|| aliceHash]`) to classify reachability into `PeerTestOK`, `PeerTestFirewalled`, or `PeerTestSymmetricNAT` (requiring at least two consistent port-translated observations).

Firewalled routers maintain up to 3 introducers (`iexp0..2`, `ihost0..2`, `ikey0..2`, `iport0..2`, `itag0..2`). Acting as Bob, a router caps in-flight relay forwards at `MaxPending` total and 4 per source IPv4 or IPv6 `/64` (reject code 3), caching Alice's compressed `RouterInfo` up to `MaxSessions` (256). When Alice sends a signed `RelayRequest`, Bob forwards Alice's `RouterInfo` and `RelayIntro` to Charlie; Charlie sends `HolePunch (11)` to Alice's apparent `IP:port` and returns a signed `RelayResponse` carrying an address token through Bob, and Alice initiates `SessionRequest`. Charlie rejects `RelayIntro` from peers without an active granted tag (code 64), rejects multicast/broadcast or disallowed non-public endpoints (code 65), drops duplicate nonces within `2*MaxClockSkew`, and returns code 66 if one introducer exceeds `MaxPending` forwards per `HandshakeTimeout`.

With `OutboundOnly = true`, client routers open zero wildcard `0.0.0.0` UDP sockets (avoiding OS inbound firewall prompts). `ConnectedUDPSocket` lazily dials per-peer `net.DialUDP` sockets (`ConnectedBatchWriter` using `sendmmsg`/GSO with no peer address to avoid `EISCONN`), drops unsolicited handshakes, PeerTests, and HolePunches, and disables introducer roles. When `Keepalive > 0` (22s in `NetworkProfileClient`), idle sessions emit padded `BlockPadding` packets (5-96 B) with `ImmediateACK` (`header.Fragment = 1`) on centered Normal jitter (`[0.50*B, 1.20*B]`), refreshing NAT mappings in 1 RTT. Unexpired peer-issued `NewToken` leases persist to `StateDir/ssu2.tokens` (`0600`, SHA-256 verified) so warm restarts reconnect in 1 RTT without a `Retry` round-trip.

## Multi-hop and zero-hop tunnels (`dataplane/internal/tunnel`)

Every `TunnelData` (type 18) message is 1028 bytes: `tunnelID[4, BE] || iv[16] || checksum[4] || nonZeroPadding[0..1003] || 0x00[1] || deliveryBlocks[1..1003]`. The checksum is `SHA256(deliveryBlocks || iv)[:4]`, checked in constant time at the endpoint.

`LayerCipher` runs double-IV AES-256-CBC over the 1024-byte body using an AES-256 `ivBlock` and four lazily initialized inline CBC slots guarded by `atomic.Uint32` CAS:

1. AES-ECB encrypt (or decrypt) the 16-byte IV with `ivBlock`.
2. AES-256-CBC encrypt (or decrypt) the 1008-byte body with the hop's layer key and that updated IV.
3. AES-ECB encrypt (or decrypt) the 16-byte IV a second time with `ivBlock` to block cross-hop IV correlation.

On inbound tunnels, each transit hop encrypts forward and the creator (IBEP) decrypts in reverse hop order. On outbound tunnels, the creator (OBGW) pre-decrypts in reverse hop order, transit hops encrypt forward, and the final hop (OBEP) recovers the plaintext delivery blocks and verifies the checksum.

### Fragmentation, zero-hop mode, and async transit forwarding

One 1024-byte frame holds up to 1003 bytes of delivery blocks. Larger I2NP messages split into up to 64 fragments:

- `FirstFragment`: `flag[1]` (`(deliveryType << 5) | 0x08` if fragmented) `|| [tunnelID[4]] || [toHash[32]] || msgID[4] || size[2] || frag0`.
- `FollowOnFragment`: `flag[1]` (`0x80 | (fragNum[1..63] << 1) | isLast`) `|| msgID[4] || size[2] || fragN`.

Unfragmented blocks pass zero-copy without locking. Fragmented messages go through the endpoint's embedded `Reassembler` (128 concurrent message IDs, 45s TTL, 64-bit `seen`/`terminal` bitmasks over pooled leases), handling out-of-order arrival and rejecting conflicting duplicates (`ErrFragment`).

When `ZeroHop = true` (default both ways on `direct`, outbound on `client`, blocked on `public`/`netId = 2` unless `allow_zero_hop = true`), `sendBlock` skips fragmentation and AES-256-CBC and delivers the I2NP frame directly to the target gateway or peer. Control-plane route preparation calls `EnsureSession` beforehand so `dataplane` never dials implicitly.

When transit bandwidth pacing is active (default 128 KiB/s under `ParticipationLight`), participating IBGW, intermediate, and OBEP frames pass through a lock-free GCRA limiter that drops excess transit packets instead of backpressuring transport readers. Sharded async transit workers offload slow peer writes off transport read loops and batch multi-fragment IBGW writes atomically. Production runs `min(4, max(2, CPUs/2))` workers (1 in deterministic simulation, up to 16 max), with 256-item / 2 MiB shard queues, 64-item / 512 KiB per-peer caps (24 items / 256 KiB for OBEPs), a 500ms send timeout, and exponential stall cooldowns from 500ms to 16s. Rate-limit and async transit drops increment `ivnp_tunnel_participating_dropped_total`.

## Short Tunnel Build (`controlplane/internal/tunnel`)

IVNP builds exploratory and client tunnels with 218-byte `ShortTunnelBuild` records (I2NP type 25, Proposal 157; replies via type 26 `OutboundTunnelBuildReply`). Participating transit admission rejects legacy 528-byte `VariableTunnelBuild` (type 23) requests without installing any circuit (sealing reply code 30, or dropping silently when `DropRejectedTransit` is set).

Each 218-byte request record packs `toPeer[16] (SHA256(hopIdent)[:16]) || ephemeralPub[32] || ChaCha20Poly1305(154B plaintext)[170]`. The 154-byte plaintext holds `ReceiveTunnelID[4]`, `NextTunnelID[4]`, `NextIdent[32]`, `Flags[1]` (bit 7 = IBGW, bit 6 = OBEP), `Unused[2]`, `LayerEncType[1]` (`0` = AES-256-CBC), `RequestTime[4]` (minutes), `Expiration[4]` (seconds), `SendMessageID[4]`, canonical `Mapping` options, and random padding.

For each hop, `shortBuildSymmetricState` runs `Noise_N_25519_ChaChaPoly_SHA256`, mixes `hopStaticPub`, `ephemeralPub`, and `ECDH(e, hopStaticPub)`, seals the 154-byte plaintext at `nonce = 0`, and derives hop keys from `ck`:

- `ck, ReplyKey = HKDF(ck, "", "SMTunnelReplyKey")`
- `ck, LayerKey = HKDF(ck, "", "SMTunnelLayerKey")`
- OBEP: `ck, IVKey = HKDF(ck, "", "TunnelLayerIVKey")`, `ck, GarlicKey = HKDF(ck, "", "RGarlicKeyAndTag")`, `GarlicTag = ck[:8]`.
- Non-OBEP: `IVKey = ck`.

Each hop decrypts its own slot, seals its 202-byte reply under `ReplyKey` at `nonce = recordIndex`, and transforms every other slot `j` with ChaCha20 (counter 1, `nonce[4:12] = LE64(j)`).

To catch hops that tamper with slots they don't own during inbound builds, `StartInbound` allocates `max(4, len(Hops)+1)` slots, puts a synthetic fake record into one unused slot, records its SHA-256 digest, and pre-transforms that slot with the first `N-1` hops' reply keys. Those `N-1` hops cancel the pre-transform out as the build traverses the tunnel, and the final hop applies its reply key. When the build comes back to the creator, it strips the final hop's reply key and verifies the SHA-256 matches, aborting with `ErrBuildFakeRecord` if anything changed.

## Dedicated-network VTLS and VQUIC

On dedicated networks (`netId != 2`, non-public profiles), routers can enable VTLS (TLS 1.3 over TCP) and VQUIC (QUIC v1 over UDP), using the Veil v2 protocol with mutual client proof-of-possession, RFC 10024 `X25519MLKEM768` key exchange gated by per-SNI origin parity, active-probe fallback proxying, and single-port multiplexing via `SharedPortMux`. Wire formats, HKDF labels, SNI catalog rules, fallback limits, and VQUIC NAT/PeerTest flows are in [VTLS and VQUIC Protocol Specification](vtls-vquic-spec.md).

`TransportMux` intersects local and remote transports in priority order (`VQUIC > VTLS > NTCP2/SSU2`) with Happy Eyeballs fallback (1.0s-1.4s jittered stagger on `(VQUIC, VTLS)`, 2s on public I2P). Veil `v=2` is a hard cutover: `v=1` Veil addresses are ignored and mixed-version peers downgrade automatically to `NTCP2` or `SSU2`. Multi-hop tunnel selection tracks 8 transport/family bits (`{NTCP2, SSU2, VTLS, VQUIC} x {IPv4, IPv6}`) to pair compatible adjacent hops. VTLS and VQUIC are blocked by default on `netId == 2` or `profile == public` unless explicitly opted in via `WithAllowVeil()` / `[network] allow_veil = true`.
