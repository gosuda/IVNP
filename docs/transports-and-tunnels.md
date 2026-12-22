# Transports & Tunnels

This document details IVNP's point-to-point transport protocols (**NTCP2** over TCP, **SSU2** over UDP, and dedicated-network **VTLS**/**VQUIC**) and its multi-hop tunnel subsystem (1024-byte layered AES-256-CBC execution, gateway fragmentation, endpoint reassembly, and ECIES-X25519 tunnel building).

---

## 1. Noise XK Handshake Engine (`dataplane/internal/transport/noise`)

Both NTCP2 and SSU2 build on `noise.SymmetricState` (`dataplane/internal/transport/noise/state.go`), which implements the Noise Framework symmetric state machine over `ChaCha20-Poly1305` and `SHA-256`:

- **`Initialize(protocolName)`**: Sets `h = pad32(protocolName)` if `len(protocolName) <= 32`, else `SHA256(protocolName)`. Sets `ck = h` and `nonce = 0`.
- **`MixHash(data)`**: Updates `h = SHA256(h || data)`.
- **`MixKey(dhOutput)`**: Runs 2-output HKDF-SHA256 (`kdf2(ck, dhOutput)`), updates `ck`, initializes `ChaCha20Poly1305` with the derived 32-byte cipher key, and resets `nonce = 0`.
- **`EncryptAndHash(dst, plaintext)` / `DecryptAndHash(dst, ciphertext)`**: Seals or opens with a 12-byte nonce (`0x00000000 || LE64(nonce)`) and `h` as Associated Data (AD), mixes the ciphertext into `h`, and increments `nonce`.

---

## 2. NTCP2 Transport (`dataplane/internal/transport/ntcp2`)

NTCP2 provides authenticated, length-obfuscated TCP transport using `Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`.

### 2.1 Three-Flight Noise XK Handshake (`handshake.go`)

```mermaid
sequenceDiagram
    participant Alice as Alice (Initiator)
    participant Bob as Bob (Responder)

    Note over Alice,Bob: Pre-Message: MixHash(nil), MixHash(BobStaticPub)
    Alice->>Bob: 1. SessionRequest: AES-CBC(BobHash, BobIV, X)[32B] || AEAD(Options)[32B] || Padding
    Note over Alice,Bob: MixHash(X), MixKey(ECDH(e, rs)), MixHash(Padding)
    Bob->>Alice: 2. SessionCreated: AES-CBC(BobHash, AESState, Y)[32B] || AEAD(Options)[32B] || Padding
    Note over Alice,Bob: MixHash(Y), MixKey(ECDH(e, re)), MixHash(Padding)
    Alice->>Bob: 3. SessionConfirmed: AEAD(AliceStaticPub)[48B] || MixKey(ECDH(s, re)) || AEAD(RouterInfo + Padding)
```

1. **Message 1 (`SessionRequest`)**:
   - Alice generates an X25519 ephemeral key `X` (32 bytes) and encrypts it in place using AES-256-CBC with Bob's 32-byte router identity hash as the key and Bob's published 16-byte `i` option (`remoteIV`) as the IV. The second 16-byte ciphertext block (`dst[16:32]`) is retained as `aesState` for Message 2.
   - When `checkLegacyPadding` is enabled, Alice rejects padding lengths that would produce a total Message 1 length of exactly `288` bytes (`LegacyNTCPMaxSessionRequestLen + 1`), preventing ambiguity with legacy NTCP1.
   - Alice calls `MixHash(X)` and `MixKey(ECDH(e, rs))`, encrypts the 16-byte `SessionRequestOptions` (`NetworkID`, `Version = 2`, `PaddingLength`, `Message3Part2Length`, `Timestamp` in seconds) into `dst[32:64]`, appends cleartext `padding`, and calls `MixHash(padding)`.
2. **Message 2 (`SessionCreated`)**:
   - Bob decrypts `X`, checks `(X)` against the 4096-entry ephemeral replay ring (`ntcp2_manager.go`), verifies `NetworkID` and clock skew (`±120s`), and reads `PaddingLength` bytes of padding.
   - Bob generates ephemeral key `Y`, calls `MixHash(Y)` and `MixKey(ECDH(e, re))`, encrypts `Y` with AES-256-CBC using Bob's router hash and `aesState` as the IV, encrypts `SessionCreatedOptions` into `dst[32:64]`, appends `padding`, and calls `MixHash(padding)`.
3. **Message 3 (`SessionConfirmed`)**:
   - **Part 1 (48 bytes)**: Alice encrypts her 32-byte static X25519 public key (`s`) under the Message 2 cipher key at `nonce = 1`.
   - Both sides compute `MixKey(ECDH(s, re))`.
   - **Part 2 (`Message3Part2Length` bytes)**: Alice encrypts her payload frame (which must begin with `BlockRouterInfo` containing her signed `RouterInfo`) at `nonce = 0`.

### 2.2 Data Phase & SipHash-2-4 Frame Length Masking (`frame.go`, `session.go`)

After Message 3 completes, `newDataSession` splits the chaining key into directional ChaCha20-Poly1305 keys (`kab`, `kba`) and derives directional SipHash-2-4 states (`sipAB`, `sipBA`) via `askMaster = HMAC-SHA256(temp, "ask" || 0x01)` and `"siphash"`:

- Each data frame on the TCP stream is preceded by a 2-byte big-endian ciphertext length (`16..65535`).
- Before sending (and upon receiving), `SipState` advances `iv = sipHash24(k0, k1, iv)` and XORs the 2-byte length with `uint16(iv)`.
- `Session` serializes outbound writes through a bounded `writeQueue` (`writeQueueCap = 32`, `writeQueueMaxBytes = 256 KiB`) served by a dedicated `writeLoop` (`WriteInPlaceLeaseContext` hands slab leases directly to `writeLoop` without an intermediate copy), coalescing ready small frames up to `32 KiB` per TCP write while flushing independently when waiter slots fill.
- Inside the AEAD plaintext (`MaxPlaintextFrame = 65519` bytes), `BlockIterator` parses TLV blocks (`1B type || 2B length || data`): `BlockDateTime (0)`, `BlockOptions (1)`, `BlockRouterInfo (2)`, `BlockI2NP (3)` (carrying a 9-byte transport I2NP header + payload), `BlockTermination (4)`, and `BlockPadding (254)` (which must be the final block in a frame).

### 2.3 Connection Management, Keepalives & Crossed-Dial Resolution (`ntcp2_manager.go`)

`NTCP2Manager` deduplicates concurrent outbound dials to the same peer hash (`dialing` map) and enforces `defaultNTCP2MaxSessions = 256` and `defaultNTCP2MaxPending = 64`. If two routers dial each other simultaneously, `preferInboundSession(local, peer)` compares the 32-byte router hashes lexicographically so both peers deterministically retain the same connection and close the duplicate. Passing a nil `NTCP2` listener runs `NTCP2Manager` in dial-only outbound mode with zero TCP listening sockets. When `NTCP2ManagerConfig.Keepalive > 0` (`45s` default in `NetworkProfileClient`, matching `VTLS.Keepalive = 45s` and `VQUIC.Keepalive = 22s`), `keepaliveLoop` sends variable-length `BlockPadding` frames (`0..96 B` discrete truncated Normal padding) scheduled with 2nd-order centered Normal jitter (`[0.50*B, 1.20*B]` with OU session-center drift and `minIdle = 0.50*B`) whenever a session remains idle, keeping NAT and firewall state alive.

**TCP Socket Fingerprint Hardening (`dataplane/internal/router/network.go`)**: Go 1.24+ enables Linux listener Multipath TCP (`IPPROTO_MPTCP`) and silent `15s` kernel TCP KeepAlive by default on zero-value `net.ListenConfig` and `net.Dialer`. `NativeSocketRuntime` (`hardenTCPListenConfig`, `hardenTCPDialer`), fallback direct dialers (`NTCP2Manager`, `VTLSManager`, `vtls.spliceFallback`), reseed HTTP transport (`controlplane/internal/runtime/controller.go`), clearnet address-book transport and daemon listeners (`node/internal/runtime/node.go`), frontend/SAM/WebUI fallback listeners and SAM `STREAM FORWARD` dialers, and `cmd/ivnp-reseed` TCP probers and public/admin/pprof HTTP listeners (`listenHardenedTCP`) unconditionally disable MPTCP (`SetMultipathTCP(false)`) and disable kernel TCP KeepAlive (`KeepAlive = -1`) unless a caller explicitly sets `KeepAlive > 0` or `KeepAliveConfig.Enable = true`. `NetworkProfileClient` (both INI and SDK `WithNetworkProfile`/`WithVTLS`/`WithVQUIC`) sets `VTLS.Keepalive = 45s` and `VQUIC.Keepalive = 22s`. Relay profiles with `Keepalive == 0` rely on `IdleTimeout = 10m` and application-layer session traffic rather than 15-second kernel TCP probes.

Outbound address selection (`selectNTCP2AddressForNetwork` in `ntcp2_manager.go`, `selectSSU2AddressForNetwork` in `ssu2_manager.go`, policy in `dial_address_policy.go`) accepts only IP literal hosts, so a `RouterInfo` hostname is never resolved. When the control plane sets `RequirePublicPeerAddresses` (the `public` network profile), both managers also skip addresses that are not globally routable unicast (private, loopback, link-local, CGNAT `100.64.0.0/10`, `0.0.0.0/8`, ULA `fc00::/7`, multicast, unspecified, and IPv4-mapped forms), and SSU2 applies the same check to relay-introduced endpoints. `PeerReachable` and `InspectPeer` use the same policy, so peer selection does not pick routers whose only addresses would be refused at dial time. The `dedicated`, `direct`, and `client` profiles leave the flag unset.

---

## 3. SSU2 Transport (`dataplane/internal/transport/ssu2`)

SSU2 is a UDP transport built on `Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256` with ChaCha20 header encryption, selective ACK tracking, RFC 6298 retransmission, dynamic MTU discovery, 7-message peer testing, and introducer-assisted NAT hole punching.

### 3.1 Wire Headers & Dual-ChaCha20 Header Protection (`packet.go`, `token.go`)

SSU2 uses a 16-byte `ShortHeader` for `Data (6)` and `SessionConfirmed (2)` packets, and a 32-byte `LongHeader` for `SessionRequest (0)`, `SessionCreated (1)`, `PeerTest (7)`, `Retry (9)`, `TokenRequest (10)`, and `HolePunch (11)`:

```
ShortHeader (16 bytes):
┌───────────────────────────────────────────────┬───────────────────────┬──────┬──────┬──────────┐
│ Destination Connection ID (8B)                │ Packet Number (4B, BE)│Type1B│Frag1B│Flags(2B) │
└───────────────────────────────────────────────┴───────────────────────┴──────┴──────┴──────────┘

LongHeader (32 bytes = DestConnID[8] || PacketNumber[4] || Type[1] || Ver[1] || NetID[1] || Flags[1] || SourceConnID[8] || Token[8])
```

`ProtectHeader(packet, headerKey1, headerKey2, extra)` obfuscates headers using the last 24 bytes of the UDP datagram (which sit inside the high-entropy AEAD ciphertext/tag) as two 12-byte ChaCha20 nonces:

1. `nonce1 = packet[len(packet)-24 : len(packet)-12]`
2. `nonce2 = packet[len(packet)-12:]`
3. Bytes `0..8` (`DestinationID`) are XORed with `ChaCha20(headerKey1, nonce1, counter=1)`.
4. Bytes `8..16` (`PacketNumber[4] || Type[1] || Frag/DataFlags/Ver[1] || Flags[2] / (NetID[1] || Flags[1])`) are XORed with `ChaCha20(headerKey2, nonce2, counter=1)`.
5. For `SessionRequest` and `SessionCreated` (`extra = 48`), bytes `16..64` (`SourceID[8] || Token[8] || EphemeralKey[32]`) are XORed with `ChaCha20(headerKey2, zeroNonce, counter=1)`.
6. For out-of-session packets (`TokenRequest`, `Retry`, `PeerTest`, `HolePunch`), bytes `16..32` (`SourceID || Token`) are masked with `ChaCha20(introKey, zeroNonce, counter=1)`.

### 3.2 Stateless Retry Tokens & Fragmented `SessionConfirmed` (`handshake.go`, `token.go`)

- **Address Validation Tokens**: Before running an X25519 handshake, `PeekSessionRequest` unmasks the header into a stack copy and verifies the 8-byte `Token`. If the token is missing or invalid, the responder sends a `Retry (9)` packet carrying a stateless HMAC-SHA256 token bound to `(remoteAddrPort, destConnID, srcConnID, timeBucket)` without allocating session state. `TokenRequest` and token-less `SessionRequest` packets are unauthenticated and may carry a spoofed source, so the responder sends at most `ssu2MaxRetriesPerSource = 16` `Retry` packets per second to one IPv4 address or IPv6 `/64` and drops further requests from that source until the next one-second window. The counters live in a fixed table of `1024` seeded-hash slots, so spoofed sources cannot grow memory.
- **Half-Open Handshake Budgets**: Inbound and outbound pending handshakes each have a budget of `MaxPending` (default `64`). Inbound pressure thus cannot block a handshake that the router starts. An inbound entry waits for `SessionConfirmed` for at most `ssu2InboundHalfOpenTimeout = 5s`. A shorter handshake timeout overrides this limit. One IPv4 address or IPv6 `/64` holds at most `ssu2MaxInboundPendingPerSource = 4` inbound entries. This cap also applies to a request that replaces a pending `DestinationID` of a different endpoint. When the inbound table is full, a new valid request evicts the oldest half-open entry.
- **Multi-Fragment `SessionConfirmed`**: Because a signed `RouterInfo` plus ML-KEM or X25519 keys can exceed a single UDP MTU, `BuildSessionConfirmedFragments` splits the encrypted Message 3 payload across up to 15 fragments (`ShortHeader` byte 13 encodes `(fragmentIndex << 4) | totalFragments`). On the responder, `ConfirmedReassembler` collects fragments out of order and executes `ParseSessionConfirmed` once all fragments arrive.
- **Connection ID Ownership**: An initiator that reuses a cached `NewToken` also reuses the responder's receive connection ID from its previous session, so a `SessionRequest` may name the ID of a session that is still established. The `SessionRequest` is not authenticated, so it never removes that session. The pending handshake takes only packets from its own endpoint, and the established session keeps receiving the rest. When `SessionConfirmed` completes, the new session replaces the occupant only if both authenticate the same router hash; a handshake from a different router is dropped.
- **Canonical `"SSU2"` Style & Unpublished Address-Family `caps`**: `newStaticAddressPublisher` (`controlplane/internal/runtime/controller.go`) publishes the canonical `"SSU2"` transport style rather than legacy `"SSU"`. Whenever an NTCP2 or SSU2 address has no static `host`/`port` (firewalled, unmapped, or `OutboundOnly`), the publisher attaches `caps` (`"4"`, `"6"`, or `"46"`, selected by `unpublishedAddressCaps` from `Bind.Host` or `ConfigurationNetwork`) so remote Java I2P and `i2pd` responders can match the session's IP family during `SessionConfirmed` and locate the initiator's SSU2 introduction key (`i`). While a static or NAT-mapped `host`/`port` is active, family-only caps (`"4"` and `"6"`) are omitted or stripped by `stripAddressFamilyCaps` (`controlplane/internal/runtime/nat_mapping.go`) so peers infer the IP family strictly from `host`.

### 3.3 Worker Pipeline Isolation & Batch UDP I/O (`ssu2_manager.go`, `ssu2_setup_queue.go`, `batch*.go`)

To prevent expensive handshake cryptography or gzip `RouterInfo` decompression from delaying established-session ACKs, `SSU2Manager` separates packet processing into dedicated stages:

```
UDP Socket (recvmmsg on linux/amd64 and linux/arm64, SO_RXQ_OVFL drop tracking)
       │
       ▼
   readLoop (8 batches × 32 packets; bypassed by SharedPortMux direct slab delivery)
       │
       ├──► Established Data Packet? ──► DestinationID-sharded authQueues (512/worker) -> authLoop
       │                                  ├─ In-place AEAD open + ACKTracker update (bounded to MaxACKRanges decoded ranges)
       │                                  ├─ ACK generation (immediate on ImmediateACK flag or every 12 data pkts; ackLoop 1ms tail)
       │                                  └─ Per-peer dispatchQueues (512-batch lazy pool, non-blocking tail-drop on saturation) -> dispatchLoop
       │
       └──► Handshake / Out-of-Session? ► setupQueue (setupLoop)
                                          └─ TokenRequest, Retry, SessionRequest,
                                             SessionCreated, SessionConfirmed,
                                             PeerTest, Relay, HolePunch
```

On the transmit side, `egressLoop` drains `egressQueue` (`ssu2EgressSlots = 128` slots, with `ssu2BulkEgressPermits = 112` reserving `16` priority slots for ACKs, relays, and handshake control packets), applies a CSPRNG Fisher-Yates shuffle (`shuffleRelaySlots`) across independent relay/peer-test packets even across intervening bulk slots to prevent timing correlation, and writes vector batches via `sendmmsg` (`WriteBatchPrefix`, with Linux `UDP_SEGMENT` GSO coalescing and separate read/write vector fallback flags so a send fallback cannot disable receive GRO). Established-session ACK matching uses an open-addressed `O(1)` packet-number hash table (`pnTable` keyed with a per-session random `pnHashSalt`). Public I2P (`netId == 2`) preserves conservative SSU2 defaults (`3 × MTU` initial window, `1 MiB` max window, `ssu2MaxTrackedPackets = 512`, `1s` RTO floor, `1 × MTU` timeout reset), while dedicated networks (`netId != 2`) use `initReliabilityProfile` (`16 × MTU` initial window, `ssu2DedicatedMaximumSendWindow = 4 MiB`, `400ms` initial RTO, `50ms` minimum RTO with `max(4*rttvar, rtt/2, 25ms)` margin, `0.7` gentle fast-retransmit backoff, `8 × MTU` / half-window timeout floor, and up to `ssu2DedicatedMaxTrackedPackets = 2048` lazily grown tracked packets bounded across all sessions by `ssu2MaxGlobalRetransmitBytes = 64 MiB`) without altering SSU2 wire framing.

On the receive side, each session reassembles `FirstFragment` and `FollowOnFragment` blocks for at most `ssu2MaxFragmentedMessages = 64` concurrent I2NP messages. Incomplete reassembly is bounded to `ssu2MaxFragmentBytesPerSession` (four maximum-size I2NP messages) per session and `ssu2MaxFragmentBytes = 16 MiB` across all sessions; a fragment that would exceed either budget drops its whole message. An incomplete message expires `ssu2FragmentLifetime = 30s` after its first fragment arrived, and later or duplicate fragments do not extend that deadline.

### 3.4 NAT Traversal: PeerTest & Introducer Relay (`peertest.go`, `introduction.go`, `ssu2_introduction.go`)

- **7-Message PeerTest**: Alice, Bob, and Charlie exchange signed `PeerTestBlock` messages (`"PeerTestValidate" || bobHash [|| aliceHash]`). `SSU2Manager` classifies the local node's UDP reachability into `PeerTestOK`, `PeerTestFirewalled`, or `PeerTestSymmetricNAT` (requiring at least two consistent port-translated external observations in `symmetricEvidence`).
- **Introducer Relay & Hole Punching**: Firewalled routers maintain up to `ssu2RelayTarget = 3` introducer sessions (`RelayTagRequest` / `RelayTag`) and publish `iexp0..2`, `ihost0..2`, `ikey0..2`, `iport0..2`, `itag0..2` options in their `RouterInfo`. As Bob, a router holds at most `MaxPending` relay forwards in flight, and at most `ssu2MaxRelayForwardsPerSource = 4` of them for Alices at one IPv4 address or IPv6 `/64`; a request over either limit gets reject code `3`. When Alice wants to reach firewalled Charlie through Bob:
  1. Alice sends a signed `RelayRequest` (`"RelayRequestData" || bobHash || charlieHash`) to Bob.
  2. Bob forwards Alice's compressed `RouterInfo` `DatabaseStore` and a `RelayIntro` block to Charlie. Bob caches the compressed store per Alice hash; the cache holds at most `MaxSessions` entries (default `256`) and evicts the oldest stored snapshot when a new Alice needs a slot.
  3. Charlie transmits an out-of-session `HolePunch (11)` datagram to Alice's apparent IP:port and sends a signed `RelayResponse` (`"RelayAgreementOK" || bobHash`) back through Bob.
  4. Alice receives `RelayResponse` (or `HolePunch`) and immediately initiates `SessionRequest` using the token embedded in `RelayResponse`.
- **Charlie's `RelayIntro` Admission**: Charlie acts on a `RelayIntro` only when the forwarding session belongs to an introducer that granted Charlie an unexpired relay tag (an entry in `advertisedRelays`) and the block carries that tag; any other peer gets reject code `64`. After Alice's signature verifies, Charlie rejects multicast or IPv4 broadcast endpoints (and any non-public endpoint when `RequirePublicPeerAddresses` is set) with code `65`, silently drops a nonce it has already acted on within `2 × MaxClockSkew`, and answers code `66` once one introducer has forwarded `MaxPending` introductions within one `HandshakeTimeout`. Only then does Charlie mint the address token and send the `HolePunch`.

### 3.5 Outbound-Only Connected UDP, Keepalives & Token Persistence (`dataplane/internal/router/{connected_udp.go,ssu2_manager.go}`)

- **Connected-UDP Outbound-Only Mode (`ConnectedUDPSocket`, `SSU2ManagerConfig.OutboundOnly`)**: Client-only routers configured with `OutboundOnly = true` open zero wildcard UDP listeners (`bind(0.0.0.0)` is never invoked), avoiding macOS and Windows inbound firewall prompts. `ConnectedUDPSocket` lazily dials one per-peer connected UDP socket (`net.DialUDP`) on `WriteToUDPAddrPort` bounded by `MaxPeers`, exposes `ConnectedBatchWriter` (`sendmmsg` + Linux `UDP_SEGMENT` GSO without peer addresses to avoid `EISCONN`), sweeps idle sockets, drops peer sockets when sessions close or handshakes fail, and joins all per-peer reader goroutines on `Close()`. `SSU2Manager` drops unsolicited inbound `SessionRequest`, `TokenRequest`, `PeerTest`, and `HolePunch` packets and disables introducer solicitation, relay grants, and Alice/Bob/Charlie PeerTest roles.
- **ACK-Eliciting Keepalives (`SSU2ManagerConfig.Keepalive`)**: When configured (`22s` default in `NetworkProfileClient`), `retransmitLoop` emits a variable-length `BlockPadding` Data packet (`5..96 B` discrete truncated Normal padding) with the SSU2 Immediate ACK flag (`header.Fragment = 1`) scheduled with 2nd-order centered Normal jitter (`[0.50*B, 1.20*B]` with OU session-center drift and `minIdle = 0.50*B`) whenever a session has no in-flight packets and remains idle. On receive, `handleDataFrom` honors `header.Fragment & 0x01 != 0` by immediately queueing a `BlockACK`, refreshing NAT mappings in 1 RTT and triggering retransmit expiry if the path dies.
- **Warm-Start `NewToken` Export & Import (`ExportTokens`, `ImportTokens`)**: `SSU2Manager` exposes deterministic snapshot export/import of unexpired peer-issued `NewToken` leases (`Peer`, `Endpoint`, `DestinationID`, `Token`, `ExpiresAt`). The control plane persists these to `StateDir/ssu2.tokens` (`0600`, SHA-256 verified) so warm restarts skip `TokenRequest` / `Retry` and reconnect in 1 RTT.

---

## 4. Multi-Hop & Zero-Hop Tunnel Execution (`dataplane/internal/tunnel`)

### 4.1 1028-Byte `TunnelData` Wire Layout & Double-IV AES-256-CBC (`crypto.go`, `gateway.go`)

Every I2NP `TunnelData` (type 18) message has a fixed wire size of `1028` bytes (`4-byte TunnelID` + `1024-byte encrypted payload`). At the Inbound Gateway (IBGW) or Outbound Gateway (OBGW), `Gateway.Encode` packs one or more `DeliveryBlock` frames at the end of the 1024-byte body:

```
Offset   0            4            20          24                      24+pad   25+pad          1028
         ┌────────────┬────────────┬───────────┬───────────────────────┬────────┬───────────────┐
         │ TunnelID   │ Tunnel IV  │ Checksum  │ Non-Zero Random       │ Zero   │ Delivery      │
         │ (4B, BE)   │ (16B)      │ (4B)      │ Padding (0..1003B)    │ 0x00   │ Blocks        │
         │            │            │ SHA256[:4]│ (all bytes != 0x00)   │ (1B)   │ (1..1003B)    │
         └────────────┴────────────┴───────────┴───────────────────────┴────────┴───────────────┘
                      ◄────────────────────── 1024-Byte Layer Payload ──────────────────────────►
```

- **Checksum**: `SHA256(deliveryBlocks || iv)[:4]` (verified in constant time by the endpoint via `subtle.ConstantTimeCompare`).
- **Double-IV AES-256-CBC Layer Transform (`LayerCipher`)**: Each hop holds an AES-256 `ivBlock` schedule and four lazily initialized inline CBC mode slots (`atomic.Uint32` CAS fast path, falling back only when >4 goroutines transform the same hop concurrently):
  1. Encrypts (or decrypts) the 16-byte `IV` (`buf[0:16]`) using single-block AES-ECB with `ivBlock`.
  2. Encrypts (or decrypts) the 1008-byte body (`buf[16:1024]`) using AES-256-CBC with the hop's layer key and the updated `buf[0:16]` as IV.
  3. Encrypts (or decrypts) `buf[0:16]` a second time with `ivBlock` to prevent confirmation/tagging attacks across hops.
- **Outbound vs. Inbound Layer Direction**:
  - For an **Inbound Tunnel**, the IBGW receives plaintext delivery blocks and each transit hop applies `LayerCipher.Transform` (constructed with `NewLayerEncryptor`). The creator (IBEP) applies `LayerCipher.Transform` (`NewLayerDecryptor`) in reverse hop order (`len-1` down to `0`).
  - For an **Outbound Tunnel**, the creator (OBGW) pre-decrypts the frame by applying `LayerCipher.Transform` (`NewLayerDecryptor`) in reverse hop order (`len-1` down to `0`). Each transit hop applies `LayerCipher.Transform` (`NewLayerEncryptor`), so the final hop (OBEP) recovers the plaintext delivery blocks and verifies the 4-byte checksum.

### 4.2 Gateway Fragmentation & Out-of-Order Endpoint Reassembly (`blocks.go`, `reassembly.go`)

A single 1024-byte tunnel frame holds at most `maxBlockBytes = 1003` bytes of delivery blocks. When an I2NP message plus its delivery instruction header exceeds remaining space, `Gateway.Fragment` splits it into up to `maxFragments = 64` fragments:

- **Initial Fragment (`FirstFragment`)**: `flag[1]` (`(deliveryType << 5) | 0x08` if fragmented) `|| [tunnelID[4, BE]] || [toHash[32]] || messageID[4, BE] || size[2, BE] || fragment0`.
- **Follow-On Fragment (`FollowOnFragment`)**: `flag[1]` (`0x80 | (fragmentNum[1..63] << 1) | isLastBit`) `|| messageID[4, BE] || size[2, BE] || fragmentN`.

At the tunnel endpoint (`Endpoint.Parse` / `Endpoint.ParseLeased`), unfragmented blocks are emitted zero-copy directly from the 1024-byte buffer without acquiring any mutex. When a fragmented block arrives, `Endpoint` delegates to its embedded `Reassembler` (`dataplane/internal/tunnel/reassembly.go`), which stores delivery metadata alongside fragments under a single mutex, tracks up to `128` concurrent message IDs (`fragmentReassemblyLifetime = 45s`) using 64-bit `seen` and `terminal` bitmasks over `[64]*pool.Lease` + `[64]uint16` length arrays, supports out-of-order arrival (follow-on fragments arriving before fragment 0), assembles directly into a pooled slab lease (`AddLeased`), and rejects conflicting duplicate fragments (`ErrFragment`).

### 4.3 Zero-Hop Tunnels & Transit Bandwidth Pacing (`runtime.go`)

- **Zero-Hop Execution (`OutboundCircuit.ZeroHop`, `InboundCircuit.ZeroHop`)**: When a circuit is installed with `ZeroHop = true` (default for both directions on `NetworkProfileDirect` and for outbound on `NetworkProfileClient`, blocked by default on `NetworkProfilePublic` and `netId=2` unless `WithAllowZeroHop()` / `[tunnel] allow_zero_hop = true` is configured, and blockable on any network via `WithDisallowZeroHop()` / `[tunnel] allow_zero_hop = false`), `sendBlock` bypasses `Gateway.Fragment` and AES-256-CBC layer transforms and delivers the embedded I2NP frame directly to the target peer or gateway via `deliver()`. On inbound `ZeroHop` circuits, `HandleGatewayContext` dispatches directly to the local delivery handler while `HandleContext` rejects raw `TunnelData` frames (`ErrCircuitDirection`). Control-plane route preparation (`resolveRoute`, `sendNetDBThroughPair`) calls `EnsureSession` before invoking the data plane so `dataplane` never dials implicitly; `daemonReplySender` enforces established sessions (`HasSession`) on zero-hop outbound replies and injects self-gateway replies directly via `HandleGatewayContext`.
- **Transit Bandwidth Pacing & Async Transit Forwarding (`RuntimeConfig.TransitBandwidthBytesPerSecond`, `RuntimeConfig.AsyncTransitWorkers`)**: When configured (default `128 KiB/s` under `ParticipationLight`), `HandleGatewayContext` (participating IBGW) and `HandleContext` (intermediate hops and participating OBEPs) gate transit frames through a lock-free GCRA `transitRateLimiter`, dropping excess transit packets without backpressuring transport readers. Sharded async transit workers (`AsyncTransitWorkers = min(4, max(2, CPUs/2))` in production and `1` in deterministic simulation, up to `asyncTransitMaxWorkers = 16`, `asyncTransitShardQueueCap = 256`, `asyncTransitMaxPeerQueued = 64`, `asyncTransitMaxPeerBytes = 512 KiB`, `asyncTransitMaxShardBytes = 2 MiB`, OBEP per-peer sub-caps `24` items / `256 KiB`, `asyncTransitSendTimeout = 500ms`, slow-send threshold `250ms`, exponential stall cooldown `500ms..16s`) offload participating IBGW (with atomic all-or-nothing multi-fragment batching), intermediate hop, and OBEP (`DeliveryRouter` and `DeliveryTunnel`) peer sends off transport read loops and drain cleanly on `Runtime.Close()`. Every rate-limit drop and async transit drop (peer queue/byte limit, OBEP sub-cap, shard byte/queue saturation, peer stall cooldown, shutdown, or async forward timeout/failure) increments `ivnp_tunnel_participating_dropped_total` and records a debug log with the drop reason (synchronous forwarding errors return directly to callers).

---

## 5. ECIES-X25519 Short Tunnel Building (`controlplane/internal/tunnel`)

### 5.1 218-Byte Short Tunnel Build Records (`STBM`, I2NP Type 25) (`build_record.go`)

IVNP builds exploratory and client tunnels using Short Tunnel Build Messages (`ShortTunnelBuild`, type 25; replies via `OutboundTunnelBuildReply`, type 26). Participating transit admission (IBGW, intermediate hops, and OBEP) accepts only 218-byte `ShortTunnelBuild` (Proposal 157); historical 528-byte `VariableTunnelBuild` (type 23) transit requests are explicitly rejected without installing any circuit (sealing reply code `30` and forwarding along the build chain, or dropping silently when `DropRejectedTransit` is active). Each short build record is `218` bytes:

```
Request Record (218 Bytes):
┌────────────────────────────┬────────────────────────────────────────┬────────────────────────────────────────┐
│ toPeer[0:16]               │ ephemeralPublic[16:48]                 │ ChaCha20-Poly1305 Ciphertext[48:218]   │
│ SHA256(hopIdentity)[:16]   │ X25519 Ephemeral Key (32B)             │ 154B Request Plaintext + 16B AEAD Tag  │
└────────────────────────────┴────────────────────────────────────────┴────────────────────────────────────────┘

Request Plaintext (154 Bytes):
- ReceiveTunnelID [0:4]      (4B, BE)
- NextTunnelID    [4:8]      (4B, BE)
- NextIdent       [8:40]     (32B Hash)
- Flags           [40]       (Bit 7 = IBGW, Bit 6 = OBEP)
- Unused          [41:43]    (2B zero)
- LayerEncType    [43]       (0 = AES-256-CBC)
- RequestTime     [44:48]    (4B, BE, minutes since Unix epoch)
- Expiration      [48:52]    (4B, BE, seconds)
- SendMessageID   [52:56]    (4B, BE)
- MappingOptions  [56:56+N]  (Canonical Mapping)
- Random Padding  [..154]
```

### 5.2 `Noise_N_25519_ChaChaPoly_SHA256` Record KDF & ChaCha20 Slot Layering

For each hop in the build path, `shortBuildSymmetricState` initializes `Noise_N_25519_ChaChaPoly_SHA256`, mixes `hopStaticPublic` and `ephemeralPublic`, mixes `ECDH(ephemeralPrivate, hopStaticPublic)`, seals the 154-byte plaintext (`nonce = 0`, `AD = h`), and derives hop keys from the final chaining key `ck`:

1. `ck, ReplyKey = HKDF(ck, "", "SMTunnelReplyKey")`
2. `ck, LayerKey = HKDF(ck, "", "SMTunnelLayerKey")`
3. If OBEP: `ck, IVKey = HKDF(ck, "", "TunnelLayerIVKey")`, `ck, GarlicKey = HKDF(ck, "", "RGarlicKeyAndTag")`, `GarlicTag = ck[:8]`.
4. If non-OBEP: `IVKey = ck`.

As the `ShortTunnelBuild` message traverses the path, each hop decrypts its own slot, writes its 202-byte reply (`ChaCha20-Poly1305` sealed with `ReplyKey`, `nonce = recordIndex`, `AD = h`), and transforms every *other* slot $j$ in the message using `TransformShortBuildRecord(slot[j], ReplyKey, recordIndex=j)` (ChaCha20 stream cipher at counter `1` with `nonce[4:12] = LE64(j)`).

### 5.3 Inbound Build Fake-Record Tamper Verification (`build_manager.go`)

During an inbound tunnel build, the tunnel creator is the final endpoint (IBEP) and receives the build message directly from the last hop. To detect if any transit hop corrupts or modifies slots that do not belong to it:

1. `StartInbound` allocates `recordCount = max(4, len(Hops)+1)` slots and places a synthetic fake record (`localHash[:16] || randomX25519Pub[32] || random[170]`) into an unused slot `fakePosition`.
2. The creator records `fakeHash = SHA256(fakeRecord)` and pre-transforms `fakePosition` with `keys[0..N-2].ReplyKey`.
3. Hops `0..N-2` each apply `TransformShortBuildRecord` to `fakePosition` (canceling out the creator's pre-transformation via XOR involution), and the final hop `N-1` transforms it under `keys[N-1].ReplyKey`.
4. In `handleInboundReply`, the creator transforms `fakePosition` with `keys[N-1].ReplyKey` and verifies `SHA256(slot) == fakeHash`. Any mismatch aborts installation with `ErrBuildFakeRecord`.

---

## 6. Dedicated-Network VTLS & VQUIC Transports (`dataplane/internal/transport/{veil,vtls,vquic}`)

On dedicated IVNP networks (`netId != 2`, non-public profiles), routers may enable two non-ratcheting transports inspired by XTLS's REALITY without TLS-over-TLS nesting or additional third-party Go dependencies. Complete wire layouts, HKDF labels, and active-probe fallback rules are specified in [VTLS & VQUIC Protocol Specification](vtls-vquic-spec.md).

- **VTLS (`dataplane/internal/transport/vtls`, `VTLSManager`)**: Standard RFC 8446 TLS 1.3 over TCP (`v=2`) with a Chrome 158 BoringSSL-aligned ClientHello matching canonical JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99` (per-connection RFC 8701 GREASE, 16 Chrome cipher suites, FIPS 203 `X25519MLKEM768` hybrid key share, ALPS `0x44cd`, `trust_anchors 0xca34`, ECH GREASE `0xfe0d`, BoringSSL middle-extension permutation), a 32-byte ChaCha20-Poly1305 authentication token in `ClientHello.legacy_session_id` (carrying `ProtocolVersion = 2`), RFC 10024 `X25519MLKEM768` (`0x11ec`, `1120`-byte `ServerHello` key share, `mlkemSS || x25519SS`) post-quantum key exchange gated by `AuthFlagHybridMLKEM768` and per-SNI `FlagServerPQ` origin parity (advertised via RI `pq=1` and tracked by `ivnp_transport_vtls_handshake_{x25519,x25519mlkem768}_total`, falling back to `X25519` for non-PQ origins), hardware-accelerated `TLS_AES_128_GCM_SHA256` preference on `amd64`/`arm64`, ephemeral ECDSA P-256 (`0x0403`) `BoundCertificate` verification (with Ed25519 fallback), single-write coalesced handshake flights, mutual client proof-of-possession binding the client's `RouterInfo` signing key to an RFC 8446 Section 7.5 TLS Exporter challenge (`"EXPORTER-ivnp-veil-auth-v2"`) via `FrameClientAuth (0x05)` verified before the responder sends its `FrameRouterInfo` or installs a session, continuous 3-byte inner stream framing packed into full `16 KiB` Chrome-aligned `ApplicationData` records flushed one record per TCP write (`maxBatchRecords == 1`) behind a bounded `64`-frame / `512 KiB` `writeLoop` queue (with `vtlsWriterState.dirtyHighWater` zeroization on exit, preserving kernel TCP backpressure) and zero-copy `ReadFrames` (scrubbing each delivered frame via `ReleaseSensitive()`), randomized `128..512 MiB` `KeyUpdate` rotation, and raw TCP splicing to a strictly pinned fallback target gated by two-gear anti-open-proxy throttling (`24 KiB` burst -> `4 KiB/s` tarpit -> `96 KiB` / `12s` hard cap).
- **VQUIC (`dataplane/internal/transport/vquic`, `VQUICManager`)**: Standard RFC 9000/9001 QUIC v1 over UDP (`v=2`) aligned to Chrome 158 QUICHE (`q13d0312h3_55b375c5d22e_178839b6cec1`, 2x `1250`-byte Initial packets with `DCID = 8B`, `SCID = 0B`, empty `legacy_session_id`, `X25519MLKEM768` hybrid key share, ALPS `0x44cd`, `trust_anchors 0xca34`, ECH GREASE `0xfe0d`, and Chrome's 13 shuffled QUIC transport parameters), a 32-byte auth token carried in `ClientHello.random` bound to `DCID || sni` (carrying `ProtocolVersion = 2`), `(remote, DCID)`-keyed bounded multi-packet `InitialAssembler`, RFC 10024 `X25519MLKEM768` (`0x11ec`) 2-datagram MTU-safe server flights (`Initial` `<= 1226B` + `Handshake` `~910B`, falling back to single coalesced `X25519` datagrams for non-PQ SNIs, advertised via RI `pq=1` and tracked by `ivnp_transport_vquic_handshake_{x25519,x25519mlkem768}_total`), spoof- and reorder-resistant client candidate matching (`ConsumeServerFlightDatagram`), hardened `inboundBySCID` server-flight retransmit caching on `ErrReplayDetected` without fallback token leakage, ECDSA P-256 bound server certificates, mutual client proof-of-possession via `FrameClientAuth (0x0d)` coalesced with `FrameRouterInfo` in the client's first 1-RTT packet (`vquicMaxWireDatagram = 4096` bytes) and verified before session installation (destroying pending state on `ErrClientAuth` and dropping any post-handshake packet carrying `FrameClientAuth`), 1-RTT Short Header packets with `AES-128-GCM` + `AES-128-ECB` HP preference on `amd64`/`arm64` (falling back to `ChaCha20-Poly1305`), adaptive 2B/4B packet numbers, RFC 9000 Section 19.3 range `FrameACK` with `AckDelay`, compact `FrameI2NPSingle`/`FrameI2NPFrag` multi-frame coalescing, a 4-stage zero-allocation batched pipeline (`recvmmsg`/`sendmmsg` with opt-in Linux `UDP_GRO` on dedicated single-reader loops and `UDP_SEGMENT` GSO coalescing with automatic fallback, remote-sharded `authLoop`, `dispatchLoop`, and sharded `vquicEgressRing`-backed `egressLoop` workers offloading 1-RTT sealing), handshake-seeded RTT with RFC 9002 PTO (`333ms` initial RTT + `4ms` `max_ack_delay`, `8ms` floor), WAN micro-burst pacing (`2x` slow-start / `1.25x` CA), BDP-bounded bulk queues with a separate priority lane for control/probe I2NP messages, dynamic byte CWND (`64 KiB..8 MiB`, `256 KiB` initial), connection migration, randomized `128..512 MiB` Key Phase rotation, and two-gear anti-amplification UDP active-probe fallback proxying (`16 KiB` burst -> `4 KiB/s` -> `48 KiB` / `48` packets / `3x` amplification cap).
- **Versioned Class-Bitset SNI Catalog, Unified Auto-Pinning & Picker (`dataplane/internal/transport/veil`)**: `DefaultSNIDatabase` (generated into `sni_db_catalog.go` by `tools/snidb-sync`) embeds 103 append-only permanent slots (`SNIDBVersion = 3`, `0..102`, 98 active, 5 retired `{1, 9, 12, 30, 39}`) across 9 vendor-neutral classes (`ClassUpdateApple`, `ClassUpdateMS`, `ClassUpdateOSS`, `ClassAppMedia`, `ClassWebAssets`, `ClassDevRegistry`, exact-match read-only `ClassVendorBuckets` excluding wildcard `*.s3.amazonaws.com`, `ClassStandardsNet`, and opt-in `ClassPinnedEnterprise`), with 96 live PQ origins marked `FlagServerPQ` and 49 live RFC 9001 QUIC v1 origins marked `FlagQUIC`. Relays deterministically auto-pin one TCP+QUIC cross-SNI-verified, PQ-preferred cohort (`1..4` domains) and one `FallbackAddr` from a shared node seed (`SHA256("ivnp-veil-node-seed-v2" || routerHash)`) across both `VTLS` and `VQUIC` via `AutoPinServerPolicy` (with provider-balanced cohort weighting) and publish compact `dv=3`/`sc`/`sb` bitset options (plus bounded `sni=` hostnames for `AddedInVersion > 1` slots so `dv=1`/`dv=2` clients connect without interruption). `Controller` shares one `SNIPicker` instance across `VTLS` and `VQUIC` when both transports have matching `DeniedProviders` and `AllowMITMBypass` policies (seeded from CSPRNG bytes rather than static private keys), providing transport-scoped domain cooldowns, `VQUIC -> VTLS` SNI fallback continuity (`recentVQUICFallbackTTL = 30s`), jittered per-peer session affinity (`25..60m` base, jittered `75%..125%`), 2-pass version filtering (avoiding retired or TCP-only slots when healthy slots exist while preserving Pass 2 emergency fallback for legacy peers pinned solely to retired or demoted slots), diurnal peak weighting, neutral `DeniedProviders` masks, and opt-in one-shot MITM bypass promotion on `ErrServerBind`.
- **Single-Port Multi-`netId` Socket Multiplexer (`SharedPortMux`)**: `dataplane/internal/router/shared_port_mux.go` multiplexes `VTLS` + `NTCP2` across multiple `netId`s on one OS TCP socket (unwrapping `prefixedConn` after handshake drain so steady-state I/O runs directly on the raw TCP socket) and `VQUIC` + `SSU2` across multiple `netId`s on one OS UDP socket (using `UDPBatchConn` `recvmmsg`/`sendmmsg` with opt-in Linux `UDP_GRO` RX coalescing and `UDP_SEGMENT` GSO TX coalescing with automatic fallback, pooled `pool.Lease` slabs, direct delivery into `VQUICManager`, lock-free copy-on-write route snapshots, 16-shard VQUIC CID lookup, and single-route SSU2 pre-unmask bypass). Enabled by default in `IVNPNetwork` (`netId = 105`) and `IVNPRouterConfig` (`ivnp_net` + public `i2p`).
- **Heterogeneous Protocol-Set Interoperability & Public Isolation**: `TransportMux` (`controlplane/internal/router/transport_mux.go`) intersects local and remote capabilities across `{VQUIC, VTLS, SSU2, NTCP2}` in priority order (`VQUIC > VTLS > NTCP2/SSU2 bid`), racing fallbacks via Happy Eyeballs (with randomized `1.0s-1.4s` jitter on `(VQUIC, VTLS)` public fallback to avoid fixed inter-transport cadence while preserving `2s` public I2P stagger) and cascading through remaining shared transports. Veil v2 (`v=2`) performs a hard cutover: legacy `v=1` Veil addresses are ignored by `VTLSManager`, `VQUICManager`, NetDB transport masks, reseed crawlers, and direct hole punching, causing `TransportMux` to downgrade mixed-version peers automatically to mutually authenticated `NTCP2` or `SSU2`, while direct `v=1` packets sent to a `v=2` listener fall back transparently to the origin target. `tunnelPeerTransportMask` (`controlplane/internal/tunnel/netdb_source.go`) tracks 8 transport/family bits (`NTCP2`, `SSU2`, `VTLS`, `VQUIC` x IPv4/IPv6) so multi-hop tunnel selection pairs compatible consecutive hops. `VTLS` and `VQUIC` are rejected by default at configuration parsing (`state`), root facade validation (`gosuda.org/ivnp`), controller startup (`controlplane`), and manager construction (`dataplane`) whenever `netId == 2` or `profile == public` (unless explicitly opted in via `WithAllowVeil()` / `[network] allow_veil = true`), preventing dedicated transport metadata from entering public I2P `RouterInfo` records under default settings.
