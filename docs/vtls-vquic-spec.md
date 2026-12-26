# VTLS and VQUIC Protocol Specification

VTLS (TCP) and VQUIC (UDP) are IVNP's non-ratcheting point-to-point transports for dedicated networks (`netId != 2`), inspired by XTLS's REALITY. Both present standard TLS 1.3 (RFC 8446) or QUIC v1 (RFC 9000 / 9001) handshakes on the wire, proxy unauthenticated active probes straight through to a real HTTPS or HTTP/3 origin, and carry I2NP frames inside the outer AEAD channel with no nested TLS-in-TLS and no Vision record pacer.

Neither transport imports `utls` or `quic-go`; both sit on Go stdlib crypto, `golang.org/x/crypto/chacha20poly1305`, and `internal/wire`.

## Scope and public I2P isolation

The official dedicated IVNP overlay uses `netId = 105` (`"ivnp_net"`), with `106` reserved for testnet. `IVNPRouterConfig` runs `ivnp_net` (`105`) and public `i2p` (`2`) inside one `Router` over one shared TCP port and one shared UDP port (`SharedPorts = true`). Both share one `.b32.i2p` identity while keeping NetDB tables, tunnel pools, and `RouterInfo` records isolated.

Enabling VTLS or VQUIC on `netId == 2` or `NetworkProfilePublic` fails config validation unless explicitly opted in via `WithAllowVeil()` / `[network] allow_veil = true`. Dedicated routers can run any non-empty subset of `{VQUIC, VTLS, SSU2, NTCP2}`, and `TransportMux` negotiates the highest-priority shared transport before falling back across the rest.

## `RouterAddress` wire options

Dedicated-network `RouterInfo` records publish `VTLS` and `VQUIC` contacts as standard `RouterAddress` entries with canonically sorted keys:

| Option | Value | Notes |
| --- | --- | --- |
| `caps` | `"4"`, `"6"`, or `"46"` when unpublished | Omitted whenever `host`/`port` are set |
| `dv` | Decimal SNI catalog version (currently `"3"`) | Append-only DB version for bitset intersection |
| `host` | IP literal (omitted if unpublished) | Never a hostname; subject to peer address policy |
| `pk` | 44-char I2P Base64 of 32-byte X25519 static pubkey | Drives ClientHello ECDH auth and server binding |
| `port` | TCP (`VTLS`) or UDP (`VQUIC`) port 1..65535 | Typically 443 or shared single port with NTCP2/SSU2 |
| `pq` | `"1"` | Signals `X25519MLKEM768` support; per-handshake PQ still follows per-SNI `FlagServerPQ` parity |
| `sb` | Lowercase hex little-endian `SNISlotBitset` (trailing zero bytes trimmed) | 2-16 byte encoding of pinned permanent slot IDs (0..127) |
| `sc` | Lowercase hex `SNIClassMask` (`"1"`..`"1ff"`) | Accepted camouflage class bitmask |
| `sid` | Lowercase hex ShortID (2..16 hex chars, 1-8 bytes) | Optional listener deployment tag (`""` = 8 zero bytes) |
| `sni` | Optional comma-separated hostnames | Operator custom SNIs, or up to 4 pinned v2/v3 hostnames so older `dv=1`/`dv=2` clients can still dial |
| `v` | `"2"` (comma-separated version list) | Exact token `"2"` required; legacy `v=1` peers downgrade to NTCP2/SSU2 |

Unpublished listening routers behind NAT publish `{caps, dv, pk, pq, sb, sc, sid, v}` (plus optional `sni`) without `host`/`port`. Outbound-only transports disable server auto-pinning and omit `sb` and `sc` unless configured.

## ClientHello authentication token and Veil v2 client PoP

Both VTLS and VQUIC embed a 32-byte authenticated token inside a uniform-random 32-byte field of `ClientHello`. The 16-byte plaintext is:

```
Offset  Size  Field
0       1     ver (0x02)
1       1     flags
2       1     netID
3       1     mode
4       4     unixTimestamp (big-endian)
8       8     shortID (zero-padded)
```

Key derivation:

1. Initiator generates ephemeral X25519 `(e_priv, e_pub)` and puts `e_pub` in the TLS 1.3 `key_share` extension (standalone `0x001d` or the trailing 32 bytes of `X25519MLKEM768` `0x11ec`).
2. Both sides compute `shared = X25519(e_priv, server_pk)`.
3. `authKey = HKDF-SHA256(ikm = shared, salt = contextSalt, info = domainLabel)`:
   - VTLS: `contextSalt = ClientHello.random[0:32]`, `domainLabel = "ivnp-vtls-auth-v1"`, `aad = sni`.
   - VQUIC: `contextSalt = Initial.DCID`, `domainLabel = "ivnp-vquic-auth-v1"`, `aad = DCID || sni`.
   - When an isolated network configures a 32-byte `PartitionKey`, `DerivePartitionCredentials` derives domain-separated `authDomain = SHA256("ivnp-veil-partition-auth-v1" || netID || partitionKey)` and default `shortID = SHA256("ivnp-veil-partition-shortid-v1" || netID || partitionKey)[0:8]`, and `MixPartitionSalt` replaces `contextSalt` with `SHA256("ivnp-veil-partition-salt-v1" || contextSalt || authDomain)`.
4. `authToken[0:32] = ChaCha20Poly1305_Seal(authKey, nonce=0, aad=aad, plaintext=authPlaintext[16])`.

Flag bits in `flags`:

- Bit 0 (`AuthFlagFastPath`): standard Veil handshake.
- Bit 1 (`AuthFlagHybridMLKEM768`): client generated a real ML-KEM-768 decapsulation key for `0x11ec` and accepts a 1120-byte `GroupX25519MLKEM768` `ServerHello`. If cleared or if the chosen SNI origin isn't PQ-capable, the responder negotiates classic `X25519`.
- Bit 2 (`AuthFlagVQUICNAT`): requests passive `FrameObservedAddr` NAT reporting on VQUIC.
- Bit 3 (`AuthFlagVQUICPeerTestHelper`): advertises that the client can serve as a VQUIC Peer Test helper.
- Bit 4 (`AuthFlagPreferChaCha20`): requests `TLS_CHACHA20_POLY1305_SHA256` without altering the wire `ClientHello` or JA4 fingerprint.
- Bit 5 (`AuthFlagVQUICDatagram`): requests RFC 9221 `FrameDatagram` (`0x30`/`0x31`) support on non-public VQUIC networks.
- Bit 6 (`AuthFlagRouterInfoCache`): advertises support for post-install `FrameNewRICacheTicket` delivery and `RICacheTicket` handshake elision. Responders never send ticket frames unless this bit is set.

Responders verify AEAD authentication, `ver == 2`, `netID == localNetID`, constant-time `shortID`, and `|nowUnix - unixTimestamp| <= 60s`. Legacy `ver == 1` tokens fail validation and fall through to active-probe fallback. Accepted tokens record `SHA256(e_pub || authToken)` in a 4096-entry, 120s-TTL replay ring. On VTLS, replays fall straight through to fallback; on VQUIC, replays return `veil.ErrReplayDetected` so legitimate same-source retransmits can be served from a bounded cache without leaking the token to the fallback origin.

### Client proof-of-possession (RFC 8446 Section 7.5 TLS Exporter)

Server authentication alone lets an active attacker who knows a server's public `pk`, `netId`, and `sid` replay someone else's signed `RouterInfo` on an inbound connection. Veil v2 (`v=2`) closes that gap with an RFC 8446 Section 7.5 TLS Exporter signature under the client's `RouterInfo` signing key:

1. Alongside `clientApp` (`"c ap traffic"`) and `serverApp` (`"s ap traffic"`), both peers derive `exporter_master_secret = HKDF-Expand-Label(master, "exp master", serverFinHash, 32)` before wiping `master`. Because `serverFinHash` commits to `ClientHello`, `ServerHello`, `Certificate`, `CertificateVerify`, and `ServerFinished`, the exporter secret inherits PQ forward secrecy and server key binding.
2. Both sides assemble a 99-byte context: `transportTag[1]` (`0x01` VTLS, `0x02` VQUIC) `|| 0x02 || netID[1] || serverStaticPub[32] || serverRouterHash[32] || SHA256(clientRouterInfo)[32]`.
3. Run `derivedSecret = HKDF-Expand-Label(exporter_master_secret, "EXPORTER-ivnp-veil-auth-v2", SHA256(""), 32)` and `challenge = HKDF-Expand-Label(derivedSecret, "exporter", SHA256(exporter_ctx), 32)`.
4. The client signs the 121-byte preimage `0x20*64 || "IVNP Veil v2 Client Auth\x00" || challenge[32]` with its `RouterInfo` signing key and sends the raw signature in `FrameClientAuth` (VTLS `0x05`, VQUIC `0x0d`, max 256 bytes) inside the encrypted post-`ClientFinished` flight (zero extra RTT, no ClientHello/ServerHello/JA4 changes).
5. The responder parses the client `RouterInfo`, accepts only fast signing types (`Ed25519`, `Red25519`, `ECDSA-P256`, `ECDSA-P384`; rejecting RSA, DSA-SHA1, P-521, and GOST), verifies both the PoP signature and `RouterInfo.Verify()`, and only then sends its own `FrameRouterInfo` and installs the session. Any `FrameClientAuth` received post-handshake is rejected.

Unlike Noise XK in NTCP2/SSU2, signature PoP is non-deniable if a server later discloses its ephemeral handshake secrets and transcript. That trade-off lets `SignControl` key isolation work uniformly for outbound-only and non-X25519 router identities. Because `v=2` is a hard cutover, Veil-only `v=1` deployments (with NTCP2 and SSU2 disabled) must upgrade together or turn NTCP2/SSU2 on during transition.

## VTLS wire specification (TCP)

`BuildClientHello` emits a Chrome 158 BoringSSL-aligned TLS 1.3 `ClientHello` matching FoxIO JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`: per-connection RFC 8701 GREASE values, Chrome's 16 TCP cipher suites, 17 permuted non-GREASE extensions (`X25519MLKEM768` `0x11ec` alongside `X25519` `0x001d`, ALPS `0x44cd`, `trust_anchors` `0xca34`, ECH GREASE `0xfe0d`, brotli `compress_certificate`, and Chrome 158's `signature_algorithms` without `ed25519`). VTLS places the 32-byte `authToken` in `ClientHello.legacy_session_id` (middlebox compatibility mode) and 32 CSPRNG bytes in `ClientHello.random`.

On receive, the server peeks the `ClientHello` without allocating. If auth, replay checking, or parsing fails, it dials its pinned `FallbackAddr` over TCP, replays the exact peeked bytes, and splices the connection transparently with zero TLS termination.

When auth succeeds:

- PQ selection: when `AuthFlagHybridMLKEM768` is set and the SNI origin allows PQ (96 active `FlagServerPQ` catalog hosts, or loopback / `ForceServerPQ` for custom domains), the responder validates the `0x11ec` encapsulation key strictly via FIPS-203 checks (returning `ErrHandshake` on violation with no X25519 downgrade or fallback splice), encapsulates `(mlkemSS[32], mlkemCT[1088])`, replies with `GroupX25519MLKEM768` (1120 bytes), and feeds `mlkemSS || x25519SS` (64 bytes, RFC 10024) into the RFC 8446 key schedule. Otherwise it negotiates classic `X25519` (32 bytes). Both peers wipe shared secrets and drop the ML-KEM decapsulation key right after key derivation.
- Cipher and certificate binding: on CPUs with hardware AES-GCM acceleration (AES-NI+PCLMULQDQ on `amd64`, AES+PMULL on `arm64`), servers prefer `TLS_AES_128_GCM_SHA256` (`0x1301`) and fall back to `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`). Devices without hardware AES set `AuthFlagPreferChaCha20` (`1 << 4`) inside encrypted `AuthClaims.Flags`, so either endpoint can select ChaCha20-Poly1305 without changing the wire `ClientHello` or JA4 fingerprint. `CertificateVerify` uses an ephemeral ECDSA P-256 key (`0x0403`, or Ed25519 `0x0807` if offered). The X.509 cert includes an extension carrying `HMAC-SHA256(authKey, "ivnp-veil-server-bind-v1" || certPubKey)` padded to match calibrated origin chains up to 6000 bytes. When an origin profile is cached, `ServerHandshake` mirrors `KeyShareFirst`, `OmitCCS`, `RecordSplit` (1, 2, or 4 TLS records in one TCP write), and `CertChainBytes` (`[650, 6000]`).
- Flight coalescing and pre-session auth: `ServerHello + [CCS] + EncryptedFlight` and `CCS + Encrypted(Finished) + AppData(FrameRouterInfo + FrameClientAuth)` each go out in one TCP write. Before spawning session goroutines, the server reads `FrameRouterInfo` (<= 4096 B) and `FrameClientAuth` (<= 256 B) directly from `clientAppCipher` (rejecting pre-auth `KeyUpdate` or `FrameKeepalive`), verifies PoP and `RouterInfo`, and only then replies with its own `FrameRouterInfo` and installs the session.

### Data records and `KeyUpdate`

Every wire record is a standard TLS 1.3 `ApplicationData` record (`0x17 0x03 0x03 || len[2] || AEAD(inner || contentType)`) sealed and opened in place. Inner frames form a continuous byte stream across 16383-byte TLS record payloads using a 3-byte header (`frameType[1] || payloadLen[2, BE] || payload`):

| Type | Name | Notes |
| --- | --- | --- |
| `0x01` | `FrameI2NP` | 9-byte transport I2NP header + payload (up to 65500 B) |
| `0x02` | `FrameRouterInfo` | Signed `RouterInfo` |
| `0x03` | `FrameKeepalive` | Zero-length or padded keepalive |
| `0x04` | `FrameClose` | Graceful termination reason |
| `0x05` | `FrameClientAuth` | Handshake-only client PoP signature (<= 256 B; rejected post-handshake) |
| `0x06` | `FrameRouterInfoTicket` | Handshake-only cached RI ticket (`expectedServerRIHash[32] \|\| ticket[154]`, 186 B; mutually exclusive with `0x02`) |
| `0x07` | `FrameRouterInfoAck` | Handshake-only 0-byte server acknowledgment of a cached `RouterInfo` (accepted only when the client sent `0x06`) |
| `0x08` | `FrameNewRICacheTicket` | Post-install server-to-client 154-byte encrypted `RICacheTicket` (outbound sessions only) |

`writeLoop` packs queued frames into 16 KiB records and flushes 1 record per TCP write behind a 64-frame / 512 KiB queue. `ReadFrames` decrypts in place inside a 64 KiB sliding buffer and zeroes each delivered frame on release. Keys rotate via standard RFC 8446 `KeyUpdate` (`"traffic upd"`) after a randomized 128-512 MiB budget without DH ratcheting.

Non-public Veil networks turn record padding on by default. Set `DisableRecordPadding` in Go or `pad_small_records = false` in INI to turn it off. When enabled, handshake `ApplicationData` records add 32-320 bytes of RFC 8446 trailing zero padding. Established sessions shape non-keepalive records with a per-session Beta(1, 2) pad draw: steady-state traffic pads records under 2176 bytes, while active burst windows apply role-specific ceilings (1400 bytes on clients, 4096 bytes on servers). Full 16383-byte bulk records stay unpadded, keepalive-only records keep their own Gaussian padding, and older peers strip trailing zero padding automatically.

## VQUIC wire specification (UDP)

RFC 9001 Section 8.4 requires `ClientHello.legacy_session_id` to be empty (0 bytes) in QUIC. Putting 32 bytes there violates the spec and gets rejected by real QUIC servers. VQUIC therefore places the 32-byte `authToken` in `ClientHello.random`, bound to `DCID` and `SNI`:

| Field | Wire value | Notes |
| --- | --- | --- |
| Long Header Version | `0x00000001` (QUIC v1) | RFC 9000 |
| `DCID` | 8 random bytes | HKDF `salt` and AEAD `AAD` |
| `SCID` | 0 bytes (Chrome 158 default) | 8-byte fallback only when two local VQUIC `netId`s share a port to the same remote `IP:port` |
| `Token` | Length 0 | Required on first-flight Initial |
| Initial flight | 2 UDP packets of exact 1250 B (`PN = 1, 2`) | Matches Chrome 158 QUICHE split `CRYPTO` flight for `X25519MLKEM768` |
| `legacy_session_id` | 0 bytes | RFC 9001 Section 8.4 |
| `ClientHello.random` | 32-byte `authToken` | Bound to `DCID \|\| sni` |
| `ClientHello` JA4 | `q13d0312h3_55b375c5d22e_178839b6cec1` | 3 TLS 1.3 suites, 12 permuted extensions, no TLS GREASE, ALPS `0x44cd`, `0xca34`, `0xfe0d` |
| `quic_transport_parameters (0x39)` | 13 shuffled Chrome 158 params | `0x01`, `0x03=1472`, `0x04=15MiB`, `0x05..0x07=6MiB`, `0x08=100`, `0x09=103`, `0x0f`, `0x11`, `0x20=65536`, `0x3128="ORIG"`, GREASE `27+31*N` |

### Initial reassembly, server flight, and UDP fallback

The client splits its ~1930-byte Chrome 158 `ClientHello` across two 1250-byte Initial packets encrypted under RFC 9001 `initialSaltV1` (`0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`), `AES-128-GCM`, and `AES-128-ECB` header protection. Responders reassemble multi-packet and legacy single-packet Initials in a bounded `InitialAssembler` (64 entries keyed by `(remote, DCID)` so off-path spoofers can't corrupt assembly, 4096 B cap, 5s TTL).

Any flight failing Initial open, `ClientHello` parse, `authToken` check, `DCID` binding, or timestamp skew forwards all retained raw Initial datagrams over a per-source connected UDP proxy socket (64 slots, 10s idle TTL, throttled by `FallbackLimiter`) to `FallbackAddr`. Once a source holds a fallback slot, follow-up Handshake, 0-RTT, small Initial ACK, and 1-RTT Short Header packets continue relaying through that socket within the 3x amplification, 48-packet, and 48 KiB hard limits.

When an authenticated Initial hits the replay ring (`veil.ErrReplayDetected`), the responder checks for a matching `(remote, SHA256(ClientHello))` entry: while pending it resends the cached server flight up to 6 times, and during a 5s post-completion stub it drops silently so authenticated tokens never leak to the fallback origin. Unmatched replays from other sources forward to fallback.

On valid auth:

- If PQ is negotiated, the responder validates `0x11ec` strictly (no downgrade or fallback leak on error), mixes `mlkemSS || x25519SS` (64 bytes), wipes secrets, and sends 2 MTU-safe UDP datagrams: `Initial(ServerHello[0x11ec])` (1218-1226 B, inside the 1280 B IPv6 minimum MTU) followed by `Handshake(EE, Cert, CV, Finished)` (~910 B, total ~2130 B, well under RFC 9000's 3x amplification cap over the 2500 B client flight). Non-PQ SNIs receive one coalesced `Initial + Handshake` datagram.
- Clients buffer up to 3 candidate Initials and 4 candidate Handshakes (<= 2048 B) and evaluate pairs against fresh SHA-256 transcript clones so reordered or spoofed packets never poison handshake state. Fatal `veil.ErrServerBind` returns only after Handshake AEAD decryption succeeds and certificate binding fails.
- The client replies with `Handshake(Finished)` coalesced with its first 1-RTT packet (`PN = 0`, carrying `FrameRouterInfo <= 3700 B` + `FrameClientAuth`, total within the 4096 B wire cap) using the server's 8-byte `ServerSCID`. Failures before `ClientFinished` HMAC return `ErrHandshake` without tearing down pending state; post-`ClientFinished` framing, `PN != 0`, `KeyPhase != 0`, or PoP failures wipe `exporterMaster`, return `veil.ErrClientAuth`, and destroy pending state immediately.

### 1-RTT Short Header, frames, and migration

1-RTT packets use:

```
firstByte (0x40 | Spin | KeyPhase | PNL) || DCID (8B C->S, 0B/8B S->C) || ProtectedPN (2/4B) || AEAD(Frames) + 16B Tag
```

Header protection uses `AES-128-ECB` (when `TLS_AES_128_GCM_SHA256` is negotiated) or `ChaCha20` (when either peer lacks hardware AES or signals `AuthFlagPreferChaCha20`) sampled at ciphertext offset `+4`. Sealing and opening run in place with zero per-packet heap allocations.

Multiple frames coalesce up to a 1320 B payload target (4096 B receive cap). With traffic shaping enabled, the coalescing target drops to 1221 B with 1190 B `FrameI2NPFrag` chunks, keeping client-to-server 1-RTT wire packets within Chrome QUICHE's 1250 B ceiling. Supported frame types:

- `0x00` `FramePadding`, `0x01` `FramePing`, `0x02` `FrameACK` (RFC 9000 ranges, up to 32 `(Gap, AckRange)` pairs + `AckDelay`)
- `0x08` `FrameI2NPSingle`, `0x09` `FrameI2NPFrag` (`MsgID[4] || TotalLen[2] || Offset[2] || ChunkLen[2] || Data`)
- `0x0a` `FrameRouterInfo`, `0x0b` `FrameObservedAddr`, `0x0c` `FramePeerTest`, `0x0d` `FrameClientAuth` (handshake-only)
- `0x0e` `FrameRouterInfoTicket` (`Len[2, BE=186] || expectedServerRIHash[32] || ticket[154]`, handshake-only)
- `0x0f` `FrameRouterInfoAck` (1-byte fixed, handshake-only), `0x10` `FrameNewRICacheTicket` (`Len[2, BE=154] || ticket[154]`, post-install)
- `0x1a` `FramePathChallenge`, `0x1b` `FramePathResponse`, `0x1c` `FrameConnectionClose`
- `0x30` / `0x31` `FrameDatagram` (RFC 9221 unreliable)

Coalesced single and completing fragmented I2NP frames dispatch in wire order.

Unreliable datagram delivery (`0x31`) is negotiated in-band via `AuthFlagVQUICDatagram` (`1 << 5`) and `ObservedAddrFlagDatagram` (`1 << 1`). Older `v=2` peers stay on reliable `FrameI2NPSingle` and `FrameI2NPFrag`. Unreliable 1-RTT packets never share a packet with reliable I2NP frames, and a single datagram carries up to 1420 bytes of transport-framed I2NP data (1411 bytes of I2NP payload, leaving an uncoalesced path for full 1280-byte IPv6 packets over 0-hop Protocol 241 within a 1452-byte UDP payload). For Protocol 241 datagrams larger than 900 bytes, senders omit inline ECIES DH-ratchet `NextKey` blocks and flush pending forward or reverse ratchet keys on a separate reliable ExistingSession sync packet rate-limited to 100ms. Lost datagrams update congestion accounting without retransmission.

When traffic shaping is active (the default on non-public Veil networks), 1-RTT handshake packets, reliable and unreliable data packets under 1200 bytes of plaintext, and standalone ACKs append Beta(1, 2) `FramePadding (0x00)` up to a 1229-byte IPv6-safe UDP wire ceiling. `FrameRouterInfoAck` replies add 16-160 bytes of padding under the same ceiling and a 2x anti-amplification limit against the triggering packet. Padding on standalone ACKs and server 1-RTT handshake replies is capped at 2x of unacked received bytes while mandatory frames always send. Unauthenticated fallback packets and candidate-path migration probes are never padded.

The UDP pipeline runs four zero-alloc stages: batch ingress (`recvmmsg` / opt-in Linux `UDP_GRO` or `SharedPortMux` direct slab), remote-sharded auth workers, decoupled I2NP dispatch workers, and ring-backed egress workers offloading 1-RTT sealing and flushing up to 32 datagrams via `sendmmsg` (with Linux `UDP_SEGMENT` GSO fallback).

Reliability and congestion control use delayed/piggybacked ACKs (8 packets or 1ms), handshake-seeded RTT with RFC 9002 PTO (333ms initial, 8ms min, 4ms `max_ack_delay`), 4-packet-gap fast retransmit with a `min(srtt/4, 15ms)` reorder guard, dynamic byte CWND (256 KiB initial, 64 KiB to 8 MiB, 0.8 backoff), and WAN pacing when `srtt >= 15ms`. Direct router control and probe I2NP messages use a dedicated priority lane (512 KiB / 256 frames) drained ahead of the BDP-bounded bulk queue (128 KiB to 2 MiB, hard cap 4 MiB / 1024 frames). Keys rotate via RFC 9001 Key Phase updates (`"quic ku"`) every 128-512 MiB.

For connection migration (RFC 9000 Sections 8.2 and 9.3), when a higher-PN 1-RTT packet arrives from a new allowed `IP:port`, the server holds a 10s candidate path and sends up to 3 paced `FramePathChallenge (0x1a)` probes (>= 100ms / PTO) within the 3x anti-amplification budget. The remote address switches only after the peer echoes the token in `FramePathResponse (0x1b)` from that candidate address. `FramePeerTest` is only accepted from an already-validated remote address.

Simultaneous crossed dials within a 3s grace window on the same remote endpoint tie-break deterministically by router hash. Complete un-ACKed and queued I2NP frames (up to 64 frames / 64 KiB) migrate atomically onto the winning session, and any pre-authenticated early 1-RTT packets (up to 16 buffered before and 16 after `ServerRouterInfo`) drain ahead of live traffic.

## Session lifecycle rotation and `RICacheTicket` elision

Keepalives (`FrameKeepalive`, `FramePing`), standalone ACKs, and ticket frames don't refresh application activity timestamps. Once a session is at least 2 minutes old and has seen no I2NP data for a randomized 4-10 minute window, VTLS and VQUIC close it and drop the peer's sticky SNI affinity. The next demand dial picks a fresh cohort member.

Outbound VTLS sessions and outbound-only VQUIC clients on `ConnectedUDPSocket` also rotate active sessions make-before-break after 25-55 minutes or 4-12 GiB of cumulative traffic. The replacement dial keeps the current SNI within its TTL and bypasses `maxSessions` since it replaces an existing slot. The old session moves to a 1-slot per-peer draining table instead of closing immediately. VTLS delays `FrameClose` by 1.0-3.5 seconds while flushing queued writes. VQUIC drains symmetrically on both client and server for 1.0-2.5 seconds: the client separates the old and new sockets by per-peer connected-UDP epoch, and the server routes both via their distinct `ServerSCID`s. Fixed listening VQUIC relays don't initiate active rotation on a fixed 4-tuple. They rely on idle rotation and Key Phase updates while draining inbound client rotations.

Reconnecting every 25-55 minutes would otherwise repeat a ~900 B / ~770 B `RouterInfo` exchange on every handshake. Servers instead send a 154-byte RAM-only `RICacheTicket` after session install to clients that advertise `AuthFlagRouterInfoCache` and sign with Ed25519 or Red25519. Each ticket seals 122 bytes of claims (`clientRouterHash`, `clientRISHA256`, `clientSigningPubKey`, `signingKeyType`, `origFullRIAuthUnix`, `issuedAtUnix`, `admissionGen`) with ChaCha20-Poly1305 and a 128-byte AAD covering `networkID`, transport, server router hash, server static key, `shortID`, and `SHA256(authDomain)`. Ticket keys stay in RAM, rotate lazily every 45 minutes with monotonic counter nonces, and wipe on shutdown.

On reconnect, the client sends `FrameRouterInfoTicket` (`expectedServerRIHash[32] || ticket[154]`) and a fresh `FrameClientAuth` signature over the ticket's `clientRISHA256`. The server decrypts the ticket and verifies the PoP signature before checking timestamps, `admissionGen`, the 2048-entry RAM `RouterInfo` cache, or live `PeerAdmission`, so forged tickets and bad signatures fail identically as `ErrClientAuth` without leaking cache state. Unknown key IDs after a server restart or expired/evicted entries (90-minute hard cap on both `issuedAtUnix` and `origFullRIAuthUnix`) fail without penalizing SNI health, and the client makes one immediate full-`RouterInfo` retry.

Routine 30-minute `RouterInfo` republishes only change `Published`, not keys or addresses. Servers keep a 2-slot `(curRIHash, prevRIHash)` window for timestamp-only refreshes, replying with `FrameRouterInfoAck` (plus `FrameObservedAddr` on VQUIC) on either match and pushing the updated `RouterInfo` after install if `prevRIHash` matched. Clients reuse cached tickets across timestamp-only local refreshes up to 75 minutes by matching an identity-and-addresses digest that ignores `Published`.

When `NotifyNetworkChange` runs with `ResetConnections: true` on a non-public network (`netId != 2`), VTLS and VQUIC tear down active sessions and clear `serverRICache`, but leave `clientTicketCache` intact. Outbound-only clients can then reconnect after a Wi-Fi or cellular handover using their cached ticket instead of sending a full `RouterInfo`. If local identity keys or advertised addresses change, the identity-digest check evicts the stale ticket on lookup. Public `netId=2` networks, explicit `ResetSessions`, `UpdatePeerAdmission`, `DisconnectPeer`, and shutdown clear client tickets unconditionally.

## Versioned SNI catalog, auto-pinning, and origin calibration

`DefaultSNIDatabase()` (generated into `dataplane/internal/transport/veil/sni_db_catalog.go` by `tools/snidb-sync`) embeds 103 append-only permanent slots (`SNIDBVersion = 3`, max 128, 98 active, 5 retired: `1` `oscdn.apple.com`, `9` `dl.delivery.mp.microsoft.com`, `12` `cdn.kernel.org`, `30` `registry.npmjs.org`, `39` `cdn.dl.k8s.io`). 96 active slots carry `FlagServerPQ` (`archive.ubuntu.com` slot 14 and `dns.quad9.net` slot 43 are `X25519`-only), and 49 active slots carry `FlagQUIC`. Every active cohort passes live bidirectional TCP and QUIC cross-SNI checks via `tools/snidb-sync -check`. No provider gets special-case exemptions; operators filter providers via `DeniedProviders` (`SNIProviderMask`).

| Class (`SNIClassMask`) | Bit | Active (v3) | Transports | Representative hosts |
| --- | --- | --- | --- | --- |
| `ClassUpdateApple` | `0x0001` | 6 (slot 1 retired) | `VTLS` | Apple OS/software update CDNs (`FlagLikelyBypassMITM`) |
| `ClassUpdateMS` | `0x0002` | 10 (slot 9 retired) | `VTLS`, `VQUIC` (10, 49..50) | M365/Windows/VSCode updates |
| `ClassUpdateOSS` | `0x0004` | 12 (slot 12 retired) | `VTLS`, `VQUIC` (11, 66) | `www.kernel.org`, `www.python.org` (QUIC+PQ); Debian/Rust/Alpine/Fedora/Docker/Go/Node; `archive.ubuntu.com` (X25519) |
| `ClassAppMedia` | `0x0008` | 16 | `VTLS`, `VQUIC` (16, 19..23, 51..57) | `android-sync`, `apple-mzstatic`, `apple-music-api`, `apple-storefront` |
| `ClassWebAssets` | `0x0010` | 15 | `VTLS`, `VQUIC` (24..29, 60..65) | Static web/font CDNs (`web-cdn-cf`, `web-cdn-fastly`, `web-fonts`, `github.githubassets.com`, `esm.sh`) |
| `ClassDevRegistry` | `0x0020` | 12 (slot 30 retired) | `VTLS`, `VQUIC` (31..32, 34, 67..68) | PyPI, Go module proxy, `pkg.go.dev` (QUIC+PQ); crates.io, Terraform, GitHub raw/objects |
| `ClassVendorBuckets` | `0x0040` | 7 (slot 39 retired) | `VTLS`, `VQUIC` (38, 59) | Exact-match binary hosts (`dl.k8s.io`, `d1.awsstatic.com`, `awscli.amazonaws.com`, `get.helm.sh`; no wildcard `*.s3.amazonaws.com`) |
| `ClassStandardsNet` | `0x0080` | 11 | `VTLS`, `VQUIC` (40..43, 69..74) | Cloudflare/Google/NextDNS DoH (QUIC+PQ), `dns.quad9.net` (non-PQ), `www.unicode.org` |
| `ClassPinnedEnterprise` | `0x0100` | 9 | `VTLS`, `VQUIC` (45, 58) | Cert-pinned Do-Not-Inspect hosts (`setup.icloud.com`, `ocsp2`, `crl`, `statics.teams.cdn.office.net`); excluded from `ClassAllDefault` |

### Unified auto-pinning and client selection

If one relay IP advertises different vendors on TCP vs. UDP, or proxies arbitrary attacker-chosen SNIs, an active prober can fingerprint it in two requests. By default, `controlplane` derives one node seed `SHA256("ivnp-veil-node-seed-v2" || routerHash)` shared across Veil networks on one `SharedPortMux`. When both VTLS and VQUIC listen, `AutoPinServerPolicy` runs once across `ClassAllDefault` with provider-balanced weights (`min(60, 120/providerCohortCount)`) and a 4-tier PQ-first fallback, pinning the exact same 1-4 domain cohort and single `FallbackAddr` into both transports. Isolated Veil-only `PartitionKey` networks (NTCP2 and SSU2 both off) use `AutoPinServerPolicyHighVolumeH2` instead, narrowing auto-pinning to `FlagHighVolumeNatural` cohorts with `h2` ALPN while excluding `ClassStandardsNet` DoH hosts (falling back to `AutoPinServerPolicy` if `DeniedProviders` leaves fewer than 3 distinct providers). `ResolveFallbackAddr` refuses any unapproved SNI, and relays log a warning at startup if listening on a port other than 443. When pinned slots include v2/v3 additions (`AddedInVersion > 1`, slots 49..102), up to 4 hostnames are also published in `sni=` for backward compatibility with older `dv=1`/`dv=2` clients.

`SNIPicker` runs a 2-pass version filter. Pass 1 requires active v3 slots matching the transport; Pass 2 runs only when `maxVersion < SNIDBVersion` and Pass 1 is empty so v3 clients stay compatible with older v1/v2 relays pinned solely to retired or TCP-demoted slots. Client picks keep sticky per-peer affinity (25m-60m jittered), diurnal peak weighting, 30s `VQUIC -> VTLS` SNI continuity on fallback, and optional one-shot `FlagLikelyBypassMITM` promotion when `AllowMITMBypass = true` and a dial hits `veil.ErrServerBind`.

### Origin self-calibration

Because CDNs change TLS record splitting and cert chain sizes independently of catalog updates, publicly reachable non-loopback relays asynchronously probe their own pinned `FallbackAddr` at startup (2-8s jitter), every `72h +/- 12h`, and after network transitions (5m cooldown). The probe enforces `netaddr.IsPublicUnicast` inside `net.Dialer.Control` (blocking DNS rebinding before `connect(2)`) and post-connect, uses a fixed `[256]byte` `KeyLogWriter` capturing only `SERVER_HANDSHAKE_TRAFFIC_SECRET` (wiped on exit), and records `KeyShareFirst`, `OmitCCS`, `RecordSplit` (1, 2, or 4), and `CertChainBytes` (`[650, 6000]`). VTLS applies all four; VQUIC applies `KeyShareFirst` while holding cert target at 650 B to stay inside the 1232 B IPv6 UDP payload limit.

## Anti-open-proxy fallback throttling

To prevent fallback proxying from turning into a free reverse proxy or UDP reflector, `FallbackLimiter` applies a two-gear policy per flow and per source subnet (`/24` IPv4, `/48` IPv6):

| Limit | VTLS (TCP) | VQUIC (UDP) | Purpose |
| --- | --- | --- | --- |
| Gear 1 burst | 24 KiB | 16 KiB | Passes handshake, cert chain, and initial HTTP headers at native RTT |
| Gear 2 tarpit | 4 KiB/s | 4 KiB/s | Throttles sustained unauthenticated transfers |
| Hard byte cap | 96 KiB | 48 KiB | Cuts off the flow |
| Max duration | 12s | 12s | Wall-clock deadline |
| Concurrency (subnet / global) | 3 / 32 | 3 / 32 | Bounds concurrent fallback flows |
| Global rate | 128 KiB/s | 128 KiB/s | Shared bucket across all probes |
| UDP amplification / packets | N/A | 3x, 48 pkts | RFC 9000 anti-amplification ceiling |

## Single-port multi-`netId` multiplexer (`SharedPortMux`)

`SharedPortMux` (`dataplane/internal/router/shared_port_mux.go`) serves `VTLS` + `NTCP2` across multiple `netId`s on one TCP port and `VQUIC` + `SSU2` on one UDP port (enabled by default in `IVNPNetwork` and `IVNPRouterConfig`).

On TCP, up to 128 classifier workers peek accepted connections (5s timeout):

1. Streams starting with `0x16 0x03` read the `ClientHello` (up to 16384 B) and test `veil.OpenAuthToken` across registered VTLS routes. Matching sockets pass through a prefix-replaying wrapper that unwraps once drained so steady-state I/O runs straight on the raw TCP socket.
2. Non-TLS or non-matching TLS streams peek 64 B and run `ntcp2.ProbeSessionRequestHeader` across registered NTCP2 routes.
3. Unmatched TLS, malformed TLS, or plain-HTTP probes fall through to the registered VTLS fallback route (releasing its pending slot and splicing through `FallbackLimiter`); if no VTLS route is registered, they close immediately.

On UDP, batch reads deliver pooled slabs through a lock-free route snapshot directly into `VQUICManager`:

- Outbound 8-byte `SCID` Long Headers and PeerTest `probeCID` tokens index into a 16-shard CID table (8192 entries, 15m TTL). Zero-CID Chrome-aligned outbound clients claim exclusive peer `IP:port` ownership (falling back to 8-byte `SCID` only on 4-tuple collision); when SSU2 shares the port, Short Headers from claimed remotes check SSU2's exact `DestinationID` matcher first.
- Single-VQUIC ports hand QUIC v1 Initials straight to `VQUICManager`; multi-`netId` VQUIC ports reassemble multi-packet Initials via `InitialAssembler` and match across routes.
- Single-SSU2 ports skip redundant pre-unmasking on non-VQUIC packets; multi-SSU2 ports use a 256-entry remote-address hint table ahead of `SSU2Manager.MatchInboundPacket`.
- Unmatched QUIC v1 Initials, non-v1 Long Headers, and follow-up packets for active fallback slots route to the VQUIC fallback handler (after testing any co-hosted SSU2 exact matchers). Copied static keys and IVs in route tables are wiped on deregistration and `Close()`.

## Multi-network dedicated reseed

`cmd/ivnp-reseed` serves dedicated SU3 archives (`-dedicated-netids 105`) on `/i2pseeds.su3?netid=105` and `/net/105/i2pseeds.su3` with `Cache-Control: private` from isolated peer stores. Public `netId == 2` stores reject any `RouterInfo` with `netId != 2` or any `VTLS`/`VQUIC` address, and public telemetry (`/`, `/stats`) never leaks dedicated peer IPs, router hashes, SNIs, or ShortIDs.

## VQUIC passive NAT observation, hole punching, and peer test

Firewalled `PathDirectFirst` nodes on dedicated Veil networks classify their NAT passively over established VQUIC sessions, upgrade relayed streams to 0-hop direct VQUIC (or VTLS when UDP is blocked) without external STUN/ICE servers, and verify inbound UDP reachability through a 3-party Peer Test.

### Passive NAT classifier

When a client sets `AuthFlagVQUICNAT` or `AuthFlagVQUICDatagram`, every VQUIC server appends one `FrameObservedAddr` (`0x0b || family[1] || ip[4|16] || port[2, BE] || flags[1]`; bit 0 = `ObservedAddrFlagPeerTestHelper`, bit 1 = `ObservedAddrFlagDatagram`) to its first 1-RTT packet (zero extra RTT). Clients keep separate IPv4 and IPv6 16-entry observer tables (90s TTL) keyed by distinct remote `/16` IPv4 or `/32` IPv6 prefix:

| Classification | Condition | Behavior |
| --- | --- | --- |
| `VQUICNATMappingUnknown` (0) | Fewer than 2 fresh distinct-prefix reporters, or `OutboundOnly` | No Cone hole punching; still accepts `SenderReachable` reverse-connect offers |
| `VQUICNATMappingEIM` (1) | Strict majority (>= 2 prefixes and > half) agrees on one `IP:Port` | Eligible for 1:1 coordinated hole punching |
| `VQUICNATMappingIncompatible` (2) | >= 2 fresh distinct-prefix reporters with no strict majority (Symmetric EDM / multi-WAN) | 0 pinholes, 0 punch offers; relies on reverse-connect or relayed tunnels |

`AllowsPeerAddress` enforces an unconditional SSRF floor (rejecting zoned, unspecified, `0.0.0.0/8`, multicast, link-local including `169.254.169.254`, broadcast, IPv4-mapped IPv6, and self-reflection) layered with `PeerAddressPolicy` (`PeerAddressPolicyPublicOnly` on `IVNPNetwork()`). `NotifyNetworkChange` clears observer tables so WAN handovers re-classify cleanly.

### Coordinated 1:1 hole punching and reverse-connect

When a standalone `PathDirectFirst` destination establishes a relayed stream, `DirectPunchCoordinator` exchanges control messages over reserved Garlic Ratchet protocol 240 (`ProtocolDirectControl`, blocked from user datagram APIs, SAM `RAW`, and unbound senders):

```
version[1] (1) || msgType[1] (1=Offer, 2=Accept) || flags[1] (bit0=SenderReachable) || family[1] || ip[4|16] || port[2, BE] || riLen[2, BE] || routerInfo[<=3072]
```

Max wire length is 3584 bytes. Two upgrade flows run over it:

- Public-to-NAT reverse-connect (`SenderReachable = 1`): the reachable router sends `Offer(SenderReachable)` with its signed `RouterInfo` over a relayed tunnel. The firewalled peer verifies signature, `netId`, and `Lease[0].Gateway` hash binding, opens a fresh outbound VQUIC (or VTLS) session (25s freshness window), and both peers upgrade active streams via `PromoteDirectRoute` -> `NotifyPathMigrated`.
- Cone-to-Cone 1:1 hole punching: an `EIM` initiator sends `Offer(!SenderReachable)` with its observed endpoint. An `EIM` responder (capped at 8 concurrent slots, 2 per peer, 24/min global, 2m per-pair cooldown) emits at most 2 randomized 1-RTT Short Header pinholes (43-148 B, `0x40 | (r & 0x3f)`) at `t = 0` and `+550ms` (truncated Normal jitter `[75%, 125%]`, cancelled when `ClientInitial` arrives) and replies with `Accept` over a relayed tunnel. The initiator runs `DialPunched` (3 flights at `[350ms, 550ms]` jittered, 2.5s timeout, 8 concurrent cap). Glare resolves deterministically: Reachable beats Firewalled, and between two Firewalled nodes the lower router hash stays Initiator.

Punched and unpublished-peer sessions use a 20s NAT keepalive base interval `B` with 2nd-order centered Normal jitter (session center drifting in `[0.68*B, 1.02*B]`, intervals in `[0.50*B, 1.20*B]`, suppressed while active within `0.50*B`, padded with 0-112 B `FramePadding` on VQUIC or `FrameKeepalive` on VTLS). Unauthenticated offers never tear down live sessions; replacement happens only after a complete handshake.

### Authenticated 3-party VQUIC Peer Test

Inbound-capable VQUIC nodes verify unsolicited UDP reachability with `FramePeerTest` (`0x0c || subType[1] || length[2, BE <= 128] || body`, marked `ackEliciting` and `immediateACK`, singleton per 1-RTT packet, plaintext wiped after extraction):

1. `PeerTestMsgRequest (1)` (Alice -> Bob, 1-RTT): `probeCID[8] || probeKey[32] || reqPort[2, BE]` (`reqPort == 0` tests Bob's observed source port; non-zero tests a published/forwarded port like 443).
2. `PeerTestMsgRelay (2)` (Bob -> Charlie, 1-RTT): `probeCID[8] || probeKey[32] || family[1] || aliceIP[4|16] || alicePort[2, BE]`. Bob populates `aliceIP` strictly from Alice's authenticated session remote address and picks a connected `ObservedAddrFlagPeerTestHelper` Charlie in the same IP family and a distinct `/16` (`/32` IPv6) from both Alice and Bob, preferring non-floodfill relays to avoid existing bootstrap pinholes.
3. `PeerTestMsgAck (3)` (Bob -> Alice, 1-RTT): `probeCID[8] || accepted[1] || [charlieHash[32]]`. When `accepted == 1`, Bob also sends Charlie's signed `RouterInfo` via `FrameRouterInfo` so fresh Alices can verify Charlie's signature without prior NetDB discovery.
4. `PeerTestMsgProbe (4)` (Charlie -> Alice, out-of-session 1-RTT Short Header from a fresh ephemeral UDP socket): `[charlieSig: 1..128 B]` padded to 80-128 B plaintext (107-155 B UDP for Ed25519). Charlie signs `"ivnp-vquic-peertest-v1" || netID[1] || probeCID[8] || bobHash[32] || charlieHash[32] || family[1] || targetIP || targetPort[2, BE]`, derives the probe cipher with `HKDF-SHA256(probeKey, probeCID, "ivnp-vquic-peertest-probe-v1", 32)`, and transmits from an ephemeral port so existing Port-Restricted Cone pinholes to Charlie's main port can't produce false positives.

Alice registers `probeCID` via collision-checked CID registration (5s TTL, max 12 pending) and matches probes before remote-address lookups so failed probes never enter `UDPFallbackProxy`. Probes arriving ahead of Bob's `Ack` or Charlie's `RouterInfo` wait after AEAD open and expire as inconclusive if the `RouterInfo` never arrives. Alice verifies Charlie's signature, distinct `/16` (`/32` IPv6) from Bob, that Charlie's `RouterInfo` advertises the probe's source IP under `PeerAddressPolicyPublicOnly`, and rejects probes coming from the exact `(IP, port)` of any active VQUIC session.

Declaring `PeerTestFirewalled` requires at least 2 distinct `/16` (`/32` IPv6) Bobs returning `accepted = 1` and timing out without a valid probe. Bob and Charlie each maintain 64-entry, 15s `(peerHash, probeCID)` dedup rings and sliding 1-minute rate limits (Bob: 4/min per Alice, 16/min global; Charlie: 8/min per Bob, 4/min per target `/24` or `/48`, 16/min global). If armed for at least 30s with at least 2 outbound VQUIC sessions, zero pending probes, zero timed-out Bobs, and no untried helpers left, `OnPeerTestUnavailable` promotes `ReachabilityUnknown` to `ReachabilityReachable` (when a published VQUIC address or active AutoNAT mapping exists) so nodes don't stall on older meshes without helpers.

Observability exports ten metrics for these flows: counters `ivnp_vquic_observed_addr_recorded_total`, `ivnp_vquic_direct_punch_{attempts,success,failures}_total`, `ivnp_vquic_direct_punch_duration_samples_total`, and `ivnp_vquic_peertest_{ok,firewalled,rejected}_total`, plus gauges `ivnp_vquic_nat_mapping_kind` and `ivnp_vquic_direct_punch_duration_micros_ewma`.
