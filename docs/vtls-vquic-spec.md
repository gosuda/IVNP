# VTLS & VQUIC Protocol Specification

**VTLS** (TCP) and **VQUIC** (UDP) are IVNP's non-ratcheting, XTLS's REALITY-inspired point-to-point transports for dedicated IVNP networks (`netId != 2`). Both protocols camouflage handshakes and steady-state traffic as standard TLS 1.3 (RFC 8446) or QUIC v1 (RFC 9000 / RFC 9001), forward unauthenticated active probes transparently to a genuine external HTTPS or HTTP/3 target server, and carry IVNP frames directly inside single-layer AEAD without TLS-over-TLS nesting or Vision record pacers.

---

## 1. Scope, Official Network ID (`105`) & Public Isolation Invariants

VTLS and VQUIC operate exclusively on dedicated IVNP networks (`netId != 2`). The official IVNP dedicated overlay network uses `netId = 105` (`NetworkIDIVNP`, ASCII `'i'`, canonical context handle `NetworkNameIVNP = "ivnp_net"`), with `netId = 106` (`NetworkIDIVNPTestnet`) reserved for testing.

The official dual-homed preset (`IVNPRouterConfig` paired with `DefaultDestinationConfig`) runs `ivnp_net` (`105`) and public `i2p` (`2`) inside one `Router` over one shared TCP port and one shared UDP port (`SharedPorts = true`). Both contexts share one cryptographic destination identity (`.b32.i2p`) while keeping NetDB tables, tunnel pools, and `RouterInfo` records completely isolated.

The following isolation invariants are enforced at configuration validation, `RouterInfo` publication, transport dialing, socket multiplexing, and `ivnp-reseed` packaging:

1. **Public I2P Default Exclusion (`netId == 2` / `NetworkProfilePublic`)**: By default, enabling VTLS or VQUIC on `NetworkProfilePublic` or `netId == 2` is rejected during configuration validation (`ErrInvalidOperating` / `ErrInvalidConfig`), so standard public `RouterInfo` records never publish `VTLS` or `VQUIC` `RouterAddress` entries or non-standard IVNP options. Operators can explicitly override this policy in either direction via `WithAllowVeil()` / `WithDisallowVeil()` (`[network] allow_veil = true|false`).
2. **Heterogeneous Protocol-Set Interoperability**: Dedicated-network routers may enable any non-empty subset of `{VQUIC, VTLS, SSU2, NTCP2}`. `TransportMux` negotiates the highest-priority transport shared between the local router and the peer's verified `RouterInfo`, falling back across all other mutually supported transports so routers with evolving protocol sets remain mutually reachable.
3. **Zero Third-Party Protocol Dependencies**: Both transports are implemented using only Go standard library cryptography (`crypto/aes`, `crypto/cipher`, `crypto/ecdh`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/elliptic`, `crypto/hkdf`, `crypto/mlkem`, `crypto/sha256`, `crypto/x509`) plus existing `golang.org/x/crypto/chacha20poly1305` and IVNP's zero-allocation `internal/wire` cursors. Neither `utls` nor `quic-go` is imported.
4. **No TLS-in-TLS / No Pacer**: Because VTLS and VQUIC carry IVNP frames directly inside the single outer TLS 1.3 `ApplicationData` or QUIC 1-RTT AEAD channel, there is no nested inner TLS handshake and no XTLS Vision pacer.

---

## 2. `RouterAddress` Wire Encoding (Dedicated Networks Only)

Dedicated-network `RouterInfo` records advertise VTLS and VQUIC contacts using standard I2P `RouterAddress` structures with canonical option keys sorted lexicographically:

| Field / Option | VTLS (`TransportStyle = "VTLS"`) | VQUIC (`TransportStyle = "VQUIC"`) | Notes |
| :--- | :--- | :--- | :--- |
| `caps` | `"4"`, `"6"`, or `"46"` when unpublished; omitted when `host`/`port` set | `"4"`, `"6"`, or `"46"` when unpublished; omitted when `host`/`port` set | Matches IVNP unpublished address-family rules |
| `dv` | Decimal SNI catalog version (current `"3"`) | Decimal SNI catalog version (current `"3"`) | Append-only DB version for forward-compatible bitset intersection |
| `host` | IP literal (omitted when unpublished) | IP literal (omitted when unpublished) | Never a hostname; subject to `dialAddressPolicy` |
| `pk` | 44-char I2P-Base64 of 32-byte X25519 static public key | 44-char I2P-Base64 of 32-byte X25519 static public key | Used for ClientHello ECDH authentication and peer binding |
| `port` | TCP port (`1..65535`, omitted when unpublished) | UDP port (`1..65535`, omitted when unpublished) | Typically `443` or shared single port with NTCP2/SSU2 |
| `pq` | `"1"` (indicates VTLS `X25519MLKEM768` implementation capability; per-handshake negotiation still follows per-SNI `FlagServerPQ` origin parity) | `"1"` (indicates VQUIC `X25519MLKEM768` implementation capability; per-handshake negotiation still follows per-SNI `FlagServerPQ` origin parity) | Optional capability hint ignored by legacy `v0.10.x` peers |
| `sb` | Little-endian lowercase hex `SNISlotBitset` (trailing zero bytes omitted) | Little-endian lowercase hex `SNISlotBitset` (trailing zero bytes omitted) | Compact 2 to 16 byte encoding of pinned permanent `SlotID`s (`0..127`) |
| `sc` | Lowercase hex `SNIClassMask` (`"1"`..`"1ff"`) | Lowercase hex `SNIClassMask` (`"1"`..`"1ff"`) | Relay's accepted camouflage class bitmask |
| `sid` | Lowercase hex ShortID (`2..16` hex chars, 1 to 8 bytes) | Lowercase hex ShortID (`2..16` hex chars, 1 to 8 bytes) | Optional per-listener deployment identifier (`""` = all-zero 8B) |
| `sni` | Optional comma-separated custom or v3+ compatibility SNI hostnames | Optional comma-separated custom or v3+ compatibility SNI hostnames | Emitted for operator-supplied custom hostnames, or up to 4 pinned `AddedInVersion > 1` hostnames so `dv=1`/`dv=2` peers can dial v3+ cohorts; pure v1/v2 policies encode compactly via `dv`/`sc`/`sb` |
| `v` | `"1"` (comma-separated supported version list) | `"1"` (comma-separated supported version list) | Exact comma-delimited token `"1"` required |

Unpublished listening (unmapped NAT) dedicated-network routers publish `{caps, dv, pk, pq, sb, sc, sid, v}` (plus optional `sni`) without `host`/`port` so remote peers can verify the initiator's identity and bind its static key on inbound connections; `OutboundOnly` transports suppress server auto-pinning (`DisableAutoPin = true`), omitting `sb` and `sc` unless explicitly configured.

---

## 3. Shared Authentication Token & Replay Protection (`dataplane/internal/transport/veil`)

Both VTLS and VQUIC embed a 32-byte authenticated header inside a uniform-random 32-byte field of the TLS 1.3 `ClientHello`:

```
AuthPlaintext (16 bytes):
┌─────────┬──────────┬──────────┬──────────┬───────────────────────┬──────────────────────────┐
│ Ver (1B)│ Flags(1B)│ NetID(1B)│ Mode(1B) │ UnixTimestamp (4B, BE)│ ShortID (8B, zero-padded)│
└─────────┴──────────┴──────────┴──────────┴───────────────────────┴──────────────────────────┘
```

- **Key Derivation**:
  1. Initiator generates an ephemeral X25519 key pair `(e_priv, e_pub)` and places `e_pub` in the TLS 1.3 `key_share` extension (either standalone `X25519` group `0x001d` or the trailing 32 bytes of `X25519MLKEM768` group `0x11ec`).
  2. Both sides compute `shared = X25519(e_priv, server_pk)` (server computes `X25519(server_sk, e_pub)`).
  3. `authKey = HKDF-SHA256(ikm = shared, salt = contextSalt, info = domainLabel)`:
     - **VTLS**: `contextSalt = ClientHello.random[0:32]`, `domainLabel = "ivnp-vtls-auth-v1"`, `aad = []byte(sni)`.
     - **VQUIC**: `contextSalt = Initial.DCID`, `domainLabel = "ivnp-vquic-auth-v1"`, `aad = DCID || []byte(sni)`.
  4. `authToken[0:32] = ChaCha20Poly1305_Seal(authKey, nonce = 0, aad = aad, plaintext = AuthPlaintext[16])` (16-byte ciphertext followed by 16-byte Poly1305 tag).
- **Auth Flags (`AuthPlaintext[1]`)**:
  - Bit `0` (`AuthFlagFastPath = 1 << 0`): Standard Veil fast-path handshake.
  - Bit `1` (`AuthFlagHybridMLKEM768 = 1 << 1`): Client generated a live ML-KEM-768 decapsulation key matching the `X25519MLKEM768` (`0x11ec`) `ClientHello` key share and accepts a `GroupX25519MLKEM768` (`1120`-byte) `ServerHello`. Legacy `v0.10.x` servers ignore unknown flag bits and respond with `X25519`, preserving bidirectional compatibility.
- **Verification & Replay Defense**:
  - Server verifies AEAD authentication, `Ver == 1`, `NetID == localNetID`, `ShortID == expectedShortID` (constant time), and `|nowUnix - UnixTimestamp| <= 60s`.
  - Server records `SHA-256(e_pub || authToken)` in a bounded sliding-window replay ring (`4096` entries, `120s` TTL). On VTLS, any duplicate token fails verification immediately and falls through to the active-probe fallback proxy; on VQUIC, duplicate authenticated tokens return `veil.ErrReplayDetected` so same-source retransmits can be served from the bounded `inboundBySCID` cache (or dropped silently during the `5s` post-completion window) while unmatched replays fall through to fallback (Section 5.2).

---

## 4. VTLS Wire Specification (TCP, `dataplane/internal/transport/vtls`)

### 4.1 Handshake & Active-Probe Fallback

```mermaid
sequenceDiagram
    participant C as Client (Initiator)
    participant S as Server (Responder)
    participant F as Fallback Target (dest:443)

    C->>S: TLS 1.3 ClientHello (legacy_session_id[32B] = AuthToken, key_share = e_pub, SNI = picked)
    Note over S: Zero-alloc peek & parse ClientHello
    alt Auth fails / replay / malformed / active probe
        S->>F: Raw TCP connect + replay exact peeked bytes
        C<-->F: Transparent bidirectional TCP splice (no TLS termination)
    else Auth succeeds
        S->>C: ServerHello (echoes legacy_session_id; X25519MLKEM768 1120B or X25519 32B) + CCS + Encrypted(EE, Cert, CV, Finished)
        C->>S: CCS + Encrypted(Finished) + AppData(MutualAuth: Signed RouterInfo)
        S->>C: AppData(MutualAuthAck: Signed RouterInfo)
        C<-->S: Non-ratcheting TLS 1.3 ApplicationData records (I2NP frames + periodic KeyUpdate)
    end
```

1. **Chrome 158 TLS 1.3 ClientHello & Carrier**: `veil.BuildClientHello` constructs a Chrome 158 BoringSSL-aligned TLS 1.3 ClientHello matching canonical FoxIO JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`:
   - Per-connection random RFC 8701 GREASE values (leading cipher suite, matching `supported_groups` and `key_share` GREASE group per RFC 8701 Section 3.1, `supported_versions`, `signature_algorithms`, and two distinct wrapper GREASE extension IDs with `0`-byte leading and `1`-byte `0x00` trailing payloads).
   - Chrome's exact 16-entry TCP cipher suite list (leading GREASE, `0x1301`, `0x1302`, `0x1303`, followed by 12 TLS 1.2 fallback suites).
   - Chrome's exact 17 non-GREASE extensions permuted per connection, including FIPS 203 `X25519MLKEM768` (`0x11ec`, `1184`-byte ML-KEM-768 encapsulation key concatenated with the 32-byte ephemeral X25519 key) alongside `X25519` (`0x001d`), `application_settings` ALPS (`0x44cd`), `trust_anchors` (`0xca34`), ECH GREASE (`0xfe0d`, `186`/`218`/`250` bytes), `compress_certificate` brotli, `extended_master_secret`, `renegotiation_info`, `ec_point_formats`, `session_ticket`, `status_request`, `sct`, and Chrome 158's `signature_algorithms` list (`GREASE`, `ML-DSA-44/65/87`, `ecdsa_secp256r1_sha256`, RSA-PSS/PKCS1, omitting `ed25519`).
   - VTLS places the 32-byte `authToken` in `ClientHello.legacy_session_id` (RFC 8446 middlebox compatibility mode); `ClientHello.random` holds 32 CSPRNG bytes.
2. **RFC 10024 `X25519MLKEM768` Key Exchange, RFC 8446 Key Schedule & Cipher Selection**:
   - By default (`ClientConfig.DisableHybridPQ == false`), the client generates an ephemeral FIPS 203 ML-KEM-768 key pair (`veil.GenerateMLKEM768Key`), places its `1184`-byte encapsulation key concatenated with the `32`-byte ephemeral X25519 public key into `GroupX25519MLKEM768` (`0x11ec`, preserving Chrome 158 TCP JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`), and sets `AuthFlagHybridMLKEM768` in `AuthPlaintext.Flags`.
   - `veil.ParseClientHello` validates all `key_share` entries strictly, rejecting duplicate `key_share` extensions, duplicate named groups, invalid share lengths, or mismatched X25519 public keys between `0x11ec` and `0x001d` with `ErrMalformedTLS` (while preserving `SNI` extraction for unauthenticated active-probe fallback routing).
   - After authenticating `ClientHello`, the server checks `claims.Flags&AuthFlagHybridMLKEM768 != 0 && veil.ServerAllowsPQForSNI(sni, fallbackTarget, cfg.ForceServerPQ)`. Built-in catalog hosts follow `SNIProfile.Flags&FlagServerPQ` (`42` verified PQ hosts vs. `X25519`-only `archive.ubuntu.com` and `dns.quad9.net`); non-catalog custom domains enable PQ only for loopback fallbacks or explicit `ServerConfig.ForceServerPQ = true`.
   - When PQ is selected, the server enforces that `0x11ec` is present and passes `mlkem.NewEncapsulationKey768` FIPS 203 modulus validation (returning `ErrHandshake` immediately without X25519 downgrade or fallback splice on violation), encapsulates `(mlkemSS[32], mlkemCT[1088])`, replies with `GroupX25519MLKEM768` (`mlkemCT || s_pub`, `1120` bytes), and feeds `tlsShared = mlkemSS[32] || x25519SS[32]` (`64` bytes, ML-KEM first per RFC 10024) into the RFC 8446 `HKDF-Extract` / `HKDF-Expand-Label` (`"tls13 "`) transcript schedule. When the peer is a legacy `v0.10.x` client or the SNI is non-PQ, the server replies with `GroupX25519` (`32` bytes) and `tlsShared = x25519SS`.
   - Both sides wipe all ephemeral shared secrets (`x25519SS`, `mlkemSS`, combined `64`-byte secret) and drop the client's ML-KEM decapsulation key immediately after key derivation. `X25519MLKEM768` provides post-quantum forward secrecy (PQ-FS) for post-handshake `RouterInfo` and all I2NP traffic; the 32-byte `authToken` and server certificate `authKey` binding retain X25519 0-RTT authentication.
   - `VTLSManager` increments `ivnp_transport_vtls_handshake_x25519mlkem768_total` or `ivnp_transport_vtls_handshake_x25519_total` per established session (`Session.NegotiatedGroup()`). On `amd64` and `arm64`, servers prefer hardware-accelerated `TLS_AES_128_GCM_SHA256` (`0x1301`) when offered, falling back to `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
3. **Server Authentication Binding & Coalesced Flights**: By default, the server signs the RFC 8446 `CertificateVerify` transcript with an ephemeral ECDSA P-256 (`ecdsa_secp256r1_sha256`, `0x0403`) key matching Chrome's advertised `signature_algorithms` (falling back to Ed25519 `0x0807` when a legacy peer explicitly offers `ed25519`). The X.509 certificate carries an extension binding `HMAC-SHA256(authKey, "ivnp-veil-server-bind-v1" || certPubKey)` (verifiable only by a client holding `server_pk` and `e_priv`) and pads the certificate chain to match the target profile's typical byte range. Both `ServerHello + CCS + EncryptedFlight` and `CCS + ClientFinished` are coalesced into single TCP writes. After ClientHello verification, authenticated connections unwrap any drained `SharedPortMux` `prefixedConn` wrapper so steady-state I/O reads and writes directly on the underlying TCP socket.
4. **Mutual RouterInfo Binding**: Inside the first encrypted `ApplicationData` frame in each direction, both peers exchange their signed I2P `RouterInfo` (`FrameRouterInfo = 0x02`). Each side verifies the signature, matching `netId`, and (when the peer publishes a VTLS address) matching `pk`.
5. **Continuous Byte-Stream Framing & `KeyUpdate`**:
   - Every wire record is a standard TLS 1.3 `ApplicationData` record (`0x17 0x03 0x03 || uint16(ciphertextLen) || AEAD(innerPlaintext || contentType)`), sealed and opened in place with zero per-record heap allocations.
   - Inner frames form a continuous byte stream using a 3-byte header: `frameType(1B) || payloadLen(2B, BE) || payload`, spanning continuously across `16,383`-byte TLS 1.3 inner record payloads without per-message record flushes:
     - `0x01`: `FrameI2NP` (9-byte transport I2NP header + payload, up to `65500` bytes).
     - `0x02`: `FrameRouterInfo` (signed I2P `RouterInfo` bytes).
     - `0x03`: `FrameKeepalive` (zero-length or padded keepalive frame).
     - `0x04`: `FrameClose` (graceful termination reason).
   - A pipelined `writeLoop` packs queued frames into standard `16 KiB` TLS 1.3 records (`maxAppRecordPayload = 16,383` bytes, preserving Chrome-aligned TLS 1.3 record framing and JA3/JA4 fingerprint) while flushing `1` record per TCP `Write` syscall behind a tight bounded write queue (`writeQueueCapacity = 64` frames, `writeQueueMaxBytes = 512 KiB`) so kernel TCP backpressure propagates cleanly without userspace bufferbloat. Inbound `ReadFrames` decrypts records in place in a `64 KiB` sliding buffer and delivers zero-copy frame views.
   - Periodic key rotation uses standard RFC 8446 `Handshake(KeyUpdate)` (`contentType = 0x16`, `msgType = 24`, `traffic_secret' = HKDF-Expand-Label(secret, "traffic upd", "", 32)`) after a per-epoch randomized `128..512 MiB` byte budget without DH ratcheting.

---

## 5. VQUIC Wire Specification (UDP, `dataplane/internal/transport/vquic`)

### 5.1 Why `ClientHello.random` Instead of `legacy_session_id`

RFC 9001 Section 8.4 mandates that `ClientHello.legacy_session_id` MUST be empty (`0` bytes) in QUIC. Placing 32 bytes in `legacy_session_id` violates RFC 9001 and is trivially detected by DPI and rejected by real QUIC servers. VQUIC complies strictly with RFC 9000 and RFC 9001:

| Field | Wire Value in VQUIC Initial | Rationale |
| :--- | :--- | :--- |
| Long Header Version | `0x00000001` (QUIC v1) | Standard RFC 9000 version |
| `DCID` | 8 random bytes | Standard Chrome/HTTP3 DCID length; bound as HKDF `salt` and AEAD `AAD` |
| `SCID` | 0 bytes (Chrome 158 default; 8-byte fallback only when two local VQUIC `netId`s share one port to the same remote `IP:port`) | Matches Chrome QUICHE (`scidLen = 0`) while supporting multi-`netId` 4-tuple demux |
| `Token` | `TokenLength = 0` | Mandatory on first-flight Initial before any `Retry` |
| Initial Flight Shape | 2 UDP packets of exact `1250` bytes (`PN = 1, 2`) | Matches Chrome 158 QUICHE split `CRYPTO` flight for `X25519MLKEM768` ClientHello |
| `ClientHello.legacy_session_id` | `0` bytes | Strict RFC 9001 Section 8.4 compliance |
| **`ClientHello.random`** | **32-byte `authToken`** | Uniform random on every QUIC client; bound to `DCID` and `SNI` |
| `ClientHello.key_share` | `X25519MLKEM768` (`0x11ec`, `1216B`) + `X25519` (`0x001d`, `32B`) | Post-quantum Chrome 158 parity; X25519 share drives both ECDH auth and TLS 1.3 handshake |
| `ClientHello` JA4 | `q13d0312h3_55b375c5d22e_178839b6cec1` | Exact Chrome 158 QUIC JA4 (3 TLS 1.3 suites, 12 permuted extensions, no TLS GREASE, ALPS `0x44cd`, `0xca34`, `0xfe0d`) |
| `quic_transport_parameters (0x39)` | Exact 13 shuffled Chrome 158 parameters (`0x01`, `0x03=1472`, `0x04=15MiB`, `0x05..0x07=6MiB`, `0x08=100`, `0x09=103`, `0x0f`, `0x11` RFC 9368, `0x20=65536`, `0x3128="ORIG"`, random `27+31*N` GREASE TP) | Matches Chrome 158 QUICHE transport parameter set |
| `PADDING` frames | Trailing `0x00` bytes to exact `1250` bytes per Initial packet | Strict RFC 9000 Section 14.1 and Chrome QUICHE parity |

### 5.2 Initial Protection, Multi-Packet Reassembly, UDP Active-Probe Fallback & 1-RTT Data Phase

1. **RFC 9001 Initial Protection & Multi-Packet Reassembly**: Client splits the `~1930`-byte Chrome 158 QUIC ClientHello across two `1250`-byte Initial packets (`PN = 1, 2`), encrypting each using standard RFC 9001 `initialSaltV1 = 0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`, `HKDF-Extract(initialSaltV1, DCID)`, `AES-128-GCM` packet protection (`"quic key"`, `"quic iv"`), and `AES-128-ECB` Header Protection (`"quic hp"`). By default (`DisableHybridPQ == false` and no external `KeyShareMLKEM768` override), `BuildClientInitial` generates a live FIPS 203 ML-KEM-768 key pair (`veil.GenerateMLKEM768Key`, wiping any intermediate seed immediately) and sets `AuthFlagHybridMLKEM768` while preserving Chrome 158 QUIC JA4 `q13d0312h3_55b375c5d22e_178839b6cec1`. Responders reassemble both multi-packet Chrome 158 Initial flights (in order or out of order) and legacy single-packet (`scidLen = 8`) Initials through a bounded `vquic.InitialAssembler` (`64` entries keyed by normalized `(remote, DCID)` so off-path spoofers cannot disrupt assembly, `4096`-byte ClientHello cap, `5s` TTL).
2. **UDP Active-Probe Fallback & Hardened Replay Retransmit Cache**: Server removes Header Protection and reassembles the Initial CRYPTO stream using the public `DCID`. Any flight failing Initial decryption, ClientHello parsing, `authToken` AEAD verification, `DCID` binding, or timestamp skew forwards all retained raw Initial datagrams verbatim over a bounded per-source connected UDP proxy socket (`defaultMaxFallbackProxies = 64`, `10s` idle TTL, gated by `FallbackLimiter` per Section 7) to the relay's pinned `FallbackAddr`. When an authenticated ClientInitial hits `ReplayRing`, `AcceptClientInitialClientHello` returns `veil.ErrReplayDetected`: `VQUICManager` checks `inboundBySCID` for a matching normalized `(remote, SHA-256(ClientHello))`, resending the cached immutable server flight up to `6` times while pending or silently dropping once exhausted or during the `5s` post-completion stub (preventing authenticated `authToken` leakage to external fallback); unmatched replays from other sources or expired flows forward to fallback to preserve active-probing indistinguishability. Once a source owns an active fallback slot (`UDPFallbackProxy.HasFlow`), subsequent unauthenticated `PacketTypeHandshake`, `0-RTT`, small Initial ACK, and `1-RTT` Short Header datagrams from that source (regardless of the upstream CDN's SCID length) continue relaying through the same connected UDP socket (including across `SharedPortMux` after checking SSU2's exact matcher). Replies from the real HTTP/3 server relay back to the prober within the 3x anti-amplification, `48`-packet, and `48 KiB` hard bounds.
3. **RFC 10024 `X25519MLKEM768` 2-Datagram Server Flight, Spoof-Resistant Client State Machine & 1-RTT Transition**:
   - The QUIC ClientHello omits TLS 1.2 fallback suites and TLS GREASE (emitting the exact 3 RFC 9001 TLS 1.3 cipher suites and 12 permuted non-GREASE extensions matching Chrome 158 JA4 `q13d0312h3_55b375c5d22e_178839b6cec1`).
   - For authenticated clients, the server selects hardware-accelerated `TLS_AES_128_GCM_SHA256` (`0x1301`) on `amd64`/`arm64` (falling back to `TLS_CHACHA20_POLY1305_SHA256`, `0x1303`), signs the bound certificate with ECDSA P-256 (`0x0403`, falling back to Ed25519 for legacy clients offering `0x0807`), echoes the client's `SCID` (`0` bytes for Chrome 158, `8` bytes for legacy/shared-4-tuple clients) as `DCID`, and checks `claims.Flags&AuthFlagHybridMLKEM768 != 0 && veil.ServerAllowsPQForSNI(sni, fallbackTarget, cfg.ForceServerPQ)`:
     - When PQ is negotiated, the server validates `0x11ec` strictly via `mlkem.NewEncapsulationKey768` (returning `ErrHandshake` without X25519 downgrade or fallback leak on violation), mixes `mlkemSS[32] || x25519SS[32]` (`64` bytes, RFC 10024) into the RFC 8446 key schedule, wipes all shared secrets immediately after `DeriveHandshakeSecrets`, and transmits **2 MTU-safe UDP datagrams**: `Initial(ServerHello[0x11ec])` (`1218..1226` bytes, staying within the `1280`-byte IPv6 minimum MTU including IPv6+UDP headers) followed by `Handshake(EncryptedExtensions, Certificate, CertificateVerify, Finished)` (`~910` bytes, total `~2130` bytes well within the RFC 9000 3x amplification ceiling over the `2500`-byte client Initial flight).
     - When the peer is a legacy `v0.10.x` client or the SNI is non-PQ (`dns.quad9.net`, `archive.ubuntu.com`), the server replies with a single coalesced `Initial(ServerHello[0x001d]) + Handshake(...)` datagram.
   - `VQUICManager.handleLongHeader` routes outbound `PacketTypeInitial` and `PacketTypeHandshake` datagrams into `serverFlightCh` (`cap = 8`). `ClientHandshakeState.ConsumeServerFlightDatagram` holds `clientHello` immutably, buffers up to `3` deduplicated candidate Initials and `4` deduplicated candidate Handshakes (`<= 2048` bytes), evaluates pairs on fresh `SHA-256` transcript clones across reordering, duplication, and spoofed UDP injections (ignoring unauthenticated or AEAD-failing packets without poisoning state, returning fatal `veil.ErrServerBind` only after Handshake AEAD decryption succeeds and certificate binding fails), and drops `mlkemDK` immediately upon completion.
   - `VQUICManager` records `ivnp_transport_vquic_handshake_x25519mlkem768_total` or `ivnp_transport_vquic_handshake_x25519_total` inside `installSession` under `m.mu`. Client sends `Handshake(Finished)` coalesced with its first `1-RTT` packet carrying `FrameRouterInfo` (carrying the server's 8-byte `ServerSCID` as `DCID`), and server replies with `1-RTT` `FrameRouterInfo` + `ACK` (using the client's 0-byte or 8-byte `DCID`).
4. **1-RTT Short Header Wire Format & 4-Stage Batched Pipeline**:
   ```
   1-RTT Short Header:
   ┌──────────────────────────────────────────┬──────────────────────┬────────────────────┬─────────────────────────┐
   │ First Byte: 0x40 | Spin | KeyPhase | PNL │ DCID (8B C->S; 0B/8B)│ Protected PN(2/4B) │ AEAD(Frames) + 16B Tag  │
   └──────────────────────────────────────────┴──────────────────────┴────────────────────┴─────────────────────────┘
   ```
   - `FixedBit` (`0x40`) is always `1`. Packet numbers use adaptive 2-byte or 4-byte encoding (`ChoosePNLen` from `nextPN - oldestUnacked`), masked via RFC 9001 Section 5.4.3 (`AES-128-ECB`) or Section 5.4.4 (`ChaCha20`) Header Protection sampled from ciphertext offset `+4`. Sealing (`BuildShortHeaderPacketSliceTo`) encrypts directly from the caller payload into the wire slab without an extra copy when the payload already meets the minimum header-protection sample length, and opening (`OpenShortHeaderPacketInPlaceWithDCIDLen`) decrypts in place with zero per-packet heap allocations for both 0-byte and 8-byte DCIDs.
   - Inside encrypted 1-RTT payloads, multiple frames coalesce into one datagram up to MTU (`vquicTargetPayload = 1320` bytes): `FramePadding (0x00)`, `FramePing (0x01)`, RFC 9000 Section 19.3 range-encoded `FrameACK (0x02)` (`LargestAcked`, `AckDelay`, `AckRangeCount`, `FirstAckRange`, and up to 32 `(Gap, AckRange)` pairs), compact `FrameI2NPSingle (0x08)` (`0x08 || Len(varint) || Data`), `FrameI2NPFrag (0x09)` (`0x09 || MsgID(4B) || TotalLen(2B) || Offset(2B) || ChunkLen(2B) || Data`), `FrameRouterInfo (0x0a)`, and `FrameConnectionClose (0x1c)`. `ParseFramesInto` records frame order in `ParsedFrames.I2NPOrder` (backed by an inline 12-entry array), and `VQUICManager` dispatches coalesced `FrameI2NPSingle` and completing `FrameI2NPFrag` messages in wire arrival order so follow-on frames never overtake a completing multi-fragment message.
   - `VQUICManager` executes a 4-stage zero-allocation pipeline: direct slab ingress (or `ReadBatch` / `recvmmsg`) -> remote-endpoint-sharded `authLoop` workers (keeping both 0-byte and 8-byte DCID sessions strictly ordered) -> decoupled I2NP `dispatchLoop` workers -> pipelined `egressLoop` drained through a bounded ring (`vquicEgressRing`) that offloads 1-RTT packet sealing (with direct single-frame `*pool.Lease` retransmit handoff) and flushes up to 32 datagrams per `WriteBatchPrefix` (`sendmmsg` with Linux `UDP_SEGMENT` GSO coalescing and automatic plain `sendmmsg` fallback).
   - Reliability combines RFC 9000 range ACKs, delayed/piggybacked ACK generation (`8` packets or `1ms`), handshake RTT seeding with RFC 9002 PTO estimation (`333ms` initial RTT, `8ms` minimum PTO and `4ms` `max_ack_delay` margin, single-packet first PTO probe before congestion reduction), 4-packet-gap fast retransmit with a micro-reorder guard (`min(srtt/4, 15ms)`), dynamic byte congestion window (`256 KiB` initial, `64 KiB` floor, `8 MiB` ceiling, `0.8` gentle backoff, `2x` additive recovery), WAN micro-burst pacing (`srtt >= 15ms`), a dedicated high-priority `priorityFrames` lane for direct router control/probe I2NP traffic (`512 KiB` / `256` frames) drained ahead of the FIFO BDP-bounded bulk `pendingFrames` queue (`I2NPTunnelData`, `I2NPGarlic`, and all `I2NPTunnelGateway` payloads regardless of length; `clamp(2 * cwnd, 128 KiB .. 2 MiB)` and `64..512` frames, hard-capped at `4 MiB` / `1024` frames), and randomized `128..512 MiB` RFC 9001 Key Phase rotation (`KeyPhase` bit flip + `"quic ku"` secret update) without DH ratcheting.
   - **Connection Migration**: Because server-side 1-RTT sessions are indexed by their 8-byte `ServerSCID` and authenticated by AEAD, when an authenticated client 1-RTT packet arrives from a new source `IP:port` (for example Wi-Fi to 5G handoff), the responder updates its remote address directly after AEAD verification succeeds even when the client uses Chrome's 0-byte `SCID`.

---

## 6. Versioned Class-Bitset SNI Catalog, Auto-Pinning & Picker (`dataplane/internal/transport/veil`)

`DefaultSNIDatabase()` (generated into `dataplane/internal/transport/veil/sni_db_catalog.go` by `tools/snidb-sync`) embeds an append-only, vendor-neutral catalog (`SNIDBVersion = 3`, `MaxSNISlots = 128`, 103 permanent slots `0..102`, 98 active and 5 retired). Existing `SlotID` assignments are immutable across versions; retired entries retain their slot with `FlagDeprecated` and `DeprecatedInVersion = 2` (slots `1` `oscdn.apple.com`, `9` `dl.delivery.mp.microsoft.com`, `12` `cdn.kernel.org`, `30` `registry.npmjs.org`, and `39` `cdn.dl.k8s.io`). Active TLS 1.3 hosts verified to negotiate `X25519MLKEM768` (`0x11ec`) consistently carry `FlagServerPQ` (`96` hosts), while active `X25519`-only or mixed-ECMP origins (`14` `archive.ubuntu.com` and `43` `dns.quad9.net`) omit `FlagServerPQ`. `SNIDBVersion = 3` clears `FlagQUIC` from 6 non-QUIC slots (`13` `deb.debian.org`, `15` `static.rust-lang.org`, `33` `index.crates.io`, `35` `awscli.amazonaws.com`, `37` `releases.hashicorp.com`, `46` `statics.teams.cdn.office.net`, retaining them as active TCP-only PQ slots), promotes 3 live-verified Apple QUIC+PQ origins (`16` `amp-api.music.apple.com`, `19` `is1-ssl.mzstatic.com`, `45` `setup.icloud.com`), and appends 54 live-verified slots (`49..102`: 26 QUIC+TCP+PQ and 28 TCP-only PQ, yielding 49 active QUIC slots total). Every active cohort in `SNIDBVersion = 3` shares identical `(Class, Provider, FlagTCP, FlagQUIC, FlagServerPQ)` attributes and passes live bidirectional TCP and QUIC cross-SNI verification (`tools/snidb-sync -check` and `TestSNICatalogLiveAudit`, `-tags=live`). No single hosting provider receives special-case privilege or boolean exemptions; operators exclude providers neutrally via `SNIProviderMask` (`DeniedProviders`).

| Class (`SNIClassMask`) | Bit | Active Slots (v3) | Transports | Representative Active Cohorts & Notes |
| :--- | :--- | :--- | :--- | :--- |
| `ClassUpdateApple` (`update-apple`) | `0x0001` | `6` (`0, 2..5, 76`; `1` retired) | `VTLS` | Apple Enterprise Do-Not-Inspect OS/software update CDNs (`swcdn`, `mesu`, `updates.cdn-apple`, `gdmf`, `gs`, `xp.apple.com`; all `FlagLikelyBypassMITM`, `FlagServerPQ`, singleton TCP-only cohorts) |
| `ClassUpdateMS` (`update-ms`) | `0x0002` | `10` (`6..8, 10, 49..50, 82..85`; `9` retired) | `VTLS` (all), `VQUIC` (`ms-update-h3`: `10, 49..50`) | Microsoft 365 & Windows/VS/VSCode updates (`res.cdn.office.net`, `res-1.cdn.office.net`, `res.public.onecdn.static.microsoft` share 3-host QUIC+PQ cohort; `dotnet`, `vscode.download`, `update.code`, `aka.ms` are TCP-only PQ) |
| `ClassUpdateOSS` (`update-oss`) | `0x0004` | `12` (`11, 13..15, 66, 86..92`; `12` retired) | `VTLS` (all), `VQUIC` (`11, 66`) | Open-source OS, kernel, and language distribution (`www.kernel.org`, `www.python.org` on QUIC+PQ; `deb.debian.org`, `static.rust-lang.org`, `dl-cdn.alpinelinux.org`, `dl.fedoraproject.org`, `download.docker.com`, `go.dev`, `nodejs.org` TCP-only PQ; `archive.ubuntu.com` `X25519`-only) |
| `ClassAppMedia` (`app-media`) | `0x0008` | `16` (`16..23, 51..57, 75`) | `VTLS` (all), `VQUIC` (`16, 19..23, 51..57`) | Multi-vendor media and app sync (`android-sync` `20..23`, `apple-mzstatic` `19, 51..54`, `apple-music-api` `16, 55`, `apple-storefront` `56..57`, plus TCP-only Apple media hosts; all `FlagServerPQ`) |
| `ClassWebAssets` (`web-assets`) | `0x0010` | `15` (`24..29, 60..65, 80, 100..101`) | `VTLS` (all), `VQUIC` (`24..29, 60..65`) | Static web assets and fonts CDNs (`web-cdn-cf` `24..25`, `web-cdn-fastly` `26, 60..61`, `web-fonts` `27..29`, `github.githubassets.com`, `code.jquery.com`, `esm.sh`, `storage.googleapis.com`, plus TCP-only web CDNs; all `FlagServerPQ`) |
| `ClassDevRegistry` (`dev-registry`) | `0x0020` | `12` (`31..34, 67..68, 81, 93..95, 97..98`; `30` retired) | `VTLS` (all), `VQUIC` (`31..32, 34, 67..68`) | Package and module registries (`dev-pkg-py` `31..32`, `dev-pkg-go` `34, 67`, `pkg.go.dev` `68` on QUIC+PQ; `index.crates.io`, `static.crates.io`, `crates.io`, `registry.terraform.io`, `objects/raw.githubusercontent.com`, `learn.microsoft.com` TCP-only PQ) |
| `ClassVendorBuckets` (`vendor-buckets`) | `0x0040` | `7` (`35..38, 59, 96, 99`; `39` retired) | `VTLS` (all), `VQUIC` (`38, 59`) | Exact-match vendor binary distribution (`dl.k8s.io`, `d1.awsstatic.com` on QUIC+PQ; `awscli.amazonaws.com`, `rust-lang-ci2.s3.amazonaws.com`, `releases.hashicorp.com`, `get.helm.sh`, `aws.amazon.com` TCP-only PQ); wildcard `*.s3.amazonaws.com` is excluded |
| `ClassStandardsNet` (`standards-net`) | `0x0080` | `11` (`40..43, 69..74, 102`) | `VTLS` (all), `VQUIC` (`40..43, 69..74`) | Neutral standards and DoH infrastructure (`standards-cf` `40..42, 71..72`, `standards-cf-doh` `69..70`, `dns.google`, `dns.nextdns.io` on QUIC+PQ; `standards-quad9` `43` non-PQ; `www.unicode.org` TCP-only PQ) |
| `ClassPinnedEnterprise` (`pinned-enterprise`) | `0x0100` | `9` (`44..48, 58, 77..79`) | `VTLS` (all), `VQUIC` (`45, 58`) | Certificate-pinned Do-Not-Inspect hosts (`pinned-icloud` `45, 58` on QUIC+PQ; `configuration`, `ocsp2`, `crl`, `statics.teams.cdn.office.net`, `configuration.ls`, `gsp-ssl.ls`, `www.icloud.com` TCP-only PQ); excluded from `ClassAllDefault`, opt-in or one-shot MITM bypass only |

### 6.1 Deterministic Unified Node Auto-Pinning (`AutoPinServerPolicy`)

Allowing a single relay IP to advertise different vendors on TCP (`VTLS`) versus UDP (`VQUIC`), or to accept and proxy dozens of unrelated vendor SNIs, lets an active prober fingerprint the server in two probes. By default (`DisableAutoPin == false` when no explicit `SNIs`, `SNIClasses`, or non-zero `SNISlots` are configured), L5 `controlplane` derives a single deterministic node seed `SHA256("ivnp-veil-node-seed-v2" || routerHash)` (or uses `ControllerOptions.VeilNodeSeed`, shared across multiple Veil networks bound to one `SharedPortMux` by L7 `node`):

1. When both `VTLS` and `VQUIC` listen on the same node, `controlplane` calls `AutoPinServerPolicy(nodeSeed, TransportVQUIC, combinedDenied)` once and injects the identical `SNIServerPolicy` into both `VTLSManager` and `VQUICManager` (applying any explicit per-transport `FallbackAddr` override before injection). Because every `FlagQUIC` slot implies `FlagTCP`, both transports advertise the same class, slots, provider, and fallback origin. `OutboundOnly` transports suppress server auto-pinning (`DisableAutoPin = true`).
2. `AutoPinServerPolicy` runs a 4-tier PQ-first fallback over unique active cohorts in `ClassAllDefault` (`(active+FlagServerPQ, denied)` -> `(active, denied)` -> `(active+FlagServerPQ, 0)` -> `(active, 0)`) and selects one cohort using provider-balanced weights (`min(60, 120/providerCohortCount)`), bounding any single provider and any individual domain under uniform distribution.
3. `PinClassPolicy` similarly narrows explicit `SNIClasses` to one cross-SNI-verified cohort (`1..4` hosts) and one `FallbackAddr` from that cohort. `SNIServerPolicy.ResolveFallbackAddr` refuses to dial arbitrary unapproved SNIs, eliminating open-relay SSRF and multi-vendor probe oracles.
4. Publishes the compact bitset (`dv=3`, `sc`, `sb`) in `RouterInfo` and emits a one-time startup `WARN` log if a listening Veil transport binds or advertises a port other than `443`. When `policy.Slots` includes any slot introduced after `SNIDBVersion = 1` (`AddedInVersion > 1`, such as slots `49..102`), `buildVeilPublishedAddress` also emits up to 4 of those hostnames in `sni=` so older `dv=1`/`dv=2` clients whose embedded 49-slot catalog does not contain slots `>= 49` can still connect without dropping VTLS or VQUIC reachability.

### 6.2 Client Selection, 2-Pass Version Compatibility & Opt-In One-Shot MITM Bypass (`SNIPicker`)

1. **2-Pass Forward/Backward-Compatible Intersection**: `SNIPicker.Pick` computes `maxVersion = min(SNIDBVersion, PeerDBVersion)` and runs Pass 1 requiring `ActiveInVersion(SNIDBVersion) && AddedInVersion <= maxVersion && MatchesTransport(transport)`, excluding broken or TLS 1.2 slots retired in v2 and TCP-only slots demoted in v3 whenever healthy slots exist. Built-in catalog hosts filtered out for deprecation or transport mismatch are never re-injected via `customSNIProfile`. If Pass 1 yields zero candidates and `maxVersion < SNIDBVersion`, Pass 2 retries with `ActiveInVersion(maxVersion)` and permits explicitly peer-pinned `PeerSlots` on `TransportVQUIC` even when a slot later dropped `FlagQUIC`, so v3 clients remain reachable to legacy v1/v2 relays pinned solely to retired slot `30` or demoted slots `{13, 15, 33, 35, 37, 46}`. Unknown higher slot bits from a newer `PeerDBVersion` are ignored safely during `ParseSNISlotBitset`, while older clients fall back to the `sni=` hostnames published for `AddedInVersion > 1` slots.
2. **Session Affinity & Diurnal Weighting**: Each `(localSeed, peerHash, transport)` tuple maps to an active sticky assignment `(profile, cohort, expiresAt)` for a deterministic jittered window (`profile.SessionTTL`, `25m..60m`). Candidates are weighted in a zero-allocation stack array by `Weight` multiplied by a diurnal peak factor (`PeakStartHour..PeakEndHour`), skipping entries in `Cooldown` and preferring same-cohort rotation.
3. **Opt-In One-Shot MITM Bypass**: When a client enables `AllowMITMBypass = true` and a VTLS or VQUIC dial fails with `veil.ErrServerBind` (indicating certificate substitution by an SSL-inspecting middlebox), `VTLSManager` or `VQUICManager` calls `picker.ReportMITMSuspected(peerHash, transport)`. The next single dial attempt promotes `FlagLikelyBypassMITM` candidates within the peer's advertised bitset (`sc`/`sb`), then immediately consumes the one-shot hint.

---

## 7. Two-Gear Anti-Open-Proxy Fallback Throttling (`dataplane/internal/transport/veil/fallback_limit.go`)

Unauthenticated probes that fail VTLS or VQUIC verification are proxied to the relay's pinned `FallbackAddr` so active probes observe genuine TLS 1.3 or HTTP/3 origin responses. To prevent abusive clients from exploiting fallback forwarding as a free reverse proxy or UDP reflector, `FallbackLimiter` enforces a two-gear rate and budget policy per connection and per source subnet (`/24` IPv4 or `/48` IPv6):

| Parameter | VTLS (TCP) Default | VQUIC (UDP) Default | Purpose |
| :--- | :--- | :--- | :--- |
| **Gear 1 Burst (`BurstBytes`)** | `24 KiB` | `16 KiB` | Passes TLS 1.3 / QUIC handshake, certificate chain, and initial HTTP response headers at native RTT with zero artificial jitter |
| **Gear 2 Tarpit (`SlowRateBytesPerSec`)** | `4 KiB/s` | `4 KiB/s` | Drops sustained unauthenticated transfer throughput to `4 KiB/s` after the initial burst |
| **Hard Byte Cap (`HardMaxBytes`)** | `96 KiB` | `48 KiB` | Terminates the fallback flow once transferred bytes reach the cap |
| **Wall-Clock Lifetime (`MaxDuration`)** | `12s` | `12s` | Hard socket deadline from probe arrival |
| **Concurrency (`MaxConcurrentPerSubnet` / `MaxGlobalConcurrent`)** | `3` / `32` | `3` / `32` | Bounds concurrent fallback flows per `/24` (IPv4) or `/48` (IPv6) and globally |
| **Global Rate (`GlobalRateBytesPerSec`)** | `128 KiB/s` | `128 KiB/s` | Shared token bucket across all active fallback probes on the relay |
| **UDP Anti-Amplification (`UDPMaxAmplification`, `UDPMaxPackets`)** | N/A | `3x`, `48` packets | Enforces RFC 9000 3x amplification ceiling (`outbound <= 3 * inbound`) and packet cap on UDP probes |

Fallback proxying enforces strict target pinning: `ResolveFallbackAddr` routes only to the relay's configured or auto-pinned `FallbackAddr` and never resolves or dials an attacker-chosen SNI hostname.

---

## 8. Single-Port Multi-`netId` Socket Multiplexer (`SharedPortMux`)

`SharedPortMux` (`dataplane/internal/router/shared_port_mux.go`, exported as `dataplane.RouterSharedPortMux`) allows one OS TCP port and one OS UDP port to serve multiple transport protocols (`VTLS` + `NTCP2` on TCP; `VQUIC` + `SSU2` on UDP) across multiple `netId` contexts simultaneously (for example, `ivnp_net` `netId = 105` alongside public `i2p` `netId = 2` on port `443` or an ephemeral `:0` `ShareGroup`).

### 8.1 TCP Demultiplexing (`ListenStreamRoute`)

1. **Bounded Classification Pool**: Incoming TCP connections are accepted and dispatched to at most `128` concurrent classifier workers (`sharedTCPMaxClassifyWorkers`) with a `5s` peek timeout (`sharedTCPPeekTimeout`).
2. **TLS 1.3 Record Inspection (`0x16 0x03`) & Wrapper Unwrap**: If the first two bytes match a TLS handshake record, the classifier reads the full `ClientHello` record (capped at `16384` bytes), parses `SNI`, `random`, `legacy_session_id`, and `key_share`, and tests every registered `VTLS` route by verifying `veil.OpenAuthToken` against that route's `(StaticPrivate, NetworkID, ShortID)`. The first matching `(netId, VTLS)` route receives the connection wrapped in a `prefixedConn` that replays the exact peeked bytes (preserving `CloseWrite`); once the transport finishes reading the peeked ClientHello, `UnwrapIfDrained()` drops the `prefixedConn` wrapper so steady-state reads and writes run directly on the underlying `net.Conn`.
3. **NTCP2 SessionRequest Probe**: If the stream is not TLS (or matches no `VTLS` route), the classifier peeks `64` bytes and runs `ntcp2.ProbeSessionRequestHeader` against each registered `NTCP2` route (`AES-256-CBC` unmask + X25519 + AEAD open + `NetworkID` check). Matching connections dispatch to that `netId`'s `NTCP2Manager`, which also calls `UnwrapIfDrained()` after reading the handshake prefix.
4. **VTLS Active-Probe Fallback**: Unmatched TLS `ClientHello` streams fall through to the registered `VTLS` fallback route, which splices them through `FallbackLimiter` to its pinned `FallbackAddr`. Unmatched non-TLS garbage is closed immediately.

### 8.2 UDP Demultiplexing (`ListenUDPRoute`)

`sharedUDPBinding` reads datagrams via `UDPBatchConn.ReadBatch` (preserving Linux `recvmmsg`/`sendmmsg` vector I/O through `ssu2BatchCapabilities`), stores payloads in pooled `pool.Lease` slabs, looks up routes via a lock-free copy-on-write `atomic.Pointer[sharedUDPRouteSnapshot]`, and delivers VQUIC packets directly into `VQUICManager` via `directDeliverUDPSocket` with zero per-packet heap copies:

1. **O(1) 16-Shard VQUIC CID & 0-Byte-CID Remote Dispatch**: Outbound VQUIC Long Header packets (`0x80` set) with an 8-byte `SCID` snoop the CID into a 16-shard table (`sharedUDPMaxVQUICCIDs = 8192`, `15m` TTL), and VQUIC Peer Test probes claim unique out-of-session 8-byte `probeCID` tokens via collision-checked `RegisterVQUICCID` (`vquicCIDRegistrar`, rejecting collisions without overwriting existing owners). Chrome-aligned outbound clients (`scidLen = 0`) claim exclusive `vquicRemotes` ownership of their peer `IP:port` via `ClaimVQUICZeroCIDRemote` (falling back to an 8-byte `SCID` only if another local VQUIC `netId` already owns the same 4-tuple); when SSU2 shares the same port, Short Header packets (`0x40`) from a claimed VQUIC remote test SSU2's exact 64-bit `DestinationID` matcher before routing to VQUIC so SSU2 packets are never misclassified.
2. **Multi-Packet VQUIC Initial Classification**: On single-VQUIC ports, QUIC v1 Initial packets deliver directly into `VQUICManager`. On multi-`netId` VQUIC ports, bounded async workers reassemble multi-packet Chrome 158 Initial flights via `vquic.InitialAssembler`, match across registered `VQUIC` routes (`veil.OpenAuthToken`), and deliver all retained Initial datagrams in order to the winning route (or fallback route).
3. **SSU2 Multi-`netId` Classification & Single-Route Bypass**: When only one `SSU2` route is bound on the shared UDP socket, non-VQUIC datagrams bypass redundant pre-unmasking and deliver straight to that route. When multiple `SSU2` routes share one port, a 256-entry single-goroutine remote-address hint table accelerates established flows before testing `SSU2Manager.MatchInboundPacket(packet, remote)` (checking `PeekDestinationID` established sessions first, then `PeekSessionRequest` handshakes and `PeekOutOfSession` probes).
4. **VQUIC Fallback**: Unmatched QUIC Initial datagrams route to the designated `VQUIC` fallback route for anti-amplification bounded HTTP/3 fallback proxying. Once that route opens a per-source fallback slot (`VQUICManager.HasActiveFallbackFlow`), follow-up Handshake, 0-RTT, small Initial ACK, and 1-RTT Short Header packets from the same source (including arbitrary upstream CDN SCID lengths) also dispatch to that route after testing any co-hosted `SSU2` routes' exact matchers first. All copied static private keys and IVs inside route tables are explicitly wiped on route deregistration and `Close()`.

---

## 9. Multi-Network Dedicated Reseed (`cmd/ivnp-reseed`)

`ivnp-reseed` serves dedicated IVNP network SU3 archives (including official `netId = 105`) alongside the primary public I2P (`netId = 2`) archive while enforcing strict isolation:

- **Partitioned Stores & Archives**: Each dedicated network (`-dedicated-netids 105`, `-dedicated-seed-dir`) maintains an independent `PeerStore` and signed `ReseedPackage` (`i2pseeds-net105.su3`), served via `/i2pseeds.su3?netid=105` and `/net/105/i2pseeds.su3` with `Cache-Control: private`.
- **Strict Peer Isolation & Zero Secret Leakage**:
  - Public `netId == 2` stores and archives reject any `RouterInfo` whose `netId != 2` or that publishes non-public `VTLS`/`VQUIC` addresses.
  - The dashboard (`/`) and stats API (`/stats`, `/stats?netid=<id>`) keep public `netId == 2` top-level counts isolated from `dedicated_networks` aggregate telemetry and never expose peer IP addresses, router hashes, Veil SNIs, or ShortIDs.
  - Dedicated `netId != 2` stores admit verified `RouterInfo` records carrying dialable `VTLS`, `VQUIC`, `NTCP2`, or `SSU2` addresses matching that exact `netId`.

---

## 10. VQUIC Passive NAT Observation, Coordinated Hole Punching & 3-Party Peer Test

Firewalled `PathDirectFirst` nodes on dedicated Veil networks (`netId != 2`) discover their external NAT mapping passively over established VQUIC sessions, upgrade relayed streams to 0-hop direct VQUIC (or VTLS for `UDPBlocked` peers) without third-party STUN/ICE servers or spray-style port guessing, and verify inbound UDP reachability through an authenticated 3-party VQUIC Peer Test.

### 10.1 Passive Observed-Address NAT Classifier (`dataplane/internal/router/vquic_nat_observer.go`)

Every VQUIC server appends one `FrameObservedAddr` (`0x0b`: `0x0b || family(1B: 4 or 6) || ip(4B or 16B) || port(2B BE) || flags(1B: bit0=ObservedAddrFlagPeerTestHelper)`) onto the initial authenticated 1-RTT packet immediately after handshake completion when the client advertises `veil.AuthFlagVQUICNAT` (`1` frame per session, zero extra round trips, zero heap allocations on parse). Clients ingest `FrameObservedAddr` into independent IPv4 and IPv6 16-entry `vquicNATObserver` tables (`90s` sample TTL), keyed by distinct remote `/16` IPv4 prefix (`/32` IPv6; full `AddrPort` on loopback testbeds when `PeerAddressPolicyAny` is active):

| `VQUICNATMappingKind` | Condition | Behavior |
| :--- | :--- | :--- |
| `VQUICNATMappingUnknown` (`0`) | Fewer than `2` fresh distinct-prefix reporters, or `OutboundOnly == true` | Does not initiate Cone hole punching; accepts `SenderReachable` reverse-connect offers |
| `VQUICNATMappingEIM` (`1`) | Strict majority (`>= 2` prefixes and `> total/2`) agrees on one external `IP:Port` | Eligible for 1:1 coordinated hole punching via `DirectPunchOffer` / `DirectPunchAccept` |
| `VQUICNATMappingIncompatible` (`2`) | `>= 2` fresh distinct-prefix reporters with no strict majority (Symmetric EDM or multi-WAN) | Emits `0` pinholes and `0` punch offers; relies on Public-to-NAT reverse-connect or relayed tunnels |

`VQUICManager.AllowsPeerAddress` and `AllowsPeerAddrPort` enforce an unconditional SSRF floor (rejecting invalid/zoned, unspecified, `0.0.0.0/8`, multicast, link-local including `169.254.169.254`, broadcast, and non-matching loopback addresses, while wire parsers reject IPv4-mapped IPv6 `Is4In6()`) layered with the network's `PeerAddressPolicy` (`PeerAddressPolicyPublicOnly` by default on `IVNPNetwork()`) and self-socket / self-EIM reflection checks. `NotifyNetworkChange` resets the observer tables so WAN IP handovers re-classify cleanly.

### 10.2 Coordinated 1:1 Hole Punching & Reverse-Connect (`controlplane/internal/router/direct_punch.go`, `dataplane/internal/router/vquic_punch.go`)

When a `PathDirectFirst` destination (outside shared `MigrationDomain` attachments) finishes establishing a relayed stream, `StreamingTunnelSender` invokes `DirectPunchCoordinator.MaybeStartPunch` over reserved end-to-end Garlic Ratchet protocol `ProtocolDirectControl` (`240`, rejected by `DestinationSession.SubscribeBounded`, `DestinationSession.SendMessage`, SAM `STYLE=RAW`, and unbound `from == Hash{}` deliveries):

- **Wire Format (`version = 1`, `max 3584 B`)**: `version(1B) || msgType(1B: 1=Offer, 2=Accept) || flags(1B: bit0=SenderReachable) || family(1B: 4|6) || ip(4B|16B) || port(2B BE) || riLen(2B BE) || routerInfo(<= 3072 B)`.
- **Path Cases & Glare Precedence**:
  1. **Public-to-NAT Reverse-Connect (`SenderReachable = 1`)**: A publicly reachable router sends `Offer(SenderReachable)` with its verified `RouterInfo` over a relayed tunnel (`SendRelayed`). The firewalled peer verifies the `RouterInfo` signature, `netId`, and `Lease[0].Gateway` hash binding, establishes a fresh outbound VQUIC (or VTLS) session (`25s` freshness window), and both sides promote active streams via `StreamingTunnelSender.PromoteDirectRoute` -> `PreparedRouteSender.InstallConfirmedRoute` -> `TunnelNetwork.NotifyPathMigrated`.
  2. **Cone-to-Cone 1:1 Hole Punching**: An `EIM` Initiator sends `Offer(!SenderReachable)` with its observed external endpoint. An `EIM` Responder (capped at `8` concurrent responder slots, `2` per peer router, `24/min` global rate limit, and `2m` per-pair cooldown) sends at most `2` randomized RFC 9000 1-RTT Short Header pinholes (`43..148 B`, `0x40 | (r & 0x3f)`) at `t = 0` and `+550ms` jittered by a 1st-order truncated Normal (`[75%, 125%]`, cancelled immediately when `ClientInitial` arrives) and replies with `Accept` carrying its external endpoint and signed `RouterInfo` over a relayed tunnel (`SendRelayed`). The Initiator runs `VQUICManager.DialPunched` (`3` flights with base retry intervals `[350ms, 550ms]` each jittered by `[75%, 125%]` truncated Normal, `2.5s` timeout, `8` concurrent punch cap). Simultaneous glare resolves deterministically: Reachable wins over Firewalled (Precedence 1), and lower router hash stays Initiator when both are firewalled and committed to an Offer (Precedence 2).
- **NAT Keepalive, 2nd-Order Centered Jitter & Authenticated Session Replacement**: Punched sessions and inbound sessions from unpublished peers use a `20s` NAT keepalive base (`vquicNATKeepaliveInterval`), preserving typical `30s` residential NAT conntrack mappings and `25s` freshness windows across idle periods. Keepalives use 2nd-order centered Normal jitter (`keepaliveJitterState` in `jitter.go`: an Ornstein-Uhlenbeck session center drifting in `[0.68*B, 1.02*B]` paired with rejection-sampled truncated Normal intervals in `[0.50*B, 1.20*B]`, `10s..24s` for `B = 20s`), suppress pings while session activity is within `minIdle = 0.50*B`, and append RFC 9000 `FramePadding` (`0x00`) drawn from a centered discrete Normal (`0..112 B`) on VQUIC (and `0..112 B` padded `FrameKeepalive` on VTLS). Handshake retransmit timers (`400ms` base) also apply 1st-order truncated Normal jitter (`[75%, 125%]`). Unauthenticated offers never tear down existing transport sessions; `VQUICManager.installSession` replaces stale or mismatched-endpoint sessions only after a new X25519/ML-KEM-768 and Ed25519 handshake completes.

### 10.3 Authenticated 3-Party VQUIC Peer Test (`dataplane/internal/router/vquic_peertest.go`)

AutoNAT and inbound-capable VQUIC nodes verify unsolicited UDP reachability using an authenticated 3-party Alice/Bob/Charlie exchange carried over `FramePeerTest` (`0x0c`: `[type:1B=0x0c][subType:1B][length:2B BE (<= 128)][body]`, parsed zero-copy in `ParseFramesInto`, marked both `ackEliciting` and `immediateACK`, with plaintext buffers wiped immediately via `clear(plain)` after extraction):

- **Subtypes**:
  1. `PeerTestMsgRequest (1)` (Alice -> Bob, 1-RTT): `[probeCID:8B][probeKey:32B][reqPort:2B BE]` (`42 B`; `reqPort == 0` tests Bob's observed source port, non-zero tests a published/forwarded port such as `443`).
  2. `PeerTestMsgRelay (2)` (Bob -> Charlie, 1-RTT): `[probeCID:8B][probeKey:32B][family:1B][aliceIP:4B|16B][alicePort:2B BE]` (`47 B` IPv4 or `59 B` IPv6). Bob populates `aliceIP` strictly from the authenticated `aliceSess.remote.Addr()` and selects a NetDB-known connected `ObservedAddrFlagPeerTestHelper` Charlie in the same IP family and a distinct `/16` (IPv4) or `/32` (IPv6) from both Alice and Bob (preferring published non-floodfill transit relays ahead of floodfills to avoid existing bootstrap NAT pinholes).
  3. `PeerTestMsgAck (3)` (Bob -> Alice, 1-RTT): `[probeCID:8B][accepted:1B][charlieHash:32B (when accepted == 1)]` (`9 B` or `41 B`). When `accepted == 1`, Bob also enqueues Charlie's signed `RouterInfo` via `FrameRouterInfo (0x0a)` on the same session so newly bootstrapped Alices can verify Charlie's Ed25519 signature without prior NetDB discovery. `packVQUICFrameQueue` enforces at most one `FramePeerTest` per 1-RTT packet (`singleton: true`).
  4. `PeerTestMsgProbe (4)` (Charlie -> Alice, out-of-session QUIC 1-RTT Short Header): `[charlieSig:64B]` padded with `FramePadding` to `80..128 B` plaintext (`107..155 B` UDP). Charlie enforces same-family IP matching (and rejects IPv6 relays when `ipv6Available` is false), signs `"ivnp-vquic-peertest-v1" || networkID(1B) || probeCID(8B) || bobHash(32B) || charlieHash(32B) || family(1B) || targetIP || targetPort(2B BE)` with Ed25519 (`SignControl` via `LocalRouterInfo.Sign`), derives a pinned ChaCha20 probe cipher via `HKDF-SHA256(probeKey, probeCID, "ivnp-vquic-peertest-probe-v1", 32)`, and transmits from an ephemeral UDP source port opened through `TransportBindings.ListenUDP` so existing Port-Restricted Cone NAT pinholes to Charlie's main listening port cannot cause false positives.
- **Anti-Spoofing, Concurrency, Quorum & Rollout Safety**:
  - Alice registers `probeCID` via collision-checked `sharedUDPSocket.RegisterVQUICCID` (`vquicCIDRegistrar`, up to `4` retries) and matches `pendingProbes[dcid]` (`5s` TTL, max `12` pending) under an independent per-probe `probe.mu` before remote-address lookups, never forwarding failed probe packets to `UDPFallbackProxy`. Probes arriving before Bob's 1-RTT `Ack` (or before Charlie's `FrameRouterInfo`) are held after AEAD decryption and verified once both arrive; if Charlie's `RouterInfo` never arrives, the probe expires as inconclusive (`rejectedBobs`) rather than `failedBobs`.
  - Alice verifies Charlie's Ed25519 signature against Charlie's NetDB `RouterInfo`, checks that Charlie's UDP source prefix is distinct from Bob's `/16` (`/32` IPv6), verifies under `PeerAddressPolicyPublicOnly` that `charlieRI` advertises `remote.Addr()`, rejects probes arriving from the exact `(IP, port)` tuple of any active VQUIC session on Alice, and under `PeerAddressPolicyPublicOnly` treats probes from an already-contacted session IP as inconclusive unless testing a distinct published port.
  - Declaring `PeerTestFirewalled` requires `>= 2` distinct `/16` (`/32` IPv6) Bobs to return `accepted = 1` and time out without an authenticated probe; completing either `PeerTestOK` or 2-Bob `PeerTestFirewalled` drains and wipes all remaining pending probes.
  - Bob and Charlie each maintain 64-entry, `15s` `(peerHash, probeCID)` deduplication rings and evaluate narrowest-to-broadest sliding 1-minute rate limits without mutating global buckets on per-peer rejection (Bob: `4/min` per Alice, `16/min` global; Charlie: `8/min` per Bob, `4/min` per target `/24` IPv4 or `/48` IPv6, `16/min` global) plus bounded priority-queue headroom, SSRF/address-policy enforcement, and `DisablePeerTestHelper` gating for non-transit or outbound-only nodes.
  - **30-Second Mixed Rollout Fallback**: If armed for `>= 30s` with `>= 2` completed outbound VQUIC sessions, zero pending probes, zero `failedBobs`, and either zero observed helpers or zero untried connected helpers remaining after `accepted = 0` rejections, `VQUICManager` invokes `OnPeerTestUnavailable`, atomically promoting `ReachabilityUnknown` to `ReachabilityReachable` (only when a published VQUIC address / active AutoNAT VQUIC mapping exists) without busy-spinning `tickMaintenance` or stalling on legacy `v0.12` or early `v0.13` meshes.
- **Observability Counters (`observability/internal/registry`)**: `ivnp_vquic_observed_addr_recorded_total`, `ivnp_vquic_nat_mapping_kind`, `ivnp_vquic_direct_punch_attempts_total`, `ivnp_vquic_direct_punch_success_total`, `ivnp_vquic_direct_punch_failures_total`, `ivnp_vquic_direct_punch_duration_samples_total`, `ivnp_vquic_direct_punch_duration_micros_ewma`, `ivnp_vquic_peertest_ok_total`, `ivnp_vquic_peertest_firewalled_total`, and `ivnp_vquic_peertest_rejected_total`.
