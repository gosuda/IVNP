# VTLS & VQUIC Protocol Specification

**VTLS** (TCP) and **VQUIC** (UDP) are IVNP's non-ratcheting, XTLS's REALITY-inspired point-to-point transports for dedicated IVNP networks (`netId != 2`). Both protocols camouflage handshakes and steady-state traffic as standard TLS 1.3 (RFC 8446) or QUIC v1 (RFC 9000 / RFC 9001), forward unauthenticated active probes transparently to a genuine external HTTPS or HTTP/3 target server, and carry IVNP frames directly inside single-layer AEAD without TLS-over-TLS nesting or Vision record pacers.

---

## 1. Scope, Official Network ID (`105`) & Public Isolation Invariants

VTLS and VQUIC operate exclusively on dedicated IVNP networks (`netId != 2`). The official IVNP dedicated overlay network uses `netId = 105` (`NetworkIDIVNP`, ASCII `'i'`, canonical context handle `NetworkNameIVNP = "ivnp_net"`), with `netId = 106` (`NetworkIDIVNPTestnet`) reserved for testing.

The official dual-homed preset (`IVNPRouterConfig` paired with `DefaultDestinationConfig`) runs `ivnp_net` (`105`) and public `i2p` (`2`) inside one `Router` over one shared TCP port and one shared UDP port (`SharedPorts = true`). Both contexts share one cryptographic destination identity (`.b32.i2p`) while keeping NetDB tables, tunnel pools, and `RouterInfo` records completely isolated.

The following isolation invariants are enforced at configuration validation, `RouterInfo` publication, transport dialing, socket multiplexing, and `ivnp-reseed` packaging:

1. **Public I2P Default Exclusion (`netId == 2` / `NetworkProfilePublic`)**: By default, enabling VTLS or VQUIC on `NetworkProfilePublic` or `netId == 2` is rejected during configuration validation (`ErrInvalidOperating` / `ErrInvalidConfig`), so standard public `RouterInfo` records never publish `VTLS` or `VQUIC` `RouterAddress` entries or non-standard IVNP options. Operators can explicitly override this policy in either direction via `WithAllowVeil()` / `WithDisallowVeil()` (`[network] allow_veil = true|false`).
2. **Heterogeneous Protocol-Set Interoperability**: Dedicated-network routers may enable any non-empty subset of `{VQUIC, VTLS, SSU2, NTCP2}`. `TransportMux` negotiates the highest-priority transport shared between the local router and the peer's verified `RouterInfo`, falling back across all other mutually supported transports so routers with evolving protocol sets remain mutually reachable.
3. **Zero Third-Party Protocol Dependencies**: Both transports are implemented using only Go standard library cryptography (`crypto/aes`, `crypto/cipher`, `crypto/ecdh`, `crypto/ed25519`, `crypto/hkdf`, `crypto/mlkem`, `crypto/sha256`, `crypto/x509`) plus existing `golang.org/x/crypto/chacha20poly1305` and IVNP's zero-allocation `internal/wire` cursors. Neither `utls` nor `quic-go` is imported.
4. **No TLS-in-TLS / No Pacer**: Because VTLS and VQUIC carry IVNP frames directly inside the single outer TLS 1.3 `ApplicationData` or QUIC 1-RTT AEAD channel, there is no nested inner TLS handshake and no XTLS Vision pacer.

---

## 2. `RouterAddress` Wire Encoding (Dedicated Networks Only)

Dedicated-network `RouterInfo` records advertise VTLS and VQUIC contacts using standard I2P `RouterAddress` structures with canonical option keys sorted lexicographically:

| Field / Option | VTLS (`TransportStyle = "VTLS"`) | VQUIC (`TransportStyle = "VQUIC"`) | Notes |
| :--- | :--- | :--- | :--- |
| `caps` | `"4"`, `"6"`, or `"46"` when unpublished; omitted when `host`/`port` set | `"4"`, `"6"`, or `"46"` when unpublished; omitted when `host`/`port` set | Matches IVNP unpublished address-family rules |
| `dv` | Decimal SNI catalog version (current `"1"`) | Decimal SNI catalog version (current `"1"`) | Append-only DB version for forward-compatible bitset intersection |
| `host` | IP literal (omitted when unpublished) | IP literal (omitted when unpublished) | Never a hostname; subject to `dialAddressPolicy` |
| `pk` | 44-char I2P-Base64 of 32-byte X25519 static public key | 44-char I2P-Base64 of 32-byte X25519 static public key | Used for ClientHello ECDH authentication and peer binding |
| `port` | TCP port (`1..65535`, omitted when unpublished) | UDP port (`1..65535`, omitted when unpublished) | Typically `443` or shared single port with NTCP2/SSU2 |
| `sb` | Little-endian lowercase hex `SNISlotBitset` (trailing zero bytes omitted) | Little-endian lowercase hex `SNISlotBitset` (trailing zero bytes omitted) | Compact 2 to 16 byte encoding of pinned permanent `SlotID`s (`0..127`) |
| `sc` | Lowercase hex `SNIClassMask` (`"1"`..`"1ff"`) | Lowercase hex `SNIClassMask` (`"1"`..`"1ff"`) | Relay's accepted camouflage class bitmask |
| `sid` | Lowercase hex ShortID (`2..16` hex chars, 1 to 8 bytes) | Lowercase hex ShortID (`2..16` hex chars, 1 to 8 bytes) | Optional per-listener deployment identifier (`""` = all-zero 8B) |
| `sni` | Optional comma-separated custom SNI hostnames | Optional comma-separated custom SNI hostnames | Emitted only for operator-supplied custom hostnames; built-in catalog policies encode compactly via `dv`/`sc`/`sb` |
| `v` | `"1"` (comma-separated supported version list) | `"1"` (comma-separated supported version list) | Exact comma-delimited token `"1"` required |

Unpublished (`OutboundOnly` or unmapped NAT) dedicated-network routers publish `{caps, dv, pk, sb, sc, sid, v}` without `host`/`port` so remote peers can verify the initiator's identity and bind its static key on inbound connections.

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
- **Verification & Replay Defense**:
  - Server verifies AEAD authentication, `Ver == 1`, `NetID == localNetID`, `ShortID == expectedShortID` (constant time), and `|nowUnix - UnixTimestamp| <= 60s`.
  - Server records `SHA-256(e_pub || authToken)` in a bounded sliding-window replay ring (`4096` entries, `120s` TTL). Any duplicate token fails verification immediately and falls through to the active-probe fallback proxy.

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
        S->>C: ServerHello (echoes legacy_session_id, s_pub) + CCS + Encrypted(EE, Cert, CV, Finished)
        C->>S: CCS + Encrypted(Finished) + AppData(MutualAuth: Signed RouterInfo)
        S->>C: AppData(MutualAuthAck: Signed RouterInfo)
        C<-->S: Non-ratcheting TLS 1.3 ApplicationData records (I2NP frames + periodic KeyUpdate)
    end
```

1. **Chrome TLS 1.3 ClientHello & Carrier**: `veil.BuildClientHello` constructs a Chrome-aligned TLS 1.3 JA3/JA4 ClientHello with per-connection random RFC 8701 GREASE values (cipher suite, matching `supported_groups` and `key_share` GREASE group per RFC 8701 Section 3.1, version, and two distinct GREASE extension IDs), Chrome's 16-entry TCP cipher suite list (`0x1301`, `0x1302`, `0x1303`, followed by TLS 1.2 fallback suites for middlebox parity), full Chrome extensions (`extended_master_secret`, `renegotiation_info`, `ec_point_formats`, `session_ticket`, `status_request`, 9 Chrome `signature_algorithms`, `sct`, `compress_certificate` brotli, `application_settings` ALPS, `supported_versions`, `psk_key_exchange_modes`, `key_share`) with BoringSSL-style middle-extension permutation, and F5-avoidance `padding (0x0015)` to `517` bytes on TCP. VTLS places the 32-byte `authToken` in `ClientHello.legacy_session_id` (RFC 8446 middlebox compatibility mode); `ClientHello.random` holds 32 CSPRNG bytes.
2. **RFC 8446 Key Schedule & Cipher Selection**: Server generates an ephemeral X25519 key `s_pub`, computes `tlsShared = X25519(s_priv, e_pub)`, and runs the standard RFC 8446 `HKDF-Extract` / `HKDF-Expand-Label` (`"tls13 "`) transcript schedule. On `amd64` and `arm64`, servers prefer hardware-accelerated `TLS_AES_128_GCM_SHA256` (`0x1301`) when offered, falling back to `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
3. **Server Authentication Binding**: The server signs the RFC 8446 `CertificateVerify` transcript with an ephemeral Ed25519 key whose X.509 certificate carries an extension binding `HMAC-SHA256(authKey, "ivnp-vtls-server-bind-v1" || certPubKey)` (verifiable only by a client holding `server_pk` and `e_priv`) and pads the certificate chain to match the target profile's typical byte range. After ClientHello verification, authenticated connections unwrap any drained `SharedPortMux` `prefixedConn` wrapper so steady-state I/O reads and writes directly on the underlying TCP socket.
4. **Mutual RouterInfo Binding**: Inside the first encrypted `ApplicationData` frame in each direction, both peers exchange their signed I2P `RouterInfo` (`FrameRouterInfo = 0x02`). Each side verifies the signature, matching `netId`, and (when the peer publishes a VTLS address) matching `pk`.
5. **Continuous Byte-Stream Framing & `KeyUpdate`**:
   - Every wire record is a standard TLS 1.3 `ApplicationData` record (`0x17 0x03 0x03 || uint16(ciphertextLen) || AEAD(innerPlaintext || contentType)`), sealed and opened in place with zero per-record heap allocations.
   - Inner frames form a continuous byte stream using a 3-byte header: `frameType(1B) || payloadLen(2B, BE) || payload`, spanning continuously across `16,383`-byte TLS 1.3 inner record payloads without per-message record flushes:
     - `0x01`: `FrameI2NP` (9-byte transport I2NP header + payload, up to `65500` bytes).
     - `0x02`: `FrameRouterInfo` (signed I2P `RouterInfo` bytes).
     - `0x03`: `FrameKeepalive` (zero-length or padded keepalive frame).
     - `0x04`: `FrameClose` (graceful termination reason).
   - A pipelined coalescing `writeLoop` packs queued frames into full `16 KiB` TLS 1.3 records and flushes up to `4` records (`64 KiB`) per TCP `Write` syscall (flushing immediately when the queue empties to keep latency low). Inbound `ReadFrames` decrypts records in place in a `64 KiB` sliding buffer and delivers zero-copy frame views.
   - Periodic key rotation uses standard RFC 8446 `Handshake(KeyUpdate)` (`contentType = 0x16`, `msgType = 24`, `traffic_secret' = HKDF-Expand-Label(secret, "traffic upd", "", 32)`) after a per-epoch randomized `128..512 MiB` byte budget without DH ratcheting.

---

## 5. VQUIC Wire Specification (UDP, `dataplane/internal/transport/vquic`)

### 5.1 Why `ClientHello.random` Instead of `legacy_session_id`

RFC 9001 Section 8.4 mandates that `ClientHello.legacy_session_id` MUST be empty (`0` bytes) in QUIC. Placing 32 bytes in `legacy_session_id` violates RFC 9001 and is trivially detected by DPI and rejected by real QUIC servers. VQUIC complies strictly with RFC 9000 and RFC 9001:

| Field | Wire Value in VQUIC Initial | Rationale |
| :--- | :--- | :--- |
| Long Header Version | `0x00000001` (QUIC v1) | Standard RFC 9000 version |
| `DCID` | 8 random bytes | Standard Chrome/HTTP3 DCID length; bound as HKDF `salt` and AEAD `AAD` |
| `SCID` | 0 bytes (default Chrome profile) | Matches browser ClientHello profile |
| `Token` | `TokenLength = 0` | Mandatory on first-flight Initial before any `Retry` |
| `ClientHello.legacy_session_id` | `0` bytes | Strict RFC 9001 Section 8.4 compliance |
| **`ClientHello.random`** | **32-byte `authToken`** | Uniform random on every QUIC client; bound to `DCID` and `SNI` |
| `ClientHello.key_share` | Ephemeral X25519 public key (32B) | Serves both ECDH auth derivation and TLS 1.3 handshake |
| `quic_transport_parameters (0x39)` | Standard initial flow-control & idle parameters | Required by RFC 9001 Section 8.2 |
| `PADDING` frames | Trailing `0x00` bytes to `1200..1252` bytes | Strict RFC 9000 Section 14.1 compliance |

### 5.2 Initial Protection, UDP Active-Probe Fallback & 1-RTT Data Phase

1. **RFC 9001 Initial Protection**: Client encrypts the Initial packet using standard RFC 9001 `initialSaltV1 = 0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`, `HKDF-Extract(initialSaltV1, DCID)`, `AES-128-GCM` packet protection (`"quic key"`, `"quic iv"`), and `AES-128-ECB` Header Protection (`"quic hp"`).
2. **UDP Active-Probe Fallback**: Server removes Header Protection and opens the Initial packet using the public `DCID`. Any packet failing Initial decryption, ClientHello parsing, `authToken` AEAD verification, `DCID` binding, timestamp skew, or replay checks is forwarded verbatim over a bounded per-source connected UDP proxy socket (`defaultMaxFallbackProxies = 64`, `10s` idle TTL, gated by `FallbackLimiter` per Section 7) to the relay's pinned `FallbackAddr`. Replies from the real HTTP/3 server are relayed back to the prober within the 3x anti-amplification, `48`-packet, and `48 KiB` hard bounds.
3. **Handshake & 1-RTT Transition**:
   - The QUIC ClientHello omits TCP TLS 1.2 fallback suites (offering the RFC 9001 TLS 1.3 suites with GREASE) and omits TCP record padding so the Initial datagram remains compact.
   - For authenticated clients, the server selects hardware-accelerated `TLS_AES_128_GCM_SHA256` (`0x1301`) on `amd64`/`arm64` (falling back to `TLS_CHACHA20_POLY1305_SHA256`, `0x1303`) and replies with a coalesced RFC 9000 `Initial(ServerHello)` + `Handshake(EncryptedExtensions, Certificate, CertificateVerify, Finished)` datagram encrypted with RFC 9001 Handshake keys (`AES-128-GCM` + `AES-128-ECB` HP or `ChaCha20-Poly1305` + `ChaCha20` HP).
   - Client validates server binding, sends `Handshake(Finished)` coalesced with its first `1-RTT` packet carrying `FrameRouterInfo`, and server replies with `1-RTT` `FrameRouterInfo` + `ACK`.
4. **1-RTT Short Header Wire Format & 4-Stage Batched Pipeline**:
   ```
   1-RTT Short Header:
   ┌──────────────────────────────────────────┬──────────────────┬────────────────────┬─────────────────────────┐
   │ First Byte: 0x40 | Spin | KeyPhase | PNL │ DCID (8 bytes)   │ Protected PN(2/4B) │ AEAD(Frames) + 16B Tag  │
   └──────────────────────────────────────────┴──────────────────┴────────────────────┴─────────────────────────┘
   ```
   - `FixedBit` (`0x40`) is always `1`. Packet numbers use adaptive 2-byte or 4-byte encoding (`ChoosePNLen` from `nextPN - oldestUnacked`), masked via RFC 9001 Section 5.4.3 (`AES-128-ECB`) or Section 5.4.4 (`ChaCha20`) Header Protection sampled from ciphertext offset `+4`. Sealing and opening operate in place with zero per-packet heap allocations.
   - Inside encrypted 1-RTT payloads, multiple frames coalesce into one datagram up to MTU (`vquicTargetPayload = 1320` bytes): `FramePadding (0x00)`, `FramePing (0x01)`, RFC 9000 Section 19.3 range-encoded `FrameACK (0x02)` (`LargestAcked`, `AckDelay`, `AckRangeCount`, `FirstAckRange`, and up to 32 `(Gap, AckRange)` pairs), compact `FrameI2NPSingle (0x08)` (`0x08 || Len(varint) || Data`), `FrameI2NPFrag (0x09)` (`0x09 || MsgID(4B) || TotalLen(2B) || Offset(2B) || ChunkLen(2B) || Data`), `FrameRouterInfo (0x0a)`, and `FrameConnectionClose (0x1c)`.
   - `VQUICManager` executes a 4-stage zero-allocation pipeline: direct slab ingress (or `ReadBatch` / `recvmmsg`) -> DCID-sharded `authLoop` workers -> decoupled I2NP `dispatchLoop` workers -> batched `egressLoop` (`WriteBatchPrefix` / `sendmmsg`, up to 32 datagrams per syscall).
   - Reliability combines RFC 9000 range ACKs, delayed/piggybacked ACK generation (`8` packets or `1ms`), RTT/PTO estimation, 3-packet-gap fast retransmit, dynamic byte congestion window (`256 KiB` initial, `32 KiB` floor, `8 MiB` ceiling, `0.7` backoff), bounded caller backpressure (`pendingFrames` up to `4 MiB` / `1024` frames), and randomized `128..512 MiB` RFC 9001 Key Phase rotation (`KeyPhase` bit flip + `"quic ku"` secret update) without DH ratcheting.
   - **Connection Migration**: Because 1-RTT sessions are indexed by `DCID` and authenticated by AEAD, when an authenticated 1-RTT packet arrives from a new source `IP:port` (for example Wi-Fi to 5G handoff), the session updates its remote address directly after AEAD verification succeeds.

---

## 6. Versioned Class-Bitset SNI Catalog, Auto-Pinning & Picker (`dataplane/internal/transport/veil`)

`DefaultSNIDatabase()` embeds an append-only, vendor-neutral catalog (`SNIDBVersion = 1`, `MaxSNISlots = 128`, 49 permanent slots `0..48`). Existing `SlotID` assignments are immutable across versions; retired entries retain their slot with `FlagDeprecated` and `DeprecatedInVersion`. No single hosting provider receives special-case privilege or boolean exemptions; operators exclude providers neutrally via `SNIProviderMask` (`DeniedProviders`).

| Class (`SNIClassMask`) | Bit | Slots | Example Domains | Transports | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ClassUpdateApple` (`update-apple`) | `0x0001` | `0..5` | `swcdn.apple.com`, `oscdn.apple.com`, `mesu.apple.com`, `updates.cdn-apple.com`, `gdmf.apple.com`, `gs.apple.com` | `VTLS` | Apple Enterprise Do-Not-Inspect OS/software update CDNs (`FlagLikelyBypassMITM`) |
| `ClassUpdateMS` (`update-ms`) | `0x0002` | `6..10` | `officecdn.microsoft.com`, `packages.microsoft.com`, `download.visualstudio.microsoft.com`, `dl.delivery.mp.microsoft.com`, `res.cdn.office.net` | `VTLS` (all), `VQUIC` (`res.cdn.office.net`) | Microsoft 365 Optimize/Allow & Windows/VS update CDNs (`FlagLikelyBypassMITM`) |
| `ClassUpdateOSS` (`update-oss`) | `0x0004` | `11..15` | `www.kernel.org`, `cdn.kernel.org`, `deb.debian.org`, `archive.ubuntu.com`, `static.rust-lang.org` | `VTLS`, `VQUIC` (Fastly-hosted subset) | Open-source OS and kernel distribution |
| `ClassAppMedia` (`app-media`) | `0x0008` | `16..23` | `amp-api.music.apple.com`, `audio-ssl.itunes.apple.com`, `aod.itunes.apple.com`, `is1-ssl.mzstatic.com`, `play.googleapis.com`, `android.googleapis.com`, `update.googleapis.com`, `dl.google.com` | `VTLS` (all), `VQUIC` (Android sync subset) | Balanced multi-vendor media and app sync traffic |
| `ClassWebAssets` (`web-assets`) | `0x0010` | `24..29` | `cdnjs.cloudflare.com`, `unpkg.com`, `cdn.jsdelivr.net`, `fonts.gstatic.com`, `fonts.googleapis.com`, `ajax.googleapis.com` | `VTLS`, `VQUIC` | Universal static web fonts and JS/CSS CDNs |
| `ClassDevRegistry` (`dev-registry`) | `0x0020` | `30..34` | `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `index.crates.io`, `proxy.golang.org` | `VTLS`, `VQUIC` | Developer package and module registries |
| `ClassVendorBuckets` (`vendor-buckets`) | `0x0040` | `35..39` | `awscli.amazonaws.com`, `rust-lang-ci2.s3.amazonaws.com`, `releases.hashicorp.com`, `dl.k8s.io`, `cdn.dl.k8s.io` | `VTLS`, `VQUIC` (non-S3-legacy subset) | Exact-match vendor-owned read-only binary distribution buckets (`FlagVendorReadOnlyBucket`); wildcard `*.s3.amazonaws.com` is strictly excluded |
| `ClassStandardsNet` (`standards-net`) | `0x0080` | `40..43` | `www.ietf.org`, `www.w3.org`, `one.one.one.one`, `dns.quad9.net` | `VTLS`, `VQUIC` | Neutral standards and DoH infrastructure |
| `ClassPinnedEnterprise` (`pinned-enterprise`) | `0x0100` | `44..48` | `configuration.apple.com`, `setup.icloud.com`, `statics.teams.cdn.office.net`, `ocsp2.apple.com`, `crl.apple.com` | `VTLS` (all), `VQUIC` (`statics.teams.cdn.office.net`) | Certificate-pinned Do-Not-Inspect hosts; excluded from `ClassAllDefault` and used only on explicit opt-in or one-shot MITM bypass |

### 6.1 Deterministic Per-Relay Auto-Pinning (`AutoPinServerPolicy`)

Allowing a single relay IP to accept and proxy dozens of unrelated vendor SNIs lets an active prober fingerprint the server in two probes (serving both Apple and Cloudflare certificates from one IP). By default (`DisableAutoPin == false` when no explicit `SNIs`, `SNIClasses`, or `SNISlots` are configured), `VTLSManager` and `VQUICManager` derive a deterministic seed `SHA256("ivnp-veil-public-seed-v1" || staticPublicKey)` (using only the public key so zero private key bits correlate with the chosen class) and call `AutoPinServerPolicy`:

1. Selects one transport-compatible class from `ClassAllDefault` (`ClassPinnedEnterprise` is excluded by default).
2. Narrows that class to a single coherent cohort of `2..4` domains (`PinClassPolicy`) and encodes them into `SNIServerPolicy{DBVersion, Classes, Slots, FallbackAddr}`.
3. Pins `FallbackAddr` strictly to one host from that exact cohort. `SNIServerPolicy.ResolveFallbackAddr` refuses to dial arbitrary unapproved SNIs, eliminating open-relay SSRF and multi-vendor probe oracles.
4. Publishes the compact bitset (`dv`, `sc`, `sb`) in `RouterInfo`, keeping global overlay traffic spread across all 8 default classes while each individual relay behaves consistently like one coherent origin.

### 6.2 Client Selection, Forward-Compatible Bitsets & Opt-In One-Shot MITM Bypass (`SNIPicker`)

1. **Forward-Compatible Intersection**: `SNIPicker.Pick` intersects the remote relay's `PeerClasses` (`sc`) and `PeerSlots` (`sb`) against slots active in `min(localDBVersion, PeerDBVersion)` matching the transport (`FlagTCP` or `FlagQUIC`) and not excluded by `DeniedProviders`. Unknown higher slot bits from a newer `PeerDBVersion` are ignored cleanly during `ParseSNISlotBitset`.
2. **Session Affinity & Diurnal Weighting**: Each `(localSeed, peerHash, transport)` tuple maps to an active sticky assignment `(profile, cohort, expiresAt)` for a deterministic jittered window (`profile.SessionTTL`, `25m..60m`). Candidates are weighted in a zero-allocation stack array by `Weight` multiplied by a diurnal peak factor (`PeakStartHour..PeakEndHour`), skipping entries in `Cooldown` and preferring same-cohort rotation.
3. **Opt-In One-Shot MITM Bypass**: When a client enables `AllowMITMBypass = true` and a VTLS dial fails with `veil.ErrServerBind` (indicating certificate substitution by an SSL-inspecting middlebox), `VTLSManager` calls `picker.ReportMITMSuspected(peerHash, TransportVTLS)`. The next single dial attempt promotes `FlagLikelyBypassMITM` candidates within the peer's advertised bitset (`sc`/`sb`), then immediately consumes the one-shot hint.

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

1. **O(1) 16-Shard VQUIC CID Fast Path**: Outbound VQUIC Long Header packets (`0x80` set) snoop the local `SCID` into a 16-shard table (`sharedUDPMaxVQUICCIDs = 8192`, `15m` TTL). Inbound Short Header (`0x40` fixed bit) and Long Header packets carrying a known `DCID` route directly to the owning `VQUIC` route in $O(1)$ without cryptographic probing.
2. **VQUIC Initial Classification**: Unknown QUIC v1 Long Header Initial packets (`version == 0x00000001`, type `0x00`) are decrypted once via `vquic.ProbeClientInitial` and checked across registered `VQUIC` routes (`veil.OpenAuthToken`). Matching packets register their `DCID` and route to the owning `VQUIC` context.
3. **SSU2 Multi-`netId` Classification & Single-Route Bypass**: When only one `SSU2` route is bound on the shared UDP socket, non-VQUIC datagrams bypass redundant pre-unmasking and deliver straight to that route. When multiple `SSU2` routes share one port, a 256-entry single-goroutine remote-address hint table accelerates established flows before testing `SSU2Manager.MatchInboundPacket(packet, remote)` (checking `PeekDestinationID` established sessions first, then `PeekSessionRequest` handshakes and `PeekOutOfSession` probes).
4. **VQUIC Fallback**: Unmatched QUIC Initial datagrams route to the designated `VQUIC` fallback route for anti-amplification bounded HTTP/3 fallback proxying. All copied static private keys and IVs inside route tables are explicitly wiped on route deregistration and `Close()`.

---

## 9. Multi-Network Dedicated Reseed (`cmd/ivnp-reseed`)

`ivnp-reseed` serves dedicated IVNP network SU3 archives (including official `netId = 105`) alongside the primary public I2P (`netId = 2`) archive while enforcing strict isolation:

- **Partitioned Stores & Archives**: Each dedicated network (`-dedicated-netids 105`, `-dedicated-seed-dir`) maintains an independent `PeerStore` and signed `ReseedPackage` (`i2pseeds-net105.su3`), served via `/i2pseeds.su3?netid=105` and `/net/105/i2pseeds.su3` with `Cache-Control: private`.
- **Zero Public Leakage**:
  - Public `netId == 2` stores and archives reject any `RouterInfo` whose `netId != 2` or that publishes non-public `VTLS`/`VQUIC` addresses.
  - Public dashboard (`/`, `/stats`, `/health`) reports strictly the primary public `netId == 2` store and never exposes dedicated network IDs, peer lists, IPs, or SNI bitsets.
  - Dedicated `netId != 2` stores admit verified `RouterInfo` records carrying dialable `VTLS`, `VQUIC`, `NTCP2`, or `SSU2` addresses matching that exact `netId`.
