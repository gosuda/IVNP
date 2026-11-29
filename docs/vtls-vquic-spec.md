# VTLS & VQUIC Protocol Specification

**VTLS** (TCP) and **VQUIC** (UDP) are IVNP's non-ratcheting, XTLS's REALITY-inspired point-to-point transports for dedicated IVNP networks (`netId != 2`). Both protocols camouflage handshakes and steady-state traffic as standard TLS 1.3 (RFC 8446) or QUIC v1 (RFC 9000 / RFC 9001), forward unauthenticated active probes transparently to a genuine external HTTPS or HTTP/3 target server, and carry IVNP frames directly inside single-layer AEAD without TLS-over-TLS nesting or Vision record pacers.

---

## 1. Scope & Public Network Isolation Invariants

VTLS and VQUIC operate exclusively on dedicated IVNP networks (`netId != 2`). The following isolation invariants are enforced at configuration validation, `RouterInfo` publication, transport dialing, and `ivnp-reseed` packaging:

1. **Public I2P Exclusion (`netId == 2`)**: Enabling VTLS or VQUIC on `NetworkProfilePublic` or `netId == 2` is rejected during configuration validation (`ErrInvalidOperating`). Public `RouterInfo` records never publish `VTLS` or `VQUIC` `RouterAddress` entries or non-standard IVNP capabilities, preserving public I2P anonymity sets and `SessionConfirmed` MTU budgets.
2. **Heterogeneous Protocol-Set Interoperability**: Dedicated-network routers may enable any non-empty subset of `{VQUIC, VTLS, SSU2, NTCP2}`. `TransportMux` negotiates the highest-priority transport shared between the local router and the peer's verified `RouterInfo`, falling back across all other mutually supported transports so routers with evolving protocol sets remain mutually reachable.
3. **Zero Third-Party Protocol Dependencies**: Both transports are implemented using only Go standard library cryptography (`crypto/aes`, `crypto/cipher`, `crypto/ecdh`, `crypto/ed25519`, `crypto/hkdf`, `crypto/mlkem`, `crypto/sha256`, `crypto/x509`) plus existing `golang.org/x/crypto/chacha20poly1305` and IVNP's zero-allocation `internal/wire` cursors. Neither `utls` nor `quic-go` is imported.
4. **No TLS-in-TLS / No Pacer**: Because VTLS and VQUIC carry IVNP frames directly inside the single outer TLS 1.3 `ApplicationData` or QUIC 1-RTT AEAD channel, there is no nested inner TLS handshake and no XTLS Vision pacer.

---

## 2. `RouterAddress` Wire Encoding (Dedicated Networks Only)

Dedicated-network `RouterInfo` records advertise VTLS and VQUIC contacts using standard I2P `RouterAddress` structures with canonical option keys sorted lexicographically:

| Field / Option | VTLS (`TransportStyle = "VTLS"`) | VQUIC (`TransportStyle = "VQUIC"`) | Notes |
| :--- | :--- | :--- | :--- |
| `host` | IP literal (omitted when unpublished) | IP literal (omitted when unpublished) | Never a hostname; subject to `dialAddressPolicy` |
| `port` | TCP port (`1..65535`, omitted when unpublished) | UDP port (`1..65535`, omitted when unpublished) | Typically `443` on public dedicated relays |
| `caps` | `"4"`, `"6"`, or `"46"` when unpublished; omitted when `host`/`port` set | `"4"`, `"6"`, or `"46"` when unpublished; omitted when `host`/`port` set | Matches IVNP unpublished address-family rules |
| `pk` | 44-char I2P-Base64 of 32-byte X25519 static public key | 44-char I2P-Base64 of 32-byte X25519 static public key | Used for ClientHello ECDH authentication and peer binding |
| `sid` | Lowercase hex ShortID (`2..16` hex chars, 1 to 8 bytes) | Lowercase hex ShortID (`2..16` hex chars, 1 to 8 bytes) | Optional per-listener deployment identifier (`""` = all-zero 8B) |
| `sni` | Optional comma-separated allowed SNI hostnames | Optional comma-separated allowed SNI hostnames | Empty permits any domain from the client's `SNIPicker` matching the transport |
| `v` | `"1"` (comma-separated supported version list) | `"1"` (comma-separated supported version list) | Exact comma-delimited token `"1"` required |

Unpublished (`OutboundOnly` or unmapped NAT) dedicated-network routers publish `{caps, pk, sid, v}` without `host`/`port` so remote peers can verify the initiator's identity and bind its static key on inbound connections.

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

1. **ClientHello Carrier**: VTLS places the 32-byte `authToken` in `ClientHello.legacy_session_id` (RFC 8446 middlebox compatibility mode, standard 32 bytes on TCP TLS 1.3). `ClientHello.random` holds 32 CSPRNG bytes.
2. **RFC 8446 Key Schedule**: Server generates an ephemeral X25519 key `s_pub`, computes `tlsShared = X25519(s_priv, e_pub)`, and runs the standard RFC 8446 `HKDF-Extract` / `HKDF-Expand-Label` (`"tls13 "`) transcript schedule with `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) or `TLS_AES_128_GCM_SHA256` (`0x1301`) to derive handshake and application traffic keys.
3. **Server Authentication Binding**: The server signs the RFC 8446 `CertificateVerify` transcript with an ephemeral Ed25519 key whose X.509 certificate carries an extension binding `HMAC-SHA256(authKey, "ivnp-vtls-server-bind-v1" || certPubKey)` (verifiable only by a client holding `server_pk` and `e_priv`) and pads the certificate chain to match the target profile's typical byte range.
4. **Mutual RouterInfo Binding**: Inside the first encrypted `ApplicationData` frame in each direction, both peers exchange their signed I2P `RouterInfo` (`FrameTypeRouterInfo = 0x02`). Each side verifies the signature, matching `netId`, and (when the peer publishes a VTLS address) matching `pk`.
5. **Non-Ratcheting Data Phase & `KeyUpdate`**:
   - Every wire record is a standard TLS 1.3 `ApplicationData` record (`0x17 0x03 0x03 || uint16(ciphertextLen) || AEAD(innerPlaintext || contentType || zeroPad)`).
   - Inner frames use a compact 4-byte header: `frameType(1B) || flags(1B) || payloadLen(2B, BE) || payload`:
     - `0x01`: `FrameI2NP` (9-byte transport I2NP header + payload, supporting up to `65500` bytes across TLS 1.3 16 KiB records via continuation flag `0x01`).
     - `0x02`: `FrameRouterInfo` (signed I2P `RouterInfo` bytes).
     - `0x03`: `FrameKeepalive` (zero-length or padded keepalive frame).
     - `0x04`: `FrameClose` (graceful termination reason).
   - Periodic key rotation uses standard RFC 8446 `Handshake(KeyUpdate)` (`contentType = 0x16`, `msgType = 24`, `traffic_secret' = HKDF-Expand-Label(secret, "traffic upd", "", 32)`) without DH ratcheting.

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
2. **UDP Active-Probe Fallback**: Server removes Header Protection and opens the Initial packet using the public `DCID`. Any packet failing Initial decryption, ClientHello parsing, `authToken` AEAD verification, `DCID` binding, timestamp skew, or replay checks is forwarded verbatim over a bounded per-source connected UDP proxy socket (`maxFallbackProxies = 64`, `10s` idle TTL) to `dest:443`. Replies from the real HTTP/3 server are relayed straight back to the prober.
3. **Handshake & 1-RTT Transition**:
   - For authenticated clients, the server replies with a coalesced RFC 9000 `Initial(ServerHello)` + `Handshake(EncryptedExtensions, Certificate, CertificateVerify, Finished)` datagram encrypted with RFC 9001 Handshake keys (`ChaCha20-Poly1305` + `ChaCha20` Header Protection per RFC 9001 Section 5.4.4).
   - Client validates server binding, sends `Handshake(Finished)` coalesced with its first `1-RTT` packet carrying `FrameRouterInfo`, and server replies with `1-RTT` `FrameRouterInfo` + `ACK`.
4. **1-RTT Short Header Wire Format**:
   ```
   1-RTT Short Header:
   ┌──────────────────────────────────────────┬──────────────────┬──────────────────┬─────────────────────────┐
   │ First Byte: 0x40 | Spin | KeyPhase | PN  │ DCID (8 bytes)   │ Protected PN(2B) │ AEAD(Frames) + 16B Tag  │
   └──────────────────────────────────────────┴──────────────────┴──────────────────┴─────────────────────────┘
   ```
   - `FixedBit` (`0x40`) is always `1`. Packet numbers are 2-byte big-endian masked via RFC 9001 Section 5.4.4 `ChaCha20` Header Protection sampled from ciphertext offset `+4`.
   - Inside encrypted 1-RTT payloads, compact frames carry `FramePadding (0x00)`, `FramePing (0x01)`, `FrameACK (0x02)` (largest acked + selective range bitmask), `FrameI2NP (0x08)` (single-packet or fragmented I2NP messages with message ID, offset, total length), `FrameRouterInfo (0x09)`, and `FrameConnectionClose (0x1c)`.
   - Reliability uses RFC 6298 Jacobson/Karels RTO estimation, selective ACK loss detection, paced retransmissions, and RFC 9001 Key Phase toggle (`KeyPhase` bit flip + `"quic ku"` secret update) without DH ratcheting.
   - **Connection Migration**: Because 1-RTT sessions are indexed by `DCID` and authenticated by AEAD, when an authenticated 1-RTT packet arrives from a new source `IP:port` (for example Wi-Fi to 5G handoff), the session updates its remote address directly after AEAD verification succeeds.

---

## 6. Session-Affinity, Timing-Aware SNI Picker (`dataplane/internal/transport/veil`)

`DefaultSNIDatabase()` embeds a curated Go database of privacy-clean, high-volume infrastructure domains grouped into coherent cohorts:

| Category | Example Domains | Transports | Behavioral Timing |
| :--- | :--- | :--- | :--- |
| **Apple Ecosystem & Music CDN** | `swcdn.apple.com`, `mesu.apple.com`, `updates.cdn-apple.com`, `amp-api.music.apple.com`, `is1-ssl.mzstatic.com`, `audio-ssl.itunes.apple.com` | TCP (`VTLS`) | Music/media peaks daytime and evening; OS updates 24/7; reachable in Google-restricted regions |
| **Google Play & Android Sync** | `play.googleapis.com`, `android.googleapis.com`, `update.googleapis.com`, `dl.google.com` | TCP + QUIC (`VTLS`, `VQUIC`) | 24/7 steady background sync; omitted when `ExcludeGoogle = true` |
| **Web Static Assets & Fonts** | `fonts.gstatic.com`, `fonts.googleapis.com`, `cdnjs.cloudflare.com`, `ajax.googleapis.com` | TCP + QUIC (`VTLS`, `VQUIC`) | 24/7 universal web background traffic; `404` on `/` is authentic and low-overhead |
| **OS & Open-Source / Standards Infra** | `www.kernel.org`, `www.ietf.org`, `www.w3.org`, `one.one.one.one`, `deb.debian.org`, `packages.microsoft.com`, `registry.npmjs.org` | `VTLS` (all) / `VQUIC` (H3-capable subset) | 24/7 neutral technical background traffic |

### Selection Rules (`PickSNI` / `SNIPicker`)
1. **Strict Capability & Policy Filtering**: `VQUIC` selects exclusively from entries with `SupportsQUIC == true`. If the remote `RouterAddress` specifies an explicit `sni` allowlist, selection intersects with that allowlist. `ExcludeGoogle` filters Google-hosted domains for restricted regions.
2. **Session Affinity**: Each `(localSeed, peerHash, transport)` tuple maps to an active sticky assignment `(profile, cohort, expiresAt)` for a deterministic jittered window (`profile.SessionTTL`, typically `20m..75m`) so reconnects to the same peer maintain a coherent SNI instead of randomly hopping on every dial.
3. **Timing-Aware Diurnal Weighting & Cooldowns**: Candidate selection weights each profile by its base weight multiplied by a diurnal time-of-day factor (`PeakStartHour..PeakEndHour` in local or UTC time), skips recently expired or failed domains still inside their `Cooldown` window, and prefers companion domains within the same cohort during soft rotation before switching cohorts.

---

## 7. Multi-Network Dedicated Reseed (`cmd/ivnp-reseed`)

`ivnp-reseed` serves dedicated IVNP network SU3 archives alongside the primary public I2P (`netId=2`) archive while enforcing strict isolation:

- **Partitioned Stores & Archives**: Each dedicated network (`-dedicated-netids`, `-dedicated-seed-dir`) maintains an independent `PeerStore` and signed `ReseedPackage` (`i2pseeds-net<id>.su3`), served via `/i2pseeds.su3?netid=<id>` and `/net/<id>/i2pseeds.su3`.
- **Zero Public Leakage**:
  - Public `netId == 2` stores and archives reject any `RouterInfo` whose `netId != 2` or that publishes non-public `VTLS`/`VQUIC` addresses.
  - Public dashboard (`/`, `/stats`, `/health`) reports strictly the primary public `netId == 2` store and never exposes dedicated network IDs, peer lists, IPs, or SNI configurations.
  - Dedicated `netId != 2` stores admit verified `RouterInfo` records carrying dialable `VTLS`, `VQUIC`, `NTCP2`, or `SSU2` addresses matching that exact `netId`.
