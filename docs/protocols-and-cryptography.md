# Protocols, Wire Formats, and Cryptography

Layer L1 (`cryptography`) provides stateless primitives and explicit secret wiping (`cryptography.Sensitive`). Layer L2 (`foundation`) parses I2P identities, certificates, NetDB records, and I2NP headers over caller-owned slices via `internal/wire.Cursor` with zero heap allocations.

## Cryptographic primitives (`cryptography`)

### Curve25519 and Elligator2

NTCP2, SSU2, and `ECIES-X25519-AEAD-Ratchet` encode ephemeral X25519 public keys with Elligator2. Without it, a passive observer can test whether the first 32 bytes of a handshake decode to a point on Curve25519 and distinguish I2P traffic from random bytes.

`cryptography/field25519.go` implements constant-time arithmetic modulo `2^255 - 19` with five unsaturated 51-bit limbs using `math/bits.Mul64`, folding carries via `2^255 == 19 (mod p)`. Inversion (255 squarings) and `pow22523` (250 squarings) use standard Curve25519 addition chains with 11 multiplications, and scalar multiplication runs on stack-allocated RFC 7748 Montgomery ladders.

`cryptography/elligator.go` implements Elligator2 for `y^2 = x^3 + 486662*x^2 + x`:

- `EncodeElligator2(dst, public, random)` tests whether `-2*x*(x + A)` is a quadratic residue before pulling any bytes from `random`. Roughly half of X25519 keys aren't representable and return `(false, nil)` right away. For eligible keys, it reads 1 random byte. Bit 0 picks in constant time between the two representatives `r0` and `r1 = (2*r0)^(-1)` in `[0, (p-1)/2]`. Because bits 254 and 255 of a canonical representative are always zero, the top two bits of the final byte are masked with random bits so the 32-byte wire encoding is uniform.
- `DecodeElligator2(dst, encoded)` clears those two padding bits, verifies `r <= (p-1)/2`, computes `d = 1 + 2*r^2`, `v = -A * d^(-1) mod p`, and `t = v^3 + A*v^2 + v`, and picks `x = v` when `t` is a nonzero square or `x = -v - A mod p` otherwise.

### X25519, ChaCha20, and ML-KEM

Go's stdlib `*ecdh.PrivateKey` allocates heap copies that callers can't wipe. `cryptography.X25519PrivateKey` instead holds a raw `[32]byte` scalar and precomputed `[32]byte` public key by value. `InitX25519PrivateKey` runs in caller-owned stack storage with zero allocations, `PublicKey` is a fixed copy, and `ECDH` rejects all-zero outputs from small-order peer points in constant time (`ErrLowOrderPoint`). Inputs with bit 255 set or coordinates in `[p, 2^255)` are reduced per RFC 7748. Calling `ReleaseSensitive()` zeroes both arrays and makes later calls return `ErrSensitiveReleased`.

`cryptography/chacha.go` provides stateful `ChaCha20Poly1305` (RFC 8439: 32-byte key, 12-byte nonce, 16-byte tag, writing into `dst[:0]` without allocating when capacity fits) plus stack-bound stateless helpers (`SealChaCha20Poly1305To`, `OpenChaCha20Poly1305To`) that derive the Poly1305 one-time key at counter 0, encrypt at counter 1, verify tags in constant time, and wipe stack state before returning. `XORChaCha20Stream` and `NewChaCha20Stream` run raw ChaCha20 starting at block counter 1 for `ShortTunnelBuild` slot layering, `EncryptedLeaseSet`, and SSU2 header masking.

Post-quantum hybrid LeaseSet2 encryption types (Proposal 169) wrap stdlib FIPS-203 `crypto/mlkem` in `cryptography/mlkem.go`:

| `CryptoKeyType` | Constant | Encaps key | Ciphertext | Noise protocol |
| --- | --- | --- | --- | --- |
| 6 | `MLKEM768X25519` | 1184 B | 1088 B | `Noise_IKhfselg2_25519+MLKEM768_ChaChaPoly_SHA256` |
| 7 | `MLKEM1024X25519` | 1568 B | 1568 B | `Noise_IKhfselg2_25519+MLKEM1024_ChaChaPoly_SHA256` |

`MLKEMPublicKey` caches the parsed encapsulation key to skip repeated modulus checks and NTT unpacking. `MLKEMPrivateKey` retains the 64-byte seed and cached decapsulation key until `ReleaseSensitive()` wipes both; `Decapsulate` clears intermediate shared secrets before returning.

### Legacy ElGamal-2048 and GOST

`cryptography/elgamal.go` implements legacy I2P 2048-bit MODP Group 14 ElGamal (`g = 2`). A 222-byte plaintext is framed as `0xFF || SHA256(plaintext)[32] || plaintext[222]` into a 514-byte ciphertext (`0x00 || a[256] || 0x00 || b[256]`). Both encrypt and decrypt check prime-order-`q` subgroup membership (`2 <= y, a <= p-2`, `Jacobi(y, p) == 1`, constant-time `a^q == 1 mod p` for `q = (p-1)/2`) and wipe buffers on exit.

`cryptography/streebog.go` and `cryptography/curve.go` implement GOST R 34.11-2012 (256/512-bit) and GOST R 34.10-2012 verification as standalone L1 primitives, but `foundation` deliberately refuses to call them. I2P reserves types 9 and 10, Java I2P doesn't verify them, and one `big.Int` verification takes milliseconds of CPU. `VerifySignature` rejects both types immediately with `ErrUnsupportedSignature` before doing any curve arithmetic.

## Identities, certificates, and signatures (`foundation`)

### Signing and encryption key types

| Code | Constant | Pubkey | Sig | Algorithm |
| --- | --- | --- | --- | --- |
| 0 | `SigningDSASHA1` | 128 B | 40 B | 1024-bit DSA / SHA-1 |
| 1 | `SigningECDSASHA256P256` | 64 B | 64 B | ECDSA P-256 / SHA-256 |
| 2 | `SigningECDSASHA384P384` | 96 B | 96 B | ECDSA P-384 / SHA-384 |
| 3 | `SigningECDSASHA512P521` | 132 B | 132 B | ECDSA P-521 / SHA-512 |
| 4 | `SigningRSASHA256_2048` | 256 B | 256 B | RSA-2048 (`E=65537`) PKCS#1 v1.5 / SHA-256 |
| 5 | `SigningRSASHA384_3072` | 384 B | 384 B | RSA-3072 (`E=65537`) PKCS#1 v1.5 / SHA-384 |
| 6 | `SigningRSASHA512_4096` | 512 B | 512 B | RSA-4096 (`E=65537`) PKCS#1 v1.5 / SHA-512 |
| 7 | `SigningEdDSASHA512Ed25519` | 32 B | 64 B | Ed25519 (RFC 8032) |
| 8 | `SigningEdDSASHA512Ed25519ph` | 32 B | 64 B | Ed25519ph (pre-hashed SHA-512) |
| 9 | `SigningGOSTR3410_256` | 64 B | 64 B | GOST R 34.10-2012 256-bit (parsed, refused by `VerifySignature`) |
| 10 | `SigningGOSTR3410_512` | 128 B | 128 B | GOST R 34.10-2012 512-bit (parsed, refused by `VerifySignature`) |
| 11 | `SigningRedDSASHA512Ed25519` | 32 B | 64 B | RedDSA (`Red25519`) |

Encryption key types:

| Code | Constant | Identity bytes | LeaseSet2 bytes | Notes |
| --- | --- | --- | --- | --- |
| 0 | `CryptoElGamal` | 256 B | 256 B | ElGamal-2048 |
| 1 | `CryptoP256` | 64 B | 64 B | ECDH P-256 |
| 2 | `CryptoP384` | 96 B | 96 B | ECDH P-384 |
| 3 | `CryptoP521` | 132 B | 132 B | ECDH P-521 |
| 4 | `CryptoX25519` | 32 B | 32 B | X25519 |
| 5 | `CryptoMLKEM512X25519` | Rejected | 32 B | Parsed in remote `LeaseSet2` only; never published locally |
| 6 | `CryptoMLKEM768X25519` | Rejected | 32 B | Ephemeral ML-KEM key `e1` travels in `NewSession`; rejected in `KeysAndCert` |
| 7 | `CryptoMLKEM1024X25519` | Rejected | 32 B | Ephemeral ML-KEM key `e1` travels in `NewSession`; rejected in `KeysAndCert` |

### 384-byte `KeysAndCert` layout

An I2P `Identity` (`RouterIdentity` or `Destination`) starts with a fixed 384-byte block followed by a variable-length `Certificate` (`type[1] || length[2, BE] || payload`):

- Offset `0..255`: crypto public key left-aligned (`min(cryptoLen, 256)` bytes), followed by random padding.
- Offset `256..383`: signing public key right-aligned (`min(signingLen, 128)` bytes ending at byte 384), preceded by random padding.
- `CertificateKey` (type 5) payload: `sigType[2, BE] || cryptoType[2, BE] || sigExcess || cryptoExcess`, carrying overflow bytes when a signing key exceeds 128 bytes (P-521, RSA) or a crypto key exceeds 256 bytes.

A modern X25519 + Ed25519 identity has a 4-byte cert payload (`00 07 00 04`, or `00 0b 00 04` for Red25519), giving a 391-byte `Identity`. Its SHA-256 hash (`Identity.Hash()`) is the 32-byte router or destination hash.

### Red25519 and daily `EncryptedLeaseSet` blinding

`EncryptedLeaseSet` (Proposal 123, store type 5) blinds its signing key daily at UTC midnight so floodfills can't link the published DHT entry back to the underlying destination without knowing the public identity (and optional secret):

1. Build 36-byte `keydata = publicSigningKey[32] || uint16BE(signingType) || uint16BE(11)`.
2. Compute `salt = SHA256("I2PGenerateAlpha" || keydata)` and `ikm = ASCII(YYYYMMDD_UTC) || secret`.
3. Expand 64 bytes via `HKDF-SHA256(ikm, salt, info="i2pblinding1")` and reduce modulo the Ed25519 group order `l` to get scalar `alpha`.
4. Blind the public point `A' = A + [alpha]B` and private scalar `a' = (a + alpha) mod l`.
5. `Red25519Sign` draws 80 random bytes `rand80`, computes `r = SHA512(rand80 || A' || M) mod l`, `R = [r]B`, `k = SHA512(R || A' || M) mod l`, and `S = (r + k*a') mod l`.
6. Subcredential for symmetric layer encryption: `credential = SHA256("credential" || keydata)`, `subcredential = SHA256("subcredential" || credential || blindedPubKey[32])`.

## `Mapping` and NetDB records

Option tables in `RouterInfo`, `RouterAddress`, and `LeaseSet2` use the `Mapping` format:

```
size[2, BE] || (keyLen[1] || key || '=' || valLen[1] || val || ';')*
```

`Mapping.ValidateCanonical()` requires keys in strictly ascending raw UTF-8 byte order. Unsorted or duplicate keys fail with `ErrUnsortedMapping` before signature verification runs.

| Store type | Record | Signature input | Limits and key |
| --- | --- | --- | --- |
| 0 | `RouterInfo` | Raw `Unsigned` | Max 4096 B; key = `SHA256(RouterIdentity)` |
| 1 | `LeaseSet` (legacy) | Raw `Unsigned` | Up to 16 leases (44 B each); key = `SHA256(Destination)` |
| 3 | `LeaseSet2` | `0x03 \|\| Unsigned` | Up to 16 `Lease2` (40 B each) + multi-key list; key = `SHA256(Destination)` |
| 5 | `EncryptedLeaseSet` | `0x05 \|\| Unsigned` | 24-4096 B ciphertext; key = `SHA256(sigType[2, BE] \|\| blindedPubKey[32])` |
| 7 | `MetaLeaseSet` | `0x07 \|\| Unsigned` | Up to 16 `MetaLease` (40 B each) + revocations; key = `SHA256(Destination)` |

When selecting an encryption key from a remote `LeaseSet2`, `SelectUsableEncryptionKey` checks that the header and at least one lease are unexpired, skips unsupported types like `CryptoMLKEM512X25519`, and picks the first match in the destination's `OutboundCryptoTypes` order. The default order is `MLKEM768 -> MLKEM1024 -> X25519`; mixed policies that prefer `MLKEM1024` put it first, and PQ-only policies fail closed if only X25519 is offered. Unbound one-way datagrams (`ProtocolRaw`) still pick `CryptoX25519` when allowed by policy because there is no `NewSessionReply` ciphertext.

When `LeaseSet2Header.Flags & 0x0001 != 0`, an `OfflineSignature` follows the header (`expiresSeconds[4, BE] || transientSigType[2, BE] || transientPubKey || masterSignature`). Verification checks that the offline expiry covers both the header lifetime and every lease end date, validates `masterSignature` under the long-term identity key, and validates the outer `LeaseSet2` signature under `transientPubKey`.

## I2NP framing (`foundation/internal/i2np`)

I2NP uses three header sizes depending on where the message rides:

- Standard 16-byte header (`TunnelGateway`, standalone): `type[1] || msgID[4, BE] || expirationMillis[8, BE] || size[2, BE] (<= 62690) || checksum[1] (SHA256(payload)[0])`.
- Transport 9-byte header (NTCP2, SSU2, ECIES garlic cloves): `type[1] || msgID[4, BE] || expirationSecs[4, BE]`.
- Legacy 5-byte short header: `type[1] || expirationSecs[4, BE]`.

| Type | Name | Payload layout |
| --- | --- | --- |
| 1 | `DatabaseStore` | `key[32] \|\| storeType[1] \|\| replyToken[4] \|\| [if replyToken!=0: replyTunnelID[4] \|\| replyGateway[32]] \|\| [if storeType==0: gzipLen[2] \|\| gzipData, else rawData]` |
| 2 | `DatabaseLookup` | `key[32] \|\| from[32] \|\| flags[1] \|\| [if flags&1: replyTunnelID[4]] \|\| excludedCount[2, <=512] \|\| excluded[count*32] \|\| [if encrypted: replyKey[32] \|\| tagCount[1] \|\| tags]` |
| 3 | `DatabaseSearchReply` | `key[32] \|\| count[1] \|\| peerHashes[count*32] \|\| from[32]` |
| 10 | `DeliveryStatus` | `msgID[4, BE] \|\| timestampMillis[8, BE]` (12 B) |
| 11 | `Garlic` | `length[4, BE] \|\| encryptedGarlicData[length]` |
| 18 | `TunnelData` | `tunnelID[4, BE, !=0] \|\| encryptedLayerPayload[1024]` (1028 B) |
| 19 | `TunnelGateway` | `tunnelID[4, BE, !=0] \|\| length[2, BE] \|\| standardI2NPMessage[length]` |
| 20 | `Data` | `length[4, BE] \|\| payload[length]` |
| 21 / 22 | `TunnelBuild` / `Reply` | `8 * 528` B (4224 B fixed) |
| 23 / 24 | `VariableTunnelBuild` / `Reply` | `count[1, 1..8] \|\| records[count * 528]` |
| 25 / 26 | `ShortTunnelBuild` / `Reply` | `count[1, 1..8] \|\| records[count * 218]` |
| 231 | `TunnelTest` | `msgID[4, BE] \|\| timestampMillis[8, BE]` (12 B) |
