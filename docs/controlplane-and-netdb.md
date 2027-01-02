# Control Plane and NetDB

Layer L5 (`controlplane`) handles NetDB storage, Kademlia routing, floodfill publication, `EncryptedLeaseSet` blinding and client auth, tunnel pool policy, SU3 reseed, and NAT port mapping. Everything outside L5 calls it through `controlplane/controlplane_subsystem.go`.

## Split NetDB and Kademlia routing (`controlplane/internal/netdb`)

`netdb.Table` separates full `RouterInfo` storage from Kademlia routing buckets, matching Java I2P's split `DataStore` + `KBucketSet` design.

### Router store and trust-based eviction

Verified `RouterInfo` records (max 4096 B) sit in a pointer-free Structure-of-Arrays table with precomputed `PeerDescriptor` metadata and an incremental `floodfillSlots` index, avoiding full-table scans on counts and floodfill queries. Total stored routers are capped at `routerLimit` (default 6144 = 256 * 24, matching the `netdb.routers` disk snapshot; override with `node.Options.RouterLimit`).

Each entry tracks whether it is trusted. Records from reseed, bootstrap seeds, `ImportRouterInfo`, the disk snapshot, a `DatabaseStore` answering a local lookup, or any router that answers one of our `DatabaseLookup` queries are marked trusted. Unsolicited `DatabaseStore` pushes and NTCP2/SSU2 handshake `RouterInfo`s start untrusted. At capacity, eviction drops untrusted entries before trusted ones, non-floodfills before floodfills, oldest `lastSeen` first, and farthest XOR distance on ties. Unsolicited floods churn strictly through untrusted slots, and `RouterInfoStore.Save` persists trusted entries only.

### Kademlia b=4 buckets and daily routing keys

`kBucketSet` (`kbucket.go`) maintains 256 buckets with `KademliaB = 4` (2048 ranges, capacity 24 per bucket stored in fixed inline arrays). `kademliaRange(local, peer)` computes `(255 - leadingZeros(local ^ peer)) << 3` ORed with the next 3 bits.

Full leaf buckets apply Java's `RejectTrimmer` rule: newly arriving peers stay in the router store but aren't admitted to the full routing bucket. Within each distance band, `kBucketSet` also limits routing entries to `DefaultBucketSubnetQuota = 2` peers per IPv4 `/16` or IPv6 `/48` (configurable via `SetBucketSubnetQuota`). Closest-peer queries start at the target bucket with XOR lower-bound pruning and materialize `RouterRef` views only for the winning `k` entries.

Floodfill placement rotates daily at UTC midnight via `RoutingKey(key, nowMillis) = SHA256(key[0:32] || ASCII("YYYYMMDD"))`.

### Store admission and SubDB isolation

`Database.HandleDatabaseStoreAsPublished` checks wire framing, freshness, and version monotonicity before admitting any NetDB record:

| Type | Code | Admission and freshness rules |
| --- | --- | --- |
| `RouterInfo` | 0 | Pooled gzip inflation capped at 4096 B; `Hash() == store.Key`; matching `netId`; valid sig; `Published` in `[-90m, +2m]` (24h during reseed); strictly newer `Published` |
| `LeaseSet` (legacy) | 1 | `Hash() == store.Key`; valid sig; earliest lease > `seenAt - 10m`; latest in `(seenAt - 1m, seenAt + 16m]`; strictly newer earliest lease |
| `LeaseSet2` | 3 | `Hash() == store.Key`; rejects `FLAG_UNPUBLISHED` (`0x0002`) and `FLAG_BLINDED` (`0x0004`) on floodfill admission; offline expiry covers all leases; `Expires > 0`, `Published <= seenAt + 1m`, earliest > `seenAt - 10m`, latest in `(seenAt - 1m, seenAt + 16m]`; valid sig over `0x03 \|\| Unsigned`; strictly newer `Published` |
| `EncryptedLeaseSet` | 5 | `store.Key == SHA256(sigType[2, BE] \|\| blindedPubKey)`; rejects `FLAG_UNPUBLISHED` and `FLAG_BLINDED` everywhere; valid sig over `0x05 \|\| Unsigned` (Red25519 + optional outer offline sig); expiry in `(seenAt - 1m, seenAt + 1m + 65535s]`; strictly newer `Published` |
| `MetaLeaseSet` | 7 | `Hash() == store.Key`; rejects `FLAG_UNPUBLISHED` and `FLAG_BLINDED` on floodfill admission; valid sig over `0x07 \|\| Unsigned`; earliest > `seenAt - 10m`; expiry in `(seenAt - 1m, seenAt + 1m + 65535s]` |

LeaseSets live in three separate SubDBs to keep floodfill traffic, local services, and co-located destinations isolated:

- `publishedLeases` (4096 entries): holds `published = true` unsolicited and flooded records. `LookupResponder` and `StoreFlooder` read only here; local clients never read from it.
- `privateSubDBs[owner]` (256 entries / 1 MiB per destination, plus unscoped `privateLeases` at 4096 entries): holds replies to that destination's own `DatabaseLookup` queries and sender-bound Garlic-bundled `LeaseSet`/`LeaseSet2` records (`store.Key == authenticatedSender`). Atomic per-owner generation tracking stops queued replies from surviving a destination removal or restart under the same identity.
- `localLeases`: holds locally owned LeaseSets admitted by `LeaseSetPublisher`. Client-only (`DialOnly`/`LocalOnly`) destinations set `FLAG_UNPUBLISHED` (`0x0002`), and `LocalEncryptedLeaseSet` sets `FLAG_UNPUBLISHED | FLAG_BLINDED` (`0x0006`) on its inner `LeaseSet2` to block remote republication. Local entries aren't evicted by remote store pressure and aren't served to third-party floodfill lookups unless `PublishToLocalFloodfill` is explicitly enabled on a single-floodfill private topology (`MinRouters == 1`, `LeaseSetFloodfillK == 1`, never on `netId = 2` or `public`).

Eviction in bounded SubDBs is strictly least-recently-stored rather than ordered by record expiration, preventing 65535s `MetaLeaseSet` entries from pinning out shorter leases.

Ingress provenance carries `Direct`, `Transit`, `Exploratory`, or `InboundOwner`. Non-participating inbound endpoints accept only `DeliveryLocal` blocks. Client and exploratory inbound tunnels drop router-authority frames (`DatabaseLookup`, transit builds, `TunnelData`, `TunnelGateway`) and skip router Noise-N decryption; client tunnels also drop unencrypted outer `DatabaseStore` and `DatabaseSearchReply` frames, requiring Proposal 154 ECIES encrypted replies (`flags |= 0x10`) for lookups and authenticated Garlic cloves for bundled LeaseSets. Relayed outbound NetDB queries fail closed on non-X25519 floodfills instead of downgrading to plaintext over an OBEP. One-time ECIES reply keys bind `(flowKind, owner, lookupKey)` and check provenance before consuming the tag.

### Lookups, exploration, and floodfill publication

- `RequestManager` (`requests.go`): coalesces concurrent lookups per key (20s envelope, 3s attempt timeout, up to 5 floodfill queries). Public I2P stays sequential (`alpha = 1`), while dedicated networks with `<= 1`-hop tunnels allow opt-in hedging (`alpha <= 2`, second query after 1.2s). Unknown `DatabaseSearchReply` referrals trigger background `RouterInfo` lookups while known non-floodfills are skipped normally.
  For `LeaseSetLookup` and `RouterInfoLookup`, if every queried floodfill (up to the 5-query limit) replies negatively with `DatabaseSearchReply` and no attempt timeouts, send errors, skipped ineligible/unrefreshable floodfills, or referrals/reserve fallbacks dropped at `MaxCandidates` (default 16 tracked peers per lookup) occurred, the lookup returns `ErrLookupNotFound` immediately instead of waiting for the request deadline. Exhaustion after a silent attempt timeout or any incomplete or mixed failure returns `ErrRequestExpired`, as does hitting the overall deadline; a terminal `RequestSender.Send` failure with no other candidates or pending work returns the underlying send error directly. For backward compatibility, `errors.Is(err, ErrRequestExpired)` matches `ErrLookupNotFound` one-way, so callers distinguishing them must check `ErrLookupNotFound` first. `ExplorationLookup` solicits peer referrals rather than expecting a stored record, so after querying at least one candidate it completes with `nil` on candidate or 5-query exhaustion (returning `ErrRequestExpired` on the overall deadline, `ErrNoFloodfill` if no floodfill is available, or a terminal send error).
- `Explorer` (`explorer.go`): scans all 256 K-buckets, probing buckets below 8 peers (12 during bootstrap) with random target keys. While known floodfills remain below `MinFloodfillTarget` (8 on `dedicated`/`direct`, 16 on `client`, 64 on `public`), it alternates `RouterInfoLookup` with `ExplorationLookup` because exploration replies exclude floodfills. Dry buckets back off exponentially up to 1h; once the table hits `IdleRouterTarget` (64 `dedicated`, 1 `direct`/`client`, 500 `public`) and sees 8 dry probes, checks slow to `IdleCheckInterval` (30s `dedicated`/`direct`, 10m `public`/`client`).
- `LookupResponder` and `StoreFlooder`: `LookupResponder` uses a 64-slot queue and never downgrades encrypted reply requests to plaintext. Floodfills receiving a `DatabaseStore` with `ReplyToken != 0` return `DeliveryStatus` and flood to the 3 closest floodfills (4096-entry dedup cache, max 3 floods per 90s per key). Within 45m of UTC midnight for `RouterInfo` (10m for `LeaseSet`), `StoreFlooder` also floods to the 2 closest floodfills under tomorrow's `RoutingKey`.
- Direct reply confinement: replies naming a reply tunnel go over a live outbound circuit, or splice directly into `tunnels.HandleGateway` when `ReplyGateway == local` on single-relay private networks. Replies with tunnel ID 0 only traverse an existing authenticated session (`RouterErrSessionUnavailable` if none exists), never dialing an attacker-chosen gateway.
- Confirmed publication: `PublicationTokenRegistry` allocates 31-bit non-zero tokens (leaving bit 31 for tunnel health probes). `LeaseSetPublisher` and `RouterInfoPublisher` send 30s waves across the 12 closest floodfills until `K = 4` (LeaseSet) or `K = 5` (RouterInfo) distinct floodfills confirm, excluding already-confirmed targets on retries and arming the wave timer only once a store actually sends; destination readiness (`NewDestination`, `Destination.WaitReady`) unblocks once at least one floodfill confirms while background waves finish replicating to `K`. Same-second `LeaseSet2` updates advance whole-second `Published` monotonically (bounded 15s ahead of local time, never crossing UTC midnight blinding or offline expiry). `RouterInfo` re-signing runs every 30m; `ParticipationClient` skips floodfill `RouterInfo` upload.

## Two-layer `EncryptedLeaseSet` and client authorization

`LocalEncryptedLeaseSet` (`local_encrypted_ls2.go`) wraps a signed inner `LeaseSet2` in two ChaCha20 layers (counter 1) under a store-type-5 header signed by the daily blinded `Red25519` key over `0x05 || Unsigned`:

1. Outer header: `sigType(11)[2] || blindedPubKey[32] || published[4] || expires[2] || flags[2] || encryptedLen[2]`, followed by `outerSalt[32]` and Layer 1 ciphertext.
2. Layer 1 key/nonce: `HKDF-SHA256(salt=outerSalt, ikm=subcredential || published, info="ELS2_L1K") -> key[32] || nonce[12]`. Plaintext holds `authMode[1]` (`0x00` none, `0x01` DH, `0x03` PSK), optional auth table, `innerSalt[32]`, and Layer 2 ciphertext.
3. Layer 2 key/nonce: `HKDF-SHA256(salt=innerSalt, ikm=[authCookie] || subcredential || published, info="ELS2_L2K") -> key[32] || nonce[12]`. Plaintext is `0x03 || signedInnerLeaseSet2`.

For DH auth (`0x01`), the publisher generates an ephemeral X25519 keypair and a 32-byte `authCookie`, then derives `clientKey[32] || clientNonce[12] || clientID[8]` per client via `HKDF-SHA256(salt=dhPublic, ikm=X25519(priv, clientPub) || clientPub || subcredential || published, info="ELS2_XCA")` and writes `clientID[8] || ChaCha20(authCookie[32])`. PSK auth (`0x03`) uses `pskSalt[32]` and `info="ELS2PSKA"`.

When a remote destination has a `RemoteELSContext` configured, `StreamingTunnelSender` queries only the blinded DHT key, caps route lifetime at UTC midnight, and refuses plaintext `LeaseSet2` fallback. `DecryptEncryptedLeaseSet` verifies the outer signature and blinded key before checking timestamps, allows up to 60s forward clock fudge, and rejects expired outer/offline headers or inner sets with zero live leases.

## Tunnel pools, hop selection, and transit limits (`controlplane/internal/tunnel`)

Outbound builds require an inbound tunnel for build replies, while private inbound builds should ride an outbound tunnel so the IBGW doesn't see a direct link from the creator. `PairedPoolMaintainer` resolves that cycle in four phases:

1. Bootstrap inbound (`OutboundTunnelID == 0`): build one initial inbound tunnel directly to the IBGW.
2. Primary outbound: route `OutboundTunnelBuildReply` back through that active inbound tunnel.
3. Paired inbound: send later inbound `ShortTunnelBuild`s through an active outbound tunnel, wrapped to the IBGW with `Noise_N` router garlic (`SealRouterMessage`).
4. Backups: build backups once primary targets are satisfied outside `renewBefore`.

`PeerProfiles` keeps a 32-sample rolling window across up to 512 peers (`Score = Successes*10000 - Failures*20000 - min(MeanLatency, 10000)`) with a 2m failure cooldown. Each pool holds a random 32-byte `SelectionKey` that maps peers into deterministic SipHash-2-4 `subTier`s (0..3) and ordering: 2-hop client tunnels draw hop 0 from tiers 2-3 and hop 1 from 0-1; 3-hop tunnels draw hop 0 from tier 1, middle hops from 2-3, and the endpoint from tier 0.

Hop selection runs three passes: Pass 0 enforces `IPRestriction` (0..4, default 2 for `/16` IPv4 and `/32` IPv6), unique ports, and unique `family`; Pass 1 relaxes IP uniqueness when candidates are scarce; Pass 2 relaxes family and tier partitioning. On 2-node private meshes with a single peer, `AllowCoalescedReply` permits `OBEP == ReplyRouter` and delivers local build replies directly to `HandleReply`.

If a build times out at 5s (10s on low-core ARM/Android), `Expire` releases its `CreatorBudget` slot immediately for a retry, while keeping the pending record and `GarlicReplyKey` in a 60s recent-build grace map. Slow replies arriving before the replacement wins still install. `Health` sends 12-byte `DeliveryStatus` probes with bit 31 set (`msgID | (1 << 31)`), applying a cooldown after success (30s `public`/`client`, 10s `dedicated`/`direct`, cleared on failure); non-transit client destinations skip idle probing until traffic flows.

For participating transit builds, `BuildManager` caches SHA-256 of accepted `ShortTunnelBuild` records until `RequestMinutes + 9m` (and forwarded legacy `VariableTunnelBuild` rejections for 10m), bounded at 16384 total and 256 per previous hop, independent of `build_pending_capacity`. Default participating limit is 2048 circuits (8 under `ParticipationLight`). Legacy 528-byte `VariableTunnelBuild` transit requests never install circuits: transit routers seal reply code 30 and forward, while non-transit routers (`DropRejectedTransit`) drop them locally without dialing next hops.

## Warm-start snapshots, SU3 reseed, and NAT mapping

With `StateDir` set, `Controller` saves three atomic `0600` SHA-256 snapshots every 30s and on shutdown: `netdb.routers` (trusted RouterInfos), `netdb.responders`, and `ssu2.tokens` (unexpired peer-issued `NewToken` leases, saved before `SSU2Manager` clears memory). On startup, up to 4 parallel workers (3s timeout; 2 peers on `client`, 4 on `direct`/`dedicated`, 8 on `public`) pre-dial seeded/cached peers ahead of tunnel builds.

### SU3 reseed (`controlplane/internal/reseed`)

`su3.go` checks the 40-byte `I2Psu3\x00` header and raw PKCS#1 v1.5 RSA-4096 SHA-512 signature (no ASN.1 `DigestInfo`) against 19 embedded certs in `certs/*.crt` plus any operator certs via `MergeSU3Signers`, skipping expired signers individually at verification time.

`FetchAny` queries servers in parallel (prioritizing `*.hotseed.gosuda.org` within a 5s merge window, and racing `|`-grouped IPv6/IPv4 endpoints for one server RFC 8305 style with a 250ms fallback so one dual-stack host counts as one source), rejects duplicate hashes within one archive, keeps at most one candidate per hash per source, and waits for at least 2 successful endpoints on multi-endpoint fetches (unless all endpoints have been tried). Ingestion orders each K-bucket by Max-Min XOR farthest-point sampling, verifies candidates newest-first per hash, enforces `<= 2` peers per `/16` IPv4 or `/48` IPv6 per bucket (unless `DisableBucketSubnetQuota` is set) and `<= 20` per bucket (`ceil(20 / sources)` per source), and returns up to 16 floodfill anchors for active probing. Both failed fetches and low-peer refreshes (below 150 peers) back off on prime-second ladders (`67s..1801s` low-peer, `61s..3593s` failure) plus a per-router hash offset (`<= 313s`); finding new peers resets the low-peer ladder to 67s.

### NAT-PMP and UPnP IGD (`controlplane/internal/nat`, `runtime/nat_mapping.go`)

`natMappingPublisher` maps enabled non-`OutboundOnly` transports automatically:

1. Probes local gateways via RFC 6886 NAT-PMP (UDP 5351, 500ms timeout) or queries explicit `[nat] natpmp_endpoint`, caching negative results per bound address until the next retry.
2. Falls back to UPnP IGD (`M-SEARCH` to `239.255.255.250:1900`, `MX=1`, 200ms post-response grace, `WANIPConnection`/`WANPPPConnection` SOAP `AddPortMapping` and `GetExternalIPAddress`).
3. Renews at 2/3 of lease life (5s timeout), rejects non-public external IPv4s (CGNAT `100.64.0.0/10`, `0.0.0.0/8`, private/loopback/link-local, zoned IPs) on both discovery and renewal, skips redundant NAT-PMP `Unmap` on port rotation, republishes `LocalRouterInfo` on changes, and unmaps on `Close()`.

When an active inbound VQUIC mapping (Veil stacks) or SSU2 mapping (non-Veil stacks) exists, reachability confirmation defers to the matching UDP Peer Test. Verified `ReachabilityFirewalled` verdicts survive later NAT refreshes, and explicit static endpoints are never downgraded by Peer Test. On TCP-only or outbound-only UDP stacks, `ReachabilityUnknown` promotes to `ReachabilityReachable` unless already marked firewalled; losing all mappings without an explicit endpoint transitions back to `ReachabilityFirewalled`. Base `"SSU2"` and `"NTCP2"` records advertise address-family `caps` (`"4"`, `"6"`, `"46"`) whenever unmapped, strip them while mapped, and restore them if the mapping expires.
