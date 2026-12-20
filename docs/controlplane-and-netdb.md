# Control Plane & NetDB

Layer L5 (`controlplane`) owns network discovery, Kademlia XOR routing, floodfill storage and publication, `EncryptedLeaseSet` blinding and per-client authorization, tunnel pool policy, SU3 reseed verification, and NAT port mapping. All external packages access L5 exclusively through `controlplane/controlplane_subsystem.go`.

---

## 1. Split NetDB & Kademlia XOR Routing (`controlplane/internal/netdb`)

### 1.1 Split `DataStore` + `KBucketSet` (`dht.go`, `kbucket.go`)

`netdb.Table` separates full `RouterInfo` storage from Kademlia routing buckets, matching Java I2P's split `DataStore` + `KBucketSet` design:

- **Full `RouterInfo` Store (`routers map[foundation.Hash]uint32`, dense `meta []routerMeta` + `wires [][]byte`, `floodfillSlots []uint32`)**: Holds all verified `RouterInfo` records (`MaxRouterInfoBytes = 4096`) in a `noscan` Structure-of-Arrays (SoA) router table alongside precomputed `PeerDescriptor` metadata and an incremental `floodfillSlots` index across admissions, updates, expirations, and evictions so `Counts() (routers, floodfills int)` and floodfill queries avoid scanning all routers. `routerLimit` always bounds total stored routers, in daemon and embedded modes alike: it defaults to `BucketCount * BucketCapacity` (`256 * 24 = 6144`), the same bound as the `netdb.routers` snapshot, and only `node.Options.RouterLimit` overrides it. Each entry records whether it is trusted: records admitted through reseed, bootstrap, `ImportRouterInfo`, the snapshot, or a `DatabaseStore` answering a local lookup are trusted, as is any router that answers one of our `DatabaseLookup` queries; records pushed by peers (unsolicited `DatabaseStore` and NTCP2/SSU2 handshake RouterInfos) are untrusted until then. At the bound, admission evicts the least useful entry: untrusted before trusted, then non-floodfill before floodfill, then the oldest `lastSeen`, with the farthest XOR distance from the local hash breaking ties. An unsolicited flood therefore only rotates through untrusted slots and displaces a trusted entry only when none remain, and `RouterInfoStore.Save` persists trusted entries only so a flood cannot survive a restart.
- **Kademlia $b=4$ `kBucketSet` (`kbucket.go`)**:
  - Uses `BucketCount = 256`, `KademliaB = 4`, `kademliaBFactor = 8` ($2^{b-1}$), and `kademliaRangeCount = 2048` ($256 \times 8$), with `DefaultBucketCapacity = 24` ($K = 24$) stored inline in fixed `[25]kBucketEntry` arrays.
  - `kademliaRange(local, peer)` computes the leading zero bits of `local ^ peer`, sets `highBit = 255 - leading`, shifts `rangeNumber = highBit << 3`, and ORs in the next 3 bits below `highBit` to map every peer into `[0, 2047]`.
  - **Flood Resistance (`RejectTrimmer`) & Subnet Diversity (`DefaultBucketSubnetQuota = 2`)**: When a leaf bucket (`bucket.begin == bucket.end`) is full (`len(members) >= 24`), `add()` rejects newly arriving peers rather than evicting verified routing entries. Before admitting or updating a peer in `kBucketSet`, `routingAllowsSubnetsLocked` enforces at most `DefaultBucketSubnetQuota = 2` peers (configurable via `SetBucketSubnetQuota`) per IPv4 `/16` or IPv6 `/48` subnet within the same `distanceBucket(local, hash)` band using a single unified `bandSubnets` map kept in sync across insertions, bucket splits, updates, removals, and expirations. Rejected peers remain available in the `t.routers` data store.
- **Bucket-Local XOR Selection**: Closest-peer queries (`ClosestInto`, `ClosestRoutingInto`, `ClosestFloodfillsInto`, `ClosestFloodfillsExcludingInto`) traverse `kBucketSet` starting from the target bucket with XOR lower-bound pruning (`closestRoutingSlotsLocked`), reading `PeerDescriptor` metadata or reconstructing `RouterRef` views only for the winning `k` entries.

### 1.2 Daily UTC Routing Key (`RoutingKey`)

Floodfill selection never uses the raw 32-byte `RouterInfo` or `LeaseSet` hash directly. Instead, `RoutingKey(key, nowMillis)` computes a daily rotating key at UTC midnight:

$$\text{RoutingKey}(K, t) = \text{SHA-256}\bigl(K_{[0..32)} \parallel \text{ASCII}(\text{"YYYYMMDD"})_{[0..8)}\bigr)$$

This rotation prevents a fixed set of floodfill routers from permanently sitting closest to a target identity hash.

### 1.3 Store Validation, Freshness Windows & LeaseSet Privacy (`database.go`, `store.go`)

`Database.HandleDatabaseStoreAsPublished(store, seenAtMillis, published)` enforces strict structural, version, and clock-skew bounds before admitting any record:

| Record Type | Store Code | Freshness & Admission Rules |
| :--- | :--- | :--- |
| `RouterInfo` | `0` | Decompressed via pooled `gzip.Reader` capped at `4096` bytes (`ErrRouterInfoTooLarge` on overflow); `Hash() == store.Key`; matching `netId`; valid signature; `Published` within `[-90m, +2m]` of `seenAt` (`24h` during reseed); strictly newer `Published > old.Published`. |
| `LeaseSet` (Legacy) | `1` | `Hash() == store.Key`; valid signature; earliest lease `> seenAt - 10m`, latest lease in `(seenAt - 1m, seenAt + 16m]`; strictly newer earliest-lease timestamp. |
| `LeaseSet2` | `3` | `Hash() == store.Key`; if offline-signed, `Offline.Expires >= seenAt` and no lease `EndDate > Offline.Expires`; valid signature over `0x03 \|\| Unsigned`; lease range in `[-10m, +16m]`; strictly newer `Header.Published`. |
| `EncryptedLeaseSet` | `5` | `store.Key == SHA256(sigType[2, BE] \|\| blindedPubKey[32])`; valid `Red25519` signature over `0x05 \|\| Unsigned`; valid expiration range; strictly newer `Published`. |
| `MetaLeaseSet` | `7` | `Hash() == store.Key`; valid signature over `0x07 \|\| Unsigned`; expiration up to `MetaLeaseSetMaxFutureMillis` (`65,535s`). |

The LeaseSet cache holds at most `4096` entries of all types. Entries leave it when they expire (`ExpireLeases`). When a new key arrives at a full cache, the least recently stored entry is evicted; storing a newer version of an existing key moves it to the most recent position. Eviction never depends on a record's own expiration, so long-lived records (such as `MetaLeaseSet` entries valid for up to `65,535s`) cannot outlast shorter-lived ones under store pressure.

#### Private vs. Published LeaseSet Isolation

Every stored `leaseEntry` carries a `published bool` flag:
- LeaseSets received as replies to local `DatabaseLookup` queries are stored with `published = false` (tagged synchronously at `ControlDispatcher.Enqueue` before queueing).
- `Database.StoredLeaseSet(key)` returns any stored entry so local destinations can build outbound routes.
- `Database.StoredPublishedLeaseSet(key, now)` returns **only** unexpired entries with `published == true`. Floodfill `LookupResponder` calls `StoredPublishedLeaseSet`, ensuring that LeaseSets learned through private client lookups are never re-served to third-party peers.

### 1.4 Iterative Lookups, K-Bucket Exploration & Floodfill Operations

- **Iterative `RequestManager` (`requests.go`)**: Coalesces concurrent lookups for the same key (`20s` envelope timeout, `3s` per-attempt step timeout, up to `5` iterative hops). Public I2P (`netId == 2`) stays strictly sequential (`alpha = 1`); dedicated networks (`netId != 2`) with `<= 1`-hop tunnel policies (both router exploratory and client destination `RequestManager`s) enable opt-in lookup hedging (`alpha <= 2`, sending one hedged second query after `1.2s` while pausing the hedge timer whenever no active query is in flight). Seeds candidates from `ResponderProfiles` and the closest floodfills to `RoutingKey(key, now)`. When an already-queried peer returns a `DatabaseSearchReply`, `RequestManager` skips known non-floodfill referrals, queues background `RouterInfo` lookups for unknown referred hashes (clearing the `refreshing` bit if that `RouterInfo` lookup fails), promotes fallback floodfills when closer candidates are exhausted, and steps to the next eligible floodfill. Pending lookup and hedge deadline expiration runs via an adaptive `netdbExpiryLoop` (`RequestManager.Expire`), while stored LeaseSet and RouterInfo expiration runs in `periodicMaintenanceLoop` (`maintainOnce`), and inbound I2NP control messages dispatch through `ControlQueue` parallel shards with per-shard `Barrier()` synchronization.
- **`Explorer` (`explorer.go`)**: Round-robins through all 256 K-buckets. When a bucket holds fewer than `8` peers (`12` during aggressive bootstrap), `Explorer` synthesizes a random 32-byte key in that bucket (flipping bit `255 - bucket` of the local router hash and randomizing lower bits) and launches an exploratory lookup. While the local routing table knows fewer floodfills than `MinFloodfillTarget` (`max(RouterInfoFloodfillK*2, 8)` on `dedicated`/`direct`, `max(RouterInfoFloodfillK*2, 16)` on `client`, `64` on `public`), `Explorer` alternates `RouterInfoLookup` probes with `ExplorationLookup` because type-3 replies exclude floodfills. Repeated dry buckets back off exponentially up to `1h` (`explorerBackoffCap`). Once the routing table reaches `IdleRouterTarget` (`max(MinRouters, 64)` on `dedicated`, `max(MinRouters, 1)` on `direct` and `client`, `500` on `public`) and completes `8` consecutive dry probes, `Explorer` enters quiescence and checks at `IdleCheckInterval` (`30s` on `dedicated`/`direct`; `10m` on `public`/`client`).
- **Floodfill `LookupResponder` & `StoreFlooder` (`lookup_responder.go`, `store_flooder.go`)**:
  - `LookupResponder` processes inbound `DatabaseLookup` queries on a bounded 64-slot queue, coalescing copied `Excluded` and reply-tag slices into a single backing allocation in `Enqueue`, pooling `searchReplyExcludedPool` maps and stack-allocated `[3]RouterRef` referral buffers in `searchReply`, and honoring ECIES one-time reply encryption (`ValidateDatabaseLookupReply`) without ever downgrading encrypted requests to plaintext.
  - When a floodfill receives a `DatabaseStore` with `ReplyToken != 0`, it sends a `DeliveryStatus` confirmation and hands the record to `StoreFlooder`, which clears the reply fields and forwards the store to the `3` closest floodfills (enforcing a 4096-entry deduplication cache and a 3-floods-per-90s per-key rate limit).
  - **Direct Reply Confinement & Local IBGW Splice**: A `DeliveryStatus` acknowledgement or `LookupResponder` reply that names a reply tunnel goes through a live outbound circuit; when the named `ReplyGateway` equals the local router hash (`gateway == s.local`), `daemonReplySender` splices the reply directly into `tunnels.HandleGateway(tunnelID, message)` so single-relay private networks can reply to `1-hop` client inbound tunnels without requiring an external exploratory outbound tunnel. A reply with tunnel ID `0` goes straight to the named router only over an existing authenticated session (`daemonReplySender` in `controller.go`). Without a session, the router drops the reply and returns `RouterErrSessionUnavailable`. The requester chooses the reply gateway, so a dial would let any peer force connections to routers of its choice. Direct publishers and direct lookups still get replies, because the reply uses the session that carried the request.
  - **UTC Midnight Rollover**: Within `45m` of UTC midnight for `RouterInfo` (or `10m` for `LeaseSet`), `StoreFlooder` also floods to the `2` closest floodfills under *tomorrow's* `RoutingKey` so lookups remain continuous across midnight.
- **Confirmed Publication (`confirmation.go`, `publication.go`, `router_publication.go`)**:
  - `PublicationTokenRegistry` allocates 31-bit non-zero tokens (`(rand | 1) & 0x7fffffff`, keeping bit 31 clear for tunnel health probes).
  - `LeaseSetPublisher` and `RouterInfoPublisher` send `DatabaseStore` waves (`30s` wave timeout) across the 12 closest floodfills until `K = 4` (LeaseSet, configurable via `LeaseSetFloodfillK`) or `K = 5` (RouterInfo, configurable via `RouterInfoFloodfillK`) distinct floodfills return matching `DeliveryStatus` confirmations. Each generation tracks `confirmedTargets` so floodfills that have already confirmed the generation are excluded from subsequent retry waves. The wave timeout arms only after a wave hands at least one `DatabaseStore` to the sender; a pass that finds no eligible floodfill or no reply path sends nothing, so the next maintenance pass re-snapshots targets immediately instead of waiting for the timeout.
  - Local `RouterInfo` re-signing runs on a dedicated `30m` interval (`daemonRouterInfoRefreshIntervalMillis`), decoupled from tunnel maintenance intervals. Under `ParticipationClient` (`Router.DisableRouterInfoPublish = true`), `NetworkRouterInfo` is omitted so zero remote floodfill `RouterInfo` stores are transmitted while local signing remains active for outbound handshakes. Destinations configured with `DialOnly: true` (`LocalOnly: true`) store their signed `LeaseSet2` exclusively in the local NetDB as unpublished (`published = false`) and skip floodfill uploads.

---

## 2. Two-Layer `EncryptedLeaseSet` & Client Authorization (`local_encrypted_ls2.go`, `encrypted_resolution.go`)

When a destination is configured with `DestinationEncryptedNone`, `DestinationEncryptedDH`, or `DestinationEncryptedPSK`, `LocalEncryptedLeaseSet` wraps the signed inner `LeaseSet2` in two layers of ChaCha20 encryption signed by the daily blinded `Red25519` key:

```
Outer EncryptedLeaseSet (StoreType 5, Signed with Blinded Red25519 Key over 0x05 || Unsigned):
┌──────────────────────────────────────────────────────────────────────────────────────────┐
│ Outer Header: sigType(11)[2B] || blindedPubKey[32B] || published[4B] || expires[2B]      │
│               || flags[2B] || encryptedLen[2B]                                           │
├──────────────────────────────────────────────────────────────────────────────────────────┤
│ Outer Salt (32B)                                                                         │
├──────────────────────────────────────────────────────────────────────────────────────────┤
│ Layer 1 Ciphertext: ChaCha20(key, nonce, counter=1)                                      │
│   Derived via HKDF-SHA256(salt=OuterSalt[32], ikm=subcredential[32]||published[4],       │
│                           info="ELS2_L1K") -> key[32] || nonce[12]                       │
│   ┌──────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Auth Mode (1B): 0x00 (None) | 0x01 (DH: dhPub[32] + N*40B) | 0x03 (PSK: salt+N*40│   │
│   ├──────────────────────────────────────────────────────────────────────────────────┤   │
│   │ Inner Salt (32B)                                                                 │   │
│   ├──────────────────────────────────────────────────────────────────────────────────┤   │
│   │ Layer 2 Ciphertext: ChaCha20(key, nonce, counter=1)                              │   │
│   │   Derived via HKDF-SHA256(salt=InnerSalt[32],                                    │   │
│   │                           ikm=[authCookie[32]]||subcredential[32]||published[4], │   │
│   │                           info="ELS2_L2K") -> key[32] || nonce[12]               │   │
│   │   Plaintext: 0x03 (StoreType LeaseSet2) || Signed Inner LeaseSet2                │   │
│   └──────────────────────────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Per-Client DH Authorization (`elsAuthDH = 1`)**: The publisher generates an ephemeral X25519 keypair `(privateDH, dhPublic)` and a 32-byte random `authCookie`. For each authorized client public key `clientPub[32]`, it computes `shared = X25519(privateDH, clientPub)` and runs `HKDF-SHA256(salt=dhPublic, ikm=shared || clientPub || subcredential || published, info="ELS2_XCA")` to derive `clientKey[32] || clientNonce[12] || clientID[8]`. Each 40-byte entry stores `clientID[8] || ChaCha20(authCookie[32])`.
- **Per-Client PSK Authorization (`elsAuthPSK = 3`)**: Uses a 32-byte random `pskSalt` and `HKDF-SHA256(salt=pskSalt, ikm=psk[32] || subcredential || published, info="ELS2PSKA")` to encrypt `authCookie[32]` under each client's pre-shared key.
- **No-Fallback Invariant**: When a remote destination has a `RemoteELSContext` installed in `StreamingTunnelSender`, `resolveEncryptedLeaseSet` queries only the blinded `EncryptedLeaseSet` DHT key and caps route lifetime at UTC midnight. Plaintext `LeaseSet2` fallback is strictly prohibited.

---

## 3. Tunnel Pool Policy, Hop Selection & Maintenance (`controlplane/internal/tunnel`)

### 3.1 Paired Pool Bootstrap Ordering (`paired_maintenance.go`)

Building tunnels in I2P has a circular dependency: an outbound tunnel build requires an inbound tunnel to receive the `OutboundTunnelBuildReply`, while a private inbound tunnel build should be sent through an outbound tunnel so the Inbound Gateway (IBGW) does not see the creator's direct transport connection. `PairedPoolMaintainer` resolves this in four deterministic phases:

1. **Bootstrap Inbound (`OutboundTunnelID == 0`)**: When no inbound tunnel exists, the maintainer builds an initial inbound tunnel directly over an established transport session to the IBGW.
2. **Primary Outbound**: Once at least one inbound tunnel is active, outbound builds route their `OutboundTunnelBuildReply` through an active inbound `(Gateway, GatewayTunnelID)` pair.
3. **Paired Inbound (`OutboundTunnelID != 0`)**: Subsequent inbound tunnel builds are sent through an active outbound tunnel, garlic-wrapping the `ShortTunnelBuild` message to the IBGW with `SealRouterMessage` (`Noise_N`) and seeding the OBEP with the IBGW's compressed `RouterInfo`.
4. **Backup Tunnels**: Built only after primary inbound and outbound targets are satisfied outside the `renewBefore` rotation window.

### 3.2 Peer Profiling & SipHash-2-4 Hop Tiering (`profile.go`, `netdb_source.go`)

- **`PeerProfiles`**: Tracks a rolling window (`32` samples across up to `512` peers) of build and delivery observations, computing `Score = Successes * 10000 - Failures * 20000 - min(MeanLatency, 10000)` and applying a 2-minute build cooldown after repeated failures.
- **SipHash-2-4 Keyed Hop Ordering (`javaPeerSelectionKeys`)**: Each pool holds a 32-byte random `SelectionKey` used to compute `subTier(peer) = sipHash24(k0, k1, peer) & 0x03` and `order(peer) = sipHash24(orderK0, orderK1, peer)`.
  - For 2-hop client tunnels, hop 0 is drawn from `subTier 2..3` and hop 1 from `subTier 0..1`.
  - For 3-hop client tunnels, hop 0 is drawn from `subTier 1`, the endpoint from `subTier 0`, and middle hops from `subTier 2..3`.
  - This deterministic partitioning prevents predecessor/successor correlation attacks across tunnel rotations.
- **3-Pass Subnet & Family Diversity & Small-Mesh Fallbacks**: Pass 0 enforces the configured IP prefix restriction (`IPRestriction = 0..4`, default `2` for `/16` IPv4 and `/32` IPv6 prefixes), unique ports, and unique `family` declarations across all hops in a tunnel; Pass 1 relaxes IP prefix uniqueness under scarcity; Pass 2 relaxes family uniqueness and deterministic `subTier` partitioning. When a small private or LAN mesh has only one peer (`2` nodes total), `NextOutboundForReply` falls back to allowing `OBEP == ReplyRouter` (`AllowCoalescedReply = true`), and `BuildManager.inboundLocalDelivery` dispatches the local `OutboundTunnelBuildReply` directly to `HandleReply`.

### 3.3 60-Second Build Grace Window & Bit-31 Health Probing (`build_manager.go`, `health.go`)

- **5s Request Timeout vs. 60s Grace Window**: If a build attempt does not complete within `normalBuildRequestTimeout = 5s` (`10s` on low-core ARM/Android), `Expire` releases the active `CreatorBudget` slot immediately so the maintainer can start a replacement build, but moves the pending build into `m.recent[replyID]` and retains its `GarlicReplyKey` for the full `buildReplyGracePeriod = 60s`. If the slow reply arrives within 60 seconds and the replacement claim has not yet completed, the tunnel is still installed.
- **Bit-31 `DeliveryStatus` Health Probes**: `Health` sends 12-byte `DeliveryStatus` messages (`msgID = nextID | (1 << 31)`) through `OutboundID -> InboundGateway:InboundID`. Setting bit 31 distinguishes tunnel health probes from 31-bit NetDB publication tokens. Successful probes enforce a profile-scoped cooldown (`MinProbeInterval`: `30s` on `public`/`client`, `10s` on `dedicated` and `direct`; cleared immediately on failure for rapid failover), and client destinations on non-transit routers skip idle probing until circuit activity occurs (`ProbeBeforeActivity = false`).

### 3.4 Transit Build Replay Detection & Participation Limits (`build_manager.go`, `legacy_build_manager.go`)

- **Replay Table**: `BuildManager` remembers the SHA-256 of every accepted `ShortTunnelBuild` transit record and every forwarded `VariableTunnelBuild` rejection payload, rejecting duplicates with `ErrBuildTransit`. A `ShortTunnelBuild` record stays in the table until its `RequestMinutes` timestamp falls outside the accepted window (`request time + 8 min + 1 min`), so a future-dated record cannot be replayed after its entry expires. `VariableTunnelBuild` rejection records stay for `10` minutes, and undecryptable payloads release their entry immediately.
- **Replay Capacity**: The table holds at most `16384` records in total and `256` per previous hop. It is independent of `build_pending_capacity`, which only bounds this router's own concurrent tunnel builds. A previous hop over its share is refused with `ErrBuildTransit` without affecting other peers.
- **Participating Tunnels & Client-Only / Legacy Rejection**: A separate limit of `2048` concurrently installed transit tunnels per `BuildManager` (`BuildManagerConfig.MaxParticipating`, lowered via `Router.MaxTransitTunnels`, default `8` under `ParticipationLight`) applies after `[router] transit` admission and bandwidth checks. Only 218-byte `ShortTunnelBuild` (Proposal 157) requests may install participating circuits (IBGW, intermediate hop, or OBEP); historical 528-byte `VariableTunnelBuild` transit requests are explicitly rejected without installing any circuit. When `Transit = true`, a rejected build (either over the participating limit or a legacy 528-byte request) seals a reject reply (code `30`) and forwards the build so the creator learns the outcome immediately; when `Transit = false` (`ParticipationClient` / `ParticipationOnDemand`), `DropRejectedTransit` drops rejected builds locally without opening new outbound sessions to next hops.

---

## 4. Warm-Start Persistence, Eclipse-Resistant Reseed & Adaptive NAT Mapping

### 4.1 Warm-Start State & Parallel Pre-Dialing (`ssu2_token_persistence.go`, `controller.go`)

When persistent storage is enabled (`StateDir != ""`), `Controller` maintains three SHA-256 verified atomic snapshots (`0600`) saved every `30s` and on clean shutdown:

- `netdb.routers`: Trusted, verified `RouterInfo` records (`RouterInfoStore`).
- `netdb.responders`: Authenticated floodfill reply history (`ResponderProfileStore`).
- `ssu2.tokens`: Unexpired peer-issued SSU2 `NewToken` leases (`SSU2TokenStore`, magic `IVNPTOK\x00`, bound to `networkID` and local router hash, saved prior to `Router.Close()` before `SSU2Manager` clears in-memory tokens).

On startup with cached or seeded peers, `startWarmStartPreDial` launches a bounded background pool (up to `4` workers, `3s` per-peer timeout, capped at `2` peers on `client`, `4` on `direct`/`dedicated`, and `8` on `public`, prioritized by bootstrap seeds, persisted SSU2 token peers, responsive floodfills, and closest routable peers) to establish sessions concurrently before tunnel builds fire.

### 4.2 Two-Phase SU3 Reseed Ingestion (`controlplane/internal/reseed`)

- **Raw PKCS#1 v1.5 RSA-4096 Verification (`su3.go`, `certificates.go`)**: Parses the `I2Psu3\x00` header (`SigningRSASHA512_4096 = 6`), locates the signer's X.509 certificate among the 18 embedded `.crt` files in `controlplane/internal/reseed/certs/` (plus any custom PEM/DER certificates merged via `MergeSU3Signers`), computes `SHA-512` over the header and ZIP payload, and calls `rsa.VerifyPKCS1v15(pub, crypto.Hash(0), digest[:], sig)` (verifying raw block-type-1 padding without an ASN.1 `DigestInfo` prefix, per the I2P SU3 specification). The signer must be inside its certificate's validity window at the time of each fetch; expired or otherwise invalid embedded certificates are skipped individually, and startup fails only when none remain valid.
- **Two-Phase Admission (`reseed.go`)**:
  1. `FetchAny` queries reseed servers in parallel (prioritizing `*.hotseed.gosuda.org` within a 5s merge window and hedging fallbacks up to `min(len(ordered), max(6, len(priority), workers))`); `fetchCandidates` validates `netId` and 24-hour freshness before signature verification, rejects an archive that lists the same router hash more than once (`ErrDuplicateRouterInfo`), and retains at most one `RouterInfo` per router hash per source (`dedupSlot`). Admission verifies a hash's candidates newest first and keeps the first valid signature, so corrupt or forged newer records from any number of servers cannot shadow a valid record from another.
  2. `ingestCandidates` groups candidates by local K-bucket, orders each bucket via Max-Min XOR farthest-point sampling (`fpsOrderBucket`), skips quota-ineligible single-source candidates before signature checks, verifies candidate signatures in parallel batches while committing in deterministic FPS order (trying each slot's candidates newest first), enforces per-bucket subnet quotas (`<= 2` routers per IPv4 `/16` or IPv6 `/48` unless `DisableBucketSubnetQuota` is set, `<= 20` total per bucket), and returns up to `16` floodfill anchors for active live transport probing (`verifyReseedAnchors`). RouterInfos that publish no literal IP host share one subnet key per bucket, so they fall under the same quota. When candidates come from more than one source, each source may fill at most `ceil(20 / sources)` entries of every bucket.
  3. `FetchAny` does not stop on the candidate target alone until at least `DefaultMinReseedSources = 2` endpoints have succeeded (or every configured endpoint has been tried), so one archive of 150 or more RouterInfos no longer completes a multi-endpoint fetch by itself. The runtime's priority pass calls `FetchAny` with only the priority endpoints (one `hotseed.gosuda.org` endpoint by default), so that pass can still bootstrap from a single source.
- **Anti-Resonance Reseed Cooldown (`controlplane/internal/router/runtime.go`)**: Both failed fetches and successful fetches that still leave usable peers below `reseedBootstrapMinimum` (`150`, such as small dedicated overlays like `netId = 105`) schedule the next maintenance attempt along prime-second ladders (`67s -> 137s -> 277s -> 557s -> 1117s -> 1801s` for low-peer refreshes; `61s -> 127s -> 257s -> 521s -> 1031s -> 1801s -> 3593s` for failures) plus a deterministic per-router hash offset (`<= 313s`) to prevent 1 req/s loops and fleet-wide synchronization. Discovering net-new routers resets the low-peer ladder to `67s` so growing meshes converge promptly.

### 4.3 NAT-PMP & UPnP IGD Port Mapping (`controlplane/internal/nat`, `runtime/nat_mapping.go`)

`natMappingPublisher` discovers external addresses and maps enabled non-`OutboundOnly` transports (`NTCP2`, `SSU2`, `VTLS`, and `VQUIC`) automatically:
1. Probes candidate local gateways concurrently via RFC 6886 **NAT-PMP** (`UDP port 5351`, `500ms` probe timeout) or queries an explicit `[nat] natpmp_endpoint` directly, caching negative probe outcomes per bound address across transport specs until the next scheduled retry.
2. Falls back to **UPnP IGD** (`M-SEARCH` multicast to `239.255.255.250:1900` with `MX=1` and a `200ms` post-response grace window once an IGD responds, XML service discovery for `WANIPConnection` / `WANPPPConnection`, and SOAP `AddPortMapping` / `GetExternalIPAddress`).
3. Renews mappings at `2/3` of the granted lease lifetime under a bounded `5s` request timeout, validates gateway external IPv4 addresses against non-public ranges (rejecting RFC 6598 CGNAT `100.64.0.0/10`, `0.0.0.0/8`, private/loopback/link-local, and zoned addresses both on initial discovery and during renewals or cached retries, invalidating cached gateway state rather than renewing a stale public IPv4), skips redundant NAT-PMP `Unmap` calls when the gateway rotates the external port on the same internal port (because RFC 6886 deletes mappings by `(protocol, internal port)`), republishes `LocalRouterInfo` whenever the mapped IP or external port changes, and unmaps ports cleanly on `Close()`. When either an active inbound VQUIC mapping (on Veil-enabled stacks) or an active inbound SSU2 mapping (on non-Veil stacks) is present (`canExpectUDPPeerTestLocked`), reachability confirmation is deferred to the respective UDP Peer Test (re-triggering `VQUICManager.TriggerPeerTest` via `onVQUICMappingReady` / `EnableStartupPeerTest` or `SSU2Manager.TriggerPeerTest` via `onSSU2MappingReady` when a mapping recovers from zero active mappings or rotates), verified `ReachabilityFirewalled` verdicts are preserved atomically across later NAT refreshes, and explicitly configured static endpoints (`HasExplicitEndpoint`) are never downgraded by Peer Test verdicts. If a `v0.13+` VQUIC AutoNAT router operates on a legacy `v0.12` mesh with no Peer Test helpers for `30s`, `OnPeerTestUnavailable` promotes `ReachabilityUnknown` to `ReachabilityReachable` via `PromoteReachabilityUnlessFirewalled`. On TCP-only or outbound-only UDP stacks (such as VTLS-only with `VQUIC.OutboundOnly`), `ReachabilityUnknown` promotes to `ReachabilityReachable` without clobbering a verified `ReachabilityFirewalled` verdict, and losing all active mappings without an explicit endpoint transitions back to `ReachabilityFirewalled`.
4. Publishes canonical `"SSU2"` and `"NTCP2"` base addresses with unpublished address-family `caps` (`"4"`, `"6"`, or `"46"`) whenever no mapping or static `host`/`port` is active, strips `"4"` and `"6"` from `caps` (`stripAddressFamilyCaps`) while adding `host` and `port` for an active mapping, and restores the base `caps` if the mapping expires or clears.
