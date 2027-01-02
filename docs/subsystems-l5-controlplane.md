# Subsystem Reference: Layer L5 (`controlplane`)

Code map of Layer L5 (`controlplane`): `Controller`, per-destination `destinationRuntime`, `StreamingTunnelSender`, OBEP seeding, NetDB, tunnel builders, SU3 reseed, and NAT mappers.

## Top-level runtime (`controlplane/internal/runtime`)

`runtime.Controller` (`controller.go`, exported as `controlplane.Controller`) owns one `netId` context:

- Persistence and NetDB: `stateStore` (`router.state` + `.ivnp.lock`), `database` (`netdb.Database`), `routerStore` (`netdb.routers`), `responderStore` (`netdb.responders`).
- Transport and control: `core` (`*router.Router` with transport managers, `ControlDispatcher`, `TransportMux`), `nat` (`*natMappingPublisher`), `routerPublisher`, `lookupResponder`, `storeFlooder`, `requests`, `explorer`.
- Exploratory tunnels: `profiles` (`PeerProfiles`), `buildStats` (`BuildStatistics`), `creatorBudget`, `exploratoryPool`, `exploratoryBuild`, `exploratoryMaintainer`, `exploratoryHealth`.
- Client destinations: `destinations map[string]*destinationRuntime`.

Readiness checks live in `UnmetReadinessConditions` (`management_types.go`), shared by `dataPlaneReady` and the WebUI status API across 8 conditions (NetDB minimum routers, `RouterInfo` and `LeaseSet2` publication, exploratory/client pools, floodfill advertisement).

`resolveNodeVeilSNIPolicies` pins VTLS and VQUIC onto one cross-SNI-verified cohort from `VeilNodeSeed` (or `SHA256("ivnp-veil-node-seed-v2" || routerHash)`), disables server auto-pinning on `OutboundOnly` transports, and warns on non-443 listeners. `Controller` also exposes `ListenAddrs`, `UpdateAdvertisedAddrs` (re-signing `RouterInfo` atomically without dropping active SSU2 introducers), `NotifyNetworkChange` (resetting stale sessions/routes while keeping listeners open, replacing relayed tunnels, and clearing penalties/cooldowns), and `SocketControl` forwarding to transport sockets and default reseed HTTP clients.

### Per-destination `destinationRuntime` (`destination_runtime.go`, `client_destination.go`)

Each client destination owns an isolated `destinationRuntime` with its own tunnels, lookup manager, ratchet table, and route sender. When attached to an L7 `MigrationDomain` via `NewDestinationAsyncAttached`, it wires its `PreparedRouteSender` and inbound delivery callback into the shared `MigrationCoordinator` / `DomainRouteTable` instead of creating its own `TunnelNetwork`.

```go
type destinationRuntime struct {
	name       string
	local      *foundation.LocalDestination
	session    *dataplane.RouterDestinationSession
	ratchet    *dataplane.GarlicRatchetManager
	limiter    *dataplane.RouterDestinationBandwidthLimiter
	pool       *tunnel.Pool
	build      *tunnel.BuildManager
	maintainer *tunnel.PairedPoolMaintainer
	health     *tunnel.Health
	requests   *netdb.RequestManager
	publisher  *destinationPublisher
	sender     *router.StreamingTunnelSender
}
```

Destination lookups (`muxRequestSender{private: true}`) always ride the destination's own outbound tunnels with an inbound gateway reply path and a single-use 8-byte ECIES reply tag. Teardown (`destinationRuntime.release`) cancels the destination context, waits for `maintainer`, `health`, `requests`, `build`, and `publisher` to exit, unregisters reply handlers, and wipes `sender`, `pool`, owner circuits in `tunnels`, `ratchet`, and `local`.

## Route preparation, transit dialing, and OBEP seeding

### `StreamingTunnelSender` (`controlplane/internal/router/route_control.go`, `reply_control.go`, `direct_fallback.go`)

- Fast path: `PrepareDestination` checks a 5s / 128-entry `routeCache` to confirm `DestinationSession.PreparedRoutes()` already holds an unexpired `PreparedRoute` with an active outbound `CircuitToken` and live next-hop session. `SendTunnel` invokes single-lookup `SendTunnelWithReceipt` straight on L4. `RefreshLocalLeaseSet` updates `PreparedRouteSender.UpdateLocalLeaseSet` in place for valid local LeaseSets, or clears the snapshot and invalidates active routes if the local LeaseSet is missing or expired.
- Coalesced preparation (`startPreparation` / `resolveRouteWithRevision`): capped at 16 concurrent preparations, 64 cached routes, 256 waiters, and a 30s timeout. It fetches the `LeaseSet` via the destination's private `RequestManager` (or decrypts daily `EncryptedLeaseSet` under `RemoteELSContext`), picks the highest-priority key matching `OutboundCryptoTypes`, and ranks `Lease2` entries by RTT EWMA and packet loss. It then checks OBEP-to-IBGW transport compatibility across `{NTCP2, SSU2, VTLS, VQUIC}`, checks `FirstHop` reachability (evicting unreachable outbound circuits via `OnOutboundUnreachable`), seeds the OBEP with the remote gateway's `RouterInfo`, and installs the snapshot atomically via `InstallRouteWithReceiptDeferred` (draining any displaced active route after releasing `remoteMu`).
- Handshake helpers: `TryPreparedHandshake` lets inbound `SYN` bursts for confirmed routes bypass the 2-per-peer async preparation cap inline. `RotateSilent` rotates routes and refreshes cached plaintext or blinded `EncryptedLeaseSet2` records mid-handshake when `SYN`s stall. If concurrent handshakes detach an unconfirmed installation before send, `streamingHandshakeFeedback.SendTunnel` reacquires a fresh receipt up to 8 times on `RouterErrPreparedRouteMissing`.
- Silent lease exclusion (`NoResponse` / `retireSilentRouteLocked`): excludes `(remote, outboundCircuit, leaseGateway, leaseTunnelID)` for the route's remaining validity (`receipt.Expires`) on unanswered `SYN` or `NewSession`, while transport or circuit send errors (`retireFailedRoute`) apply a 10s failure mark. After 2 distinct outbound circuits fail against the same remote lease, that lease is excluded across all local circuits; if every compatible pair fails, `refreshRemoteLeaseSet` runs one forced fresh DHT lookup.

### `TransitSessionConnector` (`transit_connector.go`)

Handles `OnTransitSessionMissing` strictly on participating hops (OBEP, participating IBGW, intermediate transit; never creator or zero-hop paths). Runs 8 workers with caps of 64 pending peers, 8 queued messages per peer (256 total), and 5s/8s failure cooldowns. It checks local NetDB via `TransportMux.CanBuildTunnel` (no implicit DHT lookups), dials asynchronously, and flushes unexpired frames. If a borrowed session gets displaced before delivery (`RouterErrSessionUnavailable`), it re-borrows a distinct live replacement once rather than launching another dial; if none exists, it wipes and aborts remaining batch messages under the dial-fail cooldown.

### Session-scoped OBEP `RouterInfo` seeding (`runtime/router_info_seeder.go`)

Before sending tunnel-replied lookups, stores, paired inbound builds, or initial streaming packets, callers invoke `replyRouterInfoSeeds.seed` so the OBEP knows the remote inbound gateway's `RouterInfo`. It caches up to 128 compressed `DatabaseStore(RouterInfo)` payloads and tracks `(endpointHash, routerInfoSnapshotHash, transportSessionID)` tuples for 5m (max 1024 entries), coalescing concurrent callers. A reconnect changes `transportSessionID` and triggers a fresh seed; pre-delivery `RouterErrSessionUnavailable` clears the stale entry and retries once on a distinct existing session via `BorrowExistingSession`.

## NetDB and tunnel builder tables

### `controlplane/internal/netdb`

| File | Main types | Notes |
| --- | --- | --- |
| `kbucket.go` | `kBucketSet`, `kBucket` | Kademlia `b=4` tree over `[0, 2047]`, Java `RejectTrimmer` on full leaves |
| `dht.go` | `Table`, `RoutingKey`, `routerSelectionBuffer` | Split `routers` map, incremental `floodfills` index, `/16`/`/48` subnet quota (default 2), UTC daily routing key, pooled zero-alloc XOR partial sort |
| `database.go`, `store.go` | `Database`, `leaseEntry` | Pooled gzip inflation (<= 4096 B), identical-wire active LeaseSet fast path, min-heap `leaseExpiries`, least-recently-stored eviction (cap 4096), `published` SubDB isolation |
| `local_router.go`, `local_ls2.go` | `LocalRouterInfo`, `LocalLeaseSet2` | Single-lock `ReplaceContactsAndPublish`; multi-key `LeaseSet2` (Ed25519, Red25519, ECDSA P-384; `{6, 4}` on `public`, `{7, 6}` on `dedicated`/`direct`/`client`; caps lease `EndDate` at `Offline.Expires`) |
| `local_encrypted_ls2.go`, `encrypted_resolution.go` | `LocalEncryptedLeaseSet`, `DecryptEncryptedLeaseSet` | Daily Red25519 blinding, two-layer ChaCha20 (`ELS2_L1K`/`ELS2_L2K`), DH (`ELS2_XCA`) and PSK (`ELS2PSKA`) auth |
| `requests.go`, `explorer.go` | `RequestManager`, `lookupCandidate`, `Explorer` | Coalesced iterative lookups (20s / 3s step) over contiguous `[]lookupCandidate` and 256-bucket exploration |
| `lookup_responder.go`, `store_flooder.go` | `LookupResponder`, `StoreFlooder` | 64-slot lookup responder (coalesced enqueue copies, pooled referral buffers) and 3-target store flooder with UTC midnight rollover |
| `confirmation.go`, `publication.go`, `router_publication.go` | `PublicationTokenRegistry`, `LeaseSetPublisher`, `RouterInfoPublisher` | 31-bit `DeliveryStatus` tokens, `confirmedTargets` dedup, multi-wave floodfill publication (default K=4 LS, K=5 RI) |
| `persistence.go`, `responder_persistence.go` | `RouterInfoStore`, `ResponderProfileStore` | Atomic `0600` SHA-256 snapshots (`"IVNPNDB\x00"` trusted RouterInfos only, `"IVNPRSP\x00"` responder history) |

### `controlplane/internal/tunnel`

| File | Main types | Notes |
| --- | --- | --- |
| `build_record.go` | `ShortBuildRequest`, `ShortBuildKeys`, `TransformShortBuildRecord` | 218-byte `Noise_N` STBM sealing/opening and ChaCha20 slot layering |
| `legacy_build.go`, `legacy_build_manager.go` | `VariableBuildRecord`, `LegacyBuildManager` | 528-byte VTBM codec; rejects legacy transit requests with code 30 without installing circuits |
| `build_manager.go` | `BuildManager`, `pendingBuild` | Outbound/inbound STBM flights, `AllowCoalescedReply` + `inboundLocalDelivery` for 2-node meshes, fake-record SHA-256 tamper check, 5s timeout + 60s grace window, transit replay table with per-hop quotas and participating-tunnel cap |
| `creator_budget.go`, `creator_claim.go`, `stats.go` | `CreatorBudget`, `creatorClaim`, `BuildStatistics` | Bounds concurrent builds and scales parallelism inversely with Bayesian build success rate (`3/10` prior, decay at 256 samples) |
| `profile.go`, `netdb_source.go` | `PeerProfiles`, `NetDBHopSource` | 32-sample peer scoring + transport RTT EWMA, SipHash-2-4 hop tiering, `IPRestriction` (0..4), 3-pass diversity selection |
| `pool.go`, `rotation.go`, `paired_maintenance.go`, `health.go` | `Pool`, `PairedPoolMaintainer`, `Health` | Sticky active outbound set, 4-phase bootstrap ordering, 1-hop `RaceOverprovision`, `PromoteFasterBackup` (>= 60s inbound cooldown), `MarkRelayedForReplacement`, bit-31 `DeliveryStatus` liveness probes |

## Reseed and NAT (`controlplane/internal/reseed`, `controlplane/internal/nat`)

- `reseed/{su3.go,certificates.go,reseed.go}`: verifies `I2Psu3\x00` headers and raw PKCS#1 v1.5 RSA-4096 SHA-512 signatures against 19 embedded certs plus `MergeSU3Signers` custom certs, rejecting expired signers at verification time (`VerifySU3At`). Parallel fetches prioritize `*.hotseed.gosuda.org`, reject duplicate hashes per archive, verify newest-first per hash per source, order buckets by Max-Min XOR farthest-point sampling, enforce `/16` and `/48` quotas, and return 16 floodfill anchors for active probing.
- `nat/natpmp/natpmp.go`: mutex-serialized UDP 5351 client with exponential retry (250ms to 64s).
- `nat/upnp/{ssdp.go,description.go,soap.go}`: strict SSDP `M-SEARCH` parser, `WANIPConnection`/`WANPPPConnection` XML discovery, and SOAP `AddPortMapping` / `DeletePortMapping` / `GetExternalIPAddress`.
