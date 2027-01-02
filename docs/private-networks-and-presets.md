# Private Networks, Presets, and Parameter Tuning

If you try to spin up a 2-to-20 node private mesh or a LAN cluster with IVNP's default public I2P settings, it will stall. Public I2P assumes tens of thousands of untrusted routers spread across distinct `/16` networks, so its eclipse-resistance rules actively reject small or single-subnet topologies.

Every overlay in IVNP runs the same NTCP2, SSU2, I2NP, ECIES-X25519-AEAD-Ratchet, Streaming, and Datagram2 code. What changes between public I2P (`netId = 2`) and a private network (`netId = 42` or `88`) is the operating profile (`public`, `dedicated`, `direct`, or `client`), bootstrap trust anchors, and peer admission policy.

## Why public I2P defaults stall small networks

Running a small cluster on `public` settings hits five walls:

- Kademlia `/16` subnet quota (`BucketSubnetQuota = 2`): each K-bucket and SU3 reseed import admits at most 2 routers per IPv4 `/16` or IPv6 `/48`. On a home `192.168.1.0/24` LAN or a `10.20.0.0/16` VPC, the third node gets silently dropped from routing.
- Tunnel hop IP diversity (`IPRestriction = 2`): no two hops in a tunnel can share a `/16` IPv4 (or `/32` IPv6) prefix or router hash. A 3-hop tunnel needs 3 remote routers on 3 different `/16` subnets, so a 2-node or single-subnet cluster builds zero tunnels.
- Two-node 1-hop self-relay (`OBEP == IBGW`): in a 2-node mesh (A and B), A's 1-hop outbound tunnel ends at B (outbound endpoint, `OBEP`) while A's 1-hop inbound tunnel also starts at B (inbound gateway, `IBGW`). Build replies from B to A's inbound gateway therefore target B itself. Small-mesh presets enable coalesced local delivery (`AllowCoalescedReply`) so B doesn't try to dial its own router hash.
- Readiness thresholds and floodfill roles: `public` requires 50 peers (`MinRouters = 50`) for daemon readiness (`/readyz` and Control API `ClientStatus.Ready` / `BootstrapStage >= 3`), defaults to `ParticipationWarm` with floodfill disabled, and replicates LeaseSets to 4 floodfills (`LeaseSetFloodfillK = 4`). On a 2- or 3-node cluster, `Router.WaitReady` stalls on 2-hop exploratory tunnels under `/16` diversity, and `NewDestination` / `Destination.WaitReady` stall waiting for an inbound/outbound client tunnel pair plus at least one floodfill confirmation.
- Clearnet leakage: `public` polls `reseed.i2p-projekt.de` (hardcoded to `netId = 2`), `.i2p` addressbook feeds, and `exit.stormycloud.i2p`. On an air-gapped network that just produces constant failed requests.

## Picking a preset

| Axis | `client` | `direct` | `dedicated` | `public` |
| --- | --- | --- | --- | --- |
| Typical size | End-user apps behind 1+ relays | 2 to 30 nodes (often one LAN/VPC) | 3 to 200+ nodes across sites/regions | Global I2P (`netId = 2`) or large untrusted overlays |
| Listening ports | None (`OutboundOnly` NTCP2 + Connected-UDP SSU2) | TCP + UDP | TCP + UDP | TCP + UDP |
| Default tunnels | 0-hop out / 1-hop in (1+1 client) | 0-hop / 0-hop (1+1 client) | 1-hop / 1-hop (2+0 client) | 2-hop expl, 3-hop client (2+0 client; 0-hop blocked) |
| Router role | `ParticipationClient` (no transit, no floodfill, no RI upload) | `ParticipationContributor` (floodfill + transit) | `ParticipationContributor` (floodfill + transit) | `ParticipationWarm` (transit only) |
| Same-subnet (`/16`) peers | Unlimited (quota and IP restriction off) | Unlimited (quota and IP restriction off) | Up to 16 per `/16` in NetDB; distinct `/16` hops unless `WithIPRestriction(0)` | Max 2 per `/16` per bucket; distinct `/16` per hop |
| Minimum cluster | 1 relay + 1+ clients (`MinRouters = 1`, `K = 1`) | 2 nodes (`MinRouters = 1`, `K = 1`) | 3 nodes (`MinRouters = 2`, `K = 2`) | 50+ nodes (`MinRouters = 50`, `K = 4..5`) |
| Keepalive / probes | 45s NTCP2 / 22s SSU2 KA; 5s maint, 10s probe | 3s maint, 5s probe, 2 failures | 5s maint, 10s probe, 2 failures | 60s maint, 60s probe, 2 failures |
| Network constructor | `NewClientNetwork` | `NewDirectNetwork` | `NewDedicatedNetwork` | `NewNetwork` / `I2PNetwork` |
| Default E2E LS2 crypto | `{7, 6}` PQ-only (`ML-KEM-1024`, `ML-KEM-768`) | `{7, 6}` PQ-only | `{7, 6}` PQ-only | `{6, 4}` (`ML-KEM-768`, `X25519`) |

`direct` fits 2 to 30 trusted nodes on a home Wi-Fi (`192.168.1.0/24`) or corporate `10.10.0.0/16` subnet with no internet access required. Two devices converge without an external server (`MinRouters = 1`, `FloodfillK = 1`), 0-hop tunnels avoid AES-CBC hop overhead, and fast 3s/5s probes recover within seconds after laptop sleep or Wi-Fi changes. Add `WithPeerAdmission(AdmitPeers(...))` on a shared VLAN to block unauthorized hosts.

Use `dedicated` for 3 to 200+ routers split across cloud regions or branch offices, optionally paired with a private `ivnp-reseed` server. It lets up to 16 peers share a regional `/16`, keeps `LeaseSet2` alive across single-node restarts (`FloodfillK = 2`), and runs two 1-hop tunnels per direction. If all nodes sit inside one cloud VPC `/16`, pass `WithIPRestriction(0)` (or `4` for distinct `/32` host IPs).

If you want LAN speed locally plus public I2P reachability while traveling, list a `direct` network ahead of `I2PNetwork()` in `NewRouterConfig` and create a `Destination` with `DefaultDestinationConfig()`. Both networks share the same `.b32.i2p` address; `ReadyAnyNetwork` unblocks as soon as the LAN mesh is up, and `DialHappyEyeballs` tries the LAN first before hedging public I2P 250ms later.

`client` is built for desktop and mobile apps behind corporate firewalls. It opens zero listening TCP or UDP sockets so macOS and Windows don't prompt for inbound firewall rules. SSU2 uses per-peer connected UDP sockets and falls back to outbound NTCP2 when UDP is blocked. Clients don't upload `RouterInfo` to floodfills or carry transit traffic, yet asymmetric 0-hop out / 1-hop in tunnels still accept inbound `.b32.i2p` connections over the outbound relay link (kept warm by 22s SSU2 and 45s NTCP2 keepalives). Outbound-only apps can also set `DialOnly: true` to skip `LeaseSet2` floodfill publication; users who want to donate modest relay bandwidth can opt into `ParticipationLight` (capped at 8 tunnels and 128 KiB/s by default).

## Raw parameter matrix

Every preset fills in `DefaultOperatingForProfile` first and then applies explicit INI keys or Go options on top.

### Network, NetDB, tunnel, and reseed defaults

| Parameter (`state.Operating`) | INI key (`ivnp.conf`) | Go API | `public` | `dedicated` | `direct` | `client` | Valid range |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `Network.ID` | `[network] id` | `NetworkID` | 2 | Caller (`1..255`) | Caller (`1..255`) | Caller (`1..255`) | 1..255 |
| `Network.Profile` | `[network] profile` | `WithNetworkProfile` | `"public"` | `"dedicated"` | `"direct"` | `"client"` | `public`, `dedicated`, `direct`, `client` |
| `Network.PeerAddressPolicy` | `[network] peer_address_policy` | `WithPeerAddressPolicy` | `"public"` | `"any"` | `"any"` | `"any"` | `"public"`, `"any"` |
| `Network.VeilPolicy` | `[network] allow_veil` | `WithAllowVeil` / `WithDisallowVeil` | Denied | Allowed | Allowed | Allowed | bool / `PolicyAllow`, `PolicyDeny` |
| `NTCP2/SSU2.OutboundOnly` | `[ntcp2/ssu2] outbound_only` | `WithOutboundOnly` | false | false | false | true | bool (forbids `advertise`) |
| `NTCP2/SSU2.Keepalive` | `[ntcp2/ssu2] keepalive` | `TransportConfig.Keepalive` | 0s | 0s | 0s | 45s / 22s | 0s or 1s..10m |
| `NTCP2/SSU2.MaxSessions` | `[ntcp2/ssu2] max_sessions` | `TransportConfig.MaxSessions` | 256 | 256 | 256 | 16 | 1..65536 |
| `Router.Floodfill` / `Transit` | `[router] floodfill`, `transit` | `WithParticipation` | false / true | true / true | true / true | false / false | bool |
| `Router.DisableRouterInfoPublish` | `[router] publish_router_info` | `ParticipationClient` | false | false | false | true | bool |
| `Router.MaxTransitTunnels` | `[router] max_transit_tunnels` | `WithTransitLimits` | 0 (2048) | 0 (2048) | 0 (2048) | 0 (8 in `Light`) | 0..65536 |
| `Router.MaxTransitBandwidthBytesPerSecond` | `[router] max_transit_bandwidth_bytes_per_second` | `WithTransitLimits` | 0 (uncapped) | 0 | 0 | 0 (128 KiB/s in `Light`) | 0..1 GiB/s |
| `Router.LeaseSetEncTypes` | `[router] lease_set_enc_types` | `WithLeaseSetEncTypes` | `{6, 4}` | `{7, 6}` | `{7, 6}` | `{7, 6}` | 1..3 unique from `{4, 6, 7}` |
| `NetDB.BucketCapacity` | `[netdb] bucket_capacity` | fixed 24 in Go | 24 | 24 | 24 | 24 | 5..1024 (INI) |
| `NetDB.BucketSubnetQuota` | `[netdb] bucket_subnet_quota` | `WithBucketSubnetQuota` | 2 | 16 | 0 (off) | 0 (off) | 0..1024 (INI), 0..64 (Go) |
| `NetDB.MinRouters` | `[netdb] min_routers` | `NetDBConfig.MinRouters` | 50 | 2 | 1 | 1 | 1..10000 (INI), 1..1000 (Go) |
| `NetDB.RouterInfoFloodfillK` / `LeaseSetFloodfillK` | `[netdb] router_info_floodfill_k`, `lease_set_floodfill_k` | `NetDBConfig` | 5 / 4 | 2 / 2 | 1 / 1 | 1 / 1 | 1..16 |
| `NetDB.ExplorationBootstrapDelay` / `SteadyDelay` | `[netdb] exploration_bootstrap_delay`, `exploration_steady_delay` | `NetDBConfig` | 1s / 5s | 500ms / 5s | 500ms / 3s | 1s / 30s | 100ms..10m (1s..1h Go steady) |
| `NetDB.BootstrapRouterInfoPaths` | `[netdb] bootstrap_router_info_files` | `WithPeerSeeds` | nil | nil | nil | nil | Up to 64 files (INI) |
| `Tunnel.Hops` / `ZeroHop` / `OutboundZeroHop` | `[tunnel] hops`, `outbound_zero_hop`, `allow_zero_hop` | `TunnelDirectionConfig`, `WithAllowZeroHop` / `WithDisallowZeroHop` | 3 INI / 2 Go expl (0-hop blocked) | 1 (0-hop allowed) | 0 (`ZeroHop`) | 1 in / 0 out | 0..7 |
| `Tunnel.IPRestriction` | `[tunnel] ip_restriction` | `WithIPRestriction` | 2 | 2 | 0 | 0 | 0..4 |
| `Tunnel.Exploratory*Target` / `Client*Target` | `[tunnel] exploratory_*_target`, `client_*_target` | `Exploratory`, `DestinationConfig.Tunnels` | 4 / 2 | 2 / 2 | 2 / 2 (1+1 Go) | 1 / 1 (1+1 Go) | 1..16 |
| `Tunnel.Lifetime` / `RenewBefore` | `[tunnel] lifetime`, `renew_before` | `RenewBefore` | 10m / 210s | 10m / 210s (180s Go) | 10m / 210s (180s Go) | 10m / 210s (180s Go) | 10m / 1s..9m59s |
| `Tunnel.MaintenanceInterval` | `[tunnel] maintenance_interval` | `WithTunnelTiming` | 60s | 5s | 3s | 5s | 1s..10m (100ms..10m Go) |
| `Tunnel.ProbeTimeout` / `ProbeFailureThreshold` | `[tunnel] probe_timeout`, `probe_failure_threshold` | `WithTunnelTiming` | 60s / 2 | 10s / 2 | 5s / 2 | 10s / 2 | 500ms..2m / 1..16 (Go) |
| `Tunnel.BandwidthRateBytesPerSecond` / `Burst` | `[tunnel] bandwidth_rate_bytes_per_second`, `bandwidth_burst_bytes` | `WithDefaultBandwidth` | 1 MiB/s / 2 MiB | Unlimited | Unlimited | Unlimited | 0 or 1 KiB..1 GiB |
| `Reseed.Enabled` | `[reseed] enabled` | auto when `ReseedURLs != nil` | true | false | false | false | bool |
| `HTTPProxy.Outproxies` / `AddressBook.Subscriptions` | `[http_proxy] outproxies`, `[addressbook] subscriptions` | daemon only | Public defaults | Disabled | Disabled | Disabled | List |

### Destination presets (`config.go`)

`DefaultDestinationConfig()` leaves `Networks` and `Tunnels` zero-valued so a destination automatically inherits every network on its `Router` (`DefaultNetwork` first) and each network's tunnel defaults. All four destination presets share `PathRelayed`, `ReadyAnyNetwork`, a `64` packet / `1 MiB` receive queue, and inherit their bound network's bandwidth default; they differ only in tunnel shape:

| Field | `DefaultDestinationConfig()` | `DedicatedDestinationConfig()` | `DirectDestinationConfig()` | `ClientDestinationConfig()` |
| --- | --- | --- | --- | --- |
| `Tunnels.Inbound` | Inherits profile (3-hop `public`, 1-hop `dedicated`/`client`, 0-hop `direct`) | 1-hop, Count 2 | 0-hop, Count 1 + Backup 1 | 1-hop, Count 1 + Backup 1 |
| `Tunnels.Outbound` | Inherits profile (3-hop `public`, 1-hop `dedicated`, 0-hop `direct`/`client`) | 1-hop, Count 2 | 0-hop, Count 1 + Backup 1 | 0-hop, Count 1 + Backup 1 |
| `Tunnels.RenewBefore` | Inherits (210s `public`, 180s others) | 180s | 180s | 180s |

## Key tuning knobs

### Membership and dial address policy

`netId` is only a 1-byte public integer (`1..255`, excluding `2`). It stops accidental cross-talk with public I2P, not an unauthorized host that already knows your IP and `netId`. To enforce cryptographic membership at handshake time, attach `WithPeerAdmission`:

- `AdmitPeers(allowedHashes...)` admits only peers whose verified 32-byte `IdentHash` is listed.
- `RejectPeers(blockedHashes...)` denies specific hashes.
- `ChainAdmission(fn1, fn2, ...)` runs checks in order until one fails, or pass a custom `PeerAdmissionFunc`.

Membership policy can also be updated at runtime via `router.UpdatePeerAdmission(network, fn)` and enforced immediately against live peers with `router.DisconnectPeer(network, peerHash)`, which tears down active and pending transport sessions, cancels hole-punch offers, and evicts cached routes through that peer.

For closed Veil-only meshes that share ports or run on untrusted networks, `WithPartitionKey([32]byte)` binds the Veil handshake authentication domain and default `ShortID` to a 32-byte shared secret. Any peer without the matching key fails Veil authentication before session establishment and is spliced transparently to the fallback origin. `WithPartitionKey` is Go-API-only and is rejected if public I2P (`netId = 2`), `NTCP2`, or `SSU2` is enabled.

For per-service access control inside a shared `dedicated` overlay, use `DestinationEncryptedLS2` (`ClientAuthDH` or `ClientAuthPSK`) so only authorized destinations can decrypt your `LeaseSet2`.

Transports only dial IP literals from `RouterInfo` and never resolve hostnames. `public`, `netId = 2`, and `IVNPNetwork()` default to `PeerAddressPolicyPublicOnly`, which skips private, loopback, link-local, CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), multicast, unspecified, and IPv4-mapped addresses on both direct dials and SSU2 introductions. `NewDedicatedNetwork`, `NewDirectNetwork`, and `NewClientNetwork` default to `PeerAddressPolicyAny`. Any network can override that default with `WithPeerAddressPolicy` or `peer_address_policy`.

### `min_routers`, `floodfill_k`, and `ip_restriction`

- On a 2-node cluster, `min_routers` must be `1` (each node sees only 1 remote peer) and both `router_info_floodfill_k` and `lease_set_floodfill_k` must be `1`. On an N-node cluster (`N >= 3`), `min_routers = min(N-1, 4)` and `K = 2` (or `3` at 20+ nodes) keeps publication resilient.
- `ip_restriction` sets the hop-diversity prefix boundary inside a single tunnel: `0` disabled, `1` distinct `/8` IPv4 or `/16` IPv6, `2` distinct `/16` or `/32` (`public`/`dedicated` default), `3` distinct `/24` or `/48`, `4` distinct `/32` or `/64` (exact host IP). Use `WithIPRestriction(4)` when multiple nodes share one `/24` LAN or cloud VPC and you still want multi-hop tunnels to avoid repeating the same host IP.
- A `K`-hop tunnel always needs at least `K` distinct remote transit peers in NetDB (`K+1` nodes total).

### Bootstrapping private networks

Three ways to seed a private mesh without touching public reseed servers:

1. Programmatic or HTTP peer exchange: export signed `RouterInfo` bytes via `router.ExportLocalRouterInfo("mesh")` (or `GET /router-info` / `GET /api/router-info` on `ivnpd`) and feed them into peers via `WithPeerSeeds` at boot or `router.ImportRouterInfo` / `POST /peers/import` at runtime (e.g. over mDNS, QR code, or your own coordinator). When one record offers several enabled transports, import admission accepts it if the callback permits at least one of those transports; transport-specific denials still apply when each session is established.
2. Static `.dat` files on disk: list up to 64 comma-separated paths in `[netdb] bootstrap_router_info_files`. Signatures and `netId` are checked on load.
3. Private `ivnp-reseed`: run `cmd/ivnp-reseed -dedicated-netids 42` and point nodes at `WithReseedURLs("https://reseed.internal.example/i2pseeds.su3?netid=42")` plus `WithTrustedReseedCerts(certPEM)`. The `?netid=<NetworkID>` query parameter is mandatory and checked at validation.

## Configuration recipes

### Direct 2-node LAN sync in Go (`direct`)

```go
package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"gosuda.org/ivnp"
)

type NodeConfig struct {
	DataDir      string
	Bind         netip.AddrPort
	Advertised   netip.AddrPort
	PeerSeeds    [][]byte
	AllowedPeers []ivnp.Hash
}

func startSyncNode(ctx context.Context, nc NodeConfig) (*ivnp.Router, *ivnp.Destination, error) {
	cfg := ivnp.NewRouterConfig(ivnp.NewDirectNetwork(
		"sync",
		88,
		ivnp.WithListen(nc.Bind),
		ivnp.WithAdvertise(nc.Advertised),
		ivnp.WithPeerSeeds(nc.PeerSeeds...),
		ivnp.WithPeerAdmission(ivnp.AdmitPeers(nc.AllowedPeers...)),
	)).With(ivnp.WithPersistence(nc.DataDir))

	router, err := ivnp.NewRouter(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}

	if err := router.WaitReady(ctx); err != nil {
		_ = router.Close()
		return nil, nil, err
	}

	dest, err := router.NewDestination(ctx, ivnp.DirectDestinationConfig(
		ivnp.WithNetworks("sync"),
	))
	if err != nil {
		_ = router.Close()
		return nil, nil, err
	}
	return router, dest, nil
}

func sendSnippet(dest *ivnp.Destination, targetB32 string, payload []byte) error {
	pc, err := dest.ListenPacket("sync-datagram2", ":0")
	if err != nil {
		return err
	}
	defer pc.Close()

	addr, err := ivnp.ParseAddr(net.JoinHostPort(targetB32, "7701"))
	if err != nil {
		return err
	}
	_ = pc.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = pc.WriteTo(payload, addr)
	return err
}

func sendBlob(ctx context.Context, dest *ivnp.Destination, targetB32 string, r io.Reader) error {
	conn, err := dest.DialContext(ctx, "sync", net.JoinHostPort(targetB32, "7702"))
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = io.Copy(conn, r)
	return err
}
```

### Zero-listener end-user app (`client`)

```go
cfg := ivnp.NewRouterConfig(
	ivnp.NewClientNetwork("appnet", 95,
		ivnp.WithPeerSeeds(relayRouterInfoBytes...),
	),
)
cfg.Persistence = ivnp.DefaultPersistenceConfig(appStateDir)

router, err := ivnp.NewRouter(ctx, cfg)
if err != nil {
	return err
}
defer router.Close()

// Zero-value Tunnels inherits 0-hop out / 1-hop in. Set DialOnly: true if never listening.
dest, err := router.NewDestination(ctx, ivnp.DestinationConfig{})
if err != nil {
	return err
}
defer dest.Close()

conn, err := dest.DialStream(ctx, net.JoinHostPort(serverB32, "443"))
```

### Multi-site dedicated cluster with overrides (`dedicated`)

```go
func buildClusterNode(ctx context.Context, bind, adv netip.AddrPort, reseedCert []byte) (*ivnp.Router, *ivnp.Destination, error) {
	cfg := ivnp.NewRouterConfig(ivnp.NewDedicatedNetwork(
		"mesh",
		42,
		ivnp.WithListen(bind),
		ivnp.WithAdvertise(adv),
		ivnp.WithBootstrap(ivnp.BootstrapConfig{
			ReseedURLs:    []string{"https://reseed.internal.example/i2pseeds.su3?netid=42"},
			ReseedTimeout: 15 * time.Second,
			TrustedCerts:  [][]byte{reseedCert},
		}),
		ivnp.WithNetDBConfig(ivnp.NetDBConfig{
			BucketSubnetQuota:    32,
			MinRouters:           3,
			RouterInfoFloodfillK: 3,
			LeaseSetFloodfillK:   3,
		}),
		ivnp.WithIPRestriction(4),
		ivnp.WithTunnelTiming(5*time.Second, 8*time.Second, 2),
	))

	router, err := ivnp.NewRouter(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}

	dest, err := router.NewDestination(ctx, ivnp.DedicatedDestinationConfig(
		ivnp.WithNetworks("mesh"),
		ivnp.WithHops(2, 2),
	))
	if err != nil {
		_ = router.Close()
		return nil, nil, err
	}
	return router, dest, nil
}
```

### Dual-homed `direct` + `public` Happy Eyeballs

```go
cfg := ivnp.NewRouterConfig(
	ivnp.NewDirectNetwork("lan", 88,
		ivnp.WithListen(lanBind),
		ivnp.WithAdvertise(lanAdv),
		ivnp.WithPeerSeeds(lanPeerSeeds...),
	),
	ivnp.I2PNetwork(),
)

router, err := ivnp.NewRouter(ctx, cfg)
if err != nil {
	return err
}
defer router.Close()

dest, err := router.NewDestination(ctx, ivnp.DefaultDestinationConfig())
if err != nil {
	return err
}
defer dest.Close()

ln, err := dest.ListenStream(ctx, ":8080")
if err != nil {
	return err
}
defer ln.Close()

conn, err := dest.DialStream(ctx, net.JoinHostPort(remoteB32, "8080"))
if err != nil {
	return err
}
defer conn.Close()

if info, ok := ivnp.ConnInfo(conn); ok {
	fmt.Println("connected over", info.Network)
}
```

### Standalone `ivnpd` INI examples

Direct LAN node (`ivnp.conf`):

```ini
[paths]
data_dir = /var/lib/ivnp-lan

[network]
id = 88
profile = direct

[ntcp2]
enabled = true
bind_host = 0.0.0.0
bind_port = 19110
advertise_host = 192.168.1.10
advertise_port = 19110

[ssu2]
enabled = true
bind_host = 0.0.0.0
bind_port = 19110
advertise_host = 192.168.1.10
advertise_port = 19110

[netdb]
bootstrap_router_info_files = /etc/ivnp-lan/peers/node-b.dat, /etc/ivnp-lan/peers/node-c.dat

[sam]
enabled = true
listen_host = 127.0.0.1
listen_port = 7656
udp_host = 127.0.0.1
udp_port = 7655
```

Dedicated multi-site node (`ivnp.conf` with VPC overrides):

```ini
[paths]
data_dir = /var/lib/ivnp-dedicated

[network]
id = 42
profile = dedicated

[ntcp2]
enabled = true
bind_host = 0.0.0.0
bind_port = 19220
advertise_host = 203.0.113.15
advertise_port = 19220

[ssu2]
enabled = true
bind_host = 0.0.0.0
bind_port = 19220
advertise_host = 203.0.113.15
advertise_port = 19220

[netdb]
min_routers = 3
bucket_subnet_quota = 0
router_info_floodfill_k = 3
lease_set_floodfill_k = 3
exploration_bootstrap_delay = 250ms
exploration_steady_delay = 3s

[tunnel]
hops = 2
ip_restriction = 4
maintenance_interval = 5s
probe_timeout = 8s
probe_failure_threshold = 2

[reseed]
enabled = true
endpoints = https://reseed.internal.example/i2pseeds.su3?netid=42
trusted_cert_files = /etc/ivnp-dedicated/reseed-ca.crt
bucket_subnet_quota = 0
bucket_admit_limit = 32
verify_anchor_count = 3
merge_wait = 1s
```

Check any config file before starting `ivnpd`:

```sh
ivnpd -config /etc/ivnp-dedicated/ivnp.conf -test-config
```

## Official `ivnp_net` (`netId = 105`), `SharedPortMux`, and VTLS/VQUIC

The official dedicated IVNP overlay uses `netId = 105` (`NetworkNameIVNP = "ivnp_net"`, testnet `106`). `IVNPNetwork()` defaults to `PeerAddressPolicyPublicOnly`, `OfficialIVNPReseedURLs()` (`https://hotseed.gosuda.org/i2pseeds.su3?netid=105` and the dual-stack Happy Eyeballs group `https://[2604:f440:a:f:f100:df11:b007:5eed]:4017/i2pseeds.su3?netid=105|https://216.173.116.109:4017/i2pseeds.su3?netid=105`), and `ParticipationOnDemand`; pass `WithPeerAddressPolicy(PeerAddressPolicyAny)` and `WithDisableReseed()` for offline or loopback testbeds, and `WithParticipation(ParticipationContributor)` for relays. In `ivnp.conf`, setting `id = 105` and `[reseed] enabled = true` without `endpoints` inherits the same built-in `netId = 105` reseed list, and joining IPv6 and IPv4 URLs with `|` races them RFC 8305 style as one logical source. Dedicated, direct, and client overlays (`netId != 2`) can run VTLS (TLS 1.3 TCP) and VQUIC (QUIC v1 UDP) alongside or instead of NTCP2/SSU2. Peers in the same network don't need identical transport subsets: `TransportMux` picks the highest-priority shared transport (`VQUIC > VTLS > NTCP2/SSU2`) and falls back through the rest. See [VTLS and VQUIC Protocol Specification](vtls-vquic-spec.md) for wire details and SNI catalog rules.

Dual-homed `IVNPRouterConfig` (`ivnp_net` + public `i2p` on one TCP and one UDP port):

```go
bind := netip.MustParseAddrPort("0.0.0.0:443")
adv := netip.MustParseAddrPort("203.0.113.10:443")

cfg := ivnp.IVNPRouterConfig(
	ivnp.WithAllNetworks(
		ivnp.WithListen(bind),
		ivnp.WithAdvertise(adv),
	),
	ivnp.WithNetwork(ivnp.NetworkNameIVNP, ivnp.WithPeerSeeds(ivnpSeedRouterInfos...)),
)

router, err := ivnp.NewRouter(ctx, cfg)
if err != nil {
	return err
}
defer router.Close()

dest, err := router.NewDestination(ctx, ivnp.DefaultDestinationConfig())
if err != nil {
	return err
}
defer dest.Close()

conn, err := dest.DialStream(ctx, net.JoinHostPort(remoteB32, "8080"))
```

Explicit Veil SNI class and provider masks (`gosuda.org/ivnp/veil`):

```go
bind := netip.MustParseAddrPort("0.0.0.0:14443")
adv := netip.MustParseAddrPort("203.0.113.10:14443")
netCfg := ivnp.IVNPNetwork(
	ivnp.WithSharedPort(),
	ivnp.WithParticipation(ivnp.ParticipationContributor),
	ivnp.WithVTLS(ivnp.VeilTransportConfig{
		TransportConfig: ivnp.TransportConfig{
			Enabled:    true,
			Bind:       bind,
			Advertised: adv,
		},
		SNIClasses:      veil.SNIClassUpdateApple | veil.SNIClassUpdateMS,
		DeniedProviders: veil.SNIProviderGoogle,
		AllowMITMBypass: true,
		ShortID:         "0102030405060708",
	}),
	ivnp.WithVQUIC(ivnp.VeilTransportConfig{
		TransportConfig: ivnp.TransportConfig{
			Enabled:    true,
			Bind:       bind,
			Advertised: adv,
		},
		SNIClasses: veil.SNIClassWebAssets | veil.SNIClassDevRegistry,
		ShortID:    "0102030405060708",
	}),
)
```

Equivalent INI (`[vtls]`, `[vquic]`, and `share_port = true`):

```ini
[network]
id = 105
profile = dedicated

[ntcp2]
enabled = true
bind_host = 0.0.0.0
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true

[ssu2]
enabled = true
bind_host = 0.0.0.0
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true

[vtls]
enabled = true
bind_host = 0.0.0.0
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true
auto_pin_sni = true
; sni_classes = update-apple,update-ms
; sni_slots = 0f
; denied_providers = google
; allow_mitm_bypass = false
short_id = 0102030405060708

[vquic]
enabled = true
bind_host = 0.0.0.0
bind_port = 443
advertise_host = 203.0.113.10
advertise_port = 443
share_port = true
auto_pin_sni = true
short_id = 0102030405060708
```

Enabling `[vtls]` or `[vquic]` on `netId = 2` or `profile = public` is rejected by default so public `RouterInfo` records never leak Veil addresses. Pass `[network] allow_veil = true|false` (or `WithAllowVeil()` / `WithDisallowVeil()` in Go) to override that default.
