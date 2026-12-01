# Changelog

This file records the observable changes of each `IVNP` release. The release workflow [`.github/workflows/release.yml`](.github/workflows/release.yml) publishes curated notes from `docs/releases/<tag>.md` when present and otherwise extracts the matching section from this file. A tag containing a hyphen (such as `v0.8.1-rc.1`) publishes a pre-release.

## [v0.8.2] - 2026-12-01

This release adds opt-in bounded transit participation, dual-stack IPv6 transport binding, environment variable parity for router advertisement flags, and public-I2P-aligned floodfill K and Sybil bounds to the dedicated-network crawler in `cmd/ivnp-reseed`.

### Dedicated Reseed & Dual-Homed Floodfill (`cmd/ivnp-reseed`)
- **Opt-in bounded dedicated transit (`cmd/ivnp-reseed/main.go`, `cmd/ivnp-reseed/dedicated.go`)**:
  - Added `-dedicated-transit`, `-dedicated-max-transit-tunnels` (default `256`), `-dedicated-max-transit-bps` (default `4 MiB/s`), and `-dedicated-max-sessions` (default `64`) flags with matching `RESEED_DEDICATED_*` environment variables so a single `ivnp-reseed` deployment can co-host a dedicated floodfill and bounded transit router while keeping transit strictly disabled on public `netId = 2`.
- **Dual-stack IPv6 sockets and router env parity (`cmd/ivnp-reseed/main.go`, `cmd/ivnp-reseed/dedicated.go`, `cmd/ivnp-reseed/advertise_test.go`)**:
  - Added `-router-ipv6` (`RESEED_ROUTER_IPV6`) to bind embedded transports on `[::]` and added `RESEED_ROUTER_PORT` and `RESEED_ROUTER_ADVERTISE_PORT` environment variable fallbacks matching `-router-port` and `-router-advertise-port`.
- **Public-aligned dedicated NetDB and tunnel defaults (`cmd/ivnp-reseed/dedicated.go`, `cmd/ivnp-reseed/dedicated_reseed_test.go`)**:
  - Initialized dedicated crawler routers from `ConfigurationDefaultOperatingForProfile(Dedicated)` and aligned floodfill replication and Sybil bounds with public I2P (`RouterInfoFloodfillK = 5`, `LeaseSetFloodfillK = 4`, `BucketSubnetQuota = 2`, `IPRestriction = 2`) while retaining `MinRouters = 1` and `Hops = 1` for initial bootstrap resilience.

## [v0.8.1] - 2026-11-30

This release fixes a deterministic test race in `ConnectedUDPSocket` idle-sweep verification, stamps `ivnpd -version` automatically from Go VCS build info, and introduces a reproducible SLSA v1.0 Build Level 2 release pipeline publishing prebuilt `ivnpd` binaries with checksums and Sigstore provenance attestations.

### CI & Daemon Build Reliability
- **Deterministic `ConnectedUDPSocket` idle-sweep test (`dataplane/internal/router/connected_udp_test.go`)**:
  - Drains echoed loopback UDP replies from `echo2` and `echo3` via `ReadMsgUDPAddrPort` before advancing the synthetic test clock past `IdleTimeout`, eliminating a race where a late `readPeerLoop` packet could stamp `lastUsed` with the advanced timestamp.
- **Automatic VCS version stamping (`cmd/ivnpd/main.go`, `cmd/ivnpd/main_test.go`)**:
  - Resolves `ivnpd -version` from `runtime/debug.ReadBuildInfo().Main.Version` when `-ldflags "-X main.version=..."` is unset, so clean tagged builds and `go install gosuda.org/ivnp/cmd/ivnpd@v0.8.1` report the exact release tag without impure build flags.

### Reproducible SLSA v1.0 L2 Release Pipeline & Prebuilt Binaries
- **Deterministic build script (`scripts/repro-build.sh`)**:
  - Scrubs ambient environment variables (`env -i`), pins the Go toolchain from `go.mod`, sets `CGO_ENABLED=0`, `-trimpath`, `-mod=readonly`, `-pgo=off`, `-buildvcs=true`, `-ldflags="-s -w -buildid="`, and locks per-OS microarchitecture levels (`GOAMD64` / `GOARM64`).
- **SLSA v1.0 Build Level 2 GitHub Actions release workflow (`.github/workflows/release.yml`)**:
  - Cross-compiles six static `ivnpd` archives (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `windows/arm64`) with embedded WebUI assets on GitHub-hosted `ubuntu-24.04` runners.
  - Verifies clean-room byte-for-byte binary reproducibility inside every matrix build job by cloning `HEAD` and tags into a fresh workspace with an empty `GOCACHE` and asserting identical SHA-256 digests.
  - Packages reproducible `.tar.gz` and `.zip` archives using `SOURCE_DATE_EPOCH`, publishes `SHA256SUMS` and `ivnpd-<tag>.sigstore.json`, generates SLSA v1.0 Build Level 2 provenance via `actions/attest-build-provenance`, verifies every subject with `gh attestation verify --deny-self-hosted-runners`, and appends direct attestation record links to the published release notes.
- **Release notes system (`CHANGELOG.md`, `docs/releases/`, `scripts/extract-release-notes.sh`)**:
  - Prefers curated `docs/releases/<tag>.md` notes when present, falls back to extracting the matching `CHANGELOG.md` section, and rewrites relative Markdown links to target the built commit on GitHub.

## [v0.8.0] - 2026-11-30

This release streamlines the embedded `gosuda.org/ivnp` Go API with a unified multi-network configuration model, automatic router network and profile inheritance on destinations, a dedicated `gosuda.org/ivnp/veil` sub-facade, and bidirectional network/tunnel policy controls across L3, L4, L5, and L8.

### Public Go API & Veil Sub-Facade
- Unified router configuration on `RouterConfig.Networks` with required-primary `NewRouterConfig(primary, extra...)`, symmetric `I2PNetwork`/`IVNPNetwork` and `I2PRouterConfig`/`IVNPRouterConfig` presets, and composable `RouterOption` modifiers (`WithAllNetworks`, `WithNetwork`, `WithPersistence`, `WithSharedPorts`).
- Made `DefaultDestinationConfig(opts...)` inherit all configured router networks (`DefaultNetwork` first; restrict with `WithNetworks(...)`) and each network's `NetworkProfile` tunnel defaults automatically, removing `IVNPDestinationConfig`.
- Added `Destination.ListenStream`/`ListenNetwork`, `ivnp.ConnInfo(conn)`, `StreamInfo.RemoteSigningKey()`, `ParseDestinationPublicKey`, and `CloseWrite()` on streams; replaced `Router.Node()` with `Router.Metrics(network)`.
- Moved advanced Veil SNI catalog, class mask, slot bitset, and fallback policy helpers into the L8 sub-facade [`gosuda.org/ivnp/veil`](veil/veil.go).
- Replaced `WithListenAddress`/`WithAdvertisedAddress` with `WithListen`/`WithListenTCP`/`WithListenUDP` and `WithAdvertise`/`WithAdvertiseTCP`/`WithAdvertiseUDP` with order-independent `SharePort` propagation.

### Policy Neutrality & Bidirectional Safety Guards
- Removed `netId = 2` default-network priority in `resolveDefaultNetwork` and ensured exact bound network names take precedence over generic `"ivnp"`/`"stream"` aliases.
- Made `PeerAddressPolicy` (`WithPeerAddressPolicy`), `VeilPolicy` (`WithAllowVeil`/`WithDisallowVeil`), `TunnelPolicy.ZeroHop` (`WithAllowZeroHop`/`WithDisallowZeroHop`), and default destination bandwidth (`WithDefaultBandwidth`) bidirectionally configurable on any network while preserving public-I2P fail-safe defaults and dedicated throughput profiles.

## [v0.7.0] - 2026-11-30

This release adds opt-in per-destination `PathPolicy` (`PathRelayed`, `PathDirectFirst`, `PathDirectOutbound`), dataplane probe-route Happy Eyeballs dialing, manual `RouterInfo` bootstrap APIs in `ivnpd` and `cmd/ivnp-reseed`, and live dedicated `netId = 105` reseed crawling.

- Added `PathMode` (`PathRelayed`, `PathDirectFirst`, `PathDirectOutbound`), `DestinationOption` modifiers (`WithHops`, `WithDirectFirst`, `WithDirectOutbound`, and `~On` variants), and auxiliary 0-hop direct circuits with relayed backup fallback.
- Added manual peer registration (`POST /peers/import`, `POST /router-info`) and signed local `RouterInfo` export (`GET /router-info`) to both `ivnpd` Control/WebUI APIs and `cmd/ivnp-reseed` (`-admin-listen`).
- Enabled live dedicated floodfill crawling (`-dedicated-crawl`) in `cmd/ivnp-reseed` sharing `-router-port` via `SharedPortMux` and defaulted `IVNPNetwork()` to `OfficialIVNPReseedURL`.

## [v0.6.0] - 2026-11-29

This release fixes SSU2 interoperability with public Java I2P and `i2pd` routers behind NAT, introduces `NetworkProfileClient` outbound-only mode, zero-hop private tunnels, persistent SSU2 `NewToken` warm starts, and cold-start/bootstrap optimizations.

- Published canonical `"SSU2"` transport styles with unpublished address-family `caps` and added 12 signed SSU2 golden wire fixtures.
- Added `NetworkProfileClient` (`0-hop out / 1-hop in`), `ConnectedUDPSocket` outbound-only SSU2 mode, `DestinationConfig.DialOnly`, and persistent `ssu2.tokens` warm reconnects.
- Parallelized NetDB loading, NAT/reseed ingestion, and exploratory tunnel provisioning; rejected legacy 528-byte `VariableTunnelBuild` transit requests while retaining 218-byte `ShortTunnelBuild` (Proposal 157).
