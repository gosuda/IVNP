package router

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

var ErrLocalRouterInfoOptions = errors.New("router: invalid local RouterInfo options")

// LocalRouterInfoConfig configures the concrete LocalInfo implementation used
// by an embedded router. Local may own either a modern RouterIdentity or a
// legacy Destination. NetworkID is explicit, including network zero.
// Options extend the generated netId and optional router.version properties;
// callers must not supply duplicate property keys.
type LocalRouterInfoConfig struct {
	Local                       foundation.LocalIdentityOwner
	Database                    *controlplanenetdb.Database
	Clock                       dataplane.RouterClock
	NetworkID                   uint32
	Floodfill                   bool
	NoTransit                   bool
	BandwidthRateBytesPerSecond int
	RouterVersion               string
	// Reachability is the initial advertised capability. A statically
	// configured advertised endpoint is an operator's assertion of public
	// reachability; zero keeps the unknown state until NAT mapping or a peer
	// test result reports otherwise.
	Reachability Reachability
	Peers        []foundation.Hash
	Options      []MappingOption
	Metrics      *observability.Registry
}

// LocalRouterInfo is a concrete local RouterInfo owner. It atomically turns
// published transport addresses and reachability into signed RouterInfo bytes,
// retains an immutable snapshot, and admits each successful publication into
// the supplied local netdb.
type LocalRouterInfo struct {
	info *controlplanenetdb.LocalRouterInfo
	// +checklocks:mu
	database *controlplanenetdb.Database
	clock    dataplane.RouterClock
	// +checklocks:mu
	metrics *observability.Registry

	mu sync.Mutex
	// +checklocks:mu
	addresses []PublishedAddress
	// +checklocks:mu
	peers []foundation.Hash
	// +checklocks:mu
	baseOptions []foundation.MappingEntry
	// +checklocks:mu
	floodfill bool
	// +checklocks:mu
	noTransit bool
	// +checklocks:mu
	bandwidth byte
	// +checklocks:mu
	reachability Reachability
}

// NewLocalRouterInfo constructs a local RouterInfo owner without publishing or
// performing network I/O. Database may be nil for callers that only need
// signed snapshots; an embedded router should pass its active netdb.Database.
func NewLocalRouterInfo(config LocalRouterInfoConfig) (*LocalRouterInfo, error) {
	if config.Clock == nil {
		config.Clock = dataplane.RouterWallClock{}
	}
	baseOptions, err := localRouterBaseOptions(config.NetworkID, config.RouterVersion, config.Options)
	if err != nil {
		return nil, err
	}
	bandwidth := localRouterBandwidthCapability(config.BandwidthRateBytesPerSecond)
	initialOptions, err := localRouterCapabilities(baseOptions, config.Reachability, config.Floodfill, config.NoTransit, bandwidth)
	if err != nil {
		return nil, err
	}
	contacts := controlplanenetdb.RouterInfoContacts{
		Peers:   append([]foundation.Hash(nil), config.Peers...),
		Options: initialOptions,
	}
	info, err := controlplanenetdb.NewLocalRouterInfo(controlplanenetdb.LocalRouterInfoConfig{
		Local:    config.Local,
		Contacts: contacts,
	})
	if err != nil {
		return nil, err
	}
	return &LocalRouterInfo{
		info:         info,
		database:     config.Database,
		clock:        config.Clock,
		metrics:      config.Metrics,
		peers:        append([]foundation.Hash(nil), config.Peers...),
		floodfill:    config.Floodfill,
		noTransit:    config.NoTransit,
		reachability: config.Reachability,
		bandwidth:    bandwidth,
		baseOptions:  cloneI2PMappingEntries(baseOptions),
	}, nil
}

// Hash returns the immutable local RouterIdentity hash.
func (l *LocalRouterInfo) Hash() foundation.Hash { return l.info.Hash() }

// ReleaseSensitive wipes the owned signing key after publication has stopped.
func (l *LocalRouterInfo) ReleaseSensitive() {
	if l != nil {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.info.ReleaseSensitive()
	}
}

// Sign returns an authenticated signature for a native router transport
// control message using this local RouterInfo's immutable signing key.
func (l *LocalRouterInfo) Sign(message []byte) []byte {
	return l.info.Sign(message)
}

// Snapshot returns the last signed RouterInfo, or its zero value before the
// first successful publication or after contact data changes.
func (l *LocalRouterInfo) Snapshot() foundation.NetworkDatabaseRouterInfo {
	info, ok := l.info.Snapshot()
	if !ok {
		return foundation.NetworkDatabaseRouterInfo{}
	}
	return info
}

// ReplaceAddresses atomically replaces locally advertised transport addresses.
// It does not infer reachability from a listener bind; callers must report it
// separately through SetReachability before Publish.
func (l *LocalRouterInfo) ReplaceAddresses(addresses []PublishedAddress) error {
	owned := clonePublishedAddresses(addresses)
	l.mu.Lock()
	defer l.mu.Unlock()
	contacts, err := l.contactsLocked(owned, l.reachability)
	if err != nil {
		return err
	}
	if err = l.info.ReplaceContacts(contacts); err != nil {
		return err
	}
	l.addresses = owned
	return nil
}

// SetReachability changes only the advertised RouterInfo capability. A later
// Publish signs the new state; socket binding by itself never calls this method.
func (l *LocalRouterInfo) SetReachability(reachability Reachability) {
	l.mu.Lock()
	defer l.mu.Unlock()
	contacts, err := l.contactsLocked(l.addresses, reachability)
	if err != nil {
		return
	}
	if l.info.ReplaceContacts(contacts) != nil {
		return
	}
	l.reachability = reachability
	if l.metrics != nil {
		if reachability == ReachabilityReachable {
			l.metrics.SetRouterReachable(1)
		} else {
			l.metrics.SetRouterReachable(0)
		}
	}
}

// PromoteReachabilityUnlessFirewalled promotes ReachabilityUnknown to
// ReachabilityReachable while preserving an already-set ReachabilityFirewalled
// or ReachabilityReachable state atomically under l.mu.
func (l *LocalRouterInfo) PromoteReachabilityUnlessFirewalled() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.reachability != ReachabilityUnknown {
		return
	}
	contacts, err := l.contactsLocked(l.addresses, ReachabilityReachable)
	if err != nil {
		return
	}
	if l.info.ReplaceContacts(contacts) != nil {
		return
	}
	l.reachability = ReachabilityReachable
	if l.metrics != nil {
		l.metrics.SetRouterReachable(1)
	}
}

// SetReachabilityAndPublish atomically updates reachability, signs the new
// RouterInfo via ReplaceContactsAndPublish, and admits it to the local netdb
// without exposing an intermediate empty Snapshot window.
func (l *LocalRouterInfo) SetReachabilityAndPublish(ctx context.Context, reachability Reachability) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	contacts, err := l.contactsLocked(l.addresses, reachability)
	if err != nil {
		return err
	}
	now := uint64(l.clock.Now().UnixMilli())
	staged, err := l.info.StageContactsAndSign(contacts, now)
	if err != nil {
		return err
	}
	if l.database != nil {
		if err = l.database.AdmitRouterInfo(staged.Info(), false, now); err != nil {
			return err
		}
	}
	if err = l.info.CommitStaged(staged); err != nil {
		return err
	}
	l.reachability = reachability
	if l.metrics != nil {
		if reachability == ReachabilityReachable {
			l.metrics.SetRouterReachable(1)
		} else {
			l.metrics.SetRouterReachable(0)
		}
	}
	return nil
}

// PromoteReachabilityUnlessFirewalledAndPublish atomically promotes
// ReachabilityUnknown to ReachabilityReachable, signs the updated RouterInfo,
// and admits it to the local netdb. Existing ReachabilityReachable or
// ReachabilityFirewalled states are preserved as a no-op.
func (l *LocalRouterInfo) PromoteReachabilityUnlessFirewalledAndPublish(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.reachability != ReachabilityUnknown {
		return nil
	}
	contacts, err := l.contactsLocked(l.addresses, ReachabilityReachable)
	if err != nil {
		return err
	}
	now := uint64(l.clock.Now().UnixMilli())
	staged, err := l.info.StageContactsAndSign(contacts, now)
	if err != nil {
		return err
	}
	if l.database != nil {
		if err = l.database.AdmitRouterInfo(staged.Info(), false, now); err != nil {
			return err
		}
	}
	if err = l.info.CommitStaged(staged); err != nil {
		return err
	}
	l.reachability = ReachabilityReachable
	if l.metrics != nil {
		l.metrics.SetRouterReachable(1)
	}
	return nil
}

// SetNoTransit updates whether the router advertises non-transit capabilities
// ('K' bandwidth and 'H' hidden) in its RouterInfo. Returns true when the state
// changed so callers can trigger immediate re-publication.
func (l *LocalRouterInfo) SetNoTransit(noTransit bool) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.noTransit == noTransit {
		return false
	}
	prev := l.noTransit
	l.noTransit = noTransit
	contacts, err := l.contactsLocked(l.addresses, l.reachability)
	if err != nil {
		l.noTransit = prev
		return false
	}
	if l.info.ReplaceContacts(contacts) != nil {
		l.noTransit = prev
		return false
	}
	return true
}

// Reachability returns the current capability owned by LocalRouterInfo.
func (l *LocalRouterInfo) Reachability() Reachability {
	if l == nil {
		return ReachabilityUnknown
	}
	l.mu.Lock()
	value := l.reachability
	l.mu.Unlock()
	return value
}

// Publish signs the current local RouterInfo and admits it to the configured
// netdb. Its published timestamp is obtained once from the configured Clock.
func (l *LocalRouterInfo) Publish(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := uint64(l.clock.Now().UnixMilli())
	staged, err := l.info.StagePublish(now)
	if err != nil {
		return err
	}
	if l.database != nil {
		if err = l.database.AdmitRouterInfo(staged.Info(), false, now); err != nil {
			return err
		}
	}
	return l.info.CommitStaged(staged)
}

// UpdateSSU2Introducers atomically replaces only SSU/SSU2 introducer options
// and publishes the resulting signed RouterInfo. Callers cannot mutate the
// local address snapshot directly, avoiding competing publication owners.
func (l *LocalRouterInfo) UpdateSSU2Introducers(ctx context.Context, leases []dataplane.RouterSSU2Introducer) error {
	if ctx ==
		nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	owned := append([]dataplane.RouterSSU2Introducer(nil), leases...)
	if len(owned) > 3 {
		return ErrLocalRouterInfoOptions
	}
	sort.Slice(owned, func(left, right int) bool { return owned[left].RelayTag < owned[right].RelayTag })
	for index, lease := range owned {
		updateSSU2IntroducersRejected := lease.RelayTag == 0 || !lease.Expiration.After(l.clock.Now())
		if !updateSSU2IntroducersRejected {
			updateSSU2IntroducersRejected = (index > 0 && lease.RelayTag == owned[index-1].RelayTag)
		}
		if updateSSU2IntroducersRejected {
			return ErrLocalRouterInfoOptions
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	addresses := clonePublishedAddresses(l.addresses)
	for index := range addresses {
		if addresses[index].Transport != "SSU" && addresses[index].Transport != "SSU2" {
			continue
		}
		options := addresses[index].Options[:0]
		for _, option := range addresses[index].Options {
			if len(option.Key) == 3 && option.Key[:2] == "ih" && option.Key[2] >= '0' && option.Key[2] <= '2' {
				continue
			}
			updateSSU2IntroducersRejected := len(option.Key) == 5 && (option.Key[:4] == "itag" || option.Key[:4] == "iexp") &&
				option.Key[4] >= '0'
			if updateSSU2IntroducersRejected {
				updateSSU2IntroducersRejected = option.Key[4] <= '2'
			}
			if updateSSU2IntroducersRejected {
				continue
			}
			options = append(options, option)
		}
		for leaseIndex, lease := range owned {
			slot := strconv.Itoa(leaseIndex)
			options = append(options,
				MappingOption{Key: "ih" + slot, Value: foundation.EncodeI2PBase64(lease.Peer[:])},
				MappingOption{Key: "itag" + slot, Value: strconv.FormatUint(uint64(lease.RelayTag), 10)},
				MappingOption{Key: "iexp" + slot, Value: strconv.FormatInt(lease.Expiration.Unix(), 10)},
			)
		}
		addresses[index].Options = append([]MappingOption(nil), options...)
	}
	contacts, err := l.contactsLocked(addresses, l.reachability)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	now := uint64(l.clock.Now().UnixMilli())
	staged, err := l.info.StageContactsAndSign(contacts, now)
	if err != nil {
		return err
	}
	if l.database != nil {
		if err = l.database.AdmitRouterInfo(staged.Info(), false, now); err != nil {
			return err
		}
	}
	if err = l.info.CommitStaged(staged); err != nil {
		return err
	}
	l.addresses = addresses
	return nil
}

// UpdateTransportEndpointsAndPublish atomically updates advertised host/port
// options for the named uppercase transport styles ("NTCP2", "SSU2", "VTLS",
// "VQUIC"), strips family-only unpublished caps ('4'/'6'), promotes
// Reachability to ReachabilityReachable when transitioning from Unknown or
// Firewalled, signs a fresh RouterInfo snapshot, and admits it into the local
// NetDB under a single l.mu hold so concurrent readers never observe an empty
// snapshot.
func (l *LocalRouterInfo) UpdateTransportEndpointsAndPublish(ctx context.Context, updates map[string]netip.AddrPort) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if len(updates) == 0 {
		return false, ErrLocalRouterInfoOptions
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	addresses := clonePublishedAddresses(l.addresses)
	matched := make(map[string]bool, len(updates))
	for index := range addresses {
		style := addresses[index].Transport
		targetStyle := style
		if targetStyle == "SSU" {
			targetStyle = "SSU2"
		}
		endpoint, ok := updates[targetStyle]
		if !ok {
			continue
		}
		matched[targetStyle] = true
		options := make([]MappingOption, 0, len(addresses[index].Options)+2)
		for _, option := range addresses[index].Options {
			switch option.Key {
			case "host", "port":
				continue
			case "caps":
				cleaned := stripLocalFamilyCaps(option.Value)
				if cleaned != "" {
					options = append(options, MappingOption{Key: "caps", Value: cleaned})
				}
			default:
				options = append(options, option)
			}
		}
		options = append(options,
			MappingOption{Key: "host", Value: endpoint.Addr().Unmap().String()},
			MappingOption{Key: "port", Value: strconv.Itoa(int(endpoint.Port()))},
		)
		addresses[index].Options = options
	}
	for style := range updates {
		if !matched[style] {
			return false, ErrLocalRouterInfoOptions
		}
	}
	nextReachability := l.reachability
	if nextReachability == ReachabilityUnknown || nextReachability == ReachabilityFirewalled {
		nextReachability = ReachabilityReachable
	}
	contacts, err := l.contactsLocked(addresses, nextReachability)
	if err != nil {
		return false, err
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	now := uint64(l.clock.Now().UnixMilli())
	staged, err := l.info.StageContactsAndSign(contacts, now)
	if err != nil {
		return false, err
	}
	if l.database != nil {
		if err = l.database.AdmitRouterInfo(staged.Info(), false, now); err != nil {
			return false, err
		}
	}
	if err = l.info.CommitStaged(staged); err != nil {
		return false, err
	}
	l.addresses = addresses
	l.reachability = nextReachability
	if l.metrics != nil {
		if l.reachability == ReachabilityReachable {
			l.metrics.SetRouterReachable(1)
		} else {
			l.metrics.SetRouterReachable(0)
		}
	}
	return true, nil
}

type reachabilityUpdateMode uint8

const (
	reachabilityModeSet reachabilityUpdateMode = iota
	reachabilityModePreserve
	reachabilityModePromoteUnlessFirewalled
)

// ReplaceAddressesPreservingIntroducersAndPublish atomically replaces the
// published address set and reachability while preserving any active SSU/SSU2
// introducer options (ih*, itag*, iexp*) currently installed on the router,
// signs a fresh RouterInfo, and admits it into NetDB under one l.mu hold.
func (l *LocalRouterInfo) ReplaceAddressesPreservingIntroducersAndPublish(ctx context.Context, addresses []PublishedAddress, reachability Reachability) error {
	return l.replaceAddressesPreservingIntroducersAndPublish(ctx, addresses, reachability, reachabilityModeSet)
}

// ReplaceAddressesPreservingStateAndPublish atomically replaces the published
// address set while preserving active SSU/SSU2 introducer options and the
// current reachability state (such as an SSU2 Peer Test verdict) under one
// l.mu hold.
func (l *LocalRouterInfo) ReplaceAddressesPreservingStateAndPublish(ctx context.Context, addresses []PublishedAddress) error {
	return l.replaceAddressesPreservingIntroducersAndPublish(ctx, addresses, ReachabilityUnknown, reachabilityModePreserve)
}

// ReplaceAddressesPromotingUnlessFirewalledAndPublish atomically replaces the
// published address set while preserving active SSU/SSU2 introducer options,
// promoting ReachabilityUnknown to ReachabilityReachable without clobbering an
// already-verified ReachabilityFirewalled verdict.
func (l *LocalRouterInfo) ReplaceAddressesPromotingUnlessFirewalledAndPublish(ctx context.Context, addresses []PublishedAddress) error {
	return l.replaceAddressesPreservingIntroducersAndPublish(ctx, addresses, ReachabilityReachable, reachabilityModePromoteUnlessFirewalled)
}

func (l *LocalRouterInfo) replaceAddressesPreservingIntroducersAndPublish(ctx context.Context, addresses []PublishedAddress, reachability Reachability, mode reachabilityUpdateMode) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var existingIntroducers []MappingOption
	for _, current := range l.addresses {
		if current.Transport != "SSU" && current.Transport != "SSU2" {
			continue
		}
		for _, opt := range current.Options {
			if isSSU2IntroducerOption(opt.Key) {
				existingIntroducers = append(existingIntroducers, opt)
			}
		}
		if len(existingIntroducers) != 0 {
			break
		}
	}
	cloned := clonePublishedAddresses(addresses)
	if len(existingIntroducers) != 0 {
		for index := range cloned {
			if cloned[index].Transport != "SSU" && cloned[index].Transport != "SSU2" {
				continue
			}
			filtered := make([]MappingOption, 0, len(cloned[index].Options)+len(existingIntroducers))
			for _, opt := range cloned[index].Options {
				if isSSU2IntroducerOption(opt.Key) {
					continue
				}
				filtered = append(filtered, opt)
			}
			filtered = append(filtered, existingIntroducers...)
			cloned[index].Options = filtered
		}
	}
	nextReachability := l.reachability
	switch mode {
	case reachabilityModeSet:
		nextReachability = reachability
	case reachabilityModePromoteUnlessFirewalled:
		if nextReachability == ReachabilityUnknown {
			nextReachability = ReachabilityReachable
		}
	}
	contacts, err := l.contactsLocked(cloned, nextReachability)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	now := uint64(l.clock.Now().UnixMilli())
	staged, err := l.info.StageContactsAndSign(contacts, now)
	if err != nil {
		return err
	}
	if l.database != nil {
		if err = l.database.AdmitRouterInfo(staged.Info(), false, now); err != nil {
			return err
		}
	}
	if err = l.info.CommitStaged(staged); err != nil {
		return err
	}
	l.addresses = cloned
	l.reachability = nextReachability
	if l.metrics != nil {
		if l.reachability == ReachabilityReachable {
			l.metrics.SetRouterReachable(1)
		} else {
			l.metrics.SetRouterReachable(0)
		}
	}
	return nil
}

func isSSU2IntroducerOption(key string) bool {
	if len(key) == 3 && key[:2] == "ih" && key[2] >= '0' && key[2] <= '2' {
		return true
	}
	return len(key) == 5 && (key[:4] == "itag" || key[:4] == "iexp") && key[4] >= '0' && key[4] <= '2'
}

func stripLocalFamilyCaps(caps string) string {
	var b strings.Builder
	b.Grow(len(caps))
	for i := range len(caps) {
		if caps[i] == '4' || caps[i] == '6' {
			continue
		}
		b.WriteByte(caps[i])
	}
	return b.String()
}

// +checklocks:l.mu
func (l *LocalRouterInfo) contactsLocked(addresses []PublishedAddress, reachability Reachability) (controlplanenetdb.RouterInfoContacts, error) {
	options, err := localRouterCapabilities(l.baseOptions, reachability, l.floodfill, l.noTransit, l.bandwidth)
	if err != nil {
		return controlplanenetdb.RouterInfoContacts{}, err
	}
	contacts := controlplanenetdb.RouterInfoContacts{
		Addresses: make([]controlplanenetdb.LocalRouterAddress, len(addresses)),
		Peers:     append([]foundation.Hash(nil), l.peers...),
		Options:   options,
	}
	for index, address := range addresses {
		options, err := mappingOptions(address.Options)
		if err != nil {
			return controlplanenetdb.RouterInfoContacts{}, err
		}
		if len(address.Transport) == 0 || len(address.Transport) > 255 {
			return controlplanenetdb.RouterInfoContacts{}, ErrLocalRouterInfoOptions
		}
		contacts.Addresses[index] = controlplanenetdb.LocalRouterAddress{
			Cost:           address.Cost,
			TransportStyle: []byte(address.Transport),
			Options:        options,
		}
	}
	return contacts, nil
}

func localRouterBaseOptions(networkID uint32, version string, options []MappingOption) ([]foundation.MappingEntry, error) {
	entries := make([]foundation.MappingEntry, 0, len(options)+2)
	entries = append(entries, foundation.MappingEntry{Key: []byte("netId"), Value: []byte(strconv.FormatUint(uint64(networkID), 10))})
	if version != "" {
		entries = append(entries, foundation.MappingEntry{Key: []byte("router.version"), Value: []byte(version)})
	}
	for _, option := range options {
		if option.Key == "caps" {
			return nil, ErrLocalRouterInfoOptions
		}
		entries = append(entries, foundation.MappingEntry{Key: []byte(option.Key), Value: []byte(option.Value)})
	}
	return canonicalMappingEntries(entries)
}

func localRouterCapabilities(base []foundation.MappingEntry, reachability Reachability, floodfill, noTransit bool, bandwidth byte) ([]foundation.MappingEntry, error) {
	entries := cloneI2PMappingEntries(base)
	if reachability == ReachabilityUnknown {
		if !noTransit {
			return entries, nil
		}
		entries = append(entries, foundation.MappingEntry{Key: []byte("caps"), Value: []byte("KHU")})
		return canonicalMappingEntries(entries)
	}
	capabilities := make([]byte, 0, 4)
	if noTransit {
		bandwidth = 'K'
	}
	capabilities = append(capabilities, bandwidth)
	if noTransit {
		capabilities = append(capabilities, 'H')
	}
	if floodfill && reachability == ReachabilityReachable {
		capabilities = append(capabilities, 'f')
	}
	if reachability == ReachabilityFirewalled {
		capabilities = append(capabilities, 'U')
	} else {
		capabilities = append(capabilities, 'R')
	}
	entries = append(entries, foundation.MappingEntry{Key: []byte("caps"), Value: capabilities})
	return canonicalMappingEntries(entries)
}

func localRouterBandwidthCapability(bytesPerSecond int) byte {
	kibibytes := bytesPerSecond / 1024
	switch {
	case kibibytes < 12:
		return 'K'
	case kibibytes <= 48:
		return 'L'
	case kibibytes <= 64:
		return 'M'
	case kibibytes <= 128:
		return 'N'
	case kibibytes <= 256:
		return 'O'
	case kibibytes <= 2000:
		return 'P'
	default:
		return 'X'
	}
}

func mappingOptions(options []MappingOption) ([]foundation.MappingEntry, error) {
	entries := make([]foundation.MappingEntry, len(options))
	for index, option := range options {
		entries[index] = foundation.MappingEntry{Key: []byte(option.Key), Value: []byte(option.Value)}
	}
	return canonicalMappingEntries(entries)
}

func canonicalMappingEntries(entries []foundation.MappingEntry) ([]foundation.MappingEntry, error) {
	owned := cloneI2PMappingEntries(entries)
	sort.Slice(owned, func(left, right int) bool {
		return bytes.Compare(owned[left].Key, owned[right].Key) < 0
	})
	if _, err := foundation.MappingEncodedLen(owned); err != nil {
		return nil, err
	}
	return owned, nil
}

func cloneI2PMappingEntries(entries []foundation.MappingEntry) []foundation.MappingEntry {
	owned := make([]foundation.MappingEntry, len(entries))
	for index, entry := range entries {
		owned[index] = foundation.MappingEntry{
			Key:   append([]byte(nil), entry.Key...),
			Value: append([]byte(nil), entry.Value...),
		}
	}
	return owned
}

func clonePublishedAddresses(addresses []PublishedAddress) []PublishedAddress {
	owned := make([]PublishedAddress, len(addresses))
	for index, address := range addresses {
		owned[index].Transport = address.Transport
		owned[index].Cost = address.Cost
		owned[index].Options = append([]MappingOption(nil), address.Options...)
	}
	return owned
}
