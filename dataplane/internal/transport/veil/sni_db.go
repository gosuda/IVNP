// Package veil provides shared XTLS's REALITY-inspired TLS 1.3 handshake
// primitives, authentication tokens, replay protection, versioned bitset SNI
// catalogs, anti-open-proxy fallback throttling, and a session-affinity
// timing-aware SNI picker for IVNP's VTLS and VQUIC dedicated-network transports.
package veil

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SNIDBVersion is the append-only version of the built-in SNI catalog.
// Existing SlotIDs are permanent and never reordered or reused across versions;
// retired entries keep their slot marked with FlagDeprecated.
const (
	SNIDBVersion     uint16 = 1
	MaxSNISlots             = 128
	sniSlotBitsetLen        = MaxSNISlots / 8 // 16 bytes = [2]uint64
)

var (
	ErrInvalidClassMask  = errors.New("veil: invalid SNI class mask")
	ErrInvalidSlotBitset = errors.New("veil: invalid SNI slot bitset")
	ErrInvalidDBVersion  = errors.New("veil: invalid SNI database version")
)

// TransportKind selects which dedicated transport an SNI profile is chosen for.
type TransportKind uint8

const (
	TransportVTLS TransportKind = iota + 1
	TransportVQUIC
)

func (k TransportKind) String() string {
	switch k {
	case TransportVTLS:
		return "VTLS"
	case TransportVQUIC:
		return "VQUIC"
	default:
		return "unknown"
	}
}

// SNIClassMask is a compact bitset partitioning camouflage domains by traffic
// behavior and operational purpose so relays can expose a narrow, coherent subset.
type SNIClassMask uint16

const (
	ClassUpdateApple      SNIClassMask = 1 << iota // Apple OS/software update CDN (Do-Not-Inspect core)
	ClassUpdateMS                                  // Microsoft 365 / Windows / VS update CDN (Do-Not-Inspect core)
	ClassUpdateOSS                                 // Open-source OS & kernel distribution
	ClassAppMedia                                  // Consumer media & app store sync (multi-vendor neutral)
	ClassWebAssets                                 // Static web fonts, JS, CSS CDNs
	ClassDevRegistry                               // Developer package & module registries
	ClassVendorBuckets                             // Vendor-owned read-only binary/S3 distribution hosts (exact match)
	ClassStandardsNet                              // Neutral standards & DoH infrastructure
	ClassPinnedEnterprise                          // Certificate-pinned Do-Not-Inspect hosts (1-shot MITM bypass / opt-in)

	// ClassAllDefault covers all general-purpose classes eligible for normal
	// relay auto-pinning (excluding ClassPinnedEnterprise, which is reserved for
	// explicit opt-in or one-shot MITM bypass probing).
	ClassAllDefault = ClassUpdateApple | ClassUpdateMS | ClassUpdateOSS |
		ClassAppMedia | ClassWebAssets | ClassDevRegistry |
		ClassVendorBuckets | ClassStandardsNet

	// ClassAll covers every defined bit in SNIDBVersion 1.
	ClassAll = ClassAllDefault | ClassPinnedEnterprise
)

// FormatHex encodes m as compact lowercase hex ("0" when empty).
func (m SNIClassMask) FormatHex() string {
	return strconv.FormatUint(uint64(m), 16)
}

// ParseSNIClassMask parses a lowercase/uppercase hex SNIClassMask string.
func ParseSNIClassMask(raw string) (SNIClassMask, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(raw), "0x"))
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(trimmed, 16, 16)
	if err != nil {
		return 0, ErrInvalidClassMask
	}
	return SNIClassMask(v), nil
}

// SNIProviderMask identifies the hosting vendor neutrally for optional policy
// filtering without privileging any single provider.
type SNIProviderMask uint16

const (
	ProviderApple SNIProviderMask = 1 << iota
	ProviderMicrosoft
	ProviderGoogle
	ProviderCloudflare
	ProviderFastly
	ProviderAWSVendor
	ProviderOSS
)

// SNIFlags describes transport capabilities and operational properties of an SNI slot.
type SNIFlags uint16

const (
	FlagTCP                  SNIFlags = 1 << iota // Supports TLS 1.3 over TCP (VTLS)
	FlagQUIC                                      // Supports QUIC v1 / HTTP/3 over UDP (VQUIC)
	FlagLikelyBypassMITM                          // Overlaps vendor SSL Inspection Do-Not-Inspect lists
	FlagHighVolumeNatural                         // Sustained multi-megabyte transfers match normal usage
	FlagVendorReadOnlyBucket                      // Verified vendor-controlled read-only binary bucket (no user uploads)
	FlagDeprecated                                // Append-only tombstone: retired in DeprecatedInVersion
)

// SNISlotBitset is a zero-allocation 128-bit bitset over permanent SlotIDs.
type SNISlotBitset [2]uint64

// Set marks slot as enabled (no-op if slot >= MaxSNISlots).
func (b *SNISlotBitset) Set(slot uint16) {
	if slot >= MaxSNISlots {
		return
	}
	b[slot/64] |= uint64(1) << (slot % 64)
}

// Clear clears slot (no-op if slot >= MaxSNISlots).
func (b *SNISlotBitset) Clear(slot uint16) {
	if slot >= MaxSNISlots {
		return
	}
	b[slot/64] &^= uint64(1) << (slot % 64)
}

// Has reports whether slot is set.
func (b SNISlotBitset) Has(slot uint16) bool {
	if slot >= MaxSNISlots {
		return false
	}
	return (b[slot/64] & (uint64(1) << (slot % 64))) != 0
}

// IsZero reports whether no bits are set.
func (b SNISlotBitset) IsZero() bool { return b[0] == 0 && b[1] == 0 }

// And returns the bitwise intersection of b and other.
func (b SNISlotBitset) And(other SNISlotBitset) SNISlotBitset {
	return SNISlotBitset{b[0] & other[0], b[1] & other[1]}
}

// Or returns the bitwise union of b and other.
func (b SNISlotBitset) Or(other SNISlotBitset) SNISlotBitset {
	return SNISlotBitset{b[0] | other[0], b[1] | other[1]}
}

// Count returns the number of enabled slots.
func (b SNISlotBitset) Count() int {
	return bits.OnesCount64(b[0]) + bits.OnesCount64(b[1])
}

// FormatHex encodes the bitset in little-endian byte order with trailing zero
// bytes omitted so low-numbered slots serialize to 1..8 bytes in RouterAddress.
func (b SNISlotBitset) FormatHex() string {
	var raw [sniSlotBitsetLen]byte
	binary.LittleEndian.PutUint64(raw[0:8], b[0])
	binary.LittleEndian.PutUint64(raw[8:16], b[1])
	end := sniSlotBitsetLen
	for end > 0 && raw[end-1] == 0 {
		end--
	}
	if end == 0 {
		return ""
	}
	return hex.EncodeToString(raw[:end])
}

// ParseSNISlotBitset decodes a little-endian hex bitset. Forward-compatible:
// extra bytes beyond MaxSNISlots from a newer DB version are ignored safely.
func ParseSNISlotBitset(raw string) (SNISlotBitset, error) {
	var out SNISlotBitset
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out, nil
	}
	if len(trimmed)%2 != 0 || len(trimmed) > 128 {
		return out, ErrInvalidSlotBitset
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return out, ErrInvalidSlotBitset
	}
	var buf [sniSlotBitsetLen]byte
	copy(buf[:], decoded) // truncates slots >= MaxSNISlots for forward compat
	out[0] = binary.LittleEndian.Uint64(buf[0:8])
	out[1] = binary.LittleEndian.Uint64(buf[8:16])
	return out, nil
}

// SNIProfile describes one append-only camouflage entry in the versioned DB.
type SNIProfile struct {
	SlotID              uint16
	AddedInVersion      uint16
	DeprecatedInVersion uint16
	Host                string
	FallbackAddr        string
	Class               SNIClassMask
	Provider            SNIProviderMask
	Flags               SNIFlags
	Cohort              string
	ALPN                []string
	Weight              int
	PeakStartHour       int
	PeakEndHour         int
	SessionTTL          time.Duration
	Cooldown            time.Duration
	CertChainBytes      int
}

// SupportsTCP reports whether this profile supports VTLS over TCP.
func (p SNIProfile) SupportsTCP() bool { return p.Flags&FlagTCP != 0 }

// SupportsQUIC reports whether this profile supports VQUIC over UDP.
func (p SNIProfile) SupportsQUIC() bool { return p.Flags&FlagQUIC != 0 }

// LikelyBypassMITM reports whether this host overlaps enterprise SSL-inspection
// Do-Not-Inspect exclusion lists.
func (p SNIProfile) LikelyBypassMITM() bool { return p.Flags&FlagLikelyBypassMITM != 0 }

// ActiveInVersion reports whether this slot existed and was not deprecated in version.
func (p SNIProfile) ActiveInVersion(version uint16) bool {
	if p.Flags&FlagDeprecated != 0 {
		return false
	}
	if version == 0 {
		return true
	}
	if p.AddedInVersion > version {
		return false
	}
	if p.DeprecatedInVersion != 0 && p.DeprecatedInVersion <= version {
		return false
	}
	return true
}

// MatchesTransport reports whether the profile supports the requested transport.
func (p SNIProfile) MatchesTransport(kind TransportKind) bool {
	switch kind {
	case TransportVTLS:
		return p.SupportsTCP()
	case TransportVQUIC:
		return p.SupportsQUIC()
	default:
		return false
	}
}

// InPeakWindow reports whether hour (0..23) falls in this profile's peak window.
func (p SNIProfile) InPeakWindow(hour int) bool {
	if p.PeakStartHour == 0 && p.PeakEndHour >= 24 {
		return true
	}
	if p.PeakStartHour <= p.PeakEndHour {
		return hour >= p.PeakStartHour && hour < p.PeakEndHour
	}
	return hour >= p.PeakStartHour || hour < p.PeakEndHour
}

// SNIServerPolicy defines the narrow, coherent SNI subset a relay accepts and
// advertises in RouterAddress (dv, sc, sb, optional sni) plus its pinned fallback.
type SNIServerPolicy struct {
	DBVersion    uint16
	Classes      SNIClassMask
	Slots        SNISlotBitset
	CustomSNIs   []string
	FallbackAddr string
}

// IsRestricted reports whether this policy constrains accepted SNIs.
func (p SNIServerPolicy) IsRestricted() bool {
	return p.Classes != 0 || !p.Slots.IsZero() || len(p.CustomSNIs) > 0
}

// AllowsHost checks in O(1) whether host is admitted for kind under this policy.
func (p SNIServerPolicy) AllowsHost(host string, kind TransportKind) bool {
	needle := strings.ToLower(strings.TrimSpace(host))
	if needle == "" {
		return false
	}
	for _, custom := range p.CustomSNIs {
		if strings.ToLower(strings.TrimSpace(custom)) == needle {
			return true
		}
	}
	if idx, ok := sniIndexByHost[needle]; ok {
		entry := defaultSNIDatabase[idx]
		if !entry.MatchesTransport(kind) || !entry.ActiveInVersion(p.DBVersion) {
			return false
		}
		if p.Classes == 0 && p.Slots.IsZero() && len(p.CustomSNIs) == 0 {
			return entry.Class&ClassAllDefault != 0
		}
		if p.Classes != 0 && entry.Class&p.Classes == 0 {
			return false
		}
		if !p.Slots.IsZero() && !p.Slots.Has(entry.SlotID) {
			return false
		}
		return p.Classes != 0 || !p.Slots.IsZero()
	}
	return !p.IsRestricted()
}

// ResolveFallbackAddr returns the strict fallback upstream target. When
// FallbackAddr is pinned, every unauthenticated probe routes exclusively to it
// so an active prober cannot elicit multi-vendor certificates or SSRF hosts.
func (p SNIServerPolicy) ResolveFallbackAddr(probedSNI string, kind TransportKind) string {
	if trimmed := strings.TrimSpace(p.FallbackAddr); trimmed != "" {
		return trimmed
	}
	// Never dial an arbitrary unapproved SNI as a fallback target.
	if p.AllowsHost(probedSNI, kind) {
		if profile, ok := LookupSNIProfile(probedSNI); ok {
			return profile.FallbackAddr
		}
	}
	return ""
}

// AutoPinServerPolicy deterministically pins a relay (from its stable 32-byte
// key seed) to one transport-compatible default class and a compact 2..4 domain
// subset inside that class, plus one fixed FallbackAddr from that same cohort.
// This defends against multi-SNI active probing while keeping global network
// traffic evenly spread across classes and providers.
func AutoPinServerPolicy(seed [32]byte, kind TransportKind, deniedProviders SNIProviderMask) SNIServerPolicy {
	defaultClasses := [...]SNIClassMask{
		ClassUpdateApple,
		ClassUpdateMS,
		ClassUpdateOSS,
		ClassAppMedia,
		ClassWebAssets,
		ClassDevRegistry,
		ClassVendorBuckets,
		ClassStandardsNet,
	}
	eligibleClasses := make([]SNIClassMask, 0, len(defaultClasses))
	for _, cls := range defaultClasses {
		if countClassCandidates(cls, kind, deniedProviders) > 0 {
			eligibleClasses = append(eligibleClasses, cls)
		}
	}
	if len(eligibleClasses) == 0 {
		// Fall back ignoring provider denials so startup never yields an empty set.
		for _, cls := range defaultClasses {
			if countClassCandidates(cls, kind, 0) > 0 {
				eligibleClasses = append(eligibleClasses, cls)
			}
		}
		deniedProviders = 0
	}
	if len(eligibleClasses) == 0 {
		return SNIServerPolicy{DBVersion: SNIDBVersion, Classes: ClassAllDefault}
	}

	var input [len("ivnp-veil-autopin-v1") + 32 + 1]byte
	copy(input[:], "ivnp-veil-autopin-v1")
	copy(input[len("ivnp-veil-autopin-v1"):], seed[:])
	input[len(input)-1] = byte(kind)
	digest := sha256.Sum256(input[:])

	chosenClass := eligibleClasses[binary.BigEndian.Uint64(digest[0:8])%uint64(len(eligibleClasses))]
	return PinClassPolicy(chosenClass, kind, seed, deniedProviders)
}

// PinClassPolicy builds a coherent SNIServerPolicy restricted to the specified
// class mask, selecting a single deterministic fallback host from the pinned set.
func PinClassPolicy(classes SNIClassMask, kind TransportKind, seed [32]byte, deniedProviders SNIProviderMask) SNIServerPolicy {
	if classes == 0 {
		return AutoPinServerPolicy(seed, kind, deniedProviders)
	}
	candidates := make([]SNIProfile, 0, 8)
	for _, entry := range defaultSNIDatabase {
		if !entry.ActiveInVersion(SNIDBVersion) || !entry.MatchesTransport(kind) {
			continue
		}
		if entry.Class&classes == 0 {
			continue
		}
		if deniedProviders != 0 && entry.Provider&deniedProviders != 0 {
			continue
		}
		candidates = append(candidates, entry)
	}
	if len(candidates) == 0 {
		return SNIServerPolicy{DBVersion: SNIDBVersion, Classes: classes}
	}
	var input [len("ivnp-veil-cohort-v1") + 32 + 3]byte
	copy(input[:], "ivnp-veil-cohort-v1")
	copy(input[len("ivnp-veil-cohort-v1"):], seed[:])
	binary.BigEndian.PutUint16(input[len(input)-3:len(input)-1], uint16(classes))
	input[len(input)-1] = byte(kind)
	digest := sha256.Sum256(input[:])

	// When pinning a single class, narrow to one coherent cohort (2..4 hosts)
	// so one relay IP never claims multiple unrelated vendors.
	selected := candidates
	if bits.OnesCount16(uint16(classes)) == 1 {
		primary := candidates[binary.BigEndian.Uint64(digest[0:8])%uint64(len(candidates))]
		cohortGroup := make([]SNIProfile, 0, len(candidates))
		for _, c := range candidates {
			if c.Cohort == primary.Cohort {
				cohortGroup = append(cohortGroup, c)
			}
		}
		if len(cohortGroup) > 0 {
			selected = cohortGroup
		}
	}
	var slots SNISlotBitset
	limit := min(len(selected), 4)
	offset := int(binary.BigEndian.Uint64(digest[8:16]) % uint64(len(selected)))
	fallback := ""
	for i := range limit {
		entry := selected[(offset+i)%len(selected)]
		slots.Set(entry.SlotID)
		fallback = cmp.Or(fallback, entry.FallbackAddr)
	}
	return SNIServerPolicy{
		DBVersion:    SNIDBVersion,
		Classes:      classes,
		Slots:        slots,
		FallbackAddr: fallback,
	}
}

func countClassCandidates(cls SNIClassMask, kind TransportKind, denied SNIProviderMask) int {
	n := 0
	for _, entry := range defaultSNIDatabase {
		if !entry.ActiveInVersion(SNIDBVersion) || !entry.MatchesTransport(kind) {
			continue
		}
		if entry.Class&cls == 0 {
			continue
		}
		if denied != 0 && entry.Provider&denied != 0 {
			continue
		}
		n++
	}
	return n
}

// defaultSNIDatabase is the append-only versioned SNI catalog (SNIDBVersion = 1).
// SlotIDs 0..48 are immutable. Weights are balanced neutrally across providers.
var defaultSNIDatabase = []SNIProfile{
	// --- ClassUpdateApple (Slots 0..5): Apple Enterprise Do-Not-Inspect OS/software updates ---
	{
		SlotID: 0, AddedInVersion: 1, Host: "swcdn.apple.com", FallbackAddr: "swcdn.apple.com:443",
		Class: ClassUpdateApple, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "apple-swupdate", ALPN: []string{"http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 55 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 1, AddedInVersion: 1, Host: "oscdn.apple.com", FallbackAddr: "oscdn.apple.com:443",
		Class: ClassUpdateApple, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "apple-swupdate", ALPN: []string{"http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 55 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 2, AddedInVersion: 1, Host: "mesu.apple.com", FallbackAddr: "mesu.apple.com:443",
		Class: ClassUpdateApple, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "apple-swupdate", ALPN: []string{"http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 3, AddedInVersion: 1, Host: "updates.cdn-apple.com", FallbackAddr: "updates.cdn-apple.com:443",
		Class: ClassUpdateApple, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "apple-swupdate", ALPN: []string{"http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 60 * time.Minute, Cooldown: 20 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 4, AddedInVersion: 1, Host: "gdmf.apple.com", FallbackAddr: "gdmf.apple.com:443",
		Class: ClassUpdateApple, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "apple-swupdate", ALPN: []string{"h2", "http/1.1"}, Weight: 12,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 5, AddedInVersion: 1, Host: "gs.apple.com", FallbackAddr: "gs.apple.com:443",
		Class: ClassUpdateApple, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM,
		Cohort: "apple-swupdate", ALPN: []string{"h2", "http/1.1"}, Weight: 12,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 40 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
	},

	// --- ClassUpdateMS (Slots 6..10): Microsoft 365 Optimize/Allow & Windows/Dev updates ---
	{
		SlotID: 6, AddedInVersion: 1, Host: "officecdn.microsoft.com", FallbackAddr: "officecdn.microsoft.com:443",
		Class: ClassUpdateMS, Provider: ProviderMicrosoft,
		Flags:  FlagTCP | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "ms-update", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 55 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2700,
	},
	{
		SlotID: 7, AddedInVersion: 1, Host: "packages.microsoft.com", FallbackAddr: "packages.microsoft.com:443",
		Class: ClassUpdateMS, Provider: ProviderMicrosoft,
		Flags:  FlagTCP | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "ms-update", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2700,
	},
	{
		SlotID: 8, AddedInVersion: 1, Host: "download.visualstudio.microsoft.com", FallbackAddr: "download.visualstudio.microsoft.com:443",
		Class: ClassUpdateMS, Provider: ProviderMicrosoft,
		Flags:  FlagTCP | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "ms-update", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 7, PeakEndHour: 23, SessionTTL: 55 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2700,
	},
	{
		SlotID: 9, AddedInVersion: 1, Host: "dl.delivery.mp.microsoft.com", FallbackAddr: "dl.delivery.mp.microsoft.com:443",
		Class: ClassUpdateMS, Provider: ProviderMicrosoft,
		Flags:  FlagTCP | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "ms-update", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 60 * time.Minute, Cooldown: 20 * time.Minute, CertChainBytes: 2700,
	},
	{
		SlotID: 10, AddedInVersion: 1, Host: "res.cdn.office.net", FallbackAddr: "res.cdn.office.net:443",
		Class: ClassUpdateMS, Provider: ProviderMicrosoft,
		Flags:  FlagTCP | FlagQUIC | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "ms-update", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 7, PeakEndHour: 23, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2700,
	},

	// --- ClassUpdateOSS (Slots 11..15): Open-source OS & kernel distribution ---
	{
		SlotID: 11, AddedInVersion: 1, Host: "www.kernel.org", FallbackAddr: "www.kernel.org:443",
		Class: ClassUpdateOSS, Provider: ProviderFastly,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "oss-kernel", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 12, AddedInVersion: 1, Host: "cdn.kernel.org", FallbackAddr: "cdn.kernel.org:443",
		Class: ClassUpdateOSS, Provider: ProviderFastly,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "oss-kernel", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 55 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 13, AddedInVersion: 1, Host: "deb.debian.org", FallbackAddr: "deb.debian.org:443",
		Class: ClassUpdateOSS, Provider: ProviderFastly,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "oss-packages", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 14, AddedInVersion: 1, Host: "archive.ubuntu.com", FallbackAddr: "archive.ubuntu.com:443",
		Class: ClassUpdateOSS, Provider: ProviderOSS,
		Flags:  FlagTCP | FlagHighVolumeNatural,
		Cohort: "oss-packages", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 15, AddedInVersion: 1, Host: "static.rust-lang.org", FallbackAddr: "static.rust-lang.org:443",
		Class: ClassUpdateOSS, Provider: ProviderFastly,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "oss-packages", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},

	// --- ClassAppMedia (Slots 16..23): Media & app sync (provider-neutral weights) ---
	{
		SlotID: 16, AddedInVersion: 1, Host: "amp-api.music.apple.com", FallbackAddr: "amp-api.music.apple.com:443",
		Class: ClassAppMedia, Provider: ProviderApple,
		Flags:  FlagTCP | FlagHighVolumeNatural,
		Cohort: "apple-music", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 8, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2800,
	},
	{
		SlotID: 17, AddedInVersion: 1, Host: "audio-ssl.itunes.apple.com", FallbackAddr: "audio-ssl.itunes.apple.com:443",
		Class: ClassAppMedia, Provider: ProviderApple,
		Flags:  FlagTCP | FlagHighVolumeNatural,
		Cohort: "apple-music", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 8, PeakEndHour: 24, SessionTTL: 60 * time.Minute, Cooldown: 20 * time.Minute, CertChainBytes: 2800,
	},
	{
		SlotID: 18, AddedInVersion: 1, Host: "aod.itunes.apple.com", FallbackAddr: "aod.itunes.apple.com:443",
		Class: ClassAppMedia, Provider: ProviderApple,
		Flags:  FlagTCP | FlagHighVolumeNatural,
		Cohort: "apple-music", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 8, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2800,
	},
	{
		SlotID: 19, AddedInVersion: 1, Host: "is1-ssl.mzstatic.com", FallbackAddr: "is1-ssl.mzstatic.com:443",
		Class: ClassAppMedia, Provider: ProviderApple,
		Flags:  FlagTCP | FlagHighVolumeNatural,
		Cohort: "apple-music", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 7, PeakEndHour: 24, SessionTTL: 40 * time.Minute, Cooldown: 10 * time.Minute, CertChainBytes: 2700,
	},
	{
		SlotID: 20, AddedInVersion: 1, Host: "play.googleapis.com", FallbackAddr: "play.googleapis.com:443",
		Class: ClassAppMedia, Provider: ProviderGoogle,
		Flags:  FlagTCP | FlagQUIC | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "android-sync", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 3000,
	},
	{
		SlotID: 21, AddedInVersion: 1, Host: "android.googleapis.com", FallbackAddr: "android.googleapis.com:443",
		Class: ClassAppMedia, Provider: ProviderGoogle,
		Flags:  FlagTCP | FlagQUIC | FlagLikelyBypassMITM | FlagHighVolumeNatural,
		Cohort: "android-sync", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 3000,
	},
	{
		SlotID: 22, AddedInVersion: 1, Host: "update.googleapis.com", FallbackAddr: "update.googleapis.com:443",
		Class: ClassAppMedia, Provider: ProviderGoogle,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "android-sync", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 40 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 3000,
	},
	{
		SlotID: 23, AddedInVersion: 1, Host: "dl.google.com", FallbackAddr: "dl.google.com:443",
		Class: ClassAppMedia, Provider: ProviderGoogle,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "android-sync", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 60 * time.Minute, Cooldown: 20 * time.Minute, CertChainBytes: 3000,
	},

	// --- ClassWebAssets (Slots 24..29): Static web assets & fonts CDNs (TCP + QUIC h3) ---
	{
		SlotID: 24, AddedInVersion: 1, Host: "cdnjs.cloudflare.com", FallbackAddr: "cdnjs.cloudflare.com:443",
		Class: ClassWebAssets, Provider: ProviderCloudflare,
		Flags:  FlagTCP | FlagQUIC,
		Cohort: "web-cdn-cf", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 40 * time.Minute, Cooldown: 10 * time.Minute, CertChainBytes: 2400,
	},
	{
		SlotID: 25, AddedInVersion: 1, Host: "unpkg.com", FallbackAddr: "unpkg.com:443",
		Class: ClassWebAssets, Provider: ProviderCloudflare,
		Flags:  FlagTCP | FlagQUIC,
		Cohort: "web-cdn-cf", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 35 * time.Minute, Cooldown: 10 * time.Minute, CertChainBytes: 2400,
	},
	{
		SlotID: 26, AddedInVersion: 1, Host: "cdn.jsdelivr.net", FallbackAddr: "cdn.jsdelivr.net:443",
		Class: ClassWebAssets, Provider: ProviderFastly,
		Flags:  FlagTCP | FlagQUIC,
		Cohort: "web-cdn-fastly", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 40 * time.Minute, Cooldown: 10 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 27, AddedInVersion: 1, Host: "fonts.gstatic.com", FallbackAddr: "fonts.gstatic.com:443",
		Class: ClassWebAssets, Provider: ProviderGoogle,
		Flags:  FlagTCP | FlagQUIC,
		Cohort: "web-fonts", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 35 * time.Minute, Cooldown: 10 * time.Minute, CertChainBytes: 3000,
	},
	{
		SlotID: 28, AddedInVersion: 1, Host: "fonts.googleapis.com", FallbackAddr: "fonts.googleapis.com:443",
		Class: ClassWebAssets, Provider: ProviderGoogle,
		Flags:  FlagTCP | FlagQUIC,
		Cohort: "web-fonts", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 35 * time.Minute, Cooldown: 10 * time.Minute, CertChainBytes: 3000,
	},
	{
		SlotID: 29, AddedInVersion: 1, Host: "ajax.googleapis.com", FallbackAddr: "ajax.googleapis.com:443",
		Class: ClassWebAssets, Provider: ProviderGoogle,
		Flags:  FlagTCP | FlagQUIC,
		Cohort: "web-fonts", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 30 * time.Minute, Cooldown: 10 * time.Minute, CertChainBytes: 3000,
	},

	// --- ClassDevRegistry (Slots 30..34): Package & module registries ---
	{
		SlotID: 30, AddedInVersion: 1, Host: "registry.npmjs.org", FallbackAddr: "registry.npmjs.org:443",
		Class: ClassDevRegistry, Provider: ProviderCloudflare,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "dev-pkg-js", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 8, PeakEndHour: 22, SessionTTL: 40 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 31, AddedInVersion: 1, Host: "pypi.org", FallbackAddr: "pypi.org:443",
		Class: ClassDevRegistry, Provider: ProviderFastly,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "dev-pkg-py", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 8, PeakEndHour: 22, SessionTTL: 40 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 32, AddedInVersion: 1, Host: "files.pythonhosted.org", FallbackAddr: "files.pythonhosted.org:443",
		Class: ClassDevRegistry, Provider: ProviderFastly,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "dev-pkg-py", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 8, PeakEndHour: 22, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 33, AddedInVersion: 1, Host: "index.crates.io", FallbackAddr: "index.crates.io:443",
		Class: ClassDevRegistry, Provider: ProviderAWSVendor,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "dev-pkg-rust", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 8, PeakEndHour: 22, SessionTTL: 40 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 34, AddedInVersion: 1, Host: "proxy.golang.org", FallbackAddr: "proxy.golang.org:443",
		Class: ClassDevRegistry, Provider: ProviderGoogle,
		Flags:  FlagTCP | FlagQUIC | FlagHighVolumeNatural,
		Cohort: "dev-pkg-go", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 8, PeakEndHour: 22, SessionTTL: 40 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 3000,
	},

	// --- ClassVendorBuckets (Slots 35..39): Vendor read-only official binary/S3 hosts ONLY ---
	// Generic wildcard S3/storage hosts (*.s3.amazonaws.com) are intentionally excluded to
	// prevent abuse by arbitrary third-party uploaders.
	{
		SlotID: 35, AddedInVersion: 1, Host: "awscli.amazonaws.com", FallbackAddr: "awscli.amazonaws.com:443",
		Class: ClassVendorBuckets, Provider: ProviderAWSVendor,
		Flags:  FlagTCP | FlagQUIC | FlagVendorReadOnlyBucket | FlagHighVolumeNatural,
		Cohort: "vendor-s3-aws", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 36, AddedInVersion: 1, Host: "rust-lang-ci2.s3.amazonaws.com", FallbackAddr: "rust-lang-ci2.s3.amazonaws.com:443",
		Class: ClassVendorBuckets, Provider: ProviderAWSVendor,
		Flags:  FlagTCP | FlagVendorReadOnlyBucket | FlagHighVolumeNatural,
		Cohort: "vendor-s3-aws", ALPN: []string{"http/1.1"}, Weight: 12,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 20 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 37, AddedInVersion: 1, Host: "releases.hashicorp.com", FallbackAddr: "releases.hashicorp.com:443",
		Class: ClassVendorBuckets, Provider: ProviderFastly,
		Flags:  FlagTCP | FlagQUIC | FlagVendorReadOnlyBucket | FlagHighVolumeNatural,
		Cohort: "vendor-releases", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},
	{
		SlotID: 38, AddedInVersion: 1, Host: "dl.k8s.io", FallbackAddr: "dl.k8s.io:443",
		Class: ClassVendorBuckets, Provider: ProviderOSS,
		Flags:  FlagTCP | FlagQUIC | FlagVendorReadOnlyBucket | FlagHighVolumeNatural,
		Cohort: "vendor-releases", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 39, AddedInVersion: 1, Host: "cdn.dl.k8s.io", FallbackAddr: "cdn.dl.k8s.io:443",
		Class: ClassVendorBuckets, Provider: ProviderOSS,
		Flags:  FlagTCP | FlagQUIC | FlagVendorReadOnlyBucket | FlagHighVolumeNatural,
		Cohort: "vendor-releases", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 50 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2600,
	},

	// --- ClassStandardsNet (Slots 40..43): Neutral standards & DNS infrastructure ---
	{
		SlotID: 40, AddedInVersion: 1, Host: "www.ietf.org", FallbackAddr: "www.ietf.org:443",
		Class: ClassStandardsNet, Provider: ProviderCloudflare,
		Flags:  FlagTCP | FlagQUIC,
		Cohort: "standards-net", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2400,
	},
	{
		SlotID: 41, AddedInVersion: 1, Host: "www.w3.org", FallbackAddr: "www.w3.org:443",
		Class: ClassStandardsNet, Provider: ProviderCloudflare,
		Flags:  FlagTCP | FlagQUIC,
		Cohort: "standards-net", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2400,
	},
	{
		SlotID: 42, AddedInVersion: 1, Host: "one.one.one.one", FallbackAddr: "one.one.one.one:443",
		Class: ClassStandardsNet, Provider: ProviderCloudflare,
		Flags:  FlagTCP | FlagQUIC | FlagLikelyBypassMITM,
		Cohort: "standards-net", ALPN: []string{"h2", "http/1.1"}, Weight: 16,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2400,
	},
	{
		SlotID: 43, AddedInVersion: 1, Host: "dns.quad9.net", FallbackAddr: "dns.quad9.net:443",
		Class: ClassStandardsNet, Provider: ProviderOSS,
		Flags:  FlagTCP | FlagQUIC | FlagLikelyBypassMITM,
		Cohort: "standards-net", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 45 * time.Minute, Cooldown: 15 * time.Minute, CertChainBytes: 2500,
	},

	// --- ClassPinnedEnterprise (Slots 44..48): Certificate-pinned Do-Not-Inspect hosts ---
	// Excluded from default auto-pin; selected only on explicit opt-in or one-shot
	// MITM bypass when SSL interception is detected.
	{
		SlotID: 44, AddedInVersion: 1, Host: "configuration.apple.com", FallbackAddr: "configuration.apple.com:443",
		Class: ClassPinnedEnterprise, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM,
		Cohort: "pinned-apple", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 35 * time.Minute, Cooldown: 20 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 45, AddedInVersion: 1, Host: "setup.icloud.com", FallbackAddr: "setup.icloud.com:443",
		Class: ClassPinnedEnterprise, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM,
		Cohort: "pinned-apple", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 35 * time.Minute, Cooldown: 20 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 46, AddedInVersion: 1, Host: "statics.teams.cdn.office.net", FallbackAddr: "statics.teams.cdn.office.net:443",
		Class: ClassPinnedEnterprise, Provider: ProviderMicrosoft,
		Flags:  FlagTCP | FlagQUIC | FlagLikelyBypassMITM,
		Cohort: "pinned-ms", ALPN: []string{"h2", "http/1.1"}, Weight: 14,
		PeakStartHour: 7, PeakEndHour: 22, SessionTTL: 40 * time.Minute, Cooldown: 20 * time.Minute, CertChainBytes: 2700,
	},
	{
		SlotID: 47, AddedInVersion: 1, Host: "ocsp2.apple.com", FallbackAddr: "ocsp2.apple.com:443",
		Class: ClassPinnedEnterprise, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM,
		Cohort: "pinned-apple", ALPN: []string{"http/1.1"}, Weight: 10,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 25 * time.Minute, Cooldown: 25 * time.Minute, CertChainBytes: 2600,
	},
	{
		SlotID: 48, AddedInVersion: 1, Host: "crl.apple.com", FallbackAddr: "crl.apple.com:443",
		Class: ClassPinnedEnterprise, Provider: ProviderApple,
		Flags:  FlagTCP | FlagLikelyBypassMITM,
		Cohort: "pinned-apple", ALPN: []string{"http/1.1"}, Weight: 10,
		PeakStartHour: 0, PeakEndHour: 24, SessionTTL: 25 * time.Minute, Cooldown: 25 * time.Minute, CertChainBytes: 2600,
	},
}

var sniIndexByHost = buildSNIHostIndex()

func buildSNIHostIndex() map[string]int {
	index := make(map[string]int, len(defaultSNIDatabase))
	for i, profile := range defaultSNIDatabase {
		index[profile.Host] = i
	}
	return index
}

// DefaultSNIDatabase returns a copy of the embedded versioned SNI catalog.
func DefaultSNIDatabase() []SNIProfile {
	out := make([]SNIProfile, len(defaultSNIDatabase))
	for i, profile := range defaultSNIDatabase {
		profile.ALPN = slices.Clone(profile.ALPN)
		out[i] = profile
	}
	return out
}

// LookupSNIProfile returns the built-in profile matching host in O(1) time.
func LookupSNIProfile(host string) (SNIProfile, bool) {
	needle := strings.ToLower(strings.TrimSpace(host))
	idx, ok := sniIndexByHost[needle]
	if !ok {
		return SNIProfile{}, false
	}
	profile := defaultSNIDatabase[idx]
	profile.ALPN = slices.Clone(profile.ALPN)
	return profile, true
}

// LookupSNISlot returns the built-in profile at slot in O(1) time.
func LookupSNISlot(slot uint16) (SNIProfile, bool) {
	if int(slot) >= len(defaultSNIDatabase) {
		return SNIProfile{}, false
	}
	profile := defaultSNIDatabase[slot]
	if profile.SlotID != slot {
		return SNIProfile{}, false
	}
	profile.ALPN = slices.Clone(profile.ALPN)
	return profile, true
}

// ParseSNIClassNames parses a comma-separated list of class names or hex masks
// (e.g., "update-apple,update-ms" or "0x0003") into an SNIClassMask.
func ParseSNIClassNames(raw string) (SNIClassMask, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "0x") {
		return ParseSNIClassMask(trimmed)
	}
	var mask SNIClassMask
	for _, part := range strings.Split(trimmed, ",") {
		token := strings.ToLower(strings.TrimSpace(part))
		if token == "" {
			continue
		}
		switch token {
		case "update-apple":
			mask |= ClassUpdateApple
		case "update-ms":
			mask |= ClassUpdateMS
		case "update-oss":
			mask |= ClassUpdateOSS
		case "app-media":
			mask |= ClassAppMedia
		case "web-assets":
			mask |= ClassWebAssets
		case "dev-registry":
			mask |= ClassDevRegistry
		case "vendor-buckets":
			mask |= ClassVendorBuckets
		case "standards-net":
			mask |= ClassStandardsNet
		case "pinned-enterprise":
			mask |= ClassPinnedEnterprise
		case "default":
			mask |= ClassAllDefault
		case "all":
			mask |= ClassAll
		default:
			parsed, err := ParseSNIClassMask(token)
			if err != nil {
				return 0, ErrInvalidClassMask
			}
			mask |= parsed
		}
	}
	return mask, nil
}
