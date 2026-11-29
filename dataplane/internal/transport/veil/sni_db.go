// Package veil provides shared XTLS's REALITY-inspired TLS 1.3 handshake
// primitives, authentication tokens, replay protection, and a session-affinity
// timing-aware SNI picker for IVNP's VTLS and VQUIC dedicated-network transports.
package veil

import (
	"slices"
	"strings"
	"time"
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

// SNICategory groups camouflage destinations by realistic traffic behavior.
type SNICategory string

const (
	CategoryAppleMedia  SNICategory = "apple-media"
	CategoryAppleUpdate SNICategory = "apple-update"
	CategoryGooglePlay  SNICategory = "google-play"
	CategoryWebAssets   SNICategory = "web-assets"
	CategoryInfra       SNICategory = "infra"
)

// SNIProfile describes one camouflage destination used by VTLS or VQUIC.
type SNIProfile struct {
	Host           string
	FallbackAddr   string
	Category       SNICategory
	Cohort         string
	SupportsTCP    bool
	SupportsQUIC   bool
	ALPN           []string
	Weight         int
	PeakStartHour  int
	PeakEndHour    int
	SessionTTL     time.Duration
	Cooldown       time.Duration
	CertChainBytes int
	GoogleHosted   bool
}

// MatchesTransport reports whether the profile supports the requested transport.
func (p SNIProfile) MatchesTransport(kind TransportKind) bool {
	switch kind {
	case TransportVTLS:
		return p.SupportsTCP
	case TransportVQUIC:
		return p.SupportsQUIC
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

var defaultSNIDatabase = []SNIProfile{
	// Apple Music & Media CDN (natural daytime/evening streaming & artwork traffic; TCP TLS 1.3).
	{
		Host:           "amp-api.music.apple.com",
		FallbackAddr:   "amp-api.music.apple.com:443",
		Category:       CategoryAppleMedia,
		Cohort:         "apple-music",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         18,
		PeakStartHour:  8,
		PeakEndHour:    24,
		SessionTTL:     45 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2800,
	},
	{
		Host:           "audio-ssl.itunes.apple.com",
		FallbackAddr:   "audio-ssl.itunes.apple.com:443",
		Category:       CategoryAppleMedia,
		Cohort:         "apple-music",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         16,
		PeakStartHour:  8,
		PeakEndHour:    24,
		SessionTTL:     60 * time.Minute,
		Cooldown:       20 * time.Minute,
		CertChainBytes: 2800,
	},
	{
		Host:           "aod.itunes.apple.com",
		FallbackAddr:   "aod.itunes.apple.com:443",
		Category:       CategoryAppleMedia,
		Cohort:         "apple-music",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         14,
		PeakStartHour:  8,
		PeakEndHour:    24,
		SessionTTL:     50 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2800,
	},
	{
		Host:           "is1-ssl.mzstatic.com",
		FallbackAddr:   "is1-ssl.mzstatic.com:443",
		Category:       CategoryAppleMedia,
		Cohort:         "apple-music",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         16,
		PeakStartHour:  7,
		PeakEndHour:    24,
		SessionTTL:     40 * time.Minute,
		Cooldown:       10 * time.Minute,
		CertChainBytes: 2700,
	},

	// Apple Software Update CDNs (universal macOS/iOS background traffic, reachable in CN).
	{
		Host:           "swcdn.apple.com",
		FallbackAddr:   "swcdn.apple.com:443",
		Category:       CategoryAppleUpdate,
		Cohort:         "apple-swupdate",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"http/1.1"},
		Weight:         20,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     55 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2600,
	},
	{
		Host:           "mesu.apple.com",
		FallbackAddr:   "mesu.apple.com:443",
		Category:       CategoryAppleUpdate,
		Cohort:         "apple-swupdate",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"http/1.1"},
		Weight:         16,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     45 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2600,
	},
	{
		Host:           "updates.cdn-apple.com",
		FallbackAddr:   "updates.cdn-apple.com:443",
		Category:       CategoryAppleUpdate,
		Cohort:         "apple-swupdate",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"http/1.1"},
		Weight:         14,
		PeakStartHour:  0,
		PeakEndHour:    8,
		SessionTTL:     60 * time.Minute,
		Cooldown:       20 * time.Minute,
		CertChainBytes: 2600,
	},

	// Google Play & Android Sync (24/7 mobile/desktop background sync; both TCP h2 and QUIC h3).
	{
		Host:           "play.googleapis.com",
		FallbackAddr:   "play.googleapis.com:443",
		Category:       CategoryGooglePlay,
		Cohort:         "google-play-sync",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         20,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     45 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 3000,
		GoogleHosted:   true,
	},
	{
		Host:           "android.googleapis.com",
		FallbackAddr:   "android.googleapis.com:443",
		Category:       CategoryGooglePlay,
		Cohort:         "google-play-sync",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         18,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     50 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 3000,
		GoogleHosted:   true,
	},
	{
		Host:           "update.googleapis.com",
		FallbackAddr:   "update.googleapis.com:443",
		Category:       CategoryGooglePlay,
		Cohort:         "google-play-sync",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         16,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     40 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 3000,
		GoogleHosted:   true,
	},
	{
		Host:           "dl.google.com",
		FallbackAddr:   "dl.google.com:443",
		Category:       CategoryGooglePlay,
		Cohort:         "google-play-sync",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         15,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     60 * time.Minute,
		Cooldown:       20 * time.Minute,
		CertChainBytes: 3000,
		GoogleHosted:   true,
	},

	// Web Static Assets & Fonts CDNs (universal 24/7 low-profile web traffic; TCP h2 + QUIC h3).
	{
		Host:           "fonts.gstatic.com",
		FallbackAddr:   "fonts.gstatic.com:443",
		Category:       CategoryWebAssets,
		Cohort:         "web-fonts",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         24,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     35 * time.Minute,
		Cooldown:       10 * time.Minute,
		CertChainBytes: 3000,
		GoogleHosted:   true,
	},
	{
		Host:           "fonts.googleapis.com",
		FallbackAddr:   "fonts.googleapis.com:443",
		Category:       CategoryWebAssets,
		Cohort:         "web-fonts",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         20,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     35 * time.Minute,
		Cooldown:       10 * time.Minute,
		CertChainBytes: 3000,
		GoogleHosted:   true,
	},
	{
		Host:           "cdnjs.cloudflare.com",
		FallbackAddr:   "cdnjs.cloudflare.com:443",
		Category:       CategoryWebAssets,
		Cohort:         "web-cdn",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         22,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     40 * time.Minute,
		Cooldown:       10 * time.Minute,
		CertChainBytes: 2400,
	},
	{
		Host:           "ajax.googleapis.com",
		FallbackAddr:   "ajax.googleapis.com:443",
		Category:       CategoryWebAssets,
		Cohort:         "web-cdn",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         14,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     30 * time.Minute,
		Cooldown:       10 * time.Minute,
		CertChainBytes: 3000,
		GoogleHosted:   true,
	},

	// Neutral OS, Developer & Standards Infrastructure (no ads/tracking, high corporate compatibility).
	{
		Host:           "www.kernel.org",
		FallbackAddr:   "www.kernel.org:443",
		Category:       CategoryInfra,
		Cohort:         "open-infra",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         16,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     50 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2500,
	},
	{
		Host:           "www.ietf.org",
		FallbackAddr:   "www.ietf.org:443",
		Category:       CategoryInfra,
		Cohort:         "open-infra",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         14,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     45 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2400,
	},
	{
		Host:           "www.w3.org",
		FallbackAddr:   "www.w3.org:443",
		Category:       CategoryInfra,
		Cohort:         "open-infra",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         14,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     45 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2400,
	},
	{
		Host:           "one.one.one.one",
		FallbackAddr:   "one.one.one.one:443",
		Category:       CategoryInfra,
		Cohort:         "open-infra",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         16,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     45 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2400,
	},
	{
		Host:           "deb.debian.org",
		FallbackAddr:   "deb.debian.org:443",
		Category:       CategoryInfra,
		Cohort:         "os-packages",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         14,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     50 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2500,
	},
	{
		Host:           "packages.microsoft.com",
		FallbackAddr:   "packages.microsoft.com:443",
		Category:       CategoryInfra,
		Cohort:         "os-packages",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         14,
		PeakStartHour:  0,
		PeakEndHour:    24,
		SessionTTL:     50 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2700,
	},
	{
		Host:           "registry.npmjs.org",
		FallbackAddr:   "registry.npmjs.org:443",
		Category:       CategoryInfra,
		Cohort:         "dev-packages",
		SupportsTCP:    true,
		SupportsQUIC:   false,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         14,
		PeakStartHour:  8,
		PeakEndHour:    22,
		SessionTTL:     40 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 2500,
	},
	{
		Host:           "proxy.golang.org",
		FallbackAddr:   "proxy.golang.org:443",
		Category:       CategoryInfra,
		Cohort:         "dev-packages",
		SupportsTCP:    true,
		SupportsQUIC:   true,
		ALPN:           []string{"h2", "http/1.1"},
		Weight:         14,
		PeakStartHour:  8,
		PeakEndHour:    22,
		SessionTTL:     40 * time.Minute,
		Cooldown:       15 * time.Minute,
		CertChainBytes: 3000,
		GoogleHosted:   true,
	},
}

// DefaultSNIDatabase returns a copy of the embedded SNI camouflage database.
func DefaultSNIDatabase() []SNIProfile {
	out := make([]SNIProfile, len(defaultSNIDatabase))
	for i, profile := range defaultSNIDatabase {
		profile.ALPN = slices.Clone(profile.ALPN)
		out[i] = profile
	}
	return out
}

// LookupSNIProfile returns the built-in profile matching host (case-insensitive).
func LookupSNIProfile(host string) (SNIProfile, bool) {
	needle := strings.ToLower(strings.TrimSpace(host))
	for _, profile := range defaultSNIDatabase {
		if profile.Host == needle {
			profile.ALPN = slices.Clone(profile.ALPN)
			return profile, true
		}
	}
	return SNIProfile{}, false
}
