package garlic

import (
	"gosuda.org/ivnp/foundation"
)

// ReplyKeyKind binds a one-time ECIES reply key to the exact protocol flow
// that registered it, preventing cross-flow message substitution (for example,
// an OBEP injecting a DatabaseStore under a tunnel-build reply key).
type ReplyKeyKind uint8

const (
	// ReplyKeyUnspecified preserves fail-closed legacy handling for callers
	// that do not specify a flow kind.
	ReplyKeyUnspecified ReplyKeyKind = iota
	// ReplyKeyTunnelBuild permits only I2NPOutboundTunnelBuildReply arriving
	// on Owner's inbound tunnel.
	ReplyKeyTunnelBuild
	// ReplyKeyLeaseSetLookup permits only a matching-key reply-free LeaseSet
	// DatabaseStore or matching-key DatabaseSearchReply arriving on Owner's
	// inbound tunnel.
	ReplyKeyLeaseSetLookup
	// ReplyKeyRouterInfoLookup permits only a matching-key reply-free
	// RouterInfo DatabaseStore or matching-key DatabaseSearchReply arriving on
	// Owner's inbound tunnel.
	ReplyKeyRouterInfoLookup
)

// GarlicReplyKey is the one-time existing-session key material derived for an
// outbound short-build endpoint reply or an encrypted NetDB lookup reply. The
// garlic receiver validates ingress provenance against Kind and Owner before
// consuming the tag, then routes the decrypted clove through Router.
type GarlicReplyKey struct {
	Key             [32]byte
	Tag             [8]byte
	ExpiresAt       uint64
	OwnerGeneration uint64
	Kind            ReplyKeyKind
	Owner           foundation.Hash
	LookupKey       foundation.Hash
}

// GarlicReplyKeyRegistry retains bounded one-time reply keys for the garlic
// receiver. The receiver validates provenance and consumes the tag before
// attempting decryption; an authenticated clove is then delivered through
// router dispatch.
type GarlicReplyKeyRegistry interface {
	RegisterGarlicReplyKey(GarlicReplyKey) error
	RemoveGarlicReplyKey([8]byte)
}
