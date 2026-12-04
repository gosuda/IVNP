// Package veil exposes Veil transport (VTLS/VQUIC) SNI database, class masks,
// slot bitsets, and fallback policy types for advanced dedicated-network
// configuration. Most callers rely on automatic SNI class pinning via
// ivnp.IVNPNetwork and do not need to import this package directly.
package veil

import (
	"gosuda.org/ivnp/dataplane"
)

type (
	TransportKind   = dataplane.VeilTransportKind
	SNIClassMask    = dataplane.VeilSNIClassMask
	SNIProviderMask = dataplane.VeilSNIProviderMask
	SNISlotBitset   = dataplane.VeilSNISlotBitset
	SNIFlags        = dataplane.VeilSNIFlags
	SNIProfile      = dataplane.VeilSNIProfile
	SNIServerPolicy = dataplane.VeilSNIServerPolicy
	SNIPickRequest  = dataplane.VeilSNIPickRequest
	SNIPickerConfig = dataplane.VeilSNIPickerConfig
	SNIPicker       = dataplane.VeilSNIPicker
	FallbackPolicy  = dataplane.VeilFallbackPolicy
)

const (
	TransportVTLS               = dataplane.VeilTransportVTLS
	TransportVQUIC              = dataplane.VeilTransportVQUIC
	SNIDBVersion                = dataplane.VeilSNIDBVersion
	MaxSNISlots                 = dataplane.VeilMaxSNISlots
	SNIClassUpdateApple         = dataplane.VeilSNIClassUpdateApple
	SNIClassUpdateMS            = dataplane.VeilSNIClassUpdateMS
	SNIClassUpdateOSS           = dataplane.VeilSNIClassUpdateOSS
	SNIClassAppMedia            = dataplane.VeilSNIClassAppMedia
	SNIClassWebAssets           = dataplane.VeilSNIClassWebAssets
	SNIClassDevRegistry         = dataplane.VeilSNIClassDevRegistry
	SNIClassVendorBuckets       = dataplane.VeilSNIClassVendorBuckets
	SNIClassStandardsNet        = dataplane.VeilSNIClassStandardsNet
	SNIClassPinnedEnterprise    = dataplane.VeilSNIClassPinnedEnterprise
	SNIClassAllDefault          = dataplane.VeilSNIClassAllDefault
	SNIClassAll                 = dataplane.VeilSNIClassAll
	SNIProviderApple            = dataplane.VeilSNIProviderApple
	SNIProviderMicrosoft        = dataplane.VeilSNIProviderMicrosoft
	SNIProviderGoogle           = dataplane.VeilSNIProviderGoogle
	SNIProviderCloudflare       = dataplane.VeilSNIProviderCloudflare
	SNIProviderFastly           = dataplane.VeilSNIProviderFastly
	SNIProviderAWSVendor        = dataplane.VeilSNIProviderAWSVendor
	SNIProviderOSS              = dataplane.VeilSNIProviderOSS
	SNIFlagTCP                  = dataplane.VeilSNIFlagTCP
	SNIFlagQUIC                 = dataplane.VeilSNIFlagQUIC
	SNIFlagLikelyBypassMITM     = dataplane.VeilSNIFlagLikelyBypassMITM
	SNIFlagHighVolumeNatural    = dataplane.VeilSNIFlagHighVolumeNatural
	SNIFlagVendorReadOnlyBucket = dataplane.VeilSNIFlagVendorReadOnlyBucket
	SNIFlagDeprecated           = dataplane.VeilSNIFlagDeprecated
	SNIFlagServerPQ             = dataplane.VeilSNIFlagServerPQ
)

var (
	DefaultSNIDatabase       = dataplane.VeilDefaultSNIDatabase
	LookupSNIProfile         = dataplane.VeilLookupSNIProfile
	LookupSNISlot            = dataplane.VeilLookupSNISlot
	AutoPinServerPolicy      = dataplane.VeilAutoPinServerPolicy
	PinClassPolicy           = dataplane.VeilPinClassPolicy
	ParseSNIClassMask        = dataplane.VeilParseSNIClassMask
	ParseSNIClassNames       = dataplane.VeilParseSNIClassNames
	ParseSNISlotBitset       = dataplane.VeilParseSNISlotBitset
	PickSNI                  = dataplane.VeilPickSNI
	NewSNIPicker             = dataplane.VeilNewSNIPicker
	DefaultFallbackPolicy    = dataplane.VeilDefaultFallbackPolicy
	DefaultUDPFallbackPolicy = dataplane.VeilDefaultUDPFallbackPolicy
)
