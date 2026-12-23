// Package state provides persistent configuration parsing, file locking, and encrypted identity storage for IVNP.
package state

import (
	"gosuda.org/ivnp/state/internal/configuration"
	filesystemstore "gosuda.org/ivnp/state/internal/filesystem_store"
	securestore "gosuda.org/ivnp/state/internal/secure_store"
)

type (
	ConfigurationAddressBook              = configuration.AddressBook
	ConfigurationEndpoint                 = configuration.Endpoint
	ConfigurationListener                 = configuration.Listener
	ConfigurationHTTPProxy                = configuration.HTTPProxy
	ConfigurationLog                      = configuration.Log
	ConfigurationNetDB                    = configuration.NetDB
	ConfigurationNetwork                  = configuration.Network
	ConfigurationNetworkProfile           = configuration.NetworkProfile
	ConfigurationOperating                = configuration.Operating
	ConfigurationPeerAddressPolicy        = configuration.PeerAddressPolicy
	ConfigurationPolicyOverride           = configuration.PolicyOverride
	ConfigurationReseed                   = configuration.Reseed
	ConfigurationRouter                   = configuration.Router
	ConfigurationState                    = configuration.State
	ConfigurationTransport                = configuration.Transport
	ConfigurationTunnel                   = configuration.Tunnel
	SecureStateBundle                     = securestore.Bundle
	SecureStateEncryptedLeaseSetPolicy    = securestore.EncryptedLeaseSetPolicy
	SecureStateLock                       = securestore.Lock
	SecureStateRemoteELSAuthorization     = securestore.RemoteELSAuthorization
	SecureStateRemoteELSAuthorizationKind = securestore.RemoteELSAuthorizationKind
	SecureStateStore                      = securestore.Store
)

const (
	ConfigurationNetworkProfilePublic        = configuration.NetworkProfilePublic
	ConfigurationNetworkProfileDedicated     = configuration.NetworkProfileDedicated
	ConfigurationNetworkProfileDirect        = configuration.NetworkProfileDirect
	ConfigurationNetworkProfileClient        = configuration.NetworkProfileClient
	ConfigurationPeerAddressPolicyDefault    = configuration.PeerAddressPolicyDefault
	ConfigurationPeerAddressPolicyPublicOnly = configuration.PeerAddressPolicyPublicOnly
	ConfigurationPeerAddressPolicyAny        = configuration.PeerAddressPolicyAny
	ConfigurationPolicyDefault               = configuration.PolicyDefault
	ConfigurationPolicyAllow                 = configuration.PolicyAllow
	ConfigurationPolicyDeny                  = configuration.PolicyDeny
	SecureStateRemoteELSAuthorizationDH      = securestore.RemoteELSAuthorizationDH
	SecureStateRemoteELSAuthorizationNone    = securestore.RemoteELSAuthorizationNone
	SecureStateRemoteELSAuthorizationPSK     = securestore.RemoteELSAuthorizationPSK
)

var (
	ConfigurationErrInvalidOperating                = configuration.ErrInvalidOperating
	ConfigurationDefaultOperating                   = configuration.DefaultOperating
	ConfigurationDefaultOperatingForProfile         = configuration.DefaultOperatingForProfile
	ConfigurationDefaultIVNPReseedPriorityEndpoints = configuration.DefaultIVNPReseedPriorityEndpoints
	ConfigurationDefaultIVNPReseedEndpoints         = configuration.DefaultIVNPReseedEndpoints
	ConfigurationLoadOperating                      = configuration.LoadOperating
	ConfigurationLoadOrCreateOperating              = configuration.LoadOrCreateOperating
	ConfigurationParseOperating                     = configuration.ParseOperating
	FilesystemStoreOpenRegular                      = filesystemstore.OpenRegular
	FilesystemStoreReadBoundedFile                  = filesystemstore.ReadBoundedFile
	FilesystemStoreValidateNoSharedWrite            = filesystemstore.ValidateNoSharedWrite
	FilesystemStoreWriteAtomic                      = filesystemstore.WriteAtomic
	SecureStateErrStateLocked                       = securestore.ErrStateLocked
	SecureStateNewStore                             = securestore.NewStore
	SecureStateNewMemoryStore                       = securestore.NewMemoryStore
)
