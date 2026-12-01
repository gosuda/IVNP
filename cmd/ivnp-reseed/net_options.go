package main

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"gosuda.org/ivnp/state"
)

var (
	errInvalidNetOption      = errors.New("invalid per-network transport option")
	errNoEnabledTransports   = errors.New("at least one transport must remain enabled per network")
	errVeilOptionOnPublicNet = errors.New("vtls/vquic options are not permitted on public netId=2")
)

// NetworkTransportPolicy configures per-network transport enablement and Veil
// SNI/fallback overrides for one embedded router context in ivnp-reseed.
type NetworkTransportPolicy struct {
	DisableNTCP2  bool
	DisableSSU2   bool
	DisableVTLS   bool
	DisableVQUIC  bool
	VTLSSNIs      []string
	VTLSFallback  string
	VQUICSNIs     []string
	VQUICFallback string
}

type rawNetTransportFlags struct {
	DisableTransports string
	VTLSSNI           string
	VTLSFallback      string
	VQUICSNI          string
	VQUICFallback     string
}

func parseNetworkTransportPolicies(
	netIDs []uint8,
	flags rawNetTransportFlags,
	getenv func(string) string,
) (map[uint8]NetworkTransportPolicy, error) {
	active := make(map[uint8]struct{}, len(netIDs))
	policies := make(map[uint8]NetworkTransportPolicy, len(netIDs))
	for _, id := range netIDs {
		active[id] = struct{}{}
		policies[id] = NetworkTransportPolicy{}
	}

	if getenv != nil {
		for _, id := range netIDs {
			prefix := fmt.Sprintf("RESEED_NET_%d_", id)
			p := policies[id]
			if err := applyDisableTransportList(&p, id, getenv(prefix+"DISABLE_TRANSPORTS")); err != nil {
				return nil, err
			}
			if err := applySNIList(&p.VTLSSNIs, id, getenv(prefix+"VTLS_SNI")); err != nil {
				return nil, err
			}
			if err := applyFallbackAddr(&p.VTLSFallback, id, getenv(prefix+"VTLS_FALLBACK")); err != nil {
				return nil, err
			}
			if err := applySNIList(&p.VQUICSNIs, id, getenv(prefix+"VQUIC_SNI")); err != nil {
				return nil, err
			}
			if err := applyFallbackAddr(&p.VQUICFallback, id, getenv(prefix+"VQUIC_FALLBACK")); err != nil {
				return nil, err
			}
			policies[id] = p
		}
	}

	if err := parseMappedFlag(flags.DisableTransports, active, func(id uint8, val string) error {
		p := policies[id]
		if err := applyDisableTransportToken(&p, id, val); err != nil {
			return err
		}
		policies[id] = p
		return nil
	}); err != nil {
		return nil, err
	}
	if err := parseMappedFlag(flags.VTLSSNI, active, func(id uint8, val string) error {
		p := policies[id]
		if err := applySNIList(&p.VTLSSNIs, id, val); err != nil {
			return err
		}
		policies[id] = p
		return nil
	}); err != nil {
		return nil, err
	}
	if err := parseMappedFlag(flags.VTLSFallback, active, func(id uint8, val string) error {
		p := policies[id]
		if err := applyFallbackAddr(&p.VTLSFallback, id, val); err != nil {
			return err
		}
		policies[id] = p
		return nil
	}); err != nil {
		return nil, err
	}
	if err := parseMappedFlag(flags.VQUICSNI, active, func(id uint8, val string) error {
		p := policies[id]
		if err := applySNIList(&p.VQUICSNIs, id, val); err != nil {
			return err
		}
		policies[id] = p
		return nil
	}); err != nil {
		return nil, err
	}
	if err := parseMappedFlag(flags.VQUICFallback, active, func(id uint8, val string) error {
		p := policies[id]
		if err := applyFallbackAddr(&p.VQUICFallback, id, val); err != nil {
			return err
		}
		policies[id] = p
		return nil
	}); err != nil {
		return nil, err
	}

	for _, id := range netIDs {
		if err := validateNetworkTransportPolicy(id, policies[id]); err != nil {
			return nil, err
		}
	}
	return policies, nil
}

func parseMappedFlag(raw string, active map[uint8]struct{}, apply func(uint8, string) error) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	for item := range strings.SplitSeq(trimmed, ",") {
		entry := strings.TrimSpace(item)
		if entry == "" {
			continue
		}
		idPart, valPart, ok := strings.Cut(entry, ":")
		if !ok {
			return fmt.Errorf("%w: expected <netid>:<value>, got %q", errInvalidNetOption, entry)
		}
		parsedID, err := strconv.ParseUint(strings.TrimSpace(idPart), 10, 8)
		if err != nil || parsedID == 0 {
			return fmt.Errorf("%w: invalid netId in %q", errInvalidNetOption, entry)
		}
		id := uint8(parsedID)
		if _, known := active[id]; !known {
			return fmt.Errorf("%w: netId=%d is not configured", errInvalidNetOption, id)
		}
		if err := apply(id, strings.TrimSpace(valPart)); err != nil {
			return err
		}
	}
	return nil
}

func applyDisableTransportList(p *NetworkTransportPolicy, id uint8, raw string) error {
	for item := range strings.SplitSeq(strings.TrimSpace(raw), ",") {
		tok := strings.TrimSpace(item)
		if tok == "" {
			continue
		}
		if err := applyDisableTransportToken(p, id, tok); err != nil {
			return err
		}
	}
	return nil
}

func applyDisableTransportToken(p *NetworkTransportPolicy, id uint8, token string) error {
	switch strings.ToLower(strings.TrimSpace(token)) {
	case "ntcp2":
		p.DisableNTCP2 = true
	case "ssu2":
		p.DisableSSU2 = true
	case "vtls":
		if id == 2 {
			return fmt.Errorf("%w: netId=%d", errVeilOptionOnPublicNet, id)
		}
		p.DisableVTLS = true
	case "vquic":
		if id == 2 {
			return fmt.Errorf("%w: netId=%d", errVeilOptionOnPublicNet, id)
		}
		p.DisableVQUIC = true
	default:
		return fmt.Errorf("%w: unknown transport %q for netId=%d", errInvalidNetOption, token, id)
	}
	return nil
}

func applySNIList(dst *[]string, id uint8, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if id == 2 {
		return fmt.Errorf("%w: netId=%d", errVeilOptionOnPublicNet, id)
	}
	for item := range strings.SplitSeq(trimmed, ",") {
		host := strings.ToLower(strings.TrimSpace(item))
		if host == "" {
			continue
		}
		if len(host) > 253 || strings.ContainsAny(host, " /:@\r\n\t") {
			return fmt.Errorf("%w: invalid SNI %q for netId=%d", errInvalidNetOption, host, id)
		}
		if !slices.Contains(*dst, host) {
			*dst = append(*dst, host)
		}
	}
	if len(*dst) > 32 {
		return fmt.Errorf("%w: too many SNIs for netId=%d", errInvalidNetOption, id)
	}
	return nil
}

func applyFallbackAddr(dst *string, id uint8, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if id == 2 {
		return fmt.Errorf("%w: netId=%d", errVeilOptionOnPublicNet, id)
	}
	host, port, err := net.SplitHostPort(trimmed)
	portNum, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || host == "" || portNum == 0 {
		return fmt.Errorf("%w: invalid fallback %q for netId=%d", errInvalidNetOption, trimmed, id)
	}
	*dst = trimmed
	return nil
}

func validateNetworkTransportPolicy(id uint8, p NetworkTransportPolicy) error {
	if id == 2 {
		if p.DisableNTCP2 && p.DisableSSU2 {
			return fmt.Errorf("%w: netId=2", errNoEnabledTransports)
		}
		return nil
	}
	if p.DisableNTCP2 && p.DisableSSU2 && p.DisableVTLS && p.DisableVQUIC {
		return fmt.Errorf("%w: netId=%d", errNoEnabledTransports, id)
	}
	return nil
}

func applyNetworkTransportPolicy(op *state.ConfigurationOperating, p NetworkTransportPolicy) {
	if p.DisableNTCP2 {
		op.NTCP2 = state.ConfigurationTransport{}
	}
	if p.DisableSSU2 {
		op.SSU2 = state.ConfigurationTransport{}
	}
	if p.DisableVTLS {
		op.VTLS = state.ConfigurationTransport{}
	} else if op.VTLS.Enabled {
		if len(p.VTLSSNIs) > 0 {
			op.VTLS.SNIs = slices.Clone(p.VTLSSNIs)
			op.VTLS.DisableAutoPin = true
		}
		if p.VTLSFallback != "" {
			op.VTLS.FallbackAddr = p.VTLSFallback
		}
	}
	if p.DisableVQUIC {
		op.VQUIC = state.ConfigurationTransport{}
	} else if op.VQUIC.Enabled {
		if len(p.VQUICSNIs) > 0 {
			op.VQUIC.SNIs = slices.Clone(p.VQUICSNIs)
			op.VQUIC.DisableAutoPin = true
		}
		if p.VQUICFallback != "" {
			op.VQUIC.FallbackAddr = p.VQUICFallback
		}
	}
}
