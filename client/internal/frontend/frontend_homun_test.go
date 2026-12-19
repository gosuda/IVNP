package frontend

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
)

type staticDestinationResolver map[string]string

func (r staticDestinationResolver) ResolveDestination(_ context.Context, host string) (string, error) {
	dest, ok := r[host]
	if !ok {
		return "", ErrI2PTarget
	}
	return dest, nil
}

func TestHTTPProxyBase64ResolutionAndMultiConnectionHopByHop(t *testing.T) {
	t.Parallel()

	dest, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatalf("GenerateLocalDestination: %v", err)
	}
	defer dest.ReleaseSensitive()
	id, err := dest.Identity()
	if err != nil {
		t.Fatalf("Identity: %v", err)
	}
	b64Dest := foundation.EncodeI2PBase64(id.Bytes())

	homun.Check(t, func(t *homun.T) {
		chosen := t.Choose("mode",
			homun.Case("base64_destination_resolve", func(t *homun.T) {
				// Mixed-case I2P Base64 destination MUST resolve cleanly in HTTPProxy.resolveAddress
				// without being corrupted by strings.ToLower.
				port := t.Draw("port", gen.UintRange[uint16](1, 65535))
				proxy := &HTTPProxy{}
				addr, resolveErr := proxy.resolveAddress(context.Background(), b64Dest, port)
				if resolveErr != nil || !strings.HasPrefix(addr, b64Dest+":") {
					t.FailureID("frontend:http_proxy_lowercases_base64_dest")
					t.Fatalf("resolveAddress(b64Dest, %d) = (%q, %v), want valid Base64 target", port, addr, resolveErr)
				}
			}),
			homun.Case("multi_connection_hop_by_hop", func(t *homun.T) {
				// RFC 9110: ALL Connection header field instances (not just the first) list hop-by-hop headers
				// that MUST be stripped by removeHopByHopHeaders.
				hdr1 := t.Draw("hdr1", gen.OneOf("X-Hop-One", "X-Proxy-Secret", "X-Internal-A"))
				hdr2 := t.Draw("hdr2", gen.OneOf("X-Hop-Two", "X-Smuggled-Auth", "X-Internal-B"))
				h := make(http.Header)
				h.Add("Connection", hdr1)
				h.Add("Connection", hdr2)
				h.Set(hdr1, "v1")
				h.Set(hdr2, "v2")

				removeHopByHopHeaders(h)
				if h.Get(hdr2) != "" {
					t.FailureID("frontend:multi_connection_hop_by_hop_smuggling")
					t.Fatalf("removeHopByHopHeaders failed to strip %q listed in second Connection header: remaining=%v", hdr2, h)
				}
			}),
			homun.Case("b32_alias_resolver_fallback", func(t *homun.T) {
				// A .b32.i2p addressbook alias that is not a direct 52-char base32 hash MUST still
				// fall back to Config.Resolver.
				label := strings.ToLower(t.Draw("alias", gen.StringAlphaNum(1, 12)))
				alias := label + ".b32.i2p"
				port := t.Draw("port", gen.UintRange[uint16](1, 65535))
				proxy := &HTTPProxy{config: HTTPProxyConfig{Resolver: staticDestinationResolver{alias: b64Dest}}}
				addr, resolveErr := proxy.resolveAddress(context.Background(), strings.ToUpper(alias), port)
				if resolveErr != nil || !strings.HasPrefix(addr, b64Dest+":") {
					t.FailureID("frontend:b32_alias_skips_resolver_fallback")
					t.Fatalf("resolveAddress(%q, %d) = (%q, %v), want resolver fallback to b64Dest", alias, port, addr, resolveErr)
				}
			}),
		)
		t.CoverOneOf("mode", 25, chosen, "base64_destination_resolve", "multi_connection_hop_by_hop", "b32_alias_resolver_fallback")
	}, homun.WithChecks(90), homun.WithSwarm(), homun.WithMaxFailures(3), homun.WithStrictCoverage())
}
