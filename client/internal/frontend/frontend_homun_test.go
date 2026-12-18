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
		mode := t.Draw("mode", gen.IntRange(0, 1))
		t.Cover("mode_base64_destination_resolve", 40, mode == 0)
		t.Cover("mode_multi_connection_hop_by_hop", 40, mode == 1)

		switch mode {
		case 0:
			// Mixed-case I2P Base64 destination MUST resolve cleanly in HTTPProxy.resolveAddress
			// without being corrupted by strings.ToLower.
			port := t.Draw("port", gen.UintRange[uint16](1, 65535))
			proxy := &HTTPProxy{}
			addr, resolveErr := proxy.resolveAddress(context.Background(), b64Dest, port)
			if resolveErr != nil || !strings.HasPrefix(addr, b64Dest+":") {
				t.FailureID("frontend:http_proxy_lowercases_base64_dest")
				t.Fatalf("resolveAddress(b64Dest, %d) = (%q, %v), want valid Base64 target", port, addr, resolveErr)
			}

		case 1:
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
		}
	}, homun.WithChecks(80), homun.WithSwarm(), homun.WithMaxFailures(2), homun.WithPropID("frontend_http_proxy_base64_and_hop_by_hop"))
}
