package configuration

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestOperatingConfigSecurityAndValidationInvariants(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		chosen := t.Choose("mode",
			homun.Case("sam_bearer_world_readable", func(t *homun.T) {
				// [sam] bearer_token must count as a bearer credential and reject world-readable
				// (0644) config files identically to control/http_proxy/socks5/metrics.
				token := t.Draw("token", gen.StringAlphaNum(16, 32))
				content := "[sam]\nbearer_token = " + token + "\n"
				parsed, err := ParseOperating(content, filepath.Join(t.TempDir(), "ivnp.conf"))
				if err != nil {
					t.Fatalf("ParseOperating([sam] bearer_token): %v", err)
				}
				if !operatingHasBearerCredentials(parsed) {
					t.FailureID("config:sam_bearer_token_missing_from_has_bearer")
					t.Fatalf("operatingHasBearerCredentials returned false for [sam] bearer_token")
				}
				if runtime.GOOS != "windows" {
					cfgPath := filepath.Join(t.TempDir(), "ivnp.conf")
					if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
						t.Fatalf("WriteFile: %v", err)
					}
					// Explicitly chmod 0644 in case umask stripped group/other read bits.
					if err := os.Chmod(cfgPath, 0o644); err != nil {
						t.Fatalf("Chmod: %v", err)
					}
					if _, err := LoadOperating(cfgPath); err == nil {
						t.FailureID("config:sam_bearer_token_allows_world_readable_file")
						t.Fatalf("LoadOperating accepted world-readable (0644) config containing [sam] bearer_token")
					}
				}
			}),
			homun.Case("sni_class_typo_hex", func(t *homun.T) {
				// Bare English-looking hex-letter typos (without 0x prefix) must not be silently
				// accepted as uint16 bitmasks in parseConfigSNIClasses / parseConfigSNIProviders.
				typo := t.Draw("typo", gen.OneOf("bad", "dead", "cafe", "ace", "feed", "beef"))
				if v, err := parseConfigSNIClasses(typo); err == nil {
					t.FailureID("config:sni_classes_accepts_bare_hex_typo")
					t.Fatalf("parseConfigSNIClasses(%q) silently parsed typo as bitmask %#x", typo, v)
				}
				if v, err := parseConfigSNIProviders(typo); err == nil {
					t.FailureID("config:sni_providers_accepts_bare_hex_typo")
					t.Fatalf("parseConfigSNIProviders(%q) silently parsed typo as bitmask %#x", typo, v)
				}
			}),
			homun.Case("upnp_hostless_url", func(t *homun.T) {
				// nat.upnp_endpoint must reject hostless URLs like "http://:80".
				port := t.Draw("port", gen.IntRange(1, 65535))
				scheme := t.Draw("scheme", gen.OneOf("http", "https"))
				raw := scheme + "://:" + strconv.Itoa(port)
				if _, err := ParseOperating("[nat]\nupnp_endpoint = "+raw+"\n", filepath.Join(t.TempDir(), "ivnp.conf")); err == nil {
					t.FailureID("config:upnp_endpoint_accepts_hostless_url")
					t.Fatalf("ParseOperating accepted hostless nat.upnp_endpoint=%q", raw)
				}
			}),
		)
		t.CoverOneOf("mode", 25, chosen, "sam_bearer_world_readable", "sni_class_typo_hex", "upnp_hostless_url")
	}, homun.WithChecks(90), homun.WithSwarm(), homun.WithMaxFailures(3), homun.WithStrictCoverage())
}
