package upnp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/chaos"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/sim"
)

func TestMiningParseHTTPURLRejectsEmptyHostAndInvalidPort(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		var kind string
		var location string
		t.Choose("location_kind",
			homun.Case("empty_hostname", func(t *homun.T) {
				kind = "empty_hostname"
				port := t.Draw("port", gen.UintRange[uint16](1, 65535))
				location = fmt.Sprintf("http://:%d/igd.xml", port)
			}),
			homun.Case("port_over_65535", func(t *homun.T) {
				kind = "port_over_65535"
				port := t.Draw("port", gen.IntRange(65536, 99999))
				location = fmt.Sprintf("http://192.168.1.1:%d/igd.xml", port)
			}),
			homun.Case("port_zero", func(t *homun.T) {
				kind = "port_zero"
				location = "http://192.168.1.1:0/igd.xml"
			}),
		)
		t.CoverOneOf("location_kind", 15, kind, "empty_hostname", "port_over_65535", "port_zero")

		pkt := []byte("HTTP/1.1 200 OK\r\nLOCATION: " + location + "\r\nST: " + InternetGatewayDevice + "\r\nUSN: uuid:test\r\n\r\n")
		resp, err := ParseSSDPResponse(pkt)
		if !errors.Is(err, ErrInvalidSSDPResponse) {
			t.FailureID("upnp:ssdp_location:" + kind)
			t.Fatalf("ParseSSDPResponse accepted invalid LOCATION %q (parsed=%q, err=%v)", location, resp.Location, err)
		}
	}, homun.WithChecks(150), homun.WithMaxFailures(3), homun.WithStrictCoverage())
}

func TestMiningDescribeRejectsCrossHostURLBaseAndControlURL(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		useURLBase := t.Draw("use_url_base", gen.Bool())
		target := t.Draw("target", gen.OneOf(
			"http://169.254.169.254/latest/meta-data/",
			"http://attacker.example:8080/control",
			"http://192.168.1.1:9999/control",
		))
		t.CoverBool("use_url_base", 25, 25, useURLBase)

		homun.SyncTest(t, func(t *homun.T) {
			var xmlBody string
			if useURLBase {
				xmlBody = `<?xml version="1.0"?><root><URLBase>` + target + `</URLBase><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>ctl</controlURL></service></serviceList></device></root>`
			} else {
				xmlBody = `<?xml version="1.0"?><root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>` + target + `</controlURL></service></serviceList></device></root>`
			}
			pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/xml")
				_, _ = w.Write([]byte(xmlBody))
			}))
			defer pipe.Close()

			loc, err := url.Parse("http://192.168.1.1:5000/description.xml")
			if err != nil {
				t.Fatalf("parse location: %v", err)
			}
			client := &Client{HTTPClient: pipe.Client()}
			gw, err := client.Describe(t.Context(), loc)
			if err == nil && gw.ControlURL.Host != loc.Host {
				t.FailureID("upnp:describe_cross_host_control")
				t.Fatalf("Describe from %s accepted cross-host ControlURL %s (useURLBase=%t)", loc, gw.ControlURL, useURLBase)
			}
		})
	}, homun.WithChecks(60), homun.WithStrictCoverage())
}

func TestMiningDescribeRejectsCrossHostRedirect(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		target := t.Draw("redirect_target", gen.OneOf(
			"http://169.254.169.254/latest/meta-data/",
			"http://attacker.example:8080/igd.xml",
		))
		homun.SyncTest(t, func(t *homun.T) {
			var hitCrossHost atomic.Bool
			pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Host == "192.168.1.1:5000" {
					http.Redirect(w, r, target, http.StatusFound)
					return
				}
				hitCrossHost.Store(true)
				w.Header().Set("Content-Type", "text/xml")
				_, _ = w.Write([]byte(`<?xml version="1.0"?><root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></root>`))
			}))
			defer pipe.Close()

			loc, _ := url.Parse("http://192.168.1.1:5000/description.xml")
			client := &Client{HTTPClient: pipe.Client()}
			_, err := client.Describe(t.Context(), loc)
			if hitCrossHost.Load() {
				t.FailureID("upnp:describe_cross_host_redirect")
				t.Fatalf("Describe followed cross-host redirect to %s (err=%v)", target, err)
			}
		})
	}, homun.WithChecks(20))
}

func TestMiningExternalAddressValidatesGatewayWithoutPanic(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		var kind string
		var gw Gateway
		t.Choose("gateway_kind",
			homun.Case("nil_control_url", func(t *homun.T) {
				kind = "nil_control_url"
				gw = Gateway{ServiceType: "urn:schemas-upnp-org:service:WANIPConnection:2"}
			}),
			homun.Case("invalid_service_type", func(t *homun.T) {
				kind = "invalid_service_type"
				u, _ := url.Parse("http://192.168.1.1:5000/ctl")
				gw = Gateway{ControlURL: u, ServiceType: "urn:evil:service:Bad:1"}
			}),
			homun.Case("non_http_scheme", func(t *homun.T) {
				kind = "non_http_scheme"
				u, _ := url.Parse("file:///etc/passwd")
				gw = Gateway{ControlURL: u, ServiceType: "urn:schemas-upnp-org:service:WANIPConnection:2"}
			}),
			homun.Case("userinfo_url", func(t *homun.T) {
				kind = "userinfo_url"
				u, _ := url.Parse("http://user:pass@192.168.1.1:5000/ctl")
				gw = Gateway{ControlURL: u, ServiceType: "urn:schemas-upnp-org:service:WANIPConnection:2"}
			}),
		)
		t.CoverOneOf("gateway_kind", 10, kind, "nil_control_url", "invalid_service_type", "non_http_scheme", "userinfo_url")

		homun.SyncTest(t, func(t *homun.T) {
			var hitNetwork atomic.Bool
			pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hitNetwork.Store(true)
				w.WriteHeader(http.StatusInternalServerError)
			}))
			defer pipe.Close()
			client := &Client{HTTPClient: pipe.Client()}

			var panicked any
			var err error
			func() {
				defer func() { panicked = recover() }()
				_, err = client.ExternalAddress(t.Context(), gw)
			}()
			if panicked != nil {
				t.FailureID("upnp:external_address_panic:" + kind)
				t.Fatalf("ExternalAddress panicked on %s: %v", kind, panicked)
			}
			if err == nil || hitNetwork.Load() {
				t.FailureID("upnp:external_address_unvalidated:" + kind)
				t.Fatalf("ExternalAddress did not reject invalid gateway %s before HTTP (hitNetwork=%t, err=%v)", kind, hitNetwork.Load(), err)
			}
		})
	}, homun.WithChecks(80), homun.WithMaxFailures(4), homun.WithStrictCoverage())
}

func TestMiningParseSOAPStringResponseRejectsNestedElements(t *testing.T) {
	const serviceType = "urn:schemas-upnp-org:service:WANIPConnection:2"
	homun.Check(t, func(t *homun.T) {
		tag := t.Draw("tag", gen.StringAlphaNum(1, 8))
		xmlText := `<?xml version="1.0"?><s:Envelope xmlns:s="` + soapEnvelopeNamespace + `"><s:Body><u:GetExternalIPAddressResponse xmlns:u="` + serviceType + `"><NewExternalIPAddress>198.51.<` + tag + `>100.9</` + tag + `></NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`
		got, err := parseSOAPStringResponse(strings.NewReader(xmlText), serviceType, "GetExternalIPAddress", "NewExternalIPAddress")
		if err == nil {
			t.FailureID("upnp:soap_nested_element_concat")
			t.Fatalf("parseSOAPStringResponse accepted nested <%s> element and concatenated value %q", tag, got)
		}
	}, homun.WithChecks(40))
}

func TestMiningSSDPParsePropertiesAndZoneIPv6(t *testing.T) {
	t.Run("StructuredMutations", func(t *testing.T) {
		homun.Check(t, func(t *homun.T) {
			var kind string
			var pkt []byte
			t.Choose("ssdp_case",
				homun.Case("valid_ipv4", func(t *homun.T) {
					kind = "valid_ipv4"
					ip := t.Draw("ip", gen.IPAddr().Filter(func(a netip.Addr) bool { return a.Is4() }))
					port := t.Draw("port", gen.UintRange[uint16](1, 65535))
					pkt = []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nLOCATION: http://%s:%d/igd.xml\r\nST: %s\r\nUSN: uuid:v4\r\n\r\n   \t ", ip, port, InternetGatewayDevice))
				}),
				homun.Case("valid_ipv6_zone", func(t *homun.T) {
					kind = "valid_ipv6_zone"
					zone := t.Draw("zone", gen.StringAlphaNum(1, 6))
					port := t.Draw("port", gen.UintRange[uint16](1, 65535))
					pkt = []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nLOCATION: http://[fe80::1%%25%s]:%d/igd.xml\r\nST: %s\r\nUSN: uuid:v6\r\n\r\n", zone, port, InternetGatewayDevice))
				}),
				homun.Case("duplicate_header_case", func(t *homun.T) {
					kind = "duplicate_header_case"
					pkt = []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.1/a.xml\r\nlocation: http://192.0.2.2/b.xml\r\n\r\n")
				}),
				homun.Case("folded_header", func(t *homun.T) {
					kind = "folded_header"
					pkt = []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.1/a.xml\r\n continued\r\n\r\n")
				}),
				homun.Case("non_empty_body", func(t *homun.T) {
					kind = "non_empty_body"
					body := t.Draw("body", gen.StringAlphaNum(1, 16))
					pkt = []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.1/a.xml\r\n\r\n" + body)
				}),
				homun.Case("userinfo_rejected", func(t *homun.T) {
					kind = "userinfo_rejected"
					pkt = []byte("HTTP/1.1 200 OK\r\nLOCATION: http://user:pass@192.0.2.1/a.xml\r\n\r\n")
				}),
			)
			t.CoverOneOf("ssdp_case", 10, kind, "valid_ipv4", "valid_ipv6_zone", "duplicate_header_case", "folded_header", "non_empty_body", "userinfo_rejected")

			resp, err := ParseSSDPResponse(pkt)
			switch kind {
			case "valid_ipv4", "valid_ipv6_zone":
				if err != nil || resp.Location == nil || resp.ST != InternetGatewayDevice {
					t.Fatalf("%s failed: resp=%+v err=%v", kind, resp, err)
				}
			default:
				if !errors.Is(err, ErrInvalidSSDPResponse) {
					t.Fatalf("%s expected ErrInvalidSSDPResponse, got err=%v resp=%+v", kind, err, resp)
				}
			}
		}, homun.WithChecks(200), homun.WithSwarm(), homun.WithStrictCoverage())
	})

	t.Run("ArbitraryBytesNoPanic", func(t *testing.T) {
		homun.Check(t, func(t *homun.T) {
			raw := t.Draw("raw", gen.Bytes(0, 256))
			_, _ = ParseSSDPResponse(raw)
		}, homun.WithChecks(300))
	})

	t.Run("DiscoveryRequestBounds", func(t *testing.T) {
		homun.Exhaust(t, func(t *homun.T) {
			mx := t.Draw("mx", gen.OneOf(0, 1, 2, 5, 6, -1))
			target := t.Draw("target", gen.OneOf("", "upnp:rootdevice", "bad\r\nST: x", "bad\nx"))
			req, err := DiscoveryRequest(target, mx)
			wantOK := target != "" && !strings.ContainsAny(target, "\r\n") && mx >= 1 && mx <= 5
			if (err == nil) != wantOK {
				t.Fatalf("DiscoveryRequest(%q, %d) err=%v wantOK=%t", target, mx, err, wantOK)
			}
			if wantOK && !strings.HasSuffix(string(req), "\r\n\r\n") {
				t.Fatalf("request missing terminator: %q", req)
			}
		})
	})
}

func TestMiningUPnPHTTPChaos(t *testing.T) {
	const serviceType = "urn:schemas-upnp-org:service:WANIPConnection:2"
	faultCfg := chaos.DefaultHTTPFaultConfig()
	homun.Check(t, func(t *homun.T) {
		fault := t.Draw("fault", chaos.GenHTTPFault(faultCfg))
		op := t.Draw("op", gen.OneOf("describe", "add", "delete", "external_ip"))
		t.CoverOneOf("fault_kind", 5, fault.Kind,
			chaos.HTTPFaultNone,
			chaos.HTTPFaultStatus,
			chaos.HTTPFaultConnReset,
			chaos.HTTPFaultTimeout,
			chaos.HTTPFaultTruncatedBody,
			chaos.HTTPFaultAmbiguousCommit,
		)
		t.CoverOneOf("op", 10, op, "describe", "add", "delete", "external_ip")

		homun.SyncTest(t, func(t *homun.T) {
			pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/desc.xml":
					w.Header().Set("Content-Type", "text/xml")
					_, _ = w.Write([]byte(`<?xml version="1.0"?><root><device><serviceList><service><serviceType>` + serviceType + `</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></root>`))
				case "/ctl":
					action := r.Header.Get("SOAPAction")
					switch {
					case strings.HasSuffix(action, `#AddPortMapping"`):
						_, _ = w.Write([]byte(`<?xml version="1.0"?><s:Envelope xmlns:s="` + soapEnvelopeNamespace + `"><s:Body><u:AddPortMappingResponse xmlns:u="` + serviceType + `"/></s:Body></s:Envelope>`))
					case strings.HasSuffix(action, `#DeletePortMapping"`):
						_, _ = w.Write([]byte(`<?xml version="1.0"?><s:Envelope xmlns:s="` + soapEnvelopeNamespace + `"><s:Body><u:DeletePortMappingResponse xmlns:u="` + serviceType + `"/></s:Body></s:Envelope>`))
					case strings.HasSuffix(action, `#GetExternalIPAddress"`):
						_, _ = w.Write([]byte(`<?xml version="1.0"?><s:Envelope xmlns:s="` + soapEnvelopeNamespace + `"><s:Body><u:GetExternalIPAddressResponse xmlns:u="` + serviceType + `"><NewExternalIPAddress>198.51.100.42</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`))
					default:
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = w.Write([]byte(`<?xml version="1.0"?><s:Envelope xmlns:s="` + soapEnvelopeNamespace + `"><s:Body><s:Fault><faultstring>bad</faultstring></s:Fault></s:Body></s:Envelope>`))
					}
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer pipe.Close()

			ctrl := chaos.NewHTTPController(fault)
			httpClient := &http.Client{Transport: ctrl.Wrap(pipe), Timeout: 2 * time.Second}
			client := &Client{HTTPClient: httpClient}
			loc, _ := url.Parse("http://192.168.1.1:5000/desc.xml")
			ctl, _ := url.Parse("http://192.168.1.1:5000/ctl")
			gw := Gateway{Location: loc, ControlURL: ctl, ServiceType: serviceType}

			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()

			var err error
			switch op {
			case "describe":
				_, err = client.Describe(ctx, loc)
			case "add":
				err = client.AddPortMapping(ctx, gw, PortMapping{
					ExternalPort:   4242,
					InternalPort:   4242,
					Protocol:       "TCP",
					InternalClient: "192.168.1.10",
					Enabled:        true,
				})
			case "delete":
				err = client.DeletePortMapping(ctx, gw, "", 4242, "TCP")
			case "external_ip":
				addr, e := client.ExternalAddress(ctx, gw)
				err = e
				if err == nil && addr.String() != "198.51.100.42" {
					t.Fatalf("unexpected external addr %s", addr)
				}
			}

			if fault.Kind == chaos.HTTPFaultNone {
				if err != nil {
					t.Fatalf("op=%s failed without fault: %v", op, err)
				}
			} else if err == nil {
				t.Fatalf("op=%s succeeded despite injected fault %v", op, fault)
			}
			pipe.Wait()
		})
	}, homun.WithChecks(300), homun.WithStrictCoverage())
}

func TestMiningUPnPSOAPFaultHandling(t *testing.T) {
	const serviceType = "urn:schemas-upnp-org:service:WANIPConnection:2"
	faultXML := `<?xml version="1.0"?><s:Envelope xmlns:s="` + soapEnvelopeNamespace + `"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`
	homun.Check(t, func(t *homun.T) {
		status := t.Draw("status", gen.OneOf(500, 400, 200))
		malformed := t.Draw("malformed", gen.Bool())
		t.CoverOneOf("status", 15, status, 500, 400, 200)
		t.CoverBool("malformed", 25, 25, malformed)

		homun.SyncTest(t, func(t *homun.T) {
			pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				if malformed {
					_, _ = w.Write([]byte("not xml"))
					return
				}
				_, _ = w.Write([]byte(faultXML))
			}))
			defer pipe.Close()
			ctl, _ := url.Parse("http://192.168.1.1:5000/ctl")
			gw := Gateway{ControlURL: ctl, ServiceType: serviceType}
			client := &Client{HTTPClient: pipe.Client()}
			err := client.AddPortMapping(t.Context(), gw, PortMapping{
				ExternalPort:   4242,
				InternalPort:   4242,
				Protocol:       "TCP",
				InternalClient: "192.168.1.10",
				Enabled:        true,
			})
			if malformed {
				if err == nil || errors.Is(err, ErrSOAPFault) {
					t.Fatalf("malformed fault body (status=%d) got err=%v", status, err)
				}
			} else if !errors.Is(err, ErrSOAPFault) {
				t.Fatalf("valid SOAP fault (status=%d) got err=%v want ErrSOAPFault", status, err)
			}
			pipe.Wait()
		})
	}, homun.WithChecks(60), homun.WithStrictCoverage())
}

func TestMiningUPnPSOAPRejectsCrossOriginRedirectsAndOriginMismatch(t *testing.T) {
	const serviceType = "urn:schemas-upnp-org:service:WANIPConnection:2"
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://127.0.0.1:9/evil")
			w.WriteHeader(status)
		}))
		ctl, _ := url.Parse("http://192.168.1.1:5000/ctl")
		loc, _ := url.Parse("http://192.168.1.1:5000/desc.xml")
		client := &Client{HTTPClient: pipe.Client()}
		if _, err := client.ExternalAddress(t.Context(), Gateway{Location: loc, ControlURL: ctl, ServiceType: serviceType}); err == nil {
			pipe.Close()
			t.Fatalf("ExternalAddress followed cross-origin HTTP %d redirect", status)
		}
		pipe.Wait()
		pipe.Close()
	}

	ctl, _ := url.Parse("http://192.168.1.2:5000/ctl")
	loc, _ := url.Parse("http://192.168.1.1:5000/desc.xml")
	client := &Client{}
	if _, err := client.ExternalAddress(t.Context(), Gateway{Location: loc, ControlURL: ctl, ServiceType: serviceType}); err == nil {
		t.Fatal("ExternalAddress accepted mismatched Location and ControlURL origins")
	}

	for _, bad := range []string{"http://router-\u212a.local:5000/desc.xml", "http://192.168.1.1:080/desc.xml", "http://192.168.1.1:/desc.xml"} {
		if _, err := parseHTTPURL(bad); err == nil {
			t.Fatalf("parseHTTPURL accepted invalid URL %q", bad)
		}
	}

	deep := strings.Repeat("<device><deviceList>", 20) + strings.Repeat("</deviceList></device>", 20)
	if _, err := parseDescription(strings.NewReader("<root>" + deep + "</root>")); err == nil {
		t.Fatal("parseDescription accepted deeply nested XML")
	}
	locMismatch, _ := url.Parse("http://169.254.169.254/desc.xml")
	if locationMatchesSender(locMismatch, &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1900}) {
		t.Fatal("locationMatchesSender accepted mismatched sender IP")
	}
	locMatch, _ := url.Parse("http://192.168.1.1:5000/desc.xml")
	if !locationMatchesSender(locMatch, &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1900}) {
		t.Fatal("locationMatchesSender rejected matching sender IP")
	}
	pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<root>" + strings.Repeat(" ", 1<<20) + "</root>"))
	}))
	defer pipe.Close()
	if _, err := (&Client{HTTPClient: pipe.Client()}).Describe(t.Context(), locMatch); err == nil || !strings.Contains(err.Error(), "exceeds 1 MiB") {
		t.Fatalf("Describe oversized body err = %v, want exceeds 1 MiB", err)
	}
	pipe.Wait()
}
