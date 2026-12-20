package upnp

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/bounds"
)

const (
	wanIPConnection  = "urn:schemas-upnp-org:service:WANIPConnection:"
	wanPPPConnection = "urn:schemas-upnp-org:service:WANPPPConnection:"
)

// Gateway identifies the port-mapping service exposed by an IGD.
type Gateway struct {
	Location    *url.URL
	ControlURL  *url.URL
	ServiceType string
}

// Describe downloads an IGD device description and locates its WANIPConnection
// service, falling back to WANPPPConnection only when no IP service is present.
func (c *Client) Describe(ctx context.Context, location *url.URL) (Gateway, error) {
	if location == nil {
		return Gateway{}, fmt.Errorf("upnp: description location is required")
	}
	if _, err := parseHTTPURL(location.String()); err != nil {
		return Gateway{}, fmt.Errorf("upnp: invalid description location: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		return Gateway{}, fmt.Errorf("upnp: create description request: %w", err)
	}
	httpClient := c.sameOriginHTTPClient(location)
	response, err := httpClient.Do(request)
	if err != nil {
		return Gateway{}, fmt.Errorf("upnp: fetch device description: %w", err)
	}
	if response == nil || response.Body == nil {
		return Gateway{}, fmt.Errorf("upnp: device description has no body")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Gateway{}, fmt.Errorf("upnp: device description returned HTTP %d", response.StatusCode)
	}

	description, err := parseDescription(response.Body)
	if err != nil {
		return Gateway{}, err
	}
	base := location
	if description.URLBase != "" {
		baseURL, err := parseHTTPURL(description.URLBase)
		if err != nil {
			return Gateway{}, fmt.Errorf("upnp: invalid URLBase: %w", err)
		}
		if !sameOrigin(location, baseURL) {
			return Gateway{}, fmt.Errorf("upnp: URLBase origin does not match description location")
		}
		base = baseURL
	}
	service, ok := description.bestMappingService()
	if !ok {
		return Gateway{}, fmt.Errorf("upnp: device description has no WAN connection service")
	}
	control, err := resolveControlURL(base, service.ControlURL)
	if err != nil {
		return Gateway{}, err
	}
	if !sameOrigin(location, control) {
		return Gateway{}, fmt.Errorf("upnp: control URL origin does not match description location")
	}
	return Gateway{Location: cloneURL(location), ControlURL: control, ServiceType: service.ServiceType}, nil
}

// Describe discovers an IGD description using a zero-value Client.
func Describe(ctx context.Context, location *url.URL) (Gateway, error) {
	return new(Client).Describe(ctx, location)
}

type deviceDescription struct {
	URLBase string `xml:"URLBase"`
	Device  device `xml:"device"`
}

type device struct {
	Services []service `xml:"serviceList>service"`
	Devices  []device  `xml:"deviceList>device"`
}

type service struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

const (
	maxDescriptionDepth    = 16
	maxDescriptionElements = 4096
)

func parseDescription(reader io.Reader) (deviceDescription, error) {
	raw, err := bounds.ReadAll(reader, 1<<20, 0)
	if err != nil {
		if errors.Is(err, bounds.ErrLimitExceeded) {
			return deviceDescription{}, fmt.Errorf("upnp: device description exceeds 1 MiB")
		}
		return deviceDescription{}, fmt.Errorf("upnp: parse device description: %w", err)
	}
	depthCheck := xml.NewDecoder(bytes.NewReader(raw))
	depth, elements := 0, 0
	for {
		tok, tokErr := depthCheck.Token()
		if tokErr == io.EOF {
			break
		}
		if tokErr != nil {
			return deviceDescription{}, fmt.Errorf("upnp: parse device description: %w", tokErr)
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
			elements++
			if depth > maxDescriptionDepth || elements > maxDescriptionElements {
				return deviceDescription{}, fmt.Errorf("upnp: device description exceeds nesting or element limit")
			}
		case xml.EndElement:
			depth--
		}
	}
	var description deviceDescription
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&description); err != nil {
		return deviceDescription{}, fmt.Errorf("upnp: parse device description: %w", err)
	}
	if err := requireEOF(decoder); err != nil {
		return deviceDescription{}, fmt.Errorf("upnp: parse device description: %w", err)
	}
	return description, nil
}

func (description deviceDescription) bestMappingService() (service, bool) {
	var ppp service
	var visit func(device) (service, bool)
	visit = func(current device) (service, bool) {
		for _, candidate := range current.Services {
			if !validServiceType(candidate.ServiceType) || strings.TrimSpace(candidate.ControlURL) == "" {
				continue
			}
			switch {
			case strings.HasPrefix(candidate.ServiceType, wanIPConnection):
				return candidate, true
			case strings.HasPrefix(candidate.ServiceType, wanPPPConnection) && ppp.ServiceType == "":
				ppp = candidate
			}
		}
		for _, child := range current.Devices {
			if found, ok := visit(child); ok {
				return found, true
			}
		}
		return service{}, false
	}
	if mapping, ok := visit(description.Device); ok {
		return mapping, true
	}
	return ppp, ppp.ServiceType != ""
}

func validServiceType(value string) bool {
	prefix := ""
	switch {
	case strings.HasPrefix(value, wanIPConnection):
		prefix = wanIPConnection
	case strings.HasPrefix(value, wanPPPConnection):
		prefix = wanPPPConnection
	default:
		return false
	}
	version, err := strconv.ParseUint(strings.TrimPrefix(value, prefix), 10, 16)
	return err == nil && version > 0
}

func resolveControlURL(base *url.URL, raw string) (*url.URL, error) {
	reference, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("upnp: invalid control URL: %w", err)
	}
	if reference.User != nil {
		return nil, fmt.Errorf("upnp: control URL must not include user information")
	}
	resolved := base.ResolveReference(reference)
	if _, err := parseHTTPURL(resolved.String()); err != nil {
		return nil, fmt.Errorf("upnp: invalid control URL: %w", err)
	}
	return resolved, nil
}

func cloneURL(value *url.URL) *url.URL {
	copy := *value
	return &copy
}

func requireEOF(decoder *xml.Decoder) error {
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if chars, ok := token.(xml.CharData); !ok || strings.TrimSpace(string(chars)) != "" {
			return fmt.Errorf("unexpected trailing XML")
		}
	}
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

func (c *Client) sameOriginHTTPClient(origin *url.URL) *http.Client {
	base := c.httpClient()
	client := *base
	prevCheckRedirect := base.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("upnp: stopped after 10 redirects")
		}
		if _, err := parseHTTPURL(req.URL.String()); err != nil {
			return fmt.Errorf("upnp: invalid redirect target: %w", err)
		}
		if !sameOrigin(origin, req.URL) {
			return fmt.Errorf("upnp: cross-origin redirect rejected")
		}
		if prevCheckRedirect != nil {
			return prevCheckRedirect(req, via)
		}
		return nil
	}
	return &client
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	schemeA, okA := ascii.LowerStrict(a.Scheme)
	schemeB, okB := ascii.LowerStrict(b.Scheme)
	if !okA || !okB || schemeA != schemeB {
		return false
	}
	hostA := a.Hostname()
	hostB := b.Hostname()
	if !ascii.IsASCII(hostA) || !ascii.IsASCII(hostB) || !ascii.EqualFold(hostA, hostB) {
		return false
	}
	return effectivePort(schemeA, a.Port()) == effectivePort(schemeB, b.Port())
}

func effectivePort(scheme, port string) string {
	if port != "" {
		return port
	}
	if scheme == "https" {
		return "443"
	}
	return "80"
}
