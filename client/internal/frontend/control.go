package frontend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gosuda.org/ivnp/controlplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/bounds"
	"gosuda.org/ivnp/internal/ingress"
)

const (
	defaultControlAddress     = "127.0.0.1:7657"
	maxControlImportPeers     = 64
	maxControlImportJSONBytes = 1 << 20
	maxControlRouterInfoBytes = foundation.NetworkDatabaseMaxRouterInfoBytes
)

// StatusProvider provides current status and readiness information.
type StatusProvider interface {
	ClientStatus(context.Context) (controlplane.ManagementStatus, error)
}

// DestinationCatalog lists local destinations.
type DestinationCatalog interface {
	ListDestinations(context.Context) ([]controlplane.DestinationSummary, error)
}

// RouterPeerManager exports signed RouterInfo records and manually registers
// verified peer RouterInfos into the router's NetDB for network bootstrapping.
type RouterPeerManager interface {
	ExportLocalRouterInfo() ([]byte, error)
	ExportPeerRouterInfo(foundation.Hash) ([]byte, bool)
	ImportRouterInfo(context.Context, []byte) (foundation.Hash, error)
}

// TransitDrainer initiates graceful transit tunnel draining without shutting
// down the router immediately.
type TransitDrainer interface {
	BeginDrain()
	ActiveParticipatingTunnels() int
}

// ControlConfig configures the local HTTP control server.
type ControlConfig struct {
	ListenAddress     string
	AllowRemote       bool
	BearerToken       string
	Status            StatusProvider
	Catalog           DestinationCatalog
	RouterPeers       RouterPeerManager
	Drainer           TransitDrainer
	MaxConnections    int
	MaxHeaderBytes    int
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	Listen            func(context.Context, string, string) (net.Listener, error)
	PanicReporter     ingress.Reporter
}

// Control is an authenticated HTTP server exposing readiness and destination endpoints.
type Control struct {
	config ControlConfig
	server server
	token  [32]byte
}

func NewControl(config ControlConfig) (*Control, error) {
	if !validBearerToken(config.BearerToken) {
		return nil, ErrInvalidConfig
	}
	if config.ListenAddress == "" {
		config.ListenAddress = defaultControlAddress
	}
	if config.MaxConnections == 0 {
		config.MaxConnections = defaultMaxConnections
	}
	if config.MaxHeaderBytes == 0 {
		config.MaxHeaderBytes = defaultMaxHeaderBytes
	}
	if config.ReadHeaderTimeout == 0 {
		config.ReadHeaderTimeout = 10 * time.Second
	}
	if config.ReadTimeout == 0 {
		config.ReadTimeout = 30 * time.Second
	}
	if config.WriteTimeout == 0 {
		config.WriteTimeout = 30 * time.Second
	}
	if config.IdleTimeout == 0 {
		config.IdleTimeout = 30 * time.Second
	}
	newControlRejected := config.MaxConnections < 1 || config.MaxHeaderBytes < 1024 || config.ReadHeaderTimeout < 1 || config.ReadTimeout < 1 || config.WriteTimeout < 1
	if !newControlRejected {
		newControlRejected = config.IdleTimeout < 1
	}
	if newControlRejected {
		return nil, ErrInvalidConfig
	}
	return &Control{config: config, token: sha256.Sum256([]byte(config.BearerToken))}, nil
}

func (c *Control) Start(ctx context.Context) error {
	if c == nil {
		return net.ErrClosed
	}
	httpServer := &http.Server{
		Handler: recoverHTTP(c.config.PanicReporter, func(w http.ResponseWriter, request *http.Request) {
			c.server.serveActivity(func() {
				c.serveHTTP(w, request)
			})
		}),
		ReadHeaderTimeout: c.config.ReadHeaderTimeout,
		ReadTimeout:       c.config.ReadTimeout,
		WriteTimeout:      c.config.WriteTimeout,
		IdleTimeout:       c.config.IdleTimeout,
		MaxHeaderBytes:    c.config.MaxHeaderBytes,
		ConnState:         c.server.connState,
		BaseContext: func(net.Listener) context.Context {
			return c.server.runningContext()
		},
	}
	return c.server.start(ctx, c.config.ListenAddress, c.config.AllowRemote, c.config.MaxConnections, c.config.Listen, func(listener net.Listener) {
		_ = httpServer.Serve(listener)
	})
}

func (c *Control) Close() error {
	if c == nil {
		return nil
	}
	return c.server.close()
}

func (c *Control) Wait() error {
	if c == nil {
		return net.ErrClosed
	}
	return c.server.wait()

}

func (c *Control) Addr() net.Addr {
	if c == nil {
		return nil
	}
	return c.server.addr()
}

func (c *Control) serveHTTP(w http.ResponseWriter, request *http.Request) {
	if !c.authorized(request.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ivnp"`)
		rejectHTTP(w, request, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch request.URL.Path {
	case "/readyz":
		if !requireEmptyGET(w, request) {
			return
		}
		status, ok := c.status(request.Context(), w, request)
		if !ok {
			return
		}
		if !status.Ready {
			writeJSON(w, http.StatusServiceUnavailable, status)
			return
		}
		writeJSON(w, http.StatusOK, status)
	case "/status":
		if !requireEmptyGET(w, request) {
			return
		}
		status, ok := c.status(request.Context(), w, request)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, status)
	case "/destinations":
		if !requireEmptyGET(w, request) {
			return
		}
		if c.config.Catalog == nil {
			rejectHTTP(w, request, "destination catalog unavailable", http.StatusServiceUnavailable)
			return
		}
		destinations, err := c.config.Catalog.ListDestinations(request.Context())
		if err != nil {
			rejectHTTP(w, request, "destination catalog unavailable", http.StatusServiceUnavailable)
			return
		}
		if destinations == nil {
			destinations = []controlplane.DestinationSummary{}
		}
		writeJSON(w, http.StatusOK, struct {
			Destinations []controlplane.DestinationSummary `json:"destinations"`
		}{Destinations: destinations})
	case "/router-info":
		if request.Method == http.MethodPost {
			c.handlePeerImport(w, request)
			return
		}
		if !requireEmptyGET(w, request) {
			return
		}
		c.handleRouterInfoExport(w, request)
	case "/peers/import":
		if request.Method != http.MethodPost {
			rejectHTTP(w, request, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		c.handlePeerImport(w, request)
	case "/drain":
		if request.Method != http.MethodPost {
			rejectHTTP(w, request, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if c.config.Drainer == nil {
			rejectHTTP(w, request, "drain unavailable", http.StatusServiceUnavailable)
			return
		}
		c.config.Drainer.BeginDrain()
		writeJSON(w, http.StatusOK, struct {
			Draining             bool `json:"draining"`
			ParticipatingTunnels int  `json:"participating_tunnels"`
		}{
			Draining:             true,
			ParticipatingTunnels: c.config.Drainer.ActiveParticipatingTunnels(),
		})
	default:
		if !requireEmptyGET(w, request) {
			return
		}
		rejectHTTP(w, request, "not found", http.StatusNotFound)
	}
}

func requireEmptyGET(w http.ResponseWriter, request *http.Request) bool {
	if request.Method != http.MethodGet || request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
		rejectHTTP(w, request, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

type exportedRouterInfoResponse struct {
	Hash             string `json:"hash"`
	B32              string `json:"b32"`
	NetworkID        uint32 `json:"network_id,omitempty"`
	Published        uint64 `json:"published,omitempty"`
	Bytes            int    `json:"bytes"`
	RouterInfoBase64 string `json:"router_info_base64"`
}

type importedPeerItem struct {
	Hash string `json:"hash"`
	B32  string `json:"b32"`
}

type importPeersResponse struct {
	Count    int                `json:"count"`
	Imported []importedPeerItem `json:"imported"`
}

type importPeersJSONRequest struct {
	RouterInfoBase64  string   `json:"router_info_base64"`
	RouterInfosBase64 []string `json:"router_infos_base64"`
}

func (c *Control) handleRouterInfoExport(w http.ResponseWriter, request *http.Request) {
	if c.config.RouterPeers == nil {
		rejectHTTP(w, request, "router peer manager unavailable", http.StatusServiceUnavailable)
		return
	}
	var raw []byte
	var err error
	if hashParam := strings.TrimSpace(request.URL.Query().Get("hash")); hashParam != "" {
		hash, parseErr := parseRouterHashParam(hashParam)
		if parseErr != nil {
			rejectHTTP(w, request, "invalid router hash", http.StatusBadRequest)
			return
		}
		var ok bool
		raw, ok = c.config.RouterPeers.ExportPeerRouterInfo(hash)
		if !ok || len(raw) == 0 {
			rejectHTTP(w, request, "router info not found", http.StatusNotFound)
			return
		}
	} else {
		raw, err = c.config.RouterPeers.ExportLocalRouterInfo()
		if err != nil {
			rejectHTTP(w, request, "local router info unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	writeRouterInfoExport(w, request, raw)
}

func writeRouterInfoExport(w http.ResponseWriter, request *http.Request, raw []byte) {
	var hash foundation.Hash
	var netID uint32
	var published uint64
	if info, err := foundation.NetworkDatabaseParseRouterInfo(raw); err == nil {
		hash = info.Hash()
		published = info.Published
		netID = routerInfoNetIDValue(info)
	}
	hashB64 := foundation.EncodeI2PBase64(hash[:])
	format := strings.ToLower(strings.TrimSpace(request.URL.Query().Get("format")))
	wantJSON := format == "json" || (format == "" && strings.Contains(strings.ToLower(request.Header.Get("Accept")), "application/json"))
	if wantJSON {
		writeJSON(w, http.StatusOK, exportedRouterInfoResponse{
			Hash:             hashB64,
			B32:              foundation.B32(hash),
			NetworkID:        netID,
			Published:        published,
			Bytes:            len(raw),
			RouterInfoBase64: base64.StdEncoding.EncodeToString(raw),
		})
		return
	}
	filename := "routerInfo-" + hashB64 + ".dat"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (c *Control) handlePeerImport(w http.ResponseWriter, request *http.Request) {
	if c.config.RouterPeers == nil {
		rejectHTTP(w, request, "router peer manager unavailable", http.StatusServiceUnavailable)
		return
	}
	wires, err := readImportRouterInfos(request)
	if err != nil {
		rejectHTTP(w, request, err.Error(), http.StatusBadRequest)
		return
	}
	imported := make([]importedPeerItem, 0, len(wires))
	for _, wire := range wires {
		hash, importErr := c.config.RouterPeers.ImportRouterInfo(request.Context(), wire)
		if importErr != nil {
			status := http.StatusBadRequest
			if errors.Is(importErr, net.ErrClosed) {
				status = http.StatusServiceUnavailable
			}
			rejectHTTP(w, request, importErr.Error(), status)
			return
		}
		imported = append(imported, importedPeerItem{
			Hash: foundation.EncodeI2PBase64(hash[:]),
			B32:  foundation.B32(hash),
		})
	}
	writeJSON(w, http.StatusOK, importPeersResponse{Count: len(imported), Imported: imported})
}

var (
	errControlReadBody         = errors.New("cannot read request body")
	errControlInvalidJSONSize  = errors.New("invalid JSON request size")
	errControlInvalidJSON      = errors.New("invalid JSON payload")
	errControlImportCount      = errors.New("must provide between 1 and 64 router_info_base64 entries")
	errControlInvalidBase64RI  = errors.New("invalid base64 router info")
	errControlInvalidRawRISize = errors.New("router info payload empty or too large")
	errControlInvalidRouterB32 = errors.New("invalid b32 hash")
	errControlInvalidHash      = errors.New("invalid router hash")
)

func readImportRouterInfos(request *http.Request) ([][]byte, error) {
	contentType := ascii.Lower(strings.TrimSpace(request.Header.Get("Content-Type")))
	if strings.HasPrefix(contentType, "application/json") {
		body, err := bounds.ReadAll(request.Body, maxControlImportJSONBytes, 0)
		if errors.Is(err, bounds.ErrLimitExceeded) {
			return nil, errControlInvalidJSONSize
		}
		if err != nil {
			return nil, errControlReadBody
		}
		if len(body) == 0 {
			return nil, errControlInvalidJSONSize
		}
		var payload importPeersJSONRequest
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, errControlInvalidJSON
		}
		encoded := make([]string, 0, 1+len(payload.RouterInfosBase64))
		if trimmed := strings.TrimSpace(payload.RouterInfoBase64); trimmed != "" {
			encoded = append(encoded, trimmed)
		}
		for _, item := range payload.RouterInfosBase64 {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				encoded = append(encoded, trimmed)
			}
		}
		if len(encoded) == 0 || len(encoded) > maxControlImportPeers {
			return nil, errControlImportCount
		}
		wires := make([][]byte, 0, len(encoded))
		for _, item := range encoded {
			raw, decErr := decodeRouterInfoBase64(item)
			if decErr != nil || len(raw) == 0 || len(raw) > maxControlRouterInfoBytes {
				return nil, errControlInvalidBase64RI
			}
			wires = append(wires, raw)
		}
		return wires, nil
	}
	body, err := bounds.ReadAll(request.Body, int64(maxControlRouterInfoBytes), 0)
	if errors.Is(err, bounds.ErrLimitExceeded) {
		return nil, errControlInvalidRawRISize
	}
	if err != nil {
		return nil, errControlReadBody
	}
	if len(body) == 0 {
		return nil, errControlInvalidRawRISize
	}
	return [][]byte{body}, nil
}

func decodeRouterInfoBase64(encoded string) ([]byte, error) {
	if raw, err := base64.StdEncoding.DecodeString(encoded); err == nil {
		return raw, nil
	}
	if raw, err := base64.RawStdEncoding.DecodeString(encoded); err == nil {
		return raw, nil
	}
	return foundation.DecodeI2PBase64([]byte(encoded))
}

func parseRouterHashParam(raw string) (foundation.Hash, error) {
	trimmed := strings.TrimSpace(raw)
	if encoded, ok := ascii.CutSuffixFold(trimmed, ".b32.i2p"); ok {
		if len(encoded) != 52 || !ascii.IsASCII(encoded) {
			return foundation.Hash{}, errControlInvalidRouterB32
		}
		decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(encoded))
		if err != nil || len(decoded) != foundation.HashLength {
			return foundation.Hash{}, errControlInvalidRouterB32
		}
		var hash foundation.Hash
		copy(hash[:], decoded)
		return hash, nil
	}
	if len(trimmed) == foundation.HashLength*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == foundation.HashLength {
			var hash foundation.Hash
			copy(hash[:], decoded)
			return hash, nil
		}
	}
	if decoded, err := foundation.DecodeI2PBase64([]byte(trimmed)); err == nil && len(decoded) == foundation.HashLength {
		var hash foundation.Hash
		copy(hash[:], decoded)
		return hash, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == foundation.HashLength {
		var hash foundation.Hash
		copy(hash[:], decoded)
		return hash, nil
	}
	return foundation.Hash{}, errControlInvalidHash
}

func routerInfoNetIDValue(info foundation.NetworkDatabaseRouterInfo) uint32 {
	iter := info.Options.Iterator()
	for {
		key, val, ok, err := iter.Next()
		if err != nil || !ok {
			return 0
		}
		if bytes.Equal(key, []byte("netId")) {
			parsed, parseErr := strconv.ParseUint(string(val), 10, 32)
			if parseErr == nil {
				return uint32(parsed)
			}
			return 0
		}
	}
}

func (c *Control) status(ctx context.Context, w http.ResponseWriter, request *http.Request) (controlplane.ManagementStatus, bool) {
	if c.config.Status == nil {
		return controlplane.ManagementStatus{Ready: false, State: "status-unavailable"}, true
	}
	status, err := c.config.Status.ClientStatus(ctx)
	if err != nil {
		rejectHTTP(w, request, "status unavailable", http.StatusServiceUnavailable)
		return controlplane.ManagementStatus{}, false
	}
	return status, true
}

func (c *Control) authorized(value string) bool {
	kind, token, ok := strings.Cut(value, " ")
	if !ok || !ascii.EqualFold(kind, "Bearer") || !validBearerToken(token) {
		return false
	}
	provided := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(provided[:], c.token[:]) == 1
}

func validBearerToken(token string) bool {
	if token == "" {
		return false
	}
	for _, char := range token {
		if char <= ' ' || char == 0x7f {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
