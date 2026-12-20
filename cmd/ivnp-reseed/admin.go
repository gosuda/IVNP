package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/bounds"
	"gosuda.org/ivnp/internal/netaddr"
	"gosuda.org/ivnp/node"
)

const (
	maxReseedAdminImportPeers = 64
	maxReseedAdminJSONBytes   = 1 << 20
	minReseedAdminTokenLen    = 16
)

var (
	errAdminTokenRequired      = errors.New("reseed admin: non-loopback -admin-listen requires -admin-token (or RESEED_ADMIN_TOKEN) with at least 16 bytes")
	errAdminInvalidAddr        = errors.New("reseed admin: -admin-listen must include host and port")
	errAdminInvalidNetID       = errors.New("invalid netid query parameter")
	errAdminRouterInfoNotFound = errors.New("router info not found")
	errAdminRouterInactive     = errors.New("embedded router is not running")
	errAdminReadBody           = errors.New("cannot read request body")
	errAdminInvalidJSONSize    = errors.New("invalid JSON request size")
	errAdminInvalidJSON        = errors.New("invalid JSON payload")
	errAdminImportCount        = errors.New("must provide between 1 and 64 router_info_base64 entries")
	errAdminInvalidBase64RI    = errors.New("invalid base64 router info")
	errAdminInvalidRawRISize   = errors.New("router info payload empty or too large")
	errAdminInvalidB32Hash     = errors.New("invalid b32 router hash")
	errAdminInvalidHash        = errors.New("invalid router hash")
)

type ReseedAdminConfig struct {
	ListenAddress  string
	BearerToken    string
	PrimaryNetID   uint8
	PrimaryStore   *PeerStore
	PrimaryRouter  *node.Subsystem
	Dedicated      map[uint8]*DedicatedNetworkRunner
	TriggerPrimary func(context.Context) error
}

type ReseedAdminServer struct {
	cfg         ReseedAdminConfig
	loopback    bool
	requireAuth bool
	tokenHash   [32]byte
	handler     http.Handler
}

func validateReseedAdminPolicy(listenAddr, token string) (loopback, requireAuth bool, err error) {
	host, _, splitErr := net.SplitHostPort(listenAddr)
	if splitErr != nil {
		return false, false, fmt.Errorf("%w: %w", errAdminInvalidAddr, splitErr)
	}
	if ascii.EqualFold(host, "localhost") {
		return true, token != "", nil
	}
	if netaddr.IsLoopbackHost(host) {
		return true, token != "", nil
	}
	if len(token) < minReseedAdminTokenLen {
		return false, false, errAdminTokenRequired
	}
	return false, true, nil
}

func NewReseedAdminServer(cfg ReseedAdminConfig) (*ReseedAdminServer, error) {
	loopback, requireAuth, err := validateReseedAdminPolicy(cfg.ListenAddress, cfg.BearerToken)
	if err != nil {
		return nil, err
	}
	s := &ReseedAdminServer{
		cfg:         cfg,
		loopback:    loopback,
		requireAuth: requireAuth,
		tokenHash:   sha256.Sum256([]byte(cfg.BearerToken)),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/router-info", s.handleRouterInfo)
	mux.HandleFunc("/admin/peers", s.handlePeers)
	mux.HandleFunc("/admin/peers/import", s.handlePeersImport)
	mux.HandleFunc("/admin/refresh", s.handleRefresh)
	s.handler = s.wrapMiddleware(mux)
	return s, nil
}

func (s *ReseedAdminServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *ReseedAdminServer) wrapMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if s.loopback && !remoteAddrIsLoopback(r.RemoteAddr) {
			writeAdminError(w, http.StatusForbidden, "loopback clients only")
			return
		}
		if s.requireAuth && !s.isAuthorized(r.Header.Get("Authorization")) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ivnp-reseed-admin"`)
			writeAdminError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *ReseedAdminServer) isAuthorized(header string) bool {
	kind, token, ok := strings.Cut(header, " ")
	if !ok || !ascii.EqualFold(kind, "Bearer") || token == "" {
		return false
	}
	provided := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(provided[:], s.tokenHash[:]) == 1
}

func remoteAddrIsLoopback(remoteAddr string) bool {
	if remoteAddr == "" {
		return true
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if ascii.EqualFold(host, "localhost") {
		return true
	}
	return netaddr.IsLoopbackHost(host)
}

func parseOptionalNetID(raw string, fallback uint8) (uint8, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback, false, nil
	}
	parsed, err := strconv.ParseUint(trimmed, 10, 8)
	if err != nil || parsed == 0 {
		return 0, false, errAdminInvalidNetID
	}
	return uint8(parsed), true, nil
}

type adminRouterInfoResponse struct {
	Hash             string `json:"hash"`
	B32              string `json:"b32"`
	NetworkID        uint8  `json:"network_id"`
	Published        uint64 `json:"published,omitempty"`
	Bytes            int    `json:"bytes"`
	RouterInfoBase64 string `json:"router_info_base64"`
}

type adminPeerItem struct {
	Hash        string   `json:"hash"`
	B32         string   `json:"b32"`
	Floodfill   bool     `json:"floodfill"`
	Transports  []string `json:"transports"`
	PublishedAt int64    `json:"published_at"`
	Reachable   bool     `json:"reachable"`
}

type adminPeersResponse struct {
	NetworkID uint8           `json:"network_id"`
	Count     int             `json:"count"`
	Peers     []adminPeerItem `json:"peers"`
}

type adminImportedPeer struct {
	NetworkID uint8  `json:"network_id"`
	Hash      string `json:"hash"`
	B32       string `json:"b32"`
}

type adminImportResponse struct {
	Count    int                 `json:"count"`
	Imported []adminImportedPeer `json:"imported"`
}

type adminImportJSONRequest struct {
	RouterInfoBase64  string   `json:"router_info_base64"`
	RouterInfosBase64 []string `json:"router_infos_base64"`
}

func (s *ReseedAdminServer) handleRouterInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.handlePeersImport(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	netID, _, err := parseOptionalNetID(r.URL.Query().Get("netid"), s.cfg.PrimaryNetID)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, status, exportErr := s.exportRouterInfo(netID, strings.TrimSpace(r.URL.Query().Get("hash")))
	if exportErr != nil {
		writeAdminError(w, status, exportErr.Error())
		return
	}
	writeAdminRouterInfo(w, r, netID, raw)
}

func (s *ReseedAdminServer) exportRouterInfo(netID uint8, hashParam string) ([]byte, int, error) {
	if netID != s.cfg.PrimaryNetID {
		runner := s.cfg.Dedicated[netID]
		if runner == nil {
			return nil, http.StatusBadRequest, fmt.Errorf("dedicated network %d is not configured", netID)
		}
		if hashParam == "" {
			raw, err := runner.ExportLocalRouterInfo()
			if err != nil {
				return nil, http.StatusServiceUnavailable, err
			}
			return raw, http.StatusOK, nil
		}
		hash, err := parseAdminRouterHash(hashParam)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		raw, ok := runner.ExportPeerRouterInfo(hash)
		if !ok {
			return nil, http.StatusNotFound, errAdminRouterInfoNotFound
		}
		return raw, http.StatusOK, nil
	}
	if hashParam == "" {
		if s.cfg.PrimaryRouter == nil {
			return nil, http.StatusServiceUnavailable, errAdminRouterInactive
		}
		raw, err := s.cfg.PrimaryRouter.ExportLocalRouterInfo()
		if err != nil {
			return nil, http.StatusServiceUnavailable, err
		}
		return raw, http.StatusOK, nil
	}
	hash, err := parseAdminRouterHash(hashParam)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	if s.cfg.PrimaryRouter != nil {
		if raw, ok := s.cfg.PrimaryRouter.ExportPeerRouterInfo(hash); ok {
			return raw, http.StatusOK, nil
		}
	}
	if s.cfg.PrimaryStore != nil {
		if rec, ok := s.cfg.PrimaryStore.Get(hash); ok && len(rec.Raw) > 0 {
			return append([]byte(nil), rec.Raw...), http.StatusOK, nil
		}
	}
	return nil, http.StatusNotFound, errAdminRouterInfoNotFound
}

func writeAdminRouterInfo(w http.ResponseWriter, r *http.Request, netID uint8, raw []byte) {
	var hash foundation.Hash
	var published uint64
	if info, err := foundation.NetworkDatabaseParseRouterInfo(raw); err == nil {
		hash = info.Hash()
		published = info.Published
		if parsedNetID, ok := routerInfoNetID(info); ok {
			netID = parsedNetID
		}
	}
	hashB64 := foundation.EncodeI2PBase64(hash[:])
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	wantJSON := format == "json" || (format == "" && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json"))
	if wantJSON {
		writeAdminJSON(w, http.StatusOK, adminRouterInfoResponse{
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

func (s *ReseedAdminServer) handlePeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	netID, _, err := parseOptionalNetID(r.URL.Query().Get("netid"), s.cfg.PrimaryNetID)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}
	var items []adminPeerItem
	if netID == s.cfg.PrimaryNetID {
		if s.cfg.PrimaryStore != nil {
			items = make([]adminPeerItem, 0, s.cfg.PrimaryStore.Len())
			s.cfg.PrimaryStore.Visit(func(rec *PeerRecord) bool {
				items = append(items, adminPeerItem{
					Hash:        foundation.EncodeI2PBase64(rec.Hash[:]),
					B32:         foundation.B32(rec.Hash),
					Floodfill:   rec.IsFloodfill,
					Transports:  peerTransportsList(rec),
					PublishedAt: rec.PublishedAt.UnixMilli(),
					Reachable:   rec.Stats.IsReachable,
				})
				return true
			})
		} else {
			items = make([]adminPeerItem, 0)
		}
	} else {
		runner := s.cfg.Dedicated[netID]
		if runner == nil {
			writeAdminError(w, http.StatusBadRequest, fmt.Errorf("dedicated network %d is not configured", netID).Error())
			return
		}
		records := runner.PeerSnapshot()
		items = make([]adminPeerItem, 0, len(records))
		for i := range records {
			rec := &records[i]
			items = append(items, adminPeerItem{
				Hash:        foundation.EncodeI2PBase64(rec.Hash[:]),
				B32:         foundation.B32(rec.Hash),
				Floodfill:   rec.IsFloodfill,
				Transports:  peerTransportsList(rec),
				PublishedAt: rec.PublishedAt.UnixMilli(),
				Reachable:   rec.Stats.IsReachable,
			})
		}
	}
	writeAdminJSON(w, http.StatusOK, adminPeersResponse{NetworkID: netID, Count: len(items), Peers: items})
}

func peerTransportsList(rec *PeerRecord) []string {
	transports := make([]string, 0, 4)
	if rec.HasNTCP2 {
		transports = append(transports, "NTCP2")
	}
	if rec.HasSSU2 {
		transports = append(transports, "SSU2")
	}
	if rec.HasVTLS {
		transports = append(transports, "VTLS")
	}
	if rec.HasVQUIC {
		transports = append(transports, "VQUIC")
	}
	return transports
}

func (s *ReseedAdminServer) handlePeersImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	explicitNetID, hasExplicit, err := parseOptionalNetID(r.URL.Query().Get("netid"), 0)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}
	wires, err := readAdminImportWires(r)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}
	imported := make([]adminImportedPeer, 0, len(wires))
	for _, wire := range wires {
		ri, parseErr := foundation.NetworkDatabaseParseRouterInfo(wire)
		if parseErr != nil {
			writeAdminError(w, http.StatusBadRequest, "invalid RouterInfo wire bytes")
			return
		}
		riNetID, ok := routerInfoNetID(ri)
		if !ok || riNetID == 0 {
			writeAdminError(w, http.StatusBadRequest, "RouterInfo missing valid netId")
			return
		}
		if hasExplicit && riNetID != explicitNetID {
			writeAdminError(w, http.StatusBadRequest, errRouterInfoNetMismatch.Error())
			return
		}
		hash, importErr := s.importForNetwork(r.Context(), riNetID, wire)
		if importErr != nil {
			writeAdminError(w, http.StatusBadRequest, importErr.Error())
			return
		}
		imported = append(imported, adminImportedPeer{
			NetworkID: riNetID,
			Hash:      foundation.EncodeI2PBase64(hash[:]),
			B32:       foundation.B32(hash),
		})
	}
	writeAdminJSON(w, http.StatusOK, adminImportResponse{Count: len(imported), Imported: imported})
}

func (s *ReseedAdminServer) importForNetwork(ctx context.Context, netID uint8, wire []byte) (foundation.Hash, error) {
	if netID != s.cfg.PrimaryNetID {
		runner := s.cfg.Dedicated[netID]
		if runner == nil {
			return foundation.Hash{}, fmt.Errorf("dedicated network %d is not configured", netID)
		}
		return runner.ImportRouterInfo(ctx, wire)
	}
	rec, ri, err := parseAndVerifyRouterInfoForNet(wire, s.cfg.PrimaryNetID)
	if err != nil {
		return foundation.Hash{}, err
	}
	if s.cfg.PrimaryStore != nil {
		s.cfg.PrimaryStore.AddOrUpdate(ri, wire)
	}
	if s.cfg.PrimaryRouter != nil {
		if _, importErr := s.cfg.PrimaryRouter.ImportRouterInfo(ctx, wire); importErr != nil {
			return foundation.Hash{}, importErr
		}
	}
	return rec.Hash, nil
}

func (s *ReseedAdminServer) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeAdminError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	netID, hasExplicit, err := parseOptionalNetID(r.URL.Query().Get("netid"), 0)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}
	if hasExplicit {
		if netID == s.cfg.PrimaryNetID {
			if s.cfg.TriggerPrimary != nil {
				if refreshErr := s.cfg.TriggerPrimary(r.Context()); refreshErr != nil {
					writeAdminError(w, http.StatusInternalServerError, refreshErr.Error())
					return
				}
			}
			writeAdminJSON(w, http.StatusOK, map[string]any{"refreshed": []uint8{netID}})
			return
		}
		runner := s.cfg.Dedicated[netID]
		if runner == nil {
			writeAdminError(w, http.StatusBadRequest, fmt.Errorf("dedicated network %d is not configured", netID).Error())
			return
		}
		runner.Refresh(r.Context())
		writeAdminJSON(w, http.StatusOK, map[string]any{"refreshed": []uint8{netID}})
		return
	}
	refreshed := make([]uint8, 0, 1+len(s.cfg.Dedicated))
	if s.cfg.TriggerPrimary != nil {
		if refreshErr := s.cfg.TriggerPrimary(r.Context()); refreshErr != nil {
			writeAdminError(w, http.StatusInternalServerError, refreshErr.Error())
			return
		}
		refreshed = append(refreshed, s.cfg.PrimaryNetID)
	}
	for id, runner := range s.cfg.Dedicated {
		runner.Refresh(r.Context())
		refreshed = append(refreshed, id)
	}
	writeAdminJSON(w, http.StatusOK, map[string]any{"refreshed": refreshed})
}

func readAdminImportWires(r *http.Request) ([][]byte, error) {
	contentType := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(contentType, "application/json") {
		body, err := bounds.ReadAll(r.Body, maxReseedAdminJSONBytes, 0)
		if errors.Is(err, bounds.ErrLimitExceeded) {
			return nil, errAdminInvalidJSONSize
		}
		if err != nil {
			return nil, errAdminReadBody
		}
		if len(body) == 0 {
			return nil, errAdminInvalidJSONSize
		}
		var payload adminImportJSONRequest
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, errAdminInvalidJSON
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
		if len(encoded) == 0 || len(encoded) > maxReseedAdminImportPeers {
			return nil, errAdminImportCount
		}
		wires := make([][]byte, 0, len(encoded))
		for _, item := range encoded {
			raw, decErr := decodeAdminBase64(item)
			if decErr != nil || len(raw) == 0 || len(raw) > maxDedicatedSeedFileBytes {
				return nil, errAdminInvalidBase64RI
			}
			wires = append(wires, raw)
		}
		return wires, nil
	}
	body, err := bounds.ReadAll(r.Body, maxDedicatedSeedFileBytes, 0)
	if errors.Is(err, bounds.ErrLimitExceeded) {
		return nil, errAdminInvalidRawRISize
	}
	if err != nil {
		return nil, errAdminReadBody
	}
	if len(body) == 0 {
		return nil, errAdminInvalidRawRISize
	}
	return [][]byte{body}, nil
}

func decodeAdminBase64(encoded string) ([]byte, error) {
	if raw, err := base64.StdEncoding.DecodeString(encoded); err == nil {
		return raw, nil
	}
	if raw, err := base64.RawStdEncoding.DecodeString(encoded); err == nil {
		return raw, nil
	}
	return foundation.DecodeI2PBase64([]byte(encoded))
}

func parseAdminRouterHash(raw string) (foundation.Hash, error) {
	trimmed := strings.TrimSpace(raw)
	if encoded, ok := ascii.CutSuffixFold(trimmed, ".b32.i2p"); ok {
		decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(encoded))
		if err != nil || len(decoded) != foundation.HashLength {
			return foundation.Hash{}, errAdminInvalidB32Hash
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
	return foundation.Hash{}, errAdminInvalidHash
}

func newAdminHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func writeAdminJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeAdminError(w http.ResponseWriter, status int, message string) {
	writeAdminJSON(w, status, map[string]string{"error": message})
}
