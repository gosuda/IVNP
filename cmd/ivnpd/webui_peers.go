package main

import (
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

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/bounds"
	"gosuda.org/ivnp/node"
)

const (
	maxWebUIImportPeers     = 64
	maxWebUIImportJSONBytes = 1 << 20
	maxWebUIRouterInfoBytes = foundation.NetworkDatabaseMaxRouterInfoBytes
)

type webUIRouterInfoResponse struct {
	Hash             string `json:"hash"`
	B32              string `json:"b32"`
	NetworkID        uint32 `json:"network_id,omitempty"`
	Published        uint64 `json:"published,omitempty"`
	Bytes            int    `json:"bytes"`
	RouterInfoBase64 string `json:"router_info_base64"`
}

type webUIImportedPeer struct {
	Hash string `json:"hash"`
	B32  string `json:"b32"`
}

type webUIImportPeersResponse struct {
	Count    int                 `json:"count"`
	Imported []webUIImportedPeer `json:"imported"`
}

type webUIImportPeersRequest struct {
	RouterInfoBase64  string   `json:"router_info_base64"`
	RouterInfosBase64 []string `json:"router_infos_base64"`
}

func (s *WebUIServer) handleRouterInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.handlePeerImport(w, r)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
		return
	}
	hashParam := strings.TrimSpace(r.URL.Query().Get("hash"))
	var targetHash foundation.Hash
	hasHash := hashParam != ""
	if hasHash {
		parsed, parseErr := parseWebUIRouterHash(hashParam)
		if parseErr != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid router hash")
			return
		}
		targetHash = parsed
	}
	showPeers := s.peerIdentitiesVisible(r)
	var (
		raw        []byte
		attached   bool
		errStatus  int
		errMessage string
	)
	s.sampleNode(func(current *node.Subsystem) {
		attached = true
		if hasHash && targetHash != current.Hash() {
			if !showPeers {
				errStatus, errMessage = http.StatusForbidden, "peer identities require loopback WebUI or -webui-show-peers"
				return
			}
			var ok bool
			raw, ok = current.ExportPeerRouterInfo(targetHash)
			if !ok || len(raw) == 0 {
				errStatus, errMessage = http.StatusNotFound, "router info not found"
				return
			}
			return
		}
		var err error
		raw, err = current.ExportLocalRouterInfo()
		if err != nil {
			errStatus, errMessage = http.StatusServiceUnavailable, "local router info unavailable"
		}
	})
	if !attached {
		writeRestarting(w)
		return
	}
	if errStatus != 0 {
		writeAPIError(w, errStatus, errMessage)
		return
	}
	writeWebUIRouterInfo(w, r, raw)
}

func writeWebUIRouterInfo(w http.ResponseWriter, r *http.Request, raw []byte) {
	var hash foundation.Hash
	var netID uint32
	var published uint64
	if info, err := foundation.NetworkDatabaseParseRouterInfo(raw); err == nil {
		hash = info.Hash()
		published = info.Published
		if parsed, parseErr := strconv.ParseUint(mappingValue(info.Options, "netId"), 10, 32); parseErr == nil {
			netID = uint32(parsed)
		}
	}
	hashB64 := foundation.EncodeI2PBase64(hash[:])
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	wantJSON := format == "json" || (format == "" && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json"))
	if wantJSON {
		writeJSONResponse(w, http.StatusOK, webUIRouterInfoResponse{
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

func (s *WebUIServer) handlePeerImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.remoteWriteAllowed(r) {
		writeAPIError(w, http.StatusForbidden, configRemoteWriteReason)
		return
	}
	wires, err := readWebUIImportRouterInfos(r)
	if err != nil {
		s.recordAction(actionImportPeer, err, "")
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	imported := make([]webUIImportedPeer, 0, len(wires))
	var (
		attached  bool
		importErr error
	)
	s.sampleNode(func(current *node.Subsystem) {
		attached = true
		for _, wire := range wires {
			var hash foundation.Hash
			hash, importErr = current.ImportRouterInfo(r.Context(), wire)
			if importErr != nil {
				return
			}
			imported = append(imported, webUIImportedPeer{
				Hash: foundation.EncodeI2PBase64(hash[:]),
				B32:  foundation.B32(hash),
			})
		}
	})
	if !attached {
		writeRestarting(w)
		return
	}
	if importErr != nil {
		status := http.StatusBadRequest
		if errors.Is(importErr, net.ErrClosed) {
			status = http.StatusServiceUnavailable
		}
		s.recordAction(actionImportPeer, importErr, "")
		writeAPIError(w, status, importErr.Error())
		return
	}
	s.recordAction(actionImportPeer, nil, fmt.Sprintf("imported %d router info(s)", len(imported)))
	writeJSONResponse(w, http.StatusOK, webUIImportPeersResponse{Count: len(imported), Imported: imported})
}

var (
	errWebUIReadBody         = errors.New("cannot read request body")
	errWebUIInvalidJSONSize  = errors.New("invalid JSON request size")
	errWebUIInvalidJSON      = errors.New("invalid JSON payload")
	errWebUIImportCount      = errors.New("must provide between 1 and 64 router_info_base64 entries")
	errWebUIInvalidBase64RI  = errors.New("invalid base64 router info")
	errWebUIInvalidRawRISize = errors.New("router info payload empty or too large")
	errWebUIInvalidRouterB32 = errors.New("invalid b32 hash")
	errWebUIInvalidHash      = errors.New("invalid router hash")
)

func readWebUIImportRouterInfos(r *http.Request) ([][]byte, error) {
	contentType := ascii.Lower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(contentType, "application/json") {
		body, err := bounds.ReadAll(r.Body, maxWebUIImportJSONBytes, 0)
		if errors.Is(err, bounds.ErrLimitExceeded) {
			return nil, errWebUIInvalidJSONSize
		}
		if err != nil {
			return nil, errWebUIReadBody
		}
		if len(body) == 0 {
			return nil, errWebUIInvalidJSONSize
		}
		var payload webUIImportPeersRequest
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, errWebUIInvalidJSON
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
		if len(encoded) == 0 || len(encoded) > maxWebUIImportPeers {
			return nil, errWebUIImportCount
		}
		wires := make([][]byte, 0, len(encoded))
		for _, item := range encoded {
			raw, decErr := decodeWebUIRouterInfoBase64(item)
			if decErr != nil || len(raw) == 0 || len(raw) > maxWebUIRouterInfoBytes {
				return nil, errWebUIInvalidBase64RI
			}
			wires = append(wires, raw)
		}
		return wires, nil
	}
	body, err := bounds.ReadAll(r.Body, int64(maxWebUIRouterInfoBytes), 0)
	if errors.Is(err, bounds.ErrLimitExceeded) {
		return nil, errWebUIInvalidRawRISize
	}
	if err != nil {
		return nil, errWebUIReadBody
	}
	if len(body) == 0 {
		return nil, errWebUIInvalidRawRISize
	}
	return [][]byte{body}, nil
}

func decodeWebUIRouterInfoBase64(encoded string) ([]byte, error) {
	if raw, err := base64.StdEncoding.DecodeString(encoded); err == nil {
		return raw, nil
	}
	if raw, err := base64.RawStdEncoding.DecodeString(encoded); err == nil {
		return raw, nil
	}
	return foundation.DecodeI2PBase64([]byte(encoded))
}

func parseWebUIRouterHash(raw string) (foundation.Hash, error) {
	trimmed := strings.TrimSpace(raw)
	if encoded, ok := ascii.CutSuffixFold(trimmed, ".b32.i2p"); ok {
		if len(encoded) != 52 || !ascii.IsASCII(encoded) {
			return foundation.Hash{}, errWebUIInvalidRouterB32
		}
		decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(encoded))
		if err != nil || len(decoded) != foundation.HashLength {
			return foundation.Hash{}, errWebUIInvalidRouterB32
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
	return foundation.Hash{}, errWebUIInvalidHash
}
