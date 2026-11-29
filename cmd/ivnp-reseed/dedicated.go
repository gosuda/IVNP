package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gosuda.org/ivnp/foundation"
)

const (
	maxDedicatedSeedFiles     = 4000
	maxDedicatedSeedFileBytes = 64 << 10
)

var (
	errInvalidDedicatedNetID = errors.New("reseed: invalid dedicated network ID (must be 1..255 and != 2 and != primary)")
	errNoDedicatedSeeds      = errors.New("reseed: no verified RouterInfos found for dedicated network")
)

func parseDedicatedNetIDs(raw string, primary uint8) ([]uint8, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[uint8]struct{}, len(parts))
	out := make([]uint8, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		parsed, err := strconv.ParseUint(token, 10, 8)
		if err != nil || parsed == 0 || uint8(parsed) == 2 || uint8(parsed) == primary {
			return nil, errInvalidDedicatedNetID
		}
		id := uint8(parsed)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	slices.Sort(out)
	return out, nil
}

// BuildDedicatedPackageFromDir scans <seedDir>/net-<netID>/ for verified
// RouterInfo files (.dat or .info) matching exact netID, deduplicates by hash
// keeping the newest published entry, and signs an SU3 archive with privKey.
func BuildDedicatedPackageFromDir(seedDir string, netID uint8, signerID string, privKey *rsa.PrivateKey, now time.Time) (ReseedPackage, error) {
	if netID == 0 || netID == 2 {
		return ReseedPackage{}, errInvalidDedicatedNetID
	}
	dir := filepath.Join(seedDir, fmt.Sprintf("net-%d", netID))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ReseedPackage{}, err
	}
	byHash := make(map[foundation.Hash]PeerRecord)
	processed := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".dat" && ext != ".info" {
			continue
		}
		processed++
		if processed > maxDedicatedSeedFiles {
			break
		}
		info, statErr := entry.Info()
		if statErr != nil || info.Size() <= 0 || info.Size() > maxDedicatedSeedFileBytes {
			continue
		}
		raw, readErr := os.ReadFile(filepath.Join(dir, entry.Name()))
		if readErr != nil {
			continue
		}
		ri, parseErr := foundation.NetworkDatabaseParseRouterInfo(raw)
		if parseErr != nil {
			continue
		}
		riNetID, ok := routerInfoNetID(ri)
		if !ok || riNetID != netID {
			continue
		}
		valid, verifyErr := ri.Verify()
		if verifyErr != nil || !valid {
			continue
		}
		hash := ri.Hash()
		published := time.UnixMilli(int64(ri.Published))
		if prev, exists := byHash[hash]; exists && !published.After(prev.PublishedAt) {
			continue
		}
		contact := extractRouterAddresses(ri)
		byHash[hash] = PeerRecord{
			Hash:        hash,
			Raw:         bytes.Clone(raw),
			PublishedAt: published,
			IsFloodfill: foundation.NetworkDatabaseIsFloodfill(ri),
			Family:      contact.family,
			IPv4:        contact.ipv4,
			IPv6:        contact.ipv6,
			Ports:       contact.ports,
			TCPPorts:    contact.tcpPorts,
			UDPPorts:    contact.udpPorts,
			HasNTCP2:    contact.ntcp2,
			HasSSU2:     contact.ssu2,
			HasVTLS:     contact.vtls,
			HasVQUIC:    contact.vquic,
		}
	}
	if len(byHash) == 0 {
		return ReseedPackage{}, errNoDedicatedSeeds
	}
	peers := make([]PeerRecord, 0, len(byHash))
	floodCount := 0
	for _, rec := range byHash {
		if rec.IsFloodfill {
			floodCount++
		}
		peers = append(peers, rec)
	}
	slices.SortFunc(peers, func(a, b PeerRecord) int {
		return bytes.Compare(a.Hash[:], b.Hash[:])
	})
	su3Data, err := BuildSU3(peers, signerID, privKey, now)
	if err != nil {
		return ReseedPackage{}, err
	}
	sum := sha256.Sum256(su3Data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	return ReseedPackage{
		GeneratedAt:    now,
		PeerCount:      len(peers),
		FloodfillCount: floodCount,
		SU3Data:        su3Data,
		ETag:           etag,
	}, nil
}

func refreshDedicatedNetworks(dataDir, seedDir string, netIDs []uint8, signerID string, privKey *rsa.PrivateKey, server *ReseedServer, logger *slog.Logger) {
	if len(netIDs) == 0 || privKey == nil || server == nil {
		return
	}
	now := time.Now()
	for _, id := range netIDs {
		refreshOneDedicatedNetwork(dataDir, seedDir, id, signerID, privKey, server, logger, now)
	}
}

func refreshOneDedicatedNetwork(dataDir, seedDir string, id uint8, signerID string, privKey *rsa.PrivateKey, server *ReseedServer, logger *slog.Logger, now time.Time) {
	su3Path := filepath.Join(dataDir, fmt.Sprintf("i2pseeds-net%d.su3", id))
	if seedDir != "" {
		pkg, err := BuildDedicatedPackageFromDir(seedDir, id, signerID, privKey, now)
		if err == nil {
			publishDedicatedPackage(id, su3Path, pkg, server, logger)
			return
		}
		if logger != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errNoDedicatedSeeds) {
			logger.Warn("failed to build dedicated reseed archive from seed dir", "netid", id, "error", err)
		}
	}
	loadPersistedDedicatedPackage(id, su3Path, server, now)
}

func publishDedicatedPackage(id uint8, su3Path string, pkg ReseedPackage, server *ReseedServer, logger *slog.Logger) {
	if writeErr := writeFileAtomic(su3Path, pkg.SU3Data, 0644); writeErr != nil && logger != nil {
		logger.Warn("failed to persist dedicated reseed archive", "netid", id, "path", su3Path, "error", writeErr)
	}
	if regErr := server.RegisterDedicatedPackage(id, pkg); regErr != nil {
		if logger != nil {
			logger.Warn("failed to register dedicated reseed archive", "netid", id, "error", regErr)
		}
		return
	}
	if logger != nil {
		logger.Info("packaged dedicated reseed archive", "netid", id, "peers", pkg.PeerCount, "su3_bytes", len(pkg.SU3Data))
	}
}

func loadPersistedDedicatedPackage(id uint8, su3Path string, server *ReseedServer, now time.Time) {
	su3Data, readErr := os.ReadFile(su3Path)
	if readErr != nil || len(su3Data) == 0 {
		return
	}
	sum := sha256.Sum256(su3Data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	peerCount, floodCount, _ := InspectSU3Archive(su3Data)
	_ = server.RegisterDedicatedPackage(id, ReseedPackage{
		GeneratedAt:    now,
		PeerCount:      peerCount,
		FloodfillCount: floodCount,
		SU3Data:        su3Data,
		ETag:           etag,
	})
}
