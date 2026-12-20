package main

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/bounds"
)

type countingReader struct {
	r interface{ Read([]byte) (int, error) }
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
	}
	return n, err
}

const (
	su3HeaderLen         = 40
	su3RSASignatureLen   = 512
	su3MinimumVersion    = 16
	su3FileTypeZIP       = 0
	su3ContentTypeReseed = 3
)

var (
	ErrInvalidPrivateKey = errors.New("packager: invalid private key")
	ErrInvalidSignerID   = errors.New("packager: invalid signer ID length")
	ErrInvalidSignature  = errors.New("packager: invalid archive signature")
	errSU3TooShort       = errors.New("packager: su3 archive too short")
	errInvalidSU3Magic   = errors.New("packager: invalid su3 magic")
	errInvalidSU3Bounds  = errors.New("packager: invalid su3 content bounds")
)

// BuildSU3 builds a signed standard I2P SU3 reseed container containing a ZIP archive of routerInfos.
func BuildSU3(peers []PeerRecord, signerID string, privKey *rsa.PrivateKey, now time.Time) ([]byte, error) {
	if privKey == nil || privKey.N.BitLen() != 4096 {
		return nil, ErrInvalidPrivateKey
	}
	if len(signerID) == 0 || len(signerID) > 255 {
		return nil, ErrInvalidSignerID
	}

	// 1. Format 16-byte version string.
	verStr := now.UTC().Format("2006010215040500")
	if len(verStr) < su3MinimumVersion {
		verStr = fmt.Sprintf("%-16s", verStr)
	}
	versionBytes := []byte(verStr[:su3MinimumVersion])
	signerBytes := []byte(signerID)

	// 2. Pre-size a single buffer for Header + Version + Signer + ZIP + Signature.
	rawTotal := 0
	for i := range peers {
		rawTotal += len(peers[i].Raw)
	}
	estCap := su3HeaderLen + len(versionBytes) + len(signerBytes) + rawTotal + len(peers)*128 + 256 + su3RSASignatureLen
	buf := bytes.NewBuffer(make([]byte, 0, estCap))

	// 3. Write 40-byte SU3 header (content length patched after ZIP closes) + Version + Signer.
	var header [su3HeaderLen]byte
	copy(header[:7], []byte{'I', '2', 'P', 's', 'u', '3', 0})
	header[7] = 0 // file version
	binary.BigEndian.PutUint16(header[8:10], uint16(foundation.SigningRSASHA512_4096))
	binary.BigEndian.PutUint16(header[10:12], su3RSASignatureLen)
	header[13] = byte(len(versionBytes))
	header[15] = byte(len(signerBytes))
	header[25] = su3FileTypeZIP
	header[27] = su3ContentTypeReseed

	buf.Write(header[:])
	buf.Write(versionBytes)
	buf.Write(signerBytes)
	zipStart := buf.Len()

	// 4. Stream ZIP archive of routerInfos directly after the SU3 preamble.
	zipWriter := zip.NewWriter(buf)
	for i := range peers {
		name := "routerInfo-" + foundation.EncodeI2PBase64(peers[i].Hash[:]) + ".dat"
		w, err := zipWriter.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(peers[i].Raw); err != nil {
			return nil, err
		}
	}
	if err := zipWriter.Close(); err != nil {
		return nil, err
	}

	// 5. Patch ZIP content length in place at header offset 16:24.
	zipLen := buf.Len() - zipStart
	binary.BigEndian.PutUint64(buf.Bytes()[16:24], uint64(zipLen))

	// 6. Sign with RSA-4096 PKCS#1 v1.5 (NONEwithRSA style matching Java I2P / IVNP).
	digest := sha512.Sum512(buf.Bytes())
	signature, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.Hash(0), digest[:])
	if err != nil {
		return nil, fmt.Errorf("packager: rsa sign: %w", err)
	}

	buf.Write(signature)
	return buf.Bytes(), nil
}

// CalculatePackageStats computes distribution, reachability, dual-stack, availability,
// latency, and generation telemetry for the selected peers in a reseed package.
func CalculatePackageStats(peers []PeerRecord, su3SizeBytes int, etag string, generatedAt time.Time, sel SelectionStats) PackageStats {
	stats := PackageStats{
		PeerCount:        len(peers),
		SU3SizeBytes:     su3SizeBytes,
		ETag:             etag,
		LastGeneratedAt:  generatedAt,
		GateLevel:        sel.GateLevel.String(),
		QualifiedCount:   sel.Qualified,
		DiversePoolCount: sel.DiversePool,
		CoverageGapLZ:    sel.CoverageGapLZ,
	}
	if len(peers) == 0 {
		return stats
	}

	var (
		floodCount  int
		v4OnlyCount int
		v6OnlyCount int
		dualCount   int
		reachCount  int
		tunnelCount int
		v2Count     int
		availSum    float64
		rtts        []time.Duration
		totalRTT    time.Duration
		subnets4    = make(map[[2]byte]struct{})
		subnets6    = make(map[[6]byte]struct{})
		families    = make(map[string]struct{})
	)

	for _, p := range peers {
		stats.BucketDistribution[p.Hash[0]]++
		if p.IsFloodfill {
			floodCount++
			stats.BucketFloodfill[p.Hash[0]]++
		}
		if p.HasNTCP2 || p.HasSSU2 || p.HasVTLS || p.HasVQUIC {
			v2Count++
		}
		if p.Family != "" {
			families[p.Family] = struct{}{}
		}
		for _, ip := range p.IPv4 {
			if ip.Is4() {
				b := ip.As4()
				subnets4[[2]byte{b[0], b[1]}] = struct{}{}
			}
		}
		for _, ip := range p.IPv6 {
			if ip.Is6() {
				b := ip.As16()
				subnets6[[6]byte{b[0], b[1], b[2], b[3], b[4], b[5]}] = struct{}{}
			}
		}
		hasV4 := len(p.IPv4) > 0
		hasV6 := len(p.IPv6) > 0
		if hasV4 && hasV6 {
			dualCount++
		} else if hasV4 {
			v4OnlyCount++
		} else if hasV6 {
			v6OnlyCount++
		}

		if p.Stats.IsReachable {
			reachCount++
		}
		if p.Stats.TunnelBuildAccepted {
			tunnelCount++
		}

		if p.Stats.TotalProbes > 0 {
			availSum += float64(p.Stats.SuccessProbes) / float64(p.Stats.TotalProbes)
		} else if p.Stats.IsReachable {
			availSum += 1.0
		}

		if p.Stats.EWMARTT >= 5*time.Millisecond {
			rtts = append(rtts, p.Stats.EWMARTT)
			totalRTT += p.Stats.EWMARTT
		}
	}

	total := float64(len(peers))
	stats.FloodfillCount = floodCount
	stats.FloodfillRatio = float64(floodCount) / total
	stats.IPv4OnlyCount = v4OnlyCount
	stats.IPv4OnlyRatio = float64(v4OnlyCount) / total
	stats.DualStackCount = dualCount
	stats.DualStackRatio = float64(dualCount) / total
	stats.IPv6OnlyCount = v6OnlyCount
	stats.IPv6OnlyRatio = float64(v6OnlyCount) / total
	stats.DirectlyReachableCount = reachCount
	stats.DirectlyReachableRatio = float64(reachCount) / total
	stats.TunnelBuildAcceptedCount = tunnelCount
	stats.TunnelBuildAcceptedRatio = float64(tunnelCount) / total
	stats.AverageAvailability = availSum / total
	stats.V2TransportCount = v2Count
	stats.UniqueIPv4Subnets16 = len(subnets4)
	stats.UniqueIPv6Subnets48 = len(subnets6)
	stats.UniqueFamilies = len(families)

	if len(rtts) > 0 {
		slices.Sort(rtts)
		stats.RTT.MinMs = rtts[0].Milliseconds()
		stats.RTT.MaxMs = rtts[len(rtts)-1].Milliseconds()
		stats.RTT.P50Ms = rtts[len(rtts)*50/100].Milliseconds()
		stats.RTT.P90Ms = rtts[len(rtts)*90/100].Milliseconds()
		stats.RTT.P99Ms = rtts[len(rtts)*99/100].Milliseconds()
		stats.RTT.AvgMs = (totalRTT / time.Duration(len(rtts))).Milliseconds()
	}

	return stats
}

// InspectSU3Archive inspects an SU3 container and counts valid RouterInfos and floodfills within.
func InspectSU3Archive(su3Data []byte) (peerCount int, floodfillCount int, err error) {
	if len(su3Data) < su3HeaderLen+su3RSASignatureLen {
		return 0, 0, errSU3TooShort
	}
	if !bytes.Equal(su3Data[:7], []byte{'I', '2', 'P', 's', 'u', '3', 0}) {
		return 0, 0, errInvalidSU3Magic
	}
	versionLen := int(su3Data[13])
	signerLen := int(su3Data[15])
	rawContentLen := binary.BigEndian.Uint64(su3Data[16:24])

	zipStart := su3HeaderLen + versionLen + signerLen
	maxZipEnd := len(su3Data) - su3RSASignatureLen
	if zipStart >= maxZipEnd || rawContentLen == 0 || rawContentLen > uint64(maxZipEnd-zipStart) {
		return 0, 0, errInvalidSU3Bounds
	}
	zipEnd := zipStart + int(rawContentLen)

	zipBytes := su3Data[zipStart:zipEnd]
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return 0, 0, fmt.Errorf("read su3 zip payload: %w", err)
	}

	const maxInspectZipEntries = 16384
	const maxInspectEntries = 4096
	const maxInspectTotalBytes int64 = 64 << 20
	var totalBytes int64
	var inspected int
	for i, f := range zr.File {
		if i >= maxInspectZipEntries {
			break
		}
		if f.FileInfo().IsDir() {
			continue
		}
		baseName := path.Base(f.Name)
		if !strings.HasPrefix(baseName, "routerInfo-") || !strings.HasSuffix(baseName, ".dat") {
			continue
		}
		inspected++
		if inspected > maxInspectEntries || totalBytes >= maxInspectTotalBytes {
			break
		}
		remaining := maxInspectTotalBytes - totalBytes
		entryLimit := min(int64(maxDedicatedSeedFileBytes), remaining)
		rc, openErr := f.Open()
		if openErr != nil {
			continue
		}
		cr := &countingReader{r: rc}
		raw, readErr := bounds.ReadAll(cr, entryLimit, 0)
		_ = rc.Close()
		totalBytes += cr.n
		if readErr != nil || len(raw) == 0 || totalBytes > maxInspectTotalBytes {
			continue
		}
		info, parseErr := foundation.NetworkDatabaseParseRouterInfo(raw)
		if parseErr != nil {
			continue
		}
		peerCount++
		if foundation.NetworkDatabaseIsReachableFloodfill(info) {
			floodfillCount++
		}
	}
	return peerCount, floodfillCount, nil
}
