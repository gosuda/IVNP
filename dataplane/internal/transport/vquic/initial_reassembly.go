package vquic

import (
	"bytes"
	"cmp"
	"net/netip"
	"slices"
	"sync"
	"time"

	"gosuda.org/ivnp/dataplane/internal/transport/veil"
)

const (
	maxInitialAssemblerEntries = 64
	maxInitialClientHelloBytes = 4096
	maxInitialPacketsPerDCID   = 4
	initialAssemblerTTL        = 5 * time.Second
)

// InitialAssemblyStatus describes the outcome of feeding one QUIC v1 Initial
// datagram into InitialAssembler.
type InitialAssemblyStatus uint8

const (
	// InitialAssemblyPending indicates a valid partial QUIC Initial ClientHello
	// waiting for remaining CRYPTO fragments (such as Chrome's 2-packet Initial).
	InitialAssemblyPending InitialAssemblyStatus = iota
	// InitialAssemblyComplete indicates a complete TLS 1.3 ClientHello was
	// assembled and parsed from one or more Initial packets.
	InitialAssemblyComplete
	// InitialAssemblyFallback indicates a malformed, oversized, or non-ClientHello
	// Initial that should be forwarded verbatim to the configured HTTP/3 fallback.
	InitialAssemblyFallback
)

// InitialAssemblyResult is returned by InitialAssembler.Push.
type InitialAssemblyResult struct {
	Status      InitialAssemblyStatus
	DCID        [ConnIDLen]byte
	SCID        [ConnIDLen]byte
	SCIDLen     uint8
	ClientHello []byte
	Parsed      veil.ParsedClientHello
	RawPackets  [][]byte
}

type byteRange struct {
	start int
	end   int
}

type initialAssemblyEntry struct {
	scid       [ConnIDLen]byte
	scidLen    uint8
	createdAt  time.Time
	buf        []byte
	ranges     []byteRange
	rawPackets [][]byte
}

type initialAssemblyKey struct {
	remote netip.AddrPort
	dcid   [ConnIDLen]byte
}

func normalizeAssemblyRemote(remote netip.AddrPort) netip.AddrPort {
	if !remote.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
}

// InitialAssembler reassembles single-packet (legacy v0.10.5) and multi-packet
// (Chrome QUICHE 2x 1250B) QUIC v1 Initial ClientHellos in bounded memory while
// retaining the original raw datagrams for verbatim active-probe fallback.
// Entries are keyed by normalized (remote, DCID) so an off-path spoofer cannot
// disrupt an in-progress assembly by injecting forged fragments for the same DCID.
type InitialAssembler struct {
	mu sync.Mutex
	// +checklocks:mu
	entries map[initialAssemblyKey]*initialAssemblyEntry
}

// NewInitialAssembler creates a bounded multi-packet QUIC Initial reassembler.
func NewInitialAssembler() *InitialAssembler {
	return &InitialAssembler{
		entries: make(map[initialAssemblyKey]*initialAssemblyEntry),
	}
}

// Push decrypts one RFC 9001 QUIC v1 Initial datagram using its public DCID
// Initial key and reassembles CRYPTO frames until a complete TLS 1.3
// ClientHello is available.
//
// +checklocksexclude:a.mu
func (a *InitialAssembler) Push(remote netip.AddrPort, datagram []byte, now time.Time) InitialAssemblyResult {
	fallbackSingle := func() InitialAssemblyResult {
		return InitialAssemblyResult{
			Status:     InitialAssemblyFallback,
			RawPackets: [][]byte{datagram},
		}
	}
	pktType, version, rawDCID, rawSCID, hdrOK := PeekLongHeader(datagram)
	validHeader := hdrOK && version == QUICVersion1 && pktType == PacketTypeInitial
	validCIDs := len(rawDCID) == ConnIDLen && (len(rawSCID) == 0 || len(rawSCID) == ConnIDLen)
	if !validHeader || !validCIDs || len(datagram) < MinInitialBytes {
		return fallbackSingle()
	}

	clientInit, serverInit, err := DeriveInitialCiphers(rawDCID)
	if err != nil {
		return fallbackSingle()
	}
	defer clientInit.Wipe()
	defer serverInit.Wipe()

	_, _, _, _, plain, _, openErr := OpenLongHeaderPacket(datagram, clientInit)
	if openErr != nil {
		return fallbackSingle()
	}
	frames, frameErr := ExtractCryptoFrames(plain)
	if frameErr != nil || len(frames) == 0 {
		return fallbackSingle()
	}

	var dcidArr, scidArr [ConnIDLen]byte
	copy(dcidArr[:], rawDCID)
	copy(scidArr[:], rawSCID)
	scidLen := uint8(len(rawSCID))

	// Fast path: single-packet complete ClientHello (legacy v0.10.5 or single-datagram probe)
	// avoids locking InitialAssembler entirely.
	chMsg, complete, invalid := tryCompleteSinglePacketCH(frames)
	if invalid {
		return fallbackSingle()
	}
	if complete {
		parsed, parseErr := veil.ParseClientHello(chMsg)
		if parseErr != nil {
			return InitialAssemblyResult{
				Status:     InitialAssemblyFallback,
				Parsed:     parsed,
				RawPackets: [][]byte{datagram},
			}
		}
		return InitialAssemblyResult{
			Status:      InitialAssemblyComplete,
			DCID:        dcidArr,
			SCID:        scidArr,
			SCIDLen:     scidLen,
			ClientHello: chMsg,
			Parsed:      parsed,
			RawPackets:  [][]byte{datagram},
		}
	}

	if a == nil {
		return fallbackSingle()
	}
	return a.pushMultiPacket(normalizeAssemblyRemote(remote), dcidArr, scidArr, scidLen, frames, datagram, now)
}

func tryCompleteSinglePacketCH(frames []CryptoFrame) (chMsg []byte, complete bool, invalid bool) {
	total := 0
	for _, f := range frames {
		if f.Offset != uint64(total) {
			return nil, false, false
		}
		if total+len(f.Data) > maxInitialClientHelloBytes {
			return nil, false, true
		}
		total += len(f.Data)
	}
	if total < 4 {
		return nil, false, false
	}
	if len(frames) == 1 {
		chMsg = frames[0].Data
	} else {
		chMsg = make([]byte, 0, total)
		for _, f := range frames {
			chMsg = append(chMsg, f.Data...)
		}
	}
	if chMsg[0] != veil.TLSHandshakeClientHello {
		return nil, false, true
	}
	wantTotal := 4 + (int(chMsg[1])<<16 | int(chMsg[2])<<8 | int(chMsg[3]))
	if wantTotal < 42 || wantTotal > maxInitialClientHelloBytes {
		return nil, false, true
	}
	if total < wantTotal {
		return nil, false, false
	}
	return chMsg[:wantTotal], true, false
}

// +checklocksexclude:a.mu
func (a *InitialAssembler) pushMultiPacket(
	remote netip.AddrPort,
	dcid [ConnIDLen]byte,
	scid [ConnIDLen]byte,
	scidLen uint8,
	frames []CryptoFrame,
	datagram []byte,
	now time.Time,
) InitialAssemblyResult {
	if now.IsZero() {
		now = time.Now()
	}
	key := initialAssemblyKey{remote: remote, dcid: dcid}
	a.mu.Lock()
	if a.entries == nil {
		a.entries = make(map[initialAssemblyKey]*initialAssemblyEntry)
	}
	a.sweepExpiredLocked(now)

	entry := a.entries[key]
	if entry == nil {
		if len(a.entries) >= maxInitialAssemblerEntries {
			a.evictOldestLocked()
		}
		entry = &initialAssemblyEntry{
			scid:      scid,
			scidLen:   scidLen,
			createdAt: now,
		}
		a.entries[key] = entry
	} else if entry.scidLen != scidLen || !bytes.Equal(entry.scid[:entry.scidLen], scid[:scidLen]) {
		raw := append(entry.rawPackets, append([]byte(nil), datagram...))
		delete(a.entries, key)
		a.mu.Unlock()
		return InitialAssemblyResult{Status: InitialAssemblyFallback, RawPackets: raw}
	}

	if !containsRawPacket(entry.rawPackets, datagram) && len(entry.rawPackets) < maxInitialPacketsPerDCID {
		entry.rawPackets = append(entry.rawPackets, append([]byte(nil), datagram...))
	}

	for _, f := range frames {
		if len(f.Data) == 0 {
			continue
		}
		if f.Offset > maxInitialClientHelloBytes || uint64(len(f.Data)) > maxInitialClientHelloBytes-f.Offset {
			raw := entry.rawPackets
			delete(a.entries, key)
			a.mu.Unlock()
			return InitialAssemblyResult{Status: InitialAssemblyFallback, RawPackets: raw}
		}
		start := int(f.Offset)
		end := start + len(f.Data)
		if end > len(entry.buf) {
			next := make([]byte, end)
			copy(next, entry.buf)
			entry.buf = next
		}
		copy(entry.buf[start:end], f.Data)
		entry.ranges = insertByteRange(entry.ranges, byteRange{start: start, end: end})
	}

	if len(entry.ranges) > 0 && entry.ranges[0].start == 0 && entry.ranges[0].end >= 4 {
		if entry.buf[0] != veil.TLSHandshakeClientHello {
			raw := entry.rawPackets
			delete(a.entries, key)
			a.mu.Unlock()
			return InitialAssemblyResult{Status: InitialAssemblyFallback, RawPackets: raw}
		}
		wantTotal := 4 + (int(entry.buf[1])<<16 | int(entry.buf[2])<<8 | int(entry.buf[3]))
		if wantTotal < 42 || wantTotal > maxInitialClientHelloBytes {
			raw := entry.rawPackets
			delete(a.entries, key)
			a.mu.Unlock()
			return InitialAssemblyResult{Status: InitialAssemblyFallback, RawPackets: raw}
		}
		if entry.ranges[0].end >= wantTotal {
			chMsg := append([]byte(nil), entry.buf[:wantTotal]...)
			raw := entry.rawPackets
			delete(a.entries, key)
			a.mu.Unlock()

			parsed, parseErr := veil.ParseClientHello(chMsg)
			if parseErr != nil {
				return InitialAssemblyResult{Status: InitialAssemblyFallback, Parsed: parsed, RawPackets: raw}
			}
			return InitialAssemblyResult{
				Status:      InitialAssemblyComplete,
				DCID:        dcid,
				SCID:        scid,
				SCIDLen:     scidLen,
				ClientHello: chMsg,
				Parsed:      parsed,
				RawPackets:  raw,
			}
		}
	}

	if len(entry.rawPackets) >= maxInitialPacketsPerDCID {
		raw := entry.rawPackets
		delete(a.entries, key)
		a.mu.Unlock()
		return InitialAssemblyResult{Status: InitialAssemblyFallback, RawPackets: raw}
	}
	a.mu.Unlock()
	return InitialAssemblyResult{Status: InitialAssemblyPending}
}

// +checklocks:a.mu
func (a *InitialAssembler) sweepExpiredLocked(now time.Time) {
	for k, e := range a.entries {
		if now.Sub(e.createdAt) > initialAssemblerTTL {
			delete(a.entries, k)
		}
	}
}

// +checklocks:a.mu
func (a *InitialAssembler) evictOldestLocked() {
	var oldestKey initialAssemblyKey
	var oldestTime time.Time
	first := true
	for k, e := range a.entries {
		if first || e.createdAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.createdAt
			first = false
		}
	}
	if !first {
		delete(a.entries, oldestKey)
	}
}

func containsRawPacket(list [][]byte, pkt []byte) bool {
	for _, existing := range list {
		if bytes.Equal(existing, pkt) {
			return true
		}
	}
	return false
}

func insertByteRange(ranges []byteRange, r byteRange) []byteRange {
	if r.end <= r.start {
		return ranges
	}
	pos, _ := slices.BinarySearchFunc(ranges, r.start, func(cur byteRange, target int) int {
		return cmp.Compare(cur.start, target)
	})
	ranges = slices.Insert(ranges, pos, r)
	// Merge any overlapping or adjacent intervals in place.
	out := ranges[:1]
	for i := 1; i < len(ranges); i++ {
		last := &out[len(out)-1]
		if ranges[i].start <= last.end {
			if ranges[i].end > last.end {
				last.end = ranges[i].end
			}
			continue
		}
		out = append(out, ranges[i])
	}
	return out
}
