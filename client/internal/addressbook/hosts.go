package addressbook

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"hash/maphash"
	"io"
	"os"
	"strings"

	"gosuda.org/ivnp/foundation"
)

const (
	minNameLen = len("a.i2p")
	maxNameLen = 67
	b32HostLen = 52 + len(".b32.i2p")
	// Standard I2P Base64 length of the minimum wire Identity (384 + 3 = 387 bytes)
	// and maximum wire Identity (384 + 3 + 65535 = 65922 bytes).
	minCanonicalBase64Len   = 516
	maxEncodedIdentityBytes = ((foundation.IdentityBaseLength + foundation.CertificateHeader + 0xffff + 2) / 3) * 4
	streamReaderBufBytes    = 128 << 10
	minReaderBufBytes       = 4096
)

const i2pBase64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~"

var i2pBase64Std = base64.NewEncoding(i2pBase64Alphabet)

func isASCIISpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'
}

func trimSpaceASCIIString(s string) (trimmed string, nonASCIIEdge bool) {
	start := 0
	for start < len(s) {
		c := s[start]
		if c >= 0x80 {
			return s, true
		}
		if !isASCIISpace(c) {
			break
		}
		start++
	}
	end := len(s)
	for end > start {
		c := s[end-1]
		if c >= 0x80 {
			return s, true
		}
		if !isASCIISpace(c) {
			break
		}
		end--
	}
	return s[start:end], false
}

func trimSpaceASCIIBytes(b []byte) (trimmed []byte, nonASCIIEdge bool) {
	start := 0
	for start < len(b) {
		c := b[start]
		if c >= 0x80 {
			return b, true
		}
		if !isASCIISpace(c) {
			break
		}
		start++
	}
	end := len(b)
	for end > start {
		c := b[end-1]
		if c >= 0x80 {
			return b, true
		}
		if !isASCIISpace(c) {
			break
		}
		end--
	}
	return b[start:end], false
}

func hasNonASCIIString(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

func hasNonASCIIBytes(b []byte) bool {
	for i := range len(b) {
		if b[i] >= 0x80 {
			return true
		}
	}
	return false
}

func equalFoldASCIILower(s, lower string) (equal bool, hasUpper bool) {
	if len(s) != len(lower) {
		return false, false
	}
	for i := range len(lower) {
		c := s[i]
		if c == lower[i] {
			continue
		}
		if c >= 'A' && c <= 'Z' && c+('a'-'A') == lower[i] {
			hasUpper = true
			continue
		}
		return false, false
	}
	return true, hasUpper
}

func equalFoldASCIILowerBytes(b []byte, lower string) (equal bool, hasUpper bool) {
	if len(b) != len(lower) {
		return false, false
	}
	for i := range len(lower) {
		c := b[i]
		if c == lower[i] {
			continue
		}
		if c >= 'A' && c <= 'Z' && c+('a'-'A') == lower[i] {
			hasUpper = true
			continue
		}
		return false, false
	}
	return true, hasUpper
}

func hasXNPrefix(label []byte) bool {
	return len(label) >= 4 && label[0] == 'x' && label[1] == 'n' && label[2] == '-' && label[3] == '-'
}

func hasInvalidSlowName(name string) bool {
	if len(name) < minNameLen || len(name) > maxNameLen || !strings.HasSuffix(name, ".i2p") {
		return true
	}
	if strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return true
	}
	return strings.Contains(name, ".-") || strings.Contains(name, "-.")
}

func normalizeNameSlowInto(value string, dst *[maxNameLen]byte) (int, bool, error) {
	trimmed := strings.TrimSpace(value)
	if hasNonASCIIString(trimmed) {
		return 0, false, ErrName
	}
	name := strings.ToLower(trimmed)
	if strings.HasSuffix(name, ".i2p.alt") {
		name = strings.TrimSuffix(name, ".alt")
	}
	if hasInvalidSlowName(name) {
		return 0, false, ErrName
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(name, ".i2p"), ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return 0, false, ErrName
		}
		if strings.Contains(label, "--") && !strings.HasPrefix(label, "xn--") {
			return 0, false, ErrName
		}
		for i := range len(label) {
			if !validNameCharacter(label[i]) {
				return 0, false, ErrName
			}
		}
	}
	copy(dst[:], name)
	return len(name), name == value, nil
}

// normalizeNameInto validates and normalizes value into dst without heap allocations
// for ASCII inputs. canonical is true when value already equals the normalized name.
func normalizeNameInto(value string, dst *[maxNameLen]byte) (n int, canonical bool, err error) {
	trimmed, nonASCIIEdge := trimSpaceASCIIString(value)
	if nonASCIIEdge {
		return normalizeNameSlowInto(value, dst)
	}
	wasTrimmed := len(trimmed) != len(value)
	s := trimmed
	strippedAlt := false
	if len(s) >= len(".i2p.alt") {
		if eq, _ := equalFoldASCIILower(s[len(s)-len(".i2p.alt"):], ".i2p.alt"); eq {
			s = s[:len(s)-len(".alt")]
			strippedAlt = true
		}
	}
	if len(s) > maxNameLen {
		if hasNonASCIIString(s) {
			return normalizeNameSlowInto(value, dst)
		}
		return 0, false, ErrName
	}
	if len(s) < minNameLen {
		return 0, false, ErrName
	}
	suffixOK, suffixUpper := equalFoldASCIILower(s[len(s)-len(".i2p"):], ".i2p")
	if !suffixOK {
		if hasNonASCIIString(s) {
			return normalizeNameSlowInto(value, dst)
		}
		return 0, false, ErrName
	}
	prefixLen := len(s) - len(".i2p")
	hasUpper := suffixUpper
	labelStart := 0
	hasDoubleDash := false
	var prev byte
	for i := range prefixLen {
		c := s[i]
		if c >= 0x80 {
			return normalizeNameSlowInto(value, dst)
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
			hasUpper = true
		}
		if c == '.' {
			if i == labelStart || prev == '-' {
				return 0, false, ErrName
			}
			if hasDoubleDash && !hasXNPrefix(dst[labelStart:i]) {
				return 0, false, ErrName
			}
			dst[i] = '.'
			labelStart = i + 1
			hasDoubleDash = false
			prev = '.'
			continue
		}
		if !validNameCharacter(c) {
			return 0, false, ErrName
		}
		if i == labelStart && c == '-' {
			return 0, false, ErrName
		}
		if c == '-' && i > labelStart && prev == '-' {
			hasDoubleDash = true
		}
		dst[i] = c
		prev = c
	}
	if prefixLen == labelStart || prev == '-' {
		return 0, false, ErrName
	}
	if hasDoubleDash && !hasXNPrefix(dst[labelStart:prefixLen]) {
		return 0, false, ErrName
	}
	copy(dst[prefixLen:], ".i2p")
	return len(s), !wasTrimmed && !strippedAlt && !hasUpper, nil
}

func normalizeNameBytesInto(value []byte, dst *[maxNameLen]byte) (int, error) {
	trimmed, nonASCIIEdge := trimSpaceASCIIBytes(value)
	if nonASCIIEdge {
		n, _, err := normalizeNameSlowInto(string(value), dst)
		return n, err
	}
	s := trimmed
	if len(s) >= len(".i2p.alt") {
		if eq, _ := equalFoldASCIILowerBytes(s[len(s)-len(".i2p.alt"):], ".i2p.alt"); eq {
			s = s[:len(s)-len(".alt")]
		}
	}
	if len(s) > maxNameLen {
		if hasNonASCIIBytes(s) {
			n, _, err := normalizeNameSlowInto(string(value), dst)
			return n, err
		}
		return 0, ErrName
	}
	if len(s) < minNameLen {
		return 0, ErrName
	}
	suffixOK, _ := equalFoldASCIILowerBytes(s[len(s)-len(".i2p"):], ".i2p")
	if !suffixOK {
		if hasNonASCIIBytes(s) {
			n, _, err := normalizeNameSlowInto(string(value), dst)
			return n, err
		}
		return 0, ErrName
	}
	prefixLen := len(s) - len(".i2p")
	labelStart := 0
	hasDoubleDash := false
	var prev byte
	for i := range prefixLen {
		c := s[i]
		if c >= 0x80 {
			n, _, err := normalizeNameSlowInto(string(value), dst)
			return n, err
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '.' {
			if i == labelStart || prev == '-' {
				return 0, ErrName
			}
			if hasDoubleDash && !hasXNPrefix(dst[labelStart:i]) {
				return 0, ErrName
			}
			dst[i] = '.'
			labelStart = i + 1
			hasDoubleDash = false
			prev = '.'
			continue
		}
		if !validNameCharacter(c) {
			return 0, ErrName
		}
		if i == labelStart && c == '-' {
			return 0, ErrName
		}
		if c == '-' && i > labelStart && prev == '-' {
			hasDoubleDash = true
		}
		dst[i] = c
		prev = c
	}
	if prefixLen == labelStart || prev == '-' {
		return 0, ErrName
	}
	if hasDoubleDash && !hasXNPrefix(dst[labelStart:prefixLen]) {
		return 0, ErrName
	}
	copy(dst[prefixLen:], ".i2p")
	return len(s), nil
}

func normalizeName(value string) (string, error) {
	var buf [maxNameLen]byte
	n, canonical, err := normalizeNameInto(value, &buf)
	if err != nil {
		return "", err
	}
	if canonical {
		return value, nil
	}
	return string(buf[:n]), nil
}

func isNormalizedName(value string) bool {
	var buf [maxNameLen]byte
	_, canonical, err := normalizeNameInto(value, &buf)
	return err == nil && canonical
}

func validNameCharacter(character byte) bool {
	return (character >= 'a' && character <= 'z') ||
		(character >= '0' && character <= '9') ||
		character == '-'
}

func validB32Character(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')
}

// validB32FinalCharacter reports whether the 52nd base32 character of a 32-byte
// SHA-256 hash has zero trailing padding bits (RFC 4648 values 0='a' or 16='q').
func validB32FinalCharacter(c byte) bool {
	return c == 'a' || c == 'q'
}

func canonicalB32(trimmed string) (string, bool) {
	if len(trimmed) != b32HostLen {
		return "", false
	}
	suffixOK, suffixUpper := equalFoldASCIILower(trimmed[52:], ".b32.i2p")
	if !suffixOK {
		return "", false
	}
	hasUpper := suffixUpper
	for i := range 52 {
		c := trimmed[i]
		if validB32Character(c) {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
			continue
		}
		return "", false
	}
	last := trimmed[51]
	if last >= 'A' && last <= 'Z' {
		last += 'a' - 'A'
	}
	if !validB32FinalCharacter(last) {
		return "", false
	}
	if !hasUpper {
		return trimmed, true
	}
	var buf [b32HostLen]byte
	for i := range b32HostLen {
		c := trimmed[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	return string(buf[:]), true
}

func canonicalB32Bytes(trimmed []byte, dst *[b32HostLen]byte) (int, bool) {
	if len(trimmed) != b32HostLen {
		return 0, false
	}
	suffixOK, _ := equalFoldASCIILowerBytes(trimmed[52:], ".b32.i2p")
	if !suffixOK {
		return 0, false
	}
	for i := range 52 {
		c := trimmed[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if !validB32Character(c) {
			return 0, false
		}
		dst[i] = c
	}
	if !validB32FinalCharacter(dst[51]) {
		return 0, false
	}
	copy(dst[52:], ".b32.i2p")
	return b32HostLen, true
}

// destValidator reuses decode/encode scratch buffers across host lines and state loads.
type destValidator struct {
	inBuf     []byte
	decodeBuf []byte
	encodeBuf []byte
}

func (v *destValidator) release() {
	clear(v.inBuf)
	clear(v.decodeBuf)
	clear(v.encodeBuf)
}

func (v *destValidator) validateBase64(encoded []byte) bool {
	if len(encoded) < minCanonicalBase64Len || len(encoded) > maxEncodedIdentityBytes || len(encoded)%4 != 0 {
		return false
	}
	decodedMax := i2pBase64Std.DecodedLen(len(encoded))
	if cap(v.decodeBuf) < decodedMax {
		v.decodeBuf = make([]byte, decodedMax)
	}
	raw, err := foundation.DecodeI2PBase64To(v.decodeBuf[:decodedMax], encoded)
	if err != nil {
		return false
	}
	identity, consumed, err := foundation.ParseIdentity(raw)
	if err != nil || consumed != len(raw) {
		return false
	}
	encodedLen := i2pBase64Std.EncodedLen(len(identity.Bytes()))
	if encodedLen != len(encoded) {
		return false
	}
	if cap(v.encodeBuf) < encodedLen {
		v.encodeBuf = make([]byte, encodedLen)
	}
	i2pBase64Std.Encode(v.encodeBuf[:encodedLen], identity.Bytes())
	return bytes.Equal(v.encodeBuf[:encodedLen], encoded)
}

func (v *destValidator) isCanonicalString(value string) bool {
	if len(value) == b32HostLen {
		canonical, ok := canonicalB32(value)
		return ok && canonical == value
	}
	if len(value) < minCanonicalBase64Len || len(value) > maxEncodedIdentityBytes || len(value)%4 != 0 {
		return false
	}
	v.inBuf = append(v.inBuf[:0], value...)
	return v.validateBase64(v.inBuf)
}

func canonicalBase64Destination(trimmed string) (string, bool) {
	if len(trimmed) < minCanonicalBase64Len || len(trimmed) > maxEncodedIdentityBytes || len(trimmed)%4 != 0 {
		return "", false
	}
	identity, err := foundation.ParseDestination([]byte(trimmed))
	if err != nil {
		return "", false
	}
	canonical := foundation.EncodeI2PBase64(identity.Bytes())
	if trimmed != canonical {
		return "", false
	}
	return canonical, true
}

func canonicalDestination(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if len(trimmed) == b32HostLen {
		return canonicalB32(trimmed)
	}
	if len(trimmed) < minCanonicalBase64Len || len(trimmed) > maxEncodedIdentityBytes || len(trimmed)%4 != 0 {
		return "", false
	}
	return canonicalBase64Destination(trimmed)
}

// byteLimitReader caps reads at maxBytes+1 and reports ErrConfig once exceeded.
type byteLimitReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (l *byteLimitReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		l.exceeded = true
		return 0, ErrConfig
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, err
	}
	if l.remaining <= 0 {
		l.exceeded = true
		return n, ErrConfig
	}
	return n, err
}

// parseHosts parses a local hosts file. Any malformed line, duplicate name, or
// "#!" mutation command rejects the whole file, so operator mistakes surface.
func parseHosts(reader io.Reader, maxBytes int64, maxEntries int) (*parsedHosts, error) {
	return parseHostLines(reader, maxBytes, maxEntries, false)
}

// parseSubscriptionHosts parses a remote subscription feed the way the Java I2P
// addressbook does: malformed lines, unsupported "#!" commands, and later
// duplicates of a name are skipped, so one bad line cannot discard the feed.
func parseSubscriptionHosts(reader io.Reader, maxBytes int64, maxEntries int) (*parsedHosts, error) {
	return parseHostLines(reader, maxBytes, maxEntries, true)
}

func parseHostLines(reader io.Reader, maxBytes int64, maxEntries int, skipInvalid bool) (*parsedHosts, error) {
	if maxBytes <= 0 || maxEntries <= 0 {
		return nil, ErrConfig
	}
	limited := &byteLimitReader{r: reader, remaining: maxBytes + 1}
	bufSize := streamReaderBufBytes
	if maxBytes+1 < int64(bufSize) {
		bufSize = max(minReaderBufBytes, int(maxBytes+1))
	}
	br := bufio.NewReaderSize(limited, bufSize)

	var (
		nameSeed    = maphash.MakeSeed()
		nameBuf     []byte
		entries     []sourceEntry
		nameBuckets []uint32 // 0 = empty, entryIdx+1 = occupied
		destBuilder = newDestArenaBuilder(0, 0)
		validator   destValidator
		lineName    [maxNameLen]byte
		lineB32     [b32HostLen]byte
	)
	defer validator.release()

	growNames := func() {
		newCap := nextPow2(max(16, len(nameBuckets)*2))
		buckets := make([]uint32, newCap)
		mask := uint64(newCap - 1)
		for i, e := range entries {
			h := maphash.Bytes(nameSeed, nameBuf[e.nameOff:e.nameOff+e.nameLen])
			idx := h & mask
			for buckets[idx] != 0 {
				idx = (idx + 1) & mask
			}
			buckets[idx] = uint32(i + 1)
		}
		nameBuckets = buckets
	}

	for {
		line, readErr := br.ReadSlice('\n')
		if errors.Is(readErr, bufio.ErrBufferFull) {
			for errors.Is(readErr, bufio.ErrBufferFull) {
				_, readErr = br.ReadSlice('\n')
			}
			if limited.exceeded {
				return nil, ErrConfig
			}
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return nil, readErr
			}
			if !skipInvalid {
				return nil, ErrName
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if limited.exceeded {
			return nil, ErrConfig
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, readErr
		}
		eof := errors.Is(readErr, io.EOF)
		if len(line) == 0 && eof {
			break
		}

		nameBytes, destBytes, lineErr := parseHostLineBytes(line, &lineName, &lineB32, &validator)
		if lineErr != nil {
			if skipInvalid {
				if eof {
					break
				}
				continue
			}
			return nil, lineErr
		}
		if len(nameBytes) == 0 {
			if eof {
				break
			}
			continue
		}
		if len(nameBuckets) == 0 || (len(entries)+1)*3 >= len(nameBuckets)*2 {
			growNames()
		}
		h := maphash.Bytes(nameSeed, nameBytes)
		mask := uint64(len(nameBuckets) - 1)
		idx := h & mask
		duplicate := false
		for {
			slot := nameBuckets[idx]
			if slot == 0 {
				break
			}
			e := entries[slot-1]
			if int(e.nameLen) == len(nameBytes) && bytes.Equal(nameBuf[e.nameOff:e.nameOff+e.nameLen], nameBytes) {
				duplicate = true
				break
			}
			idx = (idx + 1) & mask
		}
		if duplicate {
			if skipInvalid {
				if eof {
					break
				}
				continue
			}
			return nil, ErrName
		}
		if len(entries) >= maxEntries || len(nameBuf)+len(nameBytes) > maxArenaBytes {
			return nil, ErrConfig
		}
		destID, ok := destBuilder.internBytes(destBytes)
		if !ok {
			return nil, ErrConfig
		}
		nameOff := uint32(len(nameBuf))
		nameBuf = append(nameBuf, nameBytes...)
		entries = append(entries, sourceEntry{
			nameOff: nameOff,
			nameLen: uint32(len(nameBytes)),
			destID:  destID,
		})
		nameBuckets[idx] = uint32(len(entries))
		if eof {
			break
		}
	}
	if limited.exceeded {
		return nil, ErrConfig
	}
	if len(entries) == 0 {
		return &parsedHosts{}, nil
	}
	trimmedEntries := entries
	if cap(trimmedEntries) > len(trimmedEntries) {
		trimmedEntries = make([]sourceEntry, len(entries))
		copy(trimmedEntries, entries)
	}
	return &parsedHosts{
		destChunks:     destBuilder.chunks,
		destSpans:      destBuilder.spans,
		totalDestBytes: destBuilder.totalBytes,
		nameArena:      string(nameBuf),
		entries:        trimmedEntries,
	}, nil
}

// parseHostLineBytes returns an empty name slice for blank and comment lines.
func parseHostLineBytes(raw []byte, nameBuf *[maxNameLen]byte, b32Buf *[b32HostLen]byte, validator *destValidator) ([]byte, []byte, error) {
	line := bytes.TrimSpace(raw)
	if bytes.HasPrefix(line, []byte("#!")) {
		return nil, nil, ErrMutation
	}
	if len(line) == 0 || line[0] == '#' {
		return nil, nil, nil
	}
	nameRaw, destinationRaw, ok := bytes.Cut(line, []byte("="))
	if !ok {
		return nil, nil, ErrName
	}
	destTrimmed := bytes.TrimSpace(destinationRaw)
	if bytes.IndexByte(destinationRaw, '=') >= 0 && bytes.IndexByte(destTrimmed, ' ') >= 0 {
		return nil, nil, ErrName
	}
	nameLen, nameErr := normalizeNameBytesInto(nameRaw, nameBuf)
	if nameErr != nil {
		return nil, nil, nameErr
	}
	if len(destTrimmed) == b32HostLen {
		n, b32OK := canonicalB32Bytes(destTrimmed, b32Buf)
		if !b32OK {
			return nil, nil, ErrDestination
		}
		return nameBuf[:nameLen], b32Buf[:n], nil
	}
	if !validator.validateBase64(destTrimmed) {
		return nil, nil, ErrDestination
	}
	return nameBuf[:nameLen], destTrimmed, nil
}

func loadHostsFile(path string, maxBytes int64, maxEntries int) (*parsedHosts, error) {
	if path == "" {
		return &parsedHosts{}, nil
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return &parsedHosts{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, ErrConfig
	}
	return parseHosts(file, maxBytes, maxEntries)
}
