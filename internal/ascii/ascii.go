// Package ascii provides strict ASCII-only validation, trimming, case-folding,
// and lowercasing helpers that avoid Unicode case-folding bypasses (such as
// Kelvin sign U+212A matching 'k').
package ascii

import (
	"strings"
)

// IsASCII reports whether every byte in s is strictly below 0x80.
func IsASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// IsASCIIBytes reports whether every byte in b is strictly below 0x80.
func IsASCIIBytes(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}
	return true
}

// IsSpace reports whether c is an ASCII whitespace byte.
func IsSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'
}

// TrimSpace strips leading and trailing ASCII whitespace bytes from s without
// trimming non-ASCII Unicode whitespace.
func TrimSpace(s string) string {
	start := 0
	for start < len(s) && IsSpace(s[start]) {
		start++
	}
	end := len(s)
	for end > start && IsSpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

// TrimSpaceBytes strips leading and trailing ASCII whitespace bytes from b
// without trimming non-ASCII Unicode whitespace.
func TrimSpaceBytes(b []byte) []byte {
	start := 0
	for start < len(b) && IsSpace(b[start]) {
		start++
	}
	end := len(b)
	for end > start && IsSpace(b[end-1]) {
		end--
	}
	return b[start:end]
}

func lowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// EqualFold reports whether a and b are equal under strict ASCII-only case
// folding. Non-ASCII bytes must match byte-for-byte.
func EqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerByte(a[i]) != lowerByte(b[i]) {
			return false
		}
	}
	return true
}

// HasSuffixFold reports whether s ends with suffix under strict ASCII-only
// case folding.
func HasSuffixFold(s, suffix string) bool {
	return len(s) >= len(suffix) && EqualFold(s[len(s)-len(suffix):], suffix)
}

// CutSuffixFold checks whether s ends with suffix under strict ASCII-only case
// folding and returns s without that suffix when matched.
func CutSuffixFold(s, suffix string) (string, bool) {
	if !HasSuffixFold(s, suffix) {
		return s, false
	}
	return s[:len(s)-len(suffix)], true
}

// LowerStrict rejects strings containing any non-ASCII byte (>= 0x80). For
// valid ASCII strings, it returns s unchanged with zero allocations when no
// uppercase ASCII letter is present.
func LowerStrict(s string) (string, bool) {
	hasUpper := false
	for i := range len(s) {
		c := s[i]
		if c >= 0x80 {
			return "", false
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if !hasUpper {
		return s, true
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		b.WriteByte(lowerByte(s[i]))
	}
	return b.String(), true
}

// Lower converts ASCII uppercase letters to lowercase while leaving non-ASCII
// bytes unchanged. It performs zero allocations when s contains no ASCII
// uppercase letters.
func Lower(s string) string {
	hasUpper := false
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		b.WriteByte(lowerByte(s[i]))
	}
	return b.String()
}
