package sam

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"gosuda.org/ivnp/internal/ascii"
)

var (
	ErrLineTooLong = errors.New("sam: command line too long")
	ErrUnsupported = errors.New("sam: unsupported protocol path")
)

type command struct {
	verb     string
	subverb  string
	argument string
	values   map[string]string
}

func parseCommand(line string, maxValues int) (command, error) {
	var tokenBuf [12]string
	tokens, err := tokenizeInto(line, tokenBuf[:0])
	if err != nil || len(tokens) == 0 || maxValues < 1 || len(tokens)-2 > maxValues {
		return command{}, ErrProtocol
	}
	if !ascii.IsASCII(tokens[0]) {
		return command{}, ErrProtocol
	}
	cmd := command{verb: strings.ToUpper(tokens[0])}
	if len(tokens) < 2 {
		return cmd, nil
	}
	cmd.argument = tokens[1]
	if ascii.IsASCII(tokens[1]) {
		cmd.subverb = strings.ToUpper(tokens[1])
	}
	if len(tokens) == 2 {
		return cmd, nil
	}
	cmd.values = make(map[string]string, len(tokens)-2)
	for _, token := range tokens[2:] {
		key, value, ok := strings.Cut(token, "=")
		if !ok || key == "" || !ascii.IsASCII(key) {
			return command{}, ErrProtocol
		}
		key = strings.ToUpper(key)
		if _, exists := cmd.values[key]; exists {
			return command{}, ErrProtocol
		}
		cmd.values[key] = value
	}
	return cmd, nil
}

func tokenizeInto(line string, dst []string) ([]string, error) {
	s := strings.TrimSpace(line)
	if s == "" {
		return dst, nil
	}
	tokens := dst
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		needsBuilder := false
		for i < len(s) {
			c := s[i]
			if c == ' ' || c == '\t' {
				break
			}
			if c == '"' || c == '\\' {
				needsBuilder = true
				break
			}
			i++
		}
		if !needsBuilder {
			tokens = append(tokens, s[start:i])
			continue
		}
		var token strings.Builder
		token.WriteString(s[start:i])
		quoted, escaped := false, false
		for i < len(s) {
			r, width := utf8.DecodeRuneInString(s[i:])
			if escaped {
				token.WriteRune(r)
				escaped = false
				i += width
				continue
			}
			if r == '\\' {
				escaped = true
				i += width
				continue
			}
			if r == '"' {
				quoted = !quoted
				i += width
				continue
			}
			if (r == ' ' || r == '\t') && !quoted {
				break
			}
			token.WriteRune(r)
			i += width
		}
		if escaped || quoted {
			return nil, ErrProtocol
		}
		tokens = append(tokens, token.String())
	}
	return tokens, nil
}

func uintValue(values map[string]string, key string, bits int, fallback uint64) (uint64, error) {
	value, ok := values[key]
	if !ok {
		return fallback, nil
	}
	parsed, err := strconv.ParseUint(value, 10, bits)
	if err != nil {
		return 0, ErrProtocol
	}
	return parsed, nil
}

func boolValue(values map[string]string, key string) (bool, error) {
	value, ok := values[key]
	if !ok {
		return false, nil
	}
	lower, asciiOK := ascii.LowerStrict(value)
	if !asciiOK {
		return false, ErrProtocol
	}
	switch lower {
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	}
	return false, ErrProtocol
}
