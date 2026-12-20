package addressbook

import (
	"bytes"
	"testing"
)

func FuzzParseHosts(f *testing.F) {
	f.Add([]byte("example.i2p=AAAA\n# comment\n"))
	f.Add([]byte("UPPER.I2P=dest\nfoo.i2p.alt=dest2\n"))
	f.Add([]byte("foo\u212a.i2p=dest\n"))
	f.Add([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		_, _ = parseHosts(bytes.NewReader(data), int64(len(data)), 128)
		_, _ = parseSubscriptionHosts(bytes.NewReader(data), int64(len(data)), 128)
		text := string(data)
		var buf [maxNameLen]byte
		_, _, _ = normalizeNameInto(text, &buf)
		_, _ = normalizeName(text)
		_, _ = canonicalB32(text)
	})
}
