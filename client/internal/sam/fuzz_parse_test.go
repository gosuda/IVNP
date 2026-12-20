package sam

import (
	"testing"
)

func FuzzParseSAMCommand(f *testing.F) {
	f.Add("HELLO VERSION MIN=3.1 MAX=3.3")
	f.Add("SESSION CREATE STYLE=STREAM ID=app DESTINATION=TRANSIENT i2cp.leaseSetEncType=6,4")
	f.Add("STREAM CONNECT ID=app DESTINATION=example.i2p SILENT=false")
	f.Add("NAMING LOOKUP NAME=foo\u212a.i2p")
	f.Fuzz(func(t *testing.T, line string) {
		if len(line) > 16<<10 {
			return
		}
		_, _ = parseCommand(line, 64)
	})
}
