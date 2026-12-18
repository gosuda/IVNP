package sam

import (
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestSAMParseResponsePongAndHeaderOverwrite(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		mode := t.Draw("mode", gen.IntRange(0, 1))
		t.Cover("mode_pong_single_token", 40, mode == 0)
		t.Cover("mode_command_key_overwrite", 40, mode == 1)

		switch mode {
		case 0:
			// Server dispatch emits single-token "PONG" for PING with no argument;
			// client parseResponse must accept it (or handle 1-token PONG).
			fields, err := parseResponse("PONG")
			if err != nil || fields["COMMAND"] != "PONG" {
				t.FailureID("sam:parse_response_rejects_pong")
				t.Fatalf("parseResponse(\"PONG\") = (%v, %v), want COMMAND=PONG", fields, err)
			}

		case 1:
			// Key-value options in parts[2:] MUST NOT overwrite parsed COMMAND or SUBCOMMAND.
			spoof := t.Draw("spoof", gen.OneOf("HELLO", "SESSION", "STREAM"))
			line := "STREAM STATUS RESULT=OK COMMAND=" + spoof + " SUBCOMMAND=SPOOFED"
			fields, err := parseResponse(line)
			if err == nil && (fields["COMMAND"] != "STREAM" || fields["SUBCOMMAND"] != "STATUS") {
				t.FailureID("sam:parse_response_command_overwrite")
				t.Fatalf("parseResponse(%q) allowed option to overwrite header: COMMAND=%q SUBCOMMAND=%q",
					line, fields["COMMAND"], fields["SUBCOMMAND"])
			}
		}
	}, homun.WithChecks(60), homun.WithSwarm(), homun.WithMaxFailures(2), homun.WithPropID("sam_parse_response_invariants"))
}
