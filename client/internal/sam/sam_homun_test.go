package sam

import (
	"errors"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

func TestSAMParseResponsePongAndHeaderOverwrite(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		mode := t.Draw("mode", gen.IntRange(0, 2))
		t.Cover("mode_pong_single_token", 25, mode == 0)
		t.Cover("mode_command_key_overwrite", 25, mode == 1)
		t.Cover("mode_subcommand_key_overwrite", 25, mode == 2)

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
			// Key-value options in parts[2:] MUST reject reserved COMMAND overrides with ErrProtocol.
			spoof := t.Draw("spoof", gen.OneOf("HELLO", "SESSION", "STREAM"))
			line := "STREAM STATUS RESULT=OK COMMAND=" + spoof
			fields, err := parseResponse(line)
			if !errors.Is(err, ErrProtocol) {
				t.FailureID("sam:parse_response_command_overwrite")
				t.Fatalf("parseResponse(%q) = (%v, %v), want ErrProtocol", line, fields, err)
			}

		case 2:
			// Key-value options in parts[2:] MUST reject reserved SUBCOMMAND overrides with ErrProtocol.
			spoof := t.Draw("spoof", gen.OneOf("REPLY", "CREATE", "SPOOFED"))
			line := "STREAM STATUS RESULT=OK SUBCOMMAND=" + spoof
			fields, err := parseResponse(line)
			if !errors.Is(err, ErrProtocol) {
				t.FailureID("sam:parse_response_subcommand_overwrite")
				t.Fatalf("parseResponse(%q) = (%v, %v), want ErrProtocol", line, fields, err)
			}
		}
	}, homun.WithChecks(90), homun.WithSwarm(), homun.WithMaxFailures(3), homun.WithPropID("sam_parse_response_invariants"))
}
