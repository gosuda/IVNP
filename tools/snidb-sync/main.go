// Command snidb-sync audits and updates IVNP's append-only Veil SNI catalog
// against live TLS 1.3 (X25519MLKEM768) and RFC 9001 QUIC v1 endpoints while
// preserving SlotID wire compatibility and bidirectional cohort cross-SNI parity.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gosuda.org/ivnp/veil"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("snidb-sync", flag.ContinueOnError)
	checkMode := fs.Bool("check", false, "audit live catalog and exit non-zero if drift or cohort failures are detected")
	writeMode := fs.Bool("write", false, "write reconciled catalog to -out")
	outPath := fs.String("out", filepath.Join("dataplane", "internal", "transport", "veil", "sni_db_catalog.go"), "output Go file for -write")
	candidatesPath := fs.String("candidates", "", "optional JSON file of candidate hosts to verify and append")
	bumpVersion := fs.Bool("bump-version", false, "increment SNIDBVersion by 1 when writing or reconciling")
	allowQUICPromotion := fs.Bool("allow-quic-promotion", false, "allow enabling FlagQUIC on existing slots when bumping SNIDBVersion")
	workers := fs.Int("workers", 12, "maximum concurrent network probes")
	attempts := fs.Int("attempts", 3, "retry attempts per endpoint probe")
	timeout := fs.Duration("timeout", 4*time.Second, "per-attempt dial and handshake timeout")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON audit report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var candidates []CandidateSpec
	if *candidatesPath != "" {
		loaded, err := LoadCandidates(*candidatesPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "snidb-sync: %v\n", err)
			return 1
		}
		candidates = loaded
	}

	targetVersion := veil.SNIDBVersion
	if *bumpVersion {
		targetVersion++
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	prober := LiveProber{
		Timeout:  *timeout,
		Attempts: *attempts,
	}
	res, err := Reconcile(ctx, veil.DefaultSNIDatabase(), prober, ReconcileOptions{
		CurrentVersion:     veil.SNIDBVersion,
		TargetVersion:      targetVersion,
		AllowQUICPromotion: *allowQUICPromotion,
		Workers:            *workers,
		Candidates:         candidates,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "snidb-sync: %v\n", err)
		return 1
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		printReport(res)
	}

	if *writeMode {
		if res.TargetVersion == res.CurrentVersion && res.RequiresVersionBump() {
			fmt.Fprintf(os.Stderr, "snidb-sync: wire-visible slot changes require -bump-version (current SNIDBVersion=%d)\n", res.CurrentVersion)
			return 1
		}
		src, renderErr := RenderCatalog(res.TargetVersion, res.Profiles)
		if renderErr != nil {
			fmt.Fprintf(os.Stderr, "snidb-sync: %v\n", renderErr)
			return 1
		}
		if writeErr := os.WriteFile(*outPath, src, 0o644); writeErr != nil {
			fmt.Fprintf(os.Stderr, "snidb-sync: write %s: %v\n", *outPath, writeErr)
			return 1
		}
		fmt.Fprintf(os.Stderr, "snidb-sync: wrote %s (SNIDBVersion=%d, slots=%d)\n", *outPath, res.TargetVersion, len(res.Profiles))
	}

	if *checkMode && res.HasDrift() {
		return 1
	}
	return 0
}

func printReport(res ReconcileResult) {
	active, quicActive, pqActive, deprecated := 0, 0, 0, 0
	for _, p := range res.Profiles {
		if !p.ActiveInVersion(res.TargetVersion) {
			deprecated++
			continue
		}
		active++
		if p.SupportsQUIC() {
			quicActive++
		}
		if p.SupportsServerPQ() {
			pqActive++
		}
	}
	fmt.Printf("SNIDB sync: v%d -> v%d | total=%d active=%d (quic=%d, pq=%d) deprecated=%d | changes=%d warnings=%d rejected=%d cross_failures=%d\n",
		res.CurrentVersion, res.TargetVersion, len(res.Profiles), active, quicActive, pqActive, deprecated,
		len(res.Changes), len(res.Warnings), len(res.Rejected), len(res.CrossFailures))
	for _, ch := range res.Changes {
		fmt.Printf("  [CHANGE] slot=%02d %-38s %-22s %s\n", ch.SlotID, ch.Host, ch.Kind, ch.Detail)
	}
	for _, cf := range res.CrossFailures {
		fmt.Printf("  [CROSS ] cohort=%-20s (%02d:%s <-> %02d:%s) %s: %s\n",
			cf.Cohort, cf.SlotA, cf.HostA, cf.SlotB, cf.HostB, cf.Direction, cf.Detail)
	}
	for _, rej := range res.Rejected {
		fmt.Printf("  [REJECT] %-38s %-22s %s\n", rej.Host, rej.Kind, rej.Detail)
	}
	for _, warn := range res.Warnings {
		fmt.Printf("  [WARN  ] %s\n", warn)
	}
}
