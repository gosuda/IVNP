package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"gosuda.org/ivnp/veil"
)

var (
	errQUICPromotionNeedsBump = errors.New("promoting FlagQUIC on existing slots requires bumping SNIDBVersion (-bump-version)")
	errCandidatesNeedBump     = errors.New("appending new candidate slots requires bumping SNIDBVersion (-bump-version)")
)

// CandidateSpec defines one candidate host to verify and append to the SNI catalog.
type CandidateSpec struct {
	Host          string   `json:"host"`
	FallbackAddr  string   `json:"fallback_addr,omitempty"`
	Class         string   `json:"class"`
	Provider      string   `json:"provider"`
	Cohort        string   `json:"cohort"`
	Flags         []string `json:"flags,omitempty"`
	Weight        int      `json:"weight,omitempty"`
	PeakStartHour int      `json:"peak_start_hour,omitempty"`
	PeakEndHour   int      `json:"peak_end_hour,omitempty"`
	SessionTTL    string   `json:"session_ttl,omitempty"`
	Cooldown      string   `json:"cooldown,omitempty"`
}

// ReconcileOptions controls wire-compatibility rules and concurrency during catalog sync.
type ReconcileOptions struct {
	CurrentVersion     uint16
	TargetVersion      uint16
	AllowQUICPromotion bool
	Workers            int
	Candidates         []CandidateSpec
}

// DriftItem describes one concrete difference between the embedded catalog and live endpoints.
type DriftItem struct {
	SlotID  uint16 `json:"slot_id"`
	Host    string `json:"host"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
	Applied bool   `json:"applied"`
}

// CrossSNIFailure records a failed bidirectional cross-SNI probe within a cohort.
type CrossSNIFailure struct {
	Cohort    string `json:"cohort"`
	SlotA     uint16 `json:"slot_a"`
	HostA     string `json:"host_a"`
	SlotB     uint16 `json:"slot_b"`
	HostB     string `json:"host_b"`
	Direction string `json:"direction"`
	Detail    string `json:"detail"`
}

// ReconcileResult holds the reconciled catalog and full audit report.
type ReconcileResult struct {
	CurrentVersion uint16                   `json:"current_version"`
	TargetVersion  uint16                   `json:"target_version"`
	Profiles       []veil.SNIProfile        `json:"-"`
	Probes         map[string]EndpointProbe `json:"probes"`
	Changes        []DriftItem              `json:"changes"`
	Warnings       []string                 `json:"warnings,omitempty"`
	Rejected       []DriftItem              `json:"rejected_candidates,omitempty"`
	CrossFailures  []CrossSNIFailure        `json:"cross_sni_failures,omitempty"`
}

// HasDrift reports whether the live audit found any required change or cohort failure.
func (r ReconcileResult) HasDrift() bool {
	return len(r.Changes) > 0 || len(r.CrossFailures) > 0
}

// RequiresVersionBump reports whether the reconciled changes modify wire-visible
// slot liveness, transport capability, or slot count and therefore require
// incrementing SNIDBVersion before writing.
func (r ReconcileResult) RequiresVersionBump() bool {
	for _, ch := range r.Changes {
		switch ch.Kind {
		case "deprecate", "remove_flag_quic", "promote_flag_quic", "append_slot":
			return true
		}
	}
	return false
}

// LoadCandidates reads a JSON array of CandidateSpec entries from path.
func LoadCandidates(path string) ([]CandidateSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []CandidateSpec
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("parse candidates %q: %w", path, err)
	}
	return list, nil
}

type probeJob struct {
	host         string
	fallbackAddr string
}

// Reconcile probes existing catalog slots and optional new candidates, enforces
// append-only wire compatibility and fingerprint fidelity, and verifies
// bidirectional TCP+QUIC cross-SNI validity across every multi-host cohort.
func Reconcile(ctx context.Context, current []veil.SNIProfile, prober Prober, opts ReconcileOptions) (ReconcileResult, error) {
	if opts.CurrentVersion == 0 {
		opts.CurrentVersion = veil.SNIDBVersion
	}
	if opts.TargetVersion == 0 {
		opts.TargetVersion = opts.CurrentVersion
	}
	if opts.TargetVersion < opts.CurrentVersion {
		return ReconcileResult{}, fmt.Errorf("target version %d < current version %d", opts.TargetVersion, opts.CurrentVersion)
	}
	if opts.AllowQUICPromotion && opts.TargetVersion <= opts.CurrentVersion {
		return ReconcileResult{}, errQUICPromotionNeedsBump
	}
	if len(opts.Candidates) > 0 && opts.TargetVersion <= opts.CurrentVersion {
		return ReconcileResult{}, errCandidatesNeedBump
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = 12
	}

	profiles := make([]veil.SNIProfile, len(current))
	existingHosts := make(map[string]int, len(current))
	for i, p := range current {
		if p.SlotID != uint16(i) {
			return ReconcileResult{}, fmt.Errorf("catalog slot %d has non-contiguous SlotID %d", i, p.SlotID)
		}
		p.ALPN = slices.Clone(p.ALPN)
		profiles[i] = p
		existingHosts[strings.ToLower(p.Host)] = i
	}

	jobs := collectProbeJobs(profiles, existingHosts, opts.CurrentVersion, opts.Candidates)
	probes := runEndpointProbes(ctx, prober, jobs, workers)
	if err := ctx.Err(); err != nil {
		return ReconcileResult{}, err
	}

	res := ReconcileResult{
		CurrentVersion: opts.CurrentVersion,
		TargetVersion:  opts.TargetVersion,
		Probes:         probes,
	}

	reconcileExistingSlots(ctx, profiles, probes, prober, opts, &res)
	profiles = appendVerifiedCandidates(profiles, existingHosts, probes, opts, &res)
	reconcileCohorts(ctx, profiles, opts.TargetVersion, prober, workers, &res)
	if err := ctx.Err(); err != nil {
		return ReconcileResult{}, err
	}

	res.Profiles = profiles
	return res, nil
}

func collectProbeJobs(profiles []veil.SNIProfile, existingHosts map[string]int, currentVersion uint16, candidates []CandidateSpec) []probeJob {
	jobs := make([]probeJob, 0, len(profiles)+len(candidates))
	seenJob := make(map[string]bool, len(profiles)+len(candidates))
	for _, p := range profiles {
		if !p.ActiveInVersion(currentVersion) {
			continue
		}
		h := strings.ToLower(p.Host)
		if !seenJob[h] {
			seenJob[h] = true
			jobs = append(jobs, probeJob{host: p.Host, fallbackAddr: p.FallbackAddr})
		}
	}
	for _, cand := range candidates {
		h := strings.ToLower(strings.TrimSpace(cand.Host))
		if h == "" || seenJob[h] {
			continue
		}
		if _, exists := existingHosts[h]; exists {
			continue
		}
		addr := cmp.Or(strings.TrimSpace(cand.FallbackAddr), h+":443")
		seenJob[h] = true
		jobs = append(jobs, probeJob{host: h, fallbackAddr: addr})
	}
	return jobs
}

func reconcileExistingSlots(ctx context.Context, profiles []veil.SNIProfile, probes map[string]EndpointProbe, prober Prober, opts ReconcileOptions, res *ReconcileResult) {
	for i := range profiles {
		p := &profiles[i]
		if !p.ActiveInVersion(opts.CurrentVersion) {
			continue
		}
		pr, ok := probes[strings.ToLower(p.Host)]
		if !ok {
			continue
		}
		reconcileSingleExistingSlot(ctx, p, pr, prober, opts, res)
	}
}

func reconcileSingleExistingSlot(ctx context.Context, p *veil.SNIProfile, pr EndpointProbe, prober Prober, opts ReconcileOptions, res *ReconcileResult) {
	if !pr.TLSOk {
		p.Flags |= veil.SNIFlagDeprecated
		p.Flags &^= veil.SNIFlagServerPQ
		p.DeprecatedInVersion = opts.TargetVersion
		res.Changes = append(res.Changes, DriftItem{
			SlotID:  p.SlotID,
			Host:    p.Host,
			Kind:    "deprecate",
			Detail:  fmt.Sprintf("live TLS 1.3 failed (%s); tombstoned in v%d", pr.TLSError, opts.TargetVersion),
			Applied: true,
		})
		return
	}

	// Confirm PQ transitions first so a mixed-ECMP host (e.g. dns.quad9.net)
	// does not prematurely strip or promote FlagQUIC on an unconfirmed probe.
	outcome := pqConfirmed
	if p.SupportsServerPQ() != pr.TLSServerPQ {
		outcome = reconcileSlotPQFlag(ctx, p, pr, pr.TLSServerPQ, prober, res)
	}
	wantQUIC := pr.QUICSupported
	switch outcome {
	case pqUnconfirmed:
		wantQUIC = p.SupportsQUIC()
	case pqMixed:
		if pr.QUICSupported {
			wantQUIC = p.SupportsQUIC()
		}
	default:
		if wantQUIC && p.SupportsServerPQ() && !quicSupportsPQOrOpaque(pr) {
			wantQUIC = false
			res.Warnings = append(res.Warnings, fmt.Sprintf("slot %d (%s): TCP negotiated PQ but QUIC returned %s; keeping TCP-only", p.SlotID, p.Host, pr.QUICStatus))
		}
	}
	reconcileSlotQUICFlag(p, pr, wantQUIC, opts.AllowQUICPromotion, res)
	if pr.CertChainBytes > 0 {
		rounded := normalizeCertChainBytes(pr.CertChainBytes)
		diff := rounded - p.CertChainBytes
		if diff < 0 {
			diff = -diff
		}
		if diff >= 200 {
			oldBytes := p.CertChainBytes
			p.CertChainBytes = rounded
			res.Changes = append(res.Changes, DriftItem{
				SlotID:  p.SlotID,
				Host:    p.Host,
				Kind:    "cert_chain_bytes",
				Detail:  fmt.Sprintf("CertChainBytes %d -> %d (live=%d)", oldBytes, rounded, pr.CertChainBytes),
				Applied: true,
			})
		}
	}
}

func normalizeCertChainBytes(raw int) int {
	rounded := ((raw + 99) / 100) * 100
	return max(2000, min(6000, rounded))
}

type pqReconcileOutcome uint8

const (
	pqConfirmed pqReconcileOutcome = iota
	pqMixed
	pqUnconfirmed
)

func quicSupportsPQOrOpaque(pr EndpointProbe) bool {
	return pr.QUICServerPQ || pr.QUICStatus == "RETRY" || pr.QUICStatus == "HS_ONLY"
}

func reconcileSlotPQFlag(ctx context.Context, p *veil.SNIProfile, pr EndpointProbe, wantPQ bool, prober Prober, res *ReconcileResult) pqReconcileOutcome {
	confirmed, mixed := confirmPQTransition(ctx, prober, p.FallbackAddr, p.Host, wantPQ)
	if mixed {
		res.Warnings = append(res.Warnings, fmt.Sprintf("slot %d (%s): mixed ECMP PQ/X25519 responses observed; keeping FlagServerPQ=%t", p.SlotID, p.Host, p.SupportsServerPQ()))
		return pqMixed
	}
	if !confirmed {
		res.Warnings = append(res.Warnings, fmt.Sprintf("slot %d (%s): PQ transition %t -> %t unconfirmed; keeping FlagServerPQ=%t", p.SlotID, p.Host, p.SupportsServerPQ(), wantPQ, p.SupportsServerPQ()))
		return pqUnconfirmed
	}
	if wantPQ {
		p.Flags |= veil.SNIFlagServerPQ
	} else {
		p.Flags &^= veil.SNIFlagServerPQ
	}
	res.Changes = append(res.Changes, DriftItem{
		SlotID:  p.SlotID,
		Host:    p.Host,
		Kind:    "flag_server_pq",
		Detail:  fmt.Sprintf("FlagServerPQ %t -> %t (curve=%v)", !wantPQ, wantPQ, pr.TLSCurve),
		Applied: true,
	})
	return pqConfirmed
}

func reconcileSlotQUICFlag(p *veil.SNIProfile, pr EndpointProbe, wantQUIC, allowPromotion bool, res *ReconcileResult) {
	if p.SupportsQUIC() && !wantQUIC {
		p.Flags &^= veil.SNIFlagQUIC
		res.Changes = append(res.Changes, DriftItem{
			SlotID:  p.SlotID,
			Host:    p.Host,
			Kind:    "remove_flag_quic",
			Detail:  fmt.Sprintf("FlagQUIC true -> false (live QUIC=%s)", pr.QUICStatus),
			Applied: true,
		})
		return
	}
	if p.SupportsQUIC() || !wantQUIC {
		return
	}
	if allowPromotion {
		p.Flags |= veil.SNIFlagQUIC
		res.Changes = append(res.Changes, DriftItem{
			SlotID:  p.SlotID,
			Host:    p.Host,
			Kind:    "promote_flag_quic",
			Detail:  fmt.Sprintf("FlagQUIC false -> true (live QUIC=%s)", pr.QUICStatus),
			Applied: true,
		})
		return
	}
	res.Warnings = append(res.Warnings, fmt.Sprintf("slot %d (%s) supports live QUIC (%s) but FlagQUIC promotion skipped (pass -allow-quic-promotion -bump-version)", p.SlotID, p.Host, pr.QUICStatus))
}

func appendVerifiedCandidates(profiles []veil.SNIProfile, existingHosts map[string]int, probes map[string]EndpointProbe, opts ReconcileOptions, res *ReconcileResult) []veil.SNIProfile {
	for _, cand := range opts.Candidates {
		host := strings.ToLower(strings.TrimSpace(cand.Host))
		if host == "" {
			continue
		}
		if _, exists := existingHosts[host]; exists {
			continue
		}
		if len(profiles) >= veil.MaxSNISlots {
			res.Rejected = append(res.Rejected, DriftItem{
				Host:   host,
				Kind:   "capacity_exceeded",
				Detail: fmt.Sprintf("catalog reached MaxSNISlots (%d)", veil.MaxSNISlots),
			})
			continue
		}
		pr, ok := probes[host]
		if !ok || !pr.TLSOk {
			errText := "probe missing"
			if ok {
				errText = pr.TLSError
			}
			res.Rejected = append(res.Rejected, DriftItem{
				Host:   host,
				Kind:   "candidate_tls_failed",
				Detail: errText,
			})
			continue
		}
		built, buildErr := buildCandidateProfile(uint16(len(profiles)), opts.TargetVersion, cand, pr)
		if buildErr != nil {
			res.Rejected = append(res.Rejected, DriftItem{
				Host:   host,
				Kind:   "candidate_invalid",
				Detail: buildErr.Error(),
			})
			continue
		}
		profiles = append(profiles, built)
		existingHosts[host] = int(built.SlotID)
		res.Changes = append(res.Changes, DriftItem{
			SlotID:  built.SlotID,
			Host:    built.Host,
			Kind:    "append_slot",
			Detail:  fmt.Sprintf("added slot %d cohort=%q quic=%t pq=%t alpn=%v", built.SlotID, built.Cohort, built.SupportsQUIC(), built.SupportsServerPQ(), built.ALPN),
			Applied: true,
		})
	}
	return profiles
}

func confirmPQTransition(ctx context.Context, prober Prober, fallbackAddr, host string, wantPQ bool) (confirmed, mixed bool) {
	const confirmProbes = 3
	for range confirmProbes {
		if ctx.Err() != nil {
			return false, false
		}
		pr := prober.ProbeEndpoint(ctx, fallbackAddr, host)
		if !pr.TLSOk {
			return false, false
		}
		if pr.TLSServerPQ != wantPQ {
			return false, true
		}
	}
	return true, false
}

func runEndpointProbes(ctx context.Context, prober Prober, jobs []probeJob, workers int) map[string]EndpointProbe {
	out := make(map[string]EndpointProbe, len(jobs))
	if len(jobs) == 0 {
		return out
	}
	var mu sync.Mutex
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, job := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(host, addr string) {
			defer wg.Done()
			defer func() { <-sem }()
			pr := prober.ProbeEndpoint(ctx, addr, host)
			mu.Lock()
			out[strings.ToLower(host)] = pr
			mu.Unlock()
		}(job.host, job.fallbackAddr)
	}
	wg.Wait()
	return out
}

type cohortSig struct {
	class    veil.SNIClassMask
	provider veil.SNIProviderMask
	tcp      bool
	quic     bool
	pq       bool
}

func profileCohortSig(p veil.SNIProfile) cohortSig {
	return cohortSig{
		class:    p.Class,
		provider: p.Provider,
		tcp:      p.SupportsTCP(),
		quic:     p.SupportsQUIC(),
		pq:       p.SupportsServerPQ(),
	}
}

type cohortPairKey struct{ a, b int }
type cohortPairJob struct {
	cohort string
	a, b   int
	quic   bool
}
type cohortPairVerdict struct {
	ok   bool
	fail *CrossSNIFailure
}

func reconcileCohorts(ctx context.Context, profiles []veil.SNIProfile, version uint16, prober Prober, workers int, res *ReconcileResult) {
	usedCohorts := splitMismatchedCohortAttributes(profiles, version, res)
	cohorts, cohortNames := collectMultiHostCohorts(profiles, version)
	pairJobs := buildCohortPairJobs(profiles, cohorts, cohortNames)
	verdicts := runCrossSNIProbes(ctx, profiles, prober, pairJobs, workers)
	applyCrossSNICliques(profiles, cohorts, cohortNames, verdicts, usedCohorts, res)
}

func splitMismatchedCohortAttributes(profiles []veil.SNIProfile, version uint16, res *ReconcileResult) map[string]bool {
	usedCohorts := make(map[string]bool, len(profiles))
	for _, p := range profiles {
		usedCohorts[p.Cohort] = true
	}
	anchorSig := make(map[string]cohortSig)
	for i := range profiles {
		p := &profiles[i]
		if !p.ActiveInVersion(version) {
			continue
		}
		sig := profileCohortSig(*p)
		prev, exists := anchorSig[p.Cohort]
		if !exists {
			anchorSig[p.Cohort] = sig
			continue
		}
		if prev == sig {
			continue
		}
		oldCohort := p.Cohort
		newCohort := uniqueSplitCohortName(oldCohort, p.Host, usedCohorts)
		p.Cohort = newCohort
		anchorSig[newCohort] = sig
		res.Changes = append(res.Changes, DriftItem{
			SlotID:  p.SlotID,
			Host:    p.Host,
			Kind:    "split_cohort_attr",
			Detail:  fmt.Sprintf("cohort %q -> %q (attribute mismatch: quic=%t pq=%t)", oldCohort, newCohort, sig.quic, sig.pq),
			Applied: true,
		})
	}
	return usedCohorts
}

func collectMultiHostCohorts(profiles []veil.SNIProfile, version uint16) (map[string][]int, []string) {
	cohorts := make(map[string][]int)
	for i, p := range profiles {
		if p.ActiveInVersion(version) {
			cohorts[p.Cohort] = append(cohorts[p.Cohort], i)
		}
	}
	names := make([]string, 0, len(cohorts))
	for name, members := range cohorts {
		if len(members) >= 2 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return cohorts, names
}

func buildCohortPairJobs(profiles []veil.SNIProfile, cohorts map[string][]int, names []string) []cohortPairJob {
	var jobs []cohortPairJob
	for _, name := range names {
		members := cohorts[name]
		checkQUIC := profiles[members[0]].SupportsQUIC()
		for i := range members {
			for j := i + 1; j < len(members); j++ {
				jobs = append(jobs, cohortPairJob{cohort: name, a: members[i], b: members[j], quic: checkQUIC})
			}
		}
	}
	return jobs
}

func runCrossSNIProbes(ctx context.Context, profiles []veil.SNIProfile, prober Prober, pairJobs []cohortPairJob, workers int) map[cohortPairKey]cohortPairVerdict {
	verdicts := make(map[cohortPairKey]cohortPairVerdict, len(pairJobs))
	var mu sync.Mutex
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, pj := range pairJobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(pj cohortPairJob) {
			defer wg.Done()
			defer func() { <-sem }()
			pa, pb := profiles[pj.a], profiles[pj.b]
			ab := prober.ProbeCrossSNI(ctx, pa.FallbackAddr, pb.Host, pj.quic)
			ba := prober.ProbeCrossSNI(ctx, pb.FallbackAddr, pa.Host, pj.quic)
			fail := validateCrossSNIPair(pj.cohort, pa, pb, ab, ba)
			mu.Lock()
			verdicts[cohortPairKey{a: pj.a, b: pj.b}] = cohortPairVerdict{ok: fail == nil, fail: fail}
			mu.Unlock()
		}(pj)
	}
	wg.Wait()
	return verdicts
}

func applyCrossSNICliques(profiles []veil.SNIProfile, cohorts map[string][]int, names []string, verdicts map[cohortPairKey]cohortPairVerdict, usedCohorts map[string]bool, res *ReconcileResult) {
	for _, name := range names {
		members := cohorts[name]
		accepted := []int{members[0]}
		for _, idx := range members[1:] {
			fail := firstCliqueFailure(accepted, idx, verdicts)
			if fail == nil {
				accepted = append(accepted, idx)
				continue
			}
			res.CrossFailures = append(res.CrossFailures, *fail)
			oldCohort := profiles[idx].Cohort
			newCohort := uniqueSplitCohortName(oldCohort, profiles[idx].Host, usedCohorts)
			profiles[idx].Cohort = newCohort
			res.Changes = append(res.Changes, DriftItem{
				SlotID:  profiles[idx].SlotID,
				Host:    profiles[idx].Host,
				Kind:    "split_cohort_cross_sni",
				Detail:  fmt.Sprintf("cohort %q -> %q (cross-SNI check failed)", oldCohort, newCohort),
				Applied: true,
			})
		}
	}
}

func firstCliqueFailure(accepted []int, idx int, verdicts map[cohortPairKey]cohortPairVerdict) *CrossSNIFailure {
	for _, accIdx := range accepted {
		v := verdicts[cohortPairKey{a: min(accIdx, idx), b: max(accIdx, idx)}]
		if !v.ok {
			if v.fail != nil {
				return v.fail
			}
			return &CrossSNIFailure{Detail: "cross-SNI check failed"}
		}
	}
	return nil
}

func validateCrossSNIPair(cohort string, pa, pb veil.SNIProfile, ab, ba CrossSNIProbe) *CrossSNIFailure {
	wantPQ := pa.SupportsServerPQ()
	wantQUIC := pa.SupportsQUIC()

	checkDir := func(dir string, pr CrossSNIProbe) *CrossSNIFailure {
		if !pr.TLSOk {
			return &CrossSNIFailure{
				Cohort: cohort, SlotA: pa.SlotID, HostA: pa.Host, SlotB: pb.SlotID, HostB: pb.Host,
				Direction: dir, Detail: fmt.Sprintf("TCP TLS failed: %s", pr.TLSError),
			}
		}
		if pr.TLSServerPQ != wantPQ {
			return &CrossSNIFailure{
				Cohort: cohort, SlotA: pa.SlotID, HostA: pa.Host, SlotB: pb.SlotID, HostB: pb.Host,
				Direction: dir, Detail: fmt.Sprintf("TCP PQ=%t (curve=%v), want %t", pr.TLSServerPQ, pr.TLSCurve, wantPQ),
			}
		}
		if wantQUIC {
			if !pr.QUICSupported {
				return &CrossSNIFailure{
					Cohort: cohort, SlotA: pa.SlotID, HostA: pa.Host, SlotB: pb.SlotID, HostB: pb.Host,
					Direction: dir, Detail: fmt.Sprintf("QUIC failed: %s", pr.QUICStatus),
				}
			}
			if wantPQ && !pr.QUICServerPQ && pr.QUICStatus != "RETRY" && pr.QUICStatus != "HS_ONLY" {
				return &CrossSNIFailure{
					Cohort: cohort, SlotA: pa.SlotID, HostA: pa.Host, SlotB: pb.SlotID, HostB: pb.Host,
					Direction: dir, Detail: fmt.Sprintf("QUIC returned %s, want PQ", pr.QUICStatus),
				}
			}
		}
		return nil
	}
	if fail := checkDir("A->B", ab); fail != nil {
		return fail
	}
	return checkDir("B->A", ba)
}

func isCohortSlugRune(r rune) bool {
	isLower := r >= 'a' && r <= 'z'
	isDigit := r >= '0' && r <= '9'
	return isLower || isDigit || r == '-'
}

func uniqueSplitCohortName(base, host string, used map[string]bool) string {
	label := strings.Split(strings.ToLower(host), ".")[0]
	label = strings.Map(func(r rune) rune {
		if isCohortSlugRune(r) {
			return r
		}
		return '-'
	}, label)
	candidate := base + "-" + label
	if !used[candidate] {
		used[candidate] = true
		return candidate
	}
	for n := 2; ; n++ {
		numbered := fmt.Sprintf("%s-%d", candidate, n)
		if !used[numbered] {
			used[numbered] = true
			return numbered
		}
	}
}

func buildCandidateProfile(slotID, addedInVersion uint16, cand CandidateSpec, pr EndpointProbe) (veil.SNIProfile, error) {
	host := strings.ToLower(strings.TrimSpace(cand.Host))
	addr := cmp.Or(strings.TrimSpace(cand.FallbackAddr), host+":443")
	classMask, err := parseSingleClass(cand.Class)
	if err != nil {
		return veil.SNIProfile{}, err
	}
	providerMask, err := parseSingleProvider(cand.Provider)
	if err != nil {
		return veil.SNIProfile{}, err
	}
	cohort := strings.TrimSpace(cand.Cohort)
	if cohort == "" {
		return veil.SNIProfile{}, fmt.Errorf("candidate %q missing cohort", host)
	}

	flags := veil.SNIFlagTCP
	wantQUIC := pr.QUICSupported
	if wantQUIC && pr.TLSServerPQ && !pr.QUICServerPQ && pr.QUICStatus != "RETRY" && pr.QUICStatus != "HS_ONLY" {
		wantQUIC = false
	}
	if wantQUIC {
		flags |= veil.SNIFlagQUIC
	}
	if pr.TLSServerPQ {
		flags |= veil.SNIFlagServerPQ
	}
	for _, rawFlag := range cand.Flags {
		switch strings.ToLower(strings.TrimSpace(rawFlag)) {
		case "likely-bypass-mitm", "mitm":
			flags |= veil.SNIFlagLikelyBypassMITM
		case "high-volume-natural", "high-volume":
			flags |= veil.SNIFlagHighVolumeNatural
		case "vendor-read-only-bucket", "vendor-bucket":
			flags |= veil.SNIFlagVendorReadOnlyBucket
		case "":
		default:
			return veil.SNIProfile{}, fmt.Errorf("candidate %q unknown flag %q", host, rawFlag)
		}
	}

	alpn := []string{"h2", "http/1.1"}
	if pr.ALPN == "http/1.1" {
		alpn = []string{"http/1.1"}
	}
	weight := cand.Weight
	if weight <= 0 {
		weight = 14
	}
	peakStart := cand.PeakStartHour
	peakEnd := cand.PeakEndHour
	if peakStart == 0 && peakEnd == 0 {
		peakEnd = 24
	}
	if peakStart < 0 || peakStart > 24 || peakEnd < 0 || peakEnd > 24 {
		return veil.SNIProfile{}, fmt.Errorf("candidate %q peak hours (%d..%d) out of range 0..24", host, peakStart, peakEnd)
	}
	sessionTTL := 45 * time.Minute
	if strings.TrimSpace(cand.SessionTTL) != "" {
		parsed, dErr := time.ParseDuration(cand.SessionTTL)
		if dErr != nil || parsed <= 0 {
			return veil.SNIProfile{}, fmt.Errorf("candidate %q invalid session_ttl %q", host, cand.SessionTTL)
		}
		sessionTTL = parsed
	}
	cooldown := 15 * time.Minute
	if strings.TrimSpace(cand.Cooldown) != "" {
		parsed, dErr := time.ParseDuration(cand.Cooldown)
		if dErr != nil || parsed <= 0 {
			return veil.SNIProfile{}, fmt.Errorf("candidate %q invalid cooldown %q", host, cand.Cooldown)
		}
		cooldown = parsed
	}
	certBytes := 2600
	if pr.CertChainBytes > 0 {
		certBytes = normalizeCertChainBytes(pr.CertChainBytes)
	}

	return veil.SNIProfile{
		SlotID:         slotID,
		AddedInVersion: addedInVersion,
		Host:           host,
		FallbackAddr:   addr,
		Class:          classMask,
		Provider:       providerMask,
		Flags:          flags,
		Cohort:         cohort,
		ALPN:           alpn,
		Weight:         weight,
		PeakStartHour:  peakStart,
		PeakEndHour:    peakEnd,
		SessionTTL:     sessionTTL,
		Cooldown:       cooldown,
		CertChainBytes: certBytes,
	}, nil
}

func parseSingleClass(raw string) (veil.SNIClassMask, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "update-apple":
		return veil.SNIClassUpdateApple, nil
	case "update-ms":
		return veil.SNIClassUpdateMS, nil
	case "update-oss":
		return veil.SNIClassUpdateOSS, nil
	case "app-media":
		return veil.SNIClassAppMedia, nil
	case "web-assets":
		return veil.SNIClassWebAssets, nil
	case "dev-registry":
		return veil.SNIClassDevRegistry, nil
	case "vendor-buckets":
		return veil.SNIClassVendorBuckets, nil
	case "standards-net":
		return veil.SNIClassStandardsNet, nil
	case "pinned-enterprise":
		return veil.SNIClassPinnedEnterprise, nil
	default:
		return 0, fmt.Errorf("unknown SNI class %q", raw)
	}
}

func parseSingleProvider(raw string) (veil.SNIProviderMask, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "apple":
		return veil.SNIProviderApple, nil
	case "microsoft":
		return veil.SNIProviderMicrosoft, nil
	case "google":
		return veil.SNIProviderGoogle, nil
	case "cloudflare":
		return veil.SNIProviderCloudflare, nil
	case "fastly":
		return veil.SNIProviderFastly, nil
	case "aws-vendor", "aws":
		return veil.SNIProviderAWSVendor, nil
	case "oss":
		return veil.SNIProviderOSS, nil
	default:
		return 0, fmt.Errorf("unknown SNI provider %q", raw)
	}
}
