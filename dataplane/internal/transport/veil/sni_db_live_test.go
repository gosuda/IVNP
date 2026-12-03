//go:build live

package veil

import (
	"crypto/tls"
	"net"
	"sort"
	"testing"
	"time"
)

type liveProbeResult struct {
	slot       uint16
	host       string
	class      SNIClassMask
	provider   SNIProviderMask
	cohort     string
	hasQUIC    bool
	tlsVersion uint16
	curveID    tls.CurveID
	err        error
}

// TestSNICatalogLiveAudit probes all 49 built-in SNI slots over live TCP 443
// for TLS 1.3 + X25519MLKEM768 support and runs bidirectional cross-SNI
// certificate verification across every pair of active hosts sharing a cohort.
func TestSNICatalogLiveAudit(t *testing.T) {
	db := DefaultSNIDatabase()
	results := make([]liveProbeResult, len(db))

	dialer := &net.Dialer{Timeout: 6 * time.Second}
	for i, p := range db {
		cfg := &tls.Config{
			ServerName:       p.Host,
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h2", "http/1.1"},
		}
		conn, err := tls.DialWithDialer(dialer, "tcp", p.FallbackAddr, cfg)
		res := liveProbeResult{
			slot:     p.SlotID,
			host:     p.Host,
			class:    p.Class,
			provider: p.Provider,
			cohort:   p.Cohort,
			hasQUIC:  p.SupportsQUIC(),
			err:      err,
		}
		if err == nil {
			state := conn.ConnectionState()
			res.tlsVersion = state.Version
			res.curveID = state.CurveID
			_ = conn.Close()
		}
		results[i] = res
		t.Logf("slot=%02d host=%-36s cohort=%-16s quic=%-5t tls=%#04x curve=%v err=%v",
			res.slot, res.host, res.cohort, res.hasQUIC, res.tlsVersion, res.curveID, res.err)
	}

	// Verify active v2 catalog invariants against live port 443 responses.
	for i, res := range results {
		p := db[i]
		if !p.ActiveInVersion(SNIDBVersion) {
			continue
		}
		if res.err != nil {
			t.Errorf("active slot %02d (%s) failed live TLS dial: %v", p.SlotID, p.Host, res.err)
			continue
		}
		if res.tlsVersion != tls.VersionTLS13 {
			t.Errorf("active slot %02d (%s) negotiated TLS %#04x, want TLS 1.3", p.SlotID, p.Host, res.tlsVersion)
		}
		gotPQ := res.curveID == tls.X25519MLKEM768
		if gotPQ != p.SupportsServerPQ() {
			t.Errorf("active slot %02d (%s) live PQ=%t (curve=%v), catalog FlagServerPQ=%t",
				p.SlotID, p.Host, gotPQ, res.curveID, p.SupportsServerPQ())
		}
	}

	// Bidirectional cross-SNI certificate verification for every pair (A, B)
	// sharing the same active Cohort in SNIDBVersion.
	cohorts := make(map[string][]SNIProfile)
	for _, p := range db {
		if !p.ActiveInVersion(SNIDBVersion) {
			continue
		}
		cohorts[p.Cohort] = append(cohorts[p.Cohort], p)
	}

	keys := make([]string, 0, len(cohorts))
	for k := range cohorts {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	crossProbe := func(fallbackAddr, sniHost string) (tls.CurveID, error) {
		cfg := &tls.Config{
			ServerName:       sniHost,
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h2", "http/1.1"},
		}
		conn, err := tls.DialWithDialer(dialer, "tcp", fallbackAddr, cfg)
		if err != nil {
			return 0, err
		}
		curve := conn.ConnectionState().CurveID
		_ = conn.Close()
		return curve, nil
	}

	t.Log("=== Active Cohort Cross-SNI Bidirectional Certificate Verification ===")
	for _, cohort := range keys {
		members := cohorts[cohort]
		if len(members) < 2 {
			continue
		}
		for i := 0; i < len(members); i++ {
			for j := i + 1; j < len(members); j++ {
				a, b := members[i], members[j]
				cAB, errAB := crossProbe(a.FallbackAddr, b.Host)
				cBA, errBA := crossProbe(b.FallbackAddr, a.Host)
				if errAB != nil || errBA != nil {
					t.Errorf("cohort %q cross-SNI FAILED (%02d:%s <-> %02d:%s): A->B=%v | B->A=%v",
						cohort, a.SlotID, a.Host, b.SlotID, b.Host, errAB, errBA)
					continue
				}
				t.Logf("cohort=%-16s (%02d:%s <-> %02d:%s) curve=(%v,%v) => PASS",
					cohort, a.SlotID, a.Host, b.SlotID, b.Host, cAB, cBA)
			}
		}
	}
}
