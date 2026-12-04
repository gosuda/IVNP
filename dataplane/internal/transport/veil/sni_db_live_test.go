//go:build live

package veil

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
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
	quicStatus string
	quicOK     bool
	quicPQ     bool
	err        error
}

// TestSNICatalogLiveAudit probes all built-in SNI slots over live TCP 443 and
// RFC 9001 QUIC v1 UDP 443 for TLS 1.3 + X25519MLKEM768 support, and runs
// bidirectional TCP+QUIC cross-SNI verification across every active cohort.
func TestSNICatalogLiveAudit(t *testing.T) {
	db := DefaultSNIDatabase()
	results := make([]liveProbeResult, len(db))

	for i, p := range db {
		if !p.ActiveInVersion(SNIDBVersion) {
			continue
		}
		ver, curve, err := liveDialTLSWithRetry(p.FallbackAddr, p.Host, 3)
		res := liveProbeResult{
			slot:       p.SlotID,
			host:       p.Host,
			class:      p.Class,
			provider:   p.Provider,
			cohort:     p.Cohort,
			hasQUIC:    p.SupportsQUIC(),
			tlsVersion: ver,
			curveID:    curve,
			err:        err,
		}
		if err == nil && p.SupportsQUIC() {
			res.quicOK, res.quicPQ, res.quicStatus = liveProbeQUICWithRetry(p.FallbackAddr, p.Host, 3)
		}
		results[i] = res
		t.Logf("slot=%03d host=%-36s cohort=%-20s quic=%-5t tls=%#04x curve=%-15v quicStatus=%-10s err=%v",
			res.slot, res.host, res.cohort, res.hasQUIC, res.tlsVersion, res.curveID, res.quicStatus, res.err)
	}

	// Verify active catalog invariants against live port 443 TCP & UDP responses.
	for i, res := range results {
		p := db[i]
		if !p.ActiveInVersion(SNIDBVersion) {
			continue
		}
		if res.err != nil {
			t.Errorf("active slot %03d (%s) failed live TLS dial: %v", p.SlotID, p.Host, res.err)
			continue
		}
		if res.tlsVersion != tls.VersionTLS13 {
			t.Errorf("active slot %03d (%s) negotiated TLS %#04x, want TLS 1.3", p.SlotID, p.Host, res.tlsVersion)
		}
		gotPQ := res.curveID == tls.X25519MLKEM768
		if gotPQ != p.SupportsServerPQ() {
			// Confirm across 3 extra probes before failing so mixed-ECMP anycast
			// endpoints mid-rollout (e.g. dns.quad9.net) do not flap tests.
			allAgree := true
			for range 3 {
				_, c2, err2 := liveDialTLSWithRetry(p.FallbackAddr, p.Host, 2)
				if err2 != nil || (c2 == tls.X25519MLKEM768) != gotPQ {
					allAgree = false
					break
				}
			}
			if allAgree {
				t.Errorf("active slot %03d (%s) live PQ=%t (curve=%v), catalog FlagServerPQ=%t",
					p.SlotID, p.Host, gotPQ, res.curveID, p.SupportsServerPQ())
			}
		}
		if p.SupportsQUIC() {
			if !res.quicOK {
				t.Errorf("active QUIC slot %03d (%s) failed live QUIC v1 Initial: %s", p.SlotID, p.Host, res.quicStatus)
			} else if p.SupportsServerPQ() && !res.quicPQ && res.quicStatus != "RETRY" && res.quicStatus != "HS_ONLY" {
				t.Errorf("active QUIC+PQ slot %03d (%s) negotiated QUIC %s, want SH(PQ)", p.SlotID, p.Host, res.quicStatus)
			}
		}
	}

	// Bidirectional TCP + QUIC cross-SNI verification for every pair (A, B)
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

	t.Log("=== Active Cohort Cross-SNI Bidirectional TCP & QUIC Verification ===")
	for _, cohort := range keys {
		members := cohorts[cohort]
		if len(members) < 2 {
			continue
		}
		checkQUIC := members[0].SupportsQUIC()
		for i := 0; i < len(members); i++ {
			for j := i + 1; j < len(members); j++ {
				a, b := members[i], members[j]
				verAB, cAB, errAB := liveDialTLSWithRetry(a.FallbackAddr, b.Host, 3)
				verBA, cBA, errBA := liveDialTLSWithRetry(b.FallbackAddr, a.Host, 3)
				if errAB != nil || errBA != nil || verAB != tls.VersionTLS13 || verBA != tls.VersionTLS13 {
					t.Errorf("cohort %q TCP cross-SNI FAILED (%03d:%s <-> %03d:%s): A->B=(%#04x,%v) | B->A=(%#04x,%v)",
						cohort, a.SlotID, a.Host, b.SlotID, b.Host, verAB, errAB, verBA, errBA)
					continue
				}
				if checkQUIC {
					okAB, pqAB, stAB := liveProbeQUICWithRetry(a.FallbackAddr, b.Host, 3)
					okBA, pqBA, stBA := liveProbeQUICWithRetry(b.FallbackAddr, a.Host, 3)
					if !okAB || !okBA {
						t.Errorf("cohort %q QUIC cross-SNI FAILED (%03d:%s <-> %03d:%s): A->B=%s | B->A=%s",
							cohort, a.SlotID, a.Host, b.SlotID, b.Host, stAB, stBA)
						continue
					}
					if a.SupportsServerPQ() && (!pqAB && stAB != "RETRY" && stAB != "HS_ONLY" || !pqBA && stBA != "RETRY" && stBA != "HS_ONLY") {
						t.Errorf("cohort %q QUIC cross-SNI PQ mismatch (%03d:%s <-> %03d:%s): A->B=%s | B->A=%s",
							cohort, a.SlotID, a.Host, b.SlotID, b.Host, stAB, stBA)
						continue
					}
					t.Logf("cohort=%-20s (%03d:%s <-> %03d:%s) tcp=(%v,%v) quic=(%s,%s) => PASS",
						cohort, a.SlotID, a.Host, b.SlotID, b.Host, cAB, cBA, stAB, stBA)
					continue
				}
				t.Logf("cohort=%-20s (%03d:%s <-> %03d:%s) tcp=(%v,%v) => PASS",
					cohort, a.SlotID, a.Host, b.SlotID, b.Host, cAB, cBA)
			}
		}
	}
}

func liveDialTLSWithRetry(fallbackAddr, sniHost string, attempts int) (uint16, tls.CurveID, error) {
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	var lastErr error
	for attempt := range attempts {
		cfg := &tls.Config{
			ServerName:       sniHost,
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			NextProtos:       []string{"h2", "http/1.1"},
		}
		conn, err := tls.DialWithDialer(dialer, "tcp", fallbackAddr, cfg)
		if err != nil {
			lastErr = err
			if attempt+1 < attempts {
				time.Sleep(150 * time.Millisecond)
			}
			continue
		}
		state := conn.ConnectionState()
		_ = conn.Close()
		return state.Version, state.CurveID, nil
	}
	return 0, 0, lastErr
}

func liveProbeQUICWithRetry(fallbackAddr, sniHost string, attempts int) (ok, pq bool, status string) {
	targets := liveResolveQUICTargets(fallbackAddr)
	total := max(attempts, len(targets))
	sawHSOnly := false
	for attempt := range total {
		target := fallbackAddr
		if len(targets) > 0 {
			target = targets[attempt%len(targets)]
		}
		st := liveProbeQUICOnce(target, sniHost, true)
		switch {
		case st == "SH(PQ)":
			return true, true, st
		case st == "SH(X25519)" || st == "RETRY" || strings.HasPrefix(st, "SH("):
			return true, false, st
		case st == "HS_ONLY":
			sawHSOnly = true
			status = st
		case st == "TIMEOUT" || st == "NO_SH(0B)":
			stX := liveProbeQUICOnce(target, sniHost, false)
			if stX == "SH(X25519)" || stX == "RETRY" || strings.HasPrefix(stX, "SH(") {
				return true, false, stX
			}
			if stX == "HS_ONLY" {
				sawHSOnly = true
			}
			status = st
		default:
			status = st
			if st != "DIAL_ERR" {
				return false, false, status
			}
		}
		if attempt+1 < total {
			time.Sleep(150 * time.Millisecond)
		}
	}
	if sawHSOnly {
		return true, false, "HS_ONLY"
	}
	return false, false, status
}

func liveResolveQUICTargets(fallbackAddr string) []string {
	host, port, err := net.SplitHostPort(fallbackAddr)
	if err != nil {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{fallbackAddr}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(ips), 4))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, net.JoinHostPort(v4.String(), port))
			if len(out) >= 4 {
				break
			}
		}
	}
	return out
}

func liveHKDFExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length), byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func liveQUICInitialAEAD(dcid []byte, label string) (cipher.AEAD, []byte, cipher.Block, error) {
	salt, err := hex.DecodeString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
	if err != nil {
		return nil, nil, nil, err
	}
	initSec, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, nil, nil, err
	}
	dirSec, err := liveHKDFExpandLabel(initSec, label, 32)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := liveHKDFExpandLabel(dirSec, "quic key", 16)
	if err != nil {
		return nil, nil, nil, err
	}
	iv, err := liveHKDFExpandLabel(dirSec, "quic iv", 12)
	if err != nil {
		return nil, nil, nil, err
	}
	hpKey, err := liveHKDFExpandLabel(dirSec, "quic hp", 16)
	if err != nil {
		return nil, nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, err
	}
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, nil, nil, err
	}
	return gcm, iv, hpBlock, nil
}

func liveReadQUICVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n
}

func liveProbeQUICOnce(target, sni string, withPQ bool) string {
	conn, err := net.DialTimeout("udp4", target, 3*time.Second)
	if err != nil {
		conn, err = net.DialTimeout("udp", target, 3*time.Second)
	}
	if err != nil {
		return "DIAL_ERR"
	}
	defer func() { _ = conn.Close() }()

	var dcid, scid [8]byte
	_, _ = rand.Read(dcid[:])
	_, _ = rand.Read(scid[:])
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "BUILD_ERR"
	}
	xPub := xPriv.PublicKey().Bytes()

	var ksEntries bytes.Buffer
	if withPQ {
		dk, mlErr := mlkem.GenerateKey768()
		if mlErr != nil {
			return "BUILD_ERR"
		}
		hybridPub := append(dk.EncapsulationKey().Bytes(), xPub...)
		_ = binary.Write(&ksEntries, binary.BigEndian, uint16(GroupX25519MLKEM768))
		_ = binary.Write(&ksEntries, binary.BigEndian, uint16(len(hybridPub)))
		ksEntries.Write(hybridPub)
	}
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(GroupX25519))
	_ = binary.Write(&ksEntries, binary.BigEndian, uint16(len(xPub)))
	ksEntries.Write(xPub)

	var exts bytes.Buffer
	var sniBody bytes.Buffer
	_ = binary.Write(&sniBody, binary.BigEndian, uint16(len(sni)+3))
	sniBody.WriteByte(0)
	_ = binary.Write(&sniBody, binary.BigEndian, uint16(len(sni)))
	sniBody.WriteString(sni)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniBody.Len()))
	exts.Write(sniBody.Bytes())
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04})
	if withPQ {
		exts.Write([]byte{0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x11, 0xec, 0x00, 0x1d})
	} else {
		exts.Write([]byte{0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d})
	}
	exts.Write([]byte{0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01})
	var ks bytes.Buffer
	_ = binary.Write(&ks, binary.BigEndian, uint16(ksEntries.Len()))
	ks.Write(ksEntries.Bytes())
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&exts, binary.BigEndian, uint16(ks.Len()))
	exts.Write(ks.Bytes())
	exts.Write([]byte{0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, 'h', '3'})
	var tp bytes.Buffer
	tp.Write([]byte{0x01, 0x02, 0x75, 0x30, 0x03, 0x02, 0x44, 0xe4, 0x04, 0x04, 0x80, 0x01, 0x00, 0x00})
	tp.Write([]byte{0x05, 0x04, 0x80, 0x01, 0x00, 0x00, 0x06, 0x04, 0x80, 0x01, 0x00, 0x00})
	tp.Write([]byte{0x07, 0x04, 0x80, 0x01, 0x00, 0x00, 0x08, 0x01, 0x04, 0x09, 0x01, 0x04, 0x0f, byte(len(scid))})
	tp.Write(scid[:])
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0039))
	_ = binary.Write(&exts, binary.BigEndian, uint16(tp.Len()))
	exts.Write(tp.Bytes())

	var chBody bytes.Buffer
	chBody.Write([]byte{0x03, 0x03})
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	chBody.Write(rnd[:])
	chBody.WriteByte(0)
	chBody.Write([]byte{0x00, 0x04, 0x13, 0x01, 0x13, 0x02, 0x01, 0x00})
	_ = binary.Write(&chBody, binary.BigEndian, uint16(exts.Len()))
	chBody.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	hl := chBody.Len()
	hs.Write([]byte{byte(hl >> 16), byte(hl >> 8), byte(hl)})
	hs.Write(chBody.Bytes())
	chBytes := hs.Bytes()

	cliGCM, cliIV, cliHP, err := liveQUICInitialAEAD(dcid[:], "client in")
	if err != nil {
		return "AEAD_ERR"
	}
	const maxChunk = 1100
	for off, pn := 0, uint16(0); off < len(chBytes); pn++ {
		end := min(off+maxChunk, len(chBytes))
		chunk := chBytes[off:end]
		var payload bytes.Buffer
		payload.WriteByte(0x06)
		if off < 64 {
			payload.WriteByte(byte(off))
		} else {
			_ = binary.Write(&payload, binary.BigEndian, uint16(0x4000|off))
		}
		if len(chunk) < 64 {
			payload.WriteByte(byte(len(chunk)))
		} else {
			_ = binary.Write(&payload, binary.BigEndian, uint16(0x4000|len(chunk)))
		}
		payload.Write(chunk)
		const targetPlainLen = 1200 - 28 - 16
		if payload.Len() < targetPlainLen {
			payload.Write(make([]byte, targetPlainLen-payload.Len()))
		}
		plaintext := payload.Bytes()
		var hdr bytes.Buffer
		hdr.WriteByte(0xc1)
		_ = binary.Write(&hdr, binary.BigEndian, uint32(0x00000001))
		hdr.WriteByte(byte(len(dcid)))
		hdr.Write(dcid[:])
		hdr.WriteByte(byte(len(scid)))
		hdr.Write(scid[:])
		hdr.WriteByte(0)
		_ = binary.Write(&hdr, binary.BigEndian, uint16(0x4000|(2+len(plaintext)+16)))
		pnOffset := hdr.Len()
		_ = binary.Write(&hdr, binary.BigEndian, pn)
		nonce := append([]byte(nil), cliIV...)
		nonce[10] ^= byte(pn >> 8)
		nonce[11] ^= byte(pn)
		ct := cliGCM.Seal(nil, nonce, plaintext, hdr.Bytes())
		pkt := append(hdr.Bytes(), ct...)
		var mask [16]byte
		cliHP.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
		pkt[0] ^= mask[0] & 0x0f
		pkt[pnOffset] ^= mask[1]
		pkt[pnOffset+1] ^= mask[2]
		if _, wErr := conn.Write(pkt); wErr != nil {
			return "WRITE_ERR"
		}
		off = end
	}

	overallDeadline := time.Now().Add(2500 * time.Millisecond)
	var dgs [][]byte
	_ = conn.SetReadDeadline(overallDeadline)
	for range 8 {
		buf := make([]byte, 2048)
		n, rErr := conn.Read(buf)
		if rErr != nil {
			break
		}
		dgs = append(dgs, append([]byte(nil), buf[:n]...))
		if len(dgs) >= 2 {
			next := time.Now().Add(500 * time.Millisecond)
			if next.After(overallDeadline) {
				next = overallDeadline
			}
			_ = conn.SetReadDeadline(next)
		}
	}
	if len(dgs) == 0 {
		return "TIMEOUT"
	}

	srvGCM, srvIV, srvHP, err := liveQUICInitialAEAD(dcid[:], "server in")
	if err != nil {
		return "AEAD_ERR"
	}
	var cryptoChunks []struct {
		off  uint64
		data []byte
	}
	sawMatchingHandshake := false
	for _, dg := range dgs {
		off := 0
		for off < len(dg) && dg[off]&0x80 != 0 {
			if off+5 > len(dg) || binary.BigEndian.Uint32(dg[off+1:off+5]) != 0x00000001 {
				break
			}
			ptype := (dg[off] >> 4) & 0x03
			if ptype == 3 {
				if off+6+len(scid) < len(dg) && int(dg[off+5]) == len(scid) && bytes.Equal(dg[off+6:off+6+len(scid)], scid[:]) {
					scidOff := off + 6 + len(scid)
					if scidOff+1+int(dg[scidOff])+16 <= len(dg) {
						return "RETRY"
					}
				}
				break
			}
			if ptype == 2 {
				if off+6+len(scid) <= len(dg) &&
					int(dg[off+5]) == len(scid) &&
					bytes.Equal(dg[off+6:off+6+len(scid)], scid[:]) {
					sawMatchingHandshake = true
				}
				break
			}
			if ptype != 0 {
				break
			}
			p := off + 5
			if p >= len(dg) {
				break
			}
			p += 1 + int(dg[p])
			if p >= len(dg) {
				break
			}
			p += 1 + int(dg[p])
			if p >= len(dg) {
				break
			}
			tl, n := liveReadQUICVarint(dg[p:])
			if n == 0 || tl > uint64(len(dg)-p-n) {
				break
			}
			p += n + int(tl)
			pl, n := liveReadQUICVarint(dg[p:])
			if n == 0 || pl > uint64(len(dg)-p-n) {
				break
			}
			p += n
			pktEnd := p + int(pl)
			if p+20 > pktEnd {
				break
			}
			pkt := append([]byte(nil), dg[off:pktEnd]...)
			relPN := p - off
			var mask [16]byte
			srvHP.Encrypt(mask[:], pkt[relPN+4:relPN+20])
			pkt[0] ^= mask[0] & 0x0f
			pnLen := int(pkt[0]&0x03) + 1
			var pn uint64
			for i := range pnLen {
				pkt[relPN+i] ^= mask[1+i]
				pn = (pn << 8) | uint64(pkt[relPN+i])
			}
			nonce := append([]byte(nil), srvIV...)
			for i := range 8 {
				nonce[11-i] ^= byte(pn >> (8 * i))
			}
			plain, openErr := srvGCM.Open(nil, nonce, pkt[relPN+pnLen:], pkt[:relPN+pnLen])
			if openErr != nil {
				return "DECRYPT_ERR"
			}
			for fo := 0; fo < len(plain); {
				ft := plain[fo]
				fo++
				switch ft {
				case 0x00, 0x01:
				case 0x02, 0x03:
					_, n1 := liveReadQUICVarint(plain[fo:])
					if n1 == 0 {
						fo = len(plain)
						break
					}
					fo += n1
					_, n2 := liveReadQUICVarint(plain[fo:])
					if n2 == 0 {
						fo = len(plain)
						break
					}
					fo += n2
					rc, n3 := liveReadQUICVarint(plain[fo:])
					if n3 == 0 {
						fo = len(plain)
						break
					}
					fo += n3
					_, n4 := liveReadQUICVarint(plain[fo:])
					if n4 == 0 {
						fo = len(plain)
						break
					}
					fo += n4
					if rc > uint64(len(plain)-fo)/2 {
						fo = len(plain)
						break
					}
					badAck := false
					for range rc {
						_, a := liveReadQUICVarint(plain[fo:])
						if a == 0 {
							badAck = true
							break
						}
						fo += a
						_, b := liveReadQUICVarint(plain[fo:])
						if b == 0 {
							badAck = true
							break
						}
						fo += b
					}
					if badAck {
						fo = len(plain)
						break
					}
					if ft == 0x03 {
						for range 3 {
							_, a := liveReadQUICVarint(plain[fo:])
							if a == 0 {
								fo = len(plain)
								break
							}
							fo += a
						}
					}
				case 0x06:
					cOff, n1 := liveReadQUICVarint(plain[fo:])
					if n1 == 0 {
						fo = len(plain)
						break
					}
					fo += n1
					cl, n2 := liveReadQUICVarint(plain[fo:])
					if n2 == 0 || cl > uint64(len(plain)-fo-n2) {
						fo = len(plain)
						break
					}
					fo += n2
					cryptoChunks = append(cryptoChunks, struct {
						off  uint64
						data []byte
					}{off: cOff, data: append([]byte(nil), plain[fo:fo+int(cl)]...)})
					fo += int(cl)
				case 0x1c, 0x1d:
					ec, _ := liveReadQUICVarint(plain[fo:])
					return fmt.Sprintf("CLOSE(0x%x)", ec)
				default:
					fo = len(plain)
				}
			}
			off = pktEnd
		}
	}
	var maxEnd uint64
	for _, c := range cryptoChunks {
		if end := c.off + uint64(len(c.data)); end > maxEnd && end <= 16384 {
			maxEnd = end
		}
	}
	if maxEnd < 42 {
		if sawMatchingHandshake && maxEnd == 0 {
			return "HS_ONLY"
		}
		return fmt.Sprintf("NO_SH(%dB)", maxEnd)
	}
	cb := make([]byte, maxEnd)
	for _, c := range cryptoChunks {
		if c.off < maxEnd {
			copy(cb[c.off:], c.data)
		}
	}
	if cb[0] != 0x02 {
		return fmt.Sprintf("NO_SH(%dB)", len(cb))
	}
	p := 4 + 2 + 32
	p += 1 + int(cb[p]) + 2 + 1
	if p+2 > len(cb) {
		return "SH_SHORT"
	}
	extEnd := min(p+2+int(binary.BigEndian.Uint16(cb[p:p+2])), len(cb))
	p += 2
	group := "unknown"
	for p+4 <= extEnd {
		et := binary.BigEndian.Uint16(cb[p : p+2])
		el := int(binary.BigEndian.Uint16(cb[p+2 : p+4]))
		p += 4
		if p+el > extEnd {
			break
		}
		if et == 0x0033 && el >= 2 {
			switch binary.BigEndian.Uint16(cb[p : p+2]) {
			case GroupX25519MLKEM768:
				group = "PQ"
			case GroupX25519:
				group = "X25519"
			}
		}
		p += el
	}
	return fmt.Sprintf("SH(%s)", group)
}
