package reseed

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/chaos"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/sim"
	"github.com/ironpark/homun/stateful"
	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/foundation"
)

type miningSU3Fixture struct {
	container []byte
	zipBytes  []byte
	signers   map[string]SU3Signer
	validAt   time.Time
	notBefore time.Time
	notAfter  time.Time
	signerID  string
}

var loadMiningSU3Fixture = sync.OnceValue(func() miningSU3Fixture {
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors", "su3_vectors.json"))
	if err != nil {
		panic(err)
	}
	var golden su3GoldenFile
	if err := json.Unmarshal(raw, &golden); err != nil {
		panic(err)
	}
	container, err := hex.DecodeString(golden.SU3ContainerHex)
	if err != nil {
		panic(err)
	}
	zipBytes, err := hex.DecodeString(golden.ZipPayloadHex)
	if err != nil {
		panic(err)
	}
	validAt := time.Unix(golden.ValidAtUnix, 0).UTC()
	signers, err := MergeSU3Signers(nil, [][]byte{[]byte(golden.CertificatePEM)}, validAt)
	if err != nil {
		panic(err)
	}
	return miningSU3Fixture{
		container: container,
		zipBytes:  zipBytes,
		signers:   signers,
		validAt:   validAt,
		notBefore: time.Unix(golden.NotBeforeUnix, 0).UTC(),
		notAfter:  time.Unix(golden.NotAfterUnix, 0).UTC(),
		signerID:  golden.SignerID,
	}
})

func buildMiningRouterInfo(host string, port string, style string, options ...foundation.MappingEntry) (foundation.NetworkDatabaseRouterInfo, error) {
	local, err := foundation.GenerateLocalAddress()
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, err
	}
	var addrEntries []foundation.MappingEntry
	if host != "" || style == "NTCP2_EMPTY" {
		addrEntries = append(addrEntries, foundation.MappingEntry{Key: []byte("host"), Value: []byte(host)})
	}
	if port != "" || style == "NTCP2_EMPTY" {
		addrEntries = append(addrEntries, foundation.MappingEntry{Key: []byte("port"), Value: []byte(port)})
	}
	transportStyle := style
	if style == "NTCP2_EMPTY" {
		transportStyle = "NTCP2"
	}
	var addrs []controlplanenetdb.LocalRouterAddress
	if transportStyle != "" {
		addrs = append(addrs, controlplanenetdb.LocalRouterAddress{
			TransportStyle: []byte(transportStyle),
			Options:        addrEntries,
		})
	}
	opts := append([]foundation.MappingEntry{{Key: []byte("netId"), Value: []byte("2")}}, options...)
	owner, err := controlplanenetdb.NewLocalRouterInfo(controlplanenetdb.LocalRouterInfoConfig{
		Local: local,
		Contacts: controlplanenetdb.RouterInfoContacts{
			Addresses: addrs,
			Options:   opts,
		},
	})
	if err != nil {
		return foundation.NetworkDatabaseRouterInfo{}, err
	}
	return owner.Publish(1000)
}

func TestMiningIngressSubnetsUnmapsIPv4MappedIPv6(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		a := t.Draw("octet_a", gen.Uint8())
		b := t.Draw("octet_b", gen.Uint8())
		c := t.Draw("octet_c", gen.Uint8())
		d := t.Draw("octet_d", gen.Uint8())
		v4 := fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
		mapped := "::ffff:" + v4

		infoV4, err := buildMiningRouterInfo(v4, "12345", "NTCP2")
		if err != nil {
			t.Fatalf("build v4 RouterInfo: %v", err)
		}
		infoMapped, err := buildMiningRouterInfo(mapped, "12345", "NTCP2")
		if err != nil {
			t.Fatalf("build mapped RouterInfo: %v", err)
		}
		subV4 := ingressSubnetsOf(infoV4)
		subMapped := ingressSubnetsOf(infoMapped)
		if !slices.Equal(subV4, subMapped) {
			t.FailureID("reseed:ingress_subnet_unmap")
			t.Fatalf("ingressSubnetsOf(%q)=%v != ingressSubnetsOf(%q)=%v (IPv4-mapped IPv6 bypasses /16 subnet quota and aliases unrelated IPv4s into 0:0:0::/48)",
				v4, subV4, mapped, subMapped)
		}
	}, homun.WithChecks(50))
}

func TestMiningReadAllBoundedMaxInt64Overflow(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		maxBytes := t.Draw("max_bytes", gen.OneOf[int64](math.MaxInt64, math.MaxInt64-1))
		contentLen := t.Draw("content_len", gen.OneOf[int64](-1, 0, 16, math.MaxInt64))
		t.CoverOneOf("max_bytes", 20, maxBytes, math.MaxInt64, math.MaxInt64-1)

		var panicked any
		func() {
			defer func() { panicked = recover() }()
			_, _ = readAllBounded(bytes.NewReader([]byte("abc")), contentLen, maxBytes)
		}()
		if panicked != nil {
			t.FailureID("reseed:read_all_bounded_overflow")
			t.Fatalf("readAllBounded(contentLen=%d, maxBytes=%d) panicked: %v", contentLen, maxBytes, panicked)
		}
	}, homun.WithChecks(30), homun.WithStrictCoverage())
}

func TestMiningSourceShareOverflow(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		bucketLimit := t.Draw("bucket_limit", gen.IntRange(math.MaxInt-4, math.MaxInt))
		numSources := t.Draw("num_sources", gen.IntRange(2, 6))
		slots := make(map[foundation.Hash]*dedupSlot, numSources)
		for i := range numSources {
			var h foundation.Hash
			h[0] = byte(i)
			slots[h] = &dedupSlot{candidates: []reseedCandidate{{source: i}}}
		}
		got := sourceShare(slots, bucketLimit)
		if got <= 0 || got > bucketLimit {
			t.FailureID("reseed:source_share_overflow")
			t.Fatalf("sourceShare(bucketLimit=%d, sources=%d) = %d (overflow disables per-source quota)", bucketLimit, numSources, got)
		}
	}, homun.WithChecks(50))
}

func TestMiningHasV2TransportRejectsEmptyHostOrPort(t *testing.T) {
	homun.Exhaust(t, func(t *homun.T) {
		host := t.Draw("host", gen.OneOf("", "198.51.100.1"))
		port := t.Draw("port", gen.OneOf("", "12345"))
		t.Assume(host == "" || port == "")

		local, err := foundation.GenerateLocalAddress()
		if err != nil {
			t.Fatalf("GenerateLocalAddress: %v", err)
		}
		owner, err := controlplanenetdb.NewLocalRouterInfo(controlplanenetdb.LocalRouterInfoConfig{
			Local: local,
			Contacts: controlplanenetdb.RouterInfoContacts{
				Addresses: []controlplanenetdb.LocalRouterAddress{{
					TransportStyle: []byte("NTCP2"),
					Options: []foundation.MappingEntry{
						{Key: []byte("host"), Value: []byte(host)},
						{Key: []byte("port"), Value: []byte(port)},
					},
				}},
				Options: []foundation.MappingEntry{{Key: []byte("netId"), Value: []byte("2")}},
			},
		})
		if err != nil {
			t.Fatalf("NewLocalRouterInfo: %v", err)
		}
		info, err := owner.Publish(1000)
		if err != nil {
			t.Fatalf("Publish: %v", err)
		}
		if hasV2Transport(info) {
			t.FailureID("reseed:has_v2_empty_host_or_port")
			t.Fatalf("hasV2Transport accepted NTCP2 address with empty host=%q port=%q", host, port)
		}
	})
}

func TestMiningSU3FramingAndTamperFuzz(t *testing.T) {
	fix := loadMiningSU3Fixture()
	homun.Check(t, func(t *homun.T) {
		var kind string
		var err error
		t.Choose("mutation",
			homun.Case("valid", func(t *homun.T) {
				kind = "valid"
				got, e := VerifySU3At(fix.container, fix.signers, int64(len(fix.zipBytes)), fix.validAt)
				err = e
				if err != nil || !bytes.Equal(got, fix.zipBytes) {
					t.Fatalf("valid golden SU3 rejected: %v", err)
				}
			}),
			homun.Case("header_bitflip", func(t *homun.T) {
				kind = "header_bitflip"
				idx := t.Draw("hdr_idx", gen.IntRange(0, su3HeaderLen-1))
				buf := bytes.Clone(fix.container)
				buf[idx] ^= t.Draw("mask", gen.NonZeroByte())
				_, err = VerifySU3At(buf, fix.signers, int64(len(fix.zipBytes)), fix.validAt)
				if !errors.Is(err, ErrSU3Malformed) {
					t.Fatalf("header flip at %d got err=%v want ErrSU3Malformed", idx, err)
				}
			}),
			homun.Case("trailing_garbage", func(t *homun.T) {
				kind = "trailing_garbage"
				extra := t.Draw("extra", gen.Bytes(1, 32))
				buf := append(bytes.Clone(fix.container), extra...)
				_, err = VerifySU3At(buf, fix.signers, int64(len(fix.zipBytes)), fix.validAt)
				if !errors.Is(err, ErrSU3Malformed) {
					t.Fatalf("trailing garbage (%d bytes) got err=%v want ErrSU3Malformed", len(extra), err)
				}
			}),
			homun.Case("max_content_exceeded", func(t *homun.T) {
				kind = "max_content_exceeded"
				limit := t.Draw("limit", gen.IntRange(-1, len(fix.zipBytes)-1))
				_, err = VerifySU3At(fix.container, fix.signers, int64(limit), fix.validAt)
				if !errors.Is(err, ErrSU3Malformed) {
					t.Fatalf("maxContent=%d got err=%v want ErrSU3Malformed", limit, err)
				}
			}),
			homun.Case("payload_or_sig_tamper", func(t *homun.T) {
				kind = "payload_or_sig_tamper"
				contentStart := su3HeaderLen + int(fix.container[13]) + int(fix.container[15])
				idx := t.Draw("idx", gen.IntRange(contentStart, len(fix.container)-1))
				buf := bytes.Clone(fix.container)
				buf[idx] ^= t.Draw("mask", gen.NonZeroByte())
				_, err = VerifySU3At(buf, fix.signers, int64(len(fix.zipBytes)), fix.validAt)
				if !errors.Is(err, ErrSU3Signature) {
					t.Fatalf("payload/sig flip at %d got err=%v want ErrSU3Signature", idx, err)
				}
			}),
			homun.Case("signer_window", func(t *homun.T) {
				kind = "signer_window"
				before := t.Draw("before", gen.Bool())
				delta := time.Duration(t.Draw("secs", gen.IntRange(1, 86400))) * time.Second
				at := fix.notAfter.Add(delta)
				if before {
					at = fix.notBefore.Add(-delta)
				}
				_, err = VerifySU3At(fix.container, fix.signers, int64(len(fix.zipBytes)), at)
				if !errors.Is(err, ErrSU3Signer) {
					t.Fatalf("inactive time %s got err=%v want ErrSU3Signer", at, err)
				}
			}),
		)
		t.CoverOneOf("mutation", 10, kind,
			"valid", "header_bitflip", "trailing_garbage",
			"max_content_exceeded", "payload_or_sig_tamper", "signer_window",
		)
	}, homun.WithChecks(300), homun.WithSwarm(), homun.WithStrictCoverage())
}

type su3ExtractInput struct {
	data       []byte
	maxContent int64
}

func (in su3ExtractInput) Clone() su3ExtractInput {
	return su3ExtractInput{data: slices.Clone(in.data), maxContent: in.maxContent}
}

type su3ExtractOutput struct {
	payload     []byte
	signerID    string
	signed      []byte
	signature   []byte
	signingType foundation.SigningKeyType
}

func refExtractSU3Payload(container []byte, maxContent int64) (su3ExtractOutput, error) {
	if maxContent < 0 || len(container) < 40 {
		return su3ExtractOutput{}, ErrSU3Malformed
	}
	if string(container[:6]) != "I2Psu3" || container[6] != 0 || container[7] != 0 {
		return su3ExtractOutput{}, ErrSU3Malformed
	}
	sigType := foundation.SigningKeyType(binary.BigEndian.Uint16(container[8:10]))
	sigLen := int(binary.BigEndian.Uint16(container[10:12]))
	verLen := int(container[13])
	signerLen := int(container[15])
	contentLen := binary.BigEndian.Uint64(container[16:24])
	if sigType != foundation.SigningRSASHA512_4096 || sigLen != 512 {
		return su3ExtractOutput{}, ErrSU3Malformed
	}
	if verLen < 16 || signerLen == 0 || contentLen == 0 || contentLen > uint64(maxContent) {
		return su3ExtractOutput{}, ErrSU3Malformed
	}
	reservedZero := container[12] == 0 && container[14] == 0 && container[24] == 0 && container[26] == 0
	typesValid := container[25] == 0 && container[27] == 3
	if !reservedZero || !typesValid {
		return su3ExtractOutput{}, ErrSU3Malformed
	}
	for _, b := range container[28:40] {
		if b != 0 {
			return su3ExtractOutput{}, ErrSU3Malformed
		}
	}
	start := 40 + verLen + signerLen
	if start > len(container) || contentLen > uint64(len(container)-start) {
		return su3ExtractOutput{}, ErrSU3Malformed
	}
	end := start + int(contentLen)
	if len(container)-end != sigLen {
		return su3ExtractOutput{}, ErrSU3Malformed
	}
	return su3ExtractOutput{
		payload:     container[start:end],
		signerID:    string(container[40+verLen : start]),
		signed:      container[:end],
		signature:   container[end:],
		signingType: sigType,
	}, nil
}

func TestMiningSU3ExtractDifferential(t *testing.T) {
	fix := loadMiningSU3Fixture()
	inputGen := homun.Custom(func(s *homun.Source) su3ExtractInput {
		useBase := s.Draw(gen.Bool())
		var data []byte
		if useBase {
			data = s.Draw(gen.TamperBytes(fix.container))
		} else {
			data = s.Draw(gen.Bytes(0, 128))
		}
		maxC := s.Draw(gen.OneOf[int64](-1, 0, int64(len(fix.zipBytes)), 1<<20))
		return su3ExtractInput{data: data, maxContent: maxC}
	})
	homun.CheckDiff(t, homun.DiffSpec[su3ExtractInput, su3ExtractOutput]{
		Gen: inputGen,
		Reference: func(in su3ExtractInput) (su3ExtractOutput, error) {
			return refExtractSU3Payload(in.data, in.maxContent)
		},
		Candidate: func(in su3ExtractInput) (su3ExtractOutput, error) {
			p, id, signed, sig, st, err := ExtractSU3Payload(in.data, in.maxContent)
			return su3ExtractOutput{payload: p, signerID: id, signed: signed, signature: sig, signingType: st}, err
		},
		Equal: func(a, b su3ExtractOutput) bool {
			return bytes.Equal(a.payload, b.payload) &&
				a.signerID == b.signerID &&
				bytes.Equal(a.signed, b.signed) &&
				bytes.Equal(a.signature, b.signature) &&
				a.signingType == b.signingType
		},
	}, homun.WithChecks(300))
}

type fpsInput struct {
	cands []bucketCandidate
	picks int
}

func (in fpsInput) Clone() fpsInput {
	return fpsInput{cands: slices.Clone(in.cands), picks: in.picks}
}

func TestMiningFPSOrderBucketSoADiff(t *testing.T) {
	inputGen := homun.Custom(func(s *homun.Source) fpsInput {
		n := s.Draw(gen.IntRange(1, 20))
		picks := s.Draw(gen.IntRange(1, n+2))
		sharePrefix := s.Draw(gen.Bool())
		sharedH0 := s.Draw(gen.BytesN(8))
		seen := make(map[foundation.Hash]struct{}, n)
		cands := make([]bucketCandidate, 0, n)
		for i := range n {
			var h foundation.Hash
			if sharePrefix {
				copy(h[0:8], sharedH0)
				h[8] = s.Draw(gen.Byte())
				h[9] = byte(i)
			} else {
				h[0] = 0x80 | (s.Draw(gen.Byte()) & 0x7f)
				h[1] = s.Draw(gen.Byte())
				h[31] = byte(i)
			}
			if _, dup := seen[h]; dup {
				continue
			}
			seen[h] = struct{}{}
			cands = append(cands, bucketCandidate{
				candidate: reseedCandidate{
					source: i,
					info:   foundation.NetworkDatabaseRouterInfo{Published: s.Draw(gen.UintRange[uint64](0, 5))},
				},
				hash:      h,
				floodfill: s.Draw(gen.Bool()),
				v2:        s.Draw(gen.Bool()),
			})
		}
		return fpsInput{cands: cands, picks: picks}
	})

	homun.CheckDiff(t, homun.DiffSpec[fpsInput, []foundation.Hash]{
		Gen: inputGen,
		Reference: func(in fpsInput) ([]foundation.Hash, error) {
			out := fpsOrderBucket(slices.Clone(in.cands), in.picks, nil)
			k := min(in.picks, len(in.cands))
			res := make([]foundation.Hash, k)
			for i := range k {
				res[i] = in.cands[out[i].source].hash
			}
			return res, nil
		},
		Candidate: func(in fpsInput) ([]foundation.Hash, error) {
			n := len(in.cands)
			hashes := make([]foundation.Hash, n)
			h0 := make([]uint64, n)
			flags := make([]uint8, n)
			published := make([]uint64, n)
			for i, c := range in.cands {
				hashes[i] = c.hash
				h0[i] = binary.BigEndian.Uint64(c.hash[0:8])
				if c.floodfill {
					flags[i] |= 2
				}
				if c.v2 {
					flags[i] |= 1
				}
				published[i] = c.candidate.info.Published
			}
			fpsOrderBucketSoA(hashes, h0, flags, published, in.picks, make([]uint8, n))
			k := min(in.picks, n)
			return hashes[:k], nil
		},
		Equal: slices.Equal[[]foundation.Hash],
	}, homun.WithChecks(300))
}

func TestMiningIngressGuardQuotaInvariants(t *testing.T) {
	type guardModel struct {
		subnetQuota int
		bucketLimit int
		sourceQuota int
		bucketUse   [4]int
		subnetUse   map[ingressKey]int
		sourceUse   map[sourceKey]int
	}
	type claimArgs struct {
		bucket  int
		source  int
		subnets []ingressSubnet
	}

	genArgs := homun.Custom(func(s *homun.Source) claimArgs {
		bucket := s.Draw(gen.IntRange(0, 3))
		source := s.Draw(gen.IntRange(0, 2))
		count := s.Draw(gen.IntRange(1, 3))
		subs := make([]ingressSubnet, 0, count)
		seen := make(map[ingressSubnet]struct{}, count)
		for range count {
			var sub ingressSubnet
			switch s.Draw(gen.IntRange(0, 2)) {
			case 0:
				sub = ingressSubnet{1, 10, byte(s.Draw(gen.IntRange(0, 2)))}
			case 1:
				sub = ingressSubnet{2, 0x20, 0x01, 0x0d, 0xb8, 0, byte(s.Draw(gen.IntRange(0, 1)))}
			default:
				sub = hostlessIngressSubnet
			}
			if _, dup := seen[sub]; !dup {
				seen[sub] = struct{}{}
				subs = append(subs, sub)
			}
		}
		return claimArgs{bucket: bucket, source: source, subnets: subs}
	})

	stateful.Run(t, stateful.Config[*ingressGuard, guardModel]{
		MaxSteps: 40,
		NewSUT:   func() *ingressGuard { return newIngressGuard(2, 5, 3) },
		NewModel: func() guardModel {
			return guardModel{
				subnetQuota: 2,
				bucketLimit: 5,
				sourceQuota: 3,
				subnetUse:   make(map[ingressKey]int),
				sourceUse:   make(map[sourceKey]int),
			}
		},
		CheckInvariant: func(g *ingressGuard, m guardModel) error {
			for b := range 4 {
				if g.bucketUse[b] != m.bucketUse[b] || g.bucketUse[b] > m.bucketLimit {
					return fmt.Errorf("bucket %d use sut=%d model=%d limit=%d", b, g.bucketUse[b], m.bucketUse[b], m.bucketLimit)
				}
			}
			for k, v := range g.subnetUse {
				if v > m.subnetQuota || m.subnetUse[k] != v {
					return fmt.Errorf("subnet %v use sut=%d model=%d quota=%d", k, v, m.subnetUse[k], m.subnetQuota)
				}
			}
			for k, v := range g.sourceUse {
				if v > m.sourceQuota || m.sourceUse[k] != v {
					return fmt.Errorf("source %v use sut=%d model=%d quota=%d", k, v, m.sourceUse[k], m.sourceQuota)
				}
			}
			return nil
		},
		Actions: []stateful.ActionSpec[*ingressGuard, guardModel]{
			stateful.StaticRule("claim", 1, genArgs,
				func(g *ingressGuard, a claimArgs) bool { return g.claim(a.bucket, a.source, a.subnets) },
				func(m *guardModel, a claimArgs, got bool) error {
					want := m.bucketUse[a.bucket] < m.bucketLimit &&
						m.sourceUse[sourceKey{bucket: uint16(a.bucket), source: a.source}] < m.sourceQuota
					if want {
						for _, s := range a.subnets {
							if m.subnetUse[ingressKey{bucket: uint16(a.bucket), subnet: s}] >= m.subnetQuota {
								want = false
								break
							}
						}
					}
					if got != want {
						return fmt.Errorf("claim(%v) = %t, want %t", a, got, want)
					}
					if want {
						m.bucketUse[a.bucket]++
						m.sourceUse[sourceKey{bucket: uint16(a.bucket), source: a.source}]++
						for _, s := range a.subnets {
							m.subnetUse[ingressKey{bucket: uint16(a.bucket), subnet: s}]++
						}
					}
					return nil
				},
			),
		},
	}, homun.WithChecks(120))
}

func makeCustomZIP(entries []struct {
	name    string
	payload []byte
}, spoofSmall bool, trailing []byte) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		f, err := w.Create(e.name)
		if err != nil {
			panic(err)
		}
		_, _ = f.Write(e.payload)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	out := buf.Bytes()
	if spoofSmall && len(entries) > 0 {
		// Patch UncompressedSize in both local file header and central directory to 10.
		if idx := bytes.Index(out, []byte{0x50, 0x4b, 0x03, 0x04}); idx >= 0 && idx+26 <= len(out) {
			binary.LittleEndian.PutUint32(out[idx+22:idx+26], 10)
		}
		if idx := bytes.Index(out, []byte{0x50, 0x4b, 0x01, 0x02}); idx >= 0 && idx+28 <= len(out) {
			binary.LittleEndian.PutUint32(out[idx+24:idx+28], 10)
		}
	}
	if len(trailing) > 0 {
		out = append(out, trailing...)
	}
	return out
}

func TestMiningReseedZIPExtractionBounds(t *testing.T) {
	validInfo, err := buildMiningRouterInfo("198.51.100.1", "12345", "NTCP2")
	if err != nil {
		t.Fatal(err)
	}
	validRaw := validInfo.Bytes()

	homun.Check(t, func(t *homun.T) {
		var kind string
		var archive []byte
		maxInfos := DefaultMaxRouterInfos
		maxTotal := int64(DefaultMaxTotalRouterBytes)
		var wantErr error
		var wantCount int

		t.Choose("zip_case",
			homun.Case("traversal_entry_name", func(t *homun.T) {
				kind = "traversal_entry_name"
				archive = makeCustomZIP([]struct {
					name    string
					payload []byte
				}{{"../../tmp/routerInfo-safe.dat", validRaw}}, false, nil)
				wantCount = 1
			}),
			homun.Case("spoofed_small_header", func(t *homun.T) {
				kind = "spoofed_small_header"
				archive = makeCustomZIP([]struct {
					name    string
					payload []byte
				}{{"routerInfo-bomb.dat", bytes.Repeat([]byte{'A'}, 2048)}}, true, nil)
				wantErr = ErrNoRouterInfos
			}),
			homun.Case("zero_size_entry", func(t *homun.T) {
				kind = "zero_size_entry"
				archive = makeCustomZIP([]struct {
					name    string
					payload []byte
				}{{"routerInfo-empty.dat", nil}}, false, nil)
				wantErr = ErrNoRouterInfos
			}),
			homun.Case("too_many_entries", func(t *homun.T) {
				kind = "too_many_entries"
				maxInfos = 1
				archive = makeCustomZIP([]struct {
					name    string
					payload []byte
				}{
					{"routerInfo-1.dat", validRaw},
					{"routerInfo-2.dat", validRaw},
				}, false, nil)
				wantErr = ErrTooManyEntries
			}),
			homun.Case("total_bytes_exceeded", func(t *homun.T) {
				kind = "total_bytes_exceeded"
				maxTotal = int64(len(validRaw) - 1)
				archive = makeCustomZIP([]struct {
					name    string
					payload []byte
				}{{"routerInfo-1.dat", validRaw}}, false, nil)
				wantErr = ErrArchiveTooLarge
			}),
			homun.Case("duplicate_router_info", func(t *homun.T) {
				kind = "duplicate_router_info"
				archive = makeCustomZIP([]struct {
					name    string
					payload []byte
				}{
					{"routerInfo-1.dat", validRaw},
					{"routerInfo-2.dat", validRaw},
				}, false, nil)
				wantErr = ErrDuplicateRouterInfo
			}),
		)
		t.CoverOneOf("zip_case", 10, kind,
			"traversal_entry_name", "spoofed_small_header", "zero_size_entry",
			"too_many_entries", "total_bytes_exceeded", "duplicate_router_info",
		)

		homun.SyncTest(t, func(t *homun.T) {
			pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(archive)
			}))
			defer pipe.Close()

			db := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
			c := Client{
				NetworkID:           2,
				HTTPClient:          pipe.Client(),
				allowUnsignedZIP:    true,
				MaxRouterInfos:      maxInfos,
				MaxTotalRouterBytes: maxTotal,
			}
			got, fetchErr := c.FetchInto(t.Context(), "https://reseed.example/i2pseeds.su3?netid=2", db, 1000)
			if wantErr != nil {
				if !errors.Is(fetchErr, wantErr) || db.Routers().Len() != 0 {
					t.Fatalf("%s: got (%d, %v, db=%d), want err=%v", kind, got, fetchErr, db.Routers().Len(), wantErr)
				}
			} else if fetchErr != nil || got != wantCount {
				t.Fatalf("%s: got (%d, %v), want (%d, nil)", kind, got, fetchErr, wantCount)
			}
		})
	}, homun.WithChecks(120), homun.WithStrictCoverage())
}

func TestMiningReseedHTTPChaosAndMergeWait(t *testing.T) {
	infoA, err := buildMiningRouterInfo("10.1.0.1", "12345", "NTCP2")
	if err != nil {
		t.Fatal(err)
	}
	infoB, err := buildMiningRouterInfo("10.2.0.1", "12345", "NTCP2")
	if err != nil {
		t.Fatal(err)
	}
	zipA := makeCustomZIP([]struct {
		name    string
		payload []byte
	}{{"routerInfo-a.dat", infoA.Bytes()}}, false, nil)
	zipB := makeCustomZIP([]struct {
		name    string
		payload []byte
	}{{"routerInfo-b.dat", infoB.Bytes()}}, false, nil)

	t.Run("FetchIntoChaos", func(t *testing.T) {
		faultCfg := chaos.DefaultHTTPFaultConfig()
		homun.Check(t, func(t *homun.T) {
			fault := t.Draw("fault", chaos.GenHTTPFault(faultCfg))
			t.CoverOneOf("fault_kind", 5, fault.Kind,
				chaos.HTTPFaultNone,
				chaos.HTTPFaultStatus,
				chaos.HTTPFaultConnReset,
				chaos.HTTPFaultTimeout,
				chaos.HTTPFaultTruncatedBody,
				chaos.HTTPFaultAmbiguousCommit,
			)
			homun.SyncTest(t, func(t *homun.T) {
				pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = w.Write(zipA)
				}))
				defer pipe.Close()

				ctrl := chaos.NewHTTPController(fault)
				c := Client{
					NetworkID:        2,
					HTTPClient:       &http.Client{Transport: ctrl.Wrap(pipe), Timeout: time.Second},
					allowUnsignedZIP: true,
				}
				db := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
				admitted, fetchErr := c.FetchInto(t.Context(), "https://reseed.example/i2pseeds.su3?netid=2", db, 1000)
				if fault.Kind == chaos.HTTPFaultNone {
					if fetchErr != nil || admitted != 1 {
						t.Fatalf("no fault failed: admitted=%d err=%v", admitted, fetchErr)
					}
				} else {
					if fetchErr == nil || admitted != 0 || db.Routers().Len() != 0 {
						t.Fatalf("fault %v did not fail cleanly: admitted=%d db=%d err=%v", fault, admitted, db.Routers().Len(), fetchErr)
					}
				}
				pipe.Wait()
			})
		}, homun.WithChecks(200), homun.WithStrictCoverage())
	})

	t.Run("FetchAnyMergeWaitAndRedirects", func(t *testing.T) {
		homun.Check(t, func(t *homun.T) {
			mergeMode := t.Draw("merge_mode", gen.OneOf(-1, 0, 1))
			slowB := t.Draw("slow_b", gen.Bool())
			redirectB := t.Draw("redirect_b", gen.Bool())
			t.CoverOneOf("merge_mode", 15, mergeMode, -1, 0, 1)
			t.CoverBool("slow_b", 25, 25, slowB)
			t.CoverBool("redirect_b", 25, 25, redirectB)

			homun.SyncTest(t, func(t *homun.T) {
				pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Hostname() {
					case "hotseed.gosuda.org":
						_, _ = w.Write(zipA)
					case "b.hotseed.gosuda.org":
						if redirectB {
							http.Redirect(w, r, "https://evil.example/i2pseeds.su3?netid=2", http.StatusFound)
							return
						}
						if slowB {
							select {
							case <-time.After(10 * time.Second):
							case <-r.Context().Done():
								return
							}
						}
						_, _ = w.Write(zipB)
					default:
						w.WriteHeader(http.StatusForbidden)
					}
				}))
				defer pipe.Close()

				mergeWait := time.Duration(0)
				if mergeMode < 0 {
					mergeWait = -1
				} else if mergeMode > 0 {
					mergeWait = 200 * time.Millisecond
				}
				c := Client{
					NetworkID:         2,
					HTTPClient:        pipe.Client(),
					allowUnsignedZIP:  true,
					TargetRouterInfos: 1,
					MergeWait:         mergeWait,
				}
				db := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
				res, fetchErr := c.FetchAny(t.Context(), []string{
					"https://hotseed.gosuda.org/i2pseeds.su3?netid=2",
					"https://b.hotseed.gosuda.org/i2pseeds.su3?netid=2",
				}, db, 1000)
				if fetchErr != nil || res.Admitted < 1 {
					t.Fatalf("FetchAny(mode=%d, slow=%t, redir=%t) failed: res=%+v err=%v", mergeMode, slowB, redirectB, res, fetchErr)
				}
				if !redirectB && !slowB && mergeMode >= 0 && res.Admitted != 2 {
					t.Fatalf("expected merge of both priority sources, got admitted=%d", res.Admitted)
				}
				pipe.Wait()
			})
		}, homun.WithChecks(60), homun.WithStrictCoverage())
	})

	t.Run("FetchIntoRejectsOversizedStreamAndBadStatus", func(t *testing.T) {
		homun.Check(t, func(t *homun.T) {
			status := t.Draw("status", gen.OneOf(200, 301, 404, 429, 500, 503))
			chunked := t.Draw("chunked", gen.Bool())
			oversized := t.Draw("oversized", gen.Bool())
			t.CoverBool("chunked", 25, 25, chunked)
			t.CoverBool("oversized", 25, 25, oversized)

			homun.SyncTest(t, func(t *homun.T) {
				pipe := sim.NewPipeHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if status == 301 {
						http.Redirect(w, r, "http://reseed.example/i2pseeds.su3?netid=2", http.StatusMovedPermanently)
						return
					}
					if status != 200 {
						w.WriteHeader(status)
						_, _ = io.WriteString(w, "err")
						return
					}
					body := zipA
					if oversized {
						body = bytes.Repeat([]byte{'X'}, 2049)
					}
					if chunked {
						if f, ok := w.(http.Flusher); ok {
							w.WriteHeader(http.StatusOK)
							_, _ = w.Write(body[:len(body)/2])
							f.Flush()
							_, _ = w.Write(body[len(body)/2:])
							return
						}
					}
					_, _ = w.Write(body)
				}))
				defer pipe.Close()

				c := Client{
					NetworkID:        2,
					HTTPClient:       pipe.Client(),
					allowUnsignedZIP: true,
					MaxArchiveBytes:  2048,
				}
				db := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
				admitted, fetchErr := c.FetchInto(t.Context(), "https://reseed.example/i2pseeds.su3?netid=2", db, 1000)
				switch {
				case status == 301:
					if !errors.Is(fetchErr, ErrUnsafeRedirect) {
						t.Fatalf("status=301 downgrade got err=%v want ErrUnsafeRedirect", fetchErr)
					}
				case status != 200:
					if fetchErr == nil || !strings.Contains(fetchErr.Error(), "unexpected HTTP status") {
						t.Fatalf("status=%d got err=%v", status, fetchErr)
					}
				case oversized:
					if !errors.Is(fetchErr, ErrArchiveTooLarge) {
						t.Fatalf("oversized got err=%v want ErrArchiveTooLarge", fetchErr)
					}
				default:
					if fetchErr != nil || admitted != 1 {
						t.Fatalf("valid fetch got (%d, %v)", admitted, fetchErr)
					}
				}
				pipe.Wait()
			})
		}, homun.WithChecks(120), homun.WithStrictCoverage())
	})
}

func TestMiningReseedParallelBatchAndForgedCrossSource(t *testing.T) {
	const poolSize = 24
	infos := make([]foundation.NetworkDatabaseRouterInfo, poolSize)
	for i := range poolSize {
		info, err := buildMiningRouterInfo(fmt.Sprintf("10.%d.0.1", i), "12345", "NTCP2")
		if err != nil {
			t.Fatal(err)
		}
		infos[i] = info
	}

	homun.Check(t, func(t *homun.T) {
		count := t.Draw("count", gen.IntRange(8, poolSize))
		subnetQuota := t.Draw("subnet_quota", gen.IntRange(1, 3))
		bucketLimit := t.Draw("bucket_limit", gen.IntRange(2, 10))
		anchorLimit := t.Draw("anchor_limit", gen.IntRange(1, 8))
		injectForged := t.Draw("inject_forged", gen.Bool())
		t.CoverBool("inject_forged", 25, 25, injectForged)

		slots := make(map[foundation.Hash]*dedupSlot, count)
		for i := range count {
			src := i % 3
			addCandidate(slots, reseedCandidate{info: infos[i], source: src})
			if injectForged && i%4 == 0 {
				raw := infos[i].Bytes()
				var pub [8]byte
				binary.BigEndian.PutUint64(pub[:], infos[i].Published)
				if idx := bytes.Index(raw[384:], pub[:]); idx >= 0 {
					forgedRaw := bytes.Clone(raw)
					binary.BigEndian.PutUint64(forgedRaw[384+idx:], infos[i].Published+999)
					if forged, err := foundation.NetworkDatabaseParseRouterInfo(forgedRaw); err == nil {
						addCandidate(slots, reseedCandidate{info: forged, source: (src + 1) % 3})
					}
				}
			}
		}

		db := controlplanenetdb.NewDatabase(foundation.Hash{}, controlplanenetdb.DefaultBucketCapacity)
		c := Client{
			NetworkID:         2,
			BucketSubnetQuota: subnetQuota,
			BucketAdmitLimit:  bucketLimit,
			VerifyAnchorCount: anchorLimit,
		}
		res := c.ingestCandidates(slots, db, 1000)
		if res.Admitted != db.Routers().Len() {
			t.Fatalf("admitted=%d != db.Len=%d", res.Admitted, db.Routers().Len())
		}
		if len(res.Anchors) > anchorLimit {
			t.Fatalf("anchors=%d > limit=%d", len(res.Anchors), anchorLimit)
		}
		var bucketCounts [256]int
		for i := range count {
			if _, ok := db.Routers().Get(infos[i].Hash()); ok {
				b := leadingZerosXOR(foundation.Hash{}, infos[i].Hash())
				bucketCounts[b]++
				if bucketCounts[b] > bucketLimit {
					t.Fatalf("bucket %d exceeded admit limit %d", b, bucketLimit)
				}
			}
		}
	}, homun.WithChecks(40), homun.WithStrictCoverage())
}

func TestMiningReseedOrderByLocalBucketsOverflowAndNonPositiveShare(t *testing.T) {
	t.Parallel()
	local := foundation.Hash{}
	slots := make(map[foundation.Hash]*dedupSlot, 4)
	for i := range 4 {
		info, err := buildMiningRouterInfo(fmt.Sprintf("10.%d.0.1", i), "12345", "NTCP2")
		if err != nil {
			t.Fatal(err)
		}
		addCandidate(slots, reseedCandidate{info: info, source: i % 2})
	}
	for _, limit := range []int{math.MaxInt, math.MaxInt/4 + 1} {
		_ = orderByLocalBuckets(slots, local, limit)
	}
	for _, limit := range []int{0, -1, -100} {
		if got := sourceShare(slots, limit); got != 0 {
			t.Fatalf("sourceShare(%d) = %d, want 0", limit, got)
		}
	}
}
