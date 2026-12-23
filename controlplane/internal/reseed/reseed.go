// Package reseed downloads, verifies, and imports bootstrap RouterInfos from SU3/ZIP reseed archives.
package reseed

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/bounds"
	"gosuda.org/ivnp/internal/parallelism"
	"gosuda.org/ivnp/internal/pool"
)

const (
	DefaultMaxArchiveBytes     = 1 << 20
	DefaultMaxRouterInfos      = 4_000
	DefaultMaxTotalRouterBytes = 64 << 20
	DefaultTargetRouterInfos   = 150
	DefaultParallelFetches     = 3
	DefaultMaxSuccessfulReseed = 3
	// DefaultMinReseedSources is the number of successful reseed sources
	// FetchAny waits for before the candidate target alone ends the fetch,
	// when that many endpoints are configured.
	DefaultMinReseedSources   = 2
	DefaultBucketSubnetQuota  = 2
	DefaultBucketAdmitLimit   = 20
	DefaultVerifyAnchorCount  = 16
	DefaultMergeWait          = 5 * time.Second
	DefaultHappyEyeballsDelay = 250 * time.Millisecond
	maxEndpointGroupMembers   = 4
	ReseedUserAgent           = "Wget/1.11.4"
)

var (
	ErrInsecureURL         = errors.New("reseed: HTTPS endpoint required")
	ErrInvalidURL          = errors.New("reseed: endpoint must have exactly the selected netid query and no credentials or fragment")
	ErrNetwork             = errors.New("reseed: RouterInfo network does not match selected network")
	ErrUnsafeRedirect      = errors.New("reseed: unsafe redirect")
	ErrArchiveTooLarge     = errors.New("reseed: archive exceeds configured limit")
	ErrTooManyEntries      = errors.New("reseed: router info count exceeds configured limit")
	ErrNoRouterInfos       = errors.New("reseed: archive contained no admissible router infos")
	ErrUnsignedArchive     = errors.New("reseed: authenticated SU3 archive required")
	ErrDuplicateRouterInfo = errors.New("reseed: archive contains duplicate router hashes")
	errRedirectLimit       = errors.New("stopped after 10 redirects")
	errNilDatabase         = errors.New("reseed: nil database")
)

// Client fetches and processes reseed archives.
type Client struct {
	HTTPClient          *http.Client
	SU3Signers          map[string]SU3Signer
	Now                 func() time.Time
	MaxArchiveBytes     int64
	MaxRouterInfos      int
	MaxTotalRouterBytes int64
	TargetRouterInfos   int
	// BucketSubnetQuota caps admissions per local K-bucket per subnet
	// (IPv4 /16 or IPv6 /48). BucketAdmitLimit caps admissions per bucket.
	// VerifyAnchorCount bounds the floodfill anchors returned for post-reseed
	// connectivity checks.
	BucketSubnetQuota int
	BucketAdmitLimit  int
	VerifyAnchorCount int
	// MergeWait bounds how long FetchAny waits for outstanding priority-source
	// responses before ingesting the merged candidate set. Zero selects
	// DefaultMergeWait; a negative value disables merging and finishes on the
	// first successful priority response.
	MergeWait time.Duration
	// HappyEyeballsDelay staggers alternative URLs inside a "|"-grouped
	// endpoint (RFC 8305 style: IPv6 preferred, IPv4 fallback). Zero selects
	// DefaultHappyEyeballsDelay.
	HappyEyeballsDelay       time.Duration
	NetworkID                uint8
	DisableBucketSubnetQuota bool
	AllowHTTP                bool // only for controlled tests or explicit local deployments
	allowUnsignedZIP         bool
}

// ReseedResult reports the admission outcome plus floodfill anchors chosen
// closest to the local router for post-reseed connectivity verification.
type ReseedResult struct {
	Admitted int
	Anchors  []foundation.Hash
}

func (c Client) limits() (archive int64, infos int, total int64) {
	archive, infos, total = c.MaxArchiveBytes, c.MaxRouterInfos, c.MaxTotalRouterBytes
	if archive <= 0 {
		archive = DefaultMaxArchiveBytes
	}
	if infos <= 0 {
		infos = DefaultMaxRouterInfos
	}
	if total <= 0 {
		total = DefaultMaxTotalRouterBytes
	}
	return archive, infos, total
}

func (c Client) targetRouterInfos() int {
	if c.TargetRouterInfos > 0 {
		return c.TargetRouterInfos
	}
	return DefaultTargetRouterInfos
}

func (c Client) bucketSubnetQuota() int {
	if c.DisableBucketSubnetQuota || c.BucketSubnetQuota < 0 {
		return 0
	}
	if c.BucketSubnetQuota > 0 {
		return c.BucketSubnetQuota
	}
	return DefaultBucketSubnetQuota
}

func (c Client) bucketAdmitLimit() int {
	if c.BucketAdmitLimit > 0 {
		return c.BucketAdmitLimit
	}
	return DefaultBucketAdmitLimit
}

func (c Client) verifyAnchorCount() int {
	if c.VerifyAnchorCount > 0 {
		return c.VerifyAnchorCount
	}
	return DefaultVerifyAnchorCount
}

func (c Client) mergeWait() time.Duration {
	if c.MergeWait == 0 {
		return DefaultMergeWait
	}
	return c.MergeWait
}

func validateEndpoint(endpoint *url.URL, allowHTTP bool, networkID uint8) error {
	validateEndpointRejected := endpoint == nil || endpoint.Hostname() == "" || endpoint.User != nil ||
		endpoint.Fragment != "" || endpoint.RawQuery != "netid="+strconv.FormatUint(uint64(networkID), 10)
	if !validateEndpointRejected {
		validateEndpointRejected = endpoint.ForceQuery
	}
	if validateEndpointRejected {
		return ErrInvalidURL
	}
	if endpoint.Scheme == "https" {
		return nil
	}
	if endpoint.Scheme == "http" && allowHTTP {
		return nil
	}
	return ErrInsecureURL
}

func endpointOrigin(endpoint *url.URL) (scheme, host, port string) {
	scheme, host, port = ascii.Lower(endpoint.Scheme), ascii.Lower(endpoint.Hostname()), endpoint.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return
}

func sameOrigin(first, next *url.URL) bool {
	firstScheme, firstHost, firstPort := endpointOrigin(first)
	nextScheme, nextHost, nextPort := endpointOrigin(next)
	return firstScheme == nextScheme && firstHost == nextHost && firstPort == nextPort
}

func (c Client) httpClientFor(endpoint *url.URL) *http.Client {
	base := c.HTTPClient
	if base == nil {
		base = http.DefaultClient

	}

	client := *base
	previous := base.CheckRedirect
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) == 0 || !sameOrigin(endpoint, request.URL) {
			return ErrUnsafeRedirect
		}
		if err := validateEndpoint(request.URL, c.AllowHTTP, c.NetworkID); err != nil {
			return fmt.Errorf("%w: %v", ErrUnsafeRedirect, err)
		}
		if previous != nil {
			return previous(request, via)
		}
		if len(via) >= 10 {
			return errRedirectLimit
		}
		return nil
	}
	return &client
}

// FetchInto downloads a reseed archive, parses verified RouterInfos, and stores them in database.
func (c Client) FetchInto(ctx context.Context, endpoint string, database *controlplanenetdb.Database, seenAt uint64) (int, error) {
	if database == nil {
		return 0, errNilDatabase
	}
	candidates, err := c.fetchCandidatesGroup(ctx, endpoint, seenAt)
	if err != nil {
		return 0, err
	}
	slots := make(map[foundation.Hash]*dedupSlot, len(candidates))
	for _, candidate := range candidates {
		addCandidate(slots, candidate)
	}
	result := c.ingestCandidates(slots, database, seenAt)
	if result.Admitted == 0 {
		return 0, ErrNoRouterInfos
	}
	return result.Admitted, nil
}

// reseedCandidate is a parsed but signature-unverified RouterInfo collected
// from one authenticated archive. info.Bytes() points to an owned copy so the
// candidate outlives archive processing.
type reseedCandidate struct {
	info   foundation.NetworkDatabaseRouterInfo
	source int
}

// fetchCandidates downloads one reseed archive, authenticates the SU3/ZIP
// container, and returns candidates that pass the cheap pre-signature cuts:
// netId match and reseed freshness. An archive that lists one router hash more
// than once is rejected as a whole. RouterInfo signatures stay unverified until
// cross-archive deduplication selects the newest candidates per hash.
func (c Client) fetchCandidates(ctx context.Context, endpoint string, seenAt uint64) ([]reseedCandidate, error) {
	parsedURL, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	if err := validateEndpoint(parsedURL, c.AllowHTTP, c.NetworkID); err != nil {
		return nil, err
	}
	client := c.httpClientFor(parsedURL)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", ReseedUserAgent)
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("reseed: unexpected HTTP status %s", response.Status)
	}
	maxArchive, maxInfos, maxTotal := c.limits()
	if response.ContentLength > maxArchive {
		return nil, ErrArchiveTooLarge
	}
	archive, err := readAllBounded(response.Body, response.ContentLength, maxArchive)
	if err != nil {
		return nil, err
	}
	if int64(len(archive)) > maxArchive {
		return nil, ErrArchiveTooLarge
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	payload := archive
	if len(archive) >= 7 && bytes.Equal(archive[:7], []byte{'I', '2', 'P', 's', 'u', '3', 0}) {
		now := time.Now()
		if c.Now != nil {
			now = c.Now()
		}
		signers := c.SU3Signers
		if signers == nil {
			signers, err = DefaultSU3SignersAt(now)
			if err != nil {
				return nil, err
			}
		}
		payload, err = VerifySU3At(archive, signers, maxArchive, now)
		if err != nil {
			return nil, err
		}
	} else if !c.allowUnsignedZIP {
		return nil, ErrUnsignedArchive
	}
	reader, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return nil, err
	}

	files := make([]*zip.File, 0, min(len(reader.File), maxInfos))
	var total uint64
	for _, file := range reader.File {
		if file.FileInfo().IsDir() || !strings.HasPrefix(path.Base(file.Name), "routerInfo-") {
			continue
		}
		if len(files) == maxInfos {
			return nil, ErrTooManyEntries
		}
		files = append(files, file)
		if file.UncompressedSize64 == 0 || file.UncompressedSize64 > uint64(foundation.NetworkDatabaseMaxRouterInfoBytes) {
			continue
		}
		total += file.UncompressedSize64
		if total > uint64(maxTotal) {
			return nil, ErrArchiveTooLarge
		}
	}
	candidates := make([]reseedCandidate, 0, len(files))
	seen := make(map[foundation.Hash]struct{}, len(files))
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if file.UncompressedSize64 == 0 || file.UncompressedSize64 > uint64(foundation.NetworkDatabaseMaxRouterInfoBytes) {
			continue
		}
		data, lease, readErr := readRouterInfo(file)
		if readErr != nil {
			continue
		}
		owned := make([]byte, len(data))
		copy(owned, data)
		lease.Release()
		info, parseErr := foundation.NetworkDatabaseParseRouterInfo(owned)
		if parseErr != nil {
			continue
		}
		hash := info.Hash()
		if _, dup := seen[hash]; dup {
			return nil, ErrDuplicateRouterInfo
		}
		seen[hash] = struct{}{}
		if !routerInfoMatchesNetwork(info, c.NetworkID) {
			continue
		}
		if controlplanenetdb.ReseedRouterInfoFresh(info, seenAt) != nil {
			continue
		}
		candidates = append(candidates, reseedCandidate{info: info})
	}
	if len(candidates) == 0 {
		return nil, ErrNoRouterInfos
	}
	return candidates, nil
}

// dedupSlot holds the candidates for one router hash: at most one per reseed
// source, newest Published first. Admission verifies them in that order and
// keeps the first valid signature, so forged newer copies from any number of
// sources cannot shadow a valid copy delivered by another source.
type dedupSlot struct {
	candidates []reseedCandidate
}

func addCandidate(slots map[foundation.Hash]*dedupSlot, candidate reseedCandidate) {
	hash := candidate.info.Hash()
	slot, ok := slots[hash]
	if !ok {
		slots[hash] = &dedupSlot{candidates: []reseedCandidate{candidate}}
		return
	}
	for i, existing := range slot.candidates {
		if existing.source != candidate.source {
			continue
		}
		if candidate.info.Published <= existing.info.Published {
			return
		}
		slot.candidates = slices.Delete(slot.candidates, i, i+1)
		break
	}
	index := len(slot.candidates)
	for i, existing := range slot.candidates {
		if candidate.info.Published > existing.info.Published {
			index = i
			break
		}
	}
	slot.candidates = slices.Insert(slot.candidates, index, candidate)
}

// verified returns the newest candidate whose RouterInfo signature verifies.
func (slot *dedupSlot) verified() (reseedCandidate, bool) {
	for _, candidate := range slot.candidates {
		if ok, _ := candidate.info.Verify(); ok {
			return candidate, true
		}
	}
	return reseedCandidate{}, false
}

// leadingZerosXOR mirrors distanceBucket: the number of shared leading bits
// between two router hashes, i.e. the local K-bucket index of the candidate.
func leadingZerosXOR(a, b foundation.Hash) int {
	if d := binary.BigEndian.Uint64(a[0:8]) ^ binary.BigEndian.Uint64(b[0:8]); d != 0 {
		return bits.LeadingZeros64(d)
	}
	if d := binary.BigEndian.Uint64(a[8:16]) ^ binary.BigEndian.Uint64(b[8:16]); d != 0 {
		return 64 + bits.LeadingZeros64(d)
	}
	if d := binary.BigEndian.Uint64(a[16:24]) ^ binary.BigEndian.Uint64(b[16:24]); d != 0 {
		return 128 + bits.LeadingZeros64(d)
	}
	if d := binary.BigEndian.Uint64(a[24:32]) ^ binary.BigEndian.Uint64(b[24:32]); d != 0 {
		return 192 + bits.LeadingZeros64(d)
	}
	return controlplanenetdb.BucketCount - 1
}

func hashLess(a, b foundation.Hash) bool {
	for off := 0; off < foundation.HashLength; off += 8 {
		av := binary.BigEndian.Uint64(a[off : off+8])
		bv := binary.BigEndian.Uint64(b[off : off+8])
		if av != bv {
			return av < bv
		}
	}
	return false
}

// ingressSubnet identifies one claimed subnet slot inside a local K-bucket.
// The first byte tags the address family so a /16 and a /48 can never alias.
type ingressSubnet [8]byte

// hostlessIngressSubnet is the shared quota slot for RouterInfos that publish
// no literal IP host, so omitting or obscuring the host cannot bypass the
// per-bucket subnet quota.
var hostlessIngressSubnet = ingressSubnet{3}

// ingressKey is a (local bucket, subnet) quota slot.
type ingressKey struct {
	bucket uint16
	subnet ingressSubnet
}

// sourceKey is a (local bucket, reseed source) quota slot.
type sourceKey struct {
	bucket uint16
	source int
}

// ingressGuard enforces per-local-bucket admission quotas: at most M routers
// per subnet per bucket, at most sourceQuota routers per reseed source per
// bucket, and at most the bucket capacity overall. Unlike the retired
// per-archive guard, the quota follows the local router's own distance bands,
// which is where an eclipse attacker would concentrate keys.
type ingressGuard struct {
	subnetQuota int
	bucketLimit int
	sourceQuota int
	subnetUse   map[ingressKey]int
	sourceUse   map[sourceKey]int
	bucketUse   [256]int
}

func newIngressGuard(subnetQuota, bucketLimit, sourceQuota int) *ingressGuard {
	return &ingressGuard{
		subnetQuota: subnetQuota, bucketLimit: bucketLimit, sourceQuota: sourceQuota,
		subnetUse: make(map[ingressKey]int), sourceUse: make(map[sourceKey]int),
	}
}

func (g *ingressGuard) canClaim(bucket, source int, subnets []ingressSubnet) bool {
	if bucket < 0 || bucket >= len(g.bucketUse) || g.bucketUse[bucket] >= g.bucketLimit {
		return false
	}
	perSource := sourceKey{bucket: uint16(bucket), source: source}
	if g.sourceQuota > 0 && g.sourceUse[perSource] >= g.sourceQuota {
		return false
	}
	if g.subnetQuota > 0 {
		for _, subnet := range subnets {
			if g.subnetUse[ingressKey{bucket: uint16(bucket), subnet: subnet}] >= g.subnetQuota {
				return false
			}
		}
	}
	return true
}

func (g *ingressGuard) claim(bucket, source int, subnets []ingressSubnet) bool {
	if !g.canClaim(bucket, source, subnets) {
		return false
	}
	if g.subnetQuota > 0 {
		for _, subnet := range subnets {
			g.subnetUse[ingressKey{bucket: uint16(bucket), subnet: subnet}]++
		}
	}
	g.sourceUse[sourceKey{bucket: uint16(bucket), source: source}]++
	g.bucketUse[bucket]++
	return true
}

// ingressSubnetsOf returns the distinct subnet claims of a RouterInfo's
// contact addresses: IPv4 /16 and IPv6 /48 prefixes. A RouterInfo without any
// literal IP host claims hostlessIngressSubnet.
func ingressSubnetsOf(info foundation.NetworkDatabaseRouterInfo) []ingressSubnet {
	var stack [4]ingressSubnet
	subnets := ingressSubnetsInto(info, stack[:0])
	if len(subnets) <= len(stack) && cap(subnets) == len(stack) {
		out := make([]ingressSubnet, len(subnets))
		copy(out, subnets)
		return out
	}
	return subnets
}

func ingressSubnetsInto(info foundation.NetworkDatabaseRouterInfo, dst []ingressSubnet) []ingressSubnet {
	subnets := dst[:0]
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			break
		}
		var host []byte
		options := address.Options.Iterator()
		for {
			key, value, ok, err := options.Next()
			if err != nil || !ok {
				break
			}
			if bytes.Equal(key, []byte("host")) {
				host = value
				break
			}
		}
		ip, ok := controlplanenetdb.ParseIPBytes(host)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		var subnet ingressSubnet
		if ip.Is4() {
			octets := ip.As4()
			subnet = ingressSubnet{1, octets[0], octets[1]}
		} else if ip.Is6() {
			octets := ip.As16()
			subnet = ingressSubnet{2, octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]}
		} else {
			continue
		}
		duplicate := false
		for i := range subnets {
			if subnets[i] == subnet {
				duplicate = true
				break
			}
		}
		if !duplicate {
			subnets = append(subnets, subnet)
		}
	}
	if len(subnets) == 0 {
		subnets = append(subnets, hostlessIngressSubnet)
	}
	return subnets
}

// hasV2Transport reports whether the RouterInfo publishes at least one
// dialable NTCP2/SSU2 address, or a dedicated-network VTLS/VQUIC v1 address
// when netId != 2.
func hasV2Transport(info foundation.NetworkDatabaseRouterInfo) bool {
	if info.AddressCount() == 0 {
		return false
	}
	checkedPublicNet := false
	allowVeil := false
	addresses := info.Addresses()
	for {
		address, ok, err := addresses.Next()
		if err != nil || !ok {
			return false
		}
		style := address.TransportStyle
		isVeil := bytes.Equal(style, []byte("VTLS")) || bytes.Equal(style, []byte("VQUIC"))
		if isVeil {
			if !checkedPublicNet {
				checkedPublicNet = true
				allowVeil = !routerInfoIsPublicNet(info)
			}
			if !allowVeil {
				continue
			}
		} else if !bytes.Equal(style, []byte("NTCP2")) && !bytes.Equal(style, []byte("SSU2")) && !bytes.Equal(style, []byte("SSU")) {
			continue
		}
		if addressIsDialableTransport(address, allowVeil) {
			return true
		}
	}
}

func routerInfoIsPublicNet(info foundation.NetworkDatabaseRouterInfo) bool {
	options := info.Options.Iterator()
	for {
		key, value, ok, err := options.Next()
		if err != nil || !ok {
			return false
		}
		if bytes.Equal(key, []byte("netId")) {
			return bytes.Equal(value, []byte("2"))
		}
	}
}

func addressIsDialableTransport(address foundation.NetworkDatabaseRouterAddress, allowVeil bool) bool {
	style := string(address.TransportStyle)
	isVeil := style == "VTLS" || style == "VQUIC"
	if style != "NTCP2" && style != "SSU2" && style != "SSU" && !(allowVeil && isVeil) {
		return false
	}
	var host, port, pk bool
	var version []byte
	options := address.Options.Iterator()
	for {
		key, value, ok, err := options.Next()
		if err != nil || !ok {
			break
		}
		switch string(key) {
		case "host":
			host = len(value) != 0
		case "port":
			port = len(value) != 0
		case "pk":
			pk = len(value) != 0
		case "v":
			version = value
		}
	}
	if !host || !port {
		return false
	}
	if isVeil {
		return pk && hasVersionTokenByte(version, '2')
	}
	if style == "NTCP2" {
		return len(version) == 0 || hasVersionTokenByte(version, '2')
	}
	return hasVersionTokenByte(version, '2')
}

func hasVersionTokenByte(version []byte, want byte) bool {
	for len(version) != 0 {
		token := version
		if comma := bytes.IndexByte(version, ','); comma >= 0 {
			token = version[:comma]
			version = version[comma+1:]
		} else {
			version = nil
		}
		if len(token) == 1 && token[0] == want {
			return true
		}
	}
	return false
}

// bucketCandidate pairs a candidate with its precomputed identity hash and
// admission-priority flags so ordering never reparses RouterInfo bytes.
type bucketCandidate struct {
	candidate reseedCandidate
	hash      foundation.Hash
	floodfill bool
	v2        bool
}

// candidatePriority orders candidates by admission preference: floodfills
// first, then v2 transports, then newest published, then hash.
func candidatePriority(a, b bucketCandidate) int {
	if a.floodfill != b.floodfill {
		if a.floodfill {
			return -1
		}
		return 1
	}
	if a.v2 != b.v2 {
		if a.v2 {
			return -1
		}
		return 1
	}
	if a.candidate.info.Published != b.candidate.info.Published {
		return cmp.Compare(b.candidate.info.Published, a.candidate.info.Published)
	}
	return bytes.Compare(a.hash[:], b.hash[:])
}

// fpsOrderBucket greedily orders one local bucket's candidates so each pick
// maximizes XOR distance to the already-picked set, spreading admissions
// evenly across the bucket's subspace. Distance ties break on admission
// priority. At most picks entries are ordered; the rest append unordered.
func fpsOrderBucket(cands []bucketCandidate, picks int, out []reseedCandidate) []reseedCandidate {
	n := len(cands)
	if n == 0 {
		return out
	}
	if picks > n {
		picks = n
	}
	maxLZ := make([]int, n)
	for i := range maxLZ {
		maxLZ[i] = -1
	}
	used := make([]bool, n)

	anchor := 0
	for i := 1; i < n; i++ {
		if candidatePriority(cands[i], cands[anchor]) < 0 {
			anchor = i
		}
	}
	commit := func(i int) {
		out = append(out, cands[i].candidate)
		used[i] = true
		for j := 0; j < n; j++ {
			if used[j] {
				continue
			}
			if lz := leadingZerosXOR(cands[j].hash, cands[i].hash); lz > maxLZ[j] {
				maxLZ[j] = lz
			}
		}
	}
	commit(anchor)
	betterPick := func(i, j int) bool {
		if maxLZ[i] != maxLZ[j] {
			return maxLZ[i] < maxLZ[j]
		}
		return candidatePriority(cands[i], cands[j]) < 0
	}
	for picked := 1; picked < picks; picked++ {
		best := -1
		for i := 0; i < n; i++ {
			if used[i] {
				continue
			}
			if best == -1 || betterPick(i, best) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		commit(best)
	}
	for i := 0; i < n; i++ {
		if !used[i] {
			out = append(out, cands[i].candidate)
		}
	}
	return out
}

// orderByLocalBuckets groups deduplicated candidates by their local K-bucket
// index and emits each bucket in max-min XOR spread order, so the admission
// pass fills every bucket's subspace evenly rather than clustering picks in
// populated hash ranges. Bucket quotas make cross-bucket order irrelevant, so
// buckets emit sequentially.
func orderByLocalBuckets(slots map[foundation.Hash]*dedupSlot, local foundation.Hash, pickLimit int) []foundation.Hash {
	total := len(slots)
	if total == 0 {
		return nil
	}
	local0 := binary.BigEndian.Uint64(local[0:8])
	var counts [256]int
	for hash := range slots {
		var b int
		if d := local0 ^ binary.BigEndian.Uint64(hash[0:8]); d != 0 {
			b = bits.LeadingZeros64(d)
		} else {
			b = leadingZerosXOR(local, hash)
		}
		counts[b]++
	}
	var offsets [256]int
	maxBucketLen := 0
	running := 0
	for b, c := range counts {
		offsets[b] = running
		running += c
		if c > maxBucketLen {
			maxBucketLen = c
		}
	}

	hashes := make([]foundation.Hash, total)
	h0 := make([]uint64, total)
	published := make([]uint64, total)
	flags := make([]uint8, total)
	writePos := offsets
	for hash, slot := range slots {
		w0 := binary.BigEndian.Uint64(hash[0:8])
		var b int
		if d := local0 ^ w0; d != 0 {
			b = bits.LeadingZeros64(d)
		} else {
			b = leadingZerosXOR(local, hash)
		}
		pos := writePos[b]
		writePos[b] = pos + 1
		hashes[pos] = hash
		h0[pos] = w0
		info := slot.candidates[0].info
		var fl uint8
		if len(info.Options.Bytes()) != 0 && foundation.NetworkDatabaseIsReachableFloodfill(info) {
			fl |= 2
		}
		if info.AddressCount() != 0 && hasV2Transport(info) {
			fl |= 1
		}
		flags[pos] = fl
		published[pos] = info.Published
	}

	picks := maxBucketLen
	if limit := max(1, pickLimit); limit <= maxBucketLen/4 {
		picks = limit * 4
	}
	var maxLZ []uint8
	if maxBucketLen > 1 && picks > 1 {
		maxLZ = make([]uint8, maxBucketLen)
	}
	for b, n := range counts {
		if n <= 1 {
			continue
		}
		start := offsets[b]
		end := start + n
		fpsOrderBucketSoA(hashes[start:end], h0[start:end], flags[start:end], published[start:end], picks, maxLZ[:n])
	}
	return hashes
}

func findBucketAnchor(hashes []foundation.Hash, h0 []uint64, flags []uint8, published []uint64) int {
	n := len(hashes)
	_ = h0[n-1]
	_ = flags[n-1]
	_ = published[n-1]
	anchor := 0
	anchorFlag := flags[0]
	anchorPub := published[0]
	anchorH0 := h0[0]
	for i := 1; i < n; i++ {
		fi := flags[i]
		if fi != anchorFlag {
			if fi > anchorFlag {
				anchor, anchorFlag, anchorPub, anchorH0 = i, fi, published[i], h0[i]
			}
			continue
		}
		pi := published[i]
		if pi != anchorPub {
			if pi > anchorPub {
				anchor, anchorPub, anchorH0 = i, pi, h0[i]
			}
			continue
		}
		hi := h0[i]
		if hi < anchorH0 {
			anchor, anchorH0 = i, hi
			continue
		}
		if hi == anchorH0 && hashLess(hashes[i], hashes[anchor]) {
			anchor = i
		}
	}
	return anchor
}

func initBucketMaxLZ(hashes []foundation.Hash, h0 []uint64, flags []uint8, published []uint64, maxLZ []uint8) int {
	n := len(hashes)
	_ = h0[n-1]
	_ = maxLZ[n-1]
	_ = flags[n-1]
	_ = published[n-1]
	p0 := h0[0]
	hj := h0[1]
	lz := uint8(bits.LeadingZeros64(p0 ^ hj))
	if lz == 64 {
		lz = uint8(leadingZerosXOR(hashes[0], hashes[1]))
	}
	maxLZ[1] = lz
	best, bestLZ, bestFlag, bestPub, bestH0 := 1, lz, flags[1], published[1], hj
	for j := 2; j < n; j++ {
		hj = h0[j]
		lz = uint8(bits.LeadingZeros64(p0 ^ hj))
		if lz == 64 {
			lz = uint8(leadingZerosXOR(hashes[0], hashes[j]))
		}
		maxLZ[j] = lz
		if lz > bestLZ {
			continue
		}
		if lz < bestLZ {
			best, bestLZ, bestFlag, bestPub, bestH0 = j, lz, flags[j], published[j], hj
			continue
		}
		fj := flags[j]
		if fj != bestFlag {
			if fj > bestFlag {
				best, bestFlag, bestPub, bestH0 = j, fj, published[j], hj
			}
			continue
		}
		pj := published[j]
		if pj != bestPub {
			if pj > bestPub {
				best, bestPub, bestH0 = j, pj, hj
			}
			continue
		}
		if hj < bestH0 {
			best, bestH0 = j, hj
			continue
		}
		if hj == bestH0 && hashLess(hashes[j], hashes[best]) {
			best = j
		}
	}
	return best
}

func fpsPickNext(picked int, hashes []foundation.Hash, h0 []uint64, flags []uint8, published []uint64, maxLZ []uint8) int {
	n := len(hashes)
	nextStart := picked + 1
	_ = h0[n-1]
	_ = maxLZ[n-1]
	_ = flags[n-1]
	_ = published[n-1]
	p0 := h0[picked]
	hj := h0[nextStart]
	lz := uint8(bits.LeadingZeros64(p0 ^ hj))
	if lz == 64 {
		lz = uint8(leadingZerosXOR(hashes[picked], hashes[nextStart]))
	}
	mlz := max(maxLZ[nextStart], lz)
	maxLZ[nextStart] = mlz
	best, bestLZ, bestFlag, bestPub, bestH0 := nextStart, mlz, flags[nextStart], published[nextStart], hj
	for j := nextStart + 1; j < n; j++ {
		hj = h0[j]
		lz = uint8(bits.LeadingZeros64(p0 ^ hj))
		if lz == 64 {
			lz = uint8(leadingZerosXOR(hashes[picked], hashes[j]))
		}
		mlz = max(maxLZ[j], lz)
		maxLZ[j] = mlz
		if mlz > bestLZ {
			continue
		}
		if mlz < bestLZ {
			best, bestLZ, bestFlag, bestPub, bestH0 = j, mlz, flags[j], published[j], hj
			continue
		}
		fj := flags[j]
		if fj != bestFlag {
			if fj > bestFlag {
				best, bestFlag, bestPub, bestH0 = j, fj, published[j], hj
			}
			continue
		}
		pj := published[j]
		if pj != bestPub {
			if pj > bestPub {
				best, bestPub, bestH0 = j, pj, hj
			}
			continue
		}
		if hj < bestH0 {
			best, bestH0 = j, hj
			continue
		}
		if hj == bestH0 && hashLess(hashes[j], hashes[best]) {
			best = j
		}
	}
	return best
}

func fpsOrderBucketSoA(hashes []foundation.Hash, h0 []uint64, flags []uint8, published []uint64, picks int, maxLZ []uint8) {
	n := len(hashes)
	k := min(picks, n)
	anchor := findBucketAnchor(hashes, h0, flags, published)
	if anchor != 0 {
		hashes[0], hashes[anchor] = hashes[anchor], hashes[0]
		h0[0], h0[anchor] = h0[anchor], h0[0]
		flags[0], flags[anchor] = flags[anchor], flags[0]
		published[0], published[anchor] = published[anchor], published[0]
	}
	if k <= 1 {
		return
	}
	best := initBucketMaxLZ(hashes, h0, flags, published, maxLZ)
	for picked := 1; picked < k; picked++ {
		if best != picked {
			hashes[picked], hashes[best] = hashes[best], hashes[picked]
			h0[picked], h0[best] = h0[best], h0[picked]
			flags[picked], flags[best] = flags[best], flags[picked]
			published[picked], published[best] = published[best], published[picked]
			maxLZ[picked], maxLZ[best] = maxLZ[best], maxLZ[picked]
		}
		if picked+1 >= k || picked+1 >= n {
			return
		}
		best = fpsPickNext(picked, hashes, h0, flags, published, maxLZ)
	}
}

// ingestCandidates is phase two of reseed admission: deduplicated candidates
// are ordered by per-local-bucket farthest-point spread, signature-verified
// once, gated on per-local-bucket subnet and per-source quotas, then stored.
// When candidates come from more than one reseed source, each source may fill
// at most an even share of every local bucket. Floodfill
// anchors closest to the local hash are retained for post-reseed connectivity
// checks.
type pendingVerification struct {
	hash    foundation.Hash
	bucket  int
	slot    *dedupSlot
	subnets []ingressSubnet // precomputed when len(slot.candidates) == 1
}

type verifiedIngressCandidate struct {
	hash      foundation.Hash
	bucket    int
	candidate reseedCandidate
	subnets   []ingressSubnet
	valid     bool
}

func (c Client) ingestCandidates(slots map[foundation.Hash]*dedupSlot, database *controlplanenetdb.Database, seenAt uint64) ReseedResult {
	local := database.Routers().Local()
	ordered := orderByLocalBuckets(slots, local, c.bucketAdmitLimit())
	bucketLimit := c.bucketAdmitLimit()
	guard := newIngressGuard(c.bucketSubnetQuota(), bucketLimit, sourceShare(slots, bucketLimit))
	anchorLimit := c.verifyAnchorCount()
	var anchors []foundation.Hash
	admitted := 0

	workers := parallelism.Workers(len(ordered))
	batchSize := max(1, workers*4)
	batch := make([]pendingVerification, 0, batchSize)
	verified := make([]verifiedIngressCandidate, batchSize)

	verifyBatch := func(items []pendingVerification) []verifiedIngressCandidate {
		out := verified[:len(items)]
		if workers <= 1 || len(items) == 1 {
			for i, item := range items {
				cand, ok := item.slot.verified()
				if !ok {
					out[i] = verifiedIngressCandidate{}
					continue
				}
				subnets := item.subnets
				if subnets == nil {
					subnets = ingressSubnetsOf(cand.info)
				}
				out[i] = verifiedIngressCandidate{
					hash:      item.hash,
					bucket:    item.bucket,
					candidate: cand,
					subnets:   subnets,
					valid:     true,
				}
			}
			return out
		}
		var next atomic.Uint64
		var wg sync.WaitGroup
		workerCount := min(workers, len(items))
		wg.Add(workerCount)
		for range workerCount {
			go func() {
				defer wg.Done()
				for {
					i := int(next.Add(1) - 1)
					if i >= len(items) {
						return
					}
					item := items[i]
					cand, ok := item.slot.verified()
					if !ok {
						out[i] = verifiedIngressCandidate{}
						continue
					}
					subnets := item.subnets
					if subnets == nil {
						subnets = ingressSubnetsOf(cand.info)
					}
					out[i] = verifiedIngressCandidate{
						hash:      item.hash,
						bucket:    item.bucket,
						candidate: cand,
						subnets:   subnets,
						valid:     true,
					}
				}
			}()
		}
		wg.Wait()
		return out
	}

	commitBatch := func() {
		if len(batch) == 0 {
			return
		}
		results := verifyBatch(batch)
		for _, item := range results {
			if !item.valid {
				continue
			}
			if !guard.claim(item.bucket, item.candidate.source, item.subnets) {
				continue
			}
			if database.AdmitVerifiedReseedRouterInfo(item.candidate.info, seenAt) != nil {
				continue
			}
			admitted++
			if foundation.NetworkDatabaseIsReachableFloodfill(item.candidate.info) {
				anchors = insertAnchor(anchors, local, item.hash, anchorLimit)
			}
		}
		clear(batch)
		batch = batch[:0]
	}

	for _, hash := range ordered {
		bucket := leadingZerosXOR(local, hash)
		if guard.bucketUse[bucket] >= guard.bucketLimit {
			continue // bucket already full: skip signature verification
		}
		slot := slots[hash]
		if slot == nil {
			continue
		}
		var precomputedSubnets []ingressSubnet
		if len(slot.candidates) == 1 {
			var subnetStack [4]ingressSubnet
			subnets := ingressSubnetsInto(slot.candidates[0].info, subnetStack[:0])
			if !guard.canClaim(bucket, slot.candidates[0].source, subnets) {
				continue // quota already exhausted for this source/subnet: skip signature verification
			}
			if len(subnets) <= len(subnetStack) && cap(subnets) == len(subnetStack) {
				precomputedSubnets = make([]ingressSubnet, len(subnets))
				copy(precomputedSubnets, subnets)
			} else {
				precomputedSubnets = subnets
			}
		}
		batch = append(batch, pendingVerification{
			hash:    hash,
			bucket:  bucket,
			slot:    slot,
			subnets: precomputedSubnets,
		})
		if len(batch) == batchSize {
			commitBatch()
		}
	}
	commitBatch()
	return ReseedResult{Admitted: admitted, Anchors: anchors}
}

// sourceShare returns the per-bucket admission cap for each reseed source: the
// bucket limit split evenly across the distinct sources that supplied
// candidates, rounded up. A single source keeps the whole bucket.
func sourceShare(slots map[foundation.Hash]*dedupSlot, bucketLimit int) int {
	if bucketLimit <= 0 {
		return 0
	}
	sources := make(map[int]struct{})
	for _, slot := range slots {
		for _, candidate := range slot.candidates {
			sources[candidate.source] = struct{}{}
		}
	}
	if len(sources) < 2 {
		return bucketLimit
	}
	n := len(sources)
	quotient, remainder := bucketLimit/n, bucketLimit%n
	if remainder > 0 {
		quotient++
	}
	return quotient
}

// insertAnchor keeps the anchors closest to the local hash, sorted
// nearest-first, retaining at most limit entries.
func insertAnchor(anchors []foundation.Hash, local, hash foundation.Hash, limit int) []foundation.Hash {
	dist := leadingZerosXOR(local, hash)
	index := len(anchors)
	for i, anchor := range anchors {
		if leadingZerosXOR(local, anchor) < dist {
			index = i
			break
		}
	}
	anchors = append(anchors, foundation.Hash{})
	copy(anchors[index+1:], anchors[index:])
	anchors[index] = hash
	if len(anchors) > limit {
		anchors = anchors[:limit]
	}
	return anchors
}

func routerInfoMatchesNetwork(info foundation.NetworkDatabaseRouterInfo, networkID uint8) bool {
	iterator := info.Options.Iterator()
	for {
		key, value, ok, err := iterator.Next()
		if err != nil || !ok {
			return false
		}
		if string(key) == "netId" {
			id, err := strconv.ParseUint(string(value), 10, 8)
			return err == nil && uint8(id) == networkID
		}
	}
}

type fetchResult struct {
	index      int
	candidates []reseedCandidate
	err        error
}

type fetchAnyState struct {
	client          Client
	ctx             context.Context
	endpoints       []string
	seenAt          uint64
	results         chan fetchResult
	failures        []error
	slots           map[foundation.Hash]*dedupSlot
	next            int
	active          int
	limit           int
	target          int
	successes       int
	priorityPending int
	mergeExpired    bool
}

func (c Client) happyEyeballsDelay() time.Duration {
	if c.HappyEyeballsDelay > 0 {
		return c.HappyEyeballsDelay
	}
	return DefaultHappyEyeballsDelay
}

func splitEndpointGroup(endpoint string) ([]string, error) {
	if endpoint == "" {
		return nil, ErrInvalidURL
	}
	parts := strings.Split(endpoint, "|")
	if len(parts) == 0 || len(parts) > maxEndpointGroupMembers {
		return nil, ErrInvalidURL
	}
	seen := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || strings.TrimSpace(part) != part {
			return nil, ErrInvalidURL
		}
		if slices.Contains(seen, part) {
			return nil, ErrInvalidURL
		}
		seen = append(seen, part)
	}
	return seen, nil
}

// orderHappyEyeballs interleaves IPv6 literal URLs ahead of IPv4/hostname URLs
// (RFC 8305 style) while preserving caller order within each family.
func orderHappyEyeballs(endpoints []string) []string {
	if len(endpoints) <= 1 {
		return endpoints
	}
	var v6, other []string
	for _, ep := range endpoints {
		parsed, err := url.Parse(ep)
		if err == nil {
			if addr, addrErr := netip.ParseAddr(parsed.Hostname()); addrErr == nil && addr.Is6() {
				v6 = append(v6, ep)
				continue
			}
		}
		other = append(other, ep)
	}
	if len(v6) == 0 || len(other) == 0 {
		return endpoints
	}
	ordered := make([]string, 0, len(endpoints))
	for i := 0; i < len(v6) || i < len(other); i++ {
		if i < len(v6) {
			ordered = append(ordered, v6[i])
		}
		if i < len(other) {
			ordered = append(ordered, other[i])
		}
	}
	return ordered
}

// fetchCandidatesGroup resolves one logical reseed source. When endpoint joins
// multiple URLs with "|", legs are raced RFC 8305 Happy Eyeballs style
// (IPv6 first, next leg after HappyEyeballsDelay or immediately on fast error);
// the first successful leg cancels the rest so one server counts as one source.
func (c Client) fetchCandidatesGroup(ctx context.Context, endpoint string, seenAt uint64) ([]reseedCandidate, error) {
	members, err := splitEndpointGroup(endpoint)
	if err != nil {
		return nil, err
	}
	if len(members) == 1 {
		return c.fetchCandidates(ctx, members[0], seenAt)
	}
	ordered := orderHappyEyeballs(members)
	groupCtx, cancelGroup := context.WithCancel(ctx)
	defer cancelGroup()

	type legResult struct {
		index      int
		candidates []reseedCandidate
		err        error
	}
	results := make(chan legResult, len(ordered))
	errs := make([]error, len(ordered))
	next := 0
	active := 0
	launch := func() {
		idx := next
		next++
		active++
		go func() {
			candidates, fetchErr := c.fetchCandidates(groupCtx, ordered[idx], seenAt)
			results <- legResult{index: idx, candidates: candidates, err: fetchErr}
		}()
	}
	drain := func() {
		for active > 0 {
			<-results
			active--
		}
	}

	delay := c.happyEyeballsDelay()
	launch()
	timer := time.NewTimer(delay)
	defer timer.Stop()

	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if next < len(ordered) {
			timer.Reset(delay)
		}
	}

	for active > 0 || next < len(ordered) {
		var timerC <-chan time.Time
		if next < len(ordered) {
			timerC = timer.C
		}
		select {
		case res := <-results:
			active--
			if res.err == nil {
				cancelGroup()
				drain()
				return res.candidates, nil
			}
			errs[res.index] = res.err
			if next < len(ordered) {
				launch()
				resetTimer()
			}
		case <-timerC:
			if next < len(ordered) {
				launch()
				resetTimer()
			}
		case <-ctx.Done():
			cancelGroup()
			drain()
			return nil, ctx.Err()
		}
	}
	return nil, errors.Join(errs...)
}

func (state *fetchAnyState) launch() {
	index := state.next
	state.next++
	state.active++
	go func() {
		candidates, err := state.client.fetchCandidatesGroup(state.ctx, state.endpoints[index], state.seenAt)
		for i := range candidates {
			candidates[i].source = index
		}
		state.results <- fetchResult{index: index, candidates: candidates, err: err}
	}()
}

func (state *fetchAnyState) drain() {
	for state.active != 0 {
		<-state.results
		state.active--
	}
}

func (state *fetchAnyState) launchNext(timer *time.Timer, delay time.Duration) {
	if state.next >= len(state.endpoints) || state.active >= state.limit {
		return
	}
	state.launch()
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(delay)
}

func isPriorityReseedHost(host string) bool {
	if !ascii.IsASCII(host) {
		return false
	}
	return ascii.EqualFold(host, "hotseed.gosuda.org") || ascii.HasSuffixFold(host, ".hotseed.gosuda.org")
}

func isPriorityReseedEndpoint(endpoint string) bool {
	members, err := splitEndpointGroup(endpoint)
	if err != nil || len(members) == 0 {
		return false
	}
	for _, member := range members {
		parsed, err := url.Parse(member)
		if err != nil || !isPriorityReseedHost(parsed.Hostname()) {
			return false
		}
	}
	return true
}

// FetchAny fetches reseed archives across multiple endpoints until at least
// DefaultMinReseedSources sources have succeeded (or every endpoint has been
// tried) and either enough unique candidates are collected or
// DefaultMaxSuccessfulReseed sources succeed, then runs one deduplicated,
// quota-gated admission pass. Prioritized
// endpoints (such as hotseed.gosuda.org) are all queried in parallel and
// their archives are merged (ingestion waits for every priority response so
// a slow source still contributes coverage, bounded by Client.MergeWait)
// before hedging against the remaining random endpoints. When MergeWait is
// negative, the first successful priority response finishes the fetch.
func (c Client) FetchAny(ctx context.Context, endpoints []string, database *controlplanenetdb.Database, seenAt uint64) (ReseedResult, error) {
	if database == nil {
		return ReseedResult{}, errNilDatabase
	}
	if len(endpoints) == 0 {
		return ReseedResult{}, ErrNoRouterInfos
	}

	var priority []string
	var fallbacks []string
	for _, ep := range endpoints {
		if isPriorityReseedEndpoint(ep) {
			priority = append(priority, ep)
		} else {
			fallbacks = append(fallbacks, ep)
		}
	}
	if len(fallbacks) > 1 {
		rand.Shuffle(len(fallbacks), func(i, j int) {
			fallbacks[i], fallbacks[j] = fallbacks[j], fallbacks[i]
		})
	}
	ordered := append(priority, fallbacks...)

	child, cancel := context.WithCancel(ctx)
	defer cancel()
	target := c.targetRouterInfos()
	limit := min(len(ordered), max(DefaultParallelFetches*2, len(priority), parallelism.Workers(len(ordered))))
	state := fetchAnyState{
		client:          c,
		ctx:             child,
		endpoints:       ordered,
		seenAt:          seenAt,
		results:         make(chan fetchResult, len(ordered)),
		failures:        make([]error, len(ordered)),
		slots:           make(map[foundation.Hash]*dedupSlot),
		limit:           limit,
		target:          target,
		priorityPending: len(priority),
	}

	joinedFailures := func(includeNoRouterInfos bool) error {
		compacted := make([]error, 0, len(state.failures)+1)
		for _, failure := range state.failures {
			if failure != nil {
				compacted = append(compacted, failure)
			}
		}
		if includeNoRouterInfos || len(compacted) == 0 {
			compacted = append(compacted, ErrNoRouterInfos)
		}
		return errors.Join(compacted...)
	}
	finish := func() (ReseedResult, error) {
		cancel()
		state.drain()
		result := c.ingestCandidates(state.slots, database, seenAt)
		if result.Admitted == 0 {
			return result, joinedFailures(len(state.slots) > 0)
		}
		return result, nil
	}
	minSources := min(DefaultMinReseedSources, len(ordered))
	done := func() bool {
		if state.next >= len(state.endpoints) && state.active == 0 {
			return true
		}
		return state.successes >= minSources &&
			(len(state.slots) >= state.target || state.successes >= DefaultMaxSuccessfulReseed)
	}

	hasPriority := len(priority) > 0
	initialParallel := min(DefaultParallelFetches, len(ordered))
	if hasPriority {
		initialParallel = len(priority)
	}
	for range initialParallel {
		state.launch()
	}
	hedgeDelay := 750 * time.Millisecond
	if hasPriority {
		hedgeDelay = 1500 * time.Millisecond
	} else if c.HTTPClient != nil && c.HTTPClient.Timeout > 0 {
		hedgeDelay = min(750*time.Millisecond, max(time.Millisecond, c.HTTPClient.Timeout/time.Duration(len(ordered))))
	}
	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()

	mergeWait := c.mergeWait()
	var mergeC <-chan time.Time
	if hasPriority && mergeWait > 0 {
		mergeTimer := time.NewTimer(mergeWait)
		defer mergeTimer.Stop()
		mergeC = mergeTimer.C
	}

	for state.active != 0 || state.next < len(ordered) {
		select {
		case outcome := <-state.results:
			state.active--
			if outcome.index < len(priority) {
				state.priorityPending--
			}
			if outcome.err != nil {
				state.failures[outcome.index] = outcome.err
				state.launchNext(timer, hedgeDelay)
				continue
			}
			state.successes++
			for _, candidate := range outcome.candidates {
				addCandidate(state.slots, candidate)
			}
			if mergeWait < 0 && outcome.index < len(priority) && len(state.slots) > 0 {
				return finish()
			}
			waitingPriority := mergeWait > 0 && hasPriority && state.priorityPending > 0 && !state.mergeExpired
			if !waitingPriority && done() {
				return finish()
			}
			if !waitingPriority || len(state.slots) < state.target {
				state.launchNext(timer, hedgeDelay)
			}
		case <-mergeC:
			state.mergeExpired = true
			if done() {
				return finish()
			}
		case <-timer.C:
			if state.next < len(ordered) && state.active < state.limit {
				state.launch()
			}
			timer.Reset(hedgeDelay)
		case <-ctx.Done():
			cancel()
			state.drain()
			if len(state.slots) > 0 {
				result := c.ingestCandidates(state.slots, database, seenAt)
				if result.Admitted > 0 {
					return result, nil
				}
			}
			return ReseedResult{}, ctx.Err()
		}
	}
	if len(state.slots) > 0 {
		result := c.ingestCandidates(state.slots, database, seenAt)
		if result.Admitted > 0 {
			return result, nil
		}
		return result, joinedFailures(true)
	}
	return ReseedResult{}, joinedFailures(false)
}

func readAllBounded(r io.Reader, contentLength, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	data, err := bounds.ReadAll(r, maxBytes, contentLength)
	if errors.Is(err, bounds.ErrLimitExceeded) {
		return nil, ErrArchiveTooLarge
	}
	return data, err
}

func readRouterInfo(file *zip.File) ([]byte, *pool.Lease, error) {
	reader, err := file.Open()
	if err != nil {
		return nil, nil, err
	}
	defer reader.Close()
	size := int(file.UncompressedSize64)
	lease, ok := pool.AcquireLease(size + 1)
	if !ok {
		return nil, nil, ErrArchiveTooLarge
	}
	data, _ := lease.Bytes(size + 1)
	read, err := io.ReadFull(reader, data[:size])
	if err != nil || read != size {
		lease.Release()
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, nil, err
	}
	one, err := reader.Read(data[size:])
	if one != 0 || (err != nil && err != io.EOF) {
		lease.Release()
		if err == nil {
			err = ErrArchiveTooLarge
		}
		return nil, nil, err
	}
	return data[:size], lease, nil
}
