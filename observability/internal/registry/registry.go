package registry

import (
	"math"
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/internal/parallelism"
)

const processStatsCacheWindowNano = int64(250 * time.Millisecond)

const (
	processMetricHeapObjectsBytes = iota
	processMetricHeapUnusedBytes
	processMetricHeapObjects
	processMetricAllocsBytes
	processMetricAllocsObjects
	processMetricTinyAllocsObjects
	processMetricGCCycles
	processMetricGCPauses
	processMetricCount
)

type processMetricsSampler struct {
	mu sync.Mutex
	// +checklocks:mu
	samples [processMetricCount]metrics.Sample
}

var globalProcessMetrics = processMetricsSampler{
	samples: [processMetricCount]metrics.Sample{
		processMetricHeapObjectsBytes:  {Name: "/memory/classes/heap/objects:bytes"},
		processMetricHeapUnusedBytes:   {Name: "/memory/classes/heap/unused:bytes"},
		processMetricHeapObjects:       {Name: "/gc/heap/objects:objects"},
		processMetricAllocsBytes:       {Name: "/gc/heap/allocs:bytes"},
		processMetricAllocsObjects:     {Name: "/gc/heap/allocs:objects"},
		processMetricTinyAllocsObjects: {Name: "/gc/heap/tiny/allocs:objects"},
		processMetricGCCycles:          {Name: "/gc/cycles/total:gc-cycles"},
		processMetricGCPauses:          {Name: "/sched/pauses/total/gc:seconds"},
	},
}

// Registry holds node-wide operational metrics tracked via atomic counters and gauges.
type Registry struct{ state *registryState }

type TunnelOwner uint8

const (
	TunnelOwnerExploratory TunnelOwner = iota
	TunnelOwnerClient
)

type TunnelDirection uint8

const (
	TunnelDirectionInbound TunnelDirection = iota
	TunnelDirectionOutbound
)

type registryState struct {
	// Pointer-bearing field at offset 0 keeps GC pointer scan span at 8 bytes.
	processSample     atomic.Pointer[ProcessSnapshot]
	processSampleNano atomic.Int64
	processSampleMu   sync.Mutex

	lifecycle   lifecycleMetrics
	reseed      reseedMetrics
	netdb       netdbMetrics
	admission   admissionMetrics
	proxy       proxyMetrics
	control     controlMetrics
	bootstrap   bootstrapMetrics
	publication publicationMetrics
	sam         samMetrics
	route       routeMetrics

	_         parallelism.CacheLinePad
	transport transportMetrics
	_         parallelism.CacheLinePad
	tunnel    tunnelMetrics
	_         parallelism.CacheLinePad
	garlic    garlicMetrics
	_         parallelism.CacheLinePad
	ssu2      ssu2Metrics
	_         parallelism.CacheLinePad
	streaming streamingMetrics
	_         parallelism.CacheLinePad
}

type lifecycleMetrics struct{ starts, stops, failures, running, draining, ingressPanics atomic.Uint64 }
type reseedMetrics struct{ attempts, successes, failures, bytes, sources atomic.Uint64 }
type transportMetrics struct {
	connections, disconnections, handshakeFailures                              atomic.Uint64
	ntcp2Sessions, ssu2Sessions, vtlsSessions, vquicSessions                    atomic.Uint64
	vtlsHandshakeX25519, vtlsHandshakeX25519MLKEM768                            atomic.Uint64
	vquicHandshakeX25519, vquicHandshakeX25519MLKEM768                          atomic.Uint64
	vquicNATMappingKind, vquicObservedAddrRecorded                              atomic.Uint64
	vquicDirectPunchAttempts, vquicDirectPunchSuccess, vquicDirectPunchFailures atomic.Uint64
	vquicDirectPunchDurationSamples, vquicDirectPunchDurationMicrosEWMA         atomic.Uint64
	vquicPeerTestOK, vquicPeerTestFirewalled, vquicPeerTestRejected             atomic.Uint64
	vquicUnreliableDrops                                                        atomic.Uint64
	raceAttempts, ssu2RaceWins, ntcp2RaceWins, sessionReuses, ssu2Promotions    atomic.Uint64
	_                                                                           parallelism.CacheLinePad
	receivedBytes                                                               atomic.Uint64
	_                                                                           parallelism.CacheLinePad
	sentBytes                                                                   atomic.Uint64
}
type netdbMetrics struct{ lookups, lookupFailures, stores, storeFailures, routers, floodfills atomic.Uint64 }
type tunnelMetrics struct {
	builds, buildSuccesses, buildFailures, active             atomic.Uint64
	exploratoryInbound, exploratoryOutbound                   atomic.Uint64
	clientInbound, clientOutbound                             atomic.Uint64
	participatingActive                                       atomic.Uint64
	exploratoryInboundSuccesses, exploratoryOutboundSuccesses atomic.Uint64
	clientInboundSuccesses, clientOutboundSuccesses           atomic.Uint64
	exploratoryInboundTimeouts, exploratoryOutboundTimeouts   atomic.Uint64
	clientInboundTimeouts, clientOutboundTimeouts             atomic.Uint64
	probeSent, probeSuccess, probeTimeout                     atomic.Uint64
	probeRTTSamples, probeRTTMicrosEWMA                       atomic.Uint64
	participatingDropped                                      atomic.Uint64
	_                                                         parallelism.CacheLinePad
	participatingForwarded                                    atomic.Uint64
}
type admissionMetrics struct{ allowed, rejected, inFlight atomic.Uint64 }
type proxyMetrics struct{ requests, failures, active atomic.Uint64 }
type controlMetrics struct{ requests, failures, active atomic.Uint64 }
type bootstrapMetrics struct{ stage, routerReachable atomic.Uint64 }
type samMetrics struct{ udpInvalid, udpBackpressure, protocolFailures atomic.Uint64 }
type publicationMetrics struct {
	routerInfoSuccesses, leaseSet2Successes atomic.Uint64
	attempts, sendFailures, timeouts        atomic.Uint64
}
type garlicMetrics struct {
	newSessionSent, existingSessionSent, dhStepsSent                                  atomic.Uint64
	newSessionSentX25519, newSessionSentMLKEM768, newSessionSentMLKEM1024             atomic.Uint64
	_                                                                                 parallelism.CacheLinePad
	newSessionReceived, existingSessionReceived, dhStepsReceived                      atomic.Uint64
	newSessionReceivedX25519, newSessionReceivedMLKEM768, newSessionReceivedMLKEM1024 atomic.Uint64
	tunnelClovesForwarded                                                             atomic.Uint64
}
type ssu2Metrics struct {
	vectorIOEnabled, kernelDropAccounting                                   atomic.Uint64
	_                                                                       parallelism.CacheLinePad
	received, enqueued, receiveQueueDrops, kernelDrops, receiveMultiBatches atomic.Uint64
	_                                                                       parallelism.CacheLinePad
	processed, dispatchDrops                                                atomic.Uint64
	_                                                                       parallelism.CacheLinePad
	ingressQueueDepth                                                       atomic.Uint64
	_                                                                       parallelism.CacheLinePad
	sendEnqueued, sendQueueDrops                                            atomic.Uint64
	_                                                                       parallelism.CacheLinePad
	sent, sendFailed, sendMultiBatches                                      atomic.Uint64
	_                                                                       parallelism.CacheLinePad
	egressQueueDepth                                                        atomic.Uint64
}
type streamingMetrics struct {
	packetsSent, packetsRetransmitted atomic.Uint64
	_                                 parallelism.CacheLinePad
	rttSamples, rttMicrosEWMA         atomic.Uint64
}
type routeMetrics struct {
	migrations, failovers, upgrades atomic.Uint64
}

// Snapshot is a point-in-time copy of all metrics in the registry.
type Snapshot struct {
	Lifecycle   LifecycleSnapshot
	Reseed      ReseedSnapshot
	Transport   TransportSnapshot
	NetDB       NetDBSnapshot
	Tunnel      TunnelSnapshot
	Admission   AdmissionSnapshot
	Proxy       ProxySnapshot
	Control     ControlSnapshot
	Bootstrap   BootstrapSnapshot
	Publication PublicationSnapshot
	Garlic      GarlicSnapshot
	SAM         SAMSnapshot
	SSU2        SSU2Snapshot
	Streaming   StreamingSnapshot
	Route       RouteSnapshot
	Process     ProcessSnapshot
}

type LifecycleSnapshot struct{ Starts, Stops, Failures, Running, Draining, IngressRecoveredPanics uint64 }
type ReseedSnapshot struct{ Attempts, Successes, Failures, Bytes, Sources uint64 }
type TransportSnapshot struct {
	Connections, Disconnections, HandshakeFailures, ReceivedBytes, SentBytes, Sessions uint64
	NTCP2Sessions, SSU2Sessions, VTLSSessions, VQUICSessions                           uint64
	VTLSHandshakeX25519, VTLSHandshakeX25519MLKEM768                                   uint64
	VQUICHandshakeX25519, VQUICHandshakeX25519MLKEM768                                 uint64
	VQUICNATMappingKind, VQUICObservedAddrRecorded                                     uint64
	VQUICDirectPunchAttempts, VQUICDirectPunchSuccess, VQUICDirectPunchFailures        uint64
	VQUICDirectPunchDurationSamples, VQUICDirectPunchDurationMicrosEWMA                uint64
	VQUICPeerTestOK, VQUICPeerTestFirewalled, VQUICPeerTestRejected                    uint64
	VQUICUnreliableDrops                                                               uint64
	RaceAttempts, SSU2RaceWins, NTCP2RaceWins, SessionReuses, SSU2Promotions           uint64
}
type NetDBSnapshot struct{ Lookups, LookupFailures, Stores, StoreFailures, Routers, Floodfills uint64 }
type TunnelSnapshot struct {
	Builds, BuildSuccesses, BuildFailures, Active             uint64
	ExploratoryInboundActive, ExploratoryOutboundActive       uint64
	ClientInboundActive, ClientOutboundActive                 uint64
	ParticipatingActive, ParticipatingForwarded               uint64
	ParticipatingDropped                                      uint64
	ExploratoryInboundSuccesses, ExploratoryOutboundSuccesses uint64
	ClientInboundSuccesses, ClientOutboundSuccesses           uint64
	ExploratoryInboundTimeouts, ExploratoryOutboundTimeouts   uint64
	ClientInboundTimeouts, ClientOutboundTimeouts             uint64
	ProbeSent, ProbeSuccess, ProbeTimeout                     uint64
	ProbeRTTSamples, ProbeRTTMicrosEWMA                       uint64
}
type AdmissionSnapshot struct{ Allowed, Rejected, InFlight uint64 }
type ProxySnapshot struct{ Requests, Failures, Active uint64 }
type ControlSnapshot struct{ Requests, Failures, Active uint64 }
type BootstrapSnapshot struct{ Stage, RouterReachable uint64 }
type PublicationSnapshot struct {
	RouterInfoSuccesses, LeaseSet2Successes uint64
	Attempts, SendFailures, Timeouts        uint64
}
type SAMSnapshot struct{ UDPInvalid, UDPBackpressureRejections, ProtocolFailures uint64 }
type GarlicSnapshot struct {
	NewSessionSent, NewSessionReceived                                                uint64
	NewSessionSentX25519, NewSessionSentMLKEM768, NewSessionSentMLKEM1024             uint64
	NewSessionReceivedX25519, NewSessionReceivedMLKEM768, NewSessionReceivedMLKEM1024 uint64
	ExistingSessionSent, ExistingSessionReceived                                      uint64
	DHStepsSent, DHStepsReceived                                                      uint64
	TunnelClovesForwarded                                                             uint64
}
type SSU2Snapshot struct {
	VectorIOEnabled, KernelDropAccounting                                     uint64
	ReceivedDatagrams, EnqueuedDatagrams, ProcessedDatagrams                  uint64
	ReceiveQueueDrops, KernelDrops                                            uint64
	SendEnqueuedDatagrams, SentDatagrams, SendFailedDatagrams, SendQueueDrops uint64
	ReceiveMultiBatches, SendMultiBatches                                     uint64
	IngressQueueDepth, EgressQueueDepth                                       uint64
	DispatchDrops                                                             uint64
}
type StreamingSnapshot struct {
	PacketsSent, PacketsRetransmitted uint64
	RTTSamples, RTTMicrosEWMA         uint64
}
type RouteSnapshot struct {
	Migrations, Failovers, Upgrades uint64
}
type ProcessSnapshot struct {
	Goroutines, HeapInuseBytes, HeapObjects uint64
	AllocatedBytesTotal, MallocsTotal       uint64
	GCCyclesTotal, GCPauseNanosecondsTotal  uint64
}

func NewRegistry() *Registry { return &Registry{state: &registryState{}} }
func (r *Registry) metrics() *registryState {
	if r == nil {
		return nil
	}
	return r.state
}

func readProcessMetrics() ProcessSnapshot {
	globalProcessMetrics.mu.Lock()
	defer globalProcessMetrics.mu.Unlock()
	samples := globalProcessMetrics.samples[:]
	metrics.Read(samples)
	var sample ProcessSnapshot
	sample.Goroutines = uint64(runtime.NumGoroutine())
	if v := samples[processMetricHeapObjectsBytes].Value; v.Kind() == metrics.KindUint64 {
		sample.HeapInuseBytes += v.Uint64()
	}
	if v := samples[processMetricHeapUnusedBytes].Value; v.Kind() == metrics.KindUint64 {
		sample.HeapInuseBytes += v.Uint64()
	}
	if v := samples[processMetricHeapObjects].Value; v.Kind() == metrics.KindUint64 {
		sample.HeapObjects = v.Uint64()
	}
	if v := samples[processMetricAllocsBytes].Value; v.Kind() == metrics.KindUint64 {
		sample.AllocatedBytesTotal = v.Uint64()
	}
	if v := samples[processMetricAllocsObjects].Value; v.Kind() == metrics.KindUint64 {
		sample.MallocsTotal += v.Uint64()
	}
	if v := samples[processMetricTinyAllocsObjects].Value; v.Kind() == metrics.KindUint64 {
		sample.MallocsTotal += v.Uint64()
	}
	if v := samples[processMetricGCCycles].Value; v.Kind() == metrics.KindUint64 {
		sample.GCCyclesTotal = v.Uint64()
	}
	if v := samples[processMetricGCPauses].Value; v.Kind() == metrics.KindFloat64Histogram {
		sample.GCPauseNanosecondsTotal = histogramSumNanos(v.Float64Histogram())
	}
	return sample
}

func histogramSumNanos(h *metrics.Float64Histogram) uint64 {
	if h == nil || len(h.Buckets) < len(h.Counts)+1 {
		return 0
	}
	var totalSeconds float64
	for i, count := range h.Counts {
		if count == 0 {
			continue
		}
		lo := h.Buckets[i]
		hi := h.Buckets[i+1]
		if math.IsInf(lo, -1) {
			continue
		}
		var rep float64
		if math.IsInf(hi, 1) {
			rep = lo
		} else {
			rep = 0.5 * (lo + hi)
		}
		if rep > 0 {
			totalSeconds += float64(count) * rep
		}
	}
	if totalSeconds <= 0 {
		return 0
	}
	return uint64(totalSeconds * 1e9)
}

func withinProcessStatsWindow(now, last int64) bool {
	diff := now - last
	return diff < processStatsCacheWindowNano && diff > -processStatsCacheWindowNano
}

func processSnapshot(s *registryState) ProcessSnapshot {
	now := time.Now().UnixNano()
	if cached := s.processSample.Load(); cached != nil {
		if withinProcessStatsWindow(now, s.processSampleNano.Load()) {
			sample := *cached
			sample.Goroutines = uint64(runtime.NumGoroutine())
			return sample
		}
		return tryRefreshProcessSnapshot(s, cached)
	}
	s.processSampleMu.Lock()
	defer s.processSampleMu.Unlock()
	if cached := s.processSample.Load(); cached != nil {
		sample := *cached
		sample.Goroutines = uint64(runtime.NumGoroutine())
		return sample
	}
	sample := readProcessMetrics()
	s.processSampleNano.Store(time.Now().UnixNano())
	s.processSample.Store(&sample)
	return sample
}

func tryRefreshProcessSnapshot(s *registryState, cached *ProcessSnapshot) ProcessSnapshot {
	if !s.processSampleMu.TryLock() {
		sample := *cached
		sample.Goroutines = uint64(runtime.NumGoroutine())
		return sample
	}
	defer s.processSampleMu.Unlock()       // +checklocksignore
	return refreshProcessSnapshotLocked(s) // +checklocksignore
}

// +checklocks:s.processSampleMu
func refreshProcessSnapshotLocked(s *registryState) ProcessSnapshot {
	if withinProcessStatsWindow(time.Now().UnixNano(), s.processSampleNano.Load()) {
		if cached := s.processSample.Load(); cached != nil {
			sample := *cached
			sample.Goroutines = uint64(runtime.NumGoroutine())
			return sample
		}
	}
	sample := readProcessMetrics()
	s.processSample.Store(&sample)
	s.processSampleNano.Store(time.Now().UnixNano())
	return sample
}

// TransportBytes returns received and sent transport byte counters without sampling process memory.
func (r *Registry) TransportBytes() (received, sent uint64) {
	s := r.metrics()
	if s == nil {
		return 0, 0
	}
	return s.transport.receivedBytes.Load(), s.transport.sentBytes.Load()
}

func (r *Registry) Snapshot() Snapshot {
	s := r.metrics()
	if s == nil {
		return Snapshot{}
	}
	ntcp2Sessions := s.transport.ntcp2Sessions.Load()
	ssu2Sessions := s.transport.ssu2Sessions.Load()
	vtlsSessions := s.transport.vtlsSessions.Load()
	vquicSessions := s.transport.vquicSessions.Load()
	return Snapshot{
		Lifecycle: LifecycleSnapshot{s.lifecycle.starts.Load(), s.lifecycle.stops.Load(), s.lifecycle.failures.Load(), s.lifecycle.running.Load(), s.lifecycle.draining.Load(), s.lifecycle.ingressPanics.Load()},
		Reseed:    ReseedSnapshot{s.reseed.attempts.Load(), s.reseed.successes.Load(), s.reseed.failures.Load(), s.reseed.bytes.Load(), s.reseed.sources.Load()},
		Transport: TransportSnapshot{
			Connections: s.transport.connections.Load(), Disconnections: s.transport.disconnections.Load(),
			HandshakeFailures: s.transport.handshakeFailures.Load(), ReceivedBytes: s.transport.receivedBytes.Load(),
			SentBytes: s.transport.sentBytes.Load(), Sessions: ntcp2Sessions + ssu2Sessions + vtlsSessions + vquicSessions,
			NTCP2Sessions: ntcp2Sessions, SSU2Sessions: ssu2Sessions,
			VTLSSessions: vtlsSessions, VQUICSessions: vquicSessions,
			VTLSHandshakeX25519:                s.transport.vtlsHandshakeX25519.Load(),
			VTLSHandshakeX25519MLKEM768:        s.transport.vtlsHandshakeX25519MLKEM768.Load(),
			VQUICHandshakeX25519:               s.transport.vquicHandshakeX25519.Load(),
			VQUICHandshakeX25519MLKEM768:       s.transport.vquicHandshakeX25519MLKEM768.Load(),
			VQUICNATMappingKind:                s.transport.vquicNATMappingKind.Load(),
			VQUICObservedAddrRecorded:          s.transport.vquicObservedAddrRecorded.Load(),
			VQUICDirectPunchAttempts:           s.transport.vquicDirectPunchAttempts.Load(),
			VQUICDirectPunchSuccess:            s.transport.vquicDirectPunchSuccess.Load(),
			VQUICDirectPunchFailures:           s.transport.vquicDirectPunchFailures.Load(),
			VQUICDirectPunchDurationSamples:    s.transport.vquicDirectPunchDurationSamples.Load(),
			VQUICDirectPunchDurationMicrosEWMA: s.transport.vquicDirectPunchDurationMicrosEWMA.Load(),
			VQUICPeerTestOK:                    s.transport.vquicPeerTestOK.Load(),
			VQUICPeerTestFirewalled:            s.transport.vquicPeerTestFirewalled.Load(),
			VQUICPeerTestRejected:              s.transport.vquicPeerTestRejected.Load(),
			VQUICUnreliableDrops:               s.transport.vquicUnreliableDrops.Load(),
			RaceAttempts:                       s.transport.raceAttempts.Load(), SSU2RaceWins: s.transport.ssu2RaceWins.Load(),
			NTCP2RaceWins: s.transport.ntcp2RaceWins.Load(), SessionReuses: s.transport.sessionReuses.Load(),
			SSU2Promotions: s.transport.ssu2Promotions.Load(),
		},
		NetDB: NetDBSnapshot{
			Lookups: s.netdb.lookups.Load(), LookupFailures: s.netdb.lookupFailures.Load(),
			Stores: s.netdb.stores.Load(), StoreFailures: s.netdb.storeFailures.Load(),
			Routers: s.netdb.routers.Load(), Floodfills: s.netdb.floodfills.Load(),
		},
		Tunnel: TunnelSnapshot{
			Builds: s.tunnel.builds.Load(), BuildSuccesses: s.tunnel.buildSuccesses.Load(),
			BuildFailures: s.tunnel.buildFailures.Load(), Active: s.tunnel.active.Load(),
			ExploratoryInboundActive: s.tunnel.exploratoryInbound.Load(), ExploratoryOutboundActive: s.tunnel.exploratoryOutbound.Load(),
			ClientInboundActive: s.tunnel.clientInbound.Load(), ClientOutboundActive: s.tunnel.clientOutbound.Load(),
			ParticipatingActive:         s.tunnel.participatingActive.Load(),
			ParticipatingForwarded:      s.tunnel.participatingForwarded.Load(),
			ParticipatingDropped:        s.tunnel.participatingDropped.Load(),
			ExploratoryInboundSuccesses: s.tunnel.exploratoryInboundSuccesses.Load(), ExploratoryOutboundSuccesses: s.tunnel.exploratoryOutboundSuccesses.Load(),
			ClientInboundSuccesses: s.tunnel.clientInboundSuccesses.Load(), ClientOutboundSuccesses: s.tunnel.clientOutboundSuccesses.Load(),
			ExploratoryInboundTimeouts: s.tunnel.exploratoryInboundTimeouts.Load(), ExploratoryOutboundTimeouts: s.tunnel.exploratoryOutboundTimeouts.Load(),
			ClientInboundTimeouts: s.tunnel.clientInboundTimeouts.Load(), ClientOutboundTimeouts: s.tunnel.clientOutboundTimeouts.Load(),
			ProbeSent: s.tunnel.probeSent.Load(), ProbeSuccess: s.tunnel.probeSuccess.Load(),
			ProbeTimeout: s.tunnel.probeTimeout.Load(), ProbeRTTSamples: s.tunnel.probeRTTSamples.Load(),
			ProbeRTTMicrosEWMA: s.tunnel.probeRTTMicrosEWMA.Load(),
		},
		Admission:   AdmissionSnapshot{s.admission.allowed.Load(), s.admission.rejected.Load(), s.admission.inFlight.Load()},
		Proxy:       ProxySnapshot{s.proxy.requests.Load(), s.proxy.failures.Load(), s.proxy.active.Load()},
		Control:     ControlSnapshot{s.control.requests.Load(), s.control.failures.Load(), s.control.active.Load()},
		Bootstrap:   BootstrapSnapshot{s.bootstrap.stage.Load(), s.bootstrap.routerReachable.Load()},
		Publication: PublicationSnapshot{s.publication.routerInfoSuccesses.Load(), s.publication.leaseSet2Successes.Load(), s.publication.attempts.Load(), s.publication.sendFailures.Load(), s.publication.timeouts.Load()},
		SAM:         SAMSnapshot{s.sam.udpInvalid.Load(), s.sam.udpBackpressure.Load(), s.sam.protocolFailures.Load()},
		Garlic: GarlicSnapshot{
			NewSessionSent:              s.garlic.newSessionSent.Load(),
			NewSessionReceived:          s.garlic.newSessionReceived.Load(),
			NewSessionSentX25519:        s.garlic.newSessionSentX25519.Load(),
			NewSessionSentMLKEM768:      s.garlic.newSessionSentMLKEM768.Load(),
			NewSessionSentMLKEM1024:     s.garlic.newSessionSentMLKEM1024.Load(),
			NewSessionReceivedX25519:    s.garlic.newSessionReceivedX25519.Load(),
			NewSessionReceivedMLKEM768:  s.garlic.newSessionReceivedMLKEM768.Load(),
			NewSessionReceivedMLKEM1024: s.garlic.newSessionReceivedMLKEM1024.Load(),
			ExistingSessionSent:         s.garlic.existingSessionSent.Load(),
			ExistingSessionReceived:     s.garlic.existingSessionReceived.Load(),
			DHStepsSent:                 s.garlic.dhStepsSent.Load(),
			DHStepsReceived:             s.garlic.dhStepsReceived.Load(),
			TunnelClovesForwarded:       s.garlic.tunnelClovesForwarded.Load(),
		},
		SSU2:      SSU2Snapshot{s.ssu2.vectorIOEnabled.Load(), s.ssu2.kernelDropAccounting.Load(), s.ssu2.received.Load(), s.ssu2.enqueued.Load(), s.ssu2.processed.Load(), s.ssu2.receiveQueueDrops.Load(), s.ssu2.kernelDrops.Load(), s.ssu2.sendEnqueued.Load(), s.ssu2.sent.Load(), s.ssu2.sendFailed.Load(), s.ssu2.sendQueueDrops.Load(), s.ssu2.receiveMultiBatches.Load(), s.ssu2.sendMultiBatches.Load(), s.ssu2.ingressQueueDepth.Load(), s.ssu2.egressQueueDepth.Load(), s.ssu2.dispatchDrops.Load()},
		Streaming: StreamingSnapshot{s.streaming.packetsSent.Load(), s.streaming.packetsRetransmitted.Load(), s.streaming.rttSamples.Load(), s.streaming.rttMicrosEWMA.Load()},
		Route:     RouteSnapshot{s.route.migrations.Load(), s.route.failovers.Load(), s.route.upgrades.Load()},
		Process:   processSnapshot(s),
	}
}

func (r *Registry) IncLifecycleStarts() {
	if s := r.metrics(); s != nil {
		s.lifecycle.starts.Add(1)
	}
}
func (r *Registry) IncLifecycleStops() {
	if s := r.metrics(); s != nil {
		s.lifecycle.stops.Add(1)
	}
}
func (r *Registry) IncLifecycleFailures() {
	if s := r.metrics(); s != nil {
		s.lifecycle.failures.Add(1)
	}
}
func (r *Registry) SetLifecycleRunning(v uint64) {
	if s := r.metrics(); s != nil {
		s.lifecycle.running.Store(v)
	}
}
func (r *Registry) SetLifecycleDraining(v uint64) {
	if s := r.metrics(); s != nil {
		s.lifecycle.draining.Store(v)
	}
}
func (r *Registry) IncIngressRecoveredPanics() {
	if s := r.metrics(); s != nil {
		s.lifecycle.ingressPanics.Add(1)
	}
}
func (r *Registry) IncReseedAttempts() {
	if s := r.metrics(); s != nil {
		s.reseed.attempts.Add(1)
	}
}
func (r *Registry) IncReseedSuccesses() {
	if s := r.metrics(); s != nil {
		s.reseed.successes.Add(1)
	}
}
func (r *Registry) IncReseedFailures() {
	if s := r.metrics(); s != nil {
		s.reseed.failures.Add(1)
	}
}
func (r *Registry) AddReseedBytes(v uint64) {
	if s := r.metrics(); s != nil {
		s.reseed.bytes.Add(v)
	}
}
func (r *Registry) SetReseedSources(v uint64) {
	if s := r.metrics(); s != nil {
		s.reseed.sources.Store(v)
	}
}
func (r *Registry) IncTransportConnections() {
	if s := r.metrics(); s != nil {
		s.transport.connections.Add(1)
	}
}
func (r *Registry) IncTransportDisconnections() {
	if s := r.metrics(); s != nil {
		s.transport.disconnections.Add(1)
	}
}
func (r *Registry) IncTransportHandshakeFailures() {
	if s := r.metrics(); s != nil {
		s.transport.handshakeFailures.Add(1)
	}
}
func (r *Registry) AddTransportReceivedBytes(v uint64) {
	if s := r.metrics(); s != nil {
		s.transport.receivedBytes.Add(v)
	}
}
func (r *Registry) AddTransportSentBytes(v uint64) {
	if s := r.metrics(); s != nil {
		s.transport.sentBytes.Add(v)
	}
}
func (r *Registry) SetTransportNTCP2Sessions(v uint64) {
	if s := r.metrics(); s != nil {
		s.transport.ntcp2Sessions.Store(v)
	}
}
func (r *Registry) SetTransportSSU2Sessions(v uint64) {
	if s := r.metrics(); s != nil {
		s.transport.ssu2Sessions.Store(v)
	}
}
func (r *Registry) SetTransportVTLSSessions(v uint64) {
	if s := r.metrics(); s != nil {
		s.transport.vtlsSessions.Store(v)
	}
}
func (r *Registry) SetTransportVQUICSessions(v uint64) {
	if s := r.metrics(); s != nil {
		s.transport.vquicSessions.Store(v)
	}
}
func (r *Registry) IncTransportVTLSHandshakeX25519() {
	if s := r.metrics(); s != nil {
		s.transport.vtlsHandshakeX25519.Add(1)
	}
}
func (r *Registry) IncTransportVTLSHandshakeX25519MLKEM768() {
	if s := r.metrics(); s != nil {
		s.transport.vtlsHandshakeX25519MLKEM768.Add(1)
	}
}
func (r *Registry) IncTransportVQUICHandshakeX25519() {
	if s := r.metrics(); s != nil {
		s.transport.vquicHandshakeX25519.Add(1)
	}
}
func (r *Registry) IncTransportVQUICHandshakeX25519MLKEM768() {
	if s := r.metrics(); s != nil {
		s.transport.vquicHandshakeX25519MLKEM768.Add(1)
	}
}

func (r *Registry) SetTransportVQUICNATMappingKind(v uint64) {
	if s := r.metrics(); s != nil {
		s.transport.vquicNATMappingKind.Store(v)
	}
}

func (r *Registry) IncTransportVQUICObservedAddrRecorded() {
	if s := r.metrics(); s != nil {
		s.transport.vquicObservedAddrRecorded.Add(1)
	}
}

func (r *Registry) IncTransportVQUICDirectPunchAttempts() {
	if s := r.metrics(); s != nil {
		s.transport.vquicDirectPunchAttempts.Add(1)
	}
}

func (r *Registry) IncTransportVQUICDirectPunchSuccess(durationMicros uint64) {
	s := r.metrics()
	if s == nil {
		return
	}
	s.transport.vquicDirectPunchSuccess.Add(1)
	recordEWMA(&s.transport.vquicDirectPunchDurationSamples, &s.transport.vquicDirectPunchDurationMicrosEWMA, durationMicros)
}

func (r *Registry) IncTransportVQUICDirectPunchFailures() {
	if s := r.metrics(); s != nil {
		s.transport.vquicDirectPunchFailures.Add(1)
	}
}
func (r *Registry) IncTransportVQUICPeerTestOK() {
	if s := r.metrics(); s != nil {
		s.transport.vquicPeerTestOK.Add(1)
	}
}
func (r *Registry) IncTransportVQUICPeerTestFirewalled() {
	if s := r.metrics(); s != nil {
		s.transport.vquicPeerTestFirewalled.Add(1)
	}
}
func (r *Registry) IncTransportVQUICPeerTestRejected() {
	if s := r.metrics(); s != nil {
		s.transport.vquicPeerTestRejected.Add(1)
	}
}
func (r *Registry) IncTransportVQUICUnreliableDrops() {
	if s := r.metrics(); s != nil {
		s.transport.vquicUnreliableDrops.Add(1)
	}
}
func (r *Registry) IncTransportRaceAttempts() {
	if s := r.metrics(); s != nil {
		s.transport.raceAttempts.Add(1)
	}
}
func (r *Registry) IncTransportSSU2RaceWins() {
	if s := r.metrics(); s != nil {
		s.transport.ssu2RaceWins.Add(1)
	}
}
func (r *Registry) IncTransportNTCP2RaceWins() {
	if s := r.metrics(); s != nil {
		s.transport.ntcp2RaceWins.Add(1)
	}
}
func (r *Registry) IncTransportSessionReuses() {
	if s := r.metrics(); s != nil {
		s.transport.sessionReuses.Add(1)
	}
}
func (r *Registry) IncTransportSSU2Promotions() {
	if s := r.metrics(); s != nil {
		s.transport.ssu2Promotions.Add(1)
	}
}
func (r *Registry) IncNetDBLookups() {
	if s := r.metrics(); s != nil {
		s.netdb.lookups.Add(1)
	}
}
func (r *Registry) IncNetDBLookupFailures() {
	if s := r.metrics(); s != nil {
		s.netdb.lookupFailures.Add(1)
	}
}
func (r *Registry) IncNetDBStores() {
	if s := r.metrics(); s != nil {
		s.netdb.stores.Add(1)
	}
}
func (r *Registry) IncNetDBStoreFailures() {
	if s := r.metrics(); s != nil {
		s.netdb.storeFailures.Add(1)
	}
}
func (r *Registry) SetNetDBRouters(v uint64) {
	if s := r.metrics(); s != nil {
		s.netdb.routers.Store(v)
	}
}
func (r *Registry) SetNetDBFloodfills(v uint64) {
	if s := r.metrics(); s != nil {
		s.netdb.floodfills.Store(v)
	}
}
func (r *Registry) IncTunnelBuilds() {
	if s := r.metrics(); s != nil {
		s.tunnel.builds.Add(1)
	}
}
func (r *Registry) IncTunnelBuildSuccesses() {
	if s := r.metrics(); s != nil {
		s.tunnel.buildSuccesses.Add(1)
	}
}
func (r *Registry) IncTunnelBuildFailures() {
	if s := r.metrics(); s != nil {
		s.tunnel.buildFailures.Add(1)
	}
}
func (r *Registry) SetTunnelActive(v uint64) {
	if s := r.metrics(); s != nil {
		s.tunnel.active.Store(v)
	}
}
func (r *Registry) SetTunnelExploratoryInboundActive(v uint64) {
	if s := r.metrics(); s != nil {
		s.tunnel.exploratoryInbound.Store(v)
	}
}
func (r *Registry) SetTunnelExploratoryOutboundActive(v uint64) {
	if s := r.metrics(); s != nil {
		s.tunnel.exploratoryOutbound.Store(v)
	}
}
func (r *Registry) SetTunnelClientInboundActive(v uint64) {
	if s := r.metrics(); s != nil {
		s.tunnel.clientInbound.Store(v)
	}
}
func (r *Registry) SetTunnelClientOutboundActive(v uint64) {
	if s := r.metrics(); s != nil {
		s.tunnel.clientOutbound.Store(v)
	}
}
func (r *Registry) SetTunnelParticipatingActive(v uint64) {
	if s := r.metrics(); s != nil {
		s.tunnel.participatingActive.Store(v)
	}
}
func (r *Registry) IncTunnelParticipatingForwarded() {
	if s := r.metrics(); s != nil {
		s.tunnel.participatingForwarded.Add(1)
	}
}
func (r *Registry) IncTunnelParticipatingDropped() {
	if s := r.metrics(); s != nil {
		s.tunnel.participatingDropped.Add(1)
	}
}
func (r *Registry) IncTunnelBuildSuccess(owner TunnelOwner, direction TunnelDirection) {
	metrics := r.metrics()
	if metrics == nil {
		return
	}
	switch {
	case owner == TunnelOwnerClient && direction == TunnelDirectionInbound:
		metrics.tunnel.clientInboundSuccesses.Add(1)
	case owner == TunnelOwnerClient:
		metrics.tunnel.clientOutboundSuccesses.Add(1)
	case direction == TunnelDirectionInbound:
		metrics.tunnel.exploratoryInboundSuccesses.Add(1)
	default:
		metrics.tunnel.exploratoryOutboundSuccesses.Add(1)
	}
}
func (r *Registry) AddTunnelBuildTimeouts(owner TunnelOwner, direction TunnelDirection, count uint64) {
	metrics := r.metrics()
	if metrics == nil {
		return
	}
	switch {
	case owner == TunnelOwnerClient && direction == TunnelDirectionInbound:
		metrics.tunnel.clientInboundTimeouts.Add(count)
	case owner == TunnelOwnerClient:
		metrics.tunnel.clientOutboundTimeouts.Add(count)
	case direction == TunnelDirectionInbound:
		metrics.tunnel.exploratoryInboundTimeouts.Add(count)
	default:
		metrics.tunnel.exploratoryOutboundTimeouts.Add(count)
	}
}
func (r *Registry) IncAdmissionAllowed() {
	if s := r.metrics(); s != nil {
		s.admission.allowed.Add(1)
	}
}
func (r *Registry) IncAdmissionRejected() {
	if s := r.metrics(); s != nil {
		s.admission.rejected.Add(1)
	}
}
func (r *Registry) SetAdmissionInFlight(v uint64) {
	if s := r.metrics(); s != nil {
		s.admission.inFlight.Store(v)
	}
}
func (r *Registry) IncProxyRequests() {
	if s := r.metrics(); s != nil {
		s.proxy.requests.Add(1)
	}
}
func (r *Registry) IncProxyFailures() {
	if s := r.metrics(); s != nil {
		s.proxy.failures.Add(1)
	}
}
func (r *Registry) SetProxyActive(v uint64) {
	if s := r.metrics(); s != nil {
		s.proxy.active.Store(v)
	}
}
func (r *Registry) IncControlRequests() {
	if s := r.metrics(); s != nil {
		s.control.requests.Add(1)
	}
}
func (r *Registry) IncControlFailures() {
	if s := r.metrics(); s != nil {
		s.control.failures.Add(1)
	}
}
func (r *Registry) SetControlActive(v uint64) {
	if s := r.metrics(); s != nil {
		s.control.active.Store(v)
	}
}
func (r *Registry) SetBootstrapStage(v uint64) {
	if s := r.metrics(); s != nil {
		s.bootstrap.stage.Store(v)
	}
}
func (r *Registry) BootstrapStage() uint64 {
	if s := r.metrics(); s != nil {
		return s.bootstrap.stage.Load()
	}
	return 0
}
func (r *Registry) SetRouterReachable(v uint64) {
	if s := r.metrics(); s != nil {
		s.bootstrap.routerReachable.Store(v)
	}
}
func (r *Registry) IncPublicationRouterInfoSuccesses() {
	if s := r.metrics(); s != nil {
		s.publication.routerInfoSuccesses.Add(1)
	}
}
func (r *Registry) PublicationRouterInfoSuccesses() uint64 {
	if s := r.metrics(); s != nil {
		return s.publication.routerInfoSuccesses.Load()
	}
	return 0
}
func (r *Registry) IncPublicationLeaseSet2Successes() {
	if s := r.metrics(); s != nil {
		s.publication.leaseSet2Successes.Add(1)
	}
}
func (r *Registry) PublicationLeaseSet2Successes() uint64 {
	if s := r.metrics(); s != nil {
		return s.publication.leaseSet2Successes.Load()
	}
	return 0
}
func (r *Registry) IncSAMUDPInvalid() {
	if s := r.metrics(); s != nil {
		s.sam.udpInvalid.Add(1)
	}
}
func (r *Registry) IncSAMUDPBackpressureRejected() {
	if s := r.metrics(); s != nil {
		s.sam.udpBackpressure.Add(1)
	}
}
func (r *Registry) IncSAMProtocolFailures() {
	if s := r.metrics(); s != nil {
		s.sam.protocolFailures.Add(1)
	}
}
func (r *Registry) IncPublicationAttempts() {
	if s := r.metrics(); s != nil {
		s.publication.attempts.Add(1)
	}
}
func (r *Registry) IncPublicationSendFailures() {
	if s := r.metrics(); s != nil {
		s.publication.sendFailures.Add(1)
	}
}
func (r *Registry) IncPublicationTimeouts() {
	if s := r.metrics(); s != nil {
		s.publication.timeouts.Add(1)
	}
}
func (r *Registry) IncGarlicECIESNewSessionSent() {
	if s := r.metrics(); s != nil {
		s.garlic.newSessionSent.Add(1)
	}
}
func (r *Registry) IncGarlicECIESNewSessionSentByType(cryptoType uint16) {
	s := r.metrics()
	if s == nil {
		return
	}
	switch cryptoType {
	case 4:
		s.garlic.newSessionSentX25519.Add(1)
	case 6:
		s.garlic.newSessionSentMLKEM768.Add(1)
	case 7:
		s.garlic.newSessionSentMLKEM1024.Add(1)
	}
}
func (r *Registry) IncGarlicECIESNewSessionReceived() {
	if s := r.metrics(); s != nil {
		s.garlic.newSessionReceived.Add(1)
	}
}
func (r *Registry) IncGarlicECIESNewSessionReceivedByType(cryptoType uint16) {
	s := r.metrics()
	if s == nil {
		return
	}
	switch cryptoType {
	case 4:
		s.garlic.newSessionReceivedX25519.Add(1)
	case 6:
		s.garlic.newSessionReceivedMLKEM768.Add(1)
	case 7:
		s.garlic.newSessionReceivedMLKEM1024.Add(1)
	}
}
func (r *Registry) IncGarlicECIESExistingSessionSent() {
	if s := r.metrics(); s != nil {
		s.garlic.existingSessionSent.Add(1)
	}
}
func (r *Registry) IncGarlicECIESExistingSessionReceived() {
	if s := r.metrics(); s != nil {
		s.garlic.existingSessionReceived.Add(1)
	}
}
func (r *Registry) IncGarlicECIESDHStepsSent() {
	if s := r.metrics(); s != nil {
		s.garlic.dhStepsSent.Add(1)
	}
}
func (r *Registry) IncGarlicECIESDHStepsReceived() {
	if s := r.metrics(); s != nil {
		s.garlic.dhStepsReceived.Add(1)
	}
}
func (r *Registry) IncGarlicTunnelClovesForwarded() {
	if s := r.metrics(); s != nil {
		s.garlic.tunnelClovesForwarded.Add(1)
	}
}
func (r *Registry) SetSSU2VectorIOEnabled(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.vectorIOEnabled.Store(v)
	}
}
func (r *Registry) SetSSU2KernelDropAccounting(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.kernelDropAccounting.Store(v)
	}
}
func (r *Registry) AddSSU2ReceivedDatagrams(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.received.Add(v)
	}
}
func (r *Registry) AddSSU2EnqueuedDatagrams(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.enqueued.Add(v)
	}
}
func (r *Registry) AddSSU2ProcessedDatagrams(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.processed.Add(v)
	}
}
func (r *Registry) AddSSU2ReceiveQueueDrops(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.receiveQueueDrops.Add(v)
	}
}
func (r *Registry) AddSSU2KernelDrops(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.kernelDrops.Add(v)
	}
}
func (r *Registry) AddSSU2SendEnqueuedDatagrams(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.sendEnqueued.Add(v)
	}
}
func (r *Registry) AddSSU2SentDatagrams(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.sent.Add(v)
	}
}
func (r *Registry) AddSSU2SendFailedDatagrams(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.sendFailed.Add(v)
	}
}
func (r *Registry) AddSSU2SendQueueDrops(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.sendQueueDrops.Add(v)
	}
}
func (r *Registry) IncSSU2ReceiveMultiBatches() {
	if s := r.metrics(); s != nil {
		s.ssu2.receiveMultiBatches.Add(1)
	}
}
func (r *Registry) IncSSU2SendMultiBatches() {
	if s := r.metrics(); s != nil {
		s.ssu2.sendMultiBatches.Add(1)
	}
}
func (r *Registry) SetSSU2IngressQueueDepth(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.ingressQueueDepth.Store(v)
	}
}
func (r *Registry) SetSSU2EgressQueueDepth(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.egressQueueDepth.Store(v)
	}
}
func (r *Registry) IncSSU2IngressQueueDepth() {
	if s := r.metrics(); s != nil {
		s.ssu2.ingressQueueDepth.Add(1)
	}
}
func (r *Registry) DecSSU2IngressQueueDepth() {
	if s := r.metrics(); s != nil {
		s.ssu2.ingressQueueDepth.Add(^uint64(0))
	}
}
func (r *Registry) IncSSU2EgressQueueDepth() {
	if s := r.metrics(); s != nil {
		s.ssu2.egressQueueDepth.Add(1)
	}
}
func (r *Registry) DecSSU2EgressQueueDepth() {
	if s := r.metrics(); s != nil {
		s.ssu2.egressQueueDepth.Add(^uint64(0))
	}
}
func (r *Registry) AddSSU2DispatchDrops(v uint64) {
	if s := r.metrics(); s != nil {
		s.ssu2.dispatchDrops.Add(v)
	}
}
func (r *Registry) IncTunnelProbeSent() {
	if s := r.metrics(); s != nil {
		s.tunnel.probeSent.Add(1)
	}
}
func (r *Registry) IncTunnelProbeSuccess(rttMicros uint64) {
	s := r.metrics()
	if s == nil {
		return
	}
	s.tunnel.probeSuccess.Add(1)
	recordEWMA(&s.tunnel.probeRTTSamples, &s.tunnel.probeRTTMicrosEWMA, rttMicros)
}
func (r *Registry) IncTunnelProbeTimeout() {
	if s := r.metrics(); s != nil {
		s.tunnel.probeTimeout.Add(1)
	}
}
func (r *Registry) AddStreamingPacketsSent(v uint64) {
	if s := r.metrics(); s != nil {
		s.streaming.packetsSent.Add(v)
	}
}
func (r *Registry) AddStreamingPacketsRetransmitted(v uint64) {
	if s := r.metrics(); s != nil {
		s.streaming.packetsRetransmitted.Add(v)
	}
}
func (r *Registry) RecordStreamingRTTMicros(rttMicros uint64) {
	s := r.metrics()
	if s == nil {
		return
	}
	recordEWMA(&s.streaming.rttSamples, &s.streaming.rttMicrosEWMA, rttMicros)
}
func (r *Registry) IncRouteMigrationFailover() {
	s := r.metrics()
	if s == nil {
		return
	}
	s.route.migrations.Add(1)
	s.route.failovers.Add(1)
}
func (r *Registry) IncRouteMigrationUpgrade() {
	s := r.metrics()
	if s == nil {
		return
	}
	s.route.migrations.Add(1)
	s.route.upgrades.Add(1)
}

func recordEWMA(samples, ewma *atomic.Uint64, sample uint64) {
	samples.Add(1)
	for {
		prev := ewma.Load()
		var next uint64
		if prev == 0 {
			next = sample
		} else {
			next = (prev/8)*7 + sample/8 + ((prev%8)*7+sample%8)/8
		}
		if ewma.CompareAndSwap(prev, next) {
			return
		}
	}
}
