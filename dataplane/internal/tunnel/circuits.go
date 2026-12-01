package tunnel

import (
	"context"

	"gosuda.org/ivnp/foundation"
)

// CircuitToken identifies one installation, not a reusable wire tunnel ID.
// Tokens are runtime-scoped and cannot be manufactured by control-plane callers.
type CircuitToken struct {
	gen       uint64
	id        uint32
	runtimeID uint32
}

func (t CircuitToken) validFor(runtimeID uint32) bool {
	return t.id != 0 && t.gen != 0 && t.runtimeID != 0 && t.runtimeID == runtimeID
}

// CircuitInfo is an immutable inspection snapshot without forwarding secrets.
type CircuitInfo struct {
	FirstHop  foundation.Hash
	Token     CircuitToken
	Owner     foundation.Hash
	ExpiresAt uint64
	Forward   *Forward
}

// CircuitRuntime is the control plane's circuit programming and probe boundary.
// Registration rejects occupied IDs; replacement and removal require the exact
// installation token. Packet processing never calls back into build policy.
type CircuitRuntime interface {
	RegisterOutbound(OutboundCircuit) (CircuitToken, error)
	RegisterInbound(InboundCircuit) (CircuitToken, error)
	RemoveCircuit(CircuitToken) bool
	InspectCircuit(uint32) (CircuitInfo, bool)
	Expire(uint64) int
	OutboundActivity(uint32) (uint64, bool)
	InboundActivity(uint32) (uint64, bool)
	SendBlockPrepared(context.Context, CircuitToken, Block) error
}

func setInlineTransforms(inline *[inlineTransformCap]LayerCipher, src []LayerCipher) []LayerCipher {
	if len(src) == 0 {
		return nil
	}
	if len(src) <= len(inline) {
		n := copy(inline[:], src)
		return inline[:n]
	}
	copied := make([]LayerCipher, len(src))
	copy(copied, src)
	return copied
}

func wipeTransforms(transforms []LayerCipher, inline *[inlineTransformCap]LayerCipher) {
	for i := range transforms {
		transforms[i].ReleaseSensitive()
	}
	clear(transforms)
	clear(inline[:])
}

func (h *inboundCircuitHot) wipeSensitive() {
	wipeTransforms(h.transforms, &h.inlineTransforms)
	h.transforms = nil
	if h.endpoint != nil {
		h.endpoint.Expire(^uint64(0))
		h.endpoint = nil
	}
	h.local = nil
	h.activity.Store(0)
	h.expiresAt = 0
	h.gen = 0
	h.forwardPeer = foundation.Hash{}
	h.forwardTunnelID = 0
	h.hasForward = false
	h.zeroHop = false
	h.participating = false
}

func (h *outboundCircuitHot) wipeSensitive() {
	wipeTransforms(h.transforms, &h.inlineTransforms)
	h.transforms = nil
	h.local = nil
	h.activity.Store(0)
	h.expiresAt = 0
	h.gen = 0
	h.firstHop = foundation.Hash{}
	h.nextTunnelID = 0
	h.zeroHop = false
	h.participating = false
}

// +checklocksread:s.mu
func (s *circuitShard) inboundHotSlot(idx uint32) *inboundCircuitHot {
	return &s.inboundHot[idx>>circuitChunkShift][idx&circuitChunkMask]
}

// +checklocksread:s.mu
func (s *circuitShard) inboundColdSlot(idx uint32) *inboundCircuitCold {
	return &s.inboundCold[idx>>circuitChunkShift][idx&circuitChunkMask]
}

// +checklocksread:s.mu
func (s *circuitShard) outboundHotSlot(idx uint32) *outboundCircuitHot {
	return &s.outboundHot[idx>>circuitChunkShift][idx&circuitChunkMask]
}

// +checklocksread:s.mu
func (s *circuitShard) outboundColdSlot(idx uint32) *outboundCircuitCold {
	return &s.outboundCold[idx>>circuitChunkShift][idx&circuitChunkMask]
}

// +checklocks:s.mu
func (s *circuitShard) allocInboundLocked() (uint32, *inboundCircuitHot, *inboundCircuitCold) {
	var idx uint32
	if n := len(s.inboundFree); n != 0 {
		idx = s.inboundFree[n-1]
		s.inboundFree = s.inboundFree[:n-1]
	} else {
		idx = s.inboundLen
		s.inboundLen++
		if int(idx>>circuitChunkShift) >= len(s.inboundHot) {
			s.inboundHot = append(s.inboundHot, new([circuitChunkSize]inboundCircuitHot))
			s.inboundCold = append(s.inboundCold, new([circuitChunkSize]inboundCircuitCold))
		}
	}
	return idx, s.inboundHotSlot(idx), s.inboundColdSlot(idx)
}

// +checklocks:s.mu
func (s *circuitShard) allocOutboundLocked() (uint32, *outboundCircuitHot, *outboundCircuitCold) {
	var idx uint32
	if n := len(s.outboundFree); n != 0 {
		idx = s.outboundFree[n-1]
		s.outboundFree = s.outboundFree[:n-1]
	} else {
		idx = s.outboundLen
		s.outboundLen++
		if int(idx>>circuitChunkShift) >= len(s.outboundHot) {
			s.outboundHot = append(s.outboundHot, new([circuitChunkSize]outboundCircuitHot))
			s.outboundCold = append(s.outboundCold, new([circuitChunkSize]outboundCircuitCold))
		}
	}
	return idx, s.outboundHotSlot(idx), s.outboundColdSlot(idx)
}

// +checklocks:s.mu
func (s *circuitShard) retireInboundLocked(idx uint32) {
	hot := s.inboundHotSlot(idx)
	s.inboundColdSlot(idx).retired = true
	if hot.refs.Add(-1) != 0 {
		return
	}
	hot.wipeSensitive()
	s.recycleInboundDrainedLocked(idx)
}

// +checklocks:s.mu
func (s *circuitShard) retireOutboundLocked(idx uint32) {
	hot := s.outboundHotSlot(idx)
	s.outboundColdSlot(idx).retired = true
	if hot.refs.Add(-1) != 0 {
		return
	}
	hot.wipeSensitive()
	s.recycleOutboundDrainedLocked(idx)
}

// +checklocks:s.mu
func (s *circuitShard) recycleInboundDrainedLocked(idx uint32) {
	*s.inboundColdSlot(idx) = inboundCircuitCold{drained: true}
	s.inboundFree = append(s.inboundFree, idx)
}

// +checklocks:s.mu
func (s *circuitShard) recycleOutboundDrainedLocked(idx uint32) {
	*s.outboundColdSlot(idx) = outboundCircuitCold{drained: true}
	s.outboundFree = append(s.outboundFree, idx)
}

func (r *Runtime) releaseInbound(shard *circuitShard, idx uint32, hot *inboundCircuitHot) {
	if hot.refs.Add(-1) != 0 {
		return
	}
	r.drainInbound(shard, idx, hot)
}

func (r *Runtime) drainInbound(shard *circuitShard, idx uint32, hot *inboundCircuitHot) {
	hot.wipeSensitive()
	shard.mu.Lock()
	shard.recycleInboundDrainedLocked(idx)
	shard.mu.Unlock()
}

func (r *Runtime) releaseOutbound(shard *circuitShard, idx uint32, hot *outboundCircuitHot) {
	if hot.refs.Add(-1) != 0 {
		return
	}
	r.drainOutbound(shard, idx, hot)
}

func (r *Runtime) drainOutbound(shard *circuitShard, idx uint32, hot *outboundCircuitHot) {
	hot.wipeSensitive()
	shard.mu.Lock()
	shard.recycleOutboundDrainedLocked(idx)
	shard.mu.Unlock()
}

// InspectCircuit includes expired installations until maintenance retires them.
func (r *Runtime) InspectCircuit(id uint32) (CircuitInfo, bool) {
	if r == nil || id == 0 {
		return CircuitInfo{}, false
	}
	shard := r.shard(id)
	shard.mu.RLock()
	defer shard.mu.RUnlock()
	if idx, ok := shard.inboundIdx[id]; ok {
		hot := shard.inboundHotSlot(idx)
		cold := shard.inboundColdSlot(idx)
		info := CircuitInfo{
			Token:     CircuitToken{gen: hot.gen, id: id, runtimeID: r.runtimeID},
			Owner:     cold.owner,
			ExpiresAt: hot.expiresAt,
		}
		if hot.hasForward {
			forward := Forward{Peer: hot.forwardPeer, TunnelID: hot.forwardTunnelID}
			info.Forward = &forward
		}
		return info, true
	}
	if idx, ok := shard.outboundIdx[id]; ok {
		hot := shard.outboundHotSlot(idx)
		cold := shard.outboundColdSlot(idx)
		return CircuitInfo{
			Token:     CircuitToken{gen: hot.gen, id: id, runtimeID: r.runtimeID},
			Owner:     cold.owner,
			ExpiresAt: hot.expiresAt,
			FirstHop:  hot.firstHop,
		}, true
	}
	return CircuitInfo{}, false
}

// ReplaceOutbound atomically replaces a live installation without changing its
// owner or wire ID. Already admitted packets finish on the retired generation.
func (r *Runtime) ReplaceOutbound(token CircuitToken, circuit OutboundCircuit) (CircuitToken, error) {
	if r == nil || token.id != circuit.ID || !token.validFor(r.runtimeID) {
		return CircuitToken{}, ErrCircuitNotFound
	}
	return r.installOutbound(circuit, token)
}

// ReplaceInbound requires a fresh endpoint so fragments cannot cross generations.
func (r *Runtime) ReplaceInbound(token CircuitToken, circuit InboundCircuit) (CircuitToken, error) {
	if r == nil || token.id != circuit.ID || !token.validFor(r.runtimeID) {
		return CircuitToken{}, ErrCircuitNotFound
	}
	return r.installInbound(circuit, token)
}
