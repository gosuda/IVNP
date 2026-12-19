package tunnel

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/internal/packet"
	"gosuda.org/ivnp/internal/pool"
)

const (
	// TunnelPayloadLen is the fixed encrypted tunnel block carried by an I2NP
	// TunnelData message. The cleartext layout is IV || checksum || nonzero
	// padding || zero delimiter || delivery blocks.
	TunnelPayloadLen  = foundation.I2NPTunnelDataPayloadLen
	tunnelIVLen       = 16
	tunnelChecksumLen = 4
	maxBlockBytes     = TunnelPayloadLen - tunnelIVLen - tunnelChecksumLen - 1
)

var (
	ErrGatewayPayload = errors.New("tunnel: invalid tunnel gateway payload")
	ErrGatewayBlock   = errors.New("tunnel: invalid tunnel gateway block")
	ErrGatewayOutput  = errors.New("tunnel: insufficient tunnel gateway output storage")
)

// Gateway packs delivery blocks into fixed-size TunnelData messages. Padding is
// supplied by the caller so an application can source it from its tunnel
// cryptographic context. A nil padding reader uses a pooled ChaCha8 stream
// seeded from crypto/rand.Reader (or crypto/rand.Reader directly under dst).
type Gateway struct {
	padding io.Reader
}

func NewGateway(padding io.Reader) *Gateway {
	return &Gateway{padding: padding}
}

// Encode writes one complete *unencrypted* I2NP TunnelData payload into dst.
// Its 1,024-byte tunnel region follows i2pd's layout: an IV, the four-byte
// SHA-256 checksum of delivery blocks plus IV, nonzero padding, a zero
// delimiter, and delivery blocks. A circuit applies layer transforms to
// out[4:] only after this method returns.
func (g *Gateway) Encode(tunnelID uint32, blocks []Block, dst *packet.Buffer) error {
	if tunnelID == 0 {
		return foundation.I2NPErrInvalidTunnelID
	}
	if dst == nil {
		return ErrGatewayOutput
	}
	available, ok := dst.AvailablePayload()
	if !ok || available < foundation.I2NPTunnelDataMessageLen {
		return ErrGatewayOutput
	}

	n := 0
	for _, block := range blocks {
		m, err := blockLen(block)
		if err != nil || m > maxBlockBytes-n {
			return ErrGatewayBlock
		}
		n += m
	}

	out, ok := dst.Append(foundation.I2NPTunnelDataMessageLen)
	if !ok {
		return ErrGatewayOutput
	}
	binary.BigEndian.PutUint32(out[:4], tunnelID)
	data := out[4:]
	prefix := data[:len(data)-n-1]
	padding := data[tunnelIVLen+tunnelChecksumLen : len(data)-n-1]
	// Include the checksum gap in one entropy read for custom/DST readers, then overwrite it below.
	if g != nil && g.padding != nil {
		if _, err := io.ReadFull(g.padding, prefix); err != nil {
			dst.RollbackAppend(foundation.I2NPTunnelDataMessageLen)
			return err
		}
		normalizeNonZero(padding)
	} else if err := fillGatewayFrame(prefix); err != nil {
		dst.RollbackAppend(foundation.I2NPTunnelDataMessageLen)
		return err
	}
	blocksStart := tunnelIVLen + tunnelChecksumLen + len(padding) + 1
	data[blocksStart-1] = 0
	encoded := data[blocksStart:]
	offset := 0
	for _, block := range blocks {
		m, _ := marshalBlock(encoded[offset:], block)
		offset += m
	}
	checksum := tunnelChecksum(encoded, data[:tunnelIVLen])
	copy(data[tunnelIVLen:tunnelIVLen+tunnelChecksumLen], checksum[:tunnelChecksumLen])
	return nil
}

// Fragment splits block into initial and follow-on blocks and writes each in a
// separate fixed-size TunnelData payload. dst is caller-owned and may contain
// more buffers than required; the returned count identifies the buffers written.
func (g *Gateway) Fragment(tunnelID uint32, block Block, dst []*packet.Buffer) (int, error) {
	if tunnelID == 0 {
		return 0, foundation.I2NPErrInvalidTunnelID
	}
	if block.FollowOn || block.Delivery > DeliveryRouter || len(block.Data) == 0 || len(block.Data) > foundation.I2NPI2PDMaxPayload {
		return 0, ErrGatewayBlock
	}

	singleHeader, err := firstBlockLen(block, false)
	if err != nil {
		return 0, err
	}
	if len(block.Data) <= maxBlockBytes-singleHeader {
		block.Last = true
		if len(dst) == 0 {
			return 0, ErrGatewayOutput
		}
		return 1, g.Encode(tunnelID, []Block{block}, dst[0])
	}

	firstHeader, err := firstBlockLen(block, true)
	if err != nil {
		return 0, err
	}
	firstData := maxBlockBytes - firstHeader
	needed := 1 + (len(block.Data)-firstData+maxBlockBytes-7-1)/(maxBlockBytes-7)
	if needed > 64 || len(dst) < needed {
		return 0, ErrGatewayOutput
	}

	if block.MessageID == 0 {
		var encoded [4]byte
		if g != nil && g.padding != nil {
			if err := readNonZero(g.padding, encoded[:]); err != nil {
				return 0, err
			}
		} else if err := fillGatewayMessageID(encoded[:]); err != nil {
			return 0, err
		}
		block.MessageID = binary.BigEndian.Uint32(encoded[:])
	}

	first := block
	first.Last = false
	first.Data = block.Data[:firstData]
	if err := g.Encode(tunnelID, []Block{first}, dst[0]); err != nil {
		return 0, err
	}

	offset := firstData
	for fragment := 1; offset < len(block.Data); fragment++ {
		end := min(offset+maxBlockBytes-7, len(block.Data))
		follow := Block{
			FollowOn:  true,
			MessageID: block.MessageID,
			Fragment:  uint8(fragment),
			Last:      end == len(block.Data),
			Data:      block.Data[offset:end],
		}
		if err := g.Encode(tunnelID, []Block{follow}, dst[fragment]); err != nil {
			return fragment, err
		}
		offset = end
	}
	return needed, nil
}

func readNonZero(reader io.Reader, dst []byte) error {
	if _, err := io.ReadFull(reader, dst); err != nil {
		return err
	}
	normalizeNonZero(dst)
	return nil
}

func normalizeNonZero(dst []byte) {
	for i := range dst {
		if dst[i] == 0 {
			// Replacing zero keeps padding nonzero without an unbounded retry
			// loop when the caller supplies a deterministic reader.
			dst[i] = 1
		}
	}
}

func tunnelChecksum(blocks, iv []byte) [sha256.Size]byte {
	var input [TunnelPayloadLen + tunnelIVLen]byte
	n := copy(input[:], blocks)
	n += copy(input[n:], iv)
	return sha256.Sum256(input[:n])
}

func firstBlockLen(block Block, fragmented bool) (int, error) {
	if block.Delivery > DeliveryRouter || block.FollowOn {
		return 0, ErrGatewayBlock
	}
	n := 1 + 2
	switch block.Delivery {
	case DeliveryTunnel:
		if block.TunnelID == 0 {
			return 0, ErrGatewayBlock
		}
		n += 36
	case DeliveryRouter:
		n += 32
	}
	if fragmented {
		n += 4
	}
	return n, nil
}

func blockLen(block Block) (int, error) {
	if len(block.Data) == 0 || len(block.Data) > 1<<16-1 {
		return 0, ErrGatewayBlock
	}
	if block.FollowOn {
		if block.Fragment == 0 || block.Fragment > 63 {
			return 0, ErrGatewayBlock
		}
		return 1 + 4 + 2 + len(block.Data), nil
	}
	n, err := firstBlockLen(block, !block.Last)
	if err != nil {
		return 0, err
	}
	return n + len(block.Data), nil
}

func marshalBlock(dst []byte, block Block) (int, error) {
	n, err := blockLen(block)
	if err != nil || len(dst) < n {
		return 0, ErrGatewayBlock
	}
	if block.FollowOn {
		dst[0] = 0x80 | block.Fragment<<1
		if block.Last {
			dst[0] |= 1
		}
		binary.BigEndian.PutUint32(dst[1:5], block.MessageID)
		binary.BigEndian.PutUint16(dst[5:7], uint16(len(block.Data)))
		copy(dst[7:], block.Data)
		return n, nil
	}

	fragmented := !block.Last
	flag := byte(block.Delivery << 5)
	if fragmented {
		flag |= 0x08
	}
	dst[0] = flag
	off := 1
	switch block.Delivery {
	case DeliveryTunnel:
		binary.BigEndian.PutUint32(dst[off:off+4], block.TunnelID)
		copy(dst[off+4:off+36], block.Gateway[:])
		off += 36
	case DeliveryRouter:
		copy(dst[off:off+32], block.Gateway[:])
		off += 32
	}
	if fragmented {
		binary.BigEndian.PutUint32(dst[off:off+4], block.MessageID)
		off += 4
	}
	binary.BigEndian.PutUint16(dst[off:off+2], uint16(len(block.Data)))
	off += 2
	copy(dst[off:], block.Data)
	return n, nil
}

// Endpoint parses a decrypted TunnelData payload. Complete unfragmented blocks
// alias payload; reassembled messages are newly allocated by Parse or backed
// by pooled leases when called via ParseLeased.
//
// Lock hierarchy: Reassembler.mu.
type Endpoint struct {
	reasm     Reassembler
	installed atomic.Bool
}

type blockBatch struct {
	blocks []Block
	leases []*pool.Lease
}

func NewEndpoint(maxEntries, maxMessage int) *Endpoint {
	if maxEntries <= 0 {
		maxEntries = defaultReassemblerEntries
	}
	if maxMessage <= 0 {
		maxMessage = defaultReassemblerMaxSize
	}
	endpoint := &Endpoint{
		reasm: Reassembler{
			maxEntries: maxEntries,
			maxMessage: maxMessage,
			entries:    make(map[uint32]*partial),
		},
	}
	endpoint.reasm.partialPool.New = func() any { return new(partial) }
	return endpoint
}

// Parse reads a complete 1028-byte I2NP TunnelData payload and writes completed
// deliveries to out. nowMillis timestamps incomplete reassemblies. It returns
// ErrGatewayOutput if out cannot hold all completed deliveries. Follow-on
// fragments may arrive before their initial fragment; no delivery is emitted
// until both delivery metadata and every fragment are present.
func (e *Endpoint) Parse(payload []byte, out []Block, nowMillis uint64) (int, error) {
	_, _, _, n, err := e.parseInto(payload, out, nil, nowMillis, nil)
	return n, err
}

// ParseLeased reads a complete 1028-byte I2NP TunnelData payload and writes
// completed deliveries to out. Reassembled fragmented messages are backed by
// pooled leases recorded in the matching slot of leases (which must have
// len(leases) >= len(out)); unfragmented deliveries alias payload and leave
// leases[i] nil. Callers must call ReleaseSensitive on every non-nil leases[i]
// up to the returned count once out[i].Data is no longer referenced.
func (e *Endpoint) ParseLeased(payload []byte, out []Block, leases []*pool.Lease, nowMillis uint64) (int, error) {
	if len(leases) < len(out) {
		return 0, ErrGatewayOutput
	}
	_, _, _, n, err := e.parseInto(payload, out, leases, nowMillis, nil)
	return n, err
}

func (e *Endpoint) parseInto(payload []byte, out []Block, leases []*pool.Lease, nowMillis uint64, overflow *sync.Pool) ([]Block, []*pool.Lease, *blockBatch, int, error) {
	message, err := foundation.I2NPParseTunnelData(payload)
	if err != nil {
		return out, leases, nil, 0, err
	}
	data := message.Data
	if len(data) != TunnelPayloadLen {
		return out, leases, nil, 0, ErrGatewayPayload
	}
	checksum := data[tunnelIVLen : tunnelIVLen+tunnelChecksumLen]
	iv := data[:tunnelIVLen]
	start := tunnelIVLen + tunnelChecksumLen
	for start < len(data) && data[start] != 0 {
		start++
	}
	if start == len(data) {
		return out, leases, nil, 0, ErrGatewayPayload
	}
	blocks := data[start+1:]
	expected := tunnelChecksum(blocks, iv)
	if subtle.ConstantTimeCompare(checksum, expected[:tunnelChecksumLen]) != 1 {
		return out, leases, nil, 0, ErrGatewayPayload
	}
	it := NewBlockIterator(blocks)
	var pooled *blockBatch
	n := 0
	for {
		block, ok, err := it.Next()
		if err != nil {
			return out, leases, pooled, n, err
		}
		if !ok {
			return out, leases, pooled, n, nil
		}
		if !block.FollowOn && block.Last {
			if n == len(out) {
				var grew bool
				out, leases, pooled, grew = growBlockOutput(out, leases, pooled, n, overflow)
				if !grew {
					return out, leases, pooled, n, ErrGatewayOutput
				}
			}
			out[n] = block
			if leases != nil {
				leases[n] = nil
			}
			n++
			continue
		}
		return e.parseFragmentedInto(block, &it, out, leases, pooled, n, nowMillis, overflow)
	}
}

func growBlockOutput(out []Block, leases []*pool.Lease, pooled *blockBatch, n int, overflow *sync.Pool) ([]Block, []*pool.Lease, *blockBatch, bool) {
	if pooled != nil || overflow == nil {
		return out, leases, pooled, false
	}
	batch := overflow.Get().(*blockBatch)
	if len(batch.blocks) <= n || (leases != nil && len(batch.leases) < len(batch.blocks)) {
		overflow.Put(batch)
		return out, leases, nil, false
	}
	copy(batch.blocks[:n], out[:n])
	clear(out[:n])
	if leases != nil {
		copy(batch.leases[:n], leases[:n])
		clear(leases[:n])
		return batch.blocks, batch.leases, batch, true
	}
	return batch.blocks, nil, batch, true
}

// +checklocksexclude:e.reasm.mu
func (e *Endpoint) parseFragmentedInto(block Block, it *BlockIterator, out []Block, leases []*pool.Lease, pooled *blockBatch, n int, nowMillis uint64, overflow *sync.Pool) ([]Block, []*pool.Lease, *blockBatch, int, error) {
	e.reasm.mu.Lock()
	defer e.reasm.mu.Unlock()
	for {
		var err error
		out, leases, pooled, n, err = e.appendFragmentedBlockLocked(block, out, leases, pooled, n, nowMillis, overflow)
		if err != nil {
			return out, leases, pooled, n, err
		}
		var ok bool
		block, ok, err = it.Next()
		if err != nil {
			return out, leases, pooled, n, err
		}
		if !ok {
			return out, leases, pooled, n, nil
		}
	}
}

// +checklocks:e.reasm.mu
func (e *Endpoint) appendFragmentedBlockLocked(block Block, out []Block, leases []*pool.Lease, pooled *blockBatch, n int, nowMillis uint64, overflow *sync.Pool) ([]Block, []*pool.Lease, *blockBatch, int, error) {
	if !block.FollowOn && block.Last {
		if n == len(out) {
			var grew bool
			out, leases, pooled, grew = growBlockOutput(out, leases, pooled, n, overflow)
			if !grew {
				return out, leases, pooled, n, ErrGatewayOutput
			}
		}
		out[n] = block
		if leases != nil {
			leases[n] = nil
		}
		return out, leases, pooled, n + 1, nil
	}
	leased := leases != nil
	var (
		complete []byte
		lease    *pool.Lease
		meta     deliveryMeta
		done     bool
		err      error
	)
	if block.FollowOn {
		if block.Fragment == 0 {
			return out, leases, pooled, n, ErrGatewayBlock
		}
		complete, lease, meta, done, err = e.reasm.addBlockLocked(
			Fragment{MessageID: block.MessageID, Number: block.Fragment, Last: block.Last, Data: block.Data},
			nil, true, leased, nowMillis,
		)
	} else {
		initialMeta := deliveryMeta{
			gateway:   block.Gateway,
			tunnelID:  block.TunnelID,
			messageID: block.MessageID,
			delivery:  block.Delivery,
		}
		complete, lease, meta, done, err = e.reasm.addBlockLocked(
			Fragment{MessageID: block.MessageID, Number: 0, Data: block.Data},
			&initialMeta, true, leased, nowMillis,
		)
	}
	if err != nil || !done {
		return out, leases, pooled, n, err
	}
	if n == len(out) {
		var grew bool
		out, leases, pooled, grew = growBlockOutput(out, leases, pooled, n, overflow)
		if !grew {
			if lease != nil {
				lease.ReleaseSensitive()
			}
			return out, leases, pooled, n, ErrGatewayOutput
		}
	}
	out[n] = Block{
		Data:      complete,
		Gateway:   meta.gateway,
		TunnelID:  meta.tunnelID,
		MessageID: meta.messageID,
		Delivery:  meta.delivery,
		Last:      true,
	}
	if leases != nil {
		leases[n] = lease
	}
	return out, leases, pooled, n + 1, nil
}

// Expire removes retained fragment metadata and incomplete reassemblies
// created at or before cutoff.
func (e *Endpoint) Expire(cutoff uint64) int {
	return e.reasm.Expire(cutoff)
}
