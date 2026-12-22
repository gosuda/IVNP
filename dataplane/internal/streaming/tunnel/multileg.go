package streamingtunnel

import (
	"cmp"
	"context"
	"errors"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/foundation"
)

// +checklocks:c.mu
func (c *tunnelConn) settleMultiLegsLocked(inboundNetwork string) (HandshakeFeedback, []HandshakeFeedback) {
	if len(c.coldState.multiLegs) == 0 {
		return nil, nil
	}
	legs := c.coldState.multiLegs
	c.coldState.multiLegs = nil

	winIdx := -1
	if inboundNetwork != "" {
		for i, leg := range legs {
			if leg.network == inboundNetwork && leg.launched && !leg.failed {
				winIdx = i
				break
			}
		}
	}
	if winIdx < 0 {
		for i, leg := range legs {
			if leg.launched && !leg.failed {
				winIdx = i
				break
			}
		}
	}
	if winIdx < 0 && inboundNetwork != "" {
		for i, leg := range legs {
			if leg.network == inboundNetwork {
				winIdx = i
				break
			}
		}
	}
	if winIdx < 0 {
		winIdx = 0
	}

	win := legs[winIdx]
	c.setActiveNetwork(cmp.Or(win.network, inboundNetwork, c.network.networkName))
	c.path.Store(uint32(feedbackConnectionPath(win.feedback)))
	// Clear single-leg handshakeFeedback if it aliased any leg.
	c.coldState.handshakeFeedback = nil

	var losers []HandshakeFeedback
	for i, leg := range legs {
		if i != winIdx && leg.feedback != nil {
			losers = append(losers, leg.feedback)
		}
	}
	return win.feedback, losers
}

func cancelMultiLegPlan(plan MultiLegPlan) {
	for _, leg := range plan.Legs {
		cancelHandshakeFeedback(leg.Feedback)
	}
}

type multiLegGroup struct {
	after   time.Duration
	indices []int
}

func groupMultiLegs(legs []MultiLegDial) []multiLegGroup {
	var groups []multiLegGroup
	for i, leg := range legs {
		after := max(time.Duration(0), leg.After)
		if len(groups) == 0 || groups[len(groups)-1].after != after {
			groups = append(groups, multiLegGroup{after: after, indices: []int{i}})
		} else {
			groups[len(groups)-1].indices = append(groups[len(groups)-1].indices, i)
		}
	}
	return groups
}

func waitForMultiLegGroup(
	raceCtx context.Context,
	connection *tunnelConn,
	wait time.Duration,
	fastFailAdvance bool,
	prevGroupFailed <-chan struct{},
) bool {
	if wait <= 0 {
		return true
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var earlyAdvance <-chan struct{}
	if fastFailAdvance {
		earlyAdvance = prevGroupFailed
	}
	select {
	case <-timer.C:
		return true
	case <-earlyAdvance:
		return true
	case <-connection.cold.established:
		return false
	case <-connection.done:
		return false
	case <-raceCtx.Done():
		return false
	}
}

func (n *TunnelNetwork) sendMultiLegSYN(
	raceCtx context.Context,
	connection *tunnelConn,
	target foundation.Hash,
	port uint16,
	synWire []byte,
	idx int,
	leg MultiLegDial,
) error {
	connection.mu.Lock()
	if idx < len(connection.coldState.multiLegs) {
		connection.coldState.multiLegs[idx].launched = true
	}
	connection.mu.Unlock()

	sender := TunnelSender(n.sender)
	if leg.Feedback != nil {
		sender = leg.Feedback
	}
	wireCopy := append([]byte(nil), synWire...)
	sendErr := sender.SendTunnel(raceCtx, Delivery{
		From:          n.localHash,
		To:            target,
		FromPort:      connection.localPort,
		ToPort:        port,
		Protocol:      ProtocolStreaming,
		Payload:       wireCopy,
		PinnedNetwork: leg.Network,
	})
	if n.metrics != nil {
		n.metrics.AddStreamingPacketsSent(1)
	}
	if n.telemetryObserver != nil {
		n.telemetryObserver.ObserveRoutePacketOutcome(target, leg.Network, 1, 0)
	}
	if sendErr != nil {
		connection.mu.Lock()
		if idx < len(connection.coldState.multiLegs) {
			connection.coldState.multiLegs[idx].failed = true
		}
		connection.mu.Unlock()
	}
	return sendErr
}

func (n *TunnelNetwork) runMultiLegSchedule(
	raceCtx context.Context,
	connection *tunnelConn,
	target foundation.Hash,
	port uint16,
	synWire []byte,
	legs []MultiLegDial,
	groups []multiLegGroup,
	fastFailAdvance bool,
	schedWG *sync.WaitGroup,
	allFailed chan struct{},
	lastSendErrMu *sync.Mutex,
	lastSendErr *error,
) {
	defer schedWG.Done()
	startTime := time.Now()
	var prevGroupFailed <-chan struct{}
	var failedCount atomic.Int32
	totalLegs := int32(len(legs))

	for gIdx, group := range groups {
		if group.after > 0 {
			wait := time.Until(startTime.Add(group.after))
			if !waitForMultiLegGroup(raceCtx, connection, wait, fastFailAdvance, prevGroupFailed) {
				return
			}
		}
		if raceCtx.Err() != nil || connection.isDone() {
			return
		}
		select {
		case <-connection.cold.established:
			return
		default:
		}

		if gIdx == 0 {
			connection.mu.Lock()
			if connection.coldState.syncSentNano == 0 {
				connection.coldState.syncSentNano = n.now()
				connection.coldState.syncRetries = 1
			}
			connection.mu.Unlock()
			n.scheduleRetry(connection)
		}

		groupFailed := make(chan struct{})
		var groupFails atomic.Int32
		groupSize := int32(len(group.indices))
		for _, legIdx := range group.indices {
			leg := legs[legIdx]
			schedWG.Add(1)
			go func(idx int, l MultiLegDial) {
				defer schedWG.Done()
				sendErr := n.sendMultiLegSYN(raceCtx, connection, target, port, synWire, idx, l)
				if sendErr == nil {
					return
				}
				lastSendErrMu.Lock()
				*lastSendErr = sendErr
				lastSendErrMu.Unlock()
				if groupFails.Add(1) == groupSize {
					close(groupFailed)
				}
				if failedCount.Add(1) == totalLegs {
					close(allFailed)
				}
			}(legIdx, leg)
		}
		prevGroupFailed = groupFailed
	}
}

func (n *TunnelNetwork) dialMultiLeg(
	parentCtx, handshake context.Context,
	target foundation.Hash,
	port, localPort uint16,
	exclusive bool,
	pinnedNetwork string,
	plan MultiLegPlan,
) (_ *tunnelConn, err error) {
	if len(plan.Legs) == 0 {
		return nil, ErrTunnelSender
	}
	if len(plan.Legs) == 1 && plan.Legs[0].After <= 0 {
		leg := plan.Legs[0]
		effPin := cmp.Or(pinnedNetwork, leg.Network)
		conn, dialErr := n.dialLegPinned(parentCtx, handshake, target, port, localPort, exclusive, pinnedNetwork, leg.Feedback)
		if dialErr == nil && conn != nil && effPin != "" {
			conn.setActiveNetwork(effPin)
		}
		return conn, dialErr
	}

	legs := make([]MultiLegDial, len(plan.Legs))
	copy(legs, plan.Legs)
	sort.SliceStable(legs, func(i, j int) bool {
		return legs[i].After < legs[j].After
	})

	localID, err := n.allocateID()
	if err != nil {
		cancelMultiLegPlan(plan)
		return nil, err
	}
	connection := n.newConn(localID, 0, target, foundation.Identity{}, localPort, port, true)
	connection.cold.exclusivePort = exclusive
	connection.cold.standardConn = exclusive
	connection.cold.pinnedNetwork = pinnedNetwork
	connection.setActiveNetwork(cmp.Or(pinnedNetwork, legs[0].Network, n.networkName))
	connection.cold.handshakeCtx = handshake
	if err = n.register(connection); err != nil {
		cancelMultiLegPlan(plan)
		return nil, err
	}
	defer func() {
		if err != nil {
			connection.abort(false)
			connection.closeApplication()
			connection.drainReads()
		}
	}()

	synPacket := Packet{
		ReceiveStreamID: connection.localID,
		Sequence:        0,
		NACKCount:       8,
		NACKs:           target[:],
		Flags:           FlagSynchronize | FlagSignatureIncluded | FlagFromIncluded | FlagMaxPacketSize | FlagNoACK,
	}
	synWire, err := n.signedControl(synPacket, controlOptions{includeFrom: true, includeMax: true})
	if err != nil {
		cancelMultiLegPlan(plan)
		return nil, err
	}
	synWire, synLease := leaseWire(synWire)

	entries := make([]multiLegEntry, len(legs))
	for i, leg := range legs {
		entries[i] = multiLegEntry{network: leg.Network, feedback: leg.Feedback}
	}
	connection.mu.Lock()
	connection.coldState.multiLegs = entries
	connection.releaseSynchronizeLocked()
	connection.coldState.synchronize = synWire
	connection.coldState.synchronizeLease = synLease
	connection.mu.Unlock()

	groups := groupMultiLegs(legs)
	raceCtx, raceCancel := context.WithCancel(handshake)
	defer raceCancel()

	allFailed := make(chan struct{})
	var lastSendErrMu sync.Mutex
	var lastSendErr error
	var schedWG sync.WaitGroup
	// Retain synLease across the entire schedule goroutine tree so a SYN-ACK
	// releasing connection.coldState.synchronizeLease cannot recycle synWire while a
	// delayed leg is still copying it in sendMultiLegSYN.
	synLease.retain()
	schedWG.Add(1)
	go n.runMultiLegSchedule(
		raceCtx, connection, target, port, synWire, legs, groups,
		plan.FastFailAdvance, &schedWG, allFailed, &lastSendErrMu, &lastSendErr,
	)

	select {
	case <-connection.cold.established:
	case <-connection.done:
	case <-connection.peerClosed:
	case <-handshake.Done():
	case <-allFailed:
	}
	raceCancel()
	schedWG.Wait()
	synLease.release()

	connection.mu.Lock()
	unanswered := connection.remoteID == 0
	retriesExhausted := connection.coldState.handshakeFailed
	reset := connection.reset
	peerTimedOut := !reset && unanswered && (retriesExhausted || connection.coldState.syncRetries >= silentHandshakeEvidenceRetries ||
		(errors.Is(handshake.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil))
	if peerTimedOut {
		connection.coldState.handshakeFailed = true
	}
	connection.mu.Unlock()

	if err = parentCtx.Err(); err != nil {
		return nil, err
	}
	if reset {
		return nil, ErrTunnelReset
	}
	if !unanswered && !connection.isDone() {
		<-connection.cold.established
		if ackErr := connection.sendACK(false); ackErr != nil && !errors.Is(ackErr, ErrTunnelBackpressure) {
			return nil, ackErr
		}
		return connection, nil
	}
	if unanswered {
		lastSendErrMu.Lock()
		sendErr := lastSendErr
		lastSendErrMu.Unlock()
		if sendErr != nil && !peerTimedOut {
			return nil, sendErr
		}
		if err = handshake.Err(); err != nil {
			return nil, err
		}
		if n.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		return nil, context.DeadlineExceeded
	}
	return nil, net.ErrClosed
}
