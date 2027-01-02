package router

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	dataplanessu2 "gosuda.org/ivnp/dataplane/internal/transport/ssu2"
	"gosuda.org/ivnp/dataplane/internal/transport/veil"
	dataplanevquic "gosuda.org/ivnp/dataplane/internal/transport/vquic"
	"gosuda.org/ivnp/foundation"
)

func TestVQUICACKDelayClampingAndOverflowSafeRTT(t *testing.T) {
	mgr := &VQUICManager{}
	sess := &vquicSession{
		cwnd:       vquicMinCWND,
		ssthresh:   vquicMaxCWND,
		maxCWNDVal: vquicMaxCWND,
	}
	t0 := int64(1_000_000_000)

	sess.mu.Lock()
	sess.pushInFlightLocked(vquicInFlightEntry{
		pn:         1,
		wireLen:    1200,
		sentAtNano: t0,
	})
	sess.pushInFlightLocked(vquicInFlightEntry{
		pn:         2,
		wireLen:    1200,
		sentAtNano: t0 + int64(10*time.Millisecond),
	})
	// First sample initializes minRTT=30ms, srtt=30ms.
	parsed1 := &dataplanevquic.ParsedFrames{
		ACKLargest:     1,
		ACKDelayMicros: math.MaxUint64,
		ACKRanges:      []dataplanevquic.ACKRange{{Start: 1, End: 1}},
	}
	mgr.processACKLocked(sess, parsed1, t0+int64(30*time.Millisecond), nil)
	if !sess.hasRTT || sess.minRTT != 30*time.Millisecond || sess.srtt != 30*time.Millisecond {
		minRTT, srtt := sess.minRTT, sess.srtt
		sess.mu.Unlock()
		t.Fatalf("after first ACK: minRTT=%v srtt=%v, want 30ms/30ms", minRTT, srtt)
	}

	// Second sample: 50ms raw RTT with hostile MaxUint64 ACKDelayMicros must clamp to vquicMaxAckDelay (4ms),
	// giving adjusted = 50ms - 4ms = 46ms instead of overflowing int64.
	parsed2 := &dataplanevquic.ParsedFrames{
		ACKLargest:     2,
		ACKDelayMicros: math.MaxUint64,
		ACKRanges:      []dataplanevquic.ACKRange{{Start: 2, End: 2}},
	}
	mgr.processACKLocked(sess, parsed2, t0+int64(60*time.Millisecond), nil)
	wantSRTT := (7*30*time.Millisecond + 46*time.Millisecond) / 8
	gotSRTT, gotMinRTT := sess.srtt, sess.minRTT
	// Also test direct updateRTTLocked with negative and huge ackDelay.
	sess.updateRTTLocked(40*time.Millisecond, -10*time.Second)
	srttAfterNeg := sess.srtt
	sess.updateRTTLocked(40*time.Millisecond, time.Duration(math.MaxInt64))
	srttAfterHuge := sess.srtt
	sess.mu.Unlock()

	if gotMinRTT != 30*time.Millisecond || gotSRTT != wantSRTT {
		t.Fatalf("after hostile ACKDelayMicros: minRTT=%v srtt=%v, want 30ms/%v", gotMinRTT, gotSRTT, wantSRTT)
	}
	if srttAfterNeg <= 0 || srttAfterNeg > 60*time.Millisecond {
		t.Fatalf("negative ackDelay corrupted srtt: %v", srttAfterNeg)
	}
	if srttAfterHuge <= 0 || srttAfterHuge > 60*time.Millisecond {
		t.Fatalf("huge ackDelay corrupted srtt: %v", srttAfterHuge)
	}
}

type cidTrackingUDPSocket struct {
	ssu2CountingUDPSocket
	mu           sync.Mutex
	unregistered [][dataplanevquic.ConnIDLen]byte
}

func (s *cidTrackingUDPSocket) UnregisterVQUICCID(cid [dataplanevquic.ConnIDLen]byte) {
	s.mu.Lock()
	s.unregistered = append(s.unregistered, cid)
	s.mu.Unlock()
}

func TestVQUICResetSessionsWipesInboundPendingAndUnregistersSCIDs(t *testing.T) {
	key, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		StaticPrivate: key.Bytes(),
		NetworkID:     77,
	})
	if err != nil {
		t.Fatal(err)
	}
	var pendingSCID, installedSCID [dataplanevquic.ConnIDLen]byte
	pendingSCID[0] = 0xab
	installedSCID[0] = 0xcd
	sock := &cidTrackingUDPSocket{}

	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	clientCipher, err := dataplanevquic.NewPacketCipher(0x1301, secret, false)
	if err != nil {
		t.Fatal(err)
	}
	serverCipher, err := dataplanevquic.NewPacketCipher(0x1301, secret, false)
	if err != nil {
		t.Fatal(err)
	}

	mgr.mu.Lock()
	mgr.conn = sock
	mgr.inboundBySCID[pendingSCID] = &vquicInboundPending{
		state: &dataplanevquic.ServerHandshakeState{
			Client1RTT: clientCipher,
			Server1RTT: serverCipher,
		},
		expiresAtNano: math.MaxInt64,
	}
	mgr.inboundBySCID[installedSCID] = &vquicInboundPending{
		state:            &dataplanevquic.ServerHandshakeState{},
		completedReply:   []byte{1, 2, 3},
		sessionInstalled: true,
		expiresAtNano:    math.MaxInt64,
	}
	mgr.inboundPendingCount.Store(2)
	mgr.mu.Unlock()

	mgr.ResetSessions()

	mgr.mu.RLock()
	remaining := len(mgr.inboundBySCID)
	mgr.mu.RUnlock()
	if remaining != 0 || mgr.inboundPendingCount.Load() != 0 {
		t.Fatalf("ResetSessions left inboundBySCID=%d count=%d, want 0/0", remaining, mgr.inboundPendingCount.Load())
	}
	sock.mu.Lock()
	unregistered := append([][dataplanevquic.ConnIDLen]byte(nil), sock.unregistered...)
	sock.mu.Unlock()
	if len(unregistered) != 1 || unregistered[0] != pendingSCID {
		t.Fatalf("ResetSessions unregistered CIDs = %v, want only pending [%x]", unregistered, pendingSCID)
	}
	if _, err := dataplanevquic.BuildShortHeaderPacket(pendingSCID, 1, false, []byte{0x01}, clientCipher); err == nil {
		t.Fatal("clientCipher remained usable after ResetSessions wipe")
	}
	if _, err := dataplanevquic.BuildShortHeaderPacket(pendingSCID, 1, false, []byte{0x01}, serverCipher); err == nil {
		t.Fatal("serverCipher remained usable after ResetSessions wipe")
	}
}

type mockVQUICGenSocket struct {
	ssu2CountingUDPSocket
	mu          sync.Mutex
	acquireGen  uint64
	rotationErr error
	retired     []uint64
}

func (s *mockVQUICGenSocket) AcquirePeerGen(netip.AddrPort) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acquireGen, nil
}

func (s *mockVQUICGenSocket) OpenRotationPeer(netip.AddrPort) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rotationErr != nil {
		return 0, s.rotationErr
	}
	return s.acquireGen + 1, nil
}

func (s *mockVQUICGenSocket) RetirePeerGen(_ netip.AddrPort, gen uint64) {
	s.mu.Lock()
	s.retired = append(s.retired, gen)
	s.mu.Unlock()
}

var (
	errTestVQUICClosed     = errors.New("closed")
	errTestVQUICSendFailed = errors.New("send failed")
)

func (s *mockVQUICGenSocket) ReadBatchGen(*dataplanessu2.Batch, []uint64) (int, error) {
	return 0, errTestVQUICClosed
}

func (s *mockVQUICGenSocket) WriteBatchPrefixGen(*dataplanessu2.Batch, []uint64, int) (int, error) {
	return 0, errTestVQUICSendFailed
}

func (s *mockVQUICGenSocket) WriteToUDPAddrPortGen([]byte, netip.AddrPort, uint64) (int, error) {
	return 0, errTestVQUICSendFailed
}

func TestVQUICFailedDialRetiresSocketGenAndPropagatesRotationError(t *testing.T) {
	const netID uint8 = 77
	now := time.Now().UTC()
	clientKey, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := veil.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	serverAddr := netip.MustParseAddrPort("127.0.0.1:44123")
	clientLocal := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: "44122"},
			{Key: "pk", Value: foundation.EncodeI2PBase64(clientKey.PublicKey().Bytes())},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	serverLocal := newVeilTestLocal(t, netID, []transportTestAddress{{
		Transport: "VQUIC",
		Cost:      3,
		Options: []transportTestOption{
			{Key: "host", Value: "127.0.0.1"},
			{Key: "port", Value: strconv.Itoa(int(serverAddr.Port()))},
			{Key: "pk", Value: foundation.EncodeI2PBase64(serverKey.PublicKey().Bytes())},
			{Key: "sni", Value: "fonts.gstatic.com"},
			{Key: "v", Value: "2"},
		},
	}}, now)
	peers := newTransportTestPeers()
	if err := peers.AdmitRouterInfo(serverLocal.Snapshot(), uint64(now.UnixMilli())); err != nil {
		t.Fatal(err)
	}

	sock := &mockVQUICGenSocket{acquireGen: 7}
	mgr, err := NewVQUICManager(VQUICManagerConfig{
		Peers:            peers,
		StaticPrivate:    clientKey.Bytes(),
		NetworkID:        netID,
		HandshakeTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.started = true
	mgr.ctx = t.Context()
	mgr.conn = sock
	mgr.bindings = TransportBindings{LocalInfo: clientLocal, Clock: transportTestClock{now: now}}
	mgr.mu.Unlock()

	// Case 1: Normal dial acquires gen 7 and fails (canceled ctx) -> defer must retire gen 7.
	dialCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := mgr.openOutboundWithMode(dialCtx, serverLocal.Hash(), false, nil); err == nil {
		t.Fatal("expected canceled dial to fail")
	}
	sock.mu.Lock()
	retired1 := append([]uint64(nil), sock.retired...)
	sock.retired = nil
	sock.mu.Unlock()
	if len(retired1) != 1 || retired1[0] != 7 {
		t.Fatalf("failed normal dial retired gens = %v, want [7]", retired1)
	}

	// Case 2: Busy gen 7 + OpenRotationPeer failure must return rotation error and NOT retire busy gen 7.
	rotErr := errors.New("peer socket limit reached")
	sock.mu.Lock()
	sock.rotationErr = rotErr
	sock.mu.Unlock()
	normRemote := normalizeVQUICRemote(serverAddr)
	mgr.mu.Lock()
	mgr.retiringGen[vquicZeroCIDKey{remote: normRemote, socketGen: 7}] = 1
	mgr.mu.Unlock()

	err = mgr.openOutboundWithMode(t.Context(), serverLocal.Hash(), false, nil)
	if !errors.Is(err, rotErr) {
		t.Fatalf("busy gen rotation error = %v, want %v", err, rotErr)
	}
	sock.mu.Lock()
	retired2 := append([]uint64(nil), sock.retired...)
	sock.mu.Unlock()
	if len(retired2) != 0 {
		t.Fatalf("failed rotation dial unexpectedly retired busy gen: %v", retired2)
	}
}
