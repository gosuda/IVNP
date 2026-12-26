package router

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	controlplanenetdb "gosuda.org/ivnp/controlplane/internal/netdb"
	controlplanetunnel "gosuda.org/ivnp/controlplane/internal/tunnel"
	"gosuda.org/ivnp/dataplane"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/observability"
)

var (
	// ErrTransportMuxConfig reports a mux without the verified netdb needed to
	// select a peer transport, or without either supported transport manager.
	ErrTransportMuxConfig = errors.New("router: invalid transport mux configuration")
	// ErrTransportUnavailable reports a verified peer without an address usable
	// by one of the configured transports.
	ErrTransportUnavailable           = errors.New("router: supported transport unavailable for peer")
	errTransportSessionAttemptTimeout = errors.New("router: transport session attempt timed out")
)

var (
	_ dataplane.RouterPeerAdmissionUpdater   = (*TransportMux)(nil)
	_ dataplane.RouterPeerDisconnector       = (*TransportMux)(nil)
	_ dataplane.RouterPeerSessionInspector   = (*TransportMux)(nil)
	_ dataplane.RouterSessionRoamingResetter = (*TransportMux)(nil)
)

type preferredSessionManager interface {
	dataplane.RouterTransportManager
	controlplanetunnel.SessionEnsurer
	HasSession(foundation.Hash) bool
	DropSession(foundation.Hash) bool
}

type activeSessionCounter interface {
	ActiveSessionCount() int
}

const (
	minimumSSU2IPv4Peers           = 10
	minimumSSU2IPv6Peers           = 30
	minimumIntroducers             = 5
	transportSessionAttemptTimeout = 10 * time.Second
	transportPeerSetupTimeout      = 14 * time.Second
	transportLocalFallbackStagger  = 250 * time.Millisecond
	transportPublicFallbackStagger = 2 * time.Second
)

type transportCapabilities struct {
	vquic          dataplane.RouterTransportManager
	vtls           dataplane.RouterTransportManager
	ntcp2          dataplane.RouterTransportManager
	ssu2           dataplane.RouterTransportManager
	directSSU2     bool
	ssu2IPv6       bool
	ssu2Introducer bool
}

func (c transportCapabilities) singleManager() (dataplane.RouterTransportManager, bool) {
	var found dataplane.RouterTransportManager
	for _, m := range [4]dataplane.RouterTransportManager{c.vquic, c.vtls, c.ntcp2, c.ssu2} {
		if m == nil {
			continue
		}
		if found != nil {
			return nil, false
		}
		found = m
	}
	return found, found != nil
}

// TransportMuxConfig supplies control-plane peer selection and owned transports.
type TransportMuxConfig struct {
	Database *controlplanenetdb.Database
	NTCP2    dataplane.RouterTransportManager
	SSU2     dataplane.RouterTransportManager
	VTLS     dataplane.RouterTransportManager
	VQUIC    dataplane.RouterTransportManager
	Metrics  *observability.Registry
	Clock    func() time.Time
}

// TransportMux reuses an authenticated session before opening another
// transport. Across any configured subset of {VQUIC, VTLS, NTCP2, SSU2}, it
// intersects local and peer capabilities so routers with heterogeneous protocol
// sets always negotiate their highest-priority shared transport and race
// fallbacks via Happy Eyeballs.
type TransportMux struct {
	database   *controlplanenetdb.Database
	vquic      dataplane.RouterTransportManager
	vtls       dataplane.RouterTransportManager
	ntcp2      dataplane.RouterTransportManager
	ssu2       dataplane.RouterTransportManager
	metrics    *observability.Registry
	now        func() time.Time
	random     func([]byte) (int, error)
	setupSlots chan struct{}
	dataSender *dataplane.RouterEstablishedSender
	// +checklocks:lifecycleMu
	managers [4]dataplane.RouterTransportManager
	// +checklocks:lifecycleMu
	closeErr error
	// +checklocks:setupMu
	setups map[foundation.Hash]*muxSetupAttempt

	lifecycleMu sync.Mutex
	setupMu     sync.Mutex
	randMu      sync.Mutex
	setupWG     sync.WaitGroup
	// +checklocks:lifecycleMu
	managerCount int
	// +checklocks:lifecycleMu
	started bool
	// +checklocks:lifecycleMu
	closed bool
	// +checklocks:lifecycleMu
	closedManagers bool
	// +checklocks:setupMu
	setupClosed bool
}

type muxSetupAttempt struct {
	done         chan struct{}
	cancel       context.CancelFunc
	winner       dataplane.RouterTransportManager
	err          error
	waiters      int
	ctxCanceled  bool
	disconnected atomic.Bool
}

var _ dataplane.RouterTransportManager = (*TransportMux)(nil)
var _ dataplane.TunnelSender = (*TransportMux)(nil)

// NewTransportMux constructs a direct-peer transport mux without starting its
// child managers.
func NewTransportMux(config TransportMuxConfig) (*TransportMux, error) {
	noManagers := config.NTCP2 == nil && config.SSU2 == nil && config.VTLS == nil && config.VQUIC == nil
	if config.Database == nil || noManagers {
		return nil, ErrTransportMuxConfig
	}
	clock := config.Clock
	if clock == nil {
		clock = time.Now
	}
	providers := make([]dataplane.RouterEstablishedSessionRegistry, 0, 4)
	for _, manager := range []dataplane.RouterTransportManager{config.VQUIC, config.VTLS, config.NTCP2, config.SSU2} {
		if provider, ok := manager.(dataplane.RouterEstablishedSessionRegistry); ok {
			providers = append(providers, provider)
		}
	}
	return &TransportMux{
		database:   config.Database,
		vquic:      config.VQUIC,
		vtls:       config.VTLS,
		ntcp2:      config.NTCP2,
		ssu2:       config.SSU2,
		metrics:    config.Metrics,
		now:        clock,
		random:     newMuxRandom(config.Database.Routers().Local()),
		setupSlots: make(chan struct{}, 64),
		setups:     make(map[foundation.Hash]*muxSetupAttempt),
		dataSender: dataplane.RouterNewEstablishedSender(providers...),
	}, nil
}

func (m *TransportMux) DataSender() *dataplane.RouterEstablishedSender { return m.dataSender }

// Start starts every configured transport with the router-owned bindings. If a
// later manager cannot start, already-started managers are closed before the
// combined start and cleanup errors are returned.
func (m *TransportMux) Start(ctx context.Context, bindings dataplane.RouterTransportBindings) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	if m.started {
		return dataplane.RouterErrStarted
	}
	if m.closed {
		return ErrTransportStopped
	}
	m.started = true

	for _, manager := range m.configuredManagers() {
		if manager == nil {
			continue
		}
		if err := manager.Start(ctx, bindings); err != nil {
			m.closed = true
			return errors.Join(err, m.closeManagersLocked())
		}
		m.managers[m.managerCount] = manager
		m.managerCount++
	}
	return nil
}

// Close closes every successfully started child once and combines independent
// close failures. It is safe before Start and during Router shutdown.
func (m *TransportMux) Close() error {
	m.cancelAllSetups()
	m.lifecycleMu.Lock()
	m.closed = true
	err := m.closeManagersLocked()
	m.lifecycleMu.Unlock()
	return err
}

// SetPeerAdmission propagates an updated peer admission callback to every
// configured transport manager that supports dynamic admission updates.
func (m *TransportMux) SetPeerAdmission(fn dataplane.RouterPeerAdmissionFunc) {
	if m == nil {
		return
	}
	for _, manager := range m.configuredManagers() {
		if updater, ok := manager.(dataplane.RouterPeerAdmissionUpdater); ok {
			updater.SetPeerAdmission(fn)
		}
	}
}

// DisconnectPeer cancels any in-flight setup attempt for peer, waits for it to
// exit so it cannot race with teardown, tears down all established and pending
// sessions across every configured transport manager, and evicts peer from the
// established-sender fast-path cache.
func (m *TransportMux) DisconnectPeer(peer foundation.Hash) int {
	if m == nil {
		return 0
	}
	var canceledAttempt *muxSetupAttempt
	m.setupMu.Lock()
	if attempt := m.setups[peer]; attempt != nil {
		delete(m.setups, peer)
		attempt.disconnected.Store(true)
		canceledAttempt = attempt
	}
	m.setupMu.Unlock()
	if canceledAttempt != nil {
		if canceledAttempt.cancel != nil {
			canceledAttempt.cancel()
		}
		<-canceledAttempt.done
	}
	total := 0
	for _, manager := range m.configuredManagers() {
		if manager == nil {
			continue
		}
		if disconnector, ok := manager.(dataplane.RouterPeerDisconnector); ok {
			total += disconnector.DisconnectPeer(peer)
		} else if preferred, ok := manager.(preferredSessionManager); ok {
			if preferred.DropSession(peer) {
				total++
			}
		}
	}
	if m.dataSender != nil {
		m.dataSender.EvictPeer(peer)
	}
	return total
}

// ResetSessions cancels in-flight setup attempts (without permanently closing
// future setups) and invokes SessionResetter.ResetSessions on every configured
// transport manager without closing listening sockets.
func (m *TransportMux) ResetSessions() int {
	return m.resetSessions(false)
}

// ResetSessionsForNetworkChange cancels in-flight setup attempts and tears down
// established sessions across every configured transport manager after an OS
// network transition, preferring SessionRoamingResetter so client RI-cache
// tickets are preserved when the local RouterInfo identity digest is unchanged.
func (m *TransportMux) ResetSessionsForNetworkChange() int {
	return m.resetSessions(true)
}

func (m *TransportMux) resetSessions(roaming bool) int {
	if m == nil {
		return 0
	}
	m.setupMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(m.setups))
	for _, attempt := range m.setups {
		if attempt.cancel != nil {
			cancels = append(cancels, attempt.cancel)
		}
	}
	m.setupMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	total := 0
	for _, manager := range m.configuredManagers() {
		if roaming {
			if roamResetter, ok := manager.(dataplane.RouterSessionRoamingResetter); ok {
				total += roamResetter.ResetSessionsForNetworkChange()
				continue
			}
		}
		if resetter, ok := manager.(dataplane.RouterSessionResetter); ok {
			total += resetter.ResetSessions()
		}
	}
	return total
}

// CancelSetups cancels all in-flight session setup attempts and blocks new
// setup starts without closing established sessions yet. Router.stop calls this
// before joining control request managers so shutdown does not stall on dead
// peer dials.
func (m *TransportMux) CancelSetups() {
	if m == nil {
		return
	}
	m.cancelAllSetups()
}

func (m *TransportMux) cancelAllSetups() {
	m.setupMu.Lock()
	m.setupClosed = true
	cancels := make([]context.CancelFunc, 0, len(m.setups))
	for _, attempt := range m.setups {
		if attempt.cancel != nil {
			cancels = append(cancels, attempt.cancel)
		}
	}
	m.setupMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (m *TransportMux) isSetupClosed() bool {
	m.setupMu.Lock()
	closed := m.setupClosed
	m.setupMu.Unlock()
	return closed
}

// +checklocks:m.lifecycleMu
func (m *TransportMux) closeManagersLocked() error {
	if !m.closedManagers {
		m.closedManagers = true
		errs := make([]error, 0, m.managerCount)
		for index := range m.managerCount {
			manager := m.managers[index]
			if err := manager.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		m.closeErr = errors.Join(errs...)
	}
	return m.closeErr
}

// Wait waits for every successfully started child and coalesces their terminal
// errors with any error reported while closing them.
func (m *TransportMux) Wait() error {
	m.lifecycleMu.Lock()
	managers := m.managers
	managerCount := m.managerCount
	closeErr := m.closeErr
	m.lifecycleMu.Unlock()

	if managerCount == 0 {
		m.cancelAllSetups()
		m.setupWG.Wait()
		return closeErr
	}

	errs := make([]error, 0, managerCount+1)
	if closeErr != nil {
		errs = append(errs, closeErr)
	}
	results := make(chan error, managerCount)
	for _, manager := range managers[:managerCount] {
		go func(manager dataplane.RouterTransportManager) { results <- manager.Wait() }(manager)
	}
	for range managerCount {
		if err := <-results; err != nil {
			errs = append(errs, err)
		}
	}
	m.cancelAllSetups()
	m.setupWG.Wait()
	return errors.Join(errs...)
}

// Status combines child state without requiring both transports to be usable.
// A running child keeps the mux usable; child and mux lifecycle errors remain
// available together.
func (m *TransportMux) Status() dataplane.RouterTransportStatus {
	m.lifecycleMu.Lock()
	closed := m.closed
	closeErr := m.closeErr
	managers := m.configuredManagers()
	m.lifecycleMu.Unlock()

	errs := make([]error, 0, len(managers)+1)
	if closeErr != nil {
		errs = append(errs, closeErr)
	}
	status := dataplane.RouterTransportStatus{}
	for _, manager := range managers {
		if manager == nil {
			continue
		}
		child := manager.Status()
		status.Running = status.Running || child.Running
		if child.Error != nil {
			errs = append(errs, child.Error)
		}
	}
	if closed {
		status.Running = false
	}
	status.Error = errors.Join(errs...)
	return status
}

// Send uses the prepared handle's cancellation contract through serialized I/O.
// A pre-delivery RouterErrSessionUnavailable (zero bytes written, e.g. crossed-
// dial session displacement) re-borrows an already-installed replacement
// session once without launching a second dial cascade; any write attempt is
// terminal.
func (m *TransportMux) Send(ctx context.Context, peer foundation.Hash, message foundation.I2NPMessage) error {
	sender, err := m.PrepareSession(ctx, peer)
	if err != nil {
		return err
	}
	err = sender.Send(ctx, message)
	if err == nil || !errors.Is(err, dataplane.RouterErrSessionUnavailable) || ctx.Err() != nil || m.isSetupClosed() {
		return err
	}
	if replacement, ok := m.borrowReplacementSession(peer, sender); ok {
		return replacement.Send(ctx, message)
	}
	return err
}

func sameRouterSessionSender(a, b dataplane.RouterSessionSender) (same bool) {
	if a == nil || b == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			same = false
		}
	}()
	return a == b
}

// EnsureSession authenticates one selected public transport without sending an
// I2NP message.
func (m *TransportMux) EnsureSession(ctx context.Context, peer foundation.Hash) error {
	_, err := m.PrepareSession(ctx, peer)
	return err
}

// BorrowExistingSession borrows a currently installed viable session for peer
// without initiating any outbound dial cascade.
func (m *TransportMux) BorrowExistingSession(peer foundation.Hash) (dataplane.RouterSessionSender, bool) {
	return m.borrowExistingSession(peer, true)
}

func (m *TransportMux) borrowReplacementSession(peer foundation.Hash, displaced dataplane.RouterSessionSender) (dataplane.RouterSessionSender, bool) {
	replacement, ok := m.borrowExistingSession(peer, false)
	if !ok || sameRouterSessionSender(displaced, replacement) {
		return nil, false
	}
	return replacement, true
}

func (m *TransportMux) borrowExistingSession(peer foundation.Hash, recordReuse bool) (dataplane.RouterSessionSender, bool) {
	if m == nil {
		return nil, false
	}
	ordered := [4]dataplane.RouterTransportManager{m.vquic, m.vtls, m.ntcp2, m.ssu2}
	for _, manager := range ordered {
		if manager == nil {
			continue
		}
		preferred, ok := manager.(preferredSessionManager)
		if !ok || !m.sessionViable(manager, peer) {
			continue
		}
		sender, err := m.prepareTransportSession(preferred, peer)
		if err != nil {
			continue
		}
		if recordReuse && m.metrics != nil {
			m.metrics.IncTransportSessionReuses()
			if manager == m.ssu2 {
				m.metrics.IncTransportSSU2Promotions()
			}
		}
		return sender, true
	}
	return nil, false
}

// PrepareSession performs bounded setup and returns a borrowed delivery handle.
// Dual-transport peers coalesce concurrent setups per peer so parallel callers
// cannot race Happy Eyeballs and drop each other's winning transport; single-
// transport peers delegate directly to the child manager's own dial coalescing.
// Retry ends before the first write; the handle never reselects a transport.
func (m *TransportMux) PrepareSession(ctx context.Context, peer foundation.Hash) (dataplane.RouterSessionSender, error) {
	existingDisplacedRetries := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if manager, handled, err := m.sessionManager(ctx, peer); handled {
			if err != nil {
				return nil, err
			}
			sender, err := m.prepareTransportSession(manager, peer)
			if err != nil && errors.Is(err, dataplane.RouterErrSessionUnavailable) && existingDisplacedRetries < 1 && !m.isSetupClosed() && ctx.Err() == nil {
				existingDisplacedRetries++
				continue
			}
			return sender, err
		}
		caps, ok := m.capabilities(peer)
		if !ok {
			return nil, ErrTransportUnavailable
		}
		if primary, single := caps.singleManager(); single {
			if err := m.establishSingleTransport(ctx, primary, peer); err != nil {
				return nil, err
			}
			sender, err := m.prepareTransportSession(primary, peer)
			return m.recoverPostDialDisplacement(ctx, peer, sender, err)
		}
		attempt := m.acquireSetupAttempt(ctx, peer)
		if attempt == nil {
			return nil, ErrTransportUnavailable
		}
		sender, retry, err := m.awaitSetupAttempt(ctx, peer, attempt)
		if retry {
			continue
		}
		return m.recoverPostDialDisplacement(ctx, peer, sender, err)
	}
}

func (m *TransportMux) recoverPostDialDisplacement(
	ctx context.Context,
	peer foundation.Hash,
	sender dataplane.RouterSessionSender,
	err error,
) (dataplane.RouterSessionSender, error) {
	if err == nil || !errors.Is(err, dataplane.RouterErrSessionUnavailable) || m.isSetupClosed() || ctx.Err() != nil {
		return sender, err
	}
	if replacement, ok := m.borrowExistingSession(peer, false); ok {
		return replacement, nil
	}
	return sender, err
}

func (m *TransportMux) establishSingleTransport(ctx context.Context, primary dataplane.RouterTransportManager, peer foundation.Hash) error {
	select {
	case m.setupSlots <- struct{}{}:
		defer func() { <-m.setupSlots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return ensureTransportSession(ctx, primary, peer, 1)
}

func (m *TransportMux) acquireSetupAttempt(ctx context.Context, peer foundation.Hash) *muxSetupAttempt {
	m.setupMu.Lock()
	if m.setupClosed {
		m.setupMu.Unlock()
		return nil
	}
	if m.setups == nil {
		m.setups = make(map[foundation.Hash]*muxSetupAttempt)
	}
	if existing := m.setups[peer]; existing != nil {
		existing.waiters++
		m.setupMu.Unlock()
		return existing
	}
	// Bound the shared setup attempt so an unreachable multi-transport peer
	// cannot stall coalesced callers across sequential 10s cascades for 30s+.
	attemptCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), transportPeerSetupTimeout)
	var callerBudget time.Duration
	if deadline, ok := ctx.Deadline(); ok {
		callerBudget = time.Until(deadline)
	}
	attempt := &muxSetupAttempt{
		done:    make(chan struct{}),
		cancel:  cancel,
		waiters: 1,
	}
	m.setups[peer] = attempt
	m.setupWG.Add(1)
	m.setupMu.Unlock()
	go m.executeSetupAttempt(attemptCtx, peer, callerBudget, attempt)
	return attempt
}

func (m *TransportMux) executeSetupAttempt(attemptCtx context.Context, peer foundation.Hash, callerBudget time.Duration, attempt *muxSetupAttempt) {
	defer m.setupWG.Done()
	defer func() {
		attempt.cancel()
		m.setupMu.Lock()
		if m.setups[peer] == attempt {
			delete(m.setups, peer)
		}
		m.setupMu.Unlock()
		close(attempt.done)
	}()
	winner, err := m.establishPeerSession(attemptCtx, peer, callerBudget)
	attempt.winner = winner
	attempt.err = err
	// Only signal a retry when another waiter canceled the shared attempt.
	// A shared transportPeerSetupTimeout deadline expiry is a terminal dial failure.
	attempt.ctxCanceled = err != nil && errors.Is(attemptCtx.Err(), context.Canceled)
}

func (m *TransportMux) awaitSetupAttempt(ctx context.Context, peer foundation.Hash, attempt *muxSetupAttempt) (dataplane.RouterSessionSender, bool, error) {
	select {
	case <-attempt.done:
		if attempt.disconnected.Load() {
			return nil, false, dataplane.RouterErrPeerDenied
		}
		if attempt.err == nil && attempt.winner != nil {
			sender, err := m.prepareTransportSession(attempt.winner, peer)
			return sender, false, err
		}
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if attempt.ctxCanceled && !m.isSetupClosed() {
			return nil, true, nil
		}
		return nil, false, attempt.err
	case <-ctx.Done():
		m.setupMu.Lock()
		attempt.waiters--
		shouldCancel := attempt.waiters == 0
		if shouldCancel && m.setups[peer] == attempt {
			delete(m.setups, peer)
		}
		m.setupMu.Unlock()
		if shouldCancel {
			attempt.cancel()
			<-attempt.done
		}
		return nil, false, ctx.Err()
	}
}

func (m *TransportMux) establishPeerSession(ctx context.Context, peer foundation.Hash, callerBudget time.Duration) (dataplane.RouterTransportManager, error) {
	if manager, handled, err := m.sessionManager(ctx, peer); handled {
		return manager, err
	}
	select {
	case m.setupSlots <- struct{}{}:
		defer func() { <-m.setupSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	candidates := m.selectCandidates(peer)
	if len(candidates) == 0 {
		return nil, ErrTransportUnavailable
	}
	// Skip transports that currently hold a degraded session whenever healthy
	// alternative transports are available.
	healthy := make([]dataplane.RouterTransportManager, 0, len(candidates))
	for _, candidate := range candidates {
		if !m.sessionDegraded(candidate, peer) {
			healthy = append(healthy, candidate)
		}
	}
	if len(healthy) > 0 {
		candidates = healthy
	}
	if len(candidates) == 1 {
		if err := ensureTransportSession(ctx, candidates[0], peer, 1); err != nil {
			return nil, err
		}
		return candidates[0], nil
	}
	winner, err := m.establishSessionWithFallback(ctx, peer, candidates[0], candidates[1], callerBudget)
	if err == nil || !IsRetryableTransportError(err) || ctx.Err() != nil {
		return winner, err
	}
	// Cascade through any additional shared transports (e.g. VQUIC+VTLS failed -> try NTCP2/SSU2).
	// Race pairs via Happy Eyeballs rather than waiting sequentially for full 10s timeouts.
	errs := []error{err}
	rem := candidates[2:]
	for len(rem) > 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(rem) >= 2 {
			var remBudget time.Duration
			if dl, ok := ctx.Deadline(); ok {
				remBudget = time.Until(dl)
			}
			w, wErr := m.establishSessionWithFallback(ctx, peer, rem[0], rem[1], remBudget)
			if wErr == nil {
				return w, nil
			}
			errs = append(errs, wErr)
			if !IsRetryableTransportError(wErr) {
				return nil, errors.Join(errs...)
			}
			rem = rem[2:]
			continue
		}
		nextErr := ensureTransportSession(ctx, rem[0], peer, 1)
		if nextErr == nil {
			return rem[0], nil
		}
		errs = append(errs, nextErr)
		if !IsRetryableTransportError(nextErr) {
			return nil, errors.Join(errs...)
		}
		rem = rem[1:]
	}
	return nil, errors.Join(errs...)
}

// establishSessionWithFallback starts the primary transport immediately and, if
// it remains pending past fallbackStagger (capped to half the remaining caller
// deadline), starts the alternate transport concurrently (Happy Eyeballs). The
// first transport to establish a session wins, cancels the other attempt, and
// drops any redundant session if both complete concurrently.
func (m *TransportMux) establishSessionWithFallback(ctx context.Context, peer foundation.Hash, primary, alternate dataplane.RouterTransportManager, callerBudget time.Duration) (dataplane.RouterTransportManager, error) {
	primaryCtx, primaryCancel := context.WithCancel(ctx)
	primaryCh := make(chan error, 1)
	go func() {
		primaryCh <- ensureTransportSession(primaryCtx, primary, peer, 1)
	}()

	staggerDur := m.fallbackStaggerForPair(peer, primary, alternate)
	if callerBudget > 0 {
		if half := callerBudget / 2; half > 0 && half < staggerDur {
			staggerDur = half
		}
	}
	stagger := time.NewTimer(staggerDur)
	defer stagger.Stop()

	select {
	case primaryErr := <-primaryCh:
		primaryCancel()
		if primaryErr == nil {
			return primary, nil
		}
		if !IsRetryableTransportError(primaryErr) || ctx.Err() != nil {
			return nil, primaryErr
		}
		if alternateErr := ensureTransportSession(ctx, alternate, peer, 1); alternateErr != nil {
			return nil, errors.Join(primaryErr, alternateErr)
		}
		return alternate, nil
	case <-ctx.Done():
		primaryCancel()
		<-primaryCh
		return nil, ctx.Err()
	case <-stagger.C:
	}

	altCtx, altCancel := context.WithCancel(ctx)
	altCh := make(chan error, 1)
	go func() {
		altCh <- ensureTransportSession(altCtx, alternate, peer, 1)
	}()

	select {
	case primaryErr := <-primaryCh:
		primaryCancel()
		if primaryErr == nil {
			altCancel()
			if altErr := <-altCh; altErr == nil {
				dropTransportSession(alternate, peer)
			}
			return primary, nil
		}
		if !IsRetryableTransportError(primaryErr) {
			altCancel()
			if altErr := <-altCh; altErr == nil {
				dropTransportSession(alternate, peer)
			}
			return nil, primaryErr
		}
		if ctx.Err() != nil {
			altCancel()
			<-altCh
			return nil, ctx.Err()
		}
		altErr := <-altCh
		altCancel()
		if altErr == nil {
			return alternate, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.Join(primaryErr, altErr)
	case altErr := <-altCh:
		altCancel()
		if altErr == nil {
			primaryCancel()
			if primaryErr := <-primaryCh; primaryErr == nil {
				dropTransportSession(alternate, peer)
				return primary, nil
			}
			return alternate, nil
		}
		primaryErr := <-primaryCh
		primaryCancel()
		if primaryErr == nil {
			return primary, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !IsRetryableTransportError(primaryErr) {
			return nil, primaryErr
		}
		return nil, errors.Join(primaryErr, altErr)
	case <-ctx.Done():
		primaryCancel()
		altCancel()
		primaryErr := <-primaryCh
		altErr := <-altCh
		if primaryErr == nil && altErr == nil {
			dropTransportSession(alternate, peer)
		}
		return nil, ctx.Err()
	}
}

func dropTransportSession(manager dataplane.RouterTransportManager, peer foundation.Hash) {
	if preferred, ok := manager.(preferredSessionManager); ok {
		preferred.DropSession(peer)
	}
}

func (m *TransportMux) readRandom(dst []byte) (int, error) {
	m.randMu.Lock()
	defer m.randMu.Unlock()
	if m.random != nil {
		return m.random(dst)
	}
	return rand.Read(dst)
}

func (m *TransportMux) fallbackStaggerForPair(peer foundation.Hash, primary, alternate dataplane.RouterTransportManager) time.Duration {
	base := m.fallbackStagger(peer)
	isPublicVeilFallback := base == transportPublicFallbackStagger && primary != nil && alternate != nil && primary == m.vquic && alternate == m.vtls
	if !isPublicVeilFallback {
		return base
	}
	// Rejection-sample [0, 400] ms uniformly without modulo bias.
	const staggerRange = 401
	const rejectLimit = 65536 - (65536 % staggerRange)
	var raw [2]byte
	for range 8 {
		if _, err := m.readRandom(raw[:]); err != nil {
			return 1200 * time.Millisecond
		}
		v := uint32(binary.BigEndian.Uint16(raw[:]))
		if v < rejectLimit {
			return time.Second + time.Duration(v%staggerRange)*time.Millisecond
		}
	}
	return 1200 * time.Millisecond
}

// fallbackStagger selects a short Happy Eyeballs stagger for local/private/test
// peers (low RTT) and a conservative WAN stagger for global unicast peers so
// healthy intercontinental handshakes finish without duplicate dialing.
func (m *TransportMux) fallbackStagger(peer foundation.Hash) time.Duration {
	if m == nil || m.database == nil {
		return transportPublicFallbackStagger
	}
	ref, ok := m.database.Routers().Get(peer)
	if !ok {
		return transportPublicFallbackStagger
	}
	sawHost := false
	addresses := ref.Info.Addresses()
	for {
		address, hasNext, err := addresses.Next()
		if err != nil || !hasNext {
			break
		}
		options := address.Options.Iterator()
		for {
			key, value, hasOpt, optErr := options.Next()
			if optErr != nil || !hasOpt {
				break
			}
			if !bytes.Equal(key, []byte("host")) {
				continue
			}
			ip, ipOK := controlplanenetdb.ParseIPBytes(value)
			if !ipOK {
				continue
			}
			sawHost = true
			if !isLocalOrTestAddr(ip) {
				return transportPublicFallbackStagger
			}
		}
	}
	if sawHost {
		return transportLocalFallbackStagger
	}
	return transportPublicFallbackStagger
}

func isLocalOrTestAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	// RFC 6598 CGNAT (100.64.0.0/10, used by Tailscale and private overlays).
	if b[0] == 100 && b[1]&0xC0 == 0x40 {
		return true
	}
	// RFC 5737 TEST-NET-1/2/3 (used by loopback/test fixtures).
	switch [3]byte{b[0], b[1], b[2]} {
	case [3]byte{192, 0, 2}, [3]byte{198, 51, 100}, [3]byte{203, 0, 113}:
		return true
	default:
		return false
	}
}

func (m *TransportMux) prepareTransportSession(manager dataplane.RouterTransportManager, peer foundation.Hash) (dataplane.RouterSessionSender, error) {
	provider, ok := manager.(dataplane.RouterSessionProvider)
	if !ok {
		return nil, dataplane.RouterErrSessionUnavailable
	}
	return provider.PreparedSession(peer)
}

func ensureTransportSession(ctx context.Context, manager dataplane.RouterTransportManager, peer foundation.Hash, attempts int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ensurer, ok := manager.(controlplanetunnel.SessionEnsurer)
	if !ok {
		return dataplane.RouterErrSessionUnavailable
	}
	timeout := transportSessionAttemptTimeout
	if deadline, ok := ctx.Deadline(); ok {
		// Keep an equal share of the remaining caller budget for the alternate.
		timeout = min(timeout, time.Until(deadline)/time.Duration(attempts))
	}
	attemptCtx, cancel := context.WithTimeoutCause(ctx, timeout, errTransportSessionAttemptTimeout)
	defer cancel()
	err := ensurer.EnsureSession(attemptCtx, peer)
	if err == nil {
		return nil
	}
	if parentErr := ctx.Err(); parentErr != nil {
		return parentErr
	}
	if errors.Is(err, context.DeadlineExceeded) && errors.Is(context.Cause(attemptCtx), errTransportSessionAttemptTimeout) {
		return errors.Join(err, errTransportSessionAttemptTimeout)
	}
	return err
}

// sessionDegraded reports whether the manager holds a session for peer that
// exists but cannot currently send; sessionManager skips it, yet dialing the
// same transport again would only return the degraded session.
func (m *TransportMux) sessionDegraded(manager dataplane.RouterTransportManager, peer foundation.Hash) bool {
	sessions, ok := manager.(preferredSessionManager)
	if !ok || !sessions.HasSession(peer) {
		return false
	}
	return !m.sessionViable(manager, peer)
}

// sessionViable reports whether the manager's session for peer can currently
// send. Managers that distinguish liveness from existence (SSU2 congestion
// degradation) override SessionViable; others fall back to HasSession.
func (m *TransportMux) sessionViable(manager dataplane.RouterTransportManager, peer foundation.Hash) bool {
	if viable, ok := manager.(dataplane.RouterSessionLivenessRegistry); ok {
		return viable.SessionViable(peer)
	}
	if sessions, ok := manager.(preferredSessionManager); ok {
		return sessions.HasSession(peer)
	}
	return false
}

// SessionViable reports whether any child transport has an authenticated
// session that can currently send. A degraded session that still exists for
// retransmission bookkeeping does not count as connected for peer selection.
func (m *TransportMux) SessionViable(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	for _, manager := range m.configuredManagers() {
		if manager != nil && m.sessionViable(manager, peer) {
			return true
		}
	}
	return false
}

// InspectPeerSession returns a read-only transport snapshot for the highest-
// priority viable session currently established to peer.
func (m *TransportMux) InspectPeerSession(peer foundation.Hash) (dataplane.RouterPeerSessionSnapshot, bool) {
	if m == nil {
		return dataplane.RouterPeerSessionSnapshot{}, false
	}
	ordered := [4]dataplane.RouterTransportManager{m.vquic, m.vtls, m.ntcp2, m.ssu2}
	for _, manager := range ordered {
		if manager == nil || !m.sessionViable(manager, peer) {
			continue
		}
		if inspector, ok := manager.(dataplane.RouterPeerSessionInspector); ok {
			if snap, found := inspector.InspectPeerSession(peer); found {
				return snap, true
			}
		}
	}
	return dataplane.RouterPeerSessionSnapshot{}, false
}

func (m *TransportMux) sessionManager(_ context.Context, peer foundation.Hash) (dataplane.RouterTransportManager, bool, error) {
	ordered := [4]dataplane.RouterTransportManager{m.vquic, m.vtls, m.ntcp2, m.ssu2}
	for _, manager := range ordered {
		if manager == nil {
			continue
		}
		preferred, ok := manager.(preferredSessionManager)
		if !ok || !m.sessionViable(manager, peer) {
			continue
		}
		if m.metrics != nil {
			m.metrics.IncTransportSessionReuses()
			if manager == m.ssu2 {
				m.metrics.IncTransportSSU2Promotions()
			}
		}
		return preferred, true, nil
	}
	return nil, false, nil
}

func (m *TransportMux) preferSSU2(capabilities transportCapabilities) bool {
	counter, ok := capabilities.ssu2.(activeSessionCounter)
	if !ok || !capabilities.directSSU2 {
		return false
	}
	minimum := minimumSSU2IPv4Peers
	if capabilities.ssu2IPv6 {
		minimum = minimumSSU2IPv6Peers
	}
	prefer := counter.ActiveSessionCount() < minimum
	if !prefer && capabilities.ssu2Introducer {
		if inspector, ok := capabilities.ssu2.(dataplane.RouterSSU2PeerInspector); ok {
			required, count := inspector.IntroducerStatus(capabilities.ssu2IPv6)
			prefer = required && count < minimumIntroducers
		}
	}
	if !prefer {
		return false
	}
	var choice [1]byte
	if _, err := m.readRandom(choice[:]); err != nil {
		return false
	}
	return choice[0]&3 != 0
}

func (m *TransportMux) configuredManagers() [4]dataplane.RouterTransportManager {
	return [4]dataplane.RouterTransportManager{m.vquic, m.vtls, m.ssu2, m.ntcp2}
}

func (m *TransportMux) currentTime() time.Time {
	if m != nil && m.now != nil {
		return m.now()
	}
	return time.Now()
}

// UsableRemoteRouterInfos counts peers whose verified transport address can be
// used to bootstrap a live session. Reseed RouterInfos remain dialable for the
// bounded 24-hour reseed window so a cold router can fetch 90-minute-fresh
// replacements instead of deadlocking with a populated but unusable NetDB.
func (m *TransportMux) UsableRemoteRouterInfos(now time.Time) int {
	return m.countUsableRemoteRouterInfos(now, 0)
}

// HasUsableRemoteRouterInfos reports whether at least minimum peers have a
// verified transport address usable to bootstrap a live session.
func (m *TransportMux) HasUsableRemoteRouterInfos(now time.Time, minimum int) bool {
	if minimum <= 0 {
		return true
	}
	return m.countUsableRemoteRouterInfos(now, minimum) >= minimum
}

func (m *TransportMux) countUsableRemoteRouterInfos(now time.Time, limit int) int {
	if m == nil || m.database == nil {
		return 0
	}
	nowMillis := uint64(now.UnixMilli())
	nowSeconds := uint64(now.Unix())
	var transportMask uint8
	if m.ntcp2 != nil {
		transportMask |= controlplanenetdb.TransportCapNTCP2
	}
	if m.ssu2 != nil {
		transportMask |= controlplanenetdb.TransportCapSSU2
	}
	if m.vtls != nil {
		transportMask |= controlplanenetdb.TransportCapVTLS
	}
	if m.vquic != nil {
		transportMask |= controlplanenetdb.TransportCapVQUIC
	}
	return m.database.Routers().CountUsableTransportPeers(nowMillis, limit, transportMask, func(info foundation.NetworkDatabaseRouterInfo) bool {
		if m.vquic != nil && veilPeerCapable(m.vquic, info, nowMillis, dataplane.RouterVQUICPeerCapable) && peerReachableByManager(m.vquic, info) {
			return true
		}
		if m.vtls != nil && veilPeerCapable(m.vtls, info, nowMillis, dataplane.RouterVTLSPeerCapable) && peerReachableByManager(m.vtls, info) {
			return true
		}
		if m.ntcp2 != nil && dataplane.RouterNTCP2PeerCapable(info, nowMillis) && peerReachableByManager(m.ntcp2, info) {
			return true
		}
		return m.ssu2 != nil && m.ssu2PeerUsable(info, nowSeconds)
	})
}

// HasSession reports whether any child transport has an authenticated session.
func (m *TransportMux) HasSession(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	for _, manager := range m.configuredManagers() {
		if sessions, ok := manager.(preferredSessionManager); ok && sessions.HasSession(peer) {
			return true
		}
	}
	return false
}

// CanSend reports whether the current verified RouterInfo has an address usable
// by one of this mux's configured transports.
func (m *TransportMux) CanSend(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	_, ok := m.capabilities(peer)
	return ok
}

// CanBuildTunnel reports whether a peer has any directly reachable configured
// transport. Introducer-only SSU2 remains valid only for ordinary delivery.
func (m *TransportMux) CanBuildTunnel(peer foundation.Hash) bool {
	if m == nil {
		return false
	}
	ref, ok := m.database.Routers().Get(peer)
	if !ok {
		return false
	}
	now := m.currentTime()
	nowMillis := uint64(now.UnixMilli())
	vquicOK := m.vquic != nil && veilPeerCapable(m.vquic, ref.Info, nowMillis, dataplane.RouterVQUICPeerCapable) && peerReachableByManager(m.vquic, ref.Info)
	vtlsOK := m.vtls != nil && veilPeerCapable(m.vtls, ref.Info, nowMillis, dataplane.RouterVTLSPeerCapable) && peerReachableByManager(m.vtls, ref.Info)
	ntcp2OK := m.ntcp2 != nil && dataplane.RouterNTCP2PeerCapable(ref.Info, nowMillis) && peerReachableByManager(m.ntcp2, ref.Info)
	ssu2OK := m.ssu2 != nil && m.directSSU2RouterInfoCapable(ref.Info, uint64(now.Unix()))
	return vquicOK || vtlsOK || ntcp2OK || ssu2OK
}

type veilPeerCapableInspector interface {
	PeerCapable(foundation.NetworkDatabaseRouterInfo, uint64) bool
}

func veilPeerCapable(manager dataplane.RouterTransportManager, info foundation.NetworkDatabaseRouterInfo, nowMillis uint64, fallback func(foundation.NetworkDatabaseRouterInfo, uint64) bool) bool {
	if inspector, ok := manager.(veilPeerCapableInspector); ok {
		return inspector.PeerCapable(info, nowMillis)
	}
	return fallback(info, nowMillis)
}

func peerReachableByManager(manager dataplane.RouterTransportManager, info foundation.NetworkDatabaseRouterInfo) bool {
	if inspector, ok := manager.(dataplane.RouterNTCP2PeerInspector); ok {
		return inspector.PeerReachable(info)
	}
	return true
}

func (m *TransportMux) selectManagers(peer foundation.Hash) (dataplane.RouterTransportManager, dataplane.RouterTransportManager, bool) {
	candidates := m.selectCandidates(peer)
	switch len(candidates) {
	case 0:
		return nil, nil, false
	case 1:
		return candidates[0], nil, true
	default:
		return candidates[0], candidates[1], true
	}
}

func (m *TransportMux) selectCandidates(peer foundation.Hash) []dataplane.RouterTransportManager {
	capabilities, ok := m.capabilities(peer)
	if !ok {
		return nil
	}
	candidates := make([]dataplane.RouterTransportManager, 0, 4)
	if capabilities.vquic != nil {
		candidates = append(candidates, capabilities.vquic)
	}
	if capabilities.vtls != nil {
		candidates = append(candidates, capabilities.vtls)
	}
	switch {
	case capabilities.ssu2 != nil && capabilities.ntcp2 != nil:
		if m.preferSSU2(capabilities) {
			candidates = append(candidates, capabilities.ssu2, capabilities.ntcp2)
		} else {
			candidates = append(candidates, capabilities.ntcp2, capabilities.ssu2)
		}
	case capabilities.ssu2 != nil:
		candidates = append(candidates, capabilities.ssu2)
	case capabilities.ntcp2 != nil:
		candidates = append(candidates, capabilities.ntcp2)
	}
	return candidates
}

func (m *TransportMux) capabilities(peer foundation.Hash) (transportCapabilities, bool) {
	ref, ok := m.database.Routers().Get(peer)
	if !ok {
		return transportCapabilities{}, false
	}
	now := m.currentTime()
	nowMillis := uint64(now.UnixMilli())
	if err := controlplanenetdb.ReseedRouterInfoFresh(ref.Info, nowMillis); err != nil {
		return transportCapabilities{}, false
	}
	var capabilities transportCapabilities
	if m.vquic != nil && veilPeerCapable(m.vquic, ref.Info, nowMillis, dataplane.RouterVQUICPeerCapable) && peerReachableByManager(m.vquic, ref.Info) {
		capabilities.vquic = m.vquic
	}
	if m.vtls != nil && veilPeerCapable(m.vtls, ref.Info, nowMillis, dataplane.RouterVTLSPeerCapable) && peerReachableByManager(m.vtls, ref.Info) {
		capabilities.vtls = m.vtls
	}
	if m.ntcp2 != nil && dataplane.RouterNTCP2PeerCapable(ref.Info, nowMillis) && peerReachableByManager(m.ntcp2, ref.Info) {
		capabilities.ntcp2 = m.ntcp2
	}
	if m.ssu2 != nil {
		if inspection, ok := m.inspectSSU2Peer(ref.Info, uint64(now.Unix())); ok {
			capabilities.ssu2 = m.ssu2
			capabilities.directSSU2 = inspection.Direct
			capabilities.ssu2IPv6 = inspection.IPv6
			capabilities.ssu2Introducer = inspection.Introducer
		}
	}
	hasAny := capabilities.vquic != nil || capabilities.vtls != nil || capabilities.ntcp2 != nil || capabilities.ssu2 != nil
	return capabilities, hasAny
}

func (m *TransportMux) inspectSSU2Peer(info foundation.NetworkDatabaseRouterInfo, now uint64) (dataplane.RouterSSU2PeerCapabilities, bool) {
	if inspector, ok := m.ssu2.(dataplane.RouterSSU2PeerInspector); ok {
		inspection := inspector.InspectPeer(info, now)
		if !inspection.Direct && !inspection.Introduced {
			return dataplane.RouterSSU2PeerCapabilities{}, false
		}
		return inspection, true
	}
	if !dataplane.RouterSSU2PeerCapable(info, now) {
		return dataplane.RouterSSU2PeerCapabilities{}, false
	}
	return dataplane.RouterInspectSSU2Peer(info, now), true
}

func (m *TransportMux) ssu2PeerUsable(info foundation.NetworkDatabaseRouterInfo, now uint64) bool {
	_, ok := m.inspectSSU2Peer(info, now)
	return ok
}

func (m *TransportMux) directSSU2RouterInfoCapable(info foundation.NetworkDatabaseRouterInfo, now uint64) bool {
	inspector, ok := m.ssu2.(dataplane.RouterSSU2PeerInspector)
	if !ok {
		return dataplane.RouterSSU2DirectPeerCapable(info, now)
	}
	return inspector.InspectPeer(info, now).Direct
}

// IsDirectRetryableTransportClassifier reports whether err itself (without
// unwrapping its underlying cause or multi-error children) directly classifies
// a retryable transport setup or delivery error.
func IsDirectRetryableTransportClassifier(err error) bool {
	if err == nil {
		return false
	}
	match := func(target error) bool {
		if err == target {
			return true
		}
		if direct, ok := err.(interface{ Is(error) bool }); ok {
			return direct.Is(target)
		}
		return false
	}
	return match(errTransportSessionAttemptTimeout) ||
		match(ErrTransportUnavailable) ||
		match(dataplane.RouterErrSessionUnavailable) ||
		match(dataplane.RouterErrNTCP2Peer) ||
		match(dataplane.RouterErrNTCP2Session) ||
		match(dataplane.RouterErrSSU2Peer) ||
		match(dataplane.RouterErrSSU2Session) ||
		match(dataplane.RouterErrSSU2Introduction) ||
		match(dataplane.RouterErrSSU2SendStalled) ||
		match(dataplane.RouterErrVTLSPeer) ||
		match(dataplane.RouterErrVTLSSession) ||
		match(dataplane.RouterErrVQUICPeer) ||
		match(dataplane.RouterErrVQUICSession)
}

// IsRetryableTransportError reports failures that occurred before an I2NP
// message could be delivered and are expected while selecting live peers.
func IsRetryableTransportError(err error) bool {
	if errors.Is(err, dataplane.RouterErrPeerDenied) {
		return false
	}
	if errors.Is(err, errTransportSessionAttemptTimeout) {
		return true
	}
	unavailable := errors.Is(err, ErrTransportUnavailable) || errors.Is(err, dataplane.RouterErrSessionUnavailable)
	ntcpSetupFailure := errors.Is(err, dataplane.RouterErrNTCP2Peer) || errors.Is(err, dataplane.RouterErrNTCP2Session)
	ssuSetupFailure := errors.Is(err, dataplane.RouterErrSSU2Peer) || errors.Is(err, dataplane.RouterErrSSU2Session) || errors.Is(err, dataplane.RouterErrSSU2Introduction) || errors.Is(err, dataplane.RouterErrSSU2SendStalled)
	veilSetupFailure := errors.Is(err, dataplane.RouterErrVTLSPeer) || errors.Is(err, dataplane.RouterErrVTLSSession) || errors.Is(err, dataplane.RouterErrVQUICPeer) || errors.Is(err, dataplane.RouterErrVQUICSession)
	if unavailable || ntcpSetupFailure || ssuSetupFailure || veilSetupFailure {
		return true
	}
	var operation *net.OpError
	if errors.As(err, &operation) {
		if operation.Op == "dial" {
			return true
		}
		if operation.Op == "write" && isRetryableWriteErrno(err) {
			return true
		}
	}
	return false
}

func isRetryableWriteErrno(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH)
}
