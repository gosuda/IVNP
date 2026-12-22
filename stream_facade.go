package ivnp

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
	"gosuda.org/ivnp/node"
)

// dialHedgeDelay staggers each subsequent network leg of an unqualified dial.
// The first bound network starts immediately; every further leg starts only
// after the previous one had this much head start, so a fast dedicated network
// wins without delaying a slow public fallback beyond one hedge interval.
const dialHedgeDelay = 250 * time.Millisecond

// namedEndpoint pairs a bound network name with its destination endpoint.
type namedEndpoint struct {
	name string
	ep   destination.DestinationEndpoint
}

// dialResult is one raced leg's outcome; a non-nil conn must be either the
// winner or closed by the caller.
type dialResult struct {
	name string
	conn net.Conn
	err  error
}

type Dialer struct {
	Destination *Destination
	Timeout     time.Duration
	Deadline    time.Time
	LocalPort   uint16
	// Policy optionally overrides the Destination's DialPolicy.
	// If nil, Destination.DialPolicy is inherited.
	Policy *DialPolicy
}

func (d *Dialer) resolvePolicy() DialPolicy {
	if d != nil && d.Policy != nil {
		p := *d.Policy
		if len(p.Legs) == 0 && p.Strategy == DialHappyEyeballs && p.FallbackDelay <= 0 {
			p.FallbackDelay = DefaultHappyEyeballsDelay
		}
		return p
	}
	if d != nil && d.Destination != nil {
		p := d.Destination.dialPolicy
		if len(p.Legs) == 0 && p.Strategy == DialHappyEyeballs && p.FallbackDelay <= 0 {
			p.FallbackDelay = DefaultHappyEyeballsDelay
		}
		return p
	}
	return DialPolicy{Strategy: DialHappyEyeballs, FallbackDelay: DefaultHappyEyeballsDelay}
}

func (d *Destination) explicitNetworkName(network string) (string, bool) {
	if network == "" {
		return "", false
	}
	if d.endpoints[network] != nil {
		return network, true
	}
	if name, ok := strings.CutSuffix(network, "-stream"); ok && name != "" {
		if d.endpoints[name] != nil {
			return name, true
		}
	}
	return "", false
}

func validateDialPolicyWithBound(field string, policy DialPolicy, isBound func(string) bool) error {
	if policy.Strategy > DialSequential {
		return invalidConfig(field + ".Strategy")
	}
	if policy.FallbackDelay < 0 {
		return invalidConfig(field + ".FallbackDelay")
	}
	if policy.Advance > DialAdvanceFastFail {
		return invalidConfig(field + ".Advance")
	}
	if len(policy.Legs) == 0 {
		if policy.Advance != DialAdvanceTimer {
			return invalidConfig(field + ".Advance")
		}
		seen := make(map[string]struct{}, len(policy.Networks))
		for i, name := range policy.Networks {
			if name == "" {
				return invalidConfig(field + ".Networks[" + strconv.Itoa(i) + "]")
			}
			if _, dup := seen[name]; dup {
				return invalidConfig(field + ".Networks[" + strconv.Itoa(i) + "]")
			}
			if isBound != nil && !isBound(name) {
				return invalidConfig(field + ".Networks[" + strconv.Itoa(i) + "]")
			}
			seen[name] = struct{}{}
		}
		return nil
	}
	if policy.Strategy != DialHappyEyeballs {
		return invalidConfig(field + ".Strategy")
	}
	if policy.FallbackDelay != 0 {
		return invalidConfig(field + ".FallbackDelay")
	}
	if len(policy.Networks) > 0 {
		return invalidConfig(field + ".Networks")
	}
	var seen map[string]struct{}
	if len(policy.Legs) > 8 {
		seen = make(map[string]struct{}, len(policy.Legs))
	}
	for i, leg := range policy.Legs {
		if leg.Network == "" {
			return invalidConfig(field + ".Legs[" + strconv.Itoa(i) + "].Network")
		}
		if seen != nil {
			if _, dup := seen[leg.Network]; dup {
				return invalidConfig(field + ".Legs[" + strconv.Itoa(i) + "].Network")
			}
			seen[leg.Network] = struct{}{}
		} else {
			for j := 0; j < i; j++ {
				if policy.Legs[j].Network == leg.Network {
					return invalidConfig(field + ".Legs[" + strconv.Itoa(i) + "].Network")
				}
			}
		}
		if isBound != nil && !isBound(leg.Network) {
			return invalidConfig(field + ".Legs[" + strconv.Itoa(i) + "].Network")
		}
		if leg.After < 0 || leg.After > maxDialLegAfter {
			return invalidConfig(field + ".Legs[" + strconv.Itoa(i) + "].After")
		}
	}
	return nil
}

type ListenConfig struct {
	Destination *Destination
}

// streamEndpoints resolves a stream network name to the bound endpoints it
// addresses according to the dial policy. An exact bound network name (or
// "<name>-stream") selects that network directly. Generic network names ("",
// "tcp", "tcp4", "tcp6", "stream", "ivnp", "ivnp-stream") select every bound
// network allowed by policy.Networks in preference order.
func (d *Destination) streamEndpoints(network string, policy DialPolicy) ([]namedEndpoint, error) {
	if network != "" {
		if ep := d.endpoints[network]; ep != nil {
			return []namedEndpoint{{name: network, ep: ep}}, nil
		}
		if name, ok := strings.CutSuffix(network, "-stream"); ok && name != "" {
			if ep := d.endpoints[name]; ep != nil {
				return []namedEndpoint{{name: name, ep: ep}}, nil
			}
		}
	}
	switch network {
	case "", "tcp", "tcp4", "tcp6", "stream", "ivnp", "ivnp-stream":
		return d.filteredEndpoints(policy)
	default:
		return nil, ErrUnsupportedNetwork
	}
}

func (d *Destination) filteredEndpoints(policy DialPolicy) ([]namedEndpoint, error) {
	if len(policy.Networks) == 0 {
		return d.allEndpoints(), nil
	}
	eps := make([]namedEndpoint, 0, len(policy.Networks))
	for _, name := range policy.Networks {
		if ep := d.endpoints[name]; ep != nil {
			eps = append(eps, namedEndpoint{name: name, ep: ep})
		}
	}
	if len(eps) == 0 {
		return nil, ErrUnsupportedNetwork
	}
	return eps, nil
}

func (d *Destination) allEndpoints() []namedEndpoint {
	eps := make([]namedEndpoint, 0, len(d.nets))
	for _, name := range d.nets {
		eps = append(eps, namedEndpoint{name: name, ep: d.endpoints[name]})
	}
	return eps
}

func (d *Destination) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *Destination) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&Dialer{Destination: d}).DialContext(ctx, network, address)
}

// DialStream opens a stream to address across all bound networks using the
// destination's DialPolicy (Happy Eyeballs by default).
func (d *Destination) DialStream(ctx context.Context, address string) (net.Conn, error) {
	return d.DialContext(ctx, "", address)
}

// DialNetwork opens a stream to address strictly over the named bound network
// (for example, "lan" or "i2p"), bypassing multi-network racing.
func (d *Destination) DialNetwork(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	if d == nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: ErrDestinationRequired}
	}
	if _, ok := d.endpoints[network]; !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: ErrUnsupportedNetwork}
	}
	return (&Dialer{
		Destination: d,
		Policy:      &DialPolicy{Strategy: DialSequential, Networks: []string{network}},
	}).DialContext(ctx, network, address)
}

func (d *Dialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	if d.Destination == nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: ErrDestinationRequired}
	}
	owner := d.Destination
	if err := owner.beginOperation(); err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	defer owner.endOperation()
	if d.Timeout < 0 {
		return nil, &net.OpError{Op: "dial", Net: network, Err: invalidConfig("Dialer.Timeout")}
	}
	if d.Policy != nil {
		if err := validateDialPolicyWithBound("Dialer.Policy", *d.Policy, func(name string) bool {
			return owner.endpoints[name] != nil
		}); err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
	}
	policy := d.resolvePolicy()
	explicitNet, isExplicit := owner.explicitNetworkName(network)
	var tasks []dialTask
	if !isExplicit {
		switch network {
		case "", "tcp", "tcp4", "tcp6", "stream", "ivnp", "ivnp-stream":
		default:
			return nil, &net.OpError{Op: "dial", Net: network, Err: ErrUnsupportedNetwork}
		}
		var err error
		tasks, err = owner.buildDialTasks(policy)
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
	}
	deadline := d.Deadline
	if d.Timeout > 0 {
		limit := time.Now().Add(d.Timeout)
		if deadline.IsZero() || limit.Before(deadline) {
			deadline = limit
		}
	}
	setup, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(owner.ctx, cancel)
	defer func() { stop(); cancel() }()
	if parent, ok := setup.Deadline(); !deadline.IsZero() && (!ok || deadline.Before(parent)) {
		limited, expire := context.WithDeadlineCause(setup, deadline, os.ErrDeadlineExceeded)
		defer expire()
		setup = limited
	}
	target, err := resolveAddr(setup, owner.owner.resolver, address)
	if err == nil && (target.Hash == (Hash{}) || target.Port == 0) {
		err = ErrAddressInvalid
	}
	if err == nil {
		err = setup.Err()
	}
	var connection net.Conn
	var netName string
	if err == nil {
		if isExplicit {
			connection, netName, err = owner.dialExplicitNetwork(setup, explicitNet, target.String(), d.LocalPort)
		} else {
			connection, netName, err = dialScheduledTasks(setup, owner, tasks, policy.Strategy == DialSequential, policy.Advance == DialAdvanceFastFail, target.String(), d.LocalPort)
		}
	}
	if err == nil {
		err = setup.Err()
	}
	if err != nil {
		if connection != nil {
			err = errors.Join(err, connection.Close())
		}
		if errors.Is(err, context.DeadlineExceeded) && errors.Is(context.Cause(setup), os.ErrDeadlineExceeded) {
			err = os.ErrDeadlineExceeded
		}
		if owner.ctx.Err() != nil {
			err = errors.Join(net.ErrClosed, err)
		}
		return nil, &net.OpError{Op: "dial", Net: network, Addr: target, Err: err}
	}
	wrapped, err := owner.wrapStream(connection, network, netName)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Addr: target, Err: err}
	}
	return wrapped, nil
}

type dialTask struct {
	name       string
	ep         destination.DestinationEndpoint
	domain     *node.DomainEndpoint
	legs       []node.DomainDialLeg
	after      time.Duration
	fastFail   bool
	sequential bool
}

func (d *Destination) dialExplicitNetwork(setup context.Context, netName, target string, localPort uint16) (net.Conn, string, error) {
	if dom := d.netDomain[netName]; dom != nil {
		conn, err := dom.DialPinnedStream(setup, target, localPort, netName)
		if err != nil {
			return nil, "", err
		}
		return conn, netName, nil
	}
	backend, ok := d.endpoints[netName].(destination.StreamDestinationEndpoint)
	if !ok {
		return nil, "", ErrUnsupportedIdentity
	}
	conn, err := backend.DialStream(setup, target, localPort)
	if err != nil {
		return nil, "", err
	}
	return conn, netName, nil
}

func (d *Destination) scheduledDialLegs(policy DialPolicy) ([]node.DomainDialLeg, error) {
	if len(policy.Legs) > 0 {
		legs := make([]node.DomainDialLeg, 0, len(policy.Legs))
		for _, leg := range policy.Legs {
			if d.endpoints[leg.Network] == nil {
				return nil, ErrUnsupportedNetwork
			}
			legs = append(legs, node.DomainDialLeg{Network: leg.Network, After: leg.After})
		}
		return legs, nil
	}
	eps, err := d.filteredEndpoints(policy)
	if err != nil {
		return nil, err
	}
	delay := policy.FallbackDelay
	if delay <= 0 {
		delay = DefaultHappyEyeballsDelay
	}
	legs := make([]node.DomainDialLeg, 0, len(eps))
	for i, ne := range eps {
		var after time.Duration
		if policy.Strategy == DialHappyEyeballs && i > 0 {
			after = delay * time.Duration(i)
		}
		legs = append(legs, node.DomainDialLeg{Network: ne.name, After: after})
	}
	return legs, nil
}

func appendDomainDialLeg(tasks []dialTask, domainIdx map[*node.DomainEndpoint]int, dom *node.DomainEndpoint, leg node.DomainDialLeg, sequential bool) bool {
	if sequential {
		if n := len(tasks); n > 0 && tasks[n-1].domain == dom {
			tasks[n-1].legs = append(tasks[n-1].legs, leg)
			return true
		}
		return false
	}
	idx, exists := domainIdx[dom]
	if !exists {
		return false
	}
	tasks[idx].legs = append(tasks[idx].legs, leg)
	if leg.After < tasks[idx].after {
		tasks[idx].after = leg.After
	}
	return true
}

func normalizeDomainTaskOffsets(task *dialTask) {
	if task.domain == nil {
		return
	}
	base := task.after
	for j := range task.legs {
		task.legs[j].After -= base
	}
}

func (d *Destination) buildDialTasks(policy DialPolicy) ([]dialTask, error) {
	legs, err := d.scheduledDialLegs(policy)
	if err != nil {
		return nil, err
	}
	if len(legs) == 0 {
		return nil, ErrUnsupportedNetwork
	}

	tasks := make([]dialTask, 0, len(legs))
	hasDomains := len(d.domains) > 0 || len(d.netDomain) > 0
	sequential := policy.Strategy == DialSequential
	var domainIdx map[*node.DomainEndpoint]int
	if hasDomains && !sequential {
		domainIdx = make(map[*node.DomainEndpoint]int, max(len(d.domains), 1))
	}
	for _, leg := range legs {
		var dom *node.DomainEndpoint
		if hasDomains {
			dom = d.netDomain[leg.Network]
		}
		if dom == nil {
			tasks = append(tasks, dialTask{
				name:  leg.Network,
				ep:    d.endpoints[leg.Network],
				after: leg.After,
			})
			continue
		}
		if appendDomainDialLeg(tasks, domainIdx, dom, leg, sequential) {
			continue
		}
		if domainIdx != nil {
			domainIdx[dom] = len(tasks)
		}
		tasks = append(tasks, dialTask{
			name:       leg.Network,
			domain:     dom,
			legs:       []node.DomainDialLeg{leg},
			after:      leg.After,
			fastFail:   policy.Advance == DialAdvanceFastFail,
			sequential: sequential,
		})
	}
	if hasDomains {
		for i := range tasks {
			normalizeDomainTaskOffsets(&tasks[i])
		}
	}
	return tasks, nil
}

func runDialTask(ctx context.Context, task dialTask, target string, localPort uint16) (net.Conn, string, error) {
	if task.domain != nil {
		schedCtx := node.WithDomainDialSchedule(ctx, node.DomainDialSchedule{
			Legs:            task.legs,
			FastFailAdvance: task.fastFail,
			Sequential:      task.sequential,
		})
		conn, err := task.domain.DialStream(schedCtx, target, localPort)
		if err != nil {
			return nil, "", err
		}
		netName := task.name
		if state, ok := conn.(destination.ConnectionState); ok {
			if liveNet, _, _ := state.ConnectionState(); liveNet != "" {
				netName = liveNet
			}
		}
		return conn, netName, nil
	}
	backend, ok := task.ep.(destination.StreamDestinationEndpoint)
	if !ok {
		return nil, "", ErrUnsupportedIdentity
	}
	conn, err := backend.DialStream(ctx, target, localPort)
	if err != nil {
		return nil, "", err
	}
	return conn, task.name, nil
}

func waitDialDelay(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func dialEndpoints(setup context.Context, eps []namedEndpoint, policy DialPolicy, target string, localPort uint16) (net.Conn, string, error) {
	if len(eps) == 0 {
		return nil, "", ErrUnsupportedNetwork
	}
	var tasks []dialTask
	if len(policy.Legs) > 0 {
		byName := make(map[string]destination.DestinationEndpoint, len(eps))
		for _, ne := range eps {
			byName[ne.name] = ne.ep
		}
		tasks = make([]dialTask, 0, len(policy.Legs))
		for _, leg := range policy.Legs {
			ep := byName[leg.Network]
			if ep == nil {
				return nil, "", ErrUnsupportedNetwork
			}
			tasks = append(tasks, dialTask{name: leg.Network, ep: ep, after: leg.After})
		}
	} else {
		tasks = make([]dialTask, 0, len(eps))
		for i, ne := range eps {
			var after time.Duration
			if policy.Strategy == DialHappyEyeballs && i > 0 {
				delay := policy.FallbackDelay
				if delay <= 0 {
					delay = DefaultHappyEyeballsDelay
				}
				after = delay * time.Duration(i)
			}
			tasks = append(tasks, dialTask{name: ne.name, ep: ne.ep, after: after})
		}
	}
	return dialScheduledTasks(setup, nil, tasks, policy.Strategy == DialSequential, policy.Advance == DialAdvanceFastFail, target, localPort)
}

func dialScheduledTasks(setup context.Context, owner *Destination, tasks []dialTask, sequential, fastFail bool, target string, localPort uint16) (net.Conn, string, error) {
	if len(tasks) == 0 {
		return nil, "", ErrUnsupportedNetwork
	}
	if len(tasks) == 1 {
		if err := waitDialDelay(setup, tasks[0].after); err != nil {
			return nil, "", err
		}
		return runDialTask(setup, tasks[0], target, localPort)
	}

	if sequential {
		var errs []error
		for _, task := range tasks {
			if err := setup.Err(); err != nil {
				errs = append(errs, err)
				break
			}
			conn, name, err := runDialTask(setup, task, target, localPort)
			if err == nil {
				return conn, name, nil
			}
			errs = append(errs, err)
		}
		return nil, "", errors.Join(errs...)
	}

	var stackOrdered [8]dialTask
	var ordered []dialTask
	if len(tasks) <= len(stackOrdered) {
		ordered = stackOrdered[:len(tasks)]
	} else {
		ordered = make([]dialTask, len(tasks))
	}
	copy(ordered, tasks)
	slices.SortStableFunc(ordered, func(a, b dialTask) int {
		return cmp.Compare(a.after, b.after)
	})

	startTime := time.Now()
	if ordered[0].after > 0 {
		if err := waitDialDelay(setup, ordered[0].after); err != nil {
			return nil, "", err
		}
	}

	results := make(chan dialResult, len(ordered))
	race, cancel := context.WithCancel(setup)
	defer cancel()
	var won atomic.Bool

	launched := 0
	inFlight := 0
	nextIdx := 0
	launchNextGroup := func() {
		if nextIdx >= len(ordered) {
			return
		}
		groupAfter := ordered[nextIdx].after
		end := nextIdx + 1
		for end < len(ordered) && ordered[end].after == groupAfter {
			end++
		}
		for _, task := range ordered[nextIdx:end] {
			launched++
			inFlight++
			go func(t dialTask) {
				conn, name, err := runDialTask(race, t, target, localPort)
				if err == nil && won.Load() {
					_ = conn.Close()
					conn = nil
				}
				results <- dialResult{name: name, conn: conn, err: err}
			}(task)
		}
		nextIdx = end
	}

	launchNextGroup()

	var timer *time.Timer
	var timerCh <-chan time.Time
	armTimer := func() {
		if timer != nil {
			timer.Stop()
			timer = nil
			timerCh = nil
		}
		if nextIdx >= len(ordered) {
			return
		}
		remaining := ordered[nextIdx].after - time.Since(startTime)
		if remaining <= 0 {
			remaining = 0
		}
		timer = time.NewTimer(remaining)
		timerCh = timer.C
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	armTimer()

	completed := 0
	var errs []error
	raceDone := race.Done()
	for completed < launched || nextIdx < len(ordered) {
		if nextIdx < len(ordered) && fastFail && inFlight == 0 {
			launchNextGroup()
			armTimer()
			continue
		}
		select {
		case r := <-results:
			completed++
			inFlight--
			if r.err == nil && r.conn != nil && !won.Swap(true) {
				cancel()
				startDrainDialResults(owner, results, launched-completed)
				return r.conn, r.name, nil
			}
			if r.conn != nil {
				_ = r.conn.Close()
			}
			errs = append(errs, r.err)
		case <-timerCh:
			if nextIdx < len(ordered) {
				launchNextGroup()
				armTimer()
			}
		case <-raceDone:
			nextIdx = len(ordered)
			if timer != nil {
				timer.Stop()
				timer = nil
				timerCh = nil
			}
			raceDone = nil
			errs = append(errs, race.Err())
		}
	}
	return nil, "", errors.Join(errs...)
}

func startDrainDialResults(owner *Destination, results <-chan dialResult, rem int) {
	if rem <= 0 {
		return
	}
	if owner != nil {
		owner.operations.Go(func() {
			drainDialResults(results, rem)
		})
		return
	}
	go drainDialResults(results, rem)
}

// drainDialResults closes connections produced by legs that lost the race.
func drainDialResults(results <-chan dialResult, n int) {
	for i := 0; i < n; i++ {
		if r := <-results; r.conn != nil {
			_ = r.conn.Close()
		}
	}
}

func (d *Destination) Listen(network, address string) (net.Listener, error) {
	return d.ListenContext(context.Background(), network, address)
}

func (d *Destination) ListenContext(ctx context.Context, network, address string) (net.Listener, error) {
	return (&ListenConfig{Destination: d}).Listen(ctx, network, address)
}

// ListenStream listens for incoming streams on address across all bound
// networks, returning a merged listener when multiple networks are bound.
func (d *Destination) ListenStream(ctx context.Context, address string) (net.Listener, error) {
	return d.ListenContext(ctx, "", address)
}

// ListenNetwork listens for incoming streams strictly on the named bound
// network (for example, "lan" or "i2p").
func (d *Destination) ListenNetwork(ctx context.Context, network, address string) (net.Listener, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if d == nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrDestinationRequired}
	}
	if _, ok := d.endpoints[network]; !ok {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrUnsupportedNetwork}
	}
	return d.ListenContext(ctx, network, address)
}

func (lc *ListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if lc.Destination == nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrDestinationRequired}
	}
	d := lc.Destination
	if err := d.beginOperation(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	defer d.endOperation()
	var eps []listenTarget
	if explicitNet, isExplicit := d.explicitNetworkName(network); isExplicit {
		if d.netDomain[explicitNet] != nil {
			return nil, &net.OpError{Op: "listen", Net: network, Err: invalidConfig("ListenNetwork")}
		}
		backend, ok := d.endpoints[explicitNet].(destination.StreamDestinationEndpoint)
		if !ok {
			return nil, &net.OpError{Op: "listen", Net: network, Err: ErrUnsupportedIdentity}
		}
		eps = []listenTarget{{name: explicitNet, backend: backend}}
	} else {
		switch network {
		case "", "tcp", "tcp4", "tcp6", "stream", "ivnp", "ivnp-stream":
		default:
			return nil, &net.OpError{Op: "listen", Net: network, Err: ErrUnsupportedNetwork}
		}
		seenDomain := make(map[*node.DomainEndpoint]bool, len(d.domains))
		for _, name := range d.nets {
			if dom := d.netDomain[name]; dom != nil {
				if seenDomain[dom] {
					continue
				}
				seenDomain[dom] = true
				eps = append(eps, listenTarget{name: name, backend: dom})
				continue
			}
			backend, ok := d.endpoints[name].(destination.StreamDestinationEndpoint)
			if !ok {
				return nil, &net.OpError{Op: "listen", Net: network, Err: ErrUnsupportedIdentity}
			}
			eps = append(eps, listenTarget{name: name, backend: backend})
		}
	}
	local, err := parseBindAddress(d.hash, address)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	setup, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer func() { stop(); cancel() }()
	subs := make([]*streamListener, 0, len(eps))
	for _, ne := range eps {
		var listener net.Listener
		listener, err = ne.backend.ListenStream(setup, local.String())
		if err == nil {
			err = setup.Err()
		}
		if err != nil {
			break
		}
		bound, parseErr := ParseAddr(listener.Addr().String())
		if parseErr != nil {
			err = errors.Join(parseErr, listener.Close())
			break
		}
		if local.Port == 0 && bound.Port != 0 {
			local.Port = bound.Port
		}
		subs = append(subs, &streamListener{Listener: listener, owner: d, addr: bound, network: ne.name, netName: ne.name})
	}
	if err != nil {
		for _, sub := range subs {
			err = errors.Join(err, sub.Listener.Close())
		}
		if d.ctx.Err() != nil {
			err = errors.Join(net.ErrClosed, err)
		}
		return nil, &net.OpError{Op: "listen", Net: network, Addr: local, Err: err}
	}
	if len(subs) == 1 {
		wrapped := subs[0]
		wrapped.network = network
		if err = d.registerResource(wrapped); err != nil {
			return nil, errors.Join(err, wrapped.Close())
		}
		return wrapped, nil
	}
	merged := newMergedListener(d, subs)
	if err = d.registerResource(merged); err != nil {
		return nil, errors.Join(err, merged.Close())
	}
	return merged, nil
}

func (lc *ListenConfig) ListenPacket(ctx context.Context, network, address string) (*PacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if lc.Destination == nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrDestinationRequired}
	}
	return lc.Destination.ListenPacketContext(ctx, network, address)
}

func (lc *ListenConfig) ListenUnauthPacket(ctx context.Context, network, address string) (*UnauthPacketConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if lc.Destination == nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: ErrDestinationRequired}
	}
	return lc.Destination.ListenUnauthPacketContext(ctx, network, address)
}

type streamConn struct {
	net.Conn
	owner   *Destination
	local   Addr
	remote  Addr
	network string
	netName string
	once    sync.Once
	err     error
}

type listenTarget struct {
	name    string
	backend destination.StreamDestinationEndpoint
}

// StreamInfo describes an established IVNP stream connection. Network, Path,
// and Migrations report live values reflecting any mid-stream route migrations.
type StreamInfo struct {
	// Network is the live bound network context name (for example "lan",
	// "ivnp_net", or "i2p") currently carrying this stream.
	Network string
	// Path reports whether this stream is currently running directly (0-hop) or
	// through a relayed tunnel path.
	Path ConnectionPath
	// Migrations is the number of live mid-stream route or network migrations
	// completed on this connection since it was established.
	Migrations uint64
	// LocalAddr is the local destination hash and virtual I2P port.
	LocalAddr Addr
	// RemoteAddr is the authenticated peer destination hash and virtual I2P port.
	RemoteAddr Addr
	// RemoteDestination is an independent copy of the authenticated peer's
	// I2P-base64 public destination identity, when exposed by the underlying stream.
	RemoteDestination []byte
}

// ParseDestinationPublicKey extracts the Ed25519 signing public key from an
// I2P-base64 encoded public destination identity (such as
// Destination.Destination() or StreamInfo.RemoteDestination).
func ParseDestinationPublicKey(encoded []byte) (ed25519.PublicKey, error) {
	if len(encoded) == 0 {
		return nil, ErrUnsupportedIdentity
	}
	raw, err := foundation.DecodeI2PBase64(encoded)
	if err != nil {
		return nil, errors.Join(ErrUnsupportedIdentity, err)
	}
	id, n, err := foundation.ParseIdentity(raw)
	if err != nil || n != len(raw) {
		return nil, errors.Join(ErrUnsupportedIdentity, err)
	}
	if id.SigningKeyType() != foundation.SigningEdDSASHA512Ed25519 {
		return nil, ErrUnsupportedIdentity
	}
	first, rest := id.SigningKeyParts()
	if len(first)+len(rest) != ed25519.PublicKeySize {
		return nil, ErrUnsupportedIdentity
	}
	key := make(ed25519.PublicKey, 0, ed25519.PublicKeySize)
	key = append(key, first...)
	key = append(key, rest...)
	return key, nil
}

// RemoteSigningKey extracts the authenticated peer's Ed25519 signing public key
// from RemoteDestination.
func (s StreamInfo) RemoteSigningKey() (ed25519.PublicKey, error) {
	return ParseDestinationPublicKey(s.RemoteDestination)
}

// ParseDestinationSigningKey extracts the validated signing public key from an
// I2P-base64 encoded public destination identity (such as
// Destination.Destination() or StreamInfo.RemoteDestination). It returns
// ed25519.PublicKey for Ed25519/Red25519 destinations and *ecdsa.PublicKey for
// ECDSA P-256/P-384/P-521 destinations.
func ParseDestinationSigningKey(encoded []byte) (crypto.PublicKey, error) {
	if len(encoded) == 0 {
		return nil, ErrUnsupportedIdentity
	}
	raw, err := foundation.DecodeI2PBase64(encoded)
	if err != nil {
		return nil, errors.Join(ErrUnsupportedIdentity, err)
	}
	id, n, err := foundation.ParseIdentity(raw)
	if err != nil || n != len(raw) {
		return nil, errors.Join(ErrUnsupportedIdentity, err)
	}
	pub, err := foundation.ParseSigningPublicKey(id)
	if err != nil {
		return nil, errors.Join(ErrUnsupportedIdentity, err)
	}
	return pub, nil
}

// RemoteSigningPublicKey extracts the authenticated peer's validated signing
// public key (ed25519.PublicKey or *ecdsa.PublicKey) from RemoteDestination.
func (s StreamInfo) RemoteSigningPublicKey() (crypto.PublicKey, error) {
	return ParseDestinationSigningKey(s.RemoteDestination)
}

// ConnInfo reports IVNP metadata for a stream connection returned by
// Destination.Dial*, Dialer.Dial*, or a Destination listener's Accept.
// Non-IVNP connections return a zero StreamInfo and false.
func ConnInfo(conn net.Conn) (StreamInfo, bool) {
	if provider, ok := conn.(interface{ StreamInfo() StreamInfo }); ok {
		return provider.StreamInfo(), true
	}
	return StreamInfo{}, false
}

func connectionPathOf(conn net.Conn) ConnectionPath {
	if p, ok := conn.(interface{ ConnectionPath() ConnectionPath }); ok {
		return p.ConnectionPath()
	}
	return ConnectionPathUnknown
}

func remoteDestinationOf(conn net.Conn) []byte {
	if p, ok := conn.(interface{ RemoteDestination() []byte }); ok {
		if raw := p.RemoteDestination(); len(raw) > 0 {
			return append([]byte(nil), raw...)
		}
	}
	return nil
}

func (c *streamConn) StreamInfo() StreamInfo {
	if c == nil {
		return StreamInfo{}
	}
	netName := c.netName
	path := connectionPathOf(c.Conn)
	var migrations uint64
	if state, ok := c.Conn.(destination.ConnectionState); ok {
		liveNet, livePath, liveMigs := state.ConnectionState()
		if liveNet != "" {
			netName = liveNet
		}
		if livePath != ConnectionPathUnknown {
			path = livePath
		}
		migrations = liveMigs
	}
	return StreamInfo{
		Network:           netName,
		Path:              path,
		Migrations:        migrations,
		LocalAddr:         c.local,
		RemoteAddr:        c.remote,
		RemoteDestination: remoteDestinationOf(c.Conn),
	}
}

// Reset aborts the stream immediately with FlagReset (unlike Close's graceful
// FIN teardown) and unregisters the connection from its parent Destination so
// callers resetting without Close never leak resources. Calling Reset after an
// in-progress graceful Close still transmits FlagReset; subsequent Close calls
// are safe no-ops.
func (c *streamConn) Reset() error {
	if c == nil || c.Conn == nil {
		return net.ErrClosed
	}
	resetter, ok := c.Conn.(interface{ Reset() error })
	if !ok {
		return errors.ErrUnsupported
	}
	err := resetter.Reset()
	c.once.Do(func() {
		c.err = nil
	})
	if c.owner != nil {
		c.owner.unregisterResource(c)
	}
	if err != nil {
		return &net.OpError{Op: "reset", Net: c.network, Source: c.local, Addr: c.remote, Err: err}
	}
	return nil
}

func (c *streamConn) CloseWrite() error {
	if c == nil || c.Conn == nil {
		return net.ErrClosed
	}
	cw, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.ErrUnsupported
	}
	if err := cw.CloseWrite(); err != nil {
		return &net.OpError{Op: "close", Net: c.network, Source: c.local, Addr: c.remote, Err: err}
	}
	return nil
}

type binaryAddrConn interface {
	LocalAddrBinary() (foundation.Hash, uint16)
	RemoteAddrBinary() (foundation.Hash, uint16)
}

func (d *Destination) wrapStream(connection net.Conn, network, netName string) (net.Conn, error) {
	var local, remote Addr
	if bac, ok := connection.(binaryAddrConn); ok {
		lh, lp := bac.LocalAddrBinary()
		rh, rp := bac.RemoteAddrBinary()
		local = Addr{Hash: lh, Port: lp}
		remote = Addr{Hash: rh, Port: rp}
	} else {
		var err error
		local, err = ParseAddr(connection.LocalAddr().String())
		if err != nil {
			return nil, errors.Join(err, connection.Close())
		}
		remote, err = ParseAddr(connection.RemoteAddr().String())
		if err != nil {
			return nil, errors.Join(err, connection.Close())
		}
	}
	wrapped := &streamConn{Conn: connection, owner: d, local: local, remote: remote, network: network, netName: netName}
	if err := d.registerResource(wrapped); err != nil {
		return nil, errors.Join(err, wrapped.Close())
	}
	return wrapped, nil
}

func (c *streamConn) LocalAddr() net.Addr  { return c.local }
func (c *streamConn) RemoteAddr() net.Addr { return c.remote }

func (c *streamConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && err != io.EOF {
		return n, &net.OpError{Op: "read", Net: c.network, Source: c.local, Addr: c.remote, Err: err}
	}
	return n, err
}

func (c *streamConn) Write(p []byte) (int, error) {
	total := 0
	for {
		n, err := c.Conn.Write(p)
		total += n
		if err != nil {
			return total, &net.OpError{Op: "write", Net: c.network, Source: c.local, Addr: c.remote, Err: err}
		}
		if n >= len(p) {
			return total, nil
		}
		if n <= 0 {
			return total, &net.OpError{Op: "write", Net: c.network, Source: c.local, Addr: c.remote, Err: io.ErrShortWrite}
		}
		p = p[n:]
	}
}

func (c *streamConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		c.owner.unregisterResource(c)
	})
	return c.err
}

type streamListener struct {
	net.Listener
	owner   *Destination
	addr    Addr
	network string
	netName string
	once    sync.Once
	err     error
}

func (l *streamListener) Addr() net.Addr { return l.addr }

func (l *streamListener) Accept() (net.Conn, error) {
	connection, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.owner.wrapStream(connection, l.network, l.netName)
}

func (l *streamListener) Close() error {
	l.once.Do(func() {
		l.err = l.Listener.Close()
		l.owner.unregisterResource(l)
	})
	return l.err
}

// mergedListener multiplexes Accept across one listener per bound network so
// an unqualified Listen serves every network the destination is bound to. A
// failed sub-listener retires independently: healthy networks keep serving,
// and a terminal error surfaces only once no sub-listener remains active.
type mergedListener struct {
	owner *Destination
	subs  []*streamListener
	addr  Addr
	ch    chan acceptResult
	done  chan struct{}
	alive atomic.Int32
	once  sync.Once
	err   error
}

type acceptResult struct {
	conn net.Conn
	err  error
}

func newMergedListener(owner *Destination, subs []*streamListener) *mergedListener {
	l := &mergedListener{
		owner: owner, subs: subs, addr: subs[0].addr,
		ch:   make(chan acceptResult, max(len(subs)*4, 16)),
		done: make(chan struct{}),
	}
	l.alive.Store(int32(len(subs)))
	for _, sub := range subs {
		go l.feed(sub)
	}
	return l
}

// feed forwards accepted connections until the sub-listener fails. The error
// is buffered for Accept only when this is the last active sub-listener;
// otherwise the failure is contained to its own network.
func (l *mergedListener) feed(sub *streamListener) {
	var err error
	defer func() {
		if l.alive.Add(-1) == 0 {
			// err is nil when this feed exited because Close drained it;
			// only a genuine accept failure is a terminal error.
			if err != nil {
				select {
				case l.ch <- acceptResult{err: err}:
				case <-l.done:
				}
			}
			close(l.ch)
		}
	}()
	for {
		var conn net.Conn
		conn, err = sub.Accept()
		if err != nil {
			break
		}
		select {
		case l.ch <- acceptResult{conn: conn}:
		case <-l.done:
			_ = conn.Close()
			return
		}
	}
}

func (l *mergedListener) Accept() (net.Conn, error) {
	r, ok := <-l.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return r.conn, r.err
}

func (l *mergedListener) Addr() net.Addr { return l.addr }

// Close stops every sub-listener and drains connections already buffered in
// the accept channel; they were accepted from the OS and must not leak. It is
// idempotent and reports the joined sub-listener close errors.
func (l *mergedListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		errs := make([]error, 0, len(l.subs))
		for _, sub := range l.subs {
			errs = append(errs, sub.Listener.Close())
		}
		// Range until the last feed goroutine closes ch: every buffered
		// accepted connection was taken from the OS and must not leak.
		for r := range l.ch {
			if r.conn != nil {
				errs = append(errs, r.conn.Close())
			}
		}
		l.err = errors.Join(errs...)
		l.owner.unregisterResource(l)
	})
	return l.err
}
