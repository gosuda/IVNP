package ingress

import (
	"errors"
	"net"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

type panickingAddr struct{}

func (panickingAddr) Network() string { return "tcp" }
func (panickingAddr) String() string  { panic("addr string panic") }

type captureReporter struct {
	count int
	last  Panic
}

func (r *captureReporter) ReportRecoveredPanic(p Panic) {
	r.count++
	r.last = p
}

func TestMiningIngressRecoverBoundariesAndPanickingReporter(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		boundary := Boundary(t.Draw("boundary", gen.UintRange[uint8](1, 10)))
		nilErrp := t.Draw("nil_errp", gen.Bool())
		nilReporter := t.Draw("nil_reporter", gen.Bool())
		panicReporter := t.Draw("panic_reporter", gen.Bool())
		kind := t.Draw("kind", gen.UintRange[uint8](0, 4))

		var err error
		var errp *error
		if !nilErrp {
			errp = &err
		}
		var rep Reporter
		var capRep *captureReporter
		switch {
		case nilReporter:
			rep = nil
		case panicReporter:
			rep = panickingReporter{}
		default:
			capRep = &captureReporter{}
			rep = capRep
		}

		func() {
			defer Recover(errp, rep, boundary, nil)
			switch kind {
			case 0:
				return
			case 1:
				panic("str fault")
			case 2:
				panic(errors.New("err fault"))
			case 3:
				panic(42)
			case 4:
				var typedNil *int
				panic(typedNil)
			}
		}()

		if kind == 0 {
			if err != nil || (capRep != nil && capRep.count != 0) {
				t.Fatalf("no-panic path modified err=%v or reported", err)
			}
			return
		}
		if !nilErrp && !errors.Is(err, ErrRecoveredPanic) {
			t.Fatalf("expected ErrRecoveredPanic, got %v", err)
		}
		if capRep != nil {
			unexpected := capRep.count != 1 || capRep.last.Boundary != boundary
			if unexpected || len(capRep.last.Stack) == 0 {
				t.Fatalf("unexpected report: %#v", capRep.last)
			}
		}
	}, homun.WithChecks(150), homun.WithSwarm())
}

func TestMiningIngressRecoverSurvivesPanickingPeerAddr(t *testing.T) {
	t.Parallel()
	var err error
	var rep captureReporter
	var addr net.Addr = panickingAddr{}
	func() {
		defer Recover(&err, &rep, BoundaryNTCP2Frame, addr)
		panic("ingress fault")
	}()
	if !errors.Is(err, ErrRecoveredPanic) {
		t.Fatalf("Recover did not contain panicking peer.String(): err=%v", err)
	}
	if rep.count != 1 || rep.last.Peer != "" || rep.last.Boundary != BoundaryNTCP2Frame || len(rep.last.Stack) == 0 {
		t.Fatalf("expected panic report to be delivered with empty Peer, got count=%d last=%#v", rep.count, rep.last)
	}
}
