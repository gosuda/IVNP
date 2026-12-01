package relay

import (
	"errors"
	"net"
	"testing"
)

type panicReadReader struct{}

func (panicReadReader) Read([]byte) (int, error) {
	panic("source read panic")
}

func TestBidirectionalContainedSurvivesPanickingRecoverCallback(t *testing.T) {
	leftA, leftB := net.Pipe()
	rightA, rightB := net.Pipe()
	defer leftA.Close()
	defer leftB.Close()
	defer rightA.Close()
	defer rightB.Close()

	err := BidirectionalContained(leftB, rightB, panicReadReader{}, func(any) error {
		panic("recover callback panic")
	})
	if !errors.Is(err, ErrRecoveredPanic) {
		t.Fatalf("BidirectionalContained error = %v, want %v", err, ErrRecoveredPanic)
	}
}
