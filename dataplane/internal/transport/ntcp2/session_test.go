package ntcp2

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"

	"gosuda.org/ivnp/cryptography"
)

func TestSessionBidirectionalFrames(t *testing.T) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	leftSend, _ := NewDirection(key, sipKey, sipIV)
	leftReceive, _ := NewDirection(key, sipKey, sipIV)
	rightSend, _ := NewDirection(key, sipKey, sipIV)
	rightReceive, _ := NewDirection(key, sipKey, sipIV)
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	client := NewSession(left, leftSend, leftReceive)
	server := NewSession(right, rightSend, rightReceive)
	done := make(chan error, 1)
	go func() { done <- client.Write([]byte("hello")) }()
	got, err := server.Read(make([]byte, 5))
	if err != nil || !bytes.Equal(got, []byte("hello")) {
		t.Fatalf("server read=%q err=%v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSessionCloseReleasesDirections(t *testing.T) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	send, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	receive, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	session := NewSession(left, send, receive)
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	sessionCloseReleasesDirectionsRejected := !send.released || !receive.released || send.sip != (SipState{}) || receive.sip != (SipState{}) || send.nonceBuf != [cryptography.ChaChaNonceSize]byte{}
	if !sessionCloseReleasesDirectionsRejected {
		sessionCloseReleasesDirectionsRejected = receive.nonceBuf != [cryptography.ChaChaNonceSize]byte{}
	}
	if sessionCloseReleasesDirectionsRejected {
		t.Fatal("session close retained directional state")
	}
	if err := session.Write(nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v", err)
	}
}

func TestSessionConcurrentReadIsRaceFreeAndNilConnSafe(t *testing.T) {
	key, sipKey, sipIV := make([]byte, 32), make([]byte, 16), make([]byte, 8)
	leftSend, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	leftReceive, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	rightSend, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	rightReceive, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	client := NewSession(left, leftSend, leftReceive)
	server := NewSession(right, rightSend, rightReceive)
	defer client.Close()
	defer server.Close()

	const totalFrames = 32
	expected := make(map[string]bool, totalFrames)
	for i := range totalFrames {
		expected[fmt.Sprintf("frame-%02d", i)] = true
	}

	var mu sync.Mutex
	got := make(map[string]bool, totalFrames)
	var readers sync.WaitGroup
	errCh := make(chan error, 4)
	for range 2 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			buf := make([]byte, 32)
			for range totalFrames / 2 {
				plain, readErr := server.Read(buf)
				if readErr != nil {
					errCh <- readErr
					return
				}
				mu.Lock()
				got[string(plain)] = true
				mu.Unlock()
			}
		}()
	}

	for i := range totalFrames {
		if writeErr := client.Write([]byte(fmt.Sprintf("frame-%02d", i))); writeErr != nil {
			t.Fatalf("Write(%d): %v", i, writeErr)
		}
	}
	readers.Wait()
	close(errCh)
	for readErr := range errCh {
		t.Fatalf("concurrent Read error: %v", readErr)
	}
	if len(got) != len(expected) {
		t.Fatalf("received %d distinct frames, want %d", len(got), len(expected))
	}

	// Nil conn guards in Write, Read, and Close must never panic.
	nilSend, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	nilRecv, err := NewDirection(key, sipKey, sipIV)
	if err != nil {
		t.Fatal(err)
	}
	nilSess := NewSession(nil, nilSend, nilRecv)
	if err := nilSess.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write(nil conn) = %v, want net.ErrClosed", err)
	}
	if _, err := nilSess.Read(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read(nil conn) = %v, want net.ErrClosed", err)
	}
	if err := nilSess.Close(); err != nil {
		t.Fatalf("Close(nil conn) = %v, want nil", err)
	}
	if !nilSend.released || !nilRecv.released {
		t.Fatal("Close(nil conn) did not release directions")
	}
}
