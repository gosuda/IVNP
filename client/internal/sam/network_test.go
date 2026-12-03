package sam

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"gosuda.org/ivnp/foundation"
)

func TestNetworkStreamDialAndListen(t *testing.T) {
	privateDestination := testPrivateDestination(t)
	bridge := newFakeBridge(t, privateDestination)
	defer bridge.Close()

	network, err := New(Config{Address: bridge.listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if err := network.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if network.B32() == "" || network.PublicDestination() == "" || network.PrivateDestination() != privateDestination {
		t.Fatalf("session addresses: b32=%q public=%q private=%q", network.B32(), network.PublicDestination(), network.PrivateDestination())
	}

	connection, err := network.DialI2P(context.Background(), "peer.b32.i2p:80")
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := connection.Write([]byte("dial")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(connection, got); err != nil || string(got) != "dial" {
		t.Fatalf("dial stream = %q, %v", got, err)
	}

	listener, err := network.ListenI2P(context.Background(), ":7777")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- connection
	}()
	select {
	case connection := <-accepted:
		defer connection.Close()
		if connection.RemoteAddr().String() != "peer.b32.i2p:1234" || connection.LocalAddr().String() != listener.Addr().String() {
			t.Fatalf("accepted addresses = local %q remote %q", connection.LocalAddr(), connection.RemoteAddr())
		}
		if _, err := connection.Write([]byte("accept")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 6)
		if _, err := io.ReadFull(connection, got); err != nil || string(got) != "accept" {
			t.Fatalf("accepted stream = %q, %v", got, err)
		}
	case <-time.After(time.Second):
		t.Fatal("listener Accept did not complete")
	}
	if err := network.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestParseResponseAcceptsQuotedSAMMessage(t *testing.T) {
	fields, err := parseResponse(`SESSION STATUS RESULT=I2P_ERROR MESSAGE="tunnel build failed: no peers"`)
	if err != nil {
		t.Fatal(err)
	}
	if fields["RESULT"] != "I2P_ERROR" || fields["MESSAGE"] != "tunnel build failed: no peers" {
		t.Fatalf("response fields = %#v", fields)
	}
}

func TestParseResponseRejectsUnterminatedQuotedSAMMessage(t *testing.T) {
	if _, err := parseResponse(`SESSION STATUS RESULT=I2P_ERROR MESSAGE="unterminated`); !errors.Is(err, ErrProtocol) {
		t.Fatalf("unterminated response error = %v", err)
	}
}

func TestControlCommandHonorsContextDeadline(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	control := &control{Conn: client, reader: bufio.NewReader(client)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := control.commandContext(ctx, "HELLO VERSION MIN=3.1 MAX=3.3"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("command deadline error = %v", err)
	}
}

func TestControlCommandHonorsContextCancellation(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	control := &control{Conn: client, reader: bufio.NewReader(client)}
	firstRead := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(server)
		if _, err := reader.ReadString('\n'); err != nil {
			serverDone <- err
			return
		}
		close(firstRead)
		if _, err := reader.ReadString('\n'); err != nil {
			serverDone <- err
			return
		}
		_, err := io.WriteString(server, "HELLO REPLY RESULT=OK VERSION=3.3\n")
		serverDone <- err
	}()

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := control.commandContext(ctx, "PING")
		result <- err
	}()
	<-firstRead
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("command cancellation error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("command remained blocked after context cancellation")
	}

	fields, err := control.commandContext(context.Background(), "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil {
		t.Fatalf("command after cancellation: %v", err)
	}
	if fields["RESULT"] != "OK" {
		t.Fatalf("command after cancellation fields = %#v", fields)
	}
	if err = <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestListenerCloseCancelsBlockedOpen(t *testing.T) {
	bridge, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	helloRead := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		connection, acceptErr := bridge.Accept()
		if acceptErr != nil {
			close(serverDone)
			return
		}
		defer connection.Close()
		reader := bufio.NewReader(connection)
		_, _ = reader.ReadString('\n')
		close(helloRead)
		_, _ = reader.ReadByte()
		close(serverDone)
	}()

	network := &Network{
		cfg:     Config{Address: bridge.Addr().String()},
		control: &control{},
		local:   samAddr{host: "local.b32.i2p"},
		done:    make(chan struct{}),
	}
	listener, err := network.ListenI2P(context.Background(), ":7777")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if connection != nil {
			_ = connection.Close()
		}
		accepted <- acceptErr
	}()
	<-helloRead
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-accepted:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept after Close error = %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Accept remained blocked after listener Close")
	}
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("listener Close did not close pending bridge connection")
	}
}

func TestNetworkRequiresStart(t *testing.T) {
	network, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := network.DialI2P(context.Background(), "peer.b32.i2p"); err != ErrUnavailable {
		t.Fatalf("Dial before Start error = %v", err)
	}
	if _, err := network.ListenI2P(context.Background(), ""); err != ErrUnavailable {
		t.Fatalf("Listen before Start error = %v", err)
	}
}

func TestNetworkRejectsUnsafeSessionOptions(t *testing.T) {
	if _, err := New(Config{SessionOptions: map[string]string{"inbound.length": "1 bad"}}); err != ErrAddress {
		t.Fatalf("unsafe session option error = %v, want %v", err, ErrAddress)
	}
	if _, err := New(Config{SessionOptions: map[string]string{"bad key": "1"}}); err != ErrAddress {
		t.Fatalf("unsafe session option key error = %v, want %v", err, ErrAddress)
	}
}

func TestPreparationHintRequiresBridgeCapability(t *testing.T) {
	for _, capability := range []string{"", " IVNP_PREPARE=1"} {
		t.Run("hello"+capability, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			private := testPrivateDestination(t)
			command := make(chan string, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				reader := bufio.NewReader(conn)
				if _, err := reader.ReadString('\n'); err != nil {
					return
				}
				if _, err := io.WriteString(conn, "HELLO REPLY RESULT=OK VERSION=3.1"+capability+"\n"); err != nil {
					return
				}
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				command <- line
				_, _ = io.WriteString(conn, "SESSION STATUS RESULT=OK DESTINATION="+private+"\n")
			}()
			t.Cleanup(func() { listener.Close(); <-finished })
			network, err := New(Config{Address: listener.Addr().String(), PrepareDestination: "irc.example.i2p"})
			if err != nil {
				t.Fatal(err)
			}
			defer network.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := network.Start(ctx); err != nil {
				t.Fatal(err)
			}
			cmd, err := parseCommand(<-command, 64)
			if err != nil {
				t.Fatal(err)
			}
			got, present := cmd.values["IVNP_PREPARE"]
			if capability == "" && present {
				t.Fatalf("standard bridge received private preparation field %q", got)
			}
			if capability != "" && got != "irc.example.i2p" {
				t.Fatalf("capable bridge preparation target = %q", got)
			}
			gotEnc, hasEnc := cmd.values["I2CP.LEASESETENCTYPE"]
			if capability == "" && (!hasEnc || gotEnc != "4") {
				t.Fatalf("external bridge i2cp.leaseSetEncType = (%q, %t), want (\"4\", true)", gotEnc, hasEnc)
			}
			if capability != "" && hasEnc {
				t.Fatalf("IVNP bridge received unexpected default i2cp.leaseSetEncType=%q, want omitted", gotEnc)
			}
		})
	}
}

func TestNetworkLeaseSetEncTypesValidation(t *testing.T) {
	if _, err := New(Config{
		LeaseSetEncTypes: []foundation.CryptoKeyType{foundation.CryptoX25519, foundation.CryptoX25519},
	}); !errors.Is(err, ErrAddress) {
		t.Fatalf("duplicate LeaseSetEncTypes error = %v, want ErrAddress", err)
	}
	if _, err := New(Config{
		LeaseSetEncTypes: []foundation.CryptoKeyType{
			foundation.CryptoMLKEM768X25519, foundation.CryptoMLKEM1024X25519, foundation.CryptoX25519, foundation.CryptoMLKEM512X25519,
		},
	}); !errors.Is(err, ErrAddress) {
		t.Fatalf("oversized LeaseSetEncTypes error = %v, want ErrAddress", err)
	}
	if _, err := New(Config{
		LeaseSetEncTypes: []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519},
		SessionOptions:   map[string]string{"I2CP.leaseSetEncType": "6,4"},
	}); !errors.Is(err, ErrAddress) {
		t.Fatalf("conflicting LeaseSetEncTypes and SessionOptions error = %v, want ErrAddress", err)
	}
	if _, err := New(Config{
		SessionOptions: map[string]string{
			"i2cp.leaseSetEncType": "6,4",
			"I2CP.LEASESETENCTYPE": "4",
		},
	}); !errors.Is(err, ErrAddress) {
		t.Fatalf("duplicate case-variant SessionOptions encType error = %v, want ErrAddress", err)
	}
	types := []foundation.CryptoKeyType{foundation.CryptoMLKEM768X25519, foundation.CryptoX25519}
	network, err := New(Config{LeaseSetEncTypes: types})
	if err != nil {
		t.Fatalf("New(valid LeaseSetEncTypes) = %v", err)
	}
	types[0] = foundation.CryptoElGamal
	if network.cfg.LeaseSetEncTypes[0] != foundation.CryptoMLKEM768X25519 {
		t.Fatalf("New did not defensively copy LeaseSetEncTypes")
	}
}

func TestPreparationTargetRejectsCommandInjectionAndMalformedAddresses(t *testing.T) {
	for _, target := range []string{"irc.i2p\nSESSION CREATE", "irc.i2p IVNP_PREPARE=other.i2p", "irc.i2p:6667", "short.b32.i2p", "bad\".i2p", "bad..i2p"} {
		t.Run(target, func(t *testing.T) {
			if _, err := New(Config{PrepareDestination: target}); !errors.Is(err, ErrAddress) {
				t.Fatalf("invalid preparation target accepted: %v", err)
			}
		})
	}
	if _, err := New(Config{SessionOptions: map[string]string{"ivnp_prepare": "irc.i2p"}}); !errors.Is(err, ErrAddress) {
		t.Fatalf("capability bypass accepted through SessionOptions: %v", err)
	}
}
func TestNetworkDoesNotPingSAM31Session(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	private := testPrivateDestination(t)
	observed := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			observed <- acceptErr
			return
		}
		defer connection.Close()
		reader := bufio.NewReader(connection)
		if _, readErr := reader.ReadString('\n'); readErr != nil {
			observed <- readErr
			return
		}
		if _, writeErr := io.WriteString(connection, "HELLO REPLY RESULT=OK VERSION=3.1\n"); writeErr != nil {
			observed <- writeErr
			return
		}
		if _, readErr := reader.ReadString('\n'); readErr != nil {
			observed <- readErr
			return
		}
		if _, writeErr := io.WriteString(connection, "SESSION STATUS RESULT=OK DESTINATION="+private+"\n"); writeErr != nil {
			observed <- writeErr
			return
		}
		_ = connection.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
		line, readErr := reader.ReadString('\n')
		var timeout net.Error
		if errors.As(readErr, &timeout) && timeout.Timeout() {
			observed <- nil
			return
		}
		observed <- errors.New("SAM 3.1 root received unexpected command: " + strings.TrimSpace(line))
	}()
	network, err := New(Config{Address: listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	network.keepaliveInterval = 10 * time.Millisecond
	if err = network.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = <-observed; err != nil {
		t.Fatal(err)
	}
	if err = network.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestNetworkPingsSAM32Session(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	private := testPrivateDestination(t)
	observed := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			observed <- acceptErr
			return
		}
		defer connection.Close()
		reader := bufio.NewReader(connection)
		_, _ = reader.ReadString('\n')
		_, _ = io.WriteString(connection, "HELLO REPLY RESULT=OK VERSION=3.2\n")
		_, _ = reader.ReadString('\n')
		_, _ = io.WriteString(connection, "SESSION STATUS RESULT=OK DESTINATION="+private+"\n")
		line, readErr := reader.ReadString('\n')
		if readErr != nil || strings.TrimSpace(line) != "PING ivnp-keepalive" {
			observed <- errors.New("SAM 3.2 root did not receive keepalive")
			return
		}
		_, _ = io.WriteString(connection, "PONG ivnp-keepalive\n")
		observed <- nil
		_, _ = io.Copy(io.Discard, reader)
	}()
	network, err := New(Config{Address: listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	network.keepaliveInterval = 10 * time.Millisecond
	if err = network.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = <-observed; err != nil {
		t.Fatal(err)
	}
	if err = network.Close(); err != nil {
		t.Fatal(err)
	}
}

type fakeBridge struct {
	listener net.Listener
	closed   chan struct{}
	wg       sync.WaitGroup
	private  string
}

func newFakeBridge(t *testing.T, private string) *fakeBridge {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bridge := &fakeBridge{listener: listener, closed: make(chan struct{}), private: private}
	bridge.wg.Go(func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			bridge.wg.Go(func() {
				bridge.handle(connection)
			})
		}
	})
	return bridge
}

func (b *fakeBridge) handle(connection net.Conn) {
	defer connection.Close()
	reader := bufio.NewReader(connection)
	hello, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(hello, "HELLO VERSION") {
		return
	}
	if _, err = io.WriteString(connection, "HELLO REPLY RESULT=OK VERSION=3.3\n"); err != nil {
		return
	}
	command, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	switch {
	case strings.HasPrefix(command, "SESSION CREATE "):
		_, _ = io.WriteString(connection, "SESSION STATUS RESULT=OK DESTINATION="+b.private+"\n")
		<-b.closed
	case strings.HasPrefix(command, "STREAM CONNECT "):
		_, _ = io.WriteString(connection, "STREAM STATUS RESULT=OK\n")
		_, _ = io.Copy(connection, reader)
	case strings.HasPrefix(command, "STREAM ACCEPT "):
		_, _ = io.WriteString(connection, "STREAM STATUS RESULT=OK\npeer.b32.i2p FROM_PORT=1234 TO_PORT=7777\n")
		_, _ = io.Copy(connection, reader)
	}
}

func (b *fakeBridge) Close() {
	close(b.closed)
	_ = b.listener.Close()
	b.wg.Wait()
}

func testPrivateDestination(t *testing.T) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := make([]byte, foundation.IdentityBaseLength+7)
	copy(identity[352:384], public)
	identity[384] = byte(foundation.CertificateKey)
	identity[385], identity[386] = 0, 4
	identity[387], identity[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	encoding := base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")
	encoded := make([]byte, encoding.EncodedLen(len(identity)))
	encoding.Encode(encoded, identity)
	return string(encoded)
}

func TestPublicAddressModernDestinationDoesNotLeakPrivateKey(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Modern Key-Certificate identity is 391 bytes (391 % 3 == 1), followed by
	// private encryption and signing keys in SAM private destinations.
	identity := make([]byte, foundation.IdentityBaseLength+7)
	copy(identity[352:384], publicKey)
	identity[384] = byte(foundation.CertificateKey)
	identity[385], identity[386] = 0, 4
	identity[387], identity[388] = 0, byte(foundation.SigningEdDSASHA512Ed25519)
	identity[389], identity[390] = 0, byte(foundation.CryptoX25519)

	encPriv := bytes.Repeat([]byte{0xab, 0xcd}, 16)
	rawPrivate := append(append(append([]byte(nil), identity...), encPriv...), privateKey.Seed()...)
	encoding := base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")
	privateDest := encoding.EncodeToString(rawPrivate)

	gotPublic, addr, err := publicAddress(privateDest)
	if err != nil {
		t.Fatalf("publicAddress() error = %v", err)
	}
	decodedPublic, err := encoding.DecodeString(gotPublic)
	if err != nil {
		t.Fatalf("DecodeString(public) = %v", err)
	}
	if !bytes.Equal(decodedPublic, identity) {
		t.Fatalf("decoded public len=%d, want exact %d-byte identity without trailing private key bytes", len(decodedPublic), len(identity))
	}
	parsed, consumed, err := foundation.ParseIdentity(decodedPublic)
	if err != nil || consumed != len(decodedPublic) {
		t.Fatalf("ParseIdentity(decodedPublic) = consumed %d/%d, err %v", consumed, len(decodedPublic), err)
	}
	if !strings.HasSuffix(addr.host, ".b32.i2p") || parsed.Hash() == (foundation.Hash{}) {
		t.Fatalf("unexpected address %q / empty hash", addr.host)
	}
}
