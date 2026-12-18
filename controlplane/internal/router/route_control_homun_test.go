package router

import (
	"context"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
)

func TestStreamingTunnelSenderReleaseSensitiveDoesNotDeadlockBlockedSend(t *testing.T) {
	t.Parallel()

	outerT := t
	homun.Check(t, func(t *homun.T) {
		useHandshakePath := t.Draw("use_handshake_path", gen.Bool())
		t.Cover("handshake_send_path", 35, useHandshakePath)
		t.Cover("direct_send_path", 35, !useHandshakePath)

		sender, deliveries, wire := routeControlFixture(outerT, nil)
		feedback, err := sender.PrepareHandshake(context.Background(), deliveries[0].To)
		if err != nil {
			t.Fatalf("PrepareHandshake: %v", err)
		}

		entered := make(chan struct{})
		wire.handle = func(ctx context.Context, _ foundation.I2NPMessage) error {
			select {
			case <-entered:
			default:
				close(entered)
			}
			<-ctx.Done()
			return ctx.Err()
		}

		sendCtx, cancelSend := context.WithCancel(context.Background())
		defer cancelSend()

		sendDone := make(chan error, 1)
		go func() {
			if useHandshakePath {
				sendDone <- feedback.SendTunnel(sendCtx, deliveries[0])
			} else {
				sendDone <- sender.SendTunnel(sendCtx, deliveries[0])
			}
		}()

		waitEnter := time.NewTimer(2 * time.Second)
		select {
		case <-entered:
			waitEnter.Stop()
		case err := <-sendDone:
			waitEnter.Stop()
			t.Fatalf("send exited before entering wire handler: %v", err)
		case <-waitEnter.C:
			t.Fatalf("timed out waiting for send to enter wire handler")
		}

		released := make(chan struct{})
		go func() {
			sender.ReleaseSensitive()
			close(released)
		}()

		watchdog := time.NewTimer(250 * time.Millisecond)
		defer watchdog.Stop()
		select {
		case <-released:
		case <-watchdog.C:
			cancelSend()
			<-released
			t.Fatalf("ReleaseSensitive deadlocked while SendTunnel (handshake=%t) waited on ctx.Done()", useHandshakePath)
		}

		select {
		case err := <-sendDone:
			if err == nil {
				t.Fatalf("blocked SendTunnel returned nil after ReleaseSensitive")
			}
		case <-watchdog.C:
			t.Fatalf("SendTunnel did not unblock after ReleaseSensitive (handshake=%t)", useHandshakePath)
		}
	}, homun.WithChecks(20), homun.WithPropID("route_control_release_sensitive_no_deadlock"))
}
