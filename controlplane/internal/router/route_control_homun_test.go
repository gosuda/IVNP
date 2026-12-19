package router

import (
	"context"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"gosuda.org/ivnp/foundation"
)

func TestStreamingTunnelSenderReleaseSensitiveDoesNotDeadlockBlockedSend(t *testing.T) {
	t.Parallel()

	homun.Check(t, func(t *homun.T) {
		useHandshakePath := t.Draw("use_handshake_path", gen.Bool())
		t.CoverBool("handshake_send_path", 35, 35, useHandshakePath)

		homun.SyncTest(t, func(t *homun.T) {
			sender, deliveries, wire := routeControlFixture(t.TB(), nil)
			feedback, err := sender.PrepareHandshake(t.Context(), deliveries[0].To)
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

			sendCtx, cancelSend := context.WithCancel(t.Context())
			defer cancelSend()

			sendDone := make(chan error, 1)
			go func() {
				if useHandshakePath {
					sendDone <- feedback.SendTunnel(sendCtx, deliveries[0])
				} else {
					sendDone <- sender.SendTunnel(sendCtx, deliveries[0])
				}
			}()

			homun.Settle()
			select {
			case <-entered:
			case err := <-sendDone:
				t.Fatalf("send exited before entering wire handler: %v", err)
			default:
				cancelSend()
				homun.Settle()
				t.Fatalf("send did not enter wire handler before settling")
			}

			released := make(chan struct{})
			go func() {
				sender.ReleaseSensitive()
				close(released)
			}()

			homun.Settle()
			select {
			case <-released:
			default:
				cancelSend()
				homun.Settle()
				t.Fatalf("ReleaseSensitive deadlocked while SendTunnel (handshake=%t) waited on ctx.Done()", useHandshakePath)
			}

			select {
			case err := <-sendDone:
				if err == nil {
					t.Fatalf("blocked SendTunnel returned nil after ReleaseSensitive")
				}
			default:
				cancelSend()
				homun.Settle()
				t.Fatalf("SendTunnel did not unblock after ReleaseSensitive (handshake=%t)", useHandshakePath)
			}
		})
	}, homun.WithChecks(80), homun.WithSwarm(), homun.WithStrictCoverage())
}
