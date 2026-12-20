package natpmp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
)

type virtualNATPMPConn struct {
	mu           sync.Mutex
	remote       net.Addr
	local        net.Addr
	deadline     time.Time
	closed       bool
	writes       [][]byte
	onWrite      func(req []byte, attempt int) []virtualDatagram
	attempt      int
	inbox        []virtualDatagram
	notify       chan struct{}
	timerMu      sync.Mutex
	activeTimer  *time.Timer
	readErr      error
	writeErr     error
	shortWriteTo int
}

type virtualDatagram struct {
	data  []byte
	delay time.Duration
}

func newVirtualNATPMPConn(remote net.Addr, onWrite func([]byte, int) []virtualDatagram) *virtualNATPMPConn {
	return &virtualNATPMPConn{
		remote:  remote,
		local:   &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 54321},
		onWrite: onWrite,
		notify:  make(chan struct{}, 1),
	}
}

func (c *virtualNATPMPConn) signal() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *virtualNATPMPConn) Read(b []byte) (int, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		if c.readErr != nil {
			err := c.readErr
			c.mu.Unlock()
			return 0, err
		}
		if len(c.inbox) > 0 {
			pkt := c.inbox[0].data
			c.inbox = c.inbox[1:]
			c.mu.Unlock()
			return copy(b, pkt), nil
		}
		dl := c.deadline
		c.mu.Unlock()

		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, osTimeoutError{}
			}
			c.timerMu.Lock()
			if c.activeTimer != nil {
				c.activeTimer.Stop()
			}
			timer := time.NewTimer(wait)
			c.activeTimer = timer
			c.timerMu.Unlock()
			select {
			case <-c.notify:
				timer.Stop()
			case <-timer.C:
				return 0, osTimeoutError{}
			}
		} else {
			<-c.notify
		}
	}
}

func (c *virtualNATPMPConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if c.writeErr != nil {
		err := c.writeErr
		c.mu.Unlock()
		return 0, err
	}
	if c.shortWriteTo > 0 && c.shortWriteTo < len(b) {
		n := c.shortWriteTo
		c.mu.Unlock()
		return n, nil
	}
	c.attempt++
	attempt := c.attempt
	c.writes = append(c.writes, append([]byte(nil), b...))
	onWrite := c.onWrite
	c.mu.Unlock()

	if onWrite != nil {
		for _, dg := range onWrite(append([]byte(nil), b...), attempt) {
			if dg.delay <= 0 {
				c.mu.Lock()
				if !c.closed {
					c.inbox = append(c.inbox, dg)
				}
				c.mu.Unlock()
				c.signal()
			} else {
				pkt := append([]byte(nil), dg.data...)
				time.AfterFunc(dg.delay, func() {
					c.mu.Lock()
					if !c.closed {
						c.inbox = append(c.inbox, virtualDatagram{data: pkt})
					}
					c.mu.Unlock()
					c.signal()
				})
			}
		}
	}
	return len(b), nil
}

func (c *virtualNATPMPConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.timerMu.Lock()
	if c.activeTimer != nil {
		c.activeTimer.Stop()
	}
	c.timerMu.Unlock()
	c.signal()
	return nil
}

func (c *virtualNATPMPConn) LocalAddr() net.Addr  { return c.local }
func (c *virtualNATPMPConn) RemoteAddr() net.Addr { return c.remote }
func (c *virtualNATPMPConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	c.signal()
	return nil
}
func (c *virtualNATPMPConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *virtualNATPMPConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }

func makeMapResponse(opcode byte, code uint16, epoch uint32, intPort, extPort uint16, life uint32) []byte {
	resp := make([]byte, 16)
	resp[0] = protocolVersion
	resp[1] = opcode | responseBit
	binary.BigEndian.PutUint16(resp[2:4], code)
	binary.BigEndian.PutUint32(resp[4:8], epoch)
	binary.BigEndian.PutUint16(resp[8:10], intPort)
	binary.BigEndian.PutUint16(resp[10:12], extPort)
	binary.BigEndian.PutUint32(resp[12:16], life)
	return resp
}

func makePublicAddrResponse(code uint16, epoch uint32, ip [4]byte) []byte {
	resp := make([]byte, 12)
	resp[0] = protocolVersion
	resp[1] = publicAddressOpcode | responseBit
	binary.BigEndian.PutUint16(resp[2:4], code)
	binary.BigEndian.PutUint32(resp[4:8], epoch)
	copy(resp[8:12], ip[:])
	return resp
}

func TestMiningExchangeDiscardsStaleWrongLengthOpcodeResponse(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		reverse := t.Draw("reverse_public_addr", gen.Bool())
		proto := t.Draw("proto", gen.OneOf(UDP, TCP))
		intPort := t.Draw("int_port", gen.UintRange[uint16](1, 65535))
		extPort := t.Draw("ext_port", gen.UintRange[uint16](1, 65535))
		life := t.Draw("life_sec", gen.UintRange[uint32](1, 3600))
		epoch := t.Draw("epoch", gen.Uint32())
		staleEpoch := t.Draw("stale_epoch", gen.Uint32())
		t.CoverBool("reverse_public_addr", 25, 25, reverse)

		homun.SyncTest(t, func(t *homun.T) {
			op := udpMappingOpcode
			if proto == TCP {
				op = tcpMappingOpcode
			}
			if reverse {
				// Simulate a delayed 16-byte Map response (opcode 0x81/0x82)
				// arriving right before the 12-byte PublicAddress response.
				wantIP := [4]byte{198, 51, 100, 9}
				client := &Client{
					Gateway: netip.MustParseAddr("192.0.2.1"),
					Timeout: time.Second,
					DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
						udpAddr, err := net.ResolveUDPAddr("udp4", addr)
						if err != nil {
							return nil, err
						}
						return newVirtualNATPMPConn(udpAddr, func(req []byte, attempt int) []virtualDatagram {
							return []virtualDatagram{
								{data: makeMapResponse(op, 0, staleEpoch, intPort, extPort, life)},
								{data: makePublicAddrResponse(0, epoch, wantIP)},
							}
						}), nil
					},
				}
				got, err := client.PublicAddress(t.Context())
				if err != nil {
					t.FailureID("natpmp:stale_map_before_public_addr")
					t.Fatalf("PublicAddress failed when stale 16-byte map response preceded valid 12-byte response: %v", err)
				}
				if got.Address != netip.AddrFrom4(wantIP) || got.Epoch != epoch {
					t.Fatalf("PublicAddress=%+v want ip=%v epoch=%d", got, wantIP, epoch)
				}
				return
			}
			// Simulate a delayed 12-byte PublicAddress response (opcode 0x80)
			// arriving right before the 16-byte Map response on the shared socket.
			client := &Client{
				Gateway: netip.MustParseAddr("192.0.2.1"),
				Timeout: time.Second,
				DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
					udpAddr, err := net.ResolveUDPAddr("udp4", addr)
					if err != nil {
						return nil, err
					}
					return newVirtualNATPMPConn(udpAddr, func(req []byte, attempt int) []virtualDatagram {
						return []virtualDatagram{
							{data: makePublicAddrResponse(0, staleEpoch, [4]byte{198, 51, 100, 1})},
							{data: makeMapResponse(op, 0, epoch, intPort, extPort, life)},
						}
					}), nil
				},
			}
			got, err := client.Map(t.Context(), MappingRequest{
				Protocol:     proto,
				InternalPort: intPort,
				Lifetime:     time.Duration(life) * time.Second,
			})
			if err != nil {
				t.FailureID("natpmp:stale_wrong_length_opcode")
				t.Fatalf("Map failed when stale 12-byte opcode=0x80 response preceded valid 16-byte response: %v", err)
			}
			if got.ExternalPort != extPort {
				t.Fatalf("ExternalPort=%d want=%d", got.ExternalPort, extPort)
			}
		})
	}, homun.WithChecks(80), homun.WithStrictCoverage())
}

func TestMiningNATPMPWireValidationProperties(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		var kind string
		homun.SyncTest(t, func(t *homun.T) {
			t.Choose("scenario",
				homun.Case("valid_map_and_lifetime_edges", func(t *homun.T) {
					kind = "valid_map_and_lifetime_edges"
					proto := t.Draw("proto", gen.OneOf(UDP, TCP))
					intPort := t.Draw("int_port", gen.UintRange[uint16](1, 65535))
					extPort := t.Draw("ext_port", gen.UintRange[uint16](0, 65535))
					grantedLife := t.Draw("granted_life", gen.WithEdges(gen.Uint32(), 0, 1, 3, ^uint32(0)))
					epoch := t.Draw("epoch", gen.Uint32())
					op := udpMappingOpcode
					if proto == TCP {
						op = tcpMappingOpcode
					}
					client := &Client{
						Gateway: netip.MustParseAddr("::ffff:192.0.2.1"),
						Timeout: time.Second,
						DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
							if addr != "192.0.2.1:5351" {
								t.Fatalf("unexpected dial addr %q (expected unmapped IPv4)", addr)
							}
							udpAddr, _ := net.ResolveUDPAddr("udp4", addr)
							return newVirtualNATPMPConn(udpAddr, func(req []byte, _ int) []virtualDatagram {
								return []virtualDatagram{{data: makeMapResponse(op, 0, epoch, intPort, extPort, grantedLife)}}
							}), nil
						},
					}
					m, err := client.Map(t.Context(), MappingRequest{
						Protocol:     proto,
						InternalPort: intPort,
						ExternalPort: extPort,
						Lifetime:     time.Second,
					})
					if err != nil {
						t.Fatalf("Map: %v", err)
					}
					wantLife := time.Duration(grantedLife) * time.Second
					if m.Lifetime != wantLife || m.Epoch != epoch || m.Gateway != netip.MustParseAddr("192.0.2.1") {
						t.Fatalf("unexpected mapping: %+v", m)
					}
					if grantedLife == 0 {
						if !m.ExpiresAt.IsZero() || !m.RenewAt.IsZero() {
							t.Fatalf("zero lifetime should leave ExpiresAt/RenewAt zero: %+v", m)
						}
					} else {
						if m.ExpiresAt.Sub(m.CreatedAt) != wantLife {
							t.Fatalf("ExpiresAt delta=%v want=%v", m.ExpiresAt.Sub(m.CreatedAt), wantLife)
						}
						if gotRenew := m.RenewAt.Sub(m.CreatedAt); gotRenew < 0 || gotRenew > wantLife {
							t.Fatalf("RenewAt delta overflow or out of range: %v (life=%v)", gotRenew, wantLife)
						}
					}
				}),
				homun.Case("bad_version_rejected", func(t *homun.T) {
					kind = "bad_version_rejected"
					ver := t.Draw("ver", gen.Excluding[byte](0, 255, 0))
					resp := makePublicAddrResponse(0, 1, [4]byte{198, 51, 100, 1})
					resp[0] = ver
					client := &Client{
						Gateway: netip.MustParseAddr("192.0.2.1"),
						Timeout: time.Second,
						DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
							udpAddr, _ := net.ResolveUDPAddr("udp4", addr)
							return newVirtualNATPMPConn(udpAddr, func([]byte, int) []virtualDatagram {
								return []virtualDatagram{{data: resp}}
							}), nil
						},
					}
					if _, err := client.PublicAddress(t.Context()); !errors.Is(err, ErrMalformedResponse) {
						t.Fatalf("version=%d got err=%v want ErrMalformedResponse", ver, err)
					}
				}),
				homun.Case("nonzero_result_code", func(t *homun.T) {
					kind = "nonzero_result_code"
					code := t.Draw("code", gen.UintRange[uint16](1, 65535))
					resp := makePublicAddrResponse(code, 42, [4]byte{0, 0, 0, 0})
					client := &Client{
						Gateway: netip.MustParseAddr("192.0.2.1"),
						Timeout: time.Second,
						DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
							udpAddr, _ := net.ResolveUDPAddr("udp4", addr)
							return newVirtualNATPMPConn(udpAddr, func([]byte, int) []virtualDatagram {
								return []virtualDatagram{{data: resp}}
							}), nil
						},
					}
					_, err := client.PublicAddress(t.Context())
					var resErr *ResultError
					if !errors.As(err, &resErr) || resErr.Code != code {
						t.Fatalf("code=%d got err=%v want ResultError", code, err)
					}
				}),
				homun.Case("bad_length_rejected", func(t *homun.T) {
					kind = "bad_length_rejected"
					n := t.Draw("len", gen.Excluding(0, 32, 12))
					resp := t.Draw("resp", gen.BytesN(n))
					t.Assume(!isOtherNATPMPResponse(resp, publicAddressOpcode))
					client := &Client{
						Gateway: netip.MustParseAddr("192.0.2.1"),
						Timeout: time.Second,
						DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
							udpAddr, _ := net.ResolveUDPAddr("udp4", addr)
							return newVirtualNATPMPConn(udpAddr, func([]byte, int) []virtualDatagram {
								return []virtualDatagram{{data: resp}}
							}), nil
						},
					}
					if _, err := client.PublicAddress(t.Context()); !errors.Is(err, ErrMalformedResponse) {
						t.Fatalf("len=%d got err=%v want ErrMalformedResponse", n, err)
					}
				}),
				homun.Case("mismatched_internal_port", func(t *homun.T) {
					kind = "mismatched_internal_port"
					reqPort := t.Draw("req_port", gen.UintRange[uint16](1, 65535))
					respPort := t.Draw("resp_port", gen.Excluding[uint16](0, 65535, reqPort))
					client := &Client{
						Gateway: netip.MustParseAddr("192.0.2.1"),
						Timeout: time.Second,
						DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
							udpAddr, _ := net.ResolveUDPAddr("udp4", addr)
							return newVirtualNATPMPConn(udpAddr, func([]byte, int) []virtualDatagram {
								return []virtualDatagram{{data: makeMapResponse(udpMappingOpcode, 0, 1, respPort, 5000, 60)}}
							}), nil
						},
					}
					if _, err := client.Map(t.Context(), MappingRequest{Protocol: UDP, InternalPort: reqPort, Lifetime: time.Second}); !errors.Is(err, ErrMalformedResponse) {
						t.Fatalf("req=%d resp=%d err=%v want ErrMalformedResponse", reqPort, respPort, err)
					}
				}),
			)
		})
		t.CoverOneOf("scenario", 10, kind,
			"valid_map_and_lifetime_edges",
			"bad_version_rejected",
			"nonzero_result_code",
			"bad_length_rejected",
			"mismatched_internal_port",
		)
	}, homun.WithChecks(200), homun.WithSwarm(), homun.WithStrictCoverage())
}

func TestMiningNATPMPRetryBackoffAndCancel(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		dropCount := t.Draw("drop_count", gen.IntRange(0, 3))
		wrongOpcode := t.Draw("wrong_opcode", gen.Bool())
		cancelEarly := t.Draw("cancel_early", gen.Bool())
		t.CoverBool("wrong_opcode", 20, 20, wrongOpcode)
		t.CoverBool("cancel_early", 20, 20, cancelEarly)

		homun.SyncTest(t, func(t *homun.T) {
			var conn *virtualNATPMPConn
			client := &Client{
				Gateway: netip.MustParseAddr("192.0.2.1"),
				Timeout: 5 * time.Second,
				DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
					udpAddr, _ := net.ResolveUDPAddr("udp4", addr)
					conn = newVirtualNATPMPConn(udpAddr, func(req []byte, attempt int) []virtualDatagram {
						if attempt <= dropCount {
							if wrongOpcode {
								bad := makePublicAddrResponse(0, 1, [4]byte{198, 51, 100, 1})
								bad[1] = tcpMappingOpcode | responseBit
								return []virtualDatagram{{data: bad}}
							}
							return nil
						}
						return []virtualDatagram{{data: makePublicAddrResponse(0, 7, [4]byte{203, 0, 113, 9})}}
					})
					return conn, nil
				},
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if cancelEarly {
				time.AfterFunc(100*time.Millisecond, cancel)
			}
			addr, err := client.PublicAddress(ctx)
			if cancelEarly && dropCount > 0 {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("expected context.Canceled, got addr=%+v err=%v", addr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("PublicAddress(dropCount=%d): %v", dropCount, err)
			}
			if addr.Address != netip.MustParseAddr("203.0.113.9") || addr.Epoch != 7 {
				t.Fatalf("unexpected public address: %+v", addr)
			}
			conn.mu.Lock()
			attempts := conn.attempt
			conn.mu.Unlock()
			if attempts != dropCount+1 {
				t.Fatalf("attempts=%d want=%d", attempts, dropCount+1)
			}
		})
	}, homun.WithChecks(100), homun.WithStrictCoverage())
}

func TestMiningNATPMPInvalidRequestsAndUnmapExhaust(t *testing.T) {
	t.Run("RequestValidation", func(t *testing.T) {
		homun.Exhaust(t, func(t *homun.T) {
			proto := t.Draw("proto", gen.OneOf[Protocol](0, UDP, TCP, 3))
			intPort := t.Draw("int_port", gen.OneOf[uint16](0, 1234))
			life := t.Draw("life", gen.OneOf[time.Duration](-time.Second, 500*time.Millisecond, 0, time.Second, (time.Duration(^uint32(0))+1)*time.Second))
			client := NewClient(netip.MustParseAddr("192.0.2.1"))
			client.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
				return nil, io.EOF
			}
			_, err := client.Map(t.Context(), MappingRequest{
				Protocol:     proto,
				InternalPort: intPort,
				Lifetime:     life,
			})
			valid := (proto == UDP || proto == TCP) && intPort != 0 && life >= 0 && life%time.Second == 0 && uint64(life/time.Second) <= uint64(^uint32(0))
			if valid && !errors.Is(err, io.EOF) {
				t.Fatalf("valid request did not reach dial: err=%v", err)
			}
			if !valid && !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("invalid request got err=%v want ErrInvalidRequest", err)
			}
		})
	})

	t.Run("GatewayAndUnmapValidation", func(t *testing.T) {
		homun.Exhaust(t, func(t *homun.T) {
			gw := t.Draw("gw", gen.OneOf(
				netip.Addr{},
				netip.MustParseAddr("2001:db8::1"),
				netip.MustParseAddr("192.0.2.1"),
			))
			client := NewClient(gw)
			client.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
				return nil, io.EOF
			}
			_, err := client.PublicAddress(t.Context())
			if gw == netip.MustParseAddr("192.0.2.1") {
				if !errors.Is(err, io.EOF) {
					t.Fatalf("valid IPv4 gateway got err=%v want io.EOF", err)
				}
			} else if !errors.Is(err, ErrGatewayRequired) {
				t.Fatalf("invalid gateway %v got err=%v want ErrGatewayRequired", gw, err)
			}
		})
	})

	t.Run("UnmapCrossGatewayRejected", func(t *testing.T) {
		homun.Exhaust(t, func(t *homun.T) {
			mapGW := t.Draw("map_gw", gen.OneOf(
				netip.Addr{},
				netip.MustParseAddr("192.0.2.1"),
				netip.MustParseAddr("::ffff:192.0.2.1"),
				netip.MustParseAddr("192.0.2.2"),
			))
			client := NewClient(netip.MustParseAddr("192.0.2.1"))
			client.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
				return nil, io.EOF
			}
			err := client.Unmap(t.Context(), Mapping{Gateway: mapGW, Protocol: TCP, InternalPort: 4444})
			if mapGW == netip.MustParseAddr("192.0.2.2") {
				if !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("cross-gateway unmap got err=%v want ErrInvalidRequest", err)
				}
			} else if !errors.Is(err, io.EOF) {
				t.Fatalf("same/zero-gateway unmap (%v) got err=%v want io.EOF", mapGW, err)
			}
		})
	})
}

func TestMiningNATPMPConcurrentSerializationAndTimeout(t *testing.T) {
	t.Run("ConcurrentSerialization", func(t *testing.T) {
		homun.Check(t, func(t *homun.T) {
			delayMs := t.Draw("delay_ms", gen.IntRange(2, 8))
			var active atomic.Int32
			var maxActive atomic.Int32
			client := &Client{
				Gateway: netip.MustParseAddr("192.0.2.1"),
				Timeout: time.Second,
				DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
					cur := active.Add(1)
					for {
						prev := maxActive.Load()
						if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
							break
						}
					}
					udpAddr, _ := net.ResolveUDPAddr("udp4", addr)
					conn := newVirtualNATPMPConn(udpAddr, func(req []byte, _ int) []virtualDatagram {
						d := time.Duration(delayMs) * time.Millisecond
						if req[1] == publicAddressOpcode {
							return []virtualDatagram{{data: makePublicAddrResponse(0, 11, [4]byte{198, 51, 100, 5}), delay: d}}
						}
						intPort := binary.BigEndian.Uint16(req[4:6])
						return []virtualDatagram{{data: makeMapResponse(req[1], 0, 12, intPort, 40000, 60), delay: d}}
					})
					return &releaseOnCloseConn{Conn: conn, onClose: func() { active.Add(-1) }}, nil
				},
			}
			var wg sync.WaitGroup
			errCh := make(chan error, 2)
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, err := client.PublicAddress(t.Context())
				errCh <- err
			}()
			go func() {
				defer wg.Done()
				_, err := client.Map(t.Context(), MappingRequest{Protocol: TCP, InternalPort: 1234, Lifetime: time.Minute})
				errCh <- err
			}()
			wg.Wait()
			close(errCh)
			for err := range errCh {
				if err != nil {
					t.Fatalf("concurrent exchange error: %v", err)
				}
			}
			if got := maxActive.Load(); got != 1 {
				t.Fatalf("concurrent wire exchanges overlapped: maxActive=%d want=1", got)
			}
		}, homun.WithChecks(20))
	})

	t.Run("SilentGatewayTimeout", func(t *testing.T) {
		homun.Check(t, func(t *homun.T) {
			timeoutMs := t.Draw("timeout_ms", gen.IntRange(100, 900))
			homun.SyncTest(t, func(t *homun.T) {
				timeout := time.Duration(timeoutMs) * time.Millisecond
				silent := &Client{
					Gateway: netip.MustParseAddr("192.0.2.1"),
					Timeout: timeout,
					DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
						udpAddr, _ := net.ResolveUDPAddr("udp4", addr)
						return newVirtualNATPMPConn(udpAddr, nil), nil
					},
				}
				start := time.Now()
				if _, err := silent.PublicAddress(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("silent gateway got err=%v want context.DeadlineExceeded", err)
				}
				if elapsed := time.Since(start); elapsed != timeout {
					t.Fatalf("virtual timeout elapsed=%v want=%v", elapsed, timeout)
				}
			})
		}, homun.WithChecks(30))
	})
}

type releaseOnCloseConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *releaseOnCloseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.onClose)
	return err
}

func TestMiningNATPMPHandlesRFC6886ErrorResponses(t *testing.T) {
	t.Run("CurrentOpcode8ByteError", func(t *testing.T) {
		server, client := localMock(t, func(conn *net.UDPConn, peer *net.UDPAddr, _ []byte) {
			resp := []byte{protocolVersion, publicAddressOpcode | responseBit, 0, 5, 0, 0, 0, 7}
			_, _ = conn.WriteToUDP(resp, peer)
		})
		defer server.Close()
		_, err := client.PublicAddress(context.Background())
		var resErr *ResultError
		if !errors.As(err, &resErr) || resErr.Code != 5 {
			t.Fatalf("PublicAddress 8-byte error = %v, want ResultError{Code: 5}", err)
		}
	})

	t.Run("OtherOpcode8ByteErrorSkipped", func(t *testing.T) {
		var sent atomic.Int32
		server, client := localMock(t, func(conn *net.UDPConn, peer *net.UDPAddr, _ []byte) {
			if sent.Add(1) == 1 {
				stale := []byte{protocolVersion, udpMappingOpcode | responseBit, 0, 5, 0, 0, 0, 7}
				_, _ = conn.WriteToUDP(stale, peer)
			}
			ok := []byte{protocolVersion, publicAddressOpcode | responseBit, 0, 0, 0, 0, 0, 9, 198, 51, 100, 7}
			_, _ = conn.WriteToUDP(ok, peer)
		})
		defer server.Close()
		addr, err := client.PublicAddress(context.Background())
		if err != nil {
			t.Fatalf("PublicAddress failed after stale 8-byte error: %v", err)
		}
		if addr.Address != netip.MustParseAddr("198.51.100.7") {
			t.Fatalf("unexpected address: %v", addr.Address)
		}
	})

	t.Run("SkipCapReturnsMalformedWithoutStorm", func(t *testing.T) {
		var requests atomic.Int32
		server, client := localMock(t, func(conn *net.UDPConn, peer *net.UDPAddr, _ []byte) {
			requests.Add(1)
			stale := []byte{protocolVersion, udpMappingOpcode | responseBit, 0, 5, 0, 0, 0, 7}
			for range 40 {
				_, _ = conn.WriteToUDP(stale, peer)
			}
		})
		defer server.Close()
		_, err := client.PublicAddress(context.Background())
		if !errors.Is(err, ErrMalformedResponse) {
			t.Fatalf("PublicAddress flood err = %v, want ErrMalformedResponse", err)
		}
		if got := requests.Load(); got != 1 {
			t.Fatalf("requests = %d, want 1 (no retransmission storm)", got)
		}
	})
}
