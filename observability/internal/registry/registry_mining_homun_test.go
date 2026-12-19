package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/sched"
)

// TestRequireBearerEmptyTokenFailClosed reproduces a fail-open auth edge case:
// RequireBearer(next, "") rejects missing Authorization headers (401) and bare
// "Bearer" (401), yet authorizes "Authorization: Bearer " (empty credential).
func TestRequireBearerEmptyTokenFailClosed(t *testing.T) {
	handler := RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), "")

	headers := []string{"", "Bearer", "Bearer ", "Bearer secret", "Basic "}
	paths := []string{MetricsPath, VarzPath}

	homun.Exhaust(t, func(t *homun.T) {
		path := t.Draw("path", gen.OneOf(paths...))
		auth := t.Draw("auth", gen.OneOf(headers...))
		t.CoverOneOf("path", 10, path, paths...)
		t.CoverOneOf("auth", 5, auth, headers...)

		req := httptest.NewRequest(http.MethodGet, path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		t.Always("empty_token_never_authorizes", rec.Code == http.StatusUnauthorized,
			"RequireBearer(next, %q) on %s with Authorization=%q returned status %d, want 401",
			"", path, auth, rec.Code)
	}, homun.WithStrictCoverage())
}

// TestRecordEWMAOverflowPreservesRange reproduces uint64 overflow in recordEWMA:
// (prev*7 + sample) / 8 wraps around when prev > math.MaxUint64/7, collapsing
// the EWMA far below min(prev, sample).
func TestRecordEWMAOverflowPreservesRange(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		metric := t.Draw("metric", gen.IntRange(0, 2))
		first := t.Draw("first", gen.WithEdges(gen.Uint64(), 0, 1, math.MaxUint64/7, math.MaxUint64/7+1, math.MaxUint64))
		second := t.Draw("second", gen.WithEdges(gen.Uint64(), 0, 1, math.MaxUint64/2, math.MaxUint64))
		t.CoverOneOf("metric", 15, metric, 0, 1, 2)
		t.CoverBool("high_first", 5, 15, first > math.MaxUint64/7)

		reg := NewRegistry()
		var got uint64
		switch metric {
		case 0:
			reg.RecordStreamingRTTMicros(first)
			reg.RecordStreamingRTTMicros(second)
			got = reg.Snapshot().Streaming.RTTMicrosEWMA
		case 1:
			reg.IncTunnelProbeSuccess(first)
			reg.IncTunnelProbeSuccess(second)
			got = reg.Snapshot().Tunnel.ProbeRTTMicrosEWMA
		case 2:
			reg.IncTransportVQUICDirectPunchSuccess(first)
			reg.IncTransportVQUICDirectPunchSuccess(second)
			got = reg.Snapshot().Transport.VQUICDirectPunchDurationMicrosEWMA
		}

		lo, hi := min(first, second), max(first, second)
		if first == 0 {
			lo, hi = second, second
		}
		t.Always("ewma_within_sample_bounds", got >= lo && got <= hi,
			"metric=%d first=%d second=%d -> ewma=%d, want in [%d, %d]",
			metric, first, second, got, lo, hi)
	}, homun.WithChecks(500), homun.WithSwarm(), homun.WithStrictCoverage())
}

// TestRecordEWMAConcurrentFirstSampleClobberSched checks whether concurrent
// recordEWMA updates preserve the first-sample-store race under controlled
// interleaving (run with `homun test -inject=sched` to instrument sync/atomic).
func TestRecordEWMAConcurrentFirstSampleClobberSched(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		sched.Run(t, sched.Config{
			PCTDepth:        2,
			DetectLockOrder: true,
			FailOnLockOrder: true,
		}, func(_ context.Context) {
			reg := NewRegistry()
			var wg sched.WaitGroup
			wg.Add(2)
			sched.Go(func() {
				defer wg.Done()
				reg.RecordStreamingRTTMicros(100)
			})
			sched.Go(func() {
				defer wg.Done()
				reg.RecordStreamingRTTMicros(200)
			})
			wg.Wait()

			got := reg.Snapshot().Streaming.RTTMicrosEWMA
			// Valid sequential orderings are:
			//   (100, 200) -> (100*7 + 200)/8 = 112
			//   (200, 100) -> (200*7 + 100)/8 = 187
			// A stale ewma.Store(sample1) overwriting CAS(0, sample2) yields 100 or 200.
			valid := got == 112 || got == 187
			t.Always("ewma_preserves_both_samples", valid,
				"concurrent RecordStreamingRTTMicros(100, 200) produced ewma=%d, want 112 or 187 (sample lost)", got)
		})
	}, homun.WithWorkers(1), homun.WithChecks(200))
}

func TestRequireBearerAuthMatrixHardening(t *testing.T) {
	tokenGen := gen.OneOfGen(
		gen.StringAlphaNum(1, 64),
		gen.StringAlphaNum(65, 128),
	)
	probePaths := []string{HealthPath, LivePath, ReadyPath}
	protectedPaths := []string{
		MetricsPath,
		VarzPath,
		"/healthz/../metrics",
		"/livez/../varz",
		"/readyz/../metrics",
		"/metrics/",
		"/METRICS",
	}

	homun.Check(t, func(t *homun.T) {
		secret := t.Draw("secret", tokenGen)
		isProbe := t.Draw("is_probe", gen.Bool())
		path := ""
		if isProbe {
			path = t.Draw("probe_path", gen.OneOf(probePaths...))
		} else {
			path = t.Draw("protected_path", gen.OneOf(protectedPaths...))
		}
		authKind := t.Draw("auth_kind", gen.IntRange(0, 6))
		t.CoverBool("is_probe", 20, 20, isProbe)
		t.CoverBool("long_token", 20, 20, len(secret) > 64)
		t.CoverOneOf("auth_kind", 5, authKind, 0, 1, 2, 3, 4, 5, 6)

		handler := RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}), secret)

		req := httptest.NewRequest(http.MethodGet, path, nil)
		wantAuthorized := isProbe
		switch authKind {
		case 0:
			// Missing Authorization header
		case 1:
			req.Header.Set("Authorization", "Bearer "+secret)
			wantAuthorized = true
		case 2:
			req.Header.Set("Authorization", "bearer "+secret)
			wantAuthorized = true
		case 3:
			req.Header.Set("Authorization", "Basic "+secret)
		case 4:
			req.Header.Set("Authorization", "Bearer  "+secret)
		case 5:
			req.Header.Set("Authorization", "Bearer "+secret+" ")
		case 6:
			wrong := t.Draw("wrong", gen.Different(gen.StringAlphaNum(1, 128), secret))
			req.Header.Set("Authorization", "Bearer "+wrong)
		}

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if wantAuthorized {
			t.Always("authorized_request_allowed", rec.Code == http.StatusNoContent,
				"path=%q auth_kind=%d code=%d want 204", path, authKind, rec.Code)
			return
		}
		t.Always("unauthorized_request_rejected", rec.Code == http.StatusUnauthorized,
			"path=%q auth_kind=%d code=%d want 401", path, authKind, rec.Code)
		t.Always("www_authenticate_present", strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer "),
			"missing Bearer WWW-Authenticate header: %q", rec.Header().Get("WWW-Authenticate"))
	}, homun.WithChecks(400), homun.WithStrictCoverage())
}

func TestHandlerHealthReadyTimeoutAndMethodsHardening(t *testing.T) {
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead}
	paths := []string{HealthPath, LivePath, ReadyPath, MetricsPath, VarzPath}

	homun.Check(t, func(t *homun.T) {
		path := t.Draw("path", gen.OneOf(paths...))
		method := t.Draw("method", gen.OneOf(methods...))
		hang := t.Draw("hang", gen.Bool())
		statusVal := t.Draw("status", gen.OneOf(HealthOK, HealthDegraded, HealthUnavailable, HealthStatus("secret-leak-marker")))
		t.CoverOneOf("path", 8, path, paths...)
		t.CoverOneOf("method", 8, method, methods...)
		t.CoverBool("hang", 20, 20, hang)

		homun.SyncTest(t, func(t *homun.T) {
			statusFn := func(ctx context.Context) HealthStatus {
				if hang {
					<-ctx.Done()
					return HealthOK
				}
				return statusVal
			}
			h := NewHandler(NewRegistry(), statusFn, HandlerConfig{
				HealthTimeout: 10 * time.Millisecond,
				Readiness:     statusFn,
			})
			req := httptest.NewRequest(method, path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if method != http.MethodGet {
				t.Always("non_get_rejected_405", rec.Code == http.StatusMethodNotAllowed && rec.Header().Get("Allow") == http.MethodGet,
					"method=%s path=%s code=%d allow=%q", method, path, rec.Code, rec.Header().Get("Allow"))
				return
			}
			isHealth := path == HealthPath || path == LivePath || path == ReadyPath
			if !isHealth {
				t.Always("metrics_varz_ok", rec.Code == http.StatusOK,
					"method=%s path=%s code=%d", method, path, rec.Code)
				return
			}
			unknownStatus := statusVal != HealthOK && statusVal != HealthDegraded
			if hang || statusVal == HealthUnavailable || unknownStatus {
				t.Always("unavailable_503", rec.Code == http.StatusServiceUnavailable,
					"path=%s hang=%v status=%q code=%d", path, hang, statusVal, rec.Code)
				t.Always("no_unknown_status_leak", !strings.Contains(rec.Body.String(), "secret-leak-marker"),
					"body leaked secret status: %q", rec.Body.String())
			} else {
				t.Always("ok_or_degraded_200", rec.Code == http.StatusOK,
					"path=%s status=%q code=%d", path, statusVal, rec.Code)
			}
		})
	}, homun.WithChecks(250), homun.WithStrictCoverage())
}

func TestPrometheusTextFormatAndVarzRoundTripHardening(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		reg := NewRegistry()
		v1 := t.Draw("v1", gen.Uint64())
		v2 := t.Draw("v2", gen.Uint64())
		v3 := t.Draw("v3", gen.UintRange[uint64](0, 1000))
		v4 := t.Draw("v4", gen.UintRange[uint64](0, 1000))
		reg.AddTransportReceivedBytes(v1)
		reg.AddTransportSentBytes(v2)
		reg.SetTransportNTCP2Sessions(v3)
		reg.SetTransportSSU2Sessions(v4)
		reg.SetTransportVTLSSessions(v3)
		reg.SetTransportVQUICSessions(v4)

		snap := reg.Snapshot()
		wire := prometheusText(snap)
		t.Always("within_max_metrics_response", len(wire) <= maxMetricsResponse,
			"len=%d exceeds %d", len(wire), maxMetricsResponse)

		text := string(wire)
		t.Always("no_labels_or_quotes", !strings.ContainsAny(text, "{}\"\r\\"),
			"unexpected label or escape character in Prometheus output")

		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		helpCount := 0
		typeCount := 0
		sampleCount := 0
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "# HELP "):
				helpCount++
			case strings.HasPrefix(line, "# TYPE "):
				typeCount++
			default:
				name, valStr, ok := strings.Cut(line, " ")
				t.Always("valid_sample_line", ok && name != "" && !strings.Contains(valStr, " "),
					"malformed sample line: %q", line)
				_, err := strconv.ParseUint(valStr, 10, 64)
				t.Always("valid_uint64_sample", err == nil,
					"invalid uint64 sample %q in line %q: %v", valStr, line, err)
				sampleCount++
			}
		}
		t.Always("triplet_counts_match", helpCount == promMetricCount && typeCount == promMetricCount && sampleCount == promMetricCount,
			"counts help=%d type=%d sample=%d want %d", helpCount, typeCount, sampleCount, promMetricCount)

		// Verify /varz JSON round-trip matches snapshot transport totals.
		rec := httptest.NewRecorder()
		NewHandler(reg, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, VarzPath, nil))
		var decoded Snapshot
		err := json.Unmarshal(rec.Body.Bytes(), &decoded)
		t.Always("varz_valid_json", rec.Code == http.StatusOK && err == nil,
			"varz code=%d err=%v", rec.Code, err)
		t.Always("varz_transport_sum", decoded.Transport.Sessions == 2*(v3+v4) && decoded.Transport.ReceivedBytes == v1 && decoded.Transport.SentBytes == v2,
			"varz transport=%+v want rx=%d tx=%d sessions=%d", decoded.Transport, v1, v2, 2*(v3+v4))
	}, homun.WithChecks(100))
}

func TestRegistryAndMetricsScrapeConcurrencySched(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		writers := t.Draw("writers", gen.IntRange(2, 4))
		iters := t.Draw("iters", gen.IntRange(2, 8))

		sched.Run(t, sched.Config{
			PCTDepth:        2,
			DetectLockOrder: true,
			FailOnLockOrder: true,
		}, func(_ context.Context) {
			reg := NewRegistry()
			h := NewHandler(reg, nil)
			var wg sched.WaitGroup
			var badScrape atomic.Bool
			for range writers {
				wg.Add(1)
				sched.Go(func() {
					defer wg.Done()
					for range iters {
						reg.IncLifecycleStarts()
						reg.AddTransportReceivedBytes(7)
						reg.AddTransportSentBytes(11)
						reg.IncGarlicECIESNewSessionSentByType(6)
						reg.IncRouteMigrationFailover()
						_ = reg.Snapshot()
					}
				})
			}
			wg.Add(1)
			sched.Go(func() {
				defer wg.Done()
				for range iters {
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, MetricsPath, nil))
					if rec.Code != http.StatusOK {
						badScrape.Store(true)
					}
				}
			})
			wg.Wait()
			t.Always("metrics_scrape_ok", !badScrape.Load(), "concurrent metrics scrape returned non-200")

			want := uint64(writers * iters)
			snap := reg.Snapshot()
			t.Always("counters_exact",
				snap.Lifecycle.Starts == want &&
					snap.Transport.ReceivedBytes == want*7 &&
					snap.Transport.SentBytes == want*11 &&
					snap.Garlic.NewSessionSentMLKEM768 == want &&
					snap.Route.Migrations == want &&
					snap.Route.Failovers == want,
				"snapshot=%+v want=%d", snap, want)
		})
	}, homun.WithWorkers(1), homun.WithChecks(40))
}

func TestLoggerRedactionAndJSONEscapingHardening(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		secret := t.Draw("secret", gen.StringUTF8Edge(8, 48))
		msg := t.Draw("msg", gen.StringUTF8Edge(0, 48))
		raw := t.Draw("raw", gen.Bytes(8, 32))
		format := t.Draw("format", gen.OneOf("json", "text"))
		t.CoverOneOf("format", 20, format, "json", "text")

		var buf bytes.Buffer
		logger, err := NewLogger(LogConfig{Format: format, Level: "debug", Output: &buf})
		t.Always("logger_created", err == nil, "NewLogger err=%v", err)
		logger.LogAttrs(context.Background(), slog.LevelInfo, msg,
			Secret("token", secret),
			SecretBytes("key", raw),
			SafeError("err", errors.New(secret)),
		)
		out := buf.String()
		t.Always("redacts_secret", !strings.Contains(out, secret) && strings.Contains(out, Redacted),
			"format=%s leaked secret or missed marker", format)
		t.Always("redacts_secret_bytes", !strings.Contains(out, string(raw)),
			"format=%s leaked raw bytes", format)
		if format == "json" {
			var decoded map[string]any
			jErr := json.Unmarshal(buf.Bytes(), &decoded)
			t.Always("json_valid_after_escaping", jErr == nil && decoded["msg"] == msg,
				"json unmarshal err=%v out=%q", jErr, out)
		}
	}, homun.WithChecks(200), homun.WithStrictCoverage())
}
