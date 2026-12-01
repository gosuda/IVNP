package frontend

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"gosuda.org/ivnp/controlplane"
)

type stubDrainStatus struct {
	draining      bool
	participating int
}

func (s *stubDrainStatus) BeginDrain() {
	s.draining = true
}

func (s *stubDrainStatus) ActiveParticipatingTunnels() int {
	return s.participating
}

func (s *stubDrainStatus) ClientStatus(context.Context) (controlplane.ManagementStatus, error) {
	return controlplane.ManagementStatus{
		Ready:    !s.draining,
		Draining: s.draining,
		State:    "running",
		Readiness: controlplane.ReadinessDetails{
			ParticipatingTunnels: uint64(s.participating),
		},
	}, nil
}

func TestControlDrainEndpointAndReadyz(t *testing.T) {
	t.Parallel()
	const token = "0123456789abcdef0123456789abcdef"
	stub := &stubDrainStatus{participating: 7}
	ctrl, err := NewControl(ControlConfig{
		BearerToken: token,
		Status:      stub,
		Drainer:     stub,
	})
	if err != nil {
		t.Fatalf("NewControl: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	ctrl.serveHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /readyz before drain = %d, want 200", rec.Code)
	}

	reqGetDrain := httptest.NewRequest(http.MethodGet, "/drain", nil)
	reqGetDrain.Header.Set("Authorization", "Bearer "+token)
	recGetDrain := httptest.NewRecorder()
	ctrl.serveHTTP(recGetDrain, reqGetDrain)
	if recGetDrain.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /drain = %d, want 405", recGetDrain.Code)
	}

	reqDrain := httptest.NewRequest(http.MethodPost, "/drain", nil)
	reqDrain.Header.Set("Authorization", "Bearer "+token)
	recDrain := httptest.NewRecorder()
	ctrl.serveHTTP(recDrain, reqDrain)
	if recDrain.Code != http.StatusOK {
		t.Fatalf("POST /drain = %d, want 200", recDrain.Code)
	}
	var payload struct {
		Draining             bool `json:"draining"`
		ParticipatingTunnels int  `json:"participating_tunnels"`
	}
	if err := json.Unmarshal(recDrain.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /drain response: %v", err)
	}
	if !payload.Draining || payload.ParticipatingTunnels != 7 {
		t.Fatalf("POST /drain payload = %+v, want draining=true participating=7", payload)
	}

	reqReady := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	reqReady.Header.Set("Authorization", "Bearer "+token)
	recReady := httptest.NewRecorder()
	ctrl.serveHTTP(recReady, reqReady)
	if recReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz while draining = %d, want 503", recReady.Code)
	}
}
