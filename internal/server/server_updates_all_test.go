package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func TestGetUpdatesIncludesUsedInGlobal(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	srv, err := New(Options{
		Env:     env,
		Version: "1.0.0",
		Net: runtime.MarketplaceNet{
			HTTPGet: func(rawURL string, timeout time.Duration) ([]byte, error) {
				return []byte(`{"tag_name":"v1.0.0","assets":[]}`), nil
			},
		},
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/updates", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/updates status = %d body=%s", rec.Code, rec.Body.String())
	}

	var payload struct {
		OK   bool `json:"ok"`
		Apps []struct {
			Name         string `json:"name"`
			UsedInGlobal bool   `json:"used_in_global"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !payload.OK {
		t.Fatalf("expected ok=true, got body=%s", rec.Body.String())
	}
	found := false
	for _, a := range payload.Apps {
		if a.Name == "demo-guard" {
			found = true
			if !a.UsedInGlobal {
				t.Errorf("expected demo-guard used_in_global=true, got false")
			}
		}
	}
	if !found {
		t.Fatalf("expected demo-guard in GET /api/v1/updates apps, got %+v", payload.Apps)
	}
}

func TestPostUpdatesAllRequiresOwnerConfirmAndSucceeds(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	srv, err := New(Options{
		Env:     env,
		Version: "1.0.0",
		Net: runtime.MarketplaceNet{
			HTTPGet: func(rawURL string, timeout time.Duration) ([]byte, error) {
				return []byte(`{"apps":{},"presets":{}}`), nil
			},
		},
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}

	healthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	var health struct {
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(healthRec.Body.Bytes(), &health); err != nil || health.SessionToken == "" {
		t.Fatalf("failed to get session_token: err=%v body=%s", err, healthRec.Body.String())
	}

	// Missing confirm_owner must be rejected.
	unconfirmed := httptest.NewRecorder()
	reqNoConfirm := httptest.NewRequest(http.MethodPost, "/api/v1/updates/all", bytes.NewBufferString(`{}`))
	reqNoConfirm.Header.Set("Content-Type", "application/json")
	reqNoConfirm.Header.Set("X-DG-Token", health.SessionToken)
	srv.Handler().ServeHTTP(unconfirmed, reqNoConfirm)
	if unconfirmed.Code == http.StatusOK {
		t.Fatalf("expected POST /api/v1/updates/all without confirm_owner to fail, got 200")
	}

	// Confirmed request must succeed and return unified summary keys.
	confirmed := httptest.NewRecorder()
	reqConfirm := httptest.NewRequest(http.MethodPost, "/api/v1/updates/all", bytes.NewBufferString(`{"confirm_owner":true}`))
	reqConfirm.Header.Set("Content-Type", "application/json")
	reqConfirm.Header.Set("X-DG-Token", health.SessionToken)
	srv.Handler().ServeHTTP(confirmed, reqConfirm)
	if confirmed.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/updates/all status = %d body=%s", confirmed.Code, confirmed.Body.String())
	}

	var res map[string]any
	if err := json.Unmarshal(confirmed.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for _, key := range []string{
		"ok",
		"updated_presets",
		"installed_apps",
		"updated_apps",
		"unchanged_apps",
		"skipped_local",
		"skipped_incompatible",
	} {
		if _, ok := res[key]; !ok {
			t.Errorf("POST /api/v1/updates/all missing key %q in response %v", key, res)
		}
	}
}
