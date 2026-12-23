package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func newProjectInitTestServer(t *testing.T, pick func(context.Context) (string, error)) (*Server, string, string) {
	t.Helper()
	base := t.TempDir()
	ensureWritableCleanup(t, base)
	home := filepath.Join(base, "home")
	state := filepath.Join(base, "state")
	for _, d := range []string{home, state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	env := runtime.ResolveRuntimeEnv(map[string]string{
		"DELIVERY_GATE_HOME": home,
		"PR_GATE_STATE_DIR":  state,
	})
	srv, err := New(Options{
		Env:           env,
		Token:         "test-token-init",
		PickDirectory: pick,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv, home, state
}

func doInitJSONReq(t *testing.T, srv *Server, method, target string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request body: %v", err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	if method != http.MethodGet {
		req.Header.Set("X-DG-Token", srv.Token())
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s status=%d invalid JSON %q: %v", method, target, rec.Code, rec.Body.String(), err)
	}
	return rec.Code, out
}

func TestHealthReportsPickDirectoryCapability(t *testing.T) {
	srvNoPick, _, _ := newProjectInitTestServer(t, nil)
	code, body := doInitJSONReq(t, srvNoPick, http.MethodGet, "/api/v1/health", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/health status = %d, want 200", code)
	}
	caps, _ := body["capabilities"].(map[string]any)
	if got, ok := caps["pick_directory"].(bool); !ok || got {
		t.Errorf("capabilities.pick_directory = %#v (ok=%v), want false", caps["pick_directory"], ok)
	}

	srvWithPick, _, _ := newProjectInitTestServer(t, func(context.Context) (string, error) {
		return "/picked", nil
	})
	code, body = doInitJSONReq(t, srvWithPick, http.MethodGet, "/api/v1/health", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/health status = %d, want 200", code)
	}
	caps, _ = body["capabilities"].(map[string]any)
	if got, ok := caps["pick_directory"].(bool); !ok || !got {
		t.Errorf("capabilities.pick_directory = %#v (ok=%v), want true", caps["pick_directory"], ok)
	}
}

func TestProjectsPickEndpoint(t *testing.T) {
	srvNoPick, _, _ := newProjectInitTestServer(t, nil)
	_, body := doInitJSONReq(t, srvNoPick, http.MethodPost, "/api/v1/projects/pick", map[string]any{"confirm_owner": true})
	if ok, _ := body["ok"].(bool); ok {
		t.Errorf("pick with nil callback returned ok=true, want error")
	}
	if code, _ := body["code"].(string); code != "UNSUPPORTED" {
		t.Errorf("pick with nil callback code = %q, want UNSUPPORTED", code)
	}

	srvPicked, _, _ := newProjectInitTestServer(t, func(context.Context) (string, error) {
		return "/picked", nil
	})
	httpCode, body := doInitJSONReq(t, srvPicked, http.MethodPost, "/api/v1/projects/pick", map[string]any{"confirm_owner": true})
	if httpCode != http.StatusOK {
		t.Fatalf("pick status = %d, want 200: %#v", httpCode, body)
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Errorf("pick ok = %#v, want true", body["ok"])
	}
	if p, _ := body["path"].(string); p != "/picked" {
		t.Errorf("pick path = %q, want /picked", p)
	}
	if c, ok := body["cancelled"].(bool); !ok || c {
		t.Errorf("pick cancelled = %#v (ok=%v), want false", body["cancelled"], ok)
	}

	srvCancel, _, _ := newProjectInitTestServer(t, func(context.Context) (string, error) {
		return "", nil
	})
	httpCode, body = doInitJSONReq(t, srvCancel, http.MethodPost, "/api/v1/projects/pick", map[string]any{"confirm_owner": true})
	if httpCode != http.StatusOK {
		t.Fatalf("pick cancelled status = %d, want 200: %#v", httpCode, body)
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Errorf("pick cancelled ok = %#v, want true", body["ok"])
	}
	if p, ok := body["path"].(string); !ok || p != "" {
		t.Errorf("pick cancelled path = %#v (ok=%v), want empty string", body["path"], ok)
	}
	if c, ok := body["cancelled"].(bool); !ok || !c {
		t.Errorf("pick cancelled = %#v (ok=%v), want true", body["cancelled"], ok)
	}
}

func TestProjectsInitEndpoint(t *testing.T) {
	srv, _, _ := newProjectInitTestServer(t, nil)
	projDir := filepath.Join(t.TempDir(), "new-proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir projDir: %v", err)
	}

	_, errBody := doInitJSONReq(t, srv, http.MethodPost, "/api/v1/projects/init", map[string]any{"path": projDir})
	if ok, _ := errBody["ok"].(bool); ok {
		t.Fatalf("init without confirm_owner returned ok=true, want rejection: %#v", errBody)
	}
	if _, err := os.Stat(filepath.Join(projDir, ".delivery-gate", "config.json")); !os.IsNotExist(err) {
		t.Fatalf("init without confirm_owner must not create config.json")
	}

	httpCode, body := doInitJSONReq(t, srv, http.MethodPost, "/api/v1/projects/init", map[string]any{
		"path":          projDir,
		"confirm_owner": true,
	})
	if httpCode != http.StatusOK {
		t.Fatalf("init status = %d, want 200: %#v", httpCode, body)
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Errorf("init ok = %#v, want true", body["ok"])
	}
	slug, _ := body["project_slug"].(string)
	if strings.TrimSpace(slug) == "" {
		t.Errorf("init project_slug is empty, want non-empty")
	}
	if root, _ := body["project_root"].(string); strings.TrimSpace(root) == "" {
		t.Errorf("init project_root is empty, want non-empty")
	}
	if created, _ := body["created"].(bool); !created {
		t.Errorf("init created = %#v, want true", body["created"])
	}
	if _, err := os.Stat(filepath.Join(projDir, ".delivery-gate", "config.json")); err != nil {
		t.Errorf("expected config.json to be created: %v", err)
	}

	listCode, listBody := doInitJSONReq(t, srv, http.MethodGet, "/api/v1/projects", nil)
	if listCode != http.StatusOK {
		t.Fatalf("GET /api/v1/projects status = %d, want 200", listCode)
	}
	items, _ := listBody["projects"].([]any)
	found := false
	for _, item := range items {
		if m, ok := item.(map[string]any); ok {
			if s, _ := m["project_slug"].(string); s == slug {
				found = true
				break
			}
		}
	}
	if !found {
		t.Errorf("GET /api/v1/projects did not include slug %q: %#v", slug, items)
	}
}

func TestProjectsInspectorCleanAfterInit(t *testing.T) {
	srv, _, _ := newProjectInitTestServer(t, nil)
	projDir := filepath.Join(t.TempDir(), "my-app")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir projDir: %v", err)
	}

	httpCode, initBody := doInitJSONReq(t, srv, http.MethodPost, "/api/v1/projects/init", map[string]any{
		"path":          projDir,
		"confirm_owner": true,
	})
	if httpCode != http.StatusOK {
		t.Fatalf("POST /api/v1/projects/init status = %d, want 200: %#v", httpCode, initBody)
	}
	slug, _ := initBody["project_slug"].(string)
	if strings.TrimSpace(slug) == "" {
		t.Fatalf("init project_slug is empty: %#v", initBody)
	}

	insCode, insBody := doInitJSONReq(t, srv, http.MethodGet, "/api/v1/projects/"+slug+"/inspector", nil)
	if insCode != http.StatusOK {
		t.Fatalf("GET /api/v1/projects/%s/inspector status = %d, want 200: %#v", slug, insCode, insBody)
	}
	if ok, _ := insBody["ok"].(bool); !ok {
		t.Errorf("inspector ok = %#v, want true: %#v", insBody["ok"], insBody)
	}
	if cfgErr, _ := insBody["config_error"].(string); strings.TrimSpace(cfgErr) != "" {
		t.Errorf("inspector config_error = %q, want empty after init", cfgErr)
	}
}
