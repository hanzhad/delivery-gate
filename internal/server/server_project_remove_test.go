package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func newProjectRemoveTestServer(t *testing.T) (*Server, string) {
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
		Env:     env,
		Token:   "remove-test-token",
		Version: "0.0.0-test",
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv, state
}

func doRemoveJSONReq(t *testing.T, srv *Server, method, target string, body any) (int, map[string]any) {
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

func seedProjectWithConfig(t *testing.T, stateDir, name, repo string) (string, string) {
	t.Helper()
	projDir := filepath.Join(t.TempDir(), name)
	cfgPath := filepath.Join(projDir, ".delivery-gate", "config.json")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatalf("mkdir project config dir: %v", err)
	}
	cfg := `{"version":4,"repo":"` + repo + `","presets":[],"apps":{}}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	if _, err := runtime.RecordKnownProject(stateDir, projDir, repo); err != nil {
		t.Fatalf("RecordKnownProject(%s): %v", name, err)
	}
	known, err := runtime.LoadKnownProjects(stateDir)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	for _, kp := range known {
		if kp.Repo == repo {
			return projDir, kp.ProjectSlug
		}
	}
	t.Fatalf("recorded project %q not found in known-projects.json", repo)
	return "", ""
}

func TestProjectsListAutoPrunesMissingConfigs(t *testing.T) {
	srv, state := newProjectRemoveTestServer(t)
	_, validSlug := seedProjectWithConfig(t, state, "valid-proj", "acme/valid")
	staleDir, staleSlug := seedProjectWithConfig(t, state, "stale-proj", "acme/stale")

	if err := os.Remove(filepath.Join(staleDir, ".delivery-gate", "config.json")); err != nil {
		t.Fatalf("remove stale config.json: %v", err)
	}

	code, body := doRemoveJSONReq(t, srv, http.MethodGet, "/api/v1/projects", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/projects status = %d, want 200: %#v", code, body)
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Fatalf("GET /api/v1/projects ok = %#v, want true", body["ok"])
	}
	items, _ := body["projects"].([]any)
	foundValid := false
	foundStale := false
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		slug, _ := m["project_slug"].(string)
		if slug == validSlug {
			foundValid = true
		}
		if slug == staleSlug {
			foundStale = true
		}
	}
	if !foundValid {
		t.Errorf("GET /api/v1/projects missing valid project %q: %#v", validSlug, items)
	}
	if foundStale {
		t.Errorf("GET /api/v1/projects retained stale project %q: %#v", staleSlug, items)
	}

	known, err := runtime.LoadKnownProjects(state)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(known) != 1 || known[0].ProjectSlug != validSlug {
		t.Fatalf("persisted known projects = %+v, want only %q", known, validSlug)
	}
}

func TestProjectRemoveRequiresConfirmOwner(t *testing.T) {
	srv, state := newProjectRemoveTestServer(t)
	projDir, slug := seedProjectWithConfig(t, state, "guarded-proj", "acme/guarded")

	for _, payload := range []map[string]any{
		{},
		{"confirm_owner": false, "delete_config": true},
	} {
		_, body := doRemoveJSONReq(t, srv, http.MethodPost, "/api/v1/projects/"+slug+"/remove", payload)
		if ok, _ := body["ok"].(bool); ok {
			t.Fatalf("remove with %#v returned ok=true, want rejection: %#v", payload, body)
		}
		if code, _ := body["code"].(string); code == "NOT_FOUND" {
			t.Fatalf("remove with %#v returned NOT_FOUND; endpoint not implemented: %#v", payload, body)
		}
	}

	if _, err := os.Stat(filepath.Join(projDir, ".delivery-gate", "config.json")); err != nil {
		t.Errorf("config.json must remain when confirm_owner is not true: %v", err)
	}
	known, err := runtime.LoadKnownProjects(state)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(known) != 1 || known[0].ProjectSlug != slug {
		t.Fatalf("known projects changed unexpectedly: %+v", known)
	}
}

func TestProjectRemoveDisconnectKeepsConfig(t *testing.T) {
	srv, state := newProjectRemoveTestServer(t)
	projDir, slug := seedProjectWithConfig(t, state, "disconnect-proj", "acme/disconnect")

	code, body := doRemoveJSONReq(t, srv, http.MethodPost, "/api/v1/projects/"+slug+"/remove", map[string]any{
		"confirm_owner": true,
		"delete_config": false,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /remove status = %d, want 200: %#v", code, body)
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Fatalf("POST /remove ok = %#v, want true: %#v", body["ok"], body)
	}

	known, err := runtime.LoadKnownProjects(state)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(known) != 0 {
		t.Fatalf("known projects after disconnect = %+v, want empty", known)
	}
	if _, err := os.Stat(filepath.Join(projDir, ".delivery-gate", "config.json")); err != nil {
		t.Errorf("disconnect with delete_config=false must keep config.json: %v", err)
	}
}

func TestProjectRemoveDeleteConfigRemovesDirectory(t *testing.T) {
	srv, state := newProjectRemoveTestServer(t)
	projDir, slug := seedProjectWithConfig(t, state, "delete-proj", "acme/delete")

	code, body := doRemoveJSONReq(t, srv, http.MethodPost, "/api/v1/projects/"+slug+"/remove", map[string]any{
		"confirm_owner": true,
		"delete_config": true,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /remove status = %d, want 200: %#v", code, body)
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Fatalf("POST /remove ok = %#v, want true: %#v", body["ok"], body)
	}

	known, err := runtime.LoadKnownProjects(state)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(known) != 0 {
		t.Fatalf("known projects after delete_config remove = %+v, want empty", known)
	}
	if _, err := os.Stat(filepath.Join(projDir, ".delivery-gate")); !os.IsNotExist(err) {
		t.Errorf("expected .delivery-gate directory to be removed, stat err = %v", err)
	}
}

func TestProjectRemoveRejectsSymlinkedConfigDir(t *testing.T) {
	srv, state := newProjectRemoveTestServer(t)
	outsideDir := filepath.Join(t.TempDir(), "outside-config")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outsideDir: %v", err)
	}
	outsideCfg := filepath.Join(outsideDir, "config.json")
	if err := os.WriteFile(outsideCfg, []byte(`{"version":4,"repo":"acme/symlink","presets":[],"apps":{}}`), 0o600); err != nil {
		t.Fatalf("write outside config.json: %v", err)
	}

	projDir := filepath.Join(t.TempDir(), "symlink-proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir projDir: %v", err)
	}
	linkPath := filepath.Join(projDir, ".delivery-gate")
	if err := os.Symlink(outsideDir, linkPath); err != nil {
		t.Fatalf("symlink .delivery-gate: %v", err)
	}

	if _, err := runtime.RecordKnownProject(state, projDir, "acme/symlink"); err != nil {
		t.Fatalf("RecordKnownProject: %v", err)
	}
	known, err := runtime.LoadKnownProjects(state)
	if err != nil || len(known) != 1 {
		t.Fatalf("LoadKnownProjects = (%+v, %v), want 1 entry", known, err)
	}
	slug := known[0].ProjectSlug

	_, body := doRemoveJSONReq(t, srv, http.MethodPost, "/api/v1/projects/"+slug+"/remove", map[string]any{
		"confirm_owner": true,
		"delete_config": true,
	})
	if ok, _ := body["ok"].(bool); ok {
		t.Fatalf("POST /remove with symlinked .delivery-gate returned ok=true, want rejection: %#v", body)
	}
	if code, _ := body["code"].(string); code == "NOT_FOUND" {
		t.Fatalf("POST /remove with symlinked .delivery-gate returned NOT_FOUND; endpoint not implemented: %#v", body)
	}
	if _, err := os.Stat(outsideCfg); err != nil {
		t.Errorf("symlink target config.json must not be deleted: %v", err)
	}
	after, err := runtime.LoadKnownProjects(state)
	if err != nil {
		t.Fatalf("LoadKnownProjects after rejection: %v", err)
	}
	if len(after) != 1 || after[0].ProjectSlug != slug {
		t.Errorf("project must remain in known-projects.json after rejection: %+v", after)
	}
}
