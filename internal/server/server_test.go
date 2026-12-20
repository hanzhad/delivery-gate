package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func ensureWritableCleanup(t *testing.T, root string) {
	t.Helper()
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				_ = os.Chmod(p, 0o700)
				return nil
			}
			if d.IsDir() {
				_ = os.Chmod(p, 0o700)
			} else {
				_ = os.Chmod(p, 0o600)
			}
			return nil
		})
	})
}

func setupTestEnv(t *testing.T) (runtime.RuntimeEnv, string, string, string) {
	t.Helper()
	base := t.TempDir()
	ensureWritableCleanup(t, base)
	home := filepath.Join(base, "home")
	state := filepath.Join(base, "state")
	proj := filepath.Join(base, "repo")
	srcApp := filepath.Join(base, "local-app-src")
	for _, d := range []string{home, state, filepath.Join(proj, ".delivery-gate"), srcApp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Create a valid declarative guard + skill local app to register
	appManifest := map[string]any{
		"schema":        1,
		"api_version":   1,
		"name":          "demo-guard",
		"version":       "1.0.0",
		"provides":      []string{"guard", "forge"},
		"command":       []string{"true"},
		"scopes":        []string{"project", "global"},
		"env_allowlist": []string{"DEMO_API_TOKEN"},
		"guard": map[string]any{
			"ask_rules": []map[string]any{
				{"regex": "rm -rf", "action": "ask", "reason": "confirm delete", "exec_only": true},
			},
		},
	}
	mb, _ := json.MarshalIndent(appManifest, "", "  ")
	if err := os.WriteFile(filepath.Join(srcApp, "app.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcApp, "README.md"), []byte("# Demo Guard\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcApp, "AGENTS.md"), []byte("# Demo Guard Rules\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterLocalApp(home, srcApp, runtime.RegisterLocalAppOptions{
		Name:         "demo-guard",
		ConfirmOwner: true,
	}); err != nil {
		t.Fatalf("RegisterLocalApp failed: %v", err)
	}

	// Write project .delivery-gate/config.json and .delivery-gate/.env with a secret
	projCfg := `{
  "version": 3,
  "kind": "repo",
  "repo": "acme/demo",
  "default_branch": "main", "pr_gate_required": false,
  "apps": {
    "demo-guard": { "enabled": true }
  }
}`
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), []byte(projCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", ".env"), []byte("DEMO_API_TOKEN=SUPER_SECRET_VALUE_999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write global config referencing demo-guard
	globalCfg := map[string]any{
		"version": 3,
		"apps": map[string]any{
			"demo-guard": map[string]any{"enabled": true},
		},
	}
	if _, _, err := runtime.SaveHomeConfig(home, globalCfg); err != nil {
		t.Fatalf("SaveHomeConfig failed: %v", err)
	}

	// Record project in known-projects.json
	_, err := runtime.RecordKnownProject(state, proj, "acme/demo")
	if err != nil {
		t.Fatalf("RecordKnownProject failed: %v", err)
	}

	env := runtime.RuntimeEnv{
		HomeDir:    home,
		StateDir:   state,
		AppsDir:    filepath.Join(home, "apps"),
		PresetsDir: filepath.Join(home, "presets"),
	}
	return env, proj, runtime.ProjectSlug(proj, "acme/demo"), srcApp
}

func newTestServer(t *testing.T, env runtime.RuntimeEnv, netCfg runtime.MarketplaceNet) *Server {
	t.Helper()
	staticFS := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html><html><body>Delivery Gate UI</body></html>")},
	}
	srv, err := New(Options{
		Env:      env,
		Net:      netCfg,
		Version:  "3.0.0-test",
		StaticFS: staticFS,
		Token:    "test-session-token-1234",
		HarnessSync: func(_ context.Context, _ string, _ runtime.HarnessSyncRequest) (map[string]any, error) {
			return map[string]any{"written": []string{}, "pruned": []string{}}, nil
		},
		GitDiff: func(_, _ string) (string, error) {
			return "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -0,0 +1,1 @@\n+package a\n", nil
		},
		CoreReleaseURL: "https://releases.example/latest",
	})
	if err != nil {
		t.Fatalf("New server failed: %v", err)
	}
	return srv
}

func doJSONReq(t *testing.T, h http.Handler, method, path, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-DG-Token", token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Content-Security-Policy"); got != StrictCSP {
		t.Fatalf("CSP mismatch:\ngot:  %q\nwant: %q", got, StrictCSP)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control mismatch: got %q", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options mismatch: got %q", got)
	}
}

func TestListenLoopbackEnforcesLocalOnly(t *testing.T) {
	for _, bad := range []string{"0.0.0.0", "192.168.1.5", "example.com"} {
		if ln, err := ListenLoopback(bad, 0); err == nil {
			_ = ln.Close()
			t.Fatalf("expected error for non-loopback host %q", bad)
		}
	}
	ln, err := ListenLoopback("127.0.0.1", 0)
	if err != nil {
		t.Fatalf("expected loopback bind to succeed, got %v", err)
	}
	defer ln.Close()
	if !strings.HasPrefix(ln.Addr().String(), "127.0.0.1:") {
		t.Fatalf("expected 127.0.0.1 bind, got %s", ln.Addr().String())
	}
}

func TestSecurityCSRFAndOwnerConfirmGuards(t *testing.T) {
	env, _, slug, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	// Health & static root emit strict security headers
	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/health", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("health status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertSecurityHeaders(t, rec)
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["api_version"] != float64(1) || health["version"] != "3.0.0-test" {
		t.Fatalf("unexpected health payload: %+v", health)
	}

	rootRec := doJSONReq(t, h, http.MethodGet, "/", "", nil, nil)
	if rootRec.Code != http.StatusOK || !strings.Contains(rootRec.Body.String(), "Delivery Gate UI") {
		t.Fatalf("static root failed: %d %s", rootRec.Code, rootRec.Body.String())
	}
	assertSecurityHeaders(t, rootRec)

	// Missing token -> 403
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+slug+"/rules-sync", "", map[string]any{}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without token, got %d", rec.Code)
	}

	// Wrong token -> 403
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+slug+"/rules-sync", "wrong-token", map[string]any{}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong token, got %d", rec.Code)
	}

	// Cross-origin Origin header -> 403
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+slug+"/rules-sync", srv.Token(), map[string]any{}, map[string]string{
		"Origin": "https://evil.example",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin Origin, got %d", rec.Code)
	}

	// Cross-site Sec-Fetch-Site -> 403
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+slug+"/rules-sync", srv.Token(), map[string]any{}, map[string]string{
		"Sec-Fetch-Site": "cross-site",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Sec-Fetch-Site, got %d", rec.Code)
	}

	// Owner-confirmed route without confirm_owner -> 403 NEEDS_OWNER
	rec = doJSONReq(t, h, http.MethodPut, "/api/v1/global/config", srv.Token(), map[string]any{
		"config": map[string]any{"version": 3},
	}, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "NEEDS_OWNER") {
		t.Fatalf("expected 403 NEEDS_OWNER, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestProjectEndpointsAndZeroSecretLeak(t *testing.T) {
	env, _, slug, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	// List projects
	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/projects", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), slug) {
		t.Fatalf("GET /api/v1/projects failed: %d %s", rec.Code, rec.Body.String())
	}

	// Get config (raw + resolved + provenance)
	rec = doJSONReq(t, h, http.MethodGet, "/api/v1/projects/"+slug+"/config", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET config failed: %d %s", rec.Code, rec.Body.String())
	}
	var cfgResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatal(err)
	}
	if cfgResp["raw"] == nil || cfgResp["resolved"] == nil || cfgResp["provenance"] == nil {
		t.Fatalf("expected raw, resolved, provenance in config response: %+v", cfgResp)
	}

	// Validate config (valid + invalid)
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+slug+"/config/validate", srv.Token(), map[string]any{
		"config": map[string]any{"version": 3, "kind": "repo", "repo": "acme/demo", "apps": map[string]any{"demo-guard": map[string]any{"enabled": true}}},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("validate valid config failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+slug+"/config/validate", srv.Token(), map[string]any{
		"config": map[string]any{"version": 99},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid config, got %d %s", rec.Code, rec.Body.String())
	}

	// Update project config with confirm_owner: true
	rec = doJSONReq(t, h, http.MethodPut, "/api/v1/projects/"+slug+"/config", srv.Token(), map[string]any{
		"confirm_owner": true,
		"config": map[string]any{
			"version":        3,
			"kind":           "repo",
			"repo":           "acme/demo",
			"default_branch": "main", "pr_gate_required": false,
			"apps": map[string]any{"demo-guard": map[string]any{"enabled": true}},
		},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT project config failed: %d %s", rec.Code, rec.Body.String())
	}

	// Inspector: must report DEMO_API_TOKEN presence=true and NEVER leak SUPER_SECRET_VALUE_999
	rec = doJSONReq(t, h, http.MethodGet, "/api/v1/projects/"+slug+"/inspector", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET inspector failed: %d %s", rec.Code, rec.Body.String())
	}
	bodyStr := rec.Body.String()
	if strings.Contains(bodyStr, "SUPER_SECRET_VALUE_999") {
		t.Fatalf("CRITICAL: secret value leaked in inspector response!")
	}
	if !strings.Contains(bodyStr, "DEMO_API_TOKEN") || !strings.Contains(bodyStr, "# Demo Guard") {
		t.Fatalf("expected env_allowlist key and README in inspector: %s", bodyStr)
	}

	// Rules sync & diff-check
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+slug+"/rules-sync", srv.Token(), map[string]any{}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST rules-sync failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(t, h, http.MethodGet, "/api/v1/projects/"+slug+"/diff-check", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"prod_lines":1`) {
		t.Fatalf("GET diff-check failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestGlobalStoreAndUpdatesEndpoints(t *testing.T) {
	env, _, _, srcApp := setupTestEnv(t)

	// Add a failing private source to test per-source error isolation
	if _, err := runtime.AddSource(env.HomeDir, "https://broken.example/index.json", "broken-src", "main"); err != nil {
		t.Fatalf("AddSource failed: %v", err)
	}

	officialIdx, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"off-app": map[string]any{"name": "off-app", "version": "1.2.0", "summary": "Official app", "readme": "apps/off-app/README.md"},
		},
		"presets": map[string]any{
			"starter": map[string]any{"version": "1.0.0", "summary": "Starter preset"},
		},
	})
	releaseJSON, _ := json.Marshal(map[string]any{"tag_name": "v3.1.0"})

	netCfg := runtime.MarketplaceNet{
		OfficialIndexURL: "https://official.example/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			switch rawURL {
			case "https://official.example/index.json":
				return officialIdx, nil
			case "https://official.example/apps/off-app/README.md":
				return []byte("# Official App\n"), nil
			case "https://releases.example/latest":
				return releaseJSON, nil
			default:
				return nil, errors.New("unreachable host")
			}
		},
	}

	srv := newTestServer(t, env, netCfg)
	h := srv.Handler()

	// Global GET, PUT, rules-sync
	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global failed: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "confirm delete") || !strings.Contains(rec.Body.String(), "doctor") {
		t.Fatalf("expected global guards and doctor in /api/v1/global: %s", rec.Body.String())
	}

	rec = doJSONReq(t, h, http.MethodPut, "/api/v1/global/config", srv.Token(), map[string]any{
		"confirm_owner": true,
		"config":        map[string]any{"version": 3, "apps": map[string]any{"demo-guard": map[string]any{"enabled": true}}},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/global/config failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/global/rules-sync", srv.Token(), map[string]any{}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/global/rules-sync failed: %d %s", rec.Code, rec.Body.String())
	}

	// Store catalog: official + local succeed even though broken-src fails!
	rec = doJSONReq(t, h, http.MethodGet, "/api/v1/store/catalog", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/store/catalog failed: %d %s", rec.Code, rec.Body.String())
	}
	catStr := rec.Body.String()
	if !strings.Contains(catStr, "off-app") || !strings.Contains(catStr, "demo-guard") || !strings.Contains(catStr, "broken-src") {
		t.Fatalf("expected official, local, and isolated error for broken-src: %s", catStr)
	}

	// Store readme & traversal guard
	rec = doJSONReq(t, h, http.MethodGet, "/api/v1/store/readme?source=official&path=apps/off-app/README.md", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "# Official App") {
		t.Fatalf("GET /api/v1/store/readme failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(t, h, http.MethodGet, "/api/v1/store/readme?source=local&path=../secret", "", nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on readme traversal, got %d", rec.Code)
	}

	// Store sources
	rec = doJSONReq(t, h, http.MethodGet, "/api/v1/store/sources", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "broken-src") {
		t.Fatalf("GET /api/v1/store/sources failed: %d %s", rec.Code, rec.Body.String())
	}

	// Store register & remove (owner-confirmed)
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/store/register", srv.Token(), map[string]any{
		"confirm_owner": true,
		"path":          srcApp,
		"name":          "demo-guard",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/store/register failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/store/remove", srv.Token(), map[string]any{
		"confirm_owner": true,
		"name":          "demo-guard",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/store/remove failed: %d %s", rec.Code, rec.Body.String())
	}

	// Updates GET
	rec = doJSONReq(t, h, http.MethodGet, "/api/v1/updates", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"latest_version":"3.1.0"`) {
		t.Fatalf("GET /api/v1/updates failed: %d %s", rec.Code, rec.Body.String())
	}

	// Updates POST apps & presets
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/updates/apps", srv.Token(), map[string]any{"confirm_owner": true}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/updates/apps failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/updates/presets", srv.Token(), map[string]any{"confirm_owner": true}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/updates/presets failed: %d %s", rec.Code, rec.Body.String())
	}

	// CLI ui --help
	var outBuf, errBuf bytes.Buffer
	code := runtime.RunCLI(&runtime.CLIContext{
		Stdout:   &outBuf,
		Stderr:   &errBuf,
		Env:      env,
		UIServer: RunUI,
	}, []string{"ui", "--help"})
	if code != 0 {
		t.Fatalf("ui --help returned %d, stderr=%s", code, errBuf.String())
	}
}

func TestGlobalGetReturnsAllInstalledGlobalGuardsWithStatus(t *testing.T) {
	base := t.TempDir()
	ensureWritableCleanup(t, base)
	home := filepath.Join(base, "home")
	state := filepath.Join(base, "state")
	for _, d := range []string{home, state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	registerGuard := func(name string, scopes []string) {
		t.Helper()
		srcDir := filepath.Join(base, "src-"+name)
		if err := os.MkdirAll(srcDir, 0o700); err != nil {
			t.Fatal(err)
		}
		manifest := map[string]any{
			"schema":      1,
			"api_version": 1,
			"name":        name,
			"version":     "1.0.0",
			"provides":    []string{"guard"},
			"scopes":      scopes,
			"guard": map[string]any{
				"ask_rules": []map[string]any{
					{"regex": "danger-" + name, "action": "ask", "reason": "confirm " + name, "exec_only": true},
				},
			},
		}
		mb, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "app.json"), mb, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runtime.RegisterLocalApp(home, srcDir, runtime.RegisterLocalAppOptions{
			Name:         name,
			ConfirmOwner: true,
		}); err != nil {
			t.Fatalf("RegisterLocalApp(%s) failed: %v", name, err)
		}
	}

	registerGuard("zeta-guard", []string{"project", "global"})
	registerGuard("alpha-guard", []string{"global"})
	registerGuard("mid-guard", []string{"project", "global"})
	registerGuard("project-only-guard", []string{"project"})

	globalCfg := map[string]any{
		"version": 3,
		"apps": map[string]any{
			"zeta-guard": map[string]any{"enabled": true},
			"mid-guard":  map[string]any{"enabled": false},
		},
	}
	if _, _, err := runtime.SaveHomeConfig(home, globalCfg); err != nil {
		t.Fatalf("SaveHomeConfig failed: %v", err)
	}

	env := runtime.RuntimeEnv{
		HomeDir:    home,
		StateDir:   state,
		AppsDir:    filepath.Join(home, "apps"),
		PresetsDir: filepath.Join(home, "presets"),
	}
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/global", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global failed: %d %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Guards []map[string]any `json:"guards"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal /api/v1/global: %v", err)
	}

	want := []struct {
		app     string
		enabled bool
	}{
		{app: "alpha-guard", enabled: false},
		{app: "mid-guard", enabled: false},
		{app: "zeta-guard", enabled: true},
	}
	if len(resp.Guards) != len(want) {
		t.Fatalf("guards count = %d, want %d; got=%+v", len(resp.Guards), len(want), resp.Guards)
	}
	for i, w := range want {
		g := resp.Guards[i]
		gotApp, _ := g["app"].(string)
		if gotApp != w.app {
			t.Errorf("guards[%d].app = %q, want %q (sorted by app name)", i, gotApp, w.app)
		}
		enabledRaw, hasEnabled := g["enabled"]
		if !hasEnabled {
			t.Errorf("guards[%d] (%s) missing explicit boolean \"enabled\" field", i, gotApp)
			continue
		}
		gotEnabled, isBool := enabledRaw.(bool)
		if !isBool {
			t.Errorf("guards[%d] (%s) \"enabled\" is %T, want bool", i, gotApp, enabledRaw)
			continue
		}
		if gotEnabled != w.enabled {
			t.Errorf("guards[%d] (%s) enabled = %v, want %v", i, gotApp, gotEnabled, w.enabled)
		}
	}
	for _, g := range resp.Guards {
		if g["app"] == "project-only-guard" {
			t.Errorf("project-only-guard must be excluded from global guards")
		}
	}
}
