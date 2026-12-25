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
	goruntime "runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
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
  "version": 4,
  "kind": "repo",
  "repo": "acme/demo",
  "default_branch": "main",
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
		"version": 4,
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
		"config": map[string]any{"version": 4},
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
		"config": map[string]any{"version": 4, "kind": "repo", "repo": "acme/demo", "apps": map[string]any{"demo-guard": map[string]any{"enabled": true}}},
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
			"version":        4,
			"kind":           "repo",
			"repo":           "acme/demo",
			"default_branch": "main",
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
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET diff-check should be removed (404), got: %d %s", rec.Code, rec.Body.String())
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
		"config":        map[string]any{"version": 4, "apps": map[string]any{"demo-guard": map[string]any{"enabled": true}}},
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
		"version": 4,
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

func registerGlobalGuardApp(t *testing.T, base, home, name string, manifest map[string]any) {
	t.Helper()
	srcDir := filepath.Join(base, "src-"+name)
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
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

func TestGlobalAppToggleEndpoint(t *testing.T) {
	base := t.TempDir()
	ensureWritableCleanup(t, base)
	home := filepath.Join(base, "home")
	state := filepath.Join(base, "state")
	for _, d := range []string{home, state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	registerGlobalGuardApp(t, base, home, "engine-self-protection", map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "engine-self-protection",
		"version":     "0.1.0",
		"kind":        "guard",
		"provides":    []string{"guard"},
		"scopes":      []string{"global"},
		"default":     true,
		"required":    true,
		"guard": map[string]any{
			"barriers": []string{"engine_perimeter"},
		},
	})
	registerGlobalGuardApp(t, base, home, "custom-guard", map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "custom-guard",
		"version":     "1.0.0",
		"kind":        "guard",
		"provides":    []string{"guard"},
		"scopes":      []string{"global", "project"},
		"guard": map[string]any{
			"ask_rules": []map[string]any{
				{"regex": "danger-custom", "action": "ask", "reason": "confirm custom", "exec_only": true},
			},
		},
	})

	initCfg := map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"engine-self-protection": map[string]any{"enabled": true},
		},
	}
	if _, _, err := runtime.SaveHomeConfig(home, initCfg); err != nil {
		t.Fatalf("SaveHomeConfig failed: %v", err)
	}

	env := runtime.RuntimeEnv{
		HomeDir:    home,
		StateDir:   state,
		AppsDir:    filepath.Join(home, "apps"),
		PresetsDir: filepath.Join(home, "presets"),
	}
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()
	validHeaders := map[string]string{
		"Origin":         "http://127.0.0.1:8080",
		"Sec-Fetch-Site": "same-origin",
	}
	endpoint := "/api/v1/global/apps/engine-self-protection/toggle"

	// Reject missing token, wrong token, non-loopback Origin, cross-site Sec-Fetch-Site, and missing/false confirm_owner.
	for _, tc := range []struct {
		name    string
		token   string
		headers map[string]string
		body    map[string]any
		want    int
	}{
		{"missing token", "", validHeaders, map[string]any{"enabled": false, "confirm_owner": true}, http.StatusForbidden},
		{"wrong token", "wrong-token", validHeaders, map[string]any{"enabled": false, "confirm_owner": true}, http.StatusForbidden},
		{"bad origin", srv.Token(), map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"}, map[string]any{"enabled": false, "confirm_owner": true}, http.StatusForbidden},
		{"cross-site fetch", srv.Token(), map[string]string{"Origin": "http://127.0.0.1:8080", "Sec-Fetch-Site": "cross-site"}, map[string]any{"enabled": false, "confirm_owner": true}, http.StatusForbidden},
		{"missing confirm_owner", srv.Token(), validHeaders, map[string]any{"enabled": false}, http.StatusForbidden},
		{"false confirm_owner", srv.Token(), validHeaders, map[string]any{"enabled": false, "confirm_owner": false}, http.StatusForbidden},
		{"missing enabled", srv.Token(), validHeaders, map[string]any{"confirm_owner": true}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSONReq(t, h, http.MethodPost, endpoint, tc.token, tc.body, tc.headers)
			if rec.Code != tc.want {
				t.Errorf("%s: status = %d, want %d; body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	// Toggle engine-self-protection OFF.
	rec := doJSONReq(t, h, http.MethodPost, endpoint, srv.Token(), map[string]any{
		"enabled":       false,
		"confirm_owner": true,
	}, validHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle engine-self-protection off failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK      bool           `json:"ok"`
		App     string         `json:"app"`
		Enabled bool           `json:"enabled"`
		Config  map[string]any `json:"config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal toggle response: %v", err)
	}
	if !resp.OK || resp.App != "engine-self-protection" || resp.Enabled || resp.Config == nil {
		t.Fatalf("unexpected toggle off response: %+v", resp)
	}
	diskCfg, err := core.ReadConfigJSON(filepath.Join(home, "config.json"), "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON home config: %v", err)
	}
	appsMap, _ := diskCfg["apps"].(map[string]any)
	espEntry, _ := appsMap["engine-self-protection"].(map[string]any)
	if got, ok := espEntry["enabled"].(bool); !ok || got {
		t.Fatalf("home config apps.engine-self-protection.enabled = %v (ok=%v), want false", got, ok)
	}

	// Toggle engine-self-protection back ON.
	rec = doJSONReq(t, h, http.MethodPost, endpoint, srv.Token(), map[string]any{
		"enabled":       true,
		"confirm_owner": true,
	}, validHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle engine-self-protection on failed: %d %s", rec.Code, rec.Body.String())
	}
	diskCfg, err = core.ReadConfigJSON(filepath.Join(home, "config.json"), "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON home config after re-enable: %v", err)
	}
	appsMap, _ = diskCfg["apps"].(map[string]any)
	espEntry, _ = appsMap["engine-self-protection"].(map[string]any)
	if got, ok := espEntry["enabled"].(bool); !ok || !got {
		t.Fatalf("home config apps.engine-self-protection.enabled = %v (ok=%v), want true", got, ok)
	}

	// Toggle an app that is absent from home config.json to verify entry creation.
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/global/apps/custom-guard/toggle", srv.Token(), map[string]any{
		"enabled":       true,
		"confirm_owner": true,
	}, validHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle custom-guard on failed: %d %s", rec.Code, rec.Body.String())
	}
	diskCfg, err = core.ReadConfigJSON(filepath.Join(home, "config.json"), "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON home config for custom-guard: %v", err)
	}
	appsMap, _ = diskCfg["apps"].(map[string]any)
	cgEntry, _ := appsMap["custom-guard"].(map[string]any)
	if got, ok := cgEntry["enabled"].(bool); !ok || !got {
		t.Fatalf("home config apps.custom-guard.enabled = %v (ok=%v), want true", got, ok)
	}
}

func TestProjectAppToggleEndpoint(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)
	// Ensure project has a dedicated forge app so disabling demo-guard keeps repo config valid.
	fBase := t.TempDir()
	registerGlobalGuardApp(t, fBase, env.HomeDir, "demo-forge", map[string]any{
		"schema": 1, "api_version": 1, "name": "demo-forge", "version": "1.0.0",
		"provides": []string{"forge"}, "command": []string{"true"}, "scopes": []string{"project"},
	})
	guardSrc := filepath.Join(fBase, "src-demo-guard-only")
	if err := os.MkdirAll(guardSrc, 0o700); err != nil {
		t.Fatal(err)
	}
	gm, _ := json.MarshalIndent(map[string]any{
		"schema": 1, "api_version": 1, "name": "demo-guard", "version": "1.0.0",
		"provides": []string{"guard"}, "command": []string{"true"}, "scopes": []string{"project", "global"},
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(guardSrc, "app.json"), gm, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterLocalApp(env.HomeDir, guardSrc, runtime.RegisterLocalAppOptions{
		Name: "demo-guard", ConfirmOwner: true, Force: true,
	}); err != nil {
		t.Fatalf("re-register demo-guard failed: %v", err)
	}
	projCfgWithForge := `{"version":4,"kind":"repo","repo":"acme/demo","default_branch":"main","apps":{"demo-forge":{"enabled":true},"demo-guard":{"enabled":true}}}`
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), []byte(projCfgWithForge), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()
	validHeaders := map[string]string{
		"Origin":         "http://127.0.0.1:8080",
		"Sec-Fetch-Site": "same-origin",
	}
	endpoint := "/api/v1/projects/" + slug + "/apps/demo-guard/toggle"

	for _, tc := range []struct {
		name    string
		token   string
		headers map[string]string
		body    map[string]any
		want    int
	}{
		{"missing token", "", validHeaders, map[string]any{"enabled": false, "confirm_owner": true}, http.StatusForbidden},
		{"wrong token", "wrong-token", validHeaders, map[string]any{"enabled": false, "confirm_owner": true}, http.StatusForbidden},
		{"bad origin", srv.Token(), map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"}, map[string]any{"enabled": false, "confirm_owner": true}, http.StatusForbidden},
		{"cross-site fetch", srv.Token(), map[string]string{"Origin": "http://127.0.0.1:8080", "Sec-Fetch-Site": "cross-site"}, map[string]any{"enabled": false, "confirm_owner": true}, http.StatusForbidden},
		{"missing confirm_owner", srv.Token(), validHeaders, map[string]any{"enabled": false}, http.StatusForbidden},
		{"false confirm_owner", srv.Token(), validHeaders, map[string]any{"enabled": false, "confirm_owner": false}, http.StatusForbidden},
		{"missing enabled", srv.Token(), validHeaders, map[string]any{"confirm_owner": true}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSONReq(t, h, http.MethodPost, endpoint, tc.token, tc.body, tc.headers)
			if rec.Code != tc.want {
				t.Errorf("%s: status = %d, want %d; body=%s", tc.name, rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	// Toggle project app OFF.
	rec := doJSONReq(t, h, http.MethodPost, endpoint, srv.Token(), map[string]any{
		"enabled":       false,
		"confirm_owner": true,
	}, validHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle project demo-guard off failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK       bool           `json:"ok"`
		App      string         `json:"app"`
		Enabled  bool           `json:"enabled"`
		Resolved map[string]any `json:"resolved"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal project toggle response: %v", err)
	}
	if !resp.OK || resp.App != "demo-guard" || resp.Enabled || resp.Resolved == nil {
		t.Fatalf("unexpected project toggle off response: %+v", resp)
	}
	diskCfg, err := core.ReadConfigJSON(filepath.Join(proj, ".delivery-gate", "config.json"), "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON project config: %v", err)
	}
	appsMap, _ := diskCfg["apps"].(map[string]any)
	dgEntry, _ := appsMap["demo-guard"].(map[string]any)
	if got, ok := dgEntry["enabled"].(bool); !ok || got {
		t.Fatalf("project config apps.demo-guard.enabled = %v (ok=%v), want false", got, ok)
	}

	// Toggle project app back ON.
	rec = doJSONReq(t, h, http.MethodPost, endpoint, srv.Token(), map[string]any{
		"enabled":       true,
		"confirm_owner": true,
	}, validHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle project demo-guard on failed: %d %s", rec.Code, rec.Body.String())
	}
	diskCfg, err = core.ReadConfigJSON(filepath.Join(proj, ".delivery-gate", "config.json"), "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON project config after re-enable: %v", err)
	}
	appsMap, _ = diskCfg["apps"].(map[string]any)
	dgEntry, _ = appsMap["demo-guard"].(map[string]any)
	if got, ok := dgEntry["enabled"].(bool); !ok || !got {
		t.Fatalf("project config apps.demo-guard.enabled = %v (ok=%v), want true", got, ok)
	}

	// Unknown project returns 404.
	rec = doJSONReq(t, h, http.MethodPost, "/api/v1/projects/nonexistent-slug/apps/demo-guard/toggle", srv.Token(), map[string]any{
		"enabled":       false,
		"confirm_owner": true,
	}, validHeaders)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown project toggle status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}
}

func TestGlobalGetEnrichesGuardsWithSystemMetadata(t *testing.T) {
	base := t.TempDir()
	ensureWritableCleanup(t, base)
	home := filepath.Join(base, "home")
	state := filepath.Join(base, "state")
	for _, d := range []string{home, state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	registerGlobalGuardApp(t, base, home, "engine-self-protection", map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "engine-self-protection",
		"version":     "0.1.0",
		"kind":        "guard",
		"provides":    []string{"guard"},
		"scopes":      []string{"global"},
		"default":     true,
		"required":    true,
		"guard": map[string]any{
			"barriers": []string{"engine_perimeter"},
		},
	})
	registerGlobalGuardApp(t, base, home, "custom-guard", map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "custom-guard",
		"version":     "1.0.0",
		"kind":        "guard",
		"provides":    []string{"guard"},
		"scopes":      []string{"global"},
		"guard": map[string]any{
			"ask_rules": []map[string]any{
				{"regex": "danger-custom", "action": "ask", "reason": "confirm custom", "exec_only": true},
			},
		},
	})

	globalCfg := map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"engine-self-protection": map[string]any{"enabled": true},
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

	byApp := map[string]map[string]any{}
	for _, g := range resp.Guards {
		if appName, ok := g["app"].(string); ok {
			byApp[appName] = g
		}
	}

	checks := []struct {
		app      string
		required bool
		def      bool
		isSystem bool
	}{
		{app: "engine-self-protection", required: true, def: true, isSystem: true},
		{app: "custom-guard", required: false, def: false, isSystem: false},
	}
	for _, tc := range checks {
		g, ok := byApp[tc.app]
		if !ok {
			t.Fatalf("guards[] missing %q; got=%+v", tc.app, resp.Guards)
		}
		for _, field := range []struct {
			key  string
			want bool
		}{
			{"required", tc.required},
			{"default", tc.def},
			{"is_system", tc.isSystem},
		} {
			raw, exists := g[field.key]
			if !exists {
				t.Errorf("guards[%s] missing boolean field %q", tc.app, field.key)
				continue
			}
			got, isBool := raw.(bool)
			if !isBool {
				t.Errorf("guards[%s].%s is %T, want bool", tc.app, field.key, raw)
				continue
			}
			if got != field.want {
				t.Errorf("guards[%s].%s = %v, want %v", tc.app, field.key, got, field.want)
			}
		}
	}
}

func TestGetUpdatesIncludesDoctorShadowedBySystemPath(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	srcDir := filepath.Join(t.TempDir(), "shadow-harness-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	entry := "run.sh"
	script := "#!/bin/sh\nexec \"" + exe + "\" -test.run=^TestShadowedHarnessHelperProcess$ \"$@\"\n"
	if goruntime.GOOS == "windows" {
		entry = "run.cmd"
		script = "@echo off\r\n\"" + exe + "\" -test.run=^TestShadowedHarnessHelperProcess$ %*\r\n"
	}
	if err := os.WriteFile(filepath.Join(srcDir, entry), []byte(script), 0o755); err != nil {
		t.Fatalf("write entrypoint: %v", err)
	}
	mf, err := json.MarshalIndent(map[string]any{
		"schema":        1,
		"api_version":   1,
		"name":          "shadow-harness",
		"version":       "1.0.0",
		"kind":          "artifact",
		"entrypoint":    entry,
		"provides":      []string{"harness"},
		"scopes":        []string{"global"},
		"capabilities":  []string{"global_rules_sync"},
		"env_allowlist": []string{"DG_SHADOW_HARNESS_HELPER"},
	}, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "app.json"), mf, 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	t.Setenv("DG_SHADOW_HARNESS_HELPER", "1")
	if _, err := runtime.RegisterLocalApp(env.HomeDir, srcDir, runtime.RegisterLocalAppOptions{
		Name:         "shadow-harness",
		ConfirmOwner: true,
	}); err != nil {
		t.Fatalf("RegisterLocalApp: %v", err)
	}
	if _, _, err := runtime.SaveHomeConfig(env.HomeDir, map[string]any{
		"version": 4,
		"apps": map[string]any{
			"demo-guard":     map[string]any{"enabled": true},
			"shadow-harness": map[string]any{"enabled": true},
		},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/updates", srv.Token(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/updates status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeJSONMap(t, rec.Body.Bytes())
	doctor, _ := resp["doctor"].(map[string]any)
	if doctor == nil {
		t.Fatalf("expected doctor object in GET /api/v1/updates response, got %+v", resp)
	}
	checks, _ := doctor["Checks"].([]any)
	if len(checks) == 0 {
		checks, _ = doctor["checks"].([]any)
	}
	found := false
	for _, raw := range checks {
		cm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id := strF(cm, "ID")
		if id == "" {
			id = strF(cm, "id")
		}
		msg := strF(cm, "Message")
		if msg == "" {
			msg = strF(cm, "message")
		}
		okVal, hasOK := cm["OK"].(bool)
		if !hasOK {
			okVal, _ = cm["ok"].(bool)
		}
		if id == "harness_status:shadow-harness" && !okVal && strings.Contains(msg, "SHADOWED_BY_SYSTEM_PATH") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected harness_status:shadow-harness SHADOWED_BY_SYSTEM_PATH check in doctor.Checks, got %+v", checks)
	}
}

func TestShadowedHarnessHelperProcess(t *testing.T) {
	if os.Getenv("DG_SHADOW_HARNESS_HELPER") != "1" {
		return
	}
	dec := json.NewDecoder(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for {
		var req map[string]any
		if err := dec.Decode(&req); err != nil {
			os.Exit(0)
		}
		id := req["id"]
		switch req["method"] {
		case "initialize":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"provides": []string{"harness"}, "capabilities": []string{"global_rules_sync"}}})
		case "shutdown":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{}})
		case "harness.status":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"installed": true, "status": "SHADOWED_BY_SYSTEM_PATH"}})
		default:
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": "INVALID", "message": "unknown method"}})
		}
	}
}
