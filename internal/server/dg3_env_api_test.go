package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func registerDG3LocalApp(t *testing.T, home, base, name string, manifest map[string]any, agentsMD string) {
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
	if agentsMD != "" {
		if err := os.WriteFile(filepath.Join(srcDir, "AGENTS.md"), []byte(agentsMD), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runtime.RegisterLocalApp(home, srcDir, runtime.RegisterLocalAppOptions{
		Name:         name,
		ConfirmOwner: true,
	}); err != nil {
		t.Fatalf("RegisterLocalApp(%s) failed: %v", name, err)
	}
}

type dg3Fixture struct {
	env           runtime.RuntimeEnv
	proj          string
	slug          string
	srv           *Server
	syncCalls     *atomic.Int32
	syncReturnErr *atomic.Bool
}

func setupDG3Fixture(t *testing.T) dg3Fixture {
	t.Helper()
	base := t.TempDir()
	ensureWritableCleanup(t, base)
	home := filepath.Join(base, "home")
	state := filepath.Join(base, "state")
	proj := filepath.Join(base, "repo")
	for _, d := range []string{home, state, filepath.Join(proj, ".delivery-gate")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	registerDG3LocalApp(t, home, base, "env-guard", map[string]any{
		"schema":        1,
		"api_version":   1,
		"name":          "env-guard",
		"version":       "1.0.0",
		"provides":      []string{"guard"},
		"command":       []string{"true"},
		"scopes":        []string{"global", "project"},
		"env_allowlist": []string{"DG3_REQ_A", "DG3_REQ_B"},
		"env_prefixes":  []string{"DG3_OPT_PFX_"},
		"guard": map[string]any{
			"ask_rules": []map[string]any{
				{"regex": "rm -rf", "action": "ask", "reason": "confirm delete", "exec_only": true},
			},
		},
	}, "# Env Guard Rules\n")

	registerDG3LocalApp(t, home, base, "disabled-env-app", map[string]any{
		"schema":        1,
		"api_version":   1,
		"name":          "disabled-env-app",
		"version":       "1.0.0",
		"provides":      []string{"reviewer"},
		"command":       []string{"true"},
		"scopes":        []string{"global", "project"},
		"env_allowlist": []string{"DG3_DISABLED_KEY"},
		"env_prefixes":  []string{"DG3_DISABLED_PFX_"},
	}, "# Disabled App Rules\n")

	registerDG3LocalApp(t, home, base, "demo-harness", map[string]any{
		"schema":       1,
		"api_version":  1,
		"name":         "demo-harness",
		"version":      "1.0.0",
		"provides":     []string{"harness"},
		"command":      []string{"true"},
		"scopes":       []string{"global", "project"},
		"capabilities": []string{"global_rules_sync"},
	}, "")

	registerDG3LocalApp(t, home, base, "demo-forge", map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "demo-forge",
		"version":     "1.0.0",
		"provides":    []string{"forge"},
		"command":     []string{"true"},
		"scopes":      []string{"project"},
	}, "")

	globalCfg := map[string]any{
		"version":   4,
		"harnesses": []any{"demo-harness"},
		"apps": map[string]any{
			"env-guard":        map[string]any{"enabled": true},
			"disabled-env-app": map[string]any{"enabled": false},
		},
	}
	if _, _, err := runtime.SaveHomeConfig(home, globalCfg); err != nil {
		t.Fatalf("SaveHomeConfig failed: %v", err)
	}

	projCfg := `{
  "version": 4,
  "kind": "repo",
  "repo": "acme/dg3",
  "default_branch": "main",
  "apps": {
    "demo-forge": { "enabled": true },
    "env-guard": { "enabled": true },
    "disabled-env-app": { "enabled": false }
  }
}`
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), []byte(projCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RecordKnownProject(state, proj, "acme/dg3"); err != nil {
		t.Fatalf("RecordKnownProject failed: %v", err)
	}

	env := runtime.RuntimeEnv{
		HomeDir:    home,
		StateDir:   state,
		AppsDir:    filepath.Join(home, "apps"),
		PresetsDir: filepath.Join(home, "presets"),
	}
	var syncCalls atomic.Int32
	var syncReturnErr atomic.Bool
	srv, err := New(Options{
		Env:      env,
		Net:      runtime.MarketplaceNet{Offline: true},
		Version:  "3.0.0-test",
		StaticFS: fstest.MapFS{"index.html": {Data: []byte("<!doctype html><html></html>")}},
		Token:    "dg3-test-token-9876",
		HarnessSync: func(_ context.Context, _ string, _ runtime.HarnessSyncRequest) (map[string]any, error) {
			syncCalls.Add(1)
			if syncReturnErr.Load() {
				return nil, errors.New("simulated harness sync failure")
			}
			return map[string]any{"written": []string{}, "pruned": []string{}}, nil
		},
	})
	if err != nil {
		t.Fatalf("New server failed: %v", err)
	}

	return dg3Fixture{
		env:           env,
		proj:          proj,
		slug:          runtime.ProjectSlug(proj, "acme/dg3"),
		srv:           srv,
		syncCalls:     &syncCalls,
		syncReturnErr: &syncReturnErr,
	}
}

type dg3AppKeyStatus struct {
	App     string `json:"app"`
	Key     string `json:"key"`
	Present bool   `json:"present"`
	Source  string `json:"source"`
}

type dg3EnvResp struct {
	OK      bool              `json:"ok"`
	Scope   string            `json:"scope"`
	Exists  bool              `json:"exists"`
	Keys    []string          `json:"keys"`
	AppKeys []dg3AppKeyStatus `json:"app_keys"`
}

func findAppKey(items []dg3AppKeyStatus, app, key string) (dg3AppKeyStatus, bool) {
	for _, it := range items {
		if it.App == app && it.Key == key {
			return it, true
		}
	}
	return dg3AppKeyStatus{}, false
}

func TestDG3GlobalEnvGetAndPutLifecycle(t *testing.T) {
	fx := setupDG3Fixture(t)
	h := fx.srv.Handler()
	t.Setenv("DG3_REQ_B", "OS_SECRET_VALUE_BBB")

	// 1. GET before global .env exists.
	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/global/env", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global/env expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "OS_SECRET_VALUE_BBB") {
		t.Fatalf("GET /api/v1/global/env leaked OS secret: %s", rec.Body.String())
	}
	var getResp dg3EnvResp
	if err := json.Unmarshal(rec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("unmarshal GET /api/v1/global/env: %v", err)
	}
	if !getResp.OK || getResp.Scope != "global" || getResp.Exists {
		t.Fatalf("unexpected initial global env resp: %+v", getResp)
	}
	if len(getResp.Keys) != 0 {
		t.Fatalf("expected empty keys initially, got %v", getResp.Keys)
	}
	ka, ok := findAppKey(getResp.AppKeys, "env-guard", "DG3_REQ_A")
	if !ok || ka.Present || ka.Source != "missing" {
		t.Fatalf("expected DG3_REQ_A missing, got %+v (found=%v)", ka, ok)
	}
	kb, ok := findAppKey(getResp.AppKeys, "env-guard", "DG3_REQ_B")
	if !ok || !kb.Present || kb.Source != "os" {
		t.Fatalf("expected DG3_REQ_B from os, got %+v (found=%v)", kb, ok)
	}

	// Seed a comment and existing key to verify preservation.
	envPath := filepath.Join(fx.env.HomeDir, ".env")
	if err := os.WriteFile(envPath, []byte("# Global secrets\nKEEP_GLOBAL=keep_secret_999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. PUT sets DG3_REQ_A and preserves comments and KEEP_GLOBAL.
	putRec := doJSONReq(t, h, http.MethodPut, "/api/v1/global/env", fx.srv.Token(), map[string]any{
		"confirm_owner": true,
		"set": map[string]any{
			"DG3_REQ_A": "GLOBAL_SECRET_AAA",
		},
	}, nil)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/global/env expected 200, got %d body=%s", putRec.Code, putRec.Body.String())
	}
	for _, secret := range []string{"GLOBAL_SECRET_AAA", "OS_SECRET_VALUE_BBB", "keep_secret_999"} {
		if strings.Contains(putRec.Body.String(), secret) {
			t.Fatalf("PUT /api/v1/global/env leaked secret %q: %s", secret, putRec.Body.String())
		}
	}
	var putResp dg3EnvResp
	if err := json.Unmarshal(putRec.Body.Bytes(), &putResp); err != nil {
		t.Fatalf("unmarshal PUT /api/v1/global/env: %v", err)
	}
	if !putResp.OK || putResp.Scope != "global" || !putResp.Exists {
		t.Fatalf("unexpected PUT global env resp: %+v", putResp)
	}
	if !slices.Equal(putResp.Keys, []string{"DG3_REQ_A", "KEEP_GLOBAL"}) {
		t.Fatalf("keys mismatch: got %v", putResp.Keys)
	}
	ka, ok = findAppKey(putResp.AppKeys, "env-guard", "DG3_REQ_A")
	if !ok || !ka.Present || ka.Source != "global" {
		t.Fatalf("expected DG3_REQ_A present from global, got %+v (found=%v)", ka, ok)
	}
	info, err := os.Stat(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected global .env mode 0600, got %o", info.Mode().Perm())
	}
	disk, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(disk), "# Global secrets") || !strings.Contains(string(disk), "KEEP_GLOBAL=keep_secret_999") {
		t.Fatalf("expected comment and untouched key preserved, got:\n%s", string(disk))
	}

	// 3. PUT unset removes DG3_REQ_A.
	unsetRec := doJSONReq(t, h, http.MethodPut, "/api/v1/global/env", fx.srv.Token(), map[string]any{
		"confirm_owner": true,
		"unset":         []string{"DG3_REQ_A"},
	}, nil)
	if unsetRec.Code != http.StatusOK {
		t.Fatalf("PUT unset /api/v1/global/env expected 200, got %d body=%s", unsetRec.Code, unsetRec.Body.String())
	}
	var unsetResp dg3EnvResp
	if err := json.Unmarshal(unsetRec.Body.Bytes(), &unsetResp); err != nil {
		t.Fatalf("unmarshal unset resp: %v", err)
	}
	if !slices.Equal(unsetResp.Keys, []string{"KEEP_GLOBAL"}) {
		t.Fatalf("expected only KEEP_GLOBAL after unset, got %v", unsetResp.Keys)
	}
	ka, ok = findAppKey(unsetResp.AppKeys, "env-guard", "DG3_REQ_A")
	if !ok || ka.Present || ka.Source != "missing" {
		t.Fatalf("expected DG3_REQ_A missing after unset, got %+v (found=%v)", ka, ok)
	}
}

func TestDG3ProjectEnvGetAndPutLifecycleAndGitignore(t *testing.T) {
	fx := setupDG3Fixture(t)
	h := fx.srv.Handler()
	t.Setenv("DG3_REQ_B", "OS_PROJ_SECRET_BBB")

	// 1. PUT creates project .env and ensures .delivery-gate/.gitignore includes .env.
	putRec := doJSONReq(t, h, http.MethodPut, "/api/v1/projects/"+fx.slug+"/env", fx.srv.Token(), map[string]any{
		"confirm_owner": true,
		"set": map[string]any{
			"DG3_REQ_A": "PROJ_SECRET_AAA",
		},
	}, nil)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT project env expected 200, got %d body=%s", putRec.Code, putRec.Body.String())
	}
	for _, secret := range []string{"PROJ_SECRET_AAA", "OS_PROJ_SECRET_BBB"} {
		if strings.Contains(putRec.Body.String(), secret) {
			t.Fatalf("PUT project env leaked secret %q: %s", secret, putRec.Body.String())
		}
	}
	var putResp dg3EnvResp
	if err := json.Unmarshal(putRec.Body.Bytes(), &putResp); err != nil {
		t.Fatalf("unmarshal PUT project env: %v", err)
	}
	if !putResp.OK || putResp.Scope != "project" || !putResp.Exists {
		t.Fatalf("unexpected PUT project env resp: %+v", putResp)
	}
	if !slices.Equal(putResp.Keys, []string{"DG3_REQ_A"}) {
		t.Fatalf("keys mismatch: got %v", putResp.Keys)
	}
	ka, ok := findAppKey(putResp.AppKeys, "env-guard", "DG3_REQ_A")
	if !ok || !ka.Present || ka.Source != "project" {
		t.Fatalf("expected DG3_REQ_A source=project, got %+v (found=%v)", ka, ok)
	}
	kb, ok := findAppKey(putResp.AppKeys, "env-guard", "DG3_REQ_B")
	if !ok || !kb.Present || kb.Source != "os" {
		t.Fatalf("expected DG3_REQ_B source=os, got %+v (found=%v)", kb, ok)
	}

	gitignorePath := filepath.Join(fx.proj, ".delivery-gate", ".gitignore")
	giBytes, err := os.ReadFile(gitignorePath)
	if err != nil {
		t.Fatalf("expected .delivery-gate/.gitignore to exist after project env write: %v", err)
	}
	foundEnvIgnore := false
	for _, line := range strings.Split(strings.ReplaceAll(string(giBytes), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == ".env" {
			foundEnvIgnore = true
			break
		}
	}
	if !foundEnvIgnore {
		t.Fatalf("expected .delivery-gate/.gitignore to contain .env, got:\n%s", string(giBytes))
	}

	// 2. GET /api/v1/projects/{slug}/env returns presence-only payload.
	getRec := doJSONReq(t, h, http.MethodGet, "/api/v1/projects/"+fx.slug+"/env", "", nil, nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET project env expected 200, got %d body=%s", getRec.Code, getRec.Body.String())
	}
	for _, secret := range []string{"PROJ_SECRET_AAA", "OS_PROJ_SECRET_BBB"} {
		if strings.Contains(getRec.Body.String(), secret) {
			t.Fatalf("GET project env leaked secret %q: %s", secret, getRec.Body.String())
		}
	}
	var getResp dg3EnvResp
	if err := json.Unmarshal(getRec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("unmarshal GET project env: %v", err)
	}
	if !getResp.OK || getResp.Scope != "project" || !getResp.Exists || !slices.Equal(getResp.Keys, []string{"DG3_REQ_A"}) {
		t.Fatalf("unexpected GET project env resp: %+v", getResp)
	}
}

func TestDG3EnvPutSecurityValidationAndCSRF(t *testing.T) {
	fx := setupDG3Fixture(t)
	h := fx.srv.Handler()

	endpoints := []string{
		"/api/v1/global/env",
		"/api/v1/projects/" + fx.slug + "/env",
	}

	for _, ep := range endpoints {
		t.Run(ep, func(t *testing.T) {
			// Missing CSRF token -> 403 FORBIDDEN
			rec := doJSONReq(t, h, http.MethodPut, ep, "", map[string]any{"confirm_owner": true, "set": map[string]any{"OK_KEY": "v"}}, nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("missing token: expected 403, got %d body=%s", rec.Code, rec.Body.String())
			}
			// Cross-site Sec-Fetch-Site -> 403 FORBIDDEN
			rec = doJSONReq(t, h, http.MethodPut, ep, fx.srv.Token(), map[string]any{"confirm_owner": true, "set": map[string]any{"OK_KEY": "v"}}, map[string]string{"Sec-Fetch-Site": "cross-site"})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("cross-site: expected 403, got %d body=%s", rec.Code, rec.Body.String())
			}
			// Non-loopback Origin -> 403 FORBIDDEN
			rec = doJSONReq(t, h, http.MethodPut, ep, fx.srv.Token(), map[string]any{"confirm_owner": true, "set": map[string]any{"OK_KEY": "v"}}, map[string]string{"Origin": "https://evil.example"})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("evil origin: expected 403, got %d body=%s", rec.Code, rec.Body.String())
			}
			// Missing confirm_owner -> 403 NEEDS_OWNER
			rec = doJSONReq(t, h, http.MethodPut, ep, fx.srv.Token(), map[string]any{"set": map[string]any{"OK_KEY": "v"}}, nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("missing confirm_owner: expected 403, got %d body=%s", rec.Code, rec.Body.String())
			}
			var errResp struct {
				Code string `json:"code"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &errResp)
			if errResp.Code != "NEEDS_OWNER" {
				t.Fatalf("missing confirm_owner: expected NEEDS_OWNER, got %q body=%s", errResp.Code, rec.Body.String())
			}

			// Protected env keys -> 400 CONFIG_ERROR
			for _, protectedKey := range []string{"PATH", "DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR", "GIT_SSH_COMMAND", "HTTP_PROXY"} {
				rec = doJSONReq(t, h, http.MethodPut, ep, fx.srv.Token(), map[string]any{
					"confirm_owner": true,
					"set":           map[string]any{protectedKey: "evil"},
				}, nil)
				var pResp struct {
					Code string `json:"code"`
				}
				_ = json.Unmarshal(rec.Body.Bytes(), &pResp)
				if rec.Code != http.StatusBadRequest || pResp.Code != "CONFIG_ERROR" {
					t.Fatalf("protected key %s: expected 400 CONFIG_ERROR, got %d code=%q body=%s", protectedKey, rec.Code, pResp.Code, rec.Body.String())
				}
			}

			// Invalid keys and newline / NUL values -> 400 INVALID_ARGS
			badBodies := []map[string]any{
				{"confirm_owner": true, "set": map[string]any{"bad-key": "ok"}},
				{"confirm_owner": true, "set": map[string]any{"123BAD": "ok"}},
				{"confirm_owner": true, "set": map[string]any{"GOOD_KEY": "line1\nline2"}},
				{"confirm_owner": true, "set": map[string]any{"GOOD_KEY": "line1\rline2"}},
				{"confirm_owner": true, "set": map[string]any{"GOOD_KEY": "nul\x00byte"}},
			}
			for _, body := range badBodies {
				rec = doJSONReq(t, h, http.MethodPut, ep, fx.srv.Token(), body, nil)
				var bResp struct {
					Code string `json:"code"`
				}
				_ = json.Unmarshal(rec.Body.Bytes(), &bResp)
				if rec.Code != http.StatusBadRequest || bResp.Code != "INVALID_ARGS" {
					t.Fatalf("bad body %v: expected 400 INVALID_ARGS, got %d code=%q body=%s", body, rec.Code, bResp.Code, rec.Body.String())
				}
			}
		})
	}
}

func TestDG3EnvSymlinkTamperDetected(t *testing.T) {
	fx := setupDG3Fixture(t)
	h := fx.srv.Handler()

	target := filepath.Join(t.TempDir(), "outside.env")
	if err := os.WriteFile(target, []byte("OUTSIDE_SECRET=do_not_read\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	globalEnv := filepath.Join(fx.env.HomeDir, ".env")
	if err := os.Symlink(target, globalEnv); err != nil {
		t.Fatalf("symlink global .env: %v", err)
	}
	projEnv := filepath.Join(fx.proj, ".delivery-gate", ".env")
	if err := os.Symlink(target, projEnv); err != nil {
		t.Fatalf("symlink project .env: %v", err)
	}

	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/global/env", nil},
		{http.MethodPut, "/api/v1/global/env", map[string]any{"confirm_owner": true, "set": map[string]any{"A": "b"}}},
		{http.MethodGet, "/api/v1/projects/" + fx.slug + "/env", nil},
		{http.MethodPut, "/api/v1/projects/" + fx.slug + "/env", map[string]any{"confirm_owner": true, "set": map[string]any{"A": "b"}}},
	} {
		rec := doJSONReq(t, h, tc.method, tc.path, fx.srv.Token(), tc.body, nil)
		var resp struct {
			OK   bool   `json:"ok"`
			Code string `json:"code"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if rec.Code != http.StatusBadRequest || resp.OK || resp.Code != "TAMPER_DETECTED" {
			t.Fatalf("%s %s on symlink: expected 400 TAMPER_DETECTED, got %d resp=%+v body=%s", tc.method, tc.path, rec.Code, resp, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "do_not_read") {
			t.Fatalf("%s %s leaked symlink target secret", tc.method, tc.path)
		}
	}
}

func TestDG3GlobalGetIncludesEnvStatusEnvFileAndAllowlistMetadata(t *testing.T) {
	fx := setupDG3Fixture(t)
	h := fx.srv.Handler()

	globalEnv := filepath.Join(fx.env.HomeDir, ".env")
	if err := os.WriteFile(globalEnv, []byte("DG3_REQ_A=GLOBAL_SECRET_HIDE_ME\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "GLOBAL_SECRET_HIDE_ME") {
		t.Fatalf("GET /api/v1/global leaked global .env secret")
	}

	var resp struct {
		OK        bool              `json:"ok"`
		EnvStatus []dg3AppKeyStatus `json:"env_status"`
		EnvFile   *struct {
			Exists bool     `json:"exists"`
			Keys   []string `json:"keys"`
		} `json:"env_file"`
		Guards []struct {
			App            string   `json:"app"`
			EnvAllowlist   []string `json:"env_allowlist"`
			EnvPrefixes    []string `json:"env_prefixes"`
			MissingEnvKeys []string `json:"missing_env_keys"`
		} `json:"guards"`
		Apps []struct {
			Name           string   `json:"name"`
			EnvAllowlist   []string `json:"env_allowlist"`
			EnvPrefixes    []string `json:"env_prefixes"`
			MissingEnvKeys []string `json:"missing_env_keys"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal GET /api/v1/global: %v", err)
	}
	if resp.EnvFile == nil || !resp.EnvFile.Exists || !slices.Equal(resp.EnvFile.Keys, []string{"DG3_REQ_A"}) {
		t.Fatalf("unexpected global env_file: %+v", resp.EnvFile)
	}
	ka, ok := findAppKey(resp.EnvStatus, "env-guard", "DG3_REQ_A")
	if !ok || !ka.Present || ka.Source != "global" {
		t.Fatalf("expected global env_status DG3_REQ_A present/global, got %+v (found=%v)", ka, ok)
	}
	kb, ok := findAppKey(resp.EnvStatus, "env-guard", "DG3_REQ_B")
	if !ok || kb.Present || kb.Source != "missing" {
		t.Fatalf("expected global env_status DG3_REQ_B missing, got %+v (found=%v)", kb, ok)
	}

	foundGuard := false
	for _, g := range resp.Guards {
		if g.App == "env-guard" {
			foundGuard = true
			if !slices.Equal(g.EnvAllowlist, []string{"DG3_REQ_A", "DG3_REQ_B"}) {
				t.Fatalf("guard env_allowlist mismatch: %v", g.EnvAllowlist)
			}
			if !slices.Equal(g.EnvPrefixes, []string{"DG3_OPT_PFX_"}) {
				t.Fatalf("guard env_prefixes mismatch: %v", g.EnvPrefixes)
			}
			// missing_env_keys must be computed strictly from env_allowlist, NOT env_prefixes.
			if !slices.Equal(g.MissingEnvKeys, []string{"DG3_REQ_B"}) {
				t.Fatalf("guard missing_env_keys mismatch: got %v, want [DG3_REQ_B]", g.MissingEnvKeys)
			}
		}
	}
	if !foundGuard {
		t.Fatalf("env-guard not found in guards[]")
	}

	foundApp := false
	for _, a := range resp.Apps {
		if a.Name == "env-guard" {
			foundApp = true
			if !slices.Equal(a.EnvAllowlist, []string{"DG3_REQ_A", "DG3_REQ_B"}) || !slices.Equal(a.EnvPrefixes, []string{"DG3_OPT_PFX_"}) || !slices.Equal(a.MissingEnvKeys, []string{"DG3_REQ_B"}) {
				t.Fatalf("global apps[] env metadata mismatch for env-guard: %+v", a)
			}
		}
	}
	if !foundApp {
		t.Fatalf("env-guard not found in global apps[]")
	}
}

func TestDG3ProjectInspectorIncludesSourceEnvFileAndAllowlistMetadata(t *testing.T) {
	fx := setupDG3Fixture(t)
	h := fx.srv.Handler()
	t.Setenv("DG3_REQ_B", "OS_INSPECTOR_SECRET")

	projEnv := filepath.Join(fx.proj, ".delivery-gate", ".env")
	if err := os.WriteFile(projEnv, []byte("DG3_REQ_A=PROJ_INSPECTOR_SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/projects/"+fx.slug+"/inspector", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET inspector expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	for _, secret := range []string{"PROJ_INSPECTOR_SECRET", "OS_INSPECTOR_SECRET"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("GET inspector leaked secret %q", secret)
		}
	}

	var resp struct {
		OK        bool              `json:"ok"`
		EnvStatus []dg3AppKeyStatus `json:"env_status"`
		EnvFile   *struct {
			Exists bool     `json:"exists"`
			Keys   []string `json:"keys"`
		} `json:"env_file"`
		Apps []struct {
			Name           string   `json:"name"`
			Enabled        bool     `json:"enabled"`
			EnvAllowlist   []string `json:"env_allowlist"`
			EnvPrefixes    []string `json:"env_prefixes"`
			MissingEnvKeys []string `json:"missing_env_keys"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal inspector: %v", err)
	}
	if resp.EnvFile == nil || !resp.EnvFile.Exists || !slices.Equal(resp.EnvFile.Keys, []string{"DG3_REQ_A"}) {
		t.Fatalf("unexpected inspector env_file: %+v", resp.EnvFile)
	}
	ka, ok := findAppKey(resp.EnvStatus, "env-guard", "DG3_REQ_A")
	if !ok || !ka.Present || ka.Source != "project" {
		t.Fatalf("expected inspector env_status DG3_REQ_A source=project, got %+v (found=%v)", ka, ok)
	}
	kb, ok := findAppKey(resp.EnvStatus, "env-guard", "DG3_REQ_B")
	if !ok || !kb.Present || kb.Source != "os" {
		t.Fatalf("expected inspector env_status DG3_REQ_B source=os, got %+v (found=%v)", kb, ok)
	}

	foundEnabled, foundDisabled := false, false
	for _, a := range resp.Apps {
		switch a.Name {
		case "env-guard":
			foundEnabled = true
			if !slices.Equal(a.EnvAllowlist, []string{"DG3_REQ_A", "DG3_REQ_B"}) || !slices.Equal(a.EnvPrefixes, []string{"DG3_OPT_PFX_"}) || len(a.MissingEnvKeys) != 0 {
				t.Fatalf("unexpected inspector app metadata for env-guard: %+v", a)
			}
		case "disabled-env-app":
			foundDisabled = true
			if !slices.Equal(a.EnvAllowlist, []string{"DG3_DISABLED_KEY"}) || !slices.Equal(a.EnvPrefixes, []string{"DG3_DISABLED_PFX_"}) || !slices.Equal(a.MissingEnvKeys, []string{"DG3_DISABLED_KEY"}) {
				t.Fatalf("unexpected inspector app metadata for disabled-env-app: %+v", a)
			}
		}
	}
	if !foundEnabled || !foundDisabled {
		t.Fatalf("expected both enabled and disabled apps in inspector, got enabled=%v disabled=%v", foundEnabled, foundDisabled)
	}
}

func TestDG3ToggleWarningsAndGlobalSyncGlobalRules(t *testing.T) {
	fx := setupDG3Fixture(t)
	h := fx.srv.Handler()

	// 1. Global toggle ON with missing env_allowlist key returns missing_env_keys + warnings and triggers SyncGlobalRules.
	gRec := doJSONReq(t, h, http.MethodPost, "/api/v1/global/apps/disabled-env-app/toggle", fx.srv.Token(), map[string]any{
		"confirm_owner": true,
		"enabled":       true,
	}, nil)
	if gRec.Code != http.StatusOK {
		t.Fatalf("global toggle expected 200, got %d body=%s", gRec.Code, gRec.Body.String())
	}
	var gResp struct {
		OK             bool     `json:"ok"`
		Enabled        bool     `json:"enabled"`
		MissingEnvKeys []string `json:"missing_env_keys"`
		Warnings       []string `json:"warnings"`
	}
	if err := json.Unmarshal(gRec.Body.Bytes(), &gResp); err != nil {
		t.Fatalf("unmarshal global toggle: %v", err)
	}
	if !gResp.OK || !gResp.Enabled {
		t.Fatalf("expected global toggle ok/enabled, got %+v", gResp)
	}
	if !slices.Equal(gResp.MissingEnvKeys, []string{"DG3_DISABLED_KEY"}) {
		t.Fatalf("global toggle missing_env_keys mismatch: got %v, want [DG3_DISABLED_KEY]", gResp.MissingEnvKeys)
	}
	if len(gResp.Warnings) == 0 || !strings.Contains(strings.Join(gResp.Warnings, " "), "DG3_DISABLED_KEY") {
		t.Fatalf("expected global toggle warnings mentioning DG3_DISABLED_KEY, got %v", gResp.Warnings)
	}
	if fx.syncCalls.Load() < 1 {
		t.Fatalf("expected global toggle to invoke best-effort SyncGlobalRules, syncCalls=%d", fx.syncCalls.Load())
	}

	// 2. Global toggle remains non-blocking even if SyncGlobalRules returns an error.
	fx.syncReturnErr.Store(true)
	gErrRec := doJSONReq(t, h, http.MethodPost, "/api/v1/global/apps/disabled-env-app/toggle", fx.srv.Token(), map[string]any{
		"confirm_owner": true,
		"enabled":       false,
	}, nil)
	if gErrRec.Code != http.StatusOK {
		t.Fatalf("expected global toggle to succeed when SyncGlobalRules errors, got %d body=%s", gErrRec.Code, gErrRec.Body.String())
	}

	// 3. Project toggle ON with missing env_allowlist key returns missing_env_keys + non-blocking warnings.
	pRec := doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+fx.slug+"/apps/disabled-env-app/toggle", fx.srv.Token(), map[string]any{
		"confirm_owner": true,
		"enabled":       true,
	}, nil)
	if pRec.Code != http.StatusOK {
		t.Fatalf("project toggle expected 200, got %d body=%s", pRec.Code, pRec.Body.String())
	}
	var pResp struct {
		OK             bool     `json:"ok"`
		Enabled        bool     `json:"enabled"`
		MissingEnvKeys []string `json:"missing_env_keys"`
		Warnings       []string `json:"warnings"`
	}
	if err := json.Unmarshal(pRec.Body.Bytes(), &pResp); err != nil {
		t.Fatalf("unmarshal project toggle: %v", err)
	}
	if !pResp.OK || !pResp.Enabled {
		t.Fatalf("expected project toggle ok/enabled, got %+v", pResp)
	}
	if !slices.Equal(pResp.MissingEnvKeys, []string{"DG3_DISABLED_KEY"}) {
		t.Fatalf("project toggle missing_env_keys mismatch: got %v, want [DG3_DISABLED_KEY]", pResp.MissingEnvKeys)
	}
	if len(pResp.Warnings) == 0 || !strings.Contains(strings.Join(pResp.Warnings, " "), "DG3_DISABLED_KEY") {
		t.Fatalf("expected project toggle warnings mentioning DG3_DISABLED_KEY, got %v", pResp.Warnings)
	}
}

func TestDG3ProjectEnvSymlinkGitignoreLeavesEnvAbsent(t *testing.T) {
	fx := setupDG3Fixture(t)
	h := fx.srv.Handler()

	target := filepath.Join(t.TempDir(), "outside.gitignore")
	if err := os.WriteFile(target, []byte("*.log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	giPath := filepath.Join(fx.proj, ".delivery-gate", ".gitignore")
	if err := os.Symlink(target, giPath); err != nil {
		t.Fatalf("symlink .gitignore: %v", err)
	}

	rec := doJSONReq(t, h, http.MethodPut, "/api/v1/projects/"+fx.slug+"/env", fx.srv.Token(), map[string]any{
		"confirm_owner": true,
		"set":           map[string]any{"FOO": "x"},
	}, nil)
	var resp struct {
		OK   bool   `json:"ok"`
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code != http.StatusBadRequest || resp.OK || resp.Code != "TAMPER_DETECTED" {
		t.Fatalf("expected 400 TAMPER_DETECTED on symlink .gitignore, got %d resp=%+v body=%s", rec.Code, resp, rec.Body.String())
	}
	envPath := filepath.Join(fx.proj, ".delivery-gate", ".env")
	if _, err := os.Lstat(envPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to remain absent after symlink .gitignore failure, stat err=%v", envPath, err)
	}
}
