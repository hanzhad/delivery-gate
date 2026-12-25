package server

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/runtime"
)

type dg4HarnessCall struct {
	Method string         `json:"method"`
	Params map[string]any `json:"params"`
}

func TestDG4HarnessHelperProcess(t *testing.T) {
	if os.Getenv("DG_DG4_HARNESS_HELPER") != "1" {
		return
	}
	logPath := os.Getenv("DG_DG4_HARNESS_LOG")
	reader := bufio.NewReader(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			os.Exit(0)
		}
		var req map[string]any
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			os.Exit(2)
		}
		id := req["id"]
		method, _ := req["method"].(string)
		params, _ := req["params"].(map[string]any)
		if method != "initialize" && method != "shutdown" && logPath != "" {
			recBytes, _ := json.Marshal(dg4HarnessCall{Method: method, Params: params})
			if f, fErr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); fErr == nil {
				_, _ = f.Write(append(recBytes, '\n'))
				_ = f.Close()
			}
		}
		switch method {
		case "initialize":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result": map[string]any{
					"provides":     []string{"harness"},
					"capabilities": []string{"global_rules_sync"},
				},
			})
		case "shutdown":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{},
			})
		case "harness.install":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result": map[string]any{
					"installed":           true,
					"scope":               params["scope"],
					"elevate_system_path": params["elevate_system_path"],
				},
			})
		case "harness.status":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      map[string]any{"installed": true},
			})
		default:
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          false,
				"error":       map[string]any{"code": "INVALID", "message": "unknown method: " + method},
			})
		}
	}
}

func dg4SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func dg4ReadHarnessCalls(t *testing.T, logPath string) []dg4HarnessCall {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read harness call log: %v", err)
	}
	var calls []dg4HarnessCall
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var c dg4HarnessCall
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("decode harness call %q: %v", line, err)
		}
		calls = append(calls, c)
	}
	return calls
}

func dg4RegisterHarnessApp(t *testing.T, homeDir, name string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	srcDir := filepath.Join(t.TempDir(), name+"-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", srcDir, err)
	}
	entry := "run.sh"
	script := "#!/bin/sh\nexec \"" + exe + "\" -test.run=^TestDG4HarnessHelperProcess$ \"$@\"\n"
	if goruntime.GOOS == "windows" {
		entry = "run.cmd"
		script = "@echo off\r\n\"" + exe + "\" -test.run=^TestDG4HarnessHelperProcess$ %*\r\n"
	}
	if err := os.WriteFile(filepath.Join(srcDir, entry), []byte(script), 0o755); err != nil {
		t.Fatalf("write entrypoint: %v", err)
	}
	mf := map[string]any{
		"schema":        1,
		"api_version":   1,
		"name":          name,
		"version":       "1.0.0",
		"kind":          "artifact",
		"entrypoint":    entry,
		"provides":      []string{"harness"},
		"scopes":        []string{"global"},
		"capabilities":  []string{"global_rules_sync"},
		"env_allowlist": []string{"DG_DG4_HARNESS_HELPER", "DG_DG4_HARNESS_LOG"},
	}
	mb, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "app.json"), mb, 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	if _, err := runtime.RegisterLocalApp(homeDir, srcDir, runtime.RegisterLocalAppOptions{
		Name:         name,
		ConfirmOwner: true,
	}); err != nil {
		t.Fatalf("RegisterLocalApp(%s): %v", name, err)
	}
}

func dg4WriteCatalogLockEntries(t *testing.T, homeDir string, apps, presets map[string]map[string]any) {
	t.Helper()
	lockPath := filepath.Join(homeDir, "apps.lock.json")
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read apps.lock.json: %v", err)
	}
	var lock map[string]any
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatalf("unmarshal apps.lock.json: %v", err)
	}
	lockApps, _ := lock["apps"].(map[string]any)
	if lockApps == nil {
		lockApps = map[string]any{}
		lock["apps"] = lockApps
	}
	for name, ent := range apps {
		dir := filepath.Join(homeDir, "apps", name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir app %s: %v", name, err)
		}
		mf, _ := json.Marshal(map[string]any{
			"schema":      1,
			"api_version": 1,
			"name":        name,
			"version":     ent["version"],
			"kind":        "skill",
			"provides":    []string{"skill"},
			"scopes":      []string{"global", "project"},
		})
		if err := os.WriteFile(filepath.Join(dir, "app.json"), mf, 0o600); err != nil {
			t.Fatalf("write app.json for %s: %v", name, err)
		}
		lockApps[name] = map[string]any{
			"version":      ent["version"],
			"source":       ent["source"],
			"source_url":   ent["source_url"],
			"installed_at": ent["installed_at"],
			"api_version":  1,
			"kind":         "skill",
			"files":        map[string]any{"app.json": dg4SHA256Hex(mf)},
		}
	}
	lockPresets, _ := lock["presets"].(map[string]any)
	if lockPresets == nil {
		lockPresets = map[string]any{}
		lock["presets"] = lockPresets
	}
	presetBody := []byte(`{"version":4,"apps":{}}`)
	for ref, ent := range presets {
		src, name, _ := strings.Cut(ref, "/")
		relPath := "presets/" + src + "/" + name + ".json"
		fullPath := filepath.Join(homeDir, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
			t.Fatalf("mkdir preset dir: %v", err)
		}
		if err := os.WriteFile(fullPath, presetBody, 0o600); err != nil {
			t.Fatalf("write preset file: %v", err)
		}
		lockPresets[ref] = map[string]any{
			"version":      ent["version"],
			"source":       ent["source"],
			"source_url":   ent["source_url"],
			"installed_at": ent["installed_at"],
			"path":         relPath,
			"sha256":       dg4SHA256Hex(presetBody),
		}
	}
	out, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		t.Fatalf("marshal apps.lock.json: %v", err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		t.Fatalf("chmod apps.lock.json: %v", err)
	}
	if err := os.WriteFile(lockPath, out, 0o600); err != nil {
		t.Fatalf("write apps.lock.json: %v", err)
	}
}

func dg4FindByField(items []any, field, want string) map[string]any {
	for _, raw := range items {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if s, _ := m[field].(string); s == want {
			return m
		}
	}
	return nil
}

func dg4ContainsPresetRef(items []any, want string) bool {
	for _, raw := range items {
		switch v := raw.(type) {
		case string:
			if v == want {
				return true
			}
		case map[string]any:
			if ref, _ := v["ref"].(string); ref == want {
				return true
			}
		}
	}
	return false
}

func TestPostUpdatesAllExecutesRuntimeUpdate(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	presetBody := []byte(`{"version":4,"apps":{}}`)
	officialIdx, err := json.Marshal(map[string]any{
		"schema":          1,
		"default_apps":    []any{},
		"default_presets": []any{},
		"apps":            map[string]any{},
		"presets": map[string]any{
			"base-global": map[string]any{
				"version":        "1.0.0",
				"default_global": true,
				"url":            "presets/base-global.json",
				"sha256":         dg4SHA256Hex(presetBody),
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	urls := map[string][]byte{
		"https://cdn.example.test/official/index.json":             officialIdx,
		"https://cdn.example.test/official/presets/base-global.json": presetBody,
	}
	srv, err := New(Options{
		Env:            env,
		Version:        "3.1.0",
		CoreReleaseURL: "https://cdn.example.test/core/latest.json",
		Net: runtime.MarketplaceNet{
			OfficialIndexURL: "https://cdn.example.test/official/index.json",
			HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
				if b, ok := urls[rawURL]; ok {
					return b, nil
				}
				return []byte(`{"tag_name":"v3.1.0","assets":[]}`), nil
			},
		},
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}

	unconfirmed := doJSONReq(t, srv.Handler(), http.MethodPost, "/api/v1/updates/all", srv.Token(), map[string]any{}, nil)
	if unconfirmed.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without confirm_owner, got %d body=%s", unconfirmed.Code, unconfirmed.Body.String())
	}

	rec := doJSONReq(t, srv.Handler(), http.MethodPost, "/api/v1/updates/all", srv.Token(), map[string]any{
		"confirm_owner": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/updates/all status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeJSONMap(t, rec.Body.Bytes())
	if ok, _ := resp["ok"].(bool); !ok {
		t.Fatalf("expected ok=true, got %+v", resp)
	}
	rawActivated, _ := resp["activated_global_presets"].([]any)
	activated := make([]string, 0, len(rawActivated))
	for _, it := range rawActivated {
		if s, ok := it.(string); ok {
			activated = append(activated, s)
		}
	}
	if !slices.Contains(activated, "official/base-global") {
		t.Fatalf("expected runtime.Update to activate official/base-global, got activated_global_presets=%+v body=%s", activated, rec.Body.String())
	}

	homeCfg, err := runtime.LoadHomeConfig(env.HomeDir)
	if err != nil {
		t.Fatalf("LoadHomeConfig: %v", err)
	}
	foundInCfg := false
	for _, p := range homeCfg.Presets {
		switch v := p.(type) {
		case string:
			if v == "official/base-global" {
				foundInCfg = true
			}
		case map[string]any:
			if v["app"] == "official" && v["name"] == "base-global" {
				foundInCfg = true
			}
		}
	}
	if !foundInCfg {
		t.Fatalf("expected official/base-global in global config.json presets, got %+v", homeCfg.Presets)
	}
}

func TestGetUpdatesDiffsCatalogIndexesAndPendingDefaultGlobal(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	if _, err := runtime.AddSource(env.HomeDir, "https://team.example.test/index.json", "team", "main"); err != nil {
		t.Fatalf("AddSource(team): %v", err)
	}

	dg4WriteCatalogLockEntries(t, env.HomeDir,
		map[string]map[string]any{
			"app-update": {
				"version":      "1.0.0",
				"source":       "official",
				"source_url":   "https://cdn.example.test/official/index.json",
				"installed_at": "2026-01-01T00:00:00Z",
				"sha256":       "abc",
			},
			"app-retired": {
				"version":      "1.0.0",
				"source":       "official",
				"source_url":   "https://cdn.example.test/official/index.json",
				"installed_at": "2026-01-01T00:00:00Z",
				"sha256":       "def",
			},
			"team-app": {
				"version":      "2.0.0",
				"source":       "team",
				"source_url":   "https://team.example.test/index.json",
				"installed_at": "2026-01-01T00:00:00Z",
				"sha256":       "ghi",
			},
		},
		map[string]map[string]any{
			"official/pre-update": {
				"version":      "1.0.0",
				"source":       "official",
				"source_url":   "https://cdn.example.test/official/index.json",
				"installed_at": "2026-01-01T00:00:00Z",
				"sha256":       "p1",
			},
			"official/pre-retired": {
				"version":      "1.0.0",
				"source":       "official",
				"source_url":   "https://cdn.example.test/official/index.json",
				"installed_at": "2026-01-01T00:00:00Z",
				"sha256":       "p2",
			},
		},
	)

	officialIdx, _ := json.Marshal(map[string]any{
		"schema":          1,
		"default_apps":    []any{},
		"default_presets": []any{},
		"apps": map[string]any{
			"app-update": map[string]any{"version": "1.2.0"},
		},
		"presets": map[string]any{
			"pre-update": map[string]any{"version": "1.1.0"},
			"new-default": map[string]any{
				"version":        "1.0.0",
				"default_global": true,
			},
		},
	})
	teamIdx, _ := json.Marshal(map[string]any{
		"schema":          1,
		"default_apps":    []any{},
		"default_presets": []any{},
		"apps": map[string]any{
			"team-app": map[string]any{"version": "2.1.0"},
		},
		"presets": map[string]any{},
	})
	coreRelease := []byte(`{"tag_name":"v3.1.0","assets":[]}`)

	srv, err := New(Options{
		Env:            env,
		Version:        "3.1.0",
		CoreReleaseURL: "https://cdn.example.test/core/latest.json",
		Net: runtime.MarketplaceNet{
			OfficialIndexURL: "https://cdn.example.test/official/index.json",
			HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
				switch rawURL {
				case "https://cdn.example.test/official/index.json":
					return officialIdx, nil
				case "https://team.example.test/index.json":
					return teamIdx, nil
				case "https://cdn.example.test/core/latest.json":
					return coreRelease, nil
				default:
					return nil, os.ErrNotExist
				}
			},
		},
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/updates", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/updates status=%d body=%s", rec.Code, rec.Body.String())
	}

	resp := decodeJSONMap(t, rec.Body.Bytes())
	upgrade, _ := resp["upgrade"].(map[string]any)
	if upgrade == nil {
		t.Fatalf("expected upgrade object in response: %+v", resp)
	}
	if avail, _ := upgrade["update_available"].(bool); avail {
		t.Fatalf("expected no core binary upgrade, got upgrade=%+v", upgrade)
	}

	apps, _ := resp["apps"].([]any)
	appUp := dg4FindByField(apps, "name", "app-update")
	if appUp == nil {
		t.Fatalf("missing app-update in response apps: %+v", apps)
	}
	if appUp["latest_version"] != "1.2.0" || appUp["update_available"] != true || appUp["removed_from_source"] != false {
		t.Errorf("app-update mismatch: got %+v", appUp)
	}

	appRet := dg4FindByField(apps, "name", "app-retired")
	if appRet == nil {
		t.Fatalf("missing app-retired in response apps: %+v", apps)
	}
	if appRet["removed_from_source"] != true || appRet["update_available"] != false {
		t.Errorf("app-retired mismatch: got %+v", appRet)
	}

	teamApp := dg4FindByField(apps, "name", "team-app")
	if teamApp == nil {
		t.Fatalf("missing team-app in response apps: %+v", apps)
	}
	if teamApp["latest_version"] != "2.1.0" || teamApp["update_available"] != true || teamApp["removed_from_source"] != false {
		t.Errorf("team-app mismatch: got %+v", teamApp)
	}

	presets, _ := resp["presets"].([]any)
	preUp := dg4FindByField(presets, "ref", "official/pre-update")
	if preUp == nil {
		t.Fatalf("missing official/pre-update in response presets: %+v", presets)
	}
	if preUp["latest_version"] != "1.1.0" || preUp["update_available"] != true || preUp["removed_from_source"] != false {
		t.Errorf("official/pre-update mismatch: got %+v", preUp)
	}

	preRet := dg4FindByField(presets, "ref", "official/pre-retired")
	if preRet == nil {
		t.Fatalf("missing official/pre-retired in response presets: %+v", presets)
	}
	if preRet["removed_from_source"] != true || preRet["update_available"] != false {
		t.Errorf("official/pre-retired mismatch: got %+v", preRet)
	}

	pending, ok := resp["pending_default_global_presets"].([]any)
	if !ok {
		t.Fatalf("expected top-level pending_default_global_presets array, got %T (%+v)", resp["pending_default_global_presets"], resp["pending_default_global_presets"])
	}
	if !dg4ContainsPresetRef(pending, "official/new-default") {
		t.Errorf("expected official/new-default in pending_default_global_presets, got %+v", pending)
	}
}

func TestPostGlobalHarnessInstallRequiresConfirmOwnerAndPassesElevateSystemPath(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	logPath := filepath.Join(t.TempDir(), "harness-calls.jsonl")
	t.Setenv("DG_DG4_HARNESS_HELPER", "1")
	t.Setenv("DG_DG4_HARNESS_LOG", logPath)

	dg4RegisterHarnessApp(t, env.HomeDir, "demo-harness")
	globalCfg := map[string]any{
		"version": 4,
		"apps": map[string]any{
			"demo-guard":   map[string]any{"enabled": true},
			"demo-harness": map[string]any{"enabled": true},
		},
	}
	if _, _, err := runtime.SaveHomeConfig(env.HomeDir, globalCfg); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	// Missing confirm_owner must be rejected with 403 NEEDS_OWNER without invoking harness.install.
	unconfirmed := doJSONReq(t, h, http.MethodPost, "/api/v1/global/harnesses/demo-harness/install", srv.Token(), map[string]any{
		"elevate_system_path": true,
	}, nil)
	if unconfirmed.Code != http.StatusForbidden {
		t.Fatalf("expected 403 NEEDS_OWNER without confirm_owner, got %d body=%s", unconfirmed.Code, unconfirmed.Body.String())
	}
	unconfirmedResp := decodeJSONMap(t, unconfirmed.Body.Bytes())
	if unconfirmedResp["code"] != "NEEDS_OWNER" {
		t.Fatalf("expected code=NEEDS_OWNER, got %+v", unconfirmedResp)
	}
	if calls := dg4ReadHarnessCalls(t, logPath); len(calls) != 0 {
		t.Fatalf("expected zero harness calls without confirm_owner, got %+v", calls)
	}

	// Confirmed request must invoke harness.install with elevate_system_path: true.
	confirmed := doJSONReq(t, h, http.MethodPost, "/api/v1/global/harnesses/demo-harness/install", srv.Token(), map[string]any{
		"elevate_system_path": true,
		"confirm_owner":       true,
	}, nil)
	if confirmed.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/global/harnesses/demo-harness/install status=%d body=%s", confirmed.Code, confirmed.Body.String())
	}
	confirmedResp := decodeJSONMap(t, confirmed.Body.Bytes())
	if ok, _ := confirmedResp["ok"].(bool); !ok {
		t.Fatalf("expected ok=true, got %+v", confirmedResp)
	}

	calls := dg4ReadHarnessCalls(t, logPath)
	foundInstall := false
	for _, c := range calls {
		if c.Method != "harness.install" {
			continue
		}
		foundInstall = true
		if c.Params["scope"] != "global" {
			t.Errorf("harness.install scope = %v, want global", c.Params["scope"])
		}
		if elev, _ := c.Params["elevate_system_path"].(bool); !elev {
			t.Errorf("harness.install elevate_system_path = %v, want true", c.Params["elevate_system_path"])
		}
	}
	if !foundInstall {
		t.Fatalf("expected harness.install RPC call for demo-harness, got %+v", calls)
	}
	_ = core.ConfigError{}
}