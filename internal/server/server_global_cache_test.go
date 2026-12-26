package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func bumpMtime(t *testing.T, p string, delta time.Duration) {
	t.Helper()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat %s: %v", p, err)
	}
	next := info.ModTime().Add(delta)
	if !next.After(time.Now().Add(delta / 2)) {
		next = time.Now().Add(delta)
	}
	if err := os.Chtimes(p, next, next); err != nil {
		t.Fatalf("chtimes %s: %v", p, err)
	}
}

func TestGlobalListOmitsFullDocsAndServesFlags(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	registerTestApp(t, env.HomeDir, map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "full-doc-app",
		"version":     "1.0.0",
		"description": "App with all docs",
		"provides":    []string{"skill"},
		"scopes":      []string{"global"},
	}, map[string]string{
		"README.md": "# Full Doc App\n\nReadme body.\n",
		"AGENTS.md": "# Full Doc Rules\n\nAgent rules.\n",
		"SKILL.md":  "# Full Doc Skill\n\nSkill steps.\n",
	})

	registerTestApp(t, env.HomeDir, map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "empty-doc-app",
		"version":     "1.0.0",
		"description": "App with empty docs",
		"provides":    []string{"guard"},
		"scopes":      []string{"global"},
		"guard": map[string]any{
			"ask_rules": []map[string]any{
				{"regex": "empty-check", "action": "ask", "reason": "confirm", "exec_only": true},
			},
		},
	}, map[string]string{
		"README.md": "",
		"AGENTS.md": "",
	})

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/global", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global failed: %d %s", rec.Code, rec.Body.String())
	}

	var gl struct {
		Apps []map[string]any `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &gl); err != nil {
		t.Fatalf("unmarshal /api/v1/global: %v", err)
	}
	if len(gl.Apps) == 0 {
		t.Fatalf("expected apps in /api/v1/global response")
	}

	byName := map[string]map[string]any{}
	for _, a := range gl.Apps {
		if n, _ := a["name"].(string); n != "" {
			byName[n] = a
		}
		for _, omitted := range []string{"readme", "agents_md", "skill_md"} {
			if _, exists := a[omitted]; exists {
				t.Errorf("app %q must omit key %q from GET /api/v1/global apps[]", a["name"], omitted)
			}
		}
	}

	cases := []struct {
		name      string
		hasReadme bool
		hasAgents bool
		hasSkill  bool
	}{
		{name: "demo-guard", hasReadme: true, hasAgents: true, hasSkill: false},
		{name: "full-doc-app", hasReadme: true, hasAgents: true, hasSkill: true},
		{name: "empty-doc-app", hasReadme: false, hasAgents: false, hasSkill: false},
	}
	for _, tc := range cases {
		got, ok := byName[tc.name]
		if !ok {
			t.Errorf("expected app %q in /api/v1/global apps[]", tc.name)
			continue
		}
		for _, flag := range []struct {
			key  string
			want bool
		}{
			{"has_readme", tc.hasReadme},
			{"has_agents_md", tc.hasAgents},
			{"has_skill_md", tc.hasSkill},
		} {
			val, exists := got[flag.key]
			if !exists {
				t.Errorf("app %q missing boolean flag %q", tc.name, flag.key)
				continue
			}
			b, ok := val.(bool)
			if !ok || b != flag.want {
				t.Errorf("app %q %s = %#v, want %v", tc.name, flag.key, val, flag.want)
			}
		}
	}
}

func TestAppDocsLazyEndpointAndSecurity(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	registerTestApp(t, env.HomeDir, map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "doc-viewer-app",
		"version":     "1.2.3",
		"description": "App for lazy docs test",
		"provides":    []string{"skill"},
		"scopes":      []string{"global"},
	}, map[string]string{
		"README.md": "# Doc Viewer\n\nFull readme content.\n",
		"AGENTS.md": "# Doc Viewer Rules\n\nFull agents content.\n",
		"SKILL.md":  "# Doc Viewer Skill\n\nFull skill content.\n",
	})

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/doc-viewer-app/docs", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/doc-viewer-app/docs failed: %d %s", rec.Code, rec.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal app docs: %v", err)
	}
	if rm, _ := doc["readme"].(string); !strings.Contains(rm, "Full readme content.") {
		t.Errorf("readme = %#v, want substring %q", doc["readme"], "Full readme content.")
	}
	if ag, _ := doc["agents_md"].(string); !strings.Contains(ag, "Full agents content.") {
		t.Errorf("agents_md = %#v, want substring %q", doc["agents_md"], "Full agents content.")
	}
	if sk, _ := doc["skill_md"].(string); !strings.Contains(sk, "Full skill content.") {
		t.Errorf("skill_md = %#v, want substring %q", doc["skill_md"], "Full skill content.")
	}
	for _, flag := range []string{"has_readme", "has_agents_md", "has_skill_md"} {
		if b, ok := doc[flag].(bool); !ok || !b {
			t.Errorf("%s = %#v, want true", flag, doc[flag])
		}
	}

	// Unknown app must return 404.
	unknown := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/no-such-app/docs", "", nil, nil)
	if unknown.Code != http.StatusNotFound {
		t.Errorf("GET unknown app docs status = %d, want 404 (body: %s)", unknown.Code, unknown.Body.String())
	}

	// Traversal inputs must return 400 or 404.
	for _, bad := range []string{
		"/api/v1/apps/../docs",
		"/api/v1/apps/%2e%2e/docs",
		"/api/v1/apps/..%2fapps.lock.json/docs",
		"/api/v1/apps/bad$name/docs",
	} {
		badRec := doJSONReq(t, h, http.MethodGet, bad, "", nil, nil)
		if badRec.Code != http.StatusBadRequest && badRec.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 400 or 404 (body: %s)", bad, badRec.Code, badRec.Body.String())
		}
	}
}

func TestManifestAndUsageCacheInvalidationAndTamperDetection(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)

	registerTestApp(t, env.HomeDir, map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "extra-cache-app",
		"version":     "1.0.0",
		"description": "Cache invalidation app",
		"provides":    []string{"guard"},
		"scopes":      []string{"project", "global"},
		"guard": map[string]any{
			"ask_rules": []map[string]any{
				{"regex": "cache-test", "action": "ask", "reason": "confirm", "exec_only": true},
			},
		},
	}, nil)

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	// Warm global and usage endpoints twice.
	for i := 0; i < 2; i++ {
		gRec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
		if gRec.Code != http.StatusOK {
			t.Fatalf("warmup %d GET /api/v1/global failed: %d %s", i, gRec.Code, gRec.Body.String())
		}
		uRec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/extra-cache-app/usage", "", nil, nil)
		if uRec.Code != http.StatusOK {
			t.Fatalf("warmup %d GET /api/v1/apps/extra-cache-app/usage failed: %d %s", i, uRec.Code, uRec.Body.String())
		}
		var u struct {
			Projects []map[string]any `json:"projects"`
		}
		if err := json.Unmarshal(uRec.Body.Bytes(), &u); err != nil {
			t.Fatalf("unmarshal usage: %v", err)
		}
		if len(u.Projects) != 0 {
			t.Fatalf("expected 0 projects using extra-cache-app initially, got %#v", u.Projects)
		}
	}

	// Update project .delivery-gate/config.json to add extra-cache-app and advance mtime.
	cfgPath := filepath.Join(proj, ".delivery-gate", "config.json")
	updatedCfg := `{
  "version": 4,
  "kind": "repo",
  "repo": "acme/demo",
  "default_branch": "main",
  "apps": {
    "demo-guard": { "enabled": true },
    "extra-cache-app": { "enabled": true }
  }
}`
	if err := os.WriteFile(cfgPath, []byte(updatedCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	bumpMtime(t, cfgPath, 2*time.Second)

	uRec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/extra-cache-app/usage", "", nil, nil)
	if uRec.Code != http.StatusOK {
		t.Fatalf("GET usage after config update failed: %d %s", uRec.Code, uRec.Body.String())
	}
	var updatedUsage struct {
		Projects []map[string]any `json:"projects"`
	}
	if err := json.Unmarshal(uRec.Body.Bytes(), &updatedUsage); err != nil {
		t.Fatalf("unmarshal updated usage: %v", err)
	}
	found := false
	for _, p := range updatedUsage.Projects {
		if s, _ := p["project_slug"].(string); s == slug {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected usage cache invalidation to include project %q, got %#v", slug, updatedUsage.Projects)
	}

	// Tamper with apps/demo-guard/app.json and advance mtime; verify TAMPER_DETECTED surfaces.
	guardSnap, err := runtime.ReadAppsLockSnapshot(env.HomeDir)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}
	guardDir, err := guardSnap.AppDir("demo-guard")
	if err != nil {
		t.Fatalf("guardSnap.AppDir(demo-guard): %v", err)
	}
	manifestPath := filepath.Join(guardDir, "app.json")
	origManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	tampered := strings.Replace(string(origManifest), `"1.0.0"`, `"9.9.9"`, 1)
	if tampered == string(origManifest) {
		t.Fatalf("failed to mutate manifest content for tamper test")
	}
	if err := os.Chmod(filepath.Dir(manifestPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(manifestPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	bumpMtime(t, manifestPath, 2*time.Second)

	tamperRec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
	if tamperRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global after tamper failed: %d %s", tamperRec.Code, tamperRec.Body.String())
	}
	var tamperResp struct {
		ConfigError string `json:"config_error"`
	}
	if err := json.Unmarshal(tamperRec.Body.Bytes(), &tamperResp); err != nil {
		t.Fatalf("unmarshal tamper global: %v", err)
	}
	if !strings.Contains(tamperResp.ConfigError, "TAMPER_DETECTED") && !strings.Contains(tamperResp.ConfigError, "sha256 mismatch") {
		t.Fatalf("expected TAMPER_DETECTED or sha256 mismatch in config_error after manifest edit, got %q", tamperResp.ConfigError)
	}

	// Restore manifest and advance mtime; verify config_error clears.
	if err := os.WriteFile(manifestPath, origManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	bumpMtime(t, manifestPath, 4*time.Second)

	restoreRec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
	if restoreRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global after restore failed: %d %s", restoreRec.Code, restoreRec.Body.String())
	}
	var restoreResp struct {
		ConfigError string `json:"config_error"`
	}
	if err := json.Unmarshal(restoreRec.Body.Bytes(), &restoreResp); err != nil {
		t.Fatalf("unmarshal restore global: %v", err)
	}
	if strings.TrimSpace(restoreResp.ConfigError) != "" {
		t.Fatalf("expected empty config_error after manifest restore, got %q", restoreResp.ConfigError)
	}
}

func TestStoreReadmeCacheInstalledAndRemote(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	// Mark demo-guard in apps.lock.json as source="official".
	lockPath := filepath.Join(env.HomeDir, "apps.lock.json")
	rawLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read apps.lock.json: %v", err)
	}
	var lockDoc map[string]any
	if err := json.Unmarshal(rawLock, &lockDoc); err != nil {
		t.Fatalf("unmarshal apps.lock.json: %v", err)
	}
	appsMap, _ := lockDoc["apps"].(map[string]any)
	demoEnt, _ := appsMap["demo-guard"].(map[string]any)
	demoEnt["source"] = "official"
	demoEnt["source_url"] = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/index.json"
	newLock, err := json.MarshalIndent(lockDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, newLock, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockPath, 0o400); err != nil {
		t.Fatal(err)
	}

	calls := 0
	remoteV1 := "# Remote App v1\n\nFetched from catalog.\n"
	remoteV2 := "# Remote App v2\n\nUpdated sha256 content.\n"
	currentRemote := remoteV1
	netCfg := runtime.MarketplaceNet{
		OfficialIndexURL: "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			calls++
			if strings.Contains(rawURL, "apps/remote-app/README.md") {
				return []byte(currentRemote), nil
			}
			return nil, errors.New("unexpected network call: " + rawURL)
		},
	}
	srv := newTestServer(t, env, netCfg)
	h := srv.Handler()

	// 1. Installed app with lock source="official" must read locally with 0 network calls.
	localRec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/readme?source=official&path=apps/demo-guard/README.md", "", nil, nil)
	if localRec.Code != http.StatusOK {
		t.Fatalf("GET installed official readme failed: %d %s", localRec.Code, localRec.Body.String())
	}
	if calls != 0 {
		t.Fatalf("expected 0 network calls for installed app readme, got %d", calls)
	}
	var localResp struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(localRec.Body.Bytes(), &localResp); err != nil {
		t.Fatalf("unmarshal local readme: %v", err)
	}
	if !strings.Contains(localResp.Content, "Demo Guard") {
		t.Errorf("local readme content = %q, want substring %q", localResp.Content, "Demo Guard")
	}

	// 2. Remote store app fetches once, caches in memory and on disk.
	const sha1 = "abc123def456"
	const sha2 = "deadbeef0000"
	q1 := "/api/v1/store/readme?source=official&path=apps/remote-app/README.md&name=remote-app&sha256=" + sha1
	r1 := doJSONReq(t, h, http.MethodGet, q1, "", nil, nil)
	if r1.Code != http.StatusOK {
		t.Fatalf("GET remote readme v1 failed: %d %s", r1.Code, r1.Body.String())
	}
	if calls != 1 {
		t.Fatalf("expected 1 network call for initial remote readme fetch, got %d", calls)
	}
	var remResp1 struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(r1.Body.Bytes(), &remResp1); err != nil {
		t.Fatalf("unmarshal remote readme v1: %v", err)
	}
	if remResp1.Content != remoteV1 {
		t.Errorf("remote readme v1 = %q, want %q", remResp1.Content, remoteV1)
	}

	// Second request hits memory cache.
	r1b := doJSONReq(t, h, http.MethodGet, q1, "", nil, nil)
	if r1b.Code != http.StatusOK {
		t.Fatalf("GET cached remote readme v1 failed: %d %s", r1b.Code, r1b.Body.String())
	}
	if calls != 1 {
		t.Fatalf("expected memory cache hit (still 1 network call), got %d", calls)
	}

	// Verify disk cache path and content.
	diskPath := filepath.Join(env.StateDir, "cache", "readme", "official", "remote-app", sha1+".md")
	diskBytes, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatalf("expected disk cache file at %s: %v", diskPath, err)
	}
	if string(diskBytes) != remoteV1 {
		t.Errorf("disk cache content = %q, want %q", string(diskBytes), remoteV1)
	}

	// New Offline server instance serves from disk cache.
	offlineSrv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rOff := doJSONReq(t, offlineSrv.Handler(), http.MethodGet, q1, "", nil, nil)
	if rOff.Code != http.StatusOK {
		t.Fatalf("offline GET cached remote readme failed: %d %s", rOff.Code, rOff.Body.String())
	}
	var offResp struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(rOff.Body.Bytes(), &offResp); err != nil {
		t.Fatalf("unmarshal offline readme: %v", err)
	}
	if offResp.Content != remoteV1 {
		t.Errorf("offline readme content = %q, want %q", offResp.Content, remoteV1)
	}

	// Changing sha256 re-fetches from network.
	currentRemote = remoteV2
	q2 := "/api/v1/store/readme?source=official&path=apps/remote-app/README.md&name=remote-app&sha256=" + sha2
	r2 := doJSONReq(t, h, http.MethodGet, q2, "", nil, nil)
	if r2.Code != http.StatusOK {
		t.Fatalf("GET remote readme v2 failed: %d %s", r2.Code, r2.Body.String())
	}
	if calls != 2 {
		t.Fatalf("expected re-fetch on sha256 change (2 network calls), got %d", calls)
	}
	var remResp2 struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(r2.Body.Bytes(), &remResp2); err != nil {
		t.Fatalf("unmarshal remote readme v2: %v", err)
	}
	if remResp2.Content != remoteV2 {
		t.Errorf("remote readme v2 = %q, want %q", remResp2.Content, remoteV2)
	}

	// 3. Traversal inputs in path, name, or sha256 return 400.
	badQueries := []string{
		"/api/v1/store/readme?source=official&path=../secret.md",
		"/api/v1/store/readme?source=official&path=apps/remote-app/README.md&name=../evil&sha256=" + sha1,
		"/api/v1/store/readme?source=official&path=apps/remote-app/README.md&name=remote-app&sha256=../evil",
		"/api/v1/store/readme?source=official&path=apps/remote-app/README.md&name=remote-app&sha256=not/hex",
	}
	for _, bq := range badQueries {
		badRec := doJSONReq(t, h, http.MethodGet, bq, "", nil, nil)
		if badRec.Code != http.StatusBadRequest {
			t.Errorf("GET %s status = %d, want 400 (body: %s)", bq, badRec.Code, badRec.Body.String())
		}
	}
}

func TestStoreReadmeOfflineSkipsNonOfficialHTTPGet(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	calls := 0
	netCfg := runtime.MarketplaceNet{
		Offline: true,
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			calls++
			return []byte("# Should Not Fetch"), nil
		},
	}
	srv := newTestServer(t, env, netCfg)
	h := srv.Handler()

	addRec := doJSONReq(t, h, http.MethodPost, "/api/v1/store/sources/add", srv.Token(), map[string]any{
		"confirm_owner": true,
		"name":          "private-src",
		"url":           "https://github.com/acme/private-apps",
	}, nil)
	if addRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/store/sources/add failed: %d %s", addRec.Code, addRec.Body.String())
	}

	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/readme?source=private-src&path=apps/demo-remote/README.md", "", nil, nil)
	if rec.Code == http.StatusOK {
		t.Fatalf("expected offline non-official readme fetch to fail, got 200: %s", rec.Body.String())
	}
	if calls != 0 {
		t.Fatalf("expected 0 HTTPGet calls when Offline=true, got %d", calls)
	}
}

func TestStoreReadmeCatalogSHAScopedToReadmePath(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	const (
		readmeSHA  = "deadbeef1234"
		agentsBody = "# Scoped App AGENTS\n\nAgent instructions.\n"
		readmeBody = "# Scoped App README\n\nReadme overview.\n"
	)
	indexJSON := `{"schema":1,"apps":{"scoped-app":{"version":"1.0.0","readme_sha256":"` + readmeSHA + `"}}}`

	netCfg := runtime.MarketplaceNet{
		OfficialIndexURL: "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			switch {
			case strings.Contains(rawURL, "index.json"):
				return []byte(indexJSON), nil
			case strings.Contains(rawURL, "apps/scoped-app/AGENTS.md"):
				return []byte(agentsBody), nil
			case strings.Contains(rawURL, "apps/scoped-app/README.md"):
				return []byte(readmeBody), nil
			default:
				return nil, errors.New("unexpected network call: " + rawURL)
			}
		},
	}
	srv := newTestServer(t, env, netCfg)
	h := srv.Handler()

	// Warm catalogSHAs with readme_sha256 for scoped-app.
	catRec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/catalog", "", nil, nil)
	if catRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/store/catalog failed: %d %s", catRec.Code, catRec.Body.String())
	}

	// Fetch AGENTS.md without sha256; it must not poison the README.md cache entry.
	agentsRec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/readme?source=official&path=apps/scoped-app/AGENTS.md", "", nil, nil)
	if agentsRec.Code != http.StatusOK {
		t.Fatalf("GET AGENTS.md failed: %d %s", agentsRec.Code, agentsRec.Body.String())
	}
	var agentsResp struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(agentsRec.Body.Bytes(), &agentsResp); err != nil {
		t.Fatalf("unmarshal AGENTS.md response: %v", err)
	}
	if !strings.Contains(agentsResp.Content, "Scoped App AGENTS") {
		t.Fatalf("AGENTS.md content = %q, want substring %q", agentsResp.Content, "Scoped App AGENTS")
	}

	// Subsequent README.md request must return README.md content, not AGENTS.md.
	readmeRec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/readme?source=official&path=apps/scoped-app/README.md", "", nil, nil)
	if readmeRec.Code != http.StatusOK {
		t.Fatalf("GET README.md failed: %d %s", readmeRec.Code, readmeRec.Body.String())
	}
	var readmeResp struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(readmeRec.Body.Bytes(), &readmeResp); err != nil {
		t.Fatalf("unmarshal README.md response: %v", err)
	}
	if !strings.Contains(readmeResp.Content, "Scoped App README") {
		t.Fatalf("README.md content = %q, want substring %q", readmeResp.Content, "Scoped App README")
	}
	if strings.Contains(readmeResp.Content, "Scoped App AGENTS") {
		t.Fatalf("README.md response unexpectedly returned AGENTS.md content: %q", readmeResp.Content)
	}
}
