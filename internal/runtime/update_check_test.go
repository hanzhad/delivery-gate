package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpdateCheckCacheRoundTripAndSymlinkReject(t *testing.T) {
	home := t.TempDir()

	cache, exists, err := ReadUpdateCheckCache(home)
	if err != nil {
		t.Fatalf("read missing cache: %v", err)
	}
	if exists {
		t.Fatalf("expected missing cache to return exists=false, got %+v", cache)
	}

	want := UpdateCheckCache{
		Schema:          1,
		CheckedAt:       "2026-12-22T12:00:00Z",
		LatestVersion:   "3.2.0",
		CoreETag:        `"core-etag-1"`,
		CatalogETag:     `"cat-etag-1"`,
		CatalogUpdated:  true,
		NotifiedVersion: "3.1.0",
	}
	if err := WriteUpdateCheckCache(home, want); err != nil {
		t.Fatalf("write cache: %v", err)
	}

	got, exists, err := ReadUpdateCheckCache(home)
	if err != nil {
		t.Fatalf("read written cache: %v", err)
	}
	if !exists {
		t.Fatal("expected exists=true after write")
	}
	if got != want {
		t.Fatalf("cache mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	if goruntime.GOOS != "windows" {
		st, err := os.Stat(UpdateCheckCachePath(home))
		if err != nil {
			t.Fatalf("stat cache: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected mode 0600, got %o", st.Mode().Perm())
		}
	}

	symHome := t.TempDir()
	target := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(target, []byte(`{"schema":1}`), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, UpdateCheckCachePath(symHome)); err == nil {
		if _, _, rerr := ReadUpdateCheckCache(symHome); rerr == nil {
			t.Fatal("expected symlinked update-check.json to be rejected")
		}
	}
}

func TestCheckForUpdatesRedirectETagAndNoAuth(t *testing.T) {
	home := t.TempDir()

	var coreCalls atomic.Int32
	var catCalls atomic.Int32
	var authSeen atomic.Bool
	var coreIfNoneMatch atomic.Value
	var catIfNoneMatch atomic.Value
	coreIfNoneMatch.Store("")
	catIfNoneMatch.Store("")

	var coreMode atomic.Int32 // 0=v3.4.0, 1=304, 2=v3.5.0
	var catMode atomic.Int32  // 0=etag-v1, 1=304, 2=etag-v2

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			authSeen.Store(true)
		}
		switch r.URL.Path {
		case "/releases/latest":
			coreCalls.Add(1)
			coreIfNoneMatch.Store(r.Header.Get("If-None-Match"))
			switch coreMode.Load() {
			case 0:
				w.Header().Set("ETag", `"core-v1"`)
				w.Header().Set("Location", "https://github.com/hanzhad/delivery-gate/releases/tag/v3.4.0")
				w.WriteHeader(http.StatusFound)
			case 1:
				w.WriteHeader(http.StatusNotModified)
			default:
				w.Header().Set("ETag", `"core-v2"`)
				w.Header().Set("Location", "https://github.com/hanzhad/delivery-gate/releases/tag/v3.5.0")
				w.WriteHeader(http.StatusFound)
			}
		case "/index.json":
			catCalls.Add(1)
			catIfNoneMatch.Store(r.Header.Get("If-None-Match"))
			switch catMode.Load() {
			case 0:
				w.Header().Set("ETag", `"cat-v1"`)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"schema":1,"apps":{}}`))
			case 1:
				w.WriteHeader(http.StatusNotModified)
			default:
				w.Header().Set("ETag", `"cat-v2"`)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"schema":1,"apps":{}}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	baseTime := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	now := baseTime
	opts := UpdateCheckOptions{
		CurrentVersion: "3.0.0",
		ReleaseURL:     srv.URL + "/releases/latest",
		IndexURL:       srv.URL + "/index.json",
		Env:            map[string]string{},
		Now:            func() time.Time { return now },
		HTTPClient:     srv.Client(),
	}

	// 1. Initial fetch discovers v3.4.0 via redirect and emits one-time advisory.
	res, err := CheckForUpdates(home, opts)
	if err != nil {
		t.Fatalf("initial CheckForUpdates: %v", err)
	}
	if authSeen.Load() {
		t.Fatal("expected unauthenticated requests without Authorization header")
	}
	if res.FromCache {
		t.Fatal("expected initial fetch FromCache=false")
	}
	if !res.UpdateAvailable || res.LatestVersion != "3.4.0" {
		t.Fatalf("unexpected initial result: %+v", res)
	}
	if !strings.Contains(res.Advisory, "3.4.0") || !strings.Contains(res.Advisory, "delivery-gate upgrade") {
		t.Fatalf("expected advisory mentioning 3.4.0 and upgrade, got %q", res.Advisory)
	}
	if res.Cache.CoreETag != `"core-v1"` || res.Cache.CatalogETag != `"cat-v1"` {
		t.Fatalf("expected ETags stored, got %+v", res.Cache)
	}
	if res.Cache.NotifiedVersion != "3.4.0" {
		t.Fatalf("expected notified_version=3.4.0, got %q", res.Cache.NotifiedVersion)
	}

	// 2. Within 1h TTL: zero network calls, FromCache=true, no duplicate advisory.
	now = baseTime.Add(30 * time.Minute)
	res2, err := CheckForUpdates(home, opts)
	if err != nil {
		t.Fatalf("cached CheckForUpdates: %v", err)
	}
	if !res2.FromCache {
		t.Fatal("expected FromCache=true within 1h TTL")
	}
	if res2.Advisory != "" {
		t.Fatalf("expected no duplicate advisory for 3.4.0, got %q", res2.Advisory)
	}
	if coreCalls.Load() != 1 || catCalls.Load() != 1 {
		t.Fatalf("expected 1 core and 1 catalog call within TTL, got core=%d cat=%d", coreCalls.Load(), catCalls.Load())
	}

	// 3. Past 1h TTL with 304 Not Modified: sends If-None-Match, preserves version, no advisory.
	coreMode.Store(1)
	catMode.Store(1)
	now = baseTime.Add(61 * time.Minute)
	res3, err := CheckForUpdates(home, opts)
	if err != nil {
		t.Fatalf("304 CheckForUpdates: %v", err)
	}
	if coreIfNoneMatch.Load().(string) != `"core-v1"` {
		t.Fatalf("expected core If-None-Match %q, got %q", `"core-v1"`, coreIfNoneMatch.Load().(string))
	}
	if catIfNoneMatch.Load().(string) != `"cat-v1"` {
		t.Fatalf("expected catalog If-None-Match %q, got %q", `"cat-v1"`, catIfNoneMatch.Load().(string))
	}
	if res3.LatestVersion != "3.4.0" || res3.Cache.CatalogUpdated {
		t.Fatalf("unexpected 304 result: %+v", res3)
	}
	if res3.Advisory != "" {
		t.Fatalf("expected empty advisory on 304 for notified version, got %q", res3.Advisory)
	}

	// 4. Past next 1h TTL with new release v3.5.0 and new catalog ETag: updates and notifies once.
	coreMode.Store(2)
	catMode.Store(2)
	now = baseTime.Add(125 * time.Minute)
	res4, err := CheckForUpdates(home, opts)
	if err != nil {
		t.Fatalf("v3.5.0 CheckForUpdates: %v", err)
	}
	if res4.LatestVersion != "3.5.0" || !res4.Cache.CatalogUpdated {
		t.Fatalf("expected v3.5.0 and CatalogUpdated=true, got %+v", res4)
	}
	if !strings.Contains(res4.Advisory, "3.5.0") {
		t.Fatalf("expected advisory for 3.5.0, got %q", res4.Advisory)
	}
	if res4.Cache.NotifiedVersion != "3.5.0" {
		t.Fatalf("expected notified_version=3.5.0, got %q", res4.Cache.NotifiedVersion)
	}
}

func TestCheckForUpdatesSkipsOfflineAndCI(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cases := []struct {
		name    string
		offline bool
		env     map[string]string
	}{
		{name: "offline_flag", offline: true, env: map[string]string{}},
		{name: "offline_env", env: map[string]string{"DELIVERY_GATE_OFFLINE": "1"}},
		{name: "ci_true", env: map[string]string{"CI": "true"}},
		{name: "github_actions_true", env: map[string]string{"GITHUB_ACTIONS": "true"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			res, err := CheckForUpdates(home, UpdateCheckOptions{
				CurrentVersion: "3.0.0",
				ReleaseURL:     srv.URL + "/releases/latest",
				IndexURL:       srv.URL + "/index.json",
				Offline:        tc.offline,
				Env:            tc.env,
				HTTPClient:     srv.Client(),
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !res.Skipped {
				t.Fatalf("expected Skipped=true for %s, got %+v", tc.name, res)
			}
		})
	}

	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests for offline/CI runs, got %d", hits.Load())
	}
}

func TestConsumeCachedUpdateAdvisoryOncePerVersion(t *testing.T) {
	home := t.TempDir()

	if adv, ok := ConsumeCachedUpdateAdvisory(home, "3.0.0"); ok || adv != "" {
		t.Fatalf("expected no advisory when cache missing, got ok=%t adv=%q", ok, adv)
	}
	if _, err := os.Stat(UpdateCheckCachePath(home)); !os.IsNotExist(err) {
		t.Fatal("expected missing cache file not to be created on read")
	}

	if err := WriteUpdateCheckCache(home, UpdateCheckCache{
		Schema:        1,
		CheckedAt:     "2026-12-22T12:00:00Z",
		LatestVersion: "3.0.0",
	}); err != nil {
		t.Fatalf("write equal-version cache: %v", err)
	}
	if adv, ok := ConsumeCachedUpdateAdvisory(home, "3.0.0"); ok || adv != "" {
		t.Fatalf("expected no advisory for equal version, got ok=%t adv=%q", ok, adv)
	}

	if err := WriteUpdateCheckCache(home, UpdateCheckCache{
		Schema:        1,
		CheckedAt:     "2026-12-22T12:00:00Z",
		LatestVersion: "3.2.0",
	}); err != nil {
		t.Fatalf("write newer-version cache: %v", err)
	}

	adv, ok := ConsumeCachedUpdateAdvisory(home, "3.0.0")
	if !ok || !strings.Contains(adv, "3.2.0") {
		t.Fatalf("expected one-time advisory for 3.2.0, got ok=%t adv=%q", ok, adv)
	}

	if adv2, ok2 := ConsumeCachedUpdateAdvisory(home, "3.0.0"); ok2 || adv2 != "" {
		t.Fatalf("expected duplicate advisory to be suppressed, got ok=%t adv=%q", ok2, adv2)
	}

	cache, exists, err := ReadUpdateCheckCache(home)
	if err != nil || !exists || cache.NotifiedVersion != "3.2.0" {
		t.Fatalf("expected persisted notified_version=3.2.0, got exists=%t err=%v cache=%+v", exists, err, cache)
	}

	cache.LatestVersion = "3.3.0"
	if err := WriteUpdateCheckCache(home, cache); err != nil {
		t.Fatalf("write v3.3.0 cache: %v", err)
	}
	adv3, ok3 := ConsumeCachedUpdateAdvisory(home, "3.0.0")
	if !ok3 || !strings.Contains(adv3, "3.3.0") {
		t.Fatalf("expected advisory for new version 3.3.0, got ok=%t adv=%q", ok3, adv3)
	}
}

func TestRunGuardCheckEmitsCachedAdvisoryWithoutNetwork(t *testing.T) {
	home := t.TempDir()
	stateDir := t.TempDir()
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "apps.lock.json"), []byte(`{"schema":1,"apps":{},"presets":{}}`), 0o600); err != nil {
		t.Fatalf("write apps.lock.json: %v", err)
	}
	if err := WriteUpdateCheckCache(home, UpdateCheckCache{
		Schema:        1,
		CheckedAt:     "2026-12-22T12:00:00Z",
		LatestVersion: "99.0.0",
	}); err != nil {
		t.Fatalf("write cache: %v", err)
	}

	runOnce := func() map[string]any {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := RunGuardCLI(context.Background(), &CLIContext{
			Env:    RuntimeEnv{HomeDir: home, StateDir: stateDir},
			Cwd:    workDir,
			Stdin:  strings.NewReader(`{"tool_name":"Read","tool_input":{"file_path":"README.md"}}`),
			Stdout: &stdout,
			Stderr: &stderr,
		}, []string{"check", "--json"})
		if code != 0 {
			t.Fatalf("guard check failed (code=%d): stderr=%s stdout=%s", code, stderr.String(), stdout.String())
		}
		var out map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal guard output: %v (raw=%s)", err, stdout.String())
		}
		return out
	}

	first := runOnce()
	adv, _ := first["advisory"].(string)
	if !strings.Contains(adv, "99.0.0") {
		t.Fatalf("expected first guard check to emit advisory for 99.0.0, got %+v", first)
	}

	second := runOnce()
	if adv2, _ := second["advisory"].(string); adv2 != "" {
		t.Fatalf("expected second guard check to suppress duplicate advisory, got %q", adv2)
	}
}
