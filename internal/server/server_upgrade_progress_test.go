package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func doUpgradeJSONReq(t *testing.T, srv *Server, method, target string, body any) (int, map[string]any, string) {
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
	raw := rec.Body.String()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s status=%d invalid JSON %q: %v", method, target, rec.Code, raw, err)
	}
	return rec.Code, out, raw
}

func buildUpgradeTestZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %q: %v", name, err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatalf("zip write %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func upgradeSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func newUpgradeMockReleaseServer(t *testing.T, tag string, releaseGate <-chan struct{}, releaseStarted chan<- struct{}) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	plat := runtime.CurrentPlatform("", "")
	cliBinName := "delivery-gate"
	if goruntime.GOOS == "windows" {
		cliBinName = "delivery-gate.exe"
	}
	cliArchive := "delivery-gate-" + plat + ".zip"
	desktopArchive := "delivery-gate-desktop-windows-amd64.zip"
	assets := map[string][]byte{
		cliArchive:     buildUpgradeTestZip(t, map[string][]byte{cliBinName: []byte("new-cli-binary")}),
		desktopArchive: buildUpgradeTestZip(t, map[string][]byte{"delivery-gate-desktop.exe": []byte("new-desktop-binary")}),
	}
	var sumBuf strings.Builder
	for name, data := range assets {
		sumBuf.WriteString(upgradeSHA256Hex(data) + "  " + name + "\n")
	}
	checksumBytes := []byte(sumBuf.String())

	var latestHits atomic.Int64
	var once sync.Once
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			latestHits.Add(1)
			if releaseStarted != nil {
				once.Do(func() { close(releaseStarted) })
			}
			if releaseGate != nil {
				<-releaseGate
			}
			assetList := make([]map[string]any, 0, len(assets)+1)
			for name := range assets {
				assetList = append(assetList, map[string]any{
					"name":                 name,
					"browser_download_url": ts.URL + "/assets/" + name,
				})
			}
			assetList = append(assetList, map[string]any{
				"name":                 "SHA256SUMS.txt",
				"browser_download_url": ts.URL + "/assets/SHA256SUMS.txt",
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": tag,
				"assets":   assetList,
			})
		case "/assets/SHA256SUMS.txt":
			_, _ = w.Write(checksumBytes)
		default:
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				name := strings.TrimPrefix(r.URL.Path, "/assets/")
				if b, ok := assets[name]; ok {
					_, _ = w.Write(b)
					return
				}
			}
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts, &latestHits
}

func newUpgradeTestServer(t *testing.T, releaseURL string, relaunchFn func() error) *Server {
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
		Env:            env,
		Version:        "3.0.0",
		Token:          "test-token-upgrade",
		CoreReleaseURL: releaseURL,
		RelaunchFn:     relaunchFn,
		Net: runtime.MarketplaceNet{
			OfficialIndexURL: "https://cdn.example.test/index.json",
			HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
				if rawURL == "https://cdn.example.test/index.json" {
					return []byte(`{"schema":1,"apps":{},"presets":{}}`), nil
				}
				resp, err := http.Get(rawURL)
				if err != nil {
					return nil, err
				}
				defer resp.Body.Close()
				if resp.StatusCode >= 400 {
					return nil, os.ErrNotExist
				}
				return io.ReadAll(resp.Body)
			},
		},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv
}

func TestHealthReportsRelaunchCapability(t *testing.T) {
	srvNil := newUpgradeTestServer(t, "", nil)
	code, resp, raw := doUpgradeJSONReq(t, srvNil, http.MethodGet, "/api/v1/health", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/health (nil RelaunchFn) status=%d body=%s", code, raw)
	}
	capsNil, ok := resp["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("health missing capabilities object: %s", raw)
	}
	if got, exists := capsNil["relaunch"].(bool); !exists || got {
		t.Fatalf("capabilities.relaunch (nil RelaunchFn) = %v (exists=%v), want false", capsNil["relaunch"], exists)
	}

	srvSet := newUpgradeTestServer(t, "", func() error { return nil })
	code, resp, raw = doUpgradeJSONReq(t, srvSet, http.MethodGet, "/api/v1/health", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/health (non-nil RelaunchFn) status=%d body=%s", code, raw)
	}
	capsSet, ok := resp["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("health missing capabilities object: %s", raw)
	}
	if got, exists := capsSet["relaunch"].(bool); !exists || !got {
		t.Fatalf("capabilities.relaunch (non-nil RelaunchFn) = %v (exists=%v), want true", capsSet["relaunch"], exists)
	}
}

func TestAsyncUpgradeStartStatusAndDeduplication(t *testing.T) {
	gate := make(chan struct{})
	started := make(chan struct{})
	ts, latestHits := newUpgradeMockReleaseServer(t, "v3.1.0", gate, started)
	srv := newUpgradeTestServer(t, ts.URL+"/latest", nil)

	// Missing confirm_owner must be rejected with NEEDS_OWNER.
	code, _, raw := doUpgradeJSONReq(t, srv, http.MethodPost, "/api/v1/updates/upgrade/start", map[string]any{})
	if code != http.StatusForbidden || !strings.Contains(raw, "NEEDS_OWNER") {
		t.Fatalf("POST upgrade/start without confirm_owner = (%d, %s), want 403 NEEDS_OWNER", code, raw)
	}

	// Start async upgrade job.
	code, startResp, raw := doUpgradeJSONReq(t, srv, http.MethodPost, "/api/v1/updates/upgrade/start", map[string]any{
		"confirm_owner": true,
	})
	if code != http.StatusOK {
		t.Fatalf("POST upgrade/start = (%d, %s), want 200", code, raw)
	}
	if got := startResp["state"]; got != "running" {
		t.Fatalf("upgrade/start state = %v, want running; body=%s", got, raw)
	}

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(gate)
		t.Fatalf("timed out waiting for mock release server to be hit")
	}

	// Verify status shape while running.
	code, statusResp, raw := doUpgradeJSONReq(t, srv, http.MethodGet, "/api/v1/updates/upgrade/status", nil)
	if code != http.StatusOK {
		close(gate)
		t.Fatalf("GET upgrade/status = (%d, %s), want 200", code, raw)
	}
	if got := statusResp["state"]; got != "running" {
		close(gate)
		t.Fatalf("upgrade/status state = %v, want running; body=%s", got, raw)
	}
	for _, field := range []string{"state", "stage", "message", "percent", "current_version", "latest_version", "desktop_upgraded", "error"} {
		if _, exists := statusResp[field]; !exists {
			t.Errorf("upgrade/status missing required field %q; body=%s", field, raw)
		}
	}

	// Calling start while already running must return the active job without starting a duplicate run.
	code, dupResp, raw := doUpgradeJSONReq(t, srv, http.MethodPost, "/api/v1/updates/upgrade/start", map[string]any{
		"confirm_owner": true,
	})
	if code != http.StatusOK {
		close(gate)
		t.Fatalf("duplicate POST upgrade/start = (%d, %s), want 200", code, raw)
	}
	if got := dupResp["state"]; got != "running" {
		close(gate)
		t.Fatalf("duplicate upgrade/start state = %v, want running; body=%s", got, raw)
	}
	if hits := latestHits.Load(); hits != 1 {
		close(gate)
		t.Fatalf("release server /latest hit count = %d, want 1 (no duplicate upgrade run)", hits)
	}

	// Release gate and wait for completion.
	close(gate)
	deadline := time.Now().Add(5 * time.Second)
	var finalResp map[string]any
	for time.Now().Before(deadline) {
		code, st, stRaw := doUpgradeJSONReq(t, srv, http.MethodGet, "/api/v1/updates/upgrade/status", nil)
		if code != http.StatusOK {
			t.Fatalf("GET upgrade/status during poll = (%d, %s), want 200", code, stRaw)
		}
		if st["state"] == "done" || st["state"] == "error" {
			finalResp = st
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalResp == nil {
		t.Fatalf("timed out waiting for async upgrade to complete")
	}
	if finalResp["state"] != "done" {
		t.Fatalf("final upgrade state = %v, want done; resp=%+v", finalResp["state"], finalResp)
	}
	if finalResp["percent"] != float64(100) {
		t.Errorf("final upgrade percent = %v, want 100", finalResp["percent"])
	}
	if finalResp["stage"] != "done" {
		t.Errorf("final upgrade stage = %v, want done", finalResp["stage"])
	}
	if finalResp["error"] != "" {
		t.Errorf("final upgrade error = %v, want empty string", finalResp["error"])
	}
}

func TestAsyncUpgradeStatusReportsErrorOnFailure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "release server failure", http.StatusInternalServerError)
	}))
	t.Cleanup(ts.Close)

	srv := newUpgradeTestServer(t, ts.URL+"/latest", nil)
	code, _, raw := doUpgradeJSONReq(t, srv, http.MethodPost, "/api/v1/updates/upgrade/start", map[string]any{
		"confirm_owner": true,
	})
	if code != http.StatusOK {
		t.Fatalf("POST upgrade/start = (%d, %s), want 200", code, raw)
	}

	deadline := time.Now().Add(5 * time.Second)
	var finalResp map[string]any
	for time.Now().Before(deadline) {
		_, st, _ := doUpgradeJSONReq(t, srv, http.MethodGet, "/api/v1/updates/upgrade/status", nil)
		if st["state"] == "done" || st["state"] == "error" {
			finalResp = st
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalResp == nil {
		t.Fatalf("timed out waiting for failing async upgrade")
	}
	if finalResp["state"] != "error" {
		t.Fatalf("final state = %v, want error; resp=%+v", finalResp["state"], finalResp)
	}
	errStr, _ := finalResp["error"].(string)
	if strings.TrimSpace(errStr) == "" {
		t.Fatalf("expected non-empty error string when upgrade fails, got %+v", finalResp)
	}
}

func TestAppRelaunchEndpoint(t *testing.T) {
	// Missing confirm_owner -> 403 NEEDS_OWNER.
	srvNil := newUpgradeTestServer(t, "", nil)
	code, _, raw := doUpgradeJSONReq(t, srvNil, http.MethodPost, "/api/v1/app/relaunch", map[string]any{})
	if code != http.StatusForbidden || !strings.Contains(raw, "NEEDS_OWNER") {
		t.Fatalf("POST app/relaunch without confirm_owner = (%d, %s), want 403 NEEDS_OWNER", code, raw)
	}

	// Nil RelaunchFn with confirm_owner -> UNSUPPORTED.
	code, _, raw = doUpgradeJSONReq(t, srvNil, http.MethodPost, "/api/v1/app/relaunch", map[string]any{
		"confirm_owner": true,
	})
	if code < 400 || !strings.Contains(raw, "UNSUPPORTED") {
		t.Fatalf("POST app/relaunch with nil RelaunchFn = (%d, %s), want error containing UNSUPPORTED", code, raw)
	}

	// Non-nil RelaunchFn invokes callback asynchronously and returns ok: true, relaunching: true.
	called := make(chan struct{})
	srvSet := newUpgradeTestServer(t, "", func() error {
		close(called)
		return nil
	})
	code, resp, raw := doUpgradeJSONReq(t, srvSet, http.MethodPost, "/api/v1/app/relaunch", map[string]any{
		"confirm_owner": true,
	})
	if code != http.StatusOK {
		t.Fatalf("POST app/relaunch = (%d, %s), want 200", code, raw)
	}
	if resp["ok"] != true || resp["relaunching"] != true {
		t.Fatalf("POST app/relaunch resp = %+v, want ok=true and relaunching=true", resp)
	}
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for RelaunchFn to be invoked asynchronously")
	}
}
