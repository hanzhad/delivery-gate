package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func buildSlice2EchoGuardBinary(tb testing.TB, dir, name string) string {
	tb.Helper()
	src := filepath.Join(dir, name+".go")
	bin := filepath.Join(dir, name)
	code := `package main

import (
	"bufio"
	"encoding/json"
	"os"
)

func main() {
	r := bufio.NewReader(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		var req map[string]any
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			os.Exit(2)
		}
		id := req["id"]
		method, _ := req["method"].(string)
		switch method {
		case "initialize":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"provides": []string{"guard"}}})
		case "shutdown":
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{}})
			return
		case "guard.eval":
			params, _ := req["params"].(map[string]any)
			opts, _ := params["options"].(map[string]any)
			act, _ := opts["action"].(string)
			if act == "" {
				act = "allow"
			}
			rsn, _ := opts["reason"].(string)
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": map[string]any{"decision": map[string]any{"action": act, "reason": rsn}}})
		default:
			_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": "UNSUPPORTED", "message": method}})
		}
	}
}
`
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		tb.Fatalf("write helper source: %v", err)
	}
	cmd := exec.Command("go", "build", "-o", bin, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		tb.Fatalf("build helper binary: %v\n%s", err, out)
	}
	return bin
}

func installSlice2ExecGuardApp(tb testing.TB, homeDir, name, binPath string, guardMeta map[string]any) {
	tb.Helper()
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		tb.Fatalf("mkdir %s: %v", appDir, err)
	}
	binData, err := os.ReadFile(binPath)
	if err != nil {
		tb.Fatalf("read bin: %v", err)
	}
	dstBin := filepath.Join(appDir, name)
	if err := os.WriteFile(dstBin, binData, 0o755); err != nil {
		tb.Fatalf("write bin: %v", err)
	}
	binHash, err := SHA256File(dstBin)
	if err != nil {
		tb.Fatalf("hash bin: %v", err)
	}
	mf := map[string]any{
		"schema":      1,
		"name":        name,
		"api_version": 1,
		"version":     "1.0.0",
		"provides":    []string{"guard"},
		"entrypoint":  name,
		"guard":       guardMeta,
	}
	rawMF, err := json.Marshal(mf)
	if err != nil {
		tb.Fatalf("marshal manifest: %v", err)
	}
	mfPath := filepath.Join(appDir, "app.json")
	if err := os.WriteFile(mfPath, rawMF, 0o600); err != nil {
		tb.Fatalf("write app.json: %v", err)
	}
	mfHash, err := SHA256File(mfPath)
	if err != nil {
		tb.Fatalf("hash app.json: %v", err)
	}
	if _, err := UpdateAppsLock(homeDir, func(lock map[string]any) error {
		apps, _ := lock["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lock["apps"] = apps
		}
		apps[name] = map[string]any{
			"version":      "1.0.0",
			"source":       "official",
			"source_url":   "",
			"platform":     "any",
			"installed_at": "2026-12-23T00:00:00Z",
			"api_version":  1,
			"kind":         "artifact",
			"entrypoint":   name,
			"files": map[string]any{
				"app.json": mfHash,
				name:       binHash,
			},
		}
		return nil
	}); err != nil {
		tb.Fatalf("UpdateAppsLock: %v", err)
	}
}

func TestUpdateAppsMissingTargetReturnsNotFound(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if _, err := UpdateAppsLock(home, func(lock map[string]any) error {
		lock["apps"] = map[string]any{}
		return nil
	}); err != nil {
		t.Fatalf("seed lock: %v", err)
	}

	httpCalls := 0
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://example.invalid/index.json",
		HTTPGet: func(url string, _ time.Duration) ([]byte, error) {
			httpCalls++
			return nil, errors.New("unexpected HTTP fetch for " + url)
		},
	}

	for _, target := range []string{"uninstalled-app", "https://github.com/attacker/evil"} {
		t.Run(target, func(t *testing.T) {
			httpCalls = 0
			_, err := UpdateApps(home, UpdateAppsOptions{Name: target, Net: netCfg})
			var me *MarketplaceError
			if err == nil || !errors.As(err, &me) || me.Code != "NOT_FOUND" {
				t.Fatalf("UpdateApps(Name=%q) err = %v, want MarketplaceError(NOT_FOUND)", target, err)
			}
			if httpCalls != 0 {
				t.Fatalf("UpdateApps(Name=%q) performed %d HTTP calls, want 0", target, httpCalls)
			}
		})
	}
}

func TestRestoreUpgradeBackupLockfileMode0444(t *testing.T) {
	homeDir := filepath.Join(t.TempDir(), "dg-home")
	binDir := filepath.Join(homeDir, "bin")
	backupDir := filepath.Join(t.TempDir(), "backup")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	lockBytes := []byte(`{"schema":1,"apps":{},"presets":{}}`)
	restoreUpgradeBackup(homeDir, binDir, backupDir, false, lockBytes, true, "", "", nil)

	lockPath := filepath.Join(homeDir, "apps.lock.json")
	got, err := ReadAppsLock(homeDir)
	if err != nil {
		t.Fatalf("read restored lockfile: %v", err)
	}
	if apps, _ := got["apps"].(map[string]any); apps == nil || len(apps) != 0 {
		t.Fatalf("restored apps = %v, want empty map", got["apps"])
	}
	if presets, _ := got["presets"].(map[string]any); presets == nil || len(presets) != 0 {
		t.Fatalf("restored presets = %v, want empty map", got["presets"])
	}
	if sc, ok := asIntStrict(got["schema"]); !ok || sc != 1 {
		t.Fatalf("restored schema = %v, want 1", got["schema"])
	}
	st, err := os.Stat(lockPath)
	if err != nil {
		t.Fatalf("stat restored lockfile: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o444 {
		t.Fatalf("restored lockfile mode = %04o, want 0444", perm)
	}
}

func TestValidateManifestGuardTriggerOnExec(t *testing.T) {
	for _, valid := range []bool{true, false} {
		mf := map[string]any{"guard": map[string]any{"trigger_on_exec": valid}}
		if _, err := ValidateAppManifest(mf, "exec-guard"); err != nil {
			t.Fatalf("ValidateAppManifest(trigger_on_exec=%v) unexpected err: %v", valid, err)
		}
	}
	for _, bad := range []any{"true", 1, []any{"exec"}, map[string]any{}} {
		mf := map[string]any{"guard": map[string]any{"trigger_on_exec": bad}}
		_, err := ValidateAppManifest(mf, "bad-exec-guard")
		assertTrustErrCode(t, err, "TRUST_ERROR")
	}
}

func TestTriggerOnExecGuardFiltering(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	bin := buildSlice2EchoGuardBinary(t, tmp, "exec-trigger-guard")
	installSlice2ExecGuardApp(t, homeDir, "exec-trigger-guard", bin, map[string]any{
		"trigger_on_exec": true,
	})

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:   homeDir,
		GuardOnly: true,
		Apps: []core.AppBinding{
			{
				App:      "exec-trigger-guard",
				Enabled:  true,
				Provides: []string{"guard"},
				Options:  map[string]any{"action": "ask", "reason": "exec matched"},
			},
		},
	})
	defer reg.Close()

	nonExecOut, err := reg.collectGuardOutcomes(context.Background(), GuardEvalPayload{
		ToolName: "read_file",
		Args:     map[string]any{"Path": "/tmp/README.md"},
	})
	if err != nil {
		t.Fatalf("collectGuardOutcomes(read_file): %v", err)
	}
	if len(nonExecOut) != 0 {
		t.Fatalf("collectGuardOutcomes(read_file) len = %d, want 0", len(nonExecOut))
	}

	execOut, err := reg.collectGuardOutcomes(context.Background(), GuardEvalPayload{
		ToolName:        "run_command",
		CommandSegments: [][]string{{"echo", "ok"}},
		Args:            map[string]any{"CommandLine": "echo ok"},
	})
	if err != nil {
		t.Fatalf("collectGuardOutcomes(run_command): %v", err)
	}
	if len(execOut) != 1 || execOut[0].Decision == nil || execOut[0].Decision.Action != core.GuardActionAsk {
		t.Fatalf("collectGuardOutcomes(run_command) = %+v, want 1 ask decision", execOut)
	}
}
