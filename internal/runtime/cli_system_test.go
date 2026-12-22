package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

)

func TestRunSetupDoctorAndUpgradeCLI(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	env := map[string]string{"DELIVERY_GATE_HOME": home}

	scriptBody := []byte("#!/bin/sh\necho ok\n")
	mfBytes, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "demo", "version": "1.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(scriptBody)},
	})
	idxBytes, _ := json.Marshal(map[string]any{
		"schema":       1,
		"default_apps": []any{"demo"},
		"apps": map[string]any{
			"demo": map[string]any{"version": "1.0.0", "manifest_url": "apps/demo/app.json", "manifest_sha256": shaHex(mfBytes)},
		},
	})
	relBytes, _ := json.Marshal(map[string]any{"tag_name": "v3.1.0", "assets": []any{}})
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":         idxBytes,
		"https://cdn.example.test/apps/demo/app.json": mfBytes,
		"https://cdn.example.test/apps/demo/run.sh":   scriptBody,
		"https://rel.example.test/latest":             relBytes,
	}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	var out, errBuf bytes.Buffer
	code := RunSetupCLI([]string{"--json"}, &out, &errBuf, SysCLIOptions{Env: env, Net: netCfg})
	if code != 0 || !strings.Contains(out.String(), `"demo"`) {
		t.Fatalf("RunSetupCLI = (code=%d, out=%q, err=%q)", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = RunSetupCLI([]string{"--offline", "--json"}, &out, &errBuf, SysCLIOptions{Env: env, Net: netCfg})
	if code != 7 {
		t.Errorf("RunSetupCLI --offline code = %d, want 7", code)
	}

	out.Reset()
	code = RunDoctorCLI([]string{"--json"}, &out, &errBuf, SysCLIOptions{Env: env})
	if code != 0 || !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("RunDoctorCLI clean = (code=%d, out=%q)", code, out.String())
	}

	// Valid 0600 global .env passes doctor; non-regular global .env fails with exit code 1.
	envFile := filepath.Join(home, ".env")
	if err := os.WriteFile(envFile, []byte("K=V\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	out.Reset()
	code = RunDoctorCLI([]string{"--json"}, &out, &errBuf, SysCLIOptions{Env: env})
	if code != 0 {
		t.Errorf("RunDoctorCLI with 0600 global .env code = %d, want 0", code)
	}
	_ = os.Remove(envFile)
	if err := os.Mkdir(envFile, 0o700); err != nil {
		t.Fatalf("mkdir .env: %v", err)
	}
	out.Reset()
	code = RunDoctorCLI([]string{"--json"}, &out, &errBuf, SysCLIOptions{Env: env})
	if code != 1 {
		t.Errorf("RunDoctorCLI with directory global .env code = %d, want 1", code)
	}
	_ = os.RemoveAll(envFile)

	// Upgrade --check (read-only A-12).
	out.Reset()
	code = RunUpgradeCLI([]string{"--check", "--release-url", "https://rel.example.test/latest", "--json"}, &out, &errBuf, SysCLIOptions{
		Env:            env,
		CurrentVersion: "3.0.0",
		Net:            netCfg,
	})
	if code != 0 || !strings.Contains(out.String(), `"update_available": true`) {
		t.Fatalf("RunUpgradeCLI --check = (code=%d, out=%q)", code, out.String())
	}
}

