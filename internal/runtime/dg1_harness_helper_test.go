package runtime

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
)

type dg1HarnessCall struct {
	Method string         `json:"method"`
	Params map[string]any `json:"params"`
}

func TestDG1HarnessHelperProcess(t *testing.T) {
	if os.Getenv("DG_DG1_HARNESS_HELPER") != "1" {
		return
	}
	logPath := os.Getenv("DG_DG1_HARNESS_LOG")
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
			recBytes, _ := json.Marshal(dg1HarnessCall{Method: method, Params: params})
			f, fErr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if fErr == nil {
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
					"installed": true,
					"scope":     params["scope"],
				},
			})
		case "harness.uninstall":
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result": map[string]any{
					"uninstalled": true,
				},
			})
		case "harness.status":
			res := map[string]any{"installed": true}
			if raw := strings.TrimSpace(os.Getenv("DG_DG1_HARNESS_STATUS_JSON")); raw != "" {
				var parsed map[string]any
				if json.Unmarshal([]byte(raw), &parsed) == nil {
					res = parsed
				}
			}
			_ = enc.Encode(map[string]any{
				"api_version": 1,
				"id":          id,
				"ok":          true,
				"result":      res,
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

func installDG1HarnessApp(t *testing.T, homeDir, name string, scopes []string) map[string]any {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", appDir, err)
	}
	entry := "run.sh"
	script := "#!/bin/sh\nexec \"" + exe + "\" -test.run=^TestDG1HarnessHelperProcess$ \"$@\"\n"
	if goruntime.GOOS == "windows" {
		entry = "run.cmd"
		script = "@echo off\r\n\"" + exe + "\" -test.run=^TestDG1HarnessHelperProcess$ %*\r\n"
	}
	entryPath := filepath.Join(appDir, entry)
	if err := os.WriteFile(entryPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write %s: %v", entryPath, err)
	}
	entryHash, err := SHA256File(entryPath)
	if err != nil {
		t.Fatalf("hash %s: %v", entryPath, err)
	}
	mf := map[string]any{
		"schema":        1,
		"name":          name,
		"api_version":   1,
		"version":       "1.0.0",
		"kind":          "artifact",
		"entrypoint":    entry,
		"provides":      []string{"harness"},
		"scopes":        scopes,
		"capabilities":  []string{"global_rules_sync"},
		"env_allowlist": []string{"DG_DG1_HARNESS_HELPER", "DG_DG1_HARNESS_LOG", "DG_DG1_HARNESS_STATUS_JSON"},
	}
	mfBytes, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	mfPath := filepath.Join(appDir, "app.json")
	if err := os.WriteFile(mfPath, mfBytes, 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	mfHash, err := SHA256File(mfPath)
	if err != nil {
		t.Fatalf("hash app.json: %v", err)
	}
	return map[string]any{
		"version":      "1.0.0",
		"source":       "official",
		"source_url":   "",
		"platform":     "any",
		"installed_at": "2026-01-01T00:00:00Z",
		"api_version":  1,
		"kind":         "artifact",
		"entrypoint":   entry,
		"files": map[string]any{
			entry:      entryHash,
			"app.json": mfHash,
		},
	}
}

func readDG1HarnessCalls(t *testing.T, logPath string) []dg1HarnessCall {
	t.Helper()
	b, err := os.ReadFile(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read log %s: %v", logPath, err)
	}
	var out []dg1HarnessCall
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec dg1HarnessCall
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}
