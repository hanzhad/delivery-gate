package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func installV4BarrierGuardApp(t *testing.T, homeDir, name string, scopes, barriers []string) {
	t.Helper()
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", appDir, err)
	}
	files := map[string]any{}
	writeHash := func(rel, content string) {
		fp := filepath.Join(appDir, rel)
		if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", fp, err)
		}
		h, err := SHA256File(fp)
		if err != nil {
			t.Fatalf("hash %s: %v", fp, err)
		}
		files[rel] = h
	}
	writeHash("AGENTS.md", "# "+name+"\n")
	mf := map[string]any{
		"schema":      1,
		"name":        name,
		"api_version": 1,
		"version":     "1.0.0",
		"provides":    []string{"guard"},
		"scopes":      scopes,
		"guard":       map[string]any{"barriers": barriers},
	}
	b, _ := json.Marshal(mf)
	writeHash("app.json", string(b))
	if _, err := UpdateAppsLock(homeDir, func(lock map[string]any) error {
		apps, _ := lock["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lock["apps"] = apps
		}
		apps[name] = map[string]any{
			"version": "1.0.0", "source": "official", "source_url": "", "platform": "any",
			"installed_at": "2026-12-21T00:00:00Z", "api_version": 1, "kind": "script",
			"entrypoint": "", "files": files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
}

func writeV4ProjectConfig(t *testing.T, projRoot, repo string, apps map[string]any, overrides []any) {
	t.Helper()
	dgDir := filepath.Join(projRoot, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	doc := map[string]any{
		"version":        4,
		"kind":           "repo",
		"repo":           repo,
		"default_branch": "main",
		"apps":           apps,
	}
	if len(overrides) > 0 {
		doc["overrides"] = overrides
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal v4 project config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dgDir, "config.json"), raw, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
}

func TestValidatePresetRejectsV3AndPRGateRequired(t *testing.T) {
	if err := validatePresetData(map[string]any{
		"version": 3,
		"apps":    map[string]any{"github": map[string]any{}},
	}); err == nil {
		t.Fatalf("validatePresetData accepted version 3, want error")
	}

	err := validatePresetData(map[string]any{
		"version":          4,
		"pr_gate_required": true,
		"apps":             map[string]any{"github": map[string]any{}},
	})
	if err == nil {
		t.Fatalf("validatePresetData accepted pr_gate_required, want migration error")
	}
	lo := strings.ToLower(err.Error())
	if !strings.Contains(lo, "pr_gate_required") && !strings.Contains(lo, "v4") && !strings.Contains(lo, "removed") {
		t.Errorf("validatePresetData(pr_gate_required) error = %q, want clear v4 migration error", err.Error())
	}

	if err := validatePresetData(map[string]any{
		"version": 4,
		"apps":    map[string]any{"github": map[string]any{}},
	}); err != nil {
		t.Fatalf("validatePresetData rejected valid v4 preset: %v", err)
	}
}

func TestRunGuardCheckV4ProjectWithoutHostBarrierAllowsLocalWrites(t *testing.T) {
	homeDir := t.TempDir()
	repoDir := t.TempDir()

	installTestApp(t, homeDir, "github", []string{"forge"}, "", "")
	installTestApp(t, homeDir, "check-run", []string{"reviewer"}, "", "")
	installTestGuardManifest(t, homeDir, "harness-exec", []string{"harness"}, map[string]any{
		"exec_tools":     []any{"run_command"},
		"mutating_tools": []any{"write_file", "edit_file"},
	})

	writeV4ProjectConfig(t, repoDir, "acme/demo", map[string]any{
		"github": map[string]any{},
		"ci":     map[string]any{"app": "check-run", "options": map[string]any{"require_ci": true}},
	}, nil)

	// Local checkout write must be allowed without host-barrier or pr_gate_required.
	writePay := `{"session_id":"s-local","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoDir, "main.go")) + `","Content":"package main\n"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repoDir, writePay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check local write rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "allow" {
		t.Fatalf("v4 project without host-barrier write_file = %v, want allow", res)
	}

	// Without engine-self-protection installed, S4 transitional !espInstalled fallback must NOT activate.
	homeWritePay := `{"session_id":"s-local","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(homeDir, "config.json")) + `","Content":"{}"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoDir, homeWritePay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check home write rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "allow" {
		t.Fatalf("v4 without engine-self-protection home write = %v, want allow (S4 fallback removed)", res)
	}
}

func TestRunGuardCheckV4ProjectOverrideDisablesProjectHostBarrier(t *testing.T) {
	homeDir := t.TempDir()
	repoDir := t.TempDir()

	installTestApp(t, homeDir, "github", []string{"forge"}, "", "")
	installV4BarrierGuardApp(t, homeDir, "host-barrier", []string{"global", "project"}, []string{"host_checkout_write"})
	installTestGuardManifest(t, homeDir, "harness-exec", []string{"harness"}, map[string]any{
		"exec_tools":     []any{"run_command"},
		"mutating_tools": []any{"write_file", "edit_file"},
	})

	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps":    map[string]any{},
	}); err != nil {
		t.Fatalf("SaveHomeConfig v4: %v", err)
	}

	writeV4ProjectConfig(t, repoDir, "acme/demo", map[string]any{
		"github":       map[string]any{},
		"host-barrier": map[string]any{},
	}, []any{
		map[string]any{
			"id":         "allow-host-edits-session",
			"scope":      map[string]any{"repo": "acme/demo", "session": "sess-allowed"},
			"apps":       map[string]any{"host-barrier": map[string]any{"enabled": false}},
			"reason":     "owner approved local hotfix",
			"expires_at": time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC).Add(24 * time.Hour).Format(time.RFC3339),
		},
	})

	// Non-matching session is still blocked by project-scoped host-barrier.
	otherPay := `{"session_id":"sess-other","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoDir, "main.go")) + `"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repoDir, otherPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check non-matching session rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "deny" {
		t.Fatalf("non-matching session write_file = %v, want deny", res)
	}

	// Matching session override disables project-scoped host-barrier and allows local write.
	allowedPay := `{"session_id":"sess-allowed","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoDir, "main.go")) + `"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoDir, allowedPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check matching session rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "allow" {
		t.Fatalf("matching session override on project host-barrier = %v, want allow", res)
	}
}

func TestRunGuardCheckV4ProjectOverrideCannotDisableGlobalBarriers(t *testing.T) {
	homeDir := t.TempDir()
	repoDir := t.TempDir()

	installTestApp(t, homeDir, "github", []string{"forge"}, "", "")
	installV4BarrierGuardApp(t, homeDir, "host-barrier", []string{"global", "project"}, []string{"host_checkout_write"})
	installV4BarrierGuardApp(t, homeDir, "engine-self-protection", []string{"global"}, []string{"engine_perimeter"})
	installTestGuardManifest(t, homeDir, "harness-exec", []string{"harness"}, map[string]any{
		"exec_tools":     []any{"run_command"},
		"mutating_tools": []any{"write_file", "edit_file"},
	})

	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps": map[string]any{
			"host-barrier":           map[string]any{"enabled": true},
			"engine-self-protection": map[string]any{"enabled": true},
		},
	}); err != nil {
		t.Fatalf("SaveHomeConfig v4: %v", err)
	}

	writeV4ProjectConfig(t, repoDir, "acme/demo", map[string]any{
		"github":       map[string]any{},
		"host-barrier": map[string]any{"enabled": false},
	}, []any{
		map[string]any{
			"id":         "try-disable-global-host-barrier",
			"scope":      map[string]any{"repo": "acme/demo", "session": "sess-override"},
			"apps":       map[string]any{"host-barrier": map[string]any{"enabled": false}},
			"reason":     "attempt to weaken global guard",
			"expires_at": time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC).Add(24 * time.Hour).Format(time.RFC3339),
		},
	})

	// Project override MUST NOT disable globally enabled host-barrier.
	hostWritePay := `{"session_id":"sess-override","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoDir, "main.go")) + `"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repoDir, hostWritePay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check global host-barrier rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "deny" {
		t.Fatalf("project override against global host-barrier = %v, want deny", res)
	}

	// Project override MUST NOT disable globally enabled engine-self-protection (home_dir).
	homeWritePay := `{"session_id":"sess-override","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(homeDir, "config.json")) + `"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoDir, homeWritePay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check global engine-self-protection home rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "deny" {
		t.Fatalf("project override against global engine-self-protection (home) = %v, want deny", res)
	}

	// Project override MUST NOT weaken globally enabled engine-self-protection (.delivery-gate/config.json).
	dgWritePay := `{"session_id":"sess-override","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoDir, ".delivery-gate", "config.json")) + `"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoDir, dgWritePay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check global engine-self-protection dg config rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] == "allow" {
		t.Fatalf("project override against global engine-self-protection (.delivery-gate/config.json) = %v, want ask or deny", res)
	}
}

func TestRunGuardCheckIgnoresDeliveryGateHomeParentAsProjectRoot(t *testing.T) {
	fakeHome := t.TempDir()
	homeDir := filepath.Join(fakeHome, ".delivery-gate")
	if err := os.MkdirAll(homeDir, 0o755); err != nil {
		t.Fatalf("mkdir homeDir: %v", err)
	}
	t.Setenv("DELIVERY_GATE_HOME", homeDir)
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	installTestApp(t, homeDir, "github", []string{"forge"}, "", "")
	installV4BarrierGuardApp(t, homeDir, "host-barrier", []string{"global", "project"}, []string{"host_checkout_write"})
	installTestGuardManifest(t, homeDir, "harness-exec", []string{"harness"}, map[string]any{
		"exec_tools":     []any{"run_command"},
		"mutating_tools": []any{"write_file", "edit_file"},
		"payload_mapping": map[string]any{
			"command_keys": []any{"CommandLine"},
			"path_keys":    []any{"Path"},
		},
	})

	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 4,
		"apps":    map[string]any{},
	}); err != nil {
		t.Fatalf("SaveHomeConfig v4: %v", err)
	}

	repoDir := filepath.Join(fakeHome, "projects", "my-repo")
	writeV4ProjectConfig(t, repoDir, "acme/demo", map[string]any{
		"github":       map[string]any{},
		"host-barrier": map[string]any{},
	}, nil)

	brainDir := filepath.Join(fakeHome, ".gemini", "antigravity", "brain", "conv")
	if err := os.MkdirAll(brainDir, 0o755); err != nil {
		t.Fatalf("mkdir brainDir: %v", err)
	}
	brainPlan := filepath.Join(brainDir, "plan.json")

	// Writing outside any project under $HOME must not load $HOME/.delivery-gate/config.json as a project config.
	brainPay := `{"session_id":"s-home","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(brainPlan) + `","Content":"{}"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ := newTestCLI(t, homeDir, repoDir, brainPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check home brain write rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "allow" {
		t.Fatalf("write to $HOME/.gemini/antigravity/brain/conv/plan.json = %v, want allow", res)
	}

	// Genuine project config under $HOME/projects/my-repo must still be discovered and enforced.
	repoPay := `{"session_id":"s-home","tool_name":"write_file","args":{"Path":"` + filepath.ToSlash(filepath.Join(repoDir, "main.go")) + `","Content":"package main\n"},"cwd":"` + filepath.ToSlash(repoDir) + `"}`
	cli, out, _ = newTestCLI(t, homeDir, repoDir, repoPay)
	if rc := RunGuardCLI(context.Background(), cli, []string{"check", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard check genuine project write rc=%d out=%s", rc, out.String())
	}
	if res := decodeCLIJSON(t, out); res["action"] != "deny" {
		t.Fatalf("write to genuine project under $HOME = %v, want deny", res)
	}
}

func TestLoadHomeConfigStripsUTF8BOM(t *testing.T) {
	homeDir := t.TempDir()
	payload := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"version":4,"apps":{}}`)...)
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), payload, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	hc, err := LoadHomeConfig(homeDir)
	if err != nil {
		t.Fatalf("LoadHomeConfig failed on UTF-8 BOM config.json: %v", err)
	}
	if hc.Version != 4 {
		t.Errorf("LoadHomeConfig BOM version = %d, want 4", hc.Version)
	}
}
