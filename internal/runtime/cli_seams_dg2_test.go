package runtime

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestGuardCheckScopeGlobalInvokesShellGuard(t *testing.T) {
	homeDir := t.TempDir()
	workDir := t.TempDir()
	s2InstallSubprocessGuard(t, homeDir, "alpha-guard", []string{"demo-cmd"}, false)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": 4,
		"apps": map[string]any{
			"alpha-guard": map[string]any{"enabled": true},
		},
	})

	extraJSON, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"rule_id":             "DEMO-1",
			"echelon":             "e2",
			"allow_override":      true,
			"allow_trust_persist": true,
			"supports_quarantine": true,
			"quarantine_target":   "clone",
			"trust_suggestion": map[string]any{
				"config_key":    "allowed_items",
				"op":            "append",
				"value":         "example/repo",
				"display_label": "Trust example/repo",
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal extra json: %v", err)
	}
	t.Setenv("DG_S2_MODE", "guard")
	t.Setenv("DG_S2_ACTION", "ask")
	t.Setenv("DG_S2_REASON", "owner approval needed")
	t.Setenv("DG_S2_EXTRA_JSON", string(extraJSON))

	payBytes, err := json.Marshal(map[string]any{
		"argv":           []string{"demo-cmd", "--flag"},
		"normalized_cmd": []string{"demo-cmd", "--flag"},
		"cwd":            filepath.ToSlash(workDir),
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	cli, out, errBuf := newTestCLI(t, homeDir, workDir, string(payBytes))
	rc := RunGuardCLI(context.Background(), cli, []string{"check", "--scope", "global", "--stdin-json"})
	if rc != 0 {
		t.Fatalf("guard check --scope global rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "ask" {
		t.Fatalf("action = %v, want ask (full=%v)", res["action"], res)
	}
	if !strings.Contains(strVal(res["reason"]), "owner approval needed") {
		t.Fatalf("reason = %q, want substring %q", strVal(res["reason"]), "owner approval needed")
	}
	matched := asStrSliceRT(res["matched_apps"])
	if !slices.Contains(matched, "alpha-guard") {
		t.Fatalf("matched_apps = %v, want to contain alpha-guard", matched)
	}
	rawMeta, ok := res["app_meta"].(map[string]any)
	if !ok {
		t.Fatalf("app_meta = %#v, want object map[string]GuardMetadata", res["app_meta"])
	}
	alphaRaw, ok := rawMeta["alpha-guard"]
	if !ok {
		t.Fatalf("app_meta missing alpha-guard key: %v", rawMeta)
	}
	alphaBytes, err := json.Marshal(alphaRaw)
	if err != nil {
		t.Fatalf("marshal app_meta[alpha-guard]: %v", err)
	}
	var gm GuardMetadata
	if err := json.Unmarshal(alphaBytes, &gm); err != nil {
		t.Fatalf("unmarshal GuardMetadata: %v", err)
	}
	if gm.RuleID != "DEMO-1" || gm.Echelon != "e2" {
		t.Errorf("metadata identity = (%q, %q), want (DEMO-1, e2)", gm.RuleID, gm.Echelon)
	}
	if !gm.AllowOverride || !gm.AllowTrustPersist || !gm.SupportsQuarantine || gm.QuarantineTarget != "clone" {
		t.Errorf("metadata flags = %+v, want override/persist/quarantine=clone", gm)
	}
	if gm.TrustSuggestion == nil || gm.TrustSuggestion.ConfigKey != "allowed_items" || gm.TrustSuggestion.Op != "append" || gm.TrustSuggestion.Value != "example/repo" {
		t.Errorf("metadata trust_suggestion = %+v, want allowed_items append example/repo", gm.TrustSuggestion)
	}
}

func TestGuardCheckScopeGlobalAllowWhenNoGlobalGuards(t *testing.T) {
	homeDir := t.TempDir()
	workDir := t.TempDir()
	pay := `{"argv":["echo","ok"],"cwd":"` + filepath.ToSlash(workDir) + `"}`
	cli, out, errBuf := newTestCLI(t, homeDir, workDir, pay)
	rc := RunGuardCLI(context.Background(), cli, []string{"check", "--scope", "global", "--stdin-json"})
	if rc != 0 {
		t.Fatalf("guard check --scope global rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "allow" {
		t.Fatalf("action = %v, want allow (full=%v)", res["action"], res)
	}
}

func TestCLIAppRunGlobalFlag(t *testing.T) {
	for _, flag := range []string{"--global", "-g"} {
		t.Run(flag, func(t *testing.T) {
			homeDir := t.TempDir()
			projRoot := t.TempDir()
			s2InstallSubprocessGuard(t, homeDir, "alpha-guard", []string{"demo-cmd"}, false)
			s2WriteHomeConfig(t, homeDir, map[string]any{
				"version": 4,
				"apps": map[string]any{
					"alpha-guard": map[string]any{
						"enabled": true,
						"options": map[string]any{
							"source_scope": "global",
							"mode":         "strict",
						},
					},
				},
			})
			writeTestProjectConfig(t, projRoot, "acme/demo", map[string]any{
				"alpha-guard": map[string]any{
					"enabled": true,
					"options": map[string]any{
						"source_scope": "project",
						"mode":         "weak",
					},
				},
			})
			t.Setenv("DG_S2_MODE", "action")

			cli, out, errBuf := newTestCLI(t, homeDir, projRoot, "")
			rc := RunAdminSubcommand(context.Background(), cli, "app", []string{"run", flag, "alpha-guard", "scan", "--json", "arg1"}, "")
			if rc != 0 {
				t.Fatalf("app run %s rc=%d out=%s err=%s", flag, rc, out.String(), errBuf.String())
			}
			res := decodeCLIJSON(t, out)
			if res["ok"] != true || res["app"] != "alpha-guard" || res["action"] != "scan" {
				t.Fatalf("app run %s result = %v", flag, res)
			}
			actionRes, ok := res["result"].(map[string]any)
			if !ok {
				t.Fatalf("result = %#v, want object", res["result"])
			}
			if gotRoot := strVal(actionRes["seen_project_root"]); gotRoot != "" {
				t.Errorf("seen_project_root = %q, want empty string when GlobalOnly=true", gotRoot)
			}
			seenOpts, _ := actionRes["seen_options"].(map[string]any)
			if seenOpts["source_scope"] != "global" || seenOpts["mode"] != "strict" {
				t.Errorf("seen_options = %v, want global/strict options only", seenOpts)
			}
			if gotArgs := asStrSliceRT(actionRes["seen_args"]); !slices.Equal(gotArgs, []string{"arg1"}) {
				t.Errorf("seen_args = %v, want [arg1]", gotArgs)
			}
		})
	}
}

func TestCLIConfigTrustAppendGlobal(t *testing.T) {
	homeDir := t.TempDir()
	workDir := t.TempDir()
	s2InstallSubprocessGuard(t, homeDir, "alpha-guard", []string{"demo-cmd"}, false)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": 4,
		"apps": map[string]any{
			"alpha-guard": map[string]any{
				"enabled": true,
				"options": map[string]any{
					"trusted_items": []any{"existing"},
				},
			},
		},
	})

	cli, out, errBuf := newTestCLI(t, homeDir, workDir, "")
	rc := RunAdminSubcommand(context.Background(), cli, "config", []string{
		"trust-append", "--global", "--app", "alpha-guard", "--key", "trusted_items", "--value", "added-one", "--json",
	}, "")
	if rc != 0 {
		t.Fatalf("config trust-append rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	res := decodeCLIJSON(t, out)
	if res["ok"] != true {
		t.Fatalf("config trust-append result = %v, want ok=true", res)
	}

	readTrusted := func() []string {
		t.Helper()
		hc := s2ReadHomeConfig(t, homeDir)
		apps, _ := hc["apps"].(map[string]any)
		ent, _ := apps["alpha-guard"].(map[string]any)
		opts, _ := ent["options"].(map[string]any)
		return asStrSliceRT(opts["trusted_items"])
	}
	if got := readTrusted(); !slices.Equal(got, []string{"existing", "added-one"}) {
		t.Fatalf("trusted_items after first append = %v, want [existing added-one]", got)
	}

	// Second append with same value deduplicates via UpdateGlobalAppOptionList.
	cli, out, errBuf = newTestCLI(t, homeDir, workDir, "")
	rc = RunAdminSubcommand(context.Background(), cli, "config", []string{
		"trust-append", "--global", "--app", "alpha-guard", "--key", "trusted_items", "--value", "added-one", "--json",
	}, "")
	if rc != 0 {
		t.Fatalf("config trust-append duplicate rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if got := readTrusted(); !slices.Equal(got, []string{"existing", "added-one"}) {
		t.Fatalf("trusted_items after duplicate append = %v, want [existing added-one]", got)
	}

	// Missing --global is rejected.
	cli, _, _ = newTestCLI(t, homeDir, workDir, "")
	rc = RunAdminSubcommand(context.Background(), cli, "config", []string{
		"trust-append", "--app", "alpha-guard", "--key", "trusted_items", "--value", "should-fail", "--json",
	}, "")
	if rc == 0 {
		t.Fatalf("config trust-append without --global returned rc=0, want non-zero")
	}
}