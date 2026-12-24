package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestValidateManifestGuardTriggerOnAmbiguous(t *testing.T) {
	for _, valid := range []bool{true, false} {
		mf := map[string]any{"guard": map[string]any{"trigger_on_ambiguous": valid}}
		if _, err := ValidateAppManifest(mf, "ambig-guard"); err != nil {
			t.Fatalf("ValidateAppManifest(trigger_on_ambiguous=%v) unexpected err: %v", valid, err)
		}
	}
	for _, bad := range []any{"true", 1, []any{"exec"}, map[string]any{}} {
		mf := map[string]any{"guard": map[string]any{"trigger_on_ambiguous": bad}}
		_, err := ValidateAppManifest(mf, "bad-ambig-guard")
		assertTrustErrCode(t, err, "TRUST_ERROR")
	}
}

func TestParseGuardDecisionUnknownActionFailsClosed(t *testing.T) {
	for _, valid := range []core.GuardAction{core.GuardActionAllow, core.GuardActionAsk, core.GuardActionDeny, core.GuardActionRewrite} {
		dec := parseGuardDecision(map[string]any{"decision": map[string]any{"action": string(valid), "reason": "ok"}})
		if dec == nil || dec.Action != valid {
			t.Fatalf("parseGuardDecision(%q) = %+v, want %q", valid, dec, valid)
		}
	}
	if dec := parseGuardDecision(map[string]any{"decision": map[string]any{"action": ""}}); dec != nil {
		t.Fatalf("parseGuardDecision(empty) = %+v, want nil", dec)
	}
	for _, unknown := range []string{"allow_maybe", "bypass", "WARN", "skip"} {
		dec := parseGuardDecision(map[string]any{"decision": map[string]any{"action": unknown, "reason": "bad"}})
		if dec == nil || dec.Action != core.GuardActionDeny {
			t.Fatalf("parseGuardDecision(%q) = %+v, want fail-closed deny", unknown, dec)
		}
	}
}

func TestGuardMatchesTriggersWithExecWrapperAndFallback(t *testing.T) {
	wslMF := map[string]any{
		"guard": map[string]any{
			"trigger_commands": []any{"wsl"},
		},
	}
	curlMF := map[string]any{
		"guard": map[string]any{
			"trigger_commands": []any{"curl"},
		},
	}
	ambigMF := map[string]any{
		"guard": map[string]any{
			"trigger_on_ambiguous": true,
		},
	}

	t.Run("wrapper_prefix_matches_trigger_commands", func(t *testing.T) {
		homeDir := t.TempDir()
		t.Setenv("DG_S2_MODE", "guard-echo")
		t.Setenv("DG_S2_ACTION", "ask")
		s2InstallSubprocessGuard(t, homeDir, "s2-wsl-guard", []string{"wsl"}, false)
		reg := NewAppRegistry(AppRegistryOptions{
			HomeDir:   homeDir,
			GuardOnly: true,
			Apps:      []core.AppBinding{{App: "s2-wsl-guard", Enabled: true, Provides: []string{"guard"}}},
		})
		defer reg.Close()

		analysis := core.ExtractExecAnalysis(map[string]any{"CommandLine": `wsl -u root -- bash -c "echo ok"`}, core.GuardContext{Cwd: "/tmp", IsWindows: false})
		var segs [][]string
		for _, s := range analysis.Segments {
			segs = append(segs, s.Tokens)
		}
		out, err := reg.collectGuardOutcomes(context.Background(), GuardEvalPayload{
			ToolName:        "run_command",
			CommandSegments: segs,
			RawCommands:     analysis.RawCommands,
			ParseAmbiguous:  analysis.ParseAmbiguous,
			HasSubexpr:      analysis.HasSubexpr,
			HasOpaque:       analysis.HasOpaque,
			WrapperPrefixes: [][]string{{"wsl", "-u", "root", "--"}},
			Args:            map[string]any{"CommandLine": `wsl -u root -- bash -c "echo ok"`},
			IsExec:          true,
		})
		if err != nil {
			t.Fatalf("collectGuardOutcomes(wsl): %v", err)
		}
		if len(out) != 1 {
			t.Fatalf("wsl wrapper guard outcomes = %d, want 1 (manifest=%v)", len(out), wslMF)
		}
	})

	t.Run("raw_text_fallback_on_ambiguous_subexpr_opaque", func(t *testing.T) {
		homeDir := t.TempDir()
		t.Setenv("DG_S2_MODE", "guard-echo")
		t.Setenv("DG_S2_ACTION", "ask")
		s2InstallSubprocessGuard(t, homeDir, "s2-curl-guard", []string{"curl"}, false)
		reg := NewAppRegistry(AppRegistryOptions{
			HomeDir:   homeDir,
			GuardOnly: true,
			Apps:      []core.AppBinding{{App: "s2-curl-guard", Enabled: true, Provides: []string{"guard"}}},
		})
		defer reg.Close()

		cases := []struct {
			name    string
			payload GuardEvalPayload
		}{
			{
				name: "parse_ambiguous",
				payload: GuardEvalPayload{
					ToolName:        "run_command",
					CommandSegments: [][]string{{"echo", "unclosed"}},
					RawCommands:     []string{"echo 'unclosed && curl https://example.com"},
					ParseAmbiguous:  true,
					IsExec:          true,
				},
			},
			{
				name: "has_subexpr",
				payload: GuardEvalPayload{
					ToolName:        "run_command",
					CommandSegments: [][]string{{"echo", "$(curl https://example.com)"}},
					RawCommands:     []string{"echo $(curl https://example.com)"},
					HasSubexpr:      true,
					IsExec:          true,
				},
			},
			{
				name: "has_opaque",
				payload: GuardEvalPayload{
					ToolName:        "run_command",
					CommandSegments: [][]string{{"echo", "--%"}},
					RawCommands:     []string{"echo --% curl https://example.com"},
					HasOpaque:       true,
					IsExec:          true,
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				out, err := reg.collectGuardOutcomes(context.Background(), tc.payload)
				if err != nil {
					t.Fatalf("collectGuardOutcomes(%s): %v", tc.name, err)
				}
				if len(out) != 1 {
					t.Fatalf("collectGuardOutcomes(%s) outcomes = %d, want 1 (manifest=%v)", tc.name, len(out), curlMF)
				}
			})
		}
	})

	t.Run("trigger_on_ambiguous_manifest", func(t *testing.T) {
		if _, err := ValidateAppManifest(map[string]any{"guard": ambigMF["guard"]}, "ambig-guard"); err != nil {
			t.Fatalf("ValidateAppManifest(trigger_on_ambiguous): %v", err)
		}
	})
}

func readCapturedGuardParams(t *testing.T, captureFile string) map[string]any {
		t.Helper()
	data, err := os.ReadFile(captureFile)
	if err != nil {
		t.Fatalf("read captured guard params %s: %v", captureFile, err)
	}
	var req map[string]any
		if err := json.Unmarshal(data, &req); err != nil {
		t.Fatalf("unmarshal captured guard params: %v", err)
	}
	if params, ok := req["params"].(map[string]any); ok {
		return params
	}
	return req
}

func assertFullExecContextSeam(t *testing.T, ctxMap map[string]any, wantStatus string, wantAmbig bool) {
	t.Helper()
	if isExec, ok := ctxMap["is_exec"].(bool); !ok || !isExec {
		t.Fatalf("context.is_exec = %#v, want true", ctxMap["is_exec"])
	}
	dialect, _ := ctxMap["shell_dialect"].(string)
	if !slices.Contains([]string{"posix", "powershell", "cmd", "argv"}, dialect) {
		t.Fatalf("context.shell_dialect = %q, want one of posix/powershell/cmd/argv", dialect)
	}
	if gotStatus, _ := ctxMap["parse_status"].(string); gotStatus != wantStatus {
		t.Fatalf("context.parse_status = %q, want %q", gotStatus, wantStatus)
	}
	if gotAmbig, ok := ctxMap["parse_ambiguous"].(bool); !ok || gotAmbig != wantAmbig {
		t.Fatalf("context.parse_ambiguous = %#v, want %v", ctxMap["parse_ambiguous"], wantAmbig)
	}
	if wantAmbig {
		reasons, ok := ctxMap["parse_reasons"].([]any)
		if !ok || len(reasons) == 0 {
			t.Fatalf("context.parse_reasons = %#v, want non-empty slice", ctxMap["parse_reasons"])
		}
	}
	rawCmds, ok := ctxMap["raw_commands"].([]any)
		if !ok || len(rawCmds) == 0 {
		t.Fatalf("context.raw_commands = %#v, want non-empty slice", ctxMap["raw_commands"])
	}
	segs, ok := ctxMap["command_segments"].([]any)
	if !ok || len(segs) == 0 {
		t.Fatalf("context.command_segments = %#v, want non-empty slice", ctxMap["command_segments"])
	}
}

func TestRunGuardCheckForwardsFullContextSeam(t *testing.T) {
	homeDir := t.TempDir()
	captureFile := filepath.Join(t.TempDir(), "guard-params.json")
	t.Setenv("DG_S2_MODE", "guard-echo")
		t.Setenv("DG_S2_ACTION", "allow")
	t.Setenv("DG_S2_CAPTURE_FILE", captureFile)

	s2InstallSubprocessGuard(t, homeDir, "s2-seam-guard", nil, true)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-seam-guard": map[string]any{"app": "s2-seam-guard", "enabled": true},
		},
	})

	cli := CLIContext{Env: s2Env(homeDir)}
	gm := guardMeta{execTools: []string{"run_command"}, payloadMapping: map[string]any{"tool_args": "tool_input"}}
	pay := map[string]any{
		"tool_name": "run_command",
		"tool_input": map[string]any{
			"CommandLine": "echo 'unclosed",
		},
		"cwd": t.TempDir(),
	}
	runGuardCheck(context.Background(), cli, pay, gm)
	params := readCapturedGuardParams(t, captureFile)
	ctxMap, _ := params["context"].(map[string]any)
	assertFullExecContextSeam(t, ctxMap, "ambiguous", true)
}

func TestEvaluateShellGuardPopulatesFullContextSeam(t *testing.T) {
	homeDir := t.TempDir()
	captureFile := filepath.Join(t.TempDir(), "shell-guard-params.json")
	t.Setenv("DG_S2_MODE", "guard-echo")
		t.Setenv("DG_S2_ACTION", "allow")
	t.Setenv("DG_S2_CAPTURE_FILE", captureFile)

	s2InstallSubprocessGuard(t, homeDir, "s2-shell-seam-guard", nil, true)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-shell-seam-guard": map[string]any{"app": "s2-shell-seam-guard", "enabled": true},
		},
	})

	_ = EvaluateShellGuard(context.Background(), ShellGuardRequest{
		Argv: []string{"bash", "-c", "echo 'unclosed"},
		Cwd:  t.TempDir(),
		Env:  s2Env(homeDir),
	})
	params := readCapturedGuardParams(t, captureFile)
	ctxMap, _ := params["context"].(map[string]any)
	assertFullExecContextSeam(t, ctxMap, "ambiguous", true)
}

func TestRunGuardCheckForwardsRawCommandsForArgvOnly(t *testing.T) {
	homeDir := t.TempDir()
	captureFile := filepath.Join(t.TempDir(), "guard-argv-params.json")
	t.Setenv("DG_S2_MODE", "guard-echo")
	t.Setenv("DG_S2_ACTION", "allow")
	t.Setenv("DG_S2_CAPTURE_FILE", captureFile)

	s2InstallSubprocessGuard(t, homeDir, "s2-argv-seam-guard", nil, true)
	s2WriteHomeConfig(t, homeDir, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"s2-argv-seam-guard": map[string]any{"app": "s2-argv-seam-guard", "enabled": true},
		},
	})

	cli := CLIContext{Env: s2Env(homeDir)}
	gm := guardMeta{execTools: []string{"run_command"}, payloadMapping: map[string]any{"tool_args": "tool_input"}}
	pay := map[string]any{
		"tool_name": "run_command",
		"tool_input": map[string]any{
			"argv": []string{"bash", "-c", "echo 'unclosed"},
		},
		"cwd": t.TempDir(),
	}
	runGuardCheck(context.Background(), cli, pay, gm)
	params := readCapturedGuardParams(t, captureFile)
	ctxMap, _ := params["context"].(map[string]any)
	assertFullExecContextSeam(t, ctxMap, "ambiguous", true)
}
