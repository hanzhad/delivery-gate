package core

import (
	"fmt"
	"strings"
	"testing"
)

func slice1GuardContext(t *testing.T) (GuardContext, PreToolOptions) {
	t.Helper()
	repo := t.TempDir()
	ctx := GuardContext{
		SessionID:     "sess-slice1",
		ProjectRoot:   repo,
		Cwd:           repo,
		MutatingTools: []string{"write_file", "edit_file"},
		ExecTools:     []string{"run_command"},
		ReadOnlyTools: []string{"read_file"},
	}
	opts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}}
	return ctx, opts
}

func TestSlice1ProtectedControlEnvVarsDenied(t *testing.T) {
	ctx, opts := slice1GuardContext(t)
	envVars := []string{
		"DELIVERY_GATE_RELEASE_URL",
		"DELIVERY_GATE_INDEX_URL",
		"DELIVERY_GATE_HOME",
	}

	for _, name := range envVars {
		t.Run(name+"/env_map_any", func(t *testing.T) {
			dec := EvaluatePreTool("run_command", map[string]any{
				"command": "delivery-gate app list",
				"env":     map[string]any{name: "http://example.invalid"},
			}, ctx, opts)
			if dec.Action != GuardActionDeny || !strings.Contains(strings.ToUpper(dec.Reason), name) {
				t.Errorf("args.env map[string]any %s = %#v, want deny mentioning %s", name, dec, name)
			}
		})

		t.Run(name+"/env_map_string", func(t *testing.T) {
			dec := EvaluatePreTool("run_command", map[string]any{
				"command": "delivery-gate app list",
				"env":     map[string]string{name: "/tmp/override"},
			}, ctx, opts)
			if dec.Action != GuardActionDeny || !strings.Contains(strings.ToUpper(dec.Reason), name) {
				t.Errorf("args.env map[string]string %s = %#v, want deny mentioning %s", name, dec, name)
			}
		})

		shellCases := []struct {
			label string
			cmd   string
		}{
			{"leading_assign", fmt.Sprintf("%s=http://example.invalid delivery-gate app list", name)},
			{"leading_assign_second", fmt.Sprintf("FOO=bar %s=/tmp/override delivery-gate app list", name)},
			{"builtin_export", fmt.Sprintf("export %s=http://example.invalid", name)},
			{"builtin_set", fmt.Sprintf("set %s=http://example.invalid", name)},
			{"builtin_unset", fmt.Sprintf("unset %s", name)},
			{"builtin_setx", fmt.Sprintf("setx %s http://example.invalid", name)},
			{"pwsh_env_assign", fmt.Sprintf("$env:%s='http://example.invalid'", name)},
			{"pwsh_env_braces", fmt.Sprintf("echo ${env:%s}", name)},
			{"pwsh_set_item", fmt.Sprintf("Set-Item Env:%s http://example.invalid", name)},
			{"pwsh_remove_item", fmt.Sprintf("Remove-Item Env:%s", name)},
			{"inline_python", fmt.Sprintf(`python3 -c "import os; os.environ['%s']='http://example.invalid'"`, name)},
			{"inline_node", fmt.Sprintf(`node -e "process.env.%s='http://example.invalid'"`, name)},
			{"inline_sh", fmt.Sprintf(`sh -c "%s=http://example.invalid delivery-gate app list"`, name)},
			{"inline_pwsh", fmt.Sprintf(`pwsh -Command "$env:%s='http://example.invalid'"`, name)},
		}

		for _, tc := range shellCases {
			t.Run(name+"/"+tc.label, func(t *testing.T) {
				dec := EvaluatePreTool("run_command", map[string]any{"command": tc.cmd}, ctx, opts)
				if dec.Action != GuardActionDeny || !strings.Contains(strings.ToUpper(dec.Reason), name) {
					t.Errorf("%s (%q) = %#v, want deny mentioning %s", tc.label, tc.cmd, dec, name)
				}
			})
		}
	}
}

func TestSlice1UpgradeCheckAllowed(t *testing.T) {
	ctx, opts := slice1GuardContext(t)
	allowCmds := []string{
		"delivery-gate upgrade --check",
		"delivery-gate upgrade -check",
		"delivery-gate upgrade --check=true",
		"delivery-gate upgrade -check=true",
		"delivery-gate upgrade --check --json",
		"delivery-gate upgrade --check --format json",
		"delivery-gate upgrade --check --format=text",
		"delivery-gate upgrade --check --offline",
		"delivery-gate upgrade --json --format json --offline --check",
		"delivery-gate upgrade -check --json --offline --format text",
		"delivery-gate upgrade --check=true --offline --json",
	}

	for _, cmd := range allowCmds {
		t.Run(cmd, func(t *testing.T) {
			dec := EvaluatePreTool("run_command", map[string]any{"command": cmd}, ctx, opts)
			if dec.Action != GuardActionAllow {
				t.Errorf("%q = %#v, want allow", cmd, dec)
			}
		})
	}
}

func TestSlice1MutatingUpgradeAndUpdateStayAsk(t *testing.T) {
	ctx, opts := slice1GuardContext(t)
	askCmds := []string{
		"delivery-gate upgrade",
		"delivery-gate upgrade --check=false",
		"delivery-gate upgrade -check=false",
		"delivery-gate upgrade --release-url https://example.invalid/release",
		"delivery-gate upgrade --check --release-url https://example.invalid/release",
		"delivery-gate upgrade --binary-only",
		"delivery-gate upgrade --check --binary-only",
		"delivery-gate upgrade --check --unknown-flag",
		"delivery-gate upgrade --check extra-arg",
		"delivery-gate upgrade --check --format",
		"delivery-gate update",
		"delivery-gate update --check",
		"delivery-gate app update",
		"delivery-gate app update demo",
		"delivery-gate preset update",
		"delivery-gate preset update base-security",
	}

	for _, cmd := range askCmds {
		t.Run(cmd, func(t *testing.T) {
			dec := EvaluatePreTool("run_command", map[string]any{"command": cmd}, ctx, opts)
			if dec.Action != GuardActionAsk {
				t.Errorf("%q = %#v, want ask", cmd, dec)
			}
		})
	}
}
