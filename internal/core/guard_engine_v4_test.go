package core

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestPreToolOptionsHasNoTransitionalConfigLoader(t *testing.T) {
	if _, has := reflect.TypeOf(PreToolOptions{}).FieldByName("ConfigLoader"); has {
		t.Errorf("PreToolOptions must not retain S4 transitional ConfigLoader field in v4")
	}
}

func TestEvaluatePreToolNoTransitionalBarrierFallback(t *testing.T) {
	repoDir := t.TempDir()
	homeDir := t.TempDir()
	stateDir := t.TempDir()
	enforceB := true

	baseCtx := GuardContext{
		SessionID:               "sess-v4",
		RootSessionID:           "root-v4",
		ProjectRoot:             repoDir,
		Cwd:                     repoDir,
		HomeDir:                 homeDir,
		StateDir:                stateDir,
		MutatingTools:           []string{"write_file", "edit_file"},
		CoordinatorBlockedTools: []string{"write_file"},
		ExecTools:               []string{"run_command"},
		ProtectedPaths:          []string{"**/secret.txt"},
	}

	noBarriers := PreToolOptions{
		Barriers:           GuardBarriers{},
		EnforceLayerB:      &enforceB,
		DeliveryGateAction: GuardActionAsk,
	}

	t.Run("host checkout writes allowed when HostCheckoutWrite barrier is false", func(t *testing.T) {
		dec := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(repoDir, "main.go"), "Content": "package main\n"}, baseCtx, noBarriers)
		if dec.Action != GuardActionAllow {
			t.Errorf("write_file with HostCheckoutWrite=false = %+v, want allow", dec)
		}

		decCmd := EvaluatePreTool("run_command", map[string]any{"CommandLine": "echo hi > main.go"}, baseCtx, noBarriers)
		if decCmd.Action != GuardActionAllow {
			t.Errorf("shell redirect with HostCheckoutWrite=false = %+v, want allow", decCmd)
		}

		withHost := noBarriers
		withHost.Barriers.HostCheckoutWrite = true
		decBlocked := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(repoDir, "main.go"), "Content": "package main\n"}, baseCtx, withHost)
		if decBlocked.Action != GuardActionDeny {
			t.Errorf("write_file with HostCheckoutWrite=true = %+v, want deny", decBlocked)
		}
	})

	t.Run("coordinator mutating tools allowed when CoordinatorMutating barrier is false", func(t *testing.T) {
		coordCtx := baseCtx
		coordCtx.IsCoordinator = true

		dec := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(repoDir, "main.go")}, coordCtx, noBarriers)
		if dec.Action != GuardActionAllow {
			t.Errorf("coordinator write_file with CoordinatorMutating=false = %+v, want allow", dec)
		}

		withCoord := noBarriers
		withCoord.Barriers.CoordinatorMutating = true
		decBlocked := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(repoDir, "main.go")}, coordCtx, withCoord)
		if decBlocked.Action != GuardActionDeny {
			t.Errorf("coordinator write_file with CoordinatorMutating=true = %+v, want deny", decBlocked)
		}
	})

	t.Run("engine perimeter allowed when EnginePerimeter barrier is false", func(t *testing.T) {
		decHome := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(homeDir, "config.json")}, baseCtx, noBarriers)
		if decHome.Action != GuardActionAllow {
			t.Errorf("home_dir write with EnginePerimeter=false = %+v, want allow", decHome)
		}

		decDG := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(repoDir, ".delivery-gate", "config.json")}, baseCtx, noBarriers)
		if decDG.Action != GuardActionAllow {
			t.Errorf(".delivery-gate/config.json write with EnginePerimeter=false = %+v, want allow", decDG)
		}

		decCLI := EvaluatePreTool("run_command", map[string]any{"CommandLine": "delivery-gate app install foo"}, baseCtx, noBarriers)
		if decCLI.Action != GuardActionAllow {
			t.Errorf("delivery-gate CLI with EnginePerimeter=false = %+v, want allow", decCLI)
		}

		decMCP := EvaluatePreTool("gate_config_set", map[string]any{"project_root": repoDir}, baseCtx, noBarriers)
		if decMCP.Action != GuardActionAllow {
			t.Errorf("gate_config_set with EnginePerimeter=false = %+v, want allow", decMCP)
		}

		withPerimeter := noBarriers
		withPerimeter.Barriers.EnginePerimeter = true
		if dec := EvaluatePreTool("write_file", map[string]any{"Path": filepath.Join(homeDir, "config.json")}, baseCtx, withPerimeter); dec.Action != GuardActionDeny {
			t.Errorf("home_dir write with EnginePerimeter=true = %+v, want deny", dec)
		}
		if dec := EvaluatePreTool("gate_config_set", map[string]any{"project_root": repoDir}, baseCtx, withPerimeter); dec.Action != GuardActionAsk {
			t.Errorf("gate_config_set with EnginePerimeter=true = %+v, want ask", dec)
		}
	})
}
