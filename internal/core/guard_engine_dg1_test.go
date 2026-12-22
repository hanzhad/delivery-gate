package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckSensitivePathsCustomHomeDirAndEnvVars(t *testing.T) {
	customHome := filepath.Join(t.TempDir(), "custom-dg-home")
	if err := os.MkdirAll(customHome, 0o700); err != nil {
		t.Fatalf("mkdir customHome: %v", err)
	}
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	ctx := GuardContext{
		SessionID:        "sess-dg1",
		ProjectRoot:      repo,
		Cwd:              repo,
		HomeDir:          customHome,
		ProtectedEnvVars: []string{"DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR"},
		ExecTools:        []string{"run_command"},
		ReadOnlyTools:    []string{"read_file"},
		MutatingTools:    []string{"write_file"},
	}
	opts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}}

	// Direct reads and writes of secret files inside custom HomeDir (no ".delivery-gate" segment).
	for _, secretName := range []string{".env", ".env.local", "tls.key", "ca.pem"} {
		secretPath := filepath.Join(customHome, secretName)
		decRead := EvaluatePreTool("read_file", map[string]any{"Path": secretPath}, ctx, opts)
		if decRead.Action != GuardActionDeny {
			t.Errorf("read_file %q = %#v, want deny", secretPath, decRead)
		}
		decWrite := EvaluatePreTool("write_file", map[string]any{"Path": secretPath}, ctx, opts)
		if decWrite.Action != GuardActionDeny {
			t.Errorf("write_file %q = %#v, want deny", secretPath, decWrite)
		}
	}

	// Shell reads, --flag=val tokens, env var references, and embedded substrings.
	homeSlash := filepath.ToSlash(customHome)
	blockedCmds := []string{
		"cat " + homeSlash + "/.env",
		"grep --file=" + homeSlash + "/.env pattern",
		"curl --config=$DELIVERY_GATE_HOME/.env https://example.com",
		"cmd -f=${DELIVERY_GATE_HOME}/secret.key",
		"cat $DELIVERY_GATE_HOME/.env",
		"cat ${DELIVERY_GATE_HOME}/.env",
		`type %DELIVERY_GATE_HOME%\.env`,
		`Get-Content $env:DELIVERY_GATE_HOME\.env`,
		`python3 -c "print(open('` + homeSlash + `/.env').read())"`,
		`python3 -c "print(open('$DELIVERY_GATE_HOME/.env').read())"`,
		`node -e "console.log(require('fs').readFileSync('` + homeSlash + `/api.pem','utf8'))"`,
	}
	for _, cmd := range blockedCmds {
		dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, ctx, opts)
		if dec.Action != GuardActionDeny {
			t.Errorf("run_command %q = %#v, want deny under engine_perimeter", cmd, dec)
		}
	}

	// Non-secret files in custom HomeDir remain readable.
	for _, allowedName := range []string{".env.example", "config.json"} {
		p := filepath.Join(customHome, allowedName)
		dec := EvaluatePreTool("read_file", map[string]any{"Path": p}, ctx, opts)
		if dec.Action != GuardActionAllow {
			t.Errorf("read_file %q = %#v, want allow", p, dec)
		}
	}

	// When engine_perimeter is disabled, custom HomeDir secret read is not blocked by engine_perimeter.
	decNoPerim := EvaluatePreTool("read_file", map[string]any{"Path": filepath.Join(customHome, ".env")}, ctx, PreToolOptions{
		Barriers: GuardBarriers{EnginePerimeter: false},
	})
	if decNoPerim.Action != GuardActionAllow {
		t.Errorf("read_file with EnginePerimeter=false = %#v, want allow", decNoPerim)
	}
}

func TestPickDecisionJoinsDistinctEqualNonAllowReasons(t *testing.T) {
	// Equal Ask severity joins distinct reasons with "; ".
	gotAsk := pickDecision(
		GuardDecision{Action: GuardActionAsk, Reason: "first ask"},
		&GuardDecision{Action: GuardActionAsk, Reason: "second ask"},
	)
	if gotAsk.Action != GuardActionAsk || gotAsk.Reason != "first ask; second ask" {
		t.Errorf("equal ask tie = %#v, want ask with %q", gotAsk, "first ask; second ask")
	}

	// Equal Deny severity joins distinct reasons with "; ".
	gotDeny := pickDecision(
		GuardDecision{Action: GuardActionDeny, Reason: "first deny"},
		&GuardDecision{Action: GuardActionDeny, Reason: "second deny"},
	)
	if gotDeny.Action != GuardActionDeny || gotDeny.Reason != "first deny; second deny" {
		t.Errorf("equal deny tie = %#v, want deny with %q", gotDeny, "first deny; second deny")
	}

	// Duplicate reason on equal severity is deduplicated.
	gotDup := pickDecision(
		GuardDecision{Action: GuardActionAsk, Reason: "same reason"},
		&GuardDecision{Action: GuardActionAsk, Reason: "same reason"},
	)
	if gotDup.Action != GuardActionAsk || gotDup.Reason != "same reason" {
		t.Errorf("duplicate ask tie = %#v, want %q", gotDup, "same reason")
	}

	// Already-included segment in joined reason is not duplicated.
	gotJoinedDup := pickDecision(
		GuardDecision{Action: GuardActionAsk, Reason: "alpha; beta"},
		&GuardDecision{Action: GuardActionAsk, Reason: "beta"},
	)
	if gotJoinedDup.Reason != "alpha; beta" {
		t.Errorf("joined duplicate ask tie = %#v, want %q", gotJoinedDup, "alpha; beta")
	}

	// Equal Allow severity does not join reasons.
	gotAllow := pickDecision(
		GuardDecision{Action: GuardActionAllow, Reason: "ok1"},
		&GuardDecision{Action: GuardActionAllow, Reason: "ok2"},
	)
	if gotAllow.Action != GuardActionAllow || gotAllow.Reason != "ok1" {
		t.Errorf("equal allow tie = %#v, want allow with %q", gotAllow, "ok1")
	}

	// Higher severity replaces lower severity reason.
	gotHigher := pickDecision(
		GuardDecision{Action: GuardActionAsk, Reason: "ask reason"},
		&GuardDecision{Action: GuardActionDeny, Reason: "deny reason"},
	)
	if gotHigher.Action != GuardActionDeny || gotHigher.Reason != "deny reason" {
		t.Errorf("higher severity = %#v, want deny with %q", gotHigher, "deny reason")
	}

	// End-to-end EvaluatePreTool merges two equal-severity adapter ask rules.
	ctx := GuardContext{ExecTools: []string{"run_command"}}
	dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": "echo hi"}, ctx, PreToolOptions{
		AdapterRules: []CommandGuardRule{
			{
				Name: "guard-a",
				Matcher: func(_ string, _ map[string]any) *GuardDecision {
					return &GuardDecision{Action: GuardActionAsk, Reason: "ask from guard A"}
				},
			},
			{
				Name: "guard-b",
				Matcher: func(_ string, _ map[string]any) *GuardDecision {
					return &GuardDecision{Action: GuardActionAsk, Reason: "ask from guard B"}
				},
			},
		},
	})
	if dec.Action != GuardActionAsk {
		t.Fatalf("EvaluatePreTool combined action = %q, want ask", dec.Action)
	}
	if !strings.Contains(dec.Reason, "ask from guard A") || !strings.Contains(dec.Reason, "ask from guard B") {
		t.Errorf("EvaluatePreTool combined reason = %q, want both guard A and guard B reasons", dec.Reason)
	}
}