package ux_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/shellharness/ux"
)

type fakeTrustMutator struct {
	called bool
	req    ux.TrustMutation
	res    ux.TrustMutationResult
	err    error
}

func (f *fakeTrustMutator) AddTrust(_ context.Context, req ux.TrustMutation) (ux.TrustMutationResult, error) {
	f.called = true
	f.req = req
	return f.res, f.err
}

type fakeQuarantineRunner struct {
	called bool
	req    ux.QuarantineRequest
	res    ux.QuarantineResult
	err    error
}

func (f *fakeQuarantineRunner) RunQuarantineClone(_ context.Context, req ux.QuarantineRequest) (ux.QuarantineResult, error) {
	f.called = true
	f.req = req
	return f.res, f.err
}

func envFromMap(m map[string]string) func(string) string {
	return func(k string) string {
		if m == nil {
			return ""
		}
		return m[k]
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe stdout: %v", err)
	}
	os.Stdout = w
	defer func() {
		os.Stdout = orig
		_ = r.Close()
	}()

	fn()

	_ = w.Close()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("read captured stdout: %v", err)
	}
	return buf.String()
}

func newPipeIO(t *testing.T, env map[string]string, forceNonInteractive bool) (ux.TerminalIO, *os.File, *os.File) {
	t.Helper()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		t.Fatalf("stderr pipe: %v", err)
	}
	t.Cleanup(func() {
		_ = inR.Close()
		_ = inW.Close()
		_ = errR.Close()
		_ = errW.Close()
	})
	return ux.TerminalIO{
		Stdin:               inR,
		Stderr:              errW,
		Env:                 envFromMap(env),
		ForceNonInteractive: forceNonInteractive,
	}, inW, errR
}

func readAllPipe(t *testing.T, w *os.File, r *os.File) string {
	t.Helper()
	_ = w.Close()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatalf("read pipe: %v", err)
	}
	return buf.String()
}

func TestExitCodeConstants(t *testing.T) {
	if ux.ExitBlockedInfra != 7 {
		t.Fatalf("ExitBlockedInfra = %d, want 7", ux.ExitBlockedInfra)
	}
	if ux.ExitGuardDeny != 77 {
		t.Fatalf("ExitGuardDeny = %d, want 77", ux.ExitGuardDeny)
	}
	if ux.ExitGuardAskNonTTY != 78 {
		t.Fatalf("ExitGuardAskNonTTY = %d, want 78", ux.ExitGuardAskNonTTY)
	}
	if ux.ExitUserAbort != 79 {
		t.Fatalf("ExitUserAbort = %d, want 79", ux.ExitUserAbort)
	}
	if ux.ExitInterrupted != 130 {
		t.Fatalf("ExitInterrupted = %d, want 130", ux.ExitInterrupted)
	}
}

func TestIsInteractiveNonTTYStreams(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	defer func() {
		_ = inR.Close()
		_ = inW.Close()
	}()
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	defer func() {
		_ = errR.Close()
		_ = errW.Close()
	}()

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open DevNull: %v", err)
	}
	defer func() { _ = devNull.Close() }()

	tmpFile, err := os.Create(filepath.Join(t.TempDir(), "file.txt"))
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer func() { _ = tmpFile.Close() }()

	cleanEnv := envFromMap(map[string]string{"TERM": "xterm-256color"})
	cases := []struct {
		name   string
		stdin  *os.File
		stderr *os.File
		env    func(string) string
	}{
		{name: "nil stdin", stdin: nil, stderr: errW, env: cleanEnv},
		{name: "nil stderr", stdin: inR, stderr: nil, env: cleanEnv},
		{name: "pipes", stdin: inR, stderr: errW, env: cleanEnv},
		{name: "devnull", stdin: devNull, stderr: devNull, env: cleanEnv},
		{name: "regular files", stdin: tmpFile, stderr: tmpFile, env: cleanEnv},
		{name: "CI=1", stdin: inR, stderr: errW, env: envFromMap(map[string]string{"CI": "1", "TERM": "xterm"})},
		{name: "CI=true", stdin: inR, stderr: errW, env: envFromMap(map[string]string{"CI": "true", "TERM": "xterm"})},
		{name: "TERM=dumb", stdin: inR, stderr: errW, env: envFromMap(map[string]string{"TERM": "dumb"})},
		{name: "DELIVERY_GATE_NON_INTERACTIVE=1", stdin: inR, stderr: errW, env: envFromMap(map[string]string{"DELIVERY_GATE_NON_INTERACTIVE": "1", "TERM": "xterm"})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if ux.IsInteractive(tc.stdin, tc.stderr, tc.env) {
				t.Fatalf("IsInteractive(%s) = true, want false", tc.name)
			}
		})
	}
}

func TestDecideAllowPassthrough(t *testing.T) {
	ioCfg, _, errR := newPipeIO(t, map[string]string{"TERM": "xterm"}, false)
	trust := &fakeTrustMutator{}
	quarantine := &fakeQuarantineRunner{}

	var outcome ux.DecisionOutcome
	stdout := captureStdout(t, func() {
		outcome = ux.Decide(context.Background(), ux.DecisionInput{
			Command: ux.ClassifiedCommand{
				Tool:       "git",
				Subcommand: "clone",
				Kind:       ux.KindGitClone,
				RawArgv:    []string{"git", "clone", "https://github.com/hanzhad/delivery-gate.git"},
				Target:     "https://github.com/hanzhad/delivery-gate.git",
			},
			Verdict: ux.GuardVerdict{Action: core.GuardActionAllow},
			IO:      ioCfg,
		}, ux.ActionPorts{Trust: trust, Quarantine: quarantine})
	})

	stderr := readAllPipe(t, ioCfg.Stderr, errR)
	if stdout != "" {
		t.Fatalf("stdout not empty: %q", stdout)
	}
	if stderr != "" {
		t.Fatalf("stderr not empty on allow: %q", stderr)
	}
	if outcome.Kind != ux.OutcomeExecNative {
		t.Fatalf("Kind = %q, want %q", outcome.Kind, ux.OutcomeExecNative)
	}
	if outcome.ExitCode != 0 {
		t.Fatalf("ExitCode = %d, want 0", outcome.ExitCode)
	}
	if outcome.ChosenAction != "allow" {
		t.Fatalf("ChosenAction = %q, want allow", outcome.ChosenAction)
	}
	if outcome.SuppressNestedGuard {
		t.Fatalf("SuppressNestedGuard = true on allow, want false")
	}
	if trust.called || quarantine.called {
		t.Fatalf("unexpected port call on allow: trust=%v quarantine=%v", trust.called, quarantine.called)
	}
}

func TestDecideInfraErrorFailClosed(t *testing.T) {
	ioCfg, _, errR := newPipeIO(t, map[string]string{"TERM": "xterm"}, false)
	trust := &fakeTrustMutator{}
	quarantine := &fakeQuarantineRunner{}

	var outcome ux.DecisionOutcome
	stdout := captureStdout(t, func() {
		outcome = ux.Decide(context.Background(), ux.DecisionInput{
			Command: ux.ClassifiedCommand{
				Tool:       "git",
				Subcommand: "clone",
				Kind:       ux.KindGitClone,
				Target:     "https://github.com/org/repo.git",
			},
			Verdict: ux.GuardVerdict{
				Action:     core.GuardActionDeny,
				GuardApp:   "untrusted-repo-guard",
				Code:       "BLOCKED_INFRA",
				Reason:     "guard timed out after 3500ms",
				InfraError: errors.New("deadline exceeded"),
			},
			IO: ioCfg,
		}, ux.ActionPorts{Trust: trust, Quarantine: quarantine})
	})

	stderr := readAllPipe(t, ioCfg.Stderr, errR)
	if stdout != "" {
		t.Fatalf("stdout not empty: %q", stdout)
	}
	if outcome.Kind != ux.OutcomeAbort || outcome.ExitCode != ux.ExitBlockedInfra {
		t.Fatalf("outcome = %+v, want abort/%d", outcome, ux.ExitBlockedInfra)
	}
	if outcome.ChosenAction != "infra_error" {
		t.Fatalf("ChosenAction = %q, want infra_error", outcome.ChosenAction)
	}
	if outcome.SuppressNestedGuard {
		t.Fatalf("SuppressNestedGuard = true on infra error, want false")
	}
	if !strings.Contains(stderr, "guard timed out") && !strings.Contains(stderr, "deadline exceeded") {
		t.Fatalf("stderr missing infra reason: %q", stderr)
	}
	if trust.called || quarantine.called {
		t.Fatalf("unexpected port call on infra error")
	}
}

func TestDecideNonTTYFailClosed(t *testing.T) {
	cases := []struct {
		name     string
		verdict  ux.GuardVerdict
		env      map[string]string
		force    bool
		wantCode int
		wantText string
	}{
		{
			name: "ask non-tty returns 78",
			verdict: ux.GuardVerdict{
				Action:   core.GuardActionAsk,
				GuardApp: "untrusted-repo-guard",
				Reason:   "untrusted owner example-org",
				TrustTarget: &ux.TrustTarget{
					App:     "untrusted-repo-guard",
					Option:  "trusted_owners",
					Entries: []string{"github.com/example-org"},
				},
			},
			env:      map[string]string{"TERM": "xterm-256color"},
			wantCode: ux.ExitGuardAskNonTTY,
			wantText: "untrusted-repo-guard",
		},
		{
			name: "deny non-tty returns 77",
			verdict: ux.GuardVerdict{
				Action:   core.GuardActionDeny,
				GuardApp: "host-node-guard",
				Reason:   "lifecycle scripts blocked",
			},
			env:      map[string]string{"TERM": "xterm-256color"},
			wantCode: ux.ExitGuardDeny,
			wantText: "host-node-guard",
		},
		{
			name: "HardBlock MAL-* returns 77",
			verdict: ux.GuardVerdict{
				Action:      core.GuardActionDeny,
				GuardApp:    "osv-pkg-guard",
				Reason:      "MAL-2026-0042 malicious package detected",
				AdvisoryIDs: []string{"MAL-2026-0042"},
				HardBlock:   true,
				Code:        "MALWARE",
			},
			env:      map[string]string{"TERM": "xterm-256color"},
			wantCode: ux.ExitGuardDeny,
			wantText: "MAL-2026-0042",
		},
		{
			name: "TAMPER_DETECTED hard block returns 77",
			verdict: ux.GuardVerdict{
				Action:    core.GuardActionDeny,
				Code:      "TAMPER_DETECTED",
				Reason:    "app checksum mismatch",
				HardBlock: true,
			},
			env:      map[string]string{"TERM": "xterm-256color"},
			wantCode: ux.ExitGuardDeny,
			wantText: "TAMPER_DETECTED",
		},
		{
			name: "engine_perimeter hard block returns 77",
			verdict: ux.GuardVerdict{
				Action:   core.GuardActionDeny,
				RuleName: "engine_perimeter",
				Reason:   "protected env tamper blocked",
			},
			env:      map[string]string{"TERM": "xterm-256color"},
			wantCode: ux.ExitGuardDeny,
			wantText: "protected env tamper",
		},
		{
			name: "ForceNonInteractive ask returns 78",
			verdict: ux.GuardVerdict{
				Action:   core.GuardActionAsk,
				GuardApp: "untrusted-repo-guard",
				Reason:   "owner not trusted",
			},
			env:      map[string]string{"TERM": "xterm-256color"},
			force:    true,
			wantCode: ux.ExitGuardAskNonTTY,
			wantText: "owner not trusted",
		},
		{
			name: "CI=1 ask returns 78",
			verdict: ux.GuardVerdict{
				Action:   core.GuardActionAsk,
				GuardApp: "osv-pkg-guard",
				Reason:   "advisory warning",
			},
			env:      map[string]string{"CI": "1", "TERM": "xterm"},
			wantCode: ux.ExitGuardAskNonTTY,
			wantText: "osv-pkg-guard",
		},
		{
			name: "TERM=dumb deny returns 77",
			verdict: ux.GuardVerdict{
				Action:   core.GuardActionDeny,
				GuardApp: "osv-pkg-guard",
				Reason:   "blocked package",
			},
			env:      map[string]string{"TERM": "dumb"},
			wantCode: ux.ExitGuardDeny,
			wantText: "blocked package",
		},
		{
			name: "DELIVERY_GATE_NON_INTERACTIVE=1 ask returns 78",
			verdict: ux.GuardVerdict{
				Action:   core.GuardActionAsk,
				GuardApp: "untrusted-repo-guard",
				Reason:   "approval required",
			},
			env:      map[string]string{"DELIVERY_GATE_NON_INTERACTIVE": "1", "TERM": "xterm"},
			wantCode: ux.ExitGuardAskNonTTY,
			wantText: "approval required",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ioCfg, inW, errR := newPipeIO(t, tc.env, tc.force)
			// Keep stdin open without writing any bytes: Decide must never block reading stdin.
			defer func() { _ = inW.Close() }()

			trust := &fakeTrustMutator{}
			quarantine := &fakeQuarantineRunner{}
			var outcome ux.DecisionOutcome
			stdout := captureStdout(t, func() {
				outcome = ux.Decide(context.Background(), ux.DecisionInput{
					Command: ux.ClassifiedCommand{
						Tool:       "git",
						Subcommand: "clone",
						Kind:       ux.KindGitClone,
						RawArgv:    []string{"git", "clone", "https://github.com/example-org/repo.git"},
						Target:     "https://github.com/example-org/repo.git",
					},
					Verdict: tc.verdict,
					IO:      ioCfg,
				}, ux.ActionPorts{Trust: trust, Quarantine: quarantine})
			})
			stderr := readAllPipe(t, ioCfg.Stderr, errR)

			if stdout != "" {
				t.Fatalf("stdout not empty: %q", stdout)
			}
			if outcome.Kind != ux.OutcomeAbort || outcome.ExitCode != tc.wantCode {
				t.Fatalf("outcome = %+v, want abort/%d", outcome, tc.wantCode)
			}
			if outcome.ChosenAction != "non_tty_abort" {
				t.Fatalf("ChosenAction = %q, want non_tty_abort", outcome.ChosenAction)
			}
			if outcome.SuppressNestedGuard {
				t.Fatalf("SuppressNestedGuard = true on non-tty abort, want false")
			}
			if !strings.Contains(stderr, tc.wantText) {
				t.Fatalf("stderr %q does not contain %q", stderr, tc.wantText)
			}
			if trust.called || quarantine.called {
				t.Fatalf("ports must not be called in non-tty mode: trust=%v quarantine=%v", trust.called, quarantine.called)
			}
		})
	}
}
