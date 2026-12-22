//go:build linux

package ux_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/shellharness/ux"
)

const (
	tiocsptlck = 0x40045431
	tiocgptn   = 0x80045430
)

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), tiocsptlck, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = m.Close()
		t.Fatalf("TIOCSPTLCK: %v", errno)
	}
	var ptn uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), tiocgptn, uintptr(unsafe.Pointer(&ptn))); errno != 0 {
		_ = m.Close()
		t.Fatalf("TIOCGPTN: %v", errno)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptn)
	s, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = m.Close()
		t.Fatalf("open %s: %v", slavePath, err)
	}
	t.Cleanup(func() {
		_ = s.Close()
		_ = m.Close()
	})
	return m, s
}

func runInteractiveDecide(
	t *testing.T,
	ctx context.Context,
	in ux.DecisionInput,
	ports ux.ActionPorts,
	input string,
	closeMasterImmediately bool,
) (ux.DecisionOutcome, string, string) {
	t.Helper()
	master, slave := openPTY(t)
	in.IO.Stdin = slave
	in.IO.Stderr = slave
	if in.IO.Env == nil {
		in.IO.Env = envFromMap(map[string]string{"TERM": "xterm-256color"})
	}

	var stderrBuf bytes.Buffer
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		tmp := make([]byte, 1024)
		for {
			n, err := master.Read(tmp)
			if n > 0 {
				stderrBuf.Write(tmp[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	var outcome ux.DecisionOutcome
	var stdout string
	done := make(chan struct{})
	go func() {
		defer close(done)
		stdout = captureStdout(t, func() {
			outcome = ux.Decide(ctx, in, ports)
		})
	}()

	if closeMasterImmediately {
		_ = master.Close()
	} else if input != "" {
		// Give Decide a brief moment to render the prompt before feeding input.
		time.Sleep(25 * time.Millisecond)
		if _, err := io.WriteString(master, input); err != nil {
			t.Fatalf("write pty input: %v", err)
		}
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = master.Close()
		t.Fatalf("ux.Decide timed out waiting for interactive decision")
	}
	_ = slave.Close()
	_ = master.Close()
	select {
	case <-doneRead:
	case <-time.After(1 * time.Second):
	}
	return outcome, stdout, stderrBuf.String()
}

func TestIsInteractiveWithRealPTY(t *testing.T) {
	_, slave := openPTY(t)
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer func() {
		_ = inR.Close()
		_ = inW.Close()
	}()

	if !ux.IsInteractive(slave, slave, envFromMap(map[string]string{"TERM": "xterm-256color"})) {
		t.Fatalf("IsInteractive(pty, pty, clean env) = false, want true")
	}
	for _, tc := range []struct {
		name   string
		stdin  *os.File
		stderr *os.File
		env    map[string]string
	}{
		{"piped stdin", inR, slave, map[string]string{"TERM": "xterm"}},
		{"piped stderr", slave, inW, map[string]string{"TERM": "xterm"}},
		{"CI=1", slave, slave, map[string]string{"CI": "1", "TERM": "xterm"}},
		{"CI=true", slave, slave, map[string]string{"CI": "true", "TERM": "xterm"}},
		{"TERM=dumb", slave, slave, map[string]string{"TERM": "dumb"}},
		{"DELIVERY_GATE_NON_INTERACTIVE=1", slave, slave, map[string]string{"DELIVERY_GATE_NON_INTERACTIVE": "1", "TERM": "xterm"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ux.IsInteractive(tc.stdin, tc.stderr, envFromMap(tc.env)) {
				t.Fatalf("IsInteractive(%s) = true, want false", tc.name)
			}
		})
	}
}

func TestDecideInteractiveAbortVariants(t *testing.T) {
	base := ux.DecisionInput{
		Command: ux.ClassifiedCommand{
			Tool:       "git",
			Subcommand: "clone",
			Kind:       ux.KindGitClone,
			RawArgv:    []string{"git", "clone", "https://github.com/org/repo.git"},
			Target:     "https://github.com/org/repo.git",
		},
		Verdict: ux.GuardVerdict{
			Action:   core.GuardActionAsk,
			GuardApp: "untrusted-repo-guard",
			Reason:   "untrusted owner org",
			TrustTarget: &ux.TrustTarget{
				App:     "untrusted-repo-guard",
				Option:  "trusted_owners",
				Entries: []string{"github.com/org"},
			},
		},
	}

	cases := []struct {
		name     string
		input    string
		closeEOF bool
	}{
		{name: "choice 1 abort", input: "1\n"},
		{name: "empty enter defaults to abort", input: "\n"},
		{name: "alias a", input: "a\n"},
		{name: "alias q", input: "q\n"},
		{name: "eof aborts", closeEOF: true},
		{name: "3 invalid inputs abort", input: "x\ny\nz\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trust := &fakeTrustMutator{}
			quarantine := &fakeQuarantineRunner{}
			outcome, stdout, _ := runInteractiveDecide(t, context.Background(), base, ux.ActionPorts{
				Trust:      trust,
				Quarantine: quarantine,
			}, tc.input, tc.closeEOF)

			if stdout != "" {
				t.Fatalf("stdout not empty: %q", stdout)
			}
			if outcome.Kind != ux.OutcomeAbort || outcome.ExitCode != ux.ExitUserAbort {
				t.Fatalf("outcome = %+v, want abort/%d", outcome, ux.ExitUserAbort)
			}
			if outcome.ChosenAction != "abort" {
				t.Fatalf("ChosenAction = %q, want abort", outcome.ChosenAction)
			}
			if outcome.SuppressNestedGuard {
				t.Fatalf("SuppressNestedGuard = true, want false")
			}
			if trust.called || quarantine.called {
				t.Fatalf("unexpected port call on abort")
			}
		})
	}
}

func TestDecideInteractiveContextCanceledReturns130(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()

	outcome, stdout, _ := runInteractiveDecide(t, ctx, ux.DecisionInput{
		Command: ux.ClassifiedCommand{
			Tool:       "git",
			Subcommand: "clone",
			Kind:       ux.KindGitClone,
			Target:     "https://github.com/org/repo.git",
		},
		Verdict: ux.GuardVerdict{
			Action:   core.GuardActionAsk,
			GuardApp: "untrusted-repo-guard",
			Reason:   "untrusted owner",
		},
	}, ux.ActionPorts{}, "", false)

	if stdout != "" {
		t.Fatalf("stdout not empty: %q", stdout)
	}
	if outcome.Kind != ux.OutcomeAbort || outcome.ExitCode != ux.ExitInterrupted {
		t.Fatalf("outcome = %+v, want abort/%d", outcome, ux.ExitInterrupted)
	}
	if outcome.ChosenAction != "interrupted" {
		t.Fatalf("ChosenAction = %q, want interrupted", outcome.ChosenAction)
	}
}

func TestDecideInteractiveSuppressNestedGuardMatrix(t *testing.T) {
	cases := []struct {
		name         string
		cmd          ux.ClassifiedCommand
		trustTarget  *ux.TrustTarget
		choice       string
		wantAction   string
		wantSuppress bool
		wantTrust    bool
	}{
		{
			name: "gh repo clone continue once suppresses nested guard",
			cmd: ux.ClassifiedCommand{
				Tool:       "gh",
				Subcommand: "repo clone",
				Kind:       ux.KindGHRepoClone,
				Target:     "org/repo",
			},
			trustTarget: &ux.TrustTarget{
				App:     "untrusted-repo-guard",
				Option:  "trusted_owners",
				Entries: []string{"github.com/org"},
			},
			choice:       "3\n",
			wantAction:   "continue_once",
			wantSuppress: true,
		},
		{
			name: "gh repo clone trust and continue suppresses nested guard",
			cmd: ux.ClassifiedCommand{
				Tool:       "gh",
				Subcommand: "repo clone",
				Kind:       ux.KindGHRepoClone,
				Target:     "org/repo",
			},
			trustTarget: &ux.TrustTarget{
				App:     "untrusted-repo-guard",
				Option:  "trusted_owners",
				Entries: []string{"github.com/org"},
			},
			choice:       "4\n",
			wantAction:   "trust_and_continue",
			wantSuppress: true,
			wantTrust:    true,
		},
		{
			name: "git clone continue once does not suppress nested guard",
			cmd: ux.ClassifiedCommand{
				Tool:       "git",
				Subcommand: "clone",
				Kind:       ux.KindGitClone,
				Target:     "https://github.com/org/repo.git",
			},
			trustTarget: &ux.TrustTarget{
				App:     "untrusted-repo-guard",
				Option:  "trusted_owners",
				Entries: []string{"github.com/org"},
			},
			choice:       "3\n",
			wantAction:   "continue_once",
			wantSuppress: false,
		},
		{
			name: "git clone trust and continue does not suppress nested guard",
			cmd: ux.ClassifiedCommand{
				Tool:       "git",
				Subcommand: "clone",
				Kind:       ux.KindGitClone,
				Target:     "https://github.com/org/repo.git",
			},
			trustTarget: &ux.TrustTarget{
				App:     "untrusted-repo-guard",
				Option:  "trusted_owners",
				Entries: []string{"github.com/org"},
			},
			choice:       "4\n",
			wantAction:   "trust_and_continue",
			wantSuppress: false,
			wantTrust:    true,
		},
		{
			name: "git submodule continue once does not suppress nested guard",
			cmd: ux.ClassifiedCommand{
				Tool:       "git",
				Subcommand: "submodule add",
				Kind:       ux.KindGitSubmodule,
				Target:     "https://github.com/org/sub.git",
			},
			choice:       "2\n",
			wantAction:   "continue_once",
			wantSuppress: false,
		},
		{
			name: "npm install trust and continue does not suppress nested guard",
			cmd: ux.ClassifiedCommand{
				Tool:       "npm",
				Subcommand: "install",
				Kind:       ux.KindPkgInstall,
				Target:     "left-pad",
			},
			trustTarget: &ux.TrustTarget{
				App:     "osv-pkg-guard",
				Option:  "allowlisted_packages",
				Entries: []string{"npm:left-pad"},
			},
			choice:       "3\n",
			wantAction:   "trust_and_continue",
			wantSuppress: false,
			wantTrust:    true,
		},
		{
			name: "pip install continue once does not suppress nested guard",
			cmd: ux.ClassifiedCommand{
				Tool:       "pip",
				Subcommand: "install",
				Kind:       ux.KindPkgInstall,
				Target:     "requests",
			},
			choice:       "2\n",
			wantAction:   "continue_once",
			wantSuppress: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trust := &fakeTrustMutator{
				res: ux.TrustMutationResult{Added: []string{"ok"}, ConfigPath: "/tmp/config.json"},
			}
			quarantine := &fakeQuarantineRunner{}
			verdict := ux.GuardVerdict{
				Action:      core.GuardActionAsk,
				GuardApp:    "untrusted-repo-guard",
				Reason:      "requires approval",
				TrustTarget: tc.trustTarget,
			}
			if tc.trustTarget != nil {
				verdict.GuardApp = tc.trustTarget.App
			}

			outcome, stdout, _ := runInteractiveDecide(t, context.Background(), ux.DecisionInput{
				Command: tc.cmd,
				Verdict: verdict,
			}, ux.ActionPorts{
				Trust:      trust,
				Quarantine: quarantine,
			}, tc.choice, false)

			if stdout != "" {
				t.Fatalf("stdout not empty: %q", stdout)
			}
			if outcome.Kind != ux.OutcomeExecNative || outcome.ExitCode != 0 {
				t.Fatalf("outcome = %+v, want exec_native/0", outcome)
			}
			if outcome.ChosenAction != tc.wantAction {
				t.Fatalf("ChosenAction = %q, want %q", outcome.ChosenAction, tc.wantAction)
			}
			if outcome.SuppressNestedGuard != tc.wantSuppress {
				t.Fatalf("SuppressNestedGuard = %v, want %v", outcome.SuppressNestedGuard, tc.wantSuppress)
			}
			if trust.called != tc.wantTrust {
				t.Fatalf("trust.called = %v, want %v", trust.called, tc.wantTrust)
			}
			if tc.wantTrust {
				if !trust.req.ConfirmOwner {
					t.Fatalf("trust.req.ConfirmOwner = false, want true")
				}
				if trust.req.App != tc.trustTarget.App || trust.req.Option != tc.trustTarget.Option {
					t.Fatalf("unexpected trust mutation target: %+v", trust.req)
				}
			}
		})
	}
}

func TestDecideInteractiveTrustTargetValidation(t *testing.T) {
	cases := []struct {
		name   string
		target *ux.TrustTarget
	}{
		{name: "empty app", target: &ux.TrustTarget{App: "", Option: "trusted_owners", Entries: []string{"github.com/org"}}},
		{name: "empty option", target: &ux.TrustTarget{App: "untrusted-repo-guard", Option: "", Entries: []string{"github.com/org"}}},
		{name: "empty entries", target: &ux.TrustTarget{App: "untrusted-repo-guard", Option: "trusted_owners", Entries: nil}},
		{name: "whitespace entries", target: &ux.TrustTarget{App: "untrusted-repo-guard", Option: "trusted_owners", Entries: []string{"   "}}},
		{name: "disallowed host-node-guard", target: &ux.TrustTarget{App: "host-node-guard", Option: "trusted_owners", Entries: []string{"github.com/org"}}},
		{name: "mismatched app/option pair", target: &ux.TrustTarget{App: "untrusted-repo-guard", Option: "allowlisted_packages", Entries: []string{"npm:foo"}}},
		{name: "unknown app", target: &ux.TrustTarget{App: "evil-app", Option: "trusted_owners", Entries: []string{"github.com/org"}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			trust := &fakeTrustMutator{}
			quarantine := &fakeQuarantineRunner{}
			// With Abort(1), Quarantine(2), Continue(3), option 4 must NOT exist.
			outcome, stdout, stderr := runInteractiveDecide(t, context.Background(), ux.DecisionInput{
				Command: ux.ClassifiedCommand{
					Tool:       "git",
					Subcommand: "clone",
					Kind:       ux.KindGitClone,
					Target:     "https://github.com/org/repo.git",
				},
				Verdict: ux.GuardVerdict{
					Action:      core.GuardActionAsk,
					GuardApp:    tc.target.App,
					Reason:      "needs approval",
					TrustTarget: tc.target,
				},
			}, ux.ActionPorts{
				Trust:      trust,
				Quarantine: quarantine,
			}, "4\n4\n4\n", false)

			if stdout != "" {
				t.Fatalf("stdout not empty: %q", stdout)
			}
			if strings.Contains(stderr, "Trust & Continue") {
				t.Fatalf("Trust & Continue should be omitted for %s, stderr=%q", tc.name, stderr)
			}
			if trust.called {
				t.Fatalf("AddTrust must not be called for invalid target %s", tc.name)
			}
			if outcome.Kind != ux.OutcomeAbort || outcome.ExitCode != ux.ExitUserAbort {
				t.Fatalf("outcome = %+v, want abort/%d", outcome, ux.ExitUserAbort)
			}
		})
	}
}

func TestDecideInteractiveTrustAndQuarantineErrorsNeverExecNative(t *testing.T) {
	t.Run("AddTrust infra error returns 7", func(t *testing.T) {
		trust := &fakeTrustMutator{err: errors.New("TAMPER_DETECTED: lockfile tampered")}
		outcome, stdout, _ := runInteractiveDecide(t, context.Background(), ux.DecisionInput{
			Command: ux.ClassifiedCommand{
				Tool:       "git",
				Subcommand: "clone",
				Kind:       ux.KindGitClone,
				Target:     "https://github.com/org/repo.git",
			},
			Verdict: ux.GuardVerdict{
				Action:   core.GuardActionAsk,
				GuardApp: "untrusted-repo-guard",
				Reason:   "untrusted owner",
				TrustTarget: &ux.TrustTarget{
					App:     "untrusted-repo-guard",
					Option:  "trusted_owners",
					Entries: []string{"github.com/org"},
				},
			},
		}, ux.ActionPorts{Trust: trust}, "3\n", false)

		if stdout != "" {
			t.Fatalf("stdout not empty: %q", stdout)
		}
		if outcome.Kind != ux.OutcomeAbort || outcome.ExitCode != ux.ExitBlockedInfra {
			t.Fatalf("outcome = %+v, want abort/%d", outcome, ux.ExitBlockedInfra)
		}
	})

	t.Run("AddTrust config error returns 1", func(t *testing.T) {
		trust := &fakeTrustMutator{err: errors.New("CONFIG_ERROR: invalid json")}
		outcome, stdout, _ := runInteractiveDecide(t, context.Background(), ux.DecisionInput{
			Command: ux.ClassifiedCommand{
				Tool:       "git",
				Subcommand: "clone",
				Kind:       ux.KindGitClone,
				Target:     "https://github.com/org/repo.git",
			},
			Verdict: ux.GuardVerdict{
				Action:   core.GuardActionAsk,
				GuardApp: "untrusted-repo-guard",
				Reason:   "untrusted owner",
				TrustTarget: &ux.TrustTarget{
					App:     "untrusted-repo-guard",
					Option:  "trusted_owners",
					Entries: []string{"github.com/org"},
				},
			},
		}, ux.ActionPorts{Trust: trust}, "3\n", false)

		if stdout != "" {
			t.Fatalf("stdout not empty: %q", stdout)
		}
		if outcome.Kind != ux.OutcomeAbort || outcome.ExitCode != 1 {
			t.Fatalf("outcome = %+v, want abort/1", outcome)
		}
	})

	t.Run("Quarantine partial result handled defensively", func(t *testing.T) {
		quarantine := &fakeQuarantineRunner{
			res: ux.QuarantineResult{
				ExitCode:    0,
				TargetPath:  "/tmp/quarantine/repo",
				Quarantined: true,
			},
		}
		outcome, stdout, stderr := runInteractiveDecide(t, context.Background(), ux.DecisionInput{
			Command: ux.ClassifiedCommand{
				Tool:       "git",
				Subcommand: "clone",
				Kind:       ux.KindGitClone,
				Target:     "https://github.com/org/repo.git",
				DestDir:    "repo",
				Cwd:        "/work",
			},
			Verdict: ux.GuardVerdict{
				Action:   core.GuardActionAsk,
				GuardApp: "untrusted-repo-guard",
				Reason:   "untrusted owner",
			},
		}, ux.ActionPorts{Quarantine: quarantine}, "2\n", false)

		if stdout != "" {
			t.Fatalf("stdout not empty: %q", stdout)
		}
		if !quarantine.called {
			t.Fatalf("RunQuarantineClone was not called")
		}
		if quarantine.req.RepoURL != "https://github.com/org/repo.git" || quarantine.req.DestDir != "repo" || quarantine.req.Cwd != "/work" {
			t.Fatalf("unexpected QuarantineRequest: %+v", quarantine.req)
		}
		if quarantine.req.Stderr == nil {
			t.Fatalf("QuarantineRequest.Stderr must be non-nil")
		}
		if outcome.Kind != ux.OutcomeHandled || outcome.ExitCode != 0 || outcome.ChosenAction != "quarantine_scan" {
			t.Fatalf("outcome = %+v, want handled/0/quarantine_scan", outcome)
		}
		if outcome.SuppressNestedGuard {
			t.Fatalf("SuppressNestedGuard = true on quarantine, want false")
		}
		if !strings.Contains(stderr, "/tmp/quarantine/repo") {
			t.Fatalf("stderr missing quarantine path: %q", stderr)
		}
	})

	t.Run("Quarantine error aborts with 7 and never exec_native", func(t *testing.T) {
		quarantine := &fakeQuarantineRunner{
			err: errors.New("BLOCKED_INFRA: action timed out"),
		}
		outcome, stdout, _ := runInteractiveDecide(t, context.Background(), ux.DecisionInput{
			Command: ux.ClassifiedCommand{
				Tool:       "git",
				Subcommand: "clone",
				Kind:       ux.KindGitClone,
				Target:     "https://github.com/org/repo.git",
			},
			Verdict: ux.GuardVerdict{
				Action:   core.GuardActionAsk,
				GuardApp: "untrusted-repo-guard",
				Reason:   "untrusted owner",
			},
		}, ux.ActionPorts{Quarantine: quarantine}, "2\n", false)

		if stdout != "" {
			t.Fatalf("stdout not empty: %q", stdout)
		}
		if outcome.Kind != ux.OutcomeAbort || outcome.ExitCode != ux.ExitBlockedInfra {
			t.Fatalf("outcome = %+v, want abort/%d", outcome, ux.ExitBlockedInfra)
		}
	})
}

func TestDecideInteractiveHardBlockMalwareMenu(t *testing.T) {
	trust := &fakeTrustMutator{}
	quarantine := &fakeQuarantineRunner{}

	outcome, stdout, stderr := runInteractiveDecide(t, context.Background(), ux.DecisionInput{
		Command: ux.ClassifiedCommand{
			Tool:       "npm",
			Subcommand: "install",
			Kind:       ux.KindPkgInstall,
			Target:     "evil-pkg",
		},
		Verdict: ux.GuardVerdict{
			Action:      core.GuardActionDeny,
			GuardApp:    "osv-pkg-guard",
			Reason:      "MAL-2026-9999 malware advisory",
			AdvisoryIDs: []string{"MAL-2026-9999"},
			HardBlock:   true,
			Code:        "MALWARE",
			TrustTarget: &ux.TrustTarget{
				App:     "osv-pkg-guard",
				Option:  "allowlisted_packages",
				Entries: []string{"npm:evil-pkg"},
			},
		},
	}, ux.ActionPorts{Trust: trust, Quarantine: quarantine}, "2\n3\n4\n", false)

	if stdout != "" {
		t.Fatalf("stdout not empty: %q", stdout)
	}
	if !strings.Contains(stderr, "[MALWARE]") {
		t.Fatalf("stderr missing [MALWARE] label: %q", stderr)
	}
	if !strings.Contains(stderr, "DELIVERY_GATE_BYPASS=1") {
		t.Fatalf("stderr missing DELIVERY_GATE_BYPASS=1 hint: %q", stderr)
	}
	if strings.Contains(stderr, "Continue once") || strings.Contains(stderr, "Trust & Continue") {
		t.Fatalf("HardBlock menu must omit Continue/Trust options, stderr=%q", stderr)
	}
	if trust.called || quarantine.called {
		t.Fatalf("HardBlock must never invoke Trust or Quarantine ports")
	}
	if outcome.Kind != ux.OutcomeAbort || outcome.ExitCode != ux.ExitUserAbort {
		t.Fatalf("outcome = %+v, want abort/%d", outcome, ux.ExitUserAbort)
	}
}
