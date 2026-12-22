package ux

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

const maxInvalidInputs = 3

// IsInteractive reports whether stdin and stderr are real terminals and
// environment variables allow interactive prompts.
func IsInteractive(stdin, stderr *os.File, env func(string) string) bool {
	if stdin == nil || stderr == nil {
		return false
	}
	if env != nil {
		ci := strings.ToLower(strings.TrimSpace(env("CI")))
		if ci == "1" || ci == "true" || strings.ToLower(strings.TrimSpace(env("TERM"))) == "dumb" {
			return false
		}
		if strings.TrimSpace(env("DELIVERY_GATE_NON_INTERACTIVE")) == "1" {
			return false
		}
	}
	return isTerminalFile(stdin) && isTerminalFile(stderr)
}

// Decide evaluates a guard verdict and renders non-TTY fail-closed messages or
// an interactive prompt on stderr. It never writes to stdout.
func Decide(ctx context.Context, in DecisionInput, ports ActionPorts) DecisionOutcome {
	out := io.Writer(io.Discard)
	if in.IO.Stderr != nil {
		out = in.IO.Stderr
	}
	if in.Verdict.Action == core.GuardActionAllow && in.Verdict.InfraError == nil {
		return DecisionOutcome{Kind: OutcomeExecNative, ChosenAction: "allow"}
	}
	if in.Verdict.InfraError != nil {
		writeHeader(out, verdictLabel(in.Verdict, false, true), in.Command, in.Verdict, false)
		_, _ = fmt.Fprintf(out, "  error: %v\n", in.Verdict.InfraError)
		return DecisionOutcome{Kind: OutcomeAbort, ExitCode: ExitBlockedInfra, ChosenAction: "infra_error"}
	}
	hardBlock := isHardBlock(in.Verdict)
	if in.IO.ForceNonInteractive || !IsInteractive(in.IO.Stdin, in.IO.Stderr, in.IO.Env) {
		code := ExitGuardDeny
		if in.Verdict.Action == core.GuardActionAsk && !hardBlock {
			code = ExitGuardAskNonTTY
		}
		lbl := verdictLabel(in.Verdict, hardBlock, false)
		writeHeader(out, fmt.Sprintf("%s] non-interactive abort (exit %d)", lbl, code), in.Command, in.Verdict, hardBlock)
		return DecisionOutcome{Kind: OutcomeAbort, ExitCode: code, ChosenAction: "non_tty_abort"}
	}
	return decideInteractive(ctx, in, ports, out, hardBlock)
}

type menuOption struct{ id, label string }

func decideInteractive(ctx context.Context, in DecisionInput, ports ActionPorts, out io.Writer, hardBlock bool) DecisionOutcome {
	if ctx.Err() != nil {
		return DecisionOutcome{Kind: OutcomeAbort, ExitCode: ExitInterrupted, ChosenAction: "interrupted"}
	}
	trustEntries := validTrustEntries(in.Verdict.TrustTarget)
	canQuarantine := !hardBlock && ports.Quarantine != nil && (in.Command.Kind == KindGitClone || in.Command.Kind == KindGHRepoClone)
	canTrust := !hardBlock && ports.Trust != nil && len(trustEntries) > 0
	options := buildMenuOptions(hardBlock, canQuarantine, canTrust)
	writeHeader(out, interactiveLabel(in.Verdict, hardBlock), in.Command, in.Verdict, hardBlock)
	for i, opt := range options {
		_, _ = fmt.Fprintf(out, "  %d) %s\n", i+1, opt.label)
	}
	lines := startLineReader(in.IO.Stdin)
	invalidCount := 0
	for {
		_, _ = fmt.Fprint(out, "Select action [1]: ")
		line, ok, canceled := readNextLine(ctx, lines)
		if canceled {
			_, _ = fmt.Fprintln(out, "\nAborted (interrupted).")
			return DecisionOutcome{Kind: OutcomeAbort, ExitCode: ExitInterrupted, ChosenAction: "interrupted"}
		}
		if !ok {
			_, _ = fmt.Fprintln(out, "\nAborted (EOF).")
			return abortOutcome()
		}
		choice := strings.TrimSpace(line)
		if choice == "" || strings.EqualFold(choice, "a") || strings.EqualFold(choice, "q") {
			return abortOutcome()
		}
		selected := ""
		for i, opt := range options {
			if choice == fmt.Sprintf("%d", i+1) {
				selected = opt.id
				break
			}
		}
		if selected == "" {
			invalidCount++
			if invalidCount >= maxInvalidInputs {
				_, _ = fmt.Fprintln(out, "Too many invalid inputs. Aborting.")
				return abortOutcome()
			}
			_, _ = fmt.Fprintf(out, "Invalid selection %q. Enter 1-%d.\n", choice, len(options))
			continue
		}
		return executeChoice(ctx, selected, in, ports, out, trustEntries)
	}
}

func buildMenuOptions(hardBlock, canQuarantine, canTrust bool) []menuOption {
	opts := []menuOption{{id: "abort", label: "Abort (default)"}}
	if hardBlock {
		return opts
	}
	if canQuarantine {
		opts = append(opts, menuOption{id: "quarantine_scan", label: "Quarantine + Scan"})
	}
	opts = append(opts, menuOption{id: "continue_once", label: "Continue once"})
	if canTrust {
		opts = append(opts, menuOption{id: "trust_and_continue", label: "Trust & Continue"})
	}
	return opts
}

func executeChoice(ctx context.Context, selected string, in DecisionInput, ports ActionPorts, out io.Writer, trustEntries []string) DecisionOutcome {
	suppressNested := in.Command.Kind == KindGHRepoClone
	switch selected {
	case "continue_once":
		return DecisionOutcome{Kind: OutcomeExecNative, ChosenAction: "continue_once", SuppressNestedGuard: suppressNested}
	case "quarantine_scan":
		req := QuarantineRequest{RepoURL: normalizeQuarantineURL(in.Command), DestDir: in.Command.DestDir, Cwd: in.Command.Cwd, Stderr: out}
		res, err := ports.Quarantine.RunQuarantineClone(ctx, req)
		if err != nil {
			_, _ = fmt.Fprintf(out, "delivery-gate: quarantine clone failed: %v\n", err)
			return DecisionOutcome{Kind: OutcomeAbort, ExitCode: ExitBlockedInfra, ChosenAction: "quarantine_scan"}
		}
		status := strings.TrimSpace(res.ScanStatus)
		if status == "" {
			status = "COMPLETED"
			if res.Quarantined {
				status = "QUARANTINED"
			}
		}
		_, _ = fmt.Fprintf(out, "delivery-gate: quarantine scan status=%s\n", status)
		if res.TargetPath != "" {
			_, _ = fmt.Fprintf(out, "  path: %s\n", res.TargetPath)
		}
		if res.Summary != "" {
			_, _ = fmt.Fprintf(out, "  summary: %s\n", res.Summary)
		}
		return DecisionOutcome{Kind: OutcomeHandled, ExitCode: res.ExitCode, ChosenAction: "quarantine_scan"}
	case "trust_and_continue":
		req := TrustMutation{App: strings.TrimSpace(in.Verdict.TrustTarget.App), Option: strings.TrimSpace(in.Verdict.TrustTarget.Option), Entries: trustEntries, ConfirmOwner: true}
		res, err := ports.Trust.AddTrust(ctx, req)
		if err != nil {
			_, _ = fmt.Fprintf(out, "delivery-gate: failed to save trust entry: %v\n", err)
			return DecisionOutcome{Kind: OutcomeAbort, ExitCode: classifyTrustError(err), ChosenAction: "trust_and_continue"}
		}
		if res.ConfigPath != "" {
			_, _ = fmt.Fprintf(out, "delivery-gate: updated trust config at %s\n", res.ConfigPath)
		}
		return DecisionOutcome{Kind: OutcomeExecNative, ChosenAction: "trust_and_continue", SuppressNestedGuard: suppressNested}
	default:
		return abortOutcome()
	}
}

func abortOutcome() DecisionOutcome {
	return DecisionOutcome{Kind: OutcomeAbort, ExitCode: ExitUserAbort, ChosenAction: "abort"}
}

type lineResult struct {
	text string
	ok   bool
}

func startLineReader(stdin *os.File) <-chan lineResult {
	ch := make(chan lineResult, 4)
	go func() {
		defer close(ch)
		if stdin == nil {
			return
		}
		reader := bufio.NewReader(stdin)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				if line != "" {
					ch <- lineResult{text: line, ok: true}
				}
				return
			}
			ch <- lineResult{text: line, ok: true}
		}
	}()
	return ch
}

func readNextLine(ctx context.Context, lines <-chan lineResult) (string, bool, bool) {
	select {
	case <-ctx.Done():
		return "", false, true
	case res, open := <-lines:
		return res.text, open && res.ok, false
	}
}

func isHardBlock(v GuardVerdict) bool {
	if v.HardBlock || strings.EqualFold(v.Code, "TAMPER_DETECTED") || strings.EqualFold(v.Code, "MALWARE") || strings.EqualFold(v.RuleName, "engine_perimeter") {
		return true
	}
	for _, id := range v.AdvisoryIDs {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(id)), "MAL-") {
			return true
		}
	}
	return false
}

func isMalware(v GuardVerdict) bool {
	if strings.EqualFold(v.Code, "MALWARE") {
		return true
	}
	for _, id := range v.AdvisoryIDs {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(id)), "MAL-") {
			return true
		}
	}
	return hasMalwareAdvisoryToken(v.Reason)
}

func hasMalwareAdvisoryToken(s string) bool {
	upper := strings.ToUpper(s)
	for offset := 0; offset < len(upper); {
		idx := strings.Index(upper[offset:], "MAL-")
		if idx < 0 {
			return false
		}
		pos, after := offset+idx, offset+idx+len("MAL-")
		atBoundary := pos == 0 || !((upper[pos-1] >= 'A' && upper[pos-1] <= 'Z') || (upper[pos-1] >= '0' && upper[pos-1] <= '9') || upper[pos-1] == '_')
		hasDigit := after < len(upper) && upper[after] >= '0' && upper[after] <= '9'
		if atBoundary && hasDigit {
			return true
		}
		offset = after
	}
	return false
}

func validTrustEntries(t *TrustTarget) []string {
	if t == nil {
		return nil
	}
	app, opt := strings.TrimSpace(t.App), strings.TrimSpace(t.Option)
	if !((app == "untrusted-repo-guard" && opt == "trusted_owners") || (app == "osv-pkg-guard" && opt == "allowlisted_packages")) {
		return nil
	}
	var entries []string
	for _, entry := range t.Entries {
		if trimmed := strings.TrimSpace(entry); trimmed != "" {
			entries = append(entries, trimmed)
		}
	}
	return entries
}

func normalizeQuarantineURL(cmd ClassifiedCommand) string {
	target := strings.TrimSpace(cmd.Target)
	if cmd.Kind == KindGHRepoClone && target != "" && !strings.Contains(target, "://") && !strings.Contains(target, "@") && strings.Count(target, "/") == 1 {
		return "https://github.com/" + strings.TrimSuffix(target, ".git") + ".git"
	}
	return target
}

func classifyTrustError(err error) int {
	msg := strings.ToUpper(err.Error())
	for _, tok := range []string{"TAMPER_DETECTED", "BLOCKED_INFRA", "LOCK", "TIMEOUT", "TIMED OUT", "DEADLINE EXCEEDED"} {
		if strings.Contains(msg, tok) {
			return ExitBlockedInfra
		}
	}
	return 1
}

func verdictLabel(v GuardVerdict, hardBlock, infra bool) string {
	if infra {
		if v.Code != "" {
			return v.Code
		}
		return "BLOCKED_INFRA"
	}
	if isMalware(v) {
		return "MALWARE"
	}
	if v.Code != "" {
		return v.Code
	}
	if hardBlock {
		return "BLOCKED"
	}
	return strings.ToUpper(string(v.Action))
}

func interactiveLabel(v GuardVerdict, hardBlock bool) string {
	if isMalware(v) {
		return "MALWARE"
	}
	if hardBlock {
		return "BLOCKED"
	}
	return "GUARD"
}

func writeHeader(out io.Writer, label string, cmd ClassifiedCommand, v GuardVerdict, hardBlock bool) {
	if strings.Contains(label, "]") {
		_, _ = fmt.Fprintf(out, "delivery-gate: [%s", label)
	} else {
		_, _ = fmt.Fprintf(out, "delivery-gate: [%s]", label)
	}
	if v.GuardApp != "" {
		_, _ = fmt.Fprintf(out, " (%s)", v.GuardApp)
	}
	_, _ = fmt.Fprintln(out)
	if cmd.Tool != "" {
		_, _ = fmt.Fprintf(out, "  command: %s\n", strings.TrimSpace(strings.Join([]string{cmd.Tool, cmd.Subcommand, cmd.Target}, " ")))
	}
	if v.Reason != "" {
		_, _ = fmt.Fprintf(out, "  reason: %s\n", v.Reason)
	}
	if len(v.AdvisoryIDs) > 0 {
		_, _ = fmt.Fprintf(out, "  advisories: %s\n", strings.Join(v.AdvisoryIDs, ", "))
	}
	if hardBlock {
		_, _ = fmt.Fprintln(out, "  override: run explicitly with DELIVERY_GATE_BYPASS=1 only if you trust this action")
	}
}