// Package shellharness wires argv classification, shim dispatch, interactive UX,
// installation, and runtime guard/config bridges.
package shellharness

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
	rt "github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
	"github.com/hanzhad/delivery-gate/internal/shellharness/dispatch"
	"github.com/hanzhad/delivery-gate/internal/shellharness/install"
	"github.com/hanzhad/delivery-gate/internal/shellharness/ux"
)

var malwareIDPattern = regexp.MustCompile(`\bMAL-\d[A-Za-z0-9-]*\b`)

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" { return s }
	}
	return ""
}
func extractStringSlice(v any) []string {
	switch raw := v.(type) {
	case []string: return slices.Clone(raw)
	case []any:
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" { out = append(out, s) }
		}
		return out
	default: return nil
	}
}

// VerdictFromGuardResult translates a runtime ShellGuardResult into a ux.GuardVerdict.
func VerdictFromGuardResult(cls argv.Classification, res rt.ShellGuardResult) ux.GuardVerdict {
	v := ux.GuardVerdict{Action: res.Action, Reason: res.Reason, InfraError: res.InfraError}
	if len(res.MatchedApps) > 0 { v.GuardApp = res.MatchedApps[0] }
	if ids := malwareIDPattern.FindAllString(res.Reason, -1); len(ids) > 0 { v.AdvisoryIDs, v.HardBlock = ids, true }
	if strings.Contains(res.Reason, "TAMPER_DETECTED") || strings.Contains(res.Reason, "engine_perimeter") || slices.Contains(res.MatchedApps, "engine_perimeter") { v.HardBlock = true }
	if v.HardBlock || res.InfraError != nil || (res.Action != core.GuardActionAsk && res.Action != core.GuardActionDeny) { return v }
	if slices.Contains(res.MatchedApps, "untrusted-repo-guard") && cls.Owner != "" {
		v.TrustTarget = &ux.TrustTarget{App: "untrusted-repo-guard", Option: "trusted_owners", Entries: []string{cls.Owner}}
	} else if slices.Contains(res.MatchedApps, "osv-pkg-guard") && res.RawAppMeta != nil {
		if pkgs := extractStringSlice(res.RawAppMeta["osv-pkg-guard"]["packages"]); len(pkgs) > 0 {
			v.TrustTarget = &ux.TrustTarget{App: "osv-pkg-guard", Option: "allowlisted_packages", Entries: pkgs}
		}
	}
	return v
}

// NormalizeQuarantineURL converts GitHub CLI shorthand into an HTTPS git URL.
func NormalizeQuarantineURL(cls argv.Classification) string {
	raw := strings.TrimSpace(cls.CloneURL)
	if cls.ActionKind == argv.ActionGHRepoClone && raw != "" && !strings.Contains(raw, "://") && !strings.Contains(raw, "@") && !strings.Contains(raw, ":") {
		if p := strings.Split(strings.TrimSuffix(strings.Trim(raw, "/"), ".git"), "/"); len(p) == 2 && p[0] != "" && p[1] != "" {
			return "https://github.com/" + p[0] + "/" + p[1] + ".git"
		}
	}
	return raw
}

// ParseQuarantineResult defensively maps an app action result map into ux.QuarantineResult.
func ParseQuarantineResult(exitCode int, raw map[string]any) ux.QuarantineResult {
	res := ux.QuarantineResult{ExitCode: exitCode}
	if raw == nil { return res }
	res.ScanStatus = firstStr(raw, "scan_status", "status", "verdict")
	res.TargetPath = firstStr(raw, "quarantine_path", "target_path", "dest", "path", "clone_dir")
	res.Summary = firstStr(raw, "summary", "message", "reason")
	if q, ok := raw["quarantined"].(bool); ok { res.Quarantined = q } else if up := strings.ToUpper(res.ScanStatus); up == "SUSPICIOUS" || up == "QUARANTINED" { res.Quarantined = true }
	return res
}

type runtimeTrustMutator struct{ env rt.RuntimeEnv }
func (m runtimeTrustMutator) AddTrust(ctx context.Context, req ux.TrustMutation) (ux.TrustMutationResult, error) {
	if err := rt.UpdateGlobalAppOptionList(ctx, rt.GlobalOptionListUpdate{HomeDir: m.env.HomeDir, App: req.App, OptionKey: req.Option, AddValues: req.Entries}); err != nil {
		return ux.TrustMutationResult{}, err
	}
	return ux.TrustMutationResult{Added: slices.Clone(req.Entries), ConfigPath: filepath.Join(m.env.HomeDir, "config.json")}, nil
}

type runtimeQuarantineRunner struct { env rt.RuntimeEnv; cls argv.Classification }
func (r runtimeQuarantineRunner) RunQuarantineClone(ctx context.Context, req ux.QuarantineRequest) (ux.QuarantineResult, error) {
	url := strings.TrimSpace(req.RepoURL)
	if url == "" { url = NormalizeQuarantineURL(r.cls) }
	args := []string{url}
	if strings.TrimSpace(req.DestDir) != "" { args = append(args, req.DestDir) }
	res, err := rt.RunInstalledAppAction(ctx, rt.AppActionRequest{HomeDir: r.env.HomeDir, App: "untrusted-repo-guard", Action: "clone", Args: args, Cwd: req.Cwd, Env: r.env, GlobalOnly: true})
	if err != nil { return ux.QuarantineResult{}, err }
	exitCode := 0
	if !res.OK { exitCode = 1 }
	raw, _ := res.Result.(map[string]any)
	return ParseQuarantineResult(exitCode, raw), nil
}

func discoverProfiles(userHome string) (profiles, gitBash []string) {
	if userHome == "" { return nil, nil }
	if goruntime.GOOS == "windows" {
		for _, n := range []string{".profile", ".bashrc", ".bash_profile"} {
			if p := filepath.Join(userHome, n); func() bool { _, err := os.Stat(p); return err == nil }() { gitBash = append(gitBash, p) }
		}
		return nil, gitBash
	}
	for _, n := range []string{".profile", ".bashrc", ".zshrc"} {
		if p := filepath.Join(userHome, n); func() bool { _, err := os.Stat(p); return err == nil }() { profiles = append(profiles, p) }
	}
	if len(profiles) == 0 { profiles = []string{filepath.Join(userHome, ".profile")} }
	return profiles, nil
}

func buildManager(homeDir string, strictIntercepts bool) (install.Manager, error) {
	userHome, _ := os.UserHomeDir()
	binPath, _ := os.Executable()
	ps, _ := defaultPathStore()
	profiles, gitBash := discoverProfiles(userHome)
	extraTools, err := rt.DiscoverGlobalHarnessIntercepts(homeDir)
	if err != nil && strictIntercepts {
		return install.Manager{}, err
	}
	return install.Manager{HomeDir: homeDir, UserHome: userHome, BinaryPath: binPath, ProfileTargets: profiles, GitBashProfiles: gitBash, ExtraTools: extraTools, PathStore: ps, SystemPathEntries: defaultSystemPathEntries}, nil
}

// RefreshShims refreshes installed shell harness shims after a binary upgrade.
func RefreshShims(homeDir string) error {
	mgr, err := buildManager(homeDir, true)
	if err != nil { return err }
	_, err = mgr.RefreshShims()
	return err
}

func isDeclaredInterceptTool(homeDir, base string) bool {
	if base == "" || homeDir == "" { return false }
	extras, err := rt.DiscoverGlobalHarnessIntercepts(homeDir)
	if err == nil { return slices.Contains(extras, base) }
	mgr := install.Manager{HomeDir: homeDir}
	st, stErr := mgr.Status()
	return stErr == nil && slices.Contains(st.Shims, base)
}

func runDispatch(ctx context.Context, tool string, args []string, env rt.RuntimeEnv, cwd string, stdin io.Reader, stdout, stderr io.Writer, forceGuard bool) int {
	selfPath, _ := os.Executable()
	return dispatch.Dispatch(ctx, tool, args, dispatch.Options{
		ShimDir: filepath.Join(env.HomeDir, "shims"), SelfPath: selfPath, PathEnv: os.Getenv("PATH"), Cwd: cwd, Env: os.Environ(),
		Stdin: stdin, Stdout: stdout, Stderr: stderr, ForceGuard: forceGuard,
		Guard: func(gCtx context.Context, cls argv.Classification, gCwd string, _ []string) ux.GuardVerdict {
			return VerdictFromGuardResult(cls, rt.EvaluateShellGuard(gCtx, rt.ShellGuardRequest{Argv: cls.RawArgv, NormalizedCmd: cls.NormalizedCmd, Cwd: gCwd, Env: env}))
		},
		Ports: ux.ActionPorts{Trust: runtimeTrustMutator{env: env}, Quarantine: runtimeQuarantineRunner{env: env, cls: argv.Classify(tool, args)}},
	})
}

// TryMulticall dispatches argv0 when it matches a managed MVP or declared harness.intercept tool shim.
func TryMulticall(argv0 string, args []string) (int, bool) {
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(argv0)), ".exe")
	if _, ok := argv.ShimSpec(base); ok {
		cwd, _ := os.Getwd()
		return runDispatch(context.Background(), base, args, rt.ResolveRuntimeEnv(nil), cwd, os.Stdin, os.Stdout, os.Stderr, false), true
	}
	env := rt.ResolveRuntimeEnv(nil)
	if isDeclaredInterceptTool(env.HomeDir, base) {
		cwd, _ := os.Getwd()
		return runDispatch(context.Background(), base, args, env, cwd, os.Stdin, os.Stdout, os.Stderr, true), true
	}
	return 0, false
}

func writeJSON(w io.Writer, v any) { _ = json.NewEncoder(w).Encode(v) }
func writeErr(stdout, stderr io.Writer, asJSON bool, code, msg string) int {
	if asJSON { writeJSON(stdout, map[string]any{"ok": false, "code": code, "error": msg}) } else { _, _ = fmt.Fprintf(stderr, "error: %s: %s\n", code, msg) }
	if code == install.ErrOwnerConfirmationRequired || code == "INVALID_ARGS" { return 2 }
	return 1
}
func writeInstallErr(stdout, stderr io.Writer, asJSON bool, fallback string, err error) int {
	var ie *install.Error
	if errors.As(err, &ie) { return writeErr(stdout, stderr, asJSON, ie.Code, ie.Message) }
	return writeErr(stdout, stderr, asJSON, fallback, err.Error())
}

// RunShellHarnessCLI executes `delivery-gate shell-harness <install|uninstall|status|exec>`.
func RunShellHarnessCLI(ctx context.Context, c *rt.CLIContext, args []string) int {
	var stdin io.Reader = os.Stdin
	var stdout, stderr io.Writer = os.Stdout, os.Stderr
	var cwd string
	var env rt.RuntimeEnv
	if c != nil {
		if c.Stdin != nil { stdin = c.Stdin }
		if c.Stdout != nil { stdout = c.Stdout }
		if c.Stderr != nil { stderr = c.Stderr }
		cwd, env = c.Cwd, c.Env
	}
	if cwd == "" { cwd, _ = os.Getwd() }
	if env.HomeDir == "" { env = rt.ResolveRuntimeEnv(nil) }
	if len(args) == 0 { return writeErr(stdout, stderr, false, "INVALID_ARGS", "usage: delivery-gate shell-harness <install|uninstall|status|exec>") }
	sub, rest := args[0], args[1:]
	if sub == "--help" || sub == "-h" {
		_, _ = fmt.Fprintln(stdout, "usage: delivery-gate shell-harness <install|uninstall|status|exec> [flags]")
		return 0
	}
	if sub == "exec" {
		if len(rest) == 0 { return writeErr(stdout, stderr, false, "INVALID_ARGS", "usage: delivery-gate shell-harness exec <tool> -- <args...>") }
		tool, toolArgs := rest[0], rest[1:]
		if len(toolArgs) > 0 && toolArgs[0] == "--" { toolArgs = toolArgs[1:] }
		_, isMVP := argv.ShimSpec(strings.ToLower(strings.TrimSuffix(filepath.Base(tool), ".exe")))
		return runDispatch(ctx, tool, toolArgs, env, cwd, stdin, stdout, stderr, !isMVP)
	}
	if sub != "install" && sub != "uninstall" && sub != "status" {
		return writeErr(stdout, stderr, false, "INVALID_ARGS", fmt.Sprintf("unknown shell-harness subcommand %q", sub))
	}
	fs := flag.NewFlagSet("shell-harness "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON output")
	var confirm, sysPath, elevatedPath, noProfile, noUserPath *bool
	if sub == "install" {
		confirm = fs.Bool("confirm-owner", false, "confirm owner opt-in")
		sysPath = fs.Bool("system-path", false, "prepend shims to Windows HKLM PATH")
		elevatedPath = fs.Bool("elevated-path", false, "prepend shims to Windows HKLM PATH (requires elevation)")
		noProfile = fs.Bool("no-profile", false, "skip shell profile edits")
		noUserPath = fs.Bool("no-user-path", false, "skip Windows HKCU PATH edit")
	} else if sub == "uninstall" {
		elevatedPath = fs.Bool("elevated-path", false, "restore Windows HKLM PATH (requires elevation)")
	}
	if err := fs.Parse(rest); err != nil { return 2 }
	mgr, err := buildManager(env.HomeDir, sub == "install")
	if err != nil { return writeInstallErr(stdout, stderr, *asJSON, "INSTALL_FAILED", err) }
	switch sub {
	case "install":
		mf, err := mgr.Install(install.InstallOptions{ConfirmOwner: *confirm, SystemPath: *sysPath, ElevatedPath: *elevatedPath, NoProfile: *noProfile, NoUserPath: *noUserPath})
		if err != nil { return writeInstallErr(stdout, stderr, *asJSON, "INSTALL_FAILED", err) }
		if *asJSON { writeJSON(stdout, map[string]any{"ok": true, "manifest": mf}) } else { _, _ = fmt.Fprintf(stdout, "installed shell harness shims in %s\n", mf.ShimsDir) }
	case "uninstall":
		if err := mgr.UninstallWithOptions(install.UninstallOptions{ElevatedPath: *elevatedPath}); err != nil { return writeInstallErr(stdout, stderr, *asJSON, "UNINSTALL_FAILED", err) }
		if *asJSON { writeJSON(stdout, map[string]any{"ok": true}) } else { _, _ = fmt.Fprintln(stdout, "uninstalled shell harness") }
	case "status":
		st, err := mgr.Status()
		if err != nil { return writeErr(stdout, stderr, *asJSON, "STATUS_FAILED", err.Error()) }
		if *asJSON { writeJSON(stdout, st) } else { _, _ = fmt.Fprintf(stdout, "state: %s\n", st.State) }
	}
	return 0
}