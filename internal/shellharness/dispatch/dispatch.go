// Package dispatch resolves native binaries, enforces env-marker recursion
// guards, and dispatches managed shell harness tool invocations.
package dispatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
	"github.com/hanzhad/delivery-gate/internal/shellharness/ux"
)

const EnvGuarded, EnvBypass, ExitNotFound = "DELIVERY_GATE_GUARDED", "DELIVERY_GATE_BYPASS", 127

var ErrNativeNotFound = errors.New("native binary not found")

type (
	ResolveOptions struct{ ShimDir, SelfPath, PathEnv string }
	ExecOptions    struct {
		Binary, Cwd string
		Argv, Env   []string
		Stdin       io.Reader
		Stdout      io.Writer
		Stderr      io.Writer
	}
	Options struct {
		ShimDir, SelfPath, PathEnv, Cwd string
		Env                             []string
		Stdin                           io.Reader
		Stdout, Stderr                  io.Writer
		ForceNonInteractive             bool
		ForceGuard                      bool
		Guard                           func(ctx context.Context, cls argv.Classification, cwd string, env []string) ux.GuardVerdict
		Exec                            func(opts ExecOptions) int
		Ports                           ux.ActionPorts
	}
)

func normPathKey(p string) string {
	c := filepath.Clean(p)
	if goruntime.GOOS == "windows" { return strings.ToLower(c) }
	return c
}
func envKeyEqual(a, b string) bool {
	if goruntime.GOOS == "windows" { return strings.EqualFold(a, b) }
	return a == b
}
func lookupEnv(env []string, key string) string {
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok && envKeyEqual(k, key) { return v }
	}
	return ""
}
func setEnv(env []string, key, val string) []string {
	out, replaced := make([]string, 0, len(env)+1), false
	for _, e := range env {
		if k, _, ok := strings.Cut(e, "="); ok && envKeyEqual(k, key) {
			if !replaced { out, replaced = append(out, key+"="+val), true }
			continue
		}
		out = append(out, e)
	}
	if !replaced { out = append(out, key+"="+val) }
	return out
}

// StripBypassEnv returns a copy of env without DELIVERY_GATE_BYPASS.
func StripBypassEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, e := range env {
		if k, _, ok := strings.Cut(e, "="); !ok || !envKeyEqual(k, EnvBypass) { out = append(out, e) }
	}
	return out
}

func candidateNames(tool string) []string {
	if goruntime.GOOS != "windows" || filepath.Ext(tool) != "" { return []string{tool} }
	extEnv := os.Getenv("PATHEXT")
	if strings.TrimSpace(extEnv) == "" { extEnv = ".COM;.EXE;.BAT;.CMD" }
	names, seen := make([]string, 0, 5), map[string]bool{}
	for _, ext := range strings.Split(extEnv, ";") {
		if ext = strings.TrimSpace(ext); ext == "" { continue }
		if !strings.HasPrefix(ext, ".") { ext = "." + ext }
		if cand := tool + strings.ToLower(ext); !seen[cand] { seen[cand], names = true, append(names, cand) }
	}
	return append(names, tool)
}

// ResolveNativeBinary locates the first executable for tool on opts.PathEnv,
// skipping opts.ShimDir, duplicate directories, and opts.SelfPath.
func ResolveNativeBinary(tool string, opts ResolveOptions) (string, error) {
	if tool == "" || tool == "." || tool == ".." || strings.ContainsRune(tool, 0) || strings.ContainsAny(tool, `/\`) {
		return "", ErrNativeNotFound
	}
	var shimKey string
	var shimInfo, selfInfo os.FileInfo
	if opts.ShimDir != "" { shimKey = normPathKey(opts.ShimDir); shimInfo, _ = os.Stat(opts.ShimDir) }
	if opts.SelfPath != "" { selfInfo, _ = os.Stat(opts.SelfPath) }
	names, visited := candidateNames(tool), map[string]bool{}
	for _, dir := range strings.Split(opts.PathEnv, string(os.PathListSeparator)) {
		if dir == "" || strings.ContainsRune(dir, 0) { continue }
		key := normPathKey(dir)
		if visited[key] || (shimKey != "" && key == shimKey) { continue }
		visited[key] = true
		if shimInfo != nil {
			if di, err := os.Stat(dir); err == nil && os.SameFile(shimInfo, di) { continue }
		}
		for _, name := range names {
			cand := filepath.Join(dir, name)
			if shimKey != "" && normPathKey(filepath.Dir(cand)) == shimKey { continue }
			fi, err := os.Stat(cand)
			if err != nil || fi.IsDir() || (goruntime.GOOS != "windows" && fi.Mode()&0o111 == 0) { continue }
			if selfInfo != nil && os.SameFile(selfInfo, fi) { continue }
			return cand, nil
		}
	}
	return "", ErrNativeNotFound
}

// ExecNative runs the native binary with DELIVERY_GATE_BYPASS removed and
// rejects arguments containing NUL bytes.
func ExecNative(opts ExecOptions) int {
	stderr := opts.Stderr
	if stderr == nil { stderr = io.Discard }
	if strings.ContainsRune(opts.Binary, 0) { _, _ = fmt.Fprintln(stderr, "delivery-gate: invalid binary path containing NUL byte"); return 1 }
	for _, arg := range opts.Argv {
		if strings.ContainsRune(arg, 0) { _, _ = fmt.Fprintln(stderr, "delivery-gate: invalid argument containing NUL byte"); return 1 }
	}
	cmd := exec.Command(opts.Binary, opts.Argv...)
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.Cwd, StripBypassEnv(opts.Env), opts.Stdin, opts.Stdout, stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) { return exitErr.ExitCode() }
		_, _ = fmt.Fprintf(stderr, "delivery-gate: exec %s: %v\n", opts.Binary, err)
		if errors.Is(err, os.ErrNotExist) { return ExitNotFound }
		return 1
	}
	return 0
}

func mapActionKind(k argv.ActionKind) string {
	switch k {
	case argv.ActionClone: return ux.KindGitClone
	case argv.ActionGHRepoClone: return ux.KindGHRepoClone
	case argv.ActionSubmodule: return ux.KindGitSubmodule
	default: return ux.KindPkgInstall
	}
}

// Dispatch resolves the native binary, applies env-marker and fast-path checks,
// evaluates global guards when required, and runs the UX decision flow.
func Dispatch(ctx context.Context, tool string, args []string, opts Options) int {
	stderr, env := opts.Stderr, opts.Env
	if stderr == nil { stderr = io.Discard }
	if env == nil { env = os.Environ() }
	bin, err := ResolveNativeBinary(tool, ResolveOptions{ShimDir: opts.ShimDir, SelfPath: opts.SelfPath, PathEnv: opts.PathEnv})
	if err != nil { _, _ = fmt.Fprintf(stderr, "delivery-gate: %s: %v\n", tool, err); return ExitNotFound }
	childEnv, execFn := StripBypassEnv(env), opts.Exec
	if execFn == nil { execFn = ExecNative }
	run := func(re []string) int {
		return execFn(ExecOptions{Binary: bin, Argv: args, Cwd: opts.Cwd, Env: re, Stdin: opts.Stdin, Stdout: opts.Stdout, Stderr: stderr})
	}
	if lookupEnv(env, EnvGuarded) == "1" || lookupEnv(env, EnvBypass) == "1" { return run(childEnv) }
	cls := argv.Classify(tool, args)
	if opts.ForceGuard && !cls.Guarded {
		cls.Guarded, cls.ActionKind = true, argv.ActionExec
		if len(cls.NormalizedCmd) == 0 { cls.NormalizedCmd = cls.RawArgv }
	}
	if !cls.Guarded { return run(childEnv) }
	if opts.Guard == nil { _, _ = fmt.Fprintln(stderr, "delivery-gate: guard evaluator unavailable"); return ux.ExitBlockedInfra }
	if ctx == nil { ctx = context.Background() }
	inF, _ := opts.Stdin.(*os.File)
	errF, _ := stderr.(*os.File)
	outcome := ux.Decide(ctx, ux.DecisionInput{
		Command: ux.ClassifiedCommand{Tool: cls.Tool, Subcommand: cls.Subcommand, Kind: mapActionKind(cls.ActionKind), RawArgv: cls.RawArgv, Target: cls.CloneURL, DestDir: cls.CloneDestDir, Cwd: opts.Cwd},
		Verdict: opts.Guard(ctx, cls, opts.Cwd, childEnv),
		IO:      ux.TerminalIO{Stdin: inF, Stderr: errF, Env: func(k string) string { return lookupEnv(env, k) }, ForceNonInteractive: opts.ForceNonInteractive},
	}, opts.Ports)
	if outcome.Kind == ux.OutcomeExecNative {
		if outcome.SuppressNestedGuard { childEnv = setEnv(childEnv, EnvGuarded, "1") }
		return run(childEnv)
	}
	return outcome.ExitCode
}