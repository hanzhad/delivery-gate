// Package runtime implements generic host runtime utilities for delivery-gate.
package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultSyncTimeout is the default timeout for each git command during local checkout sync.
const DefaultSyncTimeout = 10 * time.Second

var syncHex64Re = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)

// GitResult holds the captured outcome of a git command execution.
type GitResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// GitRunner executes a git command with the given arguments, environment, and timeout context.
type GitRunner func(ctx context.Context, argv []string, env []string) (GitResult, error)

// SyncOptions configures optional parameters for SyncLocalCheckout.
type SyncOptions struct {
	Timeout       time.Duration
	Runner        GitRunner
	SensitiveKeys []string
}

func redactSyncText(text string, sensitiveKeys []string) string {
	out := text
	quoted := make([]string, 0, len(sensitiveKeys))
	for _, raw := range sensitiveKeys {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			quoted = append(quoted, regexp.QuoteMeta(trimmed))
		}
	}
	if len(quoted) > 0 {
		pattern := `(?i)(["']?(?:` + strings.Join(quoted, "|") + `)["']?\s*[:=]\s*["']?)([^\s"',}]+)(["']?)`
		out = regexp.MustCompile(pattern).ReplaceAllString(out, "${1}[REDACTED]${3}")
	}
	return syncHex64Re.ReplaceAllString(out, "[REDACTED]")
}

func buildGitEnv() []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+1)
	for _, entry := range base {
		if key, _, ok := strings.Cut(entry, "="); ok && strings.EqualFold(key, "GIT_TERMINAL_PROMPT") {
			continue
		}
		out = append(out, entry)
	}
	return append(out, "GIT_TERMINAL_PROMPT=0")
}

func defaultGitRunner(ctx context.Context, argv []string, env []string) (GitResult, error) {
	if len(argv) == 0 {
		return GitResult{}, errors.New("empty git command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin = nil
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return GitResult{}, context.DeadlineExceeded
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return GitResult{
				ExitCode: exitErr.ExitCode(),
				Stdout:   stdout.String(),
				Stderr:   stderr.String(),
			}, nil
		}
		return GitResult{}, err
	}
	return GitResult{
		ExitCode: 0,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}

func runGitCommand(ctx context.Context, projectRoot string, args []string, timeout time.Duration, runner GitRunner) (GitResult, error) {
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := make([]string, 0, 3+len(args))
	argv = append(argv, "git", "-C", projectRoot)
	argv = append(argv, args...)
	return runner(callCtx, argv, buildGitEnv())
}

func firstNonEmptyTrimmed(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func formatSyncRunError(err error, timeout time.Duration, sensitiveKeys []string) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("local sync timed out after %gs", timeout.Seconds())
	}
	return redactSyncText(fmt.Sprintf("local sync failed: %v", err), sensitiveKeys)
}

func validateSyncCheckout(projectRoot string) (string, string) {
	if strings.TrimSpace(projectRoot) == "" {
		return "", fmt.Sprintf("skipped local sync: checkout directory not found (%s)", projectRoot)
	}
	cleanRoot := filepath.Clean(projectRoot)
	rootInfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return "", fmt.Sprintf("skipped local sync: checkout directory not found (%s)", cleanRoot)
	}
	if rootInfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return "", fmt.Sprintf("skipped local sync: symlink checkout directory (%s)", cleanRoot)
	}
	if !rootInfo.IsDir() {
		return "", fmt.Sprintf("skipped local sync: checkout directory not found (%s)", cleanRoot)
	}
	gitPath := filepath.Join(cleanRoot, ".git")
	gitInfo, err := os.Lstat(gitPath)
	if err != nil {
		return "", fmt.Sprintf("skipped local sync: not a git checkout (%s)", cleanRoot)
	}
	if gitInfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return "", fmt.Sprintf("skipped local sync: symlink git metadata (%s)", gitPath)
	}
	return cleanRoot, ""
}

// SyncLocalCheckout fast-forwards a clean local checkout on defaultBranch after merge.
// It returns an empty string on success, or a warning string on skip or failure.
// It never panics so a completed merge never fails.
func SyncLocalCheckout(ctx context.Context, projectRoot, defaultBranch string, opts SyncOptions) (warning string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			warning = redactSyncText(fmt.Sprintf("local sync failed: %v", recovered), opts.SensitiveKeys)
		}
	}()

	if ctx == nil {
		ctx = context.Background()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultSyncTimeout
	}
	runner := opts.Runner
	if runner == nil {
		runner = defaultGitRunner
	}

	branchTarget := strings.TrimSpace(defaultBranch)
	if branchTarget == "" {
		return "skipped local sync: default_branch is empty"
	}
	cleanRoot, warn := validateSyncCheckout(projectRoot)
	if warn != "" {
		return warn
	}

	br, err := runGitCommand(ctx, cleanRoot, []string{"symbolic-ref", "--quiet", "--short", "HEAD"}, timeout, runner)
	if err != nil {
		return formatSyncRunError(err, timeout, opts.SensitiveKeys)
	}
	if br.ExitCode != 0 {
		detail := firstNonEmptyTrimmed(br.Stderr, br.Stdout)
		if detail == "" {
			detail = "detached HEAD"
		}
		return redactSyncText(fmt.Sprintf("skipped local sync: cannot resolve branch (%s)", detail), opts.SensitiveKeys)
	}
	currentBranch := strings.TrimSpace(br.Stdout)
	if currentBranch != branchTarget {
		return fmt.Sprintf("skipped local sync: branch '%s' does not match '%s'", currentBranch, branchTarget)
	}

	st, err := runGitCommand(ctx, cleanRoot, []string{"status", "--porcelain"}, timeout, runner)
	if err != nil {
		return formatSyncRunError(err, timeout, opts.SensitiveKeys)
	}
	if st.ExitCode != 0 {
		detail := firstNonEmptyTrimmed(st.Stderr, st.Stdout)
		if detail == "" {
			detail = fmt.Sprintf("exit %d", st.ExitCode)
		}
		return redactSyncText(fmt.Sprintf("skipped local sync: git status failed (%s)", detail), opts.SensitiveKeys)
	}
	if strings.TrimSpace(st.Stdout) != "" {
		return "skipped local sync: working tree is dirty"
	}

	pull, err := runGitCommand(ctx, cleanRoot, []string{"pull", "--ff-only"}, timeout, runner)
	if err != nil {
		return formatSyncRunError(err, timeout, opts.SensitiveKeys)
	}
	if pull.ExitCode != 0 {
		detail := firstNonEmptyTrimmed(pull.Stderr, pull.Stdout)
		if detail == "" {
			detail = fmt.Sprintf("exit %d", pull.ExitCode)
		}
		return redactSyncText(fmt.Sprintf("local sync failed: %s", detail), opts.SensitiveKeys)
	}
	return ""
}
