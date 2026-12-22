package dispatch_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
	"github.com/hanzhad/delivery-gate/internal/shellharness/dispatch"
	"github.com/hanzhad/delivery-gate/internal/shellharness/ux"
)

func writeFakeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if runtime.GOOS == "windows" {
		p := filepath.Join(dir, name+".bat")
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		return p
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func pathList(dirs ...string) string {
	return strings.Join(dirs, string(os.PathListSeparator))
}

func TestResolveNativeBinarySkipsShimDirAndDuplicates(t *testing.T) {
	tmp := t.TempDir()
	shimDir := filepath.Join(tmp, "shims")
	realDir := filepath.Join(tmp, "real")

	writeFakeScript(t, shimDir, "git", "echo shim")
	want := writeFakeScript(t, realDir, "git", "echo real")

	got, err := dispatch.ResolveNativeBinary("git", dispatch.ResolveOptions{
		ShimDir: shimDir,
		PathEnv: pathList(shimDir, filepath.Clean(shimDir), realDir),
	})
	if err != nil {
		t.Fatalf("ResolveNativeBinary unexpected error: %v", err)
	}
	if got != want {
		t.Fatalf("ResolveNativeBinary = %q, want %q", got, want)
	}
}

func TestResolveNativeBinarySkipsSelfSameFile(t *testing.T) {
	tmp := t.TempDir()
	shimDir := filepath.Join(tmp, "shims")
	aliasDir := filepath.Join(tmp, "alias")
	realDir := filepath.Join(tmp, "real")

	selfPath := writeFakeScript(t, tmp, "delivery-gate", "echo self")
	if err := os.MkdirAll(aliasDir, 0o755); err != nil {
		t.Fatalf("mkdir aliasDir: %v", err)
	}
	aliasName := "git"
	if runtime.GOOS == "windows" {
		aliasName = "git.bat"
	}
	aliasPath := filepath.Join(aliasDir, aliasName)
	if err := os.Symlink(selfPath, aliasPath); err != nil {
		if linkErr := os.Link(selfPath, aliasPath); linkErr != nil {
			t.Fatalf("symlink (%v) and hardlink (%v) both failed", err, linkErr)
		}
	}
	want := writeFakeScript(t, realDir, "git", "echo real")

	got, err := dispatch.ResolveNativeBinary("git", dispatch.ResolveOptions{
		ShimDir:  shimDir,
		SelfPath: selfPath,
		PathEnv:  pathList(shimDir, aliasDir, realDir),
	})
	if err != nil {
		t.Fatalf("ResolveNativeBinary unexpected error: %v", err)
	}
	if got != want {
		t.Fatalf("ResolveNativeBinary = %q, want %q", got, want)
	}
}

func TestResolveNativeBinaryMissingReturnsNotFound(t *testing.T) {
	tmp := t.TempDir()
	shimDir := filepath.Join(tmp, "shims")
	emptyDir := filepath.Join(tmp, "empty")
	_ = os.MkdirAll(shimDir, 0o755)
	_ = os.MkdirAll(emptyDir, 0o755)

	writeFakeScript(t, shimDir, "git", "echo shim")

	got, err := dispatch.ResolveNativeBinary("git", dispatch.ResolveOptions{
		ShimDir: shimDir,
		PathEnv: pathList(shimDir, shimDir, emptyDir),
	})
	if !errors.Is(err, dispatch.ErrNativeNotFound) {
		t.Fatalf("ResolveNativeBinary error = %v, want errors.Is(ErrNativeNotFound)", err)
	}
	if got != "" {
		t.Fatalf("ResolveNativeBinary path = %q, want empty", got)
	}
}

func TestResolveNativeBinarySkipsDirectoriesAndNonExec(t *testing.T) {
	tmp := t.TempDir()
	dirWithSubdir := filepath.Join(tmp, "d1")
	nonExecDir := filepath.Join(tmp, "d2")
	realDir := filepath.Join(tmp, "d3")

	if err := os.MkdirAll(filepath.Join(dirWithSubdir, "git"), 0o755); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}
	if err := os.MkdirAll(nonExecDir, 0o755); err != nil {
		t.Fatalf("mkdir nonExecDir: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(filepath.Join(nonExecDir, "git"), []byte("#!/bin/sh\n"), 0o644); err != nil {
			t.Fatalf("write non-exec: %v", err)
		}
	}
	want := writeFakeScript(t, realDir, "git", "echo real")

	got, err := dispatch.ResolveNativeBinary("git", dispatch.ResolveOptions{
		PathEnv: pathList(dirWithSubdir, nonExecDir, realDir),
	})
	if err != nil {
		t.Fatalf("ResolveNativeBinary unexpected error: %v", err)
	}
	if got != want {
		t.Fatalf("ResolveNativeBinary = %q, want %q", got, want)
	}
}

func TestExecNativePreservesExitCodeStreamsAndCwd(t *testing.T) {
	tmp := t.TempDir()
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("mkdir workDir: %v", err)
	}
	script := writeFakeScript(t, tmp, "fake-tool",
		`printf "cwd=%s\n" "$(pwd)"; cat; printf "err=%s\n" "$1" >&2; exit 42`,
	)
	if runtime.GOOS == "windows" {
		script = writeFakeScript(t, tmp, "fake-tool",
			"@echo off\r\ncd\r\nmore\r\necho err=%~1 1>&2\r\nexit /b 42\r\n",
		)
	}

	var stdout, stderr bytes.Buffer
	rc := dispatch.ExecNative(dispatch.ExecOptions{
		Binary: script,
		Argv:   []string{"hello-arg"},
		Cwd:    workDir,
		Env:    os.Environ(),
		Stdin:  strings.NewReader("stdin-data\n"),
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if rc != 42 {
		t.Fatalf("ExecNative exit code = %d, want 42 (stderr=%q)", rc, stderr.String())
	}
	outStr := stdout.String()
	if !strings.Contains(outStr, workDir) {
		t.Fatalf("stdout missing cwd %q: %q", workDir, outStr)
	}
	if !strings.Contains(outStr, "stdin-data") {
		t.Fatalf("stdout missing stdin data: %q", outStr)
	}
	if !strings.Contains(stderr.String(), "err=hello-arg") {
		t.Fatalf("stderr missing arg: %q", stderr.String())
	}
}

func TestExecNativeRejectsNULByteInArgs(t *testing.T) {
	tmp := t.TempDir()
	script := writeFakeScript(t, tmp, "fake-tool", "exit 0")

	var stderr bytes.Buffer
	rc := dispatch.ExecNative(dispatch.ExecOptions{
		Binary: script,
		Argv:   []string{"ok", "bad\x00arg"},
		Env:    os.Environ(),
		Stderr: &stderr,
	})
	if rc == 0 {
		t.Fatalf("ExecNative with NUL byte returned exit 0, want non-zero")
	}
	if stderr.Len() == 0 {
		t.Fatalf("ExecNative with NUL byte wrote empty stderr")
	}
}

func TestExecNativePreservesSpecialChars(t *testing.T) {
	tmp := t.TempDir()
	script := writeFakeScript(t, tmp, "echo-arg", `printf "%s" "$1"`)
	if runtime.GOOS == "windows" {
		script = writeFakeScript(t, tmp, "echo-arg", "@echo off\r\necho %~1\r\n")
	}
	want := "a & b | %PATH%"
	var stdout, stderr bytes.Buffer
	rc := dispatch.ExecNative(dispatch.ExecOptions{
		Binary: script,
		Argv:   []string{want},
		Env:    os.Environ(),
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if rc != 0 {
		t.Fatalf("ExecNative exit code = %d, want 0 (stderr=%q)", rc, stderr.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != want {
		t.Fatalf("ExecNative arg = %q, want %q", got, want)
	}
}

func TestDispatchEnvGuardedSkipsGuard(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	wantBin := writeFakeScript(t, realDir, "git", "exit 0")

	guardCalls := 0
	var execOpts dispatch.ExecOptions
	rc := dispatch.Dispatch(context.Background(), "git", []string{"clone", "https://example.com/acme/repo.git"}, dispatch.Options{
		PathEnv: realDir,
		Env:     []string{dispatch.EnvGuarded + "=1", "FOO=bar"},
		Guard: func(_ context.Context, _ argv.Classification, _ string, _ []string) ux.GuardVerdict {
			guardCalls++
			return ux.GuardVerdict{Action: core.GuardActionDeny}
		},
		Exec: func(o dispatch.ExecOptions) int {
			execOpts = o
			return 0
		},
	})
	if rc != 0 {
		t.Fatalf("Dispatch rc = %d, want 0", rc)
	}
	if guardCalls != 0 {
		t.Fatalf("guard called %d times with %s=1, want 0", guardCalls, dispatch.EnvGuarded)
	}
	if execOpts.Binary != wantBin {
		t.Fatalf("Exec binary = %q, want %q", execOpts.Binary, wantBin)
	}
}

func TestDispatchEnvBypassPassesOnceAndStripsChildEnv(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	writeFakeScript(t, realDir, "git", "exit 0")

	guardCalls := 0
	var childEnv []string
	rc := dispatch.Dispatch(context.Background(), "git", []string{"clone", "https://example.com/acme/repo.git"}, dispatch.Options{
		PathEnv: realDir,
		Env:     []string{"KEEP=1", dispatch.EnvBypass + "=1"},
		Guard: func(_ context.Context, _ argv.Classification, _ string, _ []string) ux.GuardVerdict {
			guardCalls++
			return ux.GuardVerdict{Action: core.GuardActionDeny}
		},
		Exec: func(o dispatch.ExecOptions) int {
			childEnv = o.Env
			return 0
		},
	})
	if rc != 0 {
		t.Fatalf("Dispatch rc = %d, want 0", rc)
	}
	if guardCalls != 0 {
		t.Fatalf("guard called %d times with %s=1, want 0", guardCalls, dispatch.EnvBypass)
	}
	if hasEnvKey(childEnv, dispatch.EnvBypass) {
		t.Fatalf("child env still contains %s: %v", dispatch.EnvBypass, childEnv)
	}
	if !hasEnvKey(childEnv, "KEEP") {
		t.Fatalf("child env dropped KEEP: %v", childEnv)
	}
}

func TestDispatchFastPathSkipsGuard(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	writeFakeScript(t, realDir, "git", "exit 0")

	guardCalls := 0
	rc := dispatch.Dispatch(context.Background(), "git", []string{"status"}, dispatch.Options{
		PathEnv: realDir,
		Env:     []string{"HOME=" + tmp},
		Guard: func(_ context.Context, _ argv.Classification, _ string, _ []string) ux.GuardVerdict {
			guardCalls++
			return ux.GuardVerdict{Action: core.GuardActionDeny}
		},
		Exec: func(_ dispatch.ExecOptions) int { return 0 },
	})
	if rc != 0 || guardCalls != 0 {
		t.Fatalf("fast-path Dispatch rc=%d guardCalls=%d, want 0 and 0", rc, guardCalls)
	}
}

func TestDispatchGuardedMissingBinaryReturns127(t *testing.T) {
	tmp := t.TempDir()
	emptyDir := filepath.Join(tmp, "empty")
	_ = os.MkdirAll(emptyDir, 0o755)

	execCalled := false
	rc := dispatch.Dispatch(context.Background(), "git", []string{"status"}, dispatch.Options{
		PathEnv: emptyDir,
		Env:     []string{},
		Exec: func(_ dispatch.ExecOptions) int {
			execCalled = true
			return 0
		},
	})
	if rc != dispatch.ExitNotFound {
		t.Fatalf("Dispatch missing binary rc = %d, want %d", rc, dispatch.ExitNotFound)
	}
	if execCalled {
		t.Fatalf("Exec called despite missing native binary")
	}
}

func TestDispatchGuardedAskNonTTYAborts78(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	writeFakeScript(t, realDir, "git", "exit 0")

	execCalled := false
	rc := dispatch.Dispatch(context.Background(), "git", []string{"clone", "https://example.com/external/repo.git"}, dispatch.Options{
		PathEnv:             realDir,
		Env:                 []string{"CI=1"},
		ForceNonInteractive: true,
		Guard: func(_ context.Context, _ argv.Classification, _ string, _ []string) ux.GuardVerdict {
			return ux.GuardVerdict{
				Action:   core.GuardActionAsk,
				GuardApp: "untrusted-repo-guard",
				Reason:   "untrusted owner",
			}
		},
		Exec: func(_ dispatch.ExecOptions) int {
			execCalled = true
			return 0
		},
	})
	if rc != ux.ExitGuardAskNonTTY {
		t.Fatalf("Dispatch non-TTY ask rc = %d, want %d", rc, ux.ExitGuardAskNonTTY)
	}
	if execCalled {
		t.Fatalf("Exec called on non-TTY ask abort")
	}
}

func TestStripBypassEnvDoesNotMutateInput(t *testing.T) {
	in := []string{"A=1", dispatch.EnvBypass + "=1", "B=2"}
	got := dispatch.StripBypassEnv(in)
	if len(in) != 3 || !hasEnvKey(in, dispatch.EnvBypass) {
		t.Fatalf("input slice mutated: %v", in)
	}
	if hasEnvKey(got, dispatch.EnvBypass) {
		t.Fatalf("stripped env still contains %s: %v", dispatch.EnvBypass, got)
	}
	if len(got) != 2 || got[0] != "A=1" || got[1] != "B=2" {
		t.Fatalf("stripped env = %v, want [A=1 B=2]", got)
	}
}

func hasEnvKey(env []string, key string) bool {
	prefix := key + "="
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			return true
		}
	}
	return false
}
