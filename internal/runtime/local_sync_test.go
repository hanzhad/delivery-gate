package runtime

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeFakeCheckout(t *testing.T, gitAsFile bool) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	gitPath := filepath.Join(root, ".git")
	if gitAsFile {
		if err := os.WriteFile(gitPath, []byte("gitdir: /tmp/worktree\n"), 0o644); err != nil {
			t.Fatalf("write .git file: %v", err)
		}
	} else {
		if err := os.MkdirAll(gitPath, 0o755); err != nil {
			t.Fatalf("mkdir .git: %v", err)
		}
	}
	return root
}

func hasEnvEntry(env []string, want string) bool {
	for _, entry := range env {
		if entry == want {
			return true
		}
	}
	return false
}

func TestSyncLocalCheckoutSuccessWithInjectedRunner(t *testing.T) {
	root := makeFakeCheckout(t, false)
	var calls [][]string

	runner := func(ctx context.Context, argv []string, env []string) (GitResult, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Errorf("expected context deadline on git call %v", argv)
		}
		if !hasEnvEntry(env, "GIT_TERMINAL_PROMPT=0") {
			t.Errorf("expected GIT_TERMINAL_PROMPT=0 in env for call %v", argv)
		}
		cp := append([]string(nil), argv...)
		calls = append(calls, cp)
		if len(argv) >= 4 && argv[3] == "symbolic-ref" {
			return GitResult{ExitCode: 0, Stdout: "main\n"}, nil
		}
		return GitResult{ExitCode: 0}, nil
	}

	warn := SyncLocalCheckout(context.Background(), root, " main ", SyncOptions{Runner: runner})
	if warn != "" {
		t.Fatalf("expected empty warning, got %q", warn)
	}

	wantCalls := [][]string{
		{"git", "-C", root, "symbolic-ref", "--quiet", "--short", "HEAD"},
		{"git", "-C", root, "status", "--porcelain"},
		{"git", "-C", root, "pull", "--ff-only"},
	}
	if len(calls) != len(wantCalls) {
		t.Fatalf("got %d git calls (%v), want %d", len(calls), calls, len(wantCalls))
	}
	for i := range wantCalls {
		if strings.Join(calls[i], "\x00") != strings.Join(wantCalls[i], "\x00") {
			t.Errorf("call[%d] = %v, want %v", i, calls[i], wantCalls[i])
		}
	}
}

func TestSyncLocalCheckoutValidationWarnings(t *testing.T) {
	t.Run("empty default branch", func(t *testing.T) {
		root := makeFakeCheckout(t, false)
		warn := SyncLocalCheckout(context.Background(), root, "   ", SyncOptions{})
		want := "skipped local sync: default_branch is empty"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})

	t.Run("missing checkout directory", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		warn := SyncLocalCheckout(context.Background(), missing, "main", SyncOptions{})
		want := "skipped local sync: checkout directory not found (" + missing + ")"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})

	t.Run("checkout path is a regular file", func(t *testing.T) {
		filePath := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
			t.Fatalf("write file: %v", err)
		}
		warn := SyncLocalCheckout(context.Background(), filePath, "main", SyncOptions{})
		want := "skipped local sync: checkout directory not found (" + filePath + ")"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})

	t.Run("not a git checkout", func(t *testing.T) {
		nonGit := filepath.Join(t.TempDir(), "plain")
		if err := os.MkdirAll(nonGit, 0o755); err != nil {
			t.Fatalf("mkdir plain: %v", err)
		}
		warn := SyncLocalCheckout(context.Background(), nonGit, "main", SyncOptions{})
		want := "skipped local sync: not a git checkout (" + nonGit + ")"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})

	t.Run("worktree .git file allowed", func(t *testing.T) {
		root := makeFakeCheckout(t, true)
		runner := func(_ context.Context, argv []string, _ []string) (GitResult, error) {
			if len(argv) >= 4 && argv[3] == "symbolic-ref" {
				return GitResult{ExitCode: 0, Stdout: "main\n"}, nil
			}
			return GitResult{ExitCode: 0}, nil
		}
		if warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{Runner: runner}); warn != "" {
			t.Errorf("expected empty warning for worktree .git file, got %q", warn)
		}
	})

	t.Run("symlink checkout directory rejected", func(t *testing.T) {
		realRoot := makeFakeCheckout(t, false)
		symRoot := filepath.Join(t.TempDir(), "sym-repo")
		if err := os.Symlink(realRoot, symRoot); err == nil {
			warn := SyncLocalCheckout(context.Background(), symRoot, "main", SyncOptions{})
			want := "skipped local sync: symlink checkout directory (" + symRoot + ")"
			if warn != want {
				t.Errorf("got %q, want %q", warn, want)
			}
			warnTrailing := SyncLocalCheckout(context.Background(), symRoot+string(filepath.Separator), "main", SyncOptions{})
			if warnTrailing != want {
				t.Errorf("trailing separator got %q, want %q", warnTrailing, want)
			}
		}
	})

	t.Run("symlink .git metadata rejected", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "repo-sym-git")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatalf("mkdir repo: %v", err)
		}
		outsideGit := filepath.Join(t.TempDir(), "outside-git")
		if err := os.MkdirAll(outsideGit, 0o755); err != nil {
			t.Fatalf("mkdir outside-git: %v", err)
		}
		gitLink := filepath.Join(root, ".git")
		if err := os.Symlink(outsideGit, gitLink); err == nil {
			warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{})
			want := "skipped local sync: symlink git metadata (" + gitLink + ")"
			if warn != want {
				t.Errorf("got %q, want %q", warn, want)
			}
		}
	})
}

func TestSyncLocalCheckoutBranchAndStatusWarnings(t *testing.T) {
	root := makeFakeCheckout(t, false)

	t.Run("detached HEAD", func(t *testing.T) {
		runner := func(_ context.Context, _ []string, _ []string) (GitResult, error) {
			return GitResult{ExitCode: 1}, nil
		}
		warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{Runner: runner})
		want := "skipped local sync: cannot resolve branch (detached HEAD)"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})

	t.Run("branch mismatch stops before status", func(t *testing.T) {
		callCount := 0
		runner := func(_ context.Context, _ []string, _ []string) (GitResult, error) {
			callCount++
			return GitResult{ExitCode: 0, Stdout: "feat/demo\n"}, nil
		}
		warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{Runner: runner})
		want := "skipped local sync: branch 'feat/demo' does not match 'main'"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
		if callCount != 1 {
			t.Errorf("expected 1 git call on branch mismatch, got %d", callCount)
		}
	})

	t.Run("git status failed with empty output", func(t *testing.T) {
		runner := func(_ context.Context, argv []string, _ []string) (GitResult, error) {
			if argv[3] == "symbolic-ref" {
				return GitResult{ExitCode: 0, Stdout: "main\n"}, nil
			}
			return GitResult{ExitCode: 128}, nil
		}
		warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{Runner: runner})
		want := "skipped local sync: git status failed (exit 128)"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})

	t.Run("dirty working tree stops before pull", func(t *testing.T) {
		callCount := 0
		runner := func(_ context.Context, argv []string, _ []string) (GitResult, error) {
			callCount++
			if argv[3] == "symbolic-ref" {
				return GitResult{ExitCode: 0, Stdout: "main\n"}, nil
			}
			return GitResult{ExitCode: 0, Stdout: " M core/x.py\n"}, nil
		}
		warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{Runner: runner})
		want := "skipped local sync: working tree is dirty"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
		if callCount != 2 {
			t.Errorf("expected 2 git calls on dirty tree, got %d", callCount)
		}
	})

	t.Run("pull ff-only failed", func(t *testing.T) {
		runner := func(_ context.Context, argv []string, _ []string) (GitResult, error) {
			switch argv[3] {
			case "symbolic-ref":
				return GitResult{ExitCode: 0, Stdout: "main\n"}, nil
			case "status":
				return GitResult{ExitCode: 0}, nil
			default:
				return GitResult{ExitCode: 1, Stderr: "fatal: Not possible to fast-forward, aborting.\n"}, nil
			}
		}
		warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{Runner: runner})
		want := "local sync failed: fatal: Not possible to fast-forward, aborting."
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})
}

func TestSyncLocalCheckoutTimeoutErrorAndPanicRecovery(t *testing.T) {
	root := makeFakeCheckout(t, false)

	t.Run("custom timeout", func(t *testing.T) {
		runner := func(_ context.Context, _ []string, _ []string) (GitResult, error) {
			return GitResult{}, context.DeadlineExceeded
		}
		warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{
			Timeout: 2500 * time.Millisecond,
			Runner:  runner,
		})
		want := "local sync timed out after 2.5s"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})

	t.Run("default timeout and nil context", func(t *testing.T) {
		runner := func(_ context.Context, _ []string, _ []string) (GitResult, error) {
			return GitResult{}, context.DeadlineExceeded
		}
		var nilCtx context.Context
		warn := SyncLocalCheckout(nilCtx, root, "main", SyncOptions{Runner: runner})
		want := "local sync timed out after 10s"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})

	t.Run("runner error", func(t *testing.T) {
		runner := func(_ context.Context, _ []string, _ []string) (GitResult, error) {
			return GitResult{}, errors.New("git binary unavailable")
		}
		warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{Runner: runner})
		want := "local sync failed: git binary unavailable"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})

	t.Run("panic recovery", func(t *testing.T) {
		runner := func(_ context.Context, _ []string, _ []string) (GitResult, error) {
			panic("unexpected runner crash")
		}
		warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{Runner: runner})
		want := "local sync failed: unexpected runner crash"
		if warn != want {
			t.Errorf("got %q, want %q", warn, want)
		}
	})
}

func TestSyncLocalCheckoutRedaction(t *testing.T) {
	root := makeFakeCheckout(t, false)
	hex64 := strings.Repeat("a1", 32)
	sha40 := strings.Repeat("b2", 20)

	runner := func(_ context.Context, argv []string, _ []string) (GitResult, error) {
		switch argv[3] {
		case "symbolic-ref":
			return GitResult{ExitCode: 0, Stdout: "main\n"}, nil
		case "status":
			return GitResult{ExitCode: 0}, nil
		default:
			return GitResult{
				ExitCode: 1,
				Stderr:   `auth failed: token=supersecret api_key: "topsecret" sha=` + sha40 + ` digest=` + hex64,
			}, nil
		}
	}

	warn := SyncLocalCheckout(context.Background(), root, "main", SyncOptions{
		Runner:        runner,
		SensitiveKeys: []string{"token", "api_key"},
	})
	if strings.Contains(warn, "supersecret") || strings.Contains(warn, "topsecret") {
		t.Errorf("sensitive key values leaked in warning: %q", warn)
	}
	if strings.Contains(warn, hex64) {
		t.Errorf("64-hex token leaked in warning: %q", warn)
	}
	if !strings.Contains(warn, sha40) {
		t.Errorf("expected 40-char git SHA to remain visible in warning: %q", warn)
	}
	if !strings.Contains(warn, `token=[REDACTED]`) || !strings.Contains(warn, `api_key: "[REDACTED]"`) {
		t.Errorf("expected key-preserving redaction format, got %q", warn)
	}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestSyncLocalCheckoutRealGitFastForwardAndDiverged(t *testing.T) {
	tmp := t.TempDir()
	bare := filepath.Join(tmp, "remote.git")
	local := filepath.Join(tmp, "local")
	peer := filepath.Join(tmp, "peer")

	if err := os.MkdirAll(bare, 0o755); err != nil {
		t.Fatalf("mkdir bare: %v", err)
	}
	runTestGit(t, bare, "init", "--bare")

	if err := os.MkdirAll(local, 0o755); err != nil {
		t.Fatalf("mkdir local: %v", err)
	}
	runTestGit(t, local, "init", "-b", "main")
	runTestGit(t, local, "config", "user.name", "Test User")
	runTestGit(t, local, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(local, "README.md"), []byte("init\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runTestGit(t, local, "add", "README.md")
	runTestGit(t, local, "commit", "-m", "chore: initial commit")
	runTestGit(t, local, "remote", "add", "origin", bare)
	runTestGit(t, local, "push", "-u", "origin", "main")

	cloneCmd := exec.Command("git", "clone", "-b", "main", bare, peer)
	if out, err := cloneCmd.CombinedOutput(); err != nil {
		t.Fatalf("git clone peer failed: %v\n%s", err, string(out))
	}
	runTestGit(t, peer, "config", "user.name", "Peer User")
	runTestGit(t, peer, "config", "user.email", "peer@example.com")
	if err := os.WriteFile(filepath.Join(peer, "merged.txt"), []byte("upstream\n"), 0o644); err != nil {
		t.Fatalf("write merged.txt: %v", err)
	}
	runTestGit(t, peer, "add", "merged.txt")
	runTestGit(t, peer, "commit", "-m", "feat: upstream merge")
	runTestGit(t, peer, "push", "origin", "main")
	remoteHead := runTestGit(t, peer, "rev-parse", "HEAD")

	// Clean checkout on main fast-forwards to upstream HEAD.
	if warn := SyncLocalCheckout(context.Background(), local, "main", SyncOptions{}); warn != "" {
		t.Fatalf("expected clean fast-forward sync to succeed, got %q", warn)
	}
	if gotHead := runTestGit(t, local, "rev-parse", "HEAD"); gotHead != remoteHead {
		t.Fatalf("local HEAD = %s, want %s", gotHead, remoteHead)
	}

	// Dirty checkout skips without modifying untracked file.
	dirtyFile := filepath.Join(local, "untracked.txt")
	if err := os.WriteFile(dirtyFile, []byte("keep me\n"), 0o644); err != nil {
		t.Fatalf("write dirty file: %v", err)
	}
	if warn := SyncLocalCheckout(context.Background(), local, "main", SyncOptions{}); warn != "skipped local sync: working tree is dirty" {
		t.Fatalf("expected dirty warning, got %q", warn)
	}
	if err := os.Remove(dirtyFile); err != nil {
		t.Fatalf("remove dirty file: %v", err)
	}

	// Diverged history fails fast-forward cleanly and preserves local commit.
	if err := os.WriteFile(filepath.Join(local, "local.txt"), []byte("local\n"), 0o644); err != nil {
		t.Fatalf("write local.txt: %v", err)
	}
	runTestGit(t, local, "add", "local.txt")
	runTestGit(t, local, "commit", "-m", "feat: local diverge")
	localHeadBefore := runTestGit(t, local, "rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(peer, "peer2.txt"), []byte("peer2\n"), 0o644); err != nil {
		t.Fatalf("write peer2.txt: %v", err)
	}
	runTestGit(t, peer, "add", "peer2.txt")
	runTestGit(t, peer, "commit", "-m", "feat: peer diverge")
	runTestGit(t, peer, "push", "origin", "main")

	warn := SyncLocalCheckout(context.Background(), local, "main", SyncOptions{})
	if !strings.HasPrefix(warn, "local sync failed: ") {
		t.Fatalf("expected local sync failure on diverged branch, got %q", warn)
	}
	if gotHead := runTestGit(t, local, "rev-parse", "HEAD"); gotHead != localHeadBefore {
		t.Fatalf("diverged sync altered HEAD: got %s, want %s", gotHead, localHeadBefore)
	}
}
