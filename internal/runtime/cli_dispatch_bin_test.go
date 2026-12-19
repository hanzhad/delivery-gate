package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
)

var (
	compiledBinOnce sync.Once
	compiledBinDir  string
	compiledBinPath string
	compiledBinErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if compiledBinDir != "" {
		_ = os.RemoveAll(compiledBinDir)
	}
	os.Exit(code)
}

// compiledDeliveryGateBinary builds ./cmd/delivery-gate once per test process.
func compiledDeliveryGateBinary(t testing.TB) string {
	t.Helper()
	compiledBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "delivery-gate-bin-*")
		if err != nil {
			compiledBinErr = fmt.Errorf("mkdir temp binary dir: %w", err)
			return
		}
		compiledBinDir = dir
		binName := "delivery-gate"
		if goruntime.GOOS == "windows" {
			binName += ".exe"
		}
		binPath := filepath.Join(dir, binName)
		buildCmd := exec.Command("go", "build",
			"-ldflags", "-X github.com/hanzhad/delivery-gate/internal/runtime.Version=9.9.9-test",
			"-o", binPath,
			"../../cmd/delivery-gate",
		)
		if out, err := buildCmd.CombinedOutput(); err != nil {
			compiledBinErr = fmt.Errorf("go build ./cmd/delivery-gate failed: %w\n%s", err, string(out))
			return
		}
		compiledBinPath = binPath
	})
	if compiledBinErr != nil {
		t.Fatalf("%v", compiledBinErr)
	}
	return compiledBinPath
}

func TestCompiledBinaryEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	repo := filepath.Join(tmp, "repo")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	installTestApp(t, home, "fg-app", []string{"forge"}, "# Forge", "")
	if err := os.MkdirAll(filepath.Join(repo, "."+"delivery-gate"), 0o700); err != nil {
		t.Fatalf("mkdir repo config dir: %v", err)
	}
	cfgJSON := `{"version":3,"repo":"acme/demo","default_branch":"main","apps":{"fg":{"app":"fg-app","enabled":true}}}`
	if err := os.WriteFile(filepath.Join(repo, "."+"delivery-gate", "config.json"), []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	binPath := compiledDeliveryGateBinary(t)

	runBin := func(stdin string, args ...string) (int, string, string) {
		cmd := exec.Command(binPath, args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "DELIVERY_GATE_HOME="+home, "PR_GATE_STATE_DIR="+filepath.Join(tmp, "state"))
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("exec %v failed: %v", args, err)
			}
		}
		return code, stdout.String(), stderr.String()
	}

	// 1. --version with ldflags stamp.
	code, stdout, stderr := runBin("", "--version")
	if code != 0 || !strings.Contains(stdout, "9.9.9-test") {
		t.Fatalf("binary --version = (code=%d, out=%q, err=%q)", code, stdout, stderr)
	}

	// 2. --version --json.
	code, stdout, _ = runBin("", "--version", "--json")
	var verPayload map[string]any
	if code != 0 || json.Unmarshal([]byte(stdout), &verPayload) != nil || verPayload["version"] != "9.9.9-test" {
		t.Fatalf("binary --version --json = (code=%d, out=%q)", code, stdout)
	}

	// 3. --help.
	code, stdout, _ = runBin("", "--help")
	if code != 0 || !strings.Contains(stdout, "delivery-gate") || !strings.Contains(stdout, "upgrade") {
		t.Fatalf("binary --help = (code=%d, out=%q)", code, stdout)
	}

	// 4. guard check.
	code, stdout, stderr = runBin(`{"tool_name":"read_file","args":{"Path":"README.md"}}`, "guard", "check")
	if code != 0 || !strings.Contains(stdout, "allow") {
		t.Fatalf("binary guard check = (code=%d, out=%q, err=%q)", code, stdout, stderr)
	}

	// 5. config get.
	code, stdout, stderr = runBin("", "config", "get", "--project-root", repo, "--json")
	if code != 0 || !strings.Contains(stdout, `"acme/demo"`) {
		t.Fatalf("binary config get = (code=%d, out=%q, err=%q)", code, stdout, stderr)
	}

	// 6. diff-check --help and upgrade --help.
	code, _, stderr = runBin("", "diff-check", "--help")
	if code != 0 || !strings.Contains(stderr, "max-prod-lines") {
		t.Fatalf("binary diff-check --help = (code=%d, err=%q)", code, stderr)
	}
	code, _, stderr = runBin("", "upgrade", "--help")
	if code != 0 || !strings.Contains(stderr, "check") {
		t.Fatalf("binary upgrade --help = (code=%d, err=%q)", code, stderr)
	}
}
