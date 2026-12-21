package sdktest

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hanzhad/delivery-gate/sdk"
)

type contractHarness struct{}

func (c *contractHarness) Install(context.Context, map[string]any) (any, error) {
	return map[string]any{"ok": true}, nil
}

func (c *contractHarness) Uninstall(context.Context, map[string]any) (any, error) {
	return map[string]any{"ok": true}, nil
}

func (c *contractHarness) Status(context.Context, map[string]any) (any, error) {
	return map[string]any{"ok": true}, nil
}

func (c *contractHarness) SyncRules(context.Context, map[string]any) (any, error) {
	return map[string]any{"ok": true}, nil
}

func (c *contractHarness) SyncGlobalRules(context.Context, map[string]any) (any, error) {
	return map[string]any{"ok": true}, nil
}

func writeTestManifest(t *testing.T, dir string, mf map[string]any) string {
	t.Helper()
	b, err := json.Marshal(mf)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	p := filepath.Join(dir, "app.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return p
}

func TestRunContractVerifiesManifestParityAndProtocol(t *testing.T) {
	mfPath := writeTestManifest(t, t.TempDir(), map[string]any{
		"schema":       1,
		"name":         "contract-harness",
		"version":      "1.0.0",
		"api_version":  1,
		"provides":     []string{"harness"},
		"capabilities": []string{"global_rules_sync"},
	})
	RunContract(t, &contractHarness{}, sdk.AppMeta{Name: "contract-harness", Version: "1.0.0"}, mfPath)
}

func TestRunBinaryContractVerifiesCompiledAppParity(t *testing.T) {
	tmp := t.TempDir()
	mfPath := writeTestManifest(t, tmp, map[string]any{
		"schema":       1,
		"name":         "bin-harness",
		"version":      "1.0.0",
		"api_version":  1,
		"provides":     []string{"harness"},
		"capabilities": []string{},
	})

	mainSrc := `package main

import (
	"context"
	"os"

	"github.com/hanzhad/delivery-gate/sdk"
)

type binHarness struct{}

func (b *binHarness) Install(context.Context, map[string]any) (any, error)   { return map[string]any{"ok": true}, nil }
func (b *binHarness) Uninstall(context.Context, map[string]any) (any, error) { return map[string]any{"ok": true}, nil }
func (b *binHarness) Status(context.Context, map[string]any) (any, error)    { return map[string]any{"ok": true}, nil }
func (b *binHarness) SyncRules(context.Context, map[string]any) (any, error) { return map[string]any{"ok": true}, nil }

func main() {
	os.Exit(sdk.RunCLI(&binHarness{}, sdk.AppMeta{Name: "bin-harness", Version: "1.0.0"}, os.Args[1:], os.Stdin, os.Stdout))
}
`
	srcDir := filepath.Join(tmp, "cmd")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir cmd: %v", err)
	}
	srcPath := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcPath, []byte(mainSrc), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	binName := "bin-harness"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmp, binName)
	cmd := exec.Command("go", "build", "-o", binPath, srcPath)
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build temp contract binary: %v\n%s", err, string(out))
	}

	RunBinaryContract(t, binPath, mfPath)
}
