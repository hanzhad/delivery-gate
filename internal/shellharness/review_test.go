package shellharness_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	rt "github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/shellharness"
	"github.com/hanzhad/delivery-gate/internal/shellharness/install"
)

func TestShellHarnessInstallPopulatesProfiles(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	userHome := filepath.Join(tmp, "user")
	if err := os.MkdirAll(userHome, 0o755); err != nil {
		t.Fatalf("mkdir userHome: %v", err)
	}
	profilePath := filepath.Join(userHome, ".bashrc")
	if err := os.WriteFile(profilePath, []byte("# existing\n"), 0o600); err != nil {
		t.Fatalf("write .bashrc: %v", err)
	}
	t.Setenv("HOME", userHome)
	if goruntime.GOOS == "windows" {
		t.Setenv("USERPROFILE", userHome)
	}

	var stdout, stderr bytes.Buffer
	rc := shellharness.RunShellHarnessCLI(context.Background(), &rt.CLIContext{
		Env:    rt.RuntimeEnv{HomeDir: home},
		Stdout: &stdout,
		Stderr: &stderr,
	}, []string{"install", "--confirm-owner", "--no-user-path"})
	if rc != 0 {
		t.Fatalf("install rc = %d, want 0 (stderr=%q)", rc, stderr.String())
	}

	raw, err := os.ReadFile(filepath.Join(home, "shell-harness.json"))
	if err != nil {
		t.Fatalf("read shell-harness.json: %v", err)
	}
	var mf install.Manifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if goruntime.GOOS == "windows" {
		if len(mf.GitBashProfiles) == 0 {
			t.Fatalf("manifest GitBashProfiles empty: %+v", mf)
		}
	} else {
		if len(mf.Profiles) == 0 {
			t.Fatalf("manifest Profiles empty: %+v", mf)
		}
	}

	updated, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatalf("read updated .bashrc: %v", err)
	}
	if !strings.Contains(string(updated), install.MarkerBegin) {
		t.Fatalf(".bashrc missing MarkerBegin: %q", string(updated))
	}
}