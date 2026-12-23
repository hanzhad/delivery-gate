package shellharness_test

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
	rt "github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/shellharness"
	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
	"github.com/hanzhad/delivery-gate/internal/shellharness/ux"
)

func TestVerdictFromGuardResultHardBlock(t *testing.T) {
	cases := []struct {
		name string
		res  rt.ShellGuardResult
		want bool
	}{
		{
			name: "malware advisory id in reason",
			res: rt.ShellGuardResult{
				Action:      core.GuardActionDeny,
				Reason:      "blocked by MAL-2026-0001 advisory",
				MatchedApps: []string{"osv-pkg-guard"},
			},
			want: true,
		},
		{
			name: "tamper detected",
			res: rt.ShellGuardResult{
				Action:      core.GuardActionDeny,
				Reason:      "TAMPER_DETECTED in app lockfile",
				MatchedApps: []string{"untrusted-repo-guard"},
			},
			want: true,
		},
		{
			name: "engine perimeter",
			res: rt.ShellGuardResult{
				Action:      core.GuardActionDeny,
				Reason:      "engine_perimeter violation",
				MatchedApps: []string{"engine_perimeter"},
			},
			want: true,
		},
		{
			name: "normal untrusted owner ask",
			res: rt.ShellGuardResult{
				Action:      core.GuardActionAsk,
				Reason:      "owner not in trusted_owners",
				MatchedApps: []string{"untrusted-repo-guard"},
			},
			want: false,
		},
	}

	cls := argv.Classify("git", []string{"clone", "https://example.com/external/repo.git"})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := shellharness.VerdictFromGuardResult(cls, tc.res)
			if v.HardBlock != tc.want {
				t.Fatalf("HardBlock = %v, want %v (verdict=%+v)", v.HardBlock, tc.want, v)
			}
		})
	}
}

func TestVerdictFromGuardResultTrustTarget(t *testing.T) {
	t.Run("untrusted-repo-guard gets trusted_owners target", func(t *testing.T) {
		cls := argv.Classify("git", []string{"clone", "https://example.com/Acme/repo.git"})
		res := rt.ShellGuardResult{
			Action:      core.GuardActionAsk,
			MatchedApps: []string{"untrusted-repo-guard"},
			Reason:      "untrusted owner",
		}
		v := shellharness.VerdictFromGuardResult(cls, res)
		if v.TrustTarget == nil {
			t.Fatalf("TrustTarget = nil, want untrusted-repo-guard/trusted_owners")
		}
		if v.TrustTarget.App != "untrusted-repo-guard" || v.TrustTarget.Option != "trusted_owners" {
			t.Fatalf("TrustTarget = %+v, want app=untrusted-repo-guard option=trusted_owners", v.TrustTarget)
		}
		if len(v.TrustTarget.Entries) != 1 || v.TrustTarget.Entries[0] != "example.com/acme" {
			t.Fatalf("TrustTarget.Entries = %v, want [example.com/acme]", v.TrustTarget.Entries)
		}
	})

	t.Run("osv-pkg-guard gets allowlisted_packages target", func(t *testing.T) {
		cls := argv.Classify("npm", []string{"install", "left-pad"})
		res := rt.ShellGuardResult{
			Action:      core.GuardActionAsk,
			MatchedApps: []string{"osv-pkg-guard"},
			RawAppMeta: map[string]map[string]any{
				"osv-pkg-guard": {"packages": []string{"npm:left-pad"}},
			},
			Reason: "unreviewed package",
		}
		v := shellharness.VerdictFromGuardResult(cls, res)
		if v.TrustTarget == nil {
			t.Fatalf("TrustTarget = nil, want osv-pkg-guard/allowlisted_packages")
		}
		if v.TrustTarget.App != "osv-pkg-guard" || v.TrustTarget.Option != "allowlisted_packages" {
			t.Fatalf("TrustTarget = %+v, want app=osv-pkg-guard option=allowlisted_packages", v.TrustTarget)
		}
		if len(v.TrustTarget.Entries) != 1 || v.TrustTarget.Entries[0] != "npm:left-pad" {
			t.Fatalf("TrustTarget.Entries = %v, want [npm:left-pad]", v.TrustTarget.Entries)
		}
	})

	t.Run("host-node-guard always has nil TrustTarget", func(t *testing.T) {
		cls := argv.Classify("npm", []string{"install", "chalk"})
		res := rt.ShellGuardResult{
			Action:      core.GuardActionAsk,
			MatchedApps: []string{"host-node-guard"},
			Reason:      "host install check",
		}
		v := shellharness.VerdictFromGuardResult(cls, res)
		if v.TrustTarget != nil {
			t.Fatalf("TrustTarget for host-node-guard = %+v, want nil", v.TrustTarget)
		}
	})

	t.Run("local path clone has nil TrustTarget", func(t *testing.T) {
		cls := argv.Classify("git", []string{"clone", "/tmp/local-repo"})
		res := rt.ShellGuardResult{
			Action:      core.GuardActionAsk,
			MatchedApps: []string{"untrusted-repo-guard"},
			Reason:      "unparseable owner",
		}
		v := shellharness.VerdictFromGuardResult(cls, res)
		if v.TrustTarget != nil {
			t.Fatalf("TrustTarget for local path = %+v, want nil", v.TrustTarget)
		}
	})
}

func TestVerdictFromGuardResultInfraError(t *testing.T) {
	cls := argv.Classify("git", []string{"clone", "https://example.com/acme/repo.git"})
	boom := errors.New("guard timeout")
	v := shellharness.VerdictFromGuardResult(cls, rt.ShellGuardResult{
		Action:     core.GuardActionDeny,
		InfraError: boom,
	})
	if !errors.Is(v.InfraError, boom) {
		t.Fatalf("InfraError = %v, want %v", v.InfraError, boom)
	}
}

func TestNormalizeQuarantineURL(t *testing.T) {
	cases := []struct {
		name string
		tool string
		args []string
		want string
	}{
		{
			name: "gh shorthand normalized to github https git",
			tool: "gh",
			args: []string{"repo", "clone", "acme/demo"},
			want: "https://github.com/acme/demo.git",
		},
		{
			name: "https url preserved",
			tool: "git",
			args: []string{"clone", "https://example.org/acme/demo.git"},
			want: "https://example.org/acme/demo.git",
		},
		{
			name: "scp ssh url preserved",
			tool: "git",
			args: []string{"clone", "git@github.com:acme/demo.git"},
			want: "git@github.com:acme/demo.git",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cls := argv.Classify(tc.tool, tc.args)
			if got := shellharness.NormalizeQuarantineURL(cls); got != tc.want {
				t.Fatalf("NormalizeQuarantineURL = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseQuarantineResultDefensive(t *testing.T) {
	cases := []struct {
		name     string
		exitCode int
		raw      map[string]any
		want     ux.QuarantineResult
	}{
		{
			name:     "nil map does not panic",
			exitCode: 0,
			raw:      nil,
			want:     ux.QuarantineResult{ExitCode: 0},
		},
		{
			name:     "quarantine_path and scan_status",
			exitCode: 0,
			raw: map[string]any{
				"scan_status":     "SUSPICIOUS",
				"quarantine_path": "/tmp/q/repo",
				"summary":         "found suspicious postinstall",
			},
			want: ux.QuarantineResult{
				ExitCode:    0,
				ScanStatus:  "SUSPICIOUS",
				TargetPath:  "/tmp/q/repo",
				Quarantined: true,
				Summary:     "found suspicious postinstall",
			},
		},
		{
			name:     "fallback keys and wrong types ignored",
			exitCode: 1,
			raw: map[string]any{
				"status":      "QUARANTINED",
				"target_path": 12345,
				"clone_dir":   "/tmp/c/repo",
				"message":     "isolated",
			},
			want: ux.QuarantineResult{
				ExitCode:    1,
				ScanStatus:  "QUARANTINED",
				TargetPath:  "/tmp/c/repo",
				Quarantined: true,
				Summary:     "isolated",
			},
		},
		{
			name:     "explicit quarantined bool and verdict",
			exitCode: 0,
			raw: map[string]any{
				"verdict":     "CLEAN",
				"dest":        "/tmp/d/repo",
				"quarantined": false,
				"reason":      "clean scan",
			},
			want: ux.QuarantineResult{
				ExitCode:    0,
				ScanStatus:  "CLEAN",
				TargetPath:  "/tmp/d/repo",
				Quarantined: false,
				Summary:     "clean scan",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shellharness.ParseQuarantineResult(tc.exitCode, tc.raw)
			if got != tc.want {
				t.Fatalf("ParseQuarantineResult = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestShellHarnessExecSubcommandE2E(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}
	scriptName := "git"
	body := "#!/bin/sh\nprintf \"arg=%s bypass=%s\\n\" \"$1\" \"${DELIVERY_GATE_BYPASS:-unset}\"\n"
	if runtime.GOOS == "windows" {
		scriptName = "git.bat"
		body = "@echo off\r\necho arg=%~1 bypass=%DELIVERY_GATE_BYPASS%\r\n"
	}
	if err := os.WriteFile(filepath.Join(binDir, scriptName), []byte(body), 0o755); err != nil {
		t.Fatalf("write fake git: %v", err)
	}

	t.Setenv("PATH", binDir)
	t.Setenv("DELIVERY_GATE_BYPASS", "1")

	var stdout, stderr bytes.Buffer
	ctx := &rt.CLIContext{
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
		Stderr: &stderr,
		Cwd:    tmp,
	}
	rc := shellharness.RunShellHarnessCLI(context.Background(), ctx, []string{"exec", "git", "--", "status"})
	if rc != 0 {
		t.Fatalf("RunShellHarnessCLI exec rc = %d, want 0 (stderr=%q)", rc, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "arg=status") {
		t.Fatalf("stdout missing arg=status: %q", out)
	}
	if runtime.GOOS != "windows" && !strings.Contains(out, "bypass=unset") {
		t.Fatalf("DELIVERY_GATE_BYPASS leaked into child: %q", out)
	}
}
