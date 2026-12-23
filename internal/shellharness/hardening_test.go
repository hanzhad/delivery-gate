package shellharness

import (
	"context"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
	rt "github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
	"github.com/hanzhad/delivery-gate/internal/shellharness/ux"
)

func TestVerdictFromGuardResultMalwareIDPrecision(t *testing.T) {
	cls := argv.Classify("git", []string{"clone", "https://example.com/acme/repo.git"})

	cases := []struct {
		name      string
		reason    string
		wantBlock bool
	}{
		{
			name:      "MAL-formed is not a malware advisory",
			reason:    "guard saw MAL-formed input payload",
			wantBlock: false,
		},
		{
			name:      "MAL-2024-0001 triggers hard block",
			reason:    "blocked by MAL-2024-0001 advisory",
			wantBlock: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := rt.ShellGuardResult{
				Action:      core.GuardActionAsk,
				Reason:      tc.reason,
				MatchedApps: []string{"osv-pkg-guard"},
			}
			v := VerdictFromGuardResult(cls, res)
			if v.HardBlock != tc.wantBlock {
				t.Fatalf("HardBlock = %v, want %v (verdict=%+v)", v.HardBlock, tc.wantBlock, v)
			}
		})
	}
}

func TestQuarantineRunnerAndURLFallback(t *testing.T) {
	cls := argv.Classify("gh", []string{"repo", "clone", "acme/demo"})
	gotURL := NormalizeQuarantineURL(cls)
	if gotURL == "" {
		t.Fatalf("NormalizeQuarantineURL(%+v) returned empty string", cls)
	}
	if gotURL != "https://github.com/acme/demo.git" {
		t.Fatalf("NormalizeQuarantineURL = %q, want %q", gotURL, "https://github.com/acme/demo.git")
	}

	if got := NormalizeQuarantineURL(argv.Classification{}); got != "" {
		t.Fatalf("NormalizeQuarantineURL(empty) = %q, want empty string", got)
	}

	home := t.TempDir()
	runner := runtimeQuarantineRunner{
		env: rt.RuntimeEnv{HomeDir: home},
		cls: cls,
	}
	_, _ = runner.RunQuarantineClone(context.Background(), ux.QuarantineRequest{
		RepoURL: "",
		Cwd:     home,
	})
}