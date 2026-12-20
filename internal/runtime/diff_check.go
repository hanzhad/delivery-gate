package runtime

import (
	"fmt"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// DiffCheckOptions configures local git diff budget evaluation.
type DiffCheckOptions struct {
	Cwd, RevRange                                                        string
	MaxProdLines, MaxProdBytes, MaxTestLines, MaxTestBytes, MaxZeroBytes int
	TestGlobs, GeneratedGlobs, FixtureGlobs                              []string
	GitDiff                                                              func(cwd, revRange string) (string, error)
}

// DiffCheckResult summarizes bucket totals against configured budgets.
type DiffCheckResult struct {
	OK        bool     `json:"ok"`
	Status    string   `json:"status"`
	ProdLines int      `json:"prod_lines"`
	ProdBytes int      `json:"prod_bytes"`
	TestLines int      `json:"test_lines"`
	TestBytes int      `json:"test_bytes"`
	ZeroBytes int      `json:"zero_bytes"`
	Breaches  []string `json:"breaches,omitempty"`
}

// RunDiffCheck evaluates git diff additions against line and byte budgets.
func RunDiffCheck(opts DiffCheckOptions) (DiffCheckResult, error) {
	diffFn := opts.GitDiff
	if diffFn == nil {
		diffFn = sysRunGitDiff
	}
	rawDiff, err := diffFn(firstNonEmptyRT(opts.Cwd, "."), opts.RevRange)
	if err != nil {
		return DiffCheckResult{}, err
	}
	res := DiffCheckResult{Status: "OK"}
	for _, f := range core.ParseUnifiedDiff(rawDiff) {
		switch sysClassifyBucket(f.Path, opts.TestGlobs, opts.GeneratedGlobs, opts.FixtureGlobs) {
		case "zero":
			res.ZeroBytes += f.AddedBytes
		case "test":
			res.TestLines, res.TestBytes = res.TestLines+f.Additions, res.TestBytes+f.AddedBytes
		default:
			res.ProdLines, res.ProdBytes = res.ProdLines+f.Additions, res.ProdBytes+f.AddedBytes
		}
	}
	for _, c := range [5]struct {
		l          string
		g, lim, fb int
	}{
		{"prod_lines", res.ProdLines, opts.MaxProdLines, 600}, {"prod_bytes", res.ProdBytes, opts.MaxProdBytes, 24576}, {"test_lines", res.TestLines, opts.MaxTestLines, 1500}, {"test_bytes", res.TestBytes, opts.MaxTestBytes, 61440}, {"zero_bytes", res.ZeroBytes, opts.MaxZeroBytes, 2097152},
	} {
		if c.lim <= 0 {
			c.lim = c.fb
		}
		if c.g > c.lim {
			res.Breaches = append(res.Breaches, fmt.Sprintf("%s %d > %d", c.l, c.g, c.lim))
		}
	}
	if res.OK = len(res.Breaches) == 0; !res.OK {
		res.Status = "SLICE_TOO_LARGE"
	}
	return res, nil
}
