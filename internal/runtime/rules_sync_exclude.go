package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

var leadDotSlRe = regexp.MustCompile(`^(?:\./)+`)

// GitOutputRunner executes a git command in projectRoot and returns stdout.
type GitOutputRunner func(ctx context.Context, projectRoot string, args ...string) (string, error)

// SyncKnownResult reports the outcome of syncing all known projects.
type SyncKnownResult struct {
	OK       bool                         `json:"ok"`
	Synced   []string                     `json:"synced"`
	Pruned   []string                     `json:"pruned"`
	Warnings []string                     `json:"warnings"`
	Results  map[string]SyncProjectResult `json:"results"`
}

func defaultRulesGitRunner(ctx context.Context, projectRoot string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", projectRoot}, args...)...)
	configureSubprocess(cmd)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func resolveGitExcludePath(ctx context.Context, projectRoot string, runner GitOutputRunner) string {
	if runner == nil {
		runner = defaultRulesGitRunner
	}
	out, err := runner(ctx, projectRoot, "rev-parse", "--git-path", "info/exclude")
	if err != nil {
		return ""
	}
	rel := strings.TrimSpace(out)
	if rel == "" {
		return ""
	}
	if filepath.IsAbs(rel) {
		return filepath.Clean(rel)
	}
	return filepath.Clean(filepath.Join(projectRoot, rel))
}

func atomicWriteFile(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".dg-exclude-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureGitExclude(ctx context.Context, projectRoot string, patterns []string, runner GitOutputRunner) (string, error) {
	var clean []string
	for _, pat := range patterns {
		norm := strings.TrimSpace(strings.ReplaceAll(pat, `\`, "/"))
		if norm != "" && !slices.Contains(clean, norm) {
			clean = append(clean, norm)
		}
	}
	if len(clean) == 0 {
		return "", nil
	}
	excl := resolveGitExcludePath(ctx, projectRoot, runner)
	if excl == "" {
		return "", nil
	}
	if err := checkPathNotLink(projectRoot); err != nil {
		return "", err
	}
	if err := checkPathNotLink(filepath.Join(projectRoot, ".git")); err != nil {
		return "", err
	}
	if err := checkPathNotLink(excl); err != nil {
		return "", err
	}
	if rel, err := filepath.Rel(projectRoot, excl); err == nil && !strings.HasPrefix(rel, "..") {
		for cur := excl; cur != projectRoot && cur != filepath.Dir(cur); cur = filepath.Dir(cur) {
			if err := checkPathNotLink(cur); err != nil {
				return "", err
			}
		}
	} else if err := checkPathNotLink(filepath.Dir(excl)); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(excl), 0o755); err != nil {
		return "", err
	}
	if err := checkPathNotLink(filepath.Dir(excl)); err != nil {
		return "", err
	}
	existing := ""
	if b, err := os.ReadFile(excl); err == nil {
		existing = string(b)
	}
	seen := map[string]bool{}
	for _, ln := range strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n") {
		seen[ln] = true
	}
	var missing []string
	for _, p := range clean {
		if !seen[p] {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return excl, nil
	}
	prefix := existing
	if prefix != "" && !strings.HasSuffix(prefix, "\n") {
		prefix += "\n"
	}
	if err := atomicWriteFile(excl, []byte(prefix+strings.Join(missing, "\n")+"\n"), 0o600); err != nil {
		return "", err
	}
	return excl, nil
}

func relativeExcludePattern(projectRoot, rawPath string) string {
	s := strings.TrimSpace(rawPath)
	if s == "" {
		return ""
	}
	var rel string
	if filepath.IsAbs(s) {
		rRoot, rPath := resolveAbs(projectRoot), resolveAbs(s)
		r, err := filepath.Rel(rRoot, rPath)
		if err != nil || r == "." || strings.HasPrefix(r, "..") {
			return ""
		}
		rel = filepath.ToSlash(r)
	} else {
		rel = leadDotSlRe.ReplaceAllString(strings.ReplaceAll(s, `\`, "/"), "")
	}
	if rel == "" || strings.HasPrefix(rel, "/") || slices.Contains(strings.Split(rel, "/"), "..") {
		return ""
	}
	return rel
}

func collectHarnessExcludes(projectRoot string, res, manifest map[string]any) []string {
	var patterns []string
	addSeq := func(items []string) {
		for _, item := range items {
			if rel := relativeExcludePattern(projectRoot, item); rel != "" && !slices.Contains(patterns, rel) {
				patterns = append(patterns, rel)
			}
		}
	}
	addSeq(asStrSliceRT(res["exclude_paths"]))
	if len(patterns) == 0 {
		addSeq(asStrSliceRT(res["written"]))
		addSeq(asStrSliceRT(res["paths"]))
	}
	if len(patterns) == 0 {
		if guard, ok := manifest["guard"].(map[string]any); ok {
			for _, gp := range asStrSliceRT(guard["protected_paths"]) {
				if strings.Contains(gp, "dg-") {
					addSeq([]string{gp})
				}
			}
		}
	}
	return patterns
}

// SyncKnownProjects syncs rules across all recorded known projects and prunes missing paths.
func SyncKnownProjects(ctx context.Context, opts SyncRulesOptions) (SyncKnownResult, error) {
	env := ResolveRuntimeEnv(nil)
	if opts.Env != nil {
		env = *opts.Env
	}
	projects, err := readKnownProjectsMap(env.StateDir)
	if err != nil {
		return SyncKnownResult{}, err
	}
	res := SyncKnownResult{OK: true, Synced: []string{}, Pruned: []string{}, Warnings: []string{}, Results: map[string]SyncProjectResult{}}
	if len(projects) == 0 {
		return res, nil
	}
	homeCfg, err := LoadHomeConfig(env.HomeDir)
	if err != nil {
		return SyncKnownResult{}, err
	}
	keys := make([]string, 0, len(projects))
	for k := range projects {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	kept := map[string]KnownProject{}
	falseVal := false
	for _, key := range keys {
		entry := projects[key]
		projPath := firstNonEmptyRT(entry.ProjectRoot, key)
		stProj, pErr := os.Stat(projPath)
		stCfg, cErr := os.Stat(filepath.Join(projPath, ".delivery-gate", "config.json"))
		missing := core.IsPathLink(projPath) || pErr != nil || !stProj.IsDir() ||
			core.IsPathLink(filepath.Join(projPath, ".delivery-gate")) || cErr != nil || stCfg.IsDir()
		if missing {
			res.Pruned = append(res.Pruned, key)
			res.Warnings = append(res.Warnings, "pruned missing project: "+projPath)
			if homeCfg.RulesDir != "" && pathExists(homeCfg.RulesDir) {
				slug := firstNonEmptyRT(entry.ProjectSlug, ProjectSlug(projPath, entry.Repo))
				if _, err := pruneSlugDir(homeCfg.RulesDir, slug, nil, nil); err != nil {
					return SyncKnownResult{}, err
				}
			}
			continue
		}
		kept[key] = entry
		subOpts := opts
		subOpts.RecordKnown = &falseVal
		projRes, sErr := SyncProjectRules(ctx, projPath, subOpts)
		if sErr != nil {
			var te *TrustError
			if errors.As(sErr, &te) && te.Code == "TAMPER_DETECTED" {
				return SyncKnownResult{}, sErr
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped rules sync for %s: %v", projPath, sErr))
			continue
		}
		res.Results[key] = projRes
		res.Synced = append(res.Synced, key)
	}
	if len(kept) != len(projects) {
		if _, err := writeKnownProjectsMap(env.StateDir, kept); err != nil {
			return SyncKnownResult{}, err
		}
	}
	return res, nil
}
