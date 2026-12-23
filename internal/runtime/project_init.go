package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// InitProjectOptions configures InitProject.
type InitProjectOptions struct {
	Env         *RuntimeEnv
	HarnessSync HarnessSyncFunc
	GitRunner   GitOutputRunner
}

// InitProjectResult reports the outcome of initializing and registering a project directory.
type InitProjectResult struct {
	OK                 bool              `json:"ok"`
	ProjectRoot        string            `json:"project_root"`
	ProjectSlug        string            `json:"project_slug"`
	ConfigPath         string            `json:"config_path"`
	Created            bool              `json:"created"`
	AlreadyInitialized bool              `json:"already_initialized"`
	Sync               SyncProjectResult `json:"sync"`
}

// InitProject creates .delivery-gate/config.json if absent, preserves existing configs, and syncs rules.
func InitProject(ctx context.Context, projectRoot string, opts InitProjectOptions) (InitProjectResult, error) {
	env := ResolveRuntimeEnv(nil)
	if opts.Env != nil {
		env = *opts.Env
	}
	raw := strings.TrimSpace(projectRoot)
	if raw == "" {
		raw = "."
	}
	root := expandHomePath(raw)
	if err := checkPathNotLink(root); err != nil {
		return InitProjectResult{}, err
	}
	st, err := os.Stat(root)
	if err != nil {
		return InitProjectResult{}, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("project directory is unavailable: %v", err))
	}
	if !st.IsDir() {
		return InitProjectResult{}, core.NewConfigError("INVALID_ARGS", fmt.Sprintf("project path is not a directory: %s", root))
	}
	resolved := canonicalProjectRoot(root)
	dgDir := filepath.Join(resolved, ".delivery-gate")
	cfgPath := filepath.Join(dgDir, "config.json")
	if err := checkPathNotLink(dgDir); err != nil {
		return InitProjectResult{}, err
	}
	if err := checkPathNotLink(cfgPath); err != nil {
		return InitProjectResult{}, err
	}

	var created, alreadyInitialized bool
	cfgStat, err := os.Stat(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(dgDir, 0o700); mkErr != nil {
			return InitProjectResult{}, fmt.Errorf("create %s: %w", dgDir, mkErr)
		}
		repo := detectInitRepo(ctx, resolved, opts.GitRunner)
		data, mErr := json.MarshalIndent(map[string]any{
			"version": 4,
			"repo":    repo,
			"presets": []any{},
			"apps":    map[string]any{},
		}, "", "  ")
		if mErr != nil {
			return InitProjectResult{}, fmt.Errorf("marshal %s: %w", cfgPath, mErr)
		}
		data = append(data, '\n')
		if wrErr := os.WriteFile(cfgPath, data, 0o600); wrErr != nil {
			return InitProjectResult{}, fmt.Errorf("write %s: %w", cfgPath, wrErr)
		}
		created = true
	} else if err != nil {
		return InitProjectResult{}, err
	} else if cfgStat.IsDir() {
		return InitProjectResult{}, core.NewConfigError("CONFIG_ERROR", fmt.Sprintf("config path is a directory: %s", cfgPath))
	} else {
		alreadyInitialized = true
	}

	syncRes, err := SyncProjectRules(ctx, resolved, SyncRulesOptions{
		Env:         &env,
		HarnessSync: opts.HarnessSync,
		GitRunner:   opts.GitRunner,
	})
	if err != nil {
		var te *TrustError
		if errors.As(err, &te) && te.Code == "TAMPER_DETECTED" {
			return InitProjectResult{}, err
		}
		syncRes = SyncProjectResult{
			OK:          true,
			Skipped:     true,
			ProjectRoot: resolved,
			Harnesses:   []string{},
			Written:     []string{},
			Pruned:      []string{},
			Excluded:    []string{},
			Warnings:    []string{err.Error()},
		}
	}
	if _, err := RecordKnownProject(env.StateDir, resolved, syncRes.Repo); err != nil {
		return InitProjectResult{}, err
	}
	slug := ProjectSlug(resolved, syncRes.Repo)
	return InitProjectResult{
		OK:                 true,
		ProjectRoot:        resolved,
		ProjectSlug:        slug,
		ConfigPath:         cfgPath,
		Created:            created,
		AlreadyInitialized: alreadyInitialized,
		Sync:               syncRes,
	}, nil
}

func detectInitRepo(ctx context.Context, root string, gitRunner GitOutputRunner) string {
	if gitRunner == nil {
		gitRunner = defaultRulesGitRunner
	}
	if out, err := gitRunner(ctx, root, "remote", "get-url", "origin"); err == nil {
		if repo := parseRemoteRepo(strings.TrimSpace(out)); repo != "" {
			return repo
		}
	}
	repo := "local/" + sanitizeInitRepoName(filepath.Base(root))
	if valid, err := core.ValidateSlug(repo, "repo", ""); err == nil {
		return valid
	}
	return "local/project"
}

func parseRemoteRepo(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var pathPart string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return ""
		}
		pathPart = u.Path
	} else if at := strings.Index(raw, "@"); at >= 0 {
		rest := raw[at+1:]
		colon := strings.Index(rest, ":")
		if colon <= 0 {
			return ""
		}
		pathPart = rest[colon+1:]
	} else {
		return ""
	}
	pathPart = strings.Trim(pathPart, "/")
	pathPart = strings.TrimSuffix(pathPart, ".git")
	pathPart = strings.Trim(pathPart, "/")
	parts := strings.Split(pathPart, "/")
	if len(parts) < 2 {
		return ""
	}
	owner, name := strings.TrimSpace(parts[len(parts)-2]), strings.TrimSpace(parts[len(parts)-1])
	if owner == "" || name == "" || owner == "." || owner == ".." || name == "." || name == ".." {
		return ""
	}
	candidate := owner + "/" + name
	if _, err := core.ValidateSlug(candidate, "repo", ""); err != nil {
		return ""
	}
	return candidate
}

func sanitizeInitRepoName(name string) string {
	var b strings.Builder
	prevDash := false
	prevDot := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			if r == '-' {
				if prevDash {
					continue
				}
				prevDash = true
				prevDot = false
			} else if r == '.' {
				if prevDot {
					continue
				}
				prevDot = true
				prevDash = false
			} else {
				prevDash = false
				prevDot = false
			}
			b.WriteRune(r)
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
			prevDot = false
		}
	}
	cleaned := strings.Trim(b.String(), "-.")
	if cleaned == "" {
		return "project"
	}
	return cleaned
}

// RunInitCLI implements the `delivery-gate init [dir]` CLI subcommand.
func RunInitCLI(ctx context.Context, nc *CLIContext, args []string) int {
	asJSON := false
	var dirArg string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--help" || a == "-h":
			_, _ = fmt.Fprintln(nc.Stdout, "usage: delivery-gate init [dir] [--json]")
			return 0
		case a == "--json" || a == "--format=json":
			asJSON = true
		case a == "--format" && i+1 < len(args):
			i++
			asJSON = strings.EqualFold(args[i], "json")
		case strings.HasPrefix(a, "--format="):
			asJSON = strings.EqualFold(strings.TrimPrefix(a, "--format="), "json")
		case strings.HasPrefix(a, "-"):
			msg := fmt.Sprintf("unknown flag %q", a)
			if asJSON {
				sysWriteJSON(nc.Stdout, map[string]any{"ok": false, "code": "INVALID_ARGS", "error": msg})
			} else {
				_, _ = fmt.Fprintf(nc.Stderr, "error: %s\n", msg)
			}
			return 2
		default:
			if dirArg != "" {
				msg := "expected at most one project directory argument"
				if asJSON {
					sysWriteJSON(nc.Stdout, map[string]any{"ok": false, "code": "INVALID_ARGS", "error": msg})
				} else {
					_, _ = fmt.Fprintf(nc.Stderr, "error: %s\n", msg)
				}
				return 2
			}
			dirArg = a
		}
	}
	if dirArg == "" {
		if nc.Cwd != "" {
			dirArg = nc.Cwd
		} else if wd, err := os.Getwd(); err == nil {
			dirArg = wd
		} else {
			dirArg = "."
		}
	}
	res, err := InitProject(ctx, dirArg, InitProjectOptions{
		Env:         &nc.Env,
		HarnessSync: nc.HarnessSync,
	})
	if err != nil {
		code := "ERROR"
		if ce := (*core.ConfigError)(nil); errors.As(err, &ce) {
			code = ce.Code
		} else if te := (*TrustError)(nil); errors.As(err, &te) {
			code = te.Code
		}
		if asJSON {
			sysWriteJSON(nc.Stdout, map[string]any{"ok": false, "code": code, "error": err.Error()})
		} else {
			_, _ = fmt.Fprintf(nc.Stderr, "error: %s\n", err.Error())
		}
		return 1
	}
	if asJSON {
		sysWriteJSON(nc.Stdout, res)
		return 0
	}
	if res.AlreadyInitialized {
		_, _ = fmt.Fprintf(nc.Stdout, "connected existing project %s (%s)\n", res.ProjectRoot, res.ProjectSlug)
	} else {
		_, _ = fmt.Fprintf(nc.Stdout, "initialized %s (%s)\n", res.ProjectRoot, res.ProjectSlug)
	}
	return 0
}