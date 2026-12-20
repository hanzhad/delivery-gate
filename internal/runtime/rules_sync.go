package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

const (
	// ManagedMarkerPrefix marks rule files owned by delivery-gate.
	ManagedMarkerPrefix = "<!-- delivery-gate:managed app="
	// PresetManagedMarkerPrefix marks preset rule files owned by delivery-gate.
	PresetManagedMarkerPrefix = "<!-- delivery-gate:managed preset="
	// ManagedMarkerSuffix terminates the managed rule file marker.
	ManagedMarkerSuffix = " -->"
	// KnownProjectsFilename stores known synced project roots in the state directory.
	KnownProjectsFilename = "known-projects.json"
)

var ruleSlugRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// HomeConfig holds validated Tier 2 settings from $DELIVERY_GATE_HOME/config.json.
type HomeConfig struct {
	RulesDir  string   `json:"rules_dir,omitempty"`
	Harnesses []string `json:"harnesses,omitempty"`
}

// KnownProject records a synced project root and slug in known-projects.json.
type KnownProject struct {
	ProjectRoot string `json:"project_root"`
	Repo        string `json:"repo"`
	ProjectSlug string `json:"project_slug"`
	UpdatedAt   string `json:"updated_at"`
}

// RuleDoc carries verified AGENTS.md and optional SKILL.md content for an active app.
type RuleDoc struct {
	App      string `json:"app"`
	AgentsMD string `json:"agents_md"`
	SkillMD  string `json:"skill_md,omitempty"`
}

// PresetRuleDoc carries verified AGENTS.md guidance content for an active preset.
type PresetRuleDoc struct {
	Preset   string `json:"preset"`
	Provider string `json:"provider"`
	Name     string `json:"name"`
	AgentsMD string `json:"agents_md"`
}

// HarnessSyncRequest carries rule projection inputs for a harness adapter.
type HarnessSyncRequest struct {
	ProjectRoot, Repo, DefaultBranch string
	Rules                            []RuleDoc
	Presets                          []PresetRuleDoc
	ActiveApps                       []string
	DeliveryGateBin, OSName          string
}

// HarnessSyncFunc invokes an installed harness adapter to project rules into a repository.
type HarnessSyncFunc func(ctx context.Context, harnessName string, req HarnessSyncRequest) (map[string]any, error)

// SyncRulesOptions configures SyncProjectRules and SyncKnownProjects.
type SyncRulesOptions struct {
	Env                     *RuntimeEnv
	RecordKnown             *bool
	DeliveryGateBin, OSName string
	ConfigLoader            func(projectRoot string) (core.ProjectConfig, error)
	HarnessSync             HarnessSyncFunc
	GitRunner               GitOutputRunner
}

// SyncProjectResult reports the outcome of projecting rules for one repository.
type SyncProjectResult struct {
	OK             bool                      `json:"ok"`
	Skipped        bool                      `json:"skipped"`
	Reason         string                    `json:"reason,omitempty"`
	ProjectRoot    string                    `json:"project_root"`
	Repo           string                    `json:"repo,omitempty"`
	ActiveApps     []string                  `json:"active_apps,omitempty"`
	RulesApps      []string                  `json:"rules_apps,omitempty"`
	Harnesses      []string                  `json:"harnesses"`
	HarnessResults map[string]map[string]any `json:"harness_results,omitempty"`
	Written        []string                  `json:"written"`
	Pruned         []string                  `json:"pruned"`
	Excluded       []string                  `json:"excluded"`
	ExcludeFile    string                    `json:"exclude_file,omitempty"`
}

// ManagedMarker returns the HTML comment marker identifying managed rules for appName.
func ManagedMarker(appName string) string { return ManagedMarkerPrefix + appName + ManagedMarkerSuffix }

// PresetManagedMarker returns the HTML comment marker identifying managed rules for presetRef.
func PresetManagedMarker(presetRef string) string {
	return PresetManagedMarkerPrefix + presetRef + ManagedMarkerSuffix
}

func buildHarnessSyncParams(req HarnessSyncRequest) map[string]any {
	activeApps, apps, presets := req.ActiveApps, req.Rules, req.Presets
	if activeApps == nil {
		activeApps = []string{}
	}
	if apps == nil {
		apps = []RuleDoc{}
	}
	if presets == nil {
		presets = []PresetRuleDoc{}
	}
	return map[string]any{
		"scope":             "project",
		"project_root":      req.ProjectRoot,
		"repo":              req.Repo,
		"default_branch":    req.DefaultBranch,
		"delivery_gate_bin": firstNonEmptyRT(strings.TrimSpace(req.DeliveryGateBin), "delivery-gate"),
		"os_name":           firstNonEmptyRT(strings.TrimSpace(req.OSName), goruntime.GOOS),
		"active_apps":       activeApps,
		"apps":              apps,
		"presets":           presets,
	}
}

// DefaultHarnessSync returns an AppHost-backed HarnessSyncFunc invoking harness.sync_rules over stdio.
func DefaultHarnessSync(env RuntimeEnv) HarnessSyncFunc {
	return func(ctx context.Context, harnessName string, req HarnessSyncRequest) (map[string]any, error) {
		host := NewAppHost(AppHostConfig{
			HomeDir:       env.HomeDir,
			StateDir:      env.StateDir,
			ProjectRoot:   req.ProjectRoot,
			Repo:          req.Repo,
			DefaultBranch: req.DefaultBranch,
			Resolver:      resolveVerifiedApp,
		})
		defer host.Close()
		raw, err := host.Call(ctx, harnessName, nil, "harness.sync_rules", buildHarnessSyncParams(req), CallOptions{})
		if err != nil {
			return nil, err
		}
		res, ok := raw.(map[string]any)
		if !ok || res == nil {
			return nil, newAppHostError("bad harness.sync_rules result:"+harnessName, "BLOCKED_INFRA", harnessName, "", nil)
		}
		return res, nil
	}
}

// KnownProjectsPath returns the path to known-projects.json under stateDir.
func KnownProjectsPath(stateDir string) string { return filepath.Join(stateDir, KnownProjectsFilename) }

func checkPathNotLink(p string) error {
	if core.IsPathLink(p) {
		return trustErr("TAMPER_DETECTED", "symlink:"+p, nil)
	}
	return nil
}

// LoadHomeConfig loads and validates Tier 2 $DELIVERY_GATE_HOME/config.json.
func LoadHomeConfig(homeDir string) (HomeConfig, error) {
	hd := expandHomePath(homeDir)
	if err := trustNoSym(hd); err != nil {
		return HomeConfig{}, err
	}
	if pathExists(hd) {
		if err := AssertTrustedPath(hd, hd, true, nil); err != nil {
			return HomeConfig{}, err
		}
	}
	hc := filepath.Join(hd, "config.json")
	if err := trustNoSym(hc); err != nil {
		return HomeConfig{}, err
	}
	if !pathExists(hc) {
		return HomeConfig{}, nil
	}
	if err := AssertTrustedPath(hc, hd, true, nil); err != nil {
		return HomeConfig{}, err
	}
	st, err := os.Stat(hc)
	if err != nil || st.IsDir() {
		return HomeConfig{}, trustErr("CONFIG_ERROR", "bad config.json:"+hc, err)
	}
	b, err := os.ReadFile(hc)
	if err != nil {
		return HomeConfig{}, trustErr("CONFIG_ERROR", fmt.Sprintf("bad config.json:%v", err), err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil {
		return HomeConfig{}, trustErr("CONFIG_ERROR", fmt.Sprintf("bad config.json:%v", err), err)
	}
	var out HomeConfig
	if rdRaw, has := raw["rules_dir"]; has && rdRaw != nil {
		rd, ok := rdRaw.(string)
		if !ok || strings.TrimSpace(rd) == "" {
			return HomeConfig{}, trustErr("CONFIG_ERROR", "invalid rules_dir in config.json", nil)
		}
		out.RulesDir = expandHomePath(rd)
	}
	if hRaw, has := raw["harnesses"]; has && hRaw != nil {
		arr, ok := hRaw.([]any)
		if !ok {
			return HomeConfig{}, trustErr("CONFIG_ERROR", "invalid harnesses in config.json", nil)
		}
		out.Harnesses = []string{}
		for _, item := range arr {
			hid, err := trustID(item, "harness", "CONFIG_ERROR")
			if err != nil {
				return HomeConfig{}, err
			}
			if !slices.Contains(out.Harnesses, hid) {
				out.Harnesses = append(out.Harnesses, hid)
			}
		}
	}
	return out, nil
}

// ResolveRulesDir returns the configured Tier 2 rules_dir path, or empty string when unset.
func ResolveRulesDir(homeDir string) (string, error) {
	hc, err := LoadHomeConfig(homeDir)
	if err != nil {
		return "", err
	}
	return hc.RulesDir, nil
}

// ProjectSlug computes a collision-resistant slug for projectRoot under rules_dir.
func ProjectSlug(projectRoot, repo string) string {
	resolved := resolveAbs(expandHomePath(projectRoot))
	sum := sha256.Sum256([]byte(resolved))
	digest := hex.EncodeToString(sum[:])[:8]
	seed := strings.TrimSpace(repo)
	if seed == "" {
		seed = filepath.Base(resolved)
	}
	base := strings.Trim(strings.ReplaceAll(ruleSlugRe.ReplaceAllString(seed, "__"), "..", "_"), "._")
	if base == "" {
		base = "project"
	}
	return base + "--" + digest
}

func readKnownProjectsMap(stateDir string) (map[string]KnownProject, error) {
	kp := KnownProjectsPath(stateDir)
	if err := trustNoSym(kp); err != nil {
		return nil, err
	}
	if !pathExists(kp) {
		return map[string]KnownProject{}, nil
	}
	b, err := os.ReadFile(kp)
	if err != nil {
		return nil, &core.StateStoreError{Message: "read known-projects.json", Err: err}
	}
	var payload struct {
		Projects map[string]KnownProject `json:"projects"`
	}
	if err := json.Unmarshal(b, &payload); err != nil || payload.Projects == nil {
		return nil, &core.StateStoreError{Message: "bad known-projects.json", Err: err}
	}
	return payload.Projects, nil
}

func writeKnownProjectsMap(stateDir string, projects map[string]KnownProject) (string, error) {
	kp := KnownProjectsPath(stateDir)
	if err := trustNoSym(kp); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(kp), 0o700); err != nil {
		return "", &core.StateStoreError{Message: "mkdir state_dir", Err: err}
	}
	return atomicWriteJSON(kp, map[string]any{"schema": 1, "projects": projects}, 0o600)
}

// LoadKnownProjects returns recorded known project entries sorted by project_root.
func LoadKnownProjects(stateDir string) ([]KnownProject, error) {
	raw, err := readKnownProjectsMap(stateDir)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]KnownProject, 0, len(keys))
	for _, k := range keys {
		out = append(out, raw[k])
	}
	return out, nil
}

// RecordKnownProject persists a synced project root in known-projects.json.
func RecordKnownProject(stateDir, projectRoot, repo string) (string, error) {
	resolved := resolveAbs(expandHomePath(projectRoot))
	projects, err := readKnownProjectsMap(stateDir)
	if err != nil {
		return "", err
	}
	projects[resolved] = KnownProject{
		ProjectRoot: resolved, Repo: strings.TrimSpace(repo),
		ProjectSlug: ProjectSlug(resolved, repo), UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	return writeKnownProjectsMap(stateDir, projects)
}

func readOptionalDoc(p string) (string, error) {
	if err := checkPathNotLink(p); err != nil {
		return "", err
	}
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return "", nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	if s := string(b); strings.TrimSpace(s) != "" {
		return s, nil
	}
	return "", nil
}

func renderManagedRule(appName, agentsMD, skillMD string) string {
	parts := []string{ManagedMarker(appName), ""}
	if a := strings.TrimSpace(agentsMD); a != "" {
		parts = append(parts, a)
	}
	if s := strings.TrimSpace(skillMD); s != "" {
		if strings.TrimSpace(agentsMD) != "" {
			parts = append(parts, "", "---", "")
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "\n") + "\n"
}

func writeManagedRuleFile(target, marker, body string) error {
	if err := checkPathNotLink(target); err != nil {
		return err
	}
	if info, err := os.Stat(target); err == nil {
		if info.IsDir() {
			return trustErr("TAMPER_DETECTED", "refusing to overwrite unmanaged rule file:"+target, nil)
		}
		b, rErr := os.ReadFile(target)
		if rErr != nil || !strings.Contains(string(b), marker) {
			return trustErr("TAMPER_DETECTED", "refusing to overwrite unmanaged rule file:"+target, rErr)
		}
	}
	return os.WriteFile(target, []byte(body), 0o600)
}

func pruneSlugDir(rulesDir, slug string, keepApps, keepPresets map[string]bool) ([]string, error) {
	if err := checkPathNotLink(rulesDir); err != nil {
		return nil, err
	}
	slugDir := filepath.Join(rulesDir, slug)
	if err := checkPathNotLink(slugDir); err != nil {
		return nil, err
	}
	if st, err := os.Stat(slugDir); err != nil || !st.IsDir() {
		return nil, nil
	}
	matches, _ := filepath.Glob(filepath.Join(slugDir, "dg-*.md"))
	sort.Strings(matches)
	var pruned []string
	for _, entry := range matches {
		if err := checkPathNotLink(entry); err != nil {
			return nil, err
		}
		if info, err := os.Stat(entry); err != nil || info.IsDir() {
			continue
		}
		base := filepath.Base(entry)
		b, err := os.ReadFile(entry)
		if err != nil {
			return nil, err
		}
		text, shouldPrune := string(b), false
		if strings.HasPrefix(base, "dg-preset-") {
			if _, rest, ok := strings.Cut(text, PresetManagedMarkerPrefix); ok {
				if ref, _, ok2 := strings.Cut(rest, ManagedMarkerSuffix); ok2 {
					if prov, name, ok3 := strings.Cut(ref, "/"); ok3 && prov != "" && name != "" && base == fmt.Sprintf("dg-preset-%s--%s.md", prov, name) && (keepPresets == nil || !keepPresets[ref]) {
						shouldPrune = true
					}
				}
			}
		} else {
			appName := strings.TrimSuffix(strings.TrimPrefix(base, "dg-"), ".md")
			shouldPrune = (keepApps == nil || !keepApps[appName]) && strings.Contains(text, ManagedMarker(appName))
		}
		if shouldPrune {
			if err := os.Remove(entry); err != nil {
				return nil, err
			}
			pruned = append(pruned, entry)
		}
	}
	if keepApps == nil && keepPresets == nil {
		if entries, err := os.ReadDir(slugDir); err == nil && len(entries) == 0 {
			_ = os.Remove(slugDir)
		}
	}
	return pruned, nil
}

func syncRulesDirFallback(rulesDir, slug string, rules []RuleDoc, presets []PresetRuleDoc) ([]string, []string, error) {
	if err := trustNoSym(rulesDir); err != nil {
		return nil, nil, err
	}
	if st, err := os.Stat(rulesDir); err == nil && !st.IsDir() {
		return nil, nil, trustErr("CONFIG_ERROR", "bad rules_dir:"+rulesDir, nil)
	}
	slugDir := filepath.Join(rulesDir, slug)
	if err := checkPathNotLink(slugDir); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(slugDir, 0o755); err != nil {
		return nil, nil, err
	}
	if err := checkPathNotLink(slugDir); err != nil {
		return nil, nil, err
	}
	var written []string
	activeApps, activePresets := map[string]bool{}, map[string]bool{}
	for _, r := range rules {
		if strings.TrimSpace(r.AgentsMD) == "" && strings.TrimSpace(r.SkillMD) == "" {
			continue
		}
		activeApps[r.App] = true
		target := filepath.Join(slugDir, "dg-"+r.App+".md")
		if err := writeManagedRuleFile(target, ManagedMarker(r.App), renderManagedRule(r.App, r.AgentsMD, r.SkillMD)); err != nil {
			return nil, nil, err
		}
		written = append(written, target)
	}
	for _, p := range presets {
		if strings.TrimSpace(p.AgentsMD) == "" {
			continue
		}
		activePresets[p.Preset] = true
		target := filepath.Join(slugDir, fmt.Sprintf("dg-preset-%s--%s.md", p.Provider, p.Name))
		if err := writeManagedRuleFile(target, PresetManagedMarker(p.Preset), PresetManagedMarker(p.Preset)+"\n\n"+strings.TrimSpace(p.AgentsMD)+"\n"); err != nil {
			return nil, nil, err
		}
		written = append(written, target)
	}
	pruned, err := pruneSlugDir(rulesDir, slug, activeApps, activePresets)
	return written, pruned, err
}

func installedHarnesses(homeDir string, lockData map[string]any, allowFilter []string) ([]string, error) {
	appsMap, _ := lockData["apps"].(map[string]any)
	names := make([]string, 0, len(appsMap))
	for k := range appsMap {
		names = append(names, k)
	}
	sort.Strings(names)
	var found []string
	for _, appName := range names {
		mf, err := LoadVerifiedAppManifest(homeDir, appName, lockData)
		if err != nil {
			return nil, err
		}
		if provs, ok := mf["provides"].([]any); ok {
			for _, p := range provs {
				if s, _ := p.(string); s == "harness" {
					found = append(found, appName)
					break
				}
			}
		}
	}
	if allowFilter == nil {
		return found, nil
	}
	filtered := []string{}
	for _, h := range allowFilter {
		if slices.Contains(found, h) && !slices.Contains(filtered, h) {
			filtered = append(filtered, h)
		}
	}
	return filtered, nil
}

func asStrSliceRT(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// SyncProjectRules projects active verified app AGENTS.md and SKILL.md rules for a repository.
func SyncProjectRules(ctx context.Context, projectRoot string, opts SyncRulesOptions) (SyncProjectResult, error) {
	env := ResolveRuntimeEnv(nil)
	if opts.Env != nil {
		env = *opts.Env
	}
	root := expandHomePath(projectRoot)
	if err := checkPathNotLink(root); err != nil {
		return SyncProjectResult{}, err
	}
	dgDir, cfgPath := filepath.Join(root, ".delivery-gate"), filepath.Join(root, ".delivery-gate", "config.json")
	if stRoot, err := os.Stat(root); err != nil || !stRoot.IsDir() || (!core.IsPathLink(dgDir) && !pathExists(cfgPath) && !core.IsPathLink(cfgPath)) {
		return SyncProjectResult{
			OK: true, Skipped: true, Reason: "no_project_config", ProjectRoot: root,
			Harnesses: []string{}, Written: []string{}, Pruned: []string{}, Excluded: []string{},
		}, nil
	}
	homeCfg, err := LoadHomeConfig(env.HomeDir)
	if err != nil {
		return SyncProjectResult{}, err
	}
	lockData, err := ReadAppsLock(env.HomeDir)
	if err != nil {
		return SyncProjectResult{}, err
	}
	var cfg core.ProjectConfig
	if opts.ConfigLoader != nil {
		cfg, err = opts.ConfigLoader(root)
	} else {
		var tamperErr error
		captureTamper := func(e error) {
			var te *TrustError
			if tamperErr == nil && errors.As(e, &te) && te.Code == "TAMPER_DETECTED" {
				tamperErr = e
			}
		}
		cfg, err = core.LoadConfig(root, core.ParseOptions{
			AppManifestLoader: func(appName string) (map[string]any, error) {
				mf, lErr := LoadVerifiedAppManifest(env.HomeDir, appName, lockData)
				captureTamper(lErr)
				return mf, lErr
			},
			PresetLoader: func(provider, name string) (map[string]any, error) {
				pPath, vErr := VerifyInstalledPreset(env.HomeDir, provider, name, lockData, nil)
				captureTamper(vErr)
				if vErr != nil {
					return nil, vErr
				}
				return core.ReadConfigJSON(pPath, "CONFIG_ERROR")
			},
		})
		if tamperErr != nil {
			return SyncProjectResult{}, tamperErr
		}
	}
	if err != nil {
		return SyncProjectResult{}, err
	}

	var activeApps, rulesApps []string
	for _, b := range cfg.Apps {
		if !b.Enabled {
			continue
		}
		if !slices.Contains(activeApps, b.App) {
			activeApps = append(activeApps, b.App)
		}
		for _, hk := range b.Hooks {
			if hk.Enabled && !slices.Contains(activeApps, hk.App) {
				activeApps = append(activeApps, hk.App)
			}
		}
	}
	var rules []RuleDoc
	for _, appName := range activeApps {
		if _, err := VerifyInstalledApp(env.HomeDir, appName, lockData); err != nil {
			return SyncProjectResult{}, err
		}
		appDir := filepath.Join(env.HomeDir, "apps", appName)
		agentsMD, err := readOptionalDoc(filepath.Join(appDir, "AGENTS.md"))
		if err != nil {
			return SyncProjectResult{}, err
		}
		skillMD, err := readOptionalDoc(filepath.Join(appDir, "SKILL.md"))
		if err != nil {
			return SyncProjectResult{}, err
		}
		if agentsMD != "" || skillMD != "" {
			rules = append(rules, RuleDoc{App: appName, AgentsMD: agentsMD, SkillMD: skillMD})
			rulesApps = append(rulesApps, appName)
		}
	}

	var presetDocs []PresetRuleDoc
	for _, pref := range cfg.GuidancePresets {
		pPath, err := VerifyInstalledPreset(env.HomeDir, pref.App, pref.Name, lockData, nil)
		if err != nil {
			return SyncProjectResult{}, err
		}
		if filepath.Base(pPath) != "preset.json" {
			continue
		}
		agentsMD, err := readOptionalDoc(filepath.Join(filepath.Dir(pPath), "AGENTS.md"))
		if err != nil {
			return SyncProjectResult{}, err
		}
		if agentsMD != "" {
			presetDocs = append(presetDocs, PresetRuleDoc{
				Preset:   pref.App + "/" + pref.Name,
				Provider: pref.App,
				Name:     pref.Name,
				AgentsMD: agentsMD,
			})
		}
	}

	harnesses, err := installedHarnesses(env.HomeDir, lockData, homeCfg.Harnesses)
	if err != nil {
		return SyncProjectResult{}, err
	}
	written, pruned, excludes, harnessResults := []string{}, []string{}, []string{}, map[string]map[string]any{}
	if len(harnesses) > 0 {
		harnessSync := opts.HarnessSync
		if harnessSync == nil {
			harnessSync = DefaultHarnessSync(env)
		}
		dgBin := firstNonEmptyRT(strings.TrimSpace(opts.DeliveryGateBin), "delivery-gate")
		osName := firstNonEmptyRT(strings.TrimSpace(opts.OSName), goruntime.GOOS)
		for _, hName := range harnesses {
			mf, err := LoadVerifiedAppManifest(env.HomeDir, hName, lockData)
			if err != nil {
				return SyncProjectResult{}, err
			}
			hRes, err := harnessSync(ctx, hName, HarnessSyncRequest{
				ProjectRoot: cfg.ProjectRoot, Repo: cfg.Repo, DefaultBranch: cfg.DefaultBranch,
				Rules: rules, Presets: presetDocs, ActiveApps: activeApps, DeliveryGateBin: dgBin, OSName: osName,
			})
			if err != nil {
				return SyncProjectResult{}, err
			}
			harnessResults[hName] = hRes
			written = append(written, asStrSliceRT(hRes["written"])...)
			hPruned := asStrSliceRT(hRes["pruned"])
			if len(hPruned) == 0 {
				hPruned = asStrSliceRT(hRes["removed"])
			}
			pruned = append(pruned, hPruned...)
			for _, pat := range collectHarnessExcludes(cfg.ProjectRoot, hRes, mf) {
				if !slices.Contains(excludes, pat) {
					excludes = append(excludes, pat)
				}
			}
		}
		if homeCfg.RulesDir != "" && pathExists(homeCfg.RulesDir) {
			extraPruned, err := pruneSlugDir(homeCfg.RulesDir, ProjectSlug(cfg.ProjectRoot, cfg.Repo), nil, nil)
			if err != nil {
				return SyncProjectResult{}, err
			}
			pruned = append(pruned, extraPruned...)
		}
	} else if homeCfg.RulesDir != "" {
		wr, pr, err := syncRulesDirFallback(homeCfg.RulesDir, ProjectSlug(cfg.ProjectRoot, cfg.Repo), rules, presetDocs)
		if err != nil {
			return SyncProjectResult{}, err
		}
		written, pruned = append(written, wr...), append(pruned, pr...)
		for _, p := range wr {
			if rel := relativeExcludePattern(cfg.ProjectRoot, p); rel != "" && !slices.Contains(excludes, rel) {
				excludes = append(excludes, rel)
			}
		}
	}

	exclFile, err := ensureGitExclude(ctx, cfg.ProjectRoot, excludes, opts.GitRunner)
	if err != nil {
		return SyncProjectResult{}, err
	}
	if exclFile == "" {
		excludes = []string{}
	}
	if opts.RecordKnown == nil || *opts.RecordKnown {
		if _, err := RecordKnownProject(env.StateDir, cfg.ProjectRoot, cfg.Repo); err != nil {
			return SyncProjectResult{}, err
		}
	}
	return SyncProjectResult{
		OK: true, ProjectRoot: cfg.ProjectRoot, Repo: cfg.Repo, ActiveApps: activeApps, RulesApps: rulesApps,
		Harnesses: harnesses, HarnessResults: harnessResults, Written: written, Pruned: pruned,
		Excluded: excludes, ExcludeFile: exclFile,
	}, nil
}
