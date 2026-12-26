package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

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

var (
	ruleSlugRe     = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	homeConfigKeys = rtSet("version harnesses rules_dir presets roles apps")
)

// HomeConfig holds validated Tier 2 settings and v3 global bindings from $DELIVERY_GATE_HOME/config.json.
type HomeConfig struct {
	Version   int            `json:"version,omitempty"`
	RulesDir  string         `json:"rules_dir,omitempty"`
	Harnesses []string       `json:"harnesses,omitempty"`
	Presets   []any          `json:"presets,omitempty"`
	Roles     map[string]any `json:"roles,omitempty"`
	Apps      map[string]any `json:"apps,omitempty"`
}

func (h HomeConfig) globalCoreMap() map[string]any {
	m := map[string]any{}
	if h.Version != 0 {
		m["version"] = h.Version
	}
	if h.Presets != nil {
		m["presets"] = h.Presets
	}
	if h.Roles != nil {
		m["roles"] = h.Roles
	}
	if h.Apps != nil {
		m["apps"] = h.Apps
	}
	return m
}

// KnownProject records a synced project root and slug in known-projects.json.
type KnownProject struct {
	ProjectRoot string `json:"project_root"`
	Repo        string `json:"repo"`
	ProjectSlug string `json:"project_slug"`
	UpdatedAt   string `json:"updated_at"`
}

// RuleDoc carries verified AGENTS.md, optional SKILL.md, and static skill files for an active app.
type RuleDoc struct {
	App      string            `json:"app"`
	AgentsMD string            `json:"agents_md"`
	SkillMD  string            `json:"skill_md,omitempty"`
	Files    map[string]string `json:"files,omitempty"`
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
	Scope                            string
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
	Lock                    *AppsLockSnapshot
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
	Warnings       []string                  `json:"warnings,omitempty"`
}

// SyncGlobalResult reports the outcome of projecting global rules and skills to capable harnesses.
type SyncGlobalResult struct {
	OK             bool                      `json:"ok"`
	Scope          string                    `json:"scope"`
	ActiveApps     []string                  `json:"active_apps"`
	RulesApps      []string                  `json:"rules_apps"`
	Harnesses      []string                  `json:"harnesses"`
	Skipped        []string                  `json:"skipped,omitempty"`
	Warnings       []string                  `json:"warnings,omitempty"`
	HarnessResults map[string]map[string]any `json:"harness_results,omitempty"`
	Written        []string                  `json:"written"`
	Pruned         []string                  `json:"pruned"`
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
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "project"
	}
	params := map[string]any{
		"scope":             scope,
		"repo":              req.Repo,
		"default_branch":    req.DefaultBranch,
		"delivery_gate_bin": firstNonEmptyRT(strings.TrimSpace(req.DeliveryGateBin), "delivery-gate"),
		"os_name":           firstNonEmptyRT(strings.TrimSpace(req.OSName), goruntime.GOOS),
		"active_apps":       activeApps,
		"apps":              apps,
		"presets":           presets,
	}
	if scope != "global" || req.ProjectRoot != "" {
		params["project_root"] = req.ProjectRoot
	}
	return params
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

func parseHomeConfigRaw(raw map[string]any) (HomeConfig, error) {
	if raw == nil {
		return HomeConfig{}, trustErr("CONFIG_ERROR", "bad config.json: expected object", nil)
	}
	for k := range raw {
		if !homeConfigKeys[k] {
			return HomeConfig{}, trustErr("CONFIG_ERROR", fmt.Sprintf("unknown key %q in config.json", k), nil)
		}
	}
	var out HomeConfig
	if vRaw, has := raw["version"]; has && vRaw != nil {
		f, okF := vRaw.(float64)
		n, okI := vRaw.(int)
		if okF && float64(int(f)) == f {
			n, okI = int(f), true
		}
		if !okI || n != core.ConfigVersion {
			return HomeConfig{}, trustErr("CONFIG_ERROR", "invalid version in config.json", nil)
		}
		out.Version = n
	}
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
	if pRaw, has := raw["presets"]; has && pRaw != nil {
		arr, ok := pRaw.([]any)
		if !ok {
			return HomeConfig{}, trustErr("CONFIG_ERROR", "invalid presets in config.json: expected array of {\"app\": \"<provider>\", \"name\": \"<preset>\"} objects", nil)
		}
		for i, item := range arr {
			if err := validateHomePresetRef(item, i); err != nil {
				return HomeConfig{}, err
			}
		}
		out.Presets = arr
	}
	if rRaw, has := raw["roles"]; has && rRaw != nil {
		var ok bool
		if out.Roles, ok = rRaw.(map[string]any); !ok {
			return HomeConfig{}, trustErr("CONFIG_ERROR", "invalid roles in config.json", nil)
		}
	}
	if aRaw, has := raw["apps"]; has && aRaw != nil {
		var ok bool
		if out.Apps, ok = aRaw.(map[string]any); !ok {
			return HomeConfig{}, trustErr("CONFIG_ERROR", "invalid apps in config.json", nil)
		}
	}
	return out, nil
}

func validateHomePresetRef(item any, idx int) error {
	pm, ok := item.(map[string]any)
	if !ok {
		return trustErr("CONFIG_ERROR", fmt.Sprintf("invalid preset ref at presets[%d]: got %T (%v), expected object {\"app\": \"<provider>\", \"name\": \"<preset>\"}", idx, item, item), nil)
	}
	for k := range pm {
		if k != "app" && k != "name" && k != "enabled" {
			return trustErr("CONFIG_ERROR", fmt.Sprintf("invalid preset ref at presets[%d]: unexpected key %q (allowed keys: \"app\", \"name\", \"enabled\")", idx, k), nil)
		}
	}
	if en, hasEn := pm["enabled"]; hasEn {
		if _, ok := en.(bool); !ok {
			return trustErr("CONFIG_ERROR", fmt.Sprintf("invalid preset ref at presets[%d]: \"enabled\" must be a boolean, got %T", idx, en), nil)
		}
	}
	nm, hasName := pm["name"]
	if !hasName || nm == nil {
		return trustErr("CONFIG_ERROR", fmt.Sprintf("invalid preset ref at presets[%d]: missing required \"name\" string", idx), nil)
	}
	if _, err := core.ValidateIdent(nm, "preset name", "CONFIG_ERROR"); err != nil {
		return trustErr("CONFIG_ERROR", fmt.Sprintf("invalid preset ref at presets[%d]: %s", idx, err.Error()), err)
	}
	if ap, hasApp := pm["app"]; hasApp && ap != nil {
		if _, err := core.ValidateIdent(ap, "preset app", "CONFIG_ERROR"); err != nil {
			return trustErr("CONFIG_ERROR", fmt.Sprintf("invalid preset ref at presets[%d]: %s", idx, err.Error()), err)
		}
	}
	return nil
}

func loadHomeConfigRaw(homeDir string) (map[string]any, error) {
	hd := expandHomePath(homeDir)
	hc := filepath.Join(hd, "config.json")
	if err := firstErr(trustNoSym(hd), trustNoSym(hc)); err != nil {
		return nil, err
	}
	if pathExists(hd) {
		if err := AssertTrustedPath(hd, hd, true, nil); err != nil {
			return nil, err
		}
	}
	if !pathExists(hc) {
		return map[string]any{}, nil
	}
	if err := AssertTrustedPath(hc, hd, true, nil); err != nil {
		return nil, err
	}
	if st, err := os.Stat(hc); err != nil || st.IsDir() {
		return nil, trustErr("CONFIG_ERROR", "bad config.json:"+hc, err)
	}
	b, err := os.ReadFile(hc)
	if err != nil {
		return nil, trustErr("CONFIG_ERROR", fmt.Sprintf("bad config.json:%v", err), err)
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil {
		return nil, trustErr("CONFIG_ERROR", fmt.Sprintf("bad config.json:%v", err), err)
	}
	return raw, nil
}

// LoadHomeConfig loads and validates Tier 2 and v3 global settings from $DELIVERY_GATE_HOME/config.json.
func LoadHomeConfig(homeDir string) (HomeConfig, error) {
	raw, err := loadHomeConfigRaw(homeDir)
	if err != nil {
		return HomeConfig{}, err
	}
	if len(raw) == 0 {
		return HomeConfig{}, nil
	}
	return parseHomeConfigRaw(raw)
}

func parseGlobalWithLock(homeDir string, hc HomeConfig, lockData map[string]any) (core.ProjectConfig, error) {
	if lockData == nil {
		var err error
		if lockData, err = ReadAppsLock(homeDir); err != nil {
			return core.ProjectConfig{}, err
		}
	}
	var tamperErr error
	captureTamper := func(e error) {
		var te *TrustError
		if tamperErr == nil && errors.As(e, &te) && te.Code == "TAMPER_DETECTED" {
			tamperErr = e
		}
	}
	cfg, err := core.ParseGlobalConfig(hc.globalCoreMap(), core.ParseOptions{
		AppManifestLoader: func(appName string) (map[string]any, error) {
			mf, lErr := LoadVerifiedAppManifest(homeDir, appName, lockData)
			captureTamper(lErr)
			return mf, lErr
		},
		PresetLoader: func(provider, name string) (map[string]any, error) {
			pPath, vErr := VerifyInstalledPreset(homeDir, provider, name, lockData, nil)
			captureTamper(vErr)
			if vErr != nil {
				return nil, vErr
			}
			return core.ReadConfigJSON(pPath, "CONFIG_ERROR")
		},
	})
	if tamperErr != nil {
		return core.ProjectConfig{}, tamperErr
	}
	return cfg, err
}

const (
	globalConfigLockFile    = ".config.json.lock"
	globalConfigLockTimeout = 5 * time.Second
	globalConfigLockPoll    = 25 * time.Millisecond
)

// GlobalOptionListUpdate appends deduplicated string values to a global app binding's list option.
type GlobalOptionListUpdate struct {
	HomeDir, App, OptionKey string
	AddValues               []string
}

func acquireGlobalConfigLock(ctx context.Context, homeDir string) (func(), error) {
	lockPath, deadline := filepath.Join(homeDir, globalConfigLockFile), time.Now().Add(globalConfigLockTimeout)
	for {
		if f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		} else if !os.IsExist(err) {
			return nil, trustErr("BLOCKED_INFRA", fmt.Sprintf("open global config lock %s: %v", lockPath, err), err)
		} else if time.Now().After(deadline) {
			return nil, trustErr("BLOCKED_INFRA", "timed out waiting for global config lock: "+lockPath, err)
		}
		select {
		case <-ctx.Done():
			return nil, trustErr("BLOCKED_INFRA", "canceled waiting for global config lock: "+lockPath, ctx.Err())
		case <-time.After(globalConfigLockPoll):
		}
	}
}

func withHomeConfigLock(ctx context.Context, homeDir string, fn func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	hd := expandHomePath(strings.TrimSpace(homeDir))
	if hd == "" {
		return trustErr("INVALID_ARGS", "home directory must not be empty", nil)
	}
	if err := firstErr(trustNoSym(hd), os.MkdirAll(hd, 0o700)); err != nil {
		return err
	}
	if err := AssertTrustedPath(hd, hd, true, nil); err != nil {
		return err
	}
	unlock, err := acquireGlobalConfigLock(ctx, hd)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// UpdateGlobalAppOptionList locks $DELIVERY_GATE_HOME/.config.json.lock and appends deduplicated option values.
func UpdateGlobalAppOptionList(ctx context.Context, upd GlobalOptionListUpdate) error {
	homeDir, app, optKey := expandHomePath(strings.TrimSpace(upd.HomeDir)), strings.TrimSpace(upd.App), strings.TrimSpace(upd.OptionKey)
	if homeDir == "" || app == "" || optKey == "" || len(upd.AddValues) == 0 {
		return trustErr("INVALID_ARGS", "homeDir, app, optionKey, and addValues are required", nil)
	}
	addVals := make([]string, 0, len(upd.AddValues))
	for _, rawVal := range upd.AddValues {
		trimmed := strings.TrimSpace(rawVal)
		if trimmed == "" {
			return trustErr("INVALID_ARGS", "add values must not contain empty entries", nil)
		}
		addVals = append(addVals, trimmed)
	}
	return withHomeConfigLock(ctx, homeDir, func() error {
		rawHC, err := loadHomeConfigRaw(homeDir)
		if err != nil {
			return err
		}
		lockData, _ := ReadAppsLock(homeDir)
		metaReg := NewAppRegistry(AppRegistryOptions{HomeDir: homeDir, GuardOnly: true})
		canon := metaReg.resolveCanon(app)
		defer metaReg.Close()
		_, gCfg, err := ResolveGlobalConfig(homeDir, lockData)
		if err != nil {
			return err
		}
		appsMap, _ := rawHC["apps"].(map[string]any)
		if appsMap == nil {
			appsMap = map[string]any{}
		} else {
			appsMap = maps.Clone(appsMap)
		}
		bindingID, ids := "", make([]string, 0, len(appsMap))
		for id := range appsMap {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			if ent, ok := appsMap[id].(map[string]any); ok {
				if id == canon || metaReg.resolveCanon(firstNonEmptyRT(strings.TrimSpace(strVal(ent["app"])), id)) == canon {
					bindingID = id
					break
				}
			}
		}
		if bindingID == "" {
			for _, b := range gCfg.Apps {
				if b.ID == canon || metaReg.resolveCanon(b.App) == canon {
					bindingID = b.ID
					break
				}
			}
		}
		if bindingID == "" {
			bindingID = canon
		}
		var merged []string
		appendUnique := func(items []string) {
			for _, item := range items {
				if v := strings.TrimSpace(item); v != "" && !slices.Contains(merged, v) {
					merged = append(merged, v)
				}
			}
		}
		for _, b := range gCfg.Apps {
			if (b.ID == bindingID || metaReg.resolveCanon(b.App) == canon) && b.Options != nil {
				appendUnique(asStrSliceRT(b.Options[optKey]))
			}
		}
		ent := map[string]any{"app": canon, "enabled": true}
		if existing, ok := appsMap[bindingID].(map[string]any); ok {
			ent = maps.Clone(existing)
		}
		opts := map[string]any{}
		if existingOpts, ok := ent["options"].(map[string]any); ok {
			opts = maps.Clone(existingOpts)
			appendUnique(asStrSliceRT(opts[optKey]))
		}
		appendUnique(addVals)
		opts[optKey], ent["options"], appsMap[bindingID] = merged, opts, ent
		out := maps.Clone(rawHC)
		if out == nil {
			out = map[string]any{}
		}
		if v, ok := asIntStrict(out["version"]); !ok || v == 0 {
			out["version"] = core.ConfigVersion
		}
		out["apps"] = appsMap
		_, _, err = SaveHomeConfig(homeDir, out)
		return err
	})
}

// ResolveGlobalConfig loads $DELIVERY_GATE_HOME/config.json and resolves its global v3 bindings.
func ResolveGlobalConfig(homeDir string, lockData map[string]any) (HomeConfig, core.ProjectConfig, error) {
	hc, err := LoadHomeConfig(homeDir)
	if err != nil {
		return HomeConfig{}, core.ProjectConfig{}, err
	}
	cfg, err := parseGlobalWithLock(homeDir, hc, lockData)
	if err != nil {
		return HomeConfig{}, core.ProjectConfig{}, err
	}
	return hc, cfg, nil
}

// SaveHomeConfig validates and atomically writes $DELIVERY_GATE_HOME/config.json.
func SaveHomeConfig(homeDir string, raw map[string]any) (HomeConfig, core.ProjectConfig, error) {
	hd := expandHomePath(homeDir)
	hcPath := filepath.Join(hd, "config.json")
	if err := firstErr(trustNoSym(hd), os.MkdirAll(hd, 0o700)); err != nil {
		return HomeConfig{}, core.ProjectConfig{}, err
	}
	if err := firstErr(AssertTrustedPath(hd, hd, true, nil), trustNoSym(hcPath)); err != nil {
		return HomeConfig{}, core.ProjectConfig{}, err
	}
	hc, err := parseHomeConfigRaw(raw)
	if err != nil {
		return HomeConfig{}, core.ProjectConfig{}, err
	}
	cfg, err := parseGlobalWithLock(hd, hc, nil)
	if err != nil {
		return HomeConfig{}, core.ProjectConfig{}, err
	}
	out := maps.Clone(raw)
	if hc.Version == 0 && (hc.Presets != nil || hc.Roles != nil || hc.Apps != nil) {
		out["version"], hc.Version = core.ConfigVersion, core.ConfigVersion
	}
	if _, err := atomicWriteJSON(hcPath, out, 0o600); err != nil {
		return HomeConfig{}, core.ProjectConfig{}, err
	}
	return hc, cfg, nil
}

// ResolveRulesDir returns the configured Tier 2 rules_dir path, or empty string when unset.
func ResolveRulesDir(homeDir string) (string, error) {
	hc, err := LoadHomeConfig(homeDir)
	if err != nil {
		return "", err
	}
	return hc.RulesDir, nil
}

func isWindowsDrivePath(p string) bool {
	return len(p) >= 3 &&
		((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) &&
		p[1] == ':' &&
		(p[2] == '\\' || p[2] == '/')
}

func normalizeWindowsDriveLetter(p string) string {
	if isWindowsDrivePath(p) && p[0] >= 'a' && p[0] <= 'z' {
		return strings.ToUpper(p[:1]) + p[1:]
	}
	return p
}

func canonicalProjectRoot(projectRoot string) string {
	expanded := expandHomePath(strings.TrimSpace(projectRoot))
	if expanded == "" {
		return ""
	}
	if isWindowsDrivePath(expanded) {
		if goruntime.GOOS == "windows" {
			return normalizeWindowsDriveLetter(resolveAbs(expanded))
		}
		return normalizeWindowsDriveLetter(expanded)
	}
	return normalizeWindowsDriveLetter(resolveAbs(expanded))
}

func knownProjectTimeCompare(a, b string) int {
	aTrim, bTrim := strings.TrimSpace(a), strings.TrimSpace(b)
	if aTrim == bTrim {
		return 0
	}
	tA, errA := time.Parse(time.RFC3339Nano, aTrim)
	tB, errB := time.Parse(time.RFC3339Nano, bTrim)
	if errA == nil && errB == nil {
		if tA.After(tB) {
			return 1
		}
		if tA.Before(tB) {
			return -1
		}
		return 0
	}
	if aTrim > bTrim {
		return 1
	}
	return -1
}

func mergeKnownProjects(existing, candidate KnownProject, canonRoot string) KnownProject {
	cmp := knownProjectTimeCompare(candidate.UpdatedAt, existing.UpdatedAt)
	winner, other := existing, candidate
	if cmp > 0 || (cmp == 0 && strings.TrimSpace(existing.Repo) == "" && strings.TrimSpace(candidate.Repo) != "") {
		winner, other = candidate, existing
	}
	repo := strings.TrimSpace(winner.Repo)
	if repo == "" {
		repo = strings.TrimSpace(other.Repo)
	}
	return KnownProject{
		ProjectRoot: canonRoot,
		Repo:        repo,
		ProjectSlug: ProjectSlug(canonRoot, repo),
		UpdatedAt:   winner.UpdatedAt,
	}
}

// ProjectSlug computes a collision-resistant slug for projectRoot under rules_dir.
func ProjectSlug(projectRoot, repo string) string {
	resolved := canonicalProjectRoot(projectRoot)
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
	keys := make([]string, 0, len(payload.Projects))
	for k := range payload.Projects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]KnownProject, len(payload.Projects))
	for _, k := range keys {
		entry := payload.Projects[k]
		rawRoot := firstNonEmptyRT(strings.TrimSpace(entry.ProjectRoot), k)
		canonRoot := canonicalProjectRoot(rawRoot)
		normalized := KnownProject{
			ProjectRoot: canonRoot,
			Repo:        strings.TrimSpace(entry.Repo),
			ProjectSlug: entry.ProjectSlug,
			UpdatedAt:   entry.UpdatedAt,
		}
		if prev, exists := out[canonRoot]; exists {
			out[canonRoot] = mergeKnownProjects(prev, normalized, canonRoot)
			continue
		}
		if normalized.ProjectSlug == "" || canonRoot != rawRoot || k != canonRoot {
			normalized.ProjectSlug = ProjectSlug(canonRoot, normalized.Repo)
		}
		out[canonRoot] = normalized
	}
	return out, nil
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

// RemoveKnownProject deletes a known-project entry matching target by slug or canonical root.
func RemoveKnownProject(stateDir, target string) (KnownProject, bool, error) {
	projects, err := readKnownProjectsMap(stateDir)
	if err != nil {
		return KnownProject{}, false, err
	}
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return KnownProject{}, false, nil
	}
	var matchKey string
	var removed KnownProject
	for k, entry := range projects {
		if entry.ProjectSlug == trimmed {
			matchKey, removed = k, entry
			break
		}
	}
	if matchKey == "" {
		canonTarget := canonicalProjectRoot(trimmed)
		if entry, ok := projects[canonTarget]; ok {
			matchKey, removed = canonTarget, entry
		}
	}
	if matchKey == "" {
		return KnownProject{}, false, nil
	}
	delete(projects, matchKey)
	if _, err := writeKnownProjectsMap(stateDir, projects); err != nil {
		return KnownProject{}, false, err
	}
	return removed, true, nil
}

// PruneMissingKnownProjects removes known-project entries whose config.json is missing.
func PruneMissingKnownProjects(stateDir string) ([]KnownProject, []KnownProject, error) {
	projects, err := readKnownProjectsMap(stateDir)
	if err != nil {
		return nil, nil, err
	}
	keys := make([]string, 0, len(projects))
	for k := range projects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	remaining := make([]KnownProject, 0, len(keys))
	pruned := []KnownProject{}
	for _, k := range keys {
		entry := projects[k]
		dgDir := filepath.Join(entry.ProjectRoot, ".delivery-gate")
		cfgPath := filepath.Join(dgDir, "config.json")
		if core.IsPathLink(dgDir) || core.IsPathLink(cfgPath) || pathExists(cfgPath) {
			remaining = append(remaining, entry)
			continue
		}
		delete(projects, k)
		pruned = append(pruned, entry)
	}
	if len(pruned) > 0 {
		if _, err := writeKnownProjectsMap(stateDir, projects); err != nil {
			return nil, nil, err
		}
	}
	return remaining, pruned, nil
}

// RecordKnownProject persists a synced project root in known-projects.json.
func RecordKnownProject(stateDir, projectRoot, repo string) (string, error) {
	resolved := canonicalProjectRoot(projectRoot)
	projects, err := readKnownProjectsMap(stateDir)
	if err != nil {
		return "", err
	}
	trimmedRepo := strings.TrimSpace(repo)
	if trimmedRepo == "" {
		if prev, ok := projects[resolved]; ok {
			trimmedRepo = strings.TrimSpace(prev.Repo)
		}
	}
	projects[resolved] = KnownProject{
		ProjectRoot: resolved, Repo: trimmedRepo,
		ProjectSlug: ProjectSlug(resolved, trimmedRepo), UpdatedAt: time.Now().UTC().Format(time.RFC3339),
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
	return writeFileAtomicWithRetry(target, []byte(body), 0o600)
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

func collectAppStaticFiles(appDir string) (map[string]string, error) {
	files, total := map[string]string{}, int64(0)
	for _, sub := range []string{"references", "templates", "assets"} {
		dir := filepath.Join(appDir, sub)
		if err := checkPathNotLink(dir); err != nil {
			return nil, err
		}
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			continue
		}
		if err := filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
			if werr != nil || checkPathNotLink(p) != nil {
				return firstErr(werr, checkPathNotLink(p))
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(appDir, p)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if !utf8.Valid(b) {
				return trustErr("CONFIG_ERROR", "non-UTF-8 static file:"+relSlash, nil)
			}
			if int64(len(b)) > SkillMaxStaticFileBytes {
				return trustErr("CONFIG_ERROR", fmt.Sprintf("static file %s exceeds %d byte limit", relSlash, SkillMaxStaticFileBytes), nil)
			}
			if total += int64(len(b)); total > SkillMaxTotalStaticBytes {
				return trustErr("CONFIG_ERROR", fmt.Sprintf("static files exceed %d byte total limit", SkillMaxTotalStaticBytes), nil)
			}
			files[relSlash] = string(b)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	if len(files) == 0 {
		return nil, nil
	}
	return files, nil
}

func resolveSyncLock(homeDir string, snap *AppsLockSnapshot) (*AppsLockSnapshot, error) {
	if snap != nil {
		return snap, nil
	}
	return ReadAppsLockSnapshot(homeDir)
}

func collectRuleAndPresetDocs(homeDir string, snap *AppsLockSnapshot, cfg core.ProjectConfig) ([]string, []string, []RuleDoc, []PresetRuleDoc, error) {
	activeApps, rulesApps := []string{}, []string{}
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
		va, err := snap.VerifyApp(appName)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		appDir := va.AppDir
		agentsMD, err := readOptionalDoc(filepath.Join(appDir, "AGENTS.md"))
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if len(agentsMD) > SkillMaxAgentsMDBytes {
			return nil, nil, nil, nil, trustErr("CONFIG_ERROR", fmt.Sprintf("AGENTS.md for %s exceeds %d byte limit", appName, SkillMaxAgentsMDBytes), nil)
		}
		skillMD, err := readOptionalDoc(filepath.Join(appDir, "SKILL.md"))
		if err != nil {
			return nil, nil, nil, nil, err
		}
		staticFiles, err := collectAppStaticFiles(appDir)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if agentsMD != "" || skillMD != "" || len(staticFiles) > 0 {
			rules = append(rules, RuleDoc{App: appName, AgentsMD: agentsMD, SkillMD: skillMD, Files: staticFiles})
			rulesApps = append(rulesApps, appName)
		}
	}
	var presetDocs []PresetRuleDoc
	for _, pref := range cfg.GuidancePresets {
		vp, err := snap.VerifyPreset(pref.App, pref.Name, nil)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		pPath := vp.Path
		if filepath.Base(pPath) != "preset.json" {
			continue
		}
		agentsMD, err := readOptionalDoc(filepath.Join(filepath.Dir(pPath), "AGENTS.md"))
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if len(agentsMD) > SkillMaxAgentsMDBytes {
			return nil, nil, nil, nil, trustErr("CONFIG_ERROR", fmt.Sprintf("AGENTS.md for preset %s/%s exceeds %d byte limit", pref.App, pref.Name, SkillMaxAgentsMDBytes), nil)
		}
		if agentsMD != "" {
			presetDocs = append(presetDocs, PresetRuleDoc{Preset: pref.App + "/" + pref.Name, Provider: pref.App, Name: pref.Name, AgentsMD: agentsMD})
		}
	}
	return activeApps, rulesApps, rules, presetDocs, nil
}

// SyncGlobalRules projects verified global apps and presets to harnesses declaring global_rules_sync.
func SyncGlobalRules(ctx context.Context, opts SyncRulesOptions) (SyncGlobalResult, error) {
	env := ResolveRuntimeEnv(nil)
	if opts.Env != nil {
		env = *opts.Env
	}
	snap, err := resolveSyncLock(env.HomeDir, opts.Lock)
	if err != nil {
		return SyncGlobalResult{}, err
	}
	lockData := snap.RawClone()
	homeCfg, cfg, err := ResolveGlobalConfig(env.HomeDir, lockData)
	if err != nil {
		return SyncGlobalResult{}, err
	}
	activeApps, rulesApps, rules, presetDocs, err := collectRuleAndPresetDocs(env.HomeDir, snap, cfg)
	if err != nil {
		return SyncGlobalResult{}, err
	}
	harnesses, err := installedHarnesses(env.HomeDir, lockData, homeCfg.Harnesses)
	if err != nil {
		return SyncGlobalResult{}, err
	}
	harnessSync := opts.HarnessSync
	if harnessSync == nil {
		harnessSync = DefaultHarnessSync(env)
	}
	dgBin := firstNonEmptyRT(strings.TrimSpace(opts.DeliveryGateBin), "delivery-gate")
	osName := firstNonEmptyRT(strings.TrimSpace(opts.OSName), goruntime.GOOS)
	synced, skipped, warnings := []string{}, []string{}, []string{}
	written, pruned, harnessResults := []string{}, []string{}, map[string]map[string]any{}
	for _, hName := range harnesses {
		effCaps, _, err := resolveHarnessCapabilities(ctx, env.HomeDir, lockData, hName)
		if err != nil {
			return SyncGlobalResult{}, err
		}
		if !slices.Contains(effCaps, "global_rules_sync") {
			skipped = append(skipped, hName)
			warnings = append(warnings, fmt.Sprintf("skipped harness %q: missing global_rules_sync capability", hName))
			continue
		}
		hRules, hActive, capWarns := filterRulesForHarness(env.HomeDir, lockData, hName, effCaps, rules, activeApps)
		warnings = append(warnings, capWarns...)
		hRes, err := harnessSync(ctx, hName, HarnessSyncRequest{
			Scope: "global", Rules: hRules, Presets: presetDocs, ActiveApps: hActive, DeliveryGateBin: dgBin, OSName: osName,
		})
		if err != nil {
			return SyncGlobalResult{}, err
		}
		synced, harnessResults[hName] = append(synced, hName), hRes
		written = append(written, asStrSliceRT(hRes["written"])...)
		if hPruned := asStrSliceRT(hRes["pruned"]); len(hPruned) > 0 {
			pruned = append(pruned, hPruned...)
		} else {
			pruned = append(pruned, asStrSliceRT(hRes["removed"])...)
		}
	}
	return SyncGlobalResult{
		OK: true, Scope: "global", ActiveApps: activeApps, RulesApps: rulesApps, Harnesses: synced,
		Skipped: skipped, Warnings: warnings, HarnessResults: harnessResults, Written: written, Pruned: pruned,
	}, nil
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
	snap, err := resolveSyncLock(env.HomeDir, opts.Lock)
	if err != nil {
		return SyncProjectResult{}, err
	}
	lockData := snap.RawClone()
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
				vp, vErr := snap.VerifyPreset(provider, name, nil)
				captureTamper(vErr)
				if vErr != nil {
					return nil, vErr
				}
				return core.ReadConfigJSON(vp.Path, "CONFIG_ERROR")
			},
		})
		if tamperErr != nil {
			return SyncProjectResult{}, tamperErr
		}
	}
	if err != nil {
		return SyncProjectResult{}, err
	}

	activeApps, rulesApps, rules, presetDocs, err := collectRuleAndPresetDocs(env.HomeDir, snap, cfg)
	if err != nil {
		return SyncProjectResult{}, err
	}

	harnesses, err := installedHarnesses(env.HomeDir, lockData, homeCfg.Harnesses)
	if err != nil {
		return SyncProjectResult{}, err
	}
	written, pruned, excludes, warnings, harnessResults := []string{}, []string{}, []string{}, []string{}, map[string]map[string]any{}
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
			effCaps, _, err := resolveHarnessCapabilities(ctx, env.HomeDir, lockData, hName)
			if err != nil {
				return SyncProjectResult{}, err
			}
			hRules, hActive, capWarns := filterRulesForHarness(env.HomeDir, lockData, hName, effCaps, rules, activeApps)
			warnings = append(warnings, capWarns...)
			hRes, err := harnessSync(ctx, hName, HarnessSyncRequest{
				ProjectRoot: cfg.ProjectRoot, Repo: cfg.Repo, DefaultBranch: cfg.DefaultBranch,
				Rules: hRules, Presets: presetDocs, ActiveApps: hActive, DeliveryGateBin: dgBin, OSName: osName,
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
		Excluded: excludes, ExcludeFile: exclFile, Warnings: warnings,
	}, nil
}
