package core

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// ResolveOptions configures effective config evaluation for a PR, task, or session.
type ResolveOptions struct {
	ChangedFiles []string
	PRNumber     *int
	TaskID       *string
	SessionID    *string
	HeadRef      *string
	Workspace    WorkspacePort
	Now          *time.Time
}

func hookSpecToDict(h HookSpec) map[string]any {
	return map[string]any{
		"id":          h.ID,
		"stage":       h.Stage,
		"when":        h.When,
		"mode":        h.Mode,
		"app":         h.App,
		"action":      h.Action,
		"timeout_sec": h.TimeoutSec,
		"enabled":     h.Enabled,
		"options":     copyMap(h.Options),
	}
}

func sortedDeltaKeys(m map[string]map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func applyDelta(appsMap map[string]AppBinding, rolesMap map[string]RoleOverride, baseEn map[string]bool, appsDelta, rolesDelta map[string]map[string]any) error {
	for _, rk := range sortedDeltaKeys(rolesDelta) {
		rd, err := normalizeDelta(rolesDelta[rk], RoleKeys, false)
		if err != nil {
			return err
		}
		cur, hasCur := rolesMap[rk]
		nextEn := cur.Enabled
		if en, ok := rd["enabled"].(bool); ok {
			e := en
			nextEn = &e
		}
		var baseOpts map[string]any
		if hasCur {
			baseOpts = cur.Options
		}
		rdOpts, _ := rd["options"].(map[string]any)
		rolesMap[rk] = RoleOverride{Role: rk, Enabled: nextEn, Options: DeepMerge(baseOpts, rdOpts)}
		for aid, b := range appsMap {
			if !slices.Contains(b.Provides, rk) {
				continue
			}
			if en, ok := rd["enabled"].(bool); ok {
				if !en {
					b.Enabled = false
				} else if baseVal, hasBase := baseEn[aid]; hasBase {
					b.Enabled = baseVal
				}
			}
			if len(rdOpts) > 0 {
				b.Options = DeepMerge(b.Options, rdOpts)
			}
			appsMap[aid] = b
		}
	}
	for _, aid := range sortedDeltaKeys(appsDelta) {
		ad, err := normalizeDelta(appsDelta[aid], AppReservedKeys, true)
		if err != nil {
			return err
		}
		b, known := appsMap[aid]
		if !known {
			en, hasEn := ad["enabled"].(bool)
			adOpts, _ := ad["options"].(map[string]any)
			if hasEn && !en && len(adOpts) == 0 && ad["hooks"] == nil {
				continue
			}
			return NewConfigError("", "unknown app in delta: "+aid)
		}
		if en, ok := ad["enabled"].(bool); ok {
			b.Enabled = en
		}
		if adOpts, ok := ad["options"].(map[string]any); ok {
			b.Options = DeepMerge(b.Options, adOpts)
		}
		if adHooks, ok := asAnySlice(ad["hooks"]); ok {
			baseHooks := make([]any, len(b.Hooks))
			for i, h := range b.Hooks {
				baseHooks[i] = hookSpecToDict(h)
			}
			merged, err := mergeHooks(baseHooks, adHooks, false)
			if err != nil {
				return err
			}
			if b.Hooks, err = parseHooks(merged, b.App); err != nil {
				return err
			}
		}
		appsMap[aid] = b
	}
	return nil
}

// ResolveEffectiveConfig evaluates path rules and scoped overrides on cfg.
func ResolveEffectiveConfig(ctx context.Context, cfg ProjectConfig, opts ResolveOptions) (ProjectConfig, map[string]any, error) {
	ts := time.Now().UTC()
	if opts.Now != nil {
		ts = opts.Now.UTC()
	}
	sSHA := ""
	if opts.SessionID != nil && strings.TrimSpace(*opts.SessionID) != "" {
		sSHA = HashSessionID(*opts.SessionID)
	}
	baseEn := make(map[string]bool, len(cfg.Apps))
	appsMap := make(map[string]AppBinding, len(cfg.Apps))
	for _, b := range cfg.Apps {
		baseEn[b.ID] = b.Enabled
		appsMap[b.ID] = b
	}
	rolesMap := make(map[string]RoleOverride, len(cfg.Roles))
	for k, v := range cfg.Roles {
		rolesMap[k] = v
	}
	matched := []string{}
	if len(opts.ChangedFiles) > 0 {
		for _, rule := range cfg.PathRules {
			allMatch := true
			for _, cf := range opts.ChangedFiles {
				if !slices.ContainsFunc(rule.WhenAllFilesMatch, func(pat string) bool { return GlobMatch(cf, pat) }) {
					allMatch = false
					break
				}
			}
			if allMatch {
				if err := applyDelta(appsMap, rolesMap, baseEn, rule.Apps, rule.Roles); err != nil {
					return ProjectConfig{}, nil, err
				}
				matched = append(matched, rule.Name)
			}
		}
	}
	applied, skipped := []map[string]any{}, []map[string]any{}
	for _, ovr := range cfg.Overrides {
		if ovr.ExpiresAt != nil {
			dt, err := ParseUTCTimestamp(*ovr.ExpiresAt)
			if err != nil {
				return ProjectConfig{}, nil, err
			}
			if !dt.After(ts) {
				skipped = append(skipped, map[string]any{"id": ovr.ID, "reason": "expired"})
				continue
			}
		}
		sc := ovr.Scope
		scopeMismatch := false
		if r, ok := sc["repo"]; ok && r != "*" && r != cfg.Repo {
			scopeMismatch = true
		}
		if p, ok := sc["pr"]; ok {
			pn, okInt := asInt(p)
			if !okInt || opts.PRNumber == nil || pn != *opts.PRNumber {
				scopeMismatch = true
			}
		}
		if tk, ok := sc["task"]; ok {
			if opts.TaskID == nil || tk != *opts.TaskID {
				scopeMismatch = true
			}
		}
		if scopeMismatch {
			skipped = append(skipped, map[string]any{"id": ovr.ID, "reason": "scope_mismatch"})
			continue
		}
		if ovr.SessionSHA256 != nil && sSHA != *ovr.SessionSHA256 {
			skipped = append(skipped, map[string]any{"id": ovr.ID, "reason": "session_mismatch"})
			continue
		}
		if IsWeakeningOverride(ovr, cfg) && ovr.SessionSHA256 != nil && opts.Workspace != nil && opts.HeadRef != nil && *opts.HeadRef != "" {
			if opts.SessionID == nil || *opts.SessionID == "" {
				skipped = append(skipped, map[string]any{"id": ovr.ID, "reason": "session_lease_mismatch"})
				continue
			}
			ok, err := opts.Workspace.VerifySessionLease(ctx, cfg.ProjectRoot, *opts.HeadRef, *opts.SessionID)
			if err != nil || !ok {
				skipped = append(skipped, map[string]any{"id": ovr.ID, "reason": "session_lease_mismatch"})
				continue
			}
		}
		if err := applyDelta(appsMap, rolesMap, baseEn, ovr.Apps, ovr.Roles); err != nil {
			return ProjectConfig{}, nil, err
		}
		applied = append(applied, OverrideToDict(ovr))
	}
	effApps := make([]AppBinding, 0, len(cfg.Apps))
	wsCount, fgCount, singletons := 0, 0, map[string]int{}
	for _, b := range cfg.Apps {
		eb, ok := appsMap[b.ID]
		if !ok {
			continue
		}
		effApps = append(effApps, eb)
		if !eb.Enabled {
			continue
		}
		if slices.Contains(eb.Provides, "workspace") {
			wsCount++
		}
		if slices.Contains(eb.Provides, "forge") {
			fgCount++
		}
		if eb.Singleton {
			singletons[eb.App]++
			if singletons[eb.App] > 1 {
				return ProjectConfig{}, nil, NewConfigError("", eb.App)
			}
		}
	}
	if wsCount > 1 || fgCount > 1 {
		return ProjectConfig{}, nil, NewConfigError("", "role_card")
	}
	eff := cfg
	eff.Apps = effApps
	eff.Roles = rolesMap
	meta := map[string]any{
		"matched_path_rules": matched,
		"applied_overrides":  applied,
		"skipped_overrides":  skipped,
	}
	return eff, meta, nil
}

func isExpiredOverride(o any, ts time.Time) bool {
	m, ok := o.(map[string]any)
	if !ok || m["expires_at"] == nil {
		return false
	}
	dt, err := ParseUTCTimestamp(m["expires_at"])
	return err == nil && !dt.After(ts)
}

// WriteConfig validates raw, prunes expired overrides, and atomically writes config.json.
func WriteConfig(projectRoot string, raw map[string]any, opts ParseOptions) (ProjectConfig, error) {
	m, err := requireMap(raw, "config", "")
	if err != nil {
		return ProjectConfig{}, err
	}
	if _, err := checkConfigSymlinks(projectRoot, "CONFIG_ERROR"); err != nil {
		return ProjectConfig{}, err
	}
	if info, err := os.Stat(projectRoot); err != nil || !info.IsDir() {
		return ProjectConfig{}, NewConfigError("", "missing: "+projectRoot)
	}
	ts := time.Now().UTC()
	if opts.Now != nil {
		ts = opts.Now.UTC()
	}
	m = copyMap(m)
	if isSupportedVersion(m["version"]) {
		if items, ok := asAnySlice(m["overrides"]); ok {
			kept := make([]any, 0, len(items))
			for _, o := range items {
				if !isExpiredOverride(o, ts) {
					kept = append(kept, o)
				}
			}
			if len(kept) == 0 {
				delete(m, "overrides")
			} else {
				m["overrides"] = kept
			}
		}
	}
	resolveOpts := opts
	resolveOpts.Now = &ts
	resolveOpts.RequireUnexpired = true
	cfg, err := resolveRawConfig(projectRoot, m, resolveOpts)
	if err != nil {
		return ProjectConfig{}, err
	}
	stored := copyMap(m)
	if isSupportedVersion(m["version"]) {
		if items, ok := asAnySlice(m["overrides"]); ok {
			normOvrs := make([]any, 0, len(items))
			for _, o := range items {
				_, d, err := validateOverride(o, cfg, ts, true)
				if err != nil {
					return ProjectConfig{}, err
				}
				normOvrs = append(normOvrs, d)
			}
			if len(normOvrs) == 0 {
				delete(stored, "overrides")
			} else {
				stored["overrides"] = normOvrs
			}
		} else {
			delete(stored, "overrides")
		}
	}
	if err := SaveConfigJSON(projectRoot, stored); err != nil {
		return ProjectConfig{}, err
	}
	return cfg, nil
}

// AddOverride validates and appends a scoped override, auto-pruning expired entries.
func AddOverride(projectRoot string, rawOverride map[string]any, sessionID *string, opts ParseOptions) (GateOverride, error) {
	ts := time.Now().UTC()
	if opts.Now != nil {
		ts = opts.Now.UTC()
	}
	if _, err := checkConfigSymlinks(projectRoot, "CONFIG_ERROR"); err != nil {
		return GateOverride{}, err
	}
	if info, err := os.Stat(projectRoot); err != nil || !info.IsDir() {
		return GateOverride{}, NewConfigError("", "missing: "+projectRoot)
	}
	raw, err := ReadConfigJSON(filepath.Join(projectRoot, ".delivery-gate", "config.json"), "CONFIG_ERROR")
	if err != nil {
		return GateOverride{}, err
	}
	if v, ok := asInt(raw["version"]); ok && (v == 1 || v == 2 || v == 3) {
		return GateOverride{}, NewConfigError("", "migrate config to v4 before adding override")
	}
	for lk := range LegacyTopKeys {
		if _, exists := raw[lk]; exists {
			return GateOverride{}, NewConfigError("", "migrate config to v4 before adding override")
		}
	}
	baseOpts := opts
	baseOpts.Now = &ts
	baseOpts.RequireUnexpired = false
	baseCfg, err := resolveRawConfig(projectRoot, raw, baseOpts)
	if err != nil {
		return GateOverride{}, err
	}
	if baseCfg.Version != ConfigVersion {
		return GateOverride{}, NewConfigError("", "migrate config to v4 before adding override")
	}
	if err := WalkUntrusted(rawOverride, "override", "CONFIG_ERROR", false); err != nil {
		return GateOverride{}, err
	}
	omRaw, err := requireMap(rawOverride, "override", "")
	if err != nil {
		return GateOverride{}, err
	}
	om := copyMap(omRaw)
	if _, hasGates := om["gates"]; hasGates {
		return GateOverride{}, NewConfigError("", "legacy override.gates requires v4 apps/roles")
	}
	if err := rejectRemovedV3GateKey(om, ""); err != nil {
		return GateOverride{}, err
	}
	if v, ok := om["apps"]; ok {
		if err := validateAppsMap(v, "override.apps", "CONFIG_ERROR"); err != nil {
			return GateOverride{}, err
		}
	}
	if v, ok := om["roles"]; ok {
		if err := validateRolesMap(v, "override.roles", "CONFIG_ERROR"); err != nil {
			return GateOverride{}, err
		}
	}
	scRaw, err := requireMap(om["scope"], "scope", "")
	if err != nil {
		return GateOverride{}, err
	}
	sc := copyMap(scRaw)
	if sessionID != nil && *sessionID != "" && sc["session"] == nil && sc["session_sha256"] == nil && sc["pr"] == nil && sc["task"] == nil {
		sc["session_sha256"] = HashSessionID(*sessionID)
	}
	om["scope"] = sc
	ovr, storedOvr, err := validateOverride(om, baseCfg, ts, true)
	if err != nil {
		return GateOverride{}, err
	}
	fileOvrs, _, err := ReadOverridesJSON(filepath.Join(projectRoot, ".delivery-gate", "overrides.json"))
	if err != nil {
		return GateOverride{}, err
	}
	var existing []any
	for _, o := range fileOvrs {
		if !isExpiredOverride(o, ts) {
			existing = append(existing, o)
		}
	}
	for _, o := range existing {
		if m, ok := o.(map[string]any); ok && m["id"] == ovr.ID {
			return GateOverride{}, NewConfigError("", "duplicate override: "+ovr.ID)
		}
	}
	if legacyOvrs, ok := asAnySlice(raw["overrides"]); ok {
		for _, o := range legacyOvrs {
			if !isExpiredOverride(o, ts) {
				if m, ok := o.(map[string]any); ok && m["id"] == ovr.ID {
					return GateOverride{}, NewConfigError("", "duplicate override: "+ovr.ID)
				}
			}
		}
	}
	if err := SaveOverridesJSON(projectRoot, append(existing, storedOvr)); err != nil {
		return GateOverride{}, err
	}
	return ovr, nil
}

// ClearOverride removes overrideID from .delivery-gate/overrides.json, falling back to legacy config.json.
func ClearOverride(projectRoot, overrideID string) (string, error) {
	cfgPath, err := checkConfigSymlinks(projectRoot, "CONFIG_ERROR")
	if err != nil {
		return "", err
	}
	ovrPath := filepath.Join(filepath.Dir(cfgPath), "overrides.json")
	fileOvrs, hasOvrFile, err := ReadOverridesJSON(ovrPath)
	if err != nil {
		return "", err
	}
	if hasOvrFile {
		kept := make([]any, 0, len(fileOvrs))
		for _, o := range fileOvrs {
			if m, ok := o.(map[string]any); ok && m["id"] == overrideID {
				continue
			}
			kept = append(kept, o)
		}
		if len(kept) != len(fileOvrs) {
			if err := SaveOverridesJSON(projectRoot, kept); err != nil {
				return "", err
			}
			return overrideID, nil
		}
	}
	raw, err := ReadConfigJSON(cfgPath, "CONFIG_ERROR")
	if err != nil {
		return "", err
	}
	var ovrs []any
	if v, exists := raw["overrides"]; exists {
		var ok bool
		if ovrs, ok = asAnySlice(v); !ok {
			return "", NewConfigError("", "bad overrides")
		}
	}
	kept := make([]any, 0, len(ovrs))
	for _, o := range ovrs {
		if m, ok := o.(map[string]any); ok && m["id"] == overrideID {
			continue
		}
		kept = append(kept, o)
	}
	if len(kept) == len(ovrs) {
		return "", NewConfigError("NOT_FOUND", "not found: "+overrideID)
	}
	updated := copyMap(raw)
	if len(kept) == 0 {
		delete(updated, "overrides")
	} else {
		updated["overrides"] = kept
	}
	if err := SaveConfigJSON(projectRoot, updated); err != nil {
		return "", err
	}
	return overrideID, nil
}

// AppBindingToDict serializes an AppBinding into a canonical JSON map.
func AppBindingToDict(b AppBinding) map[string]any {
	hooks := make([]map[string]any, len(b.Hooks))
	for i, h := range b.Hooks {
		hooks[i] = hookSpecToDict(h)
	}
	return map[string]any{
		"id":                    b.ID,
		"app":                   b.App,
		"enabled":               b.Enabled,
		"provides":              append([]string(nil), b.Provides...),
		"priority":              b.Priority,
		"run_last":              b.RunLast,
		"evaluates_on_findings": b.EvaluatesOnFindings,
		"singleton":             b.Singleton,
		"options":               copyMap(b.Options),
		"hooks":                 hooks,
	}
}

// EffectiveRolesDict summarizes effective role enablement, providing apps, and options.
func EffectiveRolesDict(cfg ProjectConfig) map[string]any {
	byRole := map[string][]string{}
	roleSet := map[string]bool{}
	for _, b := range cfg.Apps {
		if !b.Enabled {
			continue
		}
		for _, r := range b.Provides {
			byRole[r] = append(byRole[r], b.ID)
			roleSet[r] = true
		}
	}
	for r := range cfg.Roles {
		roleSet[r] = true
	}
	keys := make([]string, 0, len(roleSet))
	for r := range roleSet {
		keys = append(keys, r)
	}
	sort.Strings(keys)
	out := make(map[string]any, len(keys))
	for _, r := range keys {
		aids := byRole[r]
		if aids == nil {
			aids = []string{}
		}
		ro, hasRO := cfg.Roles[r]
		en := len(aids) > 0
		if hasRO && ro.Enabled != nil {
			en = len(aids) > 0 && *ro.Enabled
		}
		entry := map[string]any{"enabled": en, "apps": aids}
		if hasRO && len(ro.Options) > 0 {
			entry["options"] = copyMap(ro.Options)
		}
		out[r] = entry
	}
	return out
}

// ConfigToDict serializes a ProjectConfig into its canonical JSON map representation.
func ConfigToDict(cfg ProjectConfig) map[string]any {
	presets := make([]map[string]any, len(cfg.Presets))
	for i, p := range cfg.Presets {
		entry := map[string]any{"app": p.App, "name": p.Name}
		if p.Enabled != nil {
			entry["enabled"] = *p.Enabled
		}
		presets[i] = entry
	}
	roles := make(map[string]any, len(cfg.Roles))
	for k, v := range cfg.Roles {
		entry := map[string]any{}
		if v.Enabled != nil {
			entry["enabled"] = *v.Enabled
		}
		if len(v.Options) > 0 {
			entry["options"] = copyMap(v.Options)
		}
		roles[k] = entry
	}
	apps := make(map[string]any, len(cfg.Apps))
	for _, b := range cfg.Apps {
		apps[b.ID] = AppBindingToDict(b)
	}
	rules := make([]map[string]any, len(cfg.PathRules))
	for i, r := range cfg.PathRules {
		entry := map[string]any{
			"name":                 r.Name,
			"when_all_files_match": append([]string(nil), r.WhenAllFilesMatch...),
		}
		if len(r.Apps) > 0 {
			cp := make(map[string]any, len(r.Apps))
			for k, v := range r.Apps {
				cp[k] = copyMap(v)
			}
			entry["apps"] = cp
		}
		if len(r.Roles) > 0 {
			cp := make(map[string]any, len(r.Roles))
			for k, v := range r.Roles {
				cp[k] = copyMap(v)
			}
			entry["roles"] = cp
		}
		rules[i] = entry
	}
	ovrs := make([]map[string]any, len(cfg.Overrides))
	for i, o := range cfg.Overrides {
		ovrs[i] = OverrideToDict(o)
	}
	allowedBases := make([]string, len(cfg.AllowedBaseBranches))
	copy(allowedBases, cfg.AllowedBaseBranches)
	out := map[string]any{
		"version":               cfg.Version,
		"kind":                  cfg.Kind,
		"repo":                  cfg.Repo,
		"default_branch":        cfg.DefaultBranch,
		"allowed_base_branches": allowedBases,
		"presets":               presets,
		"roles":                 roles,
		"apps":                  apps,
		"path_rules":            rules,
		"overrides":             ovrs,
	}
	if len(cfg.PresetDependents) > 0 {
		pd := make(map[string]any, len(cfg.PresetDependents))
		for k, v := range cfg.PresetDependents {
			pd[k] = append([]string(nil), v...)
		}
		out["preset_dependents"] = pd
	}
	if len(cfg.PresetWarnings) > 0 {
		out["preset_warnings"] = append([]string(nil), cfg.PresetWarnings...)
	}
	return out
}
