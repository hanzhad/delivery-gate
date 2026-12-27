package core

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// AppManifestLoader loads a raw app manifest document by app name.
type AppManifestLoader func(app string) (map[string]any, error)

// ParseOptions configures v3 configuration parsing, preset loading, and expiry checks.
type ParseOptions struct {
	Now               *time.Time
	RequireUnexpired  bool
	ActivationScope   string
	PresetLoader      PresetLoader
	AppManifestLoader AppManifestLoader
}

type validatedManifest struct {
	provides        []string
	scopes          []string
	singleton       bool
	priority        int
	runLast         bool
	evalOnFindings  bool
	defaultHooks    []any
	optionWeakening map[string]any
}

type roleState struct {
	enabled *bool
	options map[string]any
}

type bindingRec struct {
	validatedManifest
	id, app         string
	baseEn, enabled bool
	options         map[string]any
	hooks           []any
	idx             int
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int32:
		return int(n), true
	case int64:
		return int(n), true
	case float64:
		return int(n), !math.IsNaN(n) && !math.IsInf(n, 0) && math.Trunc(n) == n
	}
	return 0, false
}

func isSupportedVersion(v any) bool {
	n, ok := asInt(v)
	return ok && slices.Contains(SupportedVersions[:], n)
}

func optBool(m map[string]any, key string, def bool, errName string) (bool, error) {
	v, ok := m[key]
	if !ok {
		return def, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, NewConfigError("", errName)
	}
	return b, nil
}

func optInt(m map[string]any, key string, def int, errName string) (int, error) {
	v, ok := m[key]
	if !ok {
		return def, nil
	}
	n, ok := asInt(v)
	if !ok {
		return 0, NewConfigError("", errName)
	}
	return n, nil
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func unknownKeys(m map[string]any, allowed map[string]bool) []string {
	var out []string
	for k := range m {
		if !allowed[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func hasUnknownKeys(m map[string]any, allowed map[string]bool) bool {
	return len(unknownKeys(m, allowed)) > 0
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func normalizeDelta(raw map[string]any, res map[string]bool, isApp bool) (map[string]any, error) {
	o, op := map[string]any{}, map[string]any{}
	if isApp {
		if v, ok := raw["app"]; ok {
			id, err := ValidateIdent(v, "app", "")
			if err != nil {
				return nil, err
			}
			o["app"] = id
		}
		if v, ok := raw["hooks"]; ok {
			items, ok := asAnySlice(v)
			if !ok {
				return nil, NewConfigError("", "hk")
			}
			o["hooks"] = append([]any(nil), items...)
		}
	}
	if _, ok := raw["enabled"]; ok {
		b, err := optBool(raw, "enabled", false, "en")
		if err != nil {
			return nil, err
		}
		o["enabled"] = b
	}
	for k, v := range raw {
		if !res[k] {
			op[k] = v
		}
	}
	rawOpts, hasOpts := raw["options"]
	if hasOpts {
		om, err := requireMap(rawOpts, "o", "")
		if err != nil {
			return nil, err
		}
		for k, v := range om {
			op[k] = v
		}
	}
	if len(op) > 0 || (isApp && hasOpts) {
		o["options"] = op
	}
	return o, nil
}

func validateManifest(appName string, raw map[string]any) (validatedManifest, error) {
	if raw == nil {
		return validatedManifest{}, NewConfigError("", "missing:"+appName)
	}
	mf := validatedManifest{priority: 100, scopes: []string{"project"}, optionWeakening: map[string]any{}}
	if prRaw, exists := raw["provides"]; exists {
		if err := eachSliceItem(prRaw, "prov", "", func(r any) error {
			rn, err := ValidateIdent(r, "p", "")
			if err != nil || !ValidRoles[rn] {
				return NewConfigError("", "prov")
			}
			mf.provides = append(mf.provides, rn)
			return nil
		}); err != nil {
			return mf, err
		}
	}
	if kindStr, _ := raw["kind"].(string); strings.TrimSpace(kindStr) == "skill" {
		for _, r := range mf.provides {
			if r != "skill" {
				return mf, NewConfigError("", "pure skill app cannot combine executable roles")
			}
		}
	}
	if scRaw, exists := raw["scopes"]; exists {
		sc, err := ValidateScopes(scRaw, "")
		if err != nil {
			return mf, err
		}
		mf.scopes = sc
	}
	var e1, e2, e3, e4 error
	mf.singleton, e1 = optBool(raw, "singleton", false, "singleton")
	mf.runLast, e2 = optBool(raw, "run_last", false, "run_last")
	mf.evalOnFindings, e3 = optBool(raw, "evaluates_on_findings", false, "evaluates_on_findings")
	mf.priority, e4 = optInt(raw, "priority", 100, "pri")
	if err := firstErr(e1, e2, e3, e4); err != nil {
		return mf, err
	}
	if dhRaw, exists := raw["default_hooks"]; exists {
		var dh []any
		if err := eachSliceItem(dhRaw, "dh", "", func(it any) error {
			hm, err := requireMap(it, "dh", "")
			if err != nil {
				return err
			}
			cp := copyMap(hm)
			if _, hasApp := cp["app"]; !hasApp {
				cp["app"] = appName
			}
			dh = append(dh, cp)
			return nil
		}); err != nil {
			return mf, err
		}
		if _, err := parseHooks(dh, appName); err != nil {
			return mf, err
		}
		mf.defaultHooks = dh
	}
	if owRaw, exists := raw["option_weakening"]; exists {
		owMap, err := requireMap(owRaw, "ow", "")
		if err != nil {
			return mf, err
		}
		for okKey, rl := range owMap {
			ks, err := requireString(okKey, "ow", "")
			if err != nil {
				return mf, err
			}
			norm, err := validateWeakeningRule(rl, ks, 0)
			if err != nil {
				return mf, err
			}
			mf.optionWeakening[ks] = norm
		}
	}
	return mf, nil
}

func validateWeakeningRule(raw any, ks string, depth int) (any, error) {
	switch r := raw.(type) {
	case string:
		if !WeakeningModes[r] {
			return nil, NewConfigError("", "ow")
		}
		return r, nil
	case map[string]any:
		switch r["mode"] {
		case "rank":
			ord, ok := asAnySlice(r["order"])
			if len(r) != 2 || !ok || len(ord) == 0 {
				return nil, NewConfigError("", "ow "+ks)
			}
			return map[string]any{"mode": "rank", "order": append([]any(nil), ord...)}, nil
		case "object":
			if depth >= 4 || len(r) != 2 {
				return nil, NewConfigError("", "ow "+ks)
			}
			fields, ok := r["fields"].(map[string]any)
			if !ok || len(fields) == 0 {
				return nil, NewConfigError("", "ow "+ks)
			}
			normFields := make(map[string]any, len(fields))
			for fk, fv := range fields {
				fks, err := requireString(fk, "ow", "")
				if err != nil {
					return nil, err
				}
				nv, err := validateWeakeningRule(fv, ks+"."+fks, depth+1)
				if err != nil {
					return nil, err
				}
				normFields[fks] = nv
			}
			return map[string]any{"mode": "object", "fields": normFields}, nil
		default:
			return nil, NewConfigError("", "ow "+ks)
		}
	default:
		return nil, NewConfigError("", "ow "+ks)
	}
}

func applyRolesLayer(rawRoles any, rst map[string]roleState, bds map[string]*bindingRec) error {
	rm, err := requireMap(rawRoles, "r", "")
	if err != nil {
		return err
	}
	for _, rk := range sortedMapKeys(rm) {
		rn, err := ValidateIdent(rk, "r", "")
		if err != nil {
			return err
		}
		rvm, err := requireMap(rm[rk], "r", "")
		if err != nil {
			return err
		}
		rd, err := normalizeDelta(rvm, RoleKeys, false)
		if err != nil {
			return err
		}
		prev := rst[rn]
		if prev.options == nil {
			prev.options = map[string]any{}
		}
		enPtr := prev.enabled
		if en, ok := rd["enabled"].(bool); ok {
			e := en
			enPtr = &e
		}
		rdOpts, _ := rd["options"].(map[string]any)
		rst[rn] = roleState{enabled: enPtr, options: DeepMerge(prev.options, rdOpts)}
		for _, rec := range bds {
			if !slices.Contains(rec.provides, rn) {
				continue
			}
			if en, ok := rd["enabled"].(bool); ok {
				if !en {
					rec.enabled = false
				} else if rec.baseEn && !slices.ContainsFunc(rec.provides, func(prn string) bool {
					return rst[prn].enabled != nil && !*rst[prn].enabled
				}) {
					rec.enabled = true
				}
			}
			if len(rdOpts) > 0 {
				rec.options = DeepMerge(rec.options, rdOpts)
			}
		}
	}
	return nil
}

func applyAppsLayer(rawApps any, inPreset bool, opts ParseOptions, mc map[string]validatedManifest, rst map[string]roleState, bds map[string]*bindingRec) error {
	am, ok := rawApps.(map[string]any)
	if !ok || am == nil {
		return NewConfigError("", "config field 'apps' must be a JSON object")
	}
	for _, ar := range sortedMapKeys(am) {
		aid, err := ValidateIdent(ar, "a", "")
		if err != nil {
			return err
		}
		avm, err := requireMap(am[ar], "a", "")
		if err != nil {
			return err
		}
		ad, err := normalizeDelta(avm, AppReservedKeys, true)
		if err != nil {
			return err
		}
		ex, hasEx := bds[aid]
		adApp, hasApp := ad["app"].(string)
		if hasEx && (!hasApp || adApp == ex.app) {
			if b, ok := ad["enabled"].(bool); ok {
				ex.baseEn, ex.enabled = b, b
			}
			if adOpts, ok := ad["options"].(map[string]any); ok {
				ex.options = DeepMerge(ex.options, adOpts)
			}
			if adHooks, ok := asAnySlice(ad["hooks"]); ok {
				if ex.hooks, err = mergeHooks(ex.hooks, adHooks, inPreset); err != nil {
					return err
				}
			}
			continue
		}
		an := aid
		if hasApp {
			an = adApp
		}
		mf, cached := mc[an]
		if !cached {
			if opts.AppManifestLoader == nil {
				return NewConfigError("", fmt.Sprintf("mf:%q", an))
			}
			rawMF, err := opts.AppManifestLoader(an)
			if err != nil {
				return NewConfigError("", "missing:"+an)
			}
			if mf, err = validateManifest(an, rawMF); err != nil {
				return err
			}
			mc[an] = mf
		}
		ropts, ren := map[string]any{}, true
		for _, prn := range mf.provides {
			if st, ok := rst[prn]; ok {
				if len(st.options) > 0 {
					ropts = DeepMerge(ropts, st.options)
				}
				if st.enabled != nil && !*st.enabled {
					ren = false
				}
			}
		}
		baseEn, en := true, ren
		if b, ok := ad["enabled"].(bool); ok {
			baseEn, en = b, b
		}
		adOpts, _ := ad["options"].(map[string]any)
		adHooks, _ := asAnySlice(ad["hooks"])
		mh, err := mergeHooks(mf.defaultHooks, adHooks, inPreset)
		if err != nil {
			return err
		}
		bds[aid] = &bindingRec{
			validatedManifest: mf, id: aid, app: an, baseEn: baseEn, enabled: en,
			options: DeepMerge(ropts, adOpts), hooks: mh, idx: len(bds),
		}
	}
	return nil
}

func checkCardinality(kind ProjectKind, bindings []AppBinding) error {
	wsCount, fgCount, singletons := 0, 0, map[string]int{}
	for _, b := range bindings {
		if !b.Enabled {
			continue
		}
		if slices.Contains(b.Provides, "workspace") {
			wsCount++
		}
		if slices.Contains(b.Provides, "forge") {
			fgCount++
		}
		if b.Singleton {
			singletons[b.App]++
			if singletons[b.App] > 1 {
				return NewConfigError("", b.App)
			}
		}
	}
	if wsCount > 1 {
		return NewConfigError("", "ws>1")
	}
	if fgCount > 1 || (kind == ProjectKindRepo && len(bindings) > 0 && fgCount != 1) {
		return NewConfigError("", "forge")
	}
	return nil
}

// ParseGlobalConfig validates and parses the v3 global subset (version, presets, roles, apps).
func ParseGlobalConfig(raw map[string]any, opts ParseOptions) (ProjectConfig, error) {
	m, err := ValidateUntrustedRaw(raw, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	if unk := unknownKeys(m, GlobalConfigKeys); len(unk) > 0 {
		return ProjectConfig{}, NewConfigError("CONFIG_ERROR", fmt.Sprintf("global config contains unknown key(s): %s", strings.Join(unk, ", ")))
	}
	if ver, exists := m["version"]; exists && !isSupportedVersion(ver) {
		return ProjectConfig{}, NewConfigError("CONFIG_ERROR", fmt.Sprintf("unsupported global config version %v (supported: %v)", ver, SupportedVersions))
	}
	opts.ActivationScope = "global"
	if len(m) == 0 {
		return ProjectConfig{
			Version:       ConfigVersion,
			Kind:          ProjectKindGlobal,
			DefaultBranch: "main",
			Roles:         map[string]RoleOverride{},
		}, nil
	}
	var pls []configLayer
	var refs []PresetRef
	var guidance []PresetRef
	var dependents map[string][]string
	var warnings []string
	if rawP, exists := m["presets"]; exists {
		if pls, refs, guidance, dependents, warnings, err = expandPresetsResolved(rawP, opts.PresetLoader, 1, nil, nil); err != nil {
			return ProjectConfig{}, err
		}
	}
	layers := append(append([]configLayer(nil), pls...), configLayer{data: excludeKeys(m, "presets", "version")})
	cfg, err := parseV3Layers(layers, "", ProjectKindGlobal, refs, guidance, opts, pls, nil)
	if err != nil {
		return ProjectConfig{}, err
	}
	cfg.PresetDependents = dependents
	cfg.PresetWarnings = warnings
	return cfg, nil
}

// ParseConfig validates and parses a raw v3 project configuration map.
func ParseConfig(raw map[string]any, projectRoot string, opts ParseOptions) (ProjectConfig, error) {
	return parseConfigWithLocal(raw, nil, false, projectRoot, opts)
}

func appendLocalOverlayLayers(layers []configLayer, refs, guidance []PresetRef, localRaw map[string]any, hasLocal bool, opts ParseOptions, disabled map[string]bool) ([]configLayer, []PresetRef, []PresetRef, map[string][]string, []string, error) {
	if !hasLocal {
		return layers, refs, guidance, nil, nil, nil
	}
	var dependents map[string][]string
	var warnings []string
	if rawP, exists := localRaw["presets"]; exists {
		sl, sr, sg, sd, sw, err := expandPresetsResolved(rawP, opts.PresetLoader, 1, nil, disabled)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		layers = append(layers, sl...)
		refs = append(refs, sr...)
		guidance = appendPresetRefDedup(guidance, sg...)
		dependents = mergeDependents(dependents, sd)
		warnings = append(warnings, sw...)
	}
	layers = append(layers, configLayer{data: excludeKeys(localRaw, "presets", "version")})
	return layers, refs, guidance, dependents, warnings, nil
}

func parseConfigWithLocal(raw, localRaw map[string]any, hasLocal bool, projectRoot string, opts ParseOptions) (ProjectConfig, error) {
	m, err := ValidateUntrustedRaw(raw, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	kindStr := "repo"
	if k, exists := m["kind"]; exists {
		ks, ok := k.(string)
		if !ok {
			return ProjectConfig{}, NewConfigError("", fmt.Sprintf("config field 'kind' must be a string, got %T", k))
		}
		kindStr = ks
	}
	if !isSupportedVersion(m["version"]) {
		return ProjectConfig{}, NewConfigError("", fmt.Sprintf("unsupported config version %v (supported: %v)", m["version"], SupportedVersions))
	}
	if kindStr != "repo" && kindStr != "workspace" {
		return ProjectConfig{}, NewConfigError("", fmt.Sprintf("invalid config kind %q (expected \"repo\" or \"workspace\")", kindStr))
	}
	if unk := unknownKeys(m, TopKeysV4); len(unk) > 0 {
		return ProjectConfig{}, NewConfigError("", fmt.Sprintf("config contains unknown key(s): %s", strings.Join(unk, ", ")))
	}
	if inh, exists := m["inherit"]; exists {
		depth, err := parseInheritDepth(inh)
		if err != nil {
			return ProjectConfig{}, err
		}
		if depth > 0 && kindStr == "workspace" {
			return ProjectConfig{}, NewConfigError("", "ws inherit")
		}
	}
	if kindStr == "workspace" {
		if _, err := requireMap(m["repos"], "repos", ""); err != nil {
			return ProjectConfig{}, err
		}
	}
	var pls []configLayer
	var refs []PresetRef
	var guidance []PresetRef
	var dependents map[string][]string
	var warnings []string
	disabled := map[string]bool{}
	if rawP, exists := m["presets"]; exists {
		if pls, refs, guidance, dependents, warnings, err = expandPresetsResolved(rawP, opts.PresetLoader, 1, nil, disabled); err != nil {
			return ProjectConfig{}, err
		}
	}
	layers := append(append([]configLayer(nil), pls...), configLayer{data: excludeKeys(m, "presets", "repos", "inherit", "kind")})
	var localDeps map[string][]string
	var localWarns []string
	layers, refs, guidance, localDeps, localWarns, err = appendLocalOverlayLayers(layers, refs, guidance, localRaw, hasLocal, opts, disabled)
	if err != nil {
		return ProjectConfig{}, err
	}
	dependents = mergeDependents(dependents, localDeps)
	warnings = append(warnings, localWarns...)
	var pRaw map[string]any
	if kindStr == "workspace" {
		pRaw = m
	}
	cfg, err := parseV3Layers(layers, projectRoot, ProjectKind(kindStr), refs, guidance, opts, pls, pRaw)
	if err != nil {
		return ProjectConfig{}, err
	}
	cfg.LocalOverlayActive = hasLocal
	cfg.PresetDependents = dependents
	cfg.PresetWarnings = warnings
	return cfg, nil
}

func parseV3Layers(layers []configLayer, projectRoot string, kind ProjectKind, refs, guidance []PresetRef, opts ParseOptions, presetLayers []configLayer, pRaw map[string]any) (ProjectConfig, error) {
	ts := time.Now().UTC()
	if opts.Now != nil {
		ts = opts.Now.UTC()
	}
	repo, dbr := "", "main"
	var allowedBases []string
	seenAllowedBase := map[string]bool{}
	var rr, orw []any
	var err error
	mc, bds, rst := map[string]validatedManifest{}, map[string]*bindingRec{}, map[string]roleState{}
	for _, ly := range layers {
		lm := ly.data
		if v, ok := lm["repo"]; ok && v != nil {
			if repo, err = ValidateSlug(v, "repo", ""); err != nil {
				return ProjectConfig{}, err
			}
		}
		if v, ok := lm["default_branch"]; ok && v != nil {
			if dbr, err = ValidateRelSlash(v, "dbr", ""); err != nil {
				return ProjectConfig{}, err
			}
		}
		if rawAB, ok := lm["allowed_base_branches"]; ok {
			items, err := ValidateAllowedBaseBranches(rawAB, "")
			if err != nil {
				return ProjectConfig{}, err
			}
			for _, pat := range items {
				if !seenAllowedBase[pat] {
					seenAllowedBase[pat] = true
					allowedBases = append(allowedBases, pat)
				}
			}
		}
		if rawRoles, ok := lm["roles"]; ok {
			if err := applyRolesLayer(rawRoles, rst, bds); err != nil {
				return ProjectConfig{}, err
			}
		}
		if rawApps, ok := lm["apps"]; ok {
			if err := applyAppsLayer(rawApps, ly.inPreset, opts, mc, rst, bds); err != nil {
				return ProjectConfig{}, err
			}
		}
		if rawPR, ok := lm["path_rules"]; ok {
			items, ok := asAnySlice(rawPR)
			if !ok {
				return ProjectConfig{}, NewConfigError("", "pr")
			}
			if rr, err = mergePathRules(rr, items); err != nil {
				return ProjectConfig{}, err
			}
		}
		if rawOv, ok := lm["overrides"]; ok {
			items, ok := asAnySlice(rawOv)
			if !ok {
				return ProjectConfig{}, NewConfigError("", "ov")
			}
			orw = append(orw, items...)
		}
	}
	if kind == ProjectKindRepo && (repo == "" || !strings.Contains(repo, "/")) {
		return ProjectConfig{}, NewConfigError("", "repo")
	}
	recs := make([]*bindingRec, 0, len(bds))
	for _, r := range bds {
		recs = append(recs, r)
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].runLast != recs[j].runLast {
			return !recs[i].runLast
		}
		if recs[i].priority != recs[j].priority {
			return recs[i].priority < recs[j].priority
		}
		if recs[i].idx != recs[j].idx {
			return recs[i].idx < recs[j].idx
		}
		return recs[i].id < recs[j].id
	})
	ordered := make([]AppBinding, 0, len(recs))
	for _, r := range recs {
		hooks, err := parseHooks(r.hooks, r.app)
		if err != nil {
			return ProjectConfig{}, err
		}
		ordered = append(ordered, AppBinding{
			ID: r.id, App: r.app, Enabled: r.enabled, Options: copyMap(r.options),
			Hooks: hooks, Provides: append([]string(nil), r.provides...), Priority: r.priority,
			RunLast: r.runLast, EvaluatesOnFindings: r.evalOnFindings, Singleton: r.singleton,
			OptionWeakening: copyMap(r.optionWeakening),
		})
	}
	if err := checkCardinality(kind, ordered); err != nil {
		return ProjectConfig{}, err
	}
	actScope := opts.ActivationScope
	if actScope == "" {
		actScope = "project"
	}
	if !ValidScopes[actScope] {
		return ProjectConfig{}, NewConfigError("", "bad activation scope:"+actScope)
	}
	for _, r := range recs {
		if actScope != "global" && slices.Contains(r.provides, "harness") {
			return ProjectConfig{}, NewConfigError("", fmt.Sprintf("app '%s' provides harness and is only allowed in global scope", r.app))
		}
		if !r.enabled {
			continue
		}
		if !slices.Contains(r.scopes, actScope) {
			return ProjectConfig{}, NewConfigError("", fmt.Sprintf("app '%s' does not allow %s scope", r.app, actScope))
		}
	}
	rules, err := buildPathRules(rr)
	if err != nil {
		return ProjectConfig{}, err
	}
	rmap := make(map[string]RoleOverride, len(rst))
	for rk, st := range rst {
		rmap[rk] = RoleOverride{Role: rk, Enabled: st.enabled, Options: copyMap(st.options)}
	}
	cfg := ProjectConfig{
		Version: ConfigVersion, Kind: kind, ProjectRoot: projectRoot,
		Repo: repo, DefaultBranch: dbr, AllowedBaseBranches: allowedBases,
		Apps: ordered, PathRules: rules, Presets: refs, GuidancePresets: guidance, Roles: rmap,
	}
	seenOvr := map[string]bool{}
	for _, rawO := range orw {
		ovr, _, err := validateOverride(rawO, cfg, ts, opts.RequireUnexpired)
		if err != nil {
			return ProjectConfig{}, err
		}
		if seenOvr[ovr.ID] {
			return ProjectConfig{}, NewConfigError("", ovr.ID)
		}
		seenOvr[ovr.ID] = true
		cfg.Overrides = append(cfg.Overrides, ovr)
	}
	if kind == ProjectKindWorkspace && pRaw != nil {
		if err := validateWorkspaceChildren(projectRoot, pRaw, presetLayers, refs, opts); err != nil {
			return ProjectConfig{}, err
		}
	}
	return cfg, nil
}

func loadLocalOverlay(localPath string) (map[string]any, bool, error) {
	if _, err := os.Lstat(localPath); err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, NewConfigError("CONFIG_ERROR", fmt.Sprintf("stat local overlay: %v", err))
	}
	if isPathLink(localPath) {
		return nil, false, NewConfigError("CONFIG_ERROR", "symlink: "+localPath)
	}
	raw, err := ReadConfigJSON(localPath, "CONFIG_ERROR")
	if err != nil {
		return nil, false, err
	}
	m, err := ValidateUntrustedRaw(raw, "CONFIG_ERROR")
	if err != nil {
		return nil, false, err
	}
	if err := rejectLocalOverlayPaths(m, "config.local", "CONFIG_ERROR"); err != nil {
		return nil, false, err
	}
	if unk := unknownKeys(m, LocalConfigKeys); len(unk) > 0 {
		return nil, false, NewConfigError("CONFIG_ERROR", fmt.Sprintf("local config contains unknown key(s): %s", strings.Join(unk, ", ")))
	}
	if ver, exists := m["version"]; exists && !isSupportedVersion(ver) {
		return nil, false, NewConfigError("CONFIG_ERROR", fmt.Sprintf("unsupported local config version %v (supported: %v)", ver, SupportedVersions))
	}
	return m, true, nil
}

// LoadConfig validates symlinks, reads .delivery-gate/config.json, optional
// .delivery-gate/config.local.json, and optional .delivery-gate/overrides.json,
// and resolves workspace inheritance.
func LoadConfig(projectRoot string, opts ParseOptions) (ProjectConfig, error) {
	cfgPath, err := checkConfigSymlinks(projectRoot, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	raw, err := ReadConfigJSON(cfgPath, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	localRaw, hasLocal, err := loadLocalOverlay(filepath.Join(filepath.Dir(cfgPath), "config.local.json"))
	if err != nil {
		return ProjectConfig{}, err
	}
	ovrItems, hasOverrides, err := ReadOverridesJSON(filepath.Join(filepath.Dir(cfgPath), "overrides.json"))
	if err != nil {
		return ProjectConfig{}, err
	}
	if hasOverrides && len(ovrItems) > 0 {
		raw = copyMap(raw)
		var merged []any
		if existing, exists := raw["overrides"]; exists {
			exItems, ok := asAnySlice(existing)
			if !ok {
				return ProjectConfig{}, NewConfigError("CONFIG_ERROR", "ov")
			}
			merged = append(merged, exItems...)
		}
		merged = append(merged, ovrItems...)
		raw["overrides"] = merged
	}
	opts.RequireUnexpired = false
	return resolveRawConfigWithLocal(projectRoot, raw, localRaw, hasLocal, opts)
}
