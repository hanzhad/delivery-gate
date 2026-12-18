package core

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
)

// AppManifestLoader loads a raw app manifest document by app name.
type AppManifestLoader func(app string) (map[string]any, error)

// ParseOptions configures v3 repository configuration parsing and loading.
type ParseOptions struct {
	AppManifestLoader AppManifestLoader
}

type validatedManifest struct {
	provides        []string
	singleton       bool
	priority        int
	runLast         bool
	evalOnFindings  bool
	optionWeakening map[string]any
}

type roleState struct {
	enabled *bool
	options map[string]any
}

type bindingRec struct {
	validatedManifest
	id, app string
	enabled bool
	options map[string]any
	idx     int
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

func hasUnknownKeys(m map[string]any, allowed map[string]bool) bool {
	for k := range m {
		if !allowed[k] {
			return true
		}
	}
	return false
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
			if len(items) > 0 {
				return nil, NewConfigError("", "unsupported hooks")
			}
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
	mf := validatedManifest{priority: 100, optionWeakening: map[string]any{}}
	if prRaw, exists := raw["provides"]; exists {
		if err := eachSliceItem(prRaw, "prov", "", func(r any) error {
			rn, err := ValidateIdent(r, "p", "")
			if err != nil || !ValidRoles[rn] || rn == "harness" {
				return NewConfigError("", "prov")
			}
			mf.provides = append(mf.provides, rn)
			return nil
		}); err != nil {
			return mf, err
		}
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
		items, ok := asAnySlice(dhRaw)
		if !ok {
			return mf, NewConfigError("", "dh")
		}
		if len(items) > 0 {
			return mf, NewConfigError("", "unsupported default_hooks")
		}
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
			switch r := rl.(type) {
			case string:
				if !WeakeningModes[r] {
					return mf, NewConfigError("", "ow")
				}
				mf.optionWeakening[ks] = r
			case map[string]any:
				ord, ok := asAnySlice(r["order"])
				if len(r) != 2 || r["mode"] != "rank" || !ok || len(ord) == 0 {
					return mf, NewConfigError("", "ow "+ks)
				}
				mf.optionWeakening[ks] = map[string]any{"mode": "rank", "order": append([]any(nil), ord...)}
			default:
				return mf, NewConfigError("", "ow "+ks)
			}
		}
	}
	return mf, nil
}

func parseRoles(rawRoles any) (map[string]roleState, error) {
	rm, err := requireMap(rawRoles, "r", "")
	if err != nil {
		return nil, err
	}
	rst := make(map[string]roleState, len(rm))
	for _, rk := range sortedMapKeys(rm) {
		rn, err := ValidateIdent(rk, "r", "")
		if err != nil {
			return nil, err
		}
		rvm, err := requireMap(rm[rk], "r", "")
		if err != nil {
			return nil, err
		}
		rd, err := normalizeDelta(rvm, RoleKeys, false)
		if err != nil {
			return nil, err
		}
		var enPtr *bool
		if en, ok := rd["enabled"].(bool); ok {
			e := en
			enPtr = &e
		}
		rdOpts, _ := rd["options"].(map[string]any)
		rst[rn] = roleState{enabled: enPtr, options: copyMap(rdOpts)}
	}
	return rst, nil
}

func parseApps(rawApps any, opts ParseOptions, rst map[string]roleState) ([]*bindingRec, error) {
	am, err := requireMap(rawApps, "a", "")
	if err != nil {
		return nil, err
	}
	mc := map[string]validatedManifest{}
	recs := make([]*bindingRec, 0, len(am))
	for _, ar := range sortedMapKeys(am) {
		aid, err := ValidateIdent(ar, "a", "")
		if err != nil {
			return nil, err
		}
		avm, err := requireMap(am[ar], "a", "")
		if err != nil {
			return nil, err
		}
		ad, err := normalizeDelta(avm, AppReservedKeys, true)
		if err != nil {
			return nil, err
		}
		an := aid
		if adApp, ok := ad["app"].(string); ok {
			an = adApp
		}
		mf, cached := mc[an]
		if !cached {
			if opts.AppManifestLoader == nil {
				return nil, NewConfigError("", fmt.Sprintf("mf:%q", an))
			}
			rawMF, err := opts.AppManifestLoader(an)
			if err != nil {
				return nil, NewConfigError("", "missing:"+an)
			}
			if mf, err = validateManifest(an, rawMF); err != nil {
				return nil, err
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
		en := ren
		if b, ok := ad["enabled"].(bool); ok {
			en = b
		}
		adOpts, _ := ad["options"].(map[string]any)
		recs = append(recs, &bindingRec{
			validatedManifest: mf, id: aid, app: an, enabled: en,
			options: DeepMerge(ropts, adOpts), idx: len(recs),
		})
	}
	return recs, nil
}

func checkRepoCardinality(bindings []AppBinding) error {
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
	if fgCount != 1 {
		return NewConfigError("", "forge")
	}
	return nil
}

// ParseConfig validates and parses a raw v3 repository configuration map.
func ParseConfig(raw map[string]any, projectRoot string, opts ParseOptions) (ProjectConfig, error) {
	m, err := ValidateUntrustedRaw(raw, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	kindStr := "repo"
	if k, exists := m["kind"]; exists {
		ks, ok := k.(string)
		if !ok {
			return ProjectConfig{}, NewConfigError("", "hdr")
		}
		kindStr = ks
	}
	if !isSupportedVersion(m["version"]) || hasUnknownKeys(m, TopKeysV3) {
		return ProjectConfig{}, NewConfigError("", "hdr")
	}
	if kindStr != "repo" {
		return ProjectConfig{}, NewConfigError("", "unsupported kind: "+kindStr)
	}
	if inh, exists := m["inherit"]; exists && inh != false {
		return ProjectConfig{}, NewConfigError("", "unsupported inherit")
	}
	for _, deferredKey := range []string{"presets", "path_rules", "overrides"} {
		if v, exists := m[deferredKey]; exists {
			items, ok := asAnySlice(v)
			if !ok || len(items) > 0 {
				return ProjectConfig{}, NewConfigError("", "unsupported "+deferredKey)
			}
		}
	}
	repo, dbr := "", "main"
	if v, ok := m["repo"]; ok && v != nil {
		if repo, err = ValidateSlug(v, "repo", ""); err != nil {
			return ProjectConfig{}, err
		}
	}
	if repo == "" || !strings.Contains(repo, "/") {
		return ProjectConfig{}, NewConfigError("", "repo")
	}
	if v, ok := m["default_branch"]; ok && v != nil {
		if dbr, err = ValidateRelSlash(v, "dbr", ""); err != nil {
			return ProjectConfig{}, err
		}
	}
	prReq, err := optBool(m, "pr_gate_required", true, "pr")
	if err != nil {
		return ProjectConfig{}, err
	}
	rst := map[string]roleState{}
	if rawRoles, ok := m["roles"]; ok {
		if rst, err = parseRoles(rawRoles); err != nil {
			return ProjectConfig{}, err
		}
	}
	var recs []*bindingRec
	if rawApps, ok := m["apps"]; ok {
		if recs, err = parseApps(rawApps, opts, rst); err != nil {
			return ProjectConfig{}, err
		}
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
		ordered = append(ordered, AppBinding{
			ID: r.id, App: r.app, Enabled: r.enabled, Options: copyMap(r.options),
			Provides: append([]string(nil), r.provides...), Priority: r.priority,
			RunLast: r.runLast, EvaluatesOnFindings: r.evalOnFindings, Singleton: r.singleton,
			OptionWeakening: copyMap(r.optionWeakening),
		})
	}
	if err := checkRepoCardinality(ordered); err != nil {
		return ProjectConfig{}, err
	}
	rmap := make(map[string]RoleOverride, len(rst))
	for rk, st := range rst {
		rmap[rk] = RoleOverride{Role: rk, Enabled: st.enabled, Options: copyMap(st.options)}
	}
	return ProjectConfig{
		Version: ConfigVersion, Kind: ProjectKindRepo, ProjectRoot: projectRoot,
		Repo: repo, DefaultBranch: dbr, Gates: GatePolicy{PRGateRequired: prReq},
		Apps: ordered, Roles: rmap,
	}, nil
}

// LoadConfig validates symlinks, reads .delivery-gate/config.json, and parses it with ParseConfig.
func LoadConfig(projectRoot string, opts ParseOptions) (ProjectConfig, error) {
	cfgPath, err := checkConfigSymlinks(projectRoot, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	raw, err := ReadConfigJSON(cfgPath, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	return ParseConfig(raw, projectRoot, opts)
}
