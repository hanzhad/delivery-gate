package core

import (
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

var hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case float32:
		return float64(n), true
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	}
	return 0, false
}

func truthy(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case float64:
		return x != 0
	}
	if s, ok := asAnySlice(v); ok {
		return len(s) > 0
	}
	if m, ok := v.(map[string]any); ok {
		return len(m) > 0
	}
	return true
}

func sliceContainsAny(haystack []any, needle any) bool {
	return slices.ContainsFunc(haystack, func(x any) bool { return reflect.DeepEqual(x, needle) })
}

func isWeakeningOption(rule any, hasBase bool, bv, nv any) bool {
	if rs, ok := rule.(string); ok {
		switch rs {
		case "never":
			return false
		case "any_change":
			return !hasBase || !reflect.DeepEqual(nv, bv)
		case "true":
			return truthy(nv) && !(hasBase && truthy(bv))
		case "false":
			if !hasBase {
				return !truthy(nv)
			}
			return !truthy(nv) && truthy(bv)
		case "increase", "decrease":
			if !hasBase {
				return true
			}
			if _, isB := nv.(bool); isB {
				return true
			}
			if _, isB := bv.(bool); isB {
				return true
			}
			if nv == nil || bv == nil {
				return nv == nil && bv != nil
			}
			nf, ok1 := asFloat(nv)
			bf, ok2 := asFloat(bv)
			if !ok1 || !ok2 {
				return true
			}
			if rs == "increase" {
				return nf > bf
			}
			return nf < bf
		case "subset_of_base", "superset_of_base":
			bs := []any{}
			if hasBase {
				var ok bool
				if bs, ok = asAnySlice(bv); !ok {
					return true
				}
			}
			ns, ok := asAnySlice(nv)
			if !ok {
				return true
			}
			if rs == "subset_of_base" {
				return slices.ContainsFunc(ns, func(x any) bool { return !sliceContainsAny(bs, x) })
			}
			return slices.ContainsFunc(bs, func(x any) bool { return !sliceContainsAny(ns, x) })
		case "rule_map":
			nm, ok := nv.(map[string]any)
			if !ok || nm == nil {
				return true
			}
			var bm map[string]any
			if hasBase {
				var ok bool
				if bm, ok = bv.(map[string]any); !ok || bm == nil {
					return true
				}
			}
			for ruleID, rawNewRule := range nm {
				newRule, ok := rawNewRule.(map[string]any)
				if !ok || newRule == nil {
					return true
				}
				var baseRule map[string]any
				hasBaseRule := false
				if bm != nil {
					if rawBaseRule, exists := bm[ruleID]; exists {
						baseRule, ok = rawBaseRule.(map[string]any)
						if !ok || baseRule == nil {
							return true
						}
						hasBaseRule = true
					}
				}
				if rawEn, hasEn := newRule["enabled"]; hasEn {
					en, ok := rawEn.(bool)
					if !ok {
						return true
					}
					if hasBaseRule {
						baseEn, hasBaseEn := baseRule["enabled"]
						if isWeakeningOption("false", hasBaseEn, baseEn, en) {
							return true
						}
					} else if !en {
						return true
					}
				}
				if rawGlobs, hasGlobs := newRule["globs"]; hasGlobs {
					if hasBaseRule {
						baseGlobs, hasBaseGlobs := baseRule["globs"]
						if isWeakeningOption("superset_of_base", hasBaseGlobs, baseGlobs, rawGlobs) {
							return true
						}
					} else if _, ok := asAnySlice(rawGlobs); !ok {
						return true
					}
				}
			}
			return false
		}
	}
	if rm, ok := rule.(map[string]any); ok {
		switch rm["mode"] {
		case "rank":
			ord, ok := asAnySlice(rm["order"])
			if !hasBase || !ok {
				return true
			}
			bi := slices.IndexFunc(ord, func(item any) bool { return reflect.DeepEqual(item, bv) })
			ni := slices.IndexFunc(ord, func(item any) bool { return reflect.DeepEqual(item, nv) })
			return bi < 0 || ni < 0 || ni > bi
		case "object":
			fields, ok := rm["fields"].(map[string]any)
			if !ok || len(fields) == 0 {
				return true
			}
			nm, ok := nv.(map[string]any)
			if !ok || nm == nil {
				return true
			}
			var bm map[string]any
			if hasBase {
				var ok bool
				if bm, ok = bv.(map[string]any); !ok || bm == nil {
					return true
				}
			}
			for fk, fnv := range nm {
				fieldRule, declared := fields[fk]
				if !declared {
					return true
				}
				var fbv any
				hasFieldBase := false
				if bm != nil {
					fbv, hasFieldBase = bm[fk]
				}
				if isWeakeningOption(fieldRule, hasFieldBase, fbv, fnv) {
					return true
				}
			}
			return false
		}
	}
	return true
}

// IsWeakeningOverride reports whether ovr weakens any active policy or option in cfg.
func IsWeakeningOverride(ovr GateOverride, cfg ProjectConfig) bool {
	active, byID := map[string]AppBinding{}, map[string]AppBinding{}
	for _, b := range cfg.Apps {
		byID[b.ID] = b
		if b.Enabled {
			active[b.ID] = b
		}
	}
	chkOpts := func(b AppBinding, opts map[string]any) bool {
		for okKey, nv := range opts {
			rl, declared := b.OptionWeakening[okKey]
			if !declared {
				return true
			}
			bv, hasBase := b.Options[okKey]
			if isWeakeningOption(rl, hasBase, bv, nv) {
				return true
			}
		}
		return false
	}
	for rn, rawRD := range ovr.Roles {
		rd, err := normalizeDelta(rawRD, RoleKeys, false)
		if err != nil {
			return true
		}
		var prov []AppBinding
		for _, b := range cfg.Apps {
			if b.Enabled && slices.Contains(b.Provides, rn) {
				prov = append(prov, b)
			}
		}
		if en, ok := rd["enabled"].(bool); ok && !en && len(prov) > 0 {
			return true
		}
		if ro, ok := rd["options"].(map[string]any); ok {
			if slices.ContainsFunc(prov, func(b AppBinding) bool { return chkOpts(b, ro) }) {
				return true
			}
		}
	}
	for aid, rawAD := range ovr.Apps {
		ad, err := normalizeDelta(rawAD, AppReservedKeys, true)
		if err != nil {
			return true
		}
		bb, known := byID[aid]
		en, hasEn := ad["enabled"].(bool)
		if !known {
			if hasEn && !en {
				continue
			}
			return true
		}
		_, isAct := active[aid]
		if (hasEn && !en && isAct) || (ad["hooks"] != nil && isAct) {
			return true
		}
		if ao, ok := ad["options"].(map[string]any); ok && (isAct || (hasEn && en)) && chkOpts(bb, ao) {
			return true
		}
	}
	return false
}

// OverrideToDict converts a GateOverride into its canonical JSON map representation.
func OverrideToDict(o GateOverride) map[string]any {
	sc := excludeKeys(o.Scope, "session")
	if o.SessionSHA256 != nil && *o.SessionSHA256 != "" {
		sc["session_sha256"] = *o.SessionSHA256
	}
	out := map[string]any{"id": o.ID, "scope": sc, "reason": o.Reason}
	if len(o.Apps) > 0 {
		cp := make(map[string]any, len(o.Apps))
		for k, v := range o.Apps {
			cp[k] = copyMap(v)
		}
		out["apps"] = cp
	}
	if len(o.Roles) > 0 {
		cp := make(map[string]any, len(o.Roles))
		for k, v := range o.Roles {
			cp[k] = copyMap(v)
		}
		out["roles"] = cp
	}
	if o.ExpiresAt != nil {
		out["expires_at"] = *o.ExpiresAt
	}
	if o.SessionSHA256 != nil && *o.SessionSHA256 != "" {
		out["session_sha256"] = *o.SessionSHA256
	}
	return out
}

func validateOverride(raw any, baseCfg ProjectConfig, now time.Time, requireUnexpired bool) (GateOverride, map[string]any, error) {
	m, err := requireMap(raw, "ov", "")
	if err != nil {
		return GateOverride{}, nil, err
	}
	oid, e1 := requireString(m["id"], "id", "")
	rsn, e2 := requireString(m["reason"], "rsn", "")
	sc, e3 := requireMap(m["scope"], "sc", "")
	if err := firstErr(e1, e2, e3); err != nil {
		return GateOverride{}, nil, err
	}
	if _, hasGates := m["gates"]; hasGates {
		return GateOverride{}, nil, NewConfigError("", "gates")
	}
	if err := rejectRemovedV3GateKey(m, ""); err != nil {
		return GateOverride{}, nil, err
	}
	if len(sc) == 0 {
		return GateOverride{}, nil, NewConfigError("", fmt.Sprintf("override %q scope must not be empty", oid))
	}
	if unk := unknownKeys(sc, ScopeKeys); len(unk) > 0 {
		return GateOverride{}, nil, NewConfigError("", fmt.Sprintf("override %q scope contains unknown key(s): %s", oid, strings.Join(unk, ", ")))
	}
	ar, rr := map[string]any{}, map[string]any{}
	if v, ok := m["apps"]; ok {
		if ar, err = requireMap(v, "apps", ""); err != nil {
			return GateOverride{}, nil, err
		}
	}
	if v, ok := m["roles"]; ok {
		if rr, err = requireMap(v, "roles", ""); err != nil {
			return GateOverride{}, nil, err
		}
	}
	if len(ar) == 0 && len(rr) == 0 {
		return GateOverride{}, nil, NewConfigError("", fmt.Sprintf("override %q must specify at least one of apps or roles", oid))
	}
	an, rn := map[string]map[string]any{}, map[string]map[string]any{}
	if err := eachIdentObject(ar, "a", "", func(aid string, obj map[string]any) error {
		nd, err := normalizeDelta(obj, AppReservedKeys, true)
		if err != nil {
			return err
		}
		if hk, hasHooks := nd["hooks"]; hasHooks {
			da, _ := nd["app"].(string)
			if da == "" {
				da = aid
				for _, b := range baseCfg.Apps {
					if b.ID == aid {
						da = b.App
						break
					}
				}
			}
			if _, err := parseHooks(hk, da); err != nil {
				return err
			}
		}
		an[aid] = nd
		return nil
	}); err != nil {
		return GateOverride{}, nil, err
	}
	if err := eachIdentObject(rr, "r", "", func(rk string, obj map[string]any) error {
		nd, err := normalizeDelta(obj, RoleKeys, false)
		rn[rk] = nd
		return err
	}); err != nil {
		return GateOverride{}, nil, err
	}
	ns := map[string]any{}
	for _, sk := range []string{"repo", "task"} {
		if v, ok := sc[sk]; ok {
			s, err := requireString(v, sk, "")
			if err != nil {
				return GateOverride{}, nil, err
			}
			ns[sk] = s
		}
	}
	if v, ok := sc["pr"]; ok {
		n, ok := asInt(v)
		if !ok || n <= 0 {
			return GateOverride{}, nil, NewConfigError("", "pr")
		}
		ns["pr"] = n
	}
	var sSHA *string
	if v, ok := sc["session"]; ok {
		s, err := requireString(v, "session", "")
		if err != nil {
			return GateOverride{}, nil, err
		}
		h := HashSessionID(s)
		sSHA = &h
	}
	if v, ok := sc["session_sha256"]; ok {
		s, ok := v.(string)
		if !ok || !hex64Re.MatchString(s) || (sSHA != nil && *sSHA != s) {
			return GateOverride{}, nil, NewConfigError("", "sha")
		}
		sSHA = &s
	}
	if sSHA != nil {
		ns["session_sha256"] = *sSHA
	}
	ovr := GateOverride{ID: oid, Scope: ns, Apps: an, Roles: rn, Reason: rsn, SessionSHA256: sSHA}
	wk, wd := IsWeakeningOverride(ovr, baseCfg), ns["repo"] == "*"
	hasNarrow := ns["pr"] != nil || ns["task"] != nil || ns["session_sha256"] != nil
	if (wk && wd) || (wk && !hasNarrow) {
		return GateOverride{}, nil, NewConfigError("", fmt.Sprintf("override %q weakens policy and requires a narrow non-wildcard scope (pr, task, or session)", oid))
	}
	er := m["expires_at"]
	if er == nil && (wk || wd) {
		return GateOverride{}, nil, NewConfigError("", fmt.Sprintf("override %q requires expires_at for weakening or wildcard scope", oid))
	}
	if er != nil {
		dt, err := ParseUTCTimestamp(er)
		if err != nil {
			return GateOverride{}, nil, err
		}
		if dt.After(now.Add(MaxOverrideTTL)) {
			return GateOverride{}, nil, NewConfigError("", fmt.Sprintf("override %q expires_at exceeds maximum TTL (%s)", oid, MaxOverrideTTL))
		}
		if requireUnexpired && !dt.After(now) {
			return GateOverride{}, nil, NewConfigError("", fmt.Sprintf("override %q expires_at is already expired", oid))
		}
		es := dt.UTC().Format(time.RFC3339)
		ovr.ExpiresAt = &es
	}
	return ovr, OverrideToDict(ovr), nil
}

func parseInheritDepth(raw any) (int, error) {
	if b, ok := raw.(bool); ok {
		if b {
			return 1, nil
		}
		return 0, nil
	}
	if s, ok := raw.(string); ok {
		if parts := strings.Split(s, "/"); len(parts) >= 1 && len(parts) <= MaxInheritDepth && !slices.ContainsFunc(parts, func(p string) bool { return p != ".." }) {
			return len(parts), nil
		}
	}
	return 0, NewConfigError("", "bad inherit")
}

func resolveParentRoot(root string, depth int) (string, error) {
	if _, err := checkConfigSymlinks(root, "CONFIG_ERROR"); err != nil {
		return "", err
	}
	cur := filepath.Clean(root)
	for range depth {
		nxt := filepath.Dir(cur)
		if nxt == cur || isPathLink(nxt) {
			return "", NewConfigError("", "bad inherit parent: "+nxt)
		}
		cur = nxt
	}
	return cur, nil
}

func validateWorkspaceChildren(root string, pRaw map[string]any, presetLayers []configLayer, refs []PresetRef, opts ParseOptions) error {
	wsOwn := excludeKeys(pRaw, "kind", "repos", "inherit", "presets")
	reposMap, err := requireMap(pRaw["repos"], "repos", "")
	if err != nil {
		return err
	}
	for _, rk := range sortedMapKeys(reposMap) {
		if _, err := ValidateRepoKey(rk, "rk", ""); err != nil {
			return err
		}
		ent, err := requireMap(reposMap[rk], "repo", "")
		if err != nil {
			return err
		}
		for _, bad := range []string{"repos", "inherit", "kind"} {
			if _, exists := ent[bad]; exists {
				return NewConfigError("", rk)
			}
		}
		var ep []configLayer
		var er []PresetRef
		var eg []PresetRef
		if rawEP, exists := ent["presets"]; exists {
			if ep, er, eg, err = expandPresets(rawEP, opts.PresetLoader, 1, nil); err != nil {
				return err
			}
		}
		cl := append(append(append([]configLayer(nil), presetLayers...), ep...), configLayer{data: wsOwn}, configLayer{data: excludeKeys(ent, "presets")})
		if _, err := parseV3Layers(cl, filepath.Join(root, filepath.FromSlash(rk)), ProjectKindRepo, append(append([]PresetRef(nil), refs...), er...), appendPresetRefDedup(append([]PresetRef(nil), refs...), eg...), opts, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

func resolveRawConfig(projectRoot string, raw map[string]any, opts ParseOptions) (ProjectConfig, error) {
	return resolveRawConfigWithLocal(projectRoot, raw, nil, false, opts)
}

func resolveRawConfigWithLocal(projectRoot string, raw, localRaw map[string]any, hasLocal bool, opts ParseOptions) (ProjectConfig, error) {
	if inh, hasInh := raw["inherit"]; !hasInh || inh == false {
		return parseConfigWithLocal(raw, localRaw, hasLocal, projectRoot, opts)
	}
	m, err := ValidateUntrustedRaw(raw, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	depth, err := parseInheritDepth(raw["inherit"])
	if err != nil || m["kind"] == "workspace" {
		return ProjectConfig{}, NewConfigError("", "inherit")
	}
	parentRoot, err := resolveParentRoot(projectRoot, depth)
	if err != nil {
		return ProjectConfig{}, err
	}
	parentCfgPath, err := checkConfigSymlinks(parentRoot, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	parentJSON, err := ReadConfigJSON(parentCfgPath, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	parent, err := ValidateUntrustedRaw(parentJSON, "CONFIG_ERROR")
	if err != nil {
		return ProjectConfig{}, err
	}
	if pInh, exists := parent["inherit"]; (exists && pInh != false) || parent["kind"] != "workspace" || !isSupportedVersion(parent["version"]) {
		return ProjectConfig{}, NewConfigError("", "inherit")
	}
	parentRepos, err := requireMap(parent["repos"], "repos", "")
	if err != nil {
		return ProjectConfig{}, err
	}
	rel, relErr := filepath.Rel(parentRoot, projectRoot)
	relSlash := filepath.ToSlash(rel)
	rawEnt := parentRepos[relSlash]
	if relErr != nil || rawEnt == nil {
		rawEnt = parentRepos[filepath.Base(projectRoot)]
	}
	ent, err := requireMap(rawEnt, fmt.Sprintf("repo '%s'", relSlash), "")
	if err != nil {
		return ProjectConfig{}, err
	}
	pv := ConfigVersion
	if err := ValidateUntrustedFields(ent, "CONFIG_ERROR", &pv); err != nil {
		return ProjectConfig{}, err
	}
	cv := m["version"]
	if cv == nil {
		cv = parent["version"]
	}
	if !isSupportedVersion(cv) {
		return ProjectConfig{}, NewConfigError("", fmt.Sprintf("unsupported config version %v (supported: %v)", cv, SupportedVersions))
	}
	for _, pair := range []struct {
		label string
		data  map[string]any
	}{{
		"parent config", parent,
	}, {
		"workspace repo entry", ent,
	}, {
		"config", m,
	}} {
		if unk := unknownKeys(pair.data, TopKeysV4); len(unk) > 0 {
			return ProjectConfig{}, NewConfigError("", fmt.Sprintf("%s contains unknown key(s): %s", pair.label, strings.Join(unk, ", ")))
		}
	}
	var layers []configLayer
	var refs []PresetRef
	var guidance []PresetRef
	var dependents map[string][]string
	var warnings []string
	disabled := map[string]bool{}
	for _, src := range []map[string]any{parent, ent, m} {
		if rawP, exists := src["presets"]; exists {
			sl, sr, sg, sd, sw, err := expandPresetsResolved(rawP, opts.PresetLoader, 1, nil, disabled)
			if err != nil {
				return ProjectConfig{}, err
			}
			layers, refs = append(layers, sl...), append(refs, sr...)
			guidance = appendPresetRefDedup(guidance, sg...)
			dependents = mergeDependents(dependents, sd)
			warnings = append(warnings, sw...)
		}
	}
	layers = append(layers,
		configLayer{data: excludeKeys(parent, "kind", "repos", "inherit", "presets")},
		configLayer{data: excludeKeys(ent, "presets")},
		configLayer{data: excludeKeys(m, "inherit", "presets")},
	)
	var localDeps map[string][]string
	var localWarns []string
	layers, refs, guidance, localDeps, localWarns, err = appendLocalOverlayLayers(layers, refs, guidance, localRaw, hasLocal, opts, disabled)
	if err != nil {
		return ProjectConfig{}, err
	}
	dependents = mergeDependents(dependents, localDeps)
	warnings = append(warnings, localWarns...)
	cfg, err := parseV3Layers(layers, projectRoot, ProjectKindRepo, refs, guidance, opts, nil, nil)
	if err != nil {
		return ProjectConfig{}, err
	}
	cfg.LocalOverlayActive = hasLocal
	cfg.PresetDependents = dependents
	cfg.PresetWarnings = warnings
	return cfg, nil
}
