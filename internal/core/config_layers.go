package core

import (
	"fmt"
	"slices"
	"sort"
)

// PresetLoader loads a raw preset document by app identifier and preset name.
type PresetLoader func(app, name string) (map[string]any, error)

type configLayer struct {
	data     map[string]any
	inPreset bool
}

func excludeKeys(m map[string]any, skip ...string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if !slices.Contains(skip, k) {
			out[k] = v
		}
	}
	return out
}

func normalizeDeltaMap(raw any, res map[string]bool, isApp bool, path string) (map[string]any, error) {
	out := map[string]any{}
	if err := eachIdentObject(raw, path, "", func(k string, obj map[string]any) error {
		nd, err := normalizeDelta(obj, res, isApp)
		if err != nil {
			return err
		}
		out[k] = nd
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func normalizeRuleDeltas(rm map[string]any) (map[string]any, error) {
	cp := copyMap(rm)
	if v, ok := cp["apps"]; ok {
		nm, err := normalizeDeltaMap(v, AppReservedKeys, true, "a")
		if err != nil {
			return nil, err
		}
		cp["apps"] = nm
	}
	if v, ok := cp["roles"]; ok {
		nm, err := normalizeDeltaMap(v, RoleKeys, false, "r")
		if err != nil {
			return nil, err
		}
		cp["roles"] = nm
	}
	return cp, nil
}

func mergePathRules(base, over []any) ([]any, error) {
	out := make([]map[string]any, 0, len(base))
	for _, r := range base {
		rm, err := requireMap(r, "r", "")
		if err != nil {
			return nil, err
		}
		norm, err := normalizeRuleDeltas(rm)
		if err != nil {
			return nil, err
		}
		out = append(out, norm)
	}
	for _, rr := range over {
		rmRaw, err := requireMap(rr, "r", "")
		if err != nil {
			return nil, err
		}
		rm, err := normalizeRuleDeltas(rmRaw)
		if err != nil {
			return nil, err
		}
		nm, e1 := requireString(rm["name"], "nm", "")
		en, e2 := optBool(rm, "enabled", true, "en")
		if err := firstErr(e1, e2); err != nil {
			return nil, err
		}
		delete(rm, "enabled")
		if !en {
			out = slices.DeleteFunc(out, func(x map[string]any) bool { return x["name"] == nm })
			continue
		}
		idx := slices.IndexFunc(out, func(x map[string]any) bool { return x["name"] == nm })
		if idx < 0 {
			out = append(out, rm)
			continue
		}
		merged := copyMap(out[idx])
		for k, v := range rm {
			merged[k] = v
		}
		for _, sk := range []string{"apps", "roles"} {
			if bm, ok1 := out[idx][sk].(map[string]any); ok1 {
				if om, ok2 := rm[sk].(map[string]any); ok2 {
					merged[sk] = DeepMerge(bm, om)
				}
			}
		}
		out[idx] = merged
	}
	return toAnySlice(out), nil
}

func buildPathRules(rr []any) ([]PathRule, error) {
	rules := make([]PathRule, 0, len(rr))
	for _, rawR := range rr {
		rm, err := requireMap(rawR, "pr", "")
		if err != nil {
			return nil, err
		}
		rn, err := requireString(rm["name"], "nm", "")
		if err != nil {
			return nil, err
		}
		glRaw, ok := asAnySlice(rm["when_all_files_match"])
		if !ok || len(glRaw) == 0 {
			return nil, NewConfigError("", rn)
		}
		globs := make([]string, 0, len(glRaw))
		for _, g := range glRaw {
			gs, ok := g.(string)
			if !ok || gs == "" {
				return nil, NewConfigError("", rn)
			}
			globs = append(globs, gs)
		}
		ra, rro := map[string]map[string]any{}, map[string]map[string]any{}
		if v, exists := rm["apps"]; exists {
			if err := eachIdentObject(v, "a", "", func(k string, obj map[string]any) error {
				nd, e := normalizeDelta(obj, AppReservedKeys, true)
				ra[k] = nd
				return e
			}); err != nil {
				return nil, err
			}
		}
		if v, exists := rm["roles"]; exists {
			if err := eachIdentObject(v, "r", "", func(k string, obj map[string]any) error {
				nd, e := normalizeDelta(obj, RoleKeys, false)
				rro[k] = nd
				return e
			}); err != nil {
				return nil, err
			}
		}
		if len(ra) == 0 && len(rro) == 0 {
			return nil, NewConfigError("", rn)
		}
		rules = append(rules, PathRule{Name: rn, WhenAllFilesMatch: globs, Apps: ra, Roles: rro})
	}
	return rules, nil
}

func mergeHooks(base, over []any, inPreset bool) ([]any, error) {
	out, byID, seen := make([]map[string]any, 0, len(base)), map[string]int{}, map[string]bool{}
	for _, bh := range base {
		hm, err := requireMap(bh, "bad hook", "")
		if err != nil {
			return nil, err
		}
		cp := copyMap(hm)
		if id, ok := cp["id"].(string); ok && id != "" {
			byID[id] = len(out)
		}
		out = append(out, cp)
	}
	for _, rh := range over {
		hmRaw, err := requireMap(rh, "bad hook", "")
		if err != nil || hasUnknownKeys(hmRaw, HookKeys) {
			return nil, NewConfigError("", "bad hook")
		}
		hm := copyMap(hmRaw)
		var hid string
		if inPreset || hm["id"] != nil {
			if hid, err = requireString(hm["id"], "id", ""); err != nil {
				return nil, err
			}
		}
		if hid != "" {
			if seen[hid] {
				return nil, NewConfigError("", "dup hook: "+hid)
			}
			seen[hid] = true
		}
		if idx, exists := byID[hid]; hid != "" && exists {
			merged := copyMap(out[idx])
			for k, v := range hm {
				merged[k] = v
			}
			if po, ok1 := out[idx]["options"].(map[string]any); ok1 {
				if ho, ok2 := hm["options"].(map[string]any); ok2 {
					merged["options"] = DeepMerge(po, ho)
				}
			}
			out[idx] = merged
			continue
		}
		for reqKey := range HookRequiredKeys {
			if _, ok := hm[reqKey]; !ok {
				return nil, NewConfigError("", "unknown hook "+hid)
			}
		}
		if hid != "" {
			byID[hid] = len(out)
		}
		hm["id"] = hid
		out = append(out, hm)
	}
	return toAnySlice(out), nil
}

func parseHooks(raw any, defaultApp string) ([]HookSpec, error) {
	items, ok := asAnySlice(raw)
	if !ok {
		return nil, NewConfigError("", "hk")
	}
	out := make([]HookSpec, 0, len(items))
	for _, it := range items {
		hm, err := requireMap(it, "hk", "")
		if err != nil || hasUnknownKeys(hm, HookKeys) {
			return nil, NewConfigError("", "hk")
		}
		var hid string
		if v, exists := hm["id"]; exists && v != nil && v != "" {
			if hid, err = requireString(v, "id", ""); err != nil {
				return nil, err
			}
		}
		st, e1 := requireString(hm["stage"], "st", "")
		wh, e2 := requireString(hm["when"], "wh", "")
		md, e3 := requireString(hm["mode"], "md", "")
		if firstErr(e1, e2, e3) != nil || !slices.Contains(HookStages[:], st) || (wh != "before" && wh != "after") || (md != "sync" && md != "async") {
			return nil, NewConfigError("", "hk")
		}
		appVal, hasApp := hm["app"]
		if !hasApp && defaultApp != "" {
			appVal = defaultApp
		}
		ap, eA := ValidateIdent(appVal, "app", "")
		ac, eB := ValidateIdent(hm["action"], "act", "")
		ts, eC := optInt(hm, "timeout_sec", 30, "hk")
		en, eD := optBool(hm, "enabled", true, "hk")
		if err := firstErr(eA, eB, eC, eD); err != nil || ts <= 0 {
			return nil, NewConfigError("", "hk")
		}
		opts := map[string]any{}
		if v, exists := hm["options"]; exists {
			om, err := requireMap(v, "o", "")
			if err != nil {
				return nil, err
			}
			opts = copyMap(om)
		}
		out = append(out, HookSpec{ID: hid, Stage: st, When: wh, Mode: md, App: ap, Action: ac, TimeoutSec: ts, Enabled: en, Options: opts})
	}
	return out, nil
}

func appendPresetRefDedup(dst []PresetRef, items ...PresetRef) []PresetRef {
	for _, item := range items {
		dst = slices.DeleteFunc(dst, func(existing PresetRef) bool { return existing.Key() == item.Key() })
		dst = append(dst, item)
	}
	return dst
}

func addDependent(dependents map[string][]string, depKey, dependentKey string) {
	if depKey == "" || dependentKey == "" || depKey == dependentKey {
		return
	}
	if !slices.Contains(dependents[depKey], dependentKey) {
		dependents[depKey] = append(dependents[depKey], dependentKey)
		sort.Strings(dependents[depKey])
	}
}

func mergeDependents(dst, src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string][]string, len(src))
	}
	for depKey, items := range src {
		for _, dependentKey := range items {
			addDependent(dst, depKey, dependentKey)
		}
	}
	return dst
}

func stackContainsPreset(stack []PresetRef, key string) bool {
	return slices.ContainsFunc(stack, func(s PresetRef) bool { return s.Key() == key })
}

func parsePresetRefItem(it any, presetRefKeys map[string]bool) (PresetRef, error) {
	pm, err := requireMap(it, "p", "")
	if err != nil || hasUnknownKeys(pm, presetRefKeys) {
		return PresetRef{}, NewConfigError("", "p")
	}
	nm, err := ValidateIdent(pm["name"], "p", "")
	if err != nil {
		return PresetRef{}, err
	}
	ap := "local"
	if pm["app"] != nil {
		if ap, err = ValidateIdent(pm["app"], "p", ""); err != nil {
			return PresetRef{}, err
		}
	}
	var enPtr *bool
	if rawEn, exists := pm["enabled"]; exists {
		b, ok := rawEn.(bool)
		if !ok {
			return PresetRef{}, NewConfigError("CONFIG_ERROR", fmt.Sprintf("preset %s/%s field 'enabled' must be a boolean", ap, nm))
		}
		enPtr = &b
	}
	return PresetRef{App: ap, Name: nm, Enabled: enPtr}, nil
}

func collectTransitivePresetDeps(pd map[string]any, ldr PresetLoader, depth int, stack []PresetRef, presetRefKeys map[string]bool) ([]string, error) {
	rawSub, exists := pd["presets"]
	if !exists {
		return nil, nil
	}
	items, ok := asAnySlice(rawSub)
	if !ok {
		return nil, NewConfigError("", "presets")
	}
	var deps []string
	seen := map[string]bool{}
	for _, it := range items {
		ref, err := parsePresetRefItem(it, presetRefKeys)
		if err != nil {
			return nil, err
		}
		key := ref.Key()
		if depth+1 > MaxPresetDepth || stackContainsPreset(stack, key) {
			return nil, NewConfigError("", fmt.Sprintf("p %s", key))
		}
		if !seen[key] {
			seen[key] = true
			deps = append(deps, key)
		}
		subPD, err := ldr(ref.App, ref.Name)
		if err != nil || subPD == nil {
			return nil, NewConfigError("", fmt.Sprintf("p %s", key))
		}
		nested, err := collectTransitivePresetDeps(subPD, ldr, depth+1, append(append([]PresetRef(nil), stack...), ref), presetRefKeys)
		if err != nil {
			return nil, err
		}
		for _, nk := range nested {
			if !seen[nk] {
				seen[nk] = true
				deps = append(deps, nk)
			}
		}
	}
	return deps, nil
}

func expandPresets(rawP any, ldr PresetLoader, depth int, stack []PresetRef) ([]configLayer, []PresetRef, []PresetRef, error) {
	layers, refs, guidance, _, _, err := expandPresetsResolved(rawP, ldr, depth, stack, nil)
	return layers, refs, guidance, err
}

func expandPresetsResolved(rawP any, ldr PresetLoader, depth int, stack []PresetRef, inheritedDisabled map[string]bool) ([]configLayer, []PresetRef, []PresetRef, map[string][]string, []string, error) {
	items, ok := asAnySlice(rawP)
	if !ok {
		return nil, nil, nil, nil, nil, NewConfigError("", "presets")
	}
	if len(items) > 0 && ldr == nil {
		return nil, nil, nil, nil, nil, NewConfigError("", "no preset_loader")
	}
	v3, presetRefKeys := ConfigVersion, keySet("app name enabled")
	parsed := make([]PresetRef, 0, len(items))
	disabledSet := make(map[string]bool, len(inheritedDisabled))
	for k, v := range inheritedDisabled {
		if v {
			disabledSet[k] = true
		}
	}
	for _, it := range items {
		ref, err := parsePresetRefItem(it, presetRefKeys)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		parsed = append(parsed, ref)
		if ref.Enabled != nil && !*ref.Enabled {
			disabledSet[ref.Key()] = true
		}
	}
	var layers []configLayer
	var refs []PresetRef
	var guidance []PresetRef
	var dependents map[string][]string
	var warnings []string
	for _, ref := range parsed {
		ap, nm, key := ref.App, ref.Name, ref.Key()
		if depth > MaxPresetDepth || stackContainsPreset(stack, key) {
			return nil, nil, nil, nil, nil, NewConfigError("", fmt.Sprintf("p %s", key))
		}
		pd, err := ldr(ap, nm)
		if err != nil || pd == nil {
			return nil, nil, nil, nil, nil, NewConfigError("", fmt.Sprintf("p %s", key))
		}
		if err := rejectRemovedV3GateKey(pd, "CONFIG_ERROR"); err != nil {
			return nil, nil, nil, nil, nil, err
		}
		if hasUnknownKeys(pd, PresetKeys) {
			return nil, nil, nil, nil, nil, NewConfigError("", fmt.Sprintf("p %s", key))
		}
		for fk := range PresetForbiddenKeys {
			if _, exists := pd[fk]; exists {
				return nil, nil, nil, nil, nil, NewConfigError("", fmt.Sprintf("p %s", key))
			}
		}
		if err := firstErr(WalkUntrusted(pd, "p", "CONFIG_ERROR", false), ValidatePresetUntrustedFields(pd, "CONFIG_ERROR", &v3)); err != nil {
			return nil, nil, nil, nil, nil, err
		}
		if ver, exists := pd["version"]; exists && !isSupportedVersion(ver) {
			return nil, nil, nil, nil, nil, NewConfigError("", "ver")
		}
		if ap == "official" {
			if pt, ok := pd["preset_type"].(string); ok && pt == "project" {
				return nil, nil, nil, nil, nil, NewConfigError("CONFIG_ERROR", fmt.Sprintf("official preset %s cannot have preset_type=project", key))
			}
		}
		nextStack := append(append([]PresetRef(nil), stack...), ref)
		deps, err := collectTransitivePresetDeps(pd, ldr, depth, nextStack, presetRefKeys)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		if len(deps) > 0 && dependents == nil {
			dependents = make(map[string][]string)
		}
		for _, depKey := range deps {
			addDependent(dependents, depKey, key)
		}
		if ref.Enabled != nil && !*ref.Enabled {
			falseVal := false
			refs = append(refs, PresetRef{App: ap, Name: nm, Enabled: &falseVal})
			continue
		}
		disabledDep := ""
		for _, depKey := range deps {
			if disabledSet[depKey] {
				disabledDep = depKey
				break
			}
		}
		if disabledDep != "" {
			falseVal := false
			disabledSet[key] = true
			refs = append(refs, PresetRef{App: ap, Name: nm, Enabled: &falseVal})
			warnings = append(warnings, fmt.Sprintf("preset %s disabled because dependency %s is disabled", key, disabledDep))
			continue
		}
		var branchGuidance []PresetRef
		if subP, exists := pd["presets"]; exists {
			sl, sr, sg, sd, sw, err := expandPresetsResolved(subP, ldr, depth+1, nextStack, disabledSet)
			if err != nil {
				return nil, nil, nil, nil, nil, err
			}
			layers, refs, branchGuidance = append(layers, sl...), append(refs, sr...), sg
			dependents = mergeDependents(dependents, sd)
			warnings = append(warnings, sw...)
		}
		replacesGuidance, _ := pd["replaces_guidance"].(bool)
		if !replacesGuidance {
			guidance = appendPresetRefDedup(guidance, branchGuidance...)
		}
		if rawSup, exists := pd["suppress_guidance"]; exists {
			if supItems, ok := asAnySlice(rawSup); ok && len(supItems) > 0 {
				supSet := make(map[string]bool, len(supItems))
				for _, s := range supItems {
					if refStr, err := ValidatePresetRefString(s, "suppress_guidance", "CONFIG_ERROR"); err == nil {
						supSet[refStr] = true
					}
				}
				guidance = slices.DeleteFunc(guidance, func(g PresetRef) bool {
					return supSet[g.Key()]
				})
			}
		}
		layers = append(layers, configLayer{data: excludeKeys(pd, "version", "presets", "tags", "replaces_guidance", "suppress_guidance", "preset_type", "folder"), inPreset: true})
		refs = append(refs, ref)
		guidance = appendPresetRefDedup(guidance, ref)
	}
	if inheritedDisabled != nil {
		for k, v := range disabledSet {
			if v {
				inheritedDisabled[k] = true
			}
		}
	}
	return layers, refs, guidance, dependents, warnings, nil
}
