package core

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"time"
)

// PresetLoader loads a raw preset document by app identifier and preset name.
type PresetLoader func(app, name string) (map[string]any, error)

// AppManifestLoader loads a raw app manifest document by app name.
type AppManifestLoader func(app string) (map[string]any, error)

// ParseOptions configures v3 config parsing, preset loading, and expiry checks.
type ParseOptions struct {
	Now               *time.Time
	RequireUnexpired  bool
	PresetLoader      PresetLoader
	AppManifestLoader AppManifestLoader
}

type configLayer struct {
	data     map[string]any
	inPreset bool
}

type validatedManifest struct {
	provides        []string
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
	id      string
	app     string
	baseEn  bool
	enabled bool
	options map[string]any
	hooks   []any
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
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}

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
	default:
		return 0, false
	}
}

func isSupportedVersion(v any) bool {
	n, ok := asInt(v)
	return ok && slices.Contains(SupportedVersions[:], n)
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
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
	o := map[string]any{}
	if isApp {
		if v, ok := raw["app"]; ok {
			id, err := ValidateIdent(v, "app", "")
			if err != nil {
				return nil, err
			}
			o["app"] = id
		}
	}
	if v, ok := raw["enabled"]; ok {
		b, ok := v.(bool)
		if !ok {
			return nil, NewConfigError("", "en")
		}
		o["enabled"] = b
	}
	if isApp {
		if v, ok := raw["hooks"]; ok {
			items, ok := asAnySlice(v)
			if !ok {
				return nil, NewConfigError("", "hk")
			}
			o["hooks"] = append([]any(nil), items...)
		}
	}
	op := map[string]any{}
	for k, v := range raw {
		if !res[k] {
			op[k] = v
		}
	}
	rawOpts, hasExplicitOpts := raw["options"]
	if hasExplicitOpts {
		om, err := requireMap(rawOpts, "o", "")
		if err != nil {
			return nil, err
		}
		for k, v := range om {
			op[k] = v
		}
	}
	if len(op) > 0 || (isApp && hasExplicitOpts) {
		o["options"] = op
	}
	return o, nil
}

func mergePathRules(base, over []any) ([]any, error) {
	out := make([]map[string]any, 0, len(base))
	for _, r := range base {
		rm, err := requireMap(r, "r", "")
		if err != nil {
			return nil, err
		}
		out = append(out, cloneMap(rm))
	}
	for _, rr := range over {
		rmRaw, err := requireMap(rr, "r", "")
		if err != nil {
			return nil, err
		}
		rm := cloneMap(rmRaw)
		nm, err := requireString(rm["name"], "nm", "")
		if err != nil {
			return nil, err
		}
		en := true
		if v, ok := rm["enabled"]; ok {
			b, ok := v.(bool)
			if !ok {
				return nil, NewConfigError("", "en")
			}
			en = b
			delete(rm, "enabled")
		}
		if !en {
			filtered := out[:0]
			for _, x := range out {
				if x["name"] != nm {
					filtered = append(filtered, x)
				}
			}
			out = filtered
			continue
		}
		idx := -1
		for i, x := range out {
			if x["name"] == nm {
				idx = i
				break
			}
		}
		if idx >= 0 {
			merged := cloneMap(out[idx])
			for k, v := range rm {
				merged[k] = v
			}
			for _, sk := range []string{"apps", "roles"} {
				bm, ok1 := out[idx][sk].(map[string]any)
				om, ok2 := rm[sk].(map[string]any)
				if ok1 && ok2 {
					merged[sk] = DeepMerge(bm, om)
				}
			}
			out[idx] = merged
		} else {
			out = append(out, rm)
		}
	}
	return toAnySlice(out), nil
}

func mergeHooks(base, over []any, inPreset bool) ([]any, error) {
	out := make([]map[string]any, 0, len(base))
	byID := map[string]int{}
	for _, bh := range base {
		hm, err := requireMap(bh, "bad hook", "")
		if err != nil {
			return nil, err
		}
		cp := cloneMap(hm)
		if id, ok := cp["id"].(string); ok && id != "" {
			byID[id] = len(out)
		}
		out = append(out, cp)
	}
	seen := map[string]bool{}
	for _, rh := range over {
		hmRaw, err := requireMap(rh, "bad hook", "")
		if err != nil {
			return nil, err
		}
		hm := cloneMap(hmRaw)
		if hasUnknownKeys(hm, HookKeys) {
			return nil, NewConfigError("", "bad hook")
		}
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
			pv := out[idx]
			merged := cloneMap(pv)
			for k, v := range hm {
				merged[k] = v
			}
			if po, ok1 := pv["options"].(map[string]any); ok1 {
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
		st, err := requireString(hm["stage"], "st", "")
		if err != nil || !slices.Contains(HookStages[:], st) {
			return nil, NewConfigError("", "hk")
		}
		wh, err := requireString(hm["when"], "wh", "")
		if err != nil || (wh != "before" && wh != "after") {
			return nil, NewConfigError("", "hk")
		}
		md, err := requireString(hm["mode"], "md", "")
		if err != nil || (md != "sync" && md != "async") {
			return nil, NewConfigError("", "hk")
		}
		appVal, hasApp := hm["app"]
		if !hasApp && defaultApp != "" {
			appVal = defaultApp
		}
		ap, err := ValidateIdent(appVal, "app", "")
		if err != nil {
			return nil, err
		}
		ac, err := ValidateIdent(hm["action"], "act", "")
		if err != nil {
			return nil, err
		}
		ts := 30
		if v, exists := hm["timeout_sec"]; exists {
			n, ok := asInt(v)
			if !ok || n <= 0 {
				return nil, NewConfigError("", "hk")
			}
			ts = n
		}
		en := true
		if v, exists := hm["enabled"]; exists {
			b, ok := v.(bool)
			if !ok {
				return nil, NewConfigError("", "hk")
			}
			en = b
		}
		opts := map[string]any{}
		if v, exists := hm["options"]; exists {
			om, err := requireMap(v, "o", "")
			if err != nil {
				return nil, err
			}
			opts = cloneMap(om)
		}
		out = append(out, HookSpec{
			ID: hid, Stage: st, When: wh, Mode: md,
			App: ap, Action: ac, TimeoutSec: ts, Enabled: en, Options: opts,
		})
	}
	return out, nil
}

func validateManifest(appName string, raw map[string]any) (validatedManifest, error) {
	if raw == nil {
		return validatedManifest{}, NewConfigError("", "missing:"+appName)
	}
	mf := validatedManifest{priority: 100, optionWeakening: map[string]any{}}
	if prRaw, exists := raw["provides"]; exists {
		items, ok := asAnySlice(prRaw)
		if !ok {
			return mf, NewConfigError("", "prov")
		}
		for _, r := range items {
			rn, err := ValidateIdent(r, "p", "")
			if err != nil || !ValidRoles[rn] || rn == "harness" {
				return mf, NewConfigError("", "prov")
			}
			mf.provides = append(mf.provides, rn)
		}
	}
	for _, bf := range []struct {
		key string
		dst *bool
	}{{"singleton", &mf.singleton}, {"run_last", &mf.runLast}, {"evaluates_on_findings", &mf.evalOnFindings}} {
		if v, exists := raw[bf.key]; exists {
			b, ok := v.(bool)
			if !ok {
				return mf, NewConfigError("", bf.key)
			}
			*bf.dst = b
		}
	}
	if v, exists := raw["priority"]; exists {
		n, ok := asInt(v)
		if !ok {
			return mf, NewConfigError("", "pri")
		}
		mf.priority = n
	}
	if dhRaw, exists := raw["default_hooks"]; exists {
		items, ok := asAnySlice(dhRaw)
		if !ok {
			return mf, NewConfigError("", "dh")
		}
		dh := make([]any, 0, len(items))
		for _, it := range items {
			hm, err := requireMap(it, "dh", "")
			if err != nil {
				return mf, err
			}
			cp := cloneMap(hm)
			if _, hasApp := cp["app"]; !hasApp {
				cp["app"] = appName
			}
			dh = append(dh, cp)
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

func expandPresets(rawP any, ldr PresetLoader, depth int, stack []PresetRef) ([]configLayer, []PresetRef, error) {
	items, ok := asAnySlice(rawP)
	if !ok {
		return nil, nil, NewConfigError("", "presets")
	}
	if len(items) > 0 && ldr == nil {
		return nil, nil, NewConfigError("", "no preset_loader")
	}
	var layers []configLayer
	var refs []PresetRef
	v3 := ConfigVersion
	presetRefKeys := keySet("app name")
	for _, it := range items {
		pm, err := requireMap(it, "p", "")
		if err != nil || hasUnknownKeys(pm, presetRefKeys) {
			return nil, nil, NewConfigError("", "p")
		}
		nm, err := ValidateIdent(pm["name"], "p", "")
		if err != nil {
			return nil, nil, err
		}
		ap := "local"
		if pm["app"] != nil {
			if ap, err = ValidateIdent(pm["app"], "p", ""); err != nil {
				return nil, nil, err
			}
		}
		ref := PresetRef{App: ap, Name: nm}
		if depth > MaxPresetDepth || slices.Contains(stack, ref) {
			return nil, nil, NewConfigError("", fmt.Sprintf("p %s/%s", ap, nm))
		}
		pd, err := ldr(ap, nm)
		if err != nil || pd == nil || hasUnknownKeys(pd, PresetKeys) {
			return nil, nil, NewConfigError("", fmt.Sprintf("p %s/%s", ap, nm))
		}
		for fk := range PresetForbiddenKeys {
			if _, exists := pd[fk]; exists {
				return nil, nil, NewConfigError("", fmt.Sprintf("p %s/%s", ap, nm))
			}
		}
		if err := firstErr(WalkUntrusted(pd, "p", "CONFIG_ERROR", false), ValidateUntrustedFields(pd, "CONFIG_ERROR", &v3)); err != nil {
			return nil, nil, err
		}
		if ver, exists := pd["version"]; exists && !isSupportedVersion(ver) {
			return nil, nil, NewConfigError("", "ver")
		}
		if subP, exists := pd["presets"]; exists {
			sl, sr, err := expandPresets(subP, ldr, depth+1, append(append([]PresetRef(nil), stack...), ref))
			if err != nil {
				return nil, nil, err
			}
			layers = append(layers, sl...)
			refs = append(refs, sr...)
		}
		layers = append(layers, configLayer{data: excludeKeys(pd, "version", "presets", "tags"), inPreset: true})
		refs = append(refs, ref)
	}
	return layers, refs, nil
}

func checkCardinality(kind ProjectKind, bindings []AppBinding) error {
	wsCount, fgCount := 0, 0
	singletons := map[string]int{}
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
	if fgCount > 1 || (kind == ProjectKindRepo && fgCount != 1) {
		return NewConfigError("", "forge")
	}
	return nil
}
