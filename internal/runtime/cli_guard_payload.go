package runtime

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func mergeGuardMappingValue(cur, nxt any) any {
	if nm, ok := nxt.(map[string]any); ok {
		base := map[string]any{}
		if cm, ok := cur.(map[string]any); ok {
			maps.Copy(base, cm)
		}
		for k, v := range nm {
			base[k] = mergeGuardMappingValue(base[k], v)
		}
		return base
	}
	var nxtSlice []any
	switch v := nxt.(type) {
	case []any:
		nxtSlice = v
	case []string:
		nxtSlice = make([]any, len(v))
		for i, s := range v {
			nxtSlice[i] = s
		}
	default:
		return nxt
	}
	var out []any
	switch c := cur.(type) {
	case []any:
		out = append(out, c...)
	case []string:
		for _, s := range c {
			out = append(out, s)
		}
	case string:
		if c != "" {
			out = []any{c}
		}
	}
	for _, item := range nxtSlice {
		if !slices.ContainsFunc(out, func(existing any) bool { return reflect.DeepEqual(existing, item) }) {
			out = append(out, item)
		}
	}
	return out
}

func mergeGuardMappingMap(dst, src map[string]any) map[string]any {
	merged, _ := mergeGuardMappingValue(dst, src).(map[string]any)
	if merged == nil {
		return map[string]any{}
	}
	return merged
}

func guardStrSeq(v any) []string {
	switch x := v.(type) {
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return []string{s}
		}
	case []string:
		var out []string
		for _, item := range x {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		var out []string
		for _, item := range x {
			if raw, ok := item.(string); ok {
				if s := strings.TrimSpace(raw); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	}
	return nil
}

func guardPayloadKeys(m map[string]any, key string, def ...string) []string {
	if len(m) == 0 {
		return def
	}
	candidates := []string{"keys", "key"}
	if key != "" {
		candidates = []string{key + "_keys", key + "_key", key}
	}
	for _, cand := range candidates {
		if seq := guardStrSeq(m[cand]); len(seq) > 0 {
			return seq
		}
	}
	return def
}

func guardFirstStr(m map[string]any, keys []string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		var s string
		if raw, ok := v.(string); ok {
			s = raw
		} else {
			s = fmt.Sprint(v)
		}
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

func guardFirstVal(m map[string]any, keys []string, def any) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return def
}

func guardFirstNonNil(vals ...any) any {
	for _, v := range vals {
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
			continue
		}
		if m, ok := v.(map[string]any); ok && len(m) == 0 {
			continue
		}
		if sl, ok := v.([]any); ok && len(sl) == 0 {
			continue
		}
		return v
	}
	return nil
}

var (
	guardWinAbsPathRe = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	guardSlugSegRe    = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func looksLikeLocalPathNotSlug(v string) bool {
	if v == "" {
		return false
	}
	if strings.ContainsRune("/~.", rune(v[0])) || guardWinAbsPathRe.MatchString(v) || strings.Contains(v, `\`) {
		return true
	}
	parts := strings.Split(v, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || parts[0] == "." || parts[0] == ".." || parts[1] == "." || parts[1] == ".." ||
		!guardSlugSegRe.MatchString(parts[0]) || !guardSlugSegRe.MatchString(parts[1]) {
		return true
	}
	_, err := os.Stat(v)
	return err == nil
}

func normalizeGuardArgs(d, pm map[string]any) map[string]any {
	out := map[string]any{}
	maps.Copy(out, d)
	if ck := guardPayloadKeys(pm, "command"); len(ck) > 0 {
		var cmds []any
		seen := map[string]bool{}
		addCmd := func(v any) {
			switch x := v.(type) {
			case string:
				if s := strings.TrimSpace(x); s != "" && !seen["s:"+s] {
					seen["s:"+s] = true
					cmds = append(cmds, s)
				}
			case []string:
				if len(x) > 0 {
					key := "a:" + strings.Join(x, "\x00")
					if !seen[key] {
						seen[key] = true
						cmds = append(cmds, x)
					}
				}
			case []any:
				if len(x) > 0 {
					parts := make([]string, len(x))
					for i, item := range x {
						parts[i] = fmt.Sprint(item)
					}
					key := "a:" + strings.Join(parts, "\x00")
					if !seen[key] {
						seen[key] = true
						cmds = append(cmds, x)
					}
				}
			}
		}
		for _, k := range []string{"argv", "command", "cmd"} {
			addCmd(out[k])
		}
		switch existing := out["commands"].(type) {
		case []string:
			for _, item := range existing {
				addCmd(item)
			}
		case []any:
			for _, item := range existing {
				addCmd(item)
			}
		}
		for _, k := range ck {
			addCmd(out[k])
		}
		if len(cmds) > 0 {
			_, hasCmd := out["command"]
			_, hasArgv := out["argv"]
			_, hasLegacy := out["cmd"]
			if !hasCmd && !hasArgv && !hasLegacy {
				out["command"] = cmds[0]
			}
			if len(cmds) > 1 {
				out["commands"] = cmds
			}
		}
	}
	var extra []any
	for _, k := range guardPayloadKeys(pm, "path") {
		if s, ok := out[k].(string); ok && strings.TrimSpace(s) != "" {
			extra = append(extra, strings.TrimSpace(s))
		}
	}
	for _, k := range guardPayloadKeys(pm, "local_path_or_slug") {
		if s, ok := out[k].(string); ok {
			if ps := strings.TrimSpace(s); ps != "" && looksLikeLocalPathNotSlug(ps) {
				extra = append(extra, ps)
			}
		}
	}
	if len(extra) > 0 {
		var paths []any
		switch cur := out["paths"].(type) {
		case []any:
			paths = append(paths, cur...)
		case []string:
			for _, s := range cur {
				paths = append(paths, s)
			}
		}
		out["paths"] = append(paths, extra...)
	}
	return out
}

func legacyMCPWrappersFromPayloadMapping(pm map[string]any) []core.MCPWrapperSpec {
	if len(pm) == 0 {
		return nil
	}
	mw, _ := pm["mcp_wrapper"].(map[string]any)
	tools := guardPayloadKeys(mw, "tool")
	if len(tools) == 0 {
		tools = guardPayloadKeys(pm, "mcp_wrapper_tool")
	}
	if len(tools) == 0 {
		return nil
	}
	nameKeys := guardPayloadKeys(mw, "name")
	if len(nameKeys) == 0 {
		nameKeys = guardPayloadKeys(pm, "mcp_name", "tool_name", "name")
	}
	argsKeys := guardPayloadKeys(mw, "args")
	if len(argsKeys) == 0 {
		argsKeys = guardPayloadKeys(pm, "mcp_args", "arguments", "args")
	}
	out := make([]core.MCPWrapperSpec, 0, len(tools))
	for _, tool := range tools {
		out = append(out, core.MCPWrapperSpec{Tool: tool, NameKeys: nameKeys, ArgsKeys: argsKeys})
	}
	return out
}

func extractGuardPayload(pay, pm map[string]any, wrappers []core.MCPWrapperSpec) (sid, rsid string, isCoord bool, toolName string, toolArgs map[string]any) {
	sk := append([]string{"session_id"}, guardPayloadKeys(pm, "session_id")...)
	rk := append([]string{"root_session_id"}, guardPayloadKeys(pm, "root_session_id")...)
	ts := guardFirstNonNil(pm["tool_call"], pm["tool_call_key"])
	var tck, tcn, tca []string
	if tsMap, ok := ts.(map[string]any); ok {
		tck = guardPayloadKeys(tsMap, "")
		tcn = guardPayloadKeys(tsMap, "name", "name")
		tca = guardPayloadKeys(tsMap, "args", "args")
	} else {
		tck = guardStrSeq(ts)
		tcn = guardStrSeq(guardFirstNonNil(pm["tool_call_name_key"], pm["tool_call_name_keys"]))
		if len(tcn) == 0 {
			tcn = []string{"name"}
		}
		tca = guardStrSeq(guardFirstNonNil(pm["tool_call_args_key"], pm["tool_call_args_keys"]))
		if len(tca) == 0 {
			tca = []string{"args"}
		}
	}
	tnk := append([]string{"tool_name"}, guardPayloadKeys(pm, "tool_name")...)
	extraTak := guardPayloadKeys(pm, "tool_args")
	if len(extraTak) == 0 {
		extraTak = guardPayloadKeys(pm, "args")
	}
	tak := append(append([]string{"args"}, extraTak...), "tool_args")

	var tc map[string]any
	for _, k := range tck {
		if m, ok := pay[k].(map[string]any); ok {
			tc = m
			break
		}
	}
	var rawTA any
	if tc != nil {
		toolName = guardFirstStr(tc, tcn)
		rawTA = guardFirstVal(tc, tca, map[string]any{})
	} else {
		toolName = guardFirstStr(pay, tnk)
		rawTA = guardFirstVal(pay, tak, map[string]any{})
	}

	var matchedWrapper *core.MCPWrapperSpec
	for i := range wrappers {
		if strings.TrimSpace(wrappers[i].Tool) == toolName && toolName != "" {
			matchedWrapper = &wrappers[i]
			break
		}
	}
	if matchedWrapper != nil {
		if taMap, ok := rawTA.(map[string]any); ok {
			out := map[string]any{}
			maps.Copy(out, taMap)
			for _, ak := range matchedWrapper.ArgsKeys {
				ia, exists := out[ak]
				if !exists {
					continue
				}
				if s, ok := ia.(string); ok {
					var parsed map[string]any
					if json.Unmarshal([]byte(s), &parsed) == nil && parsed != nil {
						out[ak] = normalizeGuardArgs(parsed, pm)
					}
				} else if iaMap, ok := ia.(map[string]any); ok {
					out[ak] = normalizeGuardArgs(iaMap, pm)
				}
				break
			}
			toolArgs = out
		} else {
			toolArgs = map[string]any{}
		}
	} else if taMap, ok := rawTA.(map[string]any); ok {
		toolArgs = normalizeGuardArgs(taMap, pm)
	} else {
		toolArgs = map[string]any{}
	}

	sid = guardFirstStr(pay, sk)
	rsid = guardFirstStr(pay, rk)
	isCoord, _ = pay["is_coordinator"].(bool)
	return sid, rsid, isCoord, toolName, toolArgs
}

func mapGuardDecision(action core.GuardAction, phase string, rm map[string]any) string {
	a := string(action)
	if len(rm) == 0 {
		return a
	}
	if phase == "check" {
		if tbl, ok := rm["check"].(map[string]any); ok {
			if v, ok := tbl[a].(string); ok && v != "" {
				return v
			}
			return a
		}
		if tbl, ok := rm["pre_tool"].(map[string]any); ok {
			if v, ok := tbl[a].(string); ok && v != "" {
				return v
			}
			return a
		}
		if !strings.HasPrefix(a, "stop_") {
			if v, ok := rm[a].(string); ok && v != "" {
				return v
			}
		}
		return a
	}
	if tbl, ok := rm["stop"].(map[string]any); ok {
		if v, ok := tbl[a].(string); ok && v != "" {
			return v
		}
		return a
	}
	if v, ok := rm["stop_"+a].(string); ok && v != "" {
		return v
	}
	return a
}
