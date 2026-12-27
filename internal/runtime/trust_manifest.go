package runtime

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

var (
	trustHex64Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	trustCapIDRe       = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	trustDrivePrefRe   = regexp.MustCompile(`^[A-Za-z]:`)
	trustReservedMCP   = rtSet("pr_gate_status gate_config_get gate_merge gate_config_set gate_override_set")
	trustMCPKeys       = rtSet("name mode description inputSchema action")
	trustWeakModes     = rtSet("increase decrease true false subset_of_base superset_of_base any_change never rule_map")
	trustHookStages    = rtSet("acquire open_pr release gate_evaluate merge")
	trustHookReq       = rtSet("stage when mode action")
	trustHookKeys      = rtSet("stage when mode action id app timeout_sec enabled options")
	trustMigKeys        = rtSet("legacy_role gate_keys gate_key_aliases flag_disables")
	trustAskRuleActions = rtSet("ask deny")
	trustAskRuleTargets = rtSet("all_args paths_and_exec exec")
	trustAskRuleKeys    = rtSet("pattern regex command_regex action reason exec_only target tools")
	trustMCPWrapperKeys = rtSet("tool name_keys args_keys")
	trustHarnessKeys    = rtSet("intercept bundle_dir")
	trustHarnessToolRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	trustGuardBarriers  = rtSet("host_checkout_write coordinator_mutating_tools engine_perimeter")
	trustGuardListKeys  = []string{"protected_paths", "mcp_tool_suffixes", "mutating_tools", "coordinator_blocked_tools", "exec_tools", "sensitive_keys", "protected_env_vars", "ro_tools", "read_only_tools", "trigger_tools", "trigger_commands"}
)

func rtSet(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

func trustRel(raw any, lbl string) (string, error) {
	s, ok := raw.(string)
	if !ok || s == "" || strings.HasPrefix(s, "/") || strings.ContainsAny(s, "\\\x00") || trustDrivePrefRe.MatchString(s) {
		return "", trustErr("TAMPER_DETECTED", "bad "+lbl, nil)
	}
	for _, part := range strings.Split(s, "/") {
		if part == "" || part == "." || part == ".." {
			return "", trustErr("TAMPER_DETECTED", "bad "+lbl, nil)
		}
	}
	return s, nil
}

func trustHex64(raw any, lbl string) (string, error) {
	s, ok := raw.(string)
	if !ok || !trustHex64Re.MatchString(strings.ToLower(s)) {
		return "", trustErr("TAMPER_DETECTED", "bad sha256:"+lbl, nil)
	}
	return strings.ToLower(s), nil
}

func checkKeys(m map[string]any, allowed, req map[string]bool, msg string) error {
	for k := range m {
		if !allowed[k] {
			return trustErr("TRUST_ERROR", msg, nil)
		}
	}
	for k := range req {
		if _, ok := m[k]; !ok {
			return trustErr("TRUST_ERROR", msg, nil)
		}
	}
	return nil
}

func isBoolVal(v any) bool { _, ok := v.(bool); return ok }
func isMapVal(v any) bool  { _, ok := v.(map[string]any); return ok }

func isCleanStr(v any) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != "" && !strings.ContainsRune(s, 0)
}

func validateCapabilityList(raw any, msg string) error {
	sq, ok := raw.([]any)
	if !ok {
		return trustErr("TRUST_ERROR", msg, nil)
	}
	seen := map[string]bool{}
	for _, x := range sq {
		s, ok := x.(string)
		if !ok || !trustCapIDRe.MatchString(s) || seen[s] {
			return trustErr("TRUST_ERROR", msg, nil)
		}
		seen[s] = true
	}
	return nil
}

func checkNonEmptyStrList(raw any, msg string) error {
	sq, ok := raw.([]any)
	if !ok {
		return trustErr("TRUST_ERROR", msg, nil)
	}
	for _, x := range sq {
		if !isCleanStr(x) {
			return trustErr("TRUST_ERROR", msg, nil)
		}
	}
	return nil
}

// ValidateMCPInputSchema validates an object JSON Schema for an app MCP tool.
func ValidateMCPInputSchema(schema any, label string) (map[string]any, error) {
	label = firstNonEmptyRT(label, "inputSchema")
	m, ok := schema.(map[string]any)
	if !ok || m["type"] != "object" {
		return nil, trustErr("TRUST_ERROR", label+" must be an object schema", nil)
	}
	if raw, has := m["properties"]; has {
		ps, ok := raw.(map[string]any)
		if !ok {
			return nil, trustErr("TRUST_ERROR", label+".properties must be an object", nil)
		}
		for pk, pv := range ps {
			if _, ok := pv.(map[string]any); strings.TrimSpace(pk) == "" || !ok {
				return nil, trustErr("TRUST_ERROR", fmt.Sprintf("%s.properties[%q] invalid", label, pk), nil)
			}
		}
	}
	if raw, has := m["required"]; has {
		if err := checkNonEmptyStrList(raw, label+".required invalid"); err != nil {
			return nil, err
		}
	}
	if ap, has := m["additionalProperties"]; has && !isBoolVal(ap) && !isMapVal(ap) {
		return nil, trustErr("TRUST_ERROR", label+".additionalProperties invalid", nil)
	}
	return maps.Clone(m), nil
}

// ValidateAppManifest validates an app.json manifest structure and security invariants.
func ValidateAppManifest(manifest any, appName string) (map[string]any, error) {
	l := ""
	if appName != "" {
		l = appName + ":"
	}
	m, ok := manifest.(map[string]any)
	if !ok {
		return nil, trustErr("TRUST_ERROR", l+"bad manifest", nil)
	}
	for _, k := range []string{"extends", "dependencies", "requires_apps"} {
		if _, has := m[k]; has {
			return nil, trustErr("CONFIG_ERROR", l+"app inheritance forbidden:"+k, nil)
		}
	}
	if v, has := m["priority"]; has {
		if _, ok := asIntStrict(v); !ok {
			return nil, trustErr("TRUST_ERROR", fmt.Sprintf("%sbad priority:%v", l, v), nil)
		}
	}
	if v, has := m["action_timeout_sec"]; has {
		if n, ok := asIntStrict(v); !ok || n <= 0 {
			return nil, trustErr("TRUST_ERROR", fmt.Sprintf("%sbad action_timeout_sec:%v", l, v), nil)
		}
	}
	for _, bk := range []string{"run_last", "evaluates_on_findings", "counts_toward_breaker", "singleton", "default", "required"} {
		if v, has := m[bk]; has && !isBoolVal(v) {
			return nil, trustErr("TRUST_ERROR", fmt.Sprintf("%sbad %s:%v", l, bk, v), nil)
		}
	}
	if raw, has := m["files"]; has && raw != nil {
		fs, ok := raw.(map[string]any)
		if !ok {
			return nil, trustErr("CONFIG_ERROR", l+"bad files", nil)
		}
		lbl := firstNonEmptyRT(appName, "app")
		for rp, sh := range fs {
			if _, err := trustRel(rp, lbl); err != nil {
				return nil, err
			}
			if _, err := trustHex64(sh, lbl+"/"+rp); err != nil {
				return nil, err
			}
		}
	}
	for _, k := range []string{"env_allowlist", "env_prefixes"} {
		if raw, has := m[k]; has {
			sq, ok := raw.([]any)
			if !ok {
				return nil, trustErr("TRUST_ERROR", l+"bad "+k, nil)
			}
			for _, x := range sq {
				if s, ok := x.(string); !ok || s == "" || strings.ContainsAny(s, " \t\r\n=\x00") {
					return nil, trustErr("TRUST_ERROR", fmt.Sprintf("%sbad %s:%v", l, k, x), nil)
				}
			}
		}
	}
	for _, chk := range []struct {
		k  string
		fn func(any, string) error
	}{
		{"default_hooks", validateManifestHooks}, {"option_weakening", validateManifestWeakening},
		{"guard", validateManifestGuard}, {"mcp_tools", validateManifestMCPTools},
		{"capabilities", func(v any, p string) error { return validateCapabilityList(v, p+"bad capabilities") }},
		{"requires_capabilities", func(v any, p string) error { return validateCapabilityList(v, p+"bad requires_capabilities") }},
		{"migration", validateManifestMigration},
		{"harness", validateManifestHarness},
	} {
		if raw, has := m[chk.k]; has {
			if err := chk.fn(raw, l); err != nil {
				return nil, err
			}
		}
	}
	if raw, has := m["scopes"]; has {
		if _, err := core.ValidateScopes(raw, "TRUST_ERROR"); err != nil {
			return nil, trustErr("TRUST_ERROR", l+err.Error(), err)
		}
	}
	if raw, has := m["tags"]; has {
		if err := core.ValidateKebabTags(raw, "TRUST_ERROR"); err != nil {
			return nil, trustErr("TRUST_ERROR", l+err.Error(), err)
		}
	}
	if raw, has := m["min_engine_version"]; has {
		if _, err := core.ValidateMinEngineVersion(raw, "TRUST_ERROR"); err != nil {
			return nil, trustErr("TRUST_ERROR", l+err.Error(), err)
		}
	}
	if slices.Contains(asStrSliceRT(m["provides"]), "harness") {
		if _, hasDH := m["default_hooks"]; hasDH {
			return nil, trustErr("TRUST_ERROR", l+"harness app cannot declare default_hooks", nil)
		}
	}
	if _, hasRC := m["requires_capabilities"]; hasRC && !isPureSkillManifest(m) {
		return nil, trustErr("TRUST_ERROR", l+"requires_capabilities is allowed only on pure skill apps", nil)
	}
	if err := validatePureSkillManifest(m, l); err != nil {
		return nil, err
	}
	return maps.Clone(m), nil
}

func validateManifestHooks(raw any, l string) error {
	dhs, ok := raw.([]any)
	if !ok {
		return trustErr("TRUST_ERROR", l+"bad default_hooks", nil)
	}
	for _, item := range dhs {
		h, ok := item.(map[string]any)
		if !ok {
			return trustErr("TRUST_ERROR", l+"bad default_hooks item", nil)
		}
		if err := checkKeys(h, trustHookKeys, trustHookReq, l+"bad default_hooks item"); err != nil {
			return err
		}
		st, wh, md := strVal(h["stage"]), strVal(h["when"]), strVal(h["mode"])
		if !trustHookStages[st] || (wh != "before" && wh != "after") || (md != "sync" && md != "async") {
			return trustErr("TRUST_ERROR", l+"bad default_hooks stage/when/mode", nil)
		}
		if _, err := trustID(h["action"], "default_hooks.action", "TRUST_ERROR"); err != nil {
			return err
		}
		if v, ok := h["app"]; ok {
			if _, err := trustID(v, "default_hooks.app", "TRUST_ERROR"); err != nil {
				return err
			}
		}
		if v, ok := h["id"]; ok && v != nil && !isCleanStr(v) {
			return trustErr("TRUST_ERROR", l+"bad default_hooks.id", nil)
		}
		if v, ok := h["timeout_sec"]; ok {
			if n, ok := asIntStrict(v); !ok || n <= 0 {
				return trustErr("TRUST_ERROR", l+"bad default_hooks.timeout_sec", nil)
			}
		}
		if v, ok := h["enabled"]; ok && !isBoolVal(v) {
			return trustErr("TRUST_ERROR", l+"bad default_hooks.enabled", nil)
		}
		if v, ok := h["options"]; ok && !isMapVal(v) {
			return trustErr("TRUST_ERROR", l+"bad default_hooks.options", nil)
		}
	}
	return nil
}

func validateManifestWeakening(raw any, l string) error {
	ow, ok := raw.(map[string]any)
	if !ok {
		return trustErr("TRUST_ERROR", l+"bad option_weakening", nil)
	}
	for okKey, rl := range ow {
		if strings.TrimSpace(okKey) == "" {
			return trustErr("TRUST_ERROR", l+"bad option_weakening key", nil)
		}
		if err := validateWeakeningRule(rl, l, okKey, 0); err != nil {
			return err
		}
	}
	return nil
}

func validateWeakeningRule(raw any, l, okKey string, depth int) error {
	switch rv := raw.(type) {
	case string:
		if !trustWeakModes[rv] {
			return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad option_weakening[%q]:%q", l, okKey, rv), nil)
		}
		return nil
	case map[string]any:
		switch rv["mode"] {
		case "rank":
			ord, ok := rv["order"].([]any)
			if len(rv) != 2 || !ok || len(ord) == 0 {
				return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad option_weakening[%q]", l, okKey), nil)
			}
			for _, x := range ord {
				switch x.(type) {
				case map[string]any, []any:
					return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad option_weakening[%q].order", l, okKey), nil)
				}
			}
			return nil
		case "object":
			if depth >= 4 || len(rv) != 2 {
				return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad option_weakening[%q]", l, okKey), nil)
			}
			fields, ok := rv["fields"].(map[string]any)
			if !ok || len(fields) == 0 {
				return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad option_weakening[%q].fields", l, okKey), nil)
			}
			for fk, fv := range fields {
				if strings.TrimSpace(fk) == "" {
					return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad option_weakening[%q].fields key", l, okKey), nil)
				}
				if err := validateWeakeningRule(fv, l, okKey+"."+fk, depth+1); err != nil {
					return err
				}
			}
			return nil
		default:
			return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad option_weakening[%q]", l, okKey), nil)
		}
	default:
		return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad option_weakening[%q]", l, okKey), nil)
	}
}

func validateManifestGuard(raw any, l string) error {
	gd, ok := raw.(map[string]any)
	if !ok {
		return trustErr("TRUST_ERROR", l+"bad guard", nil)
	}
	for _, k := range trustGuardListKeys {
		if v, ok := gd[k]; ok {
			if err := checkNonEmptyStrList(v, l+"bad guard."+k); err != nil {
				return err
			}
		}
	}
	if v, ok := gd["needs_tickets"]; ok && !isBoolVal(v) {
		return trustErr("TRUST_ERROR", l+"bad guard.needs_tickets", nil)
	}
	if v, ok := gd["trigger_on_exec"]; ok && !isBoolVal(v) {
		return trustErr("TRUST_ERROR", l+"bad guard.trigger_on_exec", nil)
	}
	if v, ok := gd["trigger_on_ambiguous"]; ok && !isBoolVal(v) {
		return trustErr("TRUST_ERROR", l+"bad guard.trigger_on_ambiguous", nil)
	}
	if v, ok := gd["trigger_if_state_file"]; ok {
		if _, err := trustRel(v, l+"guard.trigger_if_state_file"); err != nil {
			return err
		}
	}
	if v, ok := gd["barriers"]; ok {
		if err := checkNonEmptyStrList(v, l+"bad guard.barriers"); err != nil {
			return err
		}
		for _, item := range v.([]any) {
			if !trustGuardBarriers[strings.TrimSpace(strVal(item))] {
				return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad guard.barriers:%v", l, item), nil)
			}
		}
	}
	if v, ok := gd["ask_rules"]; ok {
		rs, ok := v.([]any)
		if !ok {
			return trustErr("TRUST_ERROR", l+"bad guard.ask_rules", nil)
		}
		for _, it := range rs {
			r, ok := it.(map[string]any)
			if !ok {
				return trustErr("TRUST_ERROR", l+"bad guard.ask_rules", nil)
			}
			if err := checkKeys(r, trustAskRuleKeys, nil, l+"bad guard.ask_rules"); err != nil {
				return err
			}
			if act, ok := r["action"]; ok {
				as, ok := act.(string)
				if !ok || !trustAskRuleActions[as] {
					return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad action:%v", l, act), nil)
				}
			}
			if eo, ok := r["exec_only"]; ok && !isBoolVal(eo) {
				return trustErr("TRUST_ERROR", l+"bad guard.ask_rules.exec_only", nil)
			}
			if tgt, ok := r["target"]; ok {
				ts, ok := tgt.(string)
				if !ok || !trustAskRuleTargets[ts] {
					return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad guard.ask_rules.target:%v", l, tgt), nil)
				}
			}
			if rsn, ok := r["reason"]; ok {
				if _, ok := rsn.(string); !ok {
					return trustErr("TRUST_ERROR", l+"bad guard.ask_rules.reason", nil)
				}
			}
			if tls, ok := r["tools"]; ok {
				if err := checkNonEmptyStrList(tls, l+"bad guard.ask_rules.tools"); err != nil {
					return err
				}
			}
			hasPat := false
			for _, pk := range []string{"pattern", "regex", "command_regex"} {
				if pv, ok := r[pk]; ok {
					ps, ok := pv.(string)
					if !ok || ps == "" {
						return trustErr("TRUST_ERROR", l+"bad "+pk, nil)
					}
					if _, err := regexp.Compile(ps); err != nil {
						return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad %s:%v", l, pk, err), err)
					}
					hasPat = true
				}
			}
			if !hasPat {
				return trustErr("TRUST_ERROR", l+"missing guard.ask_rules pattern", nil)
			}
		}
	}
	if v, ok := gd["mcp_wrappers"]; ok {
		ws, ok := v.([]any)
		if !ok {
			return trustErr("TRUST_ERROR", l+"bad guard.mcp_wrappers", nil)
		}
		for _, it := range ws {
			w, ok := it.(map[string]any)
			if !ok {
				return trustErr("TRUST_ERROR", l+"bad guard.mcp_wrappers", nil)
			}
			if err := checkKeys(w, trustMCPWrapperKeys, trustMCPWrapperKeys, l+"bad guard.mcp_wrappers"); err != nil {
				return err
			}
			if !isCleanStr(w["tool"]) {
				return trustErr("TRUST_ERROR", l+"bad guard.mcp_wrappers.tool", nil)
			}
			for _, kk := range []string{"name_keys", "args_keys"} {
				if err := checkNonEmptyStrList(w[kk], l+"bad guard.mcp_wrappers."+kk); err != nil {
					return err
				}
				if sq, _ := w[kk].([]any); len(sq) == 0 {
					return trustErr("TRUST_ERROR", l+"empty guard.mcp_wrappers."+kk, nil)
				}
			}
		}
	}
	for _, mk := range []string{"payload_mapping", "response_mapping"} {
		if v, ok := gd[mk]; ok && !isMapVal(v) {
			return trustErr("TRUST_ERROR", l+"bad guard."+mk, nil)
		}
	}
	return nil
}

func validateManifestMCPTools(raw any, l string) error {
	ts, ok := raw.([]any)
	if !ok {
		return trustErr("TRUST_ERROR", l+"bad mcp_tools", nil)
	}
	seen := map[string]bool{}
	for _, item := range ts {
		it, ok := item.(map[string]any)
		if !ok {
			return trustErr("TRUST_ERROR", l+"bad mcp_tools item", nil)
		}
		if err := checkKeys(it, trustMCPKeys, trustMCPKeys, l+"bad mcp_tools item"); err != nil {
			return err
		}
		if md := strVal(it["mode"]); md != "ro" && md != "rw" {
			return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad mcp_tools.mode:%v", l, it["mode"]), nil)
		}
		nmRaw, ok := it["name"].(string)
		if !ok || nmRaw != strings.TrimSpace(nmRaw) {
			return trustErr("TRUST_ERROR", fmt.Sprintf("%sbad mcp_tools.name:%v", l, it["name"]), nil)
		}
		tn, err := trustID(nmRaw, "mcp_tools.name", "TRUST_ERROR")
		if err != nil {
			return err
		}
		tl := strings.ToLower(tn)
		if trustReservedMCP[tl] || seen[tl] {
			return trustErr("TRUST_ERROR", l+"reserved or duplicate mcp_tools.name:"+tn, nil)
		}
		seen[tl] = true
		if ds, ok := it["description"].(string); !ok || strings.TrimSpace(ds) == "" {
			return trustErr("TRUST_ERROR", l+"bad mcp_tools.description", nil)
		}
		if _, err := trustID(it["action"], "mcp_tools.action", "TRUST_ERROR"); err != nil {
			return err
		}
		if _, err := ValidateMCPInputSchema(it["inputSchema"], fmt.Sprintf("%smcp_tools[%s].inputSchema", l, tn)); err != nil {
			return err
		}
	}
	return nil
}

func validateManifestMigration(raw any, l string) error {
	mig, ok := raw.(map[string]any)
	if !ok {
		return trustErr("TRUST_ERROR", l+"bad migration", nil)
	}
	if err := checkKeys(mig, trustMigKeys, nil, l+"bad migration"); err != nil {
		return err
	}
	if lr, ok := mig["legacy_role"]; ok && !isCleanStr(lr) {
		return trustErr("TRUST_ERROR", l+"bad migration.legacy_role", nil)
	}
	if gks, ok := mig["gate_keys"]; ok {
		if err := checkNonEmptyStrList(gks, l+"bad migration.gate_keys"); err != nil {
			return err
		}
	}
	if gka, ok := mig["gate_key_aliases"]; ok {
		am, ok := gka.(map[string]any)
		if !ok {
			return trustErr("TRUST_ERROR", l+"bad migration.gate_key_aliases", nil)
		}
		for ak, av := range am {
			if !isCleanStr(ak) || !isCleanStr(av) {
				return trustErr("TRUST_ERROR", l+"bad migration.gate_key_aliases", nil)
			}
		}
	}
	if fd, ok := mig["flag_disables"]; ok {
		fm, ok := fd.(map[string]any)
		if !ok {
			return trustErr("TRUST_ERROR", l+"bad migration.flag_disables", nil)
		}
		for fk, fv := range fm {
			if !isCleanStr(fk) {
				return trustErr("TRUST_ERROR", l+"bad migration.flag_disables", nil)
			}
			if err := checkNonEmptyStrList(fv, l+"bad migration.flag_disables"); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateHarnessToolName validates a declarative harness.intercept tool name.
func ValidateHarnessToolName(name string) error {
	if name == "" || name == "." || name == ".." || !trustHarnessToolRe.MatchString(name) {
		return trustErr("TRUST_ERROR", fmt.Sprintf("bad harness.intercept tool name:%q", name), nil)
	}
	return nil
}

func validateManifestHarness(raw any, l string) error {
	hm, ok := raw.(map[string]any)
	if !ok {
		return trustErr("TRUST_ERROR", l+"bad harness", nil)
	}
	if err := checkKeys(hm, trustHarnessKeys, nil, l+"bad harness"); err != nil {
		return err
	}
	if rawDir, has := hm["bundle_dir"]; has {
		bd, ok := rawDir.(string)
		if !ok || strings.TrimSpace(bd) == "" || strings.ContainsRune(bd, '\x00') {
			return trustErr("TRUST_ERROR", l+"bad harness.bundle_dir", nil)
		}
		norm := strings.ReplaceAll(bd, "\\", "/")
		if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
			return trustErr("TRUST_ERROR", l+"bad harness.bundle_dir", nil)
		}
		for _, seg := range strings.Split(norm, "/") {
			if seg == ".." {
				return trustErr("TRUST_ERROR", l+"bad harness.bundle_dir", nil)
			}
		}
	}
	if rawList, has := hm["intercept"]; has {
		sq, ok := rawList.([]any)
		if !ok {
			return trustErr("TRUST_ERROR", l+"bad harness.intercept", nil)
		}
		seen := map[string]bool{}
		for _, item := range sq {
			s, ok := item.(string)
			if !ok {
				return trustErr("TRUST_ERROR", l+"bad harness.intercept", nil)
			}
			if err := ValidateHarnessToolName(s); err != nil {
				return trustErr("TRUST_ERROR", l+err.Error(), err)
			}
			key := strings.ToLower(s)
			if seen[key] {
				return trustErr("TRUST_ERROR", fmt.Sprintf("%sduplicate harness.intercept tool:%q", l, s), nil)
			}
			seen[key] = true
		}
	}
	return nil
}
