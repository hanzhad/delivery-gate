package core

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	MaxOverrideTTL  = 7 * 24 * time.Hour // Maximum lifetime for a scoped gate override.
	MaxPresetDepth  = 3                  // Maximum nesting depth for preset expansion.
	MaxInheritDepth = 3                  // Maximum parent-directory depth for workspace inheritance.
)

func keySet(fields string) map[string]bool {
	out := make(map[string]bool)
	for _, p := range strings.Fields(fields) {
		out[p] = true
	}
	return out
}

// SupportedVersions and v4 schema key sets.
const removedV3GateKeyMsg = "pr_gate_required was removed in config v4; enable/override specific apps instead"

var (
	SupportedVersions   = [1]int{ConfigVersion}
	LegacyTopKeys       = keySet("workspace forge trackers hooks gates")
	TopKeysV4           = keySet("version kind inherit repo default_branch allowed_base_branches presets roles apps path_rules overrides repos")
	GlobalConfigKeys    = keySet("version presets roles apps")
	LocalConfigKeys     = keySet("version presets roles apps")
	ManifestOnlyKeys    = keySet("provides priority run_last evaluates_on_findings singleton option_weakening default_hooks")
	RoleKeys            = keySet("enabled options")
	AppReservedKeys     = keySet("app enabled hooks options")
	PresetForbiddenKeys = keySet("overrides kind repos inherit")
	PresetKeys          = keySet("version allowed_base_branches presets roles apps path_rules tags replaces_guidance suppress_guidance preset_type folder requires_apps scope")
	ForbiddenConfigKeys = keySet("sources command artifacts source_url download_url url rules_dir")
	ValidRoles          = keySet("workspace forge tracker reviewer hooks guard harness skill")
	ValidScopes         = keySet("global project")
	WeakeningModes      = keySet("increase decrease true false subset_of_base superset_of_base any_change never rule_map")
	ScopeKeys           = keySet("repo pr task session session_sha256")
	HookRequiredKeys    = keySet("stage when mode action")
	HookKeys            = keySet("stage when mode action id app timeout_sec enabled options")
)

var (
	identRe         = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	kebabTagRe      = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	semverRe        = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	urlSchemeRe     = regexp.MustCompile(`(?i)(?:https?|ssh|git|file)://`)
	ovrReasonRe     = regexp.MustCompile(`(?:^|\.)overrides\[\d+\]\.reason$|^override\.reason$`)
	homePathRe      = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.*-])/(?:home|Users)/[^/\s'"]+`)
	winDriveRe      = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])[A-Za-z]:[/\\]`)
	leadingDotSlRe  = regexp.MustCompile(`^(?:\./)+`)
	globTokenRe     = regexp.MustCompile(`\*\*/|/\*\*|\*\*|\*|\?|.`)
	globTokenExpand = map[string]string{
		"**/": `(?:.+/)?`, "/**": `/.+`, "**": `.*`, "*": `[^/]*`, "?": `[^/]`,
	}
)

// ConfigError reports a structured configuration validation or IO failure.
type ConfigError struct {
	Code    string
	Message string
}

func (e *ConfigError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// NewConfigError creates a ConfigError with CONFIG_ERROR as the default code.
func NewConfigError(code, msg string) *ConfigError {
	if code == "" {
		code = "CONFIG_ERROR"
	}
	return &ConfigError{Code: code, Message: msg}
}

func hasControlChar(s string, allowWS bool) bool {
	for _, r := range s {
		if r == 0 || r == 0x7f || (r < 0x20 && (!allowWS || (r != '\n' && r != '\r' && r != '\t'))) {
			return true
		}
	}
	return false
}

func requireString(v any, name, code string) (string, error) {
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", NewConfigError(code, "bad "+name)
	}
	return strings.TrimSpace(s), nil
}

func requireMap(v any, name, code string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil, NewConfigError(code, "bad "+name)
	}
	return m, nil
}

func checkBool(name, code string) func(any) error {
	return func(v any) error {
		if _, ok := v.(bool); !ok {
			return NewConfigError(code, name)
		}
		return nil
	}
}

func checkIdent(name, code string) func(any) error {
	return func(v any) error { _, err := ValidateIdent(v, name, code); return err }
}

func checkKey(m map[string]any, key string, skipNil bool, fn func(any) error) error {
	if v, ok := m[key]; ok && (!skipNil || v != nil) {
		return fn(v)
	}
	return nil
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func toAnySlice[T any](s []T) []any {
	out := make([]any, len(s))
	for i, item := range s {
		out[i] = item
	}
	return out
}

func asAnySlice(v any) ([]any, bool) {
	switch s := v.(type) {
	case []any:
		return s, true
	case []string:
		return toAnySlice(s), true
	case []map[string]any:
		return toAnySlice(s), true
	default:
		return nil, false
	}
}

func eachSliceItem(raw any, name, code string, fn func(any) error) error {
	items, ok := asAnySlice(raw)
	if !ok {
		return NewConfigError(code, name)
	}
	for _, item := range items {
		if err := fn(item); err != nil {
			return err
		}
	}
	return nil
}

func eachIdentObject(raw any, path, code string, fn func(string, map[string]any) error) error {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return NewConfigError(code, fmt.Sprintf("bad %s: expected object mapping", path))
	}
	for k, v := range m {
		if _, err := ValidateIdent(k, path, code); err != nil {
			return err
		}
		obj, ok := v.(map[string]any)
		if !ok || obj == nil {
			return NewConfigError(code, fmt.Sprintf("bad %s.%s: expected object", path, k))
		}
		if err := fn(k, obj); err != nil {
			return err
		}
	}
	return nil
}

// ValidateIdent validates a trimmed identifier against IDENT_RE without dot-traversal.
func ValidateIdent(v any, name, code string) (string, error) {
	s, err := requireString(v, name, code)
	if err != nil || hasControlChar(s, false) || !identRe.MatchString(s) || s == "." || strings.Contains(s, "..") {
		return "", NewConfigError(code, "bad "+name)
	}
	return s, nil
}

// ValidateRelSlash validates a trimmed relative forward-slash path or glob.
func ValidateRelSlash(v any, name, code string) (string, error) {
	s, err := requireString(v, name, code)
	if err != nil || hasControlChar(s, false) || strings.HasPrefix(s, "/") || strings.Contains(s, "\\") || strings.Contains(s, "..") {
		return "", NewConfigError(code, "bad "+name)
	}
	return s, nil
}

// ValidateBranchPattern validates a non-empty relative branch name or glob pattern.
func ValidateBranchPattern(v any, name, code string) (string, error) {
	s, ok := v.(string)
	if !ok || s == "" || hasControlChar(s, false) || strings.HasPrefix(s, "/") || strings.Contains(s, "\\") || strings.Contains(s, "..") {
		return "", NewConfigError(code, "bad "+name)
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return "", NewConfigError(code, "bad "+name)
		}
	}
	if _, err := path.Match(s, ""); err != nil {
		return "", NewConfigError(code, "bad "+name)
	}
	return s, nil
}

// ValidateAllowedBaseBranches validates a list of branch names or glob patterns.
func ValidateAllowedBaseBranches(raw any, code string) ([]string, error) {
	items, ok := asAnySlice(raw)
	if !ok {
		return nil, NewConfigError(code, "bad allowed_base_branches")
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, err := ValidateBranchPattern(item, "allowed_base_branches", code)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// ValidateSlug validates an owner/repo slug with at least two clean path segments.
func ValidateSlug(v any, name, code string) (string, error) {
	s, err := ValidateRelSlash(v, name, code)
	if err != nil {
		return "", err
	}
	parts := strings.Split(s, "/")
	if len(parts) < 2 {
		return "", NewConfigError(code, name)
	}
	for _, p := range parts {
		if p == "" || p == "." {
			return "", NewConfigError(code, name)
		}
	}
	return s, nil
}

// ValidateRepoKey validates a workspace repos map key without trimming whitespace.
func ValidateRepoKey(v any, name, code string) (string, error) {
	if name == "" {
		name = "repos.key"
	}
	s, ok := v.(string)
	if !ok || s == "" || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") || hasControlChar(s, false) {
		return "", NewConfigError(code, "bad "+name)
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." || !identRe.MatchString(seg) {
			return "", NewConfigError(code, "bad "+name)
		}
	}
	return s, nil
}

// ValidatePresetRefString validates a "<provider>/<name>" preset reference string.
func ValidatePresetRefString(v any, name, code string) (string, error) {
	s, err := requireString(v, name, code)
	if err != nil || hasControlChar(s, false) || strings.Count(s, "/") != 1 {
		return "", NewConfigError(code, "bad "+name)
	}
	parts := strings.SplitN(s, "/", 2)
	p, err := ValidateIdent(parts[0], name, code)
	if err != nil || p != parts[0] {
		return "", NewConfigError(code, "bad "+name)
	}
	n, err := ValidateIdent(parts[1], name, code)
	if err != nil || n != parts[1] {
		return "", NewConfigError(code, "bad "+name)
	}
	return p + "/" + n, nil
}

// ValidateTags validates that raw is a list of non-empty strings.
func ValidateTags(raw any, code string) error {
	return eachSliceItem(raw, "bad tags", code, func(item any) error { _, err := requireString(item, "tags", code); return err })
}

// ValidatePresetType validates a preset_type value ("general" or "project").
func ValidatePresetType(v any, code string) (string, error) {
	s, ok := v.(string)
	if !ok || (s != "general" && s != "project") {
		return "", NewConfigError(code, "bad preset_type")
	}
	return s, nil
}

// ValidatePresetFolder validates a safe relative forward-slash folder path.
func ValidatePresetFolder(v any, code string) (string, error) {
	s, ok := v.(string)
	if !ok || s == "" || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") || hasControlChar(s, false) || strings.Contains(s, "\\") || winDriveRe.MatchString(s) {
		return "", NewConfigError(code, "bad folder")
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." || !identRe.MatchString(seg) {
			return "", NewConfigError(code, "bad folder")
		}
	}
	return s, nil
}

// ValidateKebabTags validates that raw is a list of lowercase kebab-case tags.
func ValidateKebabTags(raw any, code string) error {
	return eachSliceItem(raw, "bad tags", code, func(item any) error {
		s, ok := item.(string)
		if !ok || !kebabTagRe.MatchString(s) {
			return NewConfigError(code, "bad tags")
		}
		return nil
	})
}

// ValidateMinEngineVersion validates a semantic version string.
func ValidateMinEngineVersion(v any, code string) (string, error) {
	s, ok := v.(string)
	if !ok || !semverRe.MatchString(s) {
		return "", NewConfigError(code, "bad min_engine_version")
	}
	return s, nil
}

// ValidateScopes validates an app manifest scopes list drawn strictly from ValidScopes.
func ValidateScopes(raw any, code string) ([]string, error) {
	items, ok := asAnySlice(raw)
	if !ok || len(items) == 0 {
		return nil, NewConfigError(code, "bad scopes: expected non-empty array")
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok || !ValidScopes[s] {
			return nil, NewConfigError(code, fmt.Sprintf("bad scopes: invalid scope %q", fmt.Sprint(item)))
		}
		if seen[s] {
			return nil, NewConfigError(code, "bad scopes: duplicate scope "+s)
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// WalkUntrusted recursively rejects forbidden keys, URLs, host paths, and control characters.
func WalkUntrusted(val any, path, code string, allowRepoKeys bool) error {
	switch v := val.(type) {
	case string:
		switch {
		case hasControlChar(v, true):
			return NewConfigError(code, "forbidden control char in "+path)
		case !ovrReasonRe.MatchString(path) && urlSchemeRe.MatchString(v):
			return NewConfigError(code, "forbidden URL scheme in "+path)
		case homePathRe.MatchString(v):
			return NewConfigError(code, "forbidden home path in "+path)
		case winDriveRe.MatchString(v):
			return NewConfigError(code, "forbidden drive path in "+path)
		}
	case map[string]any:
		for k, item := range v {
			if hasControlChar(k, true) {
				return NewConfigError(code, fmt.Sprintf("forbidden control char in key %q", k))
			}
			if !allowRepoKeys && ForbiddenConfigKeys[k] {
				return NewConfigError(code, fmt.Sprintf("forbidden key %q", k))
			}
			childAllow := !allowRepoKeys && path == "config" && k == "repos" && v["kind"] == "workspace"
			if err := WalkUntrusted(item, path+"."+k, code, childAllow); err != nil {
				return err
			}
		}
	default:
		if items, ok := asAnySlice(val); ok {
			for idx, item := range items {
				if err := WalkUntrusted(item, path+"["+strconv.Itoa(idx)+"]", code, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateRelSlashList(raw any, name, code string) error {
	return eachSliceItem(raw, name, code, func(item any) error { _, err := ValidateRelSlash(item, name, code); return err })
}

func validateAppsMap(raw any, path, code string) error {
	return eachIdentObject(raw, path, code, func(_ string, em map[string]any) error {
		dicts := []map[string]any{em}
		if rawOpts, exists := em["options"]; exists {
			om, err := requireMap(rawOpts, "o", code)
			if err != nil {
				return err
			}
			dicts = append(dicts, om)
		}
		for _, d := range dicts {
			for mk := range ManifestOnlyKeys {
				if _, exists := d[mk]; exists {
					return NewConfigError(code, mk)
				}
			}
			for k, v := range d {
				if strings.HasSuffix(k, "_globs") && v != nil {
					if err := validateRelSlashList(v, k, code); err != nil {
						return err
					}
				}
				if !AppReservedKeys[k] {
					if rm, ok := v.(map[string]any); ok {
						if globs, exists := rm["globs"]; exists && globs != nil {
							if err := validateRelSlashList(globs, k+".globs", code); err != nil {
								return err
							}
						}
						for rk, rv := range rm {
							if rObj, ok := rv.(map[string]any); ok {
								if globs, exists := rObj["globs"]; exists && globs != nil {
									if err := validateRelSlashList(globs, k+"."+rk+".globs", code); err != nil {
										return err
									}
								}
							}
						}
					}
				}
			}
		}
		return firstErr(
			checkKey(em, "app", false, checkIdent("app", code)),
			checkKey(em, "enabled", false, checkBool("en", code)),
			checkKey(em, "hooks", false, func(x any) error {
				return eachSliceItem(x, "hk", code, func(rawHook any) error {
					hm, err := requireMap(rawHook, "hk", code)
					if err != nil {
						return err
					}
					return firstErr(checkKey(hm, "app", false, checkIdent("a", code)), checkKey(hm, "action", false, checkIdent("ac", code)))
				})
			}),
		)
	})
}

func validateRolesMap(raw any, path, code string) error {
	return eachIdentObject(raw, path, code, func(_ string, rm map[string]any) error {
		return firstErr(checkKey(rm, "enabled", false, checkBool("en", code)), checkKey(rm, "options", false, func(x any) error { _, e := requireMap(x, "o", code); return e }))
	})
}

func rejectRemovedV3GateKey(m map[string]any, code string) error {
	if _, exists := m["pr_gate_required"]; exists {
		return NewConfigError(code, removedV3GateKeyMsg)
	}
	return nil
}

func validateRuleOrOverrideList(raw any, listKey, code string) error {
	return eachSliceItem(raw, listKey, code, func(x any) error {
		xm, err := requireMap(x, listKey, code)
		if err != nil {
			return err
		}
		if _, hasGates := xm["gates"]; hasGates {
			return NewConfigError(code, "gates")
		}
		if err := rejectRemovedV3GateKey(xm, code); err != nil {
			return err
		}
		return firstErr(
			checkKey(xm, "apps", false, func(v any) error { return validateAppsMap(v, listKey, code) }),
			checkKey(xm, "roles", false, func(v any) error { return validateRolesMap(v, listKey, code) }),
			checkKey(xm, "when_all_files_match", false, func(v any) error { return validateRelSlashList(v, "gl", code) }),
		)
	})
}

// ValidateUntrustedFields validates v3 structural fields on an untrusted repo or workspace config map.
func ValidateUntrustedFields(m map[string]any, code string, inheritedVersion *int) error {
	return validateUntrustedFields(m, code, inheritedVersion, false)
}

// ValidatePresetUntrustedFields validates v3 structural fields on an untrusted preset map.
func ValidatePresetUntrustedFields(m map[string]any, code string, inheritedVersion *int) error {
	return validateUntrustedFields(m, code, inheritedVersion, true)
}

func validateUntrustedFields(m map[string]any, code string, inheritedVersion *int, allowPresetGuidance bool) error {
	for lk := range LegacyTopKeys {
		if _, exists := m[lk]; exists {
			return NewConfigError(code, lk)
		}
	}
	if err := rejectRemovedV3GateKey(m, code); err != nil {
		return err
	}
	if !allowPresetGuidance {
		for _, pk := range []string{"replaces_guidance", "suppress_guidance", "preset_type", "folder", "requires_apps", "scope"} {
			if _, exists := m[pk]; exists {
				return NewConfigError(code, "preset-only key: "+pk)
			}
		}
	}
	if err := firstErr(
		checkKey(m, "tags", false, func(v any) error { return ValidateTags(v, code) }),
		checkKey(m, "repo", true, func(v any) error { _, e := ValidateSlug(v, "repo", code); return e }),
		checkKey(m, "default_branch", true, func(v any) error { _, e := ValidateRelSlash(v, "dbr", code); return e }),
		checkKey(m, "allowed_base_branches", false, func(v any) error { _, e := ValidateAllowedBaseBranches(v, code); return e }),
		checkKey(m, "preset_type", false, func(v any) error { _, e := ValidatePresetType(v, code); return e }),
		checkKey(m, "scope", false, func(v any) error {
			s, ok := v.(string)
			if !ok || !ValidScopes[s] {
				return NewConfigError(code, "bad preset scope")
			}
			return nil
		}),
		checkKey(m, "folder", false, func(v any) error { _, e := ValidatePresetFolder(v, code); return e }),
		checkKey(m, "replaces_guidance", false, checkBool("replaces_guidance", code)),
		checkKey(m, "suppress_guidance", false, func(v any) error {
			return eachSliceItem(v, "suppress_guidance", code, func(it any) error {
				_, e := ValidatePresetRefString(it, "suppress_guidance", code)
				return e
			})
		}),
		checkKey(m, "requires_apps", false, func(v any) error {
			return eachSliceItem(v, "requires_apps", code, checkIdent("requires_apps", code))
		}),
		checkKey(m, "roles", false, func(v any) error { return validateRolesMap(v, "roles", code) }),
		checkKey(m, "apps", false, func(v any) error { return validateAppsMap(v, "apps", code) }),
		checkKey(m, "path_rules", false, func(v any) error { return validateRuleOrOverrideList(v, "path_rules", code) }),
		checkKey(m, "overrides", false, func(v any) error { return validateRuleOrOverrideList(v, "overrides", code) }),
		checkKey(m, "presets", false, func(v any) error {
			return eachSliceItem(v, "p", code, func(it any) error {
				pm, err := requireMap(it, "p", code)
				if err != nil {
					return err
				}
				return firstErr(checkIdent("p", code)(pm["name"]), checkKey(pm, "app", true, checkIdent("p", code)))
			})
		}),
	); err != nil {
		return err
	}
	if reposMap, ok := m["repos"].(map[string]any); ok {
		for rk, rv := range reposMap {
			if _, err := ValidateRepoKey(rk, "rk", code); err != nil {
				return err
			}
			if rvm, ok := rv.(map[string]any); ok {
				if err := validateUntrustedFields(rvm, code, inheritedVersion, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ValidateUntrustedRaw validates an untrusted raw configuration object end to end.
func ValidateUntrustedRaw(raw any, code string) (map[string]any, error) {
	m, err := requireMap(raw, "config", code)
	if err != nil {
		return nil, err
	}
	return m, firstErr(WalkUntrusted(m, "config", code, false), ValidateUntrustedFields(m, code, nil))
}

func rejectLocalOverlayPaths(val any, path, code string) error {
	switch v := val.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
			return NewConfigError(code, "forbidden local path in "+path)
		}
	case map[string]any:
		for k, item := range v {
			if err := rejectLocalOverlayPaths(item, path+"."+k, code); err != nil {
				return err
			}
		}
	default:
		if items, ok := asAnySlice(val); ok {
			for idx, item := range items {
				if err := rejectLocalOverlayPaths(item, path+"["+strconv.Itoa(idx)+"]", code); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// HashSessionID returns the lowercase SHA-256 hex digest of sessionID.
func HashSessionID(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])
}

// ParseUTCTimestamp parses a timezone-aware ISO-8601 timestamp and converts it to UTC.
func ParseUTCTimestamp(raw any) (time.Time, error) {
	s, err := requireString(raw, "expires_at", "CONFIG_ERROR")
	if err != nil {
		return time.Time{}, err
	}
	if len(s) > 10 && s[10] == ' ' {
		s = s[:10] + "T" + s[11:]
	}
	if strings.HasSuffix(s, "z") {
		s = s[:len(s)-1] + "Z"
	}
	dt, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, NewConfigError("CONFIG_ERROR", fmt.Sprintf("bad timestamp: %v", raw))
	}
	return dt.UTC(), nil
}

// GlobMatch evaluates path against a slash-normalized glob pattern supporting **.
func GlobMatch(path, pattern string) bool {
	norm := func(s string) string { return leadingDotSlRe.ReplaceAllString(strings.ReplaceAll(s, "\\", "/"), "") }
	var b strings.Builder
	b.WriteByte('^')
	for _, tok := range globTokenRe.FindAllString(norm(pattern), -1) {
		if expanded, ok := globTokenExpand[tok]; ok {
			b.WriteString(expanded)
		} else {
			b.WriteString(regexp.QuoteMeta(tok))
		}
	}
	b.WriteByte('$')
	rx, err := regexp.Compile(b.String())
	return err == nil && rx.MatchString(norm(path))
}

// DeepMerge recursively merges over into a copy of base, concatenating overrides slices.
func DeepMerge(base, over map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		if k == "overrides" {
			if baseList, ok1 := asAnySlice(out[k]); ok1 {
				if overList, ok2 := asAnySlice(v); ok2 {
					out[k] = append(append([]any(nil), baseList...), overList...)
					continue
				}
			}
		}
		if baseMap, ok1 := out[k].(map[string]any); ok1 {
			if overMap, ok2 := v.(map[string]any); ok2 {
				out[k] = DeepMerge(baseMap, overMap)
				continue
			}
		}
		out[k] = v
	}
	return out
}
