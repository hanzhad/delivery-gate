package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// RuntimeEnv holds resolved filesystem paths for delivery-gate home, state, apps, and presets.
type RuntimeEnv struct {
	StateDir   string
	HomeDir    string
	AppsDir    string
	PresetsDir string
}

// ScrubAppEnvOptions configures environment scrubbing for external app subprocesses.
type ScrubAppEnvOptions struct {
	IsPython       bool
	AllowGlobalEnv bool
	EnvAllowlist   []string
	EnvPrefixes    []string
}

var osBaseEnv = map[string]bool{
	"PATH":                   true,
	"PATHEXT":                true,
	"HOME":                   true,
	"USERPROFILE":            true,
	"HOMEDRIVE":              true,
	"HOMEPATH":               true,
	"APPDATA":                true,
	"LOCALAPPDATA":           true,
	"PROGRAMDATA":            true,
	"PROGRAMFILES":           true,
	"PROGRAMFILES(X86)":      true,
	"COMMONPROGRAMFILES":     true,
	"TEMP":                   true,
	"TMP":                    true,
	"TMPDIR":                 true,
	"SYSTEMROOT":             true,
	"SYSTEMDRIVE":            true,
	"WINDIR":                 true,
	"COMSPEC":                true,
	"OS":                     true,
	"NUMBER_OF_PROCESSORS":   true,
	"PROCESSOR_ARCHITECTURE": true,
	"DELIVERY_GATE_HOME":     true,
	"PR_GATE_STATE_DIR":      true,
	"SSH_AUTH_SOCK":          true,
	"XDG_CONFIG_HOME":        true,
	"XDG_DATA_HOME":          true,
	"XDG_CACHE_HOME":         true,
	"XDG_STATE_HOME":         true,
	"HTTP_PROXY":             true,
	"HTTPS_PROXY":            true,
	"NO_PROXY":               true,
	"ALL_PROXY":              true,
	"SSL_CERT_FILE":          true,
	"SSL_CERT_DIR":           true,
	"REQUESTS_CA_BUNDLE":     true,
	"CURL_CA_BUNDLE":         true,
	"NODE_EXTRA_CA_CERTS":    true,
	"LANG":                   true,
	"LC_ALL":                 true,
	"LC_CTYPE":               true,
}

var osBaseEnvPrefixes = []string{"GIT_"}

// OSBaseEnvKeys returns a sorted copy of the default OS environment allowlist.
func OSBaseEnvKeys() []string {
	keys := make([]string, 0, len(osBaseEnv))
	for k := range osBaseEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// DefaultHomeDir returns the default delivery-gate home directory under the user's home.
func DefaultHomeDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ".delivery-gate"
	}
	return filepath.Join(home, ".delivery-gate")
}

func expandHomePath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if trimmed == "~" {
				return filepath.Clean(home)
			}
			return filepath.Clean(filepath.Join(home, trimmed[2:]))
		}
	}
	return filepath.Clean(trimmed)
}

func lookupEnvValue(env map[string]string, key string) string {
	if env == nil {
		return strings.TrimSpace(os.Getenv(key))
	}
	return strings.TrimSpace(env[key])
}

// ResolveHomeDir resolves DELIVERY_GATE_HOME from env or falls back to DefaultHomeDir.
func ResolveHomeDir(env map[string]string) string {
	if val := lookupEnvValue(env, "DELIVERY_GATE_HOME"); val != "" {
		return expandHomePath(val)
	}
	return DefaultHomeDir()
}

// ResolveStateDir resolves PR_GATE_STATE_DIR from env or falls back to <home>/state.
func ResolveStateDir(env map[string]string) string {
	if val := lookupEnvValue(env, "PR_GATE_STATE_DIR"); val != "" {
		return expandHomePath(val)
	}
	return filepath.Join(ResolveHomeDir(env), "state")
}

// ResolveRuntimeEnv resolves home, state, apps, and presets directories from env.
func ResolveRuntimeEnv(env map[string]string) RuntimeEnv {
	homeDir := ResolveHomeDir(env)
	return RuntimeEnv{
		StateDir:   ResolveStateDir(env),
		HomeDir:    homeDir,
		AppsDir:    filepath.Join(homeDir, "apps"),
		PresetsDir: filepath.Join(homeDir, "presets"),
	}
}

// EnsureCleanRuntimeEnv resolves RuntimeEnv and validates any optional global .env under HomeDir.
func EnsureCleanRuntimeEnv(env map[string]string) (RuntimeEnv, error) {
	rtEnv := ResolveRuntimeEnv(env)
	if err := VerifyHomeEnv(rtEnv.HomeDir); err != nil {
		return RuntimeEnv{}, err
	}
	return rtEnv, nil
}

func currentOSEnvMap() map[string]string {
	entries := os.Environ()
	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		if k, v, ok := strings.Cut(entry, "="); ok {
			out[k] = v
		}
	}
	return out
}

func validateEnvNames(raw []string, label string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			return nil, trustErr("TRUST_ERROR", fmt.Sprintf("bad %s:%q", label, item), nil)
		}
		out = append(out, strings.ToUpper(trimmed))
	}
	return out, nil
}

func hasAnyPrefix(value string, prefixes []string) bool {
	for _, pfx := range prefixes {
		if strings.HasPrefix(value, pfx) {
			return true
		}
	}
	return false
}

func isProtectedEnvKey(upperKey string) bool {
	if osBaseEnv[upperKey] || hasAnyPrefix(upperKey, osBaseEnvPrefixes) {
		return true
	}
	switch upperKey {
	case "PYTHONUTF8", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE":
		return true
	default:
		return false
	}
}

// ScrubAppEnv filters environ down to OS base variables, GIT_* prefixes, and manifest-declared allowlists.
func ScrubAppEnv(environ map[string]string, opts ScrubAppEnvOptions) (map[string]string, error) {
	allowNames, err := validateEnvNames(opts.EnvAllowlist, "env_allowlist")
	if err != nil {
		return nil, err
	}
	prefixNames, err := validateEnvNames(opts.EnvPrefixes, "env_prefixes")
	if err != nil {
		return nil, err
	}

	src := environ
	if src == nil {
		src = currentOSEnvMap()
	}

	exact := make(map[string]bool, len(osBaseEnv)+len(allowNames))
	for k := range osBaseEnv {
		exact[k] = true
	}
	for _, k := range allowNames {
		exact[k] = true
	}
	prefixes := make([]string, 0, len(osBaseEnvPrefixes)+len(prefixNames))
	prefixes = append(prefixes, osBaseEnvPrefixes...)
	prefixes = append(prefixes, prefixNames...)

	out := make(map[string]string, len(src)+3)
	for k, v := range src {
		ku := strings.ToUpper(k)
		if exact[ku] || hasAnyPrefix(ku, prefixes) {
			out[k] = v
		}
	}
	out["PYTHONUTF8"] = "1"
	out["PYTHONIOENCODING"] = "utf-8"
	if opts.IsPython {
		out["PYTHONDONTWRITEBYTECODE"] = "1"
	}
	return out, nil
}

func hasWhitespaceOrNull(s string) bool {
	for _, r := range s {
		if r == 0 || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

// LoadRepoEnv reads and filters <projectRoot>/.delivery-gate/.env using manifest allowlists and prefixes.
func LoadRepoEnv(projectRoot string, envAllowlist, envPrefixes []string) (map[string]string, error) {
	allowNames, err := validateEnvNames(envAllowlist, "env_allowlist")
	if err != nil {
		return nil, err
	}
	prefixNames, err := validateEnvNames(envPrefixes, "env_prefixes")
	if err != nil {
		return nil, err
	}

	out := map[string]string{}
	if strings.TrimSpace(projectRoot) == "" || (len(allowNames) == 0 && len(prefixNames) == 0) {
		return out, nil
	}

	cleanRoot := filepath.Clean(projectRoot)
	if core.IsPathLink(cleanRoot) {
		return out, nil
	}
	dgDir := filepath.Join(cleanRoot, ".delivery-gate")
	if core.IsPathLink(dgDir) {
		return out, nil
	}
	dgInfo, err := os.Lstat(dgDir)
	if err != nil || !dgInfo.IsDir() {
		return out, nil
	}
	envPath := filepath.Join(dgDir, ".env")
	if core.IsPathLink(envPath) {
		return out, nil
	}
	envInfo, err := os.Lstat(envPath)
	if err != nil || !envInfo.Mode().IsRegular() {
		return out, nil
	}

	rawBytes, err := os.ReadFile(envPath)
	if err != nil {
		return out, nil
	}

	return parseFilteredEnvBytes(rawBytes, allowNames, prefixNames), nil
}

func parseFilteredEnvBytes(rawBytes []byte, allowNames, prefixNames []string) map[string]string {
	out := map[string]string{}
	exact := make(map[string]bool, len(allowNames))
	for _, k := range allowNames {
		exact[k] = true
	}
	for _, line := range strings.Split(string(rawBytes), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.HasPrefix(s, "export ") {
			s = strings.TrimLeftFunc(s[7:], unicode.IsSpace)
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || hasWhitespaceOrNull(k) {
			continue
		}
		if len(v) >= 2 && v[0] == v[len(v)-1] && (v[0] == '"' || v[0] == '\'') {
			v = v[1 : len(v)-1]
		}
		ku := strings.ToUpper(k)
		if isProtectedEnvKey(ku) {
			continue
		}
		if exact[ku] || hasAnyPrefix(ku, prefixNames) {
			out[k] = v
		}
	}
	return out
}

// LoadGlobalEnv validates and reads filtered keys from <homeDir>/.env for globally-enabled apps.
func LoadGlobalEnv(homeDir string, envAllowlist, envPrefixes []string) (map[string]string, error) {
	allowNames, err := validateEnvNames(envAllowlist, "env_allowlist")
	if err != nil {
		return nil, err
	}
	prefixNames, err := validateEnvNames(envPrefixes, "env_prefixes")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(homeDir) == "" {
		return map[string]string{}, nil
	}
	if err := VerifyHomeEnv(homeDir); err != nil {
		return nil, err
	}
	if len(allowNames) == 0 && len(prefixNames) == 0 {
		return map[string]string{}, nil
	}
	envPath := filepath.Join(homeDir, ".env")
	rawBytes, err := os.ReadFile(envPath)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, trustErr("CONFIG_ERROR", "read global .env:"+envPath, err)
	}
	return parseFilteredEnvBytes(rawBytes, allowNames, prefixNames), nil
}

// BuildAppEnv validates homeDir .env, scrubs OS env, overlays repo .env, and overlays global .env when permitted.
func BuildAppEnv(homeDir, projectRoot string, environ map[string]string, opts ScrubAppEnvOptions) (map[string]string, error) {
	if strings.TrimSpace(homeDir) != "" {
		if err := VerifyHomeEnv(homeDir); err != nil {
			return nil, err
		}
	}
	scrubbed, err := ScrubAppEnv(environ, opts)
	if err != nil {
		return nil, err
	}
	repoEnv, err := LoadRepoEnv(projectRoot, opts.EnvAllowlist, opts.EnvPrefixes)
	if err != nil {
		return nil, err
	}
	for k, v := range repoEnv {
		scrubbed[k] = v
	}
	if opts.AllowGlobalEnv && strings.TrimSpace(homeDir) != "" {
		globalEnv, err := LoadGlobalEnv(homeDir, opts.EnvAllowlist, opts.EnvPrefixes)
		if err != nil {
			return nil, err
		}
		for k, v := range globalEnv {
			scrubbed[k] = v
		}
	}
	return scrubbed, nil
}

// EnvMapToSlice converts an environment map into a sorted slice of KEY=VALUE strings.
func EnvMapToSlice(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

func scanHooksRaw(hooksRaw any, appsOut *[]string) {
	hooks, ok := hooksRaw.([]any)
	if !ok {
		return
	}
	for _, item := range hooks {
		hm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if appName := strings.TrimSpace(strVal(hm["app"])); appName != "" {
			*appsOut = append(*appsOut, appName)
		}
	}
}

func scanRawLayerInto(raw map[string]any, appsOut *[]string, presetsOut *[]core.PresetRef, knownBindings map[string]string) {
	if raw == nil {
		return
	}
	if rawPresets, ok := raw["presets"].([]any); ok {
		for _, item := range rawPresets {
			pm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name := strings.TrimSpace(strVal(pm["name"]))
			if name == "" {
				continue
			}
			app := strings.TrimSpace(strVal(pm["app"]))
			if app == "" {
				app = "local"
			}
			*presetsOut = append(*presetsOut, core.PresetRef{App: app, Name: name})
		}
	}

	if appsMap, ok := raw["apps"].(map[string]any); ok {
		ids := make([]string, 0, len(appsMap))
		for aid := range appsMap {
			ids = append(ids, aid)
		}
		sort.Strings(ids)
		for _, aid := range ids {
			av, ok := appsMap[aid].(map[string]any)
			if !ok {
				continue
			}
			if rawApp := strings.TrimSpace(strVal(av["app"])); rawApp != "" {
				knownBindings[aid] = rawApp
				*appsOut = append(*appsOut, rawApp)
			} else if _, seen := knownBindings[aid]; !seen {
				enabled, hasEnabled := av["enabled"].(bool)
				if !hasEnabled || enabled {
					if trimmedID := strings.TrimSpace(aid); trimmedID != "" {
						*appsOut = append(*appsOut, trimmedID)
					}
				}
			}
			scanHooksRaw(av["hooks"], appsOut)
		}
	}

	for _, section := range []string{"path_rules", "overrides"} {
		items, ok := raw[section].([]any)
		if !ok {
			continue
		}
		for _, item := range items {
			im, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ia, ok := im["apps"].(map[string]any)
			if !ok {
				continue
			}
			ids := make([]string, 0, len(ia))
			for aid := range ia {
				ids = append(ids, aid)
			}
			sort.Strings(ids)
			for _, aid := range ids {
				av, ok := ia[aid].(map[string]any)
				if !ok {
					continue
				}
				if appName := strings.TrimSpace(strVal(av["app"])); appName != "" {
					*appsOut = append(*appsOut, appName)
				}
				scanHooksRaw(av["hooks"], appsOut)
			}
		}
	}

	if strVal(raw["kind"]) == "workspace" {
		if repos, ok := raw["repos"].(map[string]any); ok {
			keys := make([]string, 0, len(repos))
			for rk := range repos {
				keys = append(keys, rk)
			}
			sort.Strings(keys)
			for _, rk := range keys {
				if rv, ok := repos[rk].(map[string]any); ok {
					scanRawLayerInto(rv, appsOut, presetsOut, knownBindings)
				}
			}
		}
	}
}

// ScanRawLayer extracts referenced app identifiers and preset references from an untrusted config layer.
func ScanRawLayer(raw map[string]any, knownBindings map[string]string) ([]string, []core.PresetRef) {
	kb := knownBindings
	if kb == nil {
		kb = map[string]string{}
	}
	var apps []string
	var presets []core.PresetRef
	scanRawLayerInto(raw, &apps, &presets, kb)
	return apps, presets
}
