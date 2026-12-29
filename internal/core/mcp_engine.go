package core

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	hex64WordRe = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)

	// ReservedMCPTools lists built-in MCP tool names that adapter tools cannot shadow.
	ReservedMCPTools = map[string]bool{
		"pr_gate_status": true, "gate_config_get": true,
		"gate_merge": true, "gate_config_set": true, "gate_override_set": true,
	}
)

// MCPAdapterBundle holds per-request adapter instances created by an AdapterFactory.
type MCPAdapterBundle struct {
	Forge                 ForgePort
	Workspace             WorkspacePort
	Trackers              []TrackerPort
	Reviewers             []ReviewerPort
	ActionResolver        HookActionResolver
	CollectReviewerHealth func(ctx context.Context, cfg ProjectConfig) map[string]any
	CollectTrackerHealth  func(ctx context.Context, cfg ProjectConfig) map[string]any
	Close                 func()
}

// MCPRequestScope supplies per-call callbacks scoped to a single CallTool invocation.
type MCPRequestScope struct {
	ConfigLoader       func(projectRoot string) (ProjectConfig, error)
	GlobalConfigLoader func() (ProjectConfig, error)
	GlobalConfigSaver  func(raw map[string]any) (ProjectConfig, error)
	AdapterFactory     func(cfg ProjectConfig) (*MCPAdapterBundle, error)
	PresetLoader       PresetLoader
	AppManifestLoader  AppManifestLoader
	ActionResolver     HookActionResolver
	AdapterToolRunner  func(ctx context.Context, tool AdapterMCPTool, args map[string]any, sessionID *string) (map[string]any, error)
	AdapterCaller      func(ctx context.Context, app, action string, args map[string]any, sessionID string) (map[string]any, error)
}

// MCPServerOptions configures an MCPServer instance.
type MCPServerOptions struct {
	Mode                   ToolMode
	ProjectRoot, SessionID string
	ServerVersion          string
	Config                 *ProjectConfig
	Workspace              WorkspacePort
	Forge                  ForgePort
	State                  *StateStore
	ConfigLoader           func(projectRoot string) (ProjectConfig, error)
	GlobalConfigLoader     func() (ProjectConfig, error)
	GlobalConfigSaver      func(raw map[string]any) (ProjectConfig, error)
	AdapterFactory         func(cfg ProjectConfig) (*MCPAdapterBundle, error)
	PresetLoader           PresetLoader
	AppManifestLoader      AppManifestLoader
	ActionResolver         HookActionResolver
	SensitiveKeys          []string
	AdapterTools           []AdapterMCPTool
	AdapterToolRunner      func(ctx context.Context, tool AdapterMCPTool, args map[string]any, sessionID *string) (map[string]any, error)
	AdapterCaller          func(ctx context.Context, app, action string, args map[string]any, sessionID string) (map[string]any, error)
	RequestScopeFactory    func(ctx context.Context) (MCPRequestScope, func(), error)
	Now                    *time.Time
}

// MCPServer dispatches mode-scoped gate MCP tools with redaction and session binding.
type MCPServer struct {
	Mode                           ToolMode
	SessionID, serverVersion, root string
	cfg                            *ProjectConfig
	ws                             WorkspacePort
	fg                             ForgePort
	st                             *StateStore
	cfgLoader                      func(string) (ProjectConfig, error)
	globalCfgLoader                func() (ProjectConfig, error)
	globalCfgSaver                 func(map[string]any) (ProjectConfig, error)
	adapterFactory                 func(ProjectConfig) (*MCPAdapterBundle, error)
	presetLoader                   PresetLoader
	manifestLoader                 AppManifestLoader
	actionResolver                 HookActionResolver
	sensitiveKeys                  map[string]bool
	sensitiveRe                    *regexp.Regexp
	adapterTools                   map[string]AdapterMCPTool
	adapterOrder                   []string
	adapterRunner                  func(context.Context, AdapterMCPTool, map[string]any, *string) (map[string]any, error)
	requestScopeFactory            func(context.Context) (MCPRequestScope, func(), error)
	now                            *time.Time
}

func mcpToolDefOptionalRoot(name string, props map[string]any, required ...string) map[string]any {
	allProps := copyMap(props)
	allProps["project_root"] = map[string]any{"type": "string", "description": "Absolute path to the repository root containing .delivery-gate/config.json"}
	req := make([]string, len(required))
	copy(req, required)
	return map[string]any{
		"name": name, "description": name,
		"inputSchema": map[string]any{
			"type": "object", "properties": allProps,
			"required": req, "additionalProperties": false,
		},
	}
}

func mcpToolDef(name string, props map[string]any, required ...string) map[string]any {
	return mcpToolDefOptionalRoot(name, props, append([]string{"project_root"}, required...)...)
}

func builtInMCPTools(mode ToolMode) []map[string]any {
	s, i, o := map[string]any{"type": "string"}, map[string]any{"type": "integer"}, map[string]any{"type": "object"}
	if mode == ToolModeRO {
		return []map[string]any{
			mcpToolDef("pr_gate_status", map[string]any{"pr": i, "repo": s, "session": s, "workspace_id": s}, "pr"),
			mcpToolDefOptionalRoot("gate_config_get", map[string]any{"scope": map[string]any{"type": "string", "enum": []string{"project", "global"}}, "repo": s, "pr": i, "task": s, "session": s, "files": map[string]any{"type": "array", "items": s}}),
		}
	}
	return []map[string]any{
		mcpToolDef("gate_merge", map[string]any{
			"pr": i, "repo": s, "expected_head_sha": s, "session": s, "workspace_id": s,
			"confirm_owner": map[string]any{"type": "boolean", "default": false},
		}, "pr"),
		mcpToolDefOptionalRoot("gate_config_set", map[string]any{"scope": map[string]any{"type": "string", "enum": []string{"project", "global"}}, "config": o}, "config"),
		mcpToolDef("gate_override_set", map[string]any{"override": o, "session": s}, "override"),
	}
}

func builtInToolExists(mode ToolMode, name string) bool {
	if mode == ToolModeRO {
		return name == "pr_gate_status" || name == "gate_config_get"
	}
	return name == "gate_merge" || name == "gate_config_set" || name == "gate_override_set"
}

// NewMCPServer constructs a mode-scoped MCPServer.
func NewMCPServer(opts MCPServerOptions) (*MCPServer, error) {
	mode := opts.Mode
	if mode == "" {
		mode = ToolModeRO
	}
	if mode != ToolModeRO && mode != ToolModeRW {
		return nil, fmt.Errorf("invalid mode: %s", mode)
	}
	root := strings.TrimSpace(opts.ProjectRoot)
	if root == "" && opts.Config != nil {
		root = opts.Config.ProjectRoot
	}
	loader := opts.ConfigLoader
	if loader == nil {
		if opts.Config != nil {
			cfgCopy := *opts.Config
			loader = func(string) (ProjectConfig, error) { return cfgCopy, nil }
		} else {
			pOpts := ParseOptions{PresetLoader: opts.PresetLoader, AppManifestLoader: opts.AppManifestLoader, Now: opts.Now}
			loader = func(r string) (ProjectConfig, error) { return LoadConfig(r, pOpts) }
		}
	}
	sk := map[string]bool{}
	var skList []string
	for _, k := range opts.SensitiveKeys {
		if t := strings.ToLower(strings.TrimSpace(k)); t != "" && !sk[t] {
			sk[t] = true
			skList = append(skList, regexp.QuoteMeta(t))
		}
	}
	var skr *regexp.Regexp
	if len(skList) > 0 {
		sort.Strings(skList)
		skr = regexp.MustCompile(`(?i)(["']?(?:` + strings.Join(skList, "|") + `)["']?\s*[:=]\s*["']?)([^\s"',}]+)(["']?)`)
	}
	byMode, order, err := registerAdapterTools(mode, opts.AdapterTools)
	if err != nil {
		return nil, err
	}
	runner := opts.AdapterToolRunner
	if runner == nil && opts.AdapterCaller != nil {
		caller := opts.AdapterCaller
		runner = func(ctx context.Context, t AdapterMCPTool, args map[string]any, sess *string) (map[string]any, error) {
			return caller(ctx, t.App, t.Action, args, derefStr(sess))
		}
	}
	return &MCPServer{
		Mode: mode, SessionID: opts.SessionID, serverVersion: firstNonEmpty(strings.TrimSpace(opts.ServerVersion), "3.0.0"),
		root: root, cfg: opts.Config, ws: opts.Workspace, fg: opts.Forge, st: opts.State,
		cfgLoader: loader, globalCfgLoader: opts.GlobalConfigLoader, globalCfgSaver: opts.GlobalConfigSaver, adapterFactory: opts.AdapterFactory, presetLoader: opts.PresetLoader,
		manifestLoader: opts.AppManifestLoader, actionResolver: opts.ActionResolver,
		sensitiveKeys: sk, sensitiveRe: skr, adapterTools: byMode, adapterOrder: order, adapterRunner: runner, requestScopeFactory: opts.RequestScopeFactory, now: opts.Now,
	}, nil
}

func (s *MCPServer) applyRequestScope(sc MCPRequestScope) *MCPServer {
	c := *s
	if sc.ConfigLoader != nil {
		c.cfg, c.cfgLoader = nil, sc.ConfigLoader
	}
	if sc.GlobalConfigLoader != nil {
		c.globalCfgLoader = sc.GlobalConfigLoader
	}
	if sc.GlobalConfigSaver != nil {
		c.globalCfgSaver = sc.GlobalConfigSaver
	}
	if sc.AdapterFactory != nil {
		c.adapterFactory = sc.AdapterFactory
	}
	if sc.PresetLoader != nil {
		c.presetLoader = sc.PresetLoader
	}
	if sc.AppManifestLoader != nil {
		c.manifestLoader = sc.AppManifestLoader
	}
	if sc.ActionResolver != nil {
		c.actionResolver = sc.ActionResolver
	}
	if sc.AdapterToolRunner != nil {
		c.adapterRunner = sc.AdapterToolRunner
	} else if sc.AdapterCaller != nil {
		caller := sc.AdapterCaller
		c.adapterRunner = func(ctx context.Context, t AdapterMCPTool, args map[string]any, sess *string) (map[string]any, error) {
			return caller(ctx, t.App, t.Action, args, derefStr(sess))
		}
	}
	return &c
}

// ListTools returns JSON-schema descriptors for built-in and adapter tools in this server mode.
func (s *MCPServer) ListTools() []map[string]any {
	out := builtInMCPTools(s.Mode)
	for _, name := range s.adapterOrder {
		t := s.adapterTools[name]
		out = append(out, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": adapterToolInputSchema(t.InputSchema)})
	}
	return out
}

func mcpErr(code, msg string) map[string]any {
	return map[string]any{"ok": false, "code": code, "error": msg}
}

func (s *MCPServer) redactStr(text string) string {
	if s.sensitiveRe != nil {
		text = s.sensitiveRe.ReplaceAllString(text, `${1}[REDACTED]${3}`)
	}
	return hex64WordRe.ReplaceAllString(text, "[REDACTED]")
}

func (s *MCPServer) redactVal(v any) any {
	switch x := v.(type) {
	case string:
		return s.redactStr(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if s.sensitiveKeys[strings.ToLower(strings.TrimSpace(k))] {
				out[k] = "[REDACTED]"
			} else {
				out[k] = s.redactVal(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = s.redactVal(item)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, item := range x {
			out[i] = s.redactStr(item)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(x))
		for i, item := range x {
			out[i], _ = s.redactVal(item).(map[string]any)
		}
		return out
	}
	return v
}

func hasSensitiveArg(v any, keys map[string]bool) string {
	if len(keys) == 0 {
		return ""
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if keys[strings.ToLower(strings.TrimSpace(k))] {
				return k
			}
			if hit := hasSensitiveArg(val, keys); hit != "" {
				return hit
			}
		}
	case []any:
		for _, item := range x {
			if hit := hasSensitiveArg(item, keys); hit != "" {
				return hit
			}
		}
	}
	return ""
}

func toStrSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func resolveConfigScope(a map[string]any) (string, error) {
	scope := "project"
	if raw, ok := a["scope"]; ok && raw != nil {
		sv, isStr := raw.(string)
		if !isStr {
			return "", NewConfigError("INVALID_ARGS", "scope must be a string")
		}
		if trimmed := strings.ToLower(strings.TrimSpace(sv)); trimmed != "" {
			scope = trimmed
		}
	}
	if scope != "project" && scope != "global" {
		return "", NewConfigError("INVALID_ARGS", "scope must be 'project' or 'global'")
	}
	if scope == "global" {
		if pr, ok := a["project_root"].(string); ok && strings.TrimSpace(pr) != "" {
			return "", NewConfigError("INVALID_ARGS", "scope 'global' conflicts with project_root")
		}
	}
	return scope, nil
}

func (s *MCPServer) reqRoot(a map[string]any) (string, error) {
	if pr, ok := a["project_root"].(string); ok && strings.TrimSpace(pr) != "" {
		return filepath.Clean(strings.TrimSpace(pr)), nil
	}
	if s.root != "" {
		return filepath.Clean(s.root), nil
	}
	return "", NewConfigError("CONFIG_ERROR", "project_root is required")
}

func (s *MCPServer) loadContext(a map[string]any) (string, ProjectConfig, *MCPAdapterBundle, error) {
	rt, err := s.reqRoot(a)
	if err != nil {
		return "", ProjectConfig{}, nil, err
	}
	var cfg ProjectConfig
	if s.cfg != nil && filepath.Clean(s.cfg.ProjectRoot) == rt {
		cfg = *s.cfg
	} else if cfg, err = s.cfgLoader(rt); err != nil {
		return "", ProjectConfig{}, nil, err
	}
	if rp, _ := a["repo"].(string); strings.TrimSpace(rp) != "" && cfg.Repo != strings.TrimSpace(rp) {
		return "", ProjectConfig{}, nil, NewConfigError("CONFIG_ERROR", fmt.Sprintf("repo mismatch: requested '%s' but project_root '%s' is '%s'", rp, rt, cfg.Repo))
	}
	var bundle *MCPAdapterBundle
	if s.adapterFactory != nil {
		if bundle, err = s.adapterFactory(cfg); err != nil {
			return "", ProjectConfig{}, nil, err
		}
	}
	return rt, cfg, bundle, nil
}

func errCodeOf(err error) string {
	var ce *ConfigError
	if errors.As(err, &ce) && ce.Code != "" {
		return ce.Code
	}
	return "ERROR"
}

func parseIntArg(a map[string]any, keys ...string) (int, bool) {
	for _, k := range keys {
		if v, exists := a[k]; exists && v != nil {
			if n, ok := asInt(v); ok {
				return n, true
			}
		}
	}
	return 0, false
}

func strArg(a map[string]any, key string) string { v, _ := a[key].(string); return v }
func optStrArg(a map[string]any, key string) *string {
	if v, ok := a[key].(string); ok {
		return &v
	}
	return nil
}

// CallTool executes a built-in gate MCP tool call with redaction and session checks.
func (s *MCPServer) CallTool(ctx context.Context, name string, arguments map[string]any) map[string]any {
	a := arguments
	if a == nil {
		a = map[string]any{}
	}
	if hit := hasSensitiveArg(a, s.sensitiveKeys); hit != "" {
		return mcpErr("FORBIDDEN_ARG", "forbidden argument: "+hit)
	}
	_, isAdapter := s.adapterTools[name]
	if !builtInToolExists(s.Mode, name) && !isAdapter {
		return mcpErr("UNKNOWN_TOOL", fmt.Sprintf("unknown tool '%s'", name))
	}

	bound, rawSess := strings.TrimSpace(s.SessionID), ""
	if v, ok := a["session"]; ok && v != nil {
		rawSess = strings.TrimSpace(fmt.Sprint(v))
	}
	var sessPtr *string
	if (name == "gate_merge" || name == "gate_override_set") && bound != "" {
		if rawSess != "" && rawSess != bound {
			return mcpErr("SESSION_MISMATCH", fmt.Sprintf("foreign session '%s'", rawSess))
		}
		if name == "gate_override_set" {
			if ov, ok := a["override"].(map[string]any); ok {
				if sc, ok := ov["scope"].(map[string]any); ok {
					if osStr, _ := sc["session"].(string); strings.TrimSpace(osStr) != "" && strings.TrimSpace(osStr) != bound {
						return mcpErr("SESSION_MISMATCH", fmt.Sprintf("foreign session '%s'", strings.TrimSpace(osStr)))
					}
					if ohStr, _ := sc["session_sha256"].(string); strings.TrimSpace(ohStr) != "" && !strings.EqualFold(strings.TrimSpace(ohStr), HashSessionID(bound)) {
						return mcpErr("SESSION_MISMATCH", "foreign session_sha256")
					}
				}
			}
		}
		b := bound
		sessPtr = &b
	} else if sVal := firstNonEmpty(rawSess, bound); sVal != "" {
		sessPtr = &sVal
	}

	if s.requestScopeFactory != nil {
		sc, cleanup, err := s.requestScopeFactory(ctx)
		if err != nil {
			return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
		}
		if cleanup != nil {
			defer cleanup()
		}
		s = s.applyRequestScope(sc)
	}
	if isAdapter {
		return s.callAdapterTool(ctx, s.adapterTools[name], a, sessPtr)
	}
	if name == "gate_config_get" {
		scope, err := resolveConfigScope(a)
		if err != nil {
			return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
		}
		if scope == "global" {
			if s.globalCfgLoader == nil {
				return mcpErr("NOT_SUPPORTED", "global config loader not configured")
			}
			cfg, err := s.globalCfgLoader()
			if err != nil {
				return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
			}
			return s.handleConfigGet(ctx, cfg, nil, a, sessPtr)
		}
		return s.handleReadOrMerge(ctx, name, a, sessPtr)
	}
	if name == "pr_gate_status" || name == "gate_merge" {
		return s.handleReadOrMerge(ctx, name, a, sessPtr)
	}
	if name == "gate_config_set" {
		scope, err := resolveConfigScope(a)
		if err != nil {
			return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
		}
		rawCfg, ok := a["config"].(map[string]any)
		if !ok {
			return mcpErr("ERROR", "config must be an object")
		}
		if scope == "global" {
			if s.globalCfgSaver == nil {
				return mcpErr("NOT_SUPPORTED", "global config saver not configured")
			}
			cfg, err := s.globalCfgSaver(rawCfg)
			if err != nil {
				return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
			}
			return map[string]any{"ok": true, "scope": "global", "config": ConfigToDict(cfg)}
		}
		rt, err := s.reqRoot(a)
		if err != nil {
			return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
		}
		pOpts := ParseOptions{PresetLoader: s.presetLoader, AppManifestLoader: s.manifestLoader, Now: s.now}
		cfg, err := WriteConfig(rt, rawCfg, pOpts)
		if err != nil {
			return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
		}
		cfgDict := ConfigToDict(cfg)
		if cfg.Kind == ProjectKindWorkspace {
			if repos, ok := rawCfg["repos"].(map[string]any); ok {
				cfgDict["repos"] = DeepMerge(nil, repos)
			}
		}
		return map[string]any{"ok": true, "project_root": cfg.ProjectRoot, "config": cfgDict}
	}
	rt, err := s.reqRoot(a)
	if err != nil {
		return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
	}
	pOpts := ParseOptions{PresetLoader: s.presetLoader, AppManifestLoader: s.manifestLoader, Now: s.now}
	rawOvr, ok := a["override"].(map[string]any)
	if !ok {
		return mcpErr("ERROR", "override must be an object")
	}
	ovr, err := AddOverride(rt, rawOvr, sessPtr, pOpts)
	if err != nil {
		return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
	}
	return map[string]any{"ok": true, "override": OverrideToDict(ovr)}
}

func (s *MCPServer) handleReadOrMerge(ctx context.Context, name string, a map[string]any, sessPtr *string) map[string]any {
	_, cfg, bundle, err := s.loadContext(a)
	if err != nil {
		return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
	}
	if bundle != nil && bundle.Close != nil {
		defer bundle.Close()
	}
	if name == "gate_config_get" {
		return s.handleConfigGet(ctx, cfg, bundle, a, sessPtr)
	}
	fg, ws, ar := s.fg, s.ws, s.actionResolver
	var trs []TrackerPort
	var rvs []ReviewerPort
	if bundle != nil {
		if fg == nil {
			fg = bundle.Forge
		}
		if ws == nil {
			ws = bundle.Workspace
		}
		if ar == nil {
			ar = bundle.ActionResolver
		}
		trs, rvs = bundle.Trackers, bundle.Reviewers
	}
	if fg == nil {
		return mcpErr("ERROR", "no forge")
	}
	prNum, ok := parseIntArg(a, "pr", "pr_number")
	if !ok {
		return mcpErr("ERROR", "missing pr")
	}
	rp, wid := firstNonEmpty(strings.TrimSpace(strArg(a, "repo")), cfg.Repo), strArg(a, "workspace_id")
	if name == "pr_gate_status" {
		snap, err := fg.FetchPRSnapshot(ctx, rp, prNum)
		if err != nil {
			return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
		}
		v := DecidePRGate(ctx, snap, cfg, GateEvalOptions{
			Forge: fg, State: s.st, Trackers: trs, Reviewers: rvs, Workspace: ws,
			SessionID: sessPtr, WorkspaceID: wid, ReadOnly: true, ActionResolver: ar, Now: s.now,
		})
		return map[string]any{
			"ok": v.ExitCode == 0, "exit_code": v.ExitCode, "status": v.Status,
			"allow_admin": v.AllowAdmin, "reason": s.redactStr(v.Reason), "details": s.redactVal(copyMap(v.Details)),
		}
	}
	confirmOwner := false
	if rawC, exists := a["confirm_owner"]; exists && rawC != nil {
		b, ok := rawC.(bool)
		if !ok {
			return mcpErr("ERROR", "confirm_owner must be boolean")
		}
		confirmOwner = b
	}
	if confirmOwner && strings.TrimSpace(derefStr(sessPtr)) == "" {
		return mcpErr("MISSING_SESSION", "confirm_owner requires session")
	}
	if s.st == nil {
		return mcpErr("ERROR", "no state")
	}
	expSHA := optStrArg(a, "expected_head_sha")
	prSnap, err := fg.FetchPRSnapshot(ctx, rp, prNum)
	if err != nil {
		return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
	}
	if expSHA != nil && !strings.EqualFold(prSnap.HeadSHA, strings.TrimSpace(*expSHA)) {
		return map[string]any{
			"ok": false, "exit_code": 6, "status": "HEAD_DRIFTED", "allow_admin": false,
			"reason":  fmt.Sprintf("%s->%s", *expSHA, prSnap.HeadSHA),
			"details": map[string]any{"expected_head_sha": *expSHA, "actual_head_sha": prSnap.HeadSHA},
		}
	}
	headToUse := prSnap.HeadSHA
	if expSHA != nil {
		headToUse = *expSHA
	}
	v := MergePR(ctx, rp, prNum, cfg, MergePROptions{
		GateEvalOptions: GateEvalOptions{
			Forge: fg, State: s.st, Trackers: trs, Reviewers: rvs, Workspace: ws,
			SessionID: sessPtr, WorkspaceID: wid, ActionResolver: ar, ConfirmOwner: confirmOwner, Now: s.now,
		},
		ExpectedHeadSHA: &headToUse,
	})
	details, _ := s.redactVal(copyMap(v.Details)).(map[string]any)
	resp := map[string]any{
		"ok": v.ExitCode == 0, "exit_code": v.ExitCode, "status": v.Status,
		"allow_admin": v.AllowAdmin, "reason": s.redactStr(v.Reason), "details": details,
	}
	return resp
}

func (s *MCPServer) handleConfigGet(ctx context.Context, cfg ProjectConfig, bundle *MCPAdapterBundle, a map[string]any, sessPtr *string) map[string]any {
	var prPtr *int
	if n, ok := parseIntArg(a, "pr"); ok {
		prPtr = &n
	}
	eff, meta, err := ResolveEffectiveConfig(ctx, cfg, ResolveOptions{
		ChangedFiles: toStrSlice(a["files"]), PRNumber: prPtr, TaskID: optStrArg(a, "task"), SessionID: sessPtr, Now: s.now,
	})
	if err != nil {
		return mcpErr(errCodeOf(err), s.redactStr(err.Error()))
	}
	h, th := map[string]any{}, map[string]any{}
	if bundle != nil {
		if bundle.CollectReviewerHealth != nil {
			h = bundle.CollectReviewerHealth(ctx, eff)
		}
		if bundle.CollectTrackerHealth != nil {
			th = bundle.CollectTrackerHealth(ctx, eff)
		}
	}
	effApps := make([]map[string]any, len(eff.Apps))
	for i, b := range eff.Apps {
		effApps[i] = AppBindingToDict(b)
	}
	presets := make([]map[string]any, len(eff.Presets))
	for i, p := range eff.Presets {
		presets[i] = map[string]any{"app": p.App, "name": p.Name}
	}
	allowedBases := make([]string, len(eff.AllowedBaseBranches))
	copy(allowedBases, eff.AllowedBaseBranches)
	out := map[string]any{
		"ok": true, "project_root": cfg.ProjectRoot, "config": ConfigToDict(cfg),
		"resolved": true, "version": eff.Version, "kind": string(eff.Kind),
		"repo": eff.Repo, "default_branch": eff.DefaultBranch,
		"allowed_base_branches": allowedBases,
		"presets": presets, "effective_apps": effApps, "effective_roles": EffectiveRolesDict(eff),
		"reviewer_health": h, "tracker_health": th,
	}
	for k, v := range meta {
		out[k] = v
	}
	for k, v := range h {
		out[k] = v
	}
	return out
}
