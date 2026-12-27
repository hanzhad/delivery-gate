package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

const (
	guardStopStatusTimeout = 3 * time.Second
	gitHeadBranchTimeout   = 500 * time.Millisecond
)

var guardWritableRootsTimeout = 1500 * time.Millisecond

func hasGitSegment(segs [][]string) bool {
	for _, seg := range segs {
		if len(seg) > 0 && normCmdName(seg[0]) == "git" {
			return true
		}
	}
	return false
}

func resolveGitHeadBranch(ctx context.Context, cwd string) string {
	dir := strings.TrimSpace(cwd)
	if dir == "" {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tCtx, cancel := context.WithTimeout(ctx, gitHeadBranchTimeout)
	defer cancel()
	cmd := exec.CommandContext(tCtx, "git", "-C", dir, "symbolic-ref", "--quiet", "--short", "HEAD")
	configureSubprocess(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

type guardMeta struct {
	protectedPaths, mcpToolSuffixes, mutatingTools, coordinatorBlocked []string
	execTools, sensitiveKeys, protectedEnvVars, readOnlyTools, workspaceIDKeys, repoKeys []string
	mcpWrappers                                                        []core.MCPWrapperSpec
	payloadMapping, responseMapping                                    map[string]any
}

func appendMCPWrapperUnique(dst []core.MCPWrapperSpec, spec core.MCPWrapperSpec) []core.MCPWrapperSpec {
	spec.Tool = strings.TrimSpace(spec.Tool)
	if spec.Tool == "" || len(spec.NameKeys) == 0 || len(spec.ArgsKeys) == 0 {
		return dst
	}
	for i := range dst {
		if dst[i].Tool == spec.Tool {
			for _, nk := range spec.NameKeys {
				if s := strings.TrimSpace(nk); s != "" && !slices.Contains(dst[i].NameKeys, s) {
					dst[i].NameKeys = append(dst[i].NameKeys, s)
				}
			}
			for _, ak := range spec.ArgsKeys {
				if s := strings.TrimSpace(ak); s != "" && !slices.Contains(dst[i].ArgsKeys, s) {
					dst[i].ArgsKeys = append(dst[i].ArgsKeys, s)
				}
			}
			return dst
		}
	}
	return append(dst, spec)
}

func loadGlobalGuardMeta(homeDir string, harnessOnly bool) (guardMeta, error) {
	gm := guardMeta{payloadMapping: map[string]any{}, responseMapping: map[string]any{}}
	reg := NewAppRegistry(AppRegistryOptions{HomeDir: homeDir, GuardOnly: true})
	defer reg.Close()
	if sk, err := reg.CollectSensitiveKeys(); err == nil {
		gm.sensitiveKeys = sk
	}
	lk, err := ReadAppsLock(homeDir)
	if err != nil {
		return gm, err
	}
	appsMap, _ := lk["apps"].(map[string]any)
	names := make([]string, 0, len(appsMap))
	for k := range appsMap {
		names = append(names, k)
	}
	sort.Strings(names)
	addU := func(dst *[]string, items []string) {
		for _, it := range items {
			if s := strings.TrimSpace(it); s != "" && !slices.Contains(*dst, s) {
				*dst = append(*dst, s)
			}
		}
	}
	for _, an := range names {
		mf, mErr := LoadVerifiedAppManifest(homeDir, an, lk)
		if mErr != nil {
			var te *TrustError
			if errors.As(mErr, &te) && te.Code == "TAMPER_DETECTED" {
				return gm, mErr
			}
			continue
		}
		if harnessOnly && !slices.Contains(asStrSliceRT(mf["provides"]), "harness") {
			continue
		}
		for _, rawMT := range asAnySliceRT(mf["mcp_tools"]) {
			if mt, ok := rawMT.(map[string]any); ok {
				addU(&gm.mcpToolSuffixes, []string{strVal(mt["name"])})
			}
		}
		gd, _ := mf["guard"].(map[string]any)
		if gd == nil {
			continue
		}
		addU(&gm.protectedPaths, asStrSliceRT(gd["protected_paths"]))
		addU(&gm.mcpToolSuffixes, asStrSliceRT(gd["mcp_tool_suffixes"]))
		addU(&gm.mutatingTools, asStrSliceRT(gd["mutating_tools"]))
		addU(&gm.coordinatorBlocked, asStrSliceRT(gd["coordinator_blocked_tools"]))
		addU(&gm.execTools, asStrSliceRT(gd["exec_tools"]))
		addU(&gm.sensitiveKeys, asStrSliceRT(gd["sensitive_keys"]))
		addU(&gm.protectedEnvVars, asStrSliceRT(gd["protected_env_vars"]))
		addU(&gm.readOnlyTools, asStrSliceRT(gd["ro_tools"]))
		addU(&gm.readOnlyTools, asStrSliceRT(gd["read_only_tools"]))
		for _, rawW := range asAnySliceRT(gd["mcp_wrappers"]) {
			if wm, ok := rawW.(map[string]any); ok {
				gm.mcpWrappers = appendMCPWrapperUnique(gm.mcpWrappers, core.MCPWrapperSpec{
					Tool:     strVal(wm["tool"]),
					NameKeys: asStrSliceRT(wm["name_keys"]),
					ArgsKeys: asStrSliceRT(wm["args_keys"]),
				})
			}
		}
		if pm, ok := gd["payload_mapping"].(map[string]any); ok {
			gm.payloadMapping = mergeGuardMappingMap(gm.payloadMapping, pm)
		}
		if rm, ok := gd["response_mapping"].(map[string]any); ok {
			gm.responseMapping = mergeGuardMappingMap(gm.responseMapping, rm)
		}
	}
	for _, spec := range legacyMCPWrappersFromPayloadMapping(gm.payloadMapping) {
		gm.mcpWrappers = appendMCPWrapperUnique(gm.mcpWrappers, spec)
	}
	gm.workspaceIDKeys = guardPayloadKeys(gm.payloadMapping, "workspace_id")
	gm.repoKeys = guardPayloadKeys(gm.payloadMapping, "repo")
	if rd, err := ResolveRulesDir(homeDir); err == nil && rd != "" {
		addU(&gm.protectedPaths, []string{rd})
	}
	return gm, nil
}

func extractWSID(pay, toolArgs, evalArgs map[string]any, keys []string) string {
	for _, k := range append([]string{"workspace_id"}, keys...) {
		if v := firstNonEmptyRT(strings.TrimSpace(strVal(pay[k])), strings.TrimSpace(strVal(evalArgs[k])), strings.TrimSpace(strVal(toolArgs[k]))); v != "" {
			return v
		}
	}
	return ""
}

func isRepoSlugSeg(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func normalizeRepoSlug(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n\\") {
		return ""
	}
	fromURL := false
	for _, pfx := range []string{"https://", "http://", "ssh://"} {
		if len(s) > len(pfx) && strings.EqualFold(s[:len(pfx)], pfx) {
			rest := s[len(pfx):]
			slash := strings.IndexByte(rest, '/')
			if slash <= 0 {
				return ""
			}
			s, fromURL = strings.TrimPrefix(rest[slash+1:], "/"), true
			break
		}
	}
	if !fromURL && strings.HasPrefix(s, "git@") {
		if colon := strings.IndexByte(s, ':'); colon > 4 {
			s, fromURL = s[colon+1:], true
		} else {
			return ""
		}
	}
	if fromURL {
		s = strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
	}
	if strings.HasPrefix(s, "/") || strings.Contains(s, ":") {
		return ""
	}
	owner, repo, ok := strings.Cut(s, "/")
	if !ok || strings.Contains(repo, "/") || !isRepoSlugSeg(owner) || !isRepoSlugSeg(repo) {
		return ""
	}
	return owner + "/" + repo
}

func extractArgRepo(pay, toolArgs, evalArgs map[string]any, keys []string) string {
	repoKeys := append([]string{"repo"}, keys...)
	checkMap := func(m map[string]any) string {
		if m == nil {
			return ""
		}
		for _, k := range repoKeys {
			if slug := normalizeRepoSlug(strVal(m[k])); slug != "" {
				return slug
			}
		}
		return ""
	}
	if slug := checkMap(evalArgs); slug != "" {
		return slug
	}
	if slug := checkMap(toolArgs); slug != "" {
		return slug
	}
	return checkMap(pay)
}

func staticWritableRoots(cfg *core.ProjectConfig, env RuntimeEnv) []string {
	var roots []string
	if cfg == nil {
		return roots
	}
	for _, b := range cfg.Apps {
		if !b.Enabled || b.Options == nil {
			continue
		}
		for _, wr := range asStrSliceRT(b.Options["writable_roots"]) {
			if s := strings.TrimSpace(wr); s != "" && !slices.Contains(roots, s) {
				roots = append(roots, s)
			}
		}
	}
	return roots
}

type contextWritableRoots interface {
	WritableRootsContext(ctx context.Context, projectRoot string) []string
}

func queryWorkspaceWritableRoots(ctx context.Context, ws core.WorkspacePort, projectRoot string, timeout time.Duration) []string {
	if ws == nil {
		return nil
	}
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if cws, ok := ws.(contextWritableRoots); ok {
		return cws.WritableRootsContext(tCtx, projectRoot)
	}
	return ws.WritableRoots(projectRoot)
}

func dynamicWritableRoots(ctx context.Context, cli CLIContext, cfg core.ProjectConfig, timeout time.Duration) []string {
	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir: cli.Env.HomeDir, ProjectRoot: cfg.ProjectRoot, Repo: cfg.Repo,
		DefaultBranch: cfg.DefaultBranch, StateDir: cli.Env.StateDir, GuardOnly: true, Apps: cfg.Apps,
	})
	defer reg.Close()
	ws, err := reg.Workspace()
	if err != nil || ws == nil {
		return nil
	}
	var roots []string
	for _, wr := range queryWorkspaceWritableRoots(ctx, ws, cfg.ProjectRoot, timeout) {
		if s := strings.TrimSpace(wr); s != "" && !slices.Contains(roots, s) {
			roots = append(roots, s)
		}
	}
	return roots
}


func readJSONPayload(r io.Reader) (map[string]any, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	if strings.TrimSpace(string(b)) == "" {
		return map[string]any{}, nil
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("object required")
	}
	return raw, nil
}

// RunGuardCLI executes `delivery-gate guard check|stop|resolve-root` with A-01/A-03/A-04/A-07 invariants.
func RunGuardCLI(ctx context.Context, c *CLIContext, args []string) int {
	cli := c.normalized()
	defaultFmt := "text"
	if slices.Contains(args, "--stdin-json") {
		defaultFmt = "json"
	}
	format, rem, err := extractCLIFormat(args, defaultFmt)
	if err != nil || len(rem) == 0 {
		return emitCLI(cli, format, map[string]any{"ok": false, "code": "ERROR", "error": firstErr(err, errors.New("guard requires action: check|stop|resolve-root")).Error()}, 1, "")
	}
	action := rem[0]
	if action == "--help" || action == "-h" {
		_, _ = fmt.Fprintln(cli.Stdout, "usage: delivery-gate guard <check|stop|resolve-root> [--scope global] [--stdin-json]")
		return 0
	}
	pf, err := parseSubFlags("guard "+action, rem[1:], "scope", "stdin-json")
	if err != nil {
		return emitCLI(cli, format, map[string]any{"ok": false, "code": "ERROR", "error": err.Error()}, 1, "")
	}
	scope := strings.TrimSpace(pf.s("scope"))
	if scope != "" && (action != "check" || scope != "global") {
		return emitCLI(cli, format, map[string]any{"ok": false, "code": "INVALID_ARGS", "error": fmt.Sprintf("unsupported --scope %q for guard %s", scope, action)}, 1, "")
	}
	pay, err := readJSONPayload(cli.Stdin)
	if err != nil {
		code, msg := cliErrCodeAndMsg(err)
		return emitCLI(cli, format, map[string]any{"ok": false, "code": code, "error": msg}, 1, "")
	}
	gm, err := loadGlobalGuardMeta(cli.Env.HomeDir, action == "stop")
	if err != nil {
		if action == "check" {
			return emitCLI(cli, format, map[string]any{
				"ok": true, "action": "deny",
				"decision": mapGuardDecision(core.GuardActionDeny, "check", gm.responseMapping),
				"reason":   "guard metadata failed: " + err.Error(),
			}, 0, "deny")
		}
		code, msg := cliErrCodeAndMsg(err)
		return emitCLI(cli, format, map[string]any{"ok": false, "code": code, "error": msg}, 1, "")
	}
	switch action {
	case "check":
		if scope == "global" {
			res, txt := runGuardCheckGlobal(ctx, cli, pay, gm)
			return emitCLI(cli, format, res, 0, txt)
		}
		res, txt := runGuardCheck(ctx, cli, pay, gm)
		return emitCLI(cli, format, res, 0, txt)
	case "resolve-root":
		res, txt := runGuardResolveRoot(cli, pay, gm)
		return emitCLI(cli, format, res, 0, txt)
	case "stop":
		res, txt := runGuardStop(ctx, cli, pay, gm)
		return emitCLI(cli, format, res, 0, txt)
	}
	return emitCLI(cli, format, map[string]any{"ok": false, "code": "ERROR", "error": fmt.Sprintf("unknown guard action %q", action)}, 1, "")
}

func runGuardResolveRoot(cli CLIContext, pay map[string]any, gm guardMeta) (map[string]any, string) {
	_, _, _, tn, ta := extractGuardPayload(pay, gm.payloadMapping, gm.mcpWrappers)
	cwd, prArg := firstNonEmptyRT(strings.TrimSpace(strVal(pay["cwd"])), cli.Cwd), strings.TrimSpace(strVal(pay["project_root"]))
	plan := core.ExtractGuardTargets(tn, ta, core.GuardTargetOptions{
		Cwd: cwd, ProjectRoot: prArg, HomeDir: cli.Env.HomeDir, MCPToolSuffixes: gm.mcpToolSuffixes, MCPWrappers: gm.mcpWrappers,
		IsWindows: goruntime.GOOS == "windows",
	})
	var po, cwdRoot any
	txt, mode := "none", "layer_a_only"
	if len(plan.TargetRoots) == 1 {
		po, txt = plan.TargetRoots[0], plan.TargetRoots[0]
	}
	if plan.CwdRoot != "" {
		cwdRoot = plan.CwdRoot
	}
	if plan.EnforceLayerB {
		mode = "layer_b"
	}
	return map[string]any{"ok": true, "project_root": po, "target_roots": plan.TargetRoots, "cwd_root": cwdRoot, "enforce_layer_b": plan.EnforceLayerB, "has_explicit_paths": plan.HasExplicitPaths, "multi_root": len(plan.TargetRoots) > 1, "mode": mode}, txt
}

type globalGuardEval struct {
	askRules     []core.AskRule
	adapterRules []core.CommandGuardRule
	barriers     core.GuardBarriers
	globalApps   map[string]bool
	aliasMap     map[string]string
}

func mergeGuardBarriers(a, b core.GuardBarriers) core.GuardBarriers {
	return core.GuardBarriers{
		HostCheckoutWrite:   a.HostCheckoutWrite || b.HostCheckoutWrite,
		CoordinatorMutating: a.CoordinatorMutating || b.CoordinatorMutating,
		EnginePerimeter:     a.EnginePerimeter || b.EnginePerimeter,
	}
}

func canonicalGuardApp(app string, am map[string]string) string {
	trimmed := strings.TrimSpace(app)
	if canon := strings.TrimSpace(am[trimmed]); canon != "" {
		return canon
	}
	return trimmed
}

func filterProjectGuardApps(apps []core.AppBinding, globalApps map[string]bool, am map[string]string) []core.AppBinding {
	if len(globalApps) == 0 {
		return apps
	}
	out := make([]core.AppBinding, 0, len(apps))
	for _, b := range apps {
		if b.Enabled && slices.Contains(b.Provides, "guard") && globalApps[canonicalGuardApp(b.App, am)] {
			rem := make([]string, 0, len(b.Provides))
			for _, role := range b.Provides {
				if role != "guard" {
					rem = append(rem, role)
				}
			}
			if len(rem) == 0 {
				continue
			}
			b.Provides = rem
		}
		out = append(out, b)
	}
	return out
}

// ShellGuardRequest configures an in-process Layer A global guard evaluation for a shell/PATH invocation.
type ShellGuardRequest struct {
	Argv, NormalizedCmd []string
	Cwd                 string
	Env                 RuntimeEnv
	Timeout             time.Duration
}

// ShellGuardResult holds the global guard verdict, matched apps, raw metadata, and any infrastructure failure.
type ShellGuardResult struct {
	Action      core.GuardAction
	Reason      string
	MatchedApps []string
	RawAppMeta  map[string]map[string]any
	AppMeta     map[string]GuardMetadata
	InfraError  error
}

// EvaluateShellGuard evaluates a direct shell/PATH command strictly against Layer A global guards.
func EvaluateShellGuard(ctx context.Context, req ShellGuardRequest) ShellGuardResult {
	if ctx == nil {
		ctx = context.Background()
	}
	budget := req.Timeout
	if budget <= 0 {
		budget = DefaultGuardEvalBudget
	}
	evalCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	env := req.Env
	if env.HomeDir == "" || env.StateDir == "" {
		def := ResolveRuntimeEnv(nil)
		env.HomeDir, env.StateDir = firstNonEmptyRT(env.HomeDir, def.HomeDir), firstNonEmptyRT(env.StateDir, def.StateDir)
	}
	failClosed := func(prefix string, err error) ShellGuardResult {
		return ShellGuardResult{Action: core.GuardActionDeny, Reason: prefix + ": " + err.Error(), InfraError: err}
	}
	var lockSnap *AppsLockSnapshot
	var lockData map[string]any
	aliasMap := map[string]string{}
	if snap, lkErr := ReadAppsLockSnapshot(env.HomeDir); lkErr == nil {
		lockSnap, lockData = snap, snap.RawClone()
		metaReg := NewAppRegistry(AppRegistryOptions{HomeDir: env.HomeDir, GuardOnly: true, Lock: lockSnap})
		aliasMap = metaReg.aliasMap(lockData)
		metaReg.Close()
	}
	_, globalCfg, err := ResolveGlobalConfig(env.HomeDir, lockData)
	if err != nil {
		return failClosed("global config failed to load", err)
	}
	globalApps, guardApps := map[string]bool{}, []core.AppBinding(nil)
	for _, b := range globalCfg.Apps {
		if b.Enabled && slices.Contains(b.Provides, "guard") {
			if canon := canonicalGuardApp(b.App, aliasMap); canon != "" && !globalApps[canon] {
				globalApps[canon], guardApps = true, append(guardApps, b)
			}
		}
	}
	if len(guardApps) == 0 {
		return ShellGuardResult{Action: core.GuardActionAllow}
	}
	argvCopy := append([]string(nil), req.Argv...)
	var cmdSegs [][]string
	if len(argvCopy) > 0 {
		cmdSegs = append(cmdSegs, argvCopy)
	}
	if len(req.NormalizedCmd) > 0 && !slices.Equal(req.NormalizedCmd, req.Argv) {
		cmdSegs = append(cmdSegs, append([]string(nil), req.NormalizedCmd...))
	}
	evalArgs := map[string]any{"argv": argvCopy}
	isWin := goruntime.GOOS == "windows"
	analysis := core.ExtractExecAnalysis(evalArgs, core.GuardContext{Cwd: req.Cwd, IsWindows: isWin})
	if len(analysis.RawCommands) == 0 && len(argvCopy) > 0 {
		analysis.RawCommands = []string{strings.Join(argvCopy, " ")}
	}
	branch := ""
	if req.Cwd != "" && hasGitSegment(cmdSegs) {
		branch = resolveGitHeadBranch(evalCtx, req.Cwd)
	}
	shellCtxMap := map[string]any{"project_root": "", "cwd": req.Cwd, "repo": "", "workspace_id": "", "branch": branch}
	applyExecAnalysisContext(shellCtxMap, analysis, true)
	payload := GuardEvalPayload{
		ToolName:        "shell_exec",
		CommandSegments: cmdSegs,
		Tokens:          argvCopy,
		Args:            evalArgs,
		Context:         shellCtxMap,
		IsExec:          true,
		RawCommands:     analysis.RawCommands,
		ParseAmbiguous:  analysis.ParseAmbiguous,
		HasSubexpr:      analysis.HasSubexpr,
		HasOpaque:       analysis.HasOpaque,
		WrapperPrefixes: collectWrapperPrefixes(analysis.Segments),
	}
	reg := NewAppRegistry(AppRegistryOptions{HomeDir: env.HomeDir, StateDir: env.StateDir, GlobalEnvApps: globalApps, GuardOnly: true, GuardBudget: budget, Apps: guardApps, Lock: lockSnap})
	defer reg.Close()
	barriers, err := reg.CollectDeclarativeBarriers()
	if err != nil {
		return failClosed("global guard barriers failed", err)
	}
	askRules, err := reg.CollectDeclarativeAskRules()
	if err != nil {
		return failClosed("global guard ask rules failed", err)
	}
	outcomes, err := reg.collectGuardOutcomes(evalCtx, payload)
	if err != nil {
		return failClosed("global guard eval failed", err)
	}
	var matchedApps []string
	addMatched := func(app string) {
		if app != "" && !slices.Contains(matchedApps, app) {
			matchedApps = append(matchedApps, app)
		}
	}
	rawAppMeta, appMeta, adapterRules := map[string]map[string]any{}, map[string]GuardMetadata{}, make([]core.CommandGuardRule, 0, len(outcomes))
	for _, o := range outcomes {
		dec := o.Decision
		if dec != nil && (dec.Action == core.GuardActionAsk || dec.Action == core.GuardActionDeny) {
			addMatched(o.App)
			if len(o.RawDecision) > 0 {
				rawAppMeta[o.App] = maps.Clone(o.RawDecision)
				appMeta[o.App] = ExtractGuardMetadata(o.RawDecision, dec.Action)
			}
		}
		rule := core.CommandGuardRule{Name: o.App + ":guard"}
		if o.NeedCmd {
			rule.Matcher = func(_ string, _ map[string]any) *core.GuardDecision { return cloneGuardDecision(dec) }
		}
		if o.NeedMCP {
			rule.MCPMatcher = func(_ string, _ map[string]any) *core.GuardDecision { return cloneGuardDecision(dec) }
		}
		adapterRules = append(adapterRules, rule)
	}
	enforceB := false
	gCtx := core.GuardContext{
		Cwd: req.Cwd, HomeDir: env.HomeDir, StateDir: env.StateDir, Branch: branch, IsWindows: isWin, ExecTools: []string{"shell_exec"},
		ResolveHeadBranch: func(dir string) string { return resolveGitHeadBranch(evalCtx, dir) },
	}
	for _, ar := range askRules {
		if ad := core.EvaluatePreTool("shell_exec", evalArgs, gCtx, core.PreToolOptions{AskRules: []core.AskRule{ar}, EnforceLayerB: &enforceB}); ad.Action == core.GuardActionAsk || ad.Action == core.GuardActionDeny {
			appName := ar.Name
			if idx := strings.Index(appName, ":ask_rule["); idx > 0 {
				appName = appName[:idx]
			}
			addMatched(appName)
		}
	}
	finalDec := core.EvaluatePreTool("shell_exec", evalArgs, gCtx, core.PreToolOptions{AdapterRules: adapterRules, AskRules: askRules, Barriers: barriers, EnforceLayerB: &enforceB})
	if len(rawAppMeta) == 0 {
		rawAppMeta = nil
	}
	if len(appMeta) == 0 {
		appMeta = nil
	}
	return ShellGuardResult{Action: finalDec.Action, Reason: finalDec.Reason, MatchedApps: matchedApps, RawAppMeta: rawAppMeta, AppMeta: appMeta}
}

func collectWrapperPrefixes(segs []core.GuardCommandSegment) [][]string {
	var out [][]string
	for _, seg := range segs {
		if len(seg.WrapperPrefix) > 0 {
			out = append(out, append([]string(nil), seg.WrapperPrefix...))
		}
	}
	return out
}

func guardSegmentsToMaps(segs []core.GuardCommandSegment) []map[string]any {
	out := make([]map[string]any, 0, len(segs))
	for _, seg := range segs {
		m := map[string]any{
			"tokens":          seg.Tokens,
			"raw_tokens":      seg.RawTokens,
			"has_redirect":    seg.HasRedirect,
			"has_subexpr":     seg.HasSubexpr,
			"has_backtick":    seg.HasBacktick,
			"parse_ambiguous": seg.ParseAmbiguous,
		}
		if seg.JoinerAfter != "" {
			m["joiner_after"] = seg.JoinerAfter
		}
		if len(seg.Redirections) > 0 {
			m["redirections"] = seg.Redirections
		}
		if len(seg.WrapperPrefix) > 0 {
			m["wrapper_prefix"] = seg.WrapperPrefix
		}
		if len(seg.EnvAssignments) > 0 {
			m["env_assignments"] = seg.EnvAssignments
		}
		if seg.Cwd != "" {
			m["cwd"] = seg.Cwd
		}
		if seg.Dialect != "" {
			m["dialect"] = string(seg.Dialect)
		}
		out = append(out, m)
	}
	return out
}

func applyExecAnalysisContext(ctxMap map[string]any, an core.ExecParseAnalysis, isExec bool) {
	ctxMap["is_exec"] = isExec
	ctxMap["shell_dialect"] = string(an.Dialect)
	ctxMap["parse_status"] = an.ParseStatus
	ctxMap["parse_ambiguous"] = an.ParseAmbiguous
	ctxMap["exec_pipeline"] = an.Pipelines
	if len(an.ParseReasons) > 0 {
		ctxMap["parse_reasons"] = an.ParseReasons
	}
	if len(an.Diagnostics) > 0 {
		ctxMap["parse_diagnostics"] = an.Diagnostics
	}
	if len(an.RawCommands) > 0 {
		ctxMap["raw_commands"] = an.RawCommands
	}
	if len(an.Segments) > 0 {
		ctxMap["command_segments"] = guardSegmentsToMaps(an.Segments)
	}
}

func loadGlobalGuardEvaluation(ctx context.Context, cli CLIContext, payload GuardEvalPayload) (globalGuardEval, error) {
	out := globalGuardEval{globalApps: map[string]bool{}, aliasMap: map[string]string{}}
	var lockSnap *AppsLockSnapshot
	var lockData map[string]any
	if snap, err := ReadAppsLockSnapshot(cli.Env.HomeDir); err == nil {
		lockSnap, lockData = snap, snap.RawClone()
		metaReg := NewAppRegistry(AppRegistryOptions{HomeDir: cli.Env.HomeDir, GuardOnly: true, Lock: lockSnap})
		out.aliasMap = metaReg.aliasMap(lockData)
		metaReg.Close()
	}
	_, globalCfg, err := ResolveGlobalConfig(cli.Env.HomeDir, lockData)
	if err != nil {
		return out, err
	}
	var guardApps []core.AppBinding
	for _, b := range globalCfg.Apps {
		if b.Enabled && slices.Contains(b.Provides, "guard") {
			canon := canonicalGuardApp(b.App, out.aliasMap)
			if canon == "" || out.globalApps[canon] {
				continue
			}
			out.globalApps[canon] = true
			guardApps = append(guardApps, b)
		}
	}
	if len(guardApps) == 0 {
		return out, nil
	}
	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir: cli.Env.HomeDir, StateDir: cli.Env.StateDir, GlobalEnvApps: out.globalApps, GuardOnly: true, Apps: guardApps, Lock: lockSnap,
	})
	defer reg.Close()
	if out.barriers, err = reg.CollectDeclarativeBarriers(); err != nil {
		return out, err
	}
	if out.askRules, err = reg.CollectDeclarativeAskRules(); err != nil {
		return out, err
	}
	if out.adapterRules, err = reg.CollectGuardRules(ctx, payload); err != nil {
		return out, err
	}
	return out, nil
}

func runGuardCheckGlobal(ctx context.Context, cli CLIContext, pay map[string]any, gm guardMeta) (map[string]any, string) {
	argv := asStrSliceRT(pay["argv"])
	normCmd := asStrSliceRT(pay["normalized_cmd"])
	if len(normCmd) == 0 {
		normCmd = argv
	}
	cwd := firstNonEmptyRT(strings.TrimSpace(strVal(pay["cwd"])), cli.Cwd)
	res := EvaluateShellGuard(ctx, ShellGuardRequest{
		Argv:          argv,
		NormalizedCmd: normCmd,
		Cwd:           cwd,
		Env:           cli.Env,
	})
	act := res.Action
	if act == "" {
		act = core.GuardActionAllow
	}
	return map[string]any{
		"ok":           true,
		"action":       string(act),
		"decision":     mapGuardDecision(act, "check", gm.responseMapping),
		"reason":       res.Reason,
		"matched_apps": res.MatchedApps,
		"app_meta":     res.AppMeta,
	}, string(act)
}

func runGuardCheck(ctx context.Context, cli CLIContext, pay map[string]any, gm guardMeta) (map[string]any, string) {
	sid, rsid, isCoord, tn, ta := extractGuardPayload(pay, gm.payloadMapping, gm.mcpWrappers)
	if tn == "" {
		return map[string]any{"ok": true, "action": "deny", "decision": mapGuardDecision(core.GuardActionDeny, "check", gm.responseMapping), "reason": "missing tool_name"}, "deny"
	}
	cwd, prArg, isWin, pOpts := firstNonEmptyRT(strings.TrimSpace(strVal(pay["cwd"])), cli.Cwd), strings.TrimSpace(strVal(pay["project_root"])), goruntime.GOOS == "windows", cli.parseOpts()
	tOpts := core.GuardTargetOptions{Cwd: cwd, ProjectRoot: prArg, HomeDir: cli.Env.HomeDir, MCPToolSuffixes: gm.mcpToolSuffixes, MCPWrappers: gm.mcpWrappers, IsWindows: isWin}
	plan := core.ExtractGuardTargets(tn, ta, tOpts)
	if plan.HasUngatedPaths {
		if fb := firstNonEmptyRT(plan.CwdRoot, prArg); fb != "" {
			if fc, err := core.LoadConfig(fb, pOpts); err == nil {
				wrs := staticWritableRoots(&fc, cli.Env)
				if len(wrs) == 0 {
					wrs = dynamicWritableRoots(ctx, cli, fc, guardWritableRootsTimeout)
				}
				tOpts.WritableRoots, tOpts.FallbackRoot = wrs, fb
				plan = core.ExtractGuardTargets(tn, ta, tOpts)
			}
		}
	}
	unwrapped := core.UnwrapMCPCall(tn, ta, gm.mcpToolSuffixes, gm.mcpWrappers)
	roots := plan.TargetRoots
	if len(roots) == 0 {
		if (!plan.HasExplicitPaths || slices.Contains(gm.mcpToolSuffixes, unwrapped.ToolName)) && prArg != "" {
			if found := core.FindTargetRootWithHome(prArg, cwd, tOpts.WritableRoots, tOpts.FallbackRoot, cli.Env.HomeDir); found != "" {
				roots = []string{found}
			}
		}
		if len(roots) == 0 {
			roots = []string{""}
		}
	}
	evalArgs := unwrapped.Args
	if evalArgs == nil {
		evalArgs = ta
	}
	var cmdSegs [][]string
	isMutCmd := false
	for _, seg := range plan.Segments {
		if len(seg.UnwrappedTokens) > 0 {
			toks := make([]string, len(seg.UnwrappedTokens))
			for i, tk := range seg.UnwrappedTokens {
				toks[i] = tk.Value
			}
			cmdSegs = append(cmdSegs, toks)
			if seg.HasRedirect || core.IsMutatingCommand(seg.UnwrappedTokens, isWin) {
				isMutCmd = true
			}
		}
	}
	var firstToks []string
	if len(cmdSegs) > 0 {
		firstToks = cmdSegs[0]
	}
	isMutCall := isMutCmd || slices.Contains(gm.mutatingTools, unwrapped.ToolName)
	baseWSID, effSID := extractWSID(pay, ta, evalArgs, gm.workspaceIDKeys), firstNonEmptyRT(rsid, sid)
	isExecTool := slices.Contains(gm.execTools, unwrapped.ToolName)
	hasExecContext := isExecTool || len(cmdSegs) > 0
	var execAnalysis core.ExecParseAnalysis
	var wrapperPrefixes [][]string
	if hasExecContext {
		execAnalysis = core.ExtractExecAnalysis(evalArgs, core.GuardContext{Cwd: cwd, IsWindows: isWin})
		wrapperPrefixes = collectWrapperPrefixes(execAnalysis.Segments)
	}
	globalBranch := ""
	if cwd != "" && hasGitSegment(cmdSegs) {
		globalBranch = resolveGitHeadBranch(ctx, cwd)
	}
	globalCtxMap := map[string]any{
		"session_id": sid, "root_session_id": rsid, "is_coordinator": isCoord,
		"project_root": "", "cwd": cwd, "repo": "",
		"workspace_id": baseWSID, "branch": globalBranch, "task_id": strVal(pay["task_id"]),
	}
	if hasExecContext {
		applyExecAnalysisContext(globalCtxMap, execAnalysis, isExecTool)
	}

	globalEval, gErr := loadGlobalGuardEvaluation(ctx, cli, GuardEvalPayload{
		ToolName: unwrapped.ToolName, CommandSegments: cmdSegs, Tokens: firstToks, Args: evalArgs,
		Context: globalCtxMap, IsExec: isExecTool,
		RawCommands: execAnalysis.RawCommands, ParseAmbiguous: execAnalysis.ParseAmbiguous,
		HasSubexpr: execAnalysis.HasSubexpr, HasOpaque: execAnalysis.HasOpaque,
		WrapperPrefixes: wrapperPrefixes,
	})
	if gErr != nil {
		return map[string]any{"ok": true, "action": "deny", "decision": mapGuardDecision(core.GuardActionDeny, "check", gm.responseMapping), "reason": "global guard eval failed: " + gErr.Error()}, "deny"
	}

	finalDec := core.GuardDecision{Action: core.GuardActionAllow}
	actionRank := map[core.GuardAction]int{core.GuardActionAllow: 0, core.GuardActionRewrite: 1, core.GuardActionAsk: 2, core.GuardActionDeny: 3}

	for _, rt := range roots {
		var cfg *core.ProjectConfig
		if rt != "" {
			loaded, loadErr := core.LoadConfig(rt, pOpts)
			if loadErr != nil {
				return map[string]any{
					"ok":       true,
					"action":   "deny",
					"decision": mapGuardDecision(core.GuardActionDeny, "check", gm.responseMapping),
					"reason":   "project config failed to load: " + loadErr.Error(),
				}, "deny"
			}
			cfg = &loaded
		}
		wsID, branch := baseWSID, ""
		adapterRules := append([]core.CommandGuardRule(nil), globalEval.adapterRules...)
		askRules := append([]core.AskRule(nil), globalEval.askRules...)
		barriers := globalEval.barriers
		wrs := staticWritableRoots(cfg, cli.Env)
		if cfg != nil {
			rOpts := core.ResolveOptions{
				SessionID: strPtrOrNilRT(effSID),
				TaskID:    strPtrOrNilRT(strVal(pay["task_id"])),
				Now:       cli.Now,
			}
			if effCfg, _, rErr := core.ResolveEffectiveConfig(ctx, *cfg, rOpts); rErr == nil {
				cfg = &effCfg
			}
			reg := NewAppRegistry(AppRegistryOptions{
				HomeDir: cli.Env.HomeDir, ProjectRoot: cfg.ProjectRoot, Repo: cfg.Repo,
				DefaultBranch: cfg.DefaultBranch, StateDir: cli.Env.StateDir, GuardOnly: true, Apps: cfg.Apps,
			})
			leaseRepo := ""
			if wsID != "" || isMutCall {
				if ws, err := reg.Workspace(); err == nil && ws != nil {
					if wsID != "" || effSID != "" {
						leases, err := ws.Status(ctx, cfg.ProjectRoot, strPtrOrNilRT(wsID))
						if err != nil {
							reg.Close()
							return map[string]any{
								"ok":       true,
								"action":   "deny",
								"decision": mapGuardDecision(core.GuardActionDeny, "check", gm.responseMapping),
								"reason":   "workspace status failed: " + err.Error(),
							}, "deny"
						}
						for _, ls := range leases {
							if (wsID != "" && ls.WorkspaceID == wsID) || (wsID == "" && ls.State == core.LeaseStateActive && (ls.Holder == effSID || strings.EqualFold(ls.SessionSHA256, core.HashSessionID(effSID)))) {
								if wsID == "" {
									wsID = ls.WorkspaceID
								}
								branch = ls.Branch
								leaseRepo = normalizeRepoSlug(ls.Repo)
								break
							}
						}
					}
					for _, wr := range queryWorkspaceWritableRoots(ctx, ws, cfg.ProjectRoot, guardWritableRootsTimeout) {
						if wr != "" && !slices.Contains(wrs, wr) {
							wrs = append(wrs, wr)
						}
					}
				}
			}
			hostRepo := strings.TrimSpace(cfg.Repo)
			targetRepo := firstNonEmptyRT(leaseRepo, extractArgRepo(pay, ta, evalArgs, gm.repoKeys), hostRepo)
			crossRepo := targetRepo != "" && !strings.EqualFold(targetRepo, hostRepo)

			guardProjectRoot := cfg.ProjectRoot
			guardDefaultBranch := cfg.DefaultBranch
			projApps := filterProjectGuardApps(cfg.Apps, globalEval.globalApps, globalEval.aliasMap)
			guardReg := reg
			if crossRepo {
				targetCfg, tErr := loadCrossRepoConfig(ctx, cli.Env.StateDir, targetRepo, pOpts, rOpts)
				if tErr != nil {
					reg.Close()
					return map[string]any{
						"ok":       true,
						"action":   "deny",
						"decision": mapGuardDecision(core.GuardActionDeny, "check", gm.responseMapping),
						"reason":   "target project config failed to load: " + tErr.Error(),
					}, "deny"
				}
				if targetCfg != nil {
					projApps = filterProjectGuardApps(targetCfg.Apps, globalEval.globalApps, globalEval.aliasMap)
					guardProjectRoot = targetCfg.ProjectRoot
					guardDefaultBranch = targetCfg.DefaultBranch
				}
			}
			if crossRepo || len(globalEval.globalApps) > 0 {
				guardReg = NewAppRegistry(AppRegistryOptions{
					HomeDir: cli.Env.HomeDir, ProjectRoot: guardProjectRoot, Repo: targetRepo,
					DefaultBranch: guardDefaultBranch, StateDir: cli.Env.StateDir, GuardOnly: true,
					Apps: projApps,
				})
			}
			var tickets []map[string]any
			if isMutCall && branch != "" && guardReg.NeedsTickets(unwrapped.ToolName, cmdSegs) {
				if trs, err := guardReg.Trackers(); err == nil {
					for _, tr := range trs {
						if refs, err := tr.ExtractRefs(ctx, branch, nil); err == nil && len(refs) > 0 {
							if tv, err := tr.GetTickets(ctx, refs, nil); err == nil {
								tickets = append(tickets, tv.Tickets...)
							}
						}
					}
				}
			}
			if branch == "" {
				branch = globalBranch
			}
			guardCtxMap := map[string]any{
				"session_id": sid, "root_session_id": rsid, "is_coordinator": isCoord,
				"project_root": guardProjectRoot, "cwd": cwd, "repo": targetRepo,
				"workspace_id": wsID, "branch": branch, "task_id": strVal(pay["task_id"]), "tickets": tickets,
			}
			if hasExecContext {
				applyExecAnalysisContext(guardCtxMap, execAnalysis, isExecTool)
			}
			pBarriers, bErr := guardReg.CollectDeclarativeBarriers()
			pAskRules, aErr := guardReg.CollectDeclarativeAskRules()
			rules, gErr := guardReg.CollectGuardRules(ctx, GuardEvalPayload{
				ToolName: unwrapped.ToolName, CommandSegments: cmdSegs, Tokens: firstToks, Args: evalArgs, Context: guardCtxMap, IsExec: isExecTool,
				RawCommands: execAnalysis.RawCommands, ParseAmbiguous: execAnalysis.ParseAmbiguous,
				HasSubexpr: execAnalysis.HasSubexpr, HasOpaque: execAnalysis.HasOpaque,
				WrapperPrefixes: wrapperPrefixes,
			})
			if guardReg != reg {
				guardReg.Close()
			}
			reg.Close()
			if err := firstErr(bErr, firstErr(aErr, gErr)); err != nil {
				return map[string]any{"ok": true, "action": "deny", "decision": mapGuardDecision(core.GuardActionDeny, "check", gm.responseMapping), "reason": "guard eval failed: " + err.Error()}, "deny"
			}
			barriers = mergeGuardBarriers(barriers, pBarriers)
			askRules = append(askRules, pAskRules...)
			adapterRules = append(adapterRules, rules...)
		}
		enforceB, dgAction := cfg != nil, core.GuardActionAllow
		if enforceB {
			dgAction = core.GuardActionAsk
		}
		if branch == "" {
			branch = globalBranch
		}
		gCtx := core.GuardContext{
			SessionID: sid, RootSessionID: rsid, IsCoordinator: isCoord, IsWindows: isWin,
			ProjectRoot: rt, StateDir: cli.Env.StateDir, Cwd: cwd, HomeDir: cli.Env.HomeDir,
			WorkspaceID: wsID, Branch: branch, TaskID: strVal(pay["task_id"]),
			ProtectedPaths: gm.protectedPaths, MCPToolSuffixes: gm.mcpToolSuffixes,
			MutatingTools: gm.mutatingTools, CoordinatorBlockedTools: gm.coordinatorBlocked,
			ExecTools: gm.execTools, ReadOnlyTools: gm.readOnlyTools, SensitiveKeys: gm.sensitiveKeys,
			MCPWrappers: gm.mcpWrappers, WritableRoots: wrs,
			ProtectedEnvVars:  mergeProtectedEnvVars(gm.protectedEnvVars),
			ResolveHeadBranch: func(dir string) string { return resolveGitHeadBranch(ctx, dir) },
		}
		d := core.EvaluatePreTool(tn, ta, gCtx, core.PreToolOptions{
			AdapterRules: adapterRules, AskRules: askRules, Barriers: barriers, EnforceLayerB: &enforceB, DeliveryGateAction: dgAction,
		})
		if actionRank[d.Action] > actionRank[finalDec.Action] {
			finalDec = d
		}
	}

	res := map[string]any{"ok": true, "action": string(finalDec.Action), "decision": mapGuardDecision(finalDec.Action, "check", gm.responseMapping), "reason": finalDec.Reason}
	if finalDec.RewrittenCommand != nil && *finalDec.RewrittenCommand != "" {
		res["rewritten_command"] = *finalDec.RewrittenCommand
	}
	if len(finalDec.RewrittenArgs) > 0 {
		res["rewritten_args"] = finalDec.RewrittenArgs
	}
	if adv, ok := ConsumeCachedUpdateAdvisory(cli.Env.HomeDir, Version); ok {
		res["advisory"] = adv
	}
	return res, string(finalDec.Action)
}

func loadCrossRepoConfig(ctx context.Context, stateDir, targetRepo string, pOpts core.ParseOptions, rOpts core.ResolveOptions) (*core.ProjectConfig, error) {
	stateDir = strings.TrimSpace(stateDir)
	targetRepo = normalizeRepoSlug(targetRepo)
	if stateDir == "" || targetRepo == "" {
		return nil, nil
	}
	entries, err := LoadKnownProjects(stateDir)
	if err != nil {
		return nil, nil
	}
	for _, entry := range entries {
		if !strings.EqualFold(normalizeRepoSlug(entry.Repo), targetRepo) {
			continue
		}
		if strings.TrimSpace(entry.ProjectRoot) == "" {
			continue
		}
		cfgPath := filepath.Join(entry.ProjectRoot, ".delivery-gate", "config.json")
		if info, statErr := os.Stat(cfgPath); statErr != nil || info.IsDir() {
			continue
		}
		loaded, loadErr := core.LoadConfig(entry.ProjectRoot, pOpts)
		if loadErr != nil {
			return nil, loadErr
		}
		if effCfg, _, rErr := core.ResolveEffectiveConfig(ctx, loaded, rOpts); rErr == nil {
			return &effCfg, nil
		}
		return &loaded, nil
	}
	return nil, nil
}

func loadStopAppsFromRawProjectConfig(rt, homeDir string, lockData map[string]any) (string, string, []core.AppBinding) {
	raw, err := core.ReadConfigJSON(filepath.Join(rt, ".delivery-gate", "config.json"), "CONFIG_ERROR")
	if err != nil {
		return "", "", nil
	}
	repo := strings.TrimSpace(strVal(raw["repo"]))
	defBranch := strings.TrimSpace(strVal(raw["default_branch"]))
	appsMap, _ := raw["apps"].(map[string]any)
	if len(appsMap) == 0 {
		return repo, defBranch, nil
	}
	ids := make([]string, 0, len(appsMap))
	for id := range appsMap {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []core.AppBinding
	for _, id := range ids {
		entry, ok := appsMap[id].(map[string]any)
		if !ok {
			continue
		}
		if en, hasEn := entry["enabled"].(bool); hasEn && !en {
			continue
		}
		appName := firstNonEmptyRT(strings.TrimSpace(strVal(entry["app"])), id)
		mf, mErr := LoadVerifiedAppManifest(homeDir, appName, lockData)
		if mErr != nil {
			continue
		}
		opts, _ := entry["options"].(map[string]any)
		out = append(out, core.AppBinding{
			ID:       id,
			App:      appName,
			Enabled:  true,
			Provides: toStringSlice(mf["provides"]),
			Options:  opts,
		})
	}
	return repo, defBranch, out
}

func runGuardStop(ctx context.Context, cli CLIContext, pay map[string]any, gm guardMeta) (map[string]any, string) {
	sid, rsid, _, _, _ := extractGuardPayload(pay, gm.payloadMapping, gm.mcpWrappers)
	eff := firstNonEmptyRT(rsid, sid)
	cwd := firstNonEmptyRT(strings.TrimSpace(strVal(pay["cwd"])), cli.Cwd)

	lockSnap, lockErr := ReadAppsLockSnapshot(cli.Env.HomeDir)
	var lockData map[string]any
	if lockErr == nil {
		lockData = lockSnap.RawClone()
	}
	var cfg *core.ProjectConfig
	var rawProjApps []core.AppBinding
	var projectRoot, repo, defBranch string
	if rt := core.FindTargetRootWithHome(firstNonEmptyRT(strings.TrimSpace(strVal(pay["project_root"])), cwd), cwd, nil, "", cli.Env.HomeDir); rt != "" {
		projectRoot = rt
		if loaded, err := core.LoadConfig(rt, cli.parseOpts()); err == nil {
			cfg = &loaded
			projectRoot, repo, defBranch = loaded.ProjectRoot, loaded.Repo, loaded.DefaultBranch
		} else if lockErr == nil {
			repo, defBranch, rawProjApps = loadStopAppsFromRawProjectConfig(rt, cli.Env.HomeDir, lockData)
		}
	}

	var globalStopApps, projStopApps []core.AppBinding
	seenKey := map[string]bool{}
	collectStopApps := func(apps []core.AppBinding, dst *[]core.AppBinding) {
		for _, b := range apps {
			if !b.Enabled {
				continue
			}
			if !slices.Contains(b.Provides, "workspace") && !slices.Contains(b.Provides, "guard") {
				continue
			}
			optsRaw, _ := json.Marshal(b.Options)
			k := b.App + "|" + string(optsRaw)
			if seenKey[k] {
				continue
			}
			seenKey[k] = true
			*dst = append(*dst, b)
		}
	}
	if _, gCfg, err := ResolveGlobalConfig(cli.Env.HomeDir, nil); err == nil {
		collectStopApps(gCfg.Apps, &globalStopApps)
	}
	if cfg != nil {
		collectStopApps(cfg.Apps, &projStopApps)
	} else if len(rawProjApps) > 0 {
		collectStopApps(rawProjApps, &projStopApps)
	}

	if len(globalStopApps) == 0 && len(projStopApps) == 0 {
		ds := mapGuardDecision(core.GuardActionAllow, "stop", gm.responseMapping)
		return map[string]any{"ok": true, "action": "allow", "decision": ds, "reason": "no active stop guards"}, ds
	}

	if lockErr != nil {
		ds := mapGuardDecision(core.GuardActionAllow, "stop", gm.responseMapping)
		return map[string]any{"ok": true, "action": "allow", "decision": ds, "reason": fmt.Sprintf("warning: apps lock unavailable (%v)", lockErr)}, ds
	}

	metaReg := NewAppRegistry(AppRegistryOptions{HomeDir: cli.Env.HomeDir, GuardOnly: true, Lock: lockSnap})
	am := metaReg.aliasMap(lockData)
	metaReg.Close()

	appsMap, _ := lockData["apps"].(map[string]any)
	actionRank := map[core.GuardAction]int{core.GuardActionAllow: 0, core.GuardActionRewrite: 1, core.GuardActionAsk: 2, core.GuardActionDeny: 3}
	finalDec := core.GuardDecision{Action: core.GuardActionAllow, Reason: "clean"}
	var warnings []string

	evalStopGroup := func(apps []core.AppBinding, allowGlobal bool) {
		if len(apps) == 0 {
			return
		}
		var globalEnvApps map[string]bool
		if allowGlobal {
			globalEnvApps = map[string]bool{}
			for _, b := range apps {
				globalEnvApps[firstNonEmptyRT(am[b.App], b.App)] = true
			}
		}
		reg := NewAppRegistry(AppRegistryOptions{
			HomeDir: cli.Env.HomeDir, ProjectRoot: projectRoot, Repo: repo,
			DefaultBranch: defBranch, StateDir: cli.Env.StateDir, GlobalEnvApps: globalEnvApps, GuardOnly: true, Apps: apps, Lock: lockSnap,
		})
		defer reg.Close()
		for _, b := range apps {
			canon := firstNonEmptyRT(am[b.App], b.App)
			mf, mErr := reg.loadManifest(canon, lockData)
			if mErr != nil {
				warnings = append(warnings, fmt.Sprintf("warning: %s manifest unavailable (%v)", canon, mErr))
				continue
			}
			lockEnt, _ := appsMap[canon].(map[string]any)
			if strings.TrimSpace(strVal(lockEnt["entrypoint"])) == "" && len(toStringSlice(mf["command"])) == 0 {
				continue
			}
			optsCopy := map[string]any{}
			maps.Copy(optsCopy, b.Options)
			reqParams := map[string]any{
				"session_id":      eff,
				"root_session_id": rsid,
				"payload":         maps.Clone(pay),
				"options":         optsCopy,
				"context": map[string]any{
					"project_root": projectRoot,
					"repo":         repo,
					"state_dir":    cli.Env.StateDir,
					"cwd":          cwd,
					"session_id":   eff,
				},
			}
			tCtx, cancel := context.WithTimeout(ctx, guardStopStatusTimeout)
			res, callErr := reg.Host().Call(tCtx, canon, b.Options, "guard.stop", reqParams, CallOptions{Timeout: guardStopStatusTimeout})
			cancel()
			if callErr != nil {
				var he *AppHostError
				if errors.As(callErr, &he) && he.Code == "METHOD_NOT_FOUND" {
					continue
				}
				warnings = append(warnings, fmt.Sprintf("warning: %s guard.stop unavailable (%v)", canon, callErr))
				continue
			}
			if d := parseGuardDecision(res); d != nil {
				if actionRank[d.Action] > actionRank[finalDec.Action] {
					finalDec = *d
				}
			}
		}
	}
	evalStopGroup(globalStopApps, true)
	evalStopGroup(projStopApps, false)

	if finalDec.Action == core.GuardActionAllow && len(warnings) > 0 {
		finalDec.Reason = strings.Join(warnings, "; ")
	}
	ds := mapGuardDecision(finalDec.Action, "stop", gm.responseMapping)
	return map[string]any{"ok": true, "action": string(finalDec.Action), "decision": ds, "reason": finalDec.Reason}, ds
}

func loadRegisteredMCPTools(homeDir string) ([]core.AdapterMCPTool, error) {
	lk, err := ReadAppsLock(homeDir)
	if err != nil {
		return nil, err
	}
	appsMap, _ := lk["apps"].(map[string]any)
	names := make([]string, 0, len(appsMap))
	for k := range appsMap {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []core.AdapterMCPTool
	for _, an := range names {
		mf, err := LoadVerifiedAppManifest(homeDir, an, lk)
		if err != nil {
			return nil, err
		}
		for _, rawMT := range asAnySliceRT(mf["mcp_tools"]) {
			if mt, ok := rawMT.(map[string]any); ok {
				schema, _ := mt["inputSchema"].(map[string]any)
				out = append(out, core.AdapterMCPTool{
					Name: strVal(mt["name"]), Mode: core.ToolMode(strVal(mt["mode"])),
					Description: strings.TrimSpace(strVal(mt["description"])),
					InputSchema: schema, App: an, Action: strings.TrimSpace(strVal(mt["action"])),
				})
			}
		}
	}
	return out, nil
}

func asAnySliceRT(v any) []any { s, _ := v.([]any); return s }

// RunMCPCLI starts the JSON-RPC 2.0 MCP server in ro or rw mode over CLIContext streams.
func RunMCPCLI(ctx context.Context, c *CLIContext, args []string) int {
	cli := c.normalized()
	pf, err := parseSubFlags("mcp", args, "mode=ro project-root session server-version", "")
	if err != nil {
		return emitCLI(cli, "text", map[string]any{"ok": false, "code": "ERROR", "error": err.Error()}, 1, "")
	}
	mode := core.ToolMode(strings.TrimSpace(pf.s("mode")))
	if mode != core.ToolModeRO && mode != core.ToolModeRW {
		return emitCLI(cli, "text", map[string]any{"ok": false, "code": "ERROR", "error": fmt.Sprintf("invalid --mode %q (expected ro or rw)", mode)}, 1, "")
	}
	regMeta := NewAppRegistry(AppRegistryOptions{HomeDir: cli.Env.HomeDir, GuardOnly: true})
	sensKeys, _ := regMeta.CollectSensitiveKeys()
	regMeta.Close()
	adTools, err := loadRegisteredMCPTools(cli.Env.HomeDir)
	if err != nil {
		code, msg := cliErrCodeAndMsg(err)
		return emitCLI(cli, "text", map[string]any{"ok": false, "code": code, "error": msg}, 1, "")
	}
	srv, err := core.NewMCPServer(core.MCPServerOptions{
		Mode: mode, ProjectRoot: pf.s("project-root"), SessionID: pf.s("session"),
		ServerVersion: firstNonEmptyRT(pf.s("server-version"), Version),
		State:         core.NewStateStore(cli.Env.StateDir),
		RequestScopeFactory: func(callCtx context.Context) (core.MCPRequestScope, func(), error) {
			snap, sErr := ReadAppsLockSnapshot(cli.Env.HomeDir)
			if sErr != nil {
				return core.MCPRequestScope{}, nil, sErr
			}
			lockData := snap.RawClone()
			pOpts := core.ParseOptions{
				AppManifestLoader: func(appName string) (map[string]any, error) {
					va, vErr := snap.VerifyApp(appName)
					if vErr != nil {
						return nil, vErr
					}
					return va.Manifest, nil
				},
				PresetLoader: func(provider, name string) (map[string]any, error) {
					vp, vErr := snap.VerifyPreset(provider, name, nil)
					if vErr != nil {
						return nil, vErr
					}
					return core.ReadConfigJSON(vp.Path, "CONFIG_ERROR")
				},
				Now: cli.Now,
			}
			scope := core.MCPRequestScope{
				ConfigLoader:       func(root string) (core.ProjectConfig, error) { return core.LoadConfig(root, pOpts) },
				GlobalConfigLoader: func() (core.ProjectConfig, error) { _, cfg, gErr := ResolveGlobalConfig(cli.Env.HomeDir, lockData); return cfg, gErr },
				GlobalConfigSaver: func(raw map[string]any) (core.ProjectConfig, error) {
					var cfg core.ProjectConfig
					err := withHomeConfigLock(callCtx, cli.Env.HomeDir, func() error {
						var saveErr error
						_, cfg, saveErr = SaveHomeConfig(cli.Env.HomeDir, raw)
						return saveErr
					})
					if err != nil {
						return core.ProjectConfig{}, err
					}
					_, _ = SyncGlobalRules(callCtx, SyncRulesOptions{Env: &cli.Env})
					var appNames []string
					for _, b := range cfg.Apps {
						if b.Enabled {
							appNames = append(appNames, b.App)
						}
					}
					emitLayer1CapWarnings(callCtx, cli, appNames)
					return cfg, nil
				},
				PresetLoader:      pOpts.PresetLoader,
				AppManifestLoader: pOpts.AppManifestLoader,
				AdapterFactory: func(cfg core.ProjectConfig) (*core.MCPAdapterBundle, error) {
					reg := NewAppRegistry(AppRegistryOptions{HomeDir: cli.Env.HomeDir, ProjectRoot: cfg.ProjectRoot, Repo: cfg.Repo, DefaultBranch: cfg.DefaultBranch, StateDir: cli.Env.StateDir, Apps: cfg.Apps, Lock: snap})
					fg, _ := reg.Forge()
					ws, _ := reg.Workspace()
					trs, _ := reg.Trackers()
					rvs, _ := reg.Reviewers()
					return &core.MCPAdapterBundle{Forge: fg, Workspace: ws, Trackers: trs, Reviewers: rvs, ActionResolver: reg.ActionResolver(), Close: reg.Close}, nil
				},
				AdapterToolRunner: func(adCtx context.Context, tool core.AdapterMCPTool, callArgs map[string]any, sessPtr *string) (map[string]any, error) {
					root := firstNonEmptyRT(strings.TrimSpace(strVal(callArgs["project_root"])), strings.TrimSpace(pf.s("project-root")), cli.Cwd)
					sess := ""
					if sessPtr != nil {
						sess = *sessPtr
					}
					ro := mode == core.ToolModeRO || tool.Mode == core.ToolModeRO
					var cfg core.ProjectConfig
					if root != "" {
						if loaded, err := core.LoadConfig(root, pOpts); err == nil {
							cfg = loaded
						}
					}
					reg := NewAppRegistry(AppRegistryOptions{
						HomeDir:       cli.Env.HomeDir,
						ProjectRoot:   root,
						Repo:          cfg.Repo,
						DefaultBranch: cfg.DefaultBranch,
						StateDir:      cli.Env.StateDir,
						Apps:          cfg.Apps,
						Lock:          snap,
					})
					defer reg.Close()
					canon := reg.resolveCanon(tool.App)
					appOpts := map[string]any{}
					for _, b := range cfg.Apps {
						if b.Enabled && (b.App == canon || b.ID == canon || b.App == tool.App || b.ID == tool.App) && len(b.Options) > 0 {
							maps.Copy(appOpts, b.Options)
							break
						}
					}
					fg, _ := reg.Forge()
					ev := core.StageHookEvent{
						ProjectRoot: root,
						Repo:        cfg.Repo,
						BaseBranch:  cfg.DefaultBranch,
						SessionID:   sess,
						ReadOnly:    ro,
						Forge:       fg,
						Options:     appOpts,
					}
					reqParams := map[string]any{
						"action": tool.Action,
						"params": callArgs,
						"event": map[string]any{
							"project_root":   root,
							"repo":           cfg.Repo,
							"default_branch": cfg.DefaultBranch,
							"state_dir":      cli.Env.StateDir,
							"session_id":     sess,
							"read_only":      ro,
							"options":        appOpts,
						},
					}
					raw, cErr := reg.Host().Call(adCtx, canon, appOpts, "action.run", reqParams, CallOptions{CallbackHandler: buildHookCallback(ev, fg)})
					if cErr != nil {
						return nil, cErr
					}
					if m, ok := raw.(map[string]any); ok {
						return m, nil
					}
					return map[string]any{"result": raw}, nil
				},
			}
			return scope, nil, nil
		},
		SensitiveKeys: sensKeys, AdapterTools: adTools, Now: cli.Now,
	})
	if err != nil {
		return emitCLI(cli, "text", map[string]any{"ok": false, "code": "ERROR", "error": err.Error()}, 1, "")
	}
	if err := core.ServeStdio(ctx, srv, cli.Stdin, cli.Stdout); err != nil {
		return emitCLI(cli, "text", map[string]any{"ok": false, "code": "ERROR", "error": err.Error()}, 1, "")
	}
	return 0
}

func strPtrOrNilRT(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
