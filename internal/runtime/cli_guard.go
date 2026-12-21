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
	"path/filepath"
	goruntime "runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

const guardStopStatusTimeout = 3 * time.Second

type guardMeta struct {
	protectedPaths, mcpToolSuffixes, mutatingTools, coordinatorBlocked []string
	execTools, sensitiveKeys, readOnlyTools, workspaceIDKeys           []string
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
	if rd, err := ResolveRulesDir(homeDir); err == nil && rd != "" {
		addU(&gm.protectedPaths, []string{rd})
	}
	return gm, nil
}

func extractWSID(pay, toolArgs, evalArgs map[string]any, keys []string) string {
	for _, k := range append([]string{"workspace_id", "slot_id"}, keys...) {
		if v := firstNonEmptyRT(strings.TrimSpace(strVal(pay[k])), strings.TrimSpace(strVal(evalArgs[k])), strings.TrimSpace(strVal(toolArgs[k]))); v != "" {
			return v
		}
		if inner, ok := toolArgs["Arguments"].(map[string]any); ok {
			if v := strings.TrimSpace(strVal(inner[k])); v != "" {
				return v
			}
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

func extractArgRepo(pay, toolArgs, evalArgs map[string]any) string {
	checkMap := func(m map[string]any) string {
		if m == nil {
			return ""
		}
		for _, k := range []string{"repo", "project"} {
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
	if inner, ok := toolArgs["Arguments"].(map[string]any); ok {
		if slug := checkMap(inner); slug != "" {
			return slug
		}
	}
	return normalizeRepoSlug(strVal(pay["repo"]))
}

func crossRepoGuardApps(apps []core.AppBinding, targetRepo string) []core.AppBinding {
	out := make([]core.AppBinding, len(apps))
	for i, b := range apps {
		out[i] = b
		if !b.Enabled {
			continue
		}
		_, hasRepos := b.Options["repos"]
		if !hasRepos && !slices.Contains(b.Provides, "tracker") {
			continue
		}
		opts := map[string]any{}
		maps.Copy(opts, b.Options)
		opts["repos"] = []string{targetRepo}
		out[i].Options = opts
	}
	return out
}

func staticWritableRoots(cfg *core.ProjectConfig, env RuntimeEnv) []string {
	roots := []string{filepath.Join(env.StateDir, "worktrees")}
	if cfg == nil {
		return roots
	}
	for _, b := range cfg.Apps {
		if !b.Enabled || b.Options == nil {
			continue
		}
		if w := strings.TrimSpace(strVal(b.Options["worktrees_dir"])); w != "" && !slices.Contains(roots, w) {
			roots = append(roots, w)
		}
		for _, wr := range asStrSliceRT(b.Options["writable_roots"]) {
			if s := strings.TrimSpace(wr); s != "" && !slices.Contains(roots, s) {
				roots = append(roots, s)
			}
		}
	}
	return roots
}

func loadStagingBranches(stateDir, repo, defBranch string) []string {
	var out []string
	if b := strings.TrimSpace(defBranch); b != "" {
		out = append(out, b)
	}
	matches, _ := filepath.Glob(filepath.Join(stateDir, "receipts", "staging-*.json"))
	sort.Strings(matches)
	for _, p := range matches {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var rec map[string]any
		if json.Unmarshal(b, &rec) == nil {
			rp, sb := strings.TrimSpace(strVal(rec["repo"])), strings.TrimSpace(strVal(rec["staging_branch"]))
			if sb != "" && (repo == "" || rp == repo) && !slices.Contains(out, sb) {
				out = append(out, sb)
			}
		}
	}
	return out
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
	if _, err := parseSubFlags("guard "+action, rem[1:], "", "stdin-json"); err != nil {
		return emitCLI(cli, format, map[string]any{"ok": false, "code": "ERROR", "error": err.Error()}, 1, "")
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
		Cwd: cwd, ProjectRoot: prArg, MCPToolSuffixes: gm.mcpToolSuffixes, MCPWrappers: gm.mcpWrappers,
		CLIModuleAliases: []string{"core.cli", "runtime.cli"}, IsWindows: goruntime.GOOS == "windows",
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
	espInstalled bool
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

func loadGlobalGuardEvaluation(ctx context.Context, cli CLIContext, payload GuardEvalPayload) (globalGuardEval, error) {
	out := globalGuardEval{globalApps: map[string]bool{}, aliasMap: map[string]string{}}
	if lk, err := ReadAppsLock(cli.Env.HomeDir); err == nil {
		appsMap, _ := lk["apps"].(map[string]any)
		_, out.espInstalled = appsMap["engine-self-protection"]
		metaReg := NewAppRegistry(AppRegistryOptions{HomeDir: cli.Env.HomeDir, GuardOnly: true})
		out.aliasMap = metaReg.aliasMap(lk)
		metaReg.Close()
	}
	_, globalCfg, err := ResolveGlobalConfig(cli.Env.HomeDir, nil)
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
		HomeDir: cli.Env.HomeDir, StateDir: cli.Env.StateDir, GuardOnly: true, Apps: guardApps,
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

func runGuardCheck(ctx context.Context, cli CLIContext, pay map[string]any, gm guardMeta) (map[string]any, string) {
	sid, rsid, isCoord, tn, ta := extractGuardPayload(pay, gm.payloadMapping, gm.mcpWrappers)
	if tn == "" {
		return map[string]any{"ok": true, "action": "deny", "decision": mapGuardDecision(core.GuardActionDeny, "check", gm.responseMapping), "reason": "missing tool_name"}, "deny"
	}
	cwd, prArg, isWin, pOpts := firstNonEmptyRT(strings.TrimSpace(strVal(pay["cwd"])), cli.Cwd), strings.TrimSpace(strVal(pay["project_root"])), goruntime.GOOS == "windows", cli.parseOpts()
	tOpts := core.GuardTargetOptions{Cwd: cwd, ProjectRoot: prArg, MCPToolSuffixes: gm.mcpToolSuffixes, MCPWrappers: gm.mcpWrappers, CLIModuleAliases: []string{"core.cli", "runtime.cli"}, IsWindows: isWin}
	plan := core.ExtractGuardTargets(tn, ta, tOpts)
	if plan.HasUngatedPaths {
		if fb := firstNonEmptyRT(plan.CwdRoot, prArg); fb != "" {
			if fc, err := core.LoadConfig(fb, pOpts); err == nil {
				tOpts.WritableRoots, tOpts.FallbackRoot = staticWritableRoots(&fc, cli.Env), fb
				plan = core.ExtractGuardTargets(tn, ta, tOpts)
			}
		}
	}
	unwrapped := core.UnwrapMCPCall(tn, ta, gm.mcpToolSuffixes, gm.mcpWrappers)
	roots := plan.TargetRoots
	if len(roots) == 0 {
		if (!plan.HasExplicitPaths || slices.Contains(gm.mcpToolSuffixes, unwrapped.ToolName)) && prArg != "" {
			if found := core.FindTargetRoot(prArg, cwd, tOpts.WritableRoots, tOpts.FallbackRoot); found != "" {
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

	globalEval, gErr := loadGlobalGuardEvaluation(ctx, cli, GuardEvalPayload{
		ToolName: unwrapped.ToolName, CommandSegments: cmdSegs, Tokens: firstToks, Args: evalArgs,
		Context: map[string]any{
			"session_id": sid, "root_session_id": rsid, "is_coordinator": isCoord,
			"project_root": "", "cwd": cwd, "repo": "",
			"workspace_id": baseWSID, "branch": "", "task_id": strVal(pay["task_id"]),
		},
	})
	if gErr != nil {
		return map[string]any{"ok": true, "action": "deny", "decision": mapGuardDecision(core.GuardActionDeny, "check", gm.responseMapping), "reason": "global guard eval failed: " + gErr.Error()}, "deny"
	}

	finalDec := core.GuardDecision{Action: core.GuardActionAllow}
	actionRank := map[core.GuardAction]int{core.GuardActionAllow: 0, core.GuardActionRewrite: 1, core.GuardActionAsk: 2, core.GuardActionDeny: 3}

	for _, rt := range roots {
		var cfg *core.ProjectConfig
		if rt != "" {
			if loaded, err := core.LoadConfig(rt, pOpts); err == nil {
				cfg = &loaded
			}
		}
		wsID, branch := baseWSID, ""
		adapterRules := append([]core.CommandGuardRule(nil), globalEval.adapterRules...)
		askRules := append([]core.AskRule(nil), globalEval.askRules...)
		barriers := globalEval.barriers
		var stgBranches []string
		wrs := staticWritableRoots(cfg, cli.Env)
		if cfg != nil {
			reg := NewAppRegistry(AppRegistryOptions{
				HomeDir: cli.Env.HomeDir, ProjectRoot: cfg.ProjectRoot, Repo: cfg.Repo,
				DefaultBranch: cfg.DefaultBranch, StateDir: cli.Env.StateDir, GuardOnly: true, Apps: cfg.Apps,
			})
			leaseRepo := ""
			if wsID != "" || isMutCall {
				if ws, err := reg.Workspace(); err == nil && ws != nil {
					if leases, err := ws.Status(ctx, cfg.ProjectRoot, strPtrOrNilRT(wsID)); err == nil {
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
					for _, wr := range ws.WritableRoots(cfg.ProjectRoot) {
						if wr != "" && !slices.Contains(wrs, wr) {
							wrs = append(wrs, wr)
						}
					}
				}
			}
			hostRepo := strings.TrimSpace(cfg.Repo)
			targetRepo := firstNonEmptyRT(leaseRepo, extractArgRepo(pay, ta, evalArgs), hostRepo)
			crossRepo := targetRepo != "" && !strings.EqualFold(targetRepo, hostRepo)
			stgBranches = loadStagingBranches(cli.Env.StateDir, targetRepo, cfg.DefaultBranch)

			projApps := filterProjectGuardApps(cfg.Apps, globalEval.globalApps, globalEval.aliasMap)
			if crossRepo {
				projApps = crossRepoGuardApps(projApps, targetRepo)
			}
			guardReg := reg
			var trackerOpts map[string]any
			if crossRepo || len(globalEval.globalApps) > 0 {
				guardReg = NewAppRegistry(AppRegistryOptions{
					HomeDir: cli.Env.HomeDir, ProjectRoot: cfg.ProjectRoot, Repo: targetRepo,
					DefaultBranch: cfg.DefaultBranch, StateDir: cli.Env.StateDir, GuardOnly: true,
					Apps: projApps,
				})
			}
			if crossRepo {
				trackerOpts = map[string]any{"repos": []string{targetRepo}}
			}
			var tickets []map[string]any
			if isMutCall && branch != "" && guardReg.NeedsTickets(unwrapped.ToolName, cmdSegs) {
				if trs, err := guardReg.Trackers(); err == nil {
					for _, tr := range trs {
						if refs, err := tr.ExtractRefs(ctx, branch, trackerOpts); err == nil && len(refs) > 0 {
							if tv, err := tr.GetTickets(ctx, refs, trackerOpts); err == nil {
								tickets = append(tickets, tv.Tickets...)
							}
						}
					}
				}
			}
			guardCtxMap := map[string]any{
				"session_id": sid, "root_session_id": rsid, "is_coordinator": isCoord,
				"project_root": cfg.ProjectRoot, "cwd": cwd, "repo": targetRepo,
				"workspace_id": wsID, "branch": branch, "task_id": strVal(pay["task_id"]), "tickets": tickets,
			}
			pBarriers, bErr := guardReg.CollectDeclarativeBarriers()
			pAskRules, aErr := guardReg.CollectDeclarativeAskRules()
			rules, gErr := guardReg.CollectGuardRules(ctx, GuardEvalPayload{
				ToolName: unwrapped.ToolName, CommandSegments: cmdSegs, Tokens: firstToks, Args: evalArgs, Context: guardCtxMap,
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
		if !globalEval.espInstalled {
			barriers.EnginePerimeter = true
		}

		enforceB, dgAction := cfg != nil, core.GuardActionAllow
		if enforceB {
			dgAction = core.GuardActionAsk
		}
		gCtx := core.GuardContext{
			SessionID: sid, RootSessionID: rsid, IsCoordinator: isCoord, IsWindows: isWin,
			ProjectRoot: rt, StateDir: cli.Env.StateDir, Cwd: cwd, HomeDir: cli.Env.HomeDir,
			WorkspaceID: wsID, Branch: branch, TaskID: strVal(pay["task_id"]),
			StagingBranches: stgBranches, ProtectedPaths: gm.protectedPaths, MCPToolSuffixes: gm.mcpToolSuffixes,
			MutatingTools: gm.mutatingTools, CoordinatorBlockedTools: gm.coordinatorBlocked,
			ExecTools: gm.execTools, ReadOnlyTools: gm.readOnlyTools, SensitiveKeys: gm.sensitiveKeys,
			MCPWrappers: gm.mcpWrappers, CLIModuleAliases: []string{"core.cli", "runtime.cli"}, WritableRoots: wrs,
			ProtectedEnvVars: []string{"DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR"},
		}
		d := core.EvaluatePreTool(tn, ta, gCtx, core.PreToolOptions{
			AdapterRules: adapterRules, AskRules: askRules, Barriers: barriers, EnforceLayerB: &enforceB, DeliveryGateAction: dgAction,
			ConfigLoader: func(r string) (*core.ProjectConfig, error) {
				if cfg != nil && filepath.Clean(r) == filepath.Clean(cfg.ProjectRoot) {
					return cfg, nil
				}
				loaded, err := core.LoadConfig(r, pOpts)
				if err != nil {
					return nil, err
				}
				return &loaded, nil
			},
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
	return res, string(finalDec.Action)
}

func runGuardStop(ctx context.Context, cli CLIContext, pay map[string]any, gm guardMeta) (map[string]any, string) {
	sid, rsid, _, _, _ := extractGuardPayload(pay, gm.payloadMapping, gm.mcpWrappers)
	eff, sha, maxRetries := firstNonEmptyRT(rsid, sid), strings.TrimSpace(strVal(pay["head_sha"])), 3
	if v, ok := pay["max_retries"].(float64); ok && int(v) > 0 {
		maxRetries = int(v)
	}
	var events []core.SessionLeaseEvent
	if rawEvs, hasEvs := pay["events"].([]any); hasEvs {
		for _, item := range rawEvs {
			if m, ok := item.(map[string]any); ok {
				events = append(events, core.SessionLeaseEvent{WorkspaceID: strVal(m["workspace_id"]), Action: firstNonEmptyRT(strVal(m["action"]), "acquire"), StopStatus: strVal(m["stop_status"])})
			}
		}
	} else {
		cwd := firstNonEmptyRT(strings.TrimSpace(strVal(pay["cwd"])), cli.Cwd)
		if rt := core.FindTargetRoot(firstNonEmptyRT(strings.TrimSpace(strVal(pay["project_root"])), cwd), cwd, nil, ""); rt != "" {
			if cfg, err := core.LoadConfig(rt, cli.parseOpts()); err == nil && slices.ContainsFunc(cfg.Apps, func(b core.AppBinding) bool { return b.Enabled && slices.Contains(b.Provides, "workspace") }) {
				reg := NewAppRegistry(AppRegistryOptions{
					HomeDir: cli.Env.HomeDir, ProjectRoot: cfg.ProjectRoot, Repo: cfg.Repo,
					DefaultBranch: cfg.DefaultBranch, StateDir: cli.Env.StateDir, GuardOnly: true, Apps: cfg.Apps,
				})
				defer reg.Close()
				if ws, err := reg.Workspace(); err == nil && ws != nil {
					tCtx, cancel := context.WithTimeout(ctx, guardStopStatusTimeout)
					leases, lErr := ws.Status(tCtx, cfg.ProjectRoot, nil)
					cancel()
					if lErr != nil {
						ds := mapGuardDecision(core.GuardActionAllow, "stop", gm.responseMapping)
						return map[string]any{"ok": true, "action": "allow", "decision": ds, "reason": fmt.Sprintf("warning: workspace status unavailable (%v)", lErr)}, ds
					}
					effHash := ""
					if eff != "" {
						effHash = core.HashSessionID(eff)
					}
					for _, ls := range leases {
						if ls.State != core.LeaseStateParked && ls.State != core.LeaseStateReleased && (eff == "" || ls.Holder == eff || strings.EqualFold(ls.SessionSHA256, effHash)) {
							events = append(events, core.SessionLeaseEvent{WorkspaceID: ls.WorkspaceID, Action: "acquire"})
						}
					}
				}
			}
		}
	}

	retryPath := filepath.Join(cli.Env.StateDir, "stop-retries", ProjectSlug(firstNonEmptyRT(eff, "anon"), "")+".json")
	counts := map[core.StopRetryKey]int{}
	if b, err := os.ReadFile(retryPath); err == nil {
		var saved struct {
			Counts map[string]int `json:"counts"`
		}
		if json.Unmarshal(b, &saved) == nil {
			for _, ev := range events {
				counts[core.StopRetryKey{WorkspaceID: ev.WorkspaceID, HeadSHA: sha}] = saved.Counts[ev.WorkspaceID+"|"+sha]
			}
		}
	}
	d := core.EvaluateStop(eff, events, core.StopOptions{RetryCounts: counts, HeadSHA: sha, MaxRetries: maxRetries})
	if len(events) > 0 && len(counts) > 0 {
		outCounts := map[string]int{}
		for k, v := range counts {
			outCounts[k.WorkspaceID+"|"+k.HeadSHA] = v
		}
		_ = os.MkdirAll(filepath.Dir(retryPath), 0o700)
		_, _ = atomicWriteJSON(retryPath, map[string]any{"schema": 1, "counts": outCounts}, 0o600)
	}
	ds := mapGuardDecision(d.Action, "stop", gm.responseMapping)
	return map[string]any{"ok": true, "action": string(d.Action), "decision": ds, "reason": d.Reason}, ds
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
	pOpts := cli.parseOpts()
	srv, err := core.NewMCPServer(core.MCPServerOptions{
		Mode: mode, ProjectRoot: pf.s("project-root"), SessionID: pf.s("session"),
		ServerVersion: firstNonEmptyRT(pf.s("server-version"), Version),
		State:         core.NewStateStore(cli.Env.StateDir),
		ConfigLoader:  func(root string) (core.ProjectConfig, error) { return core.LoadConfig(root, pOpts) },
		PresetLoader:  pOpts.PresetLoader, AppManifestLoader: pOpts.AppManifestLoader,
		AdapterFactory: func(cfg core.ProjectConfig) (*core.MCPAdapterBundle, error) {
			reg := NewAppRegistry(AppRegistryOptions{HomeDir: cli.Env.HomeDir, ProjectRoot: cfg.ProjectRoot, Repo: cfg.Repo, DefaultBranch: cfg.DefaultBranch, StateDir: cli.Env.StateDir, Apps: cfg.Apps})
			fg, _ := reg.Forge()
			ws, _ := reg.Workspace()
			trs, _ := reg.Trackers()
			rvs, _ := reg.Reviewers()
			return &core.MCPAdapterBundle{Forge: fg, Workspace: ws, Trackers: trs, Reviewers: rvs, ActionResolver: reg.ActionResolver(), Close: reg.Close}, nil
		},
		AdapterCaller: func(callCtx context.Context, app, action string, callArgs map[string]any, sess string) (map[string]any, error) {
			host := NewAppHost(AppHostConfig{HomeDir: cli.Env.HomeDir, ProjectRoot: pf.s("project-root"), StateDir: cli.Env.StateDir, Resolver: resolveVerifiedApp})
			defer host.Close()
			raw, err := host.Call(callCtx, app, nil, action, map[string]any{"args": callArgs, "session_id": sess}, CallOptions{})
			if err != nil {
				return nil, err
			}
			if m, ok := raw.(map[string]any); ok {
				return m, nil
			}
			return map[string]any{"result": raw}, nil
		},
		PostMergeSync: func(projectRoot, defaultBranch string) (string, error) {
			return SyncLocalCheckout(ctx, projectRoot, defaultBranch, SyncOptions{}), nil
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
