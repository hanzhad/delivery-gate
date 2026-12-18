package core

import (
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// SessionLeaseEvent records a workspace lifecycle event for stop-hook evaluation.
type SessionLeaseEvent struct{ WorkspaceID, Action, StopStatus string }

// StopRetryKey scopes stop-hook retry counts by workspace and head commit.
type StopRetryKey struct{ WorkspaceID, HeadSHA string }

// StopOptions configures EvaluateStop retry enforcement.
type StopOptions struct {
	RetryCounts map[StopRetryKey]int
	HeadSHA     string
	MaxRetries  int
}

// GuardContext provides session, workspace, tool, and policy context for guard evaluation.
type GuardContext struct {
	SessionID, RootSessionID, ProjectRoot, StateDir, Cwd, HomeDir, WorkspaceRuleHint, WorkspaceID, Branch, TaskID string
	IsCoordinator, IsWindows                                                                                      bool
	StagingBranches, ProtectedPaths, MCPToolSuffixes, MutatingTools, CoordinatorBlockedTools                      []string
	ExecTools, CLIModuleAliases, WritableRoots, ProtectedEnvVars, SensitiveKeys, ReadOnlyTools                    []string
	ResolveHeadBranch                                                                                             func(dir string) string
}

// PreToolOptions configures EvaluatePreTool rules, config loading, and Layer B enforcement.
type PreToolOptions struct {
	AdapterRules       []CommandGuardRule
	ConfigLoader       func(root string) (*ProjectConfig, error)
	EnforceLayerB      *bool
	DeliveryGateAction GuardAction
}

var (
	guardActionRank       = map[GuardAction]int{GuardActionAllow: 0, GuardActionRewrite: 1, GuardActionAsk: 2, GuardActionDeny: 3}
	guardTerminalStatuses = wordSet("CIRCUIT_BREAKER PR_TOO_LARGE SLICE_TOO_LARGE BLOCKED_INFRA NEEDS_OWNER READY_NO_MERGE MERGED")
	guardDefaultROTools   = wordSet("read_file grep_search find_by_name list_dir view_file view_file_outline view_code_item")
	guardSensFileNames    = wordSet("agent.env lease_token signing_key signing.key auth_token auth.json lease.json signing.json")
	guardEnvTemplates     = wordSet(".env.example .env.sample .env.template")
	guardAppAskVerbs      = wordSet("register remove install update")
	guardDGSubRe          = regexp.MustCompile(`(?:^|[/\\'"(\s=:])\.delivery-gate(?:[/\\]+([^'"\s),;]+)|[/\\'"\s),;]|$)`)
)

func effectiveRootSession(c GuardContext) string {
	return firstNonEmpty(strings.TrimSpace(c.RootSessionID), strings.TrimSpace(c.SessionID))
}
func guardBaseDir(c GuardContext) string { return firstNonEmpty(c.Cwd, c.ProjectRoot) }
func denyDecision(reason string) *GuardDecision {
	return &GuardDecision{Action: GuardActionDeny, Reason: reason}
}
func pickDecision(cur GuardDecision, next *GuardDecision) GuardDecision {
	if next != nil && guardActionRank[next.Action] > guardActionRank[cur.Action] {
		return *next
	}
	return cur
}
func mergeDecision(cur GuardDecision, next *GuardDecision, rwa map[string]any) GuardDecision {
	if next == nil {
		return cur
	}
	maps.Copy(rwa, next.RewrittenArgs)
	return pickDecision(cur, next)
}
func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			m[t] = true
		}
	}
	return m
}

func findSensitiveKey(v any, keys map[string]bool) string {
	switch val := v.(type) {
	case map[string]any:
		for k, child := range val {
			if hit := findSensitiveKey(child, keys); hit != "" {
				return hit
			}
			if keys[strings.ToLower(strings.TrimSpace(k))] {
				return k
			}
		}
	case []any:
		for _, item := range val {
			if hit := findSensitiveKey(item, keys); hit != "" {
				return hit
			}
		}
	}
	return ""
}

func redactGuardReason(reason string, sensKeys map[string]bool) string {
	out := guardHex64Re.ReplaceAllString(reason, "[REDACTED]")
	if len(sensKeys) == 0 {
		return out
	}
	ks := make([]string, 0, len(sensKeys))
	for k := range sensKeys {
		ks = append(ks, regexp.QuoteMeta(k))
	}
	sort.Strings(ks)
	rx := regexp.MustCompile(`(?i)(["']?(?:` + strings.Join(ks, "|") + `)["']?\s*[:=]\s*["']?)([^\s"',}]+)(["']?)`)
	return rx.ReplaceAllString(out, "${1}[REDACTED]${3}")
}

func bindDeliveryGateMCP(ts string, args map[string]any, ctx GuardContext) *GuardDecision {
	eff := effectiveRootSession(ctx)
	if (ts != "gate_override_set" && ts != "gate_merge") || eff == "" || args == nil {
		return nil
	}
	own, rwa := strings.TrimSpace(ctx.SessionID), map[string]any{}
	rs, _ := args["session"].(string)
	if rs = strings.TrimSpace(rs); rs == "" {
		rwa["session"] = eff
	} else if own != "" && rs == own && rs != eff {
		rwa["session"] = eff
	} else if rs != eff {
		return &GuardDecision{Action: GuardActionDeny, Reason: fmt.Sprintf("foreign session '%s'", rs)}
	}
	if ts == "gate_override_set" {
		if ov, ok := args["override"].(map[string]any); ok {
			if sc, ok := ov["scope"].(map[string]any); ok {
				cpO, cpS, changed := maps.Clone(ov), maps.Clone(sc), false
				if osVal, _ := sc["session"].(string); strings.TrimSpace(osVal) != "" {
					if t := strings.TrimSpace(osVal); t != eff {
						if own != "" && t == own {
							cpS["session"], changed = eff, true
						} else {
							return &GuardDecision{Action: GuardActionDeny, Reason: fmt.Sprintf("foreign session '%s'", t)}
						}
					}
				}
				if ohVal, _ := sc["session_sha256"].(string); strings.TrimSpace(ohVal) != "" {
					if t := strings.ToLower(strings.TrimSpace(ohVal)); t != HashSessionID(eff) {
						if own != "" && t == HashSessionID(own) {
							cpS["session_sha256"], changed = HashSessionID(eff), true
						} else {
							return &GuardDecision{Action: GuardActionDeny, Reason: "foreign session_sha256"}
						}
					}
				}
				if changed {
					cpO["scope"] = cpS
					rwa["override"] = cpO
				}
			}
		}
	}
	if len(rwa) > 0 {
		return &GuardDecision{Action: GuardActionRewrite, Reason: "bind session", RewrittenArgs: rwa}
	}
	return nil
}

func configBlocksSession(ctx GuardContext, cfg *ProjectConfig) bool {
	eff := effectiveRootSession(ctx)
	if cfg == nil || (cfg.Gates.PRGateRequired && eff == "") {
		return true
	}
	if !cfg.Gates.PRGateRequired {
		return false
	}
	ss, now := HashSessionID(eff), time.Now().UTC()
	for _, o := range cfg.Overrides {
		if o.SessionSHA256 == nil || *o.SessionSHA256 != ss || o.PRGateRequired == nil || *o.PRGateRequired {
			continue
		}
		if o.ExpiresAt != nil && *o.ExpiresAt != "" {
			if exp, err := ParseUTCTimestamp(*o.ExpiresAt); err != nil || !exp.After(now) {
				continue
			}
		}
		if scopeRepo, _ := o.Scope["repo"].(string); scopeRepo == "" || scopeRepo == cfg.Repo {
			return false
		}
	}
	return true
}

func realPathKeys(raw, base string) []string {
	ap := normAbsPath(raw, base)
	if ap == "" {
		return nil
	}
	k0 := guardRootKey(ap)
	if rr, err := filepath.EvalSymlinks(ap); err == nil && rr != "" {
		if kr := guardRootKey(rr); kr != k0 {
			return []string{k0, kr}
		}
	}
	return []string{k0}
}

func inHostCheckout(targets []string, ctx GuardContext) bool {
	if ctx.ProjectRoot == "" {
		return false
	}
	base := guardBaseDir(ctx)
	prs := realPathKeys(ctx.ProjectRoot, base)
	var wrs []string
	for _, w := range ctx.WritableRoots {
		if strings.TrimSpace(w) != "" {
			wrs = append(wrs, realPathKeys(w, ctx.ProjectRoot)...)
		}
	}
	hit := func(raw string) bool {
		rps := realPathKeys(raw, base)
		inPR := slices.ContainsFunc(rps, func(rp string) bool {
			return slices.ContainsFunc(prs, func(pr string) bool { return isPathInside(rp, pr) })
		})
		inWR := slices.ContainsFunc(rps, func(rp string) bool {
			return slices.ContainsFunc(wrs, func(wr string) bool { return isPathInside(rp, wr) })
		})
		return inPR && !inWR
	}
	var filt []string
	for _, raw := range targets {
		if raw != "" && !strings.HasPrefix(raw, "-") {
			filt = append(filt, raw)
		}
	}
	if len(filt) > 0 {
		return slices.ContainsFunc(filt, hit)
	}
	return base != "" && hit(base)
}
func hostDenyReason(ctx GuardContext) string {
	if h := strings.TrimSpace(ctx.WorkspaceRuleHint); h != "" {
		return "host-checkout write blocked: read " + h + " and use an isolated workspace; if isolated workspace tools are unavailable, stop and report."
	}
	return "host-checkout write blocked: use an isolated workspace; if isolated workspace tools are unavailable, stop and report."
}

func checkDeliveryGateCLI(cmdToks []string) *GuardDecision {
	if len(cmdToks) < 2 {
		return nil
	}
	if c := guardCmdBase(cmdToks[0]); (c != "delivery-gate" && c != "pr-gate") || slices.Contains(cmdToks[1:], "--help") || slices.Contains(cmdToks[1:], "-h") {
		return nil
	}
	var pos []string
	for _, a := range cmdToks[1:] {
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, strings.ToLower(a))
		}
	}
	if len(pos) < 2 {
		return nil
	}
	ask := func(sub string) *GuardDecision {
		return &GuardDecision{Action: GuardActionAsk, Reason: "delivery-gate " + sub + " requires owner confirmation"}
	}
	if pos[0] == "app" && guardAppAskVerbs[pos[1]] {
		return ask("app " + pos[1])
	}
	if pos[0] == "app" && pos[1] == "source" && len(pos) >= 3 && (pos[2] == "add" || pos[2] == "remove") {
		return ask("app source " + pos[2])
	}
	if (pos[0] == "preset" && (pos[1] == "import" || pos[1] == "update")) || (pos[0] == "override" && (pos[1] == "add" || pos[1] == "clear")) || (pos[0] == "config" && pos[1] == "set") {
		return ask(pos[0] + " " + pos[1])
	}
	return nil
}

func checkDGSubpath(chk string, dgAction GuardAction, isRead, allowDir bool) *GuardDecision {
	var best *GuardDecision
	for _, m := range guardDGSubRe.FindAllStringSubmatch(chk, -1) {
		sub := path.Clean(strings.Trim(strings.ToLower(strings.ReplaceAll(m[1], `\`, "/")), "/"))
		if m[1] == "" || sub == "" || sub == "." {
			if !(isRead && allowDir) {
				return denyDecision("protected: .delivery-gate")
			}
			continue
		}
		if sub == "*" || sub == "**" {
			return denyDecision("protected: .delivery-gate")
		}
		if sub == ".." || strings.HasPrefix(sub, "../") {
			continue
		}
		if sub == ".gitignore" || (!isRead && (sub == "rules" || strings.HasPrefix(sub, "rules/"))) || (strings.HasPrefix(sub, ".env") && !guardEnvTemplates[sub]) {
			return denyDecision("protected: .delivery-gate/" + sub)
		}
		if sub == "config.json" && dgAction != GuardActionAllow {
			cand := GuardDecision{Action: dgAction, Reason: "protected: .delivery-gate/config.json (use gate_config_set or delivery-gate config set)"}
			if best == nil || guardActionRank[cand.Action] > guardActionRank[best.Action] {
				best = &cand
			}
		}
	}
	return best
}
func checkSensitivePaths(paths []string, ctx GuardContext, allowDir bool) *GuardDecision {
	base := guardBaseDir(ctx)
	for _, raw := range paths {
		if raw == "" || strings.HasPrefix(raw, "-") {
			continue
		}
		ap := firstNonEmpty(normAbsPath(raw, base), raw)
		if d := checkDGSubpath(strings.ToLower(strings.ReplaceAll(ap, `\`, "/")), GuardActionAllow, true, allowDir); d != nil {
			return d
		}
		bn := strings.ToLower(filepath.Base(ap))
		if bn == "agent.env" || bn == ".env" || (strings.HasPrefix(bn, ".env.") && !guardEnvTemplates[bn]) || (strings.HasSuffix(bn, ".sock") && len(bn) > 5) || guardSensFileNames[bn] {
			return denyDecision("protected: " + bn)
		}
	}
	return nil
}
func checkPerimeter(paths []string, mutating bool, ctx GuardContext, dgAction GuardAction) *GuardDecision {
	if !mutating {
		return nil
	}
	base, sdKey, hdKey := guardBaseDir(ctx), "", ""
	if ctx.StateDir != "" {
		sdKey = guardRootKey(ctx.StateDir)
	}
	if ctx.HomeDir != "" {
		hdKey = guardRootKey(ctx.HomeDir)
	}
	for _, raw := range paths {
		ap := normAbsPath(raw, base)
		if raw == "" || strings.HasPrefix(raw, "-") || ap == "" {
			continue
		}
		rk := guardRootKey(ap)
		if d := checkDGSubpath(rk, dgAction, false, false); d != nil {
			return d
		}
		if sdKey != "" && isPathInside(rk, sdKey) {
			return denyDecision("protected: state_dir")
		}
		if hdKey != "" && isPathInside(rk, hdKey) {
			return denyDecision("protected: home_dir")
		}
		for _, prt := range ctx.ProtectedPaths {
			if MatchGlob(raw, prt) || MatchGlob(ap, prt) {
				return denyDecision("protected: " + prt)
			}
		}
	}
	return nil
}

func checkStagingPush(cmdToks []string, ctx GuardContext) *GuardDecision {
	if len(cmdToks) == 0 || guardCmdBase(cmdToks[0]) != "git" {
		return nil
	}
	sub, sargs := parseGitSubcommand(cmdToks)
	st := toSet(ctx.StagingBranches)
	if sub != "push" || len(st) == 0 {
		return nil
	}
	var pos, dsts []string
	skipNext, hasTags := false, false
	for _, x := range sargs {
		if skipNext {
			skipNext = false
		} else if x == "--all" || x == "--mirror" {
			return &GuardDecision{Action: GuardActionDeny, Reason: x}
		} else if x == "--tags" {
			hasTags = true
		} else if x == "--repo" || x == "--receive-pack" || x == "--exec" || x == "-o" || x == "--push-option" {
			skipNext = true
		} else if !strings.HasPrefix(x, "-") {
			pos = append(pos, x)
		}
	}
	if len(pos) > 1 {
		for _, r := range pos[1:] {
			dst := r
			if idx := strings.LastIndexByte(r, ':'); idx >= 0 {
				dst = r[idx+1:]
			}
			dst = strings.TrimPrefix(strings.TrimLeft(dst, "+"), "refs/heads/")
			if dst == "" || strings.ContainsAny(dst, "*?[") || st[dst] {
				return &GuardDecision{Action: GuardActionDeny, Reason: fmt.Sprintf("push staging '%s'", firstNonEmpty(dst, ":"))}
			}
			dsts = append(dsts, dst)
		}
	}
	if (hasTags && len(dsts) == 0) || (len(dsts) > 0 && !slices.Contains(dsts, "HEAD")) {
		return nil
	}
	br := strings.TrimSpace(ctx.Branch)
	if ctx.ResolveHeadBranch != nil && guardBaseDir(ctx) != "" {
		if r := strings.TrimSpace(ctx.ResolveHeadBranch(guardBaseDir(ctx))); r != "" && r != "HEAD" {
			br = r
		}
	}
	if st[br] {
		return &GuardDecision{Action: GuardActionDeny, Reason: fmt.Sprintf("push staging '%s'", br)}
	}
	if br == "" {
		return &GuardDecision{Action: GuardActionAsk, Reason: "unverified push"}
	}
	return nil
}

func shouldRunMCPMatcher(toolName, ts string, ctx GuardContext, hasSeg bool) bool {
	rn := strings.TrimSpace(toolName)
	return rn == "call_mcp_tool" || strings.HasPrefix(rn, "mcp_") || strings.Contains(rn, "__") || strings.Contains(rn, ":") ||
		slices.Contains(guardBuiltinMCPSuffixes, ts) || toSet(ctx.MCPToolSuffixes)[ts] ||
		(!hasSeg && !toSet(ctx.ExecTools)[ts] && !toSet(ctx.MutatingTools)[ts] && !toSet(ctx.ReadOnlyTools)[ts] && !guardDefaultROTools[ts])
}

// EvaluatePreTool evaluates security barriers, policy rules, and adapter guard matchers for a tool call.
func EvaluatePreTool(toolName string, args any, ctx GuardContext, opts PreToolOptions) GuardDecision {
	uw := UnwrapMCPCall(toolName, args, ctx.MCPToolSuffixes)
	if uw.Decision != nil {
		return *uw.Decision
	}
	ts, uArgs := uw.ToolName, uw.Args
	sensKeys := make(map[string]bool, len(ctx.SensitiveKeys))
	for _, k := range ctx.SensitiveKeys {
		if s := strings.ToLower(strings.TrimSpace(k)); s != "" {
			sensKeys[s] = true
		}
	}
	if len(sensKeys) > 0 {
		if hit := firstNonEmpty(findSensitiveKey(uArgs, sensKeys), findSensitiveKey(args, sensKeys)); hit != "" {
			return GuardDecision{Action: GuardActionDeny, Reason: "forbidden argument: " + hit}
		}
	}
	enforceLayerB, dgAction := opts.EnforceLayerB == nil || *opts.EnforceLayerB, opts.DeliveryGateAction
	if dgAction == "" {
		dgAction = GuardActionAsk
	}
	mt, cbt, msfx := toSet(ctx.MutatingTools), toSet(ctx.CoordinatorBlockedTools), toSet(ctx.MCPToolSuffixes)
	isMCP, cfgLoaded := msfx[ts], false
	var cfgVal *ProjectConfig
	getCfg := func() *ProjectConfig {
		if !cfgLoaded {
			cfgLoaded = true
			if opts.ConfigLoader != nil && ctx.ProjectRoot != "" {
				cfgVal, _ = opts.ConfigLoader(ctx.ProjectRoot)
			}
		}
		return cfgVal
	}
	hostBarrier := func(targets []string) *GuardDecision {
		if !enforceLayerB || isMCP || ctx.ProjectRoot == "" || !inHostCheckout(targets, ctx) {
			return nil
		}
		if g := getCfg(); g != nil && configBlocksSession(ctx, g) {
			return denyDecision(hostDenyReason(ctx))
		}
		return nil
	}
	dec, rwa := GuardDecision{Action: GuardActionAllow}, map[string]any{}
	if enforceLayerB && (ts == "gate_config_set" || ts == "gate_override_set") {
		dec = GuardDecision{Action: GuardActionAsk, Reason: ts}
	}
	if enforceLayerB {
		dec = mergeDecision(dec, bindDeliveryGateMCP(ts, uArgs, ctx), rwa)
	}
	ps, segs := extractMapPaths(uArgs), SplitShellSegments(extractRawCommandTokens(uArgs))
	var views, stack []string
	seenViews, cdir := map[string]bool{}, ctx.Cwd
	var evalSeg func(sp []ShellToken, c GuardContext, jn string) string
	evalSeg = func(sp []ShellToken, c GuardContext, jn string) string {
		un := UnwrapCommand(sp, c.CLIModuleAliases, guardBaseDir(c))
		if hasControlOp(un.Tokens) {
			sd := un.Dir
			for _, sub := range SplitShellSegments(un.Tokens) {
				sc := c
				sc.Cwd = sd
				sd = evalSeg(sub.Tokens, sc, sub.JoinerAfter)
			}
			return c.Cwd
		}
		bc := c.Cwd
		c.Cwd = un.Dir
		cmdToks, redirs := SplitRedirections(un.Tokens, c.IsWindows)
		if len(cmdToks) > 0 {
			if s := strings.Join(cmdToks, " "); !seenViews[s] {
				seenViews[s] = true
				views = append(views, s)
			}
		}
		dec = pickDecision(dec, checkDeliveryGateCLI(cmdToks))
		cmdMut := IsMutatingCommand(un.Tokens, c.IsWindows)
		allArgs := append(append([]string(nil), cmdToks[min(1, len(cmdToks)):]...), redirs...)
		dec = pickDecision(dec, checkSensitivePaths(allArgs, c, false))
		if enforceLayerB {
			dec = pickDecision(dec, checkStagingPush(cmdToks, c))
			dec = pickDecision(dec, checkPerimeter(allArgs, cmdMut || len(redirs) > 0, c, dgAction))
			if cmdMut {
				dec = pickDecision(dec, hostBarrier(redirs))
			}
		}
		if jn != "|" && len(un.Tokens) > 0 && guardDirChangeCmds[guardCmdBase(un.Tokens[0].Value)] {
			_, nd := extractSegmentTargets(sp, un.Tokens, un.Dir, &stack, guardBaseDir(c), false, jn, c.IsWindows)
			return nd
		}
		return bc
	}
	for _, seg := range segs {
		sc := ctx
		sc.Cwd = cdir
		if c2 := evalSeg(seg.Tokens, sc, seg.JoinerAfter); seg.JoinerAfter != "|" {
			cdir = c2
		}
	}
	if len(ps) > 0 {
		dec = pickDecision(dec, checkSensitivePaths(ps, ctx, ts == "list_dir"))
		if enforceLayerB {
			dec = pickDecision(dec, checkPerimeter(ps, mt[ts], ctx, dgAction))
		}
	}
	runMCP := shouldRunMCPMatcher(toolName, ts, ctx, len(segs) > 0)
	for _, rule := range opts.AdapterRules {
		for _, v := range views {
			if rule.Matcher != nil {
				dec = mergeDecision(dec, rule.Matcher(v, uArgs), rwa)
			}
		}
		if runMCP && rule.MCPMatcher != nil && uArgs != nil {
			dec = mergeDecision(dec, rule.MCPMatcher(ts, uArgs), rwa)
		}
	}
	if enforceLayerB && ctx.IsCoordinator && (cbt[ts] || mt[ts]) && configBlocksSession(ctx, getCfg()) {
		dec = pickDecision(dec, denyDecision("coordinator barrier"))
	}
	if enforceLayerB && !isMCP && mt[ts] {
		dec = pickDecision(dec, hostBarrier(ps))
	}
	if dec.Reason != "" {
		dec.Reason = redactGuardReason(dec.Reason, sensKeys)
	}
	dec.RewrittenArgs = nil
	if dec.Action != GuardActionDeny && len(rwa) > 0 {
		dec.RewrittenArgs = rwa
	}
	return dec
}

// EvaluateStop blocks session exit when active workspace leases remain open within retry limits.
func EvaluateStop(_ string, events []SessionLeaseEvent, opts StopOptions) GuardDecision {
	maxRetries := opts.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	var openOrder, pending []string
	openSet := map[string]bool{}
	for _, ev := range events {
		wid := strings.TrimSpace(ev.WorkspaceID)
		if wid == "" {
			continue
		}
		act, st := strings.ToLower(strings.TrimSpace(ev.Action)), strings.ToUpper(strings.TrimSpace(ev.StopStatus))
		if (act == "acquire" || act == "resume") && !guardTerminalStatuses[st] {
			if !openSet[wid] {
				openOrder = append(openOrder, wid)
			}
			openSet[wid] = true
		} else if act == "acquire" || act == "resume" || act == "release" || act == "park" || guardTerminalStatuses[st] {
			delete(openSet, wid)
		}
	}
	for _, wid := range openOrder {
		if !openSet[wid] {
			continue
		}
		key := StopRetryKey{WorkspaceID: wid, HeadSHA: opts.HeadSHA}
		if cnt := opts.RetryCounts[key]; cnt < maxRetries {
			if opts.RetryCounts != nil {
				opts.RetryCounts[key] = cnt + 1
			}
			pending = append(pending, fmt.Sprintf("'%s' (%d/%d)", wid, cnt+1, maxRetries))
		}
	}
	if len(pending) == 1 {
		return *denyDecision("open lease " + pending[0])
	}
	if len(pending) > 1 {
		return *denyDecision("open leases " + strings.Join(pending, ", "))
	}
	if len(openSet) > 0 {
		return GuardDecision{Action: GuardActionAllow, Reason: "retry limit reached"}
	}
	return GuardDecision{Action: GuardActionAllow, Reason: "no open leases"}
}
