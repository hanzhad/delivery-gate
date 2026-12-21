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
	MCPWrappers                                                                                                   []MCPWrapperSpec
	ResolveHeadBranch                                                                                             func(dir string) string
}

// AskRuleTarget scopes which tool inputs an AskRule matches against.
type AskRuleTarget string

const (
	AskRuleTargetAllArgs      AskRuleTarget = "all_args"
	AskRuleTargetPathsAndExec AskRuleTarget = "paths_and_exec"
	AskRuleTargetExec         AskRuleTarget = "exec"
)

// AskRule defines a declarative regex guard rule evaluated against tool calls.
type AskRule struct {
	Name     string
	Regex    *regexp.Regexp
	Action   GuardAction
	Reason   string
	ExecOnly bool
	Target   AskRuleTarget
	Tools    []string
}

// GuardBarriers activates pure declarative guard barriers enabled by external guard apps.
type GuardBarriers struct {
	HostCheckoutWrite   bool
	CoordinatorMutating bool
	EnginePerimeter     bool
}

// PreToolOptions configures EvaluatePreTool rules, config loading, declarative barriers, and Layer B enforcement.
type PreToolOptions struct {
	AdapterRules       []CommandGuardRule
	AskRules           []AskRule
	Barriers           GuardBarriers
	ConfigLoader       func(root string) (*ProjectConfig, error)
	EnforceLayerB      *bool
	DeliveryGateAction GuardAction
}

var (
	guardActionRank       = map[GuardAction]int{GuardActionAllow: 0, GuardActionRewrite: 1, GuardActionAsk: 2, GuardActionDeny: 3}
	guardTerminalStatuses = wordSet("CIRCUIT_BREAKER PR_TOO_LARGE SLICE_TOO_LARGE BLOCKED_INFRA NEEDS_OWNER READY_NO_MERGE MERGED")
	guardEnvTemplates     = wordSet(".env.example .env.sample .env.template")
	guardAppAskVerbs      = wordSet("register remove install update")
	guardDGCLIValFlags    = wordSet("--session --source --format --name --ref --version --project-root --preset-file --repo -o --output --harness --apps --mode --workspace-id --port --kind --tag --pr --task --id --branch --head-sha --holder-session-sha256 --holder --timeout --cwd --reason --default-branch --from --preset --staging-base --range --config --head --base --title --body")
	guardDGSubRe          = regexp.MustCompile(`(?:^|[/\\'"(\s=:])\.delivery-gate(?:[/\\]+([^'"\s),;]+)|[/\\'"\s),;]|$)`)
	guardPwshWriteCmds    = wordSet("set-content out-file add-content new-item remove-item move-item copy-item")
	guardPwshPathFlags    = wordSet("-path -literalpath -filepath -destination")
	guardPwshNonPathFlags = wordSet("-value -encoding -itemtype -width -delimiter -stream -credential -filter -include -exclude -name")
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
	if next != nil {
		maps.Copy(rwa, next.RewrittenArgs)
	}
	return pickDecision(cur, next)
}
func toSet(items []string, lower bool) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		if t := strings.TrimSpace(s); lower && t != "" {
			m[strings.ToLower(t)] = true
		} else if t != "" {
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
	var ks []string
	for k := range sensKeys {
		ks = append(ks, regexp.QuoteMeta(k))
	}
	sort.Strings(ks)
	return regexp.MustCompile(`(?i)(["']?(?:`+strings.Join(ks, "|")+`)["']?\s*[:=]\s*["']?)([^\s"',}]+)(["']?)`).ReplaceAllString(out, "${1}[REDACTED]${3}")
}

func bindDeliveryGateMCP(ts string, args map[string]any, ctx GuardContext) *GuardDecision {
	eff := effectiveRootSession(ctx)
	if (ts != "gate_override_set" && ts != "gate_merge") || eff == "" || args == nil {
		return nil
	}
	own, rwa := strings.TrimSpace(ctx.SessionID), map[string]any{}
	if rs, _ := args["session"].(string); strings.TrimSpace(rs) == "" || (own != "" && strings.TrimSpace(rs) == own && strings.TrimSpace(rs) != eff) {
		rwa["session"] = eff
	} else if strings.TrimSpace(rs) != eff {
		return denyDecision(fmt.Sprintf("foreign session '%s'", strings.TrimSpace(rs)))
	}
	if ov, ok := args["override"].(map[string]any); ts == "gate_override_set" && ok {
		if sc, ok := ov["scope"].(map[string]any); ok {
			cpO, cpS, changed := maps.Clone(ov), maps.Clone(sc), false
			if s, _ := sc["session"].(string); strings.TrimSpace(s) != "" && strings.TrimSpace(s) != eff {
				if own == "" || strings.TrimSpace(s) != own {
					return denyDecision(fmt.Sprintf("foreign session '%s'", strings.TrimSpace(s)))
				}
				cpS["session"], changed = eff, true
			}
			if h, _ := sc["session_sha256"].(string); strings.TrimSpace(h) != "" && strings.ToLower(strings.TrimSpace(h)) != HashSessionID(eff) {
				if own == "" || strings.ToLower(strings.TrimSpace(h)) != HashSessionID(own) {
					return denyDecision("foreign session_sha256")
				}
				cpS["session_sha256"], changed = HashSessionID(eff), true
			}
			if changed {
				cpO["scope"], rwa["override"] = cpS, cpO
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
		if repo, _ := o.Scope["repo"].(string); repo == "" || repo == cfg.Repo {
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
	if rr, err := filepath.EvalSymlinks(ap); err == nil && rr != "" && guardRootKey(rr) != k0 {
		return []string{k0, guardRootKey(rr)}
	}
	return []string{k0}
}
func inHostCheckout(targets []string, ctx GuardContext) bool {
	if ctx.ProjectRoot == "" {
		return false
	}
	base, prs := guardBaseDir(ctx), realPathKeys(ctx.ProjectRoot, guardBaseDir(ctx))
	var wrs, filt []string
	for _, w := range ctx.WritableRoots {
		if strings.TrimSpace(w) != "" {
			wrs = append(wrs, realPathKeys(w, ctx.ProjectRoot)...)
		}
	}
	for _, raw := range targets {
		if raw != "" && !strings.HasPrefix(raw, "-") {
			filt = append(filt, raw)
		}
	}
	hit := func(raw string) bool {
		rps := realPathKeys(raw, base)
		inAny := func(roots []string) bool {
			return slices.ContainsFunc(rps, func(rp string) bool {
				return slices.ContainsFunc(roots, func(r string) bool { return isPathInside(rp, r) })
			})
		}
		return inAny(prs) && !inAny(wrs)
	}
	return (len(filt) > 0 && slices.ContainsFunc(filt, hit)) || (len(filt) == 0 && base != "" && hit(base))
}
func inRepoOrWritableRoots(targets []string, ctx GuardContext) bool {
	var filt []string
	for _, raw := range targets {
		if raw != "" && !strings.HasPrefix(raw, "-") {
			filt = append(filt, raw)
		}
	}
	if len(filt) == 0 {
		return true
	}
	base := guardBaseDir(ctx)
	var roots []string
	if ctx.ProjectRoot != "" {
		roots = append(roots, realPathKeys(ctx.ProjectRoot, base)...)
	}
	wrBase := firstNonEmpty(ctx.ProjectRoot, base)
	for _, w := range ctx.WritableRoots {
		if strings.TrimSpace(w) != "" {
			roots = append(roots, realPathKeys(w, wrBase)...)
		}
	}
	if len(roots) == 0 {
		return false
	}
	return slices.ContainsFunc(filt, func(raw string) bool {
		return slices.ContainsFunc(realPathKeys(raw, base), func(rp string) bool {
			return slices.ContainsFunc(roots, func(r string) bool { return isPathInside(rp, r) })
		})
	})
}
func hostDenyReason(ctx GuardContext) string {
	if h := strings.TrimSpace(ctx.WorkspaceRuleHint); h != "" {
		return "host-checkout write blocked: read " + h + " and use an isolated workspace; if isolated workspace tools are unavailable, stop and report."
	}
	return "host-checkout write blocked: use an isolated workspace; if isolated workspace tools are unavailable, stop and report."
}
func checkDeliveryGateCLI(cmdToks []string) *GuardDecision {
	if len(cmdToks) < 2 || (guardCmdBase(cmdToks[0]) != "delivery-gate" && guardCmdBase(cmdToks[0]) != "pr-gate") {
		return nil
	}
	var pos []string
	for i := 1; i < len(cmdToks) && cmdToks[i] != "--"; i++ {
		t := cmdToks[i]
		if t == "-h" || t == "--help" {
			return nil
		}
		if guardDGCLIValFlags[t] && i+1 < len(cmdToks) {
			i++
		} else if !strings.HasPrefix(t, "-") {
			pos = append(pos, strings.ToLower(t))
		}
	}
	if len(pos) < 2 {
		return nil
	}
	sub := ""
	if pos[0] == "app" && guardAppAskVerbs[pos[1]] {
		sub = "app " + pos[1]
	} else if pos[0] == "app" && pos[1] == "source" && len(pos) >= 3 && (pos[2] == "add" || pos[2] == "remove") {
		sub = "app source " + pos[2]
	} else if (pos[0] == "preset" && (pos[1] == "import" || pos[1] == "update" || pos[1] == "remove")) || (pos[0] == "override" && (pos[1] == "add" || pos[1] == "clear")) || (pos[0] == "config" && pos[1] == "set") {
		sub = pos[0] + " " + pos[1]
	}
	if sub != "" {
		return &GuardDecision{Action: GuardActionAsk, Reason: "delivery-gate " + sub + " requires owner confirmation"}
	}
	return nil
}
func isSecretDGFile(sub string) bool {
	bn := path.Base(sub)
	return (strings.HasPrefix(bn, ".env") && !guardEnvTemplates[bn]) ||
		strings.HasSuffix(bn, ".key") || strings.HasSuffix(bn, ".pem")
}
func checkDGSubpath(chk string, dgAction GuardAction, isRead bool) *GuardDecision {
	var best *GuardDecision
	for _, m := range guardDGSubRe.FindAllStringSubmatch(chk, -1) {
		sub := path.Clean(strings.Trim(strings.ToLower(strings.ReplaceAll(m[1], `\`, "/")), "/"))
		if sub == "*" || sub == "**" {
			return denyDecision("protected: .delivery-gate")
		}
		if m[1] == "" || sub == "" || sub == "." {
			if !isRead {
				return denyDecision("protected: .delivery-gate")
			}
			continue
		}
		if sub == ".." || strings.HasPrefix(sub, "../") {
			continue
		}
		if isSecretDGFile(sub) || (!isRead && (sub == ".gitignore" || sub == "rules" || strings.HasPrefix(sub, "rules/"))) {
			return denyDecision("protected: .delivery-gate/" + sub)
		}
		if sub == "config.json" && dgAction != GuardActionAllow && (best == nil || guardActionRank[dgAction] > guardActionRank[best.Action]) {
			best = &GuardDecision{Action: dgAction, Reason: "protected: .delivery-gate/config.json (use gate_config_set or delivery-gate config set)"}
		}
	}
	return best
}
func checkSensitivePaths(paths []string, ctx GuardContext) *GuardDecision {
	base := guardBaseDir(ctx)
	for _, raw := range paths {
		if raw == "" || strings.HasPrefix(raw, "-") {
			continue
		}
		ap := firstNonEmpty(normAbsPath(raw, base), raw)
		if d := checkDGSubpath(strings.ToLower(strings.ReplaceAll(ap, `\`, "/")), GuardActionAllow, true); d != nil {
			return d
		}
	}
	return nil
}
func checkPerimeter(paths []string, mutating, layerB bool, ctx GuardContext, dgAction GuardAction) *GuardDecision {
	if !mutating || (!layerB && ctx.HomeDir == "") {
		return nil
	}
	base, sdKey, hdKey := guardBaseDir(ctx), "", ""
	if layerB && ctx.StateDir != "" {
		sdKey = guardRootKey(ctx.StateDir)
	}
	if ctx.HomeDir != "" {
		hdKey = guardRootKey(ctx.HomeDir)
	}
	var wrs []string
	for _, w := range ctx.WritableRoots {
		if wn := normAbsPath(w, base); wn != "" {
			wrs = append(wrs, guardRootKey(wn))
		}
	}
	for _, raw := range paths {
		ap := normAbsPath(raw, base)
		if raw == "" || strings.HasPrefix(raw, "-") || ap == "" {
			continue
		}
		rk, wrHit := guardRootKey(ap), ""
		if idx := slices.IndexFunc(wrs, func(w string) bool { return !hasParentTraversal(raw) && isPathInside(rk, w) }); idx >= 0 {
			wrHit = wrs[idx]
		}
		if layerB {
			chk := rk
			if wrHit != "" && len(rk) > len(wrHit) {
				chk = strings.TrimPrefix(rk[len(wrHit):], "/")
			}
			if d := checkDGSubpath(chk, dgAction, false); d != nil {
				return d
			}
			if wrHit == "" && sdKey != "" && isPathInside(rk, sdKey) {
				return denyDecision("protected: state_dir")
			}
		}
		if wrHit == "" && hdKey != "" && isPathInside(rk, hdKey) {
			return denyDecision("protected: home_dir")
		}
		if idx := slices.IndexFunc(ctx.ProtectedPaths, func(prt string) bool { return MatchGlob(raw, prt) || MatchGlob(ap, prt) }); layerB && idx >= 0 {
			return denyDecision("protected: " + ctx.ProtectedPaths[idx])
		}
	}
	return nil
}
func segWriteTargets(cmdToks []string) []string {
	if len(cmdToks) == 0 {
		return nil
	}
	c, args := guardCmdBase(cmdToks[0]), cmdToks[1:]
	if c == "git" {
		var dirs []string
		for i := 0; i < len(args) && strings.HasPrefix(args[i], "-"); {
			if m := guardGitCDirRe.FindStringSubmatch(args[i]); m != nil {
				dirs, i = append(dirs, firstNonEmpty(m[1], m[2])), i+1
			} else if (args[i] == "-C" || args[i] == "--work-tree") && i+1 < len(args) {
				dirs, i = append(dirs, args[i+1]), i+2
			} else if guardGitValFlags[args[i]] && i+1 < len(args) {
				i += 2
			} else {
				i++
			}
		}
		return dirs
	}
	if (guardPyCmdRe.MatchString(c) && slices.Contains(args, "-c")) || ((c == "node" || c == "ruby" || c == "perl") && (slices.Contains(args, "-e") || slices.Contains(args, "-p"))) {
		return nil
	}
	if guardPwshWriteCmds[c] {
		var named, pos []string
		for i := 0; i < len(args); i++ {
			a := args[i]
			if strings.HasPrefix(a, "-") {
				lo := strings.ToLower(a)
				flag, val, hasSep := lo, "", false
				if idx := strings.IndexAny(a, ":="); idx > 0 {
					flag, val, hasSep = strings.ToLower(a[:idx]), a[idx+1:], true
				}
				if guardPwshPathFlags[flag] {
					if hasSep {
						if val != "" {
							named = append(named, val)
						}
					} else if i+1 < len(args) {
						named = append(named, args[i+1])
						i++
					}
				} else if guardPwshNonPathFlags[flag] && !hasSep && i+1 < len(args) {
					i++
				}
				continue
			}
			if a != "" {
				pos = append(pos, a)
			}
		}
		if len(named) > 0 {
			return named
		}
		return pos
	}
	var out []string
	for _, a := range args {
		if c == "dd" && strings.HasPrefix(a, "of=") && len(a) > 3 {
			out = append(out, a[3:])
		} else if c != "dd" && a != "" && !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	if (c == "cp" || c == "ln" || c == "install") && len(out) >= 2 {
		return out[len(out)-1:]
	}
	if c == "chmod" || c == "chown" || c == "sed" || c == "awk" {
		return out[min(1, len(out)):]
	}
	return out
}
func checkStagingPush(cmdToks []string, ctx GuardContext) *GuardDecision {
	if len(cmdToks) == 0 || guardCmdBase(cmdToks[0]) != "git" {
		return nil
	}
	sub, sargs := parseGitSubcommand(cmdToks)
	st := toSet(ctx.StagingBranches, false)
	if sub != "push" || len(st) == 0 {
		return nil
	}
	var pos, dsts []string
	skipNext, hasTags := false, false
	for _, x := range sargs {
		if skipNext {
			skipNext = false
		} else if x == "--all" || x == "--mirror" {
			return denyDecision(x)
		} else if x == "--tags" {
			hasTags = true
		} else if x == "--repo" || x == "--receive-pack" || x == "--exec" || x == "-o" || x == "--push-option" {
			skipNext = true
		} else if !strings.HasPrefix(x, "-") {
			pos = append(pos, x)
		}
	}
	for _, r := range pos[min(1, len(pos)):] {
		dst := r
		if idx := strings.LastIndexByte(r, ':'); idx >= 0 {
			dst = r[idx+1:]
		}
		dst = strings.TrimPrefix(strings.TrimLeft(dst, "+"), "refs/heads/")
		if dst == "" || strings.ContainsAny(dst, "*?[") || st[dst] {
			return denyDecision(fmt.Sprintf("push staging '%s'", firstNonEmpty(dst, ":")))
		}
		dsts = append(dsts, dst)
	}
	if (hasTags && len(dsts) == 0) || (len(dsts) > 0 && !slices.Contains(dsts, "HEAD")) {
		return nil
	}
	br := strings.TrimSpace(ctx.Branch)
	if br == "HEAD" {
		br = ""
	}
	if ctx.ResolveHeadBranch != nil && guardBaseDir(ctx) != "" {
		if r := strings.TrimSpace(ctx.ResolveHeadBranch(guardBaseDir(ctx))); r != "" && r != "HEAD" {
			br = r
		}
	}
	if st[br] {
		return denyDecision(fmt.Sprintf("push staging '%s'", br))
	}
	if br == "" {
		return &GuardDecision{Action: GuardActionAsk, Reason: "unverified push"}
	}
	return nil
}
func shouldRunMCPMatcher(toolName, ts string, ctx GuardContext, hasSeg bool) bool {
	rn := strings.TrimSpace(toolName)
	_, isWrapper := findMCPWrapper(rn, ctx.MCPWrappers)
	return isWrapper || strings.HasPrefix(rn, "mcp_") || strings.Contains(rn, "__") || strings.Contains(rn, ":") ||
		slices.Contains(guardBuiltinMCPSuffixes, ts) || toSet(ctx.MCPToolSuffixes, false)[ts] ||
		(!hasSeg && !toSet(ctx.ExecTools, false)[ts] && !toSet(ctx.MutatingTools, false)[ts] && !toSet(ctx.ReadOnlyTools, false)[ts])
}

func collectStringLeaves(v any, out *[]string) {
	switch val := v.(type) {
	case string:
		if val != "" {
			*out = append(*out, val)
		}
	case map[string]any:
		ks := make([]string, 0, len(val))
		for k := range val {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			collectStringLeaves(val[k], out)
		}
	case []any:
		for _, item := range val {
			collectStringLeaves(item, out)
		}
	case []string:
		for _, item := range val {
			if item != "" {
				*out = append(*out, item)
			}
		}
	}
}

func evalAskRules(ts string, uArgs map[string]any, ps, views, redirs []string, ctx GuardContext, rules []AskRule) *GuardDecision {
	if len(rules) == 0 {
		return nil
	}
	isExecTool := toSet(ctx.ExecTools, false)[ts]
	execTargets := make([]string, 0, len(views)+len(redirs))
	execTargets = append(execTargets, views...)
	execTargets = append(execTargets, redirs...)
	var leaves []string
	leavesLoaded := false
	var best *GuardDecision
	for _, rule := range rules {
		if rule.Regex == nil {
			continue
		}
		act := rule.Action
		if act == "" {
			act = GuardActionAsk
		}
		if act != GuardActionAsk && act != GuardActionDeny {
			continue
		}
		if len(rule.Tools) > 0 && !slices.Contains(rule.Tools, ts) {
			continue
		}
		tgt := rule.Target
		if tgt == "" {
			if rule.ExecOnly {
				tgt = AskRuleTargetExec
			} else {
				tgt = AskRuleTargetAllArgs
			}
		}
		var targets []string
		switch tgt {
		case AskRuleTargetExec:
			if !isExecTool || len(execTargets) == 0 {
				continue
			}
			targets = execTargets
		case AskRuleTargetPathsAndExec:
			if isExecTool || len(execTargets) > 0 {
				targets = execTargets
			} else {
				targets = ps
			}
		case AskRuleTargetAllArgs:
			if len(execTargets) > 0 {
				targets = execTargets
			} else {
				if !leavesLoaded {
					collectStringLeaves(uArgs, &leaves)
					leavesLoaded = true
				}
				targets = leaves
			}
		default:
			continue
		}
		for _, s := range targets {
			if rule.Regex.MatchString(s) {
				reason := firstNonEmpty(rule.Reason, rule.Name, "blocked by guard rule")
				cand := &GuardDecision{Action: act, Reason: reason}
				if best == nil || guardActionRank[cand.Action] > guardActionRank[best.Action] {
					best = cand
				}
				break
			}
		}
	}
	return best
}

// EvaluatePreTool evaluates security barriers, policy rules, and adapter guard matchers for a tool call.
func EvaluatePreTool(toolName string, args any, ctx GuardContext, opts PreToolOptions) GuardDecision {
	uw := UnwrapMCPCall(toolName, args, ctx.MCPToolSuffixes, ctx.MCPWrappers)
	if uw.Decision != nil {
		return *uw.Decision
	}
	ts, uArgs, sensKeys := uw.ToolName, uw.Args, toSet(ctx.SensitiveKeys, true)
	if hit := firstNonEmpty(findSensitiveKey(uArgs, sensKeys), findSensitiveKey(args, sensKeys)); len(sensKeys) > 0 && hit != "" {
		return *denyDecision("forbidden argument: " + hit)
	}
	enforceLayerB, dgAction := opts.EnforceLayerB == nil || *opts.EnforceLayerB, GuardAction(firstNonEmpty(string(opts.DeliveryGateAction), string(GuardActionAsk)))
	enginePerimeter := opts.Barriers.EnginePerimeter
	mt, cbt, isMCP, cfgLoaded := toSet(ctx.MutatingTools, false), toSet(ctx.CoordinatorBlockedTools, false), toSet(ctx.MCPToolSuffixes, false)[ts], false
	var cfgVal *ProjectConfig
	getCfg := func() *ProjectConfig {
		if !cfgLoaded && opts.ConfigLoader != nil && ctx.ProjectRoot != "" {
			cfgVal, _ = opts.ConfigLoader(ctx.ProjectRoot)
		}
		cfgLoaded = true
		return cfgVal
	}
	hostBarrier := func(c GuardContext, targets []string) *GuardDecision {
		if enforceLayerB && !isMCP && c.ProjectRoot != "" && inHostCheckout(targets, c) {
			if opts.Barriers.HostCheckoutWrite {
				return denyDecision(hostDenyReason(c))
			}
			if g := getCfg(); g != nil && configBlocksSession(c, g) {
				return denyDecision(hostDenyReason(c))
			}
		}
		return nil
	}
	dec, rwa := GuardDecision{Action: GuardActionAllow}, map[string]any{}
	if enforceLayerB {
		if enginePerimeter && (ts == "gate_config_set" || ts == "gate_override_set") {
			dec = GuardDecision{Action: GuardActionAsk, Reason: ts}
		}
		dec = mergeDecision(dec, bindDeliveryGateMCP(ts, uArgs, ctx), rwa)
	}
	ps, segs := extractMapPaths(uArgs), SplitShellSegments(extractRawCommandTokens(uArgs))
	var views, allRedirs, stack []string
	seenViews, seenRedirs, cdir := map[string]bool{}, map[string]bool{}, ctx.Cwd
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
		if s := strings.Join(cmdToks, " "); len(cmdToks) > 0 && !seenViews[s] {
			seenViews[s], views = true, append(views, s)
		}
		for _, r := range redirs {
			if r != "" && !seenRedirs[r] {
				seenRedirs[r], allRedirs = true, append(allRedirs, r)
			}
		}
		if enginePerimeter {
			dec = pickDecision(dec, checkDeliveryGateCLI(cmdToks))
		}
		cmdOnly := make([]ShellToken, len(cmdToks))
		for i, v := range cmdToks {
			cmdOnly[i] = ShellToken{Value: v, Quoted: true}
		}
		cmdMut := IsMutatingCommand(cmdOnly, c.IsWindows)
		allArgs := append(append([]string(nil), cmdToks[min(1, len(cmdToks)):]...), redirs...)
		if enginePerimeter {
			dec = pickDecision(dec, checkSensitivePaths(allArgs, c))
		}
		var writeArgs []string
		if cmdMut {
			wt := segWriteTargets(cmdToks)
			writeArgs, dec = append(writeArgs, wt...), pickDecision(dec, hostBarrier(c, wt))
		}
		if len(redirs) > 0 {
			writeArgs, dec = append(writeArgs, redirs...), pickDecision(dec, hostBarrier(c, redirs))
		}
		if enforceLayerB {
			dec = pickDecision(dec, checkStagingPush(cmdToks, c))
		}
		if enginePerimeter {
			dec = pickDecision(dec, checkPerimeter(writeArgs, len(writeArgs) > 0, enforceLayerB, c, dgAction))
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
	if enginePerimeter && len(ps) > 0 {
		dec = pickDecision(dec, checkSensitivePaths(ps, ctx))
		dec = pickDecision(dec, checkPerimeter(ps, mt[ts], enforceLayerB, ctx, dgAction))
	}
	dec = pickDecision(dec, evalAskRules(ts, uArgs, ps, views, allRedirs, ctx, opts.AskRules))
	runMCP := shouldRunMCPMatcher(toolName, ts, ctx, len(segs) > 0)
	for _, rule := range opts.AdapterRules {
		if rule.Matcher != nil {
			for _, v := range views {
				dec = mergeDecision(dec, rule.Matcher(v, uArgs), rwa)
			}
		}
		if runMCP && rule.MCPMatcher != nil && uArgs != nil {
			dec = mergeDecision(dec, rule.MCPMatcher(ts, uArgs), rwa)
		}
	}
	if enforceLayerB && ctx.IsCoordinator && (cbt[ts] || (mt[ts] && inRepoOrWritableRoots(ps, ctx))) {
		if opts.Barriers.CoordinatorMutating {
			dec = pickDecision(dec, denyDecision("coordinator barrier"))
		} else if g := getCfg(); g != nil && configBlocksSession(ctx, g) {
			dec = pickDecision(dec, denyDecision("coordinator barrier"))
		}
	}
	if enforceLayerB && !isMCP && mt[ts] {
		dec = pickDecision(dec, hostBarrier(ctx, ps))
	}
	dec.Reason, dec.RewrittenArgs = redactGuardReason(dec.Reason, sensKeys), nil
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
	seenOrder, openSet := map[string]bool{}, map[string]bool{}
	for _, ev := range events {
		wid, act, st := strings.TrimSpace(ev.WorkspaceID), strings.ToLower(strings.TrimSpace(ev.Action)), strings.ToUpper(strings.TrimSpace(ev.StopStatus))
		if wid != "" && (act == "acquire" || act == "resume") && !guardTerminalStatuses[st] {
			if !seenOrder[wid] {
				seenOrder[wid], openOrder = true, append(openOrder, wid)
			}
			openSet[wid] = true
		} else if wid != "" && (act == "acquire" || act == "resume" || act == "release" || act == "park" || guardTerminalStatuses[st]) {
			delete(openSet, wid)
		}
	}
	for _, wid := range openOrder {
		key := StopRetryKey{WorkspaceID: wid, HeadSHA: opts.HeadSHA}
		if cnt := opts.RetryCounts[key]; openSet[wid] && cnt < maxRetries {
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
