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
)

// GuardContext provides session, workspace, tool, and policy context for guard evaluation.
type GuardContext struct {
	SessionID, RootSessionID, ProjectRoot, StateDir, Cwd, HomeDir, WorkspaceRuleHint, WorkspaceID, Branch, TaskID string
	IsCoordinator, IsWindows                                                                                      bool
	ProtectedPaths, MCPToolSuffixes, MutatingTools, CoordinatorBlockedTools                      []string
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

// PreToolOptions configures EvaluatePreTool rules, declarative barriers, and Layer B enforcement.
type PreToolOptions struct {
	AdapterRules       []CommandGuardRule
	AskRules           []AskRule
	Barriers           GuardBarriers
	EnforceLayerB      *bool
	DeliveryGateAction GuardAction
}

var (
	guardActionRank       = map[GuardAction]int{GuardActionAllow: 0, GuardActionRewrite: 1, GuardActionAsk: 2, GuardActionDeny: 3}
	guardEnvTemplates     = wordSet(".env.example .env.sample .env.template")
	guardAppAskVerbs      = wordSet("register remove install update")
	guardDGCLIValFlags    = wordSet("--session --source --format --name --ref --version --project-root --preset-file --repo -o --output --harness --apps --mode --workspace-id --port --kind --tag --pr --task --id --branch --head-sha --holder-session-sha256 --holder --timeout --cwd --reason --default-branch --from --preset --range --config --head --base --title --body --app --key --value")
	guardDGSubRe          = regexp.MustCompile(`(?:^|[/\\'"(\s=:])\.delivery-gate(?:[/\\]+([^'"\s),;]+)|[/\\'"\s),;]|$)`)
	guardPwshWriteCmds    = wordSet("set-content out-file add-content new-item remove-item move-item copy-item")
	guardPwshPathFlags    = wordSet("-path -literalpath -filepath -destination")
	guardPwshNonPathFlags      = wordSet("-value -encoding -itemtype -width -delimiter -stream -credential -filter -include -exclude -name")
	guardProtectedControlEnvRe = regexp.MustCompile(`(?i)\b(DELIVERY_GATE_(?:BYPASS|GUARDED|RELEASE_URL|INDEX_URL|HOME))\b`)
	guardProtectedEnvAssignRe  = regexp.MustCompile(`(?i)^\$?(?:env:)?(DELIVERY_GATE_(?:BYPASS|GUARDED|RELEASE_URL|INDEX_URL|HOME))(?:=|$)`)
	guardProtectedPwshEnvRe    = regexp.MustCompile(`(?i)\$\{?env:(DELIVERY_GATE_(?:BYPASS|GUARDED|RELEASE_URL|INDEX_URL|HOME))\}?`)
	guardDGCLIRefRe            = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.-])delivery-gate(?:$|[^a-z0-9_.-])`)
	guardAmbiguousEnvMutRe     = regexp.MustCompile(`(?i)(?:\b(?:export|declare|typeset|set|setx|unset|set-item|remove-item)\s+[^\r\n]*DELIVERY_GATE_|\$env:DELIVERY_GATE_[A-Z_]+\s*=|DELIVERY_GATE_[A-Z_]+\s*=)`)
	guardEnvMutateBuiltins     = wordSet("export declare typeset set setx unset set-item remove-item")
)

func effectiveRootSession(c GuardContext) string {
	return firstNonEmpty(strings.TrimSpace(c.RootSessionID), strings.TrimSpace(c.SessionID))
}
func guardBaseDir(c GuardContext) string { return firstNonEmpty(c.Cwd, c.ProjectRoot) }
func denyDecision(reason string) *GuardDecision {
	return &GuardDecision{Action: GuardActionDeny, Reason: reason}
}
func joinDistinctReasons(cur, next string) string {
	cur, next = strings.TrimSpace(cur), strings.TrimSpace(next)
	if next == "" {
		return cur
	}
	if cur == "" {
		return next
	}
	seen := map[string]bool{}
	var parts []string
	for _, s := range append(strings.Split(cur, "; "), strings.Split(next, "; ")...) {
		if t := strings.TrimSpace(s); t != "" && !seen[t] {
			seen[t] = true
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "; ")
}
func pickDecision(cur GuardDecision, next *GuardDecision) GuardDecision {
	if next == nil {
		return cur
	}
	if guardActionRank[next.Action] > guardActionRank[cur.Action] {
		return *next
	}
	if next.Action == cur.Action && cur.Action != GuardActionAllow {
		cur.Reason = joinDistinctReasons(cur.Reason, next.Reason)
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
func protectedEnvDeny(name string) *GuardDecision {
	return denyDecision("protected env var " + strings.ToUpper(name) + " cannot be modified by agents")
}

func checkProtectedEnvMap(uArgs map[string]any) *GuardDecision {
	if uArgs == nil {
		return nil
	}
	switch em := uArgs["env"].(type) {
	case map[string]any:
		for k := range em {
			if m := guardProtectedEnvAssignRe.FindStringSubmatch(strings.TrimSpace(k)); m != nil {
				return protectedEnvDeny(m[1])
			}
		}
	case map[string]string:
		for k := range em {
			if m := guardProtectedEnvAssignRe.FindStringSubmatch(strings.TrimSpace(k)); m != nil {
				return protectedEnvDeny(m[1])
			}
		}
	}
	return nil
}

func checkInlineEnvTamper(toks []ShellToken) *GuardDecision {
	if len(toks) == 0 {
		return nil
	}
	c := guardCmdBase(toks[0].Value)
	for i := 1; i < len(toks); i++ {
		t := toks[i].Value
		lo := strings.ToLower(t)
		isScript := false
		switch {
		case guardPyCmdRe.MatchString(c):
			isScript = t == "-c" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t[1:], 'c'))
		case c == "node" || c == "ruby" || c == "perl":
			isScript = strings.HasPrefix(t, "-e") || strings.HasPrefix(t, "-p")
		case guardPwshShells[c]:
			isScript = lo == "-command" || lo == "-c" || strings.HasPrefix(lo, "-command:") || strings.HasPrefix(lo, "-command=") || strings.HasPrefix(lo, "-c:") || strings.HasPrefix(lo, "-c=")
		case guardPosixShells[c]:
			isScript = strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t[1:], 'c')
		}
		if !isScript {
			continue
		}
		attached := ""
		switch {
		case guardPyCmdRe.MatchString(c) || guardPosixShells[c]:
			if idx := strings.IndexByte(t[1:], 'c'); idx >= 0 {
				attached = t[1+idx+1:]
			}
		case c == "node" || c == "ruby" || c == "perl":
			if len(t) > 2 {
				attached = t[2:]
			}
		case guardPwshShells[c]:
			if idx := strings.IndexAny(t, ":="); idx >= 0 {
				attached = t[idx+1:]
			}
		}
		if attached != "" {
			if m := guardProtectedControlEnvRe.FindStringSubmatch(attached); m != nil {
				return protectedEnvDeny(m[1])
			}
		}
		for j := i + 1; j < len(toks); j++ {
			if m := guardProtectedControlEnvRe.FindStringSubmatch(toks[j].Value); m != nil {
				return protectedEnvDeny(m[1])
			}
		}
		break
	}
	return nil
}

func isLeadingEnvAssignToken(tok string) bool {
	trimmed := strings.TrimSpace(tok)
	return trimmed != "" && !strings.HasPrefix(trimmed, "-") && !strings.HasPrefix(trimmed, "=") && strings.Contains(trimmed, "=")
}

func checkProtectedEnvTamper(envAssigns []string, rawToks []ShellToken, cmdToks []string) *GuardDecision {
	// Surface 1: UnwrapCommandResult.EnvAssignments
	for _, entry := range envAssigns {
		if m := guardProtectedEnvAssignRe.FindStringSubmatch(strings.TrimSpace(entry)); m != nil {
			return protectedEnvDeny(m[1])
		}
	}
	// Surface 2: Raw and unwrapped tokens (all leading VAR=val assignments, builtins, PowerShell env provider)
	rawHead := 0
	for i, tok := range rawToks {
		if m := guardProtectedPwshEnvRe.FindStringSubmatch(tok.Value); m != nil {
			return protectedEnvDeny(m[1])
		}
		if i == rawHead && isLeadingEnvAssignToken(tok.Value) {
			if m := guardProtectedEnvAssignRe.FindStringSubmatch(strings.TrimSpace(tok.Value)); m != nil {
				return protectedEnvDeny(m[1])
			}
			rawHead++
		}
	}
	cmdHead := 0
	for i, tok := range cmdToks {
		trimmed := strings.TrimSpace(tok)
		if m := guardProtectedPwshEnvRe.FindStringSubmatch(trimmed); m != nil {
			return protectedEnvDeny(m[1])
		}
		if i == cmdHead && isLeadingEnvAssignToken(trimmed) {
			if m := guardProtectedEnvAssignRe.FindStringSubmatch(trimmed); m != nil {
				return protectedEnvDeny(m[1])
			}
			cmdHead++
		}
	}
	if cmdHead < len(cmdToks) {
		base := guardCmdBase(strings.TrimSpace(cmdToks[cmdHead]))
		if guardEnvMutateBuiltins[base] || base == "env" {
			for _, arg := range cmdToks[cmdHead+1:] {
				if m := guardProtectedControlEnvRe.FindStringSubmatch(arg); m != nil {
					return protectedEnvDeny(m[1])
				}
			}
		}
	}
	// Surface 3: Inline scripts (skip leading VAR=val assignments before interpreter head)
	if rawHead < len(rawToks) {
		if d := checkInlineEnvTamper(rawToks[rawHead:]); d != nil {
			return d
		}
	}
	if cmdHead < len(cmdToks) {
		ct := make([]ShellToken, len(cmdToks)-cmdHead)
		for i, v := range cmdToks[cmdHead:] {
			ct[i] = ShellToken{Value: v}
		}
		if d := checkInlineEnvTamper(ct); d != nil {
			return d
		}
	}
	return nil
}

func checkDeliveryGateCLI(cmdToks []string) *GuardDecision {
	if len(cmdToks) < 2 || guardCmdBase(cmdToks[0]) != "delivery-gate" {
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
	if len(pos) == 0 {
		return nil
	}
	if pos[0] == "upgrade" {
		if isReadOnlyUpgradeCheck(cmdToks[1:]) {
			return nil
		}
		return &GuardDecision{Action: GuardActionAsk, Reason: "delivery-gate upgrade requires owner confirmation"}
	}
	if pos[0] == "update" {
		return &GuardDecision{Action: GuardActionAsk, Reason: "delivery-gate update requires owner confirmation"}
	}
	if len(pos) < 2 {
		return nil
	}
	sub := ""
	if pos[0] == "app" && guardAppAskVerbs[pos[1]] {
		sub = "app " + pos[1]
	} else if pos[0] == "app" && pos[1] == "source" && len(pos) >= 3 && (pos[2] == "add" || pos[2] == "remove") {
		sub = "app source " + pos[2]
	} else if (pos[0] == "preset" && (pos[1] == "import" || pos[1] == "update" || pos[1] == "remove")) || (pos[0] == "override" && (pos[1] == "add" || pos[1] == "clear")) || (pos[0] == "config" && (pos[1] == "set" || pos[1] == "trust-append")) || (pos[0] == "harness" && (pos[1] == "install" || pos[1] == "uninstall")) {
		sub = pos[0] + " " + pos[1]
	}
	if sub != "" {
		return &GuardDecision{Action: GuardActionAsk, Reason: "delivery-gate " + sub + " requires owner confirmation"}
	}
	return nil
}
func isReadOnlyUpgradeCheck(args []string) bool {
	sawUpgrade := false
	hasCheck := false
	for i := 0; i < len(args); i++ {
		t := args[i]
		switch {
		case t == "--":
			if i+1 < len(args) {
				return false
			}
		case t == "--check", t == "-check", t == "--check=true", t == "-check=true":
			hasCheck = true
		case t == "--json", t == "-json", t == "--json=true", t == "--json=false",
			t == "--offline", t == "-offline", t == "--offline=true", t == "--offline=false":
		case t == "--format", t == "-format":
			if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "-") {
				return false
			}
			i++
		case strings.HasPrefix(t, "--format="), strings.HasPrefix(t, "-format="):
			val := t[strings.IndexByte(t, '=')+1:]
			if val == "" || strings.HasPrefix(val, "-") {
				return false
			}
		case !strings.HasPrefix(t, "-") && !sawUpgrade && strings.ToLower(t) == "upgrade":
			sawUpgrade = true
		default:
			return false
		}
	}
	return sawUpgrade && hasCheck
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
		if (sub == "config.json" || sub == "config.local.json" || sub == "overrides.json") && dgAction != GuardActionAllow && (best == nil || guardActionRank[dgAction] > guardActionRank[best.Action]) {
			best = &GuardDecision{Action: dgAction, Reason: "protected: .delivery-gate/" + sub + " (use gate_config_set or delivery-gate config set)"}
		}
	}
	return best
}
func extractSubpathAfterPrefix(haystack, prefix string) []string {
	var subs []string
	for off := 0; off < len(haystack); {
		idx := strings.Index(haystack[off:], prefix)
		if idx < 0 {
			break
		}
		start := off + idx + len(prefix)
		end := start
		for end < len(haystack) && !strings.ContainsRune("'\"\t\n\r ),;", rune(haystack[end])) {
			end++
		}
		if sub := path.Clean(strings.Trim(haystack[start:end], "/")); sub != "" && sub != "." && sub != ".." && !strings.HasPrefix(sub, "../") {
			subs = append(subs, sub)
		}
		off = start
	}
	return subs
}
func checkSensitivePaths(paths []string, ctx GuardContext) *GuardDecision {
	base := guardBaseDir(ctx)
	hdKey := ""
	if strings.TrimSpace(ctx.HomeDir) != "" {
		hdKey = guardRootKey(ctx.HomeDir)
	}
	var envPrefixes [][2]string
	for _, ev := range ctx.ProtectedEnvVars {
		if t := strings.TrimSpace(ev); t != "" {
			lo := strings.ToLower(t)
			for _, pfx := range []string{"$" + lo + "/", "${" + lo + "}/", "%" + lo + "%/", "$env:" + lo + "/", "${env:" + lo + "}/"} {
				envPrefixes = append(envPrefixes, [2]string{pfx, t})
			}
		}
	}
	for _, raw := range paths {
		if raw == "" {
			continue
		}
		cand := raw
		if strings.HasPrefix(raw, "-") {
			idx := strings.IndexByte(raw, '=')
			if idx <= 0 || idx+1 >= len(raw) {
				continue
			}
			cand = raw[idx+1:]
		}
		candSlash := strings.ToLower(strings.ReplaceAll(cand, `\`, "/"))
		ap := firstNonEmpty(normAbsPath(cand, base), cand)
		if d := checkDGSubpath(strings.ToLower(strings.ReplaceAll(ap, `\`, "/")), GuardActionAllow, true); d != nil {
			return d
		}
		if hdKey != "" {
			rk := guardRootKey(ap)
			if isPathInside(rk, hdKey) && len(rk) > len(hdKey) {
				if sub := path.Clean(strings.TrimPrefix(rk[len(hdKey):], "/")); isSecretDGFile(sub) {
					return denyDecision("protected: home_dir/" + sub)
				}
			}
			for _, sub := range extractSubpathAfterPrefix(candSlash, strings.ToLower(hdKey)+"/") {
				if isSecretDGFile(sub) {
					return denyDecision("protected: home_dir/" + sub)
				}
			}
		}
		for _, ep := range envPrefixes {
			for _, sub := range extractSubpathAfterPrefix(candSlash, ep[0]) {
				if isSecretDGFile(sub) {
					return denyDecision("protected: $" + ep[1] + "/" + sub)
				}
			}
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

func evalAskRules(ts string, uArgs map[string]any, ps, views, redirs, pipelines []string, ctx GuardContext, rules []AskRule) *GuardDecision {
	if len(rules) == 0 {
		return nil
	}
	isExecTool := toSet(ctx.ExecTools, false)[ts]
	execTargets := make([]string, 0, len(views)+len(redirs)+len(pipelines))
	execTargets = append(execTargets, views...)
	execTargets = append(execTargets, redirs...)
	execTargets = append(execTargets, pipelines...)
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
				if best == nil {
					best = cand
				} else {
					merged := pickDecision(*best, cand)
					best = &merged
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
	mt, cbt, isMCP := toSet(ctx.MutatingTools, false), toSet(ctx.CoordinatorBlockedTools, false), toSet(ctx.MCPToolSuffixes, false)[ts]
	hostBarrier := func(c GuardContext, targets []string) *GuardDecision {
		if enforceLayerB && opts.Barriers.HostCheckoutWrite && !isMCP && c.ProjectRoot != "" && inHostCheckout(targets, c) {
			return denyDecision(hostDenyReason(c))
		}
		return nil
	}
	dec, rwa := GuardDecision{Action: GuardActionAllow}, map[string]any{}
	if enginePerimeter && (ts == "gate_config_set" || ts == "gate_override_set") {
		dec = GuardDecision{Action: GuardActionAsk, Reason: ts}
	}
	if enforceLayerB {
		dec = mergeDecision(dec, bindDeliveryGateMCP(ts, uArgs, ctx), rwa)
	}
	if enginePerimeter {
		dec = pickDecision(dec, checkProtectedEnvMap(uArgs))
	}
	ps, segs := extractMapPaths(uArgs), SplitShellSegments(extractRawCommandTokens(uArgs))
	isExec := toSet(ctx.ExecTools, false)[ts]
	var rawAmbig []string
	if isExec || len(segs) > 0 {
		an := ExtractExecAnalysis(uArgs, ctx)
		if an.ParseAmbiguous {
			rawAmbig = an.RawCommands
			if enginePerimeter {
				dec = pickDecision(dec, checkAmbiguousEnginePerimeter(an.RawCommands, ctx))
			}
			if enforceLayerB && opts.Barriers.HostCheckoutWrite && !isMCP && ctx.ProjectRoot != "" {
				dec = pickDecision(dec, checkAmbiguousHostCheckout(an.RawCommands, ctx))
			}
		}
	}
	var views, allRedirs, pipelines, stack []string
	seenViews, seenRedirs, seenPipes, cdir := map[string]bool{}, map[string]bool{}, map[string]bool{}, ctx.Cwd
	prevPipeCmd := ""
	var evalSeg func(sp []ShellToken, c GuardContext, jn string) string
	evalSeg = func(sp []ShellToken, c GuardContext, jn string) string {
		un := UnwrapCommand(sp, c.CLIModuleAliases, guardBaseDir(c))
		if enginePerimeter {
			rawVals := make([]string, len(sp))
			for i, tk := range sp {
				rawVals[i] = tk.Value
			}
			dec = pickDecision(dec, checkProtectedEnvTamper(un.EnvAssignments, sp, rawVals))
		}
		if hasControlOp(un.Tokens) {
			sd := un.Dir
			subSegs := SplitShellSegments(un.Tokens)
			for idx, sub := range subSegs {
				effJn := sub.JoinerAfter
				if idx == len(subSegs)-1 && effJn == "" {
					effJn = jn
				}
				sc := c
				sc.Cwd = sd
				sd = evalSeg(sub.Tokens, sc, effJn)
			}
			return c.Cwd
		}
		bc := c.Cwd
		c.Cwd = un.Dir
		cmdToks, redirs := SplitRedirections(un.Tokens, c.IsWindows)
		cmdView := strings.Join(cmdToks, " ")
		if len(cmdToks) > 0 && !seenViews[cmdView] {
			seenViews[cmdView], views = true, append(views, cmdView)
		}
		if prevPipeCmd != "" && cmdView != "" {
			pair := prevPipeCmd + " | " + cmdView
			if !seenPipes[pair] {
				seenPipes[pair], pipelines = true, append(pipelines, pair)
			}
		}
		if jn == "|" && cmdView != "" {
			prevPipeCmd = cmdView
		} else {
			prevPipeCmd = ""
		}
		for _, r := range redirs {
			if r != "" && !seenRedirs[r] {
				seenRedirs[r], allRedirs = true, append(allRedirs, r)
			}
		}
		if enginePerimeter {
			dec = pickDecision(dec, checkProtectedEnvTamper(un.EnvAssignments, sp, cmdToks))
			dec = pickDecision(dec, checkDeliveryGateCLI(cmdToks))
		}
		cmdOnly := make([]ShellToken, len(cmdToks))
		for i, v := range cmdToks {
			cmdOnly[i] = ShellToken{Value: v, Quoted: true}
		}
		cmdMut := IsMutatingCommand(cmdOnly, c.IsWindows)
		allArgs := append(append([]string(nil), cmdToks...), redirs...)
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
	pipelineTargets := pipelines
	if len(rawAmbig) > 0 {
		pipelineTargets = append(append([]string(nil), pipelines...), rawAmbig...)
	}
	dec = pickDecision(dec, evalAskRules(ts, uArgs, ps, views, allRedirs, pipelineTargets, ctx, opts.AskRules))
	runMCP := shouldRunMCPMatcher(toolName, ts, ctx, len(segs) > 0)
	for _, rule := range opts.AdapterRules {
		if rule.Matcher != nil {
			if len(views) == 0 && isExec {
				dec = mergeDecision(dec, rule.Matcher("", uArgs), rwa)
			} else {
				for _, v := range views {
					dec = mergeDecision(dec, rule.Matcher(v, uArgs), rwa)
				}
			}
		}
		if runMCP && rule.MCPMatcher != nil && uArgs != nil {
			dec = mergeDecision(dec, rule.MCPMatcher(ts, uArgs), rwa)
		}
	}
	if enforceLayerB && opts.Barriers.CoordinatorMutating && ctx.IsCoordinator && (cbt[ts] || (mt[ts] && inRepoOrWritableRoots(ps, ctx))) {
		dec = pickDecision(dec, denyDecision("coordinator barrier"))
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


func stripAmbiguousQuotes(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch r {
		case '\'', '"', '`':
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func checkAmbiguousEnginePerimeter(rawCommands []string, ctx GuardContext) *GuardDecision {
	var pathRefs []string
	addRef := func(v string) {
		trimmed := strings.TrimRight(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(v), `\`, "/")), "/")
		if trimmed != "" {
			pathRefs = append(pathRefs, trimmed)
		}
	}
	addRef(ctx.HomeDir)
	addRef(ctx.StateDir)
	for _, p := range ctx.ProtectedPaths {
		addRef(p)
	}
	for _, ev := range ctx.ProtectedEnvVars {
		addRef(ev)
	}
	var best *GuardDecision
	for _, raw := range rawCommands {
		cands := []string{raw}
		if norm := stripAmbiguousQuotes(raw); norm != raw {
			cands = append(cands, norm)
		}
		for _, cand := range cands {
			slashLo := strings.ToLower(strings.ReplaceAll(cand, `\`, "/"))
			if matches := guardDGSubRe.FindAllStringSubmatch(slashLo, -1); len(matches) > 0 {
				for _, m := range matches {
					if len(m) > 1 && m[1] != "" && isSecretDGFile(m[1]) {
						return denyDecision("protected: .delivery-gate/" + m[1])
					}
				}
				best = pickDecisionPtr(best, &GuardDecision{
					Action: GuardActionAsk,
					Reason: "ambiguous shell syntax referencing .delivery-gate requires owner confirmation",
				})
			}
			if guardProtectedControlEnvRe.MatchString(cand) {
				if guardAmbiguousEnvMutRe.MatchString(cand) {
					return denyDecision("protected env mutation in ambiguous command")
				}
				best = pickDecisionPtr(best, &GuardDecision{
					Action: GuardActionAsk,
					Reason: "ambiguous shell syntax referencing protected environment variable requires owner confirmation",
				})
			}
			if guardDGCLIRefRe.MatchString(cand) {
				best = pickDecisionPtr(best, &GuardDecision{
					Action: GuardActionAsk,
					Reason: "ambiguous shell syntax referencing delivery-gate CLI requires owner confirmation",
				})
			}
			for _, ref := range pathRefs {
				if strings.Contains(slashLo, ref) {
					best = pickDecisionPtr(best, &GuardDecision{
						Action: GuardActionAsk,
						Reason: "ambiguous shell syntax referencing protected perimeter path requires owner confirmation",
					})
					break
				}
			}
		}
	}
	return best
}

func checkAmbiguousHostCheckout(rawCommands []string, ctx GuardContext) *GuardDecision {
	reason := "ambiguous shell syntax targeting host checkout requires owner confirmation"
	if inHostCheckout(nil, ctx) {
		return &GuardDecision{Action: GuardActionAsk, Reason: reason}
	}
	proj := strings.TrimRight(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(ctx.ProjectRoot), `\`, "/")), "/")
	if proj == "" {
		return nil
	}
	for _, raw := range rawCommands {
		for _, cand := range []string{raw, stripAmbiguousQuotes(raw)} {
			if strings.Contains(strings.ToLower(strings.ReplaceAll(cand, `\`, "/")), proj) {
				return &GuardDecision{Action: GuardActionAsk, Reason: reason}
			}
		}
	}
	return nil
}

func pickDecisionPtr(best, cand *GuardDecision) *GuardDecision {
	if cand == nil {
		return best
	}
	if best == nil {
		c := *cand
		return &c
	}
	m := pickDecision(*best, cand)
	return &m
}

func extractRawCommandStrings(u map[string]any) []string {
	if u == nil {
		return nil
	}
	var out []string
	addStr := func(v any) {
		switch seq := v.(type) {
		case string:
			if s := strings.TrimSpace(seq); s != "" {
				out = append(out, s)
			}
		case []string:
			for _, s := range seq {
				if t := strings.TrimSpace(s); t != "" {
					out = append(out, t)
				}
			}
		case []any:
			for _, item := range seq {
				if s, ok := item.(string); ok {
					if t := strings.TrimSpace(s); t != "" {
						out = append(out, t)
					}
				}
			}
		}
	}
	for _, k := range []string{"command", "cmd", "script"} {
		addStr(u[k])
	}
	for uk, uv := range u {
		lo := strings.ToLower(uk)
		if lo == "command_line" || lo == "commandline" {
			addStr(uv)
		}
	}
	if cmds, ok := u["commands"]; ok {
		addStr(cmds)
	}
	return out
}

// ExtractExecPipeline returns adjacent pipe-joined unwrapped command segments and whether raw parsing was ambiguous.
func ExtractExecPipeline(args any, ctx GuardContext) ([]string, bool) {
	argMap, _ := args.(map[string]any)
	if argMap == nil {
		return nil, false
	}
	ambiguous := false
	for _, raw := range extractRawCommandStrings(argMap) {
		if IsShellParseAmbiguous(raw, !ctx.IsWindows) {
			ambiguous = true
			break
		}
	}
	var pipelines []string
	seen := map[string]bool{}
	prevPipeCmd := ""
	var walk func(sp []ShellToken, dir, jn string)
	walk = func(sp []ShellToken, dir, jn string) {
		un := UnwrapCommand(sp, ctx.CLIModuleAliases, dir)
		if hasControlOp(un.Tokens) {
			subSegs := SplitShellSegments(un.Tokens)
			for idx, sub := range subSegs {
				effJn := sub.JoinerAfter
				if idx == len(subSegs)-1 && effJn == "" {
					effJn = jn
				}
				walk(sub.Tokens, un.Dir, effJn)
			}
			return
		}
		cmdToks, _ := SplitRedirections(un.Tokens, ctx.IsWindows)
		cmdView := strings.Join(cmdToks, " ")
		if prevPipeCmd != "" && cmdView != "" {
			pair := prevPipeCmd + " | " + cmdView
			if !seen[pair] {
				seen[pair], pipelines = true, append(pipelines, pair)
			}
		}
		if jn == "|" && cmdView != "" {
			prevPipeCmd = cmdView
		} else {
			prevPipeCmd = ""
		}
	}
	for _, seg := range SplitShellSegments(extractRawCommandTokens(argMap)) {
		walk(seg.Tokens, guardBaseDir(ctx), seg.JoinerAfter)
	}
	return pipelines, ambiguous
}
