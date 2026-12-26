package runtime

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// DefaultGuardEvalBudget is the shared context budget for concurrent guard evaluation.
const DefaultGuardEvalBudget = 3500 * time.Millisecond

var cmdNormExts = []string{".exe", ".cmd", ".bat", ".ps1", ".sh", ".py"}

// AppRegistryOptions configures an AppRegistry instance.
type AppRegistryOptions struct {
	HomeDir, ProjectRoot, Repo, DefaultBranch, StateDir string
	Timeout, GuardBudget                                time.Duration
	Environ                                             map[string]string
	GlobalEnvApps                                       map[string]bool
	GuardOnly                                           bool
	Apps                                                []core.AppBinding
	Host                                                *AppHost
	Resolver                                            AppResolver
	Lock                                                *AppsLockSnapshot
}

// GuardEvalPayload holds normalized inputs for concurrent guard rule evaluation.
type GuardEvalPayload struct {
	ToolName        string
	CommandSegments [][]string
	Tokens          []string
	Args            map[string]any
	Context         map[string]any
	IsExec          bool
	RawCommands     []string
	ParseAmbiguous  bool
	HasSubexpr      bool
	HasOpaque       bool
	WrapperPrefixes [][]string
}

// AppRegistry manages verified installed app manifests, warm subprocesses, and guard evaluation.
type AppRegistry struct {
	homeDir       string
	projectRoot   string
	repo          string
	defaultBranch string
	stateDir      string
	guardOnly     bool
	guardBudget   time.Duration
	apps          []core.AppBinding
	host          *AppHost
	lock          *AppsLockSnapshot

	mu        sync.Mutex
	manifests map[string]map[string]any
}

// NewAppRegistry constructs an AppRegistry backed by AppHost and VerifyInstalledApp.
func NewAppRegistry(opts AppRegistryOptions) *AppRegistry {
	budget := opts.GuardBudget
	if budget <= 0 {
		budget = DefaultGuardEvalBudget
	}
	host := opts.Host
	if host == nil {
		resolver := opts.Resolver
		if resolver == nil {
			if snap := opts.Lock; snap != nil {
				resolver = func(homeDir, appName string) (ResolvedApp, error) {
					return resolveVerifiedAppWithLock(homeDir, appName, nil, snap)
				}
			} else {
				resolver = resolveVerifiedApp
			}
		}
		host = NewAppHost(AppHostConfig{
			HomeDir:       opts.HomeDir,
			ProjectRoot:   opts.ProjectRoot,
			Repo:          opts.Repo,
			DefaultBranch: opts.DefaultBranch,
			StateDir:      opts.StateDir,
			Timeout:       opts.Timeout,
			Environ:       opts.Environ,
			GlobalEnvApps: opts.GlobalEnvApps,
			Resolver:      resolver,
		})
	}
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" && strings.TrimSpace(opts.HomeDir) != "" {
		stateDir = filepath.Join(opts.HomeDir, "state")
	}
	return &AppRegistry{
		homeDir:       opts.HomeDir,
		projectRoot:   opts.ProjectRoot,
		repo:          opts.Repo,
		defaultBranch: opts.DefaultBranch,
		stateDir:      stateDir,
		guardOnly:     opts.GuardOnly,
		guardBudget:   budget,
		apps:          append([]core.AppBinding(nil), opts.Apps...),
		host:          host,
		lock:          opts.Lock,
		manifests:     map[string]map[string]any{},
	}
}

// GuardOnly reports whether the registry was initialized in lightweight guard-only mode.
func (r *AppRegistry) GuardOnly() bool { return r.guardOnly }

// Host returns the underlying AppHost process pool.
func (r *AppRegistry) Host() *AppHost { return r.host }

// Close shuts down all warm subprocesses managed by the registry.
func (r *AppRegistry) Close() {
	if r.host != nil {
		r.host.Close()
	}
}

func toStringSlice(raw any) []string {
	items, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if s := strings.TrimSpace(strVal(it)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func resolveVerifiedApp(homeDir, appName string) (ResolvedApp, error) {
	return resolveVerifiedAppWithLock(homeDir, appName, nil, nil)
}

func resolveVerifiedAppWithLock(homeDir, appName string, lockData map[string]any, snap *AppsLockSnapshot) (ResolvedApp, error) {
	var (
		lockEnt, mf map[string]any
		appDir      string
		err         error
	)
	if snap != nil {
		va, vErr := snap.VerifyApp(appName)
		if vErr != nil {
			return ResolvedApp{}, vErr
		}
		lockEnt, mf, appDir = va.Entry, va.Manifest, va.AppDir
	} else {
		if lockEnt, err = VerifyInstalledApp(homeDir, appName, lockData); err != nil {
			return ResolvedApp{}, err
		}
		if mf, err = LoadVerifiedAppManifest(homeDir, appName, lockData); err != nil {
			return ResolvedApp{}, err
		}
		appDir = resolveAppDirFromEntry(homeDir, appName, lockEnt)
	}
	src := strVal(lockEnt["source"])
	kind := strVal(lockEnt["kind"])
	if kind == "skill" || isPureSkillManifest(mf) {
		return ResolvedApp{}, trustErr("TRUST_ERROR", "skill app is non-executable:"+appName, nil)
	}
	var cmd []string
	if kind == "script" {
		cmd = toStringSlice(mf["command"])
	}
	if len(cmd) == 0 {
		ep := strings.TrimSpace(strVal(lockEnt["entrypoint"]))
		if ep == "" {
			return ResolvedApp{}, newAppHostError("missing entrypoint:"+appName, "BLOCKED_INFRA", appName, src, nil)
		}
		absDir, e1 := filepath.Abs(appDir)
		absTgt, e2 := filepath.Abs(filepath.Join(absDir, ep))
		rel, e3 := filepath.Rel(absDir, absTgt)
		info, e4 := os.Stat(absTgt)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) || !info.Mode().IsRegular() {
			return ResolvedApp{}, newAppHostError("bad entrypoint:"+appName+":"+ep, "TAMPER_DETECTED", appName, src, nil)
		}
		cmd = []string{absTgt}
		if strings.EqualFold(filepath.Ext(absTgt), ".py") {
			py, err := exec.LookPath("python3")
			if err != nil {
				py, err = exec.LookPath("python")
			}
			if err != nil {
				return ResolvedApp{}, newAppHostError("python interpreter not found for script app. Run 'delivery-gate doctor' or install Python 3.", "BLOCKED_INFRA", "", "", err)
			}
			cmd = []string{py, absTgt}
		}
	}
	return ResolvedApp{
		AppName:      appName,
		Source:       src,
		Kind:         kind,
		Entrypoint:   strVal(lockEnt["entrypoint"]),
		AppDir:       appDir,
		Command:      cmd,
		EnvAllowlist: toStringSlice(mf["env_allowlist"]),
		EnvPrefixes:  toStringSlice(mf["env_prefixes"]),
		Capabilities: toStringSlice(mf["capabilities"]),
	}, nil
}

func (r *AppRegistry) loadManifest(appName string, lockData map[string]any) (map[string]any, error) {
	r.mu.Lock()
	if mf, ok := r.manifests[appName]; ok {
		r.mu.Unlock()
		return mf, nil
	}
	r.mu.Unlock()

	if lockData == nil && r.lock != nil {
		lockData = r.lock.RawClone()
	}
	mf, err := LoadVerifiedAppManifest(r.homeDir, appName, lockData)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.manifests[appName] = mf
	r.mu.Unlock()
	return mf, nil
}

func (r *AppRegistry) aliasMap(lockData map[string]any) map[string]string {
	appsMap, _ := lockData["apps"].(map[string]any)
	names := make([]string, 0, len(appsMap))
	for nm := range appsMap {
		names = append(names, nm)
	}
	sort.Strings(names)
	am := make(map[string]string, len(names))
	for _, nm := range names {
		am[nm] = nm
	}
	for _, nm := range names {
		mf, err := r.loadManifest(nm, lockData)
		if err != nil {
			continue
		}
		for _, al := range toStringSlice(mf["aliases"]) {
			if _, exists := am[al]; !exists {
				am[al] = nm
			}
		}
	}
	return am
}

// CollectSensitiveKeys gathers guard.sensitive_keys globally across all installed apps in apps.lock.json.
func (r *AppRegistry) CollectSensitiveKeys() ([]string, error) {
	var (
		lockData map[string]any
		err      error
	)
	if r.lock != nil {
		lockData = r.lock.RawClone()
	} else if lockData, err = ReadAppsLock(r.homeDir); err != nil {
		return nil, err
	}
	appsMap, _ := lockData["apps"].(map[string]any)
	names := make([]string, 0, len(appsMap))
	for nm := range appsMap {
		names = append(names, nm)
	}
	sort.Strings(names)

	seen := map[string]bool{}
	var out []string
	for _, nm := range names {
		mf, err := r.loadManifest(nm, lockData)
		if err != nil {
			return nil, err
		}
		gd, _ := mf["guard"].(map[string]any)
		for _, k := range toStringSlice(gd["sensitive_keys"]) {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out, nil
}

func normCmdName(token string) string {
	s := strings.ReplaceAll(token, "\\", "/")
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		s = s[idx+1:]
	}
	s = strings.ToLower(s)
	for _, ext := range cmdNormExts {
		if strings.HasSuffix(s, ext) {
			return strings.TrimSuffix(s, ext)
		}
	}
	return s
}

func guardTriggerStateFileExists(manifest map[string]any, stateDir string) bool {
	gd, _ := manifest["guard"].(map[string]any)
	rel, err := trustRel(gd["trigger_if_state_file"], "guard.trigger_if_state_file")
	if err != nil || strings.TrimSpace(stateDir) == "" {
		return false
	}
	full := filepath.Join(stateDir, filepath.FromSlash(rel))
	if core.IsPathLink(full) {
		return false
	}
	st, err := os.Lstat(full)
	return err == nil && st.Mode().IsRegular()
}

// GuardMatchesTriggers reports whether manifest's declarative guard triggers match toolName or commandSegments.
func GuardMatchesTriggers(manifest map[string]any, toolName string, commandSegments [][]string) bool {
	return GuardMatchesTriggersWithState(manifest, toolName, commandSegments, "")
}

// GuardMatchesTriggersWithState reports whether manifest's declarative guard triggers or trigger_if_state_file match.
func GuardMatchesTriggersWithState(manifest map[string]any, toolName string, commandSegments [][]string, stateDir string) bool {
	return GuardMatchesTriggersWithExec(manifest, toolName, commandSegments, stateDir, false)
}

// GuardMatchesTriggersWithExec reports whether manifest's declarative guard triggers, trigger_if_state_file, or trigger_on_exec match.
func GuardMatchesTriggersWithExec(manifest map[string]any, toolName string, commandSegments [][]string, stateDir string, isExec bool) bool {
	return guardMatchesTriggersPayload(manifest, GuardEvalPayload{
		ToolName:        toolName,
		CommandSegments: commandSegments,
		IsExec:          isExec,
	}, stateDir)
}

func matchTriggerSegments(segs [][]string, triggerCmds [][]string) bool {
	for _, seg := range segs {
		if len(seg) == 0 {
			continue
		}
		norm0 := normCmdName(seg[0])
		lows := make([]string, len(seg))
		lows[0] = norm0
		for i := 1; i < len(seg); i++ {
			lows[i] = strings.ToLower(seg[i])
		}
		for _, parts := range triggerCmds {
			if len(parts) == 1 && norm0 == parts[0] {
				return true
			}
			if len(parts) > 1 && len(lows) >= len(parts) && slices.Equal(lows[:len(parts)], parts) {
				return true
			}
		}
	}
	return false
}

func stripQuoteAndEscapeChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\'', '"', '`', '\\':
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func rawTextMatchesTrigger(rawCommands []string, triggerCmds [][]string) bool {
	for _, raw := range rawCommands {
		lo := strings.ToLower(raw)
		stripped := strings.ToLower(stripQuoteAndEscapeChars(raw))
		for _, parts := range triggerCmds {
			phrase := strings.Join(parts, " ")
			re, err := regexp.Compile(`(?:^|[^a-z0-9_.-])` + regexp.QuoteMeta(phrase) + `(?:$|[^a-z0-9_.-])`)
			if err != nil {
				continue
			}
			if re.MatchString(lo) || (stripped != lo && re.MatchString(stripped)) {
				return true
			}
		}
	}
	return false
}

func guardMatchesTriggersPayload(manifest map[string]any, payload GuardEvalPayload, stateDir string) bool {
	if guardTriggerStateFileExists(manifest, stateDir) {
		return true
	}
	gd, _ := manifest["guard"].(map[string]any)
	_, hasTT := gd["trigger_tools"]
	_, hasTC := gd["trigger_commands"]
	triggerOnExec, _ := gd["trigger_on_exec"].(bool)
	_, hasTOE := gd["trigger_on_exec"]
	triggerOnAmbig, _ := gd["trigger_on_ambiguous"].(bool)
	_, hasTOA := gd["trigger_on_ambiguous"]
	hasSF := strings.TrimSpace(strVal(gd["trigger_if_state_file"])) != ""
	if !hasTT && !hasTC && !hasSF && !hasTOE && !hasTOA {
		return true
	}
	if triggerOnExec && (payload.IsExec || len(payload.CommandSegments) > 0) {
		return true
	}
	if triggerOnAmbig && payload.ParseAmbiguous && (payload.IsExec || len(payload.CommandSegments) > 0) {
		return true
	}
	if payload.ToolName != "" {
		for _, tt := range toStringSlice(gd["trigger_tools"]) {
			if tt == payload.ToolName {
				return true
			}
		}
	}
	var triggerCmds [][]string
	for _, raw := range toStringSlice(gd["trigger_commands"]) {
		if parts := strings.Fields(strings.ToLower(raw)); len(parts) > 0 {
			triggerCmds = append(triggerCmds, parts)
		}
	}
	if len(triggerCmds) > 0 {
		if len(payload.CommandSegments) > 0 && matchTriggerSegments(payload.CommandSegments, triggerCmds) {
			return true
		}
		if len(payload.WrapperPrefixes) > 0 && matchTriggerSegments(payload.WrapperPrefixes, triggerCmds) {
			return true
		}
		if (payload.ParseAmbiguous || payload.HasSubexpr || payload.HasOpaque) && len(payload.RawCommands) > 0 {
			if rawTextMatchesTrigger(payload.RawCommands, triggerCmds) {
				return true
			}
		}
	}
	return false
}

// NeedsTickets reports whether any active matching guard app declares guard.needs_tickets: true.
func (r *AppRegistry) NeedsTickets(toolName string, commandSegments [][]string) bool {
	lockData, err := ReadAppsLock(r.homeDir)
	if err != nil {
		return false
	}
	am := r.aliasMap(lockData)
	filterActive := toolName != "" || len(commandSegments) > 0
	for _, b := range r.apps {
		if !b.Enabled || !slices.Contains(b.Provides, "guard") {
			continue
		}
		canon := firstNonEmptyRT(am[b.App], b.App)
		mf, err := r.loadManifest(canon, lockData)
		if err != nil {
			continue
		}
		gd, _ := mf["guard"].(map[string]any)
		if needs, ok := gd["needs_tickets"].(bool); !ok || !needs {
			continue
		}
		if !filterActive || GuardMatchesTriggersWithState(mf, toolName, commandSegments, r.stateDir) {
			return true
		}
	}
	return false
}

func parseGuardDecision(res any) *core.GuardDecision {
	rm, ok := res.(map[string]any)
	if !ok {
		return nil
	}
	dm, ok := rm["decision"].(map[string]any)
	if !ok {
		return nil
	}
	action := strings.TrimSpace(strVal(dm["action"]))
	if action == "" {
		return nil
	}
	switch core.GuardAction(action) {
	case core.GuardActionAllow, core.GuardActionAsk, core.GuardActionDeny, core.GuardActionRewrite:
	default:
		return &core.GuardDecision{
			Action: core.GuardActionDeny,
			Reason: firstNonEmptyRT(strVal(dm["reason"]), "unknown guard decision action: "+action),
		}
	}
	out := &core.GuardDecision{
		Action: core.GuardAction(action),
		Reason: strVal(dm["reason"]),
	}
	if rc, ok := dm["rewritten_command"].(string); ok {
		rcCopy := rc
		out.RewrittenCommand = &rcCopy
	}
	if ra, ok := dm["rewritten_args"].(map[string]any); ok {
		out.RewrittenArgs = maps.Clone(ra)
	}
	return out
}

func cloneGuardDecision(d *core.GuardDecision) *core.GuardDecision {
	if d == nil {
		return nil
	}
	cp := *d
	if d.RewrittenCommand != nil {
		s := *d.RewrittenCommand
		cp.RewrittenCommand = &s
	}
	if d.RewrittenArgs != nil {
		cp.RewrittenArgs = maps.Clone(d.RewrittenArgs)
	}
	return &cp
}

type guardTarget struct {
	canonApp string
	binding  core.AppBinding
	needCmd  bool
	needMCP  bool
}

func (r *AppRegistry) buildGuardCallback(payload GuardEvalPayload) CallbackHandler {
	projectRoot := firstNonEmptyRT(strings.TrimSpace(strVal(payload.Context["project_root"])), r.projectRoot)
	repo := firstNonEmptyRT(strings.TrimSpace(strVal(payload.Context["repo"])), r.repo)
	wsID := strings.TrimSpace(strVal(payload.Context["workspace_id"]))
	baseBranch := firstNonEmptyRT(strings.TrimSpace(strVal(payload.Context["base_branch"])), r.defaultBranch)
	var wsOnce sync.Once
	var ws core.WorkspacePort
	return func(cbCtx context.Context, method string, params kv) (any, error) {
		if method == "host.workspace_commit_log" || method == "host.workspace_compare" {
			wsOnce.Do(func() {
				ws, _ = r.Workspace()
			})
		}
		ev := core.StageHookEvent{
			Repo:        repo,
			ProjectRoot: projectRoot,
			WorkspaceID: wsID,
			BaseBranch:  baseBranch,
			ReadOnly:    true,
			Workspace:   ws,
		}
		return buildHookCallback(ev, nil)(cbCtx, method, params)
	}
}

// CollectDeclarativeBarriers collects declarative guard.barriers from active guard apps without launching subprocesses.
func (r *AppRegistry) CollectDeclarativeBarriers() (core.GuardBarriers, error) {
	var out core.GuardBarriers
	lockData, err := ReadAppsLock(r.homeDir)
	if err != nil {
		return out, err
	}
	am := r.aliasMap(lockData)
	for _, b := range r.apps {
		if !b.Enabled || !slices.Contains(b.Provides, "guard") {
			continue
		}
		canon := firstNonEmptyRT(am[b.App], b.App)
		mf, err := r.loadManifest(canon, lockData)
		if err != nil {
			return out, err
		}
		gd, _ := mf["guard"].(map[string]any)
		rawBarriers, hasBarriers := gd["barriers"]
		if !hasBarriers {
			continue
		}
		if err := checkNonEmptyStrList(rawBarriers, canon+":bad guard.barriers"); err != nil {
			return out, err
		}
		for _, item := range rawBarriers.([]any) {
			switch strings.TrimSpace(strVal(item)) {
			case "host_checkout_write":
				out.HostCheckoutWrite = true
			case "coordinator_mutating_tools":
				out.CoordinatorMutating = true
			case "engine_perimeter":
				out.EnginePerimeter = true
			default:
				return out, trustErr("TRUST_ERROR", fmt.Sprintf("%s:bad guard.barriers:%v", canon, item), nil)
			}
		}
	}
	return out, nil
}

// CollectDeclarativeAskRules collects compiled declarative guard.ask_rules from active guard apps.
func (r *AppRegistry) CollectDeclarativeAskRules() ([]core.AskRule, error) {
	lockData, err := ReadAppsLock(r.homeDir)
	if err != nil {
		return nil, err
	}
	am := r.aliasMap(lockData)
	var out []core.AskRule
	for _, b := range r.apps {
		if !b.Enabled || !slices.Contains(b.Provides, "guard") {
			continue
		}
		canon := firstNonEmptyRT(am[b.App], b.App)
		mf, err := r.loadManifest(canon, lockData)
		if err != nil {
			return nil, err
		}
		gd, _ := mf["guard"].(map[string]any)
		rawRules, _ := gd["ask_rules"].([]any)
		for idx, raw := range rawRules {
			rm, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			pat := firstNonEmptyRT(strVal(rm["pattern"]), strVal(rm["regex"]), strVal(rm["command_regex"]))
			if pat == "" {
				continue
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				return nil, trustErr("TRUST_ERROR", fmt.Sprintf("%s:bad ask_rules[%d]:%v", canon, idx, err), err)
			}
			act := core.GuardAction(firstNonEmptyRT(strings.TrimSpace(strVal(rm["action"])), string(core.GuardActionAsk)))
			if act != core.GuardActionAsk && act != core.GuardActionDeny {
				return nil, trustErr("TRUST_ERROR", fmt.Sprintf("%s:bad ask_rules[%d] action:%s", canon, idx, act), nil)
			}
			var target core.AskRuleTarget
			if rawTgt, hasTgt := rm["target"]; hasTgt {
				ts, ok := rawTgt.(string)
				if !ok || !trustAskRuleTargets[ts] {
					return nil, trustErr("TRUST_ERROR", fmt.Sprintf("%s:bad ask_rules[%d] target:%v", canon, idx, rawTgt), nil)
				}
				target = core.AskRuleTarget(ts)
			}
			execOnly, _ := rm["exec_only"].(bool)
			out = append(out, core.AskRule{
				Name:     fmt.Sprintf("%s:ask_rule[%d]", canon, idx),
				Regex:    re,
				Action:   act,
				Reason:   strings.TrimSpace(strVal(rm["reason"])),
				ExecOnly: execOnly,
				Target:   target,
				Tools:    toStringSlice(rm["tools"]),
			})
		}
	}
	return out, nil
}

type guardAppOutcome struct {
	App         string
	Decision    *core.GuardDecision
	RawDecision map[string]any
	NeedCmd     bool
	NeedMCP     bool
}

// collectGuardOutcomes evaluates matching guard apps concurrently under a shared budget and preserves raw metadata.
func (r *AppRegistry) collectGuardOutcomes(ctx context.Context, payload GuardEvalPayload) ([]guardAppOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lockData, err := ReadAppsLock(r.homeDir)
	if err != nil {
		return nil, err
	}
	am := r.aliasMap(lockData)
	filterActive := payload.ToolName != "" || len(payload.CommandSegments) > 0 || payload.IsExec

	var targets []guardTarget
	for _, b := range r.apps {
		if !b.Enabled || !slices.Contains(b.Provides, "guard") {
			continue
		}
		canon := firstNonEmptyRT(am[b.App], b.App)
		mf, err := r.loadManifest(canon, lockData)
		if err != nil {
			return nil, err
		}
		appsMap, _ := lockData["apps"].(map[string]any)
		lockEnt, _ := appsMap[canon].(map[string]any)
		if strings.TrimSpace(strVal(lockEnt["entrypoint"])) == "" && len(toStringSlice(mf["command"])) == 0 {
			continue
		}
		gd, _ := mf["guard"].(map[string]any)
		_, hasTT := gd["trigger_tools"]
		_, hasTC := gd["trigger_commands"]
		triggerOnExec, _ := gd["trigger_on_exec"].(bool)
		_, hasTOE := gd["trigger_on_exec"]
		triggerOnAmbig, _ := gd["trigger_on_ambiguous"].(bool)
		_, hasTOA := gd["trigger_on_ambiguous"]
		hasSF := strings.TrimSpace(strVal(gd["trigger_if_state_file"])) != ""
		hasTrig := hasTT || hasTC || hasSF || hasTOE || hasTOA
		stateActive := guardTriggerStateFileExists(mf, r.stateDir)
		if !stateActive && ((filterActive && !guardMatchesTriggersPayload(mf, payload, r.stateDir)) || (hasSF && !hasTT && !hasTC && !hasTOE && !hasTOA)) {
			continue
		}
		targets = append(targets, guardTarget{
			canonApp: canon,
			binding:  b,
			needCmd:  !hasTrig || stateActive || len(toStringSlice(gd["trigger_commands"])) > 0 || triggerOnExec || triggerOnAmbig,
			needMCP:  !hasTrig || stateActive || len(toStringSlice(gd["trigger_tools"])) > 0,
		})
	}
	if len(targets) == 0 {
		return nil, nil
	}

	evalCtx, cancel := context.WithTimeout(ctx, r.guardBudget)
	defer cancel()
	evalDeadline, _ := evalCtx.Deadline()
	guardCB := r.buildGuardCallback(payload)

	type outcome struct {
		dec *core.GuardDecision
		raw map[string]any
		err error
	}
	outcomes := make([]outcome, len(targets))
	var denied atomic.Bool
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t guardTarget) {
			defer wg.Done()
			if denied.Load() {
				return
			}
			tokens := make([]string, len(payload.Tokens))
			copy(tokens, payload.Tokens)
			segs := make([][]string, len(payload.CommandSegments))
			for j, seg := range payload.CommandSegments {
				segs[j] = append([]string(nil), seg...)
			}
			optsCopy := map[string]any{}
			maps.Copy(optsCopy, t.binding.Options)
			reqParams := map[string]any{
				"tool_name":        payload.ToolName,
				"tokens":           tokens,
				"command_segments": segs,
				"args":             maps.Clone(payload.Args),
				"context":          maps.Clone(payload.Context),
				"options":          optsCopy,
			}
			rem := time.Until(evalDeadline)
			if rem <= 0 {
				if denied.Load() {
					return
				}
				outcomes[idx].err = newAppHostError("timeout:"+t.canonApp+":guard.eval", "BLOCKED_INFRA", t.canonApp, "", context.DeadlineExceeded)
				return
			}
			res, callErr := r.host.Call(evalCtx, t.canonApp, t.binding.Options, "guard.eval", reqParams, CallOptions{Timeout: rem, CallbackHandler: guardCB})
			if callErr != nil {
				if denied.Load() && errors.Is(evalCtx.Err(), context.Canceled) {
					return
				}
				if errors.Is(evalCtx.Err(), context.DeadlineExceeded) && !IsInfraError(callErr) {
					callErr = newAppHostError("timeout:"+t.canonApp+":guard.eval", "BLOCKED_INFRA", t.canonApp, "", callErr)
				}
				outcomes[idx].err = wrapHostErr(callErr, t.canonApp, "")
				return
			}
			dec := parseGuardDecision(res)
			outcomes[idx].dec = dec
			if rm, ok := res.(map[string]any); ok {
				outcomes[idx].raw = maps.Clone(rm)
			}
			if dec != nil && dec.Action == core.GuardActionDeny {
				denied.Store(true)
				cancel()
			}
		}(i, tgt)
	}
	wg.Wait()

	out := make([]guardAppOutcome, 0, len(targets))
	for i, tgt := range targets {
		if outcomes[i].err != nil {
			return nil, outcomes[i].err
		}
		out = append(out, guardAppOutcome{
			App:         tgt.canonApp,
			Decision:    outcomes[i].dec,
			RawDecision: outcomes[i].raw,
			NeedCmd:     tgt.needCmd,
			NeedMCP:     tgt.needMCP,
		})
	}
	return out, nil
}

// CollectGuardRules evaluates matching guard apps concurrently under a shared budget in deterministic order.
func (r *AppRegistry) CollectGuardRules(ctx context.Context, payload GuardEvalPayload) ([]core.CommandGuardRule, error) {
	outcomes, err := r.collectGuardOutcomes(ctx, payload)
	if err != nil {
		return nil, err
	}
	if len(outcomes) == 0 {
		return nil, nil
	}
	rules := make([]core.CommandGuardRule, 0, len(outcomes))
	for _, o := range outcomes {
		dec := o.Decision
		rule := core.CommandGuardRule{Name: o.App + ":guard"}
		if o.NeedCmd {
			rule.Matcher = func(_ string, _ map[string]any) *core.GuardDecision {
				return cloneGuardDecision(dec)
			}
		}
		if o.NeedMCP {
			rule.MCPMatcher = func(_ string, _ map[string]any) *core.GuardDecision {
				return cloneGuardDecision(dec)
			}
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// CollectDeclarativeHarnessIntercepts collects validated harness.intercept tool names from active guard apps without launching subprocesses.
func (r *AppRegistry) CollectDeclarativeHarnessIntercepts() ([]string, error) {
	lockData, err := ReadAppsLock(r.homeDir)
	if err != nil {
		return nil, err
	}
	am := r.aliasMap(lockData)
	seen := map[string]bool{}
	var out []string
	for _, b := range r.apps {
		if !b.Enabled || !slices.Contains(b.Provides, "guard") {
			continue
		}
		canon := firstNonEmptyRT(am[b.App], b.App)
		mf, err := r.loadManifest(canon, lockData)
		if err != nil {
			return nil, err
		}
		rawHarness, has := mf["harness"]
		if !has {
			continue
		}
		if err := validateManifestHarness(rawHarness, canon+":"); err != nil {
			return nil, err
		}
		hm, _ := rawHarness.(map[string]any)
		rawList, _ := hm["intercept"].([]any)
		for _, item := range rawList {
			s, _ := item.(string)
			key := strings.ToLower(s)
			if !seen[key] {
				seen[key] = true
				out = append(out, key)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// DiscoverGlobalHarnessIntercepts reads enabled global guard apps and returns merged harness.intercept tool names.
func DiscoverGlobalHarnessIntercepts(homeDir string) ([]string, error) {
	if strings.TrimSpace(homeDir) == "" {
		return nil, nil
	}
	lk, err := ReadAppsLock(homeDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	metaReg := NewAppRegistry(AppRegistryOptions{HomeDir: homeDir, GuardOnly: true})
	aliasMap := metaReg.aliasMap(lk)
	metaReg.Close()
	_, globalCfg, err := ResolveGlobalConfig(homeDir, nil)
	if err != nil {
		return nil, err
	}
	seen, guardApps := map[string]bool{}, []core.AppBinding(nil)
	for _, b := range globalCfg.Apps {
		if b.Enabled && slices.Contains(b.Provides, "guard") {
			if canon := canonicalGuardApp(b.App, aliasMap); canon != "" && !seen[canon] {
				seen[canon], guardApps = true, append(guardApps, b)
			}
		}
	}
	if len(guardApps) == 0 {
		return nil, nil
	}
	reg := NewAppRegistry(AppRegistryOptions{HomeDir: homeDir, GuardOnly: true, Apps: guardApps})
	defer reg.Close()
	return reg.CollectDeclarativeHarnessIntercepts()
}
