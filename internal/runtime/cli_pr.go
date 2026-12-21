package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

var (
	prRegistryFactory = func(cfg core.ProjectConfig, env RuntimeEnv) *AppRegistry {
		return NewAppRegistry(AppRegistryOptions{
			HomeDir:       env.HomeDir,
			ProjectRoot:   cfg.ProjectRoot,
			Repo:          cfg.Repo,
			DefaultBranch: cfg.DefaultBranch,
			StateDir:      env.StateDir,
			Apps:          cfg.Apps,
		})
	}
	watchSleepFn func(time.Duration)
	gitBranchFn  = defaultGitBranch
)

func buildGitEnv() []string {
	base := os.Environ()
	out := make([]string, 0, len(base)+1)
	for _, entry := range base {
		if key, _, ok := strings.Cut(entry, "="); ok && strings.EqualFold(key, "GIT_TERMINAL_PROMPT") {
			continue
		}
		out = append(out, entry)
	}
	return append(out, "GIT_TERMINAL_PROMPT=0")
}

func defaultGitBranch(projectRoot string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", projectRoot, "rev-parse", "--abbrev-ref", "HEAD")
	cmd.Env = buildGitEnv()
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	branch := strings.TrimSpace(string(out))
	if branch == "" || branch == "HEAD" {
		return "", nil
	}
	return branch, nil
}

func emitVerdict(cli CLIContext, format string, v core.GateVerdict) int {
	if format == "json" || format == "ndjson" {
		details := v.Details
		if details == nil {
			details = map[string]any{}
		}
		payload := map[string]any{
			"ok":          v.ExitCode == 0,
			"exit_code":   v.ExitCode,
			"status":      v.Status,
			"allow_admin": v.AllowAdmin,
			"reason":      v.Reason,
			"details":     details,
		}
		b, _ := json.Marshal(payload)
		_, _ = fmt.Fprintln(cli.Stdout, string(b))
		return v.ExitCode
	}
	_, _ = fmt.Fprintln(cli.Stdout, core.FormatVerdict(v))
	return v.ExitCode
}

func emitPRError(cli CLIContext, format string, err error) int {
	code, msg := cliErrCodeAndMsg(err)
	if code == "BLOCKED_INFRA" {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 7, Status: "BLOCKED_INFRA", Reason: msg})
	}
	return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: msg})
}

func emitWorkspaceError(cli CLIContext, format string, err error) int {
	code, msg := cliErrCodeAndMsg(err)
	rc := 1
	if code == "BLOCKED_INFRA" {
		rc = 7
	}
	return emitCLI(cli, format, map[string]any{"ok": false, "code": code, "error": msg}, rc, "")
}

func loadPRConfig(cli CLIContext, rootFlag, repoFlag string) (core.ProjectConfig, error) {
	root := resolveRootArg(rootFlag, cli.Cwd)
	cfg, err := core.LoadConfig(root, cli.parseOpts())
	if err != nil {
		return core.ProjectConfig{}, err
	}
	if rp := strings.TrimSpace(repoFlag); rp != "" && cfg.Repo != rp {
		return core.ProjectConfig{}, &core.ConfigError{
			Code:    "CONFIG_ERROR",
			Message: fmt.Sprintf("project_root required for repo '%s' (found '%s' at '%s')", rp, cfg.Repo, cfg.ProjectRoot),
		}
	}
	return cfg, nil
}

func parsePRNumber(pos, flagVal string) (int, bool) {
	var posN, flagN int
	if strings.TrimSpace(pos) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(pos))
		if err != nil || n <= 0 {
			return 0, false
		}
		posN = n
	}
	if strings.TrimSpace(flagVal) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(flagVal))
		if err != nil || n <= 0 {
			return 0, false
		}
		flagN = n
	}
	if posN > 0 && flagN > 0 && posN != flagN {
		return 0, false
	}
	if flagN > 0 {
		return flagN, true
	}
	return posN, posN > 0
}

func optStrPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func leaseMap(l core.WorkspaceLease) map[string]any {
	var wp any
	if l.WorkspacePath != nil {
		wp = *l.WorkspacePath
	}
	return map[string]any{
		"workspace_id":   l.WorkspaceID,
		"project_root":   l.ProjectRoot,
		"holder":         l.Holder,
		"session_sha256": l.SessionSHA256,
		"branch":         l.Branch,
		"state":          string(l.State),
		"workspace_path": wp,
	}
}

func loadPRAdapters(reg *AppRegistry) (core.ForgePort, core.WorkspacePort, []core.TrackerPort, []core.ReviewerPort, error) {
	forge, err := reg.Forge()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ws, err := reg.Workspace()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	trackers, err := reg.Trackers()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	reviewers, err := reg.Reviewers()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return forge, ws, trackers, reviewers, nil
}

// RunPRGateCLI evaluates, watches, or merges a pull request through the core gate engine.
func RunPRGateCLI(c *CLIContext, args []string) int {
	cli := c.normalized()
	format, rem, err := extractCLIFormat(args, "")
	if err != nil {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: err.Error()})
	}
	pf, err := parseSubFlags("pr-gate", rem,
		"pr staging-base expected-head-sha session workspace-id project-root repo",
		"merge watch confirm-owner")
	if err != nil {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: err.Error()})
	}
	if len(pf.pos) > 1 {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: "PR required"})
	}
	prNum, ok := parsePRNumber(pf.arg(0), pf.s("pr"))
	if !ok {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: "PR required"})
	}
	cfg, err := loadPRConfig(cli, pf.s("project-root"), pf.s("repo"))
	if err != nil {
		return emitPRError(cli, format, err)
	}
	reg := prRegistryFactory(cfg, cli.Env)
	defer reg.Close()

	forge, ws, trackers, reviewers, err := loadPRAdapters(reg)
	if err != nil {
		return emitPRError(cli, format, err)
	}
	if forge == nil {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: "no forge"})
	}

	bgCtx := context.Background()
	rp := firstNonEmptyRT(strings.TrimSpace(pf.s("repo")), cfg.Repo)
	evalOpts := core.GateEvalOptions{
		Forge:          forge,
		State:          core.NewStateStore(cli.Env.StateDir),
		Trackers:       trackers,
		Reviewers:      reviewers,
		Workspace:      ws,
		StagingBase:    optStrPtr(pf.s("staging-base")),
		SessionID:      optStrPtr(pf.s("session")),
		WorkspaceID:    pf.s("workspace-id"),
		Now:            cli.Now,
		ActionResolver: reg.ActionResolver(),
		ConfirmOwner:   pf.b("confirm-owner"),
	}
	var verdict core.GateVerdict
	switch {
	case pf.b("watch"):
		wOpts := core.WatchPROptions{GateEvalOptions: evalOpts, SleepFn: watchSleepFn}
		if format == "ndjson" {
			wOpts.OnTick = func(t core.GateVerdict) { _ = emitVerdict(cli, "ndjson", t) }
		}
		verdict = core.WatchPR(bgCtx, rp, prNum, cfg, wOpts)
		if pf.b("merge") && verdict.ExitCode == 0 && verdict.Status == "OK" {
			runEval := false
			verdict = core.MergePR(bgCtx, rp, prNum, cfg, core.MergePROptions{
				GateEvalOptions: evalOpts,
				ExpectedHeadSHA: optStrPtr(pf.s("expected-head-sha")),
				RunEvalHooks:    &runEval,
			})
		}
	case pf.b("merge"):
		verdict = core.MergePR(bgCtx, rp, prNum, cfg, core.MergePROptions{
			GateEvalOptions: evalOpts,
			ExpectedHeadSHA: optStrPtr(pf.s("expected-head-sha")),
		})
	default:
		snap, err := forge.FetchPRSnapshot(bgCtx, rp, prNum)
		if err != nil {
			return emitPRError(cli, format, err)
		}
		evalOpts.ReadOnly = true
		verdict = core.DecidePRGate(bgCtx, snap, cfg, evalOpts)
	}
	return emitVerdict(cli, format, verdict)
}

// RunOpenPRCLI validates tracker references, runs hooks, and creates a pull request via core.OpenPR.
func RunOpenPRCLI(c *CLIContext, args []string) int {
	cli := c.normalized()
	format, rem, err := extractCLIFormat(args, "")
	if err != nil {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: err.Error()})
	}
	if len(rem) > 0 && rem[0] == "create" {
		rem = rem[1:]
	}
	pf, err := parseSubFlags("open-pr", rem,
		"title head base body session workspace-id project-root repo", "")
	if err != nil {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: err.Error()})
	}
	title := strings.TrimSpace(pf.s("title"))
	if title == "" {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: "--title required"})
	}
	cfg, err := loadPRConfig(cli, pf.s("project-root"), pf.s("repo"))
	if err != nil {
		return emitPRError(cli, format, err)
	}
	reg := prRegistryFactory(cfg, cli.Env)
	defer reg.Close()

	forge, ws, trackers, _, err := loadPRAdapters(reg)
	if err != nil {
		return emitPRError(cli, format, err)
	}
	if forge == nil {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: "no forge"})
	}

	bgCtx := context.Background()
	wid := pf.s("workspace-id")
	head := strings.TrimSpace(pf.s("head"))
	if head == "" && ws != nil && wid != "" {
		leases, err := ws.Status(bgCtx, cfg.ProjectRoot, &wid)
		if err != nil {
			return emitPRError(cli, format, err)
		}
		if len(leases) > 0 {
			head = strings.TrimSpace(leases[0].Branch)
		}
	}
	if head == "" {
		if b, bErr := gitBranchFn(cfg.ProjectRoot); bErr == nil {
			head = strings.TrimSpace(b)
		}
	}
	if head == "" {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: "--head required"})
	}

	rp := firstNonEmptyRT(strings.TrimSpace(pf.s("repo")), cfg.Repo)
	v := core.OpenPR(bgCtx, cfg, core.OpenPROptions{
		Forge:          forge,
		Head:           head,
		Base:           optStrPtr(pf.s("base")),
		Title:          title,
		Body:           pf.s("body"),
		Repo:           optStrPtr(rp),
		Trackers:       trackers,
		Workspace:      ws,
		WorkspaceID:    wid,
		SessionID:      optStrPtr(pf.s("session")),
		ActionResolver: reg.ActionResolver(),
	})
	return emitVerdict(cli, format, v)
}

func splitWorkspaceAction(rem []string) (string, []string, string, string, error) {
	if len(rem) > 0 && rem[0] == "workspace" {
		rem = rem[1:]
	}
	var rootPre, repoPre string
	for len(rem) > 0 && strings.HasPrefix(rem[0], "-") {
		switch {
		case rem[0] == "--project-root" && len(rem) > 1:
			rootPre, rem = rem[1], rem[2:]
		case strings.HasPrefix(rem[0], "--project-root="):
			rootPre, rem = strings.TrimPrefix(rem[0], "--project-root="), rem[1:]
		case rem[0] == "--repo" && len(rem) > 1:
			repoPre, rem = rem[1], rem[2:]
		case strings.HasPrefix(rem[0], "--repo="):
			repoPre, rem = strings.TrimPrefix(rem[0], "--repo="), rem[1:]
		default:
			return "", nil, "", "", fmt.Errorf("unknown flag %q", rem[0])
		}
	}
	if len(rem) == 0 {
		return "", nil, "", "", errors.New("workspace action required")
	}
	return rem[0], rem[1:], rootPre, repoPre, nil
}

func parseOptionalTimeout(raw string) (*int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid --timeout %q", raw)
	}
	return &n, nil
}

// RunWorkspaceCLI dispatches workspace acquire, resume, run, park, release, and status commands.
func RunWorkspaceCLI(c *CLIContext, args []string) int {
	cli := c.normalized()
	format, rem, err := extractCLIFormat(args, "")
	if err != nil {
		return emitWorkspaceError(cli, format, err)
	}
	action, rest, rootPre, repoPre, err := splitWorkspaceAction(rem)
	if err != nil {
		return emitWorkspaceError(cli, format, err)
	}
	pf, err := parseWorkspaceFlags(action, rest)
	if err != nil {
		return emitWorkspaceError(cli, format, err)
	}
	rootFlag := firstNonEmptyRT(pf.s("project-root"), rootPre)
	repoFlag := firstNonEmptyRT(pf.s("repo"), repoPre)
	cfg, err := loadPRConfig(cli, rootFlag, repoFlag)
	if err != nil {
		return emitWorkspaceError(cli, format, err)
	}
	reg := prRegistryFactory(cfg, cli.Env)
	defer reg.Close()

	ws, err := reg.Workspace()
	if err != nil {
		return emitWorkspaceError(cli, format, err)
	}
	if ws == nil {
		return emitVerdict(cli, format, core.GateVerdict{ExitCode: 1, Status: "ERROR", Reason: "no workspace adapter"})
	}
	forge, err := reg.Forge()
	if err != nil {
		return emitWorkspaceError(cli, format, err)
	}
	return dispatchWorkspaceAction(cli, format, action, pf, cfg, reg, ws, forge)
}

func parseWorkspaceFlags(action string, rest []string) (parsedFlags, error) {
	switch action {
	case "acquire":
		return parseSubFlags("workspace acquire", rest, "holder session timeout project-root repo", "ephemeral wait")
	case "resume":
		return parseSubFlags("workspace resume", rest, "workspace-id holder session project-root repo", "")
	case "run":
		return parseSubFlags("workspace run", rest, "workspace-id cwd timeout project-root repo", "")
	case "park":
		return parseSubFlags("workspace park", rest, "workspace-id holder reason project-root repo", "")
	case "release":
		return parseSubFlags("workspace release", rest, "workspace-id holder session project-root repo", "discard")
	case "status":
		return parseSubFlags("workspace status", rest, "workspace-id project-root repo", "")
	default:
		return parsedFlags{}, fmt.Errorf("unknown workspace action %q", action)
	}
}

func dispatchWorkspaceAction(
	cli CLIContext, format, action string, pf parsedFlags,
	cfg core.ProjectConfig, reg *AppRegistry, ws core.WorkspacePort, forge core.ForgePort,
) int {
	bgCtx := context.Background()
	wid := pf.s("workspace-id")
	if (action == "resume" || action == "run" || action == "park" || action == "release") && wid == "" {
		return emitWorkspaceError(cli, format, errors.New("--workspace-id required"))
	}
	okLease := func(l core.WorkspaceLease, msg string) int {
		return emitCLI(cli, format, map[string]any{"ok": true, "workspace": leaseMap(l)}, 0, firstNonEmptyRT(msg, l.WorkspaceID))
	}

	switch action {
	case "acquire":
		holder := pf.s("holder")
		if holder == "" {
			return emitWorkspaceError(cli, format, errors.New("--holder required"))
		}
		timeout, err := parseOptionalTimeout(pf.s("timeout"))
		if err != nil {
			return emitWorkspaceError(cli, format, err)
		}
		optsMap := map[string]any{}
		if pf.b("ephemeral") {
			optsMap["ephemeral"] = true
		}
		if pf.b("wait") {
			optsMap["wait"] = true
		}
		if timeout != nil {
			optsMap["timeout"] = *timeout
		}
		lease, err := core.AcquireWorkspace(bgCtx, cfg, core.AcquireWorkspaceOptions{
			Workspace: ws, Holder: holder, SessionID: optStrPtr(pf.s("session")),
			ActionResolver: reg.ActionResolver(), Forge: forge, Options: optsMap,
		})
		if err != nil {
			return emitWorkspaceError(cli, format, err)
		}
		return okLease(lease, "")

	case "resume":
		holder := pf.s("holder")
		if holder == "" {
			return emitWorkspaceError(cli, format, errors.New("--holder required"))
		}
		lease, err := ws.Resume(bgCtx, cfg.ProjectRoot, wid, holder, optStrPtr(pf.s("session")))
		if err != nil {
			return emitWorkspaceError(cli, format, err)
		}
		return okLease(lease, "")

	case "run":
		if len(pf.pos) == 0 {
			return emitWorkspaceError(cli, format, errors.New("command required after --"))
		}
		timeout, err := parseOptionalTimeout(pf.s("timeout"))
		if err != nil {
			return emitWorkspaceError(cli, format, err)
		}
		res, err := ws.Exec(bgCtx, cfg.ProjectRoot, wid, pf.pos, core.ExecOptions{
			Cwd: optStrPtr(pf.s("cwd")), TimeoutSec: timeout,
		})
		if err != nil {
			return emitWorkspaceError(cli, format, err)
		}
		if format == "json" || format == "ndjson" {
			b, _ := json.Marshal(map[string]any{
				"ok": res.ExitCode == 0, "exit_code": res.ExitCode, "stdout": res.Stdout, "stderr": res.Stderr,
			})
			_, _ = fmt.Fprintln(cli.Stdout, string(b))
			return res.ExitCode
		}
		_, _ = fmt.Fprint(cli.Stdout, res.Stdout)
		_, _ = fmt.Fprint(cli.Stderr, res.Stderr)
		return res.ExitCode

	case "park":
		holder := pf.s("holder")
		if holder == "" {
			return emitWorkspaceError(cli, format, errors.New("--holder required"))
		}
		lease, err := ws.Park(bgCtx, cfg.ProjectRoot, wid, holder, optStrPtr(pf.s("reason")))
		if err != nil {
			return emitWorkspaceError(cli, format, err)
		}
		return okLease(lease, "parked "+lease.WorkspaceID)

	case "release":
		holder := pf.s("holder")
		if holder == "" {
			return emitWorkspaceError(cli, format, errors.New("--holder required"))
		}
		res := core.ReleaseWorkspace(bgCtx, cfg, core.ReleaseWorkspaceOptions{
			Workspace: ws, WorkspaceID: wid, Holder: holder, State: core.NewStateStore(cli.Env.StateDir),
			Discard: pf.b("discard"), SessionID: optStrPtr(pf.s("session")),
			ActionResolver: reg.ActionResolver(), Forge: forge,
		})
		if res.ExitCode != 0 {
			return emitVerdict(cli, format, res)
		}
		details := res.Details
		if details == nil {
			details = map[string]any{}
		}
		return emitCLI(cli, format, map[string]any{
			"ok": true, "workspace_id": wid, "discard": pf.b("discard"), "status": res.Status, "details": details,
		}, 0, "released "+wid)

	default: // status
		leases, err := ws.Status(bgCtx, cfg.ProjectRoot, optStrPtr(wid))
		if err != nil {
			return emitWorkspaceError(cli, format, err)
		}
		items := make([]map[string]any, 0, len(leases))
		lines := make([]string, 0, len(leases))
		for _, l := range leases {
			items = append(items, leaseMap(l))
			lines = append(lines, fmt.Sprintf("%s\t%s\t%s", l.WorkspaceID, l.State, l.Holder))
		}
		text := strings.Join(lines, "\n")
		if text == "" {
			text = "no workspaces"
		}
		return emitCLI(cli, format, map[string]any{"ok": true, "workspaces": items}, 0, text)
	}
}
