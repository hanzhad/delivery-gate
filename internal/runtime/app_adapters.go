package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

type kv = map[string]any

func decodeJSON[T any](raw any) (T, error) {
	var out T
	b, err := json.Marshal(raw)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}
func unwrapSlice(raw any, keys ...string) any {
	if m, ok := raw.(kv); ok {
		for _, k := range keys {
			if v, has := m[k]; has && v != nil {
				return v
			}
		}
		return []any{}
	}
	return raw
}
func callDecode[T any](ctx context.Context, proc *AppProcess, method string, params kv, sliceKeys ...string) (T, error) {
	var zero T
	res, err := proc.Call(ctx, method, params, CallOptions{})
	if err != nil {
		return zero, err
	}
	if len(sliceKeys) > 0 {
		res = unwrapSlice(res, sliceKeys...)
	}
	return decodeJSON[T](res)
}
func callErr(ctx context.Context, proc *AppProcess, method string, params kv) error {
	_, err := proc.Call(ctx, method, params, CallOptions{})
	return err
}
func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
func callStr(ctx context.Context, proc *AppProcess, method string, params kv, keys ...string) (string, error) {
	res, err := proc.Call(ctx, method, params, CallOptions{})
	if err != nil {
		return "", err
	}
	if m, ok := res.(kv); ok {
		for _, k := range keys {
			if s := strVal(m[k]); s != "" {
				return s, nil
			}
		}
		return "", nil
	}
	return strVal(res), nil
}
func startProcMeta(proc *AppProcess) kv {
	if _, err := proc.ensureRunning(context.Background(), proc.timeout); err != nil {
		return kv{}
	}
	return proc.Metadata()
}
func healthPayload(cfg core.ProjectConfig, opts kv) kv {
	apps := make([]string, 0, len(cfg.Apps))
	for _, b := range cfg.Apps {
		if b.Enabled {
			apps = append(apps, b.App)
		}
	}
	om := kv{}
	maps.Copy(om, opts)
	return kv{"repo": cfg.Repo, "default_branch": cfg.DefaultBranch, "options": om, "active_apps": apps}
}

// SubprocessWorkspaceAdapter implements core.WorkspacePort over an api_version: 1 subprocess.
type SubprocessWorkspaceAdapter struct{ proc *AppProcess }

// NewSubprocessWorkspaceAdapter creates a WorkspacePort backed by proc.
func NewSubprocessWorkspaceAdapter(proc *AppProcess, _ string) *SubprocessWorkspaceAdapter {
	return &SubprocessWorkspaceAdapter{proc: proc}
}
func (a *SubprocessWorkspaceAdapter) Acquire(ctx context.Context, root, holder string, sid *string, options kv) (core.WorkspaceLease, error) {
	p := kv{"project_root": root, "holder": holder, "session_id": sid}
	maps.Copy(p, options)
	return callDecode[core.WorkspaceLease](ctx, a.proc, "workspace.acquire", p)
}
func (a *SubprocessWorkspaceAdapter) Resume(ctx context.Context, root, wid, holder string, sid *string) (core.WorkspaceLease, error) {
	return callDecode[core.WorkspaceLease](ctx, a.proc, "workspace.resume", kv{"project_root": root, "workspace_id": wid, "holder": holder, "session_id": sid})
}
func (a *SubprocessWorkspaceAdapter) Status(ctx context.Context, root string, wid *string) ([]core.WorkspaceLease, error) {
	return callDecode[[]core.WorkspaceLease](ctx, a.proc, "workspace.status", kv{"project_root": root, "workspace_id": wid}, "workspaces", "leases")
}
func (a *SubprocessWorkspaceAdapter) VerifySessionLease(ctx context.Context, root, headRef, sid string) (bool, error) {
	res, err := a.proc.Call(ctx, "workspace.verify_session_lease", kv{"project_root": root, "head_ref": headRef, "session_id": sid}, CallOptions{})
	if m, ok := res.(kv); ok {
		res = m["valid"]
	}
	v, _ := res.(bool)
	return v, err
}
func (a *SubprocessWorkspaceAdapter) Exec(ctx context.Context, root, wid string, command []string, opts core.ExecOptions) (core.ExecResult, error) {
	var co CallOptions
	if opts.TimeoutSec != nil && *opts.TimeoutSec > 0 {
		co.Timeout = time.Duration(*opts.TimeoutSec+5) * time.Second
	}
	res, err := a.proc.Call(ctx, "workspace.exec", kv{"project_root": root, "workspace_id": wid, "command": command, "cwd": opts.Cwd, "timeout": opts.TimeoutSec}, co)
	if err != nil {
		return core.ExecResult{}, err
	}
	return decodeJSON[core.ExecResult](res)
}
func (a *SubprocessWorkspaceAdapter) FSDiff(ctx context.Context, root, wid string, baseRef *string) (kv, error) {
	return callDecode[kv](ctx, a.proc, "workspace.fs_diff", kv{"project_root": root, "workspace_id": wid, "base_ref": baseRef})
}
func (a *SubprocessWorkspaceAdapter) CommitLog(ctx context.Context, root, wid string, baseRef *string) ([]core.CommitInfo, error) {
	return callDecode[[]core.CommitInfo](ctx, a.proc, "workspace.commit_log", kv{"project_root": root, "workspace_id": wid, "base_ref": baseRef}, "commits")
}
func (a *SubprocessWorkspaceAdapter) CompareCommits(ctx context.Context, root, wid, baseOID, headOID string) ([]core.ChangedFile, error) {
	return callDecode[[]core.ChangedFile](ctx, a.proc, "workspace.compare_commits", kv{"project_root": root, "workspace_id": wid, "base_oid": baseOID, "head_oid": headOID}, "files")
}
func (a *SubprocessWorkspaceAdapter) Park(ctx context.Context, root, wid, holder string, reason *string) (core.WorkspaceLease, error) {
	return callDecode[core.WorkspaceLease](ctx, a.proc, "workspace.park", kv{"project_root": root, "workspace_id": wid, "holder": holder, "reason": reason})
}
func (a *SubprocessWorkspaceAdapter) Release(ctx context.Context, r core.ReleaseOptions) error {
	return callErr(ctx, a.proc, "workspace.release", kv{
		"project_root": r.ProjectRoot, "workspace_id": r.WorkspaceID, "holder": r.Holder, "discard": r.Discard,
		"repo": r.Repo, "branch": r.Branch, "state_dir": r.StateDir,
	})
}
func (a *SubprocessWorkspaceAdapter) WritableRoots(root string) []string {
	return a.WritableRootsContext(context.Background(), root)
}
func (a *SubprocessWorkspaceAdapter) WritableRootsContext(ctx context.Context, root string) []string {
	var co CallOptions
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 {
			co.Timeout = rem
		}
	}
	res, err := a.proc.Call(ctx, "workspace.writable_roots", kv{"project_root": root}, co)
	if err != nil {
		return nil
	}
	return toStringSlice(unwrapSlice(res, "writable_roots", "roots"))
}

// SubprocessForgeAdapter implements core.ForgePort over an api_version: 1 subprocess.
type SubprocessForgeAdapter struct{ proc *AppProcess }

// NewSubprocessForgeAdapter creates a ForgePort backed by proc.
func NewSubprocessForgeAdapter(proc *AppProcess, _ string) *SubprocessForgeAdapter {
	return &SubprocessForgeAdapter{proc: proc}
}
func (a *SubprocessForgeAdapter) FetchPRSnapshot(ctx context.Context, repo string, pr int) (core.PRSnapshot, error) {
	return callDecode[core.PRSnapshot](ctx, a.proc, "forge.fetch_pr_snapshot", kv{"repo": repo, "pr_number": pr})
}
func (a *SubprocessForgeAdapter) CompareCommits(ctx context.Context, repo, baseOID, headOID string) ([]core.ChangedFile, error) {
	return callDecode[[]core.ChangedFile](ctx, a.proc, "forge.compare_commits", kv{"repo": repo, "base_oid": baseOID, "head_oid": headOID}, "files")
}
func (a *SubprocessForgeAdapter) GetCommitTree(ctx context.Context, repo, sha string) (string, error) {
	treeSHA, err := callStr(ctx, a.proc, "forge.get_commit_tree", kv{"repo": repo, "sha": sha}, "tree_sha", "sha")
	if err != nil {
		return "", err
	}
	treeSHA = strings.TrimSpace(treeSHA)
	if treeSHA == "" {
		return "", newAppHostError("forge.get_commit_tree returned empty tree_sha", "APP_ERROR", "", "", nil)
	}
	return treeSHA, nil
}
func (a *SubprocessForgeAdapter) GetMergeBase(ctx context.Context, repo, baseOID, headOID string) (string, error) {
	mbSHA, err := callStr(ctx, a.proc, "forge.get_merge_base", kv{"repo": repo, "base_oid": baseOID, "head_oid": headOID}, "merge_base_sha", "sha")
	if err != nil {
		return "", err
	}
	mbSHA = strings.TrimSpace(mbSHA)
	if mbSHA == "" {
		return "", newAppHostError("forge.get_merge_base returned empty merge_base_sha", "APP_ERROR", "", "", nil)
	}
	return mbSHA, nil
}
func (a *SubprocessForgeAdapter) CreatePR(ctx context.Context, repo, head, base, title, body string) (int, error) {
	res, err := a.proc.Call(ctx, "forge.create_pr", kv{"repo": repo, "head": head, "base": base, "title": title, "body": body}, CallOptions{})
	if m, ok := res.(kv); ok {
		res = m["number"]
	}
	n, _ := asIntStrict(res)
	return n, err
}
func (a *SubprocessForgeAdapter) AssignPR(ctx context.Context, repo string, pr int, assignees []string) error {
	return callErr(ctx, a.proc, "forge.assign_pr", kv{"repo": repo, "pr_number": pr, "assignees": assignees})
}
func (a *SubprocessForgeAdapter) PostComment(ctx context.Context, repo string, pr int, body string) error {
	return callErr(ctx, a.proc, "forge.post_comment", kv{"repo": repo, "pr_number": pr, "body": body})
}
func (a *SubprocessForgeAdapter) SquashMerge(ctx context.Context, repo string, pr int, expectedHeadSHA string) (core.MergeOutcome, error) {
	return callDecode[core.MergeOutcome](ctx, a.proc, "forge.squash_merge", kv{"repo": repo, "pr_number": pr, "expected_head_sha": expectedHeadSHA})
}

func translateUnsupportedOp(err error, method string) error {
	if err == nil {
		return nil
	}
	var he *AppHostError
	if errors.As(err, &he) && he.Code == "METHOD_NOT_FOUND" {
		return &AppHostError{
			Code:    "UNSUPPORTED_OPERATION",
			Message: "forge adapter does not support " + method,
			AppName: he.AppName,
			Err:     he,
		}
	}
	return err
}

func (a *SubprocessForgeAdapter) EnsureRemoteBranch(ctx context.Context, repo, branch, fromRef, baseOID string, failIfExists bool) (core.BranchRefResult, error) {
	res, err := callDecode[core.BranchRefResult](ctx, a.proc, "forge.ensure_remote_branch", kv{
		"repo": repo, "branch": branch, "from_ref": fromRef, "base_oid": baseOID, "fail_if_exists": failIfExists,
	})
	return res, translateUnsupportedOp(err, "forge.ensure_remote_branch")
}

func (a *SubprocessForgeAdapter) CompareRefs(ctx context.Context, repo, baseRef, headRef string) (core.RefCompareResult, error) {
	res, err := callDecode[core.RefCompareResult](ctx, a.proc, "forge.compare_refs", kv{
		"repo": repo, "base_ref": baseRef, "head_ref": headRef,
	})
	return res, translateUnsupportedOp(err, "forge.compare_refs")
}

func (a *SubprocessForgeAdapter) MergeBranch(ctx context.Context, repo, base, head, commitMessage string) (core.BranchMergeResult, error) {
	res, err := callDecode[core.BranchMergeResult](ctx, a.proc, "forge.merge_branch", kv{
		"repo": repo, "base": base, "head": head, "commit_message": commitMessage,
	})
	return res, translateUnsupportedOp(err, "forge.merge_branch")
}

func (a *SubprocessForgeAdapter) CreatePROptions(ctx context.Context, repo, head, base, title, body string, draft bool) (core.PRCreateResult, error) {
	res, err := a.proc.Call(ctx, "forge.create_pr", kv{
		"repo": repo, "head": head, "base": base, "title": title, "body": body, "draft": draft,
	}, CallOptions{})
	if err != nil {
		return core.PRCreateResult{}, err
	}
	var out core.PRCreateResult
	var ok bool
	if m, isMap := res.(kv); isMap {
		out.Number, ok = asIntStrict(m["number"])
		out.URL = firstNonEmptyRT(strVal(m["url"]), strVal(m["html_url"]))
	} else {
		out.Number, ok = asIntStrict(res)
	}
	if !ok || out.Number <= 0 {
		return core.PRCreateResult{}, newAppHostError("forge.create_pr returned missing or invalid number", "APP_ERROR", "", "", nil)
	}
	return out, nil
}

func (a *SubprocessForgeAdapter) DeleteBranch(ctx context.Context, repo, branch string) (core.BranchDeleteResult, error) {
	res, err := callDecode[core.BranchDeleteResult](ctx, a.proc, "forge.delete_branch", kv{
		"repo": repo, "branch": branch,
	})
	return res, translateUnsupportedOp(err, "forge.delete_branch")
}

// SubprocessTrackerAdapter implements core.TrackerPort over an api_version: 1 subprocess.
type SubprocessTrackerAdapter struct {
	proc        *AppProcess
	appName, id string
	options     kv
}

// NewSubprocessTrackerAdapter creates a TrackerPort backed by proc.
func NewSubprocessTrackerAdapter(proc *AppProcess, appName, bindingID string, options kv) *SubprocessTrackerAdapter {
	return &SubprocessTrackerAdapter{proc: proc, appName: appName, id: firstNonEmptyRT(bindingID, appName), options: maps.Clone(options)}
}
func (a *SubprocessTrackerAdapter) ID() string  { return a.id }
func (a *SubprocessTrackerAdapter) Options() kv { return maps.Clone(a.options) }
func (a *SubprocessTrackerAdapter) mergeOpts(extra kv) kv {
	out := kv{}
	maps.Copy(out, a.options)
	maps.Copy(out, extra)
	return out
}
func decodeTrackerValidation(raw any) (core.TrackerValidation, error) {
	val, err := decodeJSON[core.TrackerValidation](raw)
	if err != nil {
		return core.TrackerValidation{}, err
	}
	if val.Status != nil && *val.Status != core.TrackerStatusValid && *val.Status != core.TrackerStatusInvalid && *val.Status != core.TrackerStatusBlockedInfra {
		val.Status = nil
	}
	if m, ok := raw.(kv); ok {
		if _, hasValid := m["valid"]; !hasValid {
			val.Valid = val.Status != nil && *val.Status == core.TrackerStatusValid
		}
	}
	return val, nil
}
func (a *SubprocessTrackerAdapter) Health(ctx context.Context, cfg core.ProjectConfig) (kv, error) {
	return callDecode[kv](ctx, a.proc, "tracker.health", healthPayload(cfg, a.options))
}
func (a *SubprocessTrackerAdapter) trackerParams(base, options kv) kv {
	merged := a.mergeOpts(options)
	base["options"] = merged
	if tr := firstNonEmptyRT(strings.TrimSpace(strVal(options["target_repo"])), strings.TrimSpace(strVal(merged["target_repo"]))); tr != "" {
		base["target_repo"] = tr
	}
	return base
}
func (a *SubprocessTrackerAdapter) ExtractRefs(ctx context.Context, text string, options kv) ([]core.TaskRef, error) {
	refs, err := callDecode[[]core.TaskRef](ctx, a.proc, "tracker.extract_refs", a.trackerParams(kv{"text": text}, options), "refs")
	for i := range refs {
		refs[i].TrackerKind = firstNonEmptyRT(refs[i].TrackerKind, a.appName)
		refs[i].Raw = firstNonEmptyRT(refs[i].Raw, refs[i].Key)
	}
	return refs, err
}
func (a *SubprocessTrackerAdapter) callVal(ctx context.Context, method string, params kv) (core.TrackerValidation, error) {
	res, err := a.proc.Call(ctx, method, params, CallOptions{})
	if err != nil {
		return core.TrackerValidation{}, err
	}
	return decodeTrackerValidation(res)
}
func (a *SubprocessTrackerAdapter) ValidateOpen(ctx context.Context, ref core.TaskRef, options kv) (core.TrackerValidation, error) {
	return a.callVal(ctx, "tracker.validate_open", a.trackerParams(kv{"ref": ref}, options))
}
func (a *SubprocessTrackerAdapter) GetTickets(ctx context.Context, refs []core.TaskRef, options kv) (core.TrackerValidation, error) {
	return a.callVal(ctx, "tracker.get_tickets", a.trackerParams(kv{"refs": refs}, options))
}

// SubprocessReviewerAdapter implements core.ReviewerPort over an api_version: 1 subprocess.
type SubprocessReviewerAdapter struct {
	proc              *AppProcess
	appName, id       string
	options, manifest kv
	forge             core.ForgePort
}

// NewSubprocessReviewerAdapter creates a ReviewerPort backed by proc.
func NewSubprocessReviewerAdapter(proc *AppProcess, appName, bindingID string, options, manifest kv, forge core.ForgePort) *SubprocessReviewerAdapter {
	return &SubprocessReviewerAdapter{proc: proc, appName: appName, id: firstNonEmptyRT(bindingID, appName), options: maps.Clone(options), manifest: maps.Clone(manifest), forge: forge}
}
func (a *SubprocessReviewerAdapter) ID() string  { return a.id }
func (a *SubprocessReviewerAdapter) Options() kv { return maps.Clone(a.options) }
func (a *SubprocessReviewerAdapter) metaVal(key string) (any, bool) {
	for _, src := range []kv{a.options, a.manifest} {
		if v, ok := src[key]; ok {
			return v, true
		}
	}
	v, ok := startProcMeta(a.proc)[key]
	return v, ok
}
func (a *SubprocessReviewerAdapter) Priority() int {
	if v, ok := a.metaVal("priority"); ok {
		if n, ok := asIntStrict(v); ok {
			return n
		}
	}
	return 100
}
func (a *SubprocessReviewerAdapter) metaBool(key string) bool {
	v, _ := a.metaVal(key)
	b, _ := v.(bool)
	return b
}
func (a *SubprocessReviewerAdapter) RunLast() bool { return a.metaBool("run_last") }
func (a *SubprocessReviewerAdapter) EvaluatesOnFindings() bool {
	return a.metaBool("evaluates_on_findings")
}
func (a *SubprocessReviewerAdapter) CountsTowardBreaker() bool {
	return a.metaBool("counts_toward_breaker")
}

func forgeReviewerCallback(forge core.ForgePort, defaultRepo string) CallbackHandler {
	return func(ctx context.Context, method string, params kv) (any, error) {
		repo := firstNonEmptyRT(strVal(params["repo"]), defaultRepo)
		switch method {
		case "host.forge_compare":
			bOID, hOID := strVal(params["base_oid"]), strVal(params["head_oid"])
			if repo == "" || bOID == "" || hOID == "" {
				return nil, newAppHostError("missing repo/base_oid/head_oid", "INVALID_PARAMS", "", "", nil)
			}
			files, err := forge.CompareCommits(ctx, repo, bOID, hOID)
			return kv{"files": files}, err
		case "host.forge_commit_tree":
			sha := strVal(params["sha"])
			if repo == "" || sha == "" {
				return nil, newAppHostError("missing repo/sha", "INVALID_PARAMS", "", "", nil)
			}
			treeSHA, err := forge.GetCommitTree(ctx, repo, sha)
			if err != nil {
				return nil, err
			}
			treeSHA = strings.TrimSpace(treeSHA)
			if treeSHA == "" {
				return nil, newAppHostError("forge.get_commit_tree returned empty tree_sha", "APP_ERROR", "", "", nil)
			}
			return kv{"tree_sha": treeSHA}, nil
		case "host.forge_merge_base":
			bOID, hOID := strVal(params["base_oid"]), strVal(params["head_oid"])
			if repo == "" || bOID == "" || hOID == "" {
				return nil, newAppHostError("missing repo/base_oid/head_oid", "INVALID_PARAMS", "", "", nil)
			}
			mbSHA, err := forge.GetMergeBase(ctx, repo, bOID, hOID)
			if err != nil {
				return nil, err
			}
			mbSHA = strings.TrimSpace(mbSHA)
			if mbSHA == "" {
				return nil, newAppHostError("forge.get_merge_base returned empty merge_base_sha", "APP_ERROR", "", "", nil)
			}
			return kv{"merge_base_sha": mbSHA}, nil
		default:
			return nil, newAppHostError("forbidden:"+method, "FORBIDDEN_CALLBACK", "", "", nil)
		}
	}
}
func (a *SubprocessReviewerAdapter) Evaluate(ctx context.Context, pr core.PRSnapshot, evalCtx core.ReviewEvalContext) (core.ReviewerVerdict, error) {
	om := kv{}
	maps.Copy(om, a.options)
	ctxP := kv{
		"repo": evalCtx.Repo, "pr_number": evalCtx.PRNumber, "head_sha": evalCtx.HeadSHA, "base_sha": firstNonEmptyRT(evalCtx.BaseSHA, pr.BaseSHA),
		"finding_commits": evalCtx.FindingCommits, "active_apps": evalCtx.ActiveApps,
		"tickets": evalCtx.Tickets, "active_roles": evalCtx.ActiveRoles, "options": om,
	}
	var co CallOptions
	if a.forge != nil {
		co.CallbackHandler = forgeReviewerCallback(a.forge, evalCtx.Repo)
	}
	res, err := a.proc.Call(ctx, "reviewer.evaluate", kv{"pr": pr, "context": ctxP}, co)
	if err != nil {
		return core.ReviewerVerdict{}, err
	}
	b, err := json.Marshal(res)
	if err != nil {
		return core.ReviewerVerdict{}, err
	}
	out := core.ReviewerVerdict{ReceiptEligible: true}
	return out, json.Unmarshal(b, &out)
}
func (a *SubprocessReviewerAdapter) Health(ctx context.Context, cfg core.ProjectConfig) (kv, error) {
	return callDecode[kv](ctx, a.proc, "reviewer.health", healthPayload(cfg, a.options))
}
func synthesizePRDiff(pr *core.PRSnapshot) *string {
	if pr == nil {
		return nil
	}
	var chunks []string
	for _, f := range pr.ChangedFiles {
		patch := strings.TrimRight(f.Patch, "\n")
		if patch == "" {
			continue
		}
		if strings.HasPrefix(patch, "diff --git ") || strings.HasPrefix(patch, "--- ") {
			chunks = append(chunks, patch)
			continue
		}
		oldP := f.Path
		if f.PreviousPath != nil && *f.PreviousPath != "" {
			oldP = *f.PreviousPath
		}
		chunks = append(chunks, "diff --git a/"+oldP+" b/"+f.Path+"\n--- a/"+oldP+"\n+++ b/"+f.Path+"\n"+patch)
	}
	if len(chunks) == 0 {
		return nil
	}
	return strPtr(strings.Join(chunks, "\n") + "\n")
}
func buildHookCallback(ev core.StageHookEvent, defaultForge core.ForgePort) CallbackHandler {
	return func(ctx context.Context, method string, params kv) (any, error) {
		fg := ev.Forge
		if fg == nil {
			fg = defaultForge
		}
		switch method {
		case "host.forge_compare", "host.forge_commit_tree", "host.forge_merge_base":
			if fg == nil {
				return nil, newAppHostError("forge unavailable", "FORBIDDEN_CALLBACK", "", "", nil)
			}
			return forgeReviewerCallback(fg, ev.Repo)(ctx, method, params)
		case "host.forge_assign":
			if ev.ReadOnly || fg == nil {
				return nil, newAppHostError("forge_assign forbidden", "FORBIDDEN_CALLBACK", "", "", nil)
			}
			repo := firstNonEmptyRT(strVal(params["repo"]), ev.Repo)
			prNum, ok := asIntStrict(params["pr_number"])
			if !ok && ev.PRNumber != nil {
				prNum = *ev.PRNumber
			}
			if repo == "" || prNum <= 0 || params["assignees"] == nil {
				return nil, newAppHostError("missing repo/pr_number/assignees", "INVALID_PARAMS", "", "", nil)
			}
			return kv{"ok": true}, fg.AssignPR(ctx, repo, prNum, toStringSlice(params["assignees"]))
		case "host.forge_compare_refs":
			if fg == nil {
				return nil, newAppHostError("forge unavailable", "FORBIDDEN_CALLBACK", "", "", nil)
			}
			bf, ok := fg.(core.BranchForgePort)
			if !ok {
				return nil, newAppHostError("forge adapter does not support BranchForgePort", "UNSUPPORTED_OPERATION", "", "", nil)
			}
			repo := firstNonEmptyRT(strVal(params["repo"]), ev.Repo)
			baseRef, headRef := strVal(params["base_ref"]), strVal(params["head_ref"])
			if repo == "" || baseRef == "" || headRef == "" {
				return nil, newAppHostError("missing repo/base_ref/head_ref", "INVALID_PARAMS", "", "", nil)
			}
			return bf.CompareRefs(ctx, repo, baseRef, headRef)
		case "host.forge_ensure_remote_branch":
			if ev.ReadOnly || fg == nil {
				return nil, newAppHostError("forge_ensure_remote_branch forbidden", "FORBIDDEN_CALLBACK", "", "", nil)
			}
			bf, ok := fg.(core.BranchForgePort)
			if !ok {
				return nil, newAppHostError("forge adapter does not support BranchForgePort", "UNSUPPORTED_OPERATION", "", "", nil)
			}
			repo := firstNonEmptyRT(strVal(params["repo"]), ev.Repo)
			branch, fromRef, baseOID := strVal(params["branch"]), strVal(params["from_ref"]), strVal(params["base_oid"])
			failIfExists, _ := params["fail_if_exists"].(bool)
			if repo == "" || branch == "" || (fromRef == "" && baseOID == "") {
				return nil, newAppHostError("missing repo/branch/from_ref/base_oid", "INVALID_PARAMS", "", "", nil)
			}
			return bf.EnsureRemoteBranch(ctx, repo, branch, fromRef, baseOID, failIfExists)
		case "host.forge_merge_branch":
			if ev.ReadOnly || fg == nil {
				return nil, newAppHostError("forge_merge_branch forbidden", "FORBIDDEN_CALLBACK", "", "", nil)
			}
			bf, ok := fg.(core.BranchForgePort)
			if !ok {
				return nil, newAppHostError("forge adapter does not support BranchForgePort", "UNSUPPORTED_OPERATION", "", "", nil)
			}
			repo := firstNonEmptyRT(strVal(params["repo"]), ev.Repo)
			base, head, msg := strVal(params["base"]), strVal(params["head"]), strVal(params["commit_message"])
			if repo == "" || base == "" || head == "" {
				return nil, newAppHostError("missing repo/base/head", "INVALID_PARAMS", "", "", nil)
			}
			return bf.MergeBranch(ctx, repo, base, head, msg)
		case "host.forge_create_pr":
			if ev.ReadOnly || fg == nil {
				return nil, newAppHostError("forge_create_pr forbidden", "FORBIDDEN_CALLBACK", "", "", nil)
			}
			bf, ok := fg.(core.BranchForgePort)
			if !ok {
				return nil, newAppHostError("forge adapter does not support BranchForgePort", "UNSUPPORTED_OPERATION", "", "", nil)
			}
			repo := firstNonEmptyRT(strVal(params["repo"]), ev.Repo)
			head, base, title, body := strVal(params["head"]), strVal(params["base"]), strVal(params["title"]), strVal(params["body"])
			draft, _ := params["draft"].(bool)
			if repo == "" || head == "" || base == "" || title == "" {
				return nil, newAppHostError("missing repo/head/base/title", "INVALID_PARAMS", "", "", nil)
			}
			return bf.CreatePROptions(ctx, repo, head, base, title, body, draft)
		case "host.forge_delete_branch":
			if ev.ReadOnly || fg == nil {
				return nil, newAppHostError("forge_delete_branch forbidden", "FORBIDDEN_CALLBACK", "", "", nil)
			}
			bf, ok := fg.(core.BranchForgePort)
			if !ok {
				return nil, newAppHostError("forge adapter does not support BranchForgePort", "UNSUPPORTED_OPERATION", "", "", nil)
			}
			repo := firstNonEmptyRT(strVal(params["repo"]), ev.Repo)
			branch := strVal(params["branch"])
			if repo == "" || branch == "" {
				return nil, newAppHostError("missing repo/branch", "INVALID_PARAMS", "", "", nil)
			}
			return bf.DeleteBranch(ctx, repo, branch)
		case "host.workspace_compare", "host.workspace_commit_log":
			if ev.Workspace == nil || ev.WorkspaceID == "" || firstNonEmptyRT(strVal(params["workspace_id"]), ev.WorkspaceID) != ev.WorkspaceID {
				return nil, newAppHostError("workspace unavailable", "FORBIDDEN_CALLBACK", "", "", nil)
			}
			if method == "host.workspace_compare" {
				bOID, hOID := strVal(params["base_oid"]), strVal(params["head_oid"])
				if bOID == "" || hOID == "" {
					return nil, newAppHostError("missing base_oid/head_oid", "INVALID_PARAMS", "", "", nil)
				}
				files, err := ev.Workspace.CompareCommits(ctx, ev.ProjectRoot, ev.WorkspaceID, bOID, hOID)
				return kv{"files": files}, err
			}
			baseRef := strPtr(ev.BaseBranch)
			if raw, has := params["base_ref"]; has {
				baseRef = strPtr(strVal(raw))
			}
			commits, err := ev.Workspace.CommitLog(ctx, ev.ProjectRoot, ev.WorkspaceID, baseRef)
			return kv{"commits": commits}, err
		default:
			return nil, newAppHostError("forbidden:"+method, "FORBIDDEN_CALLBACK", "", "", nil)
		}
	}
}

func resolveProcActions(proc *AppProcess, action string) (kv, error) {
	if actions, _ := startProcMeta(proc)["actions"].(kv); actions[action] != nil {
		return actions, nil
	}
	res, err := proc.Call(context.Background(), "action.describe", kv{}, CallOptions{})
	if err != nil {
		if he := (*AppHostError)(nil); errors.As(err, &he) && he.Code == "METHOD_NOT_FOUND" {
			return kv{}, nil
		}
		return nil, err
	}
	if m, _ := res.(kv); m != nil {
		if a, _ := m["actions"].(kv); a != nil {
			return a, nil
		}
	}
	return kv{}, nil
}
func (r *AppRegistry) resolveCanon(appName string) string {
	lockData, err := ReadAppsLock(r.homeDir)
	if err != nil {
		return appName
	}
	return firstNonEmptyRT(r.aliasMap(lockData)[appName], appName)
}
func (r *AppRegistry) firstAdapterProc(provide string) (*AppProcess, string, error) {
	for _, b := range r.apps {
		if b.Enabled && slices.Contains(b.Provides, provide) {
			canon := r.resolveCanon(b.App)
			proc, err := r.host.Process(canon, b.Options)
			return proc, canon, err
		}
	}
	return nil, "", nil
}

// Workspace returns the active WorkspacePort adapter, or nil if none is configured.
func (r *AppRegistry) Workspace() (core.WorkspacePort, error) {
	proc, canon, err := r.firstAdapterProc("workspace")
	if err != nil || proc == nil {
		return nil, err
	}
	return NewSubprocessWorkspaceAdapter(proc, canon), nil
}

// Forge returns the active ForgePort adapter, or nil in guard-only mode or when unconfigured.
func (r *AppRegistry) Forge() (core.ForgePort, error) {
	if r.guardOnly {
		return nil, nil
	}
	proc, canon, err := r.firstAdapterProc("forge")
	if err != nil || proc == nil {
		return nil, err
	}
	return NewSubprocessForgeAdapter(proc, canon), nil
}

// Trackers returns all enabled TrackerPort adapters in binding order.
func (r *AppRegistry) Trackers() ([]core.TrackerPort, error) {
	var out []core.TrackerPort
	for _, b := range r.apps {
		if !b.Enabled || !slices.Contains(b.Provides, "tracker") {
			continue
		}
		canon := r.resolveCanon(b.App)
		proc, err := r.host.Process(canon, b.Options)
		if err != nil {
			return nil, err
		}
		out = append(out, NewSubprocessTrackerAdapter(proc, canon, b.ID, b.Options))
	}
	return out, nil
}

// Reviewers returns all enabled ReviewerPort adapters sorted by (RunLast, Priority, index, ID).
func (r *AppRegistry) Reviewers() ([]core.ReviewerPort, error) {
	if r.guardOnly {
		return nil, nil
	}
	fg, err := r.Forge()
	if err != nil {
		return nil, err
	}
	lockData, _ := ReadAppsLock(r.homeDir)
	type revItem struct {
		idx int
		rev *SubprocessReviewerAdapter
	}
	var items []revItem
	for i, b := range r.apps {
		if !b.Enabled || !slices.Contains(b.Provides, "reviewer") {
			continue
		}
		canon := r.resolveCanon(b.App)
		proc, err := r.host.Process(canon, b.Options)
		if err != nil {
			return nil, err
		}
		mf, _ := r.loadManifest(canon, lockData)
		items = append(items, revItem{idx: i, rev: NewSubprocessReviewerAdapter(proc, canon, b.ID, b.Options, mf, fg)})
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i].rev, items[j].rev
		if a.RunLast() != b.RunLast() {
			return !a.RunLast()
		}
		if a.Priority() != b.Priority() {
			return a.Priority() < b.Priority()
		}
		return items[i].idx < items[j].idx || (items[i].idx == items[j].idx && a.ID() < b.ID())
	})
	out := make([]core.ReviewerPort, len(items))
	for i, it := range items {
		out[i] = it.rev
	}
	return out, nil
}

// ActionResolver returns a core.HookActionResolver dispatching hook actions over AppHost.
func (r *AppRegistry) ActionResolver() core.HookActionResolver {
	return func(appName, action string) (core.HookAction, error) {
		canon := r.resolveCanon(appName)
		var baseOpts kv
		for _, b := range r.apps {
			if b.Enabled && (b.App == appName || r.resolveCanon(b.App) == canon) && len(b.Options) > 0 {
				baseOpts = maps.Clone(b.Options)
				break
			}
		}
		proc, err := r.host.Process(canon, nil)
		if err != nil {
			return core.HookAction{}, err
		}
		actions, err := resolveProcActions(proc, action)
		if err != nil {
			return core.HookAction{}, err
		}
		rawMeta, ok := actions[action]
		if !ok {
			return core.HookAction{}, newAppHostError("unknown action "+canon+":"+action, "APP_ERROR", canon, "", nil)
		}
		meta, _ := rawMeta.(kv)
		ro, hasRO := meta["read_only"].(bool)
		if !hasRO {
			ro = true
		}
		mut, _ := meta["mutating"].(bool)
		defaultForge, _ := r.Forge()
		return core.HookAction{Mutating: mut, ReadOnly: &ro, Fn: func(ctx context.Context, ev core.StageHookEvent) (core.HookOutcome, error) {
			var diffText *string
			if ev.Workspace != nil && ev.WorkspaceID != "" {
				if rd, err := ev.Workspace.FSDiff(ctx, ev.ProjectRoot, ev.WorkspaceID, strPtr(ev.BaseBranch)); err == nil {
					diffText = strPtr(strVal(rd["diff"]))
				}
			} else if ev.WorkspaceID == "" {
				diffText = synthesizePRDiff(ev.PR)
			}
			mergedOpts := kv{}
			maps.Copy(mergedOpts, baseOpts)
			maps.Copy(mergedOpts, ev.Options)
			evP := kv{
				"stage": ev.Stage, "when": ev.When, "repo": ev.Repo, "project_root": ev.ProjectRoot, "workspace_id": ev.WorkspaceID,
				"branch": ev.Branch, "base_branch": ev.BaseBranch, "pr_number": ev.PRNumber, "head_sha": ev.HeadSHA, "task_id": ev.TaskID,
				"session_id": ev.SessionID, "read_only": ev.ReadOnly, "options": mergedOpts, "verdict": ev.Verdict, "pr": ev.PR,
			}
			res, err := proc.Call(ctx, "action.run", kv{"action": action, "event": evP, "diff_text": diffText}, CallOptions{CallbackHandler: buildHookCallback(ev, defaultForge)})
			if err != nil {
				return core.HookOutcome{}, err
			}
			rm, _ := res.(kv)
			gv, _ := decodeJSON[*core.GateVerdict](rm["verdict"])
			return core.HookOutcome{Decision: core.HookDecision(firstNonEmptyRT(strVal(rm["decision"]), string(core.HookDecisionContinue))), Verdict: gv, Reason: strVal(rm["reason"])}, nil
		}}, nil
	}
}
