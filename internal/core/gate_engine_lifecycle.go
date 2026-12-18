package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxInfraFailures caps consecutive infrastructure failures during WatchPR polling.
const MaxInfraFailures = 6

// PostMergeSyncFn syncs the local repository after a default-branch merge and returns an optional warning.
type PostMergeSyncFn func(projectRoot, defaultBranch string) (string, error)

// WatchPROptions configures WatchPR polling and evaluation.
type WatchPROptions struct {
	GateEvalOptions
	PollInterval time.Duration
	MaxPolls     *int
	SleepFn      func(time.Duration)
	OnTick       func(GateVerdict)
	NowFn        func() time.Time
}

// MergePROptions configures MergePR evaluation, locking, and merge execution.
type MergePROptions struct {
	GateEvalOptions
	ExpectedHeadSHA *string
	PostMergeSync   PostMergeSyncFn
	RunEvalHooks    *bool
}

// AcquireWorkspaceOptions configures AcquireWorkspace hook dispatch and lease creation.
type AcquireWorkspaceOptions struct {
	Workspace         WorkspacePort
	Holder            string
	SessionID, TaskID *string
	ActionResolver    HookActionResolver
	Forge             ForgePort
	Options           map[string]any
}

// ReleaseWorkspaceOptions configures ReleaseWorkspace receipt checks and lease release.
type ReleaseWorkspaceOptions struct {
	Workspace           WorkspacePort
	WorkspaceID, Holder string
	State               *StateStore
	Discard             bool
	Branch, HeadSHA     *string
	SessionID, TaskID   *string
	ActionResolver      HookActionResolver
	Forge               ForgePort
}

// OpenPROptions configures OpenPR tracker checks, hooks, and pull request creation.
type OpenPROptions struct {
	Forge                          ForgePort
	Head, Title, Body, WorkspaceID string
	Base, Repo, SessionID, TaskID  *string
	Trackers                       []TrackerPort
	Workspace                      WorkspacePort
	ActionResolver                 HookActionResolver
}

type settledEvalKey struct {
	state         *StateStore
	repo, headSHA string
	pr            int
}

var (
	settledMu    sync.Mutex
	settledEvals = map[settledEvalKey]struct{}{}
	settledOrder []settledEvalKey
)

func markSettledEval(st *StateStore, repo string, pr int, headSHA string) {
	key := settledEvalKey{state: st, repo: repo, pr: pr, headSHA: headSHA}
	settledMu.Lock()
	defer settledMu.Unlock()
	if _, exists := settledEvals[key]; exists {
		return
	}
	if len(settledOrder) >= 128 {
		delete(settledEvals, settledOrder[0])
		settledOrder = settledOrder[1:]
	}
	settledEvals[key] = struct{}{}
	settledOrder = append(settledOrder, key)
}

func popSettledEval(st *StateStore, repo string, pr int, headSHA string) bool {
	key := settledEvalKey{state: st, repo: repo, pr: pr, headSHA: headSHA}
	settledMu.Lock()
	defer settledMu.Unlock()
	if _, exists := settledEvals[key]; !exists {
		return false
	}
	delete(settledEvals, key)
	if idx := slices.Index(settledOrder, key); idx >= 0 {
		settledOrder = append(settledOrder[:idx], settledOrder[idx+1:]...)
	}
	return true
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func boolDetail(details map[string]any, key string) bool { v, _ := details[key].(bool); return v }

func strPtrDetail(details map[string]any, key string) *string {
	if s, ok := details[key].(string); ok && s != "" {
		return &s
	}
	return nil
}

func hasOwnerCauses(details map[string]any) bool {
	switch v := details["owner_causes"].(type) {
	case []string:
		return len(v) > 0
	case []any:
		return len(v) > 0
	}
	return false
}

func formatOverrideTargets(o map[string]any) string {
	var parts []string
	if o["pr_gate_required"] != nil {
		parts = append(parts, "pr_gate_required")
	}
	for _, spec := range []struct{ key, prefix string }{{"apps", "apps."}, {"roles", "roles."}} {
		if m, ok := o[spec.key].(map[string]any); ok {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				parts = append(parts, spec.prefix+k)
			}
		}
	}
	return strings.Join(parts, ",")
}

func auditReceipt(ctx context.Context, fg ForgePort, st *StateStore, pr PRSnapshot, status ReceiptStatus, v GateVerdict, ts time.Time, mergeOID *string) error {
	if rawOverrides, ok := v.Details["weakening_overrides"].([]map[string]any); ok && fg != nil {
		for _, o := range rawOverrides {
			idStr, _ := o["id"].(string)
			reasonStr, _ := o["reason"].(string)
			body := fmt.Sprintf("<!-- gate-override-audit --> Applied override %s (%s): %s", idStr, formatOverrideTargets(o), reasonStr)
			if !slices.ContainsFunc(pr.Comments, func(c CommentRecord) bool { return strings.Contains(c.Body, body) }) {
				if err := fg.PostComment(ctx, pr.Repo, pr.Number, body); err != nil {
					return err
				}
			}
		}
	}
	if st == nil {
		return nil
	}
	_, err := st.SaveReceipt(GateReceipt{
		Schema: 1, AllowRelease: true, Status: status, Repo: pr.Repo, PR: pr.Number,
		HeadSHA: pr.HeadSHA, BaseRef: pr.BaseRef, MergeCommitOID: mergeOID,
		OverrideID: strPtrDetail(v.Details, "override_id"), OverrideSessionSHA256: strPtrDetail(v.Details, "override_session_sha256"),
		RecordedAt: utcISO(&ts),
	})
	return err
}

func applyHookResultPreserve(res *GateVerdict, dr HookDispatchResult) GateVerdict {
	if !dr.OK && res != nil {
		out := *res
		out.Details = mergeDetails(res.Details, map[string]any{"hook_error": dr.Error})
		return out
	}
	return applyHookResult(res, dr)
}

func hookErrReason(dr HookDispatchResult, fallback string) string {
	if dr.Error != "" {
		return dr.Error
	}
	if dr.Outcome.Verdict != nil && dr.Outcome.Verdict.Reason != "" {
		return dr.Outcome.Verdict.Reason
	}
	return firstNonEmpty(dr.Outcome.Reason, fallback)
}

// WatchPR polls a pull request until the merge gate settles, drifts, or hits the infra failure limit.
func WatchPR(ctx context.Context, repo string, prNumber int, cfg ProjectConfig, opts WatchPROptions) GateVerdict {
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 15 * time.Second
	}
	sleepFn, nowFn := opts.SleepFn, opts.NowFn
	if sleepFn == nil {
		sleepFn = time.Sleep
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	falseVal, sha0, hasPR, infra, polls := false, "", false, 0, 0
	var pr PRSnapshot

	for {
		polls++
		ts := nowFn()
		var v GateVerdict
		if snap, err := opts.Forge.FetchPRSnapshot(ctx, repo, prNumber); err != nil {
			var ssErr *StateStoreError
			if errors.As(err, &ssErr) {
				return makeVerdict(1, "ERROR", err.Error(), nil)
			}
			v = makeVerdict(7, "BLOCKED_INFRA", err.Error(), nil)
		} else {
			pr, hasPR = snap, true
			if sha0 == "" {
				sha0 = pr.HeadSHA
			} else if pr.HeadSHA != sha0 {
				return makeVerdict(6, "HEAD_DRIFTED", fmt.Sprintf("%s->%s", sha0, pr.HeadSHA), nil)
			}
			eOpts := opts.GateEvalOptions
			eOpts.ReadOnly, eOpts.Now, eOpts.RunHooks, eOpts.SaveEval = false, &ts, &falseVal, &falseVal
			v = DecidePRGate(ctx, pr, cfg, eOpts)
		}

		if v.ExitCode == 7 {
			infra++
		} else {
			infra = 0
		}
		if infra >= MaxInfraFailures {
			return makeVerdict(7, "BLOCKED_INFRA", fmt.Sprintf("%d infra fails", infra), nil)
		}
		if v.ExitCode == 2 || v.ExitCode == 7 {
			if opts.OnTick != nil {
				opts.OnTick(v)
			}
			if opts.MaxPolls != nil && polls >= *opts.MaxPolls {
				return v
			}
			sleepFn(pollInterval)
			continue
		}

		if hasPR {
			eff, _, err := resolvePREffective(ctx, pr, cfg, opts.GateEvalOptions, ts)
			if err != nil {
				return makeVerdict(1, "ERROR", err.Error(), nil)
			}
			if hooks := eff.Hooks(); len(hooks) > 0 {
				hOpts := opts.GateEvalOptions
				hOpts.ReadOnly = false
				dr0 := DispatchHooks(ctx, hooks, makeHookEvent("gate_evaluate", "before", pr, eff, hOpts, &v), HookDispatchOptions{ActionResolver: opts.ActionResolver, BaseVerdict: &v})
				v = applyHookResult(&v, dr0)
				if dr0.OK && dr0.Outcome.Decision == HookDecisionContinue {
					dr1 := DispatchHooks(ctx, hooks, makeHookEvent("gate_evaluate", "after", pr, eff, hOpts, &v), HookDispatchOptions{ActionResolver: opts.ActionResolver, BaseVerdict: &v})
					v = applyHookResult(&v, dr1)
				}
				markSettledEval(opts.State, repo, prNumber, pr.HeadSHA)
			}
			if opts.State != nil && v.ExitCode == 0 && v.Status == "OK" {
				if _, err := opts.State.SaveEvalReceipt(GateEvalRecord{
					Schema: 1, Repo: pr.Repo, PR: pr.Number, HeadSHA: pr.HeadSHA, Status: v.Status, RecordedAt: utcISO(&ts),
				}); err != nil {
					return makeVerdict(1, "ERROR", err.Error(), nil)
				}
			}
			if v.Status == "READY_NO_MERGE" || (v.Status == "NEEDS_OWNER" && boolDetail(v.Details, "receipt_eligible")) {
				if err := auditReceipt(ctx, opts.Forge, opts.State, pr, ReceiptStatus(v.Status), v, ts, nil); err != nil {
					return makeVerdict(1, "ERROR", err.Error(), nil)
				}
			}
		}
		return v
	}
}

// MergePR evaluates the merge gate, acquires the merge lock, and executes a squash merge.
func MergePR(ctx context.Context, repo string, prNumber int, cfg ProjectConfig, opts MergePROptions) GateVerdict {
	ts := time.Now().UTC()
	if opts.Now != nil {
		ts = opts.Now.UTC()
	}
	sb, sid := strings.TrimSpace(derefStr(opts.StagingBase)), strings.TrimSpace(derefStr(opts.SessionID))
	if opts.ConfirmOwner && sid == "" {
		return makeVerdict(1, "ERROR", "confirm_owner requires session", nil)
	}
	pr0, err := opts.Forge.FetchPRSnapshot(ctx, repo, prNumber)
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	if opts.ExpectedHeadSHA != nil && !strings.EqualFold(pr0.HeadSHA, strings.TrimSpace(*opts.ExpectedHeadSHA)) {
		return makeVerdict(6, "HEAD_DRIFTED", fmt.Sprintf("%s->%s", *opts.ExpectedHeadSHA, pr0.HeadSHA), nil)
	}

	already := popSettledEval(opts.State, repo, prNumber, pr0.HeadSHA)
	runEval, falseVal := (opts.RunEvalHooks == nil || *opts.RunEvalHooks) && !already, false
	preOpts := opts.GateEvalOptions
	preOpts.ReadOnly, preOpts.Now, preOpts.RunHooks, preOpts.SaveEval, preOpts.ConfirmOwner = false, &ts, &runEval, &falseVal, false
	v0 := DecidePRGate(ctx, pr0, cfg, preOpts)
	if (v0.ExitCode != 0 || v0.Status != "OK") && !(opts.ConfirmOwner && v0.Status == "NEEDS_OWNER" && hasOwnerCauses(v0.Details)) {
		return v0
	}

	eff0, _, err := resolvePREffective(ctx, pr0, cfg, opts.GateEvalOptions, ts)
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	if hooks := eff0.Hooks(); len(hooks) > 0 {
		hOpts := opts.GateEvalOptions
		hOpts.ReadOnly = false
		if dr0 := DispatchHooks(ctx, hooks, makeHookEvent("merge", "before", pr0, eff0, hOpts, &v0), HookDispatchOptions{ActionResolver: opts.ActionResolver, BaseVerdict: &v0}); !dr0.OK || dr0.Outcome.Decision == HookDecisionTighten {
			return applyHookResult(&v0, dr0)
		}
	}

	var pr PRSnapshot
	mv, done := func() (GateVerdict, bool) {
		_, unlock, err := opts.State.MergeLock(ctx, repo, firstNonEmpty(sb, cfg.DefaultBranch))
		if err != nil {
			return makeVerdict(1, "ERROR", err.Error(), nil), true
		}
		defer unlock()

		pr, err = opts.Forge.FetchPRSnapshot(ctx, repo, prNumber)
		if err != nil {
			return makeVerdict(1, "ERROR", err.Error(), nil), true
		}
		if pr.HeadSHA != pr0.HeadSHA {
			return makeVerdict(6, "HEAD_DRIFTED", fmt.Sprintf("%s->%s", pr0.HeadSHA, pr.HeadSHA), nil), true
		}
		if opts.ConfirmOwner {
			if strings.TrimSpace(pr.HeadSHA) == "" {
				return makeVerdict(1, "ERROR", "missing head_sha", nil), true
			}
			ovrSHA, shortSHA := HashSessionID(sid), pr.HeadSHA
			if len(shortSHA) > 12 {
				shortSHA = shortSHA[:12]
			}
			if _, err := opts.State.SaveOwnerOverride(OwnerOverrideRecord{
				Schema: 1, ID: fmt.Sprintf("owner-confirm-pr-%d-%s", prNumber, shortSHA),
				Repo: repo, PR: prNumber, HeadSHA: pr.HeadSHA, SessionSHA256: ovrSHA,
				Reason: "confirm_owner", RecordedAt: utcISO(&ts),
			}); err != nil {
				return makeVerdict(1, "ERROR", err.Error(), nil), true
			}
			defer func() { _, _ = opts.State.DeleteOwnerOverride(repo, prNumber, pr.HeadSHA, ovrSHA) }()
		}

		lockOpts := opts.GateEvalOptions
		lockOpts.ReadOnly, lockOpts.Now, lockOpts.RunHooks, lockOpts.SaveEval = false, &ts, &falseVal, &falseVal
		v := DecidePRGate(ctx, pr, cfg, lockOpts)
		if v.ExitCode != 0 || v.Status != "OK" {
			return v, true
		}
		if boolDetail(v.Details, "approve_on_merge") {
			if err := opts.Forge.ApprovePR(ctx, repo, prNumber, pr.HeadSHA, ""); err != nil {
				return makeVerdict(1, "ERROR", fmt.Sprintf("approve failed: %v", err), nil), true
			}
		}
		out, err := opts.Forge.SquashMerge(ctx, repo, prNumber, pr.HeadSHA)
		if err != nil {
			return makeVerdict(1, "ERROR", err.Error(), nil), true
		}
		if out.Drifted {
			return makeVerdict(6, "HEAD_DRIFTED", firstNonEmpty(derefStr(out.Error), "drifted"), nil), true
		}
		if !out.Merged {
			return makeVerdict(1, "ERROR", firstNonEmpty(derefStr(out.Error), "merge failed"), nil), true
		}
		if sb != "" && out.MergeCommitOID == "" {
			return makeVerdict(1, "ERROR", firstNonEmpty(derefStr(out.Error), "merge succeeded without merge_commit_oid; staging ledger not updated"), nil), true
		}
		var oidPtr *string
		if out.MergeCommitOID != "" {
			oid := out.MergeCommitOID
			oidPtr = &oid
		}
		if err := auditReceipt(ctx, opts.Forge, opts.State, pr, ReceiptStatusMerged, v, ts, oidPtr); err != nil {
			return makeVerdict(1, "ERROR", err.Error(), nil), true
		}
		if sb != "" && out.MergeCommitOID != "" {
			stRec, err := opts.State.ReadStaging(pr.Repo, sb)
			if err != nil {
				return makeVerdict(1, "ERROR", err.Error(), nil), true
			}
			if stRec != nil {
				stRec.LatestVerifiedTip = out.MergeCommitOID
				if !slices.Contains(stRec.VerifiedCommits, out.MergeCommitOID) {
					stRec.VerifiedCommits = append(stRec.VerifiedCommits, out.MergeCommitOID)
				}
				if _, err := opts.State.SaveStaging(*stRec); err != nil {
					return makeVerdict(1, "ERROR", err.Error(), nil), true
				}
			}
		}
		return makeVerdict(0, "MERGED", fmt.Sprintf("merged #%d", pr.Number), mergeDetails(v.Details, map[string]any{"merge_commit_oid": out.MergeCommitOID})), false
	}()
	if done {
		return mv
	}

	if effM, _, err := resolvePREffective(ctx, pr, cfg, opts.GateEvalOptions, ts); err != nil {
		mv.Details = mergeDetails(mv.Details, map[string]any{"hook_error": err.Error()})
	} else if hooks := effM.Hooks(); len(hooks) > 0 {
		hOpts := opts.GateEvalOptions
		hOpts.ReadOnly = false
		mv = applyHookResultPreserve(&mv, DispatchHooks(ctx, hooks, makeHookEvent("merge", "after", pr, effM, hOpts, &mv), HookDispatchOptions{ActionResolver: opts.ActionResolver, BaseVerdict: &mv}))
	}
	if opts.PostMergeSync != nil && pr.BaseRef == cfg.DefaultBranch {
		warn, err := opts.PostMergeSync(cfg.ProjectRoot, cfg.DefaultBranch)
		if err != nil {
			warn = fmt.Sprintf("local sync failed: %v", err)
		}
		if warn != "" {
			mv.Details = mergeDetails(mv.Details, map[string]any{"sync_warning": warn})
		}
	}
	return mv
}

// AcquireWorkspace runs acquire hooks and leases an isolated workspace.
func AcquireWorkspace(ctx context.Context, cfg ProjectConfig, opts AcquireWorkspaceOptions) (WorkspaceLease, error) {
	eff, _, err := ResolveEffectiveConfig(ctx, cfg, ResolveOptions{TaskID: opts.TaskID, SessionID: opts.SessionID, Workspace: opts.Workspace})
	if err != nil {
		return WorkspaceLease{}, err
	}
	hooks := eff.Hooks()
	if len(hooks) > 0 {
		ev0 := StageHookEvent{
			Stage: "acquire", When: "before", Repo: cfg.Repo, ProjectRoot: cfg.ProjectRoot,
			TaskID: derefStr(opts.TaskID), SessionID: derefStr(opts.SessionID), Workspace: opts.Workspace, Forge: opts.Forge,
		}
		if dr0 := DispatchHooks(ctx, hooks, ev0, HookDispatchOptions{ActionResolver: opts.ActionResolver}); !dr0.OK || dr0.Outcome.Decision == HookDecisionTighten {
			return WorkspaceLease{}, errors.New(hookErrReason(dr0, "acquire blocked"))
		}
	}
	lease, err := opts.Workspace.Acquire(ctx, cfg.ProjectRoot, opts.Holder, opts.SessionID, opts.Options)
	if err != nil {
		return WorkspaceLease{}, err
	}
	if len(hooks) > 0 {
		ev1 := StageHookEvent{
			Stage: "acquire", When: "after", Repo: cfg.Repo, ProjectRoot: cfg.ProjectRoot,
			WorkspaceID: lease.WorkspaceID, Branch: lease.Branch, TaskID: derefStr(opts.TaskID), SessionID: derefStr(opts.SessionID),
			Workspace: opts.Workspace, Forge: opts.Forge,
		}
		if dr1 := DispatchHooks(ctx, hooks, ev1, HookDispatchOptions{ActionResolver: opts.ActionResolver}); !dr1.OK || dr1.Outcome.Decision == HookDecisionTighten {
			return WorkspaceLease{}, errors.New(hookErrReason(dr1, "acquire failed"))
		}
	}
	return lease, nil
}

// ReleaseWorkspace verifies gate receipts when required, runs release hooks, and releases the workspace.
func ReleaseWorkspace(ctx context.Context, cfg ProjectConfig, opts ReleaseWorkspaceOptions) GateVerdict {
	eff, _, err := ResolveEffectiveConfig(ctx, cfg, ResolveOptions{TaskID: opts.TaskID, SessionID: opts.SessionID, HeadRef: opts.Branch, Workspace: opts.Workspace})
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	br, sha, repo, hooks := strings.TrimSpace(derefStr(opts.Branch)), strings.TrimSpace(derefStr(opts.HeadSHA)), cfg.Repo, eff.Hooks()
	if len(hooks) > 0 {
		ev0 := StageHookEvent{
			Stage: "release", When: "before", Repo: repo, ProjectRoot: cfg.ProjectRoot,
			WorkspaceID: opts.WorkspaceID, Branch: br, HeadSHA: sha, TaskID: derefStr(opts.TaskID), SessionID: derefStr(opts.SessionID),
			Workspace: opts.Workspace, Forge: opts.Forge,
		}
		if dr0 := DispatchHooks(ctx, hooks, ev0, HookDispatchOptions{ActionResolver: opts.ActionResolver}); !dr0.OK || dr0.Outcome.Decision == HookDecisionTighten {
			return applyHookResult(nil, dr0)
		}
	}

	receiptVerified := false
	if !opts.Discard {
		if br == "" && opts.Workspace != nil {
			wid := opts.WorkspaceID
			leases, err := opts.Workspace.Status(ctx, cfg.ProjectRoot, &wid)
			if err != nil {
				return makeVerdict(1, "ERROR", err.Error(), nil)
			}
			if len(leases) > 0 {
				br = strings.TrimSpace(leases[0].Branch)
			}
		}
		if sha == "" && opts.Workspace != nil {
			commits, err := opts.Workspace.CommitLog(ctx, cfg.ProjectRoot, opts.WorkspaceID, nil)
			if err != nil {
				return makeVerdict(1, "ERROR", err.Error(), nil)
			}
			if len(commits) > 0 {
				sha = strings.TrimSpace(commits[0].SHA)
			}
		}
		var hsid *string
		if sid := strings.TrimSpace(derefStr(opts.SessionID)); sid != "" {
			h := HashSessionID(sid)
			hsid = &h
		}
		if vr := VerifyReceipt(cfg, opts.State, VerifyReceiptOptions{
			WorkspaceID: opts.WorkspaceID, Branch: br, HeadSHA: sha, HolderSessionSHA256: hsid,
		}); vr.ExitCode != 0 {
			return vr
		}
		if cfg.Gates.PRGateRequired && (br == "" || sha == "") {
			return makeVerdict(3, "RECEIPT_MISSING", "branch/head unresolved", nil)
		}
		receiptVerified = true
	}

	var stateDir *string
	if opts.State != nil {
		sd := opts.State.StateDir
		stateDir = &sd
	}
	if err := opts.Workspace.Release(ctx, ReleaseOptions{
		ProjectRoot: cfg.ProjectRoot, WorkspaceID: opts.WorkspaceID, Holder: opts.Holder,
		Discard: opts.Discard, ReceiptVerified: receiptVerified, Repo: repo, Branch: br, StateDir: stateDir,
	}); err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	v := makeVerdict(0, "OK", "released", map[string]any{"workspace_id": opts.WorkspaceID, "branch": br, "head_sha": sha})
	if len(hooks) > 0 {
		ev1 := StageHookEvent{
			Stage: "release", When: "after", Repo: repo, ProjectRoot: cfg.ProjectRoot,
			WorkspaceID: opts.WorkspaceID, Branch: br, HeadSHA: sha, TaskID: derefStr(opts.TaskID), SessionID: derefStr(opts.SessionID),
			Verdict: &v, Workspace: opts.Workspace, Forge: opts.Forge,
		}
		v = applyHookResult(&v, DispatchHooks(ctx, hooks, ev1, HookDispatchOptions{ActionResolver: opts.ActionResolver, BaseVerdict: &v}))
	}
	return v
}

// OpenPR validates tracker references, dispatches open_pr hooks, and opens a pull request.
func OpenPR(ctx context.Context, cfg ProjectConfig, opts OpenPROptions) GateVerdict {
	rp := firstNonEmpty(strings.TrimSpace(derefStr(opts.Repo)), strings.TrimSpace(cfg.Repo))
	baseBr := firstNonEmpty(strings.TrimSpace(derefStr(opts.Base)), strings.TrimSpace(cfg.DefaultBranch))
	head := opts.Head
	eff, _, err := ResolveEffectiveConfig(ctx, cfg, ResolveOptions{TaskID: opts.TaskID, SessionID: opts.SessionID, HeadRef: &head, Workspace: opts.Workspace})
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	_, _, trInfra, trContract := evalTrackers(ctx, eff, opts.Trackers, opts.Title+"\n"+opts.Body, nil)
	if trInfra != "" {
		return makeVerdict(7, "BLOCKED_INFRA", trInfra, nil)
	}
	if trContract != "" {
		return makeVerdict(3, "FIX_CONTRACT", trContract, nil)
	}
	hooks := eff.Hooks()
	if len(hooks) > 0 {
		ev0 := StageHookEvent{
			Stage: "open_pr", When: "before", Repo: rp, ProjectRoot: cfg.ProjectRoot,
			WorkspaceID: opts.WorkspaceID, Branch: head, BaseBranch: baseBr, TaskID: derefStr(opts.TaskID), SessionID: derefStr(opts.SessionID),
			Workspace: opts.Workspace, Forge: opts.Forge,
		}
		if dr0 := DispatchHooks(ctx, hooks, ev0, HookDispatchOptions{ActionResolver: opts.ActionResolver}); !dr0.OK || dr0.Outcome.Decision == HookDecisionTighten {
			return applyHookResult(nil, dr0)
		}
	}
	prNum, err := opts.Forge.CreatePR(ctx, rp, head, baseBr, opts.Title, opts.Body)
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	v := makeVerdict(0, "OK", fmt.Sprintf("opened #%d", prNum), map[string]any{"pr_number": prNum, "repo": rp, "head": head, "base": baseBr})
	if len(hooks) > 0 {
		ev1 := StageHookEvent{
			Stage: "open_pr", When: "after", Repo: rp, ProjectRoot: cfg.ProjectRoot,
			WorkspaceID: opts.WorkspaceID, Branch: head, BaseBranch: baseBr, PRNumber: &prNum,
			TaskID: derefStr(opts.TaskID), SessionID: derefStr(opts.SessionID), Verdict: &v, Workspace: opts.Workspace, Forge: opts.Forge,
		}
		v = applyHookResult(&v, DispatchHooks(ctx, hooks, ev1, HookDispatchOptions{ActionResolver: opts.ActionResolver, BaseVerdict: &v}))
	}
	return v
}
