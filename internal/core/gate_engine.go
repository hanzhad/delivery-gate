package core

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// GateEvalOptions configures DecidePRGate evaluation.
type GateEvalOptions struct {
	Forge           ForgePort
	State           *StateStore
	Trackers        []TrackerPort
	Reviewers       []ReviewerPort
	Workspace       WorkspacePort
	StagingBase     *string
	SessionID       *string
	WorkspaceID     string
	TaskID          *string
	BranchValidator BranchValidator
	ReadOnly        bool
	Now             *time.Time
	ActionResolver  HookActionResolver
	RunHooks        *bool
	ConfirmOwner    bool
	SaveEval        *bool
}

type rvMapping struct {
	code   int
	status string
}

var reviewerStatusMap = map[ReviewerStatus]rvMapping{
	ReviewerStatusError:        {1, "ERROR"},
	ReviewerStatusBlockedInfra: {7, "BLOCKED_INFRA"},
	ReviewerStatusRefusedSize:  {5, "PR_TOO_LARGE"},
	ReviewerStatusFindings:     {3, "FIX_FINDINGS"},
	ReviewerStatusWait:         {2, "WAIT_REVIEW"},
}

var circuitBreakerDetails = map[string]any{
	"classification_required": []string{"implementation_bug", "requirements_gap"},
	"next_actions": []string{
		"Classify root cause: implementation_bug vs requirements_gap",
		"Require owner confirmation on requirements_gap before updating spec/task",
		"Clear breaker with delivery-gate breaker clear before resuming",
	},
}

// FormatVerdict formats a GateVerdict into the canonical pipe-delimited summary line.
func FormatVerdict(v GateVerdict) string {
	admin := 0
	if v.AllowAdmin {
		admin = 1
	}
	return fmt.Sprintf("%d|%s|%d|%s", v.ExitCode, v.Status, admin, v.Reason)
}

func utcISO(t *time.Time) string {
	ts := time.Now().UTC()
	if t != nil {
		ts = t.UTC()
	}
	return ts.Format(time.RFC3339)
}

func makeVerdict(code int, status, reason string, details map[string]any) GateVerdict {
	if details == nil {
		details = map[string]any{}
	}
	return GateVerdict{ExitCode: code, Status: status, Reason: reason, Details: details}
}

func mergeDetails(maps ...map[string]any) map[string]any {
	out := map[string]any{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func makeHookEvent(stage, when string, pr PRSnapshot, cfg ProjectConfig, opts GateEvalOptions, verdict *GateVerdict) StageHookEvent {
	prNum := pr.Number
	tid, sid := "", ""
	if opts.TaskID != nil {
		tid = *opts.TaskID
	}
	if opts.SessionID != nil {
		sid = *opts.SessionID
	}
	prCopy := pr
	return StageHookEvent{
		Stage: stage, When: when, Repo: pr.Repo, ProjectRoot: cfg.ProjectRoot,
		WorkspaceID: opts.WorkspaceID, Branch: pr.HeadRef, BaseBranch: pr.BaseRef,
		PRNumber: &prNum, HeadSHA: pr.HeadSHA, TaskID: tid, SessionID: sid,
		ReadOnly: opts.ReadOnly, Verdict: verdict, Workspace: opts.Workspace,
		Forge: opts.Forge, PR: &prCopy,
	}
}

func applyHookResult(res *GateVerdict, dr HookDispatchResult) GateVerdict {
	if !dr.OK {
		if res != nil && res.ExitCode != 0 {
			out := *res
			out.Details = mergeDetails(res.Details, map[string]any{"hook_error": dr.Error})
			return out
		}
		return makeVerdict(1, "ERROR", dr.Error, nil)
	}
	var out GateVerdict
	hasOut := res != nil
	if res != nil {
		out = *res
	}
	if dr.Outcome.Decision == HookDecisionTighten && dr.Outcome.Verdict != nil {
		cand := *dr.Outcome.Verdict
		if !hasOut {
			out, hasOut = cand, true
		} else {
			nv, err := EnforceMonotonicVerdict(out, cand)
			if err != nil {
				rej, _ := out.Details["hook_lattice_rejections"].([]string)
				out.Details = mergeDetails(out.Details, map[string]any{"hook_lattice_rejections": append(append([]string(nil), rej...), "lattice")})
			} else {
				nv.Details = mergeDetails(nv.Details, out.Details)
				out = nv
			}
		}
	}
	if len(dr.Rejected) > 0 && hasOut {
		out.Details = mergeDetails(out.Details, map[string]any{"hook_lattice_rejections": append([]string(nil), dr.Rejected...)})
	}
	return out
}

func tripCircuitBreaker(ctx context.Context, opts GateEvalOptions, cfg ProjectConfig, pr PRSnapshot, vtask string, rounds int, reason string, ts time.Time, cm, extra map[string]any) GateVerdict {
	rnd := rounds
	if rnd == 0 && extra != nil {
		if n, ok := asInt(extra["finding_rounds"]); ok {
			rnd = n
		}
	}
	sid, sidSHA := "", ""
	if opts.SessionID != nil && *opts.SessionID != "" {
		sid = *opts.SessionID
		sidSHA = HashSessionID(sid)
	}
	rec := CircuitBreakerRecord{
		Schema: 1, Repo: pr.Repo, PR: pr.Number, Branch: pr.HeadRef,
		WorkspaceID: opts.WorkspaceID, TaskID: vtask, SessionSHA256: sidSHA,
		FindingRounds: rnd, TrippedAt: utcISO(&ts),
	}
	parked := false
	if !opts.ReadOnly && opts.State != nil {
		if _, err := opts.State.SaveCircuitBreaker(rec); err != nil {
			return makeVerdict(1, "ERROR", err.Error(), nil)
		}
		if opts.Workspace != nil && opts.WorkspaceID != "" {
			holder := sid
			if holder == "" {
				holder = "delivery-gate"
			}
			parkReason := fmt.Sprintf("CIRCUIT_BREAKER: pr=%d (%d finding commits)", pr.Number, rnd)
			if _, err := opts.Workspace.Park(ctx, cfg.ProjectRoot, opts.WorkspaceID, holder, &parkReason); err == nil {
				parked = true
			}
		}
	}
	if reason == "" {
		reason = fmt.Sprintf("%d commits", rnd)
	}
	return makeVerdict(5, "CIRCUIT_BREAKER", reason, mergeDetails(cm, extra, circuitBreakerDetails, map[string]any{
		"circuit_breaker":  rec,
		"workspace_parked": parked,
	}))
}

func selectActiveReviewers(eff ProjectConfig, reviewers []ReviewerPort) []ReviewerPort {
	if revRO, ok := eff.Roles["reviewer"]; ok && revRO.Enabled != nil && !*revRO.Enabled {
		return nil
	}
	revBindings := map[string]AppBinding{}
	for _, b := range eff.Apps {
		if slices.Contains(b.Provides, "reviewer") {
			revBindings[b.ID] = b
		}
	}
	type indexedRev struct {
		idx int
		rev ReviewerPort
	}
	ordered := make([]indexedRev, len(reviewers))
	for i, r := range reviewers {
		ordered[i] = indexedRev{idx: i, rev: r}
	}
	sort.Slice(ordered, func(i, j int) bool {
		ri, rj := ordered[i].rev, ordered[j].rev
		if ri.RunLast() != rj.RunLast() {
			return !ri.RunLast()
		}
		if ri.Priority() != rj.Priority() {
			return ri.Priority() < rj.Priority()
		}
		if ordered[i].idx != ordered[j].idx {
			return ordered[i].idx < ordered[j].idx
		}
		return ri.ID() < rj.ID()
	})
	var revs []ReviewerPort
	for _, item := range ordered {
		rid := strings.TrimSpace(item.rev.ID())
		if b, ok := revBindings[rid]; rid != "" && ok && !b.Enabled {
			continue
		}
		revs = append(revs, item.rev)
	}
	return revs
}

// DecidePRGate evaluates a pull request through preflight, two-phase reviewers, owner policy, and hooks.
func DecidePRGate(ctx context.Context, pr PRSnapshot, cfg ProjectConfig, opts GateEvalOptions) GateVerdict {
	ts := time.Now().UTC()
	if opts.Now != nil {
		ts = opts.Now.UTC()
	}
	runHooks := opts.RunHooks == nil || *opts.RunHooks
	saveEval := opts.SaveEval == nil || *opts.SaveEval

	eff, meta, err := resolvePREffective(ctx, pr, cfg, opts, ts)
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	hooks := eff.Hooks()
	if runHooks && len(hooks) > 0 {
		dr0 := DispatchHooks(ctx, hooks, makeHookEvent("gate_evaluate", "before", pr, eff, opts, nil), HookDispatchOptions{ActionResolver: opts.ActionResolver})
		if !dr0.OK || dr0.Outcome.Decision == HookDecisionTighten {
			return applyHookResult(nil, dr0)
		}
	}
	v := decideCore(ctx, pr, cfg, eff, meta, opts, ts)
	if runHooks && len(hooks) > 0 {
		dr1 := DispatchHooks(ctx, hooks, makeHookEvent("gate_evaluate", "after", pr, eff, opts, &v), HookDispatchOptions{ActionResolver: opts.ActionResolver, BaseVerdict: &v})
		v = applyHookResult(&v, dr1)
	}
	if saveEval && opts.State != nil && v.ExitCode == 0 && v.Status == "OK" {
		if _, err := opts.State.SaveEvalReceipt(GateEvalRecord{
			Schema: 1, Repo: pr.Repo, PR: pr.Number, HeadSHA: pr.HeadSHA, Status: "OK", RecordedAt: utcISO(&ts),
		}); err != nil {
			return makeVerdict(1, "ERROR", err.Error(), nil)
		}
	}
	return v
}

func decideCore(ctx context.Context, pr PRSnapshot, cfg, eff ProjectConfig, meta map[string]any, opts GateEvalOptions, ts time.Time) GateVerdict {
	mg := strings.ToUpper(pr.Mergeable)
	if !strings.EqualFold(pr.State, "OPEN") {
		return makeVerdict(3, "NOT_OPEN", pr.State, nil)
	}
	if pr.IsDraft {
		return makeVerdict(3, "DRAFT", "draft", nil)
	}
	if mg == "CONFLICTING" || mg == "DIRTY" {
		return makeVerdict(3, "FIX_CONFLICTS", "conflicts", nil)
	}
	if mg != "MERGEABLE" && mg != "CLEAN" {
		if mg == "" {
			mg = "UNKNOWN"
		}
		return makeVerdict(2, "WAIT_MERGEABLE", mg, nil)
	}
	prNum := pr.Number
	var baseTIDs []string
	if opts.TaskID != nil && *opts.TaskID != "" {
		baseTIDs = []string{*opts.TaskID}
	}
	if opts.State != nil {
		cb, err := opts.State.FindCircuitBreaker(CircuitBreakerFilter{
			Repo: pr.Repo, PR: &prNum, Branch: pr.HeadRef, WorkspaceID: opts.WorkspaceID, TaskIDs: baseTIDs,
		})
		if err != nil {
			return makeVerdict(1, "ERROR", err.Error(), nil)
		}
		if cb != nil {
			return makeVerdict(5, "CIRCUIT_BREAKER", fmt.Sprintf("pr=%d", cb.PR), mergeDetails(circuitBreakerDetails, map[string]any{"circuit_breaker": *cb}))
		}
	}
	rollup, sliceCount := false, 0
	if opts.StagingBase == nil {
		if pr.BaseRef != cfg.DefaultBranch {
			return makeVerdict(3, "FIX_CONTRACT", "base!=default", nil)
		}
		if opts.State != nil {
			stRec, err := opts.State.ReadStaging(pr.Repo, pr.HeadRef)
			if err != nil {
				return makeVerdict(1, "ERROR", err.Error(), nil)
			}
			rollup, sliceCount = isRollupPR(pr, stRec, cfg.DefaultBranch)
		}
	} else {
		if pr.BaseRef != *opts.StagingBase {
			return makeVerdict(3, "FIX_CONTRACT", "base!=staging", nil)
		}
		if opts.State == nil {
			return makeVerdict(3, "FIX_CONTRACT", "no state", nil)
		}
		if _, errMsg, err := checkStagingRegistered(ctx, opts.State, opts.Forge, pr.Repo, *opts.StagingBase, cfg.DefaultBranch, opts.BranchValidator); err != nil {
			return makeVerdict(1, "ERROR", err.Error(), nil)
		} else if errMsg != "" {
			return makeVerdict(3, "FIX_CONTRACT", errMsg, nil)
		}
	}
	if pr.FilesStatus != FilesStatusOK {
		return makeVerdict(1, "ERROR", "files="+string(pr.FilesStatus), nil)
	}
	var tickets []map[string]any
	allRefs, validRefs, trInfra, trContract := evalTrackers(ctx, eff, opts.Trackers, pr.Title+"\n"+pr.Body, &tickets)
	if opts.State != nil && len(allRefs) > 0 {
		tids := append([]string(nil), baseTIDs...)
		for _, ref := range allRefs {
			if !slices.Contains(tids, ref.Key) {
				tids = append(tids, ref.Key)
			}
		}
		if len(tids) > len(baseTIDs) {
			cb, err := opts.State.FindCircuitBreaker(CircuitBreakerFilter{
				Repo: pr.Repo, PR: &prNum, Branch: pr.HeadRef, WorkspaceID: opts.WorkspaceID, TaskIDs: tids,
			})
			if err != nil {
				return makeVerdict(1, "ERROR", err.Error(), nil)
			}
			if cb != nil {
				return makeVerdict(5, "CIRCUIT_BREAKER", fmt.Sprintf("pr=%d", cb.PR), mergeDetails(circuitBreakerDetails, map[string]any{"circuit_breaker": *cb}))
			}
		}
	}
	var wk []map[string]any
	if applied, ok := meta["applied_overrides"].([]map[string]any); ok {
		for _, ao := range applied {
			for _, orig := range cfg.Overrides {
				if orig.ID == ao["id"] && IsWeakeningOverride(orig, cfg) {
					wk = append(wk, ao)
					break
				}
			}
		}
	}
	cm := mergeDetails(meta, map[string]any{"is_rollup": rollup, "weakening_overrides": wk, "override_id": nil, "override_session_sha256": nil})
	if len(wk) > 0 {
		cm["override_id"] = wk[0]["id"]
		cm["override_session_sha256"] = wk[0]["session_sha256"]
	}
	if trInfra != "" {
		return makeVerdict(7, "BLOCKED_INFRA", trInfra, cm)
	}
	if trContract != "" {
		return makeVerdict(3, "FIX_CONTRACT", trContract, cm)
	}
	vtask := ""
	if opts.TaskID != nil && *opts.TaskID != "" {
		vtask = *opts.TaskID
	} else if len(validRefs) > 0 {
		vtask = validRefs[0].Key
	} else if len(allRefs) > 0 {
		vtask = allRefs[0].Key
	}

	var activeApps []string
	for _, b := range eff.Apps {
		if b.Enabled && !slices.Contains(activeApps, b.App) {
			activeApps = append(activeApps, b.App)
		}
	}
	effRolesRaw := EffectiveRolesDict(eff)
	activeRoles := make(map[string]map[string]any, len(effRolesRaw))
	for k, v := range effRolesRaw {
		if m, ok := v.(map[string]any); ok {
			activeRoles[k] = m
		}
	}
	revs := selectActiveReviewers(eff, opts.Reviewers)

	fcs := map[string]bool{}
	var firstStop *GateVerdict
	var cbRV *ReviewerVerdict
	var ownRVs, rnmRVs []ReviewerVerdict
	ctx1 := ReviewEvalContext{
		Repo: pr.Repo, PRNumber: pr.Number, HeadSHA: pr.HeadSHA, IsRollup: rollup,
		Config: eff, BaseSHA: pr.BaseSHA, ActiveApps: activeApps, Tickets: tickets, ActiveRoles: activeRoles,
	}
	for _, rev := range revs {
		if rev.EvaluatesOnFindings() {
			continue
		}
		if rollup && !rev.RunLast() {
			if mk := rev.FormatRollupBypassMarker(pr.HeadSHA, sliceCount); mk != nil {
				if !opts.ReadOnly && opts.Forge != nil && !slices.ContainsFunc(pr.Comments, func(c CommentRecord) bool { return strings.Contains(c.Body, *mk) }) {
					if err := opts.Forge.PostComment(ctx, pr.Repo, pr.Number, *mk); err != nil {
						return makeVerdict(1, "ERROR", err.Error(), cm)
					}
				}
				continue
			}
		}
		rv, err := rev.Evaluate(ctx, pr, ctx1)
		if err != nil {
			return makeVerdict(1, "ERROR", err.Error(), cm)
		}
		if rev.CountsTowardBreaker() {
			for _, fc := range rv.FindingCommits {
				fcs[fc] = true
			}
			if rv.Status == ReviewerStatusFindings {
				fcs[pr.HeadSHA] = true
			}
		}
		if rv.Status == ReviewerStatusCircuitBreaker {
			cp := rv
			cbRV = &cp
			break
		}
		if m, ok := reviewerStatusMap[rv.Status]; ok {
			st := m.status
			if rv.VerdictStatus != nil && strings.TrimSpace(*rv.VerdictStatus) != "" {
				st = strings.TrimSpace(*rv.VerdictStatus)
			}
			v := makeVerdict(m.code, st, rv.Reason, mergeDetails(cm, rv.Details))
			firstStop = &v
			break
		}
		if rv.Status == ReviewerStatusNeedsOwner {
			ownRVs = append(ownRVs, rv)
		} else if rv.Status == ReviewerStatusReadyNoMerge {
			rnmRVs = append(rnmRVs, rv)
		}
	}
	fcList := make([]string, 0, len(fcs))
	for sha := range fcs {
		fcList = append(fcList, sha)
	}
	sort.Strings(fcList)
	ctx2 := ctx1
	ctx2.FindingCommits = fcList
	for _, rev := range revs {
		if !rev.EvaluatesOnFindings() {
			continue
		}
		rv, err := rev.Evaluate(ctx, pr, ctx2)
		if err != nil {
			return makeVerdict(1, "ERROR", err.Error(), cm)
		}
		if rev.CountsTowardBreaker() {
			for _, fc := range rv.FindingCommits {
				fcs[fc] = true
			}
			if rv.Status == ReviewerStatusFindings {
				fcs[pr.HeadSHA] = true
			}
		}
		if rv.Status == ReviewerStatusCircuitBreaker {
			return tripCircuitBreaker(ctx, opts, cfg, pr, vtask, len(fcs), rv.Reason, ts, cm, rv.Details)
		}
		if m, ok := reviewerStatusMap[rv.Status]; ok && firstStop == nil && cbRV == nil {
			st := m.status
			if rv.VerdictStatus != nil && strings.TrimSpace(*rv.VerdictStatus) != "" {
				st = strings.TrimSpace(*rv.VerdictStatus)
			}
			v := makeVerdict(m.code, st, rv.Reason, mergeDetails(cm, rv.Details))
			firstStop = &v
		} else if rv.Status == ReviewerStatusNeedsOwner {
			ownRVs = append(ownRVs, rv)
		} else if rv.Status == ReviewerStatusReadyNoMerge {
			rnmRVs = append(rnmRVs, rv)
		}
	}
	if cbRV != nil {
		return tripCircuitBreaker(ctx, opts, cfg, pr, vtask, len(fcs), cbRV.Reason, ts, cm, cbRV.Details)
	}
	if firstStop != nil {
		return *firstStop
	}

	var ckeys, crsns []string
	oext := map[string]any{}
	rElig := true
	for _, rv := range ownRVs {
		var rcs []string
		for _, c := range rv.OwnerCauses {
			if s := strings.TrimSpace(c); s != "" {
				rcs = append(rcs, s)
			}
		}
		if len(rcs) == 0 {
			rcs = []string{"reviewer_owner"}
		}
		for _, c := range rcs {
			if !slices.Contains(ckeys, c) {
				ckeys = append(ckeys, c)
			}
		}
		if rv.Reason != "" {
			crsns = append(crsns, rv.Reason)
		}
		if !rv.ReceiptEligible || slices.Contains(rcs, "no_review_label") {
			rElig = false
		}
		for k, v := range rv.Details {
			oext[k] = v
		}
	}
	if opts.Forge != nil {
		for _, pat := range opts.Forge.ProtectedPathGlobs() {
			if p := strings.TrimSpace(pat); p != "" && slices.ContainsFunc(pr.ChangedFiles, func(cf ChangedFile) bool { return MatchGlob(cf.Path, p) }) {
				if !slices.Contains(ckeys, "protected_paths") {
					ckeys = append(ckeys, "protected_paths")
				}
				crsns = append(crsns, "protected paths")
				break
			}
		}
	}
	rd := strings.ToUpper(strings.TrimSpace(pr.ReviewDecision))
	if rd == "ERROR" {
		return makeVerdict(1, "ERROR", "review_decision=error", cm)
	}
	aomOpt, aom := false, false
	for _, b := range eff.Apps {
		if b.Enabled && slices.Contains(b.Provides, "forge") {
			aomOpt, _ = b.Options["approve_on_merge"].(bool)
			break
		}
	}
	canAutoApprove := func() (bool, string) {
		if opts.Forge == nil {
			return false, "cannot resolve actor"
		}
		actor, err := opts.Forge.CurrentActor(ctx)
		actor, pa := strings.TrimSpace(actor), strings.TrimSpace(pr.Author)
		if err != nil || actor == "" {
			return false, "cannot resolve actor"
		}
		if pa == "" || strings.EqualFold(actor, pa) {
			return false, "cannot self-approve"
		}
		return true, ""
	}
	if rd == "REVIEW_REQUIRED" {
		if !aomOpt {
			ckeys = append(ckeys, "review_required")
			crsns = append(crsns, "review_required")
		} else if len(ckeys) == 0 {
			if ok, why := canAutoApprove(); !ok {
				ckeys = append(ckeys, "review_required")
				crsns = append(crsns, why)
			} else {
				aom = true
			}
		}
	}
	if len(ckeys) > 0 {
		sidS := ""
		if opts.SessionID != nil {
			sidS = strings.TrimSpace(*opts.SessionID)
		}
		var ovr *OwnerOverrideRecord
		if opts.ConfirmOwner && sidS != "" && opts.State != nil {
			var err error
			ovr, err = opts.State.ReadOwnerOverride(pr.Repo, pr.Number, pr.HeadSHA, HashSessionID(sidS))
			if err != nil {
				return makeVerdict(1, "ERROR", err.Error(), cm)
			}
		}
		if ovr != nil && ovr.Repo == pr.Repo && ovr.PR == pr.Number && strings.EqualFold(ovr.HeadSHA, pr.HeadSHA) && ovr.SessionSHA256 == HashSessionID(sidS) {
			cleared := append([]string(nil), ckeys...)
			ckeys, crsns = nil, nil
			cm = mergeDetails(cm, map[string]any{"owner_override": *ovr, "owner_override_cleared_causes": cleared})
			if cm["override_id"] == nil {
				cm["override_id"] = ovr.ID
			}
			if cm["override_session_sha256"] == nil {
				cm["override_session_sha256"] = ovr.SessionSHA256
			}
			if rd == "REVIEW_REQUIRED" && aomOpt && !aom {
				if ok, _ := canAutoApprove(); ok {
					aom = true
				}
			}
		} else {
			reason := strings.Join(ckeys, ";")
			if len(crsns) > 0 {
				reason = strings.Join(crsns, ";")
			}
			return makeVerdict(5, "NEEDS_OWNER", reason, mergeDetails(cm, oext, map[string]any{
				"owner_causes":     ckeys,
				"receipt_eligible": rElig && !slices.Contains(ckeys, "no_review_label"),
			}))
		}
	}
	if len(rnmRVs) > 0 {
		rv := rnmRVs[0]
		return makeVerdict(0, "READY_NO_MERGE", rv.Reason, mergeDetails(cm, rv.Details, map[string]any{"receipt_eligible": rv.ReceiptEligible}))
	}
	if aom {
		return makeVerdict(0, "OK", "ok", mergeDetails(cm, map[string]any{"approve_on_merge": true}))
	}
	return makeVerdict(0, "OK", "ok", cm)
}
