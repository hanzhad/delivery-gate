package core

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// BranchValidator validates a staging branch name and returns an error string when invalid.
type BranchValidator func(branch string) string

// VerifyReceiptOptions configures VerifyReceipt validation.
type VerifyReceiptOptions struct {
	WorkspaceID         string
	Branch              string
	HeadSHA             string
	HolderSessionSHA256 *string
}

var sha40Re = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

func badStagingBranch(branch, defBranch string, validator BranchValidator) string {
	s := strings.TrimSpace(branch)
	if s == "" || s == defBranch {
		return fmt.Sprintf("disallowed '%s'", branch)
	}
	if validator != nil {
		if errMsg := validator(s); errMsg != "" {
			return errMsg
		}
	}
	return ""
}

func badStagingOpenPRs(ctx context.Context, fg ForgePort, repo, branch, defBranch string) (string, error) {
	if fg == nil {
		return "", nil
	}
	openPRs, err := fg.FindOpenPRsByHead(ctx, repo, branch)
	if err != nil {
		return "", err
	}
	for _, o := range openPRs {
		if strings.EqualFold(o.State, "OPEN") && o.BaseRef != defBranch {
			return fmt.Sprintf("%s->%s", branch, o.BaseRef), nil
		}
	}
	return "", nil
}

func isRollupPR(pr PRSnapshot, rec *StagingRecord, defBranch string) (bool, int) {
	if rec == nil || rec.Repo != pr.Repo || rec.StagingBranch != pr.HeadRef || rec.DefaultBranch != defBranch || len(rec.VerifiedCommits) == 0 || len(pr.Commits) == 0 {
		return false, 0
	}
	ver := map[string]bool{}
	known := map[string]bool{rec.InitialBaseOID: true}
	for _, sha := range rec.VerifiedCommits {
		ver[sha] = true
		known[sha] = true
	}
	shas := map[string]bool{}
	for _, c := range pr.Commits {
		shas[c.SHA] = true
	}
	var mg []CommitInfo
	n := 0
	for _, c := range pr.Commits {
		if len(c.Parents) <= 1 {
			if !ver[c.SHA] {
				return false, 0
			}
			n++
		} else if ver[c.SHA] {
			known[c.SHA] = true
		} else {
			mg = append(mg, c)
		}
	}
	bok := map[string]bool{pr.BaseSHA: true, rec.InitialBaseOID: true}
	for len(mg) > 0 {
		var nxt []CommitInfo
		for _, c := range mg {
			ok := len(c.Parents) == 2 && ((known[c.Parents[0]] && bok[c.Parents[1]] && !shas[c.Parents[1]]) || (known[c.Parents[1]] && bok[c.Parents[0]] && !shas[c.Parents[0]]))
			if ok {
				known[c.SHA] = true
			} else {
				nxt = append(nxt, c)
			}
		}
		if len(nxt) == len(mg) {
			return false, 0
		}
		mg = nxt
	}
	return n >= 1, n
}

func checkStagingRegistered(ctx context.Context, st *StateStore, fg ForgePort, repo, branch, defBranch string, validator BranchValidator) (*StagingRecord, string, error) {
	if errMsg := badStagingBranch(branch, defBranch, validator); errMsg != "" {
		return nil, errMsg, nil
	}
	rec, err := st.ReadStaging(repo, branch)
	if err != nil {
		return nil, "", err
	}
	if rec == nil || rec.DefaultBranch != defBranch {
		return nil, fmt.Sprintf("unregistered '%s'", branch), nil
	}
	bad, err := badStagingOpenPRs(ctx, fg, repo, branch, defBranch)
	if err != nil {
		return nil, "", err
	}
	if bad != "" {
		return nil, bad, nil
	}
	return rec, "", nil
}

type trackerGroup struct {
	binding  *AppBinding
	trackers []TrackerPort
}

func resolveTrackerGroups(eff ProjectConfig, trackers []TrackerPort) []trackerGroup {
	if ro, ok := eff.Roles["tracker"]; ok && ro.Enabled != nil && !*ro.Enabled {
		return nil
	}
	var allBindings, enabledBindings []AppBinding
	for _, b := range eff.Apps {
		if slices.Contains(b.Provides, "tracker") {
			allBindings = append(allBindings, b)
			if b.Enabled {
				enabledBindings = append(enabledBindings, b)
			}
		}
	}
	if len(allBindings) > 0 {
		if len(enabledBindings) == 0 {
			return nil
		}
		byID := map[string][]TrackerPort{}
		var untagged []TrackerPort
		for _, tr := range trackers {
			tid := strings.TrimSpace(tr.ID())
			if tid == "" {
				untagged = append(untagged, tr)
			} else {
				byID[tid] = append(byID[tid], tr)
			}
		}
		groups := make([]trackerGroup, 0, len(enabledBindings))
		for i := range enabledBindings {
			b := enabledBindings[i]
			trs := byID[b.ID]
			if len(trs) == 0 && len(enabledBindings) == 1 {
				trs = untagged
			}
			groups = append(groups, trackerGroup{binding: &b, trackers: trs})
		}
		return groups
	}
	if len(trackers) > 0 {
		return []trackerGroup{{trackers: trackers}}
	}
	return nil
}

func evalTrackers(ctx context.Context, eff ProjectConfig, trackers []TrackerPort, text string, ticketsOut *[]map[string]any) ([]TaskRef, []TaskRef, string, string) {
	groups := resolveTrackerGroups(eff, trackers)
	if len(groups) == 0 {
		return nil, nil, "", ""
	}
	var allRefs, validRefs []TaskRef
	infraErr, contractErr := "", ""
	for _, g := range groups {
		req := true
		if g.binding != nil {
			if r, ok := g.binding.Options["required"].(bool); ok {
				req = r
			}
		}
		if len(g.trackers) == 0 {
			if req && contractErr == "" {
				contractErr = "no task"
			}
			continue
		}
		type refEntry struct {
			tr   TrackerPort
			ref  TaskRef
			opts map[string]any
		}
		var refsB []refEntry
		for _, tr := range g.trackers {
			opts := copyMap(tr.Options())
			if g.binding != nil {
				for k, v := range g.binding.Options {
					opts[k] = v
				}
			}
			refs, err := tr.ExtractRefs(ctx, text, opts)
			if err != nil {
				if req && infraErr == "" {
					infraErr = err.Error()
				}
				continue
			}
			for _, ref := range refs {
				refsB = append(refsB, refEntry{tr: tr, ref: ref, opts: opts})
				allRefs = append(allRefs, ref)
			}
		}
		if len(refsB) == 0 {
			if req && contractErr == "" {
				contractErr = "no task"
			}
			continue
		}
		gotValid, gotInfra := false, ""
		for _, entry := range refsB {
			tv, err := entry.tr.ValidateOpen(ctx, entry.ref, entry.opts)
			if err != nil {
				if gotInfra == "" {
					gotInfra = err.Error()
				}
				continue
			}
			isInfra := (tv.Status != nil && *tv.Status == TrackerStatusBlockedInfra) || strings.EqualFold(strings.TrimSpace(tv.State), "infra_error")
			if isInfra {
				if gotInfra == "" {
					if tv.Error != nil && *tv.Error != "" {
						gotInfra = *tv.Error
					} else {
						gotInfra = "tracker blocked infra"
					}
				}
				continue
			}
			if ticketsOut != nil && len(tv.Tickets) > 0 {
				for _, tk := range tv.Tickets {
					*ticketsOut = append(*ticketsOut, copyMap(tk))
				}
			}
			valid := tv.Valid
			if tv.Status != nil {
				valid = *tv.Status == TrackerStatusValid
			}
			if valid {
				gotValid = true
				validRefs = append(validRefs, entry.ref)
				break
			}
		}
		if !gotValid {
			if gotInfra != "" {
				if req && infraErr == "" {
					infraErr = gotInfra
				}
			} else if req && contractErr == "" {
				contractErr = "no OPEN task"
			}
		}
	}
	return allRefs, validRefs, infraErr, contractErr
}

func resolvePREffective(ctx context.Context, pr PRSnapshot, cfg ProjectConfig, opts GateEvalOptions, ts time.Time) (ProjectConfig, map[string]any, error) {
	var paths []string
	if pr.FilesStatus == FilesStatusOK {
		paths = make([]string, len(pr.ChangedFiles))
		for i, cf := range pr.ChangedFiles {
			paths[i] = cf.Path
		}
	}
	prNum, headRef := pr.Number, pr.HeadRef
	rOpts := ResolveOptions{
		ChangedFiles: paths, PRNumber: &prNum, TaskID: opts.TaskID,
		SessionID: opts.SessionID, HeadRef: &headRef, Workspace: opts.Workspace, Now: &ts,
	}
	eff, meta, err := ResolveEffectiveConfig(ctx, cfg, rOpts)
	if err != nil {
		return ProjectConfig{}, nil, err
	}
	ot := map[string]bool{}
	for _, o := range cfg.Overrides {
		if tk, ok := o.Scope["task"].(string); ok && tk != "" {
			ot[tk] = true
		}
	}
	if len(ot) > 0 && (opts.TaskID == nil || *opts.TaskID == "") && len(opts.Trackers) > 0 {
		allRefs, _, _, _ := evalTrackers(ctx, eff, opts.Trackers, pr.Title+"\n"+pr.Body, nil)
		tidSet := map[string]bool{}
		for _, ref := range allRefs {
			tidSet[ref.Key] = true
		}
		tids := make([]string, 0, len(tidSet))
		for k := range tidSet {
			tids = append(tids, k)
		}
		sort.Strings(tids)
		chosen := ""
		for _, t := range tids {
			if ot[t] {
				chosen = t
				break
			}
		}
		if chosen == "" && len(tids) > 0 {
			chosen = tids[0]
		}
		if chosen != "" {
			rOpts.TaskID = &chosen
			return ResolveEffectiveConfig(ctx, cfg, rOpts)
		}
	}
	return eff, meta, nil
}

// InitStaging creates or validates a registered staging branch and persists its ledger record.
func InitStaging(ctx context.Context, repo, branch string, cfg ProjectConfig, fg ForgePort, st *StateStore, now *time.Time, validator BranchValidator) (StagingRecord, error) {
	df := cfg.DefaultBranch
	if errMsg := badStagingBranch(branch, df, validator); errMsg != "" {
		return StagingRecord{}, fmt.Errorf("%s", errMsg)
	}
	bad, err := badStagingOpenPRs(ctx, fg, repo, branch, df)
	if err != nil {
		return StagingRecord{}, err
	}
	if bad != "" {
		return StagingRecord{}, fmt.Errorf("%s", bad)
	}
	_, unlock, err := st.MergeLock(ctx, repo, branch)
	if err != nil {
		return StagingRecord{}, err
	}
	defer func() { _ = unlock() }()

	ex, err := st.ReadStaging(repo, branch)
	if err != nil {
		return StagingRecord{}, err
	}
	if ex != nil {
		if ex.DefaultBranch != df {
			return StagingRecord{}, fmt.Errorf("default mismatch")
		}
		return *ex, nil
	}
	oid, err := fg.EnsureRemoteBranch(ctx, repo, branch, df)
	if err != nil {
		return StagingRecord{}, err
	}
	if oid == "" {
		return StagingRecord{}, fmt.Errorf("empty OID")
	}
	rec := StagingRecord{
		Schema: 1, Repo: repo, StagingBranch: branch, DefaultBranch: df,
		InitialBaseOID: oid, LatestVerifiedTip: oid, CreatedAt: utcISO(now),
	}
	if _, err := st.SaveStaging(rec); err != nil {
		return StagingRecord{}, err
	}
	return rec, nil
}

// CheckStaging verifies that branch is registered as a valid staging branch for cfg.
func CheckStaging(ctx context.Context, repo, branch string, cfg ProjectConfig, st *StateStore, fg ForgePort, validator BranchValidator) GateVerdict {
	rec, errMsg, err := checkStagingRegistered(ctx, st, fg, repo, branch, cfg.DefaultBranch, validator)
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	if errMsg != "" || rec == nil {
		return makeVerdict(3, "FIX_CONTRACT", errMsg, nil)
	}
	return makeVerdict(0, "OK", "ok", map[string]any{"staging": *rec})
}

// VerifyReceipt validates a gate receipt or staging tip before workspace release.
func VerifyReceipt(cfg ProjectConfig, st *StateStore, opts VerifyReceiptOptions) GateVerdict {
	rp := cfg.Repo
	cb, err := st.FindCircuitBreaker(CircuitBreakerFilter{
		Repo: rp, Branch: opts.Branch, WorkspaceID: opts.WorkspaceID,
	})
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	if cb != nil {
		return makeVerdict(5, "CIRCUIT_BREAKER", fmt.Sprintf("pr=%d", cb.PR), mergeDetails(circuitBreakerDetails, map[string]any{"circuit_breaker": *cb}))
	}
	if !cfg.Gates.PRGateRequired {
		return makeVerdict(0, "NOT_REQUIRED", "not required", nil)
	}
	if (opts.Branch != "") != (opts.HeadSHA != "") || (opts.HolderSessionSHA256 != nil && !hex64Re.MatchString(*opts.HolderSessionSHA256)) {
		return makeVerdict(1, "ERROR", "bad args", nil)
	}
	if opts.Branch == "" && opts.HeadSHA == "" {
		return makeVerdict(0, "OK", "ok", nil)
	}
	if !sha40Re.MatchString(opts.HeadSHA) {
		return makeVerdict(1, "ERROR", "bad sha", nil)
	}
	stRec, err := st.ReadStaging(rp, opts.Branch)
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	if stRec != nil {
		if strings.EqualFold(opts.HeadSHA, stRec.LatestVerifiedTip) {
			return makeVerdict(0, "VERIFIED", "staging", map[string]any{"staging": *stRec})
		}
		return makeVerdict(3, "RECEIPT_MISSING", "tip mismatch", nil)
	}
	r, err := st.ReadReceipt(rp, opts.HeadSHA)
	if err != nil {
		return makeVerdict(1, "ERROR", err.Error(), nil)
	}
	if r == nil {
		return makeVerdict(3, "RECEIPT_MISSING", "no receipt", nil)
	}
	validStatus := r.Status == ReceiptStatusMerged || r.Status == ReceiptStatusReadyNoMerge || r.Status == ReceiptStatusNeedsOwner
	if !r.AllowRelease || r.Repo != rp || !strings.EqualFold(r.HeadSHA, opts.HeadSHA) || !validStatus {
		return makeVerdict(3, "RECEIPT_INVALID", "invalid", nil)
	}
	if r.OverrideSessionSHA256 != nil && *r.OverrideSessionSHA256 != "" {
		if opts.HolderSessionSHA256 == nil || *opts.HolderSessionSHA256 != *r.OverrideSessionSHA256 {
			return makeVerdict(3, "SESSION_MISMATCH", "session mismatch", nil)
		}
	}
	return makeVerdict(0, "VERIFIED", string(r.Status), map[string]any{"receipt": *r})
}
