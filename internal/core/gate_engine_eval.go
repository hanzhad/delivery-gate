package core

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"
)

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
