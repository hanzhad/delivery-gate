package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/core/coretest"
)

var (
	_ core.WorkspacePort   = (*SubprocessWorkspaceAdapter)(nil)
	_ core.ForgePort       = (*SubprocessForgeAdapter)(nil)
	_ core.BranchForgePort = (*SubprocessForgeAdapter)(nil)
	_ core.TrackerPort     = (*SubprocessTrackerAdapter)(nil)
	_ core.ReviewerPort    = (*SubprocessReviewerAdapter)(nil)
)

func TestAdapterHelperProcess(t *testing.T) {
	if os.Getenv("DG_ADAPTER_HELPER") != "1" {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	ok := func(id, res any) {
		_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": true, "result": res})
	}
	fail := func(id any, code, msg string) {
		_ = enc.Encode(map[string]any{"api_version": 1, "id": id, "ok": false, "error": map[string]any{"code": code, "message": msg}})
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			os.Exit(0)
		}
		var req map[string]any
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			os.Exit(2)
		}
		id, method := req["id"], strVal(req["method"])
		params, _ := req["params"].(map[string]any)
		switch method {
		case "initialize":
			ok(id, map[string]any{
				"priority":              50,
				"counts_toward_breaker": true,
				"actions": map[string]any{
					"check_diff": map[string]any{"read_only": true, "mutating": false},
					"assign_pr":  map[string]any{"read_only": false, "mutating": true},
					"branch_cb":  map[string]any{"read_only": false, "mutating": true},
				},
			})
		case "workspace.acquire", "workspace.resume", "workspace.park":
			ok(id, map[string]any{"workspace_id": "ws-1", "project_root": params["project_root"], "holder": params["holder"], "branch": "feat/x", "state": "active"})
		case "workspace.status":
			ok(id, map[string]any{"workspaces": []any{map[string]any{"workspace_id": "ws-1", "state": "active"}}})
		case "workspace.verify_session_lease":
			ok(id, map[string]any{"valid": true})
		case "workspace.exec":
			ok(id, map[string]any{"exit_code": 0, "stdout": "ok\n", "stderr": ""})
		case "workspace.fs_diff":
			ok(id, map[string]any{"diff": "diff --git a/a.go b/a.go\n+ok\n"})
		case "workspace.commit_log":
			ok(id, map[string]any{"commits": []any{map[string]any{"sha": "abc123", "message": "feat: x"}}})
		case "workspace.compare_commits":
			ok(id, map[string]any{"files": []any{map[string]any{"path": "a.go", "additions": 3}}})
		case "workspace.release":
			if _, has := params["receipt_verified"]; has {
				fail(id, "APP_ERROR", "unexpected receipt_verified field")
				continue
			}
			ok(id, map[string]any{"ok": true})
		case "workspace.writable_roots":
			fail(id, "METHOD_NOT_FOUND", "not implemented")
		case "forge.fetch_pr_snapshot":
			snap := map[string]any{"repo": params["repo"], "number": params["pr_number"], "state": "OPEN", "head_sha": "deadbeef", "files_status": "ok"}
			if n, okNum := asIntStrict(params["pr_number"]); okNum && n == 99 {
				snap["commits"] = []any{
					map[string]any{"sha": "aaa111", "message": "feat: signed", "verified": true, "verification_reason": "valid"},
					map[string]any{"sha": "bbb222", "message": "fix: unsigned", "verified": false, "verification_reason": "unsigned"},
					map[string]any{"sha": "ccc333", "message": "chore: legacy"},
				}
			}
			ok(id, snap)
		case "forge.find_open_prs_by_head":
			ok(id, map[string]any{"prs": []any{map[string]any{"repo": params["repo"], "number": 7, "head_ref": params["head_ref"], "state": "OPEN", "files_status": "ok"}}})
		case "forge.compare_commits":
			ok(id, map[string]any{"files": []any{map[string]any{"path": "b.go", "additions": 5}}})
		case "forge.get_commit_tree":
			sha := strVal(params["sha"])
			if sha == "fallback-sha" {
				ok(id, map[string]any{"sha": "tree-fallback-111"})
			} else if sha == "empty-result" {
				ok(id, map[string]any{})
			} else {
				ok(id, map[string]any{"tree_sha": "tree-" + sha})
			}
		case "forge.get_merge_base":
			baseOID, headOID := strVal(params["base_oid"]), strVal(params["head_oid"])
			if headOID == "fallback-head" {
				ok(id, map[string]any{"sha": "mb-fallback-222"})
			} else if headOID == "empty-result" {
				ok(id, map[string]any{})
			} else {
				ok(id, map[string]any{"merge_base_sha": "mb-" + baseOID + "-" + headOID})
			}
		case "forge.ensure_remote_branch":
			branch := strVal(params["branch"])
			if branch == "unsupported" {
				fail(id, "METHOD_NOT_FOUND", "not implemented")
				continue
			}
			sha := firstNonEmptyRT(strVal(params["base_oid"]), "sha-"+strVal(params["from_ref"]))
			ok(id, map[string]any{"branch": branch, "sha": sha, "created": true})
		case "forge.compare_refs":
			if strVal(params["head_ref"]) == "unsupported" {
				fail(id, "METHOD_NOT_FOUND", "not implemented")
				continue
			}
			ok(id, map[string]any{
				"status":          "ahead",
				"ahead_by":        2,
				"behind_by":       1,
				"total_commits":   2,
				"base_commit_sha": "base111",
				"merge_base_sha":  "mb111",
				"truncated":       true,
				"commits": []any{
					map[string]any{"sha": "c1", "parents": []string{"base111"}, "verified": true, "verification_reason": "valid"},
				},
			})
		case "forge.merge_branch":
			head := strVal(params["head"])
			if head == "unsupported" {
				fail(id, "METHOD_NOT_FOUND", "not implemented")
				continue
			}
			if head == "conflict" {
				ok(id, map[string]any{"status": "conflict", "conflict": true, "details": "conflict in a.go"})
				continue
			}
			ok(id, map[string]any{"status": "merged", "merge_commit_sha": "merge999", "conflict": false})
		case "forge.create_pr":
			head := strVal(params["head"])
			if head == "html-url-only" {
				ok(id, map[string]any{"number": 43, "html_url": "https://example.test/pr/43"})
			} else if head == "direct-url" {
				ok(id, map[string]any{"number": 44, "url": "https://example.test/pr/44", "html_url": "https://example.test/ignored/44"})
			} else if head == "empty-result" {
				ok(id, map[string]any{})
			} else if head == "invalid-number" {
				ok(id, map[string]any{"number": "x"})
			} else {
				ok(id, map[string]any{"number": 42})
			}
		case "forge.delete_branch":
			branch := strVal(params["branch"])
			if branch == "unsupported" {
				fail(id, "METHOD_NOT_FOUND", "not implemented")
				continue
			}
			if branch == "already-gone" {
				ok(id, map[string]any{"deleted": false, "already_absent": true})
				continue
			}
			ok(id, map[string]any{"deleted": true, "already_absent": false})
		case "forge.assign_pr", "forge.post_comment", "forge.approve_pr":
			ok(id, map[string]any{"ok": true})
		case "forge.current_actor":
			ok(id, map[string]any{"actor": "agent-bot"})
		case "forge.squash_merge":
			ok(id, map[string]any{"merged": true, "merge_commit_oid": "feedface", "drifted": false})
		case "tracker.health":
			ok(id, map[string]any{"tracker": "healthy"})
		case "tracker.extract_refs":
			ok(id, map[string]any{"refs": []any{map[string]any{"key": "#168"}}})
		case "tracker.validate_open":
			ok(id, map[string]any{"status": "VALID", "state": "open"})
		case "tracker.get_tickets":
			ok(id, map[string]any{"status": "INVALID", "error": "closed ticket", "tickets": []any{map[string]any{"key": "#168"}}})
		case "reviewer.evaluate":
			ctxObj, _ := params["context"].(map[string]any)
			optsObj, _ := ctxObj["options"].(map[string]any)
			if strVal(optsObj["callback_mode"]) == "commit_tree_and_merge_base" {
				callCB := func(cbID int, cbMethod string, cbParams map[string]any) map[string]any {
					_ = enc.Encode(map[string]any{
						"api_version": 1, "id": cbID,
						"method": cbMethod,
						"params": cbParams,
					})
					cbLine, _ := reader.ReadString('\n')
					var cbResp map[string]any
					_ = json.Unmarshal([]byte(cbLine), &cbResp)
					return cbResp
				}
				ok(id, map[string]any{
					"status": "CLEAN",
					"reason": "callbacks tested",
					"details": map[string]any{
						"tree_ok":            callCB(711, "host.forge_commit_tree", map[string]any{"sha": "head123"}),
						"tree_missing_sha":   callCB(712, "host.forge_commit_tree", map[string]any{}),
						"mb_ok":              callCB(713, "host.forge_merge_base", map[string]any{"base_oid": "base111", "head_oid": "head222"}),
						"mb_missing_head":    callCB(714, "host.forge_merge_base", map[string]any{"base_oid": "base111"}),
						"mb_missing_base":    callCB(715, "host.forge_merge_base", map[string]any{"head_oid": "head222"}),
					},
				})
				continue
			}
			if strVal(optsObj["callback_mode"]) == "empty_tree_and_merge_base" {
				callCB := func(cbID int, cbMethod string, cbParams map[string]any) map[string]any {
					_ = enc.Encode(map[string]any{
						"api_version": 1, "id": cbID,
						"method": cbMethod,
						"params": cbParams,
					})
					cbLine, _ := reader.ReadString('\n')
					var cbResp map[string]any
					_ = json.Unmarshal([]byte(cbLine), &cbResp)
					return cbResp
				}
				ok(id, map[string]any{
					"status": "CLEAN",
					"reason": "empty callbacks tested",
					"details": map[string]any{
						"tree_empty": callCB(721, "host.forge_commit_tree", map[string]any{"sha": "empty-result"}),
						"mb_empty":   callCB(722, "host.forge_merge_base", map[string]any{"base_oid": "base111", "head_oid": "empty-result"}),
					},
				})
				continue
			}
			// Omit parent_id to match sdk.App.CallHost wire format.
			_ = enc.Encode(map[string]any{
				"api_version": 1, "id": 701,
				"method": "host.forge_compare",
				"params": map[string]any{"repo": "acme/demo", "base_oid": "111", "head_oid": "222"},
			})
			cbLine, _ := reader.ReadString('\n')
			var cbResp map[string]any
			_ = json.Unmarshal([]byte(cbLine), &cbResp)
			cbOK, _ := cbResp["ok"].(bool)
			prObj, _ := params["pr"].(map[string]any)
			ok(id, map[string]any{
				"status":  "FINDINGS",
				"reason":  "1 issue found",
				"details": map[string]any{"cb_ok": cbOK, "pr_commits": prObj["commits"]},
			})
		case "reviewer.health":
			ok(id, map[string]any{"reviewer": "ok"})
		case "reviewer.format_rollup_bypass_marker":
			ok(id, map[string]any{"marker": "<!-- bypass -->"})
		case "action.run":
			act := strVal(params["action"])
			if act == "branch_cb" {
				evObj, _ := params["event"].(map[string]any)
				optsObj, _ := evObj["options"].(map[string]any)
				cbMethod := strVal(optsObj["cb_method"])
				cbParams, _ := optsObj["cb_params"].(map[string]any)
				_ = enc.Encode(map[string]any{
					"api_version": 1, "id": 703, "parent_id": id,
					"method": cbMethod,
					"params": cbParams,
				})
				cbLine, _ := reader.ReadString('\n')
				var cbResp map[string]any
				_ = json.Unmarshal([]byte(cbLine), &cbResp)
				if okVal, _ := cbResp["ok"].(bool); !okVal {
					errObj, _ := cbResp["error"].(map[string]any)
					ok(id, map[string]any{"decision": "tighten", "reason": strVal(errObj["code"])})
					continue
				}
				resJSON, _ := json.Marshal(cbResp["result"])
				ok(id, map[string]any{"decision": "continue", "reason": string(resJSON)})
				continue
			}
			if act == "assign_pr" {
				_ = enc.Encode(map[string]any{
					"api_version": 1, "id": 702, "parent_id": id,
					"method": "host.forge_assign",
					"params": map[string]any{"repo": "acme/demo", "pr_number": 7, "assignees": []string{"alice"}},
				})
				cbLine, _ := reader.ReadString('\n')
				var cbResp map[string]any
				_ = json.Unmarshal([]byte(cbLine), &cbResp)
				if okVal, _ := cbResp["ok"].(bool); !okVal {
					errObj, _ := cbResp["error"].(map[string]any)
					ok(id, map[string]any{"decision": "tighten", "reason": strVal(errObj["code"])})
					continue
				}
				ok(id, map[string]any{"decision": "continue", "reason": "assigned"})
				continue
			}
			diffText := strVal(params["diff_text"])
			ok(id, map[string]any{
				"decision": "tighten",
				"reason":   "diff:" + diffText,
				"verdict":  map[string]any{"exit_code": 3, "status": "FIX_FINDINGS", "reason": "tightened"},
			})
		case "shutdown":
			ok(id, map[string]any{})
			os.Exit(0)
		default:
			fail(id, "APP_ERROR", "unknown method:"+method)
		}
	}
}

func newAdapterTestRegistry(t *testing.T, apps []core.AppBinding) *AppRegistry {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockApps := map[string]any{}
	for _, b := range apps {
		provs := make([]any, len(b.Provides))
		for i, p := range b.Provides {
			provs[i] = p
		}
		installLockedTestApp(t, home, b.App, map[string]any{
			"name": b.App, "api_version": 1, "kind": "script", "provides": provs,
		}, lockApps)
	}
	writeTestLockfile(t, home, lockApps)
	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:     home,
		ProjectRoot: t.TempDir(),
		Repo:        "acme/demo",
		Timeout:     5 * time.Second,
		Environ:     map[string]string{"PATH": os.Getenv("PATH"), "DG_ADAPTER_HELPER": "1"},
		Resolver: func(hd, appName string) (ResolvedApp, error) {
			return ResolvedApp{
				AppName:      appName,
				AppDir:       filepath.Join(hd, "apps", appName),
				Command:      []string{os.Args[0], "-test.run=^TestAdapterHelperProcess$"},
				EnvAllowlist: []string{"DG_ADAPTER_HELPER"},
			}, nil
		},
		Apps: apps,
	})
	t.Cleanup(reg.Close)
	return reg
}

func TestSubprocessWorkspaceAndForgeAdapters(t *testing.T) {
	reg := newAdapterTestRegistry(t, []core.AppBinding{
		{ID: "ws", App: "ws-app", Enabled: true, Provides: []string{"workspace"}},
		{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
	})
	ctx := context.Background()

	ws, err := reg.Workspace()
	if err != nil || ws == nil {
		t.Fatalf("Workspace() = (%v, %v), want non-nil", ws, err)
	}
	lease, err := ws.Acquire(ctx, "/repo", "agent", nil, nil)
	if err != nil || lease.WorkspaceID != "ws-1" {
		t.Fatalf("Acquire = (%+v, %v)", lease, err)
	}
	if ok, err := ws.VerifySessionLease(ctx, "/repo", "feat/x", "s1"); err != nil || !ok {
		t.Fatalf("VerifySessionLease = (%v, %v)", ok, err)
	}
	tSec := 5
	execRes, err := ws.Exec(ctx, "/repo", "ws-1", []string{"echo", "ok"}, core.ExecOptions{TimeoutSec: &tSec})
	if err != nil || execRes.ExitCode != 0 || execRes.Stdout != "ok\n" {
		t.Fatalf("Exec = (%+v, %v)", execRes, err)
	}
	if commits, err := ws.CommitLog(ctx, "/repo", "ws-1", nil); err != nil || len(commits) != 1 || commits[0].SHA != "abc123" {
		t.Fatalf("CommitLog = (%+v, %v)", commits, err)
	}
	if roots := ws.WritableRoots("/repo"); len(roots) != 0 {
		t.Fatalf("WritableRoots on METHOD_NOT_FOUND = %v, want empty", roots)
	}

	fg, err := reg.Forge()
	if err != nil || fg == nil {
		t.Fatalf("Forge() = (%v, %v), want non-nil", fg, err)
	}
	snap, err := fg.FetchPRSnapshot(ctx, "acme/demo", 7)
	if err != nil || snap.Number != 7 || snap.HeadSHA != "deadbeef" {
		t.Fatalf("FetchPRSnapshot = (%+v, %v)", snap, err)
	}
	if num, err := fg.CreatePR(ctx, "acme/demo", "feat/x", "main", "t", "b"); err != nil || num != 42 {
		t.Fatalf("CreatePR = (%d, %v)", num, err)
	}
	mergeOut, err := fg.SquashMerge(ctx, "acme/demo", 7, "deadbeef")
	if err != nil || !mergeOut.Merged || mergeOut.MergeCommitOID != "feedface" {
		t.Fatalf("SquashMerge = (%+v, %v)", mergeOut, err)
	}
}

func TestSubprocessTrackerReviewerAndSorting(t *testing.T) {
	reg := newAdapterTestRegistry(t, []core.AppBinding{
		{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
		{ID: "tr", App: "tr-app", Enabled: true, Provides: []string{"tracker"}, Options: map[string]any{"repos": []string{"acme/demo"}}},
		{ID: "rev-last", App: "rev-a", Enabled: true, Provides: []string{"reviewer"}, Options: map[string]any{"run_last": true, "priority": 10}},
		{ID: "rev-hi", App: "rev-b", Enabled: true, Provides: []string{"reviewer"}, Options: map[string]any{"priority": 20}},
	})
	ctx := context.Background()

	trackers, err := reg.Trackers()
	if err != nil || len(trackers) != 1 {
		t.Fatalf("Trackers() = (%v, %v)", trackers, err)
	}
	refs, err := trackers[0].ExtractRefs(ctx, "Fixes #168", nil)
	if err != nil || len(refs) != 1 || refs[0].TrackerKind != "tr-app" || refs[0].Raw != "#168" {
		t.Fatalf("ExtractRefs = (%+v, %v)", refs, err)
	}
	valOpen, err := trackers[0].ValidateOpen(ctx, refs[0], nil)
	if err != nil || !valOpen.Valid || valOpen.Status == nil || *valOpen.Status != core.TrackerStatusValid {
		t.Fatalf("ValidateOpen = (%+v, %v)", valOpen, err)
	}
	tks, err := trackers[0].GetTickets(ctx, refs, nil)
	if err != nil || tks.Valid || tks.Status == nil || *tks.Status != core.TrackerStatusInvalid {
		t.Fatalf("GetTickets = (%+v, %v)", tks, err)
	}

	revs, err := reg.Reviewers()
	if err != nil || len(revs) != 2 {
		t.Fatalf("Reviewers() = (%v, %v)", revs, err)
	}
	if revs[0].ID() != "rev-hi" || revs[1].ID() != "rev-last" {
		t.Fatalf("reviewer sort order = [%q, %q], want [rev-hi, rev-last]", revs[0].ID(), revs[1].ID())
	}
	if !revs[0].CountsTowardBreaker() {
		t.Errorf("expected CountsTowardBreaker() == true from initialize metadata")
	}
	verdict, err := revs[0].Evaluate(ctx, core.PRSnapshot{Repo: "acme/demo", Number: 7, BaseSHA: "111", HeadSHA: "222"}, core.ReviewEvalContext{Repo: "acme/demo", PRNumber: 7, HeadSHA: "222"})
	if err != nil || verdict.Status != core.ReviewerStatusFindings || !verdict.ReceiptEligible || verdict.Details["cb_ok"] != true {
		t.Fatalf("Evaluate = (%+v, %v)", verdict, err)
	}
}

func TestSubprocessHookActionResolverAndCallbacks(t *testing.T) {
	reg := newAdapterTestRegistry(t, []core.AppBinding{
		{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
		{ID: "hk", App: "hk-app", Enabled: true, Provides: []string{"hooks"}},
	})
	ctx := context.Background()
	resolver := reg.ActionResolver()

	// Unknown action fails with APP_ERROR.
	if _, err := resolver("hk-app", "does_not_exist"); err == nil {
		t.Fatalf("expected error for unknown action")
	} else {
		var he *AppHostError
		if !errors.As(err, &he) || he.Code != "APP_ERROR" {
			t.Fatalf("expected APP_ERROR for unknown action, got %v", err)
		}
	}

	// check_diff synthesizes PR diff and returns tighten verdict.
	act, err := resolver("hk-app", "check_diff")
	if err != nil {
		t.Fatalf("resolve check_diff: %v", err)
	}
	if act.Mutating || act.ReadOnly == nil || !*act.ReadOnly {
		t.Fatalf("unexpected check_diff metadata: mutating=%v readOnly=%v", act.Mutating, act.ReadOnly)
	}
	out, err := act.Fn(ctx, core.StageHookEvent{
		Stage: "gate_evaluate", When: "after", Repo: "acme/demo",
		PR: &core.PRSnapshot{ChangedFiles: []core.ChangedFile{{Path: "x.go", Patch: "@@ -1 +1 @@\n+hi"}}},
	})
	if err != nil || out.Decision != core.HookDecisionTighten || out.Verdict == nil || out.Verdict.Status != "FIX_FINDINGS" {
		t.Fatalf("check_diff outcome = (%+v, %v)", out, err)
	}

	// assign_pr callback is blocked in read_only mode and allowed in rw mode.
	assignAct, err := resolver("hk-app", "assign_pr")
	if err != nil {
		t.Fatalf("resolve assign_pr: %v", err)
	}
	fg, _ := reg.Forge()
	prNum := 7
	roOut, err := assignAct.Fn(ctx, core.StageHookEvent{Stage: "open_pr", When: "after", Repo: "acme/demo", PRNumber: &prNum, ReadOnly: true, Forge: fg})
	if err != nil || roOut.Decision != core.HookDecisionTighten || roOut.Reason != "FORBIDDEN_CALLBACK" {
		t.Fatalf("read_only assign_pr = (%+v, %v), want FORBIDDEN_CALLBACK", roOut, err)
	}
	rwOut, err := assignAct.Fn(ctx, core.StageHookEvent{Stage: "open_pr", When: "after", Repo: "acme/demo", PRNumber: &prNum, ReadOnly: false, Forge: fg})
	if err != nil || rwOut.Decision != core.HookDecisionContinue || rwOut.Reason != "assigned" {
		t.Fatalf("rw assign_pr = (%+v, %v), want continue/assigned", rwOut, err)
	}
}

func TestSubprocessAdaptersSatisfyPortContracts(t *testing.T) {
	reg := newAdapterTestRegistry(t, []core.AppBinding{
		{ID: "ws", App: "ws-app", Enabled: true, Provides: []string{"workspace"}},
		{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
		{ID: "tr", App: "tr-app", Enabled: true, Provides: []string{"tracker"}, Options: map[string]any{"repos": []string{"acme/demo"}}},
		{ID: "rev", App: "rev-app", Enabled: true, Provides: []string{"reviewer"}, Options: map[string]any{"priority": 20}},
	})

	t.Run("forge", func(t *testing.T) {
		coretest.RunForgePortContract(t, func(t *testing.T) core.ForgePort {
			fg, err := reg.Forge()
			if err != nil || fg == nil {
				t.Fatalf("Forge() = (%v, %v)", fg, err)
			}
			return fg
		})
	})
	t.Run("tracker", func(t *testing.T) {
		coretest.RunTrackerPortContract(t, func(t *testing.T) core.TrackerPort {
			trs, err := reg.Trackers()
			if err != nil || len(trs) == 0 {
				t.Fatalf("Trackers() = (%v, %v)", trs, err)
			}
			return trs[0]
		})
	})
	t.Run("workspace", func(t *testing.T) {
		coretest.RunWorkspacePortContract(t, func(t *testing.T) core.WorkspacePort {
			ws, err := reg.Workspace()
			if err != nil || ws == nil {
				t.Fatalf("Workspace() = (%v, %v)", ws, err)
			}
			return ws
		})
	})
	t.Run("reviewer", func(t *testing.T) {
		coretest.RunReviewerPortContract(t, func(t *testing.T) core.ReviewerPort {
			revs, err := reg.Reviewers()
			if err != nil || len(revs) == 0 {
				t.Fatalf("Reviewers() = (%v, %v)", revs, err)
			}
			return revs[0]
		})
	})
}

func TestSubprocessForgeToReviewerPreservesCommitVerification(t *testing.T) {
	reg := newAdapterTestRegistry(t, []core.AppBinding{
		{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
		{ID: "rev", App: "rev-app", Enabled: true, Provides: []string{"reviewer"}, Options: map[string]any{"priority": 20}},
	})
	ctx := context.Background()

	fg, err := reg.Forge()
	if err != nil || fg == nil {
		t.Fatalf("Forge() = (%v, %v)", fg, err)
	}
	revs, err := reg.Reviewers()
	if err != nil || len(revs) != 1 {
		t.Fatalf("Reviewers() = (%v, %v)", revs, err)
	}

	snap, err := fg.FetchPRSnapshot(ctx, "acme/demo", 99)
	if err != nil {
		t.Fatalf("FetchPRSnapshot: %v", err)
	}
	verdict, err := revs[0].Evaluate(ctx, snap, core.ReviewEvalContext{
		Repo:     "acme/demo",
		PRNumber: 99,
		HeadSHA:  snap.HeadSHA,
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	rawCommits, ok := verdict.Details["pr_commits"].([]any)
	if !ok || len(rawCommits) != 3 {
		t.Fatalf("reviewer pr_commits = %#v, want 3 commits", verdict.Details["pr_commits"])
	}

	c0, _ := rawCommits[0].(map[string]any)
	if got, ok := c0["verified"].(bool); !ok || !got {
		t.Errorf("pr.commits[0].verified = (%v, ok=%v), want (true, ok=true)", c0["verified"], ok)
	}
	if got, ok := c0["verification_reason"].(string); !ok || got != "valid" {
		t.Errorf("pr.commits[0].verification_reason = (%v, ok=%v), want (\"valid\", ok=true)", c0["verification_reason"], ok)
	}

	c1, _ := rawCommits[1].(map[string]any)
	if got, ok := c1["verified"].(bool); !ok || got {
		t.Errorf("pr.commits[1].verified = (%v, ok=%v), want (false, ok=true)", c1["verified"], ok)
	}
	if got, ok := c1["verification_reason"].(string); !ok || got != "unsigned" {
		t.Errorf("pr.commits[1].verification_reason = (%v, ok=%v), want (\"unsigned\", ok=true)", c1["verification_reason"], ok)
	}

	c2, _ := rawCommits[2].(map[string]any)
	if val, exists := c2["verified"]; exists {
		t.Errorf("pr.commits[2].verified present with %v, want omitted", val)
	}
	if val, exists := c2["verification_reason"]; exists {
		t.Errorf("pr.commits[2].verification_reason present with %v, want omitted", val)
	}
}

func TestSubprocessForgeCommitTreeAndMergeBase(t *testing.T) {
	reg := newAdapterTestRegistry(t, []core.AppBinding{
		{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
	})
	ctx := context.Background()

	fg, err := reg.Forge()
	if err != nil || fg == nil {
		t.Fatalf("Forge() = (%v, %v), want non-nil", fg, err)
	}

	treeSHA, err := fg.GetCommitTree(ctx, "acme/demo", "abc123")
	if err != nil || treeSHA != "tree-abc123" {
		t.Fatalf("GetCommitTree(abc123) = (%q, %v), want (%q, nil)", treeSHA, err, "tree-abc123")
	}
	fallbackTree, err := fg.GetCommitTree(ctx, "acme/demo", "fallback-sha")
	if err != nil || fallbackTree != "tree-fallback-111" {
		t.Fatalf("GetCommitTree(fallback-sha) = (%q, %v), want (%q, nil)", fallbackTree, err, "tree-fallback-111")
	}

	mergeBase, err := fg.GetMergeBase(ctx, "acme/demo", "111", "222")
	if err != nil || mergeBase != "mb-111-222" {
		t.Fatalf("GetMergeBase(111, 222) = (%q, %v), want (%q, nil)", mergeBase, err, "mb-111-222")
	}
	fallbackMB, err := fg.GetMergeBase(ctx, "acme/demo", "111", "fallback-head")
	if err != nil || fallbackMB != "mb-fallback-222" {
		t.Fatalf("GetMergeBase(111, fallback-head) = (%q, %v), want (%q, nil)", fallbackMB, err, "mb-fallback-222")
	}
}

func TestSubprocessReviewerForgeTreeAndMergeBaseCallbacks(t *testing.T) {
	reg := newAdapterTestRegistry(t, []core.AppBinding{
		{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
		{ID: "rev", App: "rev-app", Enabled: true, Provides: []string{"reviewer"}, Options: map[string]any{"callback_mode": "commit_tree_and_merge_base"}},
	})
	ctx := context.Background()

	revs, err := reg.Reviewers()
	if err != nil || len(revs) != 1 {
		t.Fatalf("Reviewers() = (%v, %v), want 1 reviewer", revs, err)
	}

	verdict, err := revs[0].Evaluate(ctx, core.PRSnapshot{Repo: "acme/demo", Number: 7, BaseSHA: "base111", HeadSHA: "head222"}, core.ReviewEvalContext{
		Repo:     "acme/demo",
		PRNumber: 7,
		HeadSHA:  "head222",
	})
	if err != nil || verdict.Status != core.ReviewerStatusClean {
		t.Fatalf("Evaluate = (%+v, %v), want CLEAN", verdict, err)
	}

	treeOK, _ := verdict.Details["tree_ok"].(map[string]any)
	if okVal, _ := treeOK["ok"].(bool); !okVal {
		t.Fatalf("host.forge_commit_tree ok = %v, want true (resp=%#v)", treeOK["ok"], treeOK)
	}
	treeRes, _ := treeOK["result"].(map[string]any)
	if got := strVal(treeRes["tree_sha"]); got != "tree-head123" {
		t.Errorf("host.forge_commit_tree result.tree_sha = %q, want %q", got, "tree-head123")
	}

	mbOK, _ := verdict.Details["mb_ok"].(map[string]any)
	if okVal, _ := mbOK["ok"].(bool); !okVal {
		t.Fatalf("host.forge_merge_base ok = %v, want true (resp=%#v)", mbOK["ok"], mbOK)
	}
	mbRes, _ := mbOK["result"].(map[string]any)
	if got := strVal(mbRes["merge_base_sha"]); got != "mb-base111-head222" {
		t.Errorf("host.forge_merge_base result.merge_base_sha = %q, want %q", got, "mb-base111-head222")
	}

	for _, key := range []string{"tree_missing_sha", "mb_missing_head", "mb_missing_base"} {
		resp, _ := verdict.Details[key].(map[string]any)
		if okVal, _ := resp["ok"].(bool); okVal {
			t.Errorf("%s ok = true, want false", key)
			continue
		}
		errObj, _ := resp["error"].(map[string]any)
		if code := strVal(errObj["code"]); code != "INVALID_PARAMS" {
			t.Errorf("%s error.code = %q, want INVALID_PARAMS (resp=%#v)", key, code, resp)
		}
	}
}

type emptySHAForgeStub struct{ core.ForgePort }

func (emptySHAForgeStub) GetCommitTree(_ context.Context, _, _ string) (string, error) {
	return "", nil
}
func (emptySHAForgeStub) GetMergeBase(_ context.Context, _, _, _ string) (string, error) {
	return "   ", nil
}

func TestSubprocessForgeEmptyTreeAndMergeBaseRejects(t *testing.T) {
	reg := newAdapterTestRegistry(t, []core.AppBinding{
		{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
		{ID: "rev", App: "rev-app", Enabled: true, Provides: []string{"reviewer"}, Options: map[string]any{"callback_mode": "empty_tree_and_merge_base"}},
	})
	ctx := context.Background()

	fg, err := reg.Forge()
	if err != nil || fg == nil {
		t.Fatalf("Forge() = (%v, %v), want non-nil", fg, err)
	}

	if got, err := fg.GetCommitTree(ctx, "acme/demo", "empty-result"); err == nil || got != "" {
		t.Fatalf("GetCommitTree(empty-result) = (%q, %v), want empty string with non-nil error", got, err)
	}
	if got, err := fg.GetMergeBase(ctx, "acme/demo", "111", "empty-result"); err == nil || got != "" {
		t.Fatalf("GetMergeBase(empty-result) = (%q, %v), want empty string with non-nil error", got, err)
	}

	revs, err := reg.Reviewers()
	if err != nil || len(revs) != 1 {
		t.Fatalf("Reviewers() = (%v, %v), want 1 reviewer", revs, err)
	}
	verdict, err := revs[0].Evaluate(ctx, core.PRSnapshot{Repo: "acme/demo", Number: 7, BaseSHA: "base111", HeadSHA: "head222"}, core.ReviewEvalContext{
		Repo:     "acme/demo",
		PRNumber: 7,
		HeadSHA:  "head222",
	})
	if err != nil || verdict.Status != core.ReviewerStatusClean {
		t.Fatalf("Evaluate = (%+v, %v), want CLEAN", verdict, err)
	}

	for _, key := range []string{"tree_empty", "mb_empty"} {
		resp, _ := verdict.Details[key].(map[string]any)
		if okVal, _ := resp["ok"].(bool); okVal {
			t.Errorf("%s ok = true, want false (resp=%#v)", key, resp)
			continue
		}
		errObj, _ := resp["error"].(map[string]any)
		if code := strVal(errObj["code"]); code != "APP_ERROR" {
			t.Errorf("%s error.code = %q, want APP_ERROR (resp=%#v)", key, code, resp)
		}
	}

	cb := forgeReviewerCallback(emptySHAForgeStub{}, "acme/demo")
	if _, err := cb(ctx, "host.forge_commit_tree", kv{"sha": "abc123"}); err == nil {
		t.Errorf("forgeReviewerCallback(host.forge_commit_tree) with empty forge result returned nil error")
	}
	if _, err := cb(ctx, "host.forge_merge_base", kv{"base_oid": "111", "head_oid": "222"}); err == nil {
		t.Errorf("forgeReviewerCallback(host.forge_merge_base) with empty forge result returned nil error")
	}
}

func TestSubprocessBranchForgePortAndCallbacks(t *testing.T) {
	reg := newAdapterTestRegistry(t, []core.AppBinding{
		{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
		{ID: "hk", App: "hk-app", Enabled: true, Provides: []string{"hooks"}},
	})
	ctx := context.Background()

	fg, err := reg.Forge()
	if err != nil || fg == nil {
		t.Fatalf("Forge() = (%v, %v), want non-nil", fg, err)
	}
	bf, ok := fg.(core.BranchForgePort)
	if !ok {
		t.Fatalf("Forge() %T does not implement core.BranchForgePort", fg)
	}

	// EnsureRemoteBranch with base_oid and empty from_ref.
	refRes, err := bf.EnsureRemoteBranch(ctx, "acme/demo", "stage/1", "", "deadbeef", true)
	if err != nil || refRes.Branch != "stage/1" || refRes.SHA != "deadbeef" || !refRes.Created {
		t.Fatalf("EnsureRemoteBranch(base_oid) = (%+v, %v)", refRes, err)
	}

	// CompareRefs preserves Truncated: true and commit metadata.
	cmpRes, err := bf.CompareRefs(ctx, "acme/demo", "main", "stage/1")
	if err != nil || !cmpRes.Truncated || cmpRes.Status != "ahead" || cmpRes.AheadBy != 2 || cmpRes.BehindBy != 1 || cmpRes.MergeBaseSHA != "mb111" || len(cmpRes.Commits) != 1 || cmpRes.Commits[0].SHA != "c1" {
		t.Fatalf("CompareRefs = (%+v, %v)", cmpRes, err)
	}

	// MergeBranch conflict result.
	mrgRes, err := bf.MergeBranch(ctx, "acme/demo", "stage/1", "conflict", "sync")
	if err != nil || mrgRes.Status != "conflict" || !mrgRes.Conflict {
		t.Fatalf("MergeBranch(conflict) = (%+v, %v)", mrgRes, err)
	}

	// CreatePROptions supports html_url fallback and prefers url when present.
	prFallback, err := bf.CreatePROptions(ctx, "acme/demo", "html-url-only", "main", "Rollup", "body", true)
	if err != nil || prFallback.Number != 43 || prFallback.URL != "https://example.test/pr/43" {
		t.Fatalf("CreatePROptions(html-url-only) = (%+v, %v)", prFallback, err)
	}
	prDirect, err := bf.CreatePROptions(ctx, "acme/demo", "direct-url", "main", "Rollup", "body", false)
	if err != nil || prDirect.Number != 44 || prDirect.URL != "https://example.test/pr/44" {
		t.Fatalf("CreatePROptions(direct-url) = (%+v, %v)", prDirect, err)
	}
	for _, head := range []string{"empty-result", "invalid-number"} {
		got, err := bf.CreatePROptions(ctx, "acme/demo", head, "main", "Rollup", "body", false)
		var he *AppHostError
		if !errors.As(err, &he) || he.Code != "APP_ERROR" || got.Number != 0 {
			t.Errorf("CreatePROptions(%s) = (%+v, %v), want APP_ERROR", head, got, err)
		}
	}

	// DeleteBranch preserves AlreadyAbsent: true.
	delRes, err := bf.DeleteBranch(ctx, "acme/demo", "already-gone")
	if err != nil || delRes.Deleted || !delRes.AlreadyAbsent {
		t.Fatalf("DeleteBranch(already-gone) = (%+v, %v)", delRes, err)
	}

	// METHOD_NOT_FOUND translates to UNSUPPORTED_OPERATION on all 4 BranchForge RPCs.
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"EnsureRemoteBranch", func() error { _, err := bf.EnsureRemoteBranch(ctx, "acme/demo", "unsupported", "main", "", false); return err }},
		{"CompareRefs", func() error { _, err := bf.CompareRefs(ctx, "acme/demo", "main", "unsupported"); return err }},
		{"MergeBranch", func() error { _, err := bf.MergeBranch(ctx, "acme/demo", "stage/1", "unsupported", ""); return err }},
		{"DeleteBranch", func() error { _, err := bf.DeleteBranch(ctx, "acme/demo", "unsupported"); return err }},
	} {
		err := tc.call()
		var he *AppHostError
		if !errors.As(err, &he) || he.Code != "UNSUPPORTED_OPERATION" {
			t.Errorf("%s METHOD_NOT_FOUND err = %v, want AppHostError{Code: UNSUPPORTED_OPERATION}", tc.name, err)
		}
	}

	// Hook callbacks through subprocess (verifies allowedHostCallbacks + buildHookCallback).
	resolver := reg.ActionResolver()
	branchAct, err := resolver("hk-app", "branch_cb")
	if err != nil {
		t.Fatalf("resolve branch_cb: %v", err)
	}

	runCB := func(readOnly bool, method string, params kv) core.HookOutcome {
		t.Helper()
		out, err := branchAct.Fn(ctx, core.StageHookEvent{
			Stage: "merge", When: "after", Repo: "acme/demo", ReadOnly: readOnly, Forge: fg,
			Options: kv{"cb_method": method, "cb_params": params},
		})
		if err != nil {
			t.Fatalf("branch_cb(%s, ro=%v) err: %v", method, readOnly, err)
		}
		return out
	}

	// ReadOnly allows host.forge_compare_refs.
	roCmp := runCB(true, "host.forge_compare_refs", kv{"base_ref": "main", "head_ref": "stage/1"})
	if roCmp.Decision != core.HookDecisionContinue {
		t.Fatalf("ReadOnly host.forge_compare_refs = %+v, want continue", roCmp)
	}
	var cmpDecoded core.RefCompareResult
	if err := json.Unmarshal([]byte(roCmp.Reason), &cmpDecoded); err != nil || !cmpDecoded.Truncated {
		t.Fatalf("ReadOnly host.forge_compare_refs decoded = (%+v, %v), want Truncated=true", cmpDecoded, err)
	}

	// ReadOnly rejects all 4 mutating callbacks with FORBIDDEN_CALLBACK.
	for _, tc := range []struct {
		method string
		params kv
	}{
		{"host.forge_ensure_remote_branch", kv{"branch": "stage/1", "base_oid": "deadbeef"}},
		{"host.forge_merge_branch", kv{"base": "stage/1", "head": "main"}},
		{"host.forge_create_pr", kv{"head": "html-url-only", "base": "main", "title": "Rollup"}},
		{"host.forge_delete_branch", kv{"branch": "already-gone"}},
	} {
		out := runCB(true, tc.method, tc.params)
		if out.Decision != core.HookDecisionTighten || out.Reason != "FORBIDDEN_CALLBACK" {
			t.Errorf("ReadOnly %s = %+v, want FORBIDDEN_CALLBACK", tc.method, out)
		}
	}

	// RW allows mutating callbacks and preserves base_oid, html_url fallback, and already_absent.
	rwEnsure := runCB(false, "host.forge_ensure_remote_branch", kv{"branch": "stage/1", "base_oid": "deadbeef", "fail_if_exists": true})
	if rwEnsure.Decision != core.HookDecisionContinue {
		t.Fatalf("RW host.forge_ensure_remote_branch = %+v, want continue", rwEnsure)
	}
	var ensureDecoded core.BranchRefResult
	if err := json.Unmarshal([]byte(rwEnsure.Reason), &ensureDecoded); err != nil || ensureDecoded.SHA != "deadbeef" || !ensureDecoded.Created {
		t.Fatalf("RW host.forge_ensure_remote_branch decoded = (%+v, %v)", ensureDecoded, err)
	}

	rwMerge := runCB(false, "host.forge_merge_branch", kv{"base": "stage/1", "head": "main", "commit_message": "sync"})
	if rwMerge.Decision != core.HookDecisionContinue {
		t.Fatalf("RW host.forge_merge_branch = %+v, want continue", rwMerge)
	}

	rwPR := runCB(false, "host.forge_create_pr", kv{"head": "html-url-only", "base": "main", "title": "Rollup", "body": "b", "draft": true})
	if rwPR.Decision != core.HookDecisionContinue {
		t.Fatalf("RW host.forge_create_pr = %+v, want continue", rwPR)
	}
	var prDecoded core.PRCreateResult
	if err := json.Unmarshal([]byte(rwPR.Reason), &prDecoded); err != nil || prDecoded.Number != 43 || prDecoded.URL != "https://example.test/pr/43" {
		t.Fatalf("RW host.forge_create_pr decoded = (%+v, %v)", prDecoded, err)
	}

	rwDel := runCB(false, "host.forge_delete_branch", kv{"branch": "already-gone"})
	if rwDel.Decision != core.HookDecisionContinue {
		t.Fatalf("RW host.forge_delete_branch = %+v, want continue", rwDel)
	}
	var delDecoded core.BranchDeleteResult
	if err := json.Unmarshal([]byte(rwDel.Reason), &delDecoded); err != nil || !delDecoded.AlreadyAbsent {
		t.Fatalf("RW host.forge_delete_branch decoded = (%+v, %v)", delDecoded, err)
	}

	// from_ref == "" && base_oid == "" returns INVALID_PARAMS.
	badEnsure := runCB(false, "host.forge_ensure_remote_branch", kv{"branch": "stage/1"})
	if badEnsure.Decision != core.HookDecisionTighten || badEnsure.Reason != "INVALID_PARAMS" {
		t.Errorf("host.forge_ensure_remote_branch with empty from_ref and base_oid = %+v, want INVALID_PARAMS", badEnsure)
	}

	// host.forge_create_pr rejects missing or invalid PR number with APP_ERROR.
	for _, head := range []string{"empty-result", "invalid-number"} {
		badPR := runCB(false, "host.forge_create_pr", kv{"head": head, "base": "main", "title": "Rollup", "body": "b"})
		if badPR.Decision != core.HookDecisionTighten || badPR.Reason != "APP_ERROR" {
			t.Errorf("host.forge_create_pr(%s) = %+v, want APP_ERROR", head, badPR)
		}
	}
}
