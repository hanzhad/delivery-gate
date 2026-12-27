package sdk

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type (
	HandlerFunc   func(context.Context, map[string]any) (any, error)
	ServeOption   func(*serveConfig)
	serveConfig   struct{ extra map[string]HandlerFunc }
	hostCaller    func(context.Context, string, map[string]any) (any, error)
	hostCallerKey struct{}
	rpcFrame      struct {
		APIVersion int            `json:"api_version"`
		ID         any            `json:"id"`
		Method     string         `json:"method,omitempty"`
		Params     map[string]any `json:"params,omitempty"`
		OK         bool           `json:"ok,omitempty"`
		Result     any            `json:"result,omitempty"`
		Error      *Error         `json:"error,omitempty"`
	}
)

func WithExtraHandler(method string, fn HandlerFunc) ServeOption {
	return func(c *serveConfig) {
		if c.extra == nil {
			c.extra = map[string]HandlerFunc{}
		}
		c.extra[method] = fn
	}
}

func CallHost(ctx context.Context, method string, params map[string]any) (any, error) {
	if fn, _ := ctx.Value(hostCallerKey{}).(hostCaller); fn != nil {
		return fn(ctx, method, params)
	}
	return nil, ErrBlockedInfra("host callback channel unavailable")
}

func callHostSlice[T any](ctx context.Context, method string, params map[string]any, key string) ([]T, error) {
	raw, err := CallHost(ctx, method, params)
	if err != nil {
		return nil, err
	}
	if m, ok := raw.(map[string]any); ok {
		if v, ok := m[key]; ok {
			raw = v
		}
	}
	b, err := json.Marshal(raw)
	var out []T
	if err != nil {
		return nil, err
	}
	return out, json.Unmarshal(b, &out)
}

func CallForgeCompare(ctx context.Context, repo, baseOID, headOID string) ([]ChangedFile, error) {
	return callHostSlice[ChangedFile](ctx, "host.forge_compare", map[string]any{"repo": repo, "base_oid": baseOID, "head_oid": headOID}, "files")
}
func CallForgeCommitTree(ctx context.Context, repo, sha string) (string, error) {
	raw, err := CallHost(ctx, "host.forge_commit_tree", map[string]any{"repo": repo, "sha": sha})
	if err != nil {
		return "", err
	}
	if m, ok := raw.(map[string]any); ok {
		if s, ok := m["tree_sha"].(string); ok {
			return s, nil
		}
	}
	return "", ErrBlockedInfra("host.forge_commit_tree returned invalid tree_sha")
}
func CallForgeMergeBase(ctx context.Context, repo, baseOID, headOID string) (string, error) {
	raw, err := CallHost(ctx, "host.forge_merge_base", map[string]any{"repo": repo, "base_oid": baseOID, "head_oid": headOID})
	if err != nil {
		return "", err
	}
	if m, ok := raw.(map[string]any); ok {
		if s, ok := m["merge_base_sha"].(string); ok {
			return s, nil
		}
	}
	return "", ErrBlockedInfra("host.forge_merge_base returned invalid merge_base_sha")
}
func callHostDecode[T any](ctx context.Context, method string, params map[string]any) (T, error) {
	var out T
	raw, err := CallHost(ctx, method, params)
	if err != nil {
		return out, err
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}

func CallForgeAssign(ctx context.Context, repo string, pr int, assignees []string) error {
	_, err := CallHost(ctx, "host.forge_assign", map[string]any{"repo": repo, "pr_number": pr, "assignees": assignees})
	return err
}
func CallForgeEnsureRemoteBranch(ctx context.Context, repo, branch, fromRef, baseOID string, failIfExists bool) (BranchRefResult, error) {
	return callHostDecode[BranchRefResult](ctx, "host.forge_ensure_remote_branch", map[string]any{
		"repo": repo, "branch": branch, "from_ref": fromRef, "base_oid": baseOID, "fail_if_exists": failIfExists,
	})
}
func CallForgeCompareRefs(ctx context.Context, repo, baseRef, headRef string) (RefCompareResult, error) {
	return callHostDecode[RefCompareResult](ctx, "host.forge_compare_refs", map[string]any{
		"repo": repo, "base_ref": baseRef, "head_ref": headRef,
	})
}
func CallForgeMergeBranch(ctx context.Context, repo, base, head, commitMessage string) (BranchMergeResult, error) {
	return callHostDecode[BranchMergeResult](ctx, "host.forge_merge_branch", map[string]any{
		"repo": repo, "base": base, "head": head, "commit_message": commitMessage,
	})
}
func CallForgeCreatePR(ctx context.Context, repo, head, base, title, body string, draft bool) (PRCreateResult, error) {
	return callHostDecode[PRCreateResult](ctx, "host.forge_create_pr", map[string]any{
		"repo": repo, "head": head, "base": base, "title": title, "body": body, "draft": draft,
	})
}
func CallForgeDeleteBranch(ctx context.Context, repo, branch string) (BranchDeleteResult, error) {
	return callHostDecode[BranchDeleteResult](ctx, "host.forge_delete_branch", map[string]any{
		"repo": repo, "branch": branch,
	})
}
func CallWorkspaceCompare(ctx context.Context, wid, baseOID, headOID string) ([]ChangedFile, error) {
	return callHostSlice[ChangedFile](ctx, "host.workspace_compare", map[string]any{"workspace_id": wid, "base_oid": baseOID, "head_oid": headOID}, "files")
}
func CallWorkspaceCommitLog(ctx context.Context, wid, baseRef string) ([]CommitInfo, error) {
	return callHostSlice[CommitInfo](ctx, "host.workspace_commit_log", map[string]any{"workspace_id": wid, "base_ref": baseRef}, "commits")
}

func EvalStopLeases(params map[string]any, stateDir string) GuardResult {
	open := map[string]bool{}
	if events, ok := params["events"].([]any); ok {
		for _, raw := range events {
			ev, _ := raw.(map[string]any)
			wid, _ := ev["workspace_id"].(string)
			act, _ := ev["action"].(string)
			if wid != "" && (act == "acquire" || act == "resume") {
				open[wid] = true
			} else if act == "park" || act == "release" {
				delete(open, wid)
			}
		}
	}
	if len(open) == 0 {
		return GuardAllowResult("no open workspace leases")
	}
	ids := make([]string, 0, len(open))
	for wid := range open {
		ids = append(ids, wid)
	}
	sort.Strings(ids)
	maxR, _ := params["max_retries"].(int)
	if f, ok := params["max_retries"].(float64); ok {
		maxR = int(f)
	}
	if stateDir != "" && maxR > 0 {
		sid, _ := params["session_id"].(string)
		sha, _ := params["head_sha"].(string)
		sum := sha256.Sum256([]byte(sid + "|" + sha))
		path := filepath.Join(stateDir, "stop-retries-"+hex.EncodeToString(sum[:12])+".json")
		var st struct{ Count int `json:"count"` }
		if b, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(b, &st)
		}
		if st.Count >= maxR {
			return GuardAllowResult("stop retry limit reached")
		}
		st.Count++
		if os.MkdirAll(stateDir, 0o755) == nil {
			if b, err := json.Marshal(st); err == nil {
				_ = os.WriteFile(path, b, 0o600)
			}
		}
	}
	return GuardDenyResult("open workspace leases must be parked or released: " + strings.Join(ids, ", "))
}

func wrapKey[T any](k string, fn func(context.Context, map[string]any) (T, error)) HandlerFunc {
	return func(c context.Context, p map[string]any) (any, error) { v, e := fn(c, p); return map[string]any{k: v}, e }
}
func wrapOK(fn func(context.Context, map[string]any) error) HandlerFunc {
	return func(c context.Context, p map[string]any) (any, error) { return map[string]any{"ok": true}, fn(c, p) }
}
func wrapRes[T any](fn func(context.Context, map[string]any) (T, error)) HandlerFunc {
	return func(c context.Context, p map[string]any) (any, error) { return fn(c, p) }
}
func wrapTyped[Req, Resp any](fn func(context.Context, Req) (Resp, error)) HandlerFunc {
	return func(c context.Context, p map[string]any) (any, error) {
		var req Req
		if p != nil {
			if b, err := json.Marshal(p); err != nil || json.Unmarshal(b, &req) != nil {
				return nil, ErrInvalidParams("invalid params")
			}
		}
		return fn(c, req)
	}
}

func inspectApp(app any, meta AppMeta, extra map[string]HandlerFunc) ([]string, []string, map[string]HandlerFunc, error) {
	if app == nil {
		return nil, nil, nil, errors.New("sdk: app must not be nil")
	}
	provides, caps, h := []string{}, []string{}, map[string]HandlerFunc{}
	fg, isForge := app.(Forge)
	if isForge {
		provides = append(provides, "forge")
		h["forge.fetch_pr_snapshot"], h["forge.compare_commits"], h["forge.create_pr"] = fg.FetchPRSnapshot, wrapKey("files", fg.CompareCommits), fg.CreatePR
		h["forge.assign_pr"], h["forge.post_comment"], h["forge.squash_merge"] = wrapOK(fg.AssignPR), wrapOK(fg.PostComment), wrapRes(fg.SquashMerge)
	}
	if cg, ok := app.(CommitGraphForge); ok {
		h["forge.get_commit_tree"] = wrapKey("tree_sha", cg.GetCommitTree)
		h["forge.get_merge_base"] = wrapKey("merge_base_sha", cg.GetMergeBase)
	}
	if bf, ok := app.(BranchForge); ok {
		if !isForge {
			return nil, nil, nil, errors.New("sdk: BranchForge requires parent Forge role")
		}
		h["forge.ensure_remote_branch"], h["forge.compare_refs"] = wrapRes(bf.EnsureRemoteBranch), wrapRes(bf.CompareRefs)
		h["forge.merge_branch"], h["forge.delete_branch"] = wrapRes(bf.MergeBranch), wrapRes(bf.DeleteBranch)
	}
	if ws, ok := app.(Workspace); ok {
		provides = append(provides, "workspace")
		h["workspace.acquire"], h["workspace.resume"], h["workspace.park"] = wrapRes(ws.Acquire), wrapRes(ws.Resume), wrapRes(ws.Park)
		h["workspace.status"], h["workspace.verify_session_lease"] = wrapKey("workspaces", ws.Status), wrapKey("valid", ws.VerifySessionLease)
		h["workspace.exec"], h["workspace.fs_diff"], h["workspace.release"] = wrapRes(ws.Exec), wrapRes(ws.FSDiff), wrapOK(ws.Release)
		h["workspace.commit_log"], h["workspace.compare_commits"], h["workspace.writable_roots"] = wrapKey("commits", ws.CommitLog), wrapKey("files", ws.CompareCommits), wrapKey("writable_roots", ws.WritableRoots)
	}
	if pc, ok := app.(ProjectCloneWorkspace); ok {
		h["workspace.project_clone"] = pc.ProjectClone
	}
	tr, isTracker := app.(Tracker)
	if isTracker {
		provides = append(provides, "tracker")
		h["tracker.health"], h["tracker.extract_refs"], h["tracker.validate_open"], h["tracker.get_tickets"] = wrapRes(tr.Health), wrapKey("refs", tr.ExtractRefs), wrapRes(tr.ValidateOpen), wrapRes(tr.GetTickets)
	}
	rv, isReviewer := app.(Reviewer)
	if isReviewer {
		provides, h["reviewer.health"], h["reviewer.evaluate"] = append(provides, "reviewer"), wrapRes(rv.Health), wrapRes(rv.Evaluate)
	}
	if hk, ok := app.(Hooks); ok {
		provides = append(provides, "hooks")
		h["action.describe"] = func(context.Context, map[string]any) (any, error) { return map[string]any{"actions": meta.Actions}, nil }
		h["action.run"] = func(c context.Context, p map[string]any) (any, error) { act, _ := p["action"].(string); return hk.RunAction(c, act, p) }
	}
	if gd, ok := app.(Guard); ok {
		provides, h["guard.eval"] = append(provides, "guard"), wrapRes(gd.Eval)
	}
	if sg, ok := app.(StopGuard); ok {
		h["guard.stop"] = wrapRes(sg.Stop)
	}
	hr, isHarness := app.(Harness)
	if isHarness {
		provides = append(provides, "harness")
		h["harness.install"], h["harness.uninstall"], h["harness.status"] = hr.Install, hr.Uninstall, hr.Status
		h["harness.sync_rules"] = func(c context.Context, p map[string]any) (any, error) {
			if scope, _ := p["scope"].(string); scope == "global" {
				if gr, ok := app.(GlobalRulesHarness); ok {
					return gr.SyncGlobalRules(c, p)
				}
				return nil, ErrUnsupportedCapability(CapGlobalRulesSync)
			}
			return hr.SyncRules(c, p)
		}
	}
	_, isGR := app.(GlobalRulesHarness)
	st, isST := app.(SessionTranscriptHarness)
	ss, isSS := app.(SessionSpawnHarness)
	ps, isPS := app.(PlanSyncTracker)
	dc, isDC := app.(DiffCheckReviewer)
	for _, spec := range []struct {
		has, base bool
		cap, meth string
		fn        HandlerFunc
	}{
		{isGR, isHarness, CapGlobalRulesSync, "", nil},
		{isST, isHarness, CapSessionTranscript, "harness.session_transcript", func(c context.Context, p map[string]any) (any, error) { return wrapTyped(st.SessionTranscript)(c, p) }},
		{isSS, isHarness, CapSessionSpawn, "harness.session_spawn", func(c context.Context, p map[string]any) (any, error) { return wrapTyped(ss.SessionSpawn)(c, p) }},
		{isPS, isTracker, CapPlanSync, "tracker.ensure_plan_tickets", func(c context.Context, p map[string]any) (any, error) { return ps.EnsurePlanTickets(c, p) }},
		{isDC, isReviewer, CapDiffCheck, "reviewer.diff_check", func(c context.Context, p map[string]any) (any, error) { return dc.DiffCheck(c, p) }},
	} {
		if spec.has && !spec.base {
			return nil, nil, nil, errors.New("sdk: capability " + spec.cap + " requires parent base role")
		}
		if spec.has {
			caps = append(caps, spec.cap)
			if spec.meth != "" {
				h[spec.meth] = spec.fn
			}
		}
	}
	for m, fn := range extra {
		h[m] = fn
	}
	sort.Strings(provides)
	sort.Strings(caps)
	return provides, caps, h, nil
}

var optionalCapMethods = map[string]string{
	"harness.session_transcript": CapSessionTranscript, "harness.session_spawn": CapSessionSpawn,
	"tracker.ensure_plan_tickets": CapPlanSync, "reviewer.diff_check": CapDiffCheck,
}

func readJSONLine(r *bufio.Reader) ([]byte, error) {
	for {
		line, err := r.ReadBytes('\n')
		if s := strings.TrimSpace(string(line)); s != "" {
			return []byte(s), nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func Serve(ctx context.Context, app any, meta AppMeta, in io.Reader, out io.Writer, opts ...ServeOption) error {
	var cfg serveConfig
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	provides, caps, handlers, err := inspectApp(app, meta, cfg.extra)
	if err != nil {
		return err
	}
	write := func(fr rpcFrame) error {
		b, err := json.Marshal(fr)
		if err != nil {
			return err
		}
		_, err = out.Write(append(b, '\n'))
		return err
	}
	reader, cbSeq := bufio.NewReader(in), 0
	callCtx := context.WithValue(ctx, hostCallerKey{}, hostCaller(func(_ context.Context, method string, params map[string]any) (any, error) {
		cbSeq++
		if err := write(rpcFrame{APIVersion: APIVersion, ID: fmt.Sprintf("cb-%d", cbSeq), Method: method, Params: params}); err != nil {
			return nil, ErrBlockedInfra(err.Error())
		}
		raw, err := readJSONLine(reader)
		var resp rpcFrame
		if err != nil || json.Unmarshal(raw, &resp) != nil {
			return nil, ErrBlockedInfra("host callback decode failed")
		}
		if !resp.OK {
			if resp.Error != nil {
				return nil, resp.Error
			}
			return nil, ErrBlockedInfra("host callback failed")
		}
		return resp.Result, nil
	}))
	b, _ := json.Marshal(meta)
	initRes := map[string]any{}
	_ = json.Unmarshal(b, &initRes)
	initRes["api_version"], initRes["name"], initRes["provides"], initRes["capabilities"] = APIVersion, meta.Name, provides, caps
	for {
		raw, err := readJSONLine(reader)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		var req rpcFrame
		var fr rpcFrame
		fr.APIVersion = APIVersion
		if json.Unmarshal(raw, &req) != nil {
			fr.Error = ErrInvalidParams("invalid json")
		} else if fr.ID = req.ID; req.APIVersion != APIVersion {
			fr.Error = NewError(ErrCodeUnsupportedAPIVersion, "unsupported api_version", nil)
		} else if req.Method == "initialize" {
			if initApp, ok := app.(Initializer); ok {
				if ierr := func() (e error) {
					defer func() {
						if p := recover(); p != nil {
							e = NewError(ErrCodeInternalError, fmt.Sprintf("panic: %v", p), nil)
						}
					}()
					return initApp.Initialize(callCtx, req.Params)
				}(); ierr != nil {
					var se *Error
					if !errors.As(ierr, &se) {
						se = ErrInvalidParams(ierr.Error())
					}
					fr.Error = se
				} else {
					fr.OK, fr.Result = true, initRes
				}
			} else {
				fr.OK, fr.Result = true, initRes
			}
		} else if req.Method == "shutdown" {
			fr.OK, fr.Result = true, map[string]any{"ok": true}
			return write(fr)
		} else if fn, ok := handlers[req.Method]; !ok {
			fr.Error = ErrMethodNotFound(req.Method)
			if capName, isCap := optionalCapMethods[req.Method]; isCap {
				fr.Error = ErrUnsupportedCapability(capName)
			} else if req.Method == "harness.sync_rules" && req.Params != nil && req.Params["scope"] == "global" {
				fr.Error = ErrUnsupportedCapability(CapGlobalRulesSync)
			}
		} else if res, herr := func() (r any, e error) {
			defer func() {
				if p := recover(); p != nil {
					e = NewError(ErrCodeInternalError, fmt.Sprintf("panic: %v", p), nil)
				}
			}()
			return fn(callCtx, req.Params)
		}(); herr != nil {
			var se *Error
			if !errors.As(herr, &se) {
				se = NewError(ErrCodeInternalError, herr.Error(), nil)
			}
			fr.Error = se
		} else {
			fr.OK, fr.Result = true, res
		}
		if err := write(fr); err != nil {
			return err
		}
	}
}

func RunCLI(app any, meta AppMeta, args []string, in io.Reader, out io.Writer, opts ...ServeOption) int {
	if len(args) > 1 || (len(args) == 1 && args[0] != "--stdio") {
		return 2
	}
	if Serve(context.Background(), app, meta, in, out, opts...) != nil {
		return 1
	}
	return 0
}
