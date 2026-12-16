"""11-step gate engine, watch/merge, staging, and receipt verification."""
from __future__ import annotations
import re, time
from dataclasses import asdict, replace
from datetime import datetime, timezone
from core import models as M
from core.config import _glob_match as _bmatch, extract_pr_strengthen_directives as _pr_str, hash_session_id as _hsid, is_weakening_override as _is_wk, resolve_effective_gates as _res_g
from core.diff_policy import evaluate_diff_budget as _budget, match_glob
from core.hook_engine import HookLatticeError, StageHookEvent, dispatch_hooks, enforce_monotonic_verdict
from core.state_store import StateStoreError

LINT_RE, SHA40_RE, HEX64_RE = re.compile(r"\blint(?:er|ing)?\b", re.I), re.compile(r"^[0-9a-fA-F]{40}$"), re.compile(r"^[0-9a-f]{64}$")
MAX_INFRA_FAILURES = 6
_RV = {"ERROR": (1, "ERROR"), "BLOCKED_INFRA": (7, "BLOCKED_INFRA"), "REFUSED_SIZE": (5, "PR_TOO_LARGE"), "FINDINGS": (3, "FIX_FINDINGS"), "WAIT": (2, "WAIT_REVIEW")}
_CB_DETAILS = {
    "classification_required": ["implementation_bug", "requirements_gap"],
    "next_actions": [
        "Classify root cause: implementation_bug vs requirements_gap",
        "Require owner confirmation on requirements_gap before updating spec/task",
        "Clear breaker with delivery-gate breaker clear before resuming",
    ],
}
_iso = lambda t=None: (t or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
format_verdict = lambda v: f"{v.exit_code}|{v.status}|{int(v.allow_admin)}|{v.reason}"
_v = lambda c, s, r, **d: M.GateVerdict(c, s, False, r, d)
_fc, _er = (lambda r, **d: _v(3, "FIX_CONTRACT", r, **d)), (lambda r, **d: _v(1, "ERROR", r, **d))
_bad_st = lambda b, df, globs=(): not (s := b.strip()) or s == df or any(_bmatch(s, g) for g in (str(x).strip() for x in globs if str(x).strip()))
_is_h = lambda r: bool(getattr(r, "run_last", False))
def _is_rollup(pr, rec, df):
  if not rec or (rec.repo, rec.staging_branch, rec.default_branch) != (pr.repo, pr.head_ref, df) or not rec.verified_commits or not pr.commits: return False, 0
  ver, shas, kn, mg, n = set(rec.verified_commits), {c.sha for c in pr.commits}, {rec.initial_base_oid, *rec.verified_commits}, [], 0
  for c in pr.commits:
    if len(c.parents) <= 1:
      if c.sha not in ver: return False, 0
      n += 1
    elif c.sha in ver: kn.add(c.sha)
    else: mg.append(c)
  bok = {pr.base_sha, rec.initial_base_oid}
  while mg:
    nxt = [c for c in mg if len(c.parents) != 2 or not any(p in kn and q in bok and q not in shas for p, q in (c.parents, c.parents[::-1]))]
    if len(nxt) == len(mg): return False, 0
    kn.update(c.sha for c in mg if c not in nxt); mg = nxt
  return n >= 1, n
def _cst(st, c): s, k = (st or "").lower(), (c or "").lower(); return "pending" if s not in ("completed", "complete") or not k else ("success" if k == "success" else "skipped" if k in ("skipped", "neutral") else "failed")
_ci_v = lambda st, l: _v(3, "FIX_CI", f"{l} fail") if "failed" in st else _v(2, "WAIT_CI", f"{l} wait") if "pending" in st else (None if "success" in st else _v(3, "FIX_CI", "ci: no successful check" if l == "CI" else "lint: no matching check"))
def _eval_ci(chks, ci, lint, lchk):
  if ci and (v := _ci_v([_cst(c.status, c.conclusion) for c in chks], "CI")): return v
  if not lint: return None
  t = lchk.strip().lower() if lchk else None; hit = (lambda n: n.strip().lower() == t) if t else (lambda n: bool(LINT_RE.search(n)))
  return _ci_v([_cst(c.status, c.conclusion) for c in chks if hit(c.name)] + [_cst(str(s.get("status") or ("completed" if s.get("conclusion") else "in_progress")), None if s.get("conclusion") is None else str(s.get("conclusion"))) for c in chks for s in c.steps if hit(str(s.get("name", "")))], "lint")
def _pglobs(exp, fg, cfg, eff=None):
  a, o = getattr(fg, "protected_path_globs", ()), cfg.forge.options
  gp = getattr(eff if eff is not None else cfg.gates, "protected_path_globs", ())
  return tuple(dict.fromkeys(g for s in (exp, (a() if callable(a) else a) or (), gp, o.get("protected_path_globs", ())) for g in s if isinstance(g, str) and g))
def _audit_rcpt(fg, st, pr, status, v, ts, oid=None):
  for o in v.details.get("weakening_overrides", ()):
    b = f"<!-- gate-override-audit --> Applied override {o['id']} ({','.join(sorted(o.get('gates', {})))}): {o['reason']}"
    if not any(b in c.body for c in pr.comments): fg.post_comment(pr.repo, pr.number, b)
  d = v.details; st.save_receipt(M.GateReceipt(1, True, status, pr.repo, pr.number, pr.head_sha, pr.base_ref, oid, d.get("override_id"), d.get("override_session_sha256"), _iso(ts)))
_bad_prs = lambda fg, r, br, df: next((f"{br}->{o.base_ref}" for o in fg.find_open_prs_by_head(r, br) if o.state.upper() == "OPEN" and o.base_ref != df), None)
def _st_reg(st, fg, r, br, df, globs=()):
  if _bad_st(br, df, globs): return None, f"bad '{br}'"
  if not (rec := st.read_staging(r, br)) or rec.default_branch != df: return None, f"unregistered '{br}'"
  return (None, bad) if (fg and (bad := _bad_prs(fg, r, br, df))) else (rec, None)
_SETTLED_EVALS: dict[tuple[int, str, int, str], Any] = {}
def _hook_ev(stage, when, pr, config, *, forge=None, workspace=None, session_id=None, workspace_id="", task_id=None, read_only=True, verdict=None):
  return StageHookEvent(stage=stage, when=when, repo=pr.repo, project_root=config.project_root, workspace_id=workspace_id or "", branch=pr.head_ref, base_branch=pr.base_ref, pr_number=pr.number, head_sha=pr.head_sha, task_id=task_id or "", session_id=session_id or "", read_only=read_only, verdict=verdict, workspace=workspace, forge=forge, pr=pr)
def _apply_hook_res(res_v, dr, *, preserve_status=False):
  if not dr.ok:
    return replace(res_v, details={**res_v.details, "hook_error": dr.error}) if res_v is not None and (preserve_status or res_v.exit_code != 0) else _er(dr.error)
  if dr.outcome.decision == "tighten" and dr.outcome.verdict is not None:
    cand = dr.outcome.verdict
    if res_v is None: res_v = cand
    else:
      try:
        nv = enforce_monotonic_verdict(res_v, cand)
        res_v = replace(nv, details={**nv.details, **res_v.details})
      except HookLatticeError:
        res_v = replace(res_v, details={**res_v.details, "hook_lattice_rejections": [*res_v.details.get("hook_lattice_rejections", ()), "lattice"]})
  if dr.rejected and res_v is not None:
    res_v = replace(res_v, details={**res_v.details, "hook_lattice_rejections": list(dr.rejected)})
  return res_v
def decide_pr_gate(pr, config, *, forge, state, trackers=(), reviewers=(), workspace=None, staging_base=None, session_id=None, workspace_id="", task_id=None, protected_path_globs=(), read_only=True, now=None, action_resolver=None, _run_hooks=True, _confirm_owner=False):
  ar = action_resolver if (_run_hooks and config.hooks) else None
  if _run_hooks and config.hooks:
    dr0 = dispatch_hooks(config.hooks, _hook_ev("gate_evaluate", "before", pr, config, forge=forge, workspace=workspace, session_id=session_id, workspace_id=workspace_id, task_id=task_id, read_only=read_only), action_resolver=ar)
    if not dr0.ok or dr0.outcome.decision == "tighten": return _apply_hook_res(None, dr0)
  v = _decide_core(pr, config, forge=forge, state=state, trackers=trackers, reviewers=reviewers, workspace=workspace, staging_base=staging_base, session_id=session_id, workspace_id=workspace_id, task_id=task_id, protected_path_globs=protected_path_globs, read_only=read_only, now=now, confirm_owner=_confirm_owner)
  if _run_hooks and config.hooks:
    dr1 = dispatch_hooks(config.hooks, _hook_ev("gate_evaluate", "after", pr, config, forge=forge, workspace=workspace, session_id=session_id, workspace_id=workspace_id, task_id=task_id, read_only=read_only, verdict=v), action_resolver=ar, base_verdict=v)
    v = _apply_hook_res(v, dr1)
  return v
def _decide_core(pr, config, *, forge, state, trackers=(), reviewers=(), workspace=None, staging_base=None, session_id=None, workspace_id="", task_id=None, protected_path_globs=(), read_only=True, now=None, confirm_owner=False):
  ts, df, r, n, sha, hr, br = now or datetime.now(timezone.utc), config.forge.default_branch, pr.repo, pr.number, pr.head_sha, pr.head_ref, pr.base_ref
  try:
    mg = (pr.mergeable or "").upper()
    if pr.state.upper() != "OPEN": return _v(3, "NOT_OPEN", pr.state)
    if pr.is_draft: return _v(3, "DRAFT", "draft")
    if mg in ("CONFLICTING", "DIRTY"): return _v(3, "FIX_CONFLICTS", "conflicts")
    if mg not in ("MERGEABLE", "CLEAN"): return _v(2, "WAIT_MERGEABLE", mg or "UNKNOWN")
    ext = [(tr, ref) for tr in trackers for ref in tr.extract_refs(f"{pr.title}\n{pr.body}")]
    tids = {ref.key for _, ref in ext} | ({task_id} if task_id else set())
    if cb := state.find_circuit_breaker(repo=r, pr=n, branch=hr, workspace_id=workspace_id or None, task_ids=tids): return _v(5, "CIRCUIT_BREAKER", f"pr={cb.pr}", circuit_breaker=asdict(cb), **_CB_DETAILS)
    rollup, slices = False, 0
    if staging_base is None:
      if br != df: return _fc("base!=default")
      rollup, slices = _is_rollup(pr, state.read_staging(r, hr), df)
    else:
      if br != staging_base: return _fc("base!=staging")
      if se := _st_reg(state, forge, r, staging_base, df, config.gates.protected_branch_globs)[1]: return _fc(se)
    if pr.files_status != "ok": return _er(f"files={pr.files_status}")
    paths, ot = [f.path for f in pr.changed_files], {o.scope["task"] for o in config.overrides if "task" in o.scope}
    eff, meta = _res_g(config, changed_files=paths, pr_number=n, task_id=next((t for t in sorted(tids) if t in ot), task_id or next(iter(sorted(tids)), None)), session_id=session_id, head_ref=hr, workspace=workspace, now=ts)
    wk = [o for o in meta["applied_overrides"] if _is_wk(o["gates"], config.gates)]
    cm = {"is_rollup": rollup, "weakening_overrides": wk, "override_id": wk[0]["id"] if wk else None, "override_session_sha256": wk[0].get("session_sha256") if wk else None, **meta}
    ret, fc = (lambda c, s, m, **kw: _v(c, s, m, **cm, **kw)), (lambda m: _v(3, "FIX_CONTRACT", m, **cm))
    vtask = task_id or (ext[0][1].key if ext else "")
    if eff.task_required:
      if not trackers or not ext: return fc("no task")
      if not (vr := next((ref for tr, ref in ext if tr.validate_open(ref).valid), None)): return fc("no OPEN task")
      vtask = vr.key
    if not rollup and (bg := _budget(pr.changed_files, eff.size)).exceeded_bucket: return ret(5, "PR_TOO_LARGE", bg.exceeded_bucket, diff_budget=asdict(bg))
    if cv := _eval_ci([c for c in pr.checks if eff.allow_commit_status or not c.is_commit_status], eff.ci_required, eff.linter_required, eff.lint_check): return replace(cv, details={**cm, **cv.details})
    fcs, causes, ctx = set(), [], M.ReviewEvalContext(r, n, sha, eff.docs_only, rollup, config, base_sha=pr.base_sha, effective_size=eff.size)
    for rev in [x for x in reviewers if not _is_h(x)] + [x for x in reviewers if _is_h(x)]:
      if rollup and not _is_h(rev) and (mk := rev.format_rollup_bypass_marker(sha, slices)) is not None:
        if not read_only and not any(mk in c.body for c in pr.comments): forge.post_comment(r, n, mk)
        continue
      rv = rev.evaluate(pr, ctx)
      if bool(getattr(rev, "counts_toward_breaker", True)):
        fcs |= set(rv.finding_commits) | ({sha} if rv.status == "FINDINGS" else set())
        if len(fcs) > eff.max_review_rejections:
          rec = M.CircuitBreakerRecord(1, r, n, hr, workspace_id, vtask, _hsid(session_id) if session_id else "", len(fcs), _iso(ts))
          parked = False
          if not read_only:
            state.save_circuit_breaker(rec)
            if workspace is not None and workspace_id:
              try:
                workspace.park(config.project_root, workspace_id, session_id or "delivery-gate", reason=f"CIRCUIT_BREAKER: pr={n} ({len(fcs)} finding commits)")
                parked = True
              except Exception:  # noqa: BLE001
                parked = False
          return ret(5, "CIRCUIT_BREAKER", f"{len(fcs)} commits", circuit_breaker=asdict(rec), workspace_parked=parked, **_CB_DETAILS)
      if rv.status in _RV: return ret(*_RV[rv.status], rv.reason)
      if rv.status == "NEEDS_OWNER": causes.append(("reviewer_owner", rv.reason))
    if h := next((p for g in _pglobs(protected_path_globs, forge, config, eff) for p in paths if match_glob(p, g)), None): causes.append(("protected_paths", f"protected:{h}"))
    rol = {x.strip().lower() for x in getattr(eff, "require_owner_labels", ()) if str(x).strip()}
    if hits := sorted(rol & {l.strip().lower() for l in pr.labels}): causes.append(("no_review_label", ",".join(hits)))
    rd = (pr.review_decision or "").strip().upper()
    if rd == "ERROR": return ret(1, "ERROR", "review_decision=error")
    aom = False
    if rd == "REVIEW_REQUIRED":
      if not config.forge.options.get("approve_on_merge", False):
        causes.append(("review_required", "review_required"))
      elif not causes:
        ca, ap = getattr(forge, "current_actor", None), getattr(forge, "approve_pr", None)
        actor = str(ca() if callable(ca) else "").strip()
        pa = (pr.author or "").strip()
        if not actor: causes.append(("review_required", "cannot resolve actor"))
        elif not pa or actor.lower() == pa.lower(): causes.append(("review_required", "cannot self-approve"))
        elif not callable(ap): causes.append(("review_required", "approve_pr unsupported"))
        else: aom = True
    if causes:
      sid_s, ovr = str(session_id or "").strip(), None
      if confirm_owner and sid_s:
        ro = getattr(state, "read_owner_override", None)
        ovr = ro(r, n, sha, _hsid(sid_s)) if callable(ro) else None
      if ovr and ovr.repo == r and ovr.pr == n and ovr.head_sha.lower() == sha.lower() and ovr.session_sha256 == _hsid(sid_s):
        cleared = [k for k, _ in causes]
        causes.clear()
        cm = {**cm, "owner_override": asdict(ovr), "owner_override_cleared_causes": cleared, "override_id": cm.get("override_id") or ovr.id, "override_session_sha256": cm.get("override_session_sha256") or ovr.session_sha256}
        if rd == "REVIEW_REQUIRED" and config.forge.options.get("approve_on_merge", False) and not aom:
          ca, ap = getattr(forge, "current_actor", None), getattr(forge, "approve_pr", None)
          actor, pa = str(ca() if callable(ca) else "").strip(), (pr.author or "").strip()
          if actor and pa and actor.lower() != pa.lower() and callable(ap): aom = True
      else:
        return ret(5, "NEEDS_OWNER", ";".join(x for _, x in causes), owner_causes=[k for k, _ in causes], receipt_eligible=all(k != "no_review_label" for k, _ in causes))
    mp = eff.merge_policy
    if mp == "manual" or (mp == "staging_only" and br == df) or _pr_str(pr.body, pr.labels, manual_merge_labels=getattr(eff, "manual_merge_labels", ())).get("merge_policy") == "manual":
      return ret(0, "READY_NO_MERGE", mp, receipt_eligible=True)
    return ret(0, "OK", "ok", **({"approve_on_merge": True} if aom else {}))
  except StateStoreError as err: return _er(str(err))
_eval_rw = lambda pr, cfg, fg, st, ts, kw: decide_pr_gate(pr, cfg, forge=fg, state=st, read_only=False, now=ts, **kw)
def watch_pr(repo, pr_number, config, *, forge, state, poll_interval=15.0, max_polls=None, sleep_fn=time.sleep, on_tick=None, now_fn=None, **opts):
  sha0, infra, polls, pr = None, 0, 0, None
  while True:
    polls += 1; ts = now_fn() if now_fn else datetime.now(timezone.utc)
    try:
      pr = forge.fetch_pr_snapshot(repo, pr_number)
      if sha0 is None: sha0 = pr.head_sha
      elif pr.head_sha != sha0: return _v(6, "HEAD_DRIFTED", f"{sha0}->{pr.head_sha}")
      v = _eval_rw(pr, config, forge, state, ts, {**opts, "_run_hooks": False})
    except StateStoreError as err: return _er(str(err))
    except Exception as err: v = _v(7, "BLOCKED_INFRA", str(err))  # noqa: BLE001
    infra = (infra + 1) if v.exit_code == 7 else 0
    if infra >= MAX_INFRA_FAILURES: return _v(7, "BLOCKED_INFRA", f"{infra} infra fails")
    if v.exit_code in (2, 7):
      if on_tick: on_tick(v)
      if max_polls is not None and polls >= max_polls: return v
      sleep_fn(poll_interval); continue
    if pr and config.hooks:
      ar = opts.get("action_resolver"); ws = opts.get("workspace"); sid = opts.get("session_id"); wid = opts.get("workspace_id", ""); tid = opts.get("task_id")
      dr0 = dispatch_hooks(config.hooks, _hook_ev("gate_evaluate", "before", pr, config, forge=forge, workspace=ws, session_id=sid, workspace_id=wid, task_id=tid, read_only=False, verdict=v), action_resolver=ar, base_verdict=v)
      v = _apply_hook_res(v, dr0)
      if dr0.ok and dr0.outcome.decision == "continue":
        dr1 = dispatch_hooks(config.hooks, _hook_ev("gate_evaluate", "after", pr, config, forge=forge, workspace=ws, session_id=sid, workspace_id=wid, task_id=tid, read_only=False, verdict=v), action_resolver=ar, base_verdict=v)
        v = _apply_hook_res(v, dr1)
      if len(_SETTLED_EVALS) >= 128: _SETTLED_EVALS.pop(next(iter(_SETTLED_EVALS)))
      _SETTLED_EVALS[(id(state), repo, pr_number, pr.head_sha)] = state
    if pr and (v.status == "READY_NO_MERGE" or (v.status == "NEEDS_OWNER" and v.details.get("receipt_eligible"))): _audit_rcpt(forge, state, pr, v.status, v, ts)
    return v
def merge_pr(repo, pr_number, config, *, forge, state, now=None, expected_head_sha=None, confirm_owner=False, post_merge_sync=None, **opts):
  ts, sb = now or datetime.now(timezone.utc), opts.get("staging_base")
  sid = str(opts.get("session_id") or "").strip()
  if confirm_owner and not sid: return _er("confirm_owner requires session")
  pr0 = forge.fetch_pr_snapshot(repo, pr_number)
  if expected_head_sha is not None and pr0.head_sha.lower() != str(expected_head_sha).strip().lower():
    return _v(6, "HEAD_DRIFTED", f"{expected_head_sha}->{pr0.head_sha}")
  ek = (id(state), repo, pr_number, pr0.head_sha)
  already = _SETTLED_EVALS.pop(ek, None) is state
  run_eval = bool(opts.get("_run_eval_hooks", True)) and not already
  eopts = {k: val for k, val in opts.items() if k != "_run_eval_hooks"}
  v0 = _eval_rw(pr0, config, forge, state, ts, {**eopts, "_run_hooks": run_eval})
  if (v0.exit_code or v0.status != "OK") and not (confirm_owner and v0.status == "NEEDS_OWNER" and v0.details.get("owner_causes")): return v0
  ar = opts.get("action_resolver") if config.hooks else None
  ws = opts.get("workspace"); wid = opts.get("workspace_id", ""); tid = opts.get("task_id")
  if config.hooks:
    dr0 = dispatch_hooks(config.hooks, _hook_ev("merge", "before", pr0, config, forge=forge, workspace=ws, session_id=sid or None, workspace_id=wid, task_id=tid, read_only=False, verdict=v0), action_resolver=ar, base_verdict=v0)
    if not dr0.ok or dr0.outcome.decision == "tighten": return _apply_hook_res(v0, dr0)
  with state.merge_lock(repo, sb or config.forge.default_branch):
    pr = forge.fetch_pr_snapshot(repo, pr_number)
    if pr.head_sha != pr0.head_sha: return _v(6, "HEAD_DRIFTED", f"{pr0.head_sha}->{pr.head_sha}")
    ovr_sha = ""
    if confirm_owner:
      if not pr.head_sha.strip(): return _er("missing head_sha")
      ovr_sha = _hsid(sid)
      state.save_owner_override(M.OwnerOverrideRecord(1, f"owner-confirm-pr-{pr_number}-{pr.head_sha[:12]}", repo, pr_number, pr.head_sha, ovr_sha, "confirm_owner", _iso(ts)))
    try:
      v = _eval_rw(pr, config, forge, state, ts, {**eopts, "_run_hooks": False, "_confirm_owner": bool(confirm_owner)})
      if v.exit_code or v.status != "OK": return v
      if v.details.get("approve_on_merge"):
        try: forge.approve_pr(repo, pr_number, pr.head_sha)
        except Exception as exc: return _er(f"approve failed: {exc}")
      out = forge.squash_merge(repo, pr_number, pr.head_sha); oid = out.merge_commit_oid
      if out.drifted: return _v(6, "HEAD_DRIFTED", out.error or "drifted")
      if not out.merged: return _er(out.error or "merge failed")
      if sb and not oid: return _er(out.error or "merge succeeded without merge_commit_oid; staging ledger not updated")
      _audit_rcpt(forge, state, pr, "MERGED", v, ts, oid or None)
      if sb and oid and (st := state.read_staging(pr.repo, sb)): state.save_staging(replace(st, latest_verified_tip=oid, verified_commits=st.verified_commits if oid in st.verified_commits else (*st.verified_commits, oid)))
      mv = _v(0, "MERGED", f"merged #{pr.number}", merge_commit_oid=oid, **v.details)
    finally:
      if ovr_sha: state.delete_owner_override(repo, pr_number, pr.head_sha, ovr_sha)
  if config.hooks:
    dr1 = dispatch_hooks(config.hooks, _hook_ev("merge", "after", pr, config, forge=forge, workspace=ws, session_id=sid or None, workspace_id=wid, task_id=tid, read_only=False, verdict=mv), action_resolver=ar, base_verdict=mv)
    mv = _apply_hook_res(mv, dr1, preserve_status=True)
  if post_merge_sync is not None and pr.base_ref == config.forge.default_branch:
    try: warn = post_merge_sync(config.project_root, config.forge.default_branch)
    except Exception as exc: warn = f"local sync failed: {exc}"  # noqa: BLE001
    if warn: mv = replace(mv, details={**mv.details, "sync_warning": str(warn)})
  return mv
def init_staging(repo, branch, config, *, forge, state, now=None):
  df = config.forge.default_branch
  if _bad_st(branch, df, config.gates.protected_branch_globs): raise ValueError(f"disallowed '{branch}'")
  if bad := _bad_prs(forge, repo, branch, df): raise ValueError(bad)
  with state.merge_lock(repo, branch):
    if ex := state.read_staging(repo, branch):
      if ex.default_branch != df: raise ValueError("default mismatch")
      return ex
    if not (oid := forge.ensure_remote_branch(repo, branch, df)): raise ValueError("empty OID")
    rec = M.StagingRecord(1, repo, branch, df, oid, oid, (), _iso(now)); state.save_staging(rec); return rec
def check_staging(repo, branch, config, *, state, forge=None):
  rec, err = _st_reg(state, forge, repo, branch, config.forge.default_branch, config.gates.protected_branch_globs)
  return _fc(err) if err or not rec else _v(0, "OK", "ok", staging=asdict(rec))
def verify_receipt(config, *, state, workspace_id=None, branch=None, head_sha=None, holder_session_sha256=None):
  rp, hs = config.forge.repo, holder_session_sha256
  try:
    if cb := state.find_circuit_breaker(repo=rp, branch=branch, workspace_id=workspace_id): return _v(5, "CIRCUIT_BREAKER", f"pr={cb.pr}", circuit_breaker=asdict(cb), **_CB_DETAILS)
    if not config.gates.pr_gate_required: return _v(0, "NOT_REQUIRED", "not required")
    if bool(branch) != bool(head_sha) or (hs is not None and not HEX64_RE.fullmatch(hs)): return _er("bad args")
    if not (branch and head_sha): return _v(0, "OK", "ok")
    if not SHA40_RE.fullmatch(head_sha): return _er("bad sha")
    sh = head_sha.lower()
    if st := state.read_staging(rp, branch): return _v(0, "VERIFIED", "staging", staging=asdict(st)) if sh == st.latest_verified_tip.lower() else _v(3, "RECEIPT_MISSING", "tip mismatch")
    if not (r := state.read_receipt(rp, head_sha)): return _v(3, "RECEIPT_MISSING", "no receipt")
    if not r.allow_release or r.repo != rp or r.head_sha.lower() != sh or r.status not in ("MERGED", "READY_NO_MERGE", "NEEDS_OWNER"): return _v(3, "RECEIPT_INVALID", "invalid")
    return _v(3, "SESSION_MISMATCH", "session mismatch") if r.override_session_sha256 and r.override_session_sha256 != hs else _v(0, "VERIFIED", r.status, receipt=asdict(r))
  except StateStoreError as err: return _er(str(err))
