"""Thin two-phase gate engine, watch/merge, staging, and receipt verification."""
from __future__ import annotations
import re, time
from dataclasses import asdict, replace
from datetime import datetime, timezone
from core import models as M
from core.config import effective_roles_dict as _eff_roles, hash_session_id as _hsid, is_weakening_override as _is_wk, resolve_effective_config as _res_cfg
from core.diff_policy import match_glob
from core.hook_engine import HookLatticeError, StageHookEvent, dispatch_hooks, enforce_monotonic_verdict
from core.state_store import StateStoreError

SHA40_RE, HEX64_RE = re.compile(r"^[0-9a-fA-F]{40}$"), re.compile(r"^[0-9a-f]{64}$")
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
def _bad_st(b, df, validator=None):
  s = b.strip()
  if not s or s == df: return f"disallowed '{b}'"
  return str(err) if validator is not None and (err := validator(s)) else None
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
_ovr_tgt = lambda o: ",".join([*(["pr_gate_required"] if o.get("pr_gate_required") is not None else []), *(f"apps.{k}" for k in sorted(o.get("apps") or {})), *(f"roles.{k}" for k in sorted(o.get("roles") or {}))])
def _audit_rcpt(fg, st, pr, status, v, ts, oid=None):
  for o in v.details.get("weakening_overrides", ()):
    b = f"<!-- gate-override-audit --> Applied override {o['id']} ({_ovr_tgt(o)}): {o['reason']}"
    if not any(b in c.body for c in pr.comments): fg.post_comment(pr.repo, pr.number, b)
  d = v.details; st.save_receipt(M.GateReceipt(1, True, status, pr.repo, pr.number, pr.head_sha, pr.base_ref, oid, d.get("override_id"), d.get("override_session_sha256"), _iso(ts)))
_bad_prs = lambda fg, r, br, df: next((f"{br}->{o.base_ref}" for o in fg.find_open_prs_by_head(r, br) if o.state.upper() == "OPEN" and o.base_ref != df), None)
def _st_reg(st, fg, r, br, df, validator=None):
  if err := _bad_st(br, df, validator): return None, err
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
_rev_key = lambda item: (1 if bool(getattr(item[1], "run_last", False)) else 0, int(getattr(item[1], "priority", 100)), item[0], str(getattr(item[1], "id", getattr(item[1], "kind", "")) or ""))
def _trip_cb(state, workspace, config, r, n, hr, wid, vtask, sid, rounds, reason, ts, read_only, cm, extra=None):
  ex = dict(extra or {}); rnd = rounds or int(ex.get("finding_rounds") or 0)
  rec = M.CircuitBreakerRecord(1, r, n, hr, wid, vtask, _hsid(sid) if sid else "", rnd, _iso(ts))
  parked = False
  if not read_only and state is not None:
    state.save_circuit_breaker(rec)
    if workspace is not None and wid:
      try:
        workspace.park(config.project_root, wid, sid or "delivery-gate", reason=f"CIRCUIT_BREAKER: pr={n} ({rnd} finding commits)")
        parked = True
      except Exception:  # noqa: BLE001
        parked = False
  return _v(5, "CIRCUIT_BREAKER", reason or f"{rnd} commits", **{**cm, **ex, "circuit_breaker": asdict(rec), "workspace_parked": parked, **_CB_DETAILS})
def _tracker_groups(eff, trackers):
  ro = eff.roles.get("tracker")
  if ro is not None and ro.enabled is False: return []
  tr_bs = [b for b in eff.apps if "tracker" in b.provides]
  if tr_bs:
    en_bs = [b for b in tr_bs if b.enabled]
    if not en_bs: return []
    by_id, untagged = {}, []
    for tr in trackers:
      tid = str(getattr(tr, "id", "") or "").strip()
      (by_id.setdefault(tid, []) if tid else untagged).append(tr)
    return [(b, by_id.get(b.id) or (untagged if len(en_bs) == 1 else [])) for b in en_bs]
  return [(None, list(trackers))] if trackers else []
def _eval_trackers(eff, trackers, text, *, tickets_out=None):
  groups = _tracker_groups(eff, trackers)
  if not groups: return [], [], None, None
  all_refs, valid_refs, infra_err, contract_err = [], [], None, None
  for b, trs in groups:
    req = bool(b.options.get("required", True)) if b is not None else True
    if not trs:
      if req and contract_err is None: contract_err = "no task"
      continue
    refs_b = []
    for tr in trs:
      base_o = dict(getattr(tr, "options", {}) or {})
      opts = {**base_o, **dict(b.options)} if b is not None else (base_o or None)
      for ref in tr.extract_refs(text, options=opts):
        refs_b.append((tr, ref, opts)); all_refs.append(ref)
    if not refs_b:
      if req and contract_err is None: contract_err = "no task"
      continue
    got_valid, got_infra = False, None
    for tr, ref, opts in refs_b:
      tv = tr.validate_open(ref, options=opts)
      stv = getattr(tv, "status", None)
      if stv == "BLOCKED_INFRA" or str(getattr(tv, "state", "") or "").strip().lower() == "infra_error":
        if got_infra is None: got_infra = tv.error or "tracker blocked infra"
        continue
      if tickets_out is not None and (tks := getattr(tv, "tickets", ()) or ()):
        tickets_out.extend(dict(t) if isinstance(t, dict) else t for t in tks)
      if (stv == "VALID") if stv is not None else bool(tv.valid):
        got_valid = True; valid_refs.append(ref); break
    if not got_valid:
      if got_infra is not None:
        if req and infra_err is None: infra_err = got_infra
      elif req and contract_err is None: contract_err = "no OPEN task"
  return all_refs, valid_refs, infra_err, contract_err
def _resolve_pr_eff(pr, config, *, trackers=(), workspace=None, session_id=None, task_id=None, now=None):
  ts = now or datetime.now(timezone.utc)
  paths = [f.path for f in pr.changed_files] if pr.files_status == "ok" else None
  ot = {o.scope["task"] for o in config.overrides if "task" in o.scope}
  eff, meta = _res_cfg(config, changed_files=paths, pr_number=pr.number, task_id=task_id, session_id=session_id, head_ref=pr.head_ref, workspace=workspace, now=ts)
  if ot and not task_id and trackers:
    all_refs, _, _, _ = _eval_trackers(eff, trackers, f"{pr.title}\n{pr.body}")
    tids = {ref.key for ref in all_refs}
    if tid := next((t for t in sorted(tids) if t in ot), next(iter(sorted(tids)), None)):
      eff, meta = _res_cfg(config, changed_files=paths, pr_number=pr.number, task_id=tid, session_id=session_id, head_ref=pr.head_ref, workspace=workspace, now=ts)
  return eff, meta
def _record_eval_ok(state, pr, v, ts):
  if state is not None and v.exit_code == 0 and v.status == "OK":
    if callable(fn := getattr(state, "save_eval_receipt", None)):
      fn(M.GateEvalRecord(1, pr.repo, pr.number, pr.head_sha, "OK", _iso(ts)))
def decide_pr_gate(pr, config, *, forge, state, trackers=(), reviewers=(), workspace=None, staging_base=None, session_id=None, workspace_id="", task_id=None, branch_validator=None, read_only=True, now=None, action_resolver=None, _run_hooks=True, _confirm_owner=False, _save_eval=True):
  ts = now or datetime.now(timezone.utc)
  eff_meta = _resolve_pr_eff(pr, config, trackers=trackers, workspace=workspace, session_id=session_id, task_id=task_id, now=ts)
  eff, _ = eff_meta
  ar = action_resolver if (_run_hooks and eff.hooks) else None
  if _run_hooks and eff.hooks:
    dr0 = dispatch_hooks(eff.hooks, _hook_ev("gate_evaluate", "before", pr, eff, forge=forge, workspace=workspace, session_id=session_id, workspace_id=workspace_id, task_id=task_id, read_only=read_only), action_resolver=ar)
    if not dr0.ok or dr0.outcome.decision == "tighten": return _apply_hook_res(None, dr0)
  v = _decide_core(pr, config, forge=forge, state=state, trackers=trackers, reviewers=reviewers, workspace=workspace, staging_base=staging_base, session_id=session_id, workspace_id=workspace_id, task_id=task_id, branch_validator=branch_validator, read_only=read_only, now=ts, confirm_owner=_confirm_owner, _eff_meta=eff_meta)
  if _run_hooks and eff.hooks:
    dr1 = dispatch_hooks(eff.hooks, _hook_ev("gate_evaluate", "after", pr, eff, forge=forge, workspace=workspace, session_id=session_id, workspace_id=workspace_id, task_id=task_id, read_only=read_only, verdict=v), action_resolver=ar, base_verdict=v)
    v = _apply_hook_res(v, dr1)
  if _save_eval: _record_eval_ok(state, pr, v, ts)
  return v
def _decide_core(pr, config, *, forge, state, trackers=(), reviewers=(), workspace=None, staging_base=None, session_id=None, workspace_id="", task_id=None, branch_validator=None, read_only=True, now=None, confirm_owner=False, _eff_meta=None):
  ts, df, r, n, sha, hr, br = now or datetime.now(timezone.utc), config.default_branch, pr.repo, pr.number, pr.head_sha, pr.head_ref, pr.base_ref
  try:
    mg = (pr.mergeable or "").upper()
    if pr.state.upper() != "OPEN": return _v(3, "NOT_OPEN", pr.state)
    if pr.is_draft: return _v(3, "DRAFT", "draft")
    if mg in ("CONFLICTING", "DIRTY"): return _v(3, "FIX_CONFLICTS", "conflicts")
    if mg not in ("MERGEABLE", "CLEAN"): return _v(2, "WAIT_MERGEABLE", mg or "UNKNOWN")
    base_tids = {task_id} if task_id else set()
    if state is not None and (cb := state.find_circuit_breaker(repo=r, pr=n, branch=hr, workspace_id=workspace_id or None, task_ids=base_tids)):
      return _v(5, "CIRCUIT_BREAKER", f"pr={cb.pr}", circuit_breaker=asdict(cb), **_CB_DETAILS)
    rollup, slices = False, 0
    if staging_base is None:
      if br != df: return _fc("base!=default")
      rollup, slices = _is_rollup(pr, state.read_staging(r, hr) if state is not None else None, df)
    else:
      if br != staging_base: return _fc("base!=staging")
      if state is None: return _fc("no state")
      if se := _st_reg(state, forge, r, staging_base, df, branch_validator)[1]: return _fc(se)
    if pr.files_status != "ok": return _er(f"files={pr.files_status}")
    eff, meta = _eff_meta if _eff_meta is not None else _resolve_pr_eff(pr, config, trackers=trackers, workspace=workspace, session_id=session_id, task_id=task_id, now=ts)
    tickets: list[Any] = []
    all_refs, valid_refs, tr_infra, tr_contract = _eval_trackers(eff, trackers, f"{pr.title}\n{pr.body}", tickets_out=tickets)
    tids = {ref.key for ref in all_refs} | base_tids
    if state is not None and (tids - base_tids) and (cb := state.find_circuit_breaker(repo=r, pr=n, branch=hr, workspace_id=workspace_id or None, task_ids=tids)):
      return _v(5, "CIRCUIT_BREAKER", f"pr={cb.pr}", circuit_breaker=asdict(cb), **_CB_DETAILS)
    wk = [o for o in meta["applied_overrides"] if _is_wk(o, config)]
    cm = {"is_rollup": rollup, "weakening_overrides": wk, "override_id": wk[0]["id"] if wk else None, "override_session_sha256": wk[0].get("session_sha256") if wk else None, **meta}
    ret, fc = (lambda c, s, m, **kw: _v(c, s, m, **cm, **kw)), (lambda m: _v(3, "FIX_CONTRACT", m, **cm))
    if tr_infra is not None: return ret(7, "BLOCKED_INFRA", tr_infra)
    if tr_contract is not None: return fc(tr_contract)
    vtask = task_id or (valid_refs[0].key if valid_refs else (all_refs[0].key if all_refs else ""))
    active_apps = tuple(dict.fromkeys(b.app for b in eff.apps if b.enabled))
    active_roles = _eff_roles(eff)
    rev_ro = eff.roles.get("reviewer")
    if rev_ro is not None and rev_ro.enabled is False:
      revs = []
    else:
      rev_bs = {b.id: b for b in eff.apps if "reviewer" in b.provides}
      revs = [
          rev for _, rev in sorted(enumerate(reviewers), key=_rev_key)
          if not (rid := str(getattr(rev, "id", "") or "").strip()) or rid not in rev_bs or rev_bs[rid].enabled
      ]
    p1 = [rev for rev in revs if not bool(getattr(rev, "evaluates_on_findings", False))]
    p2 = [rev for rev in revs if bool(getattr(rev, "evaluates_on_findings", False))]
    fcs, first_stop, cb_rv, own_rvs, rnm_rvs = set(), None, None, [], []
    ctx1 = M.ReviewEvalContext(r, n, sha, rollup, eff, base_sha=pr.base_sha, finding_commits=(), active_apps=active_apps, tickets=tuple(tickets), active_roles=active_roles)
    for rev in p1:
      if rollup and not bool(getattr(rev, "run_last", False)) and (mk := rev.format_rollup_bypass_marker(sha, slices)) is not None:
        if not read_only and not any(mk in c.body for c in pr.comments): forge.post_comment(r, n, mk)
        continue
      rv = rev.evaluate(pr, ctx1)
      if bool(getattr(rev, "counts_toward_breaker", True)): fcs |= set(rv.finding_commits) | ({sha} if rv.status == "FINDINGS" else set())
      if rv.status == "CIRCUIT_BREAKER": cb_rv = rv; break
      if rv.status in _RV:
        c0, s0 = _RV[rv.status]
        first_stop = ret(c0, (rv.verdict_status or "").strip() or s0, rv.reason, **dict(rv.details)); break
      if rv.status == "NEEDS_OWNER": own_rvs.append(rv)
      elif rv.status == "READY_NO_MERGE": rnm_rvs.append(rv)
    ctx2 = replace(ctx1, finding_commits=tuple(sorted(fcs)))
    for rev in p2:
      rv = rev.evaluate(pr, ctx2)
      if bool(getattr(rev, "counts_toward_breaker", True)): fcs |= set(rv.finding_commits) | ({sha} if rv.status == "FINDINGS" else set())
      if rv.status == "CIRCUIT_BREAKER":
        return _trip_cb(state, workspace, config, r, n, hr, workspace_id, vtask, session_id, len(fcs), rv.reason, ts, read_only, cm, rv.details)
      if rv.status in _RV and first_stop is None and cb_rv is None:
        c0, s0 = _RV[rv.status]
        first_stop = ret(c0, (rv.verdict_status or "").strip() or s0, rv.reason, **dict(rv.details))
      elif rv.status == "NEEDS_OWNER": own_rvs.append(rv)
      elif rv.status == "READY_NO_MERGE": rnm_rvs.append(rv)
    if cb_rv is not None: return _trip_cb(state, workspace, config, r, n, hr, workspace_id, vtask, session_id, len(fcs), cb_rv.reason, ts, read_only, cm, cb_rv.details)
    if first_stop is not None: return first_stop
    ckeys, crsns, oext, r_elig = [], [], {}, True
    for rv in own_rvs:
      rcs = tuple(str(c).strip() for c in rv.owner_causes if str(c).strip()) or ("reviewer_owner",)
      for c in rcs:
        if c not in ckeys: ckeys.append(c)
      if rv.reason: crsns.append(rv.reason)
      if not rv.receipt_eligible or any(c == "no_review_label" for c in rcs): r_elig = False
      oext.update(rv.details)
    prot_globs = tuple(str(g).strip() for g in (getattr(forge, "protected_path_globs", ()) or ()) if str(g).strip())
    if prot_globs and any(match_glob(cf.path, pat) for cf in pr.changed_files for pat in prot_globs):
      if "protected_paths" not in ckeys: ckeys.append("protected_paths")
      crsns.append("protected paths")
    rd = (pr.review_decision or "").strip().upper()
    if rd == "ERROR": return ret(1, "ERROR", "review_decision=error")
    fb = next((b for b in eff.apps if b.enabled and "forge" in b.provides), None)
    aom_opt, aom = (bool(fb.options.get("approve_on_merge", False)) if fb else False), False
    if rd == "REVIEW_REQUIRED":
      if not aom_opt: ckeys.append("review_required"); crsns.append("review_required")
      elif not ckeys:
        ca, ap = getattr(forge, "current_actor", None), getattr(forge, "approve_pr", None)
        actor, pa = str(ca() if callable(ca) else "").strip(), (pr.author or "").strip()
        if not actor: ckeys.append("review_required"); crsns.append("cannot resolve actor")
        elif not pa or actor.lower() == pa.lower(): ckeys.append("review_required"); crsns.append("cannot self-approve")
        elif not callable(ap): ckeys.append("review_required"); crsns.append("approve_pr unsupported")
        else: aom = True
    if ckeys:
      sid_s, ovr = str(session_id or "").strip(), None
      if confirm_owner and sid_s:
        ro_fn = getattr(state, "read_owner_override", None)
        ovr = ro_fn(r, n, sha, _hsid(sid_s)) if callable(ro_fn) else None
      if ovr and ovr.repo == r and ovr.pr == n and ovr.head_sha.lower() == sha.lower() and ovr.session_sha256 == _hsid(sid_s):
        cleared = list(dict.fromkeys(ckeys)); ckeys.clear(); crsns.clear()
        cm = {**cm, "owner_override": asdict(ovr), "owner_override_cleared_causes": cleared, "override_id": cm.get("override_id") or ovr.id, "override_session_sha256": cm.get("override_session_sha256") or ovr.session_sha256}
        if rd == "REVIEW_REQUIRED" and aom_opt and not aom:
          ca, ap = getattr(forge, "current_actor", None), getattr(forge, "approve_pr", None)
          actor, pa = str(ca() if callable(ca) else "").strip(), (pr.author or "").strip()
          if actor and pa and actor.lower() != pa.lower() and callable(ap): aom = True
      else:
        dcs = list(dict.fromkeys(ckeys))
        return ret(5, "NEEDS_OWNER", ";".join(crsns) if crsns else ";".join(dcs), **{**oext, "owner_causes": dcs, "receipt_eligible": r_elig and all(c != "no_review_label" for c in dcs)})
    if rnm_rvs:
      rv = rnm_rvs[0]
      return ret(0, "READY_NO_MERGE", rv.reason, **{**dict(rv.details), "receipt_eligible": bool(rv.receipt_eligible)})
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
      v = _eval_rw(pr, config, forge, state, ts, {**opts, "_run_hooks": False, "_save_eval": False})
    except StateStoreError as err: return _er(str(err))
    except Exception as err: v = _v(7, "BLOCKED_INFRA", str(err))  # noqa: BLE001
    infra = (infra + 1) if v.exit_code == 7 else 0
    if infra >= MAX_INFRA_FAILURES: return _v(7, "BLOCKED_INFRA", f"{infra} infra fails")
    if v.exit_code in (2, 7):
      if on_tick: on_tick(v)
      if max_polls is not None and polls >= max_polls: return v
      sleep_fn(poll_interval); continue
    if pr:
      eff, _ = _resolve_pr_eff(pr, config, trackers=opts.get("trackers", ()), workspace=opts.get("workspace"), session_id=opts.get("session_id"), task_id=opts.get("task_id"), now=ts)
      if eff.hooks:
        ar = opts.get("action_resolver"); ws = opts.get("workspace"); sid = opts.get("session_id"); wid = opts.get("workspace_id", ""); tid = opts.get("task_id")
        dr0 = dispatch_hooks(eff.hooks, _hook_ev("gate_evaluate", "before", pr, eff, forge=forge, workspace=ws, session_id=sid, workspace_id=wid, task_id=tid, read_only=False, verdict=v), action_resolver=ar, base_verdict=v)
        v = _apply_hook_res(v, dr0)
        if dr0.ok and dr0.outcome.decision == "continue":
          dr1 = dispatch_hooks(eff.hooks, _hook_ev("gate_evaluate", "after", pr, eff, forge=forge, workspace=ws, session_id=sid, workspace_id=wid, task_id=tid, read_only=False, verdict=v), action_resolver=ar, base_verdict=v)
          v = _apply_hook_res(v, dr1)
        if len(_SETTLED_EVALS) >= 128: _SETTLED_EVALS.pop(next(iter(_SETTLED_EVALS)))
        _SETTLED_EVALS[(id(state), repo, pr_number, pr.head_sha)] = state
      _record_eval_ok(state, pr, v, ts)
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
  v0 = _eval_rw(pr0, config, forge, state, ts, {**eopts, "_run_hooks": run_eval, "_save_eval": False})
  if (v0.exit_code or v0.status != "OK") and not (confirm_owner and v0.status == "NEEDS_OWNER" and v0.details.get("owner_causes")): return v0
  ar, ws, wid, tid = opts.get("action_resolver"), opts.get("workspace"), opts.get("workspace_id", ""), opts.get("task_id")
  eff0, _ = _resolve_pr_eff(pr0, config, trackers=opts.get("trackers", ()), workspace=ws, session_id=sid or None, task_id=tid, now=ts)
  if eff0.hooks:
    dr0 = dispatch_hooks(eff0.hooks, _hook_ev("merge", "before", pr0, eff0, forge=forge, workspace=ws, session_id=sid or None, workspace_id=wid, task_id=tid, read_only=False, verdict=v0), action_resolver=ar, base_verdict=v0)
    if not dr0.ok or dr0.outcome.decision == "tighten": return _apply_hook_res(v0, dr0)
  with state.merge_lock(repo, sb or config.default_branch):
    pr = forge.fetch_pr_snapshot(repo, pr_number)
    if pr.head_sha != pr0.head_sha: return _v(6, "HEAD_DRIFTED", f"{pr0.head_sha}->{pr.head_sha}")
    ovr_sha = ""
    if confirm_owner:
      if not pr.head_sha.strip(): return _er("missing head_sha")
      ovr_sha = _hsid(sid)
      state.save_owner_override(M.OwnerOverrideRecord(1, f"owner-confirm-pr-{pr_number}-{pr.head_sha[:12]}", repo, pr_number, pr.head_sha, ovr_sha, "confirm_owner", _iso(ts)))
    try:
      v = _eval_rw(pr, config, forge, state, ts, {**eopts, "_run_hooks": False, "_save_eval": False, "_confirm_owner": bool(confirm_owner)})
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
  eff_m, _ = _resolve_pr_eff(pr, config, trackers=opts.get("trackers", ()), workspace=ws, session_id=sid or None, task_id=tid, now=ts)
  if eff_m.hooks:
    dr1 = dispatch_hooks(eff_m.hooks, _hook_ev("merge", "after", pr, eff_m, forge=forge, workspace=ws, session_id=sid or None, workspace_id=wid, task_id=tid, read_only=False, verdict=mv), action_resolver=ar, base_verdict=mv)
    mv = _apply_hook_res(mv, dr1, preserve_status=True)
  if post_merge_sync is not None and pr.base_ref == config.default_branch:
    try: warn = post_merge_sync(config.project_root, config.default_branch)
    except Exception as exc: warn = f"local sync failed: {exc}"  # noqa: BLE001
    if warn: mv = replace(mv, details={**mv.details, "sync_warning": str(warn)})
  return mv
def init_staging(repo, branch, config, *, forge, state, now=None, branch_validator=None):
  df = config.default_branch
  if err := _bad_st(branch, df, branch_validator): raise ValueError(err)
  if bad := _bad_prs(forge, repo, branch, df): raise ValueError(bad)
  with state.merge_lock(repo, branch):
    if ex := state.read_staging(repo, branch):
      if ex.default_branch != df: raise ValueError("default mismatch")
      return ex
    if not (oid := forge.ensure_remote_branch(repo, branch, df)): raise ValueError("empty OID")
    rec = M.StagingRecord(1, repo, branch, df, oid, oid, (), _iso(now)); state.save_staging(rec); return rec
def check_staging(repo, branch, config, *, state, forge=None, branch_validator=None):
  rec, err = _st_reg(state, forge, repo, branch, config.default_branch, branch_validator)
  return _fc(err) if err or not rec else _v(0, "OK", "ok", staging=asdict(rec))
def verify_receipt(config, *, state, workspace_id=None, branch=None, head_sha=None, holder_session_sha256=None):
  rp, hs = config.repo, holder_session_sha256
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
def acquire_workspace(config, *, workspace, holder, session_id=None, task_id=None, action_resolver=None, state=None, forge=None, **options):
  del state
  eff, _ = _res_cfg(config, task_id=task_id, session_id=session_id, workspace=workspace)
  if eff.hooks:
    dr0 = dispatch_hooks(eff.hooks, StageHookEvent(stage="acquire", when="before", repo=config.repo, project_root=config.project_root, task_id=task_id or "", session_id=session_id or "", read_only=False, workspace=workspace, forge=forge), action_resolver=action_resolver)
    if not dr0.ok or dr0.outcome.decision == "tighten": raise RuntimeError(dr0.error or (dr0.outcome.verdict.reason if dr0.outcome.verdict else dr0.outcome.reason) or "acquire blocked")
  lease = workspace.acquire(config.project_root, holder, session_id=session_id, **options)
  if eff.hooks:
    dr1 = dispatch_hooks(eff.hooks, StageHookEvent(stage="acquire", when="after", repo=config.repo, project_root=config.project_root, workspace_id=lease.workspace_id, branch=lease.branch, task_id=task_id or "", session_id=session_id or "", read_only=False, workspace=workspace, forge=forge), action_resolver=action_resolver)
    if not dr1.ok or dr1.outcome.decision == "tighten": raise RuntimeError(dr1.error or (dr1.outcome.verdict.reason if dr1.outcome.verdict else dr1.outcome.reason) or "acquire failed")
  return lease
def release_workspace(config, *, workspace, workspace_id, holder, state, discard=False, branch=None, head_sha=None, session_id=None, task_id=None, action_resolver=None, forge=None):
  eff, _ = _res_cfg(config, task_id=task_id, session_id=session_id, head_ref=branch, workspace=workspace)
  br, sha, repo = (branch or "").strip(), (head_sha or "").strip(), config.repo
  if eff.hooks:
    dr0 = dispatch_hooks(eff.hooks, StageHookEvent(stage="release", when="before", repo=repo, project_root=config.project_root, workspace_id=workspace_id, branch=br, head_sha=sha, task_id=task_id or "", session_id=session_id or "", read_only=False, workspace=workspace, forge=forge), action_resolver=action_resolver)
    if not dr0.ok or dr0.outcome.decision == "tighten": return _apply_hook_res(None, dr0)
  receipt_verified = False
  if not discard:
    if not br and callable(getattr(workspace, "status", None)):
      leases = workspace.status(config.project_root, workspace_id)
      if leases: br = str(getattr(leases[0], "branch", "") or "").strip()
    if not sha and callable(getattr(workspace, "commit_log", None)):
      commits = workspace.commit_log(config.project_root, workspace_id)
      if commits: sha = str(getattr(commits[0], "sha", "") or "").strip()
    vr = verify_receipt(config, state=state, workspace_id=workspace_id, branch=br or None, head_sha=sha or None, holder_session_sha256=_hsid(session_id) if session_id else None)
    if vr.exit_code != 0: return vr
    if config.gates.pr_gate_required and not (br and sha): return _v(3, "RECEIPT_MISSING", "branch/head unresolved")
    receipt_verified = True
  workspace.release(config.project_root, workspace_id, holder, discard=discard, receipt_verified=receipt_verified, repo=repo, branch=br, state_dir=state.state_dir if state is not None else None)
  v = _v(0, "OK", "released", workspace_id=workspace_id, branch=br, head_sha=sha)
  if eff.hooks:
    dr1 = dispatch_hooks(eff.hooks, StageHookEvent(stage="release", when="after", repo=repo, project_root=config.project_root, workspace_id=workspace_id, branch=br, head_sha=sha, task_id=task_id or "", session_id=session_id or "", read_only=False, verdict=v, workspace=workspace, forge=forge), action_resolver=action_resolver, base_verdict=v)
    v = _apply_hook_res(v, dr1)
  return v
def open_pr(config, *, forge, head, base=None, title="", body="", repo=None, trackers=(), workspace=None, workspace_id="", session_id=None, task_id=None, action_resolver=None):
  rp, base_br = (repo or config.repo).strip(), (base or config.default_branch).strip()
  eff, _ = _res_cfg(config, task_id=task_id, session_id=session_id, head_ref=head, workspace=workspace)
  _, _, tr_infra, tr_contract = _eval_trackers(eff, trackers, f"{title}\n{body}")
  if tr_infra is not None: return _v(7, "BLOCKED_INFRA", tr_infra)
  if tr_contract is not None: return _fc(tr_contract)
  if eff.hooks:
    dr0 = dispatch_hooks(eff.hooks, StageHookEvent(stage="open_pr", when="before", repo=rp, project_root=config.project_root, workspace_id=workspace_id, branch=head, base_branch=base_br, pr_number=None, task_id=task_id or "", session_id=session_id or "", read_only=False, workspace=workspace, forge=forge), action_resolver=action_resolver)
    if not dr0.ok or dr0.outcome.decision == "tighten": return _apply_hook_res(None, dr0)
  pr_num = forge.create_pr(rp, head, base_br, title, body)
  v = _v(0, "OK", f"opened #{pr_num}", pr_number=pr_num, repo=rp, head=head, base=base_br)
  if eff.hooks:
    dr1 = dispatch_hooks(eff.hooks, StageHookEvent(stage="open_pr", when="after", repo=rp, project_root=config.project_root, workspace_id=workspace_id, branch=head, base_branch=base_br, pr_number=pr_num, task_id=task_id or "", session_id=session_id or "", read_only=False, verdict=v, workspace=workspace, forge=forge), action_resolver=action_resolver, base_verdict=v)
    v = _apply_hook_res(v, dr1)
  return v
