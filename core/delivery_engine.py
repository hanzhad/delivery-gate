"""Pure DAG wave planner and isolated delivery orchestrator."""
from __future__ import annotations

import graphlib
import json
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence

from core import gate_engine as _ge
from core.hook_engine import StageHookEvent, dispatch_hooks
from core.config import resolve_effective_gates
from core.diff_policy import TestWriterValidation, evaluate_diff_budget, find_test_writer_commit, parse_unified_diff, validate_test_writer
from core.models import CommitInfo, GatePolicy, GateVerdict, PRSnapshot, ProjectConfig, SizePolicy, TaskNode
from core.ports import ForgePort, ReviewerPort, SubagentRunner, TrackerPort, WorkspacePort
from core.state_store import StateStore

_H64 = re.compile(r"\b[0-9a-fA-F]{64}\b")
_LT = re.compile(r"([\"']?lease_token[\"']?\s*[:=]\s*[\"']?)([^\s\"',}]+)([\"']?)", re.I)
_FENCE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)
_REL_OK = frozenset({"MERGED", "READY_NO_MERGE", "NEEDS_OWNER"})
_PARK_ST = frozenset({"CIRCUIT_BREAKER", "NEEDS_META", "PR_TOO_LARGE", "BLOCKED_INFRA"})


class DeliveryError(ValueError):
  """Raised when delivery plan, session separation, or triage contracts fail."""
@dataclass(frozen=True)
class TriageOutcome:
  decision: Literal["SPLIT_TASK", "REWRITE_TASK", "REQUEST_OVERRIDE"]
  split_tasks: tuple[TaskNode, ...] = ()
  rewritten_task: TaskNode | None = None
  justification: str = ""
  diff_snapshot: str = ""
  workspace_id: str = ""
@dataclass(frozen=True)
class TaskDeliveryResult:
  task_id: str
  branch: str
  status: str
  workspace_id: str = ""
  pr_number: int | None = None
  head_sha: str = ""
  released: bool = False
  parked: bool = False
  verdict: GateVerdict | None = None
  triage: TriageOutcome | None = None
  reason: str = ""
@dataclass(frozen=True)
class DeliveryReport:
  waves: tuple[tuple[str, ...], ...]
  results: tuple[TaskDeliveryResult, ...]
  ok: bool
def sanitize_prompt_text(text: str) -> str:
  """Redact lease_token fields and 64-hex secrets from prompts and context."""
  return _H64.sub("[REDACTED]", _LT.sub(r"\1[REDACTED]\3", text))
_sctx = lambda ctx: {str(k): sanitize_prompt_text(v) if isinstance(v, str) else v for k, v in (ctx or {}).items() if str(k).lower() != "lease_token"}
_sig = lambda t: (t.title, t.branch, t.problem, t.boundaries, t.acceptance_criteria)


def plan_waves(tasks: Sequence[TaskNode]) -> list[tuple[TaskNode, ...]]:
  """Group tasks into topological waves via graphlib.TopologicalSorter."""
  if not tasks: return []
  by_id, order = {}, {}
  for idx, t in enumerate(tasks):
    tid = t.task_id.strip()
    if not tid or tid in by_id: raise DeliveryError("task_id must be unique and non-empty")
    by_id[tid], order[tid] = t, idx
  sorter: graphlib.TopologicalSorter[str] = graphlib.TopologicalSorter()
  for t in tasks:
    for dep in t.depends_on:
      if dep not in by_id: raise DeliveryError(f"task {t.task_id!r} depends on unknown {dep!r}")
    sorter.add(t.task_id, *t.depends_on)
  sorter.prepare()
  waves: list[tuple[TaskNode, ...]] = []
  while sorter.is_active():
    ready = tuple(sorted(sorter.get_ready(), key=order.__getitem__))
    waves.append(tuple(by_id[tid] for tid in ready))
    sorter.done(*ready)
  return waves


def validate_parallelism(config: ProjectConfig, state: StateStore, *, base_branch: str | None = None, staging_merge: bool = False, max_parallel: int = 1) -> tuple[str, int]:
  """Enforce max_parallel==1 on default_branch and registered staging for >1."""
  if max_parallel < 1: raise DeliveryError("max_parallel must be >= 1")
  df, base = config.forge.default_branch, (base_branch or config.forge.default_branch).strip()
  if not base: raise DeliveryError("base_branch must be non-empty")
  if base in (df, "main", "master") or base.startswith("release/"):
    if staging_merge or max_parallel > 1: raise DeliveryError(f"parallel/staging forbidden on {base!r}")
    return base, 1
  if max_parallel > 1 and not staging_merge: raise DeliveryError("max_parallel > 1 requires staging_merge=True")
  if staging_merge and ((rec := state.read_staging(config.forge.repo, base)) is None or rec.default_branch != df):
    raise DeliveryError(f"unregistered staging branch {base!r}")
  return base, max_parallel


def _parse_json_obj(raw: str) -> dict[str, Any]:
  s = raw.strip()
  if m := _FENCE.search(s): s = m.group(1).strip()
  elif not s.startswith("{") and (i := s.find("{")) >= 0 and (j := s.rfind("}")) > i: s = s[i : j + 1]
  data = json.loads(s)
  if not isinstance(data, dict): raise DeliveryError("triage response must be JSON object")
  return data


def _node_from_spec(raw: Mapping[str, Any], b: TaskNode) -> TaskNode:
  tid, title, br, prob = (str(raw.get(k) or d).strip() for k, d in (("task_id", ""), ("title", ""), ("branch", b.branch), ("problem", "")))
  if not (tid and title and br and prob): raise DeliveryError("task spec missing required fields")
  bnds = tuple(str(x).strip() for x in (raw.get("boundaries") or ()) if str(x).strip()) or b.boundaries
  crit = tuple(str(x).strip() for x in (raw.get("acceptance_criteria") or ()) if str(x).strip()) or b.acceptance_criteria
  return TaskNode(tid, title, br, tuple(str(x).strip() for x in raw.get("depends_on", ())), prob, bnds, crit, str(raw.get("test_command") or b.test_command), bool(raw.get("skip_test_writer", b.skip_test_writer)))


def triage_slice_too_large(task: TaskNode, *, config: ProjectConfig, workspace: WorkspacePort, project_root: Path, workspace_id: str, holder: str, base_branch: str, runner: SubagentRunner, diff_text: str | None = None, size_policy: SizePolicy | None = None) -> TriageOutcome:
  """Capture fs_diff and run read-only Slice Triage Auditor without git reset --hard."""
  raw = diff_text if diff_text is not None else str(workspace.fs_diff(project_root, workspace_id, base_ref=f"origin/{base_branch}").get("diff") or "")
  safe, bg = sanitize_prompt_text(raw), evaluate_diff_budget(parse_unified_diff(raw), size_policy or config.gates.size)
  prompt = sanitize_prompt_text(f"Triage SLICE_TOO_LARGE {task.task_id} ({task.title}) on {task.branch}. Bucket={bg.exceeded_bucket} prod={bg.prod_lines}L/{bg.prod_bytes}B test={bg.test_lines}L/{bg.test_bytes}B.\nProblem: {task.problem}\nBoundaries: {list(task.boundaries)}\nAcceptance: {list(task.acceptance_criteria)}\nReturn JSON: SPLIT_TASK (2-3 tasks), REWRITE_TASK (tightened task), or REQUEST_OVERRIDE (5-line justification).\nDiff:\n{safe[:8000]}")
  data = _parse_json_obj(runner.run_agent("Slice Triage Auditor", prompt, read_only=True, context=_sctx({"task_id": task.task_id, "workspace_id": workspace_id, "phase": "triage"})))
  dec = str(data.get("decision") or "").strip().upper()
  if dec == "SPLIT_TASK":
    items = data.get("tasks")
    if not isinstance(items, list) or not (2 <= len(items) <= 3): raise DeliveryError("SPLIT_TASK requires 2-3 tasks")
    nodes = tuple(_node_from_spec(x, task) for x in items)
    if len({n.task_id for n in nodes}) != len(nodes) or any(_sig(n) == _sig(task) for n in nodes): raise DeliveryError("SPLIT_TASK duplicate/unchanged")
    workspace.release(project_root, workspace_id, holder, discard=True)
    return TriageOutcome("SPLIT_TASK", split_tasks=nodes, diff_snapshot=safe, workspace_id=workspace_id)
  if dec == "REWRITE_TASK":
    if not isinstance(rn := data.get("task"), Mapping): raise DeliveryError("REWRITE_TASK requires task")
    rw = _node_from_spec(rn, task)
    if _sig(rw) == _sig(task): raise DeliveryError("REWRITE_TASK unchanged spec rejected")
    workspace.release(project_root, workspace_id, holder, discard=True)
    return TriageOutcome("REWRITE_TASK", rewritten_task=rw, diff_snapshot=safe, workspace_id=workspace_id)
  if dec == "REQUEST_OVERRIDE":
    lines = [ln.strip() for ln in str(data.get("justification") or "").splitlines() if ln.strip()][:5]
    if not lines: raise DeliveryError("REQUEST_OVERRIDE requires justification")
    note = sanitize_prompt_text("\n".join(lines))
    workspace.park(project_root, workspace_id, holder, reason=note)
    return TriageOutcome("REQUEST_OVERRIDE", justification=note, diff_snapshot=safe, workspace_id=workspace_id)
  raise DeliveryError(f"unsupported triage decision: {dec!r}")


def _ex(ws: WorkspacePort, rt: Path, wid: str, cmd: Sequence[str]) -> tuple[int, str, str]:
  r = ws.exec(rt, wid, list(cmd)); return r.exit_code, r.stdout or "", r.stderr or ""
def _ok(ws: WorkspacePort, rt: Path, wid: str, cmd: Sequence[str], lbl: str) -> str:
  c, o, e = _ex(ws, rt, wid, cmd)
  if c != 0: raise DeliveryError(f"{lbl} failed: {sanitize_prompt_text((e or o or str(c)).strip())}")
  return o
def _base_moved(ws: WorkspacePort, rt: Path, wid: str, base: str, st: StateStore | None = None, repo: str = "") -> bool:
  if st is not None:
    with st.merge_lock(repo, "__fetch__"): _ok(ws, rt, wid, ["git", "fetch", "origin", base], "git fetch")
  else: _ok(ws, rt, wid, ["git", "fetch", "origin", base], "git fetch")
  c, o, e = _ex(ws, rt, wid, ["git", "merge-base", "--is-ancestor", f"origin/{base}", "HEAD"])
  if c in (0, 1): return c == 1
  raise DeliveryError(f"git merge-base failed: {sanitize_prompt_text((e or o or str(c)).strip())}")
def _val_ws_tw(ws: WorkspacePort, rt: Path, wid: str, base: str, pol: SizePolicy) -> TestWriterValidation | None:
  out = _ok(ws, rt, wid, ["git", "log", "--reverse", "--format=%H%x1f%s%x1f%P", f"origin/{base}..HEAD"], "git log")
  cs = tuple(CommitInfo(p[0].strip(), p[1], tuple(p[2].split()) if len(p) > 2 and p[2].strip() else ()) for ln in out.splitlines() if len(p := ln.split("\x1f")) >= 2 and p[0].strip())
  if (tw := find_test_writer_commit(cs)) is None: return None
  b2t = _ok(ws, rt, wid, ["git", "diff", "-M", f"origin/{base}...{tw.sha}"], "git diff")
  t2h = "" if tw.sha == cs[-1].sha else _ok(ws, rt, wid, ["git", "diff", "-M", f"{tw.sha}..HEAD"], "git diff")
  return validate_test_writer(cs, parse_unified_diff(b2t), parse_unified_diff(t2h), pol)
def _val_pr_tw(fg: ForgePort, repo: str, pr: PRSnapshot, pol: SizePolicy) -> TestWriterValidation | None:
  if (tw := find_test_writer_commit(pr.commits)) is None: return None
  return validate_test_writer(pr.commits, fg.compare_commits(repo, pr.base_sha, tw.sha), () if tw.sha == pr.head_sha else fg.compare_commits(repo, tw.sha, pr.head_sha), pol)
def _prompt(role: str, t: TaskNode, br: str, base: str, extra: str) -> str:
  return sanitize_prompt_text(f"Role: {role}\nTask: {t.task_id} - {t.title}\nBranch: {br} -> {base}\nProblem: {t.problem}\nBoundaries: {list(t.boundaries)}\nAcceptance: {list(t.acceptance_criteria)}\nTest: {t.test_command or '(none)'}\n{extra}")


class DeliveryEngine:
  """Coordinates DAG waves, isolated workers, rebase lock, watch, merge, and triage."""

  def __init__(
    self, config: ProjectConfig, *, workspace: WorkspacePort, forge: ForgePort, state: StateStore,
    runner: SubagentRunner, trackers: Sequence[TrackerPort] = (), reviewers: Sequence[ReviewerPort] = (),
    holder: str = "delivery-engine", session_id: str | None = None,
    pr_opener: Callable[[TaskNode, str, str], int] | None = None,
    watch_poll_interval: float = 15.0, watch_max_polls: int | None = None,
    sleep_fn: Callable[[float], None] = time.sleep, max_fix_rounds: int = 3,
    action_resolver: Callable[[str, str], Any] | None = None,
    post_merge_sync: Callable[[Path, str], str | None] | None = None,
  ) -> None:
    self.config, self.workspace, self.forge, self.state, self.runner = config, workspace, forge, state, runner
    self.trackers, self.reviewers, self.holder, self.session_id = tuple(trackers), tuple(reviewers), holder, session_id
    self.pr_opener, self.watch_poll_interval, self.watch_max_polls = pr_opener, watch_poll_interval, watch_max_polls
    self.sleep_fn, self.max_fix_rounds, self.action_resolver = sleep_fn, max_fix_rounds, action_resolver
    self.post_merge_sync = post_merge_sync

  def _resolve_actions(self) -> Callable[[str, str], Any] | None:
    if self.action_resolver is not None: return self.action_resolver
    if not any(h.enabled for h in self.config.hooks): return None
    from adapters.cli_env import resolve_cli_env
    from adapters.registry import ExtensionRegistry
    self.action_resolver = ExtensionRegistry.from_env(resolve_cli_env(), project_root=self.config.project_root).resolve_action
    return self.action_resolver

  def _hook(self, stage: str, when: Literal["before", "after"], task: TaskNode, wid: str, br: str, base: str, pr: int | None = None, sha: str = "", v: GateVerdict | None = None) -> tuple[str, str, GateVerdict | None] | None:
    if not any(h.enabled and h.stage == stage and h.when == when for h in self.config.hooks): return None
    ev = StageHookEvent(stage=stage, when=when, repo=self.config.forge.repo, project_root=self.config.project_root, workspace_id=wid, branch=br, base_branch=base, pr_number=pr, head_sha=sha, task_id=task.task_id, session_id=self.session_id or "", read_only=False, verdict=v, workspace=self.workspace, forge=self.forge)
    dr = dispatch_hooks(self.config.hooks, ev, action_resolver=self._resolve_actions())
    if not dr.ok: return ("BLOCKED_INFRA", dr.error, None)
    if dr.outcome.decision == "tighten" and dr.outcome.verdict is not None:
      hv = dr.outcome.verdict
      return (hv.status, hv.reason or dr.outcome.reason, hv)
    return None

  def _park(self, t: TaskNode, br: str, wid: str, pr: int | None, sha: str, st: str, rsn: str, v: GateVerdict | None = None) -> TaskDeliveryResult:
    note = sanitize_prompt_text(rsn or st)
    self.workspace.park(self.config.project_root, wid, self.holder, reason=note)
    return TaskDeliveryResult(t.task_id, br, st, wid, pr, sha, False, True, v, reason=note)

  def _rel(self, t: TaskNode, br: str, wid: str, pr: int, sha: str, v: GateVerdict) -> TaskDeliveryResult:
    rcpt = self.state.read_receipt(self.config.forge.repo, sha) if sha else None
    if v.status in _REL_OK and (not self.config.gates.pr_gate_required or bool(rcpt and rcpt.allow_release)):
      if hk := self._hook("release", "before", t, wid, br, self.config.forge.default_branch, pr, sha, v):
        return self._park(t, br, wid, pr, sha, hk[0], hk[1], hk[2] or v)
      self.workspace.release(self.config.project_root, wid, self.holder, discard=False)
      if hk := self._hook("release", "after", t, wid, br, self.config.forge.default_branch, pr, sha, v):
        return TaskDeliveryResult(t.task_id, br, v.status, wid, pr, sha, True, False, v, reason=sanitize_prompt_text(f"{v.reason}; hook_error: {hk[1] or hk[0]}"))
      return TaskDeliveryResult(t.task_id, br, v.status, wid, pr, sha, True, False, v, reason=v.reason)
    return self._park(t, br, wid, pr, sha, v.status, f"{v.status}: allow_release receipt missing", v)

  def _eff(self, t: TaskNode, wid: str, br: str, base: str, pr: int | None, snap: PRSnapshot | None = None, diff: str | None = None) -> GatePolicy:
    if snap and snap.changed_files: files: list[str] | None = [f.path for f in snap.changed_files]
    elif diff is not None or self.config.path_rules:
      raw = diff if diff is not None else str(self.workspace.fs_diff(self.config.project_root, wid, base_ref=f"origin/{base}").get("diff") or "")
      files = [f.path for f in parse_unified_diff(raw)] or None
    else: files = None
    return resolve_effective_gates(self.config, changed_files=files, pr_number=pr, task_id=t.task_id, session_id=self.session_id, head_ref=br, workspace=self.workspace)[0]

  def _triage_large(self, t: TaskNode, wid: str, br: str, base: str, pr: int | None = None, out: str = "", v: GateVerdict | None = None) -> TaskDeliveryResult | None:
    diff = str(self.workspace.fs_diff(self.config.project_root, wid, base_ref=f"origin/{base}").get("diff") or "")
    pol = self._eff(t, wid, br, base, pr, diff=diff).size
    bg = evaluate_diff_budget(parse_unified_diff(diff), pol)
    if v is None and not bg.exceeded_bucket and "SLICE_TOO_LARGE" not in out: return None
    if hk := self._hook("triage", "before", t, wid, br, base, pr, v=v):
      return self._park(t, br, wid, pr, "", hk[0], hk[1], hk[2] or v)
    tr = triage_slice_too_large(t, config=self.config, workspace=self.workspace, project_root=self.config.project_root, workspace_id=wid, holder=self.holder, base_branch=base, runner=self.runner, diff_text=diff, size_policy=pol)
    if hk := self._hook("triage", "after", t, wid, br, base, pr, v=v):
      return TaskDeliveryResult(t.task_id, br, hk[0], wid, pr, "", tr.decision in ("SPLIT_TASK", "REWRITE_TASK"), tr.decision == "REQUEST_OVERRIDE", hk[2] or v, tr, sanitize_prompt_text(hk[1] or hk[0]))
    return TaskDeliveryResult(t.task_id, br, tr.decision, wid, pr, "", tr.decision in ("SPLIT_TASK", "REWRITE_TASK"), tr.decision == "REQUEST_OVERRIDE", v, tr, tr.justification or (v.reason if v else bg.exceeded_bucket) or "SLICE_TOO_LARGE")

  def _run_fix(self, task: TaskNode, wid: str, br: str, base: str, pr_number: int | None, im_s: str, msg: str) -> TaskDeliveryResult | None:
    if hk := self._hook("fix", "before", task, wid, br, base, pr_number):
      return self._park(task, br, wid, pr_number, "", hk[0], hk[1], hk[2])
    if tr := self._triage_large(task, wid, br, base, pr_number, self._agent("Gate Fixer", "gate-fixer", task, wid, br, base, im_s, msg)): return tr
    if hk := self._hook("fix", "after", task, wid, br, base, pr_number):
      return self._park(task, br, wid, pr_number, "", hk[0], hk[1], hk[2])
    return None

  def _agent(self, role: str, phase: str, t: TaskNode, wid: str, br: str, base: str, sess: str, extra: str) -> str:
    return self.runner.run_agent(role, _prompt(role, t, br, base, extra), read_only=False, context=_sctx({"task_id": t.task_id, "branch": br, "base_branch": base, "workspace_id": wid, "session_id": sess, "phase": phase}))

  def deliver_task(
    self, task: TaskNode, *, base_branch: str | None = None, staging_merge: bool = False,
    workspace_id: str | None = None, pr_number: int | None = None,
    test_writer_session: str | None = None, implementer_session: str | None = None,
  ) -> TaskDeliveryResult:
    base, _ = validate_parallelism(self.config, self.state, base_branch=base_branch, staging_merge=staging_merge, max_parallel=1)
    tw_s, im_s = test_writer_session or f"tw-{task.task_id}-{secrets.token_hex(6)}", implementer_session or f"impl-{task.task_id}-{secrets.token_hex(6)}"
    if tw_s == im_s: raise DeliveryError("implementer_session must differ from test_writer_session")
    rt, repo, sb = self.config.project_root, self.config.forge.repo, (base if staging_merge else None)
    if pr_number is None and (found := self.forge.find_open_prs_by_head(repo, task.branch)): pr_number = found[0].number
    snap = self.forge.fetch_pr_snapshot(repo, pr_number) if pr_number is not None else None
    br = snap.head_ref if snap and snap.head_ref else task.branch
    if hk := self._hook("acquire", "before", task, workspace_id or "", br, base, pr_number):
      return TaskDeliveryResult(task.task_id, br, hk[0], workspace_id or "", pr_number, "", False, False, hk[2], reason=sanitize_prompt_text(hk[1] or hk[0]))
    if workspace_id:
      wid = self.workspace.resume(rt, workspace_id, self.holder, session_id=self.session_id).workspace_id
      try:
        with self.state.merge_lock(repo, "__fetch__"): _ok(self.workspace, rt, wid, ["git", "fetch", "origin", base], "git fetch")
      except DeliveryError as err: return self._park(task, br, wid, pr_number, "", "BLOCKED_INFRA", str(err))
    else:
      wid = self.workspace.acquire(rt, self.holder, session_id=self.session_id).workspace_id
      try:
        with self.state.merge_lock(repo, "__fetch__"):
          _ok(self.workspace, rt, wid, ["git", "fetch", "origin", base], "git fetch")
          if snap is not None: _ok(self.workspace, rt, wid, ["git", "fetch", "origin", br], "git fetch head")
        _ok(self.workspace, rt, wid, ["git", "checkout", "-B", br, f"origin/{br}" if snap else f"origin/{base}"], "git checkout")
      except DeliveryError as err:
        self.workspace.release(rt, wid, self.holder, discard=True)
        return TaskDeliveryResult(task.task_id, br, "BLOCKED_INFRA", wid, pr_number, reason=str(err))
    if hk := self._hook("acquire", "after", task, wid, br, base, pr_number):
      return self._park(task, br, wid, pr_number, "", hk[0], hk[1], hk[2])
    eff = self._eff(task, wid, br, base, pr_number, snap)
    if eff.test_agent_required and not task.skip_test_writer:
      try: tv = (_val_pr_tw(self.forge, repo, snap, eff.size) if snap else None) or _val_ws_tw(self.workspace, rt, wid, base, eff.size)
      except DeliveryError as err: return self._park(task, br, wid, pr_number, snap.head_sha if snap else "", "BLOCKED_INFRA", str(err))
      if tv is not None and not tv.valid: return self._park(task, br, wid, pr_number, snap.head_sha if snap else "", "FIX_CONTRACT", tv.reason)
      if tv is None:
        if hk := self._hook("test_writer", "before", task, wid, br, base, pr_number): return self._park(task, br, wid, pr_number, "", hk[0], hk[1], hk[2])
        tw_out = self._agent("Test Writer", "test-writer", task, wid, br, base, tw_s, "Commit failing tests prefixed with [test-writer] .")
        if tr := self._triage_large(task, wid, br, base, pr_number, tw_out): return tr
        try: tv = _val_ws_tw(self.workspace, rt, wid, base, self._eff(task, wid, br, base, pr_number, snap).size)
        except DeliveryError as err: return self._park(task, br, wid, pr_number, snap.head_sha if snap else "", "BLOCKED_INFRA", str(err))
        if tv is None or not tv.valid: return self._park(task, br, wid, pr_number, "", "FIX_CONTRACT", tv.reason if tv else "missing [test-writer] commit")
        if hk := self._hook("test_writer", "after", task, wid, br, base, pr_number): return self._park(task, br, wid, pr_number, "", hk[0], hk[1], hk[2])
    if pr_number is None:
      if hk := self._hook("implement", "before", task, wid, br, base): return self._park(task, br, wid, None, "", hk[0], hk[1], hk[2])
      im_out = self._agent("Implementer", "implementer", task, wid, br, base, im_s, "Implement task without weakening [test-writer] assertions, then commit and push the branch.")
      eff = self._eff(task, wid, br, base, None)
      if eff.test_agent_required and not task.skip_test_writer:
        try: ta = _val_ws_tw(self.workspace, rt, wid, base, eff.size)
        except DeliveryError as err: return self._park(task, br, wid, None, "", "BLOCKED_INFRA", str(err))
        if ta is None or not ta.valid: return self._park(task, br, wid, None, "", "FIX_CONTRACT", ta.reason if ta else "missing [test-writer] commit")
      if tr := self._triage_large(task, wid, br, base, None, im_out): return tr
      if hk := self._hook("implement", "after", task, wid, br, base): return self._park(task, br, wid, None, "", hk[0], hk[1], hk[2])
      if hk := self._hook("open_pr", "before", task, wid, br, base): return self._park(task, br, wid, None, "", hk[0], hk[1], hk[2])
      if found := self.forge.find_open_prs_by_head(repo, br): pr_number = found[0].number
      elif self.pr_opener is not None: pr_number = self.pr_opener(task, br, base)
      else: return self._park(task, br, wid, None, "", "ERROR", "no open PR found for branch")
      if hk := self._hook("open_pr", "after", task, wid, br, base, pr_number): return self._park(task, br, wid, pr_number, "", hk[0], hk[1], hk[2])
    fix_r, drift_r, need_push = 0, 0, False
    gkw = {"forge": self.forge, "state": self.state, "trackers": self.trackers, "reviewers": self.reviewers, "workspace": self.workspace, "staging_base": sb, "session_id": self.session_id, "workspace_id": wid, "task_id": task.task_id, "action_resolver": self._resolve_actions()}
    while True:
      fix_req: tuple[str, str] | None = None
      try:
        with self.state.merge_lock(repo, base):
          moved = _base_moved(self.workspace, rt, wid, base, self.state, repo)
          if moved or need_push:
            rc, ro, re_ = _ex(self.workspace, rt, wid, ["git", "rebase", f"origin/{base}"]) if moved else (0, "", "")
            if rc == 0 and moved: need_push = True
            if rc != 0: fix_req = ("FIX_CONFLICTS", re_ or ro or "rebase conflict")
            else:
              tc, to, te = _ex(self.workspace, rt, wid, ["sh", "-lc", task.test_command]) if task.test_command else (0, "", "")
              if tc != 0: fix_req = ("FIX_CI", te or to or "test_command failed")
              elif need_push: _ok(self.workspace, rt, wid, ["git", "push", "--force-with-lease", "origin", br], "git push"); need_push = False
      except DeliveryError as err: return self._park(task, br, wid, pr_number, "", "BLOCKED_INFRA", str(err))
      if fix_req is not None:
        st, msg = fix_req
        if fix_r >= self.max_fix_rounds: return self._park(task, br, wid, pr_number, "", st, msg)
        fix_r += 1; need_push = need_push or st == "FIX_CONFLICTS"
        if fr := self._run_fix(task, wid, br, base, pr_number, im_s, f"Fix {st}: {msg}"): return fr
        continue
      v = _ge.watch_pr(repo, pr_number, self.config, poll_interval=self.watch_poll_interval, max_polls=self.watch_max_polls, sleep_fn=self.sleep_fn, **gkw)
      if v.exit_code == 0 and v.status == "OK":
        recheck = False
        try:
          with self.state.merge_lock(repo, base):
            if _base_moved(self.workspace, rt, wid, base, self.state, repo):
              drift_r += 1
              if drift_r > self.max_fix_rounds: return self._park(task, br, wid, pr_number, "", "HEAD_DRIFTED", "base moved before merge")
              recheck = True
            else:
              sn = self.forge.fetch_pr_snapshot(repo, pr_number)
              mv = _ge.merge_pr(repo, pr_number, self.config, _run_eval_hooks=False, post_merge_sync=self.post_merge_sync, **gkw)
        except DeliveryError as err: return self._park(task, br, wid, pr_number, "", "BLOCKED_INFRA", str(err))
        if recheck: continue
        if mv.exit_code == 0 and mv.status == "MERGED": return self._rel(task, br, wid, pr_number, sn.head_sha, mv)
        if mv.exit_code == 6 or mv.status in ("HEAD_DRIFTED", "FIX_CONFLICTS"):
          drift_r += 1
          if drift_r > self.max_fix_rounds: return self._park(task, br, wid, pr_number, sn.head_sha, mv.status, mv.reason, mv)
          continue
        v = mv
      if v.status in ("READY_NO_MERGE", "NEEDS_OWNER"): return self._rel(task, br, wid, pr_number, self.forge.fetch_pr_snapshot(repo, pr_number).head_sha, v)
      if v.status == "PR_TOO_LARGE": return self._triage_large(task, wid, br, base, pr_number, v=v) or self._park(task, br, wid, pr_number, "", v.status, v.reason, v)
      if v.status in _PARK_ST or v.exit_code in (1, 4, 5, 7): return self._park(task, br, wid, pr_number, "", v.status, v.reason, v)
      if v.exit_code == 3:
        try:
          if v.status == "FIX_CONFLICTS" and drift_r < self.max_fix_rounds and _base_moved(self.workspace, rt, wid, base, self.state, repo):
            drift_r += 1; continue
        except DeliveryError as err: return self._park(task, br, wid, pr_number, "", "BLOCKED_INFRA", str(err))
        if fix_r >= self.max_fix_rounds: return self._park(task, br, wid, pr_number, "", v.status, v.reason, v)
        fix_r += 1
        if fr := self._run_fix(task, wid, br, base, pr_number, im_s, f"Fix {v.status}: {v.reason}"): return fr
        continue
      if v.exit_code == 6 and drift_r < self.max_fix_rounds: drift_r += 1; continue
      return self._park(task, br, wid, pr_number, "", v.status, v.reason, v)

  def deliver_plan(self, tasks: Sequence[TaskNode], *, base_branch: str | None = None, staging_merge: bool = False, max_parallel: int = 1) -> DeliveryReport:
    base, limit = validate_parallelism(self.config, self.state, base_branch=base_branch, staging_merge=staging_merge, max_parallel=max_parallel)
    waves, results, ok_ids = plan_waves(tasks), {}, set()
    for wave in waves:
      runnable: list[TaskNode] = []
      for t in wave:
        if bad := next((d for d in t.depends_on if d not in ok_ids), None):
          results[t.task_id] = TaskDeliveryResult(t.task_id, t.branch, "BLOCKED_DEPENDENCY", reason=f"dependency {bad!r} failed")
        else: runnable.append(t)
      if limit == 1 or len(runnable) <= 1: wres = [self.deliver_task(t, base_branch=base, staging_merge=staging_merge) for t in runnable]
      else:
        with ThreadPoolExecutor(max_workers=min(limit, len(runnable))) as pool:
          wres = [f.result() for f in [pool.submit(self.deliver_task, t, base_branch=base, staging_merge=staging_merge) for t in runnable]]
      for r in wres:
        results[r.task_id] = r
        if r.status in _REL_OK and r.released: ok_ids.add(r.task_id)
    ordered = tuple(results[t.task_id] for t in tasks)
    return DeliveryReport(tuple(tuple(t.task_id for t in w) for w in waves), ordered, all(r.status in _REL_OK and r.released for r in ordered))
