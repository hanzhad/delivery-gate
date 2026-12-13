"""GitHub Issues TrackerPort."""
import re
from typing import Any, Sequence
from adapters.forges.github import ForgeError, Runner, gh_api, gh_list, run_cmd
from adapters.trackers import hit
from core import models as M

REPO_RE, BARE_RE = re.compile(r"(?<![\w.-])([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(\d+)\b"), re.compile(r"(?<![\w/&#.-])#(\d+)(?![\w-])")
V, PM = M.TrackerValidation, M.PlanTicketMapping
class GitHubIssuesTracker:
  kind = "github-issues"
  def __init__(self, config: M.TrackerConfig | None = None, _env: Any = None, *, runner: Runner | None = None) -> None:
    self._repos, self._r = tuple(str(r) for r in (config.options if config else {}).get("repos", ())), runner or run_cmd
  def extract_refs(self, text: str) -> list[M.TaskRef]:
    seen, out, all_r, ok, df = set(), [], "*" in self._repos, {r.lower() for r in self._repos}, next((r for r in self._repos if r != "*"), "")
    add = lambda k, raw: seen.add(k) or out.append(M.TaskRef("github-issues", k, raw))
    for m in REPO_RE.finditer(text or ""):
      if (all_r or m.group(1).lower() in ok) and (k := f"{m.group(1)}#{m.group(2)}") not in seen: add(k, m.group(0))
    for m in (BARE_RE.finditer(text or "") if df else ()):
      if (k := f"{df}#{m.group(1)}") not in seen: add(k, m.group(0))
    return out
  def validate_open(self, ref: M.TaskRef) -> M.TrackerValidation:
    if "#" not in ref.key: return V(False, "invalid", "missing #")
    rp, num = ref.key.split("#", 1)
    try:
      d = gh_api(self._r, f"repos/{rp}/issues/{num}") or {}; st = str(d.get("state") or "")
      ok = st.upper() == "OPEN" and "pull_request" not in d
      return V(ok, st.lower(), None if ok else "closed/pr")
    except (ForgeError, RuntimeError, ValueError) as e: return V(False, "error", str(e))
  def ensure_plan_tickets(self, plan: Sequence[M.TaskNode], staging_branch: str) -> M.PlanTicketMapping:
    if not plan: raise ValueError("empty")
    if not (rp := next((r for r in self._repos if r != "*"), "")): raise ValueError("repos[0] required")
    ep, sb = f"repos/{rp}/issues", staging_branch
    pm, post = f"<!-- plan:{sb} -->", lambda t, b: gh_api(self._r, ep, method="POST", payload={"title": t, "body": b})
    iss = [x for x in gh_list(self._r, f"{ep}?state=open") if isinstance(x, dict) and "pull_request" not in x]
    par = next((i for i in iss if hit(i, "body", pm, sb, par=True)), None) or post(f"[{sb}] Plan", f"{pm}\n{sb}")
    pnum, pid = int(par["number"]), f"#{par['number']}"
    if len(plan) == 1: return PM(pid, {plan[0].task_id: pid}, "checklist")
    if len(plan) <= 3:
      gh_api(self._r, f"{ep}/{pnum}", method="PATCH", payload={"body": f"{pm}\n{sb}\n" + "\n".join(f"- [ ] {t.task_id}: {t.title} (Part of {pid})" for t in plan)})
      return PM(pid, {t.task_id: pid for t in plan}, "checklist")
    stx = {}
    for t in plan:
      cm = f"<!-- task:{pid}:{t.task_id} -->"
      ch = next((i for i in iss if hit(i, "body", cm, f"Part of {pid}", t.task_id)), None)
      if not ch:
        deps = f"\nBlocked by: {','.join(t.depends_on)}" if t.depends_on else ""
        ch = post(f"[{t.task_id}] {t.title}", f"{cm}\nPart of {pid}\n{t.task_id}\n{t.branch}{deps}")
      stx[t.task_id] = f"#{ch['number']}"
    return PM(pid, stx, "sub_issues")
