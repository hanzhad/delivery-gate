"""Linear TrackerPort."""
import json, os, re, urllib.request
from typing import Any, Callable, Mapping, Sequence
from adapters.trackers import hit
from core import models as M

KEY_RE, GQL = re.compile(r"\b([A-Z][A-Z0-9]+-\d+)\b"), "https://api.linear.app/graphql"
Transport = Callable[[str, Mapping[str, Any]], Mapping[str, Any]]
_nd, V, PM = (lambda d, k: (d.get(k) or {}).get("nodes") or ()), M.TrackerValidation, M.PlanTicketMapping
class LinearTracker:
  kind = "linear"
  def __init__(self, config: M.TrackerConfig | None = None, _env: Any = None, *, transport: Transport | None = None) -> None:
    o = config.options if config else {}
    self._teams = {str(t).upper() for t in o.get("teams", ("*",))} or {"*"}
    self._def = str(o.get("default_team") or next((t for t in self._teams if t != "*"), "")).upper()
    self._tx = transport
  def _gql(self, q, v=None):
    if self._tx is not None: return self._tx(q, v or {}).get("data") or {}
    if not (k := os.environ.get("LINEAR_API_KEY", "").strip()): raise RuntimeError("LINEAR_API_KEY")
    req = urllib.request.Request(GQL, json.dumps({"query": q, "variables": dict(v or {})}).encode(), {"Authorization": k, "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=20) as r: d = json.loads(r.read().decode())
    if d.get("errors"): raise RuntimeError(str(d["errors"][0].get("message") or d["errors"]))
    return d.get("data") or {}
  def extract_refs(self, text: str) -> list[M.TaskRef]:
    return [M.TaskRef("linear", k, k) for k in dict.fromkeys(m.group(1) for m in KEY_RE.finditer(text or "")) if "*" in self._teams or k.split("-", 1)[0] in self._teams]
  def validate_open(self, ref: M.TaskRef) -> M.TrackerValidation:
    try:
      if not (iss := self._gql("query($id:String!){issue(id:$id){id identifier state{name type}}}", {"id": ref.key}).get("issue")):
        return V(False, "not_found", "missing")
      st = iss.get("state") or {}; tp, nm = st.get("type", "").lower(), st.get("name", "")
      ok = tp not in ("completed", "canceled")
      return V(ok, nm or tp, None if ok else f"state:{nm or tp}")
    except (OSError, RuntimeError, ValueError) as e: return V(False, "error", str(e))
  def ensure_plan_tickets(self, plan: Sequence[M.TaskNode], staging_branch: str) -> M.PlanTicketMapping:
    if not plan: raise ValueError("empty")
    q, sb = self._gql, staging_branch; pm = f"<!-- plan:{sb} -->"
    ic = lambda **kw: (q("mutation($i:IssueCreateInput!){issueCreate(input:$i){issue{id identifier}}}", {"i": kw}).get("issueCreate") or {}).get("issue") or {}
    ns = [n for n in _nd(q("query($q:String!){issues(filter:{title:{contains:$q}}){nodes{id identifier title description state{type} team{id} children{nodes{id identifier title description}}}}}", {"q": sb}), "issues") if (n.get("state") or {}).get("type", "").lower() != "canceled"]
    par = next((n for n in ns if hit(n, "description", pm, sb, par=True)), None)
    tid = (par.get("team") or {}).get("id") if par else None
    if not par:
      if not (ts := _nd(q("query{teams{nodes{id key}}}"), "teams")): raise RuntimeError("no team")
      tid = next((t for t in ts if t.get("key", "").upper() == self._def), ts[0])["id"]
      par = ic(teamId=tid, title=f"[{sb}] Plan", description=f"{pm}\n{sb}")
    pid, pu = par["identifier"], par["id"]
    if len(plan) == 1: return PM(pid, {plan[0].task_id: pid}, "checklist")
    if len(plan) <= 3:
      q("mutation($id:String!,$d:String!){issueUpdate(id:$id,input:{description:$d}){success}}", {"id": pu, "d": f"{pm}\n{sb}\n" + "\n".join(f"- [ ] {t.task_id}: {t.title} (Part of {pid})" for t in plan)})
      return PM(pid, {t.task_id: pid for t in plan}, "checklist")
    ex, uu, ids = _nd(par, "children"), {}, {}
    for t in plan:
      cm = f"<!-- task:{pid}:{t.task_id} -->"
      ch = next((c for c in ex if hit(c, "description", cm, f"Part of {pid}", t.task_id)), None) or ic(teamId=tid, parentId=pu, title=f"[{t.task_id}] {t.title}", description=f"{cm}\nPart of {pid}\n{t.task_id}")
      uu[t.task_id], ids[t.task_id] = ch["id"], ch["identifier"]
    for t in plan:
      for d in t.depends_on:
        if d in uu: q("mutation($i:IssueRelationCreateInput!){issueRelationCreate(input:$i){success}}", {"i": {"type": "blocks", "issueId": uu[d], "relatedIssueId": uu[t.task_id]}})
    return PM(pid, ids, "sub_issues")
