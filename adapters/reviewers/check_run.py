"""Check-run ReviewerPort."""
from typing import Any
from core import models as M

FAIL, _lw = {"failure", "cancelled", "timed_out", "action_required"}, (lambda x: (x or "").lower())
class CheckRunReviewer:
  kind = "check-run"
  def __init__(self, config: M.ReviewerConfig | None = None, _env: Any = None) -> None:
    o = config.options if config else {}
    self._names = tuple(dict.fromkeys([str(n) for n in o.get("names", ()) if str(n).strip()] + ([str(o["name"])] if o.get("name") else [])))
  def evaluate(self, pr: M.PRSnapshot, context: M.ReviewEvalContext) -> M.ReviewerVerdict:
    if not self._names: return M.ReviewerVerdict("CLEAN", "none")
    chks, wait = [c for c in pr.checks if context.config.gates.allow_commit_status or not c.is_commit_status], []
    for req in self._names:
      hits = [c for c in chks if c.name.strip().lower() == req.strip().lower()]
      if not hits: wait.append(req); continue
      if any(_lw(c.conclusion) in FAIL for c in hits if _lw(c.status) in ("completed", "complete")): return M.ReviewerVerdict("FINDINGS", f"failed:{req}")
      if any(_lw(c.status) not in ("completed", "complete") or _lw(c.conclusion) != "success" for c in hits): wait.append(req)
    return M.ReviewerVerdict("WAIT", f"wait:{','.join(wait)}") if wait else M.ReviewerVerdict("CLEAN", "ok")
  def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> str | None: return None
