"""Human approval ReviewerPort."""
from typing import Any
from core import models as M

class HumanApprovalReviewer:
  kind = "human-approval"
  def __init__(self, config: M.ReviewerConfig | None = None, _env: Any = None) -> None:
    o = config.options if config else {}
    self._min, self._excl = max(1, int(o.get("min_approvals", 1))), {str(x).lower() for x in o.get("exclude_logins", ())}
  def evaluate(self, pr: M.PRSnapshot, context: M.ReviewEvalContext) -> M.ReviewerVerdict:
    head, latest = context.head_sha.lower(), {}
    for rv in pr.reviews:
      lg, st = rv.author.lower(), rv.state.upper()
      if rv.commit_oid.lower() != head or rv.is_bot or lg.endswith("[bot]") or lg == pr.author.lower() or lg in self._excl or "<!-- auto-review:" in rv.body or "Automated review. Not an approval." in rv.body: continue
      if st in ("APPROVED", "CHANGES_REQUESTED"): latest[lg] = st
    if "CHANGES_REQUESTED" in latest.values(): return M.ReviewerVerdict("FINDINGS", "changes")
    ok = sum(s == "APPROVED" for s in latest.values())
    return M.ReviewerVerdict("CLEAN", f"{ok} ok") if ok >= self._min else M.ReviewerVerdict("NEEDS_OWNER", f"need {self._min}/{ok}")
  def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> str | None: return None
