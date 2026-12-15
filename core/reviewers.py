"""Pure built-in ReviewerPort implementations."""

from __future__ import annotations

from core import models as M

_FAIL_CONCLUSIONS = frozenset({"failure", "cancelled", "timed_out", "action_required"})
_COMPLETE_STATES = frozenset({"completed", "complete"})


def _low(val: str | None) -> str:
    return (val or "").lower()


class CheckRunReviewer:
    """Evaluate exact case-insensitive check-run requirements on a pull request."""

    kind = "check-run"

    def __init__(self, config: M.ReviewerConfig | None = None, _env: object = None) -> None:
        opts = config.options if config else {}
        raw = [*(opts.get("names") or ()), opts.get("name")]
        self._names = tuple(dict.fromkeys(str(n).strip() for n in raw if n and str(n).strip()))

    def evaluate(self, pr: M.PRSnapshot, context: M.ReviewEvalContext) -> M.ReviewerVerdict:
        if not self._names:
            return M.ReviewerVerdict("ERROR", "missing names")
        allow_status = context.config.gates.allow_commit_status
        checks = [c for c in pr.checks if allow_status or not c.is_commit_status]
        waiting: list[str] = []
        for req in self._names:
            target = req.strip().lower()
            hits = [c for c in checks if c.name.strip().lower() == target]
            if not hits:
                waiting.append(req)
                continue
            if any(_low(c.conclusion) in _FAIL_CONCLUSIONS for c in hits if _low(c.status) in _COMPLETE_STATES):
                return M.ReviewerVerdict("FINDINGS", f"failed:{req}")
            if any(_low(c.status) not in _COMPLETE_STATES or _low(c.conclusion) != "success" for c in hits):
                waiting.append(req)
        if waiting:
            return M.ReviewerVerdict("WAIT", f"wait:{','.join(waiting)}")
        return M.ReviewerVerdict("CLEAN", "ok")

    def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> None:
        return None


class HumanApprovalReviewer:
    """Evaluate human approvals on the current head commit."""

    kind = "human-approval"

    def __init__(self, config: M.ReviewerConfig | None = None, _env: object = None) -> None:
        opts = config.options if config else {}
        self._min = max(1, int(opts.get("min_approvals", 1)))
        self._excl = {str(x).lower() for x in (opts.get("exclude_logins") or ())}
        raw_markers = opts.get("exclude_body_markers")
        if isinstance(raw_markers, str):
            self._markers: tuple[str, ...] = (raw_markers,) if raw_markers else ()
        else:
            self._markers = tuple(str(m) for m in (raw_markers or ()) if m is not None and str(m))

    def evaluate(self, pr: M.PRSnapshot, context: M.ReviewEvalContext) -> M.ReviewerVerdict:
        head = context.head_sha.lower()
        latest: dict[str, str] = {}
        for rv in pr.reviews:
            login = rv.author.lower()
            state = rv.state.upper()
            body = rv.body or ""
            if (
                rv.commit_oid.lower() != head
                or rv.is_bot
                or login.endswith("[bot]")
                or login == pr.author.lower()
                or login in self._excl
                or any(marker in body for marker in self._markers)
            ):
                continue
            if state in ("APPROVED", "CHANGES_REQUESTED"):
                latest[login] = state
        if "CHANGES_REQUESTED" in latest.values():
            return M.ReviewerVerdict("FINDINGS", "changes")
        ok = sum(state == "APPROVED" for state in latest.values())
        if ok >= self._min:
            return M.ReviewerVerdict("CLEAN", f"{ok} ok")
        return M.ReviewerVerdict("NEEDS_OWNER", f"need {self._min}/{ok}")

    def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> None:
        return None
