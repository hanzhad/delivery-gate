"""AutoReview ReviewerPort."""
from datetime import datetime, timezone
import json, os, re, shutil
from pathlib import Path
from typing import Any, Callable, Sequence
from adapters.forges.github import run_cmd
from core import models as M

MK_RE, LEGACY = re.compile(r"<!--\s*auto-review:\s*(\{.*?\})\s*-->", re.DOTALL), "Automated review. Not an approval."
Runner = Callable[[Sequence[str]], M.ExecResult]
_hit, _j, _lw = (lambda s, h: bool(s and len(s) >= 7 and (h.startswith(s) or s.startswith(h)))), json.loads, (lambda x: str(x or "").lower())
def _ts_key(raw: str) -> tuple[int, float]:
  s = raw.strip()
  if not s: return (0, 0.0)
  try:
    dt = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s)
    return (1, (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp())
  except ValueError: return (0, 0.0)
V = M.ReviewerVerdict
class AutoReviewReviewer:
  kind = "auto-review"
  def __init__(self, config: M.ReviewerConfig | None = None, _env: Any = None, *, runner: Runner | None = None, projects_file: Path | None = None, ssh_target: str | None = None) -> None:
    o = config.options if config else {}
    raw = o.get("trusted_logins") or o.get("trusted_authors") or o.get("author")
    raw_ssh = ssh_target if ssh_target is not None else o.get("ssh_target")
    self._h, self._r, self._pf = o.get("harness"), runner or run_cmd, projects_file
    self._default_r = runner is None or runner is run_cmd
    self._ssh = str(raw_ssh).strip() if raw_ssh is not None else ""
    self._tr = {s for x in ([raw] if isinstance(raw, str) else raw or ()) if (s := _lw(x).strip())}
  def _cmd(self, sub: str, config: M.ProjectConfig | None = None) -> list[str]:
    tg = self._ssh
    if not tg and config is not None and config.workspace.kind == "agent-devcontainers" and shutil.which("auto-review") is None:
      tg = str(config.workspace.options.get("ssh_target") or "").strip()
      if not tg and str(config.workspace.options.get("transport") or "").strip().lower() == "wsl": tg = "wsl"
    if not tg and self._default_r and os.name == "nt" and shutil.which("auto-review") is None and shutil.which("wsl.exe"):
      tg = "wsl"
    if tg.lower() == "wsl": return ["wsl.exe", "--", "bash", "-lc", f"auto-review {sub} --json"]
    return ["ssh", "-T", tg, f"auto-review {sub} --json"] if tg and tg.lower() != "local" else ["auto-review", sub, "--json"]
  def _reg(self, config: M.ProjectConfig | None = None):
    pf = self._pf or (Path(p) if (p := os.environ.get("AUTO_REVIEW_PROJECTS_FILE", "").strip()) else None)
    if pf and pf.is_file(): return _j(pf.read_text(encoding="utf-8"))
    r = self._r(self._cmd("list", config))
    if r.exit_code: raise RuntimeError(r.stderr or "list")
    return _j(r.stdout)
  def health(self, config: M.ProjectConfig) -> dict[str, Any]:
    df = {"registered": False, "enabled": False, "paused": False}
    try: d = self._reg(config)
    except (OSError, RuntimeError, ValueError): return {"auto_review": df}
    rl, ent = config.forge.repo.lower(), (d.get("projects", d) if isinstance(d, dict) else d)
    hit = next((v for k, v in ent.items() if k.lower() == rl and isinstance(v, dict)), None) if isinstance(ent, dict) else next((e for e in (ent if isinstance(ent, list) else ()) if isinstance(e, dict) and _lw(e.get("repo")) == rl), None)
    return {"auto_review": df if hit is None else {"registered": True, "enabled": bool(hit.get("enabled", True)), "paused": bool(hit.get("paused", False))}}
  def evaluate(self, pr: M.PRSnapshot, context: M.ReviewEvalContext) -> V:
    h = self.health(context.config); ar = h["auto_review"]; bi = lambda m: V("BLOCKED_INFRA", m, health=h)
    if not (ar["registered"] and ar["enabled"] and not ar["paused"]): return bi("unavailable")
    try:
      r = self._r(self._cmd("status", context.config))
      if r.exit_code: return bi(r.stderr or "status")
      st = _j(r.stdout)
    except (OSError, ValueError) as e: return bi(str(e))
    rp = context.repo.lower(); ok_gh = {f"gh-{rp.split('/', 1)[0]}.token", f"{rp.replace('/', '-')}.token"}
    for t in st.get("tokens") or ():
      nm, kd, pb = _lw(t.get("name")), _lw(t.get("kind")), str(t.get("problem") or "").strip()
      if (kd == "github" and pb and nm in ok_gh) or (kd != "github" and pb == "short"): return bi(f"{nm}:{pb}")
    hs = st.get("harnesses") or {}; act = self._h or st.get("active_harness")
    for hn, info in ({act: hs[act]} if act and act in hs else hs).items():
      if isinstance(info, dict) and _lw(info.get("state")) == "fault": return bi(f"{hn}:fault")
    head, fcs, latest, tr = context.head_sha.lower(), set(), None, self._tr or {_lw(pr.repo.split("/", 1)[0])}
    items = [(rv.submitted_at, rv.body, rv.commit_oid, s) for rv in pr.reviews if _lw(rv.author) in tr and (s := rv.state.upper()) != "DISMISSED"] + [(c.created_at, c.body, "", "") for c in pr.comments if _lw(c.author) in tr]
    for _, body, oid, rst in sorted(items, key=lambda x: _ts_key(x[0])):
      m = MK_RE.search(body)
      try: d = _j(m.group(1)) if m else {}
      except ValueError: m, d = None, {}
      sha, vd = _lw(d.get("sha") or oid), (_lw(d.get("verdict")) if m else ("findings" if rst == "CHANGES_REQUESTED" and LEGACY in body else ""))
      if (vd == "findings" or (rst == "CHANGES_REQUESTED" and m)) and sha: fcs.add(sha)
      if vd and _hit(sha, head): latest = vd
    mp = {"clean": "CLEAN", "skipped_low_risk": "CLEAN" if context.docs_only else "NEEDS_OWNER", "findings": "FINDINGS", "refused_size": "REFUSED_SIZE"}
    return V(mp.get(latest or "", "WAIT"), latest or "awaiting", frozenset(fcs), h)
  def format_rollup_bypass_marker(self, head_sha: str, slice_count: int) -> str:
    return f'<!-- auto-review: {{"sha":"{head_sha}","verdict":"clean","source":"pr-gate-rollup","slices":{slice_count}}} -->'
