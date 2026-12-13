"""Atomic 0600 JSON state persistence and merge locks under state_dir."""
from __future__ import annotations
import contextlib, hashlib, json, os, re, secrets
from dataclasses import asdict
from pathlib import Path
from core import models as M
try: import fcntl
except ImportError: fcntl = None  # type: ignore[assignment]
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")
class StateStoreError(OSError): pass
_sha = lambda a, b: hashlib.sha256(f"{a}\n{b}".encode()).hexdigest()
def _slug(v):
  if not (s := _SAFE.sub("__", v.strip()).replace("..", "_").strip("._")): raise StateStoreError(f"bad key:{v!r}")
  return s
def _ns(*ps):
  for p in ps:
    if p.is_symlink(): raise StateStoreError(f"symlink:{p}")
def _load(cls, raw, tups=()):
  if raw is None: return None
  try: return cls(**{**raw, **{k: tuple(raw.get(k, ())) for k in tups}})
  except TypeError as e: raise StateStoreError(f"bad {cls.__name__}:{e}") from e
class StateStore:
  def __init__(s, state_dir: Path) -> None:
    s.state_dir, s.receipts_dir, s.breakers_dir = state_dir, state_dir / "gate-receipts", state_dir / "circuit-breakers"
    s.locks_dir, s.local_leases_dir, s.worktrees_dir = state_dir / "merge-locks", state_dir / "local-leases", state_dir / "worktrees"
  def _prep(s, p): d = p.parent; _ns(s.state_dir, d, p); d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o700); _ns(d, p); return d
  def _w(s, p, data):
    d = s._prep(p); tmp = d / f".tmp-{os.getpid()}-{secrets.token_hex(6)}"; fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
      with os.fdopen(fd, "w", encoding="utf-8") as fh: os.fchmod(fh.fileno(), 0o600); json.dump(data, fh, sort_keys=True); fh.write("\n"); fh.flush(); os.fsync(fh.fileno())
      os.replace(tmp, p)
    except BaseException:
      with contextlib.suppress(OSError): os.unlink(tmp)
      raise
    return p
  def _r(s, p):
    _ns(s.state_dir, p.parent, p)
    if not p.is_file(): return None
    try: raw = json.loads(p.read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as e: raise StateStoreError(f"corrupt:{e}") from e
    if not isinstance(raw, dict): raise StateStoreError("not object")
    return raw
  def receipt_path(s, r, h): return s.receipts_dir / f"{_sha(r, h)}.json"
  def staging_path(s, r, b): return s.receipts_dir / f"staging-{_sha(r, b)}.json"
  def breaker_path(s, r, n): return s.breakers_dir / f"{_slug(r)}--pr-{n}.json"
  def local_lease_path(s, w): return s.local_leases_dir / f"{_slug(w)}.json"
  def worktree_path(s, r, w): return s.worktrees_dir / _slug(r) / _slug(w)
  def save_receipt(s, r): return s._w(s.receipt_path(r.repo, r.head_sha), asdict(r))
  def read_receipt(s, r, h): return _load(M.GateReceipt, s._r(s.receipt_path(r, h)))
  def save_staging(s, r): return s._w(s.staging_path(r.repo, r.staging_branch), {**asdict(r), "verified_commits": list(r.verified_commits)})
  def read_staging(s, r, b): return _load(M.StagingRecord, s._r(s.staging_path(r, b)), ("verified_commits",))
  def save_circuit_breaker(s, r): return s._w(s.breaker_path(r.repo, r.pr), asdict(r))
  def save_local_lease(s, w, d): return s._w(s.local_lease_path(w), d)
  def read_local_lease(s, w): return s._r(s.local_lease_path(w))
  def delete_local_lease(s, w):
    p = s.local_lease_path(w); _ns(s.state_dir, p.parent, p)
    try: p.unlink(); return True
    except FileNotFoundError: return False
  def _cbs(s, rp=None, pr=None, br=None, ws=None, ts=(), flt=0):
    d = s.breakers_dir; _ns(s.state_dir, d)
    res = [(p, r) for p in sorted(d.glob("*.json")) if (r := _load(M.CircuitBreakerRecord, s._r(p)))] if d.is_dir() else []
    return [(p, r) for p, r in res if (rp is None or r.repo == rp) and ((pr is not None and r.pr == pr) or (br and r.branch == br) or (ws and r.workspace_id == ws) or (ts and r.task_id and r.task_id in ts))] if flt else res
  def list_circuit_breakers(s): return [r for _, r in s._cbs()]
  def find_circuit_breaker(s, *, repo=None, pr=None, branch=None, workspace_id=None, task_ids=()): return m[0][1] if (m := s._cbs(repo, pr, branch, workspace_id, task_ids, 1)) else None
  def clear_circuit_breakers(s, *, repo=None, pr=None, branch=None, workspace_id=None, task_id=None):
    out = []
    for p, r in s._cbs(repo, pr, branch, workspace_id, (task_id,) if task_id else (), 1):
      _ns(s.state_dir, p.parent, p)
      with contextlib.suppress(FileNotFoundError): p.unlink()
      out.append(r)
    return out
  @contextlib.contextmanager
  def merge_lock(s, repo, branch="default"):
    lp = s.locks_dir / f"{_slug(repo)}--{_slug(branch)}.lock"; s._prep(lp); fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)
    try:
      os.fchmod(fd, 0o600)
      if fcntl: fcntl.flock(fd, fcntl.LOCK_EX)
      yield lp
    finally:
      if fcntl:
        with contextlib.suppress(OSError): fcntl.flock(fd, fcntl.LOCK_UN)
      os.close(fd)
