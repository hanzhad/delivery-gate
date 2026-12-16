"""Atomic 0600 JSON state persistence and merge locks under state_dir."""
from __future__ import annotations
import contextlib, hashlib, json, os, re, secrets, threading
from dataclasses import asdict
from pathlib import Path
from core import models as M
try: import fcntl
except ImportError: fcntl = None  # type: ignore[assignment]
try: import msvcrt
except ImportError: msvcrt = None  # type: ignore[assignment]
_SAFE, _sup = re.compile(r"[^A-Za-z0-9._-]+"), contextlib.suppress
class _LockEntry:
  __slots__ = ("cond", "owner", "depth", "waiters", "fd")
  def __init__(s, g: threading.Lock) -> None: s.cond, s.owner, s.depth, s.waiters, s.fd = threading.Condition(g), None, 0, 0, None
_LOCK_GUARD = threading.Lock()
_LOCKS: dict[str, _LockEntry] = {}
class StateStoreError(OSError): pass
_sha = lambda a, b: hashlib.sha256(f"{a}\n{b}".encode()).hexdigest()
def _slug(v):
  if not (s := _SAFE.sub("__", v.strip()).replace("..", "_").strip("._")): raise StateStoreError(f"bad key:{v!r}")
  return s
def is_path_link(p: Path) -> bool: return p.is_symlink() or bool(getattr(p, "is_junction", lambda: False)())
def _ns(*ps):
  for p in ps:
    if is_path_link(p): raise StateStoreError(f"symlink:{p}")
def _fchmod(fd: int, mode: int) -> None:
  if (fn := getattr(os, "fchmod", None)) is not None: fn(fd, mode)
def _load(cls, raw, tups=()):
  if raw is None: return None
  try: return cls(**{**raw, **{k: tuple(raw.get(k, ())) for k in tups}})
  except TypeError as e: raise StateStoreError(f"bad {cls.__name__}:{e}") from e
class StateStore:
  def __init__(s, state_dir: Path) -> None:
    s.state_dir, s.receipts_dir, s.breakers_dir = state_dir, state_dir / "gate-receipts", state_dir / "circuit-breakers"
    s.locks_dir, s.local_leases_dir, s.worktrees_dir = state_dir / "merge-locks", state_dir / "local-leases", state_dir / "worktrees"
    s.session_roots_dir, s.owner_overrides_dir = state_dir / "session-roots", state_dir / "owner-overrides"
  def _prep(s, p): d = p.parent; _ns(s.state_dir, d, p); d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o700); _ns(d, p); return d
  def _w(s, p, data):
    d = s._prep(p); t = d / f".t-{os.getpid()}-{secrets.token_hex(6)}"; fd = os.open(t, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
      with os.fdopen(fd, "w", encoding="utf-8") as fh: _fchmod(fh.fileno(), 0o600); json.dump(data, fh, sort_keys=True); fh.write("\n"); fh.flush(); os.fsync(fh.fileno())
      os.replace(t, p)
    except BaseException:
      with _sup(OSError): os.unlink(t)
      raise
    return p
  def _r(s, p):
    _ns(s.state_dir, p.parent, p)
    if not p.is_file(): return None
    try: raw = json.loads(p.read_text("utf-8"))
    except (OSError, json.JSONDecodeError) as e: raise StateStoreError(f"corrupt:{e}") from e
    if not isinstance(raw, dict): raise StateStoreError("bad json")
    return raw
  def receipt_path(s, r, h): return s.receipts_dir / f"{_sha(r, h)}.json"
  def staging_path(s, r, b): return s.receipts_dir / f"staging-{_sha(r, b)}.json"
  def breaker_path(s, r, n): return s.breakers_dir / f"{_slug(r)}--pr-{n}.json"
  def local_lease_path(s, w): return s.local_leases_dir / f"{_slug(w)}.json"
  def worktree_path(s, r, w): return s.worktrees_dir / _slug(r) / _slug(w)
  def save_receipt(s, r): return s._w(s.receipt_path(r.repo, r.head_sha), asdict(r))
  def read_receipt(s, r, h): return _load(M.GateReceipt, s._r(s.receipt_path(r, h)))
  def owner_override_path(s, r, n, h, ss): return s.owner_overrides_dir / f"{_sha(f'{r}#{n}#{ss}', h.lower())}.json"
  def save_owner_override(s, r): return s._w(s.owner_override_path(r.repo, r.pr, r.head_sha, r.session_sha256), asdict(r))
  def read_owner_override(s, r, n, h, ss): return _load(M.OwnerOverrideRecord, s._r(s.owner_override_path(r, n, h, ss)))
  def delete_owner_override(s, r, n, h, ss):
    p = s.owner_override_path(r, n, h, ss); _ns(s.state_dir, p.parent, p)
    try: p.unlink(); return True
    except FileNotFoundError: return False
  def save_staging(s, r): return s._w(s.staging_path(r.repo, r.staging_branch), {**asdict(r), "verified_commits": list(r.verified_commits)})
  def read_staging(s, r, b): return _load(M.StagingRecord, s._r(s.staging_path(r, b)), ("verified_commits",))
  def save_circuit_breaker(s, r): return s._w(s.breaker_path(r.repo, r.pr), asdict(r))
  def save_local_lease(s, w, d): return s._w(s.local_lease_path(w), d)
  def read_local_lease(s, w): return s._r(s.local_lease_path(w))
  def session_root_path(s, session_id: str) -> Path:
    if not (sid := str(session_id or "").strip()): raise StateStoreError("empty session_id")
    return s.session_roots_dir / f"{hashlib.sha256(sid.encode('utf-8')).hexdigest()}.json"
  def save_session_root(s, session_id: str, root_session_id: str) -> Path:
    if not (rid := str(root_session_id or "").strip()): raise StateStoreError("empty root_session_id")
    p = s.session_root_path(session_id)
    return s._w(p, {"schema": 1, "session_sha256": p.stem, "root_session_id": rid})
  def read_session_root(s, session_id: str) -> str | None:
    if not (raw := s._r(s.session_root_path(session_id))): return None
    return str(raw.get("root_session_id") or "").strip() or None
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
      with _sup(FileNotFoundError): p.unlink()
      out.append(r)
    return out
  @contextlib.contextmanager
  def merge_lock(s, repo, branch="default"):
    lp = s.locks_dir / f"{_slug(repo)}--{_slug(branch)}.lock"; s._prep(lp)
    key, tid, first = str(lp.resolve()), threading.get_ident(), False
    with _LOCK_GUARD:
      ent = _LOCKS.get(key)
      if ent is None: ent = _LOCKS[key] = _LockEntry(_LOCK_GUARD)
      ent.waiters += 1
      try:
        while ent.owner not in (None, tid): ent.cond.wait()
        if ent.owner is None: ent.owner, ent.depth, first = tid, 1, True
        else: ent.depth += 1
      except BaseException:
        if ent.owner is None and ent.waiters == 1: _LOCKS.pop(key, None)
        raise
      finally: ent.waiters -= 1
    if first:
      fd = None
      try:
        fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600); _fchmod(fd, 0o600)
        if fcntl: fcntl.flock(fd, fcntl.LOCK_EX)
        elif msvcrt:  # pragma: no cover
          if os.fstat(fd).st_size == 0: os.write(fd, b"0")
          os.lseek(fd, 0, os.SEEK_SET); msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        ent.fd = fd
      except BaseException:
        if fd is not None: os.close(fd)
        with _LOCK_GUARD:
          ent.owner, ent.depth, ent.fd = None, 0, None
          if ent.waiters == 0: _LOCKS.pop(key, None)
          else: ent.cond.notify_all()
        raise
    try: yield lp
    finally:
      if first:
        try:
          if fcntl and ent.fd is not None:
            with _sup(OSError): fcntl.flock(ent.fd, fcntl.LOCK_UN)
          elif msvcrt and ent.fd is not None:  # pragma: no cover
            with _sup(OSError): os.lseek(ent.fd, 0, os.SEEK_SET); msvcrt.locking(ent.fd, msvcrt.LK_UNLCK, 1)
        finally:
          if ent.fd is not None: os.close(ent.fd)
          with _LOCK_GUARD:
            ent.owner, ent.depth, ent.fd = None, 0, None
            if ent.waiters == 0: _LOCKS.pop(key, None)
            else: ent.cond.notify_all()
      else:
        with _LOCK_GUARD: ent.depth -= 1
