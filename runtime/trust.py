"""Trust anchor, source normalization, lockfile, and archive checks."""
from __future__ import annotations

import contextlib, hashlib, json, os, re, stat, tarfile, tempfile, threading, urllib.parse, zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator, Mapping, Sequence
from core.config import ConfigError
from core.state_store import is_path_link

try: import fcntl
except ImportError: fcntl = None  # type: ignore[assignment]
try: import msvcrt
except ImportError: msvcrt = None  # type: ignore[assignment]

OFFICIAL_INDEX_URL = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/index.json"
IDENT_RE, HEX64_RE = re.compile(r"^[A-Za-z0-9._-]+$"), re.compile(r"^[0-9a-f]{64}$")
_OR_RE, _SSH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$"), re.compile(r"^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+):(.+)$")
_TOK_RES = (re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), re.compile(r"github_pat_[A-Za-z0-9_]{22,}"), re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"))
_HOME_RE, _DRV_RE = re.compile(r"(?:^|[^A-Za-z0-9_.-])/(?:home|Users)/[^/\s'\"]+"), re.compile(r"(?:^|[^A-Za-z0-9_])[A-Za-z]:[/\\]")
_LG, _MX, _sup = threading.Lock(), {}, contextlib.suppress


class TrustError(ConfigError):
  def __init__(self, msg: str, *, code: str = "TRUST_ERROR") -> None: super().__init__(msg, code=code)


@dataclass(frozen=True)
class SourceSpec:
  name: str; url: str; repo: str | None; ref: str = "main"; auth: str = "auto"; added_at: str = ""
  def to_dict(self) -> dict[str, Any]:
    return {"name": self.name, "url": self.url, "repo": self.repo, "ref": self.ref, "auth": self.auth, "added_at": self.added_at}


_now = lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
def _req(cond: bool, msg: str, *, code: str = "TRUST_ERROR") -> None:
  if not cond: raise TrustError(msg, code=code)
_tamper = lambda cond, msg: _req(cond, msg, code="TAMPER_DETECTED")
def _id(raw: Any, lbl: str, *, code: str = "TRUST_ERROR") -> str:
  _req(isinstance(raw, str) and bool(raw.strip()), f"bad {lbl}", code=code); s = raw.strip()
  _req(bool(IDENT_RE.fullmatch(s)) and s != "." and ".." not in s, f"bad {lbl}:{s!r}", code=code); return s
def _clean(v: str, lbl: str) -> None:
  _req(not any(rx.search(v) for rx in _TOK_RES) and not _HOME_RE.search(v) and not _DRV_RE.search(v), f"unsafe {lbl}")
def _no_sym(p: Path) -> None:
  c = p
  while True:
    _tamper(not is_path_link(c), f"symlink:{c}")
    if c == c.parent: break
    c = c.parent


def assert_trusted_path(path: Path, *, home_dir: Path | None = None, check_parents: bool = True, verified_ancestors: set[Path] | None = None) -> None:
  if check_parents: _no_sym(path)
  else: _tamper(not is_path_link(path), f"symlink:{path}")
  res = path.resolve(strict=False)
  home_res = home_dir.resolve(strict=False) if home_dir is not None else None
  checked: list[Path] = []
  for anc in (res, *res.parents):
    if verified_ancestors is not None and anc in verified_ancestors: break
    _tamper(not (anc / ".git").exists() and not is_path_link(anc / ".git"), f"in checkout:{path}")
    dg = anc / ".delivery-gate"
    if is_path_link(dg):
      raise TrustError(f"in project config:{path}", code="TAMPER_DETECTED")
    if home_res is not None and dg.resolve(strict=False) == home_res:
      checked.append(anc)
      continue
    if dg.exists() and ((dg / "config.json").exists() or is_path_link(dg / "config.json")):
      raise TrustError(f"in project config:{path}", code="TAMPER_DETECTED")
    checked.append(anc)
  if verified_ancestors is not None: verified_ancestors.update(checked)
  if path.exists():
    st = os.lstat(path); _tamper(not stat.S_ISLNK(st.st_mode), f"symlink:{path}")
    if os.name != "nt": _tamper((stat.S_IMODE(st.st_mode) & 0o022) == 0, f"bad mode:{path}")


_fchmod = lambda fd, m: os.fchmod(fd, m) if hasattr(os, "fchmod") else None
def clear_readonly(path: Path) -> None:
  if not path.exists() or is_path_link(path): return
  st = os.lstat(path)
  if not stat.S_ISLNK(st.st_mode): os.chmod(path, stat.S_IMODE(st.st_mode) | (0o700 if stat.S_ISDIR(st.st_mode) else 0o600))
def clear_readonly_tree(root: Path) -> None:
  if not root.exists(): return
  clear_readonly(root)
  if root.is_dir() and not is_path_link(root):
    for c in sorted(root.iterdir()): clear_readonly_tree(c)
def set_readonly(path: Path, *, executable: bool = False) -> None:
  if path.exists() and not is_path_link(path): os.chmod(path, 0o555 if (path.is_dir() or executable) else 0o444)


def _atomic_write_json(path: Path, data: Mapping[str, Any], *, mode: int) -> Path:
  _no_sym(path); path.parent.mkdir(parents=True, exist_ok=True); clear_readonly(path); tmp: str | None = None
  try:
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(path.parent), prefix=".tmp-", delete=False) as fh:
      tmp = fh.name; _fchmod(fh.fileno(), 0o600); fh.write(json.dumps(data, indent=2, sort_keys=True) + "\n"); fh.flush(); os.fsync(fh.fileno())
    os.chmod(tmp, mode); os.replace(tmp, path); tmp = None; os.chmod(path, mode); return path
  finally:
    if tmp and os.path.exists(tmp):
      with _sup(OSError): clear_readonly(Path(tmp)); os.unlink(tmp)


def sha256_file(path: Path) -> str:
  _tamper(path.is_file() and not is_path_link(path), f"missing file:{path}")
  h = hashlib.sha256()
  with open(path, "rb") as fh:
    while chunk := fh.read(65536): h.update(chunk)
  return h.hexdigest()


def resolve_official_index_url(official_index_url: str | None = None, *, environ: Mapping[str, str] | None = None) -> str:
  raw = official_index_url
  if raw is None and not (raw := str((os.environ if environ is None else environ).get("DELIVERY_GATE_INDEX_URL") or "").strip()): return OFFICIAL_INDEX_URL
  p = urllib.parse.urlparse(raw); _req(p.scheme in ("https", "http") and bool(p.netloc), f"bad index URL:{raw!r}"); return raw


_GLK = ("protected_paths", "mcp_tool_suffixes", "mutating_tools", "coordinator_blocked_tools", "exec_tools", "sensitive_keys", "read_only_tools")
_GUARD_TRIG_KEYS = ("trigger_tools", "trigger_commands")
_IGNORED_META_FILES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})
RESERVED_MCP_TOOLS = frozenset({"pr_gate_status", "gate_config_get", "gate_merge", "gate_config_set", "gate_override_set"})
_MCP_KEYS = frozenset({"name", "mode", "description", "inputSchema", "action"})
_WEAK_MODES = frozenset({"increase", "decrease", "true", "false", "subset_of_base", "superset_of_base", "any_change", "never"})
_HOOK_STAGES = frozenset({"acquire", "open_pr", "release", "gate_evaluate", "merge"})
_HOOK_REQ = frozenset({"stage", "when", "mode", "action"})
_HOOK_KEYS = _HOOK_REQ | {"id", "app", "timeout_sec", "enabled", "options"}
_MIG_KEYS = frozenset({"legacy_role", "gate_keys", "gate_key_aliases", "flag_disables"})
_DOC_FILES = ("AGENTS.md", "SKILL.md")
_is_seq = lambda v: isinstance(v, Sequence) and not isinstance(v, (str, bytes, bytearray))


def verify_home_env_clean(home_dir: Path) -> None:
  env_path = home_dir / ".env"
  if is_path_link(env_path) or env_path.exists():
    raise TrustError(f"global .env forbidden:{env_path}", code="CONFIG_ERROR")


def recovery_hint_for_app(app_name: str, *, source: str = "") -> str:
  an = str(app_name or "").strip()
  if not an: return "Run 'delivery-gate setup'."
  if source == "local": return f"Run 'delivery-gate app register <source_dir> --name {an} --confirm-owner'."
  return f"Run 'delivery-gate app update {an}' (or 'delivery-gate setup')."


def recovery_hint_for_preset(provider: str, name: str) -> str:
  pr, pn = str(provider or "").strip(), str(name or "").strip()
  if not (pr and pn): return "Run 'delivery-gate setup'."
  if pr == "local": return f"Run 'delivery-gate preset import <file> --name {pn}' (or 'delivery-gate setup')."
  return f"Run 'delivery-gate preset update {pr}/{pn}' (or 'delivery-gate setup')."


def _with_hint(msg: str, hint: str) -> str:
  return msg if "delivery-gate " in msg else f"{msg}. {hint}"


def validate_mcp_input_schema(schema: Any, *, label: str = "inputSchema") -> dict[str, Any]:
  _req(isinstance(schema, Mapping) and schema.get("type") == "object", f"{label} must be an object schema")
  if "properties" in schema:
    _req(isinstance(ps := schema["properties"], Mapping), f"{label}.properties must be an object")
    for pk, pv in ps.items(): _req(isinstance(pk, str) and bool(pk.strip()) and isinstance(pv, Mapping), f"{label}.properties[{pk!r}] invalid")
  if "required" in schema:
    _req(_is_seq(rq := schema["required"]) and all(isinstance(x, str) and bool(x.strip()) for x in rq), f"{label}.required invalid")
  if "additionalProperties" in schema:
    ap = schema["additionalProperties"]; _req(type(ap) is bool or isinstance(ap, Mapping), f"{label}.additionalProperties invalid")
  return dict(schema)
def validate_app_manifest(manifest: Any, *, app_name: str | None = None) -> dict[str, Any]:
  l = f"{app_name}:" if app_name else ""; _req(isinstance(manifest, Mapping), f"{l}bad manifest")
  for k in ("extends", "dependencies", "requires_apps"):
    _req(k not in manifest, f"{l}app inheritance forbidden:{k}", code="CONFIG_ERROR")
  if "priority" in manifest:
    _req(type(manifest["priority"]) is int, f"{l}bad priority:{manifest['priority']!r}")
  for bk in ("run_last", "evaluates_on_findings", "counts_toward_breaker", "singleton"):
    if bk in manifest: _req(type(manifest[bk]) is bool, f"{l}bad {bk}:{manifest[bk]!r}")
  if "default_hooks" in manifest:
    _req(_is_seq(dhs := manifest["default_hooks"]), f"{l}bad default_hooks")
    for h in dhs:
      _req(isinstance(h, Mapping) and set(h) <= _HOOK_KEYS and _HOOK_REQ <= set(h), f"{l}bad default_hooks item")
      _req(h["stage"] in _HOOK_STAGES and h["when"] in ("before", "after") and h["mode"] in ("sync", "async"), f"{l}bad default_hooks stage/when/mode")
      _id(h["action"], "default_hooks.action")
      if "app" in h: _id(h["app"], "default_hooks.app")
      if "id" in h and h["id"] is not None: _req(isinstance(h["id"], str) and bool(h["id"].strip()), f"{l}bad default_hooks.id")
      if "timeout_sec" in h: _req(type(h["timeout_sec"]) is int and h["timeout_sec"] > 0, f"{l}bad default_hooks.timeout_sec")
      if "enabled" in h: _req(type(h["enabled"]) is bool, f"{l}bad default_hooks.enabled")
      if "options" in h: _req(isinstance(h["options"], Mapping), f"{l}bad default_hooks.options")
  if "option_weakening" in manifest:
    _req(isinstance(ow := manifest["option_weakening"], Mapping), f"{l}bad option_weakening")
    for ok, rl in ow.items():
      _req(isinstance(ok, str) and bool(ok.strip()), f"{l}bad option_weakening key:{ok!r}")
      if isinstance(rl, str): _req(rl in _WEAK_MODES, f"{l}bad option_weakening[{ok!r}]:{rl!r}")
      elif isinstance(rl, Mapping):
        _req(set(rl) == {"mode", "order"} and rl.get("mode") == "rank" and _is_seq(ord_ := rl.get("order")) and bool(ord_), f"{l}bad option_weakening[{ok!r}]")
        _req(all(not isinstance(x, (list, dict, tuple)) for x in ord_), f"{l}bad option_weakening[{ok!r}].order")
      else: raise TrustError(f"{l}bad option_weakening[{ok!r}]")
  if "files" in manifest and manifest["files"] is not None:
    _req(isinstance(fs := manifest["files"], Mapping), f"{l}bad files", code="CONFIG_ERROR")
    for rp, sh in fs.items(): _rel(rp, app_name or "app"); _hex64(sh, f"{app_name or 'app'}/{rp}")
  for k in ("env_allowlist", "env_prefixes"):
    if k in manifest:
      _req(_is_seq(sq := manifest[k]), f"{l}bad {k}")
      for x in sq: _req(isinstance(x, str) and bool(x) and not any(c.isspace() for c in x) and "=" not in x and "\x00" not in x, f"{l}bad {k}:{x!r}")
  if "guard" in manifest:
    _req(isinstance(gd := manifest["guard"], Mapping), f"{l}bad guard")
    for k in (*_GLK, *_GUARD_TRIG_KEYS):
      if k in gd: _req(_is_seq(v := gd[k]) and all(isinstance(x, str) and bool(x.strip()) and "\x00" not in x for x in v), f"{l}bad guard.{k}")
    if "needs_tickets" in gd:
      _req(type(gd["needs_tickets"]) is bool, f"{l}bad guard.needs_tickets")
    if "ask_rules" in gd:
      _req(_is_seq(rs := gd["ask_rules"]) and all(isinstance(r, Mapping) for r in rs), f"{l}bad guard.ask_rules")
      for r in rs:
        if "action" in r: _req(r["action"] in ("allow", "ask", "deny", "rewrite"), f"{l}bad action:{r['action']!r}")
        for pk in ("pattern", "regex", "command_regex"):
          if pk in r:
            _req(isinstance(r[pk], str) and bool(r[pk]), f"{l}bad {pk}")
            try: re.compile(r[pk])
            except re.error as e: raise TrustError(f"{l}bad {pk}:{e}") from e
    for mk in ("payload_mapping", "response_mapping"):
      if mk in gd: _req(isinstance(gd[mk], Mapping), f"{l}bad guard.{mk}")
  if "mcp_tools" in manifest:
    _req(_is_seq(ts := manifest["mcp_tools"]), f"{l}bad mcp_tools"); seen: set[str] = set()
    for it in ts:
      _req(isinstance(it, Mapping) and set(it) == _MCP_KEYS, f"{l}bad mcp_tools item")
      _req(isinstance(md := it["mode"], str) and md in ("ro", "rw"), f"{l}bad mcp_tools.mode:{md!r}")
      _req(isinstance(it["name"], str) and it["name"] == it["name"].strip(), f"{l}bad mcp_tools.name:{it['name']!r}")
      tn = _id(it["name"], "mcp_tools.name"); tl = tn.lower()
      _req(tl not in RESERVED_MCP_TOOLS, f"{l}reserved mcp_tools.name:{tn}")
      _req(tl not in seen, f"{l}duplicate mcp_tools.name:{tn}"); seen.add(tl)
      _req(isinstance(ds := it["description"], str) and bool(ds.strip()), f"{l}bad mcp_tools.description")
      _id(it["action"], "mcp_tools.action")
      validate_mcp_input_schema(it["inputSchema"], label=f"{l}mcp_tools[{tn}].inputSchema")
  if "capabilities" in manifest:
    _req(_is_seq(caps := manifest["capabilities"]), f"{l}bad capabilities")
    for cap in caps:
      _req(isinstance(cap, str) and bool(cap.strip()) and "\x00" not in cap, f"{l}bad capabilities:{cap!r}")
  if "migration" in manifest:
    _req(isinstance(mig := manifest["migration"], Mapping) and set(mig) <= _MIG_KEYS, f"{l}bad migration")
    if "legacy_role" in mig:
      _req(isinstance(lr := mig["legacy_role"], str) and bool(lr.strip()) and "\x00" not in lr, f"{l}bad migration.legacy_role")
    if "gate_keys" in mig:
      _req(_is_seq(gks := mig["gate_keys"]), f"{l}bad migration.gate_keys")
      for gk in gks:
        _req(isinstance(gk, str) and bool(gk.strip()) and "\x00" not in gk, f"{l}bad migration.gate_keys:{gk!r}")
    if "gate_key_aliases" in mig:
      _req(isinstance(gka := mig["gate_key_aliases"], Mapping), f"{l}bad migration.gate_key_aliases")
      for ak, av in gka.items():
        _req(isinstance(ak, str) and bool(ak.strip()) and "\x00" not in ak, f"{l}bad migration.gate_key_aliases key:{ak!r}")
        _req(isinstance(av, str) and bool(av.strip()) and "\x00" not in av, f"{l}bad migration.gate_key_aliases val:{av!r}")
    if "flag_disables" in mig:
      _req(isinstance(fd := mig["flag_disables"], Mapping), f"{l}bad migration.flag_disables")
      for fk, fv in fd.items():
        _req(isinstance(fk, str) and bool(fk.strip()) and "\x00" not in fk, f"{l}bad migration.flag_disables key:{fk!r}")
        _req(_is_seq(fv), f"{l}bad migration.flag_disables[{fk!r}]")
        for item in fv:
          _req(isinstance(item, str) and bool(item.strip()) and "\x00" not in item, f"{l}bad migration.flag_disables[{fk!r}]:{item!r}")
  return dict(manifest)
def load_verified_app_manifest(home_dir: Path, app_name: str, *, lock_data: Mapping[str, Any] | None = None) -> dict[str, Any]:
  an = _id(app_name, "app"); ent = verify_installed_app(home_dir, an, lock_data=lock_data); mp = home_dir / "apps" / an / "app.json"
  if not mp.is_file(): return {}
  try: raw = json.loads(mp.read_text(encoding="utf-8"))
  except (OSError, json.JSONDecodeError) as e: raise TrustError(_with_hint(f"bad app.json:{an}:{e}", recovery_hint_for_app(an, source=str(ent.get("source") or ""))), code="TAMPER_DETECTED") from e
  return validate_app_manifest(raw, app_name=an)


def normalize_source_url(raw_url: str, *, name: str | None = None, ref: str = "main", auth: str = "auto", added_at: str | None = None, default_host: str | None = None) -> SourceSpec:
  _req(isinstance(raw_url, str) and bool(raw_url.strip()), "empty source URL")
  raw, rf = raw_url.strip(), ref.strip()
  _clean(raw, "source URL"); _req(auth == "auto", f"bad auth:{auth!r}")
  _req(bool(rf) and not rf.startswith(("-", "/")) and "\\" not in rf and ".." not in rf and not any(c.isspace() for c in rf), f"bad ref:{ref!r}")
  repo: str | None = None; url = raw
  if _OR_RE.fullmatch(raw):
    dh = str(default_host or os.environ.get("DELIVERY_GATE_SOURCE_HOST") or "").strip().lower()
    _req(bool(dh) and not dh.startswith("-") and "/" not in dh and not any(c.isspace() for c in dh), f"source URL requires scheme/host:{raw!r}")
    o, rn = raw.split("/", 1); rn = _id(rn.removesuffix(".git"), "source")
    repo, url, inf = f"{_id(o, 'owner')}/{rn}", f"https://{dh}/{o}/{rn}", rn
  elif m := _SSH_RE.fullmatch(raw):
    u, host, pp = m.groups(); _req(not u.startswith("-") and not host.startswith("-") and ".." not in pp and "\\" not in pp, f"bad ssh:{raw!r}")
    segs = [s for s in pp.lstrip("/").split("/") if s]; _req(bool(segs), f"bad ssh:{raw!r}")
    inf = _id(segs[-1].removesuffix(".git"), "source")
    if len(segs) == 2:
      repo = f"{_id(segs[0], 'owner')}/{inf}"; url = f"{u}@{host.lower()}:{repo}.git"
  else:
    p = urllib.parse.urlparse(raw); sc = p.scheme.lower()
    _req(sc in ("https", "ssh") and bool(p.hostname) and not p.query and not p.fragment, f"bad URL:{raw!r}")
    host = p.hostname.lower(); _req(not host.startswith("-") and (p.username is None or not p.username.startswith("-")), f"bad URL:{raw!r}")
    if sc == "https": _req(p.username is None and p.password is None, "credentials forbidden")
    segs = [s for s in p.path.split("/") if s]; _req(bool(segs) and ".." not in segs and "\\" not in p.path, f"bad path:{raw!r}")
    if sc == "https" and segs[-1] == "index.json":
      inf = _id(segs[-2] if len(segs) >= 2 else host.split(".")[0], "source")
    elif sc == "https":
      _req(len(segs) == 2, f"bad HTTPS source:{raw!r}")
      o, inf = _id(segs[0], "owner"), _id(segs[1].removesuffix(".git"), "source")
      repo, url = f"{o}/{inf}", f"https://{p.netloc.lower()}/{o}/{inf}"
    else:
      inf = _id(segs[-1].removesuffix(".git"), "source")
      if len(segs) == 2: repo = f"{_id(segs[0], 'owner')}/{inf}"
  return SourceSpec(_id(name if name is not None else inf, "source"), url, repo, rf, auth, added_at if added_at is not None else _now())


sources_path = lambda hd: hd / "sources.json"
apps_lock_path = lambda hd: hd / "apps.lock.json"
apps_lock_mutex_path = lambda hd: hd / "apps.lock.lock"


@contextlib.contextmanager
def lockfile_mutex(home_dir: Path) -> Iterator[Path]:
  _no_sym(home_dir); home_dir.mkdir(parents=True, exist_ok=True); lp = apps_lock_mutex_path(home_dir); _no_sym(lp)
  key = str(lp.resolve())
  with _LG: st = _MX.setdefault(key, [threading.RLock(), 0])
  with st[0]:
    first = st[1] == 0; st[1] += 1; fd: int | None = None
    try:
      if first:
        fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600); _fchmod(fd, 0o600)
        if fcntl is not None: fcntl.flock(fd, fcntl.LOCK_EX)
        elif msvcrt is not None:  # pragma: no cover
          if os.fstat(fd).st_size == 0: os.write(fd, b"0")
          os.lseek(fd, 0, os.SEEK_SET); msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
      yield lp
    finally:
      st[1] -= 1
      if fd is not None:
        if fcntl is not None:
          with _sup(OSError): fcntl.flock(fd, fcntl.LOCK_UN)
        elif msvcrt is not None:  # pragma: no cover
          with _sup(OSError): os.lseek(fd, 0, os.SEEK_SET); msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


def _dedupe_sources(items: Sequence[Any]) -> list[dict[str, Any]]:
  out, seen = [], set()
  for raw in items:
    _req(isinstance(raw, Mapping), "bad source entry")
    nm, u, rp, rf, au, at = _id(raw.get("name"), "source"), raw.get("url"), raw.get("repo"), raw.get("ref", "main"), raw.get("auth", "auto"), str(raw.get("added_at") or "")
    _req(isinstance(u, str) and bool(u.strip()) and (rp is None or (isinstance(rp, str) and bool(_OR_RE.fullmatch(rp)))) and isinstance(rf, str) and bool(rf.strip()) and au == "auto", "bad source")
    us, rfs = u.strip(), rf.strip()
    _req(not us.startswith("-") and not rfs.startswith("-"), "bad source")
    if m := _SSH_RE.fullmatch(us):
      _req(not m.group(1).startswith("-") and not m.group(2).startswith("-"), "bad source url")
    else:
      ps = urllib.parse.urlparse(us)
      _req(ps.scheme.lower() in ("https", "ssh") and bool(ps.hostname) and not ps.hostname.startswith("-") and (ps.username is None or not ps.username.startswith("-")), "bad source url")
    for v, l in ((u, "url"), (rf, "ref"), (at, "added_at")): _clean(v, l)
    _req(nm not in seen, f"dup source:{nm}"); seen.add(nm); out.append({"name": nm, "url": us, "repo": rp, "ref": rfs, "auth": au, "added_at": at})
  return out


def load_sources(home_dir: Path) -> list[dict[str, Any]]:
  path = sources_path(home_dir); _no_sym(path)
  if not path.exists(): return []
  assert_trusted_path(path, home_dir=home_dir)
  try: raw = json.loads(path.read_text(encoding="utf-8"))
  except (OSError, json.JSONDecodeError) as err: raise TrustError(f"bad sources.json:{err}") from err
  _req(isinstance(raw, Mapping) and raw.get("schema") == 1 and isinstance(raw.get("sources"), list), "bad sources.json")
  return _dedupe_sources(raw["sources"])


def save_sources(home_dir: Path, sources: Sequence[Mapping[str, Any]]) -> Path:
  return _atomic_write_json(sources_path(home_dir), {"schema": 1, "sources": _dedupe_sources(sources)}, mode=0o600)


def _rel(rel: Any, lbl: str) -> str:
  _tamper(isinstance(rel, str) and bool(rel) and not rel.startswith("/") and "\\" not in rel and "\x00" not in rel and not re.match(r"^[A-Za-z]:", rel), f"bad {lbl}")
  _tamper(all(p and p not in (".", "..") for p in rel.split("/")), f"bad {lbl}"); return rel
def _hex64(v: Any, lbl: str) -> str:
  _tamper(isinstance(v, str) and bool(HEX64_RE.fullmatch(v.lower())), f"bad sha256:{lbl}"); return v.lower()


def _validate_lock(raw: Any) -> dict[str, Any]:
  _tamper(isinstance(raw, Mapping) and raw.get("schema") == 1 and isinstance(raw.get("apps", {}), Mapping) and isinstance(raw.get("presets", {}), Mapping), "bad lockfile")
  apps, presets = {}, {}
  for name, m in raw.get("apps", {}).items():
    an = _id(name, "app", code="TAMPER_DETECTED")
    _tamper(isinstance(m, Mapping) and m.get("api_version") == 1 and m.get("kind") in ("artifact", "script", "presets") and isinstance(m.get("files"), Mapping), f"bad app:{an}")
    files = {_rel(r, an): _hex64(h, f"{an}/{r}") for r, h in m["files"].items()}
    ep = str(m.get("entrypoint") or "")
    if ep: _rel(ep, an)
    apps[an] = {k: str(m.get(k) or "") for k in ("version", "source", "source_url", "platform", "installed_at")} | {"api_version": 1, "kind": m["kind"], "entrypoint": ep, "files": files}
  for key, pm in raw.get("presets", {}).items():
    _tamper(isinstance(key, str) and "/" in key and isinstance(pm, Mapping), f"bad preset:{key!r}")
    pr, pn = key.split("/", 1); cp = _id(pr, "provider", code="TAMPER_DETECTED"); _id(pn, "preset", code="TAMPER_DETECTED")
    presets[f"{cp}/{pn}"] = {"version": str(pm.get("version") or ""), "source": str(pm.get("source") or ""), "path": _rel(pm.get("path"), key), "sha256": _hex64(pm.get("sha256"), key), "installed_at": str(pm.get("installed_at") or "")}
  return {"schema": 1, "apps": apps, "presets": presets}


def read_apps_lock(home_dir: Path) -> dict[str, Any]:
  path = apps_lock_path(home_dir)
  try:
    _no_sym(path)
    if not path.exists(): return {"schema": 1, "apps": {}, "presets": {}}
    assert_trusted_path(path, home_dir=home_dir)
    try: raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err: raise TrustError(f"bad apps.lock.json:{err}", code="TAMPER_DETECTED") from err
    return _validate_lock(raw)
  except TrustError as err:
    if err.code in ("TAMPER_DETECTED", "BLOCKED_INFRA"):
      raise TrustError(_with_hint(str(err), "Run 'delivery-gate setup'."), code=err.code) from err
    raise


def write_apps_lock(home_dir: Path, lock_data: Mapping[str, Any]) -> Path:
  val = _validate_lock(lock_data)
  with lockfile_mutex(home_dir): return _atomic_write_json(apps_lock_path(home_dir), val, mode=0o444)


def update_apps_lock(home_dir: Path, mutator: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
  with lockfile_mutex(home_dir):
    data = read_apps_lock(home_dir); mutator(data); val = _validate_lock(data)
    _atomic_write_json(apps_lock_path(home_dir), val, mode=0o444); return val


def resolve_preset_path(home_dir: Path, provider: str, name: str, *, sources: Sequence[Mapping[str, Any]] | None = None) -> tuple[str, Path]:
  c, pn = _id(provider, "provider"), _id(name, "preset")
  if c in ("official", "local"): return f"{c}/{pn}", home_dir / "presets" / c / f"{pn}.json"
  srcs = {str(s.get("name") or "") for s in (list(sources) if sources is not None else load_sources(home_dir))}
  pf, af = home_dir / "presets" / c / f"{pn}.json", home_dir / "apps" / c / "presets" / f"{pn}.json"
  if c in srcs or pf.exists(): return f"{c}/{pn}", pf
  if af.exists() or (home_dir / "apps" / c).is_dir(): return f"{c}/{pn}", af
  return f"{c}/{pn}", pf


def verify_installed_app(home_dir: Path, app_name: str, *, lock_data: Mapping[str, Any] | None = None) -> dict[str, Any]:
  an = _id(app_name, "app")
  src = ""
  try:
    _no_sym(home_dir)
    if home_dir.exists(): assert_trusted_path(home_dir, home_dir=home_dir)
    data = _validate_lock(lock_data) if lock_data is not None else read_apps_lock(home_dir)
    ent = data["apps"].get(an); _req(ent is not None, f"unlocked app:{an!r}", code="BLOCKED_INFRA"); assert ent is not None
    src = str(ent.get("source") or "")
    ad = home_dir / "apps" / an; _no_sym(ad)
    if ent["kind"] == "presets" and not ent["files"] and not ad.exists(): return dict(ent)
    _tamper(ad.is_dir(), f"missing app:{ad}")
    anc_cache: set[Path] = set()
    assert_trusted_path(ad, home_dir=home_dir, verified_ancestors=anc_cache)
    act: dict[str, Path] = {}
    for root, dirs, files in os.walk(ad, followlinks=False):
      rp = Path(root); assert_trusted_path(rp, home_dir=home_dir, check_parents=False, verified_ancestors=anc_cache)
      for d in sorted(dirs): _tamper(not is_path_link(rp / d), f"symlink:{rp / d}")
      for f in sorted(files):
        fp = rp / f
        if f in _IGNORED_META_FILES: _tamper(not is_path_link(fp), f"symlink:{fp}"); continue
        assert_trusted_path(fp, home_dir=home_dir, check_parents=False, verified_ancestors=anc_cache); act[fp.relative_to(ad).as_posix()] = fp
    exp: Mapping[str, str] = ent["files"]; _tamper(set(act) == set(exp), f"app file mismatch:{an}")
    for rel, sh in exp.items(): _tamper(sha256_file(act[rel]) == sh, f"sha256 mismatch:{an}/{rel}")
    if (mp := ad / "app.json").is_file():
      try: mf = json.loads(mp.read_text(encoding="utf-8"))
      except (OSError, json.JSONDecodeError) as err: raise TrustError(f"bad app.json:{an}:{err}", code="TAMPER_DETECTED") from err
      mf = validate_app_manifest(mf, app_name=an)
      if isinstance(mf_files := mf.get("files"), Mapping):
        for doc in _DOC_FILES:
          if doc in mf_files:
            dsh = _hex64(mf_files[doc], f"{an}/{doc}")
            _tamper(doc in act and exp.get(doc) == dsh and sha256_file(act[doc]) == dsh, f"sha256 mismatch:{an}/{doc}")
    return dict(ent)
  except TrustError as err:
    if err.code in ("TAMPER_DETECTED", "BLOCKED_INFRA"):
      hint = "Run 'delivery-gate setup'." if err.code == "BLOCKED_INFRA" and not src else recovery_hint_for_app(an, source=src)
      raise TrustError(_with_hint(str(err), hint), code=err.code) from err
    raise


def verify_installed_preset(home_dir: Path, provider: str, name: str, *, lock_data: Mapping[str, Any] | None = None, sources: Sequence[Mapping[str, Any]] | None = None) -> Path:
  key, path = resolve_preset_path(home_dir, provider, name, sources=sources)
  try:
    data = _validate_lock(lock_data) if lock_data is not None else read_apps_lock(home_dir)
    ent = data["presets"].get(key); _req(ent is not None, f"unlocked preset:{key!r}", code="BLOCKED_INFRA"); assert ent is not None
    _no_sym(path); _tamper(path.is_file(), f"missing preset:{path}"); assert_trusted_path(path, home_dir=home_dir)
    _tamper(path.resolve(strict=False) == (home_dir / ent["path"]).resolve(strict=False), f"preset path mismatch:{key}")
    _tamper(sha256_file(path) == ent["sha256"], f"sha256 mismatch:{key}"); return path
  except TrustError as err:
    if err.code in ("TAMPER_DETECTED", "BLOCKED_INFRA"):
      raise TrustError(_with_hint(str(err), recovery_hint_for_preset(provider, name)), code=err.code) from err
    raise


def _member_rel(raw: str, *, allow_root: bool = False) -> PurePosixPath | None:
  _tamper(isinstance(raw, str) and "\x00" not in raw and "\\" not in raw and not re.match(r"^[A-Za-z]:", raw) and not raw.startswith("/"), f"unsafe member:{raw!r}")
  s = raw.rstrip("/")
  if allow_root and s in ("", "."): return None
  if s.startswith("./"): s = s[2:]
  _tamper(bool(s) and all(p and p not in (".", "..") for p in s.split("/")), f"unsafe member:{raw!r}")
  return PurePosixPath(*s.split("/"))


def _dest(dest_dir: Path, rel: PurePosixPath) -> Path:
  dr = dest_dir.resolve(strict=False); tgt = (dr / Path(*rel.parts)).resolve(strict=False)
  _tamper(tgt == dr or dr in tgt.parents, f"traversal:{rel}"); return dest_dir / Path(*rel.parts)


def _extract_plan(dest_dir: Path, plan: Sequence[tuple[PurePosixPath | None, bool, bool, Callable[[], Any]]]) -> list[str]:
  out: list[str] = []
  for rel, is_dir, is_exec, opener in plan:
    if rel is None: continue
    tgt = _dest(dest_dir, rel)
    if is_dir: tgt.mkdir(parents=True, exist_ok=True); continue
    tgt.parent.mkdir(parents=True, exist_ok=True)
    with opener() as src, open(tgt, "wb") as dst:
      while chunk := src.read(65536): dst.write(chunk)
    set_readonly(tgt, executable=is_exec); out.append(rel.as_posix())
  return out


def safe_extract_zip(archive_path: Path, dest_dir: Path) -> list[str]:
  _no_sym(archive_path); _no_sym(dest_dir); dest_dir.mkdir(parents=True, exist_ok=True)
  with zipfile.ZipFile(archive_path, "r") as zf:
    plan = []
    for info in zf.infolist():
      m = (info.external_attr >> 16) & 0o170000
      _tamper(m in (0, stat.S_IFREG, stat.S_IFDIR) and m != stat.S_IFLNK, f"bad zip:{info.filename!r}")
      is_dir = info.is_dir() or m == stat.S_IFDIR
      rel = _member_rel(info.filename, allow_root=is_dir)
      if rel is not None: _dest(dest_dir, rel)
      plan.append((rel, is_dir, bool(((info.external_attr >> 16) & 0o111) and not is_dir), lambda i=info: zf.open(i, "r")))
    return _extract_plan(dest_dir, plan)


def safe_extract_tar_gz(archive_path: Path, dest_dir: Path) -> list[str]:
  _no_sym(archive_path); _no_sym(dest_dir); dest_dir.mkdir(parents=True, exist_ok=True)
  with tarfile.open(archive_path, "r:gz") as tf:
    plan = []
    for m in tf.getmembers():
      _tamper(not m.issym() and not m.islnk() and not m.linkname and (m.isreg() or m.isdir()), f"bad tar:{m.name!r}")
      rel = _member_rel(m.name, allow_root=m.isdir())
      if rel is not None: _dest(dest_dir, rel)
      def _open(mem=m):
        src = tf.extractfile(mem); _tamper(src is not None, f"unreadable:{mem.name!r}"); return src
      plan.append((rel, m.isdir(), bool(m.mode & 0o111), _open))
    return _extract_plan(dest_dir, plan)


def safe_extract_archive(archive_path: Path, dest_dir: Path) -> list[str]:
  low = archive_path.name.lower()
  if low.endswith(".zip"): return safe_extract_zip(archive_path, dest_dir)
  if low.endswith((".tar.gz", ".tgz")): return safe_extract_tar_gz(archive_path, dest_dir)
  raise TrustError(f"unsupported archive:{archive_path.name!r}")
