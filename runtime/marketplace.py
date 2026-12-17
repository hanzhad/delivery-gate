"""Marketplace, tier-1/tier-2 fetching, preset import/export, setup, doctor, upgrade."""
from __future__ import annotations

import hashlib, io, json, os, platform, re, shutil as sh, stat, subprocess as sp, sys, tarfile, tempfile as tfm, time, urllib.parse as up, urllib.request as ur, uuid
from pathlib import Path
from typing import Any, Mapping as Map, Sequence
from core import __version__, config as C, config_migrate as cm
from core.state_store import is_path_link
from runtime import app_host, trust as T

CORE_RELEASE_API = "https://api.github.com/repos/hanzhad/delivery-gate/releases/latest"
_BI, _TD, _UA, _NF, _CE = "BLOCKED_INFRA", "TAMPER_DETECTED", "UNTRUSTED_APP", "NOT_FOUND", "CONFIG_ERROR"


def _with_recovery(msg: str, code: str, *, app_name: str = "", source: str = "") -> str:
  if code not in (_TD, _BI) or "delivery-gate " in msg:
    return msg
  hint = T.recovery_hint_for_app(app_name, source=source) if app_name else (
      "Run 'delivery-gate doctor --json' or 'delivery-gate setup'." if code == _BI else "Run 'delivery-gate setup'."
  )
  return msg if msg.endswith(hint) else f"{msg}. {hint}"


class MarketplaceError(T.TrustError):
  def __init__(self, msg: str, *, code: str = "ERROR", app_name: str = "", source: str = ""):
    super().__init__(_with_recovery(msg, code, app_name=app_name, source=source), code=code)


_E = MarketplaceError


def _sync_known(env: Any) -> dict[str, Any] | None:
  try:
    from runtime import rules_sync
    return rules_sync.sync_known_projects(env)
  except ImportError:
    return None


class _N:
  def __init__(self, offline=False, idx_url=None, http_get=None, runner=None):
    self.offline, self.idx_url, self.http_get, self.runner = offline, idx_url, http_get, runner


_home = lambda e: e if isinstance(e, Path) else Path(e.home_dir)
_im = lambda x: isinstance(x, Map)
_rj = lambda p: json.loads(p.read_text("utf-8"))
_mp = lambda h, a: h / "apps" / a / "app.json"
_rl, _ul, _cr, _sr, _ls, _va, _vp = T.read_apps_lock, T.update_apps_lock, T.clear_readonly, T.set_readonly, T.load_sources, T.verify_installed_app, T.verify_installed_preset
_is_off = lambda f: bool(f) or os.environ.get("DELIVERY_GATE_OFFLINE") == "1"


def current_platform(os_name=None, machine=None) -> str:
  o = (os_name or ("windows" if os.name == "nt" else ("darwin" if sys.platform == "darwin" else "linux"))).lower()
  m = (machine or platform.machine() or "amd64").lower()
  return f"{'windows' if o.startswith('win') else ('darwin' if o == 'darwin' else 'linux')}-{'arm64' if m in ('arm64', 'aarch64') else 'amd64'}"


def _ht(url: str, net: _N, timeout: float = 30.0) -> bytes:
  if _is_off(net.offline): raise _E(f"offline:{url}", code=_BI)
  p = up.urlparse(url)
  if p.scheme not in ("https", "http") or not p.netloc: raise _E(f"bad URL:{url}")
  req = ur.Request(url, headers={"User-Agent": f"delivery-gate/{__version__}"})
  try:
    with (net.http_get or ur.urlopen)(req, timeout=timeout) as r: return r.read()
  except _E: raise
  except Exception as e: raise _E(f"fetch failed:{url}:{e}", code=_BI) from e


def _run(cmd, net: _N, timeout: float = 30.0) -> Any:
  try: return (net.runner or sp.run)(list(cmd), stdin=sp.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, timeout=timeout, check=False)
  except Exception as e: raise _E(f"cmd failed:{cmd[0]}:{e}", code=_BI) from e


def _git_src_url(url: str, ref: str) -> tuple[str, str]:
  u, rf = url.strip(), ref.strip()
  if not u or u.startswith("-"): raise _E(f"bad source url:{url!r}", code=_BI)
  if not rf or rf.startswith(("-", "/")) or "\\" in rf or ".." in rf or any(c.isspace() for c in rf): raise _E(f"bad ref:{ref!r}", code=_BI)
  if m := T._SSH_RE.fullmatch(u):
    if m.group(1).startswith("-") or m.group(2).startswith("-"): raise _E(f"bad source url:{url!r}", code=_BI)
    return u, rf
  p = up.urlparse(u); sc = p.scheme.lower()
  if sc not in ("https", "ssh") or not p.hostname or p.hostname.startswith("-") or (p.username and p.username.startswith("-")):
    raise _E(f"bad source url:{url!r}", code=_BI)
  return (u if (sc == "ssh" or u.endswith(".git")) else f"{u.rstrip('/')}.git"), rf


def _sb(src, rel: str, net: _N) -> bytes:
  if _is_off(net.offline): raise _E("offline", code=_BI)
  r = _trel(rel.lstrip("/"), "path")
  if r.startswith("-"): raise _E(f"bad path:{r!r}", code=_TD)
  repo, url, ref = src.get("repo"), str(src.get("url") or "").strip(), str(src.get("ref") or "main").strip()
  is_ssh = url.startswith("ssh://") or bool(T._SSH_RE.fullmatch(url))
  if not repo and not is_ssh:
    tgt = url if r == "index.json" and url.endswith("/index.json") else up.urljoin(url if url.endswith("/") else url.rsplit("/", 1)[0] + "/", r)
    return _ht(tgt, net)
  gu, rf = _git_src_url(url, ref)
  if net.runner is not None and (res := _run(["git", "archive", f"--remote={gu}", rf, "--", r], net)).returncode == 0:
    raw = res.stdout.encode("latin-1", errors="ignore") if isinstance(res.stdout, str) else res.stdout
    try:
      with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
        for m in tf.getmembers():
          if m.isreg() and (f := tf.extractfile(m)) is not None: return f.read()
    except tarfile.TarError: return raw
  with tfm.TemporaryDirectory() as tmp:
    if _run(["git", "clone", "--depth", "1", "--branch", rf, "--", gu, tmp], net).returncode != 0: raise _E(f"git fetch failed:{repo or gu}/{r}", code=_BI)
    base, raw_fp = Path(tmp).resolve(strict=False), Path(tmp) / r
    fp = raw_fp.resolve(strict=False)
    if not fp.is_relative_to(base) or is_path_link(raw_fp) or not fp.is_file() or is_path_link(fp): raise _E(f"missing {r}", code=_BI)
    return fp.read_bytes()


def _dl(url: str, dest: Path, src, net: _N) -> Path:
  if str(url).strip().startswith("-"): raise _E(f"bad URL:{url!r}", code=_BI)
  dest.write_bytes(_fr(src, url, net)); return dest


def _jl(raw: bytes, lbl: str, code: str = _TD) -> dict:
  try: d = json.loads(raw.decode("utf-8"))
  except (UnicodeDecodeError, json.JSONDecodeError) as e: raise _E(f"bad {lbl}:{e}", code=code) from e
  if not _im(d): raise _E(f"bad {lbl}", code=code)
  return dict(d)


def _li(src, net: _N) -> dict:
  d = _jl(_ht(T.resolve_official_index_url(net.idx_url), net) if src is None else _sb(src, "index.json", net), "index", _BI)
  if d.get("schema") != 1 or not _im(d.get("apps")): raise _E("bad index", code=_BI)
  return d


def _ri(idx, name: str):
  apps = idx.get("apps") or {}
  if name in apps and _im(apps[name]): return name, dict(apps[name])
  return next(((str(k), dict(m)) for k, m in apps.items() if _im(m) and name in (m.get("aliases") or ())), None)


def _vsha(data: bytes, exp_raw: Any, lbl: str, *, app_name: str = "", source: str = "") -> str:
  exp = str(exp_raw or "").lower()
  if not T.HEX64_RE.fullmatch(exp) or hashlib.sha256(data).hexdigest() != exp:
    raise _E(f"sha256 mismatch:{lbl}", code=_TD, app_name=app_name, source=source)
  return exp


def _prune_trash(trash_dir: Path) -> None:
  if not trash_dir.exists() or is_path_link(trash_dir) or not trash_dir.is_dir():
    return
  for root, dirs, files in os.walk(trash_dir, topdown=False):
    rp = Path(root)
    for f in files:
      fp = rp / f
      try:
        _cr(fp)
        fp.unlink()
      except OSError:
        pass
    for d in dirs:
      dp = rp / d
      try:
        _cr(dp)
        dp.rmdir()
      except OSError:
        pass
  try:
    _cr(trash_dir)
    trash_dir.rmdir()
  except OSError:
    pass


def _trash_file(path: Path, trash_dir: Path, *, replace_fn=os.replace) -> Path:
  if is_path_link(trash_dir):
    raise _E(f"symlink:{trash_dir}", code=_TD)
  trash_dir.mkdir(parents=True, exist_ok=True)
  _cr(path)
  dst = trash_dir / f"{os.getpid()}-{uuid.uuid4().hex[:12]}-{path.name}"
  replace_fn(path, dst)
  return dst


def _remove_tree_safe(dst: Path, trash_dir: Path, *, replace_fn=os.replace) -> bool:
  if not dst.exists():
    return True
  T.clear_readonly_tree(dst)
  try:
    sh.rmtree(dst)
    return True
  except PermissionError:
    pass
  for root, dirs, files in os.walk(dst, topdown=False):
    rp = Path(root)
    for f in files:
      fp = rp / f
      _cr(fp)
      try:
        fp.unlink()
      except PermissionError:
        _trash_file(fp, trash_dir, replace_fn=replace_fn)
    for d in dirs:
      dp = rp / d
      _cr(dp)
      try:
        dp.rmdir()
      except OSError:
        pass
  _cr(dst)
  try:
    dst.rmdir()
    return True
  except OSError:
    return False


def _sync_dir_in_place(src: Path, dst: Path, trash_dir: Path, *, replace_fn=os.replace) -> None:
  T.clear_readonly_tree(dst)
  src_files: set[Path] = set()
  src_dirs: set[Path] = set()
  for root, dirs, files in os.walk(src):
    rel_root = Path(root).relative_to(src)
    if rel_root != Path("."):
      src_dirs.add(rel_root)
    for d in dirs:
      src_dirs.add(rel_root / d)
    for f in files:
      src_files.add(rel_root / f)

  for root, dirs, files in os.walk(dst, topdown=False):
    rp = Path(root)
    for f in files:
      fp = rp / f
      if fp.relative_to(dst) not in src_files:
        _cr(fp)
        try:
          fp.unlink()
        except PermissionError:
          _trash_file(fp, trash_dir, replace_fn=replace_fn)
    for d in dirs:
      dp = rp / d
      rel = dp.relative_to(dst)
      if rel not in src_dirs:
        _cr(dp)
        try:
          dp.rmdir()
        except OSError:
          if rel in src_files:
            _trash_file(dp, trash_dir, replace_fn=replace_fn)

  for root, _, files in os.walk(src):
    rel_root = Path(root).relative_to(src)
    target_root = dst / rel_root
    target_root.mkdir(parents=True, exist_ok=True)
    _cr(target_root)
    for f in files:
      sp_file = Path(root) / f
      dp_file = target_root / f
      tmp_file = dp_file.with_name(f".tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}-{f}")
      sh.copy2(sp_file, tmp_file)
      _cr(tmp_file)
      if dp_file.exists():
        _cr(dp_file)
      try:
        try:
          replace_fn(tmp_file, dp_file)
        except PermissionError:
          _trash_file(dp_file, trash_dir, replace_fn=replace_fn)
          replace_fn(tmp_file, dp_file)
      except BaseException:
        try:
          if tmp_file.exists():
            _cr(tmp_file)
            tmp_file.unlink()
        except OSError:
          pass
        raise


def _apply_readonly_tree(dst: Path) -> None:
  for root, dirs, files in os.walk(dst, topdown=False):
    for f in files:
      fp = Path(root) / f
      _sr(fp, executable=(fp.suffix == ".exe") if os.name == "nt" else bool(os.stat(fp).st_mode & 0o111))
    for d in dirs:
      _sr(Path(root) / d)
  _sr(dst)


def _sd(src: Path, dst: Path, *, replace_fn=os.replace) -> None:
  dst.parent.mkdir(parents=True, exist_ok=True)
  trash_dir = dst.parent / ".trash"
  _prune_trash(trash_dir)
  if dst.exists() and not _remove_tree_safe(dst, trash_dir, replace_fn=replace_fn):
    _sync_dir_in_place(src, dst, trash_dir, replace_fn=replace_fn)
    T.clear_readonly_tree(src)
  else:
    sh.move(str(src), str(dst))
  _apply_readonly_tree(dst)


def _fr(src, url: str, net: _N) -> bytes:
  if url.startswith(("https://", "http://")): return _ht(url, net)
  return _ht(up.urljoin(T.resolve_official_index_url(net.idx_url), url.lstrip("/")), net) if src is None else _sb(src, url, net)


def _wb(p: Path, b: bytes, m: int = 0o444) -> Path:
  p.parent.mkdir(parents=True, exist_ok=True); t = p.with_name(f".t-{os.getpid()}-{p.name}")
  t.write_bytes(b); _cr(p); os.replace(t, p); _sr(p); return p


def _validate_preset_data(data: Map[str, Any]) -> None:
  if not _im(data) or any(k in data for k in C.PRESET_FORBIDDEN): raise _E("invalid preset keys", code=_CE)
  ver = data.get("version")
  allowed = C.PRESET_KEYS_LEGACY if ver in (1, 2) else C.PRESET_KEYS
  if set(data) - allowed: raise _E("invalid preset keys", code=_CE)
  try:
    C._walk_untrusted(data, "preset", _CE)
    C._validate_untrusted_fields(data, _CE, lv=ver if ver in (1, 2) else 3)
  except C.ConfigError as e: raise _E(str(e), code=_CE) from e


def _ip(home: Path, prov: str, pn: str, meta, src, net: _N) -> dict:
  canon, url = prov, str(meta.get("url") or f"presets/{pn}.json")
  raw = _fr(src, url, net); sh_v = _vsha(raw, meta.get("sha256"), f"{canon}/{pn}"); _validate_preset_data(_jl(raw, "preset"))
  rel = f"presets/{canon}/{pn}.json"; _wb(home / rel, raw, 0o444)
  ent = {"version": str(meta.get("version") or ""), "source": canon, "path": rel, "sha256": sh_v, "installed_at": T._now()}
  _ul(home, lambda d: d["presets"].__setitem__(f"{canon}/{pn}", ent)); return ent


def _srcs(home: Path, sn):
  if not sn: return [("official", None), *((s["name"], s) for s in _ls(home))]
  sm = {s["name"]: s for s in _ls(home)}
  if sn not in sm: raise _E(f"unknown source:{sn}", code=_NF)
  return [(sn, sm[sn])]


def _install(home: Path, name_or_url: str, net: _N, *, source_name=None, version=None, replace_fn=os.replace) -> dict:
  tgt, so = name_or_url.strip(), None
  if source_name: so = _srcs(home, source_name)[0][1]
  elif "/" in tgt or ":" in tgt: so = T.normalize_source_url(tgt).to_dict(); tgt = so["name"]
  hit = _ri(_li(so, net), tgt)
  if hit is None and so is None and not source_name:
    for s in _ls(home):
      if (hit := _ri(_li(s, net), tgt)) is not None: so = s; break
  if hit is None: raise _E(f"untrusted app:{tgt}", code=_UA)
  cn, im = hit
  src_lbl = so["name"] if so else "official"
  if version and im.get("version") and str(im["version"]) != version: raise _E(f"version mismatch:{cn}", code=_NF)
  murl = str(im.get("manifest_url") or f"apps/{cn}/app.json"); mb = _fr(so, murl, net); _vsha(mb, im.get("manifest_sha256"), f"{cn}/app.json", app_name=cn, source=src_lbl)
  mf = _jl(mb, "app.json")
  if mf.get("schema") != 1 or mf.get("api_version") != 1 or mf.get("name") != cn: raise _E(f"bad app.json:{cn}", code=_TD, app_name=cn, source=src_lbl)
  if hasattr(T, "validate_app_manifest"):
    try: T.validate_app_manifest(mf, app_name=cn)
    except T.TrustError as err: raise _E(str(err), code=err.code, app_name=cn, source=src_lbl) from err
  plat, arts, sfiles = current_platform(), mf.get("artifacts") or im.get("artifacts") or {}, mf.get("files") or {}
  art_ready = _im(arts) and plat in arts and _im(arts[plat]) and bool(str(arts[plat].get("sha256") or "").strip())
  mbase = (murl.rsplit("/", 1)[0] + "/") if "/" in murl else ""
  with tfm.TemporaryDirectory() as tmp:
    stg, dl, kind, ep = Path(tmp) / "s", Path(tmp) / "d", "presets", ""; stg.mkdir(); dl.mkdir()
    if art_ready:
      kind, am = "artifact", arts[plat]; aurl = str(am["url"])
      ap = _dl(aurl, dl / Path(up.urlparse(aurl).path).name, so, net)
      _vsha(ap.read_bytes(), am.get("sha256"), f"{cn}:{plat}", app_name=cn, source=src_lbl); T.safe_extract_archive(ap, stg)
      if ep := str(am.get("entrypoint") or ""): T._rel(ep, cn)
      if _im(sfiles):
        for doc in T._DOC_FILES:
          if doc in sfiles:
            dp = stg / doc
            if dp.exists() and not is_path_link(dp):
              _vsha(dp.read_bytes(), sfiles[doc], f"{cn}/{doc}", app_name=cn, source=src_lbl)
            else:
              fb = _fr(so, up.urljoin(mbase, doc), net); _vsha(fb, sfiles[doc], f"{cn}/{doc}", app_name=cn, source=src_lbl)
              dp.write_bytes(fb)
    elif _im(sfiles) and sfiles:
      kind = "script"
      for rp, rs in sfiles.items():
        rel = T._rel(rp, cn)
        fb = _fr(so, up.urljoin(mbase, rel), net); _vsha(fb, rs, f"{cn}/{rel}", app_name=cn, source=src_lbl)
        tp = stg / rel; tp.parent.mkdir(parents=True, exist_ok=True); tp.write_bytes(fb)
      ep = str(mf.get("entrypoint") or next(iter(sfiles)))
    elif _im(arts) and plat in arts:
      raise _E(f"sha256 mismatch:{cn}:{plat}", code=_TD, app_name=cn, source=src_lbl)
    elif _im(arts) and arts:
      raise _E(f"unsupported platform:{cn}:{plat}", code=_NF)
    if not (stg / "app.json").exists(): (stg / "app.json").write_bytes(mb)
    fmap = {Path(r, f).relative_to(stg).as_posix(): T.sha256_file(Path(r, f)) for r, _, fs in os.walk(stg) for f in fs}
    _sd(stg, home / "apps" / cn, replace_fn=replace_fn)
  le = {"version": str(mf.get("version") or im.get("version") or ""), "api_version": 1, "source": so["name"] if so else "official", "source_url": so["url"] if so else T.resolve_official_index_url(net.idx_url), "kind": kind, "platform": plat, "entrypoint": ep, "files": fmap, "installed_at": T._now()}
  _ul(home, lambda d: d["apps"].__setitem__(cn, le)); return {"name": cn, **le}


def _tid(raw: Any, lbl: str, *, code: str = _CE) -> str:
  try:
    return T._id(raw, lbl, code=code)
  except T.TrustError as err:
    raise _E(str(err), code=err.code) from err


def _trel(raw: Any, lbl: str) -> str:
  try:
    return T._rel(raw, lbl)
  except T.TrustError as err:
    raise _E(str(err), code=err.code) from err


def _tsha(path: Path) -> str:
  try:
    return T.sha256_file(path)
  except T.TrustError as err:
    raise _E(str(err), code=err.code) from err


def register_local_app(
    env,
    src_path: Path | str,
    *,
    name: str | None = None,
    confirm_owner: bool = False,
    force: bool = False,
) -> dict[str, Any]:
  if not confirm_owner:
    raise _E("owner confirmation required to register local app; pass --confirm-owner", code="NEEDS_OWNER")
  home = _home(env)
  raw_src = "" if src_path is None else str(src_path)
  if not raw_src.strip():
    raise _E("missing source directory", code=_NF)
  src_dir = Path(src_path).expanduser()
  if is_path_link(src_dir):
    raise _E(f"symlink:{src_dir}", code=_TD)
  if not src_dir.is_dir():
    raise _E(f"missing source directory:{src_dir}", code=_NF)
  home_res, src_res = home.resolve(strict=False), src_dir.resolve(strict=False)
  if src_res == home_res or home_res in src_res.parents or src_res in home_res.parents:
    raise _E(f"source path overlaps home_dir:{src_dir}", code=_CE)

  manifest_path = src_dir / "app.json"
  if is_path_link(manifest_path):
    raise _E(f"symlink:{manifest_path}", code=_TD)
  if not manifest_path.exists() or not stat.S_ISREG(manifest_path.lstat().st_mode):
    raise _E(f"missing app.json:{src_dir}", code=_CE)
  try:
    mf = _jl(manifest_path.read_bytes(), "app.json", code=_CE)
  except OSError as err:
    raise _E(f"bad app.json:{err}", code=_CE) from err
  if type(mf.get("schema")) is not int or mf["schema"] != 1:
    raise _E("bad app.json: schema must be 1", code=_CE)
  if type(mf.get("api_version")) is not int or mf["api_version"] != 1:
    raise _E("bad app.json: api_version must be 1", code=_CE)

  req_name = _tid(name, "app", code=_CE) if name is not None else None
  mf_name = _tid(mf["name"], "app", code=_CE) if ("name" in mf and mf["name"] is not None) else None
  if req_name is not None and mf_name is not None and req_name != mf_name:
    raise _E(f"app name mismatch:{req_name} != {mf_name}", code=_CE)
  cn = req_name or mf_name
  if cn is None:
    raise _E("bad app.json: missing name", code=_CE)
  for inh_k in ("extends", "dependencies", "requires_apps"):
    if inh_k in mf:
      raise _E(f"{cn}:app inheritance forbidden:{inh_k}", code=_CE)

  if "version" in mf and mf["version"] is not None:
    if not isinstance(mf["version"], str) or not mf["version"].strip():
      raise _E(f"bad app.json:{cn}: invalid version", code=_CE)
    version = mf["version"].strip()
  else:
    version = "local"

  if "provides" in mf and mf["provides"] is not None:
    pv = mf["provides"]
    if not isinstance(pv, list) or not all(isinstance(x, str) and bool(x.strip()) for x in pv):
      raise _E(f"bad app.json:{cn}: invalid provides", code=_CE)
  if "aliases" in mf and mf["aliases"] is not None:
    al = mf["aliases"]
    if not isinstance(al, list):
      raise _E(f"bad app.json:{cn}: invalid aliases", code=_CE)
    for item in al:
      _tid(item, "alias", code=_CE)

  ep, has_target = "", False
  if "command" in mf and mf["command"] is not None:
    cmd = mf["command"]
    if (
        not isinstance(cmd, list)
        or not cmd
        or not all(isinstance(x, str) and bool(x.strip()) and "\x00" not in x and ".." not in x for x in cmd)
    ):
      raise _E(f"bad app.json:{cn}: invalid command", code=_CE)
    has_target = True
    if len(cmd) > 1:
      cand = cmd[1].replace("\\", "/")
      cand_norm = cand[2:] if cand.startswith("./") else cand
      if (
          cand_norm
          and not cand_norm.startswith("/")
          and not re.match(r"^[A-Za-z]:", cand_norm)
          and all(p and p not in (".", "..") for p in cand_norm.split("/"))
      ):
        cand_path = src_dir / cand_norm
        if is_path_link(cand_path):
          raise _E(f"symlink:{cand_path}", code=_TD)
        if cand_path.is_file():
          ep = _trel(cand_norm, cn)

  if "entrypoint" in mf and mf["entrypoint"] not in (None, ""):
    raw_ep = mf["entrypoint"]
    if not isinstance(raw_ep, str):
      raise _E(f"bad app.json:{cn}: invalid entrypoint", code=_CE)
    ep = _trel(raw_ep, cn)
    cur = src_dir
    for part in ep.split("/"):
      cur = cur / part
      if is_path_link(cur):
        raise _E(f"symlink:{cur}", code=_TD)
    ep_path = src_dir / ep
    if not ep_path.exists() or not stat.S_ISREG(ep_path.lstat().st_mode):
      raise _E(f"bad app.json:{cn}: missing entrypoint {ep}", code=_CE)
    has_target = True

  if not has_target:
    raise _E(f"bad app.json:{cn}: missing entrypoint or command", code=_CE)
  if hasattr(T, "validate_app_manifest"):
    try: T.validate_app_manifest(mf, app_name=cn)
    except T.TrustError as err: raise _E(str(err), code=err.code) from err

  if "files" in mf and mf["files"] is not None:
    sfiles = mf["files"]
    if not _im(sfiles):
      raise _E(f"bad app.json:{cn}: invalid files", code=_CE)
    for rp, exp_sha in sfiles.items():
      rel = _trel(rp, cn)
      if not isinstance(exp_sha, str) or not T.HEX64_RE.fullmatch(exp_sha.lower()):
        raise _E(f"bad sha256:{cn}/{rel}", code=_TD, app_name=cn, source="local")
      cur = src_dir
      for part in rel.split("/"):
        cur = cur / part
        if is_path_link(cur):
          raise _E(f"symlink:{cur}", code=_TD, app_name=cn, source="local")
      try:
        actual_sha = _tsha(src_dir / rel)
      except MarketplaceError as err:
        raise _E(str(err), code=err.code, app_name=cn, source="local") from err
      if actual_sha != exp_sha.lower():
        raise _E(f"sha256 mismatch:{cn}/{rel}", code=_TD, app_name=cn, source="local")

  lock = _rl(home)
  if cn in lock["apps"] and lock["apps"][cn].get("source") != "local" and not force:
    raise _E(f"app '{cn}' already installed from '{lock['apps'][cn].get('source')}'; pass --force to replace", code="EXISTS")

  with tfm.TemporaryDirectory() as tmp:
    stg = Path(tmp) / "stg"
    stg.mkdir(parents=True, exist_ok=True)
    try:
      for root, dirs, files in os.walk(src_dir, followlinks=False):
        rp = Path(root)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
          dp = rp / d
          if is_path_link(dp):
            raise _E(f"symlink:{dp}", code=_TD)
          if d == ".delivery-gate":
            raise _E(f"forbidden directory:{dp}", code=_TD)
          if d in (".git", "__pycache__"):
            continue
          kept_dirs.append(d)
        dirs[:] = kept_dirs
        for f in sorted(files):
          fp = rp / f
          if is_path_link(fp):
            raise _E(f"symlink:{fp}", code=_TD)
          if f == ".delivery-gate":
            raise _E(f"forbidden file:{fp}", code=_TD)
          if f in (".git", "__pycache__"):
            continue
          try:
            st = fp.lstat()
          except OSError as err:
            raise _E(f"unreadable file:{fp}:{err}", code=_TD) from err
          if not stat.S_ISREG(st.st_mode):
            raise _E(f"non-regular file:{fp}", code=_TD)
          dst_p = stg / fp.relative_to(src_dir)
          dst_p.parent.mkdir(parents=True, exist_ok=True)
          sh.copy2(fp, dst_p)
          T.clear_readonly(dst_p)

      if mf.get("name") is None:
        norm_mf = dict(mf)
        norm_mf["name"] = cn
        ap_json = stg / "app.json"
        _cr(ap_json)
        ap_json.write_text(json.dumps(norm_mf, indent=2, sort_keys=True) + "\n", encoding="utf-8")

      fmap = {
          Path(r, f).relative_to(stg).as_posix(): T.sha256_file(Path(r, f))
          for r, _, fs in os.walk(stg)
          for f in sorted(fs)
      }
      if is_path_link(home) or is_path_link(home / "apps") or is_path_link(home / "apps" / cn):
        raise _E(f"symlink:{home / 'apps' / cn}", code=_TD)
      _sd(stg, home / "apps" / cn)
    finally:
      T.clear_readonly_tree(stg)

  le = {
      "version": version,
      "api_version": 1,
      "source": "local",
      "source_url": "local",
      "kind": "script",
      "platform": current_platform(),
      "entrypoint": ep,
      "files": fmap,
      "installed_at": T._now(),
  }
  _ul(home, lambda d: d["apps"].__setitem__(cn, le))
  _sync_known(env)
  return {"name": cn, **le}


def install_app(env, name_or_url, *, source_name=None, version=None, offline=False, official_index_url=None, http_get=None, runner=None, sync_known: bool = True) -> dict:
  ent = _install(_home(env), name_or_url, _N(offline, official_index_url, http_get, runner), source_name=source_name, version=version)
  if sync_known:
    _sync_known(env)
  return ent


def _needed(raw, src_names=()):
  apps, prs, g = [], [], lambda o, k, d=None: o.get(k, d) if _im(o) else getattr(o, k, d)
  known_bindings: dict[str, str] = {}

  def _collect_hooks(hooks_seq: Any) -> None:
    for h in hooks_seq or ():
      if g(h, "enabled", True) and (a := g(h, "app")):
        apps.append(str(a).strip())

  def _scan_map(m: Any) -> None:
    if not _im(m):
      return
    for pr in m.get("presets") or ():
      if _im(pr) and (pn := pr.get("name")):
        canon = str(pr.get("app") or "local")
        if canon not in ("local", "official") and canon not in src_names:
          apps.append(canon)
        prs.append((canon, str(pn)))
    for sec in (m.get("workspace"), m.get("forge")):
      if _im(sec) and (k := sec.get("kind")):
        apps.append(str(k).strip())
    for t in m.get("trackers") or ():
      if _im(t) and (k := t.get("kind")):
        apps.append(str(k).strip())
    if _im(gt := m.get("gates")):
      for rv in gt.get("reviewers") or ():
        if _im(rv) and (k := rv.get("kind")):
          apps.append(str(k).strip())
    _collect_hooks(m.get("hooks"))
    if _im(amap := m.get("apps")):
      for aid, av in amap.items():
        if not _im(av):
          continue
        if an := av.get("app"):
          known_bindings[str(aid)] = str(an).strip()
          apps.append(str(an).strip())
        elif str(aid) not in known_bindings and av.get("enabled", True) is not False:
          apps.append(str(aid).strip())
        _collect_hooks(av.get("hooks"))
    for key in ("path_rules", "overrides"):
      for item in m.get(key) or ():
        if not _im(item):
          continue
        if _im(ia := item.get("apps")):
          for av in ia.values():
            if _im(av):
              if an := av.get("app"):
                apps.append(str(an).strip())
              _collect_hooks(av.get("hooks"))
        if _im(igt := item.get("gates")):
          for rv in igt.get("reviewers") or ():
            if _im(rv) and (k := rv.get("kind")):
              apps.append(str(k).strip())
    if m.get("kind") == "workspace" and _im(repos := m.get("repos")):
      for rv in repos.values():
        _scan_map(rv)

  if _im(raw):
    _scan_map(raw)
  else:
    for b in g(raw, "apps") or ():
      if a := g(b, "app"):
        apps.append(str(a).strip())
      _collect_hooks(g(b, "hooks"))
    for key in ("path_rules", "overrides"):
      for item in g(raw, key) or ():
        if _im(ia := g(item, "apps")):
          for av in ia.values():
            if _im(av):
              if an := av.get("app"):
                apps.append(str(an).strip())
              _collect_hooks(av.get("hooks"))
    for pr in g(raw, "presets") or ():
      if pn := g(pr, "name"):
        canon = str(g(pr, "app") or "local")
        if canon not in ("local", "official") and canon not in src_names:
          apps.append(canon)
        prs.append((canon, str(pn)))
  return list(dict.fromkeys(a for a in apps if a)), list(dict.fromkeys(prs))


def _alias_map(home: Path, lock) -> dict:
  am = {}
  for an in lock.get("apps", {}):
    am[an] = an; mp = _mp(home, an)
    if mp.is_file():
      try:
        for al in _rj(mp).get("aliases") or (): am.setdefault(str(al), an)
      except Exception: pass
  return am


def migration_spec_from_entries(entries: Map[str, Map[str, Any]], *, aliases: Map[str, str] = {}) -> cm.MigrationSpec:
  ci_app: str | None = None
  size_app: str | None = None
  policy_app: str | None = None
  gate_key_aliases: dict[str, str] = {}
  flag_apps: dict[str, list[str]] = {}
  flag_roles: dict[str, list[str]] = {}
  for nm in sorted(entries):
    meta = entries[nm]
    if not _im(meta) or not _im(mig := meta.get("migration")):
      continue
    gks = [str(k).strip() for k in (mig.get("gate_keys") or ()) if isinstance(k, str) and str(k).strip()]
    if ci_app is None and any(k in ("ci", "lint") for k in gks):
      ci_app = nm
    if size_app is None and "size" in gks:
      size_app = nm
    if policy_app is None and "merge_policy" in gks:
      policy_app = nm
    if _im(gka := mig.get("gate_key_aliases")):
      for ak, av in gka.items():
        if isinstance(ak, str) and isinstance(av, str) and ak.strip() and av.strip():
          gate_key_aliases.setdefault(ak.strip(), av.strip())
    if _im(fd := mig.get("flag_disables")):
      for fk, fv in fd.items():
        if isinstance(fk, str) and fk.strip() and isinstance(fv, Sequence) and not isinstance(fv, (str, bytes)):
          for item in fv:
            if isinstance(item, str) and item.strip():
              s = item.strip()
              if s.startswith("role:"):
                flag_roles.setdefault(fk.strip(), []).append(s[5:])
              else:
                flag_apps.setdefault(fk.strip(), []).append(s)
  legacy_flag_disables = {
      fk: (tuple(dict.fromkeys(flag_apps.get(fk, ()))), tuple(dict.fromkeys(flag_roles.get(fk, ()))))
      for fk in sorted(set(flag_apps) | set(flag_roles))
  }
  am = dict(aliases)
  return cm.MigrationSpec(
      ci_app=ci_app,
      size_app=size_app,
      policy_app=policy_app,
      legacy_flag_disables=legacy_flag_disables,
      app_aliases=am,
      tracker_kind_aliases=am,
      gate_key_aliases=gate_key_aliases,
      hook_app_aliases=am,
  )


def _installed_manifests(home: Path, lock_data: Map[str, Any]) -> dict[str, dict[str, Any]]:
  out: dict[str, dict[str, Any]] = {}
  for an in sorted(lock_data.get("apps") or {}):
    mp = _mp(home, an)
    if mp.is_file():
      try:
        if _im(raw := _rj(mp)):
          out[an] = dict(raw)
      except Exception:
        pass
  return out


def _legacy_migration_apps(
    home: Path,
    layers: Sequence[tuple[Any, bool]],
    sm: Map[str, Any],
    net: _N,
    *,
    lock: Map[str, Any],
    idx_cache: dict[str, dict[str, Any]],
) -> list[str]:
  need_ci = need_size = need_policy = False
  used_keys: set[str] = set()

  def _scan(m: Any, is_preset: bool) -> None:
    nonlocal need_ci, need_size, need_policy
    if not _im(m) or m.get("version") not in (1, 2):
      return
    if not is_preset and m.get("kind", "repo") == "repo":
      need_ci = need_size = need_policy = True
    gates_list: list[Any] = [m.get("gates")]
    for key in ("path_rules", "overrides"):
      for item in m.get(key) or ():
        if _im(item):
          gates_list.append(item.get("gates"))
    for gt in gates_list:
      if not _im(gt):
        continue
      used_keys.update(str(k) for k in gt)
      if any(k in gt for k in ("ci_required", "linter_required", "lint_check", "allow_commit_status")):
        need_ci = True
      if "size" in gt:
        need_size = True
      if any(k in gt for k in cm._POLICY_KEYS):
        need_policy = True
    if not is_preset and m.get("kind") == "workspace" and _im(repos := m.get("repos")):
      for rv in repos.values():
        if _im(rv):
          _scan({"version": m.get("version"), **rv}, True)

  for ly, is_p in layers:
    _scan(ly, is_p)
  if not (need_ci or need_size or need_policy or used_keys):
    return []

  entries = _installed_manifests(home, lock)
  def _needs_more(cur: Map[str, Map[str, Any]]) -> bool:
    ms0 = migration_spec_from_entries(cur)
    known = {"pr_gate_required", "task_required", "ci_required", "linter_required", "lint_check", "allow_commit_status", "size", "reviewers", *cm._POLICY_KEYS, *ms0.gate_key_aliases, *ms0.legacy_flag_disables}
    for meta in cur.values():
      if _im(meta) and _im(mig := meta.get("migration")):
        known.update(str(k) for k in (mig.get("gate_keys") or ()))
    return (need_ci and not ms0.ci_app) or (need_size and not ms0.size_app) or (need_policy and not ms0.policy_app) or bool(used_keys - known)

  if _needs_more(entries) and not _is_off(net.offline):
    sources_to_check: list[tuple[str, Any]] = [("official", None), *((sn, so) for sn, so in sm.items())]
    for sl, so in sources_to_check:
      if sl not in idx_cache:
        try:
          idx_cache[sl] = _li(so, net)
        except _E:
          if sl == "official":
            raise
          continue
      for k, meta in (idx_cache[sl].get("apps") or {}).items():
        if _im(meta) and k not in entries:
          entries[str(k)] = dict(meta)
      if not _needs_more(entries):
        break

  ms = migration_spec_from_entries(entries)
  out: list[str] = []
  if need_ci and ms.ci_app:
    out.append(ms.ci_app)
  if need_size and ms.size_app:
    out.append(ms.size_app)
  if need_policy and ms.policy_app:
    out.append(ms.policy_app)
  for nm in sorted(entries):
    meta = entries[nm]
    if _im(mig := meta.get("migration")):
      gks = mig.get("gate_keys") or ()
      gka = mig.get("gate_key_aliases") or {}
      if any(k in used_keys for k in gks) or any(k in used_keys for k in gka):
        out.append(nm)
  return list(dict.fromkeys(out))


def discover_migration_apps(env, layers: Sequence[tuple[Any, bool]], *, offline=False, official_index_url=None, http_get=None, runner=None) -> list[str]:
  home, net = _home(env), _N(offline, official_index_url, http_get, runner)
  sm = {s["name"]: s for s in _ls(home)}
  return _legacy_migration_apps(home, layers, sm, net, lock=_rl(home), idx_cache={})


def _resolve_presets(
    home: Path,
    seed_presets: Sequence[tuple[str, str]],
    sm: Map[str, Any],
    net: _N,
    *,
    lock: dict[str, Any],
    idx_cache: dict[str, dict[str, Any]] | None = None,
    refresh: set[tuple[str, str]] | None = None,
    preset_layers_out: list[dict[str, Any]] | None = None,
) -> tuple[list[str], list[str], dict[str, Any]]:
  ic = idx_cache if idx_cache is not None else {}
  def _idx(prov: str) -> dict[str, Any]:
    if prov not in ic: ic[prov] = _li(None if prov == "official" else sm[prov], net)
    return ic[prov]
  apps: list[str] = []
  installed_presets: list[str] = []
  memo: dict[tuple[str, str], int] = {}
  refreshed: set[tuple[str, str]] = set()

  def _visit(prov: str, pn: str, depth: int, stack: tuple[tuple[str, str], ...]) -> None:
    nonlocal lock
    if (prov, pn) in stack:
      raise _E(f"preset cycle:{prov}/{pn}", code=_CE)
    if depth > C.MAX_PRESET_DEPTH:
      raise _E(f"preset depth > {C.MAX_PRESET_DEPTH}:{prov}/{pn}", code=_CE)
    if memo.get((prov, pn), 0) >= depth:
      return
    pdata = None
    if prov == "local":
      if f"local/{pn}" in lock["presets"]:
        pdata = _jl(_vp(home, "local", pn, lock_data=lock).read_bytes(), f"preset:local/{pn}")
    elif prov in ("official", *sm):
      key = f"{prov}/{pn}"
      need_refresh = bool(refresh and (prov, pn) in refresh and (prov, pn) not in refreshed)
      if key in lock["presets"] and not need_refresh:
        pdata = _jl(_vp(home, prov, pn, lock_data=lock).read_bytes(), f"preset:{key}")
      else:
        src = None if prov == "official" else sm[prov]
        pm = (_idx(prov).get("presets") or {}).get(pn)
        if not _im(pm): raise _E(f"unknown preset:{key}", code=_UA)
        for rq in pm.get("requires_apps") or ():
          if (s := str(rq)) and s not in apps: apps.append(s)
        _ip(home, prov, pn, pm, src, net)
        lock = _rl(home)
        if key not in installed_presets: installed_presets.append(key)
        refreshed.add((prov, pn))
        pdata = _jl(_vp(home, prov, pn, lock_data=lock).read_bytes(), f"preset:{key}")
    if _im(pdata):
      if preset_layers_out is not None:
        preset_layers_out.append(pdata)
      n_apps, n_prs = _needed(pdata, sm)
      for a in n_apps:
        if a not in apps: apps.append(a)
      nxt_stack = (*stack, (prov, pn))
      for cp, cn in n_prs:
        _visit(cp, cn, depth + 1, nxt_stack)
    memo[(prov, pn)] = max(memo.get((prov, pn), 0), depth)

  for prov, pn in seed_presets:
    _visit(prov, pn, 1, ())
  return apps, installed_presets, lock


def ensure_apps_for_config(env, raw_or_cfg, *, offline=False, official_index_url=None, http_get=None, runner=None) -> list:
  home, net, inst = _home(env), _N(offline, official_index_url, http_get, runner), []
  sm = {s["name"]: s for s in _ls(home)}; lock = _rl(home); apps, prs = _needed(raw_or_cfg, sm)
  ic: dict[str, dict[str, Any]] = {}
  def _off():
    if "official" not in ic: ic["official"] = _li(None, net)
    return ic["official"]
  p_layers: list[dict[str, Any]] = []
  p_apps, _, lock = _resolve_presets(home, prs, sm, net, lock=lock, idx_cache=ic, preset_layers_out=p_layers)
  for a in p_apps:
    if a not in apps: apps.append(a)
  mig_layers = [*( [(raw_or_cfg, False)] if _im(raw_or_cfg) else [] ), *((pl, True) for pl in p_layers)]
  for ma in _legacy_migration_apps(home, mig_layers, sm, net, lock=lock, idx_cache=ic):
    if ma not in apps: apps.append(ma)
  am = _alias_map(home, lock)
  for nm in apps:
    if cn := am.get(nm): _va(home, cn, lock_data=lock); continue
    if (hit := _ri(_off(), nm)) is not None:
      cn = hit[0]
      if cn in lock["apps"]: _va(home, cn, lock_data=lock); continue
      _install(home, cn, net); inst.append(cn)
    else:
      fsrc = next((s for s in sm.values() if _ri(ic.get(s["name"]) or _li(s, net), nm) is not None), None)
      if fsrc is None: raise _E(f"untrusted app:{nm}", code=_UA)
      inst.append(_install(home, nm, net, source_name=fsrc["name"])["name"])
    lock = _rl(home); am = _alias_map(home, lock)
  return inst


def remove_app(env, name: str, *, confirm_owner: bool = False) -> str:
  home, an = _home(env), T._id(name, "app")
  lock = _rl(home)
  if (lock["apps"].get(an) or {}).get("source") == "local" and not confirm_owner:
    raise _E(f"owner confirmation required to remove local app '{an}'; pass --confirm-owner", code="NEEDS_OWNER")
  mp = _mp(home, an)
  if an in lock["apps"] and not is_path_link(mp) and mp.is_file():
    try:
      mf = _rj(mp)
    except (OSError, json.JSONDecodeError):
      mf = {}
    if _im(mf) and isinstance(provs := mf.get("provides"), (list, tuple)) and "harness" in provs:
      with app_host.AppHost(home) as ah:
        ah.harness_uninstall(an)
  trash_dir = home / "apps" / ".trash"
  _prune_trash(trash_dir)
  ad = home / "apps" / an
  if is_path_link(ad): ad.unlink()
  elif ad.exists(): _remove_tree_safe(ad, trash_dir)
  _ul(home, lambda d: d["apps"].pop(an, None))
  _sync_known(env)
  return an


def source_add(env, raw_url: str, *, name=None, ref="main") -> dict:
  home = _home(env); spec = T.normalize_source_url(raw_url, name=name, ref=ref).to_dict()
  T.save_sources(home, [*(s for s in _ls(home) if s["name"] != spec["name"]), spec]); return spec


source_list = lambda env: _ls(_home(env))
def source_remove(env, name: str) -> str:
  home = _home(env); cur = _ls(home); kept = [s for s in cur if s["name"] != name]
  if len(kept) == len(cur): raise _E(f"unknown source:{name}", code=_NF)
  T.save_sources(home, kept); return name


def search_apps(env, query="", *, source_name=None, offline=False, official_index_url=None, http_get=None, runner=None) -> list:
  net, q, out = _N(offline, official_index_url, http_get, runner), query.strip().lower(), []
  for sl, so in _srcs(_home(env), source_name):
    for k, m in sorted((_li(so, net).get("apps") or {}).items()):
      if not q or q in k.lower() or q in str(m.get("summary") or "").lower() or any(q in str(a).lower() for a in (m.get("aliases") or ())):
        out.append({"name": k, "source": sl, "version": m.get("version", ""), "provides": list(m.get("provides") or ()), "aliases": list(m.get("aliases") or ()), "summary": m.get("summary", "")})
  return out


def app_info(env, name: str, *, source_name=None, offline=False, official_index_url=None, http_get=None, runner=None) -> dict:
  net, so = _N(offline, official_index_url, http_get, runner), _srcs(_home(env), source_name)[0][1] if source_name else None
  hit = _ri(_li(so, net), name)
  if hit is None: raise _E(f"unknown app:{name}", code=_NF)
  cn, im = hit; mb = _fr(so, str(im.get("manifest_url") or f"apps/{cn}/app.json"), net)
  _vsha(mb, im.get("manifest_sha256"), f"{cn}/app.json"); return _jl(mb, "app.json")


preset_list = lambda env: [{"ref": k, **v} for k, v in sorted(_rl(_home(env))["presets"].items())]
def preset_export(env, ref: str, output_path: Path) -> Path:
  src = _vp(_home(env), *(ref.split("/", 1) if "/" in ref else ("local", ref)))
  output_path.parent.mkdir(parents=True, exist_ok=True); output_path.write_text(src.read_text("utf-8"), "utf-8"); return output_path


def update_presets(
    env,
    ref: str | None = None,
    *,
    source_name: str | None = None,
    offline: bool = False,
    official_index_url: str | None = None,
    http_get: Any = None,
    runner: Any = None,
) -> list[dict[str, Any]]:
  home, net = _home(env), _N(offline, official_index_url, http_get, runner)
  lock = _rl(home)
  sm = {s["name"]: s for s in _ls(home)}
  sn: str | None = None
  if source_name is not None:
    norm_sn = source_name
    if norm_sn == "local":
      raise _E("local presets must be updated via 'delivery-gate preset import'", code=_CE)
    if norm_sn != "official" and norm_sn not in sm:
      raise _E(f"unknown source:{source_name}", code=_NF)
    sn = norm_sn
  connected = ("official", *sm)

  targets: list[tuple[str, str]] = []
  if ref is None:
    for k in sorted(lock["presets"]):
      prov, pn = k.split("/", 1)
      if prov not in connected:
        continue
      if sn is not None and prov != sn:
        continue
      targets.append((prov, pn))
  else:
    if "/" in ref:
      raw_prov, raw_pn = ref.split("/", 1)
      prov = _tid(raw_prov, "provider", code=_CE)
      pn = _tid(raw_pn, "preset", code=_CE)
      if sn is not None and prov != sn:
        raise _E(f"source mismatch:{prov} != {sn}", code=_CE)
    else:
      pn = _tid(ref, "preset", code=_CE)
      if sn is not None:
        prov = sn
      else:
        matches = sorted({
            k.split("/", 1)[0]
            for k in lock["presets"]
            if k.split("/", 1)[1] == pn and k.split("/", 1)[0] in connected
        })
        if len(matches) > 1:
          raise _E(f"ambiguous preset '{pn}' across sources: {', '.join(matches)}; pass --source", code=_CE)
        prov = matches[0] if matches else "official"
    if prov == "local":
      raise _E(f"local preset '{prov}/{pn}' must be updated via 'delivery-gate preset import'", code=_CE)
    if prov not in connected:
      raise _E(f"unknown source:{prov}", code=_NF)
    targets.append((prov, pn))

  idx_cache: dict[str, dict[str, Any]] = {}
  plans: list[tuple[str, str, dict[str, Any], Any]] = []
  for prov, pn in targets:
    src_obj = None if prov == "official" else sm[prov]
    if prov not in idx_cache:
      idx_cache[prov] = _li(src_obj, net)
    idx = idx_cache[prov]
    pm = (idx.get("presets") or {}).get(pn)
    if not _im(pm):
      raise _E(f"unknown preset:{prov}/{pn}", code=_NF)
    plans.append((prov, pn, dict(pm), src_obj))
  updated: list[dict[str, Any]] = []
  for prov, pn, pm, src_obj in plans:
    ent = _ip(home, prov, pn, pm, src_obj, net)
    updated.append({"ref": f"{prov}/{pn}", **ent})
  _sync_known(env)
  return updated


def preset_import(env, src_path: Path, *, name=None) -> dict:
  home = _home(env)
  if is_path_link(src_path) or not src_path.is_file(): raise _E(f"missing:{src_path}", code=_NF)
  try: data = _rj(src_path)
  except (OSError, json.JSONDecodeError) as e: raise _E(f"bad JSON:{e}", code=_CE) from e
  if not _im(data) or any(k in data for k in C.PRESET_FORBIDDEN): raise _E("invalid preset keys", code=_CE)
  ver = data.get("version")
  allowed = C.PRESET_KEYS_LEGACY if ver in (1, 2) else C.PRESET_KEYS
  if set(data) - allowed: raise _E("invalid preset keys", code=_CE)
  try:
    C._walk_untrusted(data, "preset", _CE)
    C._validate_untrusted_fields(data, _CE, lv=ver if ver in (1, 2) else 3)
  except C.ConfigError as e: raise _E(str(e), code=_CE) from e
  pn = T._id(name or src_path.stem, "preset", code=_CE); rel = f"presets/local/{pn}.json"
  dest = T._atomic_write_json(home / rel, data, mode=0o444)
  ent = {"version": "local", "source": "local", "path": rel, "sha256": T.sha256_file(dest), "installed_at": T._now()}
  _ul(home, lambda d: d["presets"].__setitem__(f"local/{pn}", ent))
  _sync_known(env)
  return {"ref": f"local/{pn}", **ent}


def prune_old_files(directory: Path) -> None:
  if not directory.is_dir(): return
  for it in directory.rglob("*.old"):
    try: _cr(it); it.unlink()
    except OSError: pass


def _unique_old_path(dp: Path) -> Path:
  pid, ts = os.getpid(), time.time_ns()
  cand = dp.with_name(f"{dp.name}.{pid}.{ts}.old")
  seq = 1
  while cand.exists():
    cand = dp.with_name(f"{dp.name}.{pid}.{ts}.{seq}.old")
    seq += 1
  return cand


def replace_tree_windows_safe(src_dir: Path, dst_dir: Path, *, replace_fn=os.replace) -> None:
  dst_dir.mkdir(parents=True, exist_ok=True); prune_old_files(dst_dir)
  for root, _, files in os.walk(src_dir):
    rp = Path(root).relative_to(src_dir); (dst_dir / rp).mkdir(parents=True, exist_ok=True)
    for f in files:
      dp = dst_dir / rp / f; tmp = dp.with_name(f".tmp-{os.getpid()}-{f}"); sh.copy2(Path(root) / f, tmp); _cr(dp)
      try:
        try: replace_fn(tmp, dp)
        except PermissionError:
          old = dp.with_name(f"{f}.old")
          if old.exists():
            try: _cr(old); old.unlink()
            except OSError: pass
          rotated = False
          if not old.exists():
            try:
              replace_fn(dp, old)
              rotated = True
            except PermissionError:
              pass
          if not rotated:
            replace_fn(dp, _unique_old_path(dp))
          replace_fn(tmp, dp)
      except BaseException:
        try:
          if tmp.exists(): _cr(tmp); tmp.unlink()
        except OSError: pass
        raise
      _sr(dp, executable=dp.suffix in (".exe", ".sh", ""))


def _parse_checksum(stxt: str, aname: str) -> str:
  for ln in stxt.splitlines():
    parts = ln.strip().split(None, 1)
    if not parts: continue
    h = parts[0].lower()
    if len(parts) == 1:
      if T.HEX64_RE.fullmatch(h): return h
    elif parts[1].strip().lstrip("*").removeprefix("./") == aname:
      return h
  return ""


def resolve_core_release_url(core_release_url: str | None = None, *, environ: Map[str, str] | None = None) -> str:
  raw = core_release_url
  if raw is None and not (raw := str((os.environ if environ is None else environ).get("DELIVERY_GATE_RELEASE_URL") or "").strip()): return CORE_RELEASE_API
  p = up.urlparse(raw)
  if p.scheme not in ("https", "http") or not p.netloc: raise _E(f"bad release URL:{raw!r}")
  return raw


def upgrade_core_and_apps(env, *, check_only=False, offline=False, core_release_url=None, official_index_url=None, http_get=None, runner=None, replace_fn=os.replace) -> dict:
  home, net, bin_dir = _home(env), _N(offline, official_index_url, http_get, runner), _home(env) / "bin"
  prune_old_files(bin_dir); _prune_trash(home / "apps" / ".trash"); rel = _jl(_ht(resolve_core_release_url(core_release_url), net), "release", _BI)
  latest, plat = str(rel.get("tag_name") or "").lstrip("v"), current_platform()
  assets = {str(a.get("name") or ""): a for a in (rel.get("assets") or ()) if _im(a)}
  aname = next((n for n in assets if plat in n and n.endswith((".zip", ".tar.gz", ".tgz"))), None)
  if check_only: return {"ok": True, "current_version": __version__, "latest_version": latest, "update_available": bool(latest and latest != __version__), "platform": plat}
  if not aname: raise _E(f"no archive:{plat}", code=_BI)
  sname = next((n for n in assets if n in (f"{aname}.sha256", "SHA256SUMS.txt", "SHA256SUMS", "checksums.txt")), None)
  if not sname: raise _E("missing sha256 asset", code=_TD)
  stxt = _ht(str(assets[sname]["browser_download_url"]), net).decode("utf-8")
  exp = _parse_checksum(stxt, aname)
  with tfm.TemporaryDirectory() as tmp:
    arc, stg = Path(tmp) / aname, Path(tmp) / "stg"
    ab = _ht(str(assets[aname]["browser_download_url"]), net); _vsha(ab, exp, aname); arc.write_bytes(ab)
    T.safe_extract_archive(arc, stg); replace_tree_windows_safe(stg, bin_dir, replace_fn=replace_fn)
  up_apps = [_install(home, an, net, source_name=(None if m.get("source") == "official" else m.get("source")), replace_fn=replace_fn)["name"] for an, m in sorted(_rl(home)["apps"].items()) if m.get("source") != "local"]
  _sync_known(env)
  return {"ok": True, "current_version": __version__, "latest_version": latest, "upgraded_apps": up_apps}


def _infer_repo_slug(remote_url: str) -> str | None:
  s = remote_url.strip()
  if not s: return None
  if m := T._SSH_RE.fullmatch(s):
    segs = [x for x in m.group(3).lstrip("/").split("/") if x]
  else:
    p = up.urlparse(s)
    if p.scheme.lower() not in ("https", "http", "ssh") or not p.hostname: return None
    segs = [x for x in p.path.split("/") if x]
  if len(segs) != 2: return None
  cand = f"{segs[0]}/{segs[1].removesuffix('.git')}"
  return cand if T._OR_RE.fullmatch(cand) else None


def _infer_default_branch(project_root: Path, net: _N) -> str:
  out = _run(["git", "-C", str(project_root), "symbolic-ref", "--short", "refs/remotes/origin/HEAD"], net)
  if out.returncode == 0:
    br = out.stdout.strip().removeprefix("origin/").strip()
    if br and br != "HEAD":
      return br
  show = _run(["git", "-C", str(project_root), "remote", "show", "origin"], net)
  if show.returncode == 0:
    if m := re.search(r"^\s*HEAD branch:\s*(\S+)", show.stdout, re.MULTILINE):
      br = m.group(1).strip()
      if br and br != "(unknown)":
        return br
  return "main"


def _resolve_from_config_path(from_path: Path | str) -> Path:
  raw_txt = "" if from_path is None else str(from_path)
  if not raw_txt.strip():
    raise _E("missing --from path", code=_CE)
  src_p = Path(from_path).expanduser()
  if is_path_link(src_p):
    raise _E(f"symlink:{src_p}", code=_CE)
  if not src_p.exists():
    raise _E(f"missing:{src_p}", code=_CE)
  if src_p.is_dir():
    dg = src_p / ".delivery-gate"
    if is_path_link(dg):
      raise _E(f"symlink:{dg}", code=_CE)
    cfg_p = dg / "config.json"
    if is_path_link(cfg_p):
      raise _E(f"symlink:{cfg_p}", code=_CE)
    if not cfg_p.is_file():
      raise _E(f"missing:{cfg_p}", code=_CE)
    return cfg_p
  if not src_p.is_file():
    raise _E(f"missing:{src_p}", code=_CE)
  return src_p


def _write_init_gitignore(project_root: Path, content: str) -> None:
  dg = project_root / ".delivery-gate"
  C._check_symlinks(project_root, _CE)
  tmp: str | None = None
  try:
    with tfm.NamedTemporaryFile("w", encoding="utf-8", dir=str(dg), prefix=".tmp-", delete=False) as fh:
      tmp = fh.name
      fh.write(content)
      fh.flush()
      os.fsync(fh.fileno())
    os.replace(tmp, dg / ".gitignore")
    tmp = None
  finally:
    if tmp and os.path.exists(tmp):
      os.unlink(tmp)


def _collect_env_requirements(home: Path | None, raw: Map[str, Any]) -> tuple[list[str], list[str], list[str]]:
  if home is None:
    ref_apps, _ = _needed(raw)
    return [], [], ref_apps
  sm = [s["name"] for s in _ls(home)]
  lock = _rl(home)
  ref_apps, seed_prs = _needed(raw, sm)
  apps_seen = list(ref_apps)
  visited_prs: set[tuple[str, str]] = set()
  queue: list[tuple[str, str, int]] = [(p, n, 1) for p, n in seed_prs]
  while queue:
    prov, pn, depth = queue.pop(0)
    if (prov, pn) in visited_prs or depth > C.MAX_PRESET_DEPTH:
      continue
    visited_prs.add((prov, pn))
    key = f"{prov}/{pn}"
    if key not in lock.get("presets", {}):
      continue
    try:
      pdata = _jl(_vp(home, prov, pn, lock_data=lock).read_bytes(), f"preset:{key}", code=_CE)
    except (T.TrustError, OSError):
      continue
    p_apps, p_prs = _needed(pdata, sm)
    for a in p_apps:
      if a not in apps_seen:
        apps_seen.append(a)
    for cp, cn in p_prs:
      queue.append((cp, cn, depth + 1))

  am = _alias_map(home, lock)
  req_env: list[str] = []
  env_pfx: list[str] = []
  uninstalled: list[str] = []
  installed_apps = lock.get("apps") or {}
  for an in apps_seen:
    canon = am.get(an, an)
    if canon not in installed_apps:
      if an not in uninstalled:
        uninstalled.append(an)
      continue
    try:
      mf = T.load_verified_app_manifest(home, canon, lock_data=lock)
    except (T.TrustError, OSError):
      continue
    for k in mf.get("env_allowlist") or ():
      if isinstance(k, str) and k and k not in req_env:
        req_env.append(k)
    for p in mf.get("env_prefixes") or ():
      if isinstance(p, str) and p and p not in env_pfx:
        env_pfx.append(p)
  return req_env, env_pfx, uninstalled


def init_project_config(
    project_root: Path,
    *,
    repo=None,
    workspace=None,
    forge=None,
    default_branch=None,
    presets=(),
    force=False,
    from_path=None,
    runner=None,
    env=None,
    sync_rules: bool = True,
) -> dict:
  cp, r = project_root / ".delivery-gate" / "config.json", repo
  net = _N(runner=runner)
  home = _home(env) if env is not None else None
  ws, fg = str(workspace or "").strip(), str(forge or "").strip()
  plist = [str(p).strip() for p in (presets or ()) if str(p).strip()]

  src_v3: dict[str, Any] | None = None
  if from_path is not None:
    src_cfg_path = _resolve_from_config_path(from_path)
    try:
      src_raw = C._read_json(src_cfg_path, code=_CE)
      C._validate_untrusted_raw(src_raw, _CE)
      ver = src_raw.get("version")
      if type(ver) is not int or ver not in C.SUPPORTED_VERSIONS:
        raise _E(f"unsupported config version: {ver!r}", code=_CE)
      if ver in (1, 2):
        lock = _rl(home) if home is not None else {"schema": 1, "apps": {}, "presets": {}}
        ms = _migration_spec(home, lock) if home is not None else cm.MigrationSpec()
        src_v3 = cm.migrate_config_dict(src_raw, spec=ms, is_preset=False)
      else:
        if set(src_raw) - C.TOP_KEYS_V3:
          raise _E("invalid config keys", code=_CE)
        src_v3 = dict(src_raw)
    except C.ConfigError as err:
      raise _E(str(err), code=err.code) from err
  elif not plist:
    if not ws: raise _E("missing --workspace", code=_CE)
    if not fg: raise _E("missing --forge", code=_CE)

  try:
    C._check_symlinks(project_root, _CE)
  except C.ConfigError as err:
    raise _E(str(err), code=err.code) from err

  if cp.exists() and not force: raise _E(f"config exists:{cp}", code="EXISTS")
  if not r:
    out = _run(["git", "-C", str(project_root), "remote", "get-url", "origin"], net)
    if out.returncode == 0: r = _infer_repo_slug(out.stdout)
  if not r: raise _E("cannot infer --repo", code=_CE)

  dbr = default_branch.strip() if isinstance(default_branch, str) and default_branch.strip() else _infer_default_branch(project_root, net)
  raw: dict[str, Any] = {"version": 3, "kind": "repo", "repo": r, "default_branch": dbr}
  if src_v3 is not None:
    for key in ("presets", "roles", "apps", "path_rules", "pr_gate_required"):
      if key in src_v3:
        raw[key] = json.loads(json.dumps(src_v3[key]))
  else:
    if plist:
      raw["presets"] = [{"app": (p.split("/", 1)[0] if "/" in p else "official"), "name": (p.split("/", 1)[1] if "/" in p else p)} for p in plist]
    apps_sec: dict[str, dict[str, Any]] = {}
    if ws: apps_sec["ws"] = {"app": ws}
    if fg: apps_sec["forge"] = {"app": fg}
    if apps_sec or not plist:
      raw["apps"] = apps_sec

  try:
    C._validate_untrusted_raw(raw, _CE)
    C._save_config(project_root, raw)
    if from_path is not None:
      _write_init_gitignore(project_root, "*\n.env\n")
  except C.ConfigError as err:
    raise _E(str(err), code=err.code) from err

  if env is not None and sync_rules:
    try:
      from runtime import rules_sync
      rules_sync.sync_project_rules(project_root, env=env)
    except ImportError:
      pass
    except (C.ConfigError, T.TrustError, app_host.AppHostError) as err:
      code = getattr(err, "code", None)
      if not (code == _BI or (code == _CE and "missing:" in str(err))):
        raise

  req_env, env_pfx, uninstalled = _collect_env_requirements(home, raw)
  res: dict[str, Any] = {
      "ok": True,
      "path": str(cp),
      "config": raw,
      "required_env": req_env,
      "env_prefixes": env_pfx,
  }
  if uninstalled:
    res["uninstalled_apps"] = uninstalled
  return res


def run_setup(env, *, source_url=None, harness=None, apps=(), offline=False, delivery_gate_bin="delivery-gate", os_name=None, official_index_url=None, http_get=None, runner=None) -> dict:
  home, net = _home(env), _N(offline, official_index_url, http_get, runner)
  off_idx = _li(None, net); base_apps = [str(a).strip() for a in (off_idx.get("default_apps") or ()) if str(a).strip()]
  want = list(apps) if apps else [a for a in base_apps if _ri(off_idx, a) is not None]
  ia = [_install(home, a, net)["name"] for a in want]
  sm = {s["name"]: s for s in _ls(home)}
  ic: dict[str, dict[str, Any]] = {"official": off_idx}
  seeds = [("official", str(pn)) for pn in (off_idx.get("default_presets") or ()) if _im((off_idx.get("presets") or {}).get(pn))]
  if source_url:
    spec = source_add(home, source_url); s_idx = _li(spec, net)
    sm[spec["name"]] = spec; ic[spec["name"]] = s_idx
    seeds.extend((spec["name"], str(pn)) for pn in (s_idx.get("default_presets") or list((s_idx.get("presets") or {}).keys())) if _im((s_idx.get("presets") or {}).get(pn)))
  p_apps, ip, lock = _resolve_presets(home, seeds, sm, net, lock=_rl(home), idx_cache=ic, refresh=set(seeds))
  am = _alias_map(home, lock)
  for req in p_apps:
    if req in am: continue
    if _ri(off_idx, req) is not None:
      ia.append(_install(home, req, net)["name"])
    else:
      fsrc = next((s for s in sm.values() if _ri(ic.get(s["name"]) or _li(s, net), req) is not None), None)
      if fsrc is None: raise _E(f"untrusted app:{req}", code=_UA)
      ia.append(_install(home, req, net, source_name=fsrc["name"])["name"])
    lock = _rl(home); am = _alias_map(home, lock)
  dh = off_idx.get("default_harness"); eh = (str(dh).strip() if isinstance(dh, str) and dh.strip() else None) if harness is None else harness
  hr = None
  if eh and eh != "none":
    if eh not in ia and _ri(off_idx, eh) is not None: ia.append(_install(home, eh, net)["name"])
    with app_host.AppHost(home) as ah: hr = ah.harness_install(eh, delivery_gate_bin=delivery_gate_bin, os_name=os_name)
  _sync_known(env)
  return {"ok": True, "apps": ia, "presets": ip, "harness": hr}


def _manifest_loader(home: Path, lock_data: Map[str, Any]) -> C.AppManifestLoader:
  am = _alias_map(home, lock_data)
  def _load(app_name: str) -> Map[str, Any] | None:
    canon = am.get(app_name, app_name)
    if canon not in lock_data.get("apps", {}): return None
    return T.load_verified_app_manifest(home, canon, lock_data=lock_data)
  return _load


def _migration_spec(home: Path, lock_data: Map[str, Any]) -> cm.MigrationSpec:
  return migration_spec_from_entries(_installed_manifests(home, lock_data), aliases=_alias_map(home, lock_data))


def run_doctor(env, *, project_root=None, delivery_gate_bin="delivery-gate", os_name=None, runner=None) -> dict:
  del runner
  home, chks, acts = _home(env), [], []
  def _add(cid, ok, msg, *, sev="error", cmd=""):
    chks.append({"id": cid, "ok": ok, "message": msg})
    if not ok: acts.append({"id": cid, "severity": sev, "message": msg, "command": cmd})
  bx = home / "bin" / ("delivery-gate.exe" if os.name == "nt" else "delivery-gate")
  _add("binary", bx.is_file(), f"binary at {bx}" if bx.is_file() else "binary missing", sev="warn", cmd="delivery-gate upgrade")
  try:
    T.verify_home_env_clean(home)
    _add("home_env", True, "no global .env")
  except T.TrustError as e:
    _add("home_env", False, str(e), cmd="Remove global .env from DELIVERY_GATE_HOME")
  lock_ok = True
  try:
    lock = _rl(home)
    for an in sorted(lock["apps"]): _va(home, an, lock_data=lock)
    for pk in sorted(lock["presets"]): _vp(home, *pk.split("/", 1), lock_data=lock)
    _add("lockfile", True, f"{len(lock['apps'])} apps, {len(lock['presets'])} presets verified")
  except T.TrustError as e:
    lock_ok = False
    lock = {"schema": 1, "apps": {}, "presets": {}}; _add("lockfile", False, str(e), cmd="delivery-gate setup --json")
  for an in sorted(lock.get("apps", {})):
    mp = _mp(home, an)
    if mp.is_file() and "harness" in (_rj(mp).get("provides") or ()):
      try:
        with app_host.AppHost(home) as ah: hc = ah.harness_check(an, delivery_gate_bin=delivery_gate_bin, os_name=os_name)
        _add(f"harness:{an}", bool(hc.get("ok", True)), str(hc.get("message") or "ok"), cmd=f"delivery-gate setup --harness {an}")
      except Exception as e: _add(f"harness:{an}", False, str(e), cmd=f"delivery-gate setup --harness {an}")
  if project_root and (project_root / ".delivery-gate" / "config.json").exists():
    try:
      src_names, am = [s["name"] for s in _ls(home)], _alias_map(home, lock)
      raw_cfg = _rj(project_root / ".delivery-gate" / "config.json")
      raw_apps, _ = _needed(raw_cfg, src_names)
      missing = [a for a in raw_apps if a not in am]
      if missing:
        _add("repo_config", False, f"missing:{','.join(missing)}", cmd=f"delivery-gate app install {missing[0]}")
      else:
        cfg = C.load_config(
            project_root,
            preset_loader=lambda p, n: _rj(_vp(home, p, n, lock_data=lock)),
            app_manifest_loader=_manifest_loader(home, lock),
            migration_spec=_migration_spec(home, lock),
        )
        missing = [a for a in _needed(cfg, src_names)[0] if a not in am]
        _add("repo_config", not missing, "repo config ok" if not missing else f"missing:{','.join(missing)}", cmd=f"delivery-gate app install {missing[0]}" if missing else "")
    except Exception as e: _add("repo_config", False, str(e), cmd="delivery-gate init --json")
  if lock_ok:
    try:
      if (kp_res := _sync_known(env)) is not None:
        synced, pruned, warns = kp_res.get("synced") or [], kp_res.get("pruned") or [], kp_res.get("warnings") or []
        msg = f"synced {len(synced)} known projects" + (f"; pruned {len(pruned)}" if pruned else "")
        _add("known_projects", not warns, "; ".join(warns) if warns else msg, sev="warn")
    except Exception as e:
      _add("known_projects", False, str(e), sev="warn")
  return {"ok": not any(a["severity"] != "warn" for a in acts), "checks": chks, "actions": acts}
