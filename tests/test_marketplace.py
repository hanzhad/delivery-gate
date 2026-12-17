"""Tests for runtime.marketplace (Tier-1/Tier-2, trust, presets, upgrade, setup, doctor)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from core import __version__, config as cfg_mod
from runtime import app_host, cli_env, marketplace as mkt, rules_sync, trust


def _sha(data: bytes) -> str:
  return hashlib.sha256(data).hexdigest()


def _json_bytes(obj: object) -> bytes:
  return json.dumps(obj, sort_keys=True).encode("utf-8")


def _make_zip(files: dict[str, bytes]) -> bytes:
  buf = io.BytesIO()
  with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for name, content in files.items():
      zf.writestr(name, content)
  return buf.getvalue()


def _make_tar_gz(files: dict[str, bytes]) -> bytes:
  buf = io.BytesIO()
  with tarfile.open(fileobj=buf, mode="w:gz") as tf:
    for name, content in files.items():
      info = tarfile.TarInfo(name=name)
      info.size = len(content)
      info.mode = 0o755 if name.endswith((".py", ".sh")) else 0o644
      tf.addfile(info, io.BytesIO(content))
  return buf.getvalue()


class _FakeResponse:
  def __init__(self, payload: bytes):
    self._payload = payload

  def read(self) -> bytes:
    return self._payload

  def __enter__(self) -> "_FakeResponse":
    return self

  def __exit__(self, *_args: object) -> None:
    return None


FAKE_HARNESS_PY = b"""import json, sys
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  m = req.get("method")
  rid = req.get("id")
  if m == "initialize":
    res = {"name": "antigravity", "version": "1.0.0", "provides": ["harness"], "actions": {}}
  elif m == "harness.install":
    res = {"ok": True, "installed": ["hooks/guard.py"]}
  elif m == "harness.check":
    res = {"ok": True, "message": "harness clean"}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True)
    break
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
"""


def _build_official_site() -> tuple[dict[str, bytes], list[str]]:
  requested: list[str] = []
  base = "https://example.test/official/"
  plat = mkt.current_platform()

  ds_main = b"print('agent-devcontainers-orchestrator')\n"
  ds_manifest = _json_bytes({
      "schema": 1,
      "api_version": 1,
      "name": "agent-devcontainers-orchestrator",
      "version": "1.2.0",
      "aliases": ["agent-devcontainers"],
      "provides": ["workspace"],
      "entrypoint": "main.py",
      "files": {"main.py": _sha(ds_main)},
  })

  gh_main = b"print('github')\n"
  gh_manifest = _json_bytes({
      "schema": 1,
      "api_version": 1,
      "name": "github",
      "version": "1.1.0",
      "aliases": ["github-issues"],
      "provides": ["forge", "tracker"],
      "entrypoint": "main.py",
      "files": {"main.py": _sha(gh_main)},
  })

  ag_manifest = _json_bytes({
      "schema": 1,
      "api_version": 1,
      "name": "antigravity",
      "version": "1.0.0",
      "provides": ["harness"],
      "entrypoint": "main.py",
      "files": {"main.py": _sha(FAKE_HARNESS_PY)},
  })

  zip_bin = b"#!/bin/sh\necho ok\n"
  zip_bytes = _make_zip({"bin/tool": zip_bin})
  zip_manifest = _json_bytes({
      "schema": 1,
      "api_version": 1,
      "name": "zip-tool",
      "version": "2.0.0",
      "provides": ["action"],
      "artifacts": {
          plat: {
              "url": base + f"releases/zip-tool-2.0.0-{plat}.zip",
              "sha256": _sha(zip_bytes),
              "entrypoint": "bin/tool",
          }
      },
  })

  preset_bytes = _json_bytes({"version": 3, "pr_gate_required": True})

  index_bytes = _json_bytes({
      "schema": 1,
      "apps": {
          "agent-devcontainers-orchestrator": {
              "version": "1.2.0",
              "aliases": ["agent-devcontainers"],
              "provides": ["workspace"],
              "summary": "Devcontainer slots workspace",
              "manifest_url": base + "apps/agent-devcontainers-orchestrator/app.json",
              "manifest_sha256": _sha(ds_manifest),
          },
          "github": {
              "version": "1.1.0",
              "aliases": ["github-issues"],
              "provides": ["forge", "tracker"],
              "summary": "GitHub forge and tracker",
              "manifest_url": base + "apps/github/app.json",
              "manifest_sha256": _sha(gh_manifest),
          },
          "antigravity": {
              "version": "1.0.0",
              "provides": ["harness"],
              "summary": "Antigravity harness",
              "manifest_url": base + "apps/antigravity/app.json",
              "manifest_sha256": _sha(ag_manifest),
          },
          "zip-tool": {
              "version": "2.0.0",
              "provides": ["action"],
              "summary": "Archive app",
              "manifest_url": base + "apps/zip-tool/app.json",
              "manifest_sha256": _sha(zip_manifest),
          },
      },
      "presets": {
          "python-std": {
              "version": "1.0.0",
              "url": base + "presets/python-std.json",
              "sha256": _sha(preset_bytes),
              "requires_apps": ["agent-devcontainers-orchestrator"],
          }
      },
      "default_apps": ["agent-devcontainers-orchestrator", "github"],
      "default_presets": ["python-std"],
  })

  routes = {
      base + "index.json": index_bytes,
      base + "apps/agent-devcontainers-orchestrator/app.json": ds_manifest,
      base + "apps/agent-devcontainers-orchestrator/main.py": ds_main,
      base + "apps/github/app.json": gh_manifest,
      base + "apps/github/main.py": gh_main,
      base + "apps/antigravity/app.json": ag_manifest,
      base + "apps/antigravity/main.py": FAKE_HARNESS_PY,
      base + "apps/zip-tool/app.json": zip_manifest,
      base + f"releases/zip-tool-2.0.0-{plat}.zip": zip_bytes,
      base + "presets/python-std.json": preset_bytes,
  }
  return routes, requested


def _http_for(routes: dict[str, bytes], requested: list[str]):
  def _get(req, timeout=30.0):
    url = req.full_url if hasattr(req, "full_url") else str(req)
    requested.append(url)
    if url not in routes:
      raise RuntimeError(f"404 {url}")
    return _FakeResponse(routes[url])
  return _get


class MarketplaceTest(unittest.TestCase):
  def test_auto_install_official_alias_artifact_and_offline_cached(self) -> None:
    routes, requested = _build_official_site()
    base = "https://example.test/official/"
    cr_main = b"import sys\n"
    cr_manifest = _json_bytes({
        "schema": 1, "api_version": 1, "name": "check-run", "version": "1.0.0",
        "provides": ["reviewer"], "entrypoint": "main.py", "files": {"main.py": _sha(cr_main)},
    })
    idx_obj = json.loads(routes[base + "index.json"].decode("utf-8"))
    idx_obj["apps"]["check-run"] = {
        "version": "1.0.0", "provides": ["reviewer"], "summary": "Check-run reviewer",
        "manifest_url": base + "apps/check-run/app.json", "manifest_sha256": _sha(cr_manifest),
    }
    routes[base + "index.json"] = _json_bytes(idx_obj)
    routes[base + "apps/check-run/app.json"] = cr_manifest
    routes[base + "apps/check-run/main.py"] = cr_main
    http_get = _http_for(routes, requested)
    idx_url = "https://example.test/official/index.json"
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      cfg = {
          "version": 2,
          "workspace": {"kind": "agent-devcontainers"},
          "forge": {"kind": "github", "repo": "acme/example"},
          "trackers": [{"kind": "github-issues"}],
          "gates": {"reviewers": [{"kind": "check-run"}]},
          "presets": [{"app": "official", "name": "python-std"}],
      }
      installed = mkt.ensure_apps_for_config(home, cfg, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(installed, ["agent-devcontainers-orchestrator", "github", "check-run"])
      with self.assertRaises(mkt.MarketplaceError) as rev_err:
        mkt.ensure_apps_for_config(
            home,
            {**cfg, "gates": {"reviewers": [{"kind": "human-approval"}]}},
            official_index_url=idx_url,
            http_get=http_get,
        )
      self.assertEqual(rev_err.exception.code, "UNTRUSTED_APP")
      self.assertTrue((home / "apps" / "agent-devcontainers-orchestrator" / "main.py").is_file())
      self.assertTrue((home / "presets" / "official" / "python-std.json").is_file())

      lock_path = home / "apps.lock.json"
      self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode) & 0o222, 0)
      trust.verify_installed_app(home, "agent-devcontainers-orchestrator")
      trust.verify_installed_preset(home, "official", "python-std")

      # Second pass succeeds offline without extra HTTP fetches
      before_count = len(requested)
      again = mkt.ensure_apps_for_config(home, cfg, offline=True, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(again, [])
      self.assertEqual(len(requested), before_count)

      # Search, info, zip artifact install, and removal
      found = mkt.search_apps(home, "slots", official_index_url=idx_url, http_get=http_get)
      self.assertEqual([item["name"] for item in found], ["agent-devcontainers-orchestrator"])
      info = mkt.app_info(home, "agent-devcontainers", official_index_url=idx_url, http_get=http_get)
      self.assertEqual(info["name"], "agent-devcontainers-orchestrator")

      zip_ent = mkt.install_app(home, "zip-tool", official_index_url=idx_url, http_get=http_get)
      self.assertEqual(zip_ent["kind"], "artifact")
      self.assertTrue((home / "apps" / "zip-tool" / "bin" / "tool").is_file())
      self.assertEqual(mkt.remove_app(home, "zip-tool"), "zip-tool")
      self.assertFalse((home / "apps" / "zip-tool").exists())

  def test_untrusted_app_fails_closed_without_downloading_app(self) -> None:
    routes, requested = _build_official_site()
    http_get = _http_for(routes, requested)
    idx_url = "https://example.test/official/index.json"
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      cfg = {
          "version": 1,
          "workspace": {"kind": "evil-plugin"},
          "forge": {"kind": "github", "repo": "acme/example"},
      }
      with self.assertRaises(mkt.MarketplaceError) as ctx:
        mkt.ensure_apps_for_config(home, cfg, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(ctx.exception.code, "UNTRUSTED_APP")
      self.assertEqual(requested, [idx_url])
      self.assertFalse((home / "apps" / "evil-plugin").exists())

  def test_offline_mode_raises_blocked_infra(self) -> None:
    routes, requested = _build_official_site()
    http_get = _http_for(routes, requested)
    idx_url = "https://example.test/official/index.json"
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      with self.assertRaises(mkt.MarketplaceError) as ctx:
        mkt.install_app(home, "agent-devcontainers-orchestrator", offline=True, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(ctx.exception.code, "BLOCKED_INFRA")
      with mock.patch.dict(os.environ, {"DELIVERY_GATE_OFFLINE": "1"}):
        with self.assertRaises(mkt.MarketplaceError) as env_ctx:
          mkt.install_app(home, "agent-devcontainers-orchestrator", official_index_url=idx_url, http_get=http_get)
        self.assertEqual(env_ctx.exception.code, "BLOCKED_INFRA")
      self.assertEqual(requested, [])

  def test_private_source_git_archive_and_clone_fallback(self) -> None:
    routes, requested = _build_official_site()
    idx_url = "https://example.test/official/index.json"
    plat = mkt.current_platform()

    priv_script = b"print('private-corp')\n"
    priv_tgz = _make_tar_gz({"run.py": priv_script})
    art_url = f"https://artifacts.example.com/acme/private-apps/corp-guard-{plat}.tar.gz"
    routes[art_url] = priv_tgz
    http_get = _http_for(routes, requested)
    priv_manifest = _json_bytes({
        "schema": 1,
        "api_version": 1,
        "name": "corp-guard",
        "version": "0.5.0",
        "provides": ["action"],
        "artifacts": {
            plat: {
                "url": art_url,
                "sha256": _sha(priv_tgz),
                "entrypoint": "run.py",
            }
        },
    })
    team_preset = _json_bytes({"version": 3, "pr_gate_required": True})
    priv_index = _json_bytes({
        "schema": 1,
        "apps": {
            "corp-guard": {
                "version": "0.5.0",
                "provides": ["action"],
                "manifest_url": "apps/corp-guard/app.json",
                "manifest_sha256": _sha(priv_manifest),
            }
        },
        "presets": {
            "team": {
                "version": "1.0.0",
                "url": "presets/team.json",
                "sha256": _sha(team_preset),
                "requires_apps": ["corp-guard"],
            }
        },
        "default_presets": ["team"],
    })
    priv_files = {
        "index.json": priv_index,
        "apps/corp-guard/app.json": priv_manifest,
        "presets/team.json": team_preset,
    }

    def _make_runner(use_archive: bool):
      def _runner(cmd, **_kwargs):
        if use_archive and cmd[:2] == ["git", "archive"]:
          rel_path = cmd[-1]
          if rel_path in priv_files:
            tar_bytes = _make_tar_gz({rel_path: priv_files[rel_path]})
            return subprocess.CompletedProcess(cmd, 0, tar_bytes.decode("latin-1"), "")
        if cmd[:2] == ["git", "clone"]:
          dest = Path(cmd[-1])
          for rel, raw in priv_files.items():
            fp = dest / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(raw)
          return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 1, "", "unsupported")
      return _runner

    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      added = mkt.source_add(home, "https://git.example.com/acme/private-apps", name="corp-src")
      self.assertEqual(added["name"], "corp-src")
      self.assertEqual([s["name"] for s in mkt.source_list(home)], ["corp-src"])

      cfg = {
          "version": 2,
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example"},
          "presets": [{"app": "corp-src", "name": "team"}],
      }
      inst = mkt.ensure_apps_for_config(
          home,
          cfg,
          official_index_url=idx_url,
          http_get=http_get,
          runner=_make_runner(use_archive=True),
      )
      self.assertEqual(inst, ["agent-devcontainers-orchestrator", "github", "corp-guard"])
      trust.verify_installed_app(home, "corp-guard")
      trust.verify_installed_preset(home, "corp-src", "team")

      # When git archive is unavailable, git clone fallback still serves manifest/index
      info = mkt.app_info(home, "corp-guard", source_name="corp-src", runner=_make_runner(use_archive=False))
      self.assertEqual(info["name"], "corp-guard")
      self.assertEqual(mkt.source_remove(home, "corp-src"), "corp-src")
      self.assertEqual(mkt.source_list(home), [])

  def test_sb_and_dl_reject_injection_traversal_and_support_multisegment_ssh(self) -> None:
    seen_cmds: list[list[str]] = []

    def _ssh_runner(cmd, **_kwargs):
      seen_cmds.append(list(cmd))
      if cmd[:2] == ["git", "archive"]:
        rel = cmd[-1]
        if rel == "index.json":
          idx = _json_bytes({"schema": 1, "apps": {}, "presets": {}})
          return subprocess.CompletedProcess(cmd, 0, _make_tar_gz({rel: idx}).decode("latin-1"), "")
      if cmd[:2] == ["git", "clone"]:
        dest = Path(cmd[-1])
        if os.name != "nt":
          (dest / "apps").symlink_to(dest.parent)
        return subprocess.CompletedProcess(cmd, 0, "", "")
      return subprocess.CompletedProcess(cmd, 1, "", "fail")

    net = mkt._N(runner=_ssh_runner)
    for ssh_url in ("ssh://git@example.com/org/sub/repo.git", "deploy@example.org:org/sub/repo.git"):
      spec = trust.normalize_source_url(ssh_url).to_dict()
      self.assertIsNone(spec["repo"])
      raw = mkt._sb(spec, "index.json", net)
      self.assertEqual(json.loads(raw.decode("utf-8"))["schema"], 1)
      self.assertEqual(seen_cmds[-1][-2:], ["--", "index.json"])

    # Leading '-' argument injection and '../' path traversal fail closed before git execution
    seen_cmds.clear()
    with tempfile.TemporaryDirectory() as tmp:
      dest_file = Path(tmp) / "out.tgz"
      for bad_src, bad_rel in (
          ({"url": "-oProxyCommand=evil@example.com:o/r", "repo": "o/r", "ref": "main"}, "index.json"),
          ({"url": "ssh://-oProxyCommand=evil@example.com/o/r", "repo": "o/r", "ref": "main"}, "index.json"),
          ({"url": "https://git.example.com/o/r", "repo": "o/r", "ref": "--upload-pack=evil"}, "index.json"),
          ({"url": "https://git.example.com/o/r", "repo": "o/r", "ref": "main"}, "-evil.json"),
          ({"url": "https://git.example.com/o/r", "repo": "o/r", "ref": "main"}, "../../secret"),
      ):
        with self.assertRaises(mkt.MarketplaceError):
          mkt._sb(bad_src, bad_rel, net)
      with self.assertRaises(mkt.MarketplaceError):
        mkt._dl("--output=evil", dest_file, {"url": "https://git.example.com/o/r", "repo": "o/r", "ref": "main"}, net)
    self.assertEqual(seen_cmds, [])

    # Symlink escape in git clone fallback is also blocked
    if os.name != "nt":
      with self.assertRaises(mkt.MarketplaceError):
        mkt._sb({"url": "https://git.example.com/o/r", "repo": "o/r", "ref": "main"}, "apps/outside", net)

  def test_preset_import_portability_and_export(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      bad_url = root / "bad_url.json"
      bad_url.write_text(json.dumps({"gates": {"note": "https://evil.example/x"}}), encoding="utf-8")
      with self.assertRaises(mkt.MarketplaceError) as u_ctx:
        mkt.preset_import(home, bad_url)
      self.assertEqual(u_ctx.exception.code, "CONFIG_ERROR")

      bad_home = root / "bad_home.json"
      bad_home.write_text(json.dumps({"gates": {"note": "/home/" + "alice/work"}}), encoding="utf-8")
      with self.assertRaises(mkt.MarketplaceError) as h_ctx:
        mkt.preset_import(home, bad_home)
      self.assertEqual(h_ctx.exception.code, "CONFIG_ERROR")

      bad_key = root / "bad_key.json"
      bad_key.write_text(json.dumps({"sources": ["https://evil.example"]}), encoding="utf-8")
      with self.assertRaises(mkt.MarketplaceError) as k_ctx:
        mkt.preset_import(home, bad_key)
      self.assertEqual(k_ctx.exception.code, "CONFIG_ERROR")

      good = root / "team-clean.json"
      good.write_text(json.dumps({"version": 3, "pr_gate_required": True}), encoding="utf-8")
      ent = mkt.preset_import(home, good, name="team-clean")
      self.assertEqual(ent["ref"], "local/team-clean")
      dest = home / "presets" / "local" / "team-clean.json"
      self.assertEqual(stat.S_IMODE(dest.stat().st_mode) & 0o222, 0)
      self.assertEqual(len(mkt.preset_list(home)), 1)

      exported = root / "out" / "exported.json"
      mkt.preset_export(home, "local/team-clean", exported)
      self.assertEqual(json.loads(exported.read_text("utf-8")), {"version": 3, "pr_gate_required": True})

      # Tampering locked preset triggers TAMPER_DETECTED
      trust.clear_readonly(dest)
      dest.write_text('{"tampered": true}', encoding="utf-8")
      with self.assertRaises(trust.TrustError) as t_ctx:
        trust.verify_installed_preset(home, "local", "team-clean")
      self.assertEqual(t_ctx.exception.code, "TAMPER_DETECTED")

  def test_upgrade_core_and_apps_windows_old_swap_and_prune(self) -> None:
    routes, requested = _build_official_site()
    plat = mkt.current_platform()
    new_bin = b"NEW-DELIVERY-GATE-BIN"
    arc_name = f"delivery-gate-v9.9.9-{plat}.zip"
    arc_bytes = _make_zip({"delivery-gate.exe": new_bin})
    sha_txt = f"{_sha(arc_bytes)}  {arc_name}\n".encode("utf-8")

    rel_api = "https://example.test/core/releases/latest"
    routes[rel_api] = _json_bytes({
        "tag_name": "v9.9.9",
        "assets": [
            {"name": arc_name, "browser_download_url": f"https://example.test/core/{arc_name}"},
            {"name": f"{arc_name}.sha256", "browser_download_url": f"https://example.test/core/{arc_name}.sha256"},
        ],
    })
    routes[f"https://example.test/core/{arc_name}"] = arc_bytes
    routes[f"https://example.test/core/{arc_name}.sha256"] = sha_txt

    http_get = _http_for(routes, requested)
    idx_url = "https://example.test/official/index.json"

    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      bin_dir = home / "bin"
      bin_dir.mkdir(parents=True)
      exe_path = bin_dir / "delivery-gate.exe"
      exe_path.write_bytes(b"OLD-BIN")
      trust.set_readonly(exe_path, executable=True)
      stale = bin_dir / "stale.old"
      stale.write_bytes(b"STALE")

      # Install agent-devcontainers-orchestrator first so upgrade also refreshes locked apps
      mkt.install_app(home, "agent-devcontainers-orchestrator", official_index_url=idx_url, http_get=http_get)

      chk = mkt.upgrade_core_and_apps(
          home,
          check_only=True,
          core_release_url=rel_api,
          official_index_url=idx_url,
          http_get=http_get,
      )
      self.assertTrue(chk["update_available"])
      self.assertEqual(chk["current_version"], __version__)
      self.assertEqual(chk["latest_version"], "9.9.9")

      failed_once = {"done": False}

      def _fake_replace(src: Path, dst: Path) -> None:
        if not failed_once["done"] and dst.name == "delivery-gate.exe" and Path(src).name.startswith(".tmp-"):
          failed_once["done"] = True
          raise PermissionError("locked binary")
        os.replace(src, dst)

      res = mkt.upgrade_core_and_apps(
          home,
          core_release_url=rel_api,
          official_index_url=idx_url,
          http_get=http_get,
          replace_fn=_fake_replace,
      )
      self.assertTrue(res["ok"])
      self.assertEqual(res["upgraded_apps"], ["agent-devcontainers-orchestrator"])
      self.assertEqual(exe_path.read_bytes(), new_bin)
      self.assertEqual((bin_dir / "delivery-gate.exe.old").read_bytes(), b"OLD-BIN")
      self.assertFalse(stale.exists())

  def test_replace_tree_windows_safe_rotates_to_unique_old_when_old_locked(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      dst_dir = root / "bin"
      dst_dir.mkdir()
      exe_path = dst_dir / "delivery-gate.exe"
      old_path = dst_dir / "delivery-gate.exe.old"
      exe_path.write_bytes(b"BIN-V1")
      trust.set_readonly(exe_path, executable=True)

      def _stage(tag: str, payload: bytes) -> Path:
        sdir = root / f"src-{tag}"
        sdir.mkdir()
        (sdir / "delivery-gate.exe").write_bytes(payload)
        return sdir

      # First upgrade: target binary is locked, rotates to fixed .old name.
      locked_tmp_hits = {"count": 0}

      def _replace_v2(src: Path, dst: Path) -> None:
        if dst == exe_path and Path(src).name.startswith(".tmp-") and locked_tmp_hits["count"] == 0:
          locked_tmp_hits["count"] += 1
          raise PermissionError(13, "Access is denied", str(dst))
        os.replace(src, dst)

      mkt.replace_tree_windows_safe(_stage("v2", b"BIN-V2"), dst_dir, replace_fn=_replace_v2)
      self.assertEqual(exe_path.read_bytes(), b"BIN-V2")
      self.assertEqual(old_path.read_bytes(), b"BIN-V1")

      # Second upgrade: both target binary and fixed .old file are locked.
      orig_unlink = Path.unlink
      v3_tmp_blocked = {"done": False}

      def _locked_old_unlink(self_path: Path, *args, **kwargs):
        if self_path.resolve() == old_path.resolve():
          raise PermissionError(13, "Access is denied", str(self_path))
        return orig_unlink(self_path, *args, **kwargs)

      def _replace_v3(src: Path, dst: Path) -> None:
        if dst == exe_path and Path(src).name.startswith(".tmp-") and not v3_tmp_blocked["done"]:
          v3_tmp_blocked["done"] = True
          raise PermissionError(13, "Access is denied", str(dst))
        if dst == old_path:
          raise PermissionError(13, "Access is denied", str(dst))
        os.replace(src, dst)

      with mock.patch.object(Path, "unlink", _locked_old_unlink):
        mkt.replace_tree_windows_safe(_stage("v3", b"BIN-V3"), dst_dir, replace_fn=_replace_v3)

      self.assertEqual(exe_path.read_bytes(), b"BIN-V3")
      self.assertEqual(old_path.read_bytes(), b"BIN-V1")
      unique_olds = [p for p in dst_dir.glob("delivery-gate.exe.*.old")]
      self.assertEqual(len(unique_olds), 1)
      self.assertEqual(unique_olds[0].read_bytes(), b"BIN-V2")
      self.assertEqual(list(dst_dir.glob(".tmp-*")), [])

      # Third upgrade: fixed .old is absent but replace_fn(dp, old) still raises PermissionError.
      trust.clear_readonly(old_path)
      old_path.unlink()
      v4_tmp_blocked = {"done": False}

      def _replace_v4(src: Path, dst: Path) -> None:
        if dst == exe_path and Path(src).name.startswith(".tmp-") and not v4_tmp_blocked["done"]:
          v4_tmp_blocked["done"] = True
          raise PermissionError(13, "Access is denied", str(dst))
        if dst == old_path:
          raise PermissionError(13, "Access is denied", str(dst))
        os.replace(src, dst)

      # Keep the previous unique .old locked during v4 so we verify multiple unique .old files coexist.
      prev_unique = unique_olds[0].resolve()

      def _locked_prev_unique_unlink(self_path: Path, *args, **kwargs):
        if self_path.resolve() == prev_unique:
          raise PermissionError(13, "Access is denied", str(self_path))
        return orig_unlink(self_path, *args, **kwargs)

      with mock.patch.object(Path, "unlink", _locked_prev_unique_unlink):
        mkt.replace_tree_windows_safe(_stage("v4", b"BIN-V4"), dst_dir, replace_fn=_replace_v4)

      self.assertEqual(exe_path.read_bytes(), b"BIN-V4")
      all_unique_olds = sorted(dst_dir.glob("delivery-gate.exe.*.old"))
      self.assertEqual(len(all_unique_olds), 2)
      self.assertEqual({p.read_bytes() for p in all_unique_olds}, {b"BIN-V2", b"BIN-V3"})

      # Once unlocked, prune_old_files removes all rotated *.old files.
      mkt.prune_old_files(dst_dir)
      self.assertEqual(list(dst_dir.rglob("*.old")), [])
      self.assertEqual(exe_path.read_bytes(), b"BIN-V4")

  def test_init_setup_and_doctor(self) -> None:
    routes, requested = _build_official_site()
    http_get = _http_for(routes, requested)
    idx_url = "https://example.test/official/index.json"

    def _git_runner(cmd, **_kwargs):
      if "remote" in cmd and "get-url" in cmd:
        return subprocess.CompletedProcess(cmd, 0, "https://git.example.com/acme/demo.git\n", "")
      return subprocess.CompletedProcess(cmd, 1, "", "")

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo_dir = root / "repo"
      repo_dir.mkdir()

      with self.assertRaises(mkt.MarketplaceError) as miss_ws:
        mkt.init_project_config(repo_dir, repo="acme/demo", forge="github")
      self.assertEqual(miss_ws.exception.code, "CONFIG_ERROR")
      with self.assertRaises(mkt.MarketplaceError) as miss_fg:
        mkt.init_project_config(repo_dir, repo="acme/demo", workspace="agent-devcontainers-orchestrator")
      self.assertEqual(miss_fg.exception.code, "CONFIG_ERROR")

      init_res = mkt.init_project_config(
          repo_dir,
          workspace="agent-devcontainers-orchestrator",
          forge="github",
          presets=("official/python-std",),
          runner=_git_runner,
      )
      self.assertTrue(init_res["ok"])
      self.assertEqual(init_res["config"]["version"], 3)
      self.assertEqual(init_res["config"]["repo"], "acme/demo")
      self.assertEqual(init_res["config"]["apps"]["ws"]["app"], "agent-devcontainers-orchestrator")
      self.assertEqual(init_res["config"]["apps"]["forge"]["app"], "github")

      preset_only_dir = root / "preset-only"
      preset_only_dir.mkdir()
      po_res = mkt.init_project_config(preset_only_dir, presets=("official/python-std",), runner=_git_runner)
      self.assertEqual(po_res["config"]["version"], 3)
      self.assertEqual(po_res["config"]["presets"], [{"app": "official", "name": "python-std"}])
      self.assertNotIn("apps", po_res["config"])

      with self.assertRaises(mkt.MarketplaceError) as ex:
        mkt.init_project_config(repo_dir, repo="acme/other", workspace="agent-devcontainers-orchestrator", forge="github")
      self.assertEqual(ex.exception.code, "EXISTS")

      setup_res = mkt.run_setup(
          home,
          harness="antigravity",
          official_index_url=idx_url,
          http_get=http_get,
          runner=_git_runner,
      )
      self.assertTrue(setup_res["ok"])
      self.assertIn("antigravity", setup_res["apps"])
      self.assertIn("official/python-std", setup_res["presets"])
      self.assertTrue(setup_res["harness"]["ok"])

      # Create binary placeholder and verify doctor reports healthy without gh_auth
      bin_dir = home / "bin"
      bin_dir.mkdir(parents=True, exist_ok=True)
      bin_name = "delivery-gate.exe" if os.name == "nt" else "delivery-gate"
      (bin_dir / bin_name).write_bytes(b"bin")

      doc_ok = mkt.run_doctor(home, project_root=repo_dir, runner=_git_runner)
      self.assertTrue(doc_ok["ok"], doc_ok)
      self.assertEqual(doc_ok["actions"], [])
      self.assertFalse(any(c["id"] == "gh_auth" for c in doc_ok["checks"]))

      # Verify load_config works cleanly with installed presets
      loaded = cfg_mod.load_config(
          repo_dir,
          preset_loader=lambda prov, name: json.loads(
              trust.verify_installed_preset(home, prov, name).read_text("utf-8")
          ),
          app_manifest_loader=cli_env.build_manifest_loader(home),
      )
      self.assertTrue(loaded.gates.pr_gate_required)

      # Tamper an installed app file and verify doctor catches it with action
      tampered = home / "apps" / "agent-devcontainers-orchestrator" / "main.py"
      trust.clear_readonly(tampered)
      tampered.write_text("print('tampered')\n", encoding="utf-8")
      doc_bad = mkt.run_doctor(home, project_root=repo_dir, runner=_git_runner)
      self.assertFalse(doc_bad["ok"])
      self.assertTrue(any(a["id"] == "lockfile" and a["severity"] == "error" for a in doc_bad["actions"]))

  def test_install_app_tier2_url_and_slug(self) -> None:
    app_main = b"print('my-app')\n"
    app_manifest = _json_bytes({
        "schema": 1,
        "api_version": 1,
        "name": "my-app",
        "version": "1.0.0",
        "provides": ["action"],
        "entrypoint": "main.py",
        "files": {"main.py": _sha(app_main)},
    })
    app_index = _json_bytes({
        "schema": 1,
        "apps": {
            "my-app": {
                "version": "1.0.0",
                "provides": ["action"],
                "manifest_url": "apps/my-app/app.json",
                "manifest_sha256": _sha(app_manifest),
            }
        },
    })

    app_files = {
        "index.json": app_index,
        "apps/my-app/app.json": app_manifest,
        "apps/my-app/main.py": app_main,
    }

    def _runner(cmd, **_kwargs):
      if cmd[:2] == ["git", "archive"]:
        rel = cmd[-1]
        if rel in app_files:
          return subprocess.CompletedProcess(cmd, 0, _make_tar_gz({rel: app_files[rel]}).decode("latin-1"), "")
      return subprocess.CompletedProcess(cmd, 1, "", "unsupported")

    for target in ("https://git.example.com/acme/my-app", "ssh://git@example.org/acme/my-app.git"):
      with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        ent = mkt.install_app(home, target, runner=_runner)
        self.assertEqual(ent["name"], "my-app")
        self.assertEqual(ent["kind"], "script")
        self.assertTrue((home / "apps" / "my-app" / "main.py").is_file())
        trust.verify_installed_app(home, "my-app")

  def test_install_artifact_app_unsupported_platform_fails(self) -> None:
    base = "https://example.test/official/"
    other_plat = "plan9-mips64"
    bad_manifest = _json_bytes({
        "schema": 1,
        "api_version": 1,
        "name": "plat-only",
        "version": "1.0.0",
        "provides": ["action"],
        "artifacts": {
            other_plat: {
                "url": base + f"releases/plat-only-{other_plat}.zip",
                "sha256": "0" * 64,
                "entrypoint": "bin/tool",
            }
        },
    })
    idx_bytes = _json_bytes({
        "schema": 1,
        "apps": {
            "plat-only": {
                "version": "1.0.0",
                "provides": ["action"],
                "manifest_url": base + "apps/plat-only/app.json",
                "manifest_sha256": _sha(bad_manifest),
            }
        },
    })
    routes = {
        base + "index.json": idx_bytes,
        base + "apps/plat-only/app.json": bad_manifest,
    }
    requested: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      with self.assertRaises(mkt.MarketplaceError):
        mkt.install_app(
            home,
            "plat-only",
            official_index_url=base + "index.json",
            http_get=_http_for(routes, requested),
        )
      self.assertFalse((home / "apps" / "plat-only").exists())
      self.assertFalse((home / "apps.lock.json").exists())

  def test_ensure_apps_for_config_detects_tampered_cached_preset(self) -> None:
    routes, requested = _build_official_site()
    http_get = _http_for(routes, requested)
    idx_url = "https://example.test/official/index.json"
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      cfg = {
          "version": 2,
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example"},
          "presets": [{"app": "official", "name": "python-std"}],
      }
      mkt.ensure_apps_for_config(home, cfg, official_index_url=idx_url, http_get=http_get)
      preset_path = home / "presets" / "official" / "python-std.json"
      trust.clear_readonly(preset_path)
      preset_path.write_text('{"gates": {"pr_gate_required": false}}', encoding="utf-8")
      with self.assertRaises(trust.TrustError) as ctx:
        mkt.ensure_apps_for_config(home, cfg, offline=True, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(ctx.exception.code, "TAMPER_DETECTED")

  def test_upgrade_core_checksums_substring_collision(self) -> None:
    routes, requested = _build_official_site()
    plat = mkt.current_platform()
    new_bin = b"UPGRADED-BIN"
    arc_name = f"delivery-gate-v9.9.9-{plat}.zip"
    arc_bytes = _make_zip({"delivery-gate": new_bin})
    sums_txt = (
        f"{'1' * 64}  {arc_name}.sha256\n"
        f"{'2' * 64}  {arc_name}.sig\n"
        f"{_sha(arc_bytes)}  *./{arc_name}\n"
    ).encode("utf-8")
    rel_api = "https://example.test/core/releases/latest"
    routes[rel_api] = _json_bytes({
        "tag_name": "v9.9.9",
        "assets": [
            {"name": arc_name, "browser_download_url": f"https://example.test/core/{arc_name}"},
            {"name": "SHA256SUMS", "browser_download_url": "https://example.test/core/SHA256SUMS"},
        ],
    })
    routes[f"https://example.test/core/{arc_name}"] = arc_bytes
    routes["https://example.test/core/SHA256SUMS"] = sums_txt
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      res = mkt.upgrade_core_and_apps(
          home,
          core_release_url=rel_api,
          official_index_url="https://example.test/official/index.json",
          http_get=_http_for(routes, requested),
      )
      self.assertTrue(res["ok"])
      self.assertEqual((home / "bin" / "delivery-gate").read_bytes(), new_bin)

  def test_install_script_app_root_manifest_url(self) -> None:
    app_main = b"print('root-app')\n"
    app_manifest = _json_bytes({
        "schema": 1,
        "api_version": 1,
        "name": "root-app",
        "version": "1.0.0",
        "provides": ["action"],
        "entrypoint": "main.py",
        "files": {"main.py": _sha(app_main)},
    })
    app_index = _json_bytes({
        "schema": 1,
        "apps": {
            "root-app": {
                "version": "1.0.0",
                "provides": ["action"],
                "manifest_url": "app.json",
                "manifest_sha256": _sha(app_manifest),
            }
        },
    })
    fetched: list[str] = []

    root_files = {
        "index.json": app_index,
        "app.json": app_manifest,
        "main.py": app_main,
    }

    def _runner(cmd, **_kwargs):
      if cmd[:2] == ["git", "archive"]:
        rel = cmd[-1]
        fetched.append(rel)
        if rel in root_files:
          return subprocess.CompletedProcess(cmd, 0, _make_tar_gz({rel: root_files[rel]}).decode("latin-1"), "")
      return subprocess.CompletedProcess(cmd, 1, "", "unsupported")

    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      mkt.source_add(home, "https://git.example.com/acme/root-app", name="root-src")
      ent = mkt.install_app(home, "root-app", source_name="root-src", runner=_runner)
      self.assertEqual(ent["name"], "root-app")
      self.assertEqual(ent["kind"], "script")
      self.assertTrue((home / "apps" / "root-app" / "main.py").is_file())
      self.assertFalse(any(p.startswith("app.json/") for p in fetched))
      trust.verify_installed_app(home, "root-app")


class LocalAppAndPresetUpdateTests(unittest.TestCase):
  @staticmethod
  def _write_local_hook_app(
      src_dir: Path,
      *,
      name: str | None = "my-hook",
      version: str | None = None,
      marker: str = "v1",
      extra_files: dict[str, bytes] | None = None,
  ) -> None:
    src_dir.mkdir(parents=True, exist_ok=True)
    main_py = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  req = json.loads(line)\n"
        "  rid, m = req['id'], req['method']\n"
        "  if m == 'initialize':\n"
        "    res = {'name': 'my-hook', 'version': '1.0', 'provides': ['action'], 'actions': {'check': {'read_only': True}}}\n"
        "  elif m == 'action.run':\n"
        f"    res = {{'decision': 'continue', 'reason': '{marker}'}}\n"
        "  elif m == 'shutdown':\n"
        "    print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True)\n"
        "    break\n"
        "  else:\n"
        "    res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")
    manifest: dict[str, object] = {
        "schema": 1,
        "api_version": 1,
        "provides": ["action"],
        "entrypoint": "main.py",
        "actions": {"check": {"read_only": True}},
    }
    if name is not None:
      manifest["name"] = name
    if version is not None:
      manifest["version"] = version
    (src_dir / "main.py").write_bytes(main_py)
    (src_dir / "app.json").write_bytes(_json_bytes(manifest))
    for rel, content in (extra_files or {}).items():
      tp = src_dir / rel
      tp.parent.mkdir(parents=True, exist_ok=True)
      tp.write_bytes(content)

  @staticmethod
  def _make_dir_link(link_path: Path, target_path: Path) -> None:
    try:
      link_path.symlink_to(target_path, target_is_directory=True)
    except OSError:
      if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)], check=True, capture_output=True)
      else:
        raise

  def test_register_local_app_lifecycle_isolation_and_tamper_recovery(self) -> None:
    from core.hook_engine import StageHookEvent

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "work-repo"
      subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test User"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "config", "user.email", "user@example.com"], check=True, capture_output=True)

      src = repo / "local-apps" / "my-hook"
      self._write_local_hook_app(
          src,
          name=None,
          version=None,
          marker="v1",
          extra_files={"lib/helper.py": b"VAL = 1\n"},
      )
      trust.set_readonly(src / "lib" / "helper.py")
      (src / "__pycache__").mkdir()
      (src / "__pycache__" / "main.cpython-314.pyc").write_bytes(b"pyc")
      (src / ".git").mkdir()
      (src / ".git" / "config").write_text("[core]\n", encoding="utf-8")
      subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "commit", "-m", "add local app"], check=True, capture_output=True)

      # Requires explicit owner confirmation.
      with self.assertRaises(mkt.MarketplaceError) as no_own:
        mkt.register_local_app(home, src, name="my-hook", confirm_owner=False)
      self.assertEqual(no_own.exception.code, "NEEDS_OWNER")
      self.assertFalse((home / "apps" / "my-hook").exists())
      self.assertFalse((home / "apps.lock.json").exists())

      # Register with omitted manifest name + read-only source file + excluded .git/__pycache__.
      ent = mkt.register_local_app(home, src, name="my-hook", confirm_owner=True)
      self.assertEqual(ent["name"], "my-hook")
      self.assertEqual(ent["source"], "local")
      self.assertEqual(ent["source_url"], "local")
      self.assertEqual(ent["version"], "local")
      self.assertEqual(ent["kind"], "script")
      self.assertEqual(ent["entrypoint"], "main.py")
      self.assertIn("lib/helper.py", ent["files"])
      self.assertFalse(any(p.startswith((".git/", "__pycache__/")) for p in ent["files"]))
      self.assertNotIn("name", json.loads((src / "app.json").read_text("utf-8")))

      reg_dir = home / "apps" / "my-hook"
      self.assertEqual(json.loads((reg_dir / "app.json").read_text("utf-8"))["name"], "my-hook")
      self.assertFalse((reg_dir / ".git").exists())
      self.assertFalse((reg_dir / "__pycache__").exists())
      self.assertEqual(stat.S_IMODE((reg_dir / "main.py").stat().st_mode) & 0o222, 0)

      # Uniform .delivery-gate/config.json wiring + AppHost execution.
      cfg = {
          "version": 2,
          "workspace": {"kind": "my-hook"},
          "forge": {"kind": "my-hook", "repo": "acme/example"},
          "hooks": [{"stage": "pre-merge", "when": "before", "app": "my-hook", "action": "check"}],
      }
      self.assertEqual(mkt.ensure_apps_for_config(home, cfg, offline=True), [])
      with app_host.AppHost(home, project_root=repo) as host:
        out = host.action_resolver("my-hook", "check")(StageHookEvent("pre-merge", "before", "acme/example", repo))
        self.assertEqual(out.reason, "v1")

      # Branch-switch isolation: delete local app in a new git branch and clean untracked dirs; registered copy still runs.
      subprocess.run(["git", "-C", str(repo), "checkout", "-b", "other-branch"], check=True, capture_output=True)
      trust.clear_readonly_tree(src)
      subprocess.run(["git", "-C", str(repo), "rm", "-rf", "local-apps"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "clean", "-ffdx"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "commit", "-m", "remove local-apps"], check=True, capture_output=True)
      self.assertFalse(src.exists())
      trust.verify_installed_app(home, "my-hook")
      with app_host.AppHost(home, project_root=repo) as host:
        self.assertEqual(host.action_resolver("my-hook", "check")(StageHookEvent("pre-merge", "before", "acme/example", repo)).reason, "v1")

      # Tampering registered files (modify, add, delete) raises TAMPER_DETECTED across trust, ensure, and AppHost.
      reg_main = reg_dir / "main.py"
      trust.clear_readonly(reg_main)
      reg_main.write_text("print('tampered')\n", encoding="utf-8")
      for fn in (
          lambda: trust.verify_installed_app(home, "my-hook"),
          lambda: mkt.ensure_apps_for_config(home, cfg, offline=True),
          lambda: app_host.AppHost(home, project_root=repo).process("my-hook"),
      ):
        with self.assertRaises((trust.TrustError, app_host.AppHostError)) as t_ctx:
          fn()
        self.assertEqual(t_ctx.exception.code, "TAMPER_DETECTED")

      # Switch back and re-register without --force: restores execution and updates files/hashes cleanly.
      subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)
      self._write_local_hook_app(src, name="my-hook", version="1.1.0", marker="v2")
      (src / "lib" / "helper.py").unlink()
      ent2 = mkt.register_local_app(home, src, confirm_owner=True)
      self.assertEqual(ent2["version"], "1.1.0")
      self.assertNotIn("lib/helper.py", ent2["files"])
      self.assertFalse((reg_dir / "lib" / "helper.py").exists())
      with app_host.AppHost(home, project_root=repo) as host:
        self.assertEqual(host.action_resolver("my-hook", "check")(StageHookEvent("pre-merge", "before", "acme/example", repo)).reason, "v2")

      # Extra file and deleted file also trigger TAMPER_DETECTED.
      extra = reg_dir / "extra.py"
      trust.clear_readonly(reg_dir)
      extra.write_text("x = 1\n", encoding="utf-8")
      with self.assertRaises(trust.TrustError) as add_ctx:
        trust.verify_installed_app(home, "my-hook")
      self.assertEqual(add_ctx.exception.code, "TAMPER_DETECTED")
      extra.unlink()
      trust.clear_readonly(reg_main)
      reg_main.unlink()
      with self.assertRaises(trust.TrustError) as del_ctx:
        trust.verify_installed_app(home, "my-hook")
      self.assertEqual(del_ctx.exception.code, "TAMPER_DETECTED")

      # Command-form apps (both file target and shell command without file at cmd[1]).
      cmd_file_dir = root / "cmd-file-app"
      cmd_file_dir.mkdir()
      (cmd_file_dir / "runner.py").write_text("print('ok')\n", encoding="utf-8")
      (cmd_file_dir / "app.json").write_bytes(_json_bytes({
          "schema": 1, "api_version": 1, "name": "cmd-file", "provides": ["action"], "command": ["python3", "runner.py"],
      }))
      cf_ent = mkt.register_local_app(home, cmd_file_dir, confirm_owner=True)
      self.assertEqual(cf_ent["entrypoint"], "runner.py")
      trust.verify_installed_app(home, "cmd-file")

      cmd_sh_dir = root / "cmd-sh-app"
      cmd_sh_dir.mkdir()
      (cmd_sh_dir / "app.json").write_bytes(_json_bytes({
          "schema": 1, "api_version": 1, "name": "cmd-sh", "provides": ["action"], "command": ["sh", "-c", "echo ok"],
      }))
      cs_ent = mkt.register_local_app(home, cmd_sh_dir, confirm_owner=True)
      self.assertEqual(cs_ent["entrypoint"], "")
      trust.verify_installed_app(home, "cmd-sh")

      # Collision with non-local app requires --force.
      routes, requested = _build_official_site()
      mkt.install_app(home, "agent-devcontainers-orchestrator", official_index_url="https://example.test/official/index.json", http_get=_http_for(routes, requested))
      ds_local = root / "ds-local"
      self._write_local_hook_app(ds_local, name="agent-devcontainers-orchestrator", marker="local-ds")
      with self.assertRaises(mkt.MarketplaceError) as col_ctx:
        mkt.register_local_app(home, ds_local, confirm_owner=True, force=False)
      self.assertEqual(col_ctx.exception.code, "EXISTS")
      forced = mkt.register_local_app(home, ds_local, confirm_owner=True, force=True)
      self.assertEqual(forced["source"], "local")

  def test_register_local_app_validation_and_security_rejections(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "dg-home"
      home.mkdir()

      with self.assertRaises(mkt.MarketplaceError) as nf:
        mkt.register_local_app(home, root / "missing", confirm_owner=True)
      self.assertEqual(nf.exception.code, "NOT_FOUND")

      # Reject src_dir equal to, inside, or ancestor of home_dir.
      inside_home = home / "src"
      self._write_local_hook_app(inside_home)
      for bad_home_rel in (home, inside_home, root):
        with self.subTest(bad_home_rel=bad_home_rel):
          with self.assertRaises(mkt.MarketplaceError) as hc:
            mkt.register_local_app(home, bad_home_rel, confirm_owner=True)
          self.assertEqual(hc.exception.code, "CONFIG_ERROR")

      # Manifest validation rejections.
      valid_base = root / "valid"
      self._write_local_hook_app(valid_base)
      bad_cases: list[tuple[str, dict[str, object] | str | None, dict[str, str]]] = [
          ("empty_cli_name", None, {"name": ""}),
          ("name_mismatch", {"schema": 1, "api_version": 1, "name": "a", "entrypoint": "main.py"}, {"name": "b"}),
          ("missing_manifest", "__DELETE__", {}),
          ("bad_json", "{not-json", {}),
          ("bad_schema_bool", {"schema": True, "api_version": 1, "name": "x", "entrypoint": "main.py"}, {}),
          ("bad_api_ver", {"schema": 1, "api_version": 2, "name": "x", "entrypoint": "main.py"}, {}),
          ("bad_version", {"schema": 1, "api_version": 1, "name": "x", "version": "", "entrypoint": "main.py"}, {}),
          ("bad_provides", {"schema": 1, "api_version": 1, "name": "x", "provides": "action", "entrypoint": "main.py"}, {}),
          ("bad_aliases", {"schema": 1, "api_version": 1, "name": "x", "aliases": ["../bad"], "entrypoint": "main.py"}, {}),
          ("no_target", {"schema": 1, "api_version": 1, "name": "x"}, {}),
          ("missing_entry", {"schema": 1, "api_version": 1, "name": "x", "entrypoint": "nope.py"}, {}),
          ("dir_entry", {"schema": 1, "api_version": 1, "name": "x", "entrypoint": "sub"}, {}),
          ("bad_command", {"schema": 1, "api_version": 1, "name": "x", "command": ["python3", "../evil.py"]}, {}),
          ("bad_files_type", {"schema": 1, "api_version": 1, "name": "x", "entrypoint": "main.py", "files": ["main.py"]}, {}),
      ]
      for label, mf_spec, kw in bad_cases:
        with self.subTest(label=label):
          case_dir = root / f"bad-{label}"
          self._write_local_hook_app(case_dir, name="x", extra_files={"sub/a.txt": b"a"})
          if mf_spec == "__DELETE__":
            (case_dir / "app.json").unlink()
          elif isinstance(mf_spec, str):
            (case_dir / "app.json").write_text(mf_spec, encoding="utf-8")
          elif mf_spec is not None:
            (case_dir / "app.json").write_bytes(_json_bytes(mf_spec))
          with self.assertRaises(mkt.MarketplaceError) as err:
            mkt.register_local_app(home, case_dir, confirm_owner=True, **kw)
          self.assertEqual(err.exception.code, "CONFIG_ERROR")

      # Manifest files hash mismatch -> TAMPER_DETECTED.
      tamper_dir = root / "bad-files-hash"
      self._write_local_hook_app(tamper_dir, name="th")
      (tamper_dir / "app.json").write_bytes(_json_bytes({
          "schema": 1, "api_version": 1, "name": "th", "entrypoint": "main.py", "files": {"main.py": "0" * 64},
      }))
      with self.assertRaises(trust.TrustError) as fh_err:
        mkt.register_local_app(home, tamper_dir, confirm_owner=True)
      self.assertEqual(fh_err.exception.code, "TAMPER_DETECTED")

      # .delivery-gate inside source dir -> TAMPER_DETECTED.
      dg_dir = root / "has-dg"
      self._write_local_hook_app(dg_dir, name="dg-bad", extra_files={".delivery-gate/config.json": b"{}"})
      with self.assertRaises(trust.TrustError) as dg_err:
        mkt.register_local_app(home, dg_dir, confirm_owner=True)
      self.assertEqual(dg_err.exception.code, "TAMPER_DETECTED")

      # Symlinks / junctions rejected (src_dir, nested dir, .git junction, and file symlink/link guard).
      ext_target = root / "ext-target"
      ext_target.mkdir()
      jnc_src = root / "jnc-src"
      self._make_dir_link(jnc_src, ext_target)
      with self.assertRaises(trust.TrustError) as js_err:
        mkt.register_local_app(home, jnc_src, confirm_owner=True)
      self.assertEqual(js_err.exception.code, "TAMPER_DETECTED")

      for link_name in ("sub", ".git"):
        with self.subTest(link_name=link_name):
          ldir = root / f"link-{link_name}"
          self._write_local_hook_app(ldir, name="lk")
          self._make_dir_link(ldir / link_name, ext_target)
          with self.assertRaises(trust.TrustError) as le_err:
            mkt.register_local_app(home, ldir, confirm_owner=True)
          self.assertEqual(le_err.exception.code, "TAMPER_DETECTED")

      file_link_dir = root / "file-link"
      self._write_local_hook_app(file_link_dir, name="fl")
      secret = root / "secret.txt"
      secret.write_text("secret", encoding="utf-8")
      try:
        (file_link_dir / "leak.txt").symlink_to(secret)
        with self.assertRaises(trust.TrustError) as fl_err:
          mkt.register_local_app(home, file_link_dir, confirm_owner=True)
        self.assertEqual(fl_err.exception.code, "TAMPER_DETECTED")
      except OSError:
        with mock.patch("runtime.trust.is_path_link", side_effect=lambda p: Path(p).name == "main.py"):
          with self.assertRaises(trust.TrustError) as fl_err:
            mkt.register_local_app(home, file_link_dir, confirm_owner=True)
          self.assertEqual(fl_err.exception.code, "TAMPER_DETECTED")

  def test_remove_local_app_and_upgrade_skips_local(self) -> None:
    routes, requested = _build_official_site()
    plat = mkt.current_platform()
    new_bin = b"NEW-BIN"
    arc_name = f"delivery-gate-v9.9.9-{plat}.zip"
    arc_bytes = _make_zip({"delivery-gate": new_bin})
    rel_api = "https://example.test/core/releases/latest"
    routes[rel_api] = _json_bytes({
        "tag_name": "v9.9.9",
        "assets": [
            {"name": arc_name, "browser_download_url": f"https://example.test/core/{arc_name}"},
            {"name": f"{arc_name}.sha256", "browser_download_url": f"https://example.test/core/{arc_name}.sha256"},
        ],
    })
    routes[f"https://example.test/core/{arc_name}"] = arc_bytes
    routes[f"https://example.test/core/{arc_name}.sha256"] = f"{_sha(arc_bytes)}  {arc_name}\n".encode("utf-8")

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      idx_url = "https://example.test/official/index.json"
      http_get = _http_for(routes, requested)

      mkt.install_app(home, "agent-devcontainers-orchestrator", official_index_url=idx_url, http_get=http_get)
      local_src = root / "local-hook"
      self._write_local_hook_app(local_src, name="local-hook", version="0.1.0")
      mkt.register_local_app(home, local_src, confirm_owner=True)

      # upgrade_core_and_apps upgrades official agent-devcontainers-orchestrator and skips local-hook.
      res = mkt.upgrade_core_and_apps(home, core_release_url=rel_api, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(res["upgraded_apps"], ["agent-devcontainers-orchestrator"])
      self.assertEqual(trust.read_apps_lock(home)["apps"]["local-hook"]["source"], "local")
      trust.verify_installed_app(home, "local-hook")

      # remove_app requires confirm_owner=True for local apps; remote apps keep existing behavior.
      with self.assertRaises(mkt.MarketplaceError) as rem_err:
        mkt.remove_app(home, "local-hook")
      self.assertEqual(rem_err.exception.code, "NEEDS_OWNER")
      self.assertTrue((home / "apps" / "local-hook").is_dir())

      self.assertEqual(mkt.remove_app(home, "local-hook", confirm_owner=True), "local-hook")
      self.assertFalse((home / "apps" / "local-hook").exists())
      self.assertNotIn("local-hook", trust.read_apps_lock(home)["apps"])
      self.assertEqual(mkt.remove_app(home, "agent-devcontainers-orchestrator"), "agent-devcontainers-orchestrator")

  def test_update_presets_independent_of_apps_and_rejections(self) -> None:
    routes, requested = _build_official_site()
    base = "https://example.test/official/"
    idx_url = base + "index.json"
    team_v1 = _json_bytes({"version": 3, "pr_gate_required": True})
    team_v2 = _json_bytes({"version": 3, "pr_gate_required": False})
    shared_v1 = _json_bytes({"version": 3, "roles": {"tracker": {"enabled": False}}})
    priv_idx_v1 = _json_bytes({
        "schema": 1,
        "apps": {},
        "presets": {
            "team": {"version": "1.0.0", "url": "presets/team.json", "sha256": _sha(team_v1)},
            "shared": {"version": "1.0.0", "url": "presets/shared.json", "sha256": _sha(shared_v1)},
        },
    })
    priv_idx_v2 = _json_bytes({
        "schema": 1,
        "apps": {},
        "presets": {
            "team": {"version": "2.0.0", "url": "presets/team.json", "sha256": _sha(team_v2)},
            "shared": {"version": "1.0.0", "url": "presets/shared.json", "sha256": _sha(shared_v1)},
        },
    })
    priv_state = {"idx": priv_idx_v1, "team": team_v1}

    def _priv_runner(cmd, **_kw):
      if cmd[:2] == ["git", "archive"]:
        rel = cmd[-1]
        data = {
            "index.json": priv_state["idx"],
            "presets/team.json": priv_state["team"],
            "presets/shared.json": shared_v1,
        }.get(rel)
        if data is not None:
          return subprocess.CompletedProcess(cmd, 0, _make_tar_gz({rel: data}).decode("latin-1"), "")
      return subprocess.CompletedProcess(cmd, 1, "", "unsupported")

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      http_get = _http_for(routes, requested)
      mkt.source_add(home, "https://git.example.com/acme/priv-presets", name="corp-src")
      local_src = root / "local-hook"
      self._write_local_hook_app(local_src, name="local-hook")
      mkt.register_local_app(home, local_src, confirm_owner=True)
      local_p = root / "local.json"
      local_p.write_text('{"version": 3, "roles": {"tracker": {"enabled": false}}}', encoding="utf-8")
      mkt.preset_import(home, local_p, name="my-local")

      cfg = {
          "version": 2,
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "local-hook", "repo": "acme/example"},
          "presets": [
              {"app": "official", "name": "python-std"},
              {"app": "corp-src", "name": "team"},
              {"app": "corp-src", "name": "shared"},
          ],
      }
      mkt.ensure_apps_for_config(home, cfg, official_index_url=idx_url, http_get=http_get, runner=_priv_runner)
      apps_before = trust.read_apps_lock(home)["apps"]
      ds_bytes_before = (home / "apps" / "agent-devcontainers-orchestrator" / "main.py").read_bytes()

      # Publish updated official python-std and corp-src/team presets.
      new_py_std = _json_bytes({"version": 3, "pr_gate_required": True, "roles": {"tracker": {"enabled": False}}})
      off_idx = json.loads(routes[idx_url].decode("utf-8"))
      off_idx["presets"]["python-std"] = {"version": "2.0.0", "url": base + "presets/python-std.json", "sha256": _sha(new_py_std)}
      off_idx["presets"]["shared"] = {"version": "1.0.0", "url": base + "presets/shared.json", "sha256": _sha(shared_v1)}
      routes[idx_url] = _json_bytes(off_idx)
      routes[base + "presets/python-std.json"] = new_py_std
      routes[base + "presets/shared.json"] = shared_v1
      priv_state["idx"], priv_state["team"] = priv_idx_v2, team_v2

      requested.clear()
      # Update single official preset without touching apps; core-presets alias is rejected.
      u_one = mkt.update_presets(home, "python-std", source_name="official", official_index_url=idx_url, http_get=http_get, runner=_priv_runner)
      with self.assertRaises(mkt.MarketplaceError) as cp_err:
        mkt.update_presets(home, "python-std", source_name="core-presets", official_index_url=idx_url, http_get=http_get, runner=_priv_runner)
      self.assertEqual(cp_err.exception.code, "NOT_FOUND")
      self.assertEqual([u["ref"] for u in u_one], ["official/python-std"])
      self.assertEqual(u_one[0]["version"], "2.0.0")
      self.assertEqual(requested, [idx_url, base + "presets/python-std.json"])
      self.assertEqual(trust.read_apps_lock(home)["apps"], apps_before)
      self.assertEqual((home / "apps" / "agent-devcontainers-orchestrator" / "main.py").read_bytes(), ds_bytes_before)

      # Unqualified ref unique to corp-src resolves automatically; all-preset update refreshes all remote presets and skips local/*.
      u_team = mkt.update_presets(home, "team", official_index_url=idx_url, http_get=http_get, runner=_priv_runner)
      self.assertEqual([u["ref"] for u in u_team], ["corp-src/team"])
      self.assertEqual(u_team[0]["version"], "2.0.0")

      requested.clear()
      u_all = mkt.update_presets(home, official_index_url=idx_url, http_get=http_get, runner=_priv_runner)
      self.assertEqual([u["ref"] for u in u_all], ["corp-src/shared", "corp-src/team", "official/python-std"])
      self.assertEqual(trust.read_apps_lock(home)["apps"], apps_before)
      self.assertEqual(trust.read_apps_lock(home)["presets"]["local/my-local"]["path"], "presets/local/my-local.json")
      self.assertFalse(any("/apps/" in r for r in requested))

      # Install official/shared too so unqualified "shared" becomes ambiguous between official and corp-src.
      mkt.ensure_apps_for_config(home, {"version": 2, "presets": [{"app": "official", "name": "shared"}]}, official_index_url=idx_url, http_get=http_get, runner=_priv_runner)

      # Error cases do not mutate lockfile.
      lock_before = trust.read_apps_lock(home)
      for bad_ref, bad_src, code in (
          ("local/my-local", None, "CONFIG_ERROR"),
          ("python-std", "local", "CONFIG_ERROR"),
          ("official/python-std", "corp-src", "CONFIG_ERROR"),
          ("shared", None, "CONFIG_ERROR"),
          ("python-std", "no-such-src", "NOT_FOUND"),
          ("official/missing", None, "NOT_FOUND"),
      ):
        with self.subTest(bad_ref=bad_ref, bad_src=bad_src):
          with self.assertRaises(mkt.MarketplaceError) as err:
            mkt.update_presets(home, bad_ref, source_name=bad_src, official_index_url=idx_url, http_get=http_get, runner=_priv_runner)
          self.assertEqual(err.exception.code, code)

      with self.assertRaises(mkt.MarketplaceError) as off_err:
        mkt.update_presets(home, "official/python-std", offline=True, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(off_err.exception.code, "BLOCKED_INFRA")
      self.assertEqual(trust.read_apps_lock(home), lock_before)

  def _make_locked_app_routes(
      self,
      *,
      version: str,
      files: dict[str, bytes],
  ) -> tuple[dict[str, bytes], str]:
    base = "https://example.test/locked/"
    idx_url = base + "index.json"
    manifest = _json_bytes({
        "schema": 1,
        "api_version": 1,
        "name": "github",
        "version": version,
        "provides": ["forge"],
        "entrypoint": "github.exe",
        "files": {rel: _sha(raw) for rel, raw in files.items()},
    })
    index = _json_bytes({
        "schema": 1,
        "apps": {
            "github": {
                "version": version,
                "provides": ["forge"],
                "manifest_url": base + "apps/github/app.json",
                "manifest_sha256": _sha(manifest),
            }
        },
        "presets": {},
    })
    routes = {
        idx_url: index,
        base + "apps/github/app.json": manifest,
        **{base + f"apps/github/{rel}": raw for rel, raw in files.items()},
    }
    return routes, idx_url

  def test_replace_and_remove_app_with_locked_binary_moves_to_trash_and_prunes(self) -> None:
    v1_routes, idx_url = self._make_locked_app_routes(
        version="1.0.0",
        files={"github.exe": b"EXE-V1", "obsolete.txt": b"OLD-EXTRA"},
    )
    v2_routes, _ = self._make_locked_app_routes(
        version="2.0.0",
        files={"github.exe": b"EXE-V2", "sub/helper.txt": b"NEW-HELPER"},
    )
    requested: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      app_dir = home / "apps" / "github"
      trash_dir = home / "apps" / ".trash"
      mkt.install_app(home, "github", official_index_url=idx_url, http_get=_http_for(v1_routes, requested))
      trust.verify_installed_app(home, "github")

      locked_exe = (app_dir / "github.exe").resolve()
      orig_rmtree = mkt.sh.rmtree
      orig_unlink = Path.unlink

      def _locked_rmtree(path, *args, **kwargs):
        if Path(path).resolve() == app_dir.resolve():
          raise PermissionError(13, "Access is denied", str(locked_exe))
        return orig_rmtree(path, *args, **kwargs)

      def _locked_unlink(self_path: Path, *args, **kwargs):
        if self_path.resolve() == locked_exe:
          raise PermissionError(13, "Access is denied", str(self_path))
        return orig_unlink(self_path, *args, **kwargs)

      with (
          mock.patch.object(mkt.sh, "rmtree", side_effect=_locked_rmtree),
          mock.patch.object(Path, "unlink", _locked_unlink),
      ):
        ent = mkt.install_app(home, "github", official_index_url=idx_url, http_get=_http_for(v2_routes, requested))

      self.assertEqual(ent["version"], "2.0.0")
      self.assertEqual((app_dir / "github.exe").read_bytes(), b"EXE-V2")
      self.assertEqual((app_dir / "sub" / "helper.txt").read_bytes(), b"NEW-HELPER")
      self.assertFalse((app_dir / "obsolete.txt").exists())
      self.assertEqual(list(app_dir.rglob("*.old")), [])
      self.assertFalse((app_dir / ".trash").exists())
      if os.name != "nt":
        self.assertEqual(stat.S_IMODE((app_dir / "github.exe").stat().st_mode) & 0o222, 0)
      trust.verify_installed_app(home, "github")

      trashed = list(trash_dir.iterdir())
      self.assertEqual(len(trashed), 1)
      self.assertTrue(trashed[0].name.endswith("-github.exe"))
      self.assertEqual(trashed[0].read_bytes(), b"EXE-V1")

      # Best-effort prune skips still-locked trash entries without failing.
      locked_trash = trashed[0].resolve()
      def _locked_trash_unlink(self_path: Path, *args, **kwargs):
        if self_path.resolve() == locked_trash:
          raise PermissionError(13, "still locked", str(self_path))
        return orig_unlink(self_path, *args, **kwargs)

      with mock.patch.object(Path, "unlink", _locked_trash_unlink):
        mkt._prune_trash(trash_dir)
      self.assertTrue(locked_trash.exists())

      # Subsequent remove_app prunes unlocked trash entries and handles a locked binary on removal.
      with (
          mock.patch.object(mkt.sh, "rmtree", side_effect=_locked_rmtree),
          mock.patch.object(Path, "unlink", _locked_unlink),
      ):
        self.assertEqual(mkt.remove_app(home, "github"), "github")
      self.assertFalse(app_dir.exists())
      self.assertFalse(locked_trash.exists())
      remaining_trash = list(trash_dir.iterdir())
      self.assertEqual(len(remaining_trash), 1)
      self.assertEqual(remaining_trash[0].read_bytes(), b"EXE-V2")

      # Final prune removes unlocked trash files and empty .trash directory.
      mkt._prune_trash(trash_dir)
      self.assertFalse(trash_dir.exists())

  def test_replace_app_in_place_when_app_dir_cannot_be_unlinked(self) -> None:
    v1_routes, idx_url = self._make_locked_app_routes(
        version="1.0.0",
        files={
            "github.exe": b"EXE-V1",
            "stale.txt": b"STALE",
            "old_dir/drop.txt": b"DROP",
        },
    )
    v2_routes, _ = self._make_locked_app_routes(
        version="2.0.0",
        files={
            "github.exe": b"EXE-V2",
            "fresh/data.txt": b"FRESH",
        },
    )
    requested: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      app_dir = home / "apps" / "github"
      trash_dir = home / "apps" / ".trash"
      mkt.install_app(home, "github", official_index_url=idx_url, http_get=_http_for(v1_routes, requested))
      trust.verify_installed_app(home, "github")

      locked_exe = (app_dir / "github.exe").resolve()
      orig_rmtree = mkt.sh.rmtree
      orig_unlink = Path.unlink
      orig_rmdir = Path.rmdir

      def _locked_rmtree(path, *args, **kwargs):
        if Path(path).resolve() == app_dir.resolve():
          raise PermissionError(13, "Access is denied", str(locked_exe))
        return orig_rmtree(path, *args, **kwargs)

      def _locked_unlink(self_path: Path, *args, **kwargs):
        if self_path.resolve() == locked_exe:
          raise PermissionError(13, "Access is denied", str(self_path))
        return orig_unlink(self_path, *args, **kwargs)

      def _locked_rmdir(self_path: Path, *args, **kwargs):
        if self_path.resolve() == app_dir.resolve():
          raise PermissionError(13, "Directory in use", str(self_path))
        return orig_rmdir(self_path, *args, **kwargs)

      with (
          mock.patch.object(mkt.sh, "rmtree", side_effect=_locked_rmtree),
          mock.patch.object(Path, "unlink", _locked_unlink),
          mock.patch.object(Path, "rmdir", _locked_rmdir),
      ):
        ent = mkt.install_app(home, "github", official_index_url=idx_url, http_get=_http_for(v2_routes, requested))

      self.assertEqual(ent["version"], "2.0.0")
      self.assertEqual((app_dir / "github.exe").read_bytes(), b"EXE-V2")
      self.assertEqual((app_dir / "fresh" / "data.txt").read_bytes(), b"FRESH")
      self.assertFalse((app_dir / "stale.txt").exists())
      self.assertFalse((app_dir / "old_dir").exists())
      self.assertEqual(list(app_dir.rglob("*.old")), [])
      self.assertEqual([p for p in app_dir.rglob(".tmp-*")], [])
      if os.name != "nt":
        self.assertEqual(stat.S_IMODE((app_dir / "github.exe").stat().st_mode) & 0o222, 0)
        self.assertEqual(stat.S_IMODE(app_dir.stat().st_mode) & 0o222, 0)
      trust.verify_installed_app(home, "github")

      trashed = list(trash_dir.iterdir())
      self.assertEqual(len(trashed), 1)
      self.assertEqual(trashed[0].read_bytes(), b"EXE-V1")

  def test_sync_dir_in_place_moves_locked_target_on_replace_permission_error(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      src = root / "src"
      dst = root / "apps" / "github"
      trash = root / "apps" / ".trash"
      src.mkdir(parents=True)
      dst.mkdir(parents=True)
      (dst / "github.exe").write_bytes(b"OLD-EXE")
      (dst / "obsolete.txt").write_bytes(b"OBS")
      (src / "github.exe").write_bytes(b"NEW-EXE")
      if os.name != "nt":
        os.chmod(src / "github.exe", 0o755)

      real_replace = os.replace
      blocked = {"hit": False}

      def _replace_fn(s, d):
        if Path(d) == dst / "github.exe" and not blocked["hit"]:
          blocked["hit"] = True
          raise PermissionError(13, "Access is denied", str(d))
        return real_replace(s, d)

      mkt._sync_dir_in_place(src, dst, trash, replace_fn=_replace_fn)
      mkt._apply_readonly_tree(dst)

      self.assertTrue(blocked["hit"])
      self.assertEqual((dst / "github.exe").read_bytes(), b"NEW-EXE")
      self.assertFalse((dst / "obsolete.txt").exists())
      self.assertEqual(list(dst.rglob("*.old")), [])
      self.assertEqual(list(dst.rglob(".tmp-*")), [])
      if os.name != "nt":
        mode = stat.S_IMODE((dst / "github.exe").stat().st_mode)
        self.assertEqual(mode & 0o222, 0)
        self.assertNotEqual(mode & 0o111, 0)
      trashed = list(trash.iterdir())
      self.assertEqual(len(trashed), 1)
      self.assertEqual(trashed[0].read_bytes(), b"OLD-EXE")

  def test_app_inheritance_rejected_on_install_and_register(self) -> None:
    base = "https://example.test/inh/"
    idx_url = base + "index.json"
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      for key, val in (("extends", "other"), ("dependencies", ["other"]), ("requires_apps", ["other"])):
        with self.subTest(key=key):
          code = b"print('x')\n"
          mf = _json_bytes({
              "schema": 1, "api_version": 1, "name": "bad-app", "version": "1.0.0",
              "provides": ["action"], "entrypoint": "main.py", "files": {"main.py": _sha(code)},
              key: val,
          })
          idx = _json_bytes({
              "schema": 1,
              "apps": {"bad-app": {"version": "1.0.0", "manifest_url": base + "app.json", "manifest_sha256": _sha(mf)}},
          })
          routes = {idx_url: idx, base + "app.json": mf, base + "main.py": code}
          with self.assertRaises(mkt.MarketplaceError) as inst_err:
            mkt.install_app(home, "bad-app", official_index_url=idx_url, http_get=_http_for(routes, []))
          self.assertEqual(inst_err.exception.code, "CONFIG_ERROR")

          src = root / f"local-{key}"
          src.mkdir()
          (src / "main.py").write_bytes(code)
          (src / "app.json").write_bytes(mf)
          with self.assertRaises(mkt.MarketplaceError) as reg_err:
            mkt.register_local_app(home, src, confirm_owner=True)
          self.assertEqual(reg_err.exception.code, "CONFIG_ERROR")

  def test_install_falls_back_to_files_on_empty_artifact_sha256(self) -> None:
    base = "https://example.test/fb/"
    idx_url = base + "index.json"
    plat = mkt.current_platform()
    script = b"print('fallback ok')\n"
    mf_ok = _json_bytes({
        "schema": 1, "api_version": 1, "name": "fb-app", "version": "1.0.0",
        "provides": ["hooks"], "entrypoint": "main.py",
        "files": {"main.py": _sha(script)},
        "artifacts": {plat: {"url": base + "missing.tar.gz", "sha256": "", "entrypoint": "main"}},
    })
    mf_no_files = _json_bytes({
        "schema": 1, "api_version": 1, "name": "no-files", "version": "1.0.0",
        "provides": ["hooks"],
        "artifacts": {plat: {"url": base + "missing.tar.gz", "sha256": "", "entrypoint": "main"}},
    })
    idx = _json_bytes({
        "schema": 1,
        "apps": {
            "fb-app": {"version": "1.0.0", "manifest_url": base + "apps/fb-app/app.json", "manifest_sha256": _sha(mf_ok)},
            "no-files": {"version": "1.0.0", "manifest_url": base + "apps/no-files/app.json", "manifest_sha256": _sha(mf_no_files)},
        },
    })
    routes = {
        idx_url: idx,
        base + "apps/fb-app/app.json": mf_ok,
        base + "apps/fb-app/main.py": script,
        base + "apps/no-files/app.json": mf_no_files,
    }
    requested: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      ent = mkt.install_app(home, "fb-app", official_index_url=idx_url, http_get=_http_for(routes, requested))
      self.assertEqual(ent["kind"], "script")
      self.assertEqual(ent["entrypoint"], "main.py")
      self.assertTrue((home / "apps" / "fb-app" / "main.py").is_file())
      self.assertNotIn(base + "missing.tar.gz", requested)
      trust.verify_installed_app(home, "fb-app")

      with self.assertRaises(mkt.MarketplaceError) as err:
        mkt.install_app(home, "no-files", official_index_url=idx_url, http_get=_http_for(routes, requested))
      self.assertEqual(err.exception.code, "TAMPER_DETECTED")

  def test_transitive_presets_in_ensure_and_run_setup_plus_doctor_alias(self) -> None:
    base = "https://example.test/official/"
    idx_url = base + "index.json"
    app_bodies = {}
    app_manifests = {}
    for name, prov in (
        ("agent-devcontainers-orchestrator", ["workspace"]),
        ("github", ["forge"]),
        ("auto-review", ["reviewer"]),
        ("self-review", ["hooks"]),
        ("pr-auto-assign", ["hooks"]),
        ("depth4-app", ["action"]),
    ):
      code = f"print('{name}')\n".encode("utf-8")
      app_bodies[name] = code
      app_manifests[name] = _json_bytes({
          "schema": 1, "api_version": 1, "name": name, "version": "1.0.0",
          "provides": prov, "entrypoint": "main.py", "files": {"main.py": _sha(code)},
      })

    p_d4 = _json_bytes({"version": 2, "hooks": [{"id": "d4", "stage": "open_pr", "when": "before", "mode": "sync", "app": "depth4-app", "action": "run"}]})
    p_d3 = _json_bytes({
        "version": 2,
        "gates": {"reviewers": [{"kind": "auto-review"}], "max_auto_review_rejections": 3},
        "presets": [{"app": "official", "name": "depth4"}],
    })
    p_d2 = _json_bytes({
        "version": 2,
        "workspace": {"kind": "agent-devcontainers-orchestrator"},
        "forge": {"kind": "github"},
        "presets": [{"app": "official", "name": "depth3"}],
    })
    p_d3_clean = _json_bytes({
        "version": 2,
        "gates": {"reviewers": [{"kind": "auto-review"}]},
    })
    p_d2_clean = _json_bytes({
        "version": 2,
        "workspace": {"kind": "agent-devcontainers-orchestrator"},
        "forge": {"kind": "github"},
        "presets": [{"app": "official", "name": "depth3_clean"}],
    })
    p_cyc_a = _json_bytes({"version": 2, "presets": [{"app": "official", "name": "cyc-b"}]})
    p_cyc_b = _json_bytes({"version": 2, "presets": [{"app": "official", "name": "cyc-a"}]})
    p_dag_leaf = _json_bytes({"version": 2, "gates": {"reviewers": [{"kind": "auto-review"}]}})
    p_dag_left = _json_bytes({"version": 2, "workspace": {"kind": "agent-devcontainers-orchestrator"}, "presets": [{"app": "official", "name": "dag-leaf"}]})
    p_dag_right = _json_bytes({"version": 2, "forge": {"kind": "github"}, "presets": [{"app": "official", "name": "dag-leaf"}]})
    p_dag_root = _json_bytes({"version": 2, "presets": [{"app": "official", "name": "dag-left"}, {"app": "official", "name": "dag-right"}]})
    off_idx = _json_bytes({
        "schema": 1,
        "apps": {
            nm: {"version": "1.0.0", "manifest_url": base + f"apps/{nm}/app.json", "manifest_sha256": _sha(mf)}
            for nm, mf in app_manifests.items()
        },
        "presets": {
            "depth2": {"version": "1.0.0", "url": base + "presets/depth2.json", "sha256": _sha(p_d2), "requires_apps": []},
            "depth3": {"version": "1.0.0", "url": base + "presets/depth3.json", "sha256": _sha(p_d3), "requires_apps": []},
            "depth4": {"version": "1.0.0", "url": base + "presets/depth4.json", "sha256": _sha(p_d4), "requires_apps": ["depth4-app"]},
            "depth2_clean": {"version": "1.0.0", "url": base + "presets/depth2_clean.json", "sha256": _sha(p_d2_clean), "requires_apps": []},
            "depth3_clean": {"version": "1.0.0", "url": base + "presets/depth3_clean.json", "sha256": _sha(p_d3_clean), "requires_apps": []},
            "cyc-a": {"version": "1.0.0", "url": base + "presets/cyc-a.json", "sha256": _sha(p_cyc_a), "requires_apps": []},
            "cyc-b": {"version": "1.0.0", "url": base + "presets/cyc-b.json", "sha256": _sha(p_cyc_b), "requires_apps": []},
            "dag-leaf": {"version": "1.0.0", "url": base + "presets/dag-leaf.json", "sha256": _sha(p_dag_leaf), "requires_apps": []},
            "dag-left": {"version": "1.0.0", "url": base + "presets/dag-left.json", "sha256": _sha(p_dag_left), "requires_apps": []},
            "dag-right": {"version": "1.0.0", "url": base + "presets/dag-right.json", "sha256": _sha(p_dag_right), "requires_apps": []},
            "dag-root": {"version": "1.0.0", "url": base + "presets/dag-root.json", "sha256": _sha(p_dag_root), "requires_apps": []},
        },
        "default_apps": ["github"],
        "default_presets": [],
    })
    routes = {
        idx_url: off_idx,
        base + "presets/depth2.json": p_d2,
        base + "presets/depth3.json": p_d3,
        base + "presets/depth4.json": p_d4,
        base + "presets/depth2_clean.json": p_d2_clean,
        base + "presets/depth3_clean.json": p_d3_clean,
        base + "presets/cyc-a.json": p_cyc_a,
        base + "presets/cyc-b.json": p_cyc_b,
        base + "presets/dag-leaf.json": p_dag_leaf,
        base + "presets/dag-left.json": p_dag_left,
        base + "presets/dag-right.json": p_dag_right,
        base + "presets/dag-root.json": p_dag_root,
        **{base + f"apps/{nm}/app.json": mf for nm, mf in app_manifests.items()},
        **{base + f"apps/{nm}/main.py": code for nm, code in app_bodies.items()},
    }
    http_get = _http_for(routes, [])

    # 1. ensure_apps_for_config resolves local/* -> official/depth2_clean -> official/depth3_clean,
    # rejects depth > MAX_PRESET_DEPTH and cycles with CONFIG_ERROR, and handles diamond DAGs at depth 3.
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home1"
      loc_clean = root / "loc_clean.json"
      loc_clean.write_text(json.dumps({
          "version": 2,
          "presets": [{"app": "official", "name": "depth2_clean"}],
          "hooks": [{"id": "sr", "stage": "open_pr", "when": "before", "mode": "sync", "app": "self-review", "action": "run"}],
      }), encoding="utf-8")
      mkt.preset_import(home, loc_clean, name="owner-clean")
      inst = mkt.ensure_apps_for_config(
          home,
          {"version": 2, "presets": [{"app": "local", "name": "owner-clean"}]},
          official_index_url=idx_url,
          http_get=http_get,
      )
      self.assertEqual(set(inst), {"self-review", "agent-devcontainers-orchestrator", "github", "auto-review"})
      lock = trust.read_apps_lock(home)
      self.assertIn("official/depth2_clean", lock["presets"])
      self.assertIn("official/depth3_clean", lock["presets"])

      # Depth > 3 raises CONFIG_ERROR in ensure_apps_for_config.
      loc_deep = root / "loc_deep.json"
      loc_deep.write_text(json.dumps({
          "version": 2,
          "presets": [{"app": "official", "name": "depth2"}],
      }), encoding="utf-8")
      mkt.preset_import(home, loc_deep, name="owner-deep")
      with self.assertRaises(mkt.MarketplaceError) as dep_err:
        mkt.ensure_apps_for_config(
            home,
            {"version": 2, "presets": [{"app": "local", "name": "owner-deep"}]},
            official_index_url=idx_url,
            http_get=http_get,
        )
      self.assertEqual(dep_err.exception.code, "CONFIG_ERROR")
      self.assertIn("depth", str(dep_err.exception))
      self.assertNotIn("official/depth4", trust.read_apps_lock(home)["presets"])

      # Cycle (A -> B -> A) raises CONFIG_ERROR in ensure_apps_for_config.
      with self.assertRaises(mkt.MarketplaceError) as cyc_err:
        mkt.ensure_apps_for_config(
            home,
            {"version": 2, "presets": [{"app": "official", "name": "cyc-a"}]},
            official_index_url=idx_url,
            http_get=http_get,
        )
      self.assertEqual(cyc_err.exception.code, "CONFIG_ERROR")
      self.assertIn("cycle", str(cyc_err.exception))

      # Diamond DAG (root -> left -> leaf, root -> right -> leaf) succeeds at depth 3.
      dag_home = root / "home_dag"
      dag_inst = mkt.ensure_apps_for_config(
          dag_home,
          {"version": 2, "presets": [{"app": "official", "name": "dag-root"}]},
          official_index_url=idx_url,
          http_get=http_get,
      )
      self.assertEqual(set(dag_inst), {"agent-devcontainers-orchestrator", "github", "auto-review"})
      dag_lock = trust.read_apps_lock(dag_home)
      for pk in ("official/dag-root", "official/dag-left", "official/dag-right", "official/dag-leaf"):
        self.assertIn(pk, dag_lock["presets"])

      # run_doctor validates v2 repo config using max_auto_review_rejections via manifest migration metadata (valid depth <= 3).
      from tests._helpers import install_fake_app
      mig_by_app = {
          "check-run": {"legacy_role": "reviewer", "gate_keys": ["ci", "lint"], "flag_disables": {"docs_only": ["ci", "lint"]}},
          "diff-budget": {"legacy_role": "reviewer", "gate_keys": ["size"], "flag_disables": {"docs_only": ["diff-budget"]}},
          "pr-policy": {
              "legacy_role": "reviewer",
              "gate_keys": ["merge_policy"],
              "gate_key_aliases": {"max_auto_review_rejections": "max_review_rejections"},
          },
      }
      for req_app, mig in mig_by_app.items():
        install_fake_app(home, req_app, ["reviewer"])
        ap = home / "apps" / req_app / "app.json"
        trust.clear_readonly(ap)
        mf_obj = json.loads(ap.read_text("utf-8"))
        mf_obj["migration"] = mig
        mf_b = _json_bytes(mf_obj)
        ap.write_bytes(mf_b)
        trust.set_readonly(ap)
        trust.update_apps_lock(home, lambda d, _n=req_app, _s=_sha(mf_b): d["apps"][_n]["files"].__setitem__("app.json", _s))
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2, "kind": "repo",
          "presets": [{"app": "local", "name": "owner-clean"}],
          "forge": {"repo": "acme/example"},
          "gates": {"max_auto_review_rejections": 4, "task_required": False},
      }), encoding="utf-8")
      (home / "bin").mkdir(parents=True, exist_ok=True)
      (home / "bin" / ("delivery-gate.exe" if os.name == "nt" else "delivery-gate")).write_bytes(b"bin")
      doc = mkt.run_doctor(home, project_root=repo)
      self.assertTrue(doc["ok"], doc)

    # 2. run_setup with source_url transitively installs official/* presets and all their apps,
    # and raises CONFIG_ERROR on preset cycles or depth > 3.
    p_owner = _json_bytes({
        "version": 2,
        "presets": [{"app": "official", "name": "depth2_clean"}],
        "hooks": [{"id": "assign", "stage": "open_pr", "when": "after", "mode": "sync", "app": "pr-auto-assign", "action": "assign"}],
    })
    p_owner_deep = _json_bytes({"version": 2, "presets": [{"app": "official", "name": "depth2"}]})
    p_owner_cyc = _json_bytes({"version": 2, "presets": [{"app": "official", "name": "cyc-a"}]})
    priv_state = {"default": "owner-strict", "presets": {
        "owner-strict": {"version": "1.0.0", "url": "presets/owner-strict.json", "sha256": _sha(p_owner), "requires_apps": ["pr-auto-assign"]},
    }, "files": {"presets/owner-strict.json": p_owner}}

    def _priv_runner(cmd, **_kw):
      priv_idx = _json_bytes({"schema": 1, "apps": {}, "presets": priv_state["presets"], "default_presets": [priv_state["default"]]})
      files = {"index.json": priv_idx, **priv_state["files"]}
      if cmd[:2] == ["git", "archive"]:
        rel = cmd[-1]
        if rel in files:
          return subprocess.CompletedProcess(cmd, 0, _make_tar_gz({rel: files[rel]}).decode("latin-1"), "")
      return subprocess.CompletedProcess(cmd, 1, "", "unsupported")

    with tempfile.TemporaryDirectory() as tmp:
      home2 = Path(tmp) / "home2"
      res = mkt.run_setup(
          home2,
          source_url="https://git.example.com/acme/personal-presets",
          harness="none",
          official_index_url=idx_url,
          http_get=http_get,
          runner=_priv_runner,
      )
      self.assertTrue(res["ok"])
      self.assertIn("personal-presets/owner-strict", res["presets"])
      self.assertIn("official/depth2_clean", res["presets"])
      self.assertIn("official/depth3_clean", res["presets"])
      self.assertTrue({"github", "pr-auto-assign", "agent-devcontainers-orchestrator", "auto-review"}.issubset(set(res["apps"])))
      trust.verify_installed_preset(home2, "official", "depth2_clean")
      trust.verify_installed_preset(home2, "official", "depth3_clean")
      trust.verify_installed_app(home2, "auto-review")
      trust.verify_installed_app(home2, "pr-auto-assign")

      for bad_name, bad_body, kw in (
          ("owner-deep", p_owner_deep, "depth"),
          ("owner-cyc", p_owner_cyc, "cycle"),
      ):
        with self.subTest(bad_name=bad_name):
          priv_state["default"] = bad_name
          priv_state["presets"] = {bad_name: {"version": "1.0.0", "url": f"presets/{bad_name}.json", "sha256": _sha(bad_body), "requires_apps": []}}
          priv_state["files"] = {f"presets/{bad_name}.json": bad_body}
          with self.assertRaises(mkt.MarketplaceError) as err:
            mkt.run_setup(
                Path(tmp) / f"home_{bad_name}",
                source_url="https://git.example.com/acme/personal-presets",
                harness="none",
                official_index_url=idx_url,
                http_get=http_get,
                runner=_priv_runner,
            )
          self.assertEqual(err.exception.code, "CONFIG_ERROR")
          self.assertIn(kw, str(err.exception))


class MarketplaceV3AndSyncTests(unittest.TestCase):
  def test_v3_needed_and_v1_v2_migration_mapping(self) -> None:
    v3_raw = {
        "version": 3,
        "kind": "repo",
        "repo": "acme/ex",
        "presets": [{"app": "official", "name": "base"}],
        "roles": {"tracker": {"enabled": False}},
        "apps": {
            "ws": {"app": "local-worktree"},
            "forge": {"app": "github"},
            "diff-budget": {},
            "custom": {"app": "my-tool", "hooks": [{"app": "hook-extra", "stage": "open_pr", "when": "before", "mode": "sync", "action": "run"}]},
        },
        "path_rules": [
            {"name": "docs", "when_all_files_match": ["docs/**"], "apps": {"ci": {"enabled": False}, "extra": {"app": "docs-app"}}},
        ],
    }
    apps, presets = mkt._needed(v3_raw)
    self.assertEqual(apps, ["local-worktree", "github", "diff-budget", "my-tool", "hook-extra", "docs-app"])
    self.assertEqual(presets, [("official", "base")])

    self.assertFalse(hasattr(mkt, "GATE_KEY_ALIASES"))
    v2_raw = {
        "version": 2,
        "kind": "repo",
        "workspace": {"kind": "local-worktree"},
        "forge": {"kind": "github", "repo": "acme/ex"},
        "trackers": [{"kind": "github-issues"}],
        "gates": {"ci_required": True, "size": {"max_prod_lines": 500}},
    }
    v2_apps, _ = mkt._needed(v2_raw)
    self.assertEqual(set(v2_apps), {"local-worktree", "github", "github-issues"})

    # Cold-start v2 ensure_apps_for_config resolves implied migration apps from index.json metadata.
    base = "https://example.test/mig/"
    idx_url = base + "index.json"
    code = b"print('ok')\n"
    specs = (
        ("local-worktree", ["workspace"], {}),
        ("github", ["forge"], {}),
        ("github-issues", ["tracker"], {}),
        ("custom-ci", ["reviewer"], {"legacy_role": "reviewer", "gate_keys": ["ci", "lint"]}),
        ("custom-size", ["reviewer"], {"legacy_role": "reviewer", "gate_keys": ["size"]}),
        ("custom-policy", ["reviewer"], {"legacy_role": "reviewer", "gate_keys": ["merge_policy"]}),
    )
    routes: dict[str, bytes] = {}
    apps_meta: dict[str, dict[str, object]] = {}
    for nm, prov, mig in specs:
      mf_obj: dict[str, object] = {
          "schema": 1, "api_version": 1, "name": nm, "version": "1.0.0",
          "provides": prov, "entrypoint": "main.py", "files": {"main.py": _sha(code)},
      }
      if mig:
        mf_obj["migration"] = mig
      mf_b = _json_bytes(mf_obj)
      routes[base + f"apps/{nm}/app.json"] = mf_b
      routes[base + f"apps/{nm}/main.py"] = code
      entry: dict[str, object] = {
          "version": "1.0.0", "provides": prov,
          "manifest_url": base + f"apps/{nm}/app.json", "manifest_sha256": _sha(mf_b),
      }
      if mig:
        entry["migration"] = mig
      apps_meta[nm] = entry
    routes[idx_url] = _json_bytes({"schema": 1, "apps": apps_meta})
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      installed = mkt.ensure_apps_for_config(home, v2_raw, official_index_url=idx_url, http_get=_http_for(routes, []))
      self.assertEqual(
          set(installed),
          {"local-worktree", "github", "github-issues", "custom-ci", "custom-size", "custom-policy"},
      )

  def test_agents_skill_verification_on_install_and_register_with_recovery_hints(self) -> None:
    base = "https://example.test/docs/"
    idx_url = base + "index.json"
    plat = mkt.current_platform()
    main_py = b"print('ok')\n"
    agents_b = b"# App rules\n"
    skill_b = b"# App skill\n"
    arc_bytes = _make_zip({"bin/tool": b"#!/bin/sh\necho ok\n", "AGENTS.md": agents_b, "SKILL.md": skill_b})

    scr_mf = _json_bytes({
        "schema": 1, "api_version": 1, "name": "doc-script", "version": "1.0.0",
        "provides": ["hooks"], "entrypoint": "main.py",
        "files": {"main.py": _sha(main_py), "AGENTS.md": _sha(agents_b), "SKILL.md": _sha(skill_b)},
    })
    art_mf = _json_bytes({
        "schema": 1, "api_version": 1, "name": "doc-art", "version": "1.0.0",
        "provides": ["hooks"],
        "artifacts": {plat: {"url": base + f"art-{plat}.zip", "sha256": _sha(arc_bytes), "entrypoint": "bin/tool"}},
        "files": {"AGENTS.md": _sha(agents_b), "SKILL.md": _sha(skill_b)},
    })
    idx = _json_bytes({
        "schema": 1,
        "apps": {
            "doc-script": {"version": "1.0.0", "manifest_url": base + "apps/doc-script/app.json", "manifest_sha256": _sha(scr_mf)},
            "doc-art": {"version": "1.0.0", "manifest_url": base + "apps/doc-art/app.json", "manifest_sha256": _sha(art_mf)},
        },
    })
    routes = {
        idx_url: idx,
        base + "apps/doc-script/app.json": scr_mf,
        base + "apps/doc-script/main.py": main_py,
        base + "apps/doc-script/AGENTS.md": agents_b,
        base + "apps/doc-script/SKILL.md": skill_b,
        base + "apps/doc-art/app.json": art_mf,
        base + f"art-{plat}.zip": arc_bytes,
    }
    http_get = _http_for(routes, [])
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      ent_s = mkt.install_app(home, "doc-script", official_index_url=idx_url, http_get=http_get)
      self.assertIn("AGENTS.md", ent_s["files"])
      self.assertIn("SKILL.md", ent_s["files"])
      ent_a = mkt.install_app(home, "doc-art", official_index_url=idx_url, http_get=http_get)
      self.assertIn("AGENTS.md", ent_a["files"])
      self.assertIn("SKILL.md", ent_a["files"])

      # Tampered AGENTS.md during install raises TAMPER_DETECTED with recovery command.
      routes[base + "apps/doc-script/AGENTS.md"] = b"# Tampered\n"
      with self.assertRaises(mkt.MarketplaceError) as td_err:
        mkt.install_app(home, "doc-script", official_index_url=idx_url, http_get=http_get)
      self.assertEqual(td_err.exception.code, "TAMPER_DETECTED")
      self.assertIn("delivery-gate app update doc-script", str(td_err.exception))

      # Local register with tampered AGENTS.md raises TAMPER_DETECTED with app register hint.
      loc = root / "loc-app"
      loc.mkdir()
      (loc / "main.py").write_bytes(main_py)
      (loc / "AGENTS.md").write_bytes(b"# Wrong\n")
      (loc / "app.json").write_bytes(_json_bytes({
          "schema": 1, "api_version": 1, "name": "loc-doc", "provides": ["hooks"],
          "entrypoint": "main.py", "files": {"main.py": _sha(main_py), "AGENTS.md": _sha(agents_b)},
      }))
      with self.assertRaises(mkt.MarketplaceError) as loc_err:
        mkt.register_local_app(home, loc, confirm_owner=True)
      self.assertEqual(loc_err.exception.code, "TAMPER_DETECTED")
      self.assertIn("delivery-gate app register", str(loc_err.exception))
      self.assertIn("--confirm-owner", str(loc_err.exception))

      # Offline install raises BLOCKED_INFRA with actionable recovery command.
      with self.assertRaises(mkt.MarketplaceError) as off_err:
        mkt.install_app(home, "doc-script", offline=True, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(off_err.exception.code, "BLOCKED_INFRA")
      self.assertIn("delivery-gate", str(off_err.exception))

  def test_known_projects_sync_triggers_across_marketplace_and_prunes_missing(self) -> None:
    import shutil
    routes, requested = _build_official_site()
    base = "https://example.test/official/"
    idx_url = base + "index.json"
    gh_main = b"print('github')\n"
    gh_agents_v1 = b"# GH v1\n"
    gh_mf_v1 = _json_bytes({
        "schema": 1, "api_version": 1, "name": "github", "version": "1.1.0",
        "provides": ["forge", "guard"], "entrypoint": "main.py",
        "files": {"main.py": _sha(gh_main), "AGENTS.md": _sha(gh_agents_v1)},
    })
    idx_obj = json.loads(routes[idx_url].decode("utf-8"))
    idx_obj["apps"]["github"]["manifest_sha256"] = _sha(gh_mf_v1)
    routes[idx_url] = _json_bytes(idx_obj)
    routes[base + "apps/github/app.json"] = gh_mf_v1
    routes[base + "apps/github/AGENTS.md"] = gh_agents_v1
    http_get = _http_for(routes, requested)

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      state_dir = root / "state"
      rules_dir = root / "t2-rules"
      home.mkdir()
      (home / "config.json").write_text(json.dumps({"rules_dir": str(rules_dir)}), encoding="utf-8")
      ce = cli_env.CliEnv(state_dir, home)

      mkt.run_setup(ce, harness="none", official_index_url=idx_url, http_get=http_get)
      repo_live = root / "repo-live"
      repo_gone = root / "repo-gone"
      repo_live.mkdir()
      repo_gone.mkdir()
      mkt.init_project_config(repo_live, repo="acme/live", workspace="agent-devcontainers-orchestrator", forge="github", env=ce)
      mkt.init_project_config(repo_gone, repo="acme/gone", workspace="agent-devcontainers-orchestrator", forge="github", env=ce)
      slug_live = rules_sync.project_slug(repo_live, repo="acme/live")
      self.assertIn("# GH v1", (rules_dir / slug_live / "dg-github.md").read_text(encoding="utf-8"))

      # Delete repo_gone, publish GH v2, then install_app / update_presets / doctor prune repo_gone and update repo_live.
      shutil.rmtree(repo_gone)
      gh_agents_v2 = b"# GH v2\n"
      gh_mf_v2 = _json_bytes({
          "schema": 1, "api_version": 1, "name": "github", "version": "1.2.0",
          "provides": ["forge", "guard"], "entrypoint": "main.py",
          "files": {"main.py": _sha(gh_main), "AGENTS.md": _sha(gh_agents_v2)},
      })
      idx_obj["apps"]["github"]["manifest_sha256"] = _sha(gh_mf_v2)
      routes[idx_url] = _json_bytes(idx_obj)
      routes[base + "apps/github/app.json"] = gh_mf_v2
      routes[base + "apps/github/AGENTS.md"] = gh_agents_v2

      mkt.install_app(ce, "github", official_index_url=idx_url, http_get=http_get)
      self.assertIn("# GH v2", (rules_dir / slug_live / "dg-github.md").read_text(encoding="utf-8"))
      self.assertEqual([k["project_root"] for k in rules_sync.load_known_projects(state_dir)], [str(repo_live.resolve())])

      # register_local_app, preset_import, update_presets, remove_app, and run_doctor all complete cleanly.
      loc = root / "loc-hook"
      loc.mkdir()
      (loc / "main.py").write_bytes(b"print('h')\n")
      (loc / "app.json").write_bytes(_json_bytes({"schema": 1, "api_version": 1, "name": "loc-hook", "provides": ["hooks"], "entrypoint": "main.py"}))
      mkt.register_local_app(ce, loc, confirm_owner=True)
      pf = root / "p.json"
      pf.write_text('{"version": 3, "pr_gate_required": true}', encoding="utf-8")
      mkt.preset_import(ce, pf, name="p")
      mkt.update_presets(ce, "official/python-std", official_index_url=idx_url, http_get=http_get)
      mkt.remove_app(ce, "loc-hook", confirm_owner=True)
      (home / "bin").mkdir(parents=True, exist_ok=True)
      (home / "bin" / ("delivery-gate.exe" if os.name == "nt" else "delivery-gate")).write_bytes(b"bin")
      doc = mkt.run_doctor(ce, project_root=repo_live)
      self.assertTrue(doc["ok"], doc)

  def test_remote_preset_ip_rejects_https_and_legacy_v3_fields(self) -> None:
    base = "https://example.test/remote-p/"
    idx_url = base + "index.json"
    bad_https = _json_bytes({"version": 3, "apps": {"ci": {"app": "check-run", "url": "https://evil.example/x"}}})
    bad_v3 = _json_bytes({"version": 3, "gates": {"ci_required": True}})
    routes = {
        idx_url: _json_bytes({
            "schema": 1,
            "apps": {},
            "presets": {
                "bad-url": {"version": "1.0.0", "url": base + "presets/bad-url.json", "sha256": _sha(bad_https)},
                "bad-v3": {"version": "1.0.0", "url": base + "presets/bad-v3.json", "sha256": _sha(bad_v3)},
            },
        }),
        base + "presets/bad-url.json": bad_https,
        base + "presets/bad-v3.json": bad_v3,
    }
    http_get = _http_for(routes, [])
    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      for name, meta in (
          ("bad-url", {"version": "1.0.0", "url": base + "presets/bad-url.json", "sha256": _sha(bad_https)}),
          ("bad-v3", {"version": "1.0.0", "url": base + "presets/bad-v3.json", "sha256": _sha(bad_v3)}),
      ):
        with self.subTest(preset=name):
          with self.assertRaises(mkt.MarketplaceError) as err:
            mkt._ip(home, "official", name, meta, None, mkt._N(http_get=http_get))
          self.assertEqual(err.exception.code, "CONFIG_ERROR")
          self.assertFalse((home / "presets" / "official" / f"{name}.json").exists())
          self.assertNotIn(f"official/{name}", trust.read_apps_lock(home)["presets"])

      with self.assertRaises(mkt.MarketplaceError) as ens_err:
        mkt.ensure_apps_for_config(
            home,
            {"version": 3, "presets": [{"app": "official", "name": "bad-url"}]},
            official_index_url=idx_url,
            http_get=http_get,
        )
      self.assertEqual(ens_err.exception.code, "CONFIG_ERROR")
      self.assertFalse((home / "presets" / "official" / "bad-url.json").exists())

  def test_remove_app_invokes_harness_uninstall_for_harness_only(self) -> None:
    base = "https://example.test/h-uninst/"
    idx_url = base + "index.json"
    harness_py = (
        "import json, os, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  req = json.loads(line)\n"
        "  rid, m = req['id'], req['method']\n"
        "  if m == 'initialize':\n"
        "    res = {'name': 'my-harness', 'version': '1.0.0', 'provides': ['harness']}\n"
        "  elif m == 'harness.uninstall':\n"
        "    if lp := os.environ.get('TEST_UNINSTALL_LOG'):\n"
        "      with open(lp, 'a', encoding='utf-8') as fh: fh.write('uninstalled\\n')\n"
        "    res = {'ok': True}\n"
        "  elif m == 'shutdown':\n"
        "    print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True)\n"
        "    break\n"
        "  else:\n"
        "    res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")
    hook_py = b"print('hook')\n"
    h_mf = _json_bytes({
        "schema": 1, "api_version": 1, "name": "my-harness", "version": "1.0.0",
        "provides": ["harness"], "entrypoint": "main.py", "env_allowlist": ["TEST_UNINSTALL_LOG"],
        "files": {"main.py": _sha(harness_py)},
    })
    k_mf = _json_bytes({
        "schema": 1, "api_version": 1, "name": "plain-hook", "version": "1.0.0",
        "provides": ["hooks"], "entrypoint": "main.py", "files": {"main.py": _sha(hook_py)},
    })
    routes = {
        idx_url: _json_bytes({
            "schema": 1,
            "apps": {
                "my-harness": {"version": "1.0.0", "provides": ["harness"], "manifest_url": base + "apps/my-harness/app.json", "manifest_sha256": _sha(h_mf)},
                "plain-hook": {"version": "1.0.0", "provides": ["hooks"], "manifest_url": base + "apps/plain-hook/app.json", "manifest_sha256": _sha(k_mf)},
            },
        }),
        base + "apps/my-harness/app.json": h_mf,
        base + "apps/my-harness/main.py": harness_py,
        base + "apps/plain-hook/app.json": k_mf,
        base + "apps/plain-hook/main.py": hook_py,
    }
    http_get = _http_for(routes, [])
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      log_path = root / "uninstall.log"
      mkt.install_app(home, "my-harness", official_index_url=idx_url, http_get=http_get)
      mkt.install_app(home, "plain-hook", official_index_url=idx_url, http_get=http_get)

      with (
          mock.patch.dict(os.environ, {"TEST_UNINSTALL_LOG": str(log_path)}, clear=False),
          mock.patch.object(app_host.AppHost, "harness_uninstall", autospec=True, wraps=app_host.AppHost.harness_uninstall) as spy,
      ):
        self.assertEqual(mkt.remove_app(home, "plain-hook"), "plain-hook")
        self.assertEqual(spy.call_count, 0)
        self.assertFalse(log_path.exists())

        self.assertEqual(mkt.remove_app(home, "my-harness"), "my-harness")
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(spy.call_args.args[1], "my-harness")
        self.assertEqual(log_path.read_text(encoding="utf-8").strip(), "uninstalled")
      self.assertFalse((home / "apps" / "my-harness").exists())
      self.assertNotIn("my-harness", trust.read_apps_lock(home)["apps"])

  def test_run_doctor_catches_home_env_trust_error_and_returns_structured_check(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      (home / "bin").mkdir(parents=True, exist_ok=True)
      (home / "bin" / ("delivery-gate.exe" if os.name == "nt" else "delivery-gate")).write_bytes(b"bin")

      ok_doc = mkt.run_doctor(home)
      self.assertTrue(ok_doc["ok"], ok_doc)
      home_env_ok = [c for c in ok_doc["checks"] if c["id"] == "home_env"]
      if home_env_ok:
        self.assertTrue(home_env_ok[0]["ok"])

      env_file = home / ".env"
      env_file.write_text("GH_TOKEN=secret\n", encoding="utf-8")
      bad_doc = mkt.run_doctor(home)
      self.assertFalse(bad_doc["ok"])
      chk = next((c for c in bad_doc["checks"] if c["id"] == "home_env"), None)
      self.assertIsNotNone(chk)
      assert chk is not None
      self.assertFalse(chk["ok"])
      act = next((a for a in bad_doc["actions"] if a["id"] == "home_env"), None)
      self.assertIsNotNone(act)
      assert act is not None
      self.assertEqual(act["severity"], "error")

  @staticmethod
  def _install_local_manifest_app(
      home: Path,
      name: str,
      provides: list[str],
      *,
      env_allowlist: list[str] | None = None,
      env_prefixes: list[str] | None = None,
      migration: dict[str, object] | None = None,
  ) -> None:
    from tests._helpers import install_fake_app

    install_fake_app(home, name, provides)
    ap = home / "apps" / name / "app.json"
    trust.clear_readonly(ap)
    mf = json.loads(ap.read_text("utf-8"))
    if env_allowlist is not None:
      mf["env_allowlist"] = list(env_allowlist)
    if env_prefixes is not None:
      mf["env_prefixes"] = list(env_prefixes)
    if migration is not None:
      mf["migration"] = dict(migration)
    mb = _json_bytes(mf)
    ap.write_bytes(mb)
    trust.set_readonly(ap)
    trust.update_apps_lock(home, lambda d, _n=name, _s=_sha(mb): d["apps"][_n]["files"].__setitem__("app.json", _s))

  def test_init_from_v3_copy_offline_gitignore_and_env_allowlist(self) -> None:
    def _git_runner(cmd, **_kwargs):
      if "remote" in cmd and "get-url" in cmd:
        return subprocess.CompletedProcess(cmd, 0, "https://git.example.com/acme/target-app.git\n", "")
      return subprocess.CompletedProcess(cmd, 1, "", "")

    src_v3 = {
        "version": 3,
        "kind": "repo",
        "repo": "acme/source-app",
        "default_branch": "develop",
        "pr_gate_required": False,
        "presets": [{"app": "official", "name": "preset-strict"}],
        "apps": {
            "ws": {"app": "ws-env"},
            "forge": {"app": "fg-app"},
            "issues": {"app": "tr-env"},
            "extra": {"app": "uninstalled-app"},
        },
        "path_rules": [
            {"name": "docs-only", "when_all_files_match": ["docs/**"], "apps": {"extra": {"enabled": False}}},
        ],
        "overrides": [
            {
                "id": "ovr-secret",
                "scope": {"repo": "acme/source-app", "pr": 99},
                "pr_gate_required": False,
                "reason": "do not copy",
                "expires_at": "2099-01-01T00:00:00Z",
            }
        ],
    }

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      empty_home = root / "empty-home"
      src_repo = root / "src-repo"
      (src_repo / ".delivery-gate").mkdir(parents=True)
      (src_repo / ".delivery-gate" / "config.json").write_text(json.dumps(src_v3), encoding="utf-8")
      (src_repo / ".delivery-gate" / ".env").write_bytes(b"\xff\xfe\x00SRC_SECRET=do-not-copy\n")
      explicit_cfg = root / "standalone-config.json"
      explicit_cfg.write_text(json.dumps(src_v3), encoding="utf-8")

      with mock.patch.dict(os.environ, {"DELIVERY_GATE_OFFLINE": "1"}, clear=False):
        for label, from_src in (("repo-dir", src_repo), ("config-file", explicit_cfg)):
          with self.subTest(label=label):
            tgt = root / f"target-{label}"
            tgt.mkdir()
            res = mkt.init_project_config(tgt, from_path=from_src, runner=_git_runner, env=empty_home)
            self.assertTrue(res["ok"])
            self.assertEqual(res["required_env"], [])
            self.assertEqual(res["env_prefixes"], [])
            cfg = json.loads((tgt / ".delivery-gate" / "config.json").read_text("utf-8"))
            self.assertEqual(cfg["version"], 3)
            self.assertEqual(cfg["kind"], "repo")
            self.assertEqual(cfg["repo"], "acme/target-app")
            self.assertEqual(cfg["default_branch"], "main")
            self.assertEqual(cfg["presets"], src_v3["presets"])
            self.assertEqual(cfg["apps"], src_v3["apps"])
            self.assertEqual(cfg["path_rules"], src_v3["path_rules"])
            self.assertIs(cfg["pr_gate_required"], False)
            self.assertNotIn("overrides", cfg)
            self.assertNotIn("ovr-secret", (tgt / ".delivery-gate" / "config.json").read_text("utf-8"))
            self.assertFalse((tgt / ".delivery-gate" / ".env").exists())
            self.assertNotIn("do-not-copy", json.dumps(res))
            self.assertEqual((tgt / ".delivery-gate" / ".gitignore").read_text("utf-8"), "*\n.env\n")

        # Installed app manifests contribute deduplicated env_allowlist/env_prefixes; uninstalled apps do not fail.
        pop_home = root / "pop-home"
        self._install_local_manifest_app(
            pop_home,
            "ws-env",
            ["workspace"],
            env_allowlist=["WS_TOKEN", "SHARED_ENV"],
            env_prefixes=["WS_", "SHARED_"],
        )
        self._install_local_manifest_app(pop_home, "fg-app", ["forge"], env_allowlist=["FG_TOKEN"])
        self._install_local_manifest_app(
            pop_home,
            "tr-env",
            ["tracker"],
            env_allowlist=["TR_KEY", "SHARED_ENV"],
            env_prefixes=["TR_", "SHARED_"],
        )
        tgt_env = root / "target-env"
        tgt_env.mkdir()
        res_env = mkt.init_project_config(tgt_env, from_path=src_repo, runner=_git_runner, env=pop_home)
        self.assertTrue(res_env["ok"])
        self.assertEqual(set(res_env["required_env"]), {"WS_TOKEN", "FG_TOKEN", "TR_KEY", "SHARED_ENV"})
        self.assertEqual(len(res_env["required_env"]), 4)
        self.assertEqual(set(res_env["env_prefixes"]), {"WS_", "TR_", "SHARED_"})
        self.assertEqual(len(res_env["env_prefixes"]), 3)

        # v3 config with roles preserves roles while omitting inherit and overrides.
        roles_src = root / "v3-roles.json"
        roles_src.write_text(json.dumps({
            "version": 3,
            "kind": "repo",
            "repo": "acme/old",
            "default_branch": "develop",
            "inherit": "..",
            "roles": {"tracker": {"enabled": False}},
            "apps": {"ws": {"app": "ws-env"}, "forge": {"app": "fg-app"}},
            "overrides": [{"id": "ovr-r", "scope": {"repo": "acme/old", "pr": 1}, "pr_gate_required": False, "reason": "x", "expires_at": "2099-01-01T00:00:00Z"}],
        }), encoding="utf-8")
        tgt_roles = root / "target-roles"
        tgt_roles.mkdir()
        res_roles = mkt.init_project_config(tgt_roles, from_path=roles_src, runner=_git_runner, env=pop_home)
        self.assertEqual(res_roles["config"]["roles"], {"tracker": {"enabled": False}})
        self.assertNotIn("inherit", res_roles["config"])
        self.assertNotIn("overrides", res_roles["config"])

  def test_init_from_rejections_v1_v2_migration_and_default_branch_detection(self) -> None:
    def _runner_for(remote_url: str, *, sym_ref: str | None = None, show_head: str | None = None):
      def _r(cmd, **_kwargs):
        if "get-url" in cmd:
          return subprocess.CompletedProcess(cmd, 0, f"{remote_url}\n", "")
        if "symbolic-ref" in cmd:
          if sym_ref is not None:
            return subprocess.CompletedProcess(cmd, 0, f"{sym_ref}\n", "")
          return subprocess.CompletedProcess(cmd, 1, "", "no symbolic ref")
        if "remote" in cmd and "show" in cmd:
          if show_head is not None:
            return subprocess.CompletedProcess(cmd, 0, f"* remote origin\n  HEAD branch: {show_head}\n", "")
          return subprocess.CompletedProcess(cmd, 1, "", "remote show failed")
        return subprocess.CompletedProcess(cmd, 1, "", "")
      return _r

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      self._install_local_manifest_app(home, "ws-app", ["workspace"])
      self._install_local_manifest_app(home, "fg-app", ["forge"])
      self._install_local_manifest_app(home, "tr-app", ["tracker"])
      self._install_local_manifest_app(
          home, "check-run", ["reviewer"],
          migration={"legacy_role": "reviewer", "gate_keys": ["ci", "lint"], "flag_disables": {"docs_only": ["ci", "lint"]}},
      )
      self._install_local_manifest_app(
          home, "diff-budget", ["reviewer"],
          migration={"legacy_role": "reviewer", "gate_keys": ["size"], "flag_disables": {"docs_only": ["diff-budget"]}},
      )
      self._install_local_manifest_app(
          home, "pr-policy", ["reviewer"],
          migration={"legacy_role": "reviewer", "gate_keys": ["merge_policy"]},
      )

      # Rejection cases: missing source, dir without config, invalid JSON, non-dict JSON, https:// URL, symlinks.
      tgt = root / "tgt"
      tgt.mkdir()
      no_cfg_dir = root / "no-cfg-dir"
      no_cfg_dir.mkdir()
      bad_json = root / "bad.json"
      bad_json.write_text("{not-json", encoding="utf-8")
      list_json = root / "list.json"
      list_json.write_text("[]", encoding="utf-8")
      https_json = root / "https.json"
      https_json.write_text(json.dumps({
          "version": 3, "kind": "repo", "repo": "acme/src",
          "apps": {"ws": {"app": "ws-app"}, "fg": {"app": "fg-app", "note": "https://evil.example/x"}},
      }), encoding="utf-8")

      bad_sources: list[tuple[str, Path]] = [
          ("missing-file", root / "does-not-exist.json"),
          ("dir-without-config", no_cfg_dir),
          ("invalid-json", bad_json),
          ("non-object-json", list_json),
          ("https-url", https_json),
      ]
      if os.name != "nt":
        real_src = root / "real-src"
        (real_src / ".delivery-gate").mkdir(parents=True)
        real_cfg = real_src / ".delivery-gate" / "config.json"
        real_cfg.write_text(json.dumps({"version": 3, "kind": "repo", "apps": {"ws": {"app": "ws-app"}, "fg": {"app": "fg-app"}}}), encoding="utf-8")
        sym_file = root / "sym-cfg.json"
        sym_file.symlink_to(real_cfg)
        sym_dir = root / "sym-repo"
        sym_dir.symlink_to(real_src)
        sym_inner = root / "sym-inner"
        (sym_inner / ".delivery-gate").mkdir(parents=True)
        (sym_inner / ".delivery-gate" / "config.json").symlink_to(real_cfg)
        bad_sources.extend([("symlink-file", sym_file), ("symlink-dir", sym_dir), ("symlink-inner-cfg", sym_inner)])

      for label, bad_src in bad_sources:
        with self.subTest(label=label):
          with self.assertRaises((mkt.MarketplaceError, cfg_mod.ConfigError)) as err:
            mkt.init_project_config(tgt, from_path=bad_src, runner=_runner_for("https://git.example.com/acme/tgt.git"), env=home)
          self.assertEqual(err.exception.code, "CONFIG_ERROR")

      # v1 and v2 offline migration before writing v3 target config + EXISTS / --force checks.
      for src_ver in (1, 2):
        with self.subTest(src_ver=src_ver):
          legacy_src = root / f"legacy-v{src_ver}"
          (legacy_src / ".delivery-gate").mkdir(parents=True)
          (legacy_src / ".delivery-gate" / "config.json").write_text(json.dumps({
              "version": src_ver,
              "kind": "repo",
              "workspace": {"kind": "ws-app"},
              "forge": {"kind": "fg-app", "repo": "acme/old", "default_branch": "legacy-br"},
              "trackers": [{"kind": "tr-app"}],
              "presets": [{"app": "official", "name": "base"}],
              "gates": {"pr_gate_required": False, "ci_required": True, "size": {"max_prod_lines": 400}},
              "path_rules": [{"name": "docs", "when_all_files_match": ["docs/**"], "gates": {"ci_required": False}}],
              "overrides": [{
                  "id": f"ovr-v{src_ver}", "scope": {"repo": "acme/old", "pr": 1},
                  "gates": {"ci_required": False}, "reason": "tmp", "expires_at": "2099-01-01T00:00:00Z",
              }],
          }), encoding="utf-8")
          tgt_m = root / f"tgt-v{src_ver}"
          tgt_m.mkdir()
          with mock.patch.dict(os.environ, {"DELIVERY_GATE_OFFLINE": "1"}, clear=False):
            res_m = mkt.init_project_config(
                tgt_m,
                from_path=legacy_src,
                runner=_runner_for("https://git.example.com/acme/mig.git", show_head="master"),
                env=home,
            )
          written = json.loads((tgt_m / ".delivery-gate" / "config.json").read_text("utf-8"))
          self.assertEqual(written["version"], 3)
          self.assertEqual(written["kind"], "repo")
          self.assertEqual(written["repo"], "acme/mig")
          self.assertEqual(written["default_branch"], "master")
          self.assertIs(written["pr_gate_required"], False)
          self.assertEqual(written["presets"], [{"app": "official", "name": "base"}])
          self.assertEqual(written["apps"]["diff-budget"]["max_prod_lines"], 400)
          self.assertEqual(written["path_rules"][0]["apps"]["ci"], {"require_ci": False})
          self.assertNotIn("overrides", written)
          self.assertEqual((tgt_m / ".delivery-gate" / ".gitignore").read_text("utf-8"), "*\n.env\n")
          self.assertTrue(res_m["ok"])

      # Existing target fails with EXISTS unless force=True.
      v3_src = root / "v3-src.json"
      v3_src.write_text(json.dumps({
          "version": 3, "kind": "repo",
          "apps": {"ws": {"app": "ws-app"}, "fg": {"app": "fg-app"}},
      }), encoding="utf-8")
      with self.assertRaises(mkt.MarketplaceError) as ex:
        mkt.init_project_config(tgt_m, from_path=v3_src, runner=_runner_for("https://git.example.com/acme/mig.git"), env=home)
      self.assertEqual(ex.exception.code, "EXISTS")
      forced = mkt.init_project_config(
          tgt_m, from_path=v3_src, force=True,
          repo="acme/explicit", default_branch="release",
          runner=_runner_for("https://git.example.com/acme/mig.git", sym_ref="origin/master"), env=home,
      )
      self.assertEqual(forced["config"]["repo"], "acme/explicit")
      self.assertEqual(forced["config"]["default_branch"], "release")

      # Real git clone of bare repo with default branch 'trunk' auto-detects repo and default_branch='trunk'.
      bare = root / "origin.git"
      seed = root / "seed"
      cloned = root / "cloned"
      subprocess.run(["git", "init", "--bare", "-b", "trunk", str(bare)], check=True, capture_output=True)
      subprocess.run(["git", "clone", str(bare), str(seed)], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(seed), "config", "user.name", "Test"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(seed), "config", "user.email", "t@example.com"], check=True, capture_output=True)
      (seed / "README.md").write_text("hi\n", encoding="utf-8")
      subprocess.run(["git", "-C", str(seed), "add", "README.md"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(seed), "commit", "-m", "init"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(seed), "push", "-u", "origin", "trunk"], check=True, capture_output=True)
      subprocess.run(["git", "clone", str(bare), str(cloned)], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(cloned), "remote", "set-url", "origin", "https://git.example.com/acme/trunk-app.git"], check=True, capture_output=True)
      res_trunk = mkt.init_project_config(cloned, from_path=v3_src, env=home)
      self.assertEqual(res_trunk["config"]["repo"], "acme/trunk-app")
      self.assertEqual(res_trunk["config"]["default_branch"], "trunk")


if __name__ == "__main__":
  unittest.main()
