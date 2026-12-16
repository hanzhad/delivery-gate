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
from runtime import marketplace as mkt, trust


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

  ds_main = b"print('dev-slots')\n"
  ds_manifest = _json_bytes({
      "schema": 1,
      "api_version": 1,
      "name": "dev-slots",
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

  preset_bytes = _json_bytes({"gates": {"pr_gate_required": True}})

  index_bytes = _json_bytes({
      "schema": 1,
      "apps": {
          "dev-slots": {
              "version": "1.2.0",
              "aliases": ["agent-devcontainers"],
              "provides": ["workspace"],
              "summary": "Devcontainer slots workspace",
              "manifest_url": base + "apps/dev-slots/app.json",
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
              "requires_apps": ["dev-slots"],
          }
      },
      "default_presets": ["python-std"],
  })

  routes = {
      base + "index.json": index_bytes,
      base + "apps/dev-slots/app.json": ds_manifest,
      base + "apps/dev-slots/main.py": ds_main,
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
      self.assertEqual(installed, ["dev-slots", "github"])
      self.assertTrue((home / "apps" / "dev-slots" / "main.py").is_file())
      self.assertTrue((home / "presets" / "official" / "python-std.json").is_file())

      lock_path = home / "apps.lock.json"
      self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode) & 0o222, 0)
      trust.verify_installed_app(home, "dev-slots")
      trust.verify_installed_preset(home, "official", "python-std")

      # Second pass succeeds offline without extra HTTP fetches
      before_count = len(requested)
      again = mkt.ensure_apps_for_config(home, cfg, offline=True, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(again, [])
      self.assertEqual(len(requested), before_count)

      # Search, info, zip artifact install, and removal
      found = mkt.search_apps(home, "slots", official_index_url=idx_url, http_get=http_get)
      self.assertEqual([item["name"] for item in found], ["dev-slots"])
      info = mkt.app_info(home, "agent-devcontainers", official_index_url=idx_url, http_get=http_get)
      self.assertEqual(info["name"], "dev-slots")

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
        mkt.install_app(home, "dev-slots", offline=True, official_index_url=idx_url, http_get=http_get)
      self.assertEqual(ctx.exception.code, "BLOCKED_INFRA")
      with mock.patch.dict(os.environ, {"DELIVERY_GATE_OFFLINE": "1"}):
        with self.assertRaises(mkt.MarketplaceError) as env_ctx:
          mkt.install_app(home, "dev-slots", official_index_url=idx_url, http_get=http_get)
        self.assertEqual(env_ctx.exception.code, "BLOCKED_INFRA")
      self.assertEqual(requested, [])

  def test_private_source_gh_and_git_archive_fallback(self) -> None:
    routes, requested = _build_official_site()
    http_get = _http_for(routes, requested)
    idx_url = "https://example.test/official/index.json"
    plat = mkt.current_platform()

    priv_script = b"print('private-corp')\n"
    priv_tgz = _make_tar_gz({"run.py": priv_script})
    priv_manifest = _json_bytes({
        "schema": 1,
        "api_version": 1,
        "name": "corp-guard",
        "version": "0.5.0",
        "provides": ["action"],
        "artifacts": {
            plat: {
                "url": f"https://github.com/acme/private-apps/releases/download/v0.5.0/corp-guard-{plat}.tar.gz",
                "sha256": _sha(priv_tgz),
                "entrypoint": "run.py",
            }
        },
    })
    team_preset = _json_bytes({"gates": {"size": {"max_prod_lines": 500}}})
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

    def _make_runner(gh_auth_ok: bool):
      def _runner(cmd, **_kwargs):
        if cmd[:3] == ["gh", "auth", "status"]:
          return subprocess.CompletedProcess(cmd, 0 if gh_auth_ok else 1, "", "")
        if cmd[:2] == ["gh", "api"]:
          ep = cmd[2]
          if "contents/index.json" in ep:
            return subprocess.CompletedProcess(cmd, 0, priv_index.decode("utf-8"), "")
          if "contents/apps/corp-guard/app.json" in ep:
            return subprocess.CompletedProcess(cmd, 0, priv_manifest.decode("utf-8"), "")
          if "contents/presets/team.json" in ep:
            return subprocess.CompletedProcess(cmd, 0, team_preset.decode("utf-8"), "")
        if cmd[:3] == ["gh", "release", "download"]:
          out_path = Path(cmd[cmd.index("-O") + 1])
          out_path.write_bytes(priv_tgz)
          return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["git", "archive"]:
          rel_path = cmd[-1]
          payload = {"index.json": priv_index, "apps/corp-guard/app.json": priv_manifest}[rel_path]
          tar_bytes = _make_tar_gz({rel_path: payload})
          return subprocess.CompletedProcess(cmd, 0, tar_bytes.decode("latin-1"), "")
        return subprocess.CompletedProcess(cmd, 1, "", "unsupported")
      return _runner

    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      added = mkt.source_add(home, "https://github.com/acme/private-apps", name="corp-src")
      self.assertEqual(added["name"], "corp-src")
      self.assertEqual([s["name"] for s in mkt.source_list(home)], ["corp-src"])

      cfg = {
          "version": 2,
          "workspace": {"kind": "dev-slots"},
          "forge": {"kind": "github", "repo": "acme/example"},
          "presets": [{"app": "corp-src", "name": "team"}],
      }
      inst = mkt.ensure_apps_for_config(
          home,
          cfg,
          official_index_url=idx_url,
          http_get=http_get,
          runner=_make_runner(gh_auth_ok=True),
      )
      self.assertEqual(inst, ["dev-slots", "github", "corp-guard"])
      trust.verify_installed_app(home, "corp-guard")
      trust.verify_installed_preset(home, "corp-src", "team")

      # When gh is unauthenticated, git archive fallback still serves manifest/index
      info = mkt.app_info(home, "corp-guard", source_name="corp-src", runner=_make_runner(gh_auth_ok=False))
      self.assertEqual(info["name"], "corp-guard")
      self.assertEqual(mkt.source_remove(home, "corp-src"), "corp-src")
      self.assertEqual(mkt.source_list(home), [])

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
      good.write_text(json.dumps({"gates": {"pr_gate_required": True}}), encoding="utf-8")
      ent = mkt.preset_import(home, good, name="team-clean")
      self.assertEqual(ent["ref"], "local/team-clean")
      dest = home / "presets" / "local" / "team-clean.json"
      self.assertEqual(stat.S_IMODE(dest.stat().st_mode) & 0o222, 0)
      self.assertEqual(len(mkt.preset_list(home)), 1)

      exported = root / "out" / "exported.json"
      mkt.preset_export(home, "local/team-clean", exported)
      self.assertEqual(json.loads(exported.read_text("utf-8")), {"gates": {"pr_gate_required": True}})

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

      # Install dev-slots first so upgrade also refreshes locked apps
      mkt.install_app(home, "dev-slots", official_index_url=idx_url, http_get=http_get)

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
      self.assertEqual(res["upgraded_apps"], ["dev-slots"])
      self.assertEqual(exe_path.read_bytes(), new_bin)
      self.assertEqual((bin_dir / "delivery-gate.exe.old").read_bytes(), b"OLD-BIN")
      self.assertFalse(stale.exists())

  def test_init_setup_and_doctor(self) -> None:
    routes, requested = _build_official_site()
    http_get = _http_for(routes, requested)
    idx_url = "https://example.test/official/index.json"

    def _git_runner(cmd, **_kwargs):
      if cmd[:3] == ["gh", "auth", "status"]:
        return subprocess.CompletedProcess(cmd, 0, "logged in", "")
      if "remote" in cmd and "get-url" in cmd:
        return subprocess.CompletedProcess(cmd, 0, "git@github.com:acme/demo.git\n", "")
      return subprocess.CompletedProcess(cmd, 1, "", "")

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo_dir = root / "repo"
      repo_dir.mkdir()

      init_res = mkt.init_project_config(
          repo_dir,
          workspace="dev-slots",
          presets=("official/python-std",),
          runner=_git_runner,
      )
      self.assertTrue(init_res["ok"])
      self.assertEqual(init_res["config"]["forge"]["repo"], "acme/demo")
      with self.assertRaises(mkt.MarketplaceError) as ex:
        mkt.init_project_config(repo_dir, repo="acme/other")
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

      # Create binary placeholder and verify doctor reports healthy
      bin_dir = home / "bin"
      bin_dir.mkdir(parents=True, exist_ok=True)
      bin_name = "delivery-gate.exe" if os.name == "nt" else "delivery-gate"
      (bin_dir / bin_name).write_bytes(b"bin")

      doc_ok = mkt.run_doctor(home, project_root=repo_dir, runner=_git_runner)
      self.assertTrue(doc_ok["ok"])
      self.assertEqual(doc_ok["actions"], [])

      # Verify load_config works cleanly with installed presets
      loaded = cfg_mod.load_config(
          repo_dir,
          preset_loader=lambda prov, name: json.loads(
              trust.verify_installed_preset(home, prov, name).read_text("utf-8")
          ),
      )
      self.assertTrue(loaded.gates.pr_gate_required)

      # Tamper an installed app file and verify doctor catches it with action
      tampered = home / "apps" / "dev-slots" / "main.py"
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

    def _runner(cmd, **_kwargs):
      if cmd[:3] == ["gh", "auth", "status"]:
        return subprocess.CompletedProcess(cmd, 0, "logged in", "")
      if cmd[:2] == ["gh", "api"]:
        ep = cmd[2]
        if "contents/index.json" in ep:
          return subprocess.CompletedProcess(cmd, 0, app_index.decode("utf-8"), "")
        if "contents/apps/my-app/app.json" in ep:
          return subprocess.CompletedProcess(cmd, 0, app_manifest.decode("utf-8"), "")
        if "contents/apps/my-app/main.py" in ep:
          return subprocess.CompletedProcess(cmd, 0, app_main.decode("utf-8"), "")
      return subprocess.CompletedProcess(cmd, 1, "", "unsupported")

    for target in ("https://github.com/acme/my-app", "acme/my-app"):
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
          "workspace": {"kind": "dev-slots"},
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

    def _runner(cmd, **_kwargs):
      if cmd[:3] == ["gh", "auth", "status"]:
        return subprocess.CompletedProcess(cmd, 0, "logged in", "")
      if cmd[:2] == ["gh", "api"]:
        ep = cmd[2]
        fetched.append(ep)
        if "contents/index.json?" in ep:
          return subprocess.CompletedProcess(cmd, 0, app_index.decode("utf-8"), "")
        if "contents/app.json?" in ep:
          return subprocess.CompletedProcess(cmd, 0, app_manifest.decode("utf-8"), "")
        if "contents/main.py?" in ep:
          return subprocess.CompletedProcess(cmd, 0, app_main.decode("utf-8"), "")
      return subprocess.CompletedProcess(cmd, 1, "", "unsupported")

    with tempfile.TemporaryDirectory() as tmp:
      home = Path(tmp) / "home"
      mkt.source_add(home, "https://github.com/acme/root-app", name="root-src")
      ent = mkt.install_app(home, "root-app", source_name="root-src", runner=_runner)
      self.assertEqual(ent["name"], "root-app")
      self.assertEqual(ent["kind"], "script")
      self.assertTrue((home / "apps" / "root-app" / "main.py").is_file())
      self.assertFalse(any("app.json/" in ep for ep in fetched))
      trust.verify_installed_app(home, "root-app")


if __name__ == "__main__":
  unittest.main()
