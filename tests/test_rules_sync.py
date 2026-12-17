"""Tests for Tier 2 home config, multi-harness rule projection, and known-projects sync."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import config as cfg_mod
from runtime import cli, cli_env, rules_sync, trust
from tests._helpers import install_fake_app


def _sha(data: bytes) -> str:
  return hashlib.sha256(data).hexdigest()


def _jb(obj: object) -> bytes:
  return json.dumps(obj, sort_keys=True).encode("utf-8")


def _install_doc_app(
    home: Path,
    name: str,
    provides: list[str],
    *,
    agents_md: str | None = None,
    skill_md: str | None = None,
) -> None:
  app_dir = home / "apps" / name
  if app_dir.exists():
    trust.clear_readonly_tree(app_dir)
  install_fake_app(home, name, provides)
  man_p = app_dir / "app.json"
  trust.clear_readonly(man_p)
  mf = json.loads(man_p.read_text(encoding="utf-8"))
  files_map = dict(mf["files"])
  lock_files: dict[str, str] = {"main.py": _sha((app_dir / "main.py").read_bytes())}
  if agents_md is not None:
    ab = agents_md.encode("utf-8")
    ap = app_dir / "AGENTS.md"
    ap.write_bytes(ab)
    trust.set_readonly(ap)
    files_map["AGENTS.md"] = _sha(ab)
    lock_files["AGENTS.md"] = _sha(ab)
  if skill_md is not None:
    sb = skill_md.encode("utf-8")
    sp = app_dir / "SKILL.md"
    sp.write_bytes(sb)
    trust.set_readonly(sp)
    files_map["SKILL.md"] = _sha(sb)
    lock_files["SKILL.md"] = _sha(sb)
  mf["files"] = files_map
  mb = _jb(mf)
  man_p.write_bytes(mb)
  trust.set_readonly(man_p)
  lock_files["app.json"] = _sha(mb)
  trust.update_apps_lock(home, lambda d: d["apps"][name].__setitem__("files", lock_files))


def _install_recording_harness(home: Path, name: str, calls_log: Path, rel_rule_dir: str) -> None:
  install_fake_app(home, name, ["harness"])
  app_dir = home / "apps" / name
  main_p = app_dir / "main.py"
  man_p = app_dir / "app.json"
  trust.clear_readonly(main_p)
  trust.clear_readonly(man_p)
  script = f"""import json, pathlib, sys
LOG = pathlib.Path({str(calls_log)!r})
REL_DIR = {rel_rule_dir!r}
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  rid, m, p = req["id"], req["method"], req.get("params") or {{}}
  if m == "initialize":
    res = {{"name": {name!r}, "version": "1.0.0", "provides": ["harness"]}}
  elif m == "shutdown":
    print(json.dumps({{"api_version": 1, "id": rid, "ok": True, "result": {{"ok": True}}}}), flush=True)
    break
  elif m == "harness.sync_rules":
    pr = pathlib.Path(p["project_root"])
    rules = p.get("rules") or []
    rdir = pr / REL_DIR
    rdir.mkdir(parents=True, exist_ok=True)
    active = set()
    written = []
    pruned = []
    for r in rules:
      an = r["app"]
      active.add(an)
      fp = rdir / f"dg-{{an}}.md"
      body = f"<!-- delivery-gate:managed app={{an}} -->\\n\\n" + (r.get("agents_md") or "")
      if r.get("skill_md"):
        body += "\\n\\n" + r["skill_md"]
      fp.write_text(body, encoding="utf-8")
      written.append(f"{{REL_DIR}}/dg-{{an}}.md")
    for cur in sorted(rdir.glob("dg-*.md")):
      an = cur.stem[3:]
      if an not in active and f"<!-- delivery-gate:managed app={{an}} -->" in cur.read_text(encoding="utf-8"):
        cur.unlink()
        pruned.append(f"{{REL_DIR}}/{{cur.name}}")
    prev = json.loads(LOG.read_text(encoding="utf-8")) if LOG.is_file() else []
    prev.append({{"harness": {name!r}, "project_root": str(pr), "rules": rules, "active_apps": p.get("active_apps") or []}})
    LOG.write_text(json.dumps(prev), encoding="utf-8")
    res = {{"ok": True, "written": written, "pruned": pruned, "exclude_paths": [f"{{REL_DIR}}/dg-*.md"]}}
  else:
    res = {{"ok": True}}
  print(json.dumps({{"api_version": 1, "id": rid, "ok": True, "result": res}}), flush=True)
""".encode("utf-8")
  main_p.write_bytes(script)
  mf = json.loads(man_p.read_text(encoding="utf-8"))
  mf["guard"] = {"protected_paths": [f"{rel_rule_dir}/dg-*.md"]}
  mf["files"]["main.py"] = _sha(script)
  mb = _jb(mf)
  man_p.write_bytes(mb)
  trust.set_readonly(main_p, executable=True)
  trust.set_readonly(man_p)
  trust.update_apps_lock(home, lambda d: d["apps"][name].__setitem__("files", {"app.json": _sha(mb), "main.py": _sha(script)}))


def _run_cli(argv: list[str], *, env: dict[str, str], stdin_text: str = "") -> tuple[int, str, str]:
  out, err = io.StringIO(), io.StringIO()
  old_stdin = sys.stdin
  try:
    sys.stdin = io.StringIO(stdin_text)
    with mock.patch.dict(os.environ, env, clear=False):
      with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
  finally:
    sys.stdin = old_stdin
  return rc, out.getvalue(), err.getvalue()


class RulesSyncTests(unittest.TestCase):
  def test_tier2_home_config_validation_and_tier3_rejection(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "dg-home"
      home.mkdir()
      self.assertEqual(rules_sync.load_home_config(home), {})

      rd = root / "custom-rules"
      (home / "config.json").write_text(json.dumps({"rules_dir": str(rd), "harnesses": ["antigravity", "claude-code"]}), encoding="utf-8")
      loaded = rules_sync.load_home_config(home)
      self.assertEqual(loaded["rules_dir"], str(rd))
      self.assertEqual(loaded["harnesses"], ["antigravity", "claude-code"])

      # Invalid rules_dir / harnesses fail closed.
      for bad_cfg in (
          {"rules_dir": "   "},
          {"rules_dir": 123},
          {"harnesses": "antigravity"},
          {"harnesses": ["../bad"]},
      ):
        (home / "config.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
        with self.assertRaises(trust.TrustError) as err:
          rules_sync.load_home_config(home)
        self.assertEqual(err.exception.code, "CONFIG_ERROR")

      # Symlinked Tier 2 config.json or world-writable config.json fails with TAMPER_DETECTED.
      if os.name != "nt":
        real_cfg = root / "real.json"
        real_cfg.write_text("{}", encoding="utf-8")
        (home / "config.json").unlink()
        (home / "config.json").symlink_to(real_cfg)
        with self.assertRaises(trust.TrustError) as sym_err:
          rules_sync.load_home_config(home)
        self.assertEqual(sym_err.exception.code, "TAMPER_DETECTED")
        (home / "config.json").unlink()
        (home / "config.json").write_text("{}", encoding="utf-8")
        os.chmod(home / "config.json", 0o666)
        with self.assertRaises(trust.TrustError) as perm_err:
          rules_sync.load_home_config(home)
        self.assertEqual(perm_err.exception.code, "TAMPER_DETECTED")
        os.chmod(home / "config.json", 0o600)

      # Tier 2 config.json inside a git checkout is rejected by assert_trusted_path.
      git_home = root / "repo-home"
      (git_home / ".git").mkdir(parents=True)
      (git_home / "config.json").write_text(json.dumps({"rules_dir": str(rd)}), encoding="utf-8")
      with self.assertRaises(trust.TrustError) as git_err:
        rules_sync.load_home_config(git_home)
      self.assertEqual(git_err.exception.code, "TAMPER_DETECTED")

      # Tier 3 .delivery-gate/config.json still rejects rules_dir with CONFIG_ERROR.
      proj = root / "proj"
      (proj / ".delivery-gate").mkdir(parents=True)
      with self.assertRaises(cfg_mod.ConfigError) as t3_err:
        cfg_mod.parse_config({"version": 3, "kind": "repo", "repo": "acme/ex", "rules_dir": "rules"}, proj)
      self.assertEqual(t3_err.exception.code, "CONFIG_ERROR")

  def test_project_without_delivery_gate_config_receives_zero_rule_files(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      state_dir = root / "state"
      rules_dir = root / "t2-rules"
      home.mkdir()
      (home / "config.json").write_text(json.dumps({"rules_dir": str(rules_dir)}), encoding="utf-8")
      calls_log = root / "calls.json"
      _install_recording_harness(home, "antigravity", calls_log, ".agents/rules")
      _install_doc_app(home, "github", ["forge"], agents_md="# GitHub rules\n")

      bare_repo = root / "bare-repo"
      bare_repo.mkdir()
      res = rules_sync.sync_project_rules(bare_repo, env=cli_env.CliEnv(state_dir, home))
      self.assertTrue(res["ok"])
      self.assertTrue(res["skipped"])
      self.assertEqual(res["reason"], "no_project_config")
      self.assertFalse(calls_log.exists())
      self.assertFalse(rules_dir.exists())
      self.assertFalse((bare_repo / ".agents").exists())
      self.assertFalse(rules_sync.known_projects_path(state_dir).exists())

  def test_multi_harness_projection_and_disabled_app_pruning(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      state_dir = root / "state"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      calls_log = root / "calls.json"

      _install_doc_app(home, "local-worktree", ["workspace"], agents_md="# Worktree rules\n", skill_md="# Worktree skill\n")
      _install_doc_app(home, "github", ["forge"], agents_md="# GitHub rules\n")
      _install_doc_app(home, "github-issues", ["tracker"], agents_md="# Issues rules\n")
      _install_doc_app(home, "check-run", ["reviewer"])  # no AGENTS.md / SKILL.md
      _install_recording_harness(home, "antigravity", calls_log, ".agents/rules")
      _install_recording_harness(home, "claude-code", calls_log, ".claude/rules")

      cfg_file = repo / ".delivery-gate" / "config.json"
      cfg_file.write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {
              "ws": {"app": "local-worktree"},
              "forge": {"app": "github"},
              "issues": {"app": "github-issues"},
              "ci": {"app": "check-run"},
          },
      }), encoding="utf-8")

      env = cli_env.CliEnv(state_dir, home)
      res1 = rules_sync.sync_project_rules(repo, env=env)
      self.assertTrue(res1["ok"])
      self.assertFalse(res1["skipped"])
      self.assertEqual(res1["harnesses"], ["antigravity", "claude-code"])
      self.assertEqual(res1["rules_apps"], ["local-worktree", "github", "github-issues"])
      self.assertTrue((repo / ".agents" / "rules" / "dg-local-worktree.md").is_file())
      self.assertTrue((repo / ".agents" / "rules" / "dg-github.md").is_file())
      self.assertTrue((repo / ".agents" / "rules" / "dg-github-issues.md").is_file())
      self.assertTrue((repo / ".claude" / "rules" / "dg-local-worktree.md").is_file())
      self.assertTrue((repo / ".claude" / "rules" / "dg-github-issues.md").is_file())
      self.assertFalse((repo / ".agents" / "rules" / "dg-check-run.md").exists())
      self.assertIn("# Worktree skill", (repo / ".agents" / "rules" / "dg-local-worktree.md").read_text(encoding="utf-8"))

      # Disable github-issues via apps.<id>.enabled=false -> dg-github-issues.md pruned from all harnesses.
      cfg_file.write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {
              "ws": {"app": "local-worktree"},
              "forge": {"app": "github"},
              "issues": {"app": "github-issues", "enabled": False},
              "ci": {"app": "check-run"},
          },
      }), encoding="utf-8")
      res2 = rules_sync.sync_project_rules(repo, env=env)
      self.assertEqual(res2["rules_apps"], ["local-worktree", "github"])
      self.assertFalse((repo / ".agents" / "rules" / "dg-github-issues.md").exists())
      self.assertFalse((repo / ".claude" / "rules" / "dg-github-issues.md").exists())
      self.assertTrue((repo / ".agents" / "rules" / "dg-github.md").is_file())

      # Disable tracker role over a preset declaring github-issues -> also pruned.
      preset_dir = home / "presets" / "local"
      preset_dir.mkdir(parents=True, exist_ok=True)
      preset_path = preset_dir / "base-track.json"
      preset_raw = _jb({"version": 3, "apps": {"issues": {"app": "github-issues"}}})
      preset_path.write_bytes(preset_raw)
      trust.set_readonly(preset_path)
      trust.update_apps_lock(home, lambda d: d["presets"].__setitem__("local/base-track", {
          "version": "1.0.0", "source": "local", "path": "presets/local/base-track.json",
          "sha256": _sha(preset_raw), "installed_at": "2026-12-16T00:00:00Z",
      }))
      cfg_file.write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "presets": [{"app": "local", "name": "base-track"}],
          "roles": {"tracker": {"enabled": False}},
          "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}},
      }), encoding="utf-8")
      res2b = rules_sync.sync_project_rules(repo, env=env)
      self.assertEqual(res2b["rules_apps"], ["local-worktree", "github"])
      self.assertFalse((repo / ".agents" / "rules" / "dg-github-issues.md").exists())

      # Tier 2 harnesses filter restricts which harnesses are invoked.
      (home / "config.json").write_text(json.dumps({"harnesses": ["claude-code"]}), encoding="utf-8")
      cfg_file.write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}, "issues": {"app": "github-issues"}},
      }), encoding="utf-8")
      res3 = rules_sync.sync_project_rules(repo, env=env)
      self.assertEqual(res3["harnesses"], ["claude-code"])
      self.assertTrue((repo / ".claude" / "rules" / "dg-github-issues.md").is_file())
      self.assertFalse((repo / ".agents" / "rules" / "dg-github-issues.md").exists())

      # Tampered AGENTS.md fails closed via trust.verify_installed_app.
      ag_doc = home / "apps" / "github" / "AGENTS.md"
      trust.clear_readonly(ag_doc)
      ag_doc.write_text("# Tampered\n", encoding="utf-8")
      trust.set_readonly(ag_doc)
      with self.assertRaises(trust.TrustError) as td_err:
        rules_sync.sync_project_rules(repo, env=env)
      self.assertEqual(td_err.exception.code, "TAMPER_DETECTED")

  def test_tier2_rules_dir_project_slug_scoping_marker_and_symlink_refusal(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      state_dir = root / "state"
      rules_dir = root / "t2-rules"
      home.mkdir()
      (home / "config.json").write_text(json.dumps({"rules_dir": str(rules_dir)}), encoding="utf-8")

      _install_doc_app(home, "local-worktree", ["workspace"], agents_md="# WS rules\n")
      _install_doc_app(home, "github", ["forge"], agents_md="# GH rules\n")
      _install_doc_app(home, "github-issues", ["tracker"], agents_md="# Issues rules\n")

      # Two projects sharing the same directory name and repo name get distinct slugs.
      repo_a = root / "ws1" / "app"
      repo_b = root / "ws2" / "app"
      for rp, include_tracker in ((repo_a, True), (repo_b, False)):
        (rp / ".delivery-gate").mkdir(parents=True)
        apps_cfg = {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}}
        if include_tracker:
          apps_cfg["tracker"] = {"app": "github-issues"}
        (rp / ".delivery-gate" / "config.json").write_text(json.dumps({
            "version": 3, "kind": "repo", "repo": "acme/shared-name", "apps": apps_cfg,
        }), encoding="utf-8")

      env = cli_env.CliEnv(state_dir, home)
      res_a = rules_sync.sync_project_rules(repo_a, env=env)
      res_b = rules_sync.sync_project_rules(repo_b, env=env)
      self.assertEqual(res_a["harnesses"], [])
      slug_a = rules_sync.project_slug(repo_a, repo="acme/shared-name")
      slug_b = rules_sync.project_slug(repo_b, repo="acme/shared-name")
      self.assertNotEqual(slug_a, slug_b)
      self.assertTrue((rules_dir / slug_a / "dg-github-issues.md").is_file())
      self.assertFalse((rules_dir / slug_b / "dg-github-issues.md").exists())
      self.assertIn(rules_sync.managed_marker("github"), (rules_dir / slug_b / "dg-github.md").read_text(encoding="utf-8"))

      # Unmanaged file in slug_b without marker is preserved on prune and blocks overwrite.
      unmanaged = rules_dir / slug_b / "dg-custom.md"
      unmanaged.write_text("# User custom notes\n", encoding="utf-8")
      (repo_b / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3, "kind": "repo", "repo": "acme/shared-name",
          "apps": {"ws": {"app": "local-worktree", "enabled": False}, "forge": {"app": "github"}},
      }), encoding="utf-8")
      rules_sync.sync_project_rules(repo_b, env=env)
      self.assertFalse((rules_dir / slug_b / "dg-local-worktree.md").exists())
      self.assertTrue(unmanaged.is_file())
      # Project A's rules were untouched by Project B's pruning.
      self.assertTrue((rules_dir / slug_a / "dg-local-worktree.md").is_file())

      # Refuses to overwrite existing dg-<app>.md lacking managed marker.
      no_marker = rules_dir / slug_b / "dg-github.md"
      no_marker.write_text("# User edited without marker\n", encoding="utf-8")
      with self.assertRaises(trust.TrustError) as um_err:
        rules_sync.sync_project_rules(repo_b, env=env)
      self.assertEqual(um_err.exception.code, "TAMPER_DETECTED")
      no_marker.write_text(rules_sync.managed_marker("github") + "\n", encoding="utf-8")

      # Symlink refusal on dg-<app>.md or rules_dir.
      if os.name != "nt":
        secret = root / "secret.txt"
        secret.write_text("secret", encoding="utf-8")
        no_marker.unlink()
        no_marker.symlink_to(secret)
        with self.assertRaises(trust.TrustError) as sym_err:
          rules_sync.sync_project_rules(repo_b, env=env)
        self.assertEqual(sym_err.exception.code, "TAMPER_DETECTED")

  def test_git_worktree_info_exclude_idempotent_and_gitignore_untouched(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      state_dir = root / "state"
      main_repo = root / "main-repo"
      wt_dir = root / "wt-1"
      subprocess.run(["git", "init", "-b", "main", str(main_repo)], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(main_repo), "config", "user.name", "Test User"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(main_repo), "config", "user.email", "user@example.com"], check=True, capture_output=True)
      (main_repo / "README.md").write_text("# Demo\n", encoding="utf-8")
      (main_repo / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
      subprocess.run(["git", "-C", str(main_repo), "add", "-A"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(main_repo), "commit", "-m", "init"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(main_repo), "worktree", "add", "-b", "feat/wt", str(wt_dir)], check=True, capture_output=True)

      # Verify worktree uses a .git file, not a .git directory.
      self.assertTrue((wt_dir / ".git").is_file())
      (wt_dir / ".delivery-gate").mkdir(parents=True)
      (wt_dir / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/wt-demo",
          "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}},
      }), encoding="utf-8")

      calls_log = root / "calls.json"
      _install_recording_harness(home, "antigravity", calls_log, ".agents/rules")
      _install_doc_app(home, "local-worktree", ["workspace"], agents_md="# WT\n")
      _install_doc_app(home, "github", ["forge"], agents_md="# GH\n")

      env = cli_env.CliEnv(state_dir, home)
      r1 = rules_sync.sync_project_rules(wt_dir, env=env)
      self.assertTrue(r1["ok"])
      self.assertIsNotNone(r1["exclude_file"])
      excl_path = Path(r1["exclude_file"])
      self.assertTrue(excl_path.is_file())
      excl_txt_1 = excl_path.read_text(encoding="utf-8")
      self.assertIn(".agents/rules/dg-*.md", excl_txt_1)
      # .gitignore inside worktree and main_repo must remain untouched.
      self.assertEqual((wt_dir / ".gitignore").read_text(encoding="utf-8"), "*.pyc\n")

      # Second sync is idempotent (no duplicate lines).
      r2 = rules_sync.sync_project_rules(wt_dir, env=env)
      self.assertEqual(excl_path.read_text(encoding="utf-8"), excl_txt_1)
      self.assertEqual(r2["excluded"], [".agents/rules/dg-*.md"])

      # Generated rule files are ignored by git status in worktree.
      st = subprocess.run(["git", "-C", str(wt_dir), "status", "--porcelain"], capture_output=True, text=True, check=True)
      self.assertNotIn("dg-", st.stdout)

  def test_known_projects_recording_pruning_and_cli_mcp_triggers(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      state_dir = root / "state"
      rules_dir = root / "t2-rules"
      home.mkdir()
      (home / "config.json").write_text(json.dumps({"rules_dir": str(rules_dir)}), encoding="utf-8")

      _install_doc_app(home, "local-worktree", ["workspace"], agents_md="# WS v1\n")
      _install_doc_app(home, "github", ["forge"], agents_md="# GH v1\n")

      repo1 = root / "repo1"
      repo2 = root / "repo2"
      for rp, rn in ((repo1, "acme/one"), (repo2, "acme/two")):
        (rp / ".delivery-gate").mkdir(parents=True)
        (rp / ".delivery-gate" / "config.json").write_text(json.dumps({
            "version": 3, "kind": "repo", "repo": rn,
            "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}},
        }), encoding="utf-8")

      env_map = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state_dir)}
      # delivery-gate rules sync records repo1; config set records repo2.
      rc1, out1, _ = _run_cli(["rules", "sync", "--project-root", str(repo1), "--json"], env=env_map)
      self.assertEqual(rc1, 0, out1)
      cfg2_raw = {"version": 3, "kind": "repo", "repo": "acme/two", "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}}}
      rc2, out2, _ = _run_cli(["config", "set", "--project-root", str(repo2), "--stdin-json", "--json"], env=env_map, stdin_text=json.dumps(cfg2_raw))
      self.assertEqual(rc2, 0, out2)

      known = rules_sync.load_known_projects(state_dir)
      self.assertEqual({k["project_root"] for k in known}, {str(repo1.resolve()), str(repo2.resolve())})
      kp_path = rules_sync.known_projects_path(state_dir)
      if os.name != "nt":
        self.assertEqual(stat.S_IMODE(kp_path.stat().st_mode), 0o600)

      # Delete repo1 and update github app docs -> sync_known_projects prunes repo1 with warning and updates repo2.
      shutil.rmtree(repo1)
      _install_doc_app(home, "github", ["forge"], agents_md="# GH v2\n")
      sync_all = rules_sync.sync_known_projects(cli_env.CliEnv(state_dir, home))
      self.assertTrue(sync_all["ok"])
      self.assertEqual(sync_all["pruned"], [str(repo1.resolve())])
      self.assertEqual(sync_all["synced"], [str(repo2.resolve())])
      self.assertTrue(any("pruned missing project" in w for w in sync_all["warnings"]))
      self.assertEqual([k["project_root"] for k in rules_sync.load_known_projects(state_dir)], [str(repo2.resolve())])

      slug1 = rules_sync.project_slug(repo1, repo="acme/one")
      slug2 = rules_sync.project_slug(repo2, repo="acme/two")
      self.assertFalse((rules_dir / slug1).exists())
      self.assertIn("# GH v2", (rules_dir / slug2 / "dg-github.md").read_text(encoding="utf-8"))

      # MCP gate_config_set via cli._handle_mcp triggers rules_sync on repo3.
      repo3 = root / "repo3"
      repo3.mkdir()
      req_init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
      req_set = json.dumps({
          "jsonrpc": "2.0",
          "id": 2,
          "method": "tools/call",
          "params": {
              "name": "gate_config_set",
              "arguments": {
                  "project_root": str(repo3),
                  "config": {"version": 3, "kind": "repo", "repo": "acme/three", "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}}},
              },
          },
      })
      proc = subprocess.run(
          [sys.executable, "-m", "runtime.cli", "mcp", "--mode", "rw"],
          input=f"{req_init}\n{req_set}\n",
          capture_output=True,
          text=True,
          env={**os.environ, **env_map},
          cwd=str(Path(__file__).resolve().parents[1]),
          check=False,
      )
      self.assertEqual(proc.returncode, 0, proc.stderr)
      msgs = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
      self.assertFalse(msgs[1]["result"]["isError"], msgs[1])
      slug3 = rules_sync.project_slug(repo3, repo="acme/three")
      self.assertTrue((rules_dir / slug3 / "dg-github.md").is_file())

  def test_gate2_harness_removed_key_aggregated_into_pruned(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      state_dir = root / "state"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_doc_app(home, "local-worktree", ["workspace"], agents_md="# WS\n")
      _install_doc_app(home, "github", ["forge"], agents_md="# GH\n")
      install_fake_app(home, "custom-harness", ["harness"])
      app_dir = home / "apps" / "custom-harness"
      mp, jp = app_dir / "main.py", app_dir / "app.json"
      trust.clear_readonly(mp)
      trust.clear_readonly(jp)
      script = (
          "import json, pathlib, sys\n"
          "for line in sys.stdin:\n"
          "  if not line.strip(): continue\n"
          "  req = json.loads(line); rid, m, p = req['id'], req['method'], req.get('params') or {}\n"
          "  if m == 'initialize': res = {'name': 'custom-harness', 'version': '1.0', 'provides': ['harness']}\n"
          "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
          "  elif m == 'harness.sync_rules':\n"
          "    pr = pathlib.Path(p['project_root'])\n"
          "    rdir = pr / '.custom' / 'rules'\n"
          "    rdir.mkdir(parents=True, exist_ok=True)\n"
          "    active = {r['app'] for r in (p.get('rules') or [])}\n"
          "    written, removed = [], []\n"
          "    for r in (p.get('rules') or []):\n"
          "      fp = rdir / f\"dg-{r['app']}.md\"\n"
          "      fp.write_text(f\"<!-- delivery-gate:managed app={r['app']} -->\\n\", encoding='utf-8')\n"
          "      written.append(f\".custom/rules/dg-{r['app']}.md\")\n"
          "    for cur in sorted(rdir.glob('dg-*.md')):\n"
          "      if cur.stem[3:] not in active:\n"
          "        cur.unlink()\n"
          "        removed.append(f'.custom/rules/{cur.name}')\n"
          "    res = {'ok': True, 'written': written, 'removed': removed}\n"
          "  else: res = {'ok': True}\n"
          "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
      ).encode("utf-8")
      mp.write_bytes(script)
      mf = json.loads(jp.read_text("utf-8"))
      mf["guard"] = {"protected_paths": [".custom/rules/dg-*.md"]}
      mf["files"]["main.py"] = _sha(script)
      mb = _jb(mf)
      jp.write_bytes(mb)
      trust.set_readonly(mp, executable=True)
      trust.set_readonly(jp)
      trust.update_apps_lock(home, lambda d: d["apps"]["custom-harness"].__setitem__("files", {"app.json": _sha(mb), "main.py": _sha(script)}))

      cfg_file = repo / ".delivery-gate" / "config.json"
      cfg_file.write_text(json.dumps({
          "version": 3, "kind": "repo", "repo": "acme/example",
          "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}},
      }), encoding="utf-8")
      env = cli_env.CliEnv(state_dir, home)
      r1 = rules_sync.sync_project_rules(repo, env=env)
      self.assertEqual(r1["pruned"], [])

      cfg_file.write_text(json.dumps({
          "version": 3, "kind": "repo", "repo": "acme/example",
          "apps": {"ws": {"app": "local-worktree", "enabled": False}, "forge": {"app": "github"}},
      }), encoding="utf-8")
      r2 = rules_sync.sync_project_rules(repo, env=env)
      self.assertEqual(r2["pruned"], [".custom/rules/dg-local-worktree.md"])


if __name__ == "__main__":
  unittest.main()
