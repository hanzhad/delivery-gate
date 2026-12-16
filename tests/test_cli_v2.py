"""Tests for runtime.cli_env and runtime.cli v2 commands, --json, deliver, and guard."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from core import __version__, config as cfg_mod, ports as port_mod
from core.models import GateReceipt
from core.state_store import StateStore
from runtime import cli, cli_env, marketplace as mkt, trust


def _sha(b: bytes) -> str:
  return hashlib.sha256(b).hexdigest()


def _jb(obj: object) -> bytes:
  return json.dumps(obj, sort_keys=True).encode("utf-8")


class _FakeResp:
  def __init__(self, data: bytes) -> None:
    self._d = data

  def read(self) -> bytes:
    return self._d

  def __enter__(self) -> "_FakeResp":
    return self

  def __exit__(self, *_a: object) -> None:
    return None


FAKE_APP_PY = r"""import json, os, sys
_find_n = 0
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  rid, m, p = req["id"], req["method"], req.get("params") or {}
  if m == "initialize":
    res = {"name": "__APP__", "version": "1.0.0", "provides": __PROVIDES__, "protected_path_globs": [".github/workflows/**"], "actions": {"run": {"read_only": True, "mutating": False, "description": "check"}}}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True)
    break
  elif m == "harness.install":
    res = {"ok": True, "installed": ["hooks.json"]}
  elif m == "harness.check":
    res = {"ok": True, "message": "clean"}
  elif m == "guard.eval":
    toks = [str(x).lower() for x in (p.get("tokens") or ())]
    if len(toks) >= 3 and toks[:3] == ["gh", "pr", "merge"]:
      res = {"decision": {"action": "deny", "reason": "app guard: gh pr merge forbidden"}}
    else:
      res = {"decision": None}
  elif m == "workspace.acquire":
    res = {"workspace_id": "slot-1", "kind": "dev-slots", "project_root": p["project_root"], "branch": p.get("branch", "feat/t1"), "holder": p["holder"], "state": "active", "created_at": "2026-01-01T00:00:00Z", "session_sha256": "a" * 64}
  elif m == "workspace.status":
    res = {"workspaces": [{"workspace_id": "slot-1", "kind": "dev-slots", "project_root": p["project_root"], "branch": "feat/t1", "holder": "sess-1", "state": "active", "created_at": "2026-01-01T00:00:00Z", "session_sha256": "a" * 64}]}
  elif m == "workspace.exec":
    cmd = p.get("command") or []
    out = "sha1\n" if "rev-parse" in cmd else ""
    res = {"exit_code": 0, "stdout": out, "stderr": ""}
  elif m == "workspace.fs_diff":
    res = {"diff": "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a=1\n+a=2\n"}
  elif m in ("workspace.park", "workspace.release"):
    res = {"workspace_id": p["workspace_id"], "kind": "dev-slots", "project_root": p["project_root"], "branch": "feat/t1", "holder": p["holder"], "state": "parked" if m.endswith("park") else "released", "created_at": "2026-01-01T00:00:00Z"}
  elif m == "workspace.verify_session_lease":
    res = {"valid": True}
  elif m == "forge.ensure_remote_branch":
    res = {"branch": p["branch"]}
  elif m == "forge.find_open_prs_by_head":
    _find_n += 1
    if _find_n == 1:
      res = {"prs": []}
    else:
      res = {"prs": [{"number": 42, "repo": p["repo"], "url": "https://example.test/pr/42", "head_ref": p["head_ref"], "head_sha": "sha1", "base_ref": "main", "base_sha": "base1", "state": "OPEN", "is_draft": False, "mergeable": "MERGEABLE", "merge_state_status": "CLEAN", "author": "worker", "body": "<!-- EXECUTORS:START -->\n- worker\n<!-- EXECUTORS:END -->", "changed_files": [{"path": "app.py", "additions": 1, "deletions": 1}], "checks": [], "reviews": [], "comments": []}]}
  elif m == "forge.fetch_pr_snapshot":
    res = {"number": p["pr_number"], "repo": p["repo"], "url": "https://example.test/pr/42", "head_ref": "feat/t1", "head_sha": "sha1", "base_ref": "main", "base_sha": "base1", "state": "OPEN", "is_draft": False, "mergeable": "MERGEABLE", "merge_state_status": "CLEAN", "author": "worker", "body": "<!-- EXECUTORS:START -->\n- worker\n<!-- EXECUTORS:END -->", "changed_files": [{"path": "app.py", "additions": 1, "deletions": 1}], "checks": [], "reviews": [], "comments": []}
  elif m == "forge.compare_commits":
    res = {"files": [{"path": "app.py", "additions": 1, "deletions": 1}]}
  elif m == "forge.current_actor":
    res = {"actor": "owner"}
  elif m == "forge.squash_merge":
    res = {"merged": True, "sha": "merge1", "message": "merged"}
  elif m == "tracker.extract_refs":
    res = {"refs": []}
  elif m == "reviewer.evaluate":
    res = {"status": "CLEAN", "reason": "ok", "findings": [], "details": {}}
  elif m == "reviewer.health":
    res = {"ext_rev": {"registered": True, "enabled": True, "paused": False}}
  elif m == "action.describe":
    res = {"actions": {"run": {"read_only": True, "mutating": False, "description": "check"}}}
  elif m == "action.run":
    res = {"decision": "pass", "reason": "clean"}
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
"""


def _install_fake_app(home: Path, name: str, provides: list[str], *, aliases: list[str] = ()) -> None:
  app_dir = home / "apps" / name
  app_dir.mkdir(parents=True, exist_ok=True)
  script = FAKE_APP_PY.replace("__APP__", name).replace("__PROVIDES__", json.dumps(provides)).encode("utf-8")
  manifest = _jb({
      "schema": 1,
      "api_version": 1,
      "name": name,
      "version": "1.0.0",
      "aliases": list(aliases),
      "provides": provides,
      "summary": f"Fake {name}",
      "entrypoint": "main.py",
      "files": {"main.py": _sha(script)},
      "actions": {"run": {"read_only": True, "mutating": False, "description": "check"}} if "hooks" in provides else {},
  })
  (app_dir / "main.py").write_bytes(script)
  (app_dir / "app.json").write_bytes(manifest)
  fmap = {"app.json": _sha(manifest), "main.py": _sha(script)}
  trust.set_readonly(app_dir / "main.py", executable=True)
  trust.set_readonly(app_dir / "app.json")
  trust.update_apps_lock(
      home,
      lambda d: d["apps"].__setitem__(
          name,
          {
              "version": "1.0.0",
              "api_version": 1,
              "source": "official",
              "source_url": trust.OFFICIAL_INDEX_URL,
              "kind": "script",
              "platform": mkt.current_platform(),
              "entrypoint": "main.py",
              "files": fmap,
              "installed_at": "2026-01-01T00:00:00Z",
          },
      ),
  )


def _official_routes() -> dict[str, bytes]:
  base = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/"
  apps_meta = {}
  routes: dict[str, bytes] = {}
  specs = (
      ("dev-slots", ["workspace", "guard"], ["agent-devcontainers"]),
      ("github", ["forge", "tracker", "guard"], ["github-issues"]),
      ("antigravity", ["harness"], []),
  )
  for name, provs, aliases in specs:
    code = FAKE_APP_PY.replace("__APP__", name).replace("__PROVIDES__", json.dumps(provs)).encode("utf-8")
    mf = _jb({
        "schema": 1,
        "api_version": 1,
        "name": name,
        "version": "1.0.0",
        "aliases": aliases,
        "provides": provs,
        "summary": f"Official {name}",
        "entrypoint": "main.py",
        "files": {"main.py": _sha(code)},
    })
    routes[base + f"apps/{name}/app.json"] = mf
    routes[base + f"apps/{name}/main.py"] = code
    apps_meta[name] = {
        "version": "1.0.0",
        "aliases": aliases,
        "provides": provs,
        "summary": f"Official {name}",
        "manifest_url": base + f"apps/{name}/app.json",
        "manifest_sha256": _sha(mf),
    }
  preset = _jb({"gates": {"pr_gate_required": True}})
  routes[base + "presets/python-std.json"] = preset
  routes[base + "index.json"] = _jb({
      "schema": 1,
      "apps": apps_meta,
      "presets": {
          "python-std": {
              "version": "1.0.0",
              "url": base + "presets/python-std.json",
              "sha256": _sha(preset),
              "requires_apps": ["dev-slots", "github"],
          }
      },
      "default_presets": ["python-std"],
  })
  return routes


def _run_cli(argv: list[str], *, env: dict[str, str] | None = None, stdin_text: str = "") -> tuple[int, str, str]:
  out, err = io.StringIO(), io.StringIO()
  old_stdin = sys.stdin
  try:
    sys.stdin = io.StringIO(stdin_text)
    with mock.patch.dict(os.environ, env or {}, clear=False):
      with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
  finally:
    sys.stdin = old_stdin
  return rc, out.getvalue(), err.getvalue()


class CliV2Tests(unittest.TestCase):
  def test_json_flags_conflicts_and_invalid_args(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      env = {"DELIVERY_GATE_HOME": tmp, "PR_GATE_STATE_DIR": str(Path(tmp) / "state")}
      for argv in (["--json", "preset", "list"], ["preset", "list", "--json"], ["preset", "list", "--json", "--format", "json"]):
        rc, out, err = _run_cli(argv, env=env)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), {"ok": True, "presets": []})

      for bad in (["preset", "list", "--json", "--format", "text"], ["--format=ndjson", "doctor", "--json"]):
        rc, out, _err = _run_cli(bad, env=env)
        self.assertEqual(rc, 2)
        pay = json.loads(out)
        self.assertFalse(pay["ok"])
        self.assertEqual(pay["code"], "INVALID_ARGS")

      for inv in (["setup", "--bogus", "--json"], ["app", "source", "add", "--json"], ["doctor", "--bad", "--format", "json"], ["42", "--bogus", "--json"]):
        rc, out, err = _run_cli(inv, env=env)
        self.assertEqual(rc, 2, inv)
        self.assertEqual(err, "")
        pay = json.loads(out)
        self.assertFalse(pay["ok"])
        self.assertEqual(pay["code"], "INVALID_ARGS")

  def test_cli_env_resolution_preset_and_build_runtime_adapters(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      ce = cli_env.resolve_cli_env({
          "DELIVERY_GATE_HOME": str(home),
          "PR_GATE_STATE_DIR": str(root / "st"),
      })
      self.assertEqual(ce.home_dir, home)
      self.assertEqual(ce.state_dir, root / "st")

      _install_fake_app(home, "dev-slots", ["workspace", "guard"], aliases=["agent-devcontainers"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"], aliases=["github-issues"])
      _install_fake_app(home, "ext-rev", ["reviewer"])
      _install_fake_app(home, "self-review", ["hooks"])

      p_file = root / "p.json"
      p_file.write_text(json.dumps({"gates": {"pr_gate_required": True}}), encoding="utf-8")
      mkt.preset_import(home, p_file, name="local-team")
      self.assertEqual(cli_env.load_preset(ce, "local", "local-team"), {"gates": {"pr_gate_required": True}})

      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers"},
          "forge": {"kind": "github", "repo": "acme/example", "protect_workflows": False},
          "trackers": [{"kind": "github-issues"}],
          "gates": {"reviewers": [{"kind": "check-run", "options": {"names": ["ci"]}}, {"kind": "human-approval"}, {"kind": "ext-rev"}]},
          "hooks": [{"app": "self-review", "action": "run", "stage": "gate_evaluate", "when": "before", "mode": "sync"}],
          "presets": [{"app": "local", "name": "local-team"}],
      }), encoding="utf-8")
      cfg = cfg_mod.load_config(repo, preset_loader=lambda a, n: cli_env.load_preset(ce, a, n))
      adapters = cli_env.build_runtime_adapters(cfg, ce)
      try:
        self.assertIsInstance(adapters.workspace, port_mod.WorkspacePort)
        self.assertIsInstance(adapters.forge, port_mod.ForgePort)
        self.assertEqual(len(adapters.trackers), 1)
        self.assertIsInstance(adapters.trackers[0], port_mod.TrackerPort)
        self.assertEqual(len(adapters.reviewers), 3)
        self.assertEqual(adapters.protected_path_globs, ())
        health = adapters.collect_reviewer_health(cfg)
        self.assertTrue(health["ext_rev"]["registered"])
        hook_fn = adapters.action_resolver("self-review", "run")
        self.assertTrue(hook_fn.read_only)
      finally:
        adapters.close()

  def test_v2_subcommands_setup_doctor_upgrade_app_preset_init(self) -> None:
    routes = _official_routes()

    def _urlopen(req, timeout=30.0):
      url = req.full_url if hasattr(req, "full_url") else str(req)
      if url == mkt.CORE_RELEASE_API:
        return _FakeResp(_jb({"tag_name": "v9.9.9", "assets": []}))
      if url not in routes:
        raise RuntimeError(f"404 {url}")
      return _FakeResp(routes[url])

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      repo.mkdir()
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}

      with mock.patch("runtime.marketplace.ur.urlopen", side_effect=_urlopen):
        rc, out, _ = _run_cli(["setup", "--harness", "antigravity", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertTrue(json.loads(out)["ok"])

        rc, out, _ = _run_cli(["init", "--project-root", str(repo), "--repo", "acme/example", "--workspace", "dev-slots", "--preset", "official/python-std", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["config"]["forge"]["repo"], "acme/example")

        rc, out, _ = _run_cli(["app", "search", "slots", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual([a["name"] for a in json.loads(out)["apps"]], ["dev-slots"])

        rc, out, _ = _run_cli(["app", "info", "agent-devcontainers", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["app"]["name"], "dev-slots")

        rc, out, _ = _run_cli(["app", "list", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertIn("dev-slots", [a["name"] for a in json.loads(out)["apps"]])

        rc, out, _ = _run_cli(["app", "update", "dev-slots", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["updated"][0]["name"], "dev-slots")

        rc, out, _ = _run_cli(["app", "remove", "antigravity", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["removed"], "antigravity")
        rc, out, _ = _run_cli(["app", "install", "antigravity", "--json"], env=env)
        self.assertEqual(rc, 0, out)

        rc, out, _ = _run_cli(["upgrade", "--check", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertTrue(json.loads(out)["update_available"])

      # Preset import / list / export
      imp_file = root / "team.json"
      imp_file.write_text(json.dumps({"gates": {"task_required": True}}), encoding="utf-8")
      rc, out, _ = _run_cli(["preset", "import", str(imp_file), "--name", "team", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["preset"]["ref"], "local/team")

      exp_file = root / "exp.json"
      rc, out, _ = _run_cli(["preset", "export", "local/team", "-o", str(exp_file), "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(exp_file.read_text("utf-8")), {"gates": {"task_required": True}})

      # Sources add / list / remove
      rc, out, _ = _run_cli(["app", "source", "add", "acme/private-apps", "--name", "priv", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      rc, out, _ = _run_cli(["app", "source", "list", "--json"], env=env)
      self.assertEqual(json.loads(out)["sources"][0]["name"], "priv")
      rc, out, _ = _run_cli(["app", "source", "remove", "priv", "--json"], env=env)
      self.assertEqual(rc, 0, out)

      # Doctor pass then fail after tamper
      (home / "bin").mkdir(parents=True, exist_ok=True)
      (home / "bin" / ("delivery-gate.exe" if os.name == "nt" else "delivery-gate")).write_bytes(b"bin")
      with mock.patch("runtime.marketplace._gh_ok", return_value=True):
        rc, out, _ = _run_cli(["doctor", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertTrue(json.loads(out)["ok"])

        tampered = home / "apps" / "dev-slots" / "main.py"
        trust.clear_readonly(tampered)
        tampered.write_text("tampered\n", encoding="utf-8")
        rc, out, _ = _run_cli(["doctor", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["ok"])

  def test_deliver_ndjson_subagent_callback_loop(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "dev-slots", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "dev-slots"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
          "gates": {"merge_policy": "auto", "pr_gate_required": True, "ci_required": False, "linter_required": False, "task_required": False, "test_agent_required": False, "reviewers": []},
      }), encoding="utf-8")

      # Bidirectional pipes for deliver stdin/stdout
      r_in, w_in = os.pipe()
      r_out, w_out = os.pipe()
      in_r = os.fdopen(r_in, "r", encoding="utf-8")
      in_w = os.fdopen(w_in, "w", encoding="utf-8")
      out_r = os.fdopen(r_out, "r", encoding="utf-8")
      out_w = os.fdopen(w_out, "w", encoding="utf-8")

      seen_reqs: list[dict] = []
      final_frames: list[dict] = []

      def _caller() -> None:
        in_w.write(json.dumps({"project_root": str(repo), "task_id": "t1", "branch": "feat/t1", "title": "Task 1", "skip_test_writer": True, "watch_poll_interval": 0.0}) + "\n")
        in_w.flush()
        for line in out_r:
          msg = json.loads(line)
          if msg.get("method") == "subagent.run":
            seen_reqs.append(msg)
            in_w.write(json.dumps({"api_version": 1, "id": msg["id"], "ok": True, "result": {"output": "PR #42 ready"}}) + "\n")
            in_w.flush()
          elif msg.get("type") == "result":
            final_frames.append(msg)
            break
        in_w.close()
        out_r.close()

      th = threading.Thread(target=_caller, daemon=True)
      th.start()
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      old_in, old_out = sys.stdin, sys.stdout
      try:
        sys.stdin, sys.stdout = in_r, out_w
        with mock.patch.dict(os.environ, env, clear=False):
          rc = cli.main(["deliver", "--json"])
      finally:
        out_w.flush()
        out_w.close()
        in_r.close()
        sys.stdin, sys.stdout = old_in, old_out
      th.join(timeout=10)

      self.assertEqual(rc, 0, final_frames)
      self.assertGreaterEqual(len(seen_reqs), 1)
      self.assertEqual(seen_reqs[0]["method"], "subagent.run")
      self.assertEqual(len(final_frames), 1)
      self.assertTrue(final_frames[0]["ok"])
      self.assertEqual(final_frames[0]["result"]["waves"], [["t1"]])
      self.assertEqual(final_frames[0]["result"]["results"][0]["status"], "MERGED")

  def test_guard_check_and_stop_stdin_json(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      st_dir = root / "st"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "dev-slots", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "dev-slots"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir)}

      # Layer A outside repo: $DELIVERY_GATE_HOME/** write denied, state/worktrees allowed, trust CLI asks
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({"tool_name": "write_file", "args": {"TargetFile": str(home / "apps.lock.json")}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "deny")

      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({"tool_name": "write_file", "args": {"TargetFile": str(home / "state" / "worktrees" / "wt1" / "f.py")}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "allow")

      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({"tool_name": "run_command", "args": {"CommandLine": "delivery-gate app install dev-slots"}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "force_ask")

      # Layer B inside repo: fake github app guard.eval denies gh pr merge; gate_merge requires OK receipt
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({"project_root": str(repo), "toolCall": {"name": "run_command", "args": {"CommandLine": "gh pr merge 42"}}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "deny")

      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({"project_root": str(repo), "toolCall": {"name": "gate_merge", "args": {"repo": "acme/example", "pr": 42, "expected_head_sha": "sha1"}}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "force_ask")

      StateStore(st_dir).save_receipt(GateReceipt(schema=1, allow_release=True, status="OK", repo="acme/example", pr=42, head_sha="sha1", base_ref="main"))
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({"project_root": str(repo), "toolCall": {"name": "gate_merge", "args": {"repo": "acme/example", "pr": 42, "expected_head_sha": "sha1"}}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "allow")

      # guard stop retries 3 times on active lease, then allows on 4th
      stop_pay = json.dumps({"project_root": str(repo), "session_id": "sess-1", "head_sha": "sha1"})
      for _ in range(3):
        rc, out, _ = _run_cli(["guard", "stop", "--stdin-json", "--json"], env=env, stdin_text=stop_pay)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["decision"], "continue")
      rc, out, _ = _run_cli(["guard", "stop", "--stdin-json", "--json"], env=env, stdin_text=stop_pay)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "allow")

  def test_guard_check_denies_forge_protected_path_globs(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "dev-slots", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "dev-slots"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}

      pay = json.dumps({
          "project_root": str(repo),
          "tool_name": "write_file",
          "args": {"TargetFile": str(repo / ".github" / "workflows" / "ci.yml")},
      })
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay)
      self.assertEqual(rc, 0, out)
      res = json.loads(out)
      self.assertEqual(res["decision"], "deny")
      self.assertIn(".github/workflows", res["reason"])

  def test_guard_stdin_json_defaults_to_json_and_respects_format(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}

      rc, out, _ = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=json.dumps({"tool_name": "write_file", "args": {"TargetFile": str(home / "apps.lock.json")}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "deny")

      rc, out, _ = _run_cli(["guard", "stop", "--stdin-json"], env=env, stdin_text=json.dumps({"session_id": "sess-1", "head_sha": "sha1", "events": []}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "allow")

      rc, out, err = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text="{bad")
      self.assertEqual(rc, 1, out)
      self.assertEqual(err, "")
      err_pay = json.loads(out)
      self.assertFalse(err_pay["ok"])
      self.assertEqual(err_pay["code"], "INVALID_JSON")

      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--format", "text"], env=env, stdin_text=json.dumps({"tool_name": "write_file", "args": {"TargetFile": str(home / "apps.lock.json")}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(out.strip(), "deny")

      rc, out, _ = _run_cli(["--format", "text", "guard", "stop", "--stdin-json"], env=env, stdin_text=json.dumps({"session_id": "sess-1", "head_sha": "sha1", "events": []}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(out.strip(), "allow")

  def test_workspace_and_staging_close_app_host(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "dev-slots", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "dev-slots"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      orig_close = cli_env.RuntimeAdapters.close

      with mock.patch.object(cli_env.RuntimeAdapters, "close", autospec=True, side_effect=orig_close) as close_spy:
        rc, out, _ = _run_cli(["workspace", "status", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(close_spy.call_count, 1)

        close_spy.reset_mock()
        rc, out, _ = _run_cli(["workspace", "run", "--project-root", str(repo), "--slot", "slot-1", "--json"], env=env)
        self.assertEqual(rc, 1, out)
        self.assertEqual(close_spy.call_count, 1)

        close_spy.reset_mock()
        rc, out, _ = _run_cli(["staging", "check", "feat/t1", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(close_spy.call_count, 1)

        close_spy.reset_mock()
        with mock.patch.object(cli.ge, "check_staging", side_effect=RuntimeError("boom")):
          rc, out, _ = _run_cli(["staging", "check", "feat/t1", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 1, out)
        self.assertEqual(close_spy.call_count, 1)

        close_spy.reset_mock()
        rc, out, _ = _run_cli(["config", "get", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(close_spy.call_count, 1)

        close_spy.reset_mock()
        with mock.patch.object(cli_env.RuntimeAdapters, "collect_reviewer_health", side_effect=ValueError("boom")):
          rc, out, _ = _run_cli(["config", "get", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 1, out)
        self.assertEqual(close_spy.call_count, 1)


  def test_gate2_regressions_blocked_infra_invalid_args_and_triage(self) -> None:
    from core.delivery_engine import DeliveryReport, TaskDeliveryResult, TriageOutcome
    from core.models import TaskNode
    with tempfile.TemporaryDirectory() as tmp:
      root, home, st = Path(tmp) / "repo", Path(tmp) / "home", Path(tmp) / "state"
      (root / ".delivery-gate").mkdir(parents=True)
      (root / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2, "kind": "repo",
          "workspace": {"kind": "dev-slots"},
          "forge": {"kind": "github", "repo": "acme/app", "default_branch": "main"},
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st), "DELIVERY_GATE_OFFLINE": "1"}
      rc_pr, out_pr, _ = _run_cli(["42", "--project-root", str(root), "--json"], env=env)
      self.assertEqual(rc_pr, 7, out_pr)
      self.assertEqual(json.loads(out_pr)["status"], "BLOCKED_INFRA")

      rc_st, out_st, _ = _run_cli(["staging", "check", "feat/x", "--project-root", str(root), "--json"], env=env)
      self.assertEqual(rc_st, 7, out_st)
      self.assertEqual(json.loads(out_st)["code"], "BLOCKED_INFRA")

      for argv in (["config", "get", "--json", "--bogus-flag"], ["override", "add", "--json", "--bogus-flag"]):
        rc_bad, out_bad, err_bad = _run_cli(argv, env=env)
        self.assertEqual(rc_bad, 2, err_bad)
        self.assertEqual(json.loads(out_bad)["code"], "INVALID_ARGS")

      _install_fake_app(home, "dev-slots", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      (root / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2, "kind": "repo",
          "workspace": {"kind": "dev-slots"},
          "forge": {"kind": "github", "repo": "acme/app", "default_branch": "main"},
      }), encoding="utf-8")
      triage_obj = TriageOutcome(decision="split", split_tasks=(TaskNode("T1a", "part a", "feat/a"),), justification="too big")
      rep = DeliveryReport(ok=False, results=(TaskDeliveryResult("T1", "feat/t1", "SLICE_TOO_LARGE", triage=triage_obj),), waves=(("T1",),))
      req = json.dumps({"api_version": 1, "project_root": str(root), "task": {"task_id": "T1", "branch": "feat/t1"}}) + "\n"
      env.pop("DELIVERY_GATE_OFFLINE", None)
      with mock.patch("core.delivery_engine.DeliveryEngine.deliver_plan", return_value=rep):
        rc_del, out_del, err_del = _run_cli(["deliver", "--json"], env=env, stdin_text=req)
      self.assertEqual(rc_del, 1, err_del)
      res_row = json.loads(out_del)["result"]["results"][0]
      self.assertEqual(res_row["triage"]["decision"], "split")
      self.assertEqual(res_row["triage"]["split_tasks"][0]["task_id"], "T1a")


  def test_cli_cwd_walkup_combined_flags_and_repo_mismatch(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "custom" / "my-repo"
      sub = repo / "a" / "b"
      sub.mkdir(parents=True)
      cfg_mod.write_config(
          repo,
          {
              "version": 1,
              "workspace": {"kind": "local-worktree"},
              "forge": {"kind": "github", "repo": "acme/local", "default_branch": "main"},
          },
      )
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      fake_ws = mock.MagicMock()
      fake_ws.status.return_value = []
      fake_reg = cli_env.RuntimeAdapters(workspace=fake_ws)

      with mock.patch.object(cli, "build_adapters", lambda _c, _e, **_k: fake_reg):
        # Works from repo root without --project-root.
        prev = Path.cwd()
        try:
          os.chdir(repo)
          rc, out, _ = _run_cli(["config", "get", "--json"], env=env)
          self.assertEqual(rc, 0, out)
          self.assertEqual(json.loads(out)["config"]["forge"]["repo"], "acme/local")

          # Works from nested subdirectory without --project-root.
          os.chdir(sub)
          rc, out, _ = _run_cli(["config", "get", "--json"], env=env)
          self.assertEqual(rc, 0, out)
          self.assertEqual(json.loads(out)["config"]["forge"]["repo"], "acme/local")

          rc, out, _ = _run_cli(["workspace", "status", "--json"], env=env)
          self.assertEqual(rc, 0, out)
          self.assertTrue(json.loads(out)["ok"])

          # Mismatched --repo against cwd -> CONFIG_ERROR.
          rc, out, _ = _run_cli(["config", "get", "--repo", "acme/other", "--json"], env=env)
          self.assertEqual(rc, 1)
          self.assertEqual(json.loads(out)["code"], "CONFIG_ERROR")
          self.assertIn("project_root required", json.loads(out)["error"])
        finally:
          os.chdir(prev)

        # Works with --project-root and --repo together from outside the repo.
        rc, out, _ = _run_cli(["config", "get", "--project-root", str(repo), "--repo", "acme/local", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["config"]["forge"]["repo"], "acme/local")

        rc, out, _ = _run_cli(["workspace", "status", "--project-root", str(repo), "--repo", "acme/local", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertTrue(json.loads(out)["ok"])

if __name__ == "__main__":
  unittest.main()
