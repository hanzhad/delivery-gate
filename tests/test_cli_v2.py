"""Tests for runtime.cli_env and runtime.cli v2 commands, --json, and guard."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import __version__, config as cfg_mod, ports as port_mod
from core.models import GateReceipt
from core.state_store import StateStore
from runtime import cli, cli_env, marketplace as mkt, trust
from tests._helpers import FAKE_APP_PY, install_fake_app as _install_fake_app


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


def _official_routes() -> dict[str, bytes]:
  base = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/"
  apps_meta = {}
  routes: dict[str, bytes] = {}
  specs = (
      ("agent-devcontainers-orchestrator", ["workspace", "guard"], ["agent-devcontainers"]),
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
              "requires_apps": ["agent-devcontainers-orchestrator", "github"],
          }
      },
      "default_apps": ["agent-devcontainers-orchestrator", "github", "antigravity"],
      "default_harness": "antigravity",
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

      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"], aliases=["agent-devcontainers"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"], aliases=["github-issues"])
      _install_fake_app(home, "check-run", ["reviewer"])
      _install_fake_app(home, "human-approval", ["reviewer"])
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
          "forge": {"kind": "github", "repo": "acme/example"},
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
        self.assertEqual(adapters.protected_path_globs, (".github/workflows/**",))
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

        rc, out, _ = _run_cli(["init", "--project-root", str(repo), "--repo", "acme/example", "--workspace", "agent-devcontainers-orchestrator", "--forge", "github", "--preset", "official/python-std", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["config"]["forge"]["repo"], "acme/example")

        rc_no_ws, _, _ = _run_cli(["init", "--project-root", str(repo), "--repo", "acme/example", "--json"], env=env)
        self.assertEqual(rc_no_ws, 1)

        rc, out, _ = _run_cli(["app", "search", "orchestrator", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual([a["name"] for a in json.loads(out)["apps"]], ["agent-devcontainers-orchestrator"])

        rc, out, _ = _run_cli(["app", "info", "agent-devcontainers", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["app"]["name"], "agent-devcontainers-orchestrator")

        rc, out, _ = _run_cli(["app", "list", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertIn("agent-devcontainers-orchestrator", [a["name"] for a in json.loads(out)["apps"]])

        rc, out, _ = _run_cli(["app", "update", "agent-devcontainers-orchestrator", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["updated"][0]["name"], "agent-devcontainers-orchestrator")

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
      rc, out, _ = _run_cli(["app", "source", "add", "https://git.example.com/acme/private-apps", "--name", "priv", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      rc, out, _ = _run_cli(["app", "source", "list", "--json"], env=env)
      self.assertEqual(json.loads(out)["sources"][0]["name"], "priv")
      rc, out, _ = _run_cli(["app", "source", "remove", "priv", "--json"], env=env)
      self.assertEqual(rc, 0, out)

      # Doctor pass then fail after tamper
      (home / "bin").mkdir(parents=True, exist_ok=True)
      (home / "bin" / ("delivery-gate.exe" if os.name == "nt" else "delivery-gate")).write_bytes(b"bin")
      rc, out, _ = _run_cli(["doctor", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertTrue(json.loads(out)["ok"])

      tampered = home / "apps" / "agent-devcontainers-orchestrator" / "main.py"
      trust.clear_readonly(tampered)
      tampered.write_text("tampered\n", encoding="utf-8")
      rc, out, _ = _run_cli(["doctor", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 1)
      self.assertFalse(json.loads(out)["ok"])

  def test_guard_check_and_stop_stdin_json(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      st_dir = root / "st"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      _install_fake_app(
          home,
          "antigravity",
          ["harness"],
          guard={
              "mutating_tools": ["write_file"],
              "payload_mapping": {
                  "session_id_keys": ["conversationId", "sessionId"],
                  "tool_call": {"keys": ["toolCall"], "name_keys": ["name"], "args_keys": ["args"]},
              },
              "response_mapping": {"check": {"ask": "force_ask"}, "stop": {"deny": "continue"}},
          },
      )
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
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

      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({"tool_name": "run_command", "args": {"CommandLine": "delivery-gate app install agent-devcontainers-orchestrator"}}))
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

  def test_guard_check_allows_workflows_unless_guard_protected_paths_set(self) -> None:
    from core import gate_engine as ge
    from core.models import ChangedFile, CheckResult, PRSnapshot

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      _install_fake_app(home, "harness-x", ["harness"], guard={"mutating_tools": ["write_file"]})
      cfg_path = repo / ".delivery-gate" / "config.json"
      cfg_path.write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}

      pay = json.dumps({
          "project_root": str(repo),
          "tool_name": "write_file",
          "args": {"TargetFile": str(repo / ".github" / "workflows" / "ci.yml")},
      })
      # forge.initialize protected_path_globs alone does not block editing workflows in guard check.
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "allow")

      # PR gate still enforces NEEDS_OWNER via protect_workflows / forge.protected_path_globs.
      ce = cli_env.resolve_cli_env(env)
      cfg = cfg_mod.load_config(repo)
      adapters = cli_env.build_runtime_adapters(cfg, ce)
      try:
        self.assertEqual(adapters.protected_path_globs, (".github/workflows/**",))
        snap = PRSnapshot(
            repo="acme/example",
            number=42,
            state="OPEN",
            is_draft=False,
            mergeable="MERGEABLE",
            head_ref="feat/wf",
            head_sha="a" * 40,
            base_ref="main",
            base_sha="b" * 40,
            title="wf",
            body="<!-- EXECUTORS:START -->\n- w\n<!-- EXECUTORS:END -->",
            author="worker",
            changed_files=(ChangedFile(".github/workflows/ci.yml", 1, 0, 10),),
            checks=(CheckResult("ci", "completed", "success"), CheckResult("lint", "completed", "success")),
        )
        verdict = ge.decide_pr_gate(snap, cfg, forge=adapters.forge, state=StateStore(ce.state_dir), read_only=True)
        self.assertEqual((verdict.exit_code, verdict.status), (5, "NEEDS_OWNER"))
        self.assertIn("protected_paths", verdict.details.get("owner_causes", ()))
      finally:
        adapters.close()

      # Explicit forge.options.guard_protected_paths denies via guard check.
      cfg_path.write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main", "guard_protected_paths": [".github/workflows/**"]},
      }), encoding="utf-8")
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay)
      self.assertEqual(rc, 0, out)
      res = json.loads(out)
      self.assertEqual(res["decision"], "deny")
      self.assertIn(".github/workflows", res["reason"])

      # Explicit gates.protected_path_globs also denies via guard check.
      cfg_path.write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
          "gates": {"protected_path_globs": [".github/workflows/**"]},
      }), encoding="utf-8")
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "deny")

  def test_guard_check_populates_writable_roots_from_workspace_status(self) -> None:
    from core.models import WorkspaceLease

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      wt_path = root / "custom-slots" / "slot-1"
      (repo / ".delivery-gate").mkdir(parents=True)
      wt_path.mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      _install_fake_app(home, "harness-x", ["harness"], guard={"mutating_tools": ["write_file"]})
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
          "gates": {"protected_path_globs": ["secrets/**"]},
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      fake_ws = mock.MagicMock()
      fake_ws.status.return_value = (
          WorkspaceLease("slot-1", repo, "sess-1", state="active", workspace_path=wt_path),
      )
      fake_ws.guard_rules.return_value = ()
      fake_fg = mock.MagicMock()
      fake_fg.guard_rules.return_value = ()
      fake_reg = cli_env.RuntimeAdapters(workspace=fake_ws, forge=fake_fg)

      with mock.patch("runtime.cli_env.build_runtime_adapters", return_value=fake_reg):
        # Coordinator barrier blocks write inside workspace_path returned by workspace.status.
        rc, out, _ = _run_cli(
            ["guard", "check", "--stdin-json", "--json"],
            env=env,
            stdin_text=json.dumps({
                "project_root": str(repo),
                "session_id": "coord-1",
                "is_coordinator": True,
                "tool_name": "write_file",
                "args": {"TargetFile": str(wt_path / "src" / "a.py")},
            }),
        )
        self.assertEqual(rc, 0, out)
        res = json.loads(out)
        self.assertEqual(res["decision"], "deny")
        self.assertEqual(res["reason"], "coordinator barrier")

        # Worker write inside workspace_path still enforces protected_path_globs relative to workspace_path.
        rc, out, _ = _run_cli(
            ["guard", "check", "--stdin-json", "--json"],
            env=env,
            stdin_text=json.dumps({
                "project_root": str(repo),
                "session_id": "worker-1",
                "is_coordinator": False,
                "tool_name": "write_file",
                "args": {"TargetFile": str(wt_path / "secrets" / "k.txt")},
            }),
        )
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["decision"], "deny")

  def test_guard_stdin_json_defaults_to_json_and_respects_format(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      _install_fake_app(home, "harness-x", ["harness"], guard={"mutating_tools": ["write_file"]})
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
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 1,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      orig_close = cli_env.RuntimeAdapters.close

      with mock.patch.object(cli_env.RuntimeAdapters, "close", autospec=True, side_effect=orig_close) as close_spy:
        rc, out, _ = _run_cli(["workspace", "status", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(close_spy.call_count, 1)

        close_spy.reset_mock()
        rc, out, _ = _run_cli(["workspace", "run", "--project-root", str(repo), "--workspace-id", "slot-1", "--json"], env=env)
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


  def test_gate2_regressions_blocked_infra_and_invalid_args(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root, home, st = Path(tmp) / "repo", Path(tmp) / "home", Path(tmp) / "state"
      (root / ".delivery-gate").mkdir(parents=True)
      (root / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2, "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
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

  def test_local_app_register_remove_update_list_and_preset_update_cli(self) -> None:
    class _TtyStringIO(io.StringIO):
      def isatty(self) -> bool:
        return True

    def _run_tty(argv: list[str], *, env: dict[str, str], stdin_text: str) -> tuple[int, str, str]:
      out, err = io.StringIO(), io.StringIO()
      old_stdin = sys.stdin
      try:
        sys.stdin = _TtyStringIO(stdin_text)
        with mock.patch.dict(os.environ, env, clear=False):
          with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(argv)
      finally:
        sys.stdin = old_stdin
      return rc, out.getvalue(), err.getvalue()

    def _write_disk_app(app_dir: Path, *, name: str | None = "my-hook", summary: str = "Local hook") -> None:
      app_dir.mkdir(parents=True, exist_ok=True)
      code = FAKE_APP_PY.replace("__APP__", name or "my-hook").replace("__PROVIDES__", json.dumps(["hooks"])).encode("utf-8")
      mf: dict[str, object] = {
          "schema": 1,
          "api_version": 1,
          "provides": ["hooks"],
          "summary": summary,
          "entrypoint": "main.py",
          "actions": {"run": {"read_only": True, "mutating": False, "description": "check"}},
      }
      if name is not None:
        mf["name"] = name
      (app_dir / "main.py").write_bytes(code)
      (app_dir / "app.json").write_bytes(_jb(mf))

    routes = _official_routes()
    base = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/"
    priv_preset_v1 = _jb({"gates": {"ci_required": False}})
    priv_preset_v2 = _jb({"gates": {"ci_required": True}})
    priv_state = {"preset": priv_preset_v1, "ver": "1.0.0"}

    def _priv_runner(cmd, **_kw):
      idx = _jb({
          "schema": 1,
          "apps": {},
          "presets": {"team": {"version": priv_state["ver"], "url": "presets/team.json", "sha256": _sha(priv_state["preset"])}},
      })
      files = {"index.json": idx, "presets/team.json": priv_state["preset"]}
      if cmd[:2] == ["git", "archive"]:
        rel = cmd[-1]
        if rel not in files:
          return subprocess.CompletedProcess(cmd, 1, "", "unsupported")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
          ti = tarfile.TarInfo(rel)
          ti.size = len(files[rel])
          tf.addfile(ti, io.BytesIO(files[rel]))
        return subprocess.CompletedProcess(cmd, 0, buf.getvalue().decode("latin-1"), "")
      if cmd[:2] == ["git", "clone"]:
        dest = Path(cmd[-1])
        for rel, data in files.items():
          fp = dest / rel
          fp.parent.mkdir(parents=True, exist_ok=True)
          fp.write_bytes(data)
        return subprocess.CompletedProcess(cmd, 0, "", "")
      return subprocess.CompletedProcess(cmd, 1, "", "unsupported")

    def _urlopen(req, timeout=30.0):
      url = req.full_url if hasattr(req, "full_url") else str(req)
      if url not in routes:
        raise RuntimeError(f"404 {url}")
      return _FakeResp(routes[url])

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}

      # Empty app list in text mode.
      rc, out, _ = _run_cli(["app", "list"], env=env)
      self.assertEqual(rc, 0)
      self.assertEqual(out.strip(), "no apps installed")

      src = root / "local-hook-src"
      _write_disk_app(src, name="my-hook")

      # Non-TTY and --json without --confirm-owner fail closed with NEEDS_OWNER.
      rc, out, _ = _run_cli(["app", "register", str(src), "--json"], env=env)
      self.assertEqual(rc, 1)
      self.assertEqual(json.loads(out)["code"], "NEEDS_OWNER")
      rc, _, err = _run_cli(["app", "register", str(src)], env=env, stdin_text="y\n")
      self.assertEqual(rc, 1)
      self.assertIn("owner confirmation required", err)

      # Interactive TTY: N rejects, y accepts.
      rc, _, err = _run_tty(["app", "register", str(src)], env=env, stdin_text="N\n")
      self.assertEqual(rc, 1)
      self.assertIn("[y/N]:", err)
      rc, out, err = _run_tty(["app", "register", str(src)], env=env, stdin_text="y\n")
      self.assertEqual(rc, 0, err)
      self.assertIn("[y/N]:", err)
      self.assertEqual(out.strip(), "registered my-hook [local]")

      # --name and --force replace collision with installed official app.
      with mock.patch("runtime.marketplace.ur.urlopen", side_effect=_urlopen):
        rc, out, _ = _run_cli(["app", "install", "agent-devcontainers-orchestrator", "--json"], env=env)
        self.assertEqual(rc, 0, out)
      _write_disk_app(root / "override-ds", name=None, summary="Local agent-devcontainers-orchestrator")
      rc, out, _ = _run_cli(["app", "register", str(root / "override-ds"), "--name", "agent-devcontainers-orchestrator", "--confirm-owner", "--json"], env=env)
      self.assertEqual(rc, 1)
      self.assertEqual(json.loads(out)["code"], "EXISTS")
      rc, out, _ = _run_cli(["app", "register", str(root / "override-ds"), "--name", "agent-devcontainers-orchestrator", "--confirm-owner", "--force", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["app"]["source"], "local")

      # Re-install official github + private source app entry for app list source_type coverage.
      with mock.patch("runtime.marketplace.ur.urlopen", side_effect=_urlopen):
        self.assertEqual(_run_cli(["app", "install", "github", "--json"], env=env)[0], 0)
      _install_fake_app(home, "corp-tool", ["action"])
      trust.update_apps_lock(home, lambda d: d["apps"]["corp-tool"].__setitem__("source", "corp-src"))

      # Non-dict app.json does not crash app list.
      corp_mf = home / "apps" / "corp-tool" / "app.json"
      trust.clear_readonly(corp_mf)
      corp_mf.write_text("[]", encoding="utf-8")

      rc, out, _ = _run_cli(["app", "list", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      by_name = {a["name"]: a for a in json.loads(out)["apps"]}
      self.assertEqual(by_name["my-hook"]["source_type"], "local")
      self.assertEqual(by_name["github"]["source_type"], "official")
      self.assertEqual(by_name["corp-tool"]["source_type"], "private")

      rc, out_txt, _ = _run_cli(["app", "list"], env=env)
      self.assertEqual(rc, 0)
      self.assertIn("my-hook\t[local]\t", out_txt)
      self.assertIn("github\t[official]\t", out_txt)
      self.assertIn("corp-tool\t[corp-src]\t", out_txt)
      self.assertEqual(_run_cli(["app", "remove", "corp-tool", "--json"], env=env)[0], 0)

      # app update on named local app fails with CONFIG_ERROR; app update without args skips local apps.
      rc, out, _ = _run_cli(["app", "update", "my-hook", "--json"], env=env)
      self.assertEqual(rc, 1)
      up_err = json.loads(out)
      self.assertEqual(up_err["code"], "CONFIG_ERROR")
      self.assertIn("app register", up_err["error"])

      with mock.patch("runtime.marketplace.ur.urlopen", side_effect=_urlopen):
        rc, out, _ = _run_cli(["app", "update", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        up_pay = json.loads(out)
        self.assertEqual([a["name"] for a in up_pay["updated"]], ["github"])
        self.assertEqual(sorted(up_pay["skipped_local"]), ["agent-devcontainers-orchestrator", "my-hook"])

      # app remove on local app requires confirmation; remote app removes without --confirm-owner.
      rc, out, _ = _run_cli(["app", "remove", "my-hook", "--json"], env=env)
      self.assertEqual(rc, 1)
      self.assertEqual(json.loads(out)["code"], "NEEDS_OWNER")
      rc, _, err = _run_tty(["app", "remove", "my-hook"], env=env, stdin_text="n\n")
      self.assertEqual(rc, 1)
      self.assertIn("[y/N]:", err)
      rc, out, _ = _run_cli(["app", "remove", "my-hook", "--confirm-owner", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["removed"], "my-hook")
      rc, out, _ = _run_cli(["app", "remove", "github", "--json"], env=env)
      self.assertEqual(rc, 0, out)

      # preset update (official, private, offline, local/* rejection) without touching running apps.
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      mkt.source_add(home, "https://git.example.com/acme/priv-apps", name="corp-src")
      local_p = root / "loc.json"
      local_p.write_text('{"gates": {"ci_required": false}}', encoding="utf-8")
      mkt.preset_import(home, local_p, name="mine")

      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2,
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example"},
          "presets": [{"app": "official", "name": "python-std"}, {"app": "corp-src", "name": "team"}],
      }), encoding="utf-8")
      with mock.patch("runtime.marketplace.ur.urlopen", side_effect=_urlopen), mock.patch("runtime.marketplace.sp.run", side_effect=_priv_runner):
        # Seed official/python-std and corp-src/team in lockfile via ensure_apps_for_config.
        mkt.ensure_apps_for_config(home, json.loads((repo / ".delivery-gate" / "config.json").read_text("utf-8")))
        cfg_mod.load_config(repo, preset_loader=lambda a, n: cli_env.load_preset(cli_env.resolve_cli_env(env), a, n))

      apps_lock_before = trust.read_apps_lock(home)["apps"]
      new_py = _jb({"gates": {"pr_gate_required": True, "ci_required": True}})
      off_idx = json.loads(routes[base + "index.json"].decode("utf-8"))
      off_idx["presets"]["python-std"] = {"version": "2.0.0", "url": base + "presets/python-std.json", "sha256": _sha(new_py)}
      routes[base + "index.json"] = _jb(off_idx)
      routes[base + "presets/python-std.json"] = new_py
      priv_state["preset"], priv_state["ver"] = priv_preset_v2, "2.0.0"

      with mock.patch("runtime.marketplace.ur.urlopen", side_effect=_urlopen), mock.patch("runtime.marketplace.sp.run", side_effect=_priv_runner):
        rc, out, _ = _run_cli(["preset", "update", "python-std", "--source", "official", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["updated"][0]["ref"], "official/python-std")

        rc, out_txt, _ = _run_cli(["preset", "update", "team", "--source", "corp-src"], env=env)
        self.assertEqual(rc, 0, out_txt)
        self.assertEqual(out_txt.strip(), "corp-src/team\t2.0.0")

        rc, out, _ = _run_cli(["preset", "update", "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual([u["ref"] for u in json.loads(out)["updated"]], ["corp-src/team", "official/python-std"])
      self.assertEqual(trust.read_apps_lock(home)["apps"], apps_lock_before)

      rc, out, _ = _run_cli(["preset", "update", "local/mine", "--json"], env=env)
      self.assertEqual(rc, 1)
      self.assertEqual(json.loads(out)["code"], "CONFIG_ERROR")

      rc, out, _ = _run_cli(["preset", "update", "--offline", "--json"], env=env)
      self.assertEqual(rc, 7)
      self.assertEqual(json.loads(out)["code"], "BLOCKED_INFRA")

  def test_issue_42_end_to_end_local_hook_tamper_reregister_and_branch_clean(self) -> None:
    def _write_e2e_hook(src_dir: Path, *, tighten: bool) -> None:
      src_dir.mkdir(parents=True, exist_ok=True)
      if tighten:
        act_res = '{"decision": "tighten", "reason": "v2 hook active", "verdict": {"exit_code": 3, "status": "FIX_CONTRACT", "allow_admin": False, "reason": "v2 hook active", "details": {}}}'
      else:
        act_res = '{"decision": "continue", "reason": "v1 ok"}'
      code = (
          "import json, sys\n"
          "for line in sys.stdin:\n"
          "  if not line.strip(): continue\n"
          "  req = json.loads(line)\n"
          "  rid, m = req['id'], req['method']\n"
          "  if m == 'initialize':\n"
          "    res = {'name': 'local-hook', 'version': '1.0', 'provides': ['hooks'], 'actions': {'run': {'read_only': True, 'mutating': False}}}\n"
          "  elif m == 'action.run':\n"
          f"    res = {act_res}\n"
          "  elif m == 'shutdown':\n"
          "    print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True)\n"
          "    break\n"
          "  else:\n"
          "    res = {'ok': True}\n"
          "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
      ).encode("utf-8")
      (src_dir / "main.py").write_bytes(code)
      (src_dir / "app.json").write_bytes(_jb({
          "schema": 1, "api_version": 1, "name": "local-hook", "provides": ["hooks"],
          "entrypoint": "main.py", "actions": {"run": {"read_only": True, "mutating": False}},
      }))

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])

      # Local hook directory has NO git repo.
      hook_src = root / "plain-disk-hook"
      _write_e2e_hook(hook_src, tighten=False)
      self.assertFalse((hook_src / ".git").exists())

      rc, out, _ = _run_cli(["app", "register", str(hook_src), "--confirm-owner", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["app"]["source"], "local")

      repo = root / "work-repo"
      subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test User"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "config", "user.email", "user@example.com"], check=True, capture_output=True)
      (repo / ".delivery-gate").mkdir()
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
          "gates": {"pr_gate_required": True, "ci_required": False, "linter_required": False, "task_required": False, "reviewers": []},
          "hooks": [{"app": "local-hook", "action": "run", "stage": "gate_evaluate", "when": "before", "mode": "sync"}],
      }), encoding="utf-8")
      subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

      # Run local hook from .delivery-gate/config.json via pr-gate CLI.
      rc, out, _ = _run_cli(["42", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["status"], "OK")

      # Tampering registered file blocks execution on next run.
      reg_main = home / "apps" / "local-hook" / "main.py"
      trust.clear_readonly(reg_main)
      reg_main.write_text("print('tampered')\n", encoding="utf-8")
      rc, out, _ = _run_cli(["42", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 1)
      self.assertIn("sha256 mismatch", json.loads(out)["reason"])

      # Edit source and re-register with --confirm-owner: updated v2 hook executes.
      _write_e2e_hook(hook_src, tighten=True)
      rc, out, _ = _run_cli(["app", "register", str(hook_src), "--confirm-owner", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      rc, out, _ = _run_cli(["42", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 3, out)
      pay = json.loads(out)
      self.assertEqual(pay["status"], "FIX_CONTRACT")
      self.assertEqual(pay["reason"], "v2 hook active")

      # Branch switch and git clean in working repo leave registered local app operational.
      (repo / "scratch.txt").write_text("temp\n", encoding="utf-8")
      subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feature/clean-test"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "clean", "-ffdx"], check=True, capture_output=True)
      rc, out, _ = _run_cli(["42", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 3, out)
      self.assertEqual(json.loads(out)["reason"], "v2 hook active")

  def test_build_runtime_adapters_installs_check_run_and_human_approval_from_index(self) -> None:
    routes = _official_routes()
    base = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/"
    idx = json.loads(routes[base + "index.json"].decode("utf-8"))
    for rev_name in ("check-run", "human-approval"):
      code = FAKE_APP_PY.replace("__APP__", rev_name).replace("__PROVIDES__", json.dumps(["reviewer"])).encode("utf-8")
      mf = _jb({
          "schema": 1, "api_version": 1, "name": rev_name, "version": "1.0.0",
          "provides": ["reviewer"], "summary": f"Official {rev_name}",
          "entrypoint": "main.py", "files": {"main.py": _sha(code)},
      })
      routes[base + f"apps/{rev_name}/app.json"] = mf
      routes[base + f"apps/{rev_name}/main.py"] = code
      idx["apps"][rev_name] = {
          "version": "1.0.0", "provides": ["reviewer"], "summary": f"Official {rev_name}",
          "manifest_url": base + f"apps/{rev_name}/app.json", "manifest_sha256": _sha(mf),
      }
    routes[base + "index.json"] = _jb(idx)

    def _http_get(req, timeout=30.0):
      url = req.full_url if hasattr(req, "full_url") else str(req)
      if url not in routes:
        raise RuntimeError(f"404 {url}")
      return _FakeResp(routes[url])

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example"},
          "gates": {"reviewers": [{"kind": "check-run"}, {"kind": "human-approval"}]},
      }), encoding="utf-8")
      ce = cli_env.resolve_cli_env({"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")})
      cfg = cfg_mod.load_config(repo)
      adapters = cli_env.build_runtime_adapters(cfg, ce, http_get=_http_get)
      try:
        self.assertEqual(len(adapters.reviewers), 2)
        self.assertTrue((home / "apps" / "check-run").is_dir())
        self.assertTrue((home / "apps" / "human-approval").is_dir())
      finally:
        adapters.close()

  def test_stdio_reviewer_run_last_orders_needs_owner_after_findings(self) -> None:
    from core import gate_engine as ge
    from core.models import PRSnapshot

    rev_tpl = r"""import json, sys
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  rid, m = req["id"], req["method"]
  if m == "initialize":
    res = {"name": "__NAME__", "version": "1.0.0", "provides": ["reviewer"], "run_last": __RUN_LAST__}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True)
    break
  elif m == "reviewer.evaluate":
    res = {"status": "__STATUS__", "reason": "__REASON__"}
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
"""

    def _install_rev(home: Path, name: str, status: str, reason: str, run_last: bool) -> None:
      _install_fake_app(home, name, ["reviewer"])
      app_dir = home / "apps" / name
      main_p, man_p = app_dir / "main.py", app_dir / "app.json"
      trust.clear_readonly(main_p)
      trust.clear_readonly(man_p)
      script = (
          rev_tpl.replace("__NAME__", name)
          .replace("__RUN_LAST__", "True" if run_last else "False")
          .replace("__STATUS__", status)
          .replace("__REASON__", reason)
          .encode("utf-8")
      )
      main_p.write_bytes(script)
      man = json.loads(man_p.read_text("utf-8"))
      man["files"]["main.py"] = _sha(script)
      man_b = _jb(man)
      man_p.write_bytes(man_b)
      trust.set_readonly(main_p, executable=True)
      trust.set_readonly(man_p)
      trust.update_apps_lock(home, lambda d: d["apps"][name].__setitem__("files", {"app.json": _sha(man_b), "main.py": _sha(script)}))

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      _install_rev(home, "rev-owner", "NEEDS_OWNER", "needs owner", True)
      _install_rev(home, "rev-findings", "FINDINGS", "fix bug", False)
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example"},
          "gates": {
              "ci_required": False,
              "linter_required": False,
              "reviewers": [{"kind": "rev-owner"}, {"kind": "rev-findings"}],
          },
      }), encoding="utf-8")
      ce = cli_env.resolve_cli_env({"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")})
      cfg = cfg_mod.load_config(repo)
      adapters = cli_env.build_runtime_adapters(cfg, ce)
      try:
        self.assertTrue(adapters.reviewers[0].run_last)
        self.assertFalse(adapters.reviewers[1].run_last)
        pr = PRSnapshot(
            repo="acme/example", number=42, state="OPEN", is_draft=False, mergeable="MERGEABLE",
            head_ref="feat/t1", head_sha="a" * 40, base_ref="main", base_sha="b" * 40,
            title="t", body="", author="worker",
        )
        verdict = ge.decide_pr_gate(pr, cfg, forge=adapters.forge, state=StateStore(ce.state_dir), reviewers=adapters.reviewers)
        self.assertEqual((verdict.exit_code, verdict.status), (3, "FIX_FINDINGS"))
      finally:
        adapters.close()

  def test_stdio_reviewer_counts_toward_breaker_and_max_auto_review_rejections_cli(self) -> None:
    from core import gate_engine as ge
    from core.models import PRSnapshot

    rev_tpl = r"""import json, sys
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  rid, m = req["id"], req["method"]
  if m == "initialize":
    res = {"name": "__NAME__", "version": "1.0.0", "provides": ["reviewer"], "counts_toward_breaker": __CTB__}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True)
    break
  elif m == "reviewer.evaluate":
    res = {"status": "FINDINGS", "reason": "__NAME__ finding", "finding_commits": ["1" * 40, "2" * 40]}
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
"""
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      for name, ctb in (("rev-advisory", False), ("rev-breaker", True)):
        _install_fake_app(home, name, ["reviewer"])
        ad = home / "apps" / name
        mp, jp = ad / "main.py", ad / "app.json"
        trust.clear_readonly(mp); trust.clear_readonly(jp)
        sc = rev_tpl.replace("__NAME__", name).replace("__CTB__", "True" if ctb else "False").encode("utf-8")
        mp.write_bytes(sc)
        man = json.loads(jp.read_text("utf-8"))
        man["files"]["main.py"] = _sha(sc)
        mb = _jb(man)
        jp.write_bytes(mb)
        trust.set_readonly(mp, executable=True); trust.set_readonly(jp)
        trust.update_apps_lock(home, lambda d, _n=name, _mb=mb, _sc=sc: d["apps"][_n].__setitem__("files", {"app.json": _sha(_mb), "main.py": _sha(_sc)}))

      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      cfg_in = {
          "version": 2,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/example"},
          "gates": {"ci_required": False, "linter_required": False, "max_auto_review_rejections": 2, "reviewers": [{"kind": "rev-advisory"}]},
      }
      rc, out, _ = _run_cli(["config", "set", "--project-root", str(repo), "--stdin-json", "--json"], env=env, stdin_text=json.dumps(cfg_in))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["config"]["gates"]["max_review_rejections"], 2)

      ce = cli_env.resolve_cli_env(env)
      cfg = cfg_mod.load_config(repo, gate_key_aliases=cli_env.RUNTIME_GATE_KEY_ALIASES)
      adapters = cli_env.build_runtime_adapters(cfg, ce)
      try:
        self.assertFalse(adapters.reviewers[0].counts_toward_breaker)
        pr = PRSnapshot(
            repo="acme/example", number=42, state="OPEN", is_draft=False, mergeable="MERGEABLE",
            head_ref="feat/t1", head_sha="3" * 40, base_ref="main", base_sha="b" * 40,
            title="t", body="", author="worker",
        )
        v_adv = ge.decide_pr_gate(pr, cfg, forge=adapters.forge, state=StateStore(ce.state_dir), reviewers=adapters.reviewers)
        self.assertEqual((v_adv.exit_code, v_adv.status), (3, "FIX_FINDINGS"))
      finally:
        adapters.close()

      cfg_in["gates"]["reviewers"] = [{"kind": "rev-breaker"}]
      rc, out, _ = _run_cli(["config", "set", "--project-root", str(repo), "--stdin-json", "--json"], env=env, stdin_text=json.dumps(cfg_in))
      self.assertEqual(rc, 0, out)
      cfg2 = cfg_mod.load_config(repo, gate_key_aliases=cli_env.RUNTIME_GATE_KEY_ALIASES)
      adapters2 = cli_env.build_runtime_adapters(cfg2, ce)
      try:
        self.assertTrue(adapters2.reviewers[0].counts_toward_breaker)
        v_trip = ge.decide_pr_gate(pr, cfg2, forge=adapters2.forge, state=StateStore(ce.state_dir), reviewers=adapters2.reviewers)
        self.assertEqual((v_trip.exit_code, v_trip.status), (5, "CIRCUIT_BREAKER"))
        self.assertEqual(v_trip.details["classification_required"], ["implementation_bug", "requirements_gap"])
      finally:
        adapters2.close()

      # doctor CLI passes on config containing max_auto_review_rejections.
      (home / "bin").mkdir(parents=True, exist_ok=True)
      (home / "bin" / ("delivery-gate.exe" if os.name == "nt" else "delivery-gate")).write_bytes(b"bin")
      rc_doc, out_doc, _ = _run_cli(["doctor", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc_doc, 0, out_doc)
      self.assertTrue(json.loads(out_doc)["ok"])

if __name__ == "__main__":
  unittest.main()
