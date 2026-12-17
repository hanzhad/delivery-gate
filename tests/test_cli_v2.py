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

from core import __version__, config as cfg_mod, gate_engine as ge_mod, ports as port_mod
from core.models import AppBinding, GateEvalRecord, GatePolicy, GateReceipt, PRSnapshot, ProjectConfig, StagingRecord
from core.state_store import StateStore
from runtime import cli, cli_env, marketplace as mkt, trust
from tests._helpers import FAKE_APP_PY, install_fake_app as _install_fake_app


def _sha(b: bytes) -> str:
  return hashlib.sha256(b).hexdigest()


def _jb(obj: object) -> bytes:
  return json.dumps(obj, sort_keys=True).encode("utf-8")


def _install_migration_apps(home: Path) -> None:
  specs = {
      "check-run": {"legacy_role": "reviewer", "gate_keys": ["ci", "lint"], "flag_disables": {"docs_only": ["ci", "lint"]}},
      "diff-budget": {"legacy_role": "reviewer", "gate_keys": ["size"], "flag_disables": {"docs_only": ["diff-budget"]}},
      "pr-policy": {
          "legacy_role": "reviewer",
          "gate_keys": ["merge_policy"],
          "gate_key_aliases": {"max_auto_review_rejections": "max_review_rejections"},
      },
  }
  for name, mig in specs.items():
    _install_fake_app(home, name, ["reviewer"])
    ap = home / "apps" / name / "app.json"
    trust.clear_readonly(ap)
    mf = json.loads(ap.read_text("utf-8"))
    mf["migration"] = mig
    mb = _jb(mf)
    ap.write_bytes(mb)
    trust.set_readonly(ap)
    trust.update_apps_lock(home, lambda d, _n=name, _s=_sha(mb): d["apps"][_n]["files"].__setitem__("app.json", _s))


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
  preset = _jb({"version": 3, "pr_gate_required": True})
  full_preset = _jb({"version": 3, "pr_gate_required": True, "apps": {"ws": {"app": "agent-devcontainers-orchestrator"}, "forge": {"app": "github"}}})
  routes[base + "presets/python-std.json"] = preset
  routes[base + "presets/agent-devcontainers-github.json"] = full_preset
  routes[base + "index.json"] = _jb({
      "schema": 1,
      "apps": apps_meta,
      "presets": {
          "python-std": {
              "version": "1.0.0",
              "url": base + "presets/python-std.json",
              "sha256": _sha(preset),
              "requires_apps": ["agent-devcontainers-orchestrator", "github"],
          },
          "agent-devcontainers-github": {
              "version": "1.0.0",
              "url": base + "presets/agent-devcontainers-github.json",
              "sha256": _sha(full_preset),
              "requires_apps": ["agent-devcontainers-orchestrator", "github"],
          },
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
      _install_fake_app(home, "github", ["forge", "guard"])
      _install_fake_app(home, "github-issues", ["tracker"])
      _install_fake_app(home, "check-run", ["reviewer"])
      _install_fake_app(home, "human-approval", ["reviewer"])
      _install_fake_app(home, "ext-rev", ["reviewer"])
      _install_fake_app(home, "self-review", ["hooks"])

      p_file = root / "p.json"
      p_file.write_text(json.dumps({"version": 3, "pr_gate_required": True}), encoding="utf-8")
      mkt.preset_import(home, p_file, name="local-team")
      self.assertEqual(cli_env.load_preset(ce, "local", "local-team"), {"version": 3, "pr_gate_required": True})

      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {
              "ws": {"app": "agent-devcontainers"},
              "forge": {"app": "github"},
              "tracker": {"app": "github-issues"},
              "ci": {"app": "check-run", "options": {"names": ["ci"]}},
              "human": {"app": "human-approval"},
              "ext_rev": {"app": "ext-rev"},
              "self_review": {
                  "app": "self-review",
                  "hooks": [{"app": "self-review", "action": "run", "stage": "gate_evaluate", "when": "before", "mode": "sync"}],
              },
          },
          "presets": [{"app": "local", "name": "local-team"}],
      }), encoding="utf-8")
      cfg = cli_env.load_project_config(repo, ce)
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
        init_pay = json.loads(out)
        self.assertEqual(init_pay["config"]["version"], 3)
        self.assertEqual(init_pay["config"]["repo"], "acme/example")
        self.assertEqual(init_pay["config"]["apps"]["ws"]["app"], "agent-devcontainers-orchestrator")
        self.assertEqual(init_pay["config"]["apps"]["forge"]["app"], "github")

        preset_only_repo = root / "preset-only-repo"
        preset_only_repo.mkdir()
        rc_po, out_po, _ = _run_cli(["init", "--project-root", str(preset_only_repo), "--repo", "acme/preset-only", "--preset", "official/agent-devcontainers-github", "--json"], env=env)
        self.assertEqual(rc_po, 0, out_po)
        po_cfg = json.loads(out_po)["config"]
        self.assertEqual(po_cfg["version"], 3)
        self.assertEqual(po_cfg["presets"], [{"app": "official", "name": "agent-devcontainers-github"}])
        self.assertNotIn("apps", po_cfg)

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
      imp_file.write_text(json.dumps({"version": 3, "pr_gate_required": True}), encoding="utf-8")
      rc, out, _ = _run_cli(["preset", "import", str(imp_file), "--name", "team", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["preset"]["ref"], "local/team")

      exp_file = root / "exp.json"
      rc, out, _ = _run_cli(["preset", "export", "local/team", "-o", str(exp_file), "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(exp_file.read_text("utf-8")), {"version": 3, "pr_gate_required": True})

      # Sources add / list / remove
      rc, out, _ = _run_cli(["app", "source", "add", "https://git.example.com/acme/private-apps", "--name", "priv", "--json"], env=env)
      self.assertEqual(rc, 0, out)
      rc, out, _ = _run_cli(["app", "source", "list", "--json"], env=env)
      self.assertEqual(json.loads(out)["sources"][0]["name"], "priv")
      rc, out, _ = _run_cli(["app", "source", "remove", "priv", "--json"], env=env)
      self.assertEqual(rc, 0, out)

      # Doctor pass then fail after tamper (including --project-root check)
      (home / "bin").mkdir(parents=True, exist_ok=True)
      (home / "bin" / ("delivery-gate.exe" if os.name == "nt" else "delivery-gate")).write_bytes(b"bin")
      rc, out, _ = _run_cli(["doctor", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 0, out)
      doc_pay = json.loads(out)
      self.assertTrue(doc_pay["ok"])
      self.assertTrue(any(c["id"] == "repo_config" and c["ok"] for c in doc_pay["checks"]))

      tampered = home / "apps" / "agent-devcontainers-orchestrator" / "main.py"
      trust.clear_readonly(tampered)
      tampered.write_text("tampered\n", encoding="utf-8")
      rc, out, _ = _run_cli(["doctor", "--json"], env=env)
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
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
          },
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir)}

      # Layer A outside repo: $DELIVERY_GATE_HOME/** write denied (including legacy state/worktrees), trust CLI asks
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({"tool_name": "write_file", "args": {"TargetFile": str(home / "apps.lock.json")}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "deny")

      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({"tool_name": "write_file", "args": {"TargetFile": str(home / "state" / "worktrees" / "wt1" / "f.py")}}))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "deny")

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
      _install_fake_app(home, "github", ["forge", "guard"])
      _install_fake_app(home, "protect-workflows", ["reviewer"])
      pw_main = home / "apps" / "protect-workflows" / "main.py"
      pw_man = home / "apps" / "protect-workflows" / "app.json"
      trust.clear_readonly(pw_main); trust.clear_readonly(pw_man)
      pw_sc = (
          b'import json, sys\nfor line in sys.stdin:\n  if not line.strip(): continue\n  r = json.loads(line); rid, m = r["id"], r["method"]\n'
          b'  if m == "initialize": res = {"name": "protect-workflows", "version": "1.0", "provides": ["reviewer"]}\n'
          b'  elif m == "shutdown": print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True); break\n'
          b'  elif m == "reviewer.evaluate": res = {"status": "NEEDS_OWNER", "reason": "protected", "owner_causes": ["protected_paths"]}\n'
          b'  else: res = {"ok": True}\n'
          b'  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)\n'
      )
      pw_main.write_bytes(pw_sc)
      pw_mf = json.loads(pw_man.read_text("utf-8"))
      pw_mf["files"]["main.py"] = _sha(pw_sc)
      pw_mb = _jb(pw_mf)
      pw_man.write_bytes(pw_mb)
      trust.set_readonly(pw_main, executable=True); trust.set_readonly(pw_man)
      trust.update_apps_lock(home, lambda d: d["apps"]["protect-workflows"].__setitem__("files", {"app.json": _sha(pw_mb), "main.py": _sha(pw_sc)}))
      _install_fake_app(home, "harness-x", ["harness"], guard={"mutating_tools": ["write_file", "slot_write"], "mcp_tool_suffixes": ["slot_write"]})
      cfg_path = repo / ".delivery-gate" / "config.json"
      cfg_path.write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
              "wf_guard": {"app": "protect-workflows"},
          },
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}

      pay = json.dumps({
          "project_root": str(repo),
          "tool_name": "slot_write",
          "args": {"path": ".github/workflows/ci.yml"},
      })
      # forge.initialize protected_path_globs alone does not block editing workflows in guard check.
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "allow")

      # PR gate still enforces NEEDS_OWNER via protect-workflows reviewer.
      ce = cli_env.resolve_cli_env(env)
      cfg = cli_env.load_project_config(repo, ce)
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
        verdict = ge.decide_pr_gate(snap, cfg, forge=adapters.forge, state=StateStore(ce.state_dir), reviewers=adapters.reviewers, read_only=True)
        self.assertEqual((verdict.exit_code, verdict.status), (5, "NEEDS_OWNER"))
        self.assertIn("protected_paths", verdict.details.get("owner_causes", ()))
      finally:
        adapters.close()

      # Explicit forge.guard_protected_paths denies via guard check.
      cfg_path.write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github", "guard_protected_paths": [".github/workflows/**"]},
          },
      }), encoding="utf-8")
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay)
      self.assertEqual(rc, 0, out)
      res = json.loads(out)
      self.assertEqual(res["decision"], "deny")
      self.assertIn(".github/workflows", res["reason"])

      # Explicit ws.guard_protected_paths also denies via guard check.
      cfg_path.write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator", "guard_protected_paths": [".github/workflows/**"]},
              "forge": {"app": "github"},
          },
      }), encoding="utf-8")
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=pay)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "deny")

  def test_guard_check_populates_writable_roots_from_workspace_status(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      wt_path = root / "custom-slots" / "slot-1"
      (repo / ".delivery-gate").mkdir(parents=True)
      wt_path.mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      _install_fake_app(home, "harness-x", ["harness"], guard={"mutating_tools": ["write_file"], "protected_paths": ["secrets/**"]})
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
          },
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      fake_ws = mock.MagicMock()
      fake_ws.writable_roots.return_value = (wt_path,)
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
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
          },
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
          "version": 3, "kind": "repo", "repo": "acme/app", "default_branch": "main",
          "apps": {"ws": {"app": "agent-devcontainers-orchestrator"}, "forge": {"app": "github"}},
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
      _install_fake_app(home, "local-worktree", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      cfg_mod.write_config(
          repo,
          {
              "version": 3,
              "repo": "acme/local",
              "default_branch": "main",
              "apps": {
                  "ws": {"app": "local-worktree"},
                  "forge": {"app": "github"},
              },
          },
          app_manifest_loader=cli_env.build_manifest_loader(home),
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
          self.assertEqual(json.loads(out)["config"]["repo"], "acme/local")

          # Works from nested subdirectory without --project-root.
          os.chdir(sub)
          rc, out, _ = _run_cli(["config", "get", "--json"], env=env)
          self.assertEqual(rc, 0, out)
          self.assertEqual(json.loads(out)["config"]["repo"], "acme/local")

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
        self.assertEqual(json.loads(out)["config"]["repo"], "acme/local")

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
    priv_preset_v1 = _jb({"version": 3, "apps": {"ci": {"app": "check-run", "enabled": False}}})
    priv_preset_v2 = _jb({"version": 3, "apps": {"ci": {"app": "check-run", "enabled": True}}})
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
      self.assertEqual(_run_cli(["app", "remove", "agent-devcontainers-orchestrator", "--confirm-owner", "--json"], env=env)[0], 0)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "tracker", "guard"])
      _install_fake_app(home, "check-run", ["reviewer"])
      mkt.source_add(home, "https://git.example.com/acme/priv-apps", name="corp-src")
      local_p = root / "loc.json"
      local_p.write_text('{"version": 3, "apps": {"ci": {"app": "check-run", "enabled": false}}}', encoding="utf-8")
      mkt.preset_import(home, local_p, name="mine")

      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
              "ci": {"app": "check-run"},
          },
          "presets": [{"app": "official", "name": "python-std"}, {"app": "corp-src", "name": "team"}],
      }), encoding="utf-8")
      with mock.patch("runtime.marketplace.ur.urlopen", side_effect=_urlopen), mock.patch("runtime.marketplace.sp.run", side_effect=_priv_runner):
        # Seed official/python-std and corp-src/team in lockfile via load_project_config.
        cli_env.load_project_config(repo, cli_env.resolve_cli_env(env))

      apps_lock_before = trust.read_apps_lock(home)["apps"]
      new_py = _jb({"version": 3, "pr_gate_required": True, "apps": {"ci": {"app": "check-run", "enabled": True}}})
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
      _install_fake_app(home, "github", ["forge", "guard"])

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
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "pr_gate_required": True,
          "roles": {"tracker": {"enabled": False}},
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
              "local_hook": {
                  "app": "local-hook",
                  "hooks": [{"app": "local-hook", "action": "run", "stage": "gate_evaluate", "when": "before", "mode": "sync"}],
              },
          },
      }), encoding="utf-8")
      subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

      # Run local hook from .delivery-gate/config.json via pr-gate CLI.
      rc, out, _ = _run_cli(["42", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["status"], "OK")

      # Tampering registered file blocks execution on next run and suggests recovery.
      reg_main = home / "apps" / "local-hook" / "main.py"
      trust.clear_readonly(reg_main)
      reg_main.write_text("print('tampered')\n", encoding="utf-8")
      rc, out, _ = _run_cli(["42", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 1)
      tamper_reason = json.loads(out)["reason"]
      self.assertIn("sha256 mismatch", tamper_reason)
      self.assertIn("delivery-gate app register", tamper_reason)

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
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
              "ci": {"app": "check-run"},
              "human": {"app": "human-approval"},
          },
      }), encoding="utf-8")
      ce = cli_env.resolve_cli_env({"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")})
      cfg = cli_env.load_project_config(repo, ce, http_get=_http_get)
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
      man["run_last"] = run_last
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
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
              "owner_rev": {"app": "rev-owner"},
              "find_rev": {"app": "rev-findings"},
          },
      }), encoding="utf-8")
      ce = cli_env.resolve_cli_env({"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")})
      cfg = cli_env.load_project_config(repo, ce)
      adapters = cli_env.build_runtime_adapters(cfg, ce)
      try:
        self.assertFalse(adapters.reviewers[0].run_last)
        self.assertTrue(adapters.reviewers[1].run_last)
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
    policy_script = r"""import json, sys
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  rid, m = req["id"], req["method"]
  if m == "initialize":
    res = {"name": "pr-policy", "version": "1.0.0", "provides": ["reviewer"], "run_last": True, "evaluates_on_findings": True}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True)
    break
  elif m == "reviewer.evaluate":
    p = req["params"]
    fcs = p["context"].get("finding_commits") or []
    limit = int((p["context"].get("options") or {}).get("max_review_rejections", 3))
    if len(fcs) >= limit:
      res = {"status": "CIRCUIT_BREAKER", "reason": "max_review_rejections exceeded"}
    else:
      res = {"status": "CLEAN", "reason": "ok"}
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
""".encode("utf-8")
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home = root / "home"
      repo = root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      _install_fake_app(home, "pr-policy", ["reviewer"])
      pad = home / "apps" / "pr-policy"
      pmp, pjp = pad / "main.py", pad / "app.json"
      trust.clear_readonly(pmp); trust.clear_readonly(pjp)
      pmp.write_bytes(policy_script)
      pman = json.loads(pjp.read_text("utf-8"))
      pman["run_last"] = True
      pman["evaluates_on_findings"] = True
      pman["files"]["main.py"] = _sha(policy_script)
      pmb = _jb(pman)
      pjp.write_bytes(pmb)
      trust.set_readonly(pmp, executable=True); trust.set_readonly(pjp)
      trust.update_apps_lock(home, lambda d: d["apps"]["pr-policy"].__setitem__("files", {"app.json": _sha(pmb), "main.py": _sha(policy_script)}))
      for name, ctb in (("rev-advisory", False), ("rev-breaker", True)):
        _install_fake_app(home, name, ["reviewer"])
        ad = home / "apps" / name
        mp, jp = ad / "main.py", ad / "app.json"
        trust.clear_readonly(mp); trust.clear_readonly(jp)
        sc = rev_tpl.replace("__NAME__", name).replace("__CTB__", "True" if ctb else "False").encode("utf-8")
        mp.write_bytes(sc)
        man = json.loads(jp.read_text("utf-8"))
        man["counts_toward_breaker"] = ctb
        man["files"]["main.py"] = _sha(sc)
        mb = _jb(man)
        jp.write_bytes(mb)
        trust.set_readonly(mp, executable=True); trust.set_readonly(jp)
        trust.update_apps_lock(home, lambda d, _n=name, _mb=mb, _sc=sc: d["apps"][_n].__setitem__("files", {"app.json": _sha(_mb), "main.py": _sha(_sc)}))

      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      cfg_in = {
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
              "policy": {"app": "pr-policy", "options": {"max_review_rejections": 2}},
              "rev": {"app": "rev-advisory"},
          },
      }
      rc, out, _ = _run_cli(["config", "set", "--project-root", str(repo), "--stdin-json", "--json"], env=env, stdin_text=json.dumps(cfg_in))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["config"]["apps"]["policy"]["options"]["max_review_rejections"], 2)

      ce = cli_env.resolve_cli_env(env)
      cfg = cli_env.load_project_config(repo, ce)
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

      cfg_in["apps"]["rev"] = {"app": "rev-breaker"}
      rc, out, _ = _run_cli(["config", "set", "--project-root", str(repo), "--stdin-json", "--json"], env=env, stdin_text=json.dumps(cfg_in))
      self.assertEqual(rc, 0, out)
      cfg2 = cli_env.load_project_config(repo, ce)
      adapters2 = cli_env.build_runtime_adapters(cfg2, ce)
      try:
        self.assertTrue(adapters2.reviewers[0].counts_toward_breaker)
        v_trip = ge.decide_pr_gate(pr, cfg2, forge=adapters2.forge, state=StateStore(ce.state_dir), reviewers=adapters2.reviewers)
        self.assertEqual((v_trip.exit_code, v_trip.status), (5, "CIRCUIT_BREAKER"))
        self.assertEqual(v_trip.details["classification_required"], ["implementation_bug", "requirements_gap"])
      finally:
        adapters2.close()

      rc_get, out_get, _ = _run_cli(["config", "get", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc_get, 0, out_get)
      self.assertTrue(json.loads(out_get)["ok"])

  def test_m2b_ordered_startup_and_guard_apps_and_branch_validator(self) -> None:
    routes = _official_routes()
    base = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/"
    idx = json.loads(routes[base + "index.json"].decode("utf-8"))

    custom_guard_code = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  r = json.loads(line); rid, m = r['id'], r['method']\n"
        "  if m == 'initialize': res = {'name': 'guard-extra', 'version': '1.0', 'provides': ['guard'], 'actions': {'validate_staging_branch': {'read_only': True}}}\n"
        "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
        "  elif m == 'guard.eval':\n"
        "    toks = [str(x).lower() for x in (r['params'].get('tokens') or ())]\n"
        "    res = {'decision': {'action': 'deny', 'reason': 'blocked by guard-extra'}} if 'danger-cmd' in toks else {'decision': None}\n"
        "  elif m == 'action.run':\n"
        "    b = str((r['params'].get('event') or {}).get('branch') or '')\n"
        "    res = {'decision': 'tighten', 'reason': 'bad staging branch'} if 'bad' in b else {'decision': 'continue', 'reason': 'ok'}\n"
        "  else: res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")
    custom_guard_mf = _jb({
        "schema": 1, "api_version": 1, "name": "guard-extra", "version": "1.0.0",
        "provides": ["guard"], "summary": "Extra guard",
        "entrypoint": "main.py", "files": {"main.py": _sha(custom_guard_code)},
        "actions": {"validate_staging_branch": {"read_only": True, "mutating": False}},
    })
    routes[base + "apps/guard-extra/app.json"] = custom_guard_mf
    routes[base + "apps/guard-extra/main.py"] = custom_guard_code
    idx["apps"]["guard-extra"] = {
        "version": "1.0.0", "provides": ["guard"], "summary": "Extra guard",
        "manifest_url": base + "apps/guard-extra/app.json", "manifest_sha256": _sha(custom_guard_mf),
    }
    preset_bytes = _jb({"version": 3, "pr_gate_required": True, "apps": {"extra": {"app": "guard-extra"}}})
    routes[base + "presets/guard-pack.json"] = preset_bytes
    idx["presets"]["guard-pack"] = {"version": "1.0.0", "url": base + "presets/guard-pack.json", "sha256": _sha(preset_bytes)}
    routes[base + "index.json"] = _jb(idx)

    def _http_get(req, timeout=30.0):
      url = req.full_url if hasattr(req, "full_url") else str(req)
      if url not in routes:
        raise RuntimeError(f"404 {url}")
      return _FakeResp(routes[url])

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, repo = root / "home", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "presets": [{"app": "official", "name": "guard-pack"}],
          "apps": {"ws": {"app": "agent-devcontainers-orchestrator"}, "forge": {"app": "github"}},
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      ce = cli_env.resolve_cli_env(env)
      cfg = cli_env.load_project_config(repo, ce, http_get=_http_get)
      self.assertTrue((home / "apps" / "guard-extra").is_dir())
      adapters = cli_env.build_runtime_adapters(cfg, ce, http_get=_http_get)
      try:
        self.assertTrue(any(r.name == "guard-extra:guard" for r in adapters.guard_rules))
        self.assertIsNotNone(adapters.branch_validator)
        self.assertEqual(adapters.branch_validator("bad/branch"), "bad staging branch")
        self.assertIsNone(adapters.branch_validator("feat/ok"))
      finally:
        adapters.close()

      rc, out, _ = _run_cli(
          ["guard", "check", "--stdin-json", "--json"],
          env=env,
          stdin_text=json.dumps({"project_root": str(repo), "tool_name": "run_command", "args": {"CommandLine": "danger-cmd"}}),
      )
      self.assertEqual(rc, 0, out)
      res = json.loads(out)
      self.assertEqual(res["decision"], "deny")
      self.assertIn("blocked by guard-extra", res["reason"])

  def test_branch_validator_skips_pure_reviewer_returning_method_not_found(self) -> None:
    pure_reviewer_code = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  r = json.loads(line); rid, m = r['id'], r['method']\n"
        "  if m == 'initialize':\n"
        "    print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'name': 'pure-reviewer', 'version': '1.0.0', 'provides': ['reviewer']}}), flush=True)\n"
        "  elif m == 'shutdown':\n"
        "    print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
        "  elif m == 'reviewer.evaluate':\n"
        "    print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'status': 'CLEAN', 'reason': 'ok', 'findings': [], 'details': {}}}), flush=True)\n"
        "  else:\n"
        "    print(json.dumps({'api_version': 1, 'id': rid, 'ok': False, 'error': {'code': 'METHOD_NOT_FOUND', 'message': f'unknown method: {m}'}}), flush=True)\n"
    ).encode("utf-8")
    branch_hooks_code = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  r = json.loads(line); rid, m = r['id'], r['method']\n"
        "  if m == 'initialize':\n"
        "    res = {'name': 'branch-hooks', 'version': '1.0.0', 'provides': ['hooks'], 'actions': {'validate_staging_branch': {'read_only': True, 'mutating': False}}}\n"
        "  elif m == 'shutdown':\n"
        "    print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
        "  elif m == 'action.run':\n"
        "    b = str((r['params'].get('event') or {}).get('branch') or '')\n"
        "    res = {'decision': 'tighten', 'reason': 'bad staging branch'} if 'bad' in b else {'decision': 'continue', 'reason': 'ok'}\n"
        "  else:\n"
        "    res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")

    def _install_custom(home: Path, name: str, provides: list[str], code: bytes, actions: dict[str, object] | None = None) -> None:
      app_dir = home / "apps" / name
      app_dir.mkdir(parents=True, exist_ok=True)
      mf_obj: dict[str, object] = {
          "schema": 1,
          "api_version": 1,
          "name": name,
          "version": "1.0.0",
          "provides": provides,
          "summary": f"Test {name}",
          "entrypoint": "main.py",
          "files": {"main.py": _sha(code)},
      }
      if actions is not None:
        mf_obj["actions"] = actions
      mf_bytes = _jb(mf_obj)
      (app_dir / "main.py").write_bytes(code)
      (app_dir / "app.json").write_bytes(mf_bytes)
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
                  "files": {"app.json": _sha(mf_bytes), "main.py": _sha(code)},
                  "installed_at": "2026-01-01T00:00:00Z",
              },
          ),
      )

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, repo = root / "home", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      _install_custom(home, "pure-reviewer", ["reviewer"], pure_reviewer_code)
      _install_custom(
          home,
          "branch-hooks",
          ["hooks"],
          branch_hooks_code,
          actions={"validate_staging_branch": {"read_only": True, "mutating": False}},
      )
      (repo / ".delivery-gate" / "config.json").write_text(
          json.dumps({
              "version": 3,
              "kind": "repo",
              "repo": "acme/example",
              "apps": {
                  "ws": {"app": "agent-devcontainers-orchestrator"},
                  "forge": {"app": "github"},
                  "a_reviewer": {"app": "pure-reviewer"},
                  "b_hooks": {"app": "branch-hooks"},
              },
          }),
          encoding="utf-8",
      )
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      ce = cli_env.resolve_cli_env(env)
      cfg = cli_env.load_project_config(repo, ce)
      app_names = [b.app for b in cfg.apps]
      self.assertLess(app_names.index("pure-reviewer"), app_names.index("branch-hooks"))
      adapters = cli_env.build_runtime_adapters(cfg, ce, offline=True)
      try:
        self.assertIsNotNone(adapters.branch_validator)
        self.assertEqual(adapters.branch_validator("bad/branch"), "bad staging branch")
        self.assertIsNone(adapters.branch_validator("feat/ok"))
      finally:
        adapters.close()

  def test_config_migrate_subcommand_removed_and_legacy_rejected(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, repo = root / "home", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "guard"])
      _install_fake_app(home, "github-issues", ["tracker"])
      cfg_file = repo / ".delivery-gate" / "config.json"
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}

      # `config migrate` subcommand is removed and rejected as an unknown action.
      rc, out, _ = _run_cli(["config", "migrate", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc, 2, out)
      self.assertEqual(json.loads(out)["code"], "INVALID_ARGS")

      # Legacy v1 and v2 configs are rejected with CONFIG_ERROR on config get.
      for legacy_ver in (1, 2):
        cfg_file.write_text(json.dumps({
            "version": legacy_ver,
            "kind": "repo",
            "workspace": {"kind": "agent-devcontainers-orchestrator"},
            "forge": {"kind": "github", "repo": "acme/example", "default_branch": "main"},
            "trackers": [{"kind": "github-issues"}],
        }), encoding="utf-8")
        rc, out, _ = _run_cli(["config", "get", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 1, out)
        self.assertEqual(json.loads(out)["code"], "CONFIG_ERROR")

  def test_m2b_rules_sync_and_maybe_sync_hook(self) -> None:
    import types

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, repo = root / "home", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      _install_fake_app(home, "github-issues", ["tracker"])
      v3_cfg = {
          "version": 3, "kind": "repo", "repo": "acme/example",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
              "issues": {"app": "github-issues"},
          },
      }
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps(v3_cfg), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}

      # Without runtime.rules_sync, rules sync returns clean NOT_IMPLEMENTED.
      with mock.patch.dict(sys.modules, {"runtime.rules_sync": None}):
        rc, out, _ = _run_cli(["rules", "sync", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 1, out)
        self.assertEqual(json.loads(out)["code"], "NOT_IMPLEMENTED")

      # When runtime.rules_sync is present, rules sync and config set invoke it.
      calls: list[tuple[Path, Any]] = []
      fake_mod = types.ModuleType("runtime.rules_sync")
      fake_mod.sync_project_rules = lambda project_root, **kw: (calls.append((project_root, kw.get("env"))), {"synced": ["dg-github.md"]})[1]
      with mock.patch.dict(sys.modules, {"runtime.rules_sync": fake_mod}):
        rc, out, _ = _run_cli(["rules", "sync", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(json.loads(out)["synced"], ["dg-github.md"])
        rc, out, _ = _run_cli(["config", "set", "--project-root", str(repo), "--stdin-json", "--json"], env=env, stdin_text=json.dumps(v3_cfg))
        self.assertEqual(rc, 0, out)
      self.assertEqual(len(calls), 2)

  def test_m2b_diff_check_standalone_and_delegation(self) -> None:
    self.assertFalse(hasattr(cli, "_evaluate_diff_budget_fallback"))
    small_diff = (
        "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n@@ -0,0 +1,2 @@\n+x = 1\n+y = 2\n"
    )
    large_diff = (
        "diff --git a/src/big.py b/src/big.py\n--- a/src/big.py\n+++ b/src/big.py\n@@ -0,0 +1,4 @@\n"
        + "+line = 1\n" * 4
    )
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, repo = root / "home", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "local-worktree", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")}
      v3_cfg = root / "dg.json"
      v3_cfg.write_text(json.dumps({
          "version": 3,
          "apps": {
              "starter": {"app": "starter-like"},
              "size": {"app": "size-gate", "options": {"max_prod_lines": 3}},
          },
      }), encoding="utf-8")
      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {
              "ws": {"app": "local-worktree"},
              "forge": {"app": "github"},
              "starter": {"app": "starter-like"},
              "size": {"app": "size-gate", "options": {"max_prod_lines": 3}},
          },
      }), encoding="utf-8")

      # Decoy starter-like hook with action="check" but without reviewer+diff_check is ignored; missing reviewer -> 7|BLOCKED_INFRA.
      _install_fake_app(home, "starter-like", ["hooks"])
      st_dir = home / "apps" / "starter-like"
      smp, sjp = st_dir / "main.py", st_dir / "app.json"
      trust.clear_readonly(smp); trust.clear_readonly(sjp)
      st_sc = (
          "import json, sys\n"
          "for line in sys.stdin:\n"
          "  if not line.strip(): continue\n"
          "  r = json.loads(line); rid, m = r['id'], r['method']\n"
          "  if m == 'initialize': res = {'name': 'starter-like', 'version': '1.0', 'provides': ['hooks'], 'actions': {'check': {'read_only': True}}}\n"
          "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
          "  elif m == 'action.run': res = {'decision': 'continue', 'verdict': {'exit_code': 0, 'status': 'OK', 'reason': 'starter hook'}}\n"
          "  else: res = {'ok': True}\n"
          "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
      ).encode("utf-8")
      smp.write_bytes(st_sc)
      sman = json.loads(sjp.read_text("utf-8"))
      sman["actions"] = {"check": {"read_only": True, "mutating": False}}
      sman["files"]["main.py"] = _sha(st_sc)
      smb = _jb(sman)
      sjp.write_bytes(smb)
      trust.set_readonly(smp, executable=True); trust.set_readonly(sjp)
      trust.update_apps_lock(home, lambda d: d["apps"]["starter-like"].__setitem__("files", {"app.json": _sha(smb), "main.py": _sha(st_sc)}))

      for dc_argv in (
          ["diff-check", "--config", str(v3_cfg), "--json"],
          ["diff-check", "--cwd", str(repo), "--json"],
      ):
        with self.subTest(uninstalled=dc_argv):
          rc, out, _ = _run_cli(dc_argv, env=env, stdin_text=small_diff)
          self.assertEqual(rc, 7, out)
          self.assertEqual(json.loads(out)["code"], "BLOCKED_INFRA")

      # Delegation to installed custom reviewer declaring provides=["reviewer"], actions["check"], capabilities=["diff_check"].
      _install_fake_app(home, "size-gate", ["reviewer"])
      sg_dir = home / "apps" / "size-gate"
      mp, jp = sg_dir / "main.py", sg_dir / "app.json"
      trust.clear_readonly(mp); trust.clear_readonly(jp)
      sg_sc = (
          "import json, sys\n"
          "for line in sys.stdin:\n"
          "  if not line.strip(): continue\n"
          "  r = json.loads(line); rid, m = r['id'], r['method']\n"
          "  if m == 'initialize': res = {'name': 'size-gate', 'version': '1.0', 'provides': ['reviewer'], 'capabilities': ['diff_check'], 'actions': {'check': {'read_only': True}}}\n"
          "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
          "  elif m == 'action.run':\n"
          "    p = r['params']\n"
          "    opts = (p.get('event') or {}).get('options') or {}\n"
          "    lim = int(opts.get('max_prod_lines', 600))\n"
          "    added = sum(1 for ln in (p.get('diff_text') or '').splitlines() if ln.startswith('+') and not ln.startswith('+++'))\n"
          "    if added > lim:\n"
          "      res = {'decision': 'tighten', 'exceeded_bucket': 'prod', 'verdict': {'exit_code': 5, 'status': 'PR_TOO_LARGE', 'reason': 'delegated check'}}\n"
          "    else:\n"
          "      res = {'decision': 'continue', 'verdict': {'exit_code': 0, 'status': 'OK', 'reason': 'delegated ok'}}\n"
          "  else: res = {'ok': True}\n"
          "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
      ).encode("utf-8")
      mp.write_bytes(sg_sc)
      man = json.loads(jp.read_text("utf-8"))
      man["capabilities"] = ["diff_check"]
      man["actions"] = {"check": {"read_only": True, "mutating": False}}
      man["files"]["main.py"] = _sha(sg_sc)
      mb = _jb(man)
      jp.write_bytes(mb)
      trust.set_readonly(mp, executable=True); trust.set_readonly(jp)
      trust.update_apps_lock(home, lambda d: d["apps"]["size-gate"].__setitem__("files", {"app.json": _sha(mb), "main.py": _sha(sg_sc)}))

      rc, out, _ = _run_cli(["diff-check", "--config", str(v3_cfg), "--json"], env=env, stdin_text=large_diff)
      self.assertEqual(rc, 5, out)
      self.assertEqual(json.loads(out)["reason"], "delegated check")

      # When --config is omitted, resolves .delivery-gate/config.json from --cwd and passes binding options.
      rc_ok, out_ok, _ = _run_cli(["diff-check", "--cwd", str(repo), "--json"], env=env, stdin_text=small_diff)
      self.assertEqual(rc_ok, 0, out_ok)
      self.assertEqual(json.loads(out_ok)["reason"], "delegated ok")
      rc_big, out_big, _ = _run_cli(["diff-check", "--cwd", str(repo), "--json"], env=env, stdin_text=large_diff)
      self.assertEqual(rc_big, 5, out_big)
      self.assertEqual(json.loads(out_big)["reason"], "delegated check")

  def test_m2b_lb_gm_rules_dir_rule_hints_and_blocked_infra_recovery(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, st_dir, repo = root / "home", root / "st", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "guard"])
      _install_fake_app(home, "pr-policy", ["reviewer"])
      _install_fake_app(home, "guard-hint", ["guard"])
      gh_dir = home / "apps" / "guard-hint"
      gmp, gjp = gh_dir / "main.py", gh_dir / "app.json"
      trust.clear_readonly(gmp); trust.clear_readonly(gjp)
      gh_sc = (
          "import json, sys\n"
          "for line in sys.stdin:\n"
          "  if not line.strip(): continue\n"
          "  r = json.loads(line); rid, m = r['id'], r['method']\n"
          "  if m == 'initialize': res = {'name': 'guard-hint', 'version': '1.0', 'provides': ['guard']}\n"
          "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
          "  elif m == 'guard.eval':\n"
          "    toks = [str(x).lower() for x in (r['params'].get('tokens') or ())]\n"
          "    res = {'decision': {'action': 'deny', 'reason': 'blocked by guard-hint'}} if 'trigger-hint-cmd' in toks else {'decision': None}\n"
          "  else: res = {'ok': True}\n"
          "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
      ).encode("utf-8")
      gmp.write_bytes(gh_sc)
      gman = json.loads(gjp.read_text("utf-8"))
      gman["files"]["main.py"] = _sha(gh_sc)
      gmb = _jb(gman)
      gjp.write_bytes(gmb)
      trust.set_readonly(gmp, executable=True); trust.set_readonly(gjp)
      trust.update_apps_lock(home, lambda d: d["apps"]["guard-hint"].__setitem__("files", {"app.json": _sha(gmb), "main.py": _sha(gh_sc)}))
      _install_fake_app(home, "harness-x", ["harness"], guard={"mutating_tools": ["write_file"], "protected_paths": [".agents/rules/dg-*.md"]})

      # Add existing non-symlink .agents/rules/dg-guard-hint.md hint file.
      rules_file = repo / ".agents" / "rules" / "dg-guard-hint.md"
      rules_file.parent.mkdir(parents=True, exist_ok=True)
      rules_file.write_text("# guard-hint rules\n", encoding="utf-8")

      # Configure Tier 2 rules_dir in $DELIVERY_GATE_HOME/config.json.
      t2_dir = root / "tier2-rules"
      t2_dir.mkdir(parents=True)
      (home / "config.json").write_text(json.dumps({"rules_dir": str(t2_dir)}), encoding="utf-8")

      cfg_file = repo / ".delivery-gate" / "config.json"
      cfg_file.write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
              "policy": {"app": "pr-policy", "options": {"merge_policy": "manual"}},
              "hint": {"app": "guard-hint"},
          },
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir)}
      StateStore(st_dir).save_receipt(GateReceipt(schema=1, allow_release=True, status="OK", repo="acme/example", pr=42, head_sha="sha1", base_ref="main"))

      # _lb_gm reads merge_policy=manual from active pr-policy binding options.
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({
          "project_root": str(repo),
          "tool_name": "gate_merge",
          "args": {"repo": "acme/example", "pr": 42, "expected_head_sha": "sha1"},
      }))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "ask")

      # Tier 2 rules_dir write is denied via GuardContext.protected_paths.
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({
          "project_root": str(repo),
          "tool_name": "write_file",
          "args": {"TargetFile": str(t2_dir / "custom.md")},
      }))
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["decision"], "deny")

      # Dynamic rule-file hint appended on guard-hint:guard deny when dg-guard-hint.md exists.
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({
          "project_root": str(repo),
          "tool_name": "run_command",
          "args": {"CommandLine": "trigger-hint-cmd"},
      }))
      self.assertEqual(rc, 0, out)
      self.assertIn(".agents/rules/dg-guard-hint.md", json.loads(out)["reason"])

      # Missing rule file omits hint (unlink dg-guard-hint.md).
      rules_file.unlink()
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({
          "project_root": str(repo),
          "tool_name": "run_command",
          "args": {"CommandLine": "trigger-hint-cmd"},
      }))
      self.assertEqual(rc, 0, out)
      self.assertNotIn("dg-guard-hint.md", json.loads(out)["reason"])

      # BLOCKED_INFRA surfaces actionable recovery command.
      offline_env = {**env, "DELIVERY_GATE_HOME": str(root / "empty-home"), "DELIVERY_GATE_OFFLINE": "1"}
      rc, out, _ = _run_cli(["staging", "check", "feat/x", "--project-root", str(repo), "--json"], env=offline_env)
      self.assertEqual(rc, 7, out)
      err_txt = json.loads(out)["error"]
      self.assertIn("delivery-gate doctor", err_txt)

  def test_gate2_dynamic_rule_hint_paths_and_preset_migration_cli(self) -> None:
    from runtime import rules_sync

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, st_dir, repo = root / "home", root / "st", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
      _install_fake_app(home, "github", ["forge", "guard"])
      _install_fake_app(home, "github-issues", ["tracker"])
      _install_migration_apps(home)
      _install_fake_app(home, "guard-hint", ["guard"])
      gh_dir = home / "apps" / "guard-hint"
      gmp, gjp = gh_dir / "main.py", gh_dir / "app.json"
      trust.clear_readonly(gmp); trust.clear_readonly(gjp)
      gh_sc = (
          "import json, sys\n"
          "for line in sys.stdin:\n"
          "  if not line.strip(): continue\n"
          "  r = json.loads(line); rid, m = r['id'], r['method']\n"
          "  if m == 'initialize': res = {'name': 'guard-hint', 'version': '1.0', 'provides': ['guard']}\n"
          "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
          "  elif m == 'guard.eval':\n"
          "    toks = [str(x).lower() for x in (r['params'].get('tokens') or ())]\n"
          "    res = {'decision': {'action': 'deny', 'reason': 'blocked by guard-hint'}} if 'trigger-hint-cmd' in toks else {'decision': None}\n"
          "  else: res = {'ok': True}\n"
          "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
      ).encode("utf-8")
      gmp.write_bytes(gh_sc)
      gman = json.loads(gjp.read_text("utf-8"))
      gman["files"]["main.py"] = _sha(gh_sc)
      gmb = _jb(gman)
      gjp.write_bytes(gmb)
      trust.set_readonly(gmp, executable=True); trust.set_readonly(gjp)
      trust.update_apps_lock(home, lambda d: d["apps"]["guard-hint"].__setitem__("files", {"app.json": _sha(gmb), "main.py": _sha(gh_sc)}))

      # Custom harness declares non-hardcoded project rule path pattern.
      _install_fake_app(
          home,
          "custom-ide",
          ["harness"],
          guard={
              "mutating_tools": ["write_file"],
              "protected_paths": [".custom-ide/rules/dg-*.mdc", ".custom-ide/skills/dg-*/**"],
          },
      )

      t2_dir = root / "tier2-rules"
      t2_dir.mkdir(parents=True)
      (home / "config.json").write_text(json.dumps({"rules_dir": str(t2_dir)}), encoding="utf-8")

      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "apps": {
              "ws": {"app": "agent-devcontainers-orchestrator"},
              "forge": {"app": "github"},
              "issues": {"app": "github-issues"},
              "hint": {"app": "guard-hint"},
          },
      }), encoding="utf-8")
      env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir)}

      # Hardcoded .agents/rules/dg-guard-hint.md is NOT matched unless a harness declares it.
      unowned_rule = repo / ".agents" / "rules" / "dg-guard-hint.md"
      unowned_rule.parent.mkdir(parents=True, exist_ok=True)
      unowned_rule.write_text("# unowned\n", encoding="utf-8")
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({
          "project_root": str(repo), "tool_name": "run_command", "args": {"CommandLine": "trigger-hint-cmd"},
      }))
      self.assertEqual(rc, 0, out)
      self.assertNotIn(".agents/rules/dg-guard-hint.md", json.loads(out)["reason"])

      # Dynamic project rule path derived from custom-ide guard.protected_paths IS matched.
      custom_rule = repo / ".custom-ide" / "rules" / "dg-guard-hint.mdc"
      custom_rule.parent.mkdir(parents=True, exist_ok=True)
      custom_rule.write_text("# custom rule\n", encoding="utf-8")
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({
          "project_root": str(repo), "tool_name": "run_command", "args": {"CommandLine": "trigger-hint-cmd"},
      }))
      self.assertEqual(rc, 0, out)
      self.assertIn(".custom-ide/rules/dg-guard-hint.mdc", json.loads(out)["reason"])
      custom_rule.unlink()

      # Tier 2 <rules_dir>/<project_slug>/dg-<app>.md fallback is checked next.
      slug = rules_sync.project_slug(repo, repo="acme/example")
      t2_rule = t2_dir / slug / "dg-guard-hint.md"
      t2_rule.parent.mkdir(parents=True, exist_ok=True)
      t2_rule.write_text("# tier2 rule\n", encoding="utf-8")
      rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({
          "project_root": str(repo), "tool_name": "run_command", "args": {"CommandLine": "trigger-hint-cmd"},
      }))
      self.assertEqual(rc, 0, out)
      self.assertIn(str(t2_rule), json.loads(out)["reason"])

      # Symlinked Tier 2 rule file is ignored; falls back to $DELIVERY_GATE_HOME/apps/<app>/AGENTS.md.
      agents_doc = gh_dir / "AGENTS.md"
      ab = b"# app AGENTS\n"
      agents_doc.write_bytes(ab)
      trust.set_readonly(agents_doc)
      man = json.loads(gjp.read_text("utf-8"))
      man["files"]["AGENTS.md"] = _sha(ab)
      mb = _jb(man)
      trust.clear_readonly(gjp)
      gjp.write_bytes(mb)
      trust.set_readonly(gjp)
      trust.update_apps_lock(home, lambda d: d["apps"]["guard-hint"].__setitem__("files", {"app.json": _sha(mb), "main.py": _sha(gh_sc), "AGENTS.md": _sha(ab)}))

      if os.name != "nt":
        t2_rule.unlink()
        t2_rule.symlink_to(agents_doc)
        rc, out, _ = _run_cli(["guard", "check", "--stdin-json", "--json"], env=env, stdin_text=json.dumps({
            "project_root": str(repo), "tool_name": "run_command", "args": {"CommandLine": "trigger-hint-cmd"},
        }))
        self.assertEqual(rc, 0, out)
        rsn = json.loads(out)["reason"]
        self.assertNotIn(str(t2_rule), rsn)
        self.assertIn(str(agents_doc), rsn)

      # Preset-backed v3 repo config loads cleanly on config get, while v2 config is rejected.
      preset_dir = home / "presets" / "local"
      preset_dir.mkdir(parents=True, exist_ok=True)
      preset_file = preset_dir / "with-tracker.json"
      preset_bytes = _jb({"version": 3, "apps": {"ws": {"app": "agent-devcontainers-orchestrator"}, "forge": {"app": "github"}, "issues": {"app": "github-issues"}}})
      preset_file.write_bytes(preset_bytes)
      trust.set_readonly(preset_file)
      trust.update_apps_lock(home, lambda d: d["presets"].__setitem__("local/with-tracker", {
          "version": "1.0.0", "source": "local", "path": "presets/local/with-tracker.json",
          "sha256": _sha(preset_bytes), "installed_at": "2026-12-16T00:00:00Z",
      }))
      p_repo = root / "preset-v3-repo"
      (p_repo / ".delivery-gate").mkdir(parents=True)
      (p_repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/preset-v3",
          "presets": [{"app": "local", "name": "with-tracker"}],
      }), encoding="utf-8")
      rc, out, _ = _run_cli(["config", "get", "--project-root", str(p_repo), "--json"], env=env)
      self.assertEqual(rc, 0, out)
      self.assertEqual(json.loads(out)["config"]["version"], 3)

      v2_repo = root / "legacy-v2-repo"
      (v2_repo / ".delivery-gate").mkdir(parents=True)
      (v2_repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2,
          "kind": "repo",
          "workspace": {"kind": "agent-devcontainers-orchestrator"},
          "forge": {"kind": "github", "repo": "acme/legacy-v2"},
          "trackers": [{"kind": "github-issues"}],
      }), encoding="utf-8")
      rc, out, _ = _run_cli(["config", "get", "--project-root", str(v2_repo), "--json"], env=env)
      self.assertEqual(rc, 1, out)
      self.assertEqual(json.loads(out)["code"], "CONFIG_ERROR")

  def test_dg5_generic_merge_policy_and_lb_gm_eval_receipt(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      st_dir = root / "st"
      st = StateStore(st_dir)
      cfg_manual = ProjectConfig(
          version=3,
          kind="repo",
          project_root=root,
          repo="acme/example",
          default_branch="main",
          gates=GatePolicy(pr_gate_required=True),
          apps=(AppBinding("gov", "custom-gov", provides=("reviewer",), options={"merge_policy": "manual"}),),
      )
      self.assertEqual(cli._resolve_merge_policy(cfg_manual), "manual")

      cfg_disabled = ProjectConfig(
          version=3,
          kind="repo",
          project_root=root,
          repo="acme/example",
          default_branch="main",
          gates=GatePolicy(pr_gate_required=True),
          apps=(AppBinding("gov", "custom-gov", enabled=False, provides=("reviewer",), options={"merge_policy": "manual"}),),
      )
      self.assertEqual(cli._resolve_merge_policy(cfg_disabled), "auto")

      cfg_auto = ProjectConfig(
          version=3,
          kind="repo",
          project_root=root,
          repo="acme/example",
          default_branch="main",
          gates=GatePolicy(pr_gate_required=True),
          apps=(AppBinding("gov", "custom-gov", provides=("reviewer",), options={"merge_policy": "auto"}),),
      )
      rule = cli._lb_gm(cfg_auto, st_dir)
      ctx = type("_Ctx", (), {"is_coordinator": True})()
      sha_ok = "a" * 40
      self.assertEqual(rule.mcp_matcher("gate_merge", {"repo": "acme/example", "pr": 42, "expected_head_sha": sha_ok}, ctx).action, "ask")

      # Valid GateEvalRecord under gate-evals/ allows gate_merge without touching gate-receipts/.
      st.save_eval_receipt(GateEvalRecord(1, "acme/example", 42, sha_ok, "OK", "2026-12-17T00:00:00Z"))
      self.assertFalse(st.receipt_path("acme/example", sha_ok).exists())
      self.assertIsNone(rule.mcp_matcher("gate_merge", {"repo": "acme/example", "pr": 42, "expected_head_sha": sha_ok}, ctx))

      for bad_args in (
          {"repo": "acme/example", "pr": 43, "expected_head_sha": sha_ok},
          {"repo": "acme/example", "pr": 42, "expected_head_sha": "b" * 40},
          {"repo": "acme/other", "pr": 42, "expected_head_sha": sha_ok},
      ):
        with self.subTest(bad_args=bad_args):
          self.assertEqual(rule.mcp_matcher("gate_merge", bad_args, ctx).action, "ask")

      # Non-OK eval receipt is rejected, while legacy GateReceipt(status="OK") stays accepted.
      st.save_eval_receipt(GateEvalRecord(1, "acme/example", 42, sha_ok, "NEEDS_OWNER", "2026-12-17T00:00:00Z"))
      self.assertEqual(rule.mcp_matcher("gate_merge", {"repo": "acme/example", "pr": 42, "expected_head_sha": sha_ok}, ctx).action, "ask")
      legacy_sha = "c" * 40
      st.save_receipt(GateReceipt(1, True, "OK", "acme/example", 43, legacy_sha, "main"))
      self.assertIsNone(rule.mcp_matcher("gate_merge", {"repo": "acme/example", "pr": 43, "expected_head_sha": legacy_sha}, ctx))

  def test_dg5_workspace_acquire_and_release_route_through_gate_engine(self) -> None:
    sha_head = "a" * 40
    ws_py = (
        "import json, os, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  r = json.loads(line); rid, m, p = r['id'], r['method'], r.get('params') or {}\n"
        "  if m == 'initialize': res = {'name': 'ws-app', 'version': '1.0', 'provides': ['workspace']}\n"
        "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
        "  elif m == 'workspace.acquire':\n"
        "    res = {'workspace_id': 'slot-1', 'kind': 'ws-app', 'project_root': p['project_root'], 'branch': 'feat/t1', 'holder': p['holder'], 'state': 'active', 'created_at': '2026-12-17T00:00:00Z', 'session_sha256': 'a' * 64}\n"
        "  elif m == 'workspace.status':\n"
        "    res = {'workspaces': [{'workspace_id': 'slot-1', 'kind': 'ws-app', 'project_root': p['project_root'], 'branch': 'feat/t1', 'holder': 'sess-1', 'state': 'active', 'created_at': '2026-12-17T00:00:00Z', 'session_sha256': 'a' * 64}]}\n"
        "  elif m == 'workspace.commit_log':\n"
        f"    res = {{'commits': [{{'sha': '{sha_head}', 'message': 'init', 'parents': []}}]}}\n"
        "  elif m == 'workspace.release':\n"
        "    if lp := os.environ.get('TEST_WS_LOG'):\n"
        "      with open(lp, 'a', encoding='utf-8') as fh: fh.write(json.dumps({'discard': p.get('discard'), 'receipt_verified': p.get('receipt_verified')}) + '\\n')\n"
        "    res = {'workspace_id': p['workspace_id'], 'kind': 'ws-app', 'project_root': p['project_root'], 'branch': 'feat/t1', 'holder': p['holder'], 'state': 'released', 'created_at': '2026-12-17T00:00:00Z'}\n"
        "  else: res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")
    hook_py = (
        "import json, os, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  r = json.loads(line); rid, m, p = r['id'], r['method'], r.get('params') or {}\n"
        "  if m == 'initialize': res = {'name': 'ws-hook', 'version': '1.0', 'provides': ['hooks'], 'actions': {'check': {'read_only': False}}}\n"
        "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
        "  elif m == 'action.run':\n"
        "    ev = p.get('event') or {}\n"
        "    if lp := os.environ.get('TEST_HOOK_LOG'):\n"
        "      with open(lp, 'a', encoding='utf-8') as fh: fh.write(f\"{ev.get('stage')}:{ev.get('when')}\\n\")\n"
        "    res = {'decision': 'continue', 'reason': 'ok'}\n"
        "  else: res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, st_dir, repo = root / "home", root / "st", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      ws_log, hook_log = root / "ws.log", root / "hook.log"

      for nm, provs, sc, env_key in (
          ("ws-app", ["workspace"], ws_py, "TEST_WS_LOG"),
          ("ws-hook", ["hooks"], hook_py, "TEST_HOOK_LOG"),
      ):
        _install_fake_app(home, nm, provs)
        ad = home / "apps" / nm
        mp, jp = ad / "main.py", ad / "app.json"
        trust.clear_readonly(mp); trust.clear_readonly(jp)
        mp.write_bytes(sc)
        mf = json.loads(jp.read_text("utf-8"))
        mf["env_allowlist"] = [env_key]
        if nm == "ws-hook":
          mf["actions"] = {"check": {"read_only": False, "mutating": True}}
        mf["files"]["main.py"] = _sha(sc)
        mb = _jb(mf)
        jp.write_bytes(mb)
        trust.set_readonly(mp, executable=True); trust.set_readonly(jp)
        trust.update_apps_lock(home, lambda d, _n=nm, _mb=mb, _sc=sc: d["apps"][_n].__setitem__("files", {"app.json": _sha(_mb), "main.py": _sha(_sc)}))
      _install_fake_app(home, "github", ["forge"])

      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "pr_gate_required": True,
          "apps": {
              "ws": {"app": "ws-app"},
              "forge": {"app": "github"},
              "hk": {
                  "app": "ws-hook",
                  "hooks": [
                      {"app": "ws-hook", "action": "check", "stage": "acquire", "when": "before", "mode": "sync"},
                      {"app": "ws-hook", "action": "check", "stage": "release", "when": "after", "mode": "sync"},
                  ],
              },
          },
      }), encoding="utf-8")
      env = {
          "DELIVERY_GATE_HOME": str(home),
          "PR_GATE_STATE_DIR": str(st_dir),
          "TEST_WS_LOG": str(ws_log),
          "TEST_HOOK_LOG": str(hook_log),
      }

      with mock.patch.object(cli.ge, "acquire_workspace", wraps=cli.ge.acquire_workspace) as acq_spy:
        rc, out, _ = _run_cli(["workspace", "acquire", "--holder", "sess-1", "--session", "sess-1", "--project-root", str(repo), "--json"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertEqual(acq_spy.call_count, 1)
      self.assertIn("acquire:before", hook_log.read_text(encoding="utf-8"))

      # Release without --discard fails on missing receipt before calling ws.release.
      with mock.patch.object(cli.ge, "release_workspace", wraps=cli.ge.release_workspace) as rel_spy:
        rc_miss, out_miss, _ = _run_cli(["workspace", "release", "--workspace-id", "slot-1", "--holder", "sess-1", "--project-root", str(repo), "--json"], env=env)
        self.assertNotEqual(rc_miss, 0, out_miss)
        self.assertEqual(rel_spy.call_count, 1)
        pay_miss = json.loads(out_miss)
        self.assertFalse(pay_miss["ok"])
        self.assertIn("RECEIPT_MISSING", out_miss)
      self.assertFalse(ws_log.exists())

      # Save valid GateReceipt -> release passes receipt_verified=True and runs release:after hook.
      StateStore(st_dir).save_receipt(GateReceipt(1, True, "MERGED", "acme/example", 42, sha_head, "main"))
      rc_ok, out_ok, _ = _run_cli(["workspace", "release", "--workspace-id", "slot-1", "--holder", "sess-1", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc_ok, 0, out_ok)
      self.assertTrue(json.loads(out_ok)["ok"])
      ws_calls = [json.loads(ln) for ln in ws_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
      self.assertEqual(ws_calls[-1], {"discard": False, "receipt_verified": True})
      self.assertIn("release:after", hook_log.read_text(encoding="utf-8"))

      # --discard succeeds without a receipt and passes discard=True, receipt_verified=False.
      StateStore(st_dir).receipt_path("acme/example", sha_head).unlink()
      rc_dis, out_dis, _ = _run_cli(["workspace", "release", "--workspace-id", "slot-1", "--holder", "sess-1", "--discard", "--project-root", str(repo), "--json"], env=env)
      self.assertEqual(rc_dis, 0, out_dis)
      ws_calls = [json.loads(ln) for ln in ws_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
      self.assertEqual(ws_calls[-1], {"discard": True, "receipt_verified": False})

  def test_dg5_pr_create_routes_through_open_pr(self) -> None:
    fg_py = (
        "import json, os, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  r = json.loads(line); rid, m, p = r['id'], r['method'], r.get('params') or {}\n"
        "  if m == 'initialize': res = {'name': 'fg-app', 'version': '1.0', 'provides': ['forge']}\n"
        "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
        "  elif m == 'forge.create_pr':\n"
        "    if lp := os.environ.get('TEST_FG_LOG'):\n"
        "      with open(lp, 'a', encoding='utf-8') as fh: fh.write(json.dumps(p) + '\\n')\n"
        "    res = {'number': 77}\n"
        "  else: res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")
    tr_py = (
        "import json, re, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  r = json.loads(line); rid, m, p = r['id'], r['method'], r.get('params') or {}\n"
        "  if m == 'initialize': res = {'name': 'tr-app', 'version': '1.0', 'provides': ['tracker']}\n"
        "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
        "  elif m == 'tracker.extract_refs':\n"
        "    refs = [{'kind': 'tr-app', 'key': f'#{x}', 'raw': f'#{x}'} for x in re.findall(r'#(\\d+)', p.get('text') or '')]\n"
        "    res = {'refs': refs}\n"
        "  elif m == 'tracker.validate_open':\n"
        "    res = {'valid': True, 'state': 'OPEN', 'status': 'VALID'}\n"
        "  else: res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")
    hk_py = (
        "import json, os, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  r = json.loads(line); rid, m, p = r['id'], r['method'], r.get('params') or {}\n"
        "  if m == 'initialize': res = {'name': 'pr-hook', 'version': '1.0', 'provides': ['hooks'], 'actions': {'check': {'read_only': False}}}\n"
        "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
        "  elif m == 'action.run':\n"
        "    ev = p.get('event') or {}\n"
        "    if lp := os.environ.get('TEST_PR_HOOK_LOG'):\n"
        "      with open(lp, 'a', encoding='utf-8') as fh: fh.write(f\"{ev.get('stage')}:{ev.get('when')}:{ev.get('pr_number')}\\n\")\n"
        "    res = {'decision': 'continue', 'reason': 'ok'}\n"
        "  else: res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, st_dir, repo = root / "home", root / "st", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      fg_log, hk_log = root / "fg.log", root / "hk.log"
      _install_fake_app(home, "local-worktree", ["workspace"])
      for nm, provs, sc, env_keys in (
          ("fg-app", ["forge"], fg_py, ["TEST_FG_LOG"]),
          ("tr-app", ["tracker"], tr_py, []),
          ("pr-hook", ["hooks"], hk_py, ["TEST_PR_HOOK_LOG"]),
      ):
        _install_fake_app(home, nm, provs)
        ad = home / "apps" / nm
        mp, jp = ad / "main.py", ad / "app.json"
        trust.clear_readonly(mp); trust.clear_readonly(jp)
        mp.write_bytes(sc)
        mf = json.loads(jp.read_text("utf-8"))
        if env_keys:
          mf["env_allowlist"] = env_keys
        if nm == "pr-hook":
          mf["actions"] = {"check": {"read_only": False, "mutating": True}}
        mf["files"]["main.py"] = _sha(sc)
        mb = _jb(mf)
        jp.write_bytes(mb)
        trust.set_readonly(mp, executable=True); trust.set_readonly(jp)
        trust.update_apps_lock(home, lambda d, _n=nm, _mb=mb, _sc=sc: d["apps"][_n].__setitem__("files", {"app.json": _sha(_mb), "main.py": _sha(_sc)}))

      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "default_branch": "main",
          "apps": {
              "ws": {"app": "local-worktree"},
              "forge": {"app": "fg-app"},
              "issues": {"app": "tr-app"},
              "hk": {
                  "app": "pr-hook",
                  "hooks": [
                      {"app": "pr-hook", "action": "check", "stage": "open_pr", "when": "before", "mode": "sync"},
                      {"app": "pr-hook", "action": "check", "stage": "open_pr", "when": "after", "mode": "sync"},
                  ],
              },
          },
      }), encoding="utf-8")
      env = {
          "DELIVERY_GATE_HOME": str(home),
          "PR_GATE_STATE_DIR": str(st_dir),
          "TEST_FG_LOG": str(fg_log),
          "TEST_PR_HOOK_LOG": str(hk_log),
      }

      # Missing tracker ref fails with 3|FIX_CONTRACT before forge.create_pr is called.
      rc_bad, out_bad, _ = _run_cli(
          ["pr", "create", "--project-root", str(repo), "--head", "feat/x", "--title", "t", "--body", "no issue", "--json"],
          env=env,
      )
      self.assertEqual(rc_bad, 3, out_bad)
      self.assertEqual(json.loads(out_bad)["status"], "FIX_CONTRACT")
      self.assertFalse(fg_log.exists())

      # Valid tracker ref routes through ge.open_pr -> runs open_pr hooks + forge.create_pr.
      with mock.patch.object(cli.ge, "open_pr", wraps=cli.ge.open_pr) as open_spy:
        rc_ok, out_ok, _ = _run_cli(
            ["pr", "create", "--project-root", str(repo), "--head", "feat/x", "--title", "feat", "--body", "Closes #7", "--json"],
            env=env,
        )
        self.assertEqual(rc_ok, 0, out_ok)
        self.assertEqual(open_spy.call_count, 1)
      pay_ok = json.loads(out_ok)
      self.assertEqual(pay_ok["status"], "OK")
      self.assertEqual(pay_ok["details"]["pr_number"], 77)
      self.assertEqual(json.loads(fg_log.read_text(encoding="utf-8").strip())["head"], "feat/x")
      self.assertEqual(hk_log.read_text(encoding="utf-8").splitlines(), ["open_pr:before:None", "open_pr:after:77"])

  def test_dg5_collect_tracker_health_and_custom_migration_spec(self) -> None:
    self.assertFalse(hasattr(cli_env, "RUNTIME_GATE_KEY_ALIASES"))

    class _TrGood:
      def health(self, _cfg): return {"issues": {"ok": True, "kind": "custom"}}

    class _TrBad:
      def health(self, _cfg): return "not-a-dict"

    stub_ra = cli_env.RuntimeAdapters(trackers=(_TrGood(), _TrBad(), object()))
    self.assertEqual(stub_ra.collect_tracker_health(None), {"issues": {"ok": True, "kind": "custom"}})

    tr_py = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "  if not line.strip(): continue\n"
        "  r = json.loads(line); rid, m, p = r['id'], r['method'], r.get('params') or {}\n"
        "  if m == 'initialize': res = {'name': 'tr-health', 'version': '1.0', 'provides': ['tracker']}\n"
        "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
        "  elif m == 'tracker.health': res = {'issues': {'ok': True, 'repo': p['repo'], 'options': p.get('options')}}\n"
        "  else: res = {'ok': True}\n"
        "  print(json.dumps({'api_version': 1, 'id': rid, 'ok': True, 'result': res}), flush=True)\n"
    ).encode("utf-8")

    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      home, repo = root / "home", root / "repo"
      (repo / ".delivery-gate").mkdir(parents=True)
      _install_fake_app(home, "local-worktree", ["workspace"])
      _install_fake_app(home, "github", ["forge"])
      _install_fake_app(home, "tr-health", ["tracker"])
      ad = home / "apps" / "tr-health"
      mp, jp = ad / "main.py", ad / "app.json"
      trust.clear_readonly(mp); trust.clear_readonly(jp)
      mp.write_bytes(tr_py)
      mf = json.loads(jp.read_text("utf-8"))
      mf["files"]["main.py"] = _sha(tr_py)
      mb = _jb(mf)
      jp.write_bytes(mb)
      trust.set_readonly(mp, executable=True); trust.set_readonly(jp)
      trust.update_apps_lock(home, lambda d: d["apps"]["tr-health"].__setitem__("files", {"app.json": _sha(mb), "main.py": _sha(tr_py)}))

      (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 3,
          "kind": "repo",
          "repo": "acme/example",
          "apps": {
              "ws": {"app": "local-worktree"},
              "forge": {"app": "github"},
              "issues": {"app": "tr-health", "options": {"repos": ["acme/example"]}},
          },
      }), encoding="utf-8")
      ce = cli_env.resolve_cli_env({"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st")})
      cfg = cli_env.load_project_config(repo, ce)
      adapters = cli_env.build_runtime_adapters(cfg, ce)
      try:
        th = adapters.collect_tracker_health(cfg)
        self.assertEqual(th, {"issues": {"ok": True, "repo": "acme/example", "options": {"repos": ["acme/example"]}}})
      finally:
        adapters.close()

  def test_init_from_cli_migration_git_detection_and_env_guidance(self) -> None:
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      empty_home = root / "empty-home"
      env_off = {"DELIVERY_GATE_HOME": str(empty_home), "PR_GATE_STATE_DIR": str(root / "st"), "DELIVERY_GATE_OFFLINE": "1"}

      # Real git repo with 'master' default branch (via bare clone + remote set-url).
      bare = root / "origin.git"
      seed = root / "seed"
      target = root / "target-repo"
      subprocess.run(["git", "init", "--bare", "-b", "master", str(bare)], check=True, capture_output=True)
      subprocess.run(["git", "clone", str(bare), str(seed)], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(seed), "config", "user.name", "Test"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(seed), "config", "user.email", "t@example.com"], check=True, capture_output=True)
      (seed / "README.md").write_text("hi\n", encoding="utf-8")
      subprocess.run(["git", "-C", str(seed), "add", "README.md"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(seed), "commit", "-m", "init"], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(seed), "push", "-u", "origin", "master"], check=True, capture_output=True)
      subprocess.run(["git", "clone", str(bare), str(target)], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(target), "remote", "set-url", "origin", "https://git.example.com/acme/master-repo.git"], check=True, capture_output=True)

      # Plain init (without --from or --default-branch) auto-detects 'master' instead of forcing 'main'.
      plain_tgt = root / "plain-master"
      subprocess.run(["git", "clone", str(bare), str(plain_tgt)], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(plain_tgt), "remote", "set-url", "origin", "https://git.example.com/acme/plain.git"], check=True, capture_output=True)
      rc_p, out_p, _ = _run_cli([
          "init", "--project-root", str(plain_tgt), "--workspace", "ws-app", "--forge", "fg-app", "--json",
      ], env=env_off)
      self.assertEqual(rc_p, 0, out_p)
      self.assertEqual(json.loads(out_p)["config"]["default_branch"], "master")

      # Source v3 repo with presets, apps, path_rules, pr_gate_required, overrides, and .env.
      src_repo = root / "src-repo"
      (src_repo / ".delivery-gate").mkdir(parents=True)
      src_v3 = {
          "version": 3,
          "kind": "repo",
          "repo": "acme/source",
          "default_branch": "develop",
          "pr_gate_required": False,
          "presets": [{"app": "official", "name": "preset-strict"}],
          "apps": {"ws": {"app": "ws-env"}, "forge": {"app": "fg-app"}, "extra": {"app": "uninstalled-app"}},
          "path_rules": [{"name": "docs-only", "when_all_files_match": ["docs/**"], "apps": {"extra": {"enabled": False}}}],
          "overrides": [{"id": "ovr-1", "scope": {"repo": "acme/source", "pr": 5}, "pr_gate_required": False, "reason": "x", "expires_at": "2099-01-01T00:00:00Z"}],
      }
      (src_repo / ".delivery-gate" / "config.json").write_text(json.dumps(src_v3), encoding="utf-8")
      (src_repo / ".delivery-gate" / ".env").write_text("SECRET_FROM_SRC=should_not_copy\n", encoding="utf-8")

      # CLI --from <repo-dir> works offline with empty home, strips overrides, ignores .env, detects master.
      rc, out, _ = _run_cli(["init", "--from", str(src_repo), "--project-root", str(target), "--json"], env=env_off)
      self.assertEqual(rc, 0, out)
      pay = json.loads(out)
      self.assertTrue(pay["ok"])
      self.assertEqual(pay["required_env"], [])
      self.assertEqual(pay["env_prefixes"], [])
      cfg = pay["config"]
      self.assertEqual(cfg["version"], 3)
      self.assertEqual(cfg["kind"], "repo")
      self.assertEqual(cfg["repo"], "acme/master-repo")
      self.assertEqual(cfg["default_branch"], "master")
      self.assertEqual(cfg["presets"], src_v3["presets"])
      self.assertEqual(cfg["apps"], src_v3["apps"])
      self.assertEqual(cfg["path_rules"], src_v3["path_rules"])
      self.assertIs(cfg["pr_gate_required"], False)
      self.assertNotIn("overrides", cfg)
      self.assertFalse((target / ".delivery-gate" / ".env").exists())
      self.assertNotIn("should_not_copy", out)
      self.assertEqual((target / ".delivery-gate" / ".gitignore").read_text("utf-8"), "*\n.env\n")

      # Re-running without --force fails with EXISTS; with --force and explicit --repo/--default-branch overwrites.
      rc_ex, out_ex, _ = _run_cli(["init", "--from", str(src_repo), "--project-root", str(target), "--json"], env=env_off)
      self.assertEqual(rc_ex, 1, out_ex)
      self.assertEqual(json.loads(out_ex)["code"], "EXISTS")

      cfg_file = root / "explicit.json"
      cfg_file.write_text(json.dumps(src_v3), encoding="utf-8")
      rc_f, out_f, _ = _run_cli([
          "init", "--from", str(cfg_file), "--project-root", str(target),
          "--repo", "acme/custom", "--default-branch", "trunk", "--force", "--json",
      ], env=env_off)
      self.assertEqual(rc_f, 0, out_f)
      self.assertEqual(json.loads(out_f)["config"]["repo"], "acme/custom")
      self.assertEqual(json.loads(out_f)["config"]["default_branch"], "trunk")

      # Rejections via CLI return rc=1 and code=CONFIG_ERROR.
      bad_json = root / "bad.json"
      bad_json.write_text("{", encoding="utf-8")
      https_cfg = root / "https.json"
      https_cfg.write_text(json.dumps({"version": 3, "kind": "repo", "apps": {"ws": {"app": "ws-env", "note": "https://evil.example/x"}}}), encoding="utf-8")
      bad_cases = [root / "missing.json", bad_json, https_cfg]
      if os.name != "nt":
        sym = root / "sym.json"
        sym.symlink_to(cfg_file)
        bad_cases.append(sym)
      for bad_src in bad_cases:
        with self.subTest(bad_src=bad_src):
          rc_b, out_b, _ = _run_cli(["init", "--from", str(bad_src), "--project-root", str(target), "--force", "--json"], env=env_off)
          self.assertEqual(rc_b, 1, out_b)
          self.assertEqual(json.loads(out_b)["code"], "CONFIG_ERROR")

      # Installed manifests + v2 rejection + v3 env collection + text-mode .env setup guidance.
      home = root / "pop-home"
      _install_fake_app(home, "ws-env", ["workspace"])
      ap = home / "apps" / "ws-env" / "app.json"
      trust.clear_readonly(ap)
      mf = json.loads(ap.read_text("utf-8"))
      mf["env_allowlist"] = ["CUSTOM_API_TOKEN"]
      mf["env_prefixes"] = ["CUSTOM_"]
      mb = _jb(mf)
      ap.write_bytes(mb)
      trust.set_readonly(ap)
      trust.update_apps_lock(home, lambda d: d["apps"]["ws-env"]["files"].__setitem__("app.json", _sha(mb)))
      _install_fake_app(home, "fg-app", ["forge"])
      env_pop = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(root / "st"), "DELIVERY_GATE_OFFLINE": "1"}

      v2_repo = root / "v2-src"
      (v2_repo / ".delivery-gate").mkdir(parents=True)
      (v2_repo / ".delivery-gate" / "config.json").write_text(json.dumps({
          "version": 2,
          "kind": "repo",
          "workspace": {"kind": "ws-env"},
          "forge": {"kind": "fg-app", "repo": "acme/old"},
          "gates": {"task_required": False, "ci_required": True, "size": {"max_prod_lines": 450}},
          "overrides": [{"id": "ovr-v2", "scope": {"repo": "acme/old", "pr": 2}, "gates": {"ci_required": False}, "reason": "tmp", "expires_at": "2099-01-01T00:00:00Z"}],
      }), encoding="utf-8")
      tgt_v2 = root / "tgt-v2"
      subprocess.run(["git", "clone", str(bare), str(tgt_v2)], check=True, capture_output=True)
      subprocess.run(["git", "-C", str(tgt_v2), "remote", "set-url", "origin", "https://git.example.com/acme/v2-mig.git"], check=True, capture_output=True)
      rc_v2, out_v2, _ = _run_cli(["init", "--from", str(v2_repo), "--project-root", str(tgt_v2), "--json"], env=env_pop)
      self.assertEqual(rc_v2, 1, out_v2)
      pay_v2 = json.loads(out_v2)
      self.assertIs(pay_v2["ok"], False)
      self.assertEqual(pay_v2["code"], "CONFIG_ERROR")
      self.assertIn("unsupported config version", pay_v2["error"])
      self.assertIn("version 3", pay_v2["error"])
      self.assertFalse((tgt_v2 / ".delivery-gate" / "config.json").exists())

      rc_v3, out_v3, _ = _run_cli(["init", "--from", str(src_repo), "--project-root", str(tgt_v2), "--json"], env=env_pop)
      self.assertEqual(rc_v3, 0, out_v3)
      pay_v3 = json.loads(out_v3)
      self.assertEqual(pay_v3["config"]["version"], 3)
      self.assertNotIn("overrides", pay_v3["config"])
      self.assertEqual(pay_v3["required_env"], ["CUSTOM_API_TOKEN"])
      self.assertEqual(pay_v3["env_prefixes"], ["CUSTOM_"])

      # Text mode prints setup guidance for <target>/.delivery-gate/.env and required env vars, noting uninstalled apps.
      rc_txt, out_txt, err_txt = _run_cli(["init", "--from", str(src_repo), "--project-root", str(target), "--force"], env=env_pop)
      self.assertEqual(rc_txt, 0, err_txt)
      self.assertIn(".delivery-gate", out_txt)
      self.assertIn(".env", out_txt)
      self.assertIn("CUSTOM_API_TOKEN", out_txt)
      self.assertIn("CUSTOM_", out_txt)


if __name__ == "__main__":
  unittest.main()
