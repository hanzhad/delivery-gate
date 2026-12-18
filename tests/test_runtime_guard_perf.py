"""Unit tests for runtime guard latency, cross-repo slot context, trust, and env."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Mapping, Sequence
from unittest import mock

from core import guard_engine as g_e
from core.models import ProjectConfig, WorkspaceLease
from runtime import app_host, cli, cli_env, marketplace as mkt, trust
from tests.test_guard_plumbing import _install_plumbing_app, _read_jsonl, _run_cli

_STDERR_CRASH_APP = r"""import json, sys
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  rid, m = req["id"], req["method"]
  if m == "initialize":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"name": "crash-app", "version": "1.0.0", "provides": ["guard"], "actions": {}}}), flush=True)
  else:
    sys.stderr.write("A" * 5000 + "\n")
    sys.stderr.write("fatal: token=ghp_" + "a" * 36 + " bearer Bearer supersecret999 lease_token=deadbeef1234\n")
    sys.stderr.write("TAIL_MARKER_100\n")
    sys.stderr.flush()
    sys.exit(1)
"""

_SLOW_INIT_AND_RPC_APP = r"""import json, sys, time
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  rid, m = req["id"], req["method"]
  if m == "initialize":
    time.sleep(0.4)
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"name": "slow-both", "version": "1.0.0", "provides": ["workspace"], "actions": {}}}), flush=True)
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True)
    break
  else:
    time.sleep(0.4)
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"workspaces": []}}), flush=True)
"""


def _install_custom_app(home: Path, name: str, script_text: str, provides: Sequence[str]) -> None:
    app_dir = home / "apps" / name
    app_dir.mkdir(parents=True, exist_ok=True)
    code = script_text.encode("utf-8")
    mf = {
        "schema": 1,
        "api_version": 1,
        "name": name,
        "version": "1.0.0",
        "provides": list(provides),
        "summary": f"Custom {name}",
        "entrypoint": "main.py",
        "files": {"main.py": hashlib.sha256(code).hexdigest()},
    }
    mb = json.dumps(mf, sort_keys=True).encode("utf-8")
    (app_dir / "main.py").write_bytes(code)
    (app_dir / "app.json").write_bytes(mb)
    trust.set_readonly(app_dir / "main.py", executable=True)
    trust.set_readonly(app_dir / "app.json")
    fmap = {"app.json": hashlib.sha256(mb).hexdigest(), "main.py": hashlib.sha256(code).hexdigest()}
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
                "installed_at": "2026-12-18T00:00:00Z",
            },
        ),
    )


def _write_cfg(repo: Path, repo_slug: str, apps: Mapping[str, Any]) -> None:
    (repo / ".delivery-gate").mkdir(parents=True, exist_ok=True)
    (repo / ".delivery-gate" / "config.json").write_text(
        json.dumps({"version": 3, "kind": "repo", "repo": repo_slug, "default_branch": "main", "apps": dict(apps)}),
        encoding="utf-8",
    )


class GuardPerfAndTriggerTests(unittest.TestCase):
    """Tests for A-01, A-02, A-03: guard_only mode, declarative triggers, and conditional ws.status."""

    def _setup_repo(self, root: Path, *, include_needs_tickets: bool = False) -> tuple[Path, Path, Path, dict[str, str]]:
        home, repo, state_dir = root / "home", root / "repo", root / "state"
        _install_plumbing_app(home, "demo-ws", ["workspace"])
        _install_plumbing_app(home, "demo-forge", ["forge"])
        _install_plumbing_app(home, "demo-tracker", ["tracker"])
        _install_plumbing_app(home, "demo-reviewer", ["reviewer"])
        _install_plumbing_app(
            home,
            "cmd-guard",
            ["guard"],
            guard={"trigger_commands": ["git push", "gh"]},
        )
        _install_plumbing_app(
            home,
            "edit-guard",
            ["guard"],
            guard={"trigger_tools": ["write_file", "slot_edit"], **({"needs_tickets": True} if include_needs_tickets else {})},
        )
        _install_plumbing_app(
            home,
            "demo-harness",
            ["harness"],
            guard={
                "mcp_tool_suffixes": ["slot_edit", "slot_read"],
                "mutating_tools": ["write_file", "slot_edit"],
                "read_only_tools": ["read_file", "slot_read", "grep_search"],
                "exec_tools": ["run_command"],
                "payload_mapping": {"workspace_id_keys": ["target", "slot_id", "workspace_id"]},
            },
        )
        _write_cfg(
            repo,
            "acme/perf",
            {
                "ws": {"app": "demo-ws"},
                "forge": {"app": "demo-forge"},
                "tracker": {"app": "demo-tracker"},
                "rev": {"app": "demo-reviewer"},
                "cg": {"app": "cmd-guard"},
                "eg": {"app": "edit-guard"},
            },
        )
        env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state_dir)}
        return home, repo, state_dir, env

    def test_build_runtime_adapters_guard_only_skips_forge_reviewers_trackers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, repo, state_dir, env = self._setup_repo(Path(tmp))
            ce = cli_env.resolve_cli_env(env)
            cfg = cli_env.load_project_config(repo, ce, ensure_apps=False)
            adapters = cli_env.build_runtime_adapters(cfg, ce, guard_only=True, ensure_apps=False, offline=True)
            try:
                self.assertIsNotNone(adapters.workspace)
                self.assertIsNone(adapters.forge)
                self.assertEqual(adapters.reviewers, ())
                self.assertEqual(adapters.trackers, ())
                self.assertEqual(adapters.guard_rules, ())
                self.assertIsNone(adapters.branch_validator)
            finally:
                adapters.close()

    def test_read_only_and_echo_spawn_zero_guards_trackers_or_ws_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _home, repo, state_dir, env = self._setup_repo(Path(tmp), include_needs_tickets=True)
            for label, pay in (
                ("read_file", {"cwd": str(repo), "session_id": "s1", "tool_name": "read_file", "args": {"Path": str(repo / "README.md")}}),
                ("echo_ok", {"cwd": str(repo), "session_id": "s1", "tool_name": "run_command", "args": {"CommandLine": "echo ok"}}),
            ):
                with self.subTest(case=label):
                    rc, out, err = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=json.dumps(pay))
                    self.assertEqual((rc, err), (0, ""), out)
                    self.assertEqual(json.loads(out)["decision"], "allow")
                    self.assertEqual(_read_jsonl(state_dir / "cmd-guard_guard_eval.jsonl"), [])
                    self.assertEqual(_read_jsonl(state_dir / "edit-guard_guard_eval.jsonl"), [])
                    self.assertEqual(_read_jsonl(state_dir / "demo-tracker_rpc.jsonl"), [])
                    self.assertEqual(_read_jsonl(state_dir / "demo-ws_rpc.jsonl"), [])
                    self.assertEqual(_read_jsonl(state_dir / "demo-forge_rpc.jsonl"), [])
                    self.assertEqual(_read_jsonl(state_dir / "demo-reviewer_rpc.jsonl"), [])

    def test_trigger_filtering_runs_matching_guard_dedupes_views_and_respects_needs_tickets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _home, repo, state_dir, env = self._setup_repo(Path(tmp), include_needs_tickets=False)
            # 1. git push matches cmd-guard trigger_commands; deduplicates views to 1 guard.eval RPC.
            pay_cmd = {"cwd": str(repo), "session_id": "s1", "tool_name": "run_command", "args": {"CommandLine": "git push origin feat/100"}}
            rc, out, err = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=json.dumps(pay_cmd))
            self.assertEqual((rc, err), (0, ""), out)
            cmd_evals = _read_jsonl(state_dir / "cmd-guard_guard_eval.jsonl")
            self.assertEqual(len(cmd_evals), 1)
            self.assertEqual(_read_jsonl(state_dir / "edit-guard_guard_eval.jsonl"), [])
            self.assertEqual(_read_jsonl(state_dir / "demo-tracker_rpc.jsonl"), [])

            # 2. slot_edit matches edit-guard; without needs_tickets, tracker is still skipped; ws.status called once.
            for p in state_dir.glob("*.jsonl"):
                p.unlink()
            pay_edit = {"cwd": str(repo), "session_id": "sess-1", "tool_name": "slot_edit", "args": {"target": "slot-42", "path": "src/a.py"}}
            rc2, out2, err2 = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=json.dumps(pay_edit))
            self.assertEqual((rc2, err2), (0, ""), out2)
            self.assertGreaterEqual(len(_read_jsonl(state_dir / "edit-guard_guard_eval.jsonl")), 1)
            self.assertEqual(_read_jsonl(state_dir / "cmd-guard_guard_eval.jsonl"), [])
            self.assertEqual(_read_jsonl(state_dir / "demo-tracker_rpc.jsonl"), [])
            ws_status_calls = [r for r in _read_jsonl(state_dir / "demo-ws_rpc.jsonl") if r["method"] == "workspace.status"]
            self.assertEqual(len(ws_status_calls), 1)

    def test_collect_guard_rules_fail_closed_when_no_triggers_declared(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, repo, state_dir = root / "home", root / "repo", root / "state"
            repo.mkdir()
            _install_plumbing_app(home, "legacy-guard", ["guard"])
            _install_plumbing_app(home, "scoped-guard", ["guard"], guard={"trigger_tools": ["slot_edit"]})
            with app_host.AppHost(home, project_root=repo, state_dir=state_dir) as host:
                rules = host.collect_guard_rules(["legacy-guard", "scoped-guard"], tool_name="read_file")
                names = [r.name for r in rules]
                self.assertEqual(names, ["legacy-guard:guard"])


class GuardStopAndBudgetTests(unittest.TestCase):
    """Tests for A-04: fast guard stop harness-only verify, ancestor cache, shared timeout budget."""

    def test_guard_stop_with_events_verifies_only_harness_apps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, state_dir, repo = root / "home", root / "state", root / "repo"
            _install_plumbing_app(home, "demo-ws", ["workspace"])
            _install_plumbing_app(home, "demo-forge", ["forge"])
            _install_plumbing_app(home, "demo-harness", ["harness"], guard={"response_mapping": {"stop_allow": "ok"}})
            _write_cfg(repo, "acme/stop", {"ws": {"app": "demo-ws"}, "forge": {"app": "demo-forge"}})
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state_dir)}
            verified: list[str] = []
            orig_verify = trust.verify_installed_app

            def _spy_verify(hd: Path, app_name: str, **kw: Any) -> dict[str, Any]:
                verified.append(app_name)
                return orig_verify(hd, app_name, **kw)

            pay = json.dumps({"cwd": str(repo), "session_id": "s1", "events": []})
            with mock.patch("runtime.trust.verify_installed_app", side_effect=_spy_verify):
                rc, out, err = _run_cli(["guard", "stop", "--stdin-json"], env=env, stdin_text=pay)
            self.assertEqual((rc, err), (0, ""), out)
            self.assertEqual(json.loads(out)["decision"], "ok")
            self.assertEqual(verified, ["demo-harness"])

    def test_app_process_call_shares_timeout_budget_across_init_and_rpc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, repo, state_dir = root / "home", root / "repo", root / "state"
            repo.mkdir()
            _install_custom_app(home, "slow-both", _SLOW_INIT_AND_RPC_APP, ["workspace"])
            with app_host.AppHost(home, project_root=repo, state_dir=state_dir) as host:
                ws = host.workspace_adapter("slow-both")
                t0 = time.monotonic()
                with self.assertRaises(app_host.AppHostError):
                    ws.status(repo, timeout=0.6)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.5, f"expected shared 0.6s budget, took {elapsed:.2f}s")


class CrossRepoSlotContextTests(unittest.TestCase):
    """Tests for A-07: resolve project config from slot's repo/workspace rather than unrelated host cwd."""

    def test_cross_repo_slot_uses_slot_project_config_instead_of_host_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, state_dir = root / "home", root / "state"
            repo_a, repo_b = root / "repo-a", root / "repo-b"
            _install_plumbing_app(home, "demo-ws", ["workspace"])
            _install_plumbing_app(home, "demo-forge", ["forge"])
            _install_plumbing_app(
                home,
                "demo-harness",
                ["harness"],
                guard={
                    "mcp_tool_suffixes": ["slot_edit"],
                    "mutating_tools": ["slot_edit", "write_file"],
                    "payload_mapping": {"workspace_id_keys": ["target", "slot_id"]},
                },
            )
            _write_cfg(repo_a, "acme/repo-a", {"ws": {"app": "demo-ws", "options": {"guard_protected_paths": ["only_a/**"]}}, "forge": {"app": "demo-forge"}})
            _write_cfg(repo_b, "acme/repo-b", {"ws": {"app": "demo-ws", "options": {"guard_protected_paths": ["secret_b/**"]}}, "forge": {"app": "demo-forge"}})
            state_dir.mkdir(parents=True, exist_ok=True)
            (state_dir / "scenario.json").write_text(
                json.dumps({
                    "leases": [{
                        "workspace_id": "slot-b",
                        "project_root": str(repo_b),
                        "repo": "acme/repo-b",
                        "holder": "sess-1",
                        "session_sha256": hashlib.sha256(b"sess-1").hexdigest(),
                        "branch": "feat/b",
                        "state": "active",
                    }]
                }),
                encoding="utf-8",
            )
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state_dir)}
            pay = json.dumps({
                "cwd": str(repo_a),
                "session_id": "sess-1",
                "tool_name": "call_mcp_tool",
                "args": {"ToolName": "slot_edit", "Arguments": {"target": "slot-b", "path": "secret_b/key.txt"}},
            })
            rc, out, err = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=pay)
            self.assertEqual((rc, err), (0, ""), out)
            data = json.loads(out)
            self.assertEqual(data["decision"], "deny", data)


class TrustStandaloneAndCliGuardTests(unittest.TestCase):
    """Tests for A-10: standalone confirm_owner, Tier 2 home config, OS metadata files, CLI help/upgrade --check."""

    def test_lb_gm_standalone_confirm_owner_asks_and_subagent_denies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = ProjectConfig(version=3, kind="repo", project_root=Path(tmp), repo="acme/example")
            rule = cli._lb_gm(cfg, Path(tmp) / "state")
            args = {"repo": "acme/example", "pr": 100, "expected_head_sha": "a" * 40, "confirm_owner": True}

            standalone_ctx = g_e.GuardContext(session_id="sess-1", root_session_id="sess-1", is_coordinator=False)
            dec_standalone = rule.mcp_matcher("gate_merge", args, standalone_ctx)
            self.assertIsNotNone(dec_standalone)
            assert dec_standalone is not None
            self.assertEqual(dec_standalone.action, "ask")

            subagent_ctx = g_e.GuardContext(session_id="sub-2", root_session_id="root-1", is_coordinator=False)
            dec_subagent = rule.mcp_matcher("gate_merge", args, subagent_ctx)
            self.assertIsNotNone(dec_subagent)
            assert dec_subagent is not None
            self.assertEqual(dec_subagent.action, "deny")
            self.assertIn("need coord", dec_subagent.reason)

    def test_assert_trusted_path_allows_tier2_home_config_but_blocks_project_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / ".delivery-gate"
            home.mkdir()
            (home / "config.json").write_text(json.dumps({"rules_dir": str(root / "rules")}), encoding="utf-8")
            lock_path = home / "apps.lock.json"
            lock_path.write_text('{"schema":1,"apps":{},"presets":{}}\n', encoding="utf-8")
            os.chmod(home, 0o755)
            os.chmod(lock_path, 0o444)

            trust.assert_trusted_path(lock_path, home_dir=home)

            proj = root / "proj"
            (proj / ".delivery-gate").mkdir(parents=True)
            (proj / ".delivery-gate" / "config.json").write_text('{"version":3}', encoding="utf-8")
            evil = proj / "apps.lock.json"
            evil.write_text("{}", encoding="utf-8")
            os.chmod(evil, 0o444)
            with self.assertRaises(trust.TrustError) as ctx:
                trust.assert_trusted_path(evil, home_dir=home)
            self.assertEqual(ctx.exception.code, "TAMPER_DETECTED")

    def test_verify_installed_app_ignores_os_metadata_only_and_rejects_pycache_and_pyc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            _install_plumbing_app(home, "meta-app", ["guard"])
            app_dir = home / "apps" / "meta-app"
            trust.clear_readonly(app_dir)
            for meta_name in (".DS_Store", "Thumbs.db", "desktop.ini"):
                mf = app_dir / meta_name
                mf.write_bytes(b"meta")
                os.chmod(mf, 0o444)
            trust.set_readonly(app_dir)
            ent = trust.verify_installed_app(home, "meta-app")
            self.assertEqual(ent["version"], "1.0.0")

            # __pycache__ / .pyc MUST still fail with TAMPER_DETECTED
            trust.clear_readonly(app_dir)
            pyc_dir = app_dir / "__pycache__"
            pyc_dir.mkdir()
            pyc_file = pyc_dir / "main.cpython-314.pyc"
            pyc_file.write_bytes(b"pyc")
            os.chmod(pyc_file, 0o444)
            trust.set_readonly(pyc_dir)
            trust.set_readonly(app_dir)
            with self.assertRaises(trust.TrustError) as ctx:
                trust.verify_installed_app(home, "meta-app")
            self.assertEqual(ctx.exception.code, "TAMPER_DETECTED")

    def test_build_cli_guard_rule_allows_help_and_upgrade_check(self) -> None:
        rule = cli.build_cli_guard_rule()
        ctx = g_e.GuardContext(session_id="s1")
        for argv in (
            ["delivery-gate", "app", "install", "--help"],
            ["delivery-gate", "upgrade", "-h"],
            ["delivery-gate", "upgrade", "--check"],
            ["delivery-gate", "override", "add", "--help"],
        ):
            with self.subTest(argv=argv):
                self.assertIsNone(rule.matcher("run_command", argv, ctx))
        for argv in (
            ["delivery-gate", "upgrade"],
            ["delivery-gate", "app", "install", "github"],
        ):
            with self.subTest(argv=argv):
                dec = rule.matcher("run_command", argv, ctx)
                self.assertIsNotNone(dec)
                assert dec is not None
                self.assertEqual(dec.action, "ask")


class ReadOnlyToolsEnvAndStderrTailTests(unittest.TestCase):
    """Tests for A-12: read_only_tools manifest plumbing, _OS_BASE_ENV expansion, and 4 KiB redacted stderr tail."""

    def test_read_only_tools_validated_loaded_and_populated_in_guard_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            _install_plumbing_app(home, "ro-harness", ["harness"], guard={"read_only_tools": ["read_file", "grep_search"]})
            gm = cli._load_gm(home)
            self.assertEqual(gm["read_only_tools"], ["read_file", "grep_search"])

    def test_os_base_env_includes_windows_xdg_proxy_ca_and_excludes_xdg_runtime_dir(self) -> None:
        src = {
            "PATH": "/usr/bin",
            "PATHEXT": ".COM;.EXE",
            "WINDIR": "C:\\Windows",
            "SYSTEMDRIVE": "C:",
            "XDG_CONFIG_HOME": "/xdg/config",
            "XDG_DATA_HOME": "/xdg/data",
            "XDG_CACHE_HOME": "/xdg/cache",
            "XDG_STATE_HOME": "/xdg/state",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "HTTP_PROXY": "http://proxy:8080",
            "HTTPS_PROXY": "http://proxy:8443",
            "NO_PROXY": "localhost",
            "ALL_PROXY": "socks5://proxy:1080",
            "SSL_CERT_FILE": "/etc/ssl/cert.pem",
            "REQUESTS_CA_BUNDLE": "/etc/ssl/ca.pem",
            "CURL_CA_BUNDLE": "/etc/ssl/curl.pem",
            "NODE_EXTRA_CA_CERTS": "/etc/ssl/node.pem",
            "GITHUB_TOKEN": "ghp_" + "x" * 36,
            "AWS_SECRET_ACCESS_KEY": "secret",
        }
        scrubbed = app_host.scrub_app_env(src)
        for keep in (
            "PATHEXT", "WINDIR", "SYSTEMDRIVE",
            "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME",
            "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
            "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
        ):
            self.assertIn(keep, scrubbed)
        self.assertNotIn("XDG_RUNTIME_DIR", scrubbed)
        self.assertNotIn("GITHUB_TOKEN", scrubbed)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", scrubbed)

    def test_app_process_buffers_4kib_redacted_stderr_tail_on_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, repo, state_dir = root / "home", root / "repo", root / "state"
            repo.mkdir()
            _install_custom_app(home, "crash-app", _STDERR_CRASH_APP, ["guard"])
            with app_host.AppHost(home, project_root=repo, state_dir=state_dir) as host:
                proc = host.process("crash-app")
                with self.assertRaises(app_host.AppHostError) as ctx:
                    proc.call("guard.eval", {"tool_name": "run_command"})
                msg = str(ctx.exception)
                self.assertIn("TAIL_MARKER_100", msg)
                self.assertIn("[REDACTED]", msg)
                self.assertNotIn("ghp_" + "a" * 36, msg)
                self.assertNotIn("supersecret999", msg)
                self.assertNotIn("deadbeef1234", msg)
                self.assertLessEqual(len(proc.stderr_tail.encode("utf-8")), 4096)


if __name__ == "__main__":
    unittest.main()
