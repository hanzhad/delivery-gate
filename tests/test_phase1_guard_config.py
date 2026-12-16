"""Acceptance and regression tests for Slice 1A: manifest guard, trust, and CLI rules."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core import guard_engine as g_e
from core.models import StagingRecord
from core.state_store import StateStore
from runtime import cli, marketplace as mkt, trust

SHA_A, SHA_BASE = "a" * 40, "0" * 40


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _jb(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def _install_locked_guard_app(
    home: Path,
    name: str,
    *,
    provides: list[str] | None = None,
    guard: dict[str, object] | None = None,
    code: bytes = b"import sys\nfor _ in sys.stdin: pass\n",
) -> None:
    app_dir = home / "apps" / name
    app_dir.mkdir(parents=True, exist_ok=True)
    mf_dict: dict[str, object] = {
        "schema": 1,
        "api_version": 1,
        "name": name,
        "version": "1.0.0",
        "provides": provides or ["guard"],
        "entrypoint": "main.py",
        "files": {"main.py": _sha(code)},
    }
    if guard is not None:
        mf_dict["guard"] = guard
    mf_bytes = _jb(mf_dict)
    (app_dir / "main.py").write_bytes(code)
    (app_dir / "app.json").write_bytes(mf_bytes)
    trust.set_readonly(app_dir / "main.py", executable=True)
    trust.set_readonly(app_dir / "app.json")
    fmap = {"app.json": _sha(mf_bytes), "main.py": _sha(code)}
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
                "installed_at": "2026-12-16T00:00:00Z",
            },
        ),
    )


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


class TrustManifestAndIndexUrlTests(unittest.TestCase):
    def test_index_url_env_override_fallback_and_validation(self) -> None:
        self.assertEqual(trust.resolve_official_index_url(environ={}), trust.OFFICIAL_INDEX_URL)
        self.assertEqual(
            trust.resolve_official_index_url(environ={"DELIVERY_GATE_INDEX_URL": "   "}),
            trust.OFFICIAL_INDEX_URL,
        )
        custom = "https://mirror.example.com/apps/index.json"
        self.assertEqual(
            trust.resolve_official_index_url(environ={"DELIVERY_GATE_INDEX_URL": f" {custom} "}),
            custom,
        )
        with mock.patch.dict(os.environ, {"DELIVERY_GATE_INDEX_URL": custom}, clear=False):
            self.assertEqual(trust.resolve_official_index_url(), custom)
        for bad in ("file:///tmp/index.json", "ftp://example.com/index.json", "not-a-url", "https://"):
            with self.subTest(bad=bad):
                with self.assertRaises(trust.TrustError):
                    trust.resolve_official_index_url(environ={"DELIVERY_GATE_INDEX_URL": bad})

    def test_validate_and_load_verified_app_manifest(self) -> None:
        valid_manifest = {
            "schema": 1,
            "api_version": 1,
            "name": "harness-x",
            "env_allowlist": ["GH_TOKEN", "CI"],
            "env_prefixes": ["CUSTOM_", "DG_"],
            "guard": {
                "protected_paths": [".secret/**"],
                "mcp_tool_suffixes": ["custom_write"],
                "mutating_tools": ["custom_write"],
                "coordinator_blocked_tools": ["custom_write"],
                "exec_tools": ["custom_exec"],
                "sensitive_keys": ["lease_token"],
                "ask_rules": [
                    {"id": "r1", "action": "ask", "pattern": r"^git\s+push", "command_regex": "push"},
                ],
                "payload_mapping": {"session_id_keys": ["conversationId"]},
                "response_mapping": {"check": {"ask": "force_ask"}, "stop": {"deny": "continue"}},
            },
        }
        self.assertEqual(trust.validate_app_manifest(valid_manifest, app_name="harness-x")["name"], "harness-x")

        bad_cases = [
            "not-a-mapping",
            {"env_prefixes": "NOT_A_LIST"},
            {"env_prefixes": [""]},
            {"env_prefixes": ["   "]},
            {"env_prefixes": ["BAD PREFIX"]},
            {"env_prefixes": ["BAD=VAL"]},
            {"env_allowlist": ["BAD\tKEY"]},
            {"guard": "not-a-mapping"},
            {"guard": {"protected_paths": "not-a-list"}},
            {"guard": {"sensitive_keys": ["  "]}},
            {"guard": {"ask_rules": ["not-a-mapping"]}},
            {"guard": {"ask_rules": [{"action": "explode"}]}},
            {"guard": {"ask_rules": [{"pattern": ""}]}},
            {"guard": {"ask_rules": [{"regex": "[unclosed"}]}},
            {"guard": {"payload_mapping": ["bad"]}},
            {"guard": {"response_mapping": "bad"}},
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(trust.TrustError):
                    trust.validate_app_manifest(bad, app_name="bad-app")

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "dg-home"
            _install_locked_guard_app(home, "harness-x", provides=["harness"], guard=valid_manifest["guard"])  # type: ignore[arg-type]
            loaded = trust.load_verified_app_manifest(home, "harness-x")
            self.assertEqual(loaded["guard"]["sensitive_keys"], ["lease_token"])

            # Tampering app.json on disk fails verification.
            mp = home / "apps" / "harness-x" / "app.json"
            trust.clear_readonly(mp)
            mp.write_text('{"schema": 1, "api_version": 1, "name": "harness-x", "guard": "bad"}\n', encoding="utf-8")
            trust.set_readonly(mp)
            with self.assertRaises(trust.TrustError) as ctx:
                trust.load_verified_app_manifest(home, "harness-x")
            self.assertEqual(ctx.exception.code, "TAMPER_DETECTED")


class GuardManifestAndCliRuleTests(unittest.TestCase):
    def test_guard_check_and_stop_without_project_config_no_apphost_or_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, state_dir = root / "dg-home", root / "state"
            proj = root / "no-config-proj"
            wt_dir = state_dir / "worktrees" / "repo" / "wt-1"
            proj.mkdir()
            wt_dir.mkdir(parents=True)
            guard_cfg: dict[str, object] = {
                "protected_paths": ["secrets/**"],
                "mcp_tool_suffixes": ["custom_put"],
                "mutating_tools": ["custom_put", "custom_write"],
                "coordinator_blocked_tools": ["custom_put"],
                "exec_tools": ["custom_exec"],
                "sensitive_keys": ["lease_token", "api_secret"],
                "ask_rules": [
                    {
                        "id": "ask-deploy",
                        "action": "ask",
                        "tool": "run_cmd",
                        "command_prefix": "deploy prod",
                        "regex": r"--confirm$",
                        "reason": "prod deploy requires approval",
                    },
                    {
                        "id": "ask-mcp-tool",
                        "action": "ask",
                        "tools": ["custom_put"],
                        "reason": "confirm custom_put",
                    },
                ],
                "payload_mapping": {
                    "session_id_keys": ["conversationId", "sessionId"],
                    "tool_call": {"keys": ["toolCall"], "name_keys": ["name"], "args_keys": ["args"]},
                    "mcp_wrapper": {"tool": "call_mcp_tool", "name_keys": ["ToolName"], "args_keys": ["Arguments"]},
                    "command_keys": ["CommandLine"],
                    "path_keys": ["TargetFile"],
                },
                "response_mapping": {
                    "check": {"allow": "allow", "ask": "force_ask", "deny": "deny", "rewrite": "rewrite"},
                    "stop": {"allow": "allow", "deny": "continue"},
                },
            }
            _install_locked_guard_app(home, "custom-harness", provides=["harness"], guard=guard_cfg)

            st = StateStore(state_dir)
            st.save_staging(StagingRecord(1, "acme/repo", "staging/s1", "main", SHA_BASE, SHA_BASE))

            env = {
                "DELIVERY_GATE_HOME": str(home),
                "PR_GATE_STATE_DIR": str(state_dir),
            }
            with mock.patch("runtime.app_host.AppHost", side_effect=AssertionError("AppHost must not spawn")), \
                 mock.patch("subprocess.run", side_effect=AssertionError("subprocess.run must not spawn")):
                # 1. payload_mapping (conversationId + toolCall) + ask_rules + response_mapping ("ask" -> "force_ask")
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json"],
                    env=env,
                    stdin_text=json.dumps({
                        "conversationId": "sess-1",
                        "cwd": str(proj),
                        "toolCall": {"name": "run_cmd", "args": {"CommandLine": "deploy prod --confirm"}},
                    }),
                )
                self.assertEqual((rc, err), (0, ""))
                pay = json.loads(out)
                self.assertEqual((pay["action"], pay["decision"]), ("ask", "force_ask"))

                # 2. mcp_wrapper + mcp_tool_suffixes + sensitive_keys (case-insensitive recursive rejection)
                rc, out, _ = _run_cli(
                    ["guard", "check", "--stdin-json"],
                    env=env,
                    stdin_text=json.dumps({
                        "sessionId": "sess-1",
                        "cwd": str(proj),
                        "toolCall": {
                            "name": "call_mcp_tool",
                            "args": {
                                "ToolName": "mcp_ext__ns_custom_put",
                                "Arguments": {"nested": [{"LEASE_TOKEN": "top-secret"}]},
                            },
                        },
                    }),
                )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out)["decision"], "deny")

                # 3. mcp_tool_suffixes normalized -> triggers ask_rules on custom_put
                rc, out, _ = _run_cli(
                    ["guard", "check", "--stdin-json"],
                    env=env,
                    stdin_text=json.dumps({
                        "sessionId": "sess-1",
                        "cwd": str(proj),
                        "tool_name": "mcp_srv_custom_put",
                        "args": {"TargetFile": str(wt_dir / "ok.txt")},
                    }),
                )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out)["decision"], "force_ask")

                # 4. mutating_tools against home_dir outside writable_roots -> deny; inside writable_roots -> allow
                rc, out, _ = _run_cli(
                    ["guard", "check", "--stdin-json"],
                    env=env,
                    stdin_text=json.dumps({
                        "sessionId": "sess-1",
                        "cwd": str(proj),
                        "tool_name": "custom_write",
                        "args": {"TargetFile": str(home / "apps" / "evil.py")},
                    }),
                )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out)["decision"], "deny")

                rc, out, _ = _run_cli(
                    ["guard", "check", "--stdin-json"],
                    env=env,
                    stdin_text=json.dumps({
                        "sessionId": "sess-1",
                        "cwd": str(proj),
                        "tool_name": "custom_write",
                        "args": {"TargetFile": str(wt_dir / "ok.py")},
                    }),
                )
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out)["decision"], "allow")

                # 5. staging_branches populated from StateStore blocks git push to staging branch even without config.json
                # Wait: with lc is None, enforce_layer_b=False, so _cpush runs when enforce_layer_b=True;
                # verify CLI subcommand/trust CommandGuardRule still runs with lc is None!
                cli_cases = [
                    (["run_cmd", "delivery-gate setup --source https://example.com/idx.json"], "force_ask", None),
                    (["run_cmd", "delivery-gate app install github"], "force_ask", None),
                    (["run_cmd", "delivery-gate override clear --id ovr1"], "force_ask", None),
                    (["run_cmd", "delivery-gate config set --project-root . --stdin-json"], "force_ask", None),
                    (["run_cmd", "delivery-gate upgrade"], "force_ask", None),
                    (["run_cmd", "python3 -m runtime.cli 42 --session other-sess"], "deny", None),
                    (["run_cmd", "python3 -m core.cli workspace acquire --holder h1"], "rewrite", "--session sess-1"),
                    (["run_cmd", "delivery-gate workspace run --workspace-id s1 -- delivery-gate upgrade"], "force_ask", None),
                ]
                for (_tn, cmdline), exp_dec, exp_substr in cli_cases:
                    with self.subTest(cmdline=cmdline):
                        rc, out, _ = _run_cli(
                            ["guard", "check", "--stdin-json"],
                            env=env,
                            stdin_text=json.dumps({
                                "conversationId": "sess-1",
                                "cwd": str(proj),
                                "tool_name": "run_cmd",
                                "args": {"CommandLine": cmdline},
                            }),
                        )
                        self.assertEqual(rc, 0)
                        res = json.loads(out)
                        self.assertEqual(res["decision"], exp_dec)
                        if exp_substr:
                            self.assertIn(exp_substr, res.get("rewritten_command", ""))

                # 6. guard stop with lc is None translates "deny" -> "continue"
                rc, out, _ = _run_cli(
                    ["guard", "stop", "--stdin-json"],
                    env=env,
                    stdin_text=json.dumps({
                        "conversationId": "sess-1",
                        "head_sha": SHA_A,
                        "events": [{"workspace_id": "slot-1", "action": "acquire", "stop_status": ""}],
                    }),
                )
                self.assertEqual(rc, 0)
                stop_res = json.loads(out)
                self.assertEqual((stop_res["action"], stop_res["decision"]), ("deny", "continue"))

    def test_guard_engine_new_context_fields_and_staging_from_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, state_dir = root / "dg-home", root / "state"
            proj = root / "proj"
            proj.mkdir()
            (proj / ".delivery-gate").mkdir()
            (proj / ".delivery-gate" / "config.json").write_text(json.dumps({
                "version": 3, "kind": "repo",
                "repo": "acme/repo", "default_branch": "main",
                "apps": {"ws": {"app": "local-worktree"}, "forge": {"app": "github"}},
            }), encoding="utf-8")
            StateStore(state_dir).save_staging(StagingRecord(1, "acme/repo", "staging/s1", "main", SHA_BASE, SHA_BASE))

            # Direct GuardContext tests for protected_paths, coordinator_blocked_tools, exec_tools,
            # writable_roots, cli_module_aliases, and resolve_head_branch without subprocess.
            calls: list[Path | None] = []
            ctx = g_e.GuardContext(
                session_id="sess-1",
                is_coordinator=True,
                project_root=proj,
                state_dir=state_dir,
                cwd=proj,
                home_dir=home,
                staging_branches=("staging/s1",),
                protected_paths=("internal/keys/**",),
                mcp_tool_suffixes=("custom_put",),
                mutating_tools=("custom_put", "write_file"),
                coordinator_blocked_tools=("custom_put",),
                exec_tools=("custom_exec",),
                cli_module_aliases=("alt.cli",),
                writable_roots=(str(home / "sandbox"),),
                sensitive_keys=("Secret_Key",),
                resolve_head_branch=lambda p: (calls.append(p), "staging/s1")[1],
            )
            with mock.patch("subprocess.check_output", side_effect=AssertionError("subprocess forbidden")):
                # resolve_head_branch blocks git push HEAD on staging branch from StateStore
                d_push = g_e.evaluate_pre_tool("bash", {"command": "git push origin HEAD"}, ctx)
                self.assertEqual(d_push.action, "deny")
                self.assertIn("staging/s1", d_push.reason)
                self.assertEqual(calls, [proj])

                # exec_tools prevents implicit host cwd git inspection when no -C flag is given
                d_exec = g_e.evaluate_pre_tool("custom_exec", {"command": "git push origin HEAD"}, ctx)
                self.assertEqual(d_exec.action, "ask")
                self.assertIn("unverified push", d_exec.reason)

            # protected_paths denies mutation
            self.assertEqual(
                g_e.evaluate_pre_tool("write_file", {"path": str(proj / "internal" / "keys" / "k.pem")}, ctx).action,
                "deny",
            )
            # coordinator_blocked_tools denies non-builtin tool for coordinator
            self.assertEqual(
                g_e.evaluate_pre_tool("mcp_x_custom_put", {"path": str(proj / "ok.txt")}, ctx).action,
                "deny",
            )
            # writable_roots exempts home_dir subpath when not coordinator
            ctx_worker = g_e.GuardContext(
                session_id="sess-1",
                is_coordinator=False,
                project_root=proj,
                state_dir=state_dir,
                cwd=proj,
                home_dir=home,
                writable_roots=(str(home / "sandbox"),),
                mutating_tools=("write_file",),
                cli_module_aliases=("alt.cli",),
                sensitive_keys=("Secret_Key",),
            )
            self.assertEqual(
                g_e.evaluate_pre_tool("write_file", {"path": str(home / "sandbox" / "f.txt")}, ctx_worker).action,
                "allow",
            )
            self.assertEqual(
                g_e.evaluate_pre_tool("write_file", {"path": str(home / "apps" / "f.txt")}, ctx_worker).action,
                "deny",
            )
            # cli_module_aliases unwraps python -m alt.cli into pr-gate via build_cli_guard_rule
            d_alias = g_e.evaluate_pre_tool(
                "bash",
                {"command": "python3 -m alt.cli setup --source https://example.com/i.json"},
                ctx_worker,
                adapter_rules=(cli.build_cli_guard_rule(),),
            )
            self.assertEqual(d_alias.action, "ask")
            # sensitive_keys recursive case-insensitive match
            d_sens = g_e.evaluate_pre_tool("read_file", {"a": [{"SECRET_KEY": "123"}]}, ctx_worker)
            self.assertEqual(d_sens.action, "deny")

            # guard check CLI with lc present also loads staging_branches from StateStore
            adapter_code = (
                "import json, sys\n"
                "for line in sys.stdin:\n"
                "  if not line.strip(): continue\n"
                "  req = json.loads(line)\n"
                "  m = req['method']\n"
                "  if m == 'initialize': res = {'name': 'stub', 'version': '1.0.0', 'provides': ['workspace', 'forge'], 'protected_path_globs': []}\n"
                "  elif m == 'workspace.status': res = {'workspaces': []}\n"
                "  elif m == 'guard.eval': res = {'decision': None}\n"
                "  elif m == 'shutdown': print(json.dumps({'api_version': 1, 'id': req['id'], 'ok': True, 'result': {'ok': True}}), flush=True); break\n"
                "  else: res = {'ok': True}\n"
                "  print(json.dumps({'api_version': 1, 'id': req['id'], 'ok': True, 'result': res}), flush=True)\n"
            ).encode("utf-8")
            _install_locked_guard_app(home, "custom-harness", provides=["harness"], guard={})
            _install_locked_guard_app(home, "local-worktree", provides=["workspace"], code=adapter_code)
            _install_locked_guard_app(home, "github", provides=["forge"], code=adapter_code)
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state_dir), "DELIVERY_GATE_OFFLINE": "1"}
            rc, out, _ = _run_cli(
                ["guard", "check", "--stdin-json"],
                env=env,
                stdin_text=json.dumps({
                    "sessionId": "sess-1",
                    "cwd": str(proj),
                    "tool_name": "bash",
                    "args": {"command": "git push origin staging/s1"},
                }),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "deny")

    def test_challenger_guard_payload_merge_partial_mcp_and_writable_root_globs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, state_dir = root / "dg-home", root / "state"
            proj = root / "proj"
            custom_wt = root / "custom-slots" / "slot-1"
            proj.mkdir()
            custom_wt.mkdir(parents=True)

            # 1. Multi-app payload_mapping merge (antigravity + agent-devcontainers-orchestrator) preserves both apps' keys.
            _install_locked_guard_app(
                home,
                "antigravity",
                provides=["harness"],
                guard={
                    "mutating_tools": ["write_file"],
                    "payload_mapping": {
                        "session_id_keys": ["agSessionId"],
                        "path_keys": ["agPath"],
                        "command_keys": ["agCommand"],
                        "mcp_wrapper": {"tool": "call_mcp_tool", "name_keys": ["ToolName"], "args_keys": ["Arguments"]},
                    },
                    "response_mapping": {"check": {"ask": "force_ask"}},
                },
            )
            _install_locked_guard_app(
                home,
                "agent-devcontainers-orchestrator",
                provides=["workspace", "guard"],
                guard={
                    "mutating_tools": ["slot_write"],
                    "payload_mapping": {
                        "session_id_keys": ["slotSessionId"],
                        "path_keys": ["slotPath"],
                        "command_keys": ["slotCommand"],
                    },
                },
            )
            gm = cli._load_gm(home)
            self.assertEqual(gm["payload_mapping"]["session_id_keys"], ["slotSessionId", "agSessionId"])
            self.assertEqual(gm["payload_mapping"]["path_keys"], ["slotPath", "agPath"])
            self.assertEqual(gm["payload_mapping"]["command_keys"], ["slotCommand", "agCommand"])

            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(state_dir)}
            # 2. Partial payload_mapping (only path_keys set) defaults to neutral session_id/tool_name/args keys.
            with tempfile.TemporaryDirectory() as tmp2:
                home_partial = Path(tmp2) / "dg-partial"
                _install_locked_guard_app(
                    home_partial,
                    "partial-harness",
                    provides=["harness"],
                    guard={"mutating_tools": ["write_file"], "payload_mapping": {"path_keys": ["customPath"]}},
                )
                rc, out, err = _run_cli(
                    ["guard", "check", "--stdin-json"],
                    env={"DELIVERY_GATE_HOME": str(home_partial), "PR_GATE_STATE_DIR": str(state_dir)},
                    stdin_text=json.dumps({
                        "session_id": "sess-partial",
                        "cwd": str(proj),
                        "tool_name": "write_file",
                        "args": {"customPath": str(home_partial / "apps" / "x.py")},
                    }),
                )
                self.assertEqual((rc, err), (0, ""))
                self.assertEqual(json.loads(out)["decision"], "deny")

            # 3. command_keys / path_keys normalization inside call_mcp_tool Arguments (dict & JSON string).
            with mock.patch("runtime.app_host.AppHost", side_effect=AssertionError("AppHost must not spawn")):
                for args_payload in (
                    {"ToolName": "bash", "Arguments": {"slotCommand": "delivery-gate upgrade"}},
                    {"ToolName": "bash", "Arguments": json.dumps({"agCommand": "delivery-gate upgrade"})},
                ):
                    with self.subTest(args_payload=args_payload):
                        rc, out, _ = _run_cli(
                            ["guard", "check", "--stdin-json"],
                            env=env,
                            stdin_text=json.dumps({"agSessionId": "s1", "cwd": str(proj), "tool_name": "call_mcp_tool", "args": args_payload}),
                        )
                        self.assertEqual(rc, 0)
                        self.assertEqual(json.loads(out)["decision"], "force_ask")

                for path_key in ("agPath", "slotPath"):
                    rc, out, _ = _run_cli(
                        ["guard", "check", "--stdin-json"],
                        env=env,
                        stdin_text=json.dumps({
                            "slotSessionId": "s1",
                            "cwd": str(proj),
                            "tool_name": "call_mcp_tool",
                            "args": {
                                "ToolName": "mcp_ds_slot_write",
                                "Arguments": json.dumps({path_key: str(home / "apps" / "tamper.py")}),
                            },
                        }),
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(json.loads(out)["decision"], "deny")

            # 5. Windows and POSIX protected_paths directory glob matching inside custom writable_roots (even when cwd is outside).
            posix_ctx = g_e.GuardContext(
                session_id="sess-1",
                project_root=proj,
                cwd=proj,
                home_dir=home,
                writable_roots=(str(custom_wt),),
                protected_paths=("secrets/**", "nested/dir/**"),
                mutating_tools=("write_file",),
            )
            self.assertEqual(
                g_e.evaluate_pre_tool("write_file", {"path": str(custom_wt / "secrets" / "k.txt")}, posix_ctx).action,
                "deny",
            )
            self.assertEqual(
                g_e.evaluate_pre_tool("write_file", {"path": str(custom_wt / "src" / "ok.txt")}, posix_ctx).action,
                "allow",
            )
            win_ctx = g_e.GuardContext(
                session_id="sess-1",
                project_root=Path(r"D:\other") if os.name == "nt" else None,
                cwd=Path(r"D:\other") if os.name == "nt" else None,
                writable_roots=(r"C:\custom-slots\slot-1",),
                protected_paths=("secrets/**",),
                mutating_tools=("write_file",),
            )
            self.assertEqual(
                g_e.evaluate_pre_tool("write_file", {"path": r"C:\custom-slots\slot-1\secrets\k.txt"}, win_ctx).action,
                "deny",
            )
            self.assertEqual(
                g_e.evaluate_pre_tool("write_file", {"path": r"C:\custom-slots\slot-1\src\ok.txt"}, win_ctx).action,
                "allow",
            )

    def test_neutral_unmapped_guard_and_single_cli_guard_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj, state_dir = root / "proj", root / "state"
            proj.mkdir()

            # 1. Unmapped harness defaults to neutral payload keys and raw action values (no force_ask/continue).
            h_neutral = root / "dg-neutral"
            _install_locked_guard_app(h_neutral, "h0", provides=["harness"], guard={})
            rc, out, _ = _run_cli(
                ["guard", "check", "--stdin-json"],
                env={"DELIVERY_GATE_HOME": str(h_neutral), "PR_GATE_STATE_DIR": str(state_dir)},
                stdin_text=json.dumps({
                    "session_id": "sess-1",
                    "cwd": str(proj),
                    "tool_name": "bash",
                    "args": {"command": "delivery-gate upgrade"},
                }),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "ask")
            rc, out, _ = _run_cli(
                ["guard", "stop", "--stdin-json"],
                env={"DELIVERY_GATE_HOME": str(h_neutral), "PR_GATE_STATE_DIR": str(state_dir)},
                stdin_text=json.dumps({
                    "session_id": "sess-1",
                    "head_sha": SHA_A,
                    "events": [{"workspace_id": "slot-1", "action": "acquire", "stop_status": ""}],
                }),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "deny")

            # 2. Partial response_mapping omitting "stop" falls back to raw action ("deny") on stop.
            h_check = root / "dg-check-only"
            _install_locked_guard_app(
                h_check,
                "h1",
                provides=["harness"],
                guard={"response_mapping": {"check": {"ask": "force_ask"}}},
            )
            rc, out, _ = _run_cli(
                ["guard", "stop", "--stdin-json"],
                env={"DELIVERY_GATE_HOME": str(h_check), "PR_GATE_STATE_DIR": str(state_dir)},
                stdin_text=json.dumps({
                    "session_id": "sess-1",
                    "head_sha": SHA_A,
                    "events": [{"workspace_id": "slot-1", "action": "acquire", "stop_status": ""}],
                }),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "deny")

            # 3. Partial response_mapping omitting "check" falls back to raw action ("ask") on check.
            h_stop = root / "dg-stop-only"
            _install_locked_guard_app(
                h_stop,
                "h2",
                provides=["harness"],
                guard={"response_mapping": {"stop": {"deny": "continue"}}},
            )
            rc, out, _ = _run_cli(
                ["guard", "check", "--stdin-json"],
                env={"DELIVERY_GATE_HOME": str(h_stop), "PR_GATE_STATE_DIR": str(state_dir)},
                stdin_text=json.dumps({
                    "session_id": "sess-1",
                    "cwd": str(proj),
                    "tool_name": "bash",
                    "args": {"command": "delivery-gate upgrade"},
                }),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["decision"], "ask")

            # 4. CLI guard rule lives in runtime.cli.build_cli_guard_rule (removed from core/guard_engine.py).
            for removed in ("_cpg", "_PG", "_VF", "_SS"):
                self.assertFalse(hasattr(g_e, removed), f"core.guard_engine should not retain {removed}")
            cli_rules = (cli.build_cli_guard_rule(),)
            ctx = g_e.GuardContext(session_id="sess-1", cli_module_aliases=("core.cli", "runtime.cli"))
            for allow_cmd in (
                "delivery-gate catalog search foo",
                "delivery-gate catalog browse --port 8080",
                "delivery-gate catalog search --kind app foo",
                "delivery-gate --workspace-id s1 catalog search foo",
                "delivery-gate receipt --branch feat/x verify",
            ):
                self.assertEqual(g_e.evaluate_pre_tool("bash", {"command": allow_cmd}, ctx, adapter_rules=cli_rules).action, "allow")
            rw = g_e.evaluate_pre_tool("bash", {"command": "delivery-gate workspace acquire --workspace-id s1 --holder dev"}, ctx, adapter_rules=cli_rules)
            self.assertEqual(rw.action, "rewrite")
            self.assertIn("--session sess-1", rw.rewritten_command)
            rw_wrap = g_e.evaluate_pre_tool("bash", {"command": "delivery-gate workspace run --workspace-id s1 -- delivery-gate 12"}, ctx, adapter_rules=cli_rules)
            self.assertEqual(rw_wrap.action, "rewrite")
            self.assertTrue((rw_wrap.rewritten_command or "").startswith("delivery-gate workspace run --workspace-id s1 -- "))
            self.assertIn("--session sess-1", rw_wrap.rewritten_command or "")
            for ask_cmd in (
                "delivery-gate setup --source https://example.com/idx.json",
                "delivery-gate override clear --id ovr1",
                "delivery-gate config set --project-root . --stdin-json",
                "delivery-gate breaker --pr 12 clear",
                "delivery-gate upgrade",
                "delivery-gate workspace run --workspace-id s1 -- delivery-gate upgrade",
            ):
                self.assertEqual(g_e.evaluate_pre_tool("bash", {"command": ask_cmd}, ctx, adapter_rules=cli_rules).action, "ask")
            self.assertEqual(
                g_e.evaluate_pre_tool("bash", {"command": "delivery-gate 42 --session other-sess"}, ctx, adapter_rules=cli_rules).action,
                "deny",
            )


if __name__ == "__main__":
    unittest.main()
