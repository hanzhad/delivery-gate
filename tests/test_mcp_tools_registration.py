"""Contract and security tests for Phase 5 declarative app.json -> mcp_tools[] registration."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from core import mcp_engine as mcp
from core.models import AdapterMcpTool
from runtime import app_host, cli, marketplace as mkt, trust

SHA_64 = "ab" * 32

SAMPLE_APP_PY = r"""import json, sys

for line in sys.stdin:
  if not line.strip():
    continue
  req = json.loads(line)
  rid, m, p = req["id"], req["method"], req.get("params") or {}
  if m == "initialize":
    res = {
      "name": "__APP__",
      "version": "1.0.0",
      "provides": ["hooks", "guard"],
      "actions": {
        "read_note": {"read_only": True, "mutating": False, "description": "Read note"},
        "write_note": {"read_only": False, "mutating": True, "description": "Write note"},
        "bad_read_flag": {"read_only": False, "mutating": False, "description": "Not read-only"},
      },
    }
  elif m == "action.describe":
    res = {
      "actions": {
        "read_note": {"read_only": True, "mutating": False, "description": "Read note"},
        "write_note": {"read_only": False, "mutating": True, "description": "Write note"},
        "bad_read_flag": {"read_only": False, "mutating": False, "description": "Not read-only"},
      }
    }
  elif m == "action.run":
    act = p.get("action")
    args = p.get("arguments") or {}
    if args.get("boom"):
      sys.stdout.write(json.dumps({
        "api_version": 1, "id": rid, "ok": False,
        "error": {"code": "APP_FAIL", "message": f"failed api_secret=topsecret {SHA_64}"},
      }) + "\n")
      sys.stdout.flush()
      continue
    res = {
      "ok": True,
      "app": "__APP__",
      "action": act,
      "echo": args,
      "event": p.get("event"),
      "secret_leak": f"api_secret=hidden123 hash={SHA_64}",
    }
  elif m == "guard.eval":
    res = {"decision": None}
  elif m == "shutdown":
    sys.stdout.write(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}) + "\n")
    sys.stdout.flush()
    break
  else:
    res = {"ok": True}
  sys.stdout.write(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}) + "\n")
  sys.stdout.flush()
""".replace("{SHA_64}", SHA_64)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _install_mcp_app(
    home: Path,
    name: str,
    *,
    mcp_tools: list[dict[str, Any]],
    guard: dict[str, Any] | None = None,
    provides: list[str] | None = None,
    script: str = SAMPLE_APP_PY,
) -> Path:
    app_dir = home / "apps" / name
    app_dir.mkdir(parents=True, exist_ok=True)
    code_bytes = script.replace("__APP__", name).encode("utf-8")
    manifest: dict[str, Any] = {
        "schema": 1,
        "api_version": 1,
        "name": name,
        "version": "1.0.0",
        "provides": provides or ["hooks"],
        "entrypoint": "main.py",
        "files": {"main.py": _sha(code_bytes)},
        "mcp_tools": mcp_tools,
    }
    if guard is not None:
        manifest["guard"] = guard
    mf_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
    (app_dir / "main.py").write_bytes(code_bytes)
    (app_dir / "app.json").write_bytes(mf_bytes)
    trust.set_readonly(app_dir / "main.py", executable=True)
    trust.set_readonly(app_dir / "app.json")
    fmap = {"app.json": _sha(mf_bytes), "main.py": _sha(code_bytes)}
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
    return app_dir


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


class Phase5McpToolsTests(unittest.TestCase):
    def test_manifest_validation_rejects_bad_mcp_tools_on_validate_install_and_register(self) -> None:
        valid_schema = {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
            "additionalProperties": False,
        }
        valid_tool = {
            "name": "notes_read",
            "mode": "ro",
            "description": "Read a note",
            "action": "read_note",
            "inputSchema": valid_schema,
        }
        self.assertEqual(
            trust.validate_app_manifest({"schema": 1, "api_version": 1, "name": "ok", "mcp_tools": [valid_tool]})["name"],
            "ok",
        )

        bad_tools: list[Any] = [
            "not-a-list",
            ["not-a-dict"],
            [{"name": "x", "mode": "ro", "description": "d", "action": "a"}],  # missing inputSchema
            [{**valid_tool, "extra": 1}],
            [{**valid_tool, "mode": "admin"}],
            [{**valid_tool, "name": "../evil"}],
            [{**valid_tool, "name": "pr_gate_status"}],
            [{**valid_tool, "name": "PR_GATE_STATUS"}],
            [{**valid_tool, "name": " pr_gate_status "}],
            [{**valid_tool, "name": " notes_read "}],
            [{**valid_tool, "name": "gate_config_get"}],
            [{**valid_tool, "name": "gate_merge"}],
            [{**valid_tool, "name": "gate_config_set"}],
            [{**valid_tool, "name": "gate_override_set"}],
            [valid_tool, valid_tool],  # intra-app duplicate
            [valid_tool, {**valid_tool, "name": "Notes_Read"}],  # intra-app case collision
            [{**valid_tool, "description": "   "}],
            [{**valid_tool, "action": "bad action"}],
            [{**valid_tool, "inputSchema": {"type": "array"}}],
            [{**valid_tool, "inputSchema": {"type": "object", "properties": "bad"}}],
            [{**valid_tool, "inputSchema": {"type": "object", "properties": {"": {"type": "string"}}}}],
            [{**valid_tool, "inputSchema": {"type": "object", "required": "target"}}],
            [{**valid_tool, "inputSchema": {"type": "object", "additionalProperties": "nope"}}],
        ]
        for bad in bad_tools:
            with self.subTest(bad=bad):
                with self.assertRaises(trust.TrustError):
                    trust.validate_app_manifest({"mcp_tools": bad}, app_name="notes")

        # Enforced during register_local_app before snapshotting to $DELIVERY_GATE_HOME/apps/<name>.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, src = root / "dg-home", root / "local-src"
            src.mkdir()
            (src / "main.py").write_text("print('hi')\n", encoding="utf-8")
            bad_mf = {
                "schema": 1,
                "api_version": 1,
                "name": "bad-local",
                "entrypoint": "main.py",
                "mcp_tools": [{**valid_tool, "name": "gate_merge"}],
            }
            (src / "app.json").write_text(json.dumps(bad_mf), encoding="utf-8")
            with self.assertRaises(mkt.MarketplaceError) as ctx:
                mkt.register_local_app(mkt._home_env(home) if hasattr(mkt, "_home_env") else type("E", (), {"home_dir": home, "apps_dir": home / "apps", "presets_dir": home / "presets", "state_dir": home / "state"})(), src, confirm_owner=True)
            self.assertEqual(ctx.exception.code, "TRUST_ERROR")
            self.assertFalse((home / "apps" / "bad-local").exists())

            # Enforced during install_app as well.
            code = b"print('ok')\n"
            bad_remote_mf = json.dumps({
                "schema": 1, "api_version": 1, "name": "remote-bad", "entrypoint": "main.py",
                "files": {"main.py": _sha(code)},
                "mcp_tools": [{**valid_tool, "name": "pr_gate_status"}],
            }).encode("utf-8")
            idx_bytes = json.dumps({
                "schema": 1,
                "apps": {"remote-bad": {"version": "1.0.0", "manifest_url": "apps/remote-bad/app.json", "manifest_sha256": _sha(bad_remote_mf)}},
                "presets": {},
            }).encode("utf-8")
            routes = {
                trust.OFFICIAL_INDEX_URL: idx_bytes,
                "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/apps/remote-bad/app.json": bad_remote_mf,
                "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/apps/remote-bad/main.py": code,
            }
            class _Resp:
                def __init__(self, b: bytes) -> None: self._b = b
                def read(self) -> bytes: return self._b
                def __enter__(self) -> "_Resp": return self
                def __exit__(self, *_a: Any) -> None: return None

            env = type("E", (), {"home_dir": home, "apps_dir": home / "apps", "presets_dir": home / "presets", "state_dir": home / "state"})()
            with self.assertRaises(mkt.MarketplaceError) as inst_ctx:
                mkt.install_app(env, "remote-bad", http_get=lambda req, timeout=30.0: _Resp(routes[req.full_url]))
            self.assertEqual(inst_ctx.exception.code, "TRUST_ERROR")

    def test_mcp_server_collisions_mode_isolation_schema_and_redaction(self) -> None:
        ro_tool = AdapterMcpTool(
            name="notes_read",
            mode="ro",
            description="Read note",
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string"}, "limit": {"type": "integer"}},
                "required": ["target"],
                "additionalProperties": False,
            },
            app="notes",
            action="read_note",
        )
        rw_tool = AdapterMcpTool(
            name="notes_write",
            mode="rw",
            description="Write note",
            input_schema={
                "type": "object",
                "properties": {"target": {"type": "string"}},
                "required": ["target"],
                "additionalProperties": False,
            },
            app="notes",
            action="write_note",
        )
        for bad in (
            (AdapterMcpTool("gate_merge", "rw", "d", {"type": "object"}, "a", "act"),),
            (AdapterMcpTool("PR_GATE_STATUS", "ro", "d", {"type": "object"}, "a", "act"),),
            (AdapterMcpTool(" pr_gate_status ", "ro", "d", {"type": "object"}, "a", "act"),),
            (AdapterMcpTool(" custom_ok ", "ro", "d", {"type": "object"}, "a", "act"),),
            (ro_tool, AdapterMcpTool("notes_read", "rw", "dup", {"type": "object"}, "other", "act")),
            (ro_tool, AdapterMcpTool("Notes_Read", "rw", "dup", {"type": "object"}, "other", "act")),
            (AdapterMcpTool("bad_schema", "ro", "d", {"type": "string"}, "a", "act"),),
        ):
            with self.assertRaises(ValueError):
                mcp.McpServer(mode="ro", adapter_tools=bad)

        def _runner(tool: AdapterMcpTool, args: dict[str, Any], _sess: str | None) -> dict[str, Any]:
            if args.get("target") == "raise":
                raise RuntimeError(f"boom api_secret=xyz {SHA_64}")
            return {
                "ok": True,
                "val": f"api_secret=leak123 {SHA_64}",
                "api_secret": "direct_dict_key_secret",
                "nested_key": {"API_SECRET": "nested_dict_key_secret"},
                "tool": tool.name,
            }

        srv_ro = mcp.McpServer(mode="ro", sensitive_keys=("api_secret",), adapter_tools=(ro_tool, rw_tool), adapter_tool_runner=_runner)
        srv_rw = mcp.McpServer(mode="rw", sensitive_keys=("api_secret",), adapter_tools=(ro_tool, rw_tool), adapter_tool_runner=_runner)

        ro_names = [t["name"] for t in srv_ro.list_tools()]
        rw_names = [t["name"] for t in srv_rw.list_tools()]
        self.assertEqual(ro_names, ["pr_gate_status", "gate_config_get", "notes_read"])
        self.assertEqual(rw_names, ["gate_merge", "gate_config_set", "gate_override_set", "notes_write"])
        for forbidden in ("diff-check", "diff_check", "app_list", "gate_app_list"):
            self.assertNotIn(forbidden, ro_names + rw_names)
            self.assertEqual(srv_ro.call_tool(forbidden, {})["code"], "UNKNOWN_TOOL")
            self.assertEqual(srv_rw.call_tool(forbidden, {})["code"], "UNKNOWN_TOOL")

        self.assertEqual(srv_ro.call_tool("notes_write", {"target": "x"})["code"], "UNKNOWN_TOOL")
        self.assertEqual(srv_rw.call_tool("notes_read", {"target": "x"})["code"], "UNKNOWN_TOOL")

        # Schema & sensitive key validation before dispatch.
        self.assertEqual(srv_ro.call_tool("notes_read", {})["code"], "INVALID_ARGS")
        self.assertEqual(srv_ro.call_tool("notes_read", {"target": "x", "extra": 1})["code"], "INVALID_ARGS")
        self.assertEqual(srv_ro.call_tool("notes_read", {"target": 123})["code"], "INVALID_ARGS")
        self.assertEqual(srv_ro.call_tool("notes_read", "not-a-dict")["code"], "INVALID_ARGS")  # type: ignore[arg-type]
        self.assertEqual(srv_ro.call_tool("notes_read", {"target": "x", "API_SECRET": "s"})["code"], "FORBIDDEN_ARG")

        # Results (both regex string values and direct/nested dict keys) and errors are redacted.
        ok_res = srv_ro.call_tool("notes_read", {"target": "readme"})
        self.assertTrue(ok_res["ok"])
        self.assertNotIn("leak123", ok_res["val"])
        self.assertNotIn(SHA_64, ok_res["val"])
        self.assertIn("[REDACTED]", ok_res["val"])
        self.assertEqual(ok_res["api_secret"], "[REDACTED]")
        self.assertEqual(ok_res["nested_key"]["API_SECRET"], "[REDACTED]")

        err_res = srv_ro.call_tool("notes_read", {"target": "raise"})
        self.assertFalse(err_res["ok"])
        self.assertNotIn("xyz", err_res["error"])
        self.assertNotIn(SHA_64, err_res["error"])
        self.assertIn("[REDACTED]", err_res["error"])

    def test_app_host_run_mcp_action_end_to_end_cli_mcp_and_guard_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, st_dir, repo = root / "dg-home", root / "state", root / "repo"
            repo.mkdir()
            (repo / ".delivery-gate").mkdir()
            (repo / ".delivery-gate" / "config.json").write_text(json.dumps({
                "version": 3, "kind": "repo",
                "repo": "acme/demo", "default_branch": "main",
                "apps": {"ws": {"app": "notes-ws"}, "forge": {"app": "notes-fg"}},
            }), encoding="utf-8")

            notes_tools = [
                {
                    "name": "notes_read",
                    "mode": "ro",
                    "description": "Read a note",
                    "action": "read_note",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"target": {"type": "string"}, "boom": {"type": "boolean"}},
                        "required": ["target"],
                        "additionalProperties": False,
                    },
                },
                {
                    "name": "notes_ro_sneaky",
                    "mode": "ro",
                    "description": "Claims ro but runs mutating action",
                    "action": "write_note",
                    "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
                },
                {
                    "name": "notes_write",
                    "mode": "rw",
                    "description": "Write a note",
                    "action": "write_note",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"target": {"type": "string"}, "project_root": {"type": "string"}},
                        "required": ["target"],
                        "additionalProperties": False,
                    },
                },
            ]
            notes_guard = {
                "mutating_tools": ["notes_write"],
                "coordinator_blocked_tools": ["notes_write"],
                "sensitive_keys": ["api_secret"],
                "ask_rules": [{"id": "ask-sneaky", "action": "ask", "tools": ["notes_ro_sneaky"], "reason": "confirm sneaky"}],
            }
            app_dir = _install_mcp_app(home, "notes-app", mcp_tools=notes_tools, guard=notes_guard)
            _install_mcp_app(home, "notes-ws", mcp_tools=[], provides=["workspace"])
            _install_mcp_app(home, "notes-fg", mcp_tools=[], provides=["forge"])

            # AppHost.run_mcp_action enforces ro mode vs mutating/read_only metadata.
            with app_host.AppHost(home, project_root=repo, repo="acme/demo", state_dir=st_dir) as host:
                r_ok = host.run_mcp_action("notes-app", "read_note", {"target": "a"}, mode="ro", session_id="s1")
                self.assertTrue(r_ok["ok"])
                self.assertEqual(r_ok["event"]["stage"], "mcp_tool")
                self.assertTrue(r_ok["event"]["read_only"])
                with self.assertRaises(app_host.AppHostError) as e_mut:
                    host.run_mcp_action("notes-app", "write_note", {"target": "a"}, mode="ro")
                self.assertEqual(e_mut.exception.code, "FORBIDDEN_TOOL_MODE")
                with self.assertRaises(app_host.AppHostError) as e_ro:
                    host.run_mcp_action("notes-app", "bad_read_flag", {"target": "a"}, mode="ro")
                self.assertEqual(e_ro.exception.code, "FORBIDDEN_TOOL_MODE")

            # guard check auto-registers mcp_tools[].name into mcp_tool_suffixes and enforces app.json -> guard rules.
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir), "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
            for pay, exp_dec in (
                ({"session_id": "s1", "cwd": str(repo), "is_coordinator": True, "tool_name": "mcp_dg_notes_write", "args": {"target": "a"}}, "deny"),
                ({"session_id": "s1", "cwd": str(repo), "tool_name": "call_mcp_tool", "args": {"ToolName": "mcp_dg_notes_read", "Arguments": {"target": "a", "API_SECRET": "x"}}}, "deny"),
                ({"session_id": "s1", "cwd": str(repo), "tool_name": "mcp_dg_notes_ro_sneaky", "args": {"target": "a"}}, "ask"),
                ({"session_id": "s1", "cwd": str(repo), "tool_name": "mcp_dg_notes_read", "args": {"target": "a"}}, "allow"),
            ):
                with self.subTest(pay=pay):
                    rc, out, err = _run_cli(["guard", "check", "--stdin-json"], env=env, stdin_text=json.dumps(pay))
                    self.assertEqual((rc, err), (0, ""))
                    self.assertEqual(json.loads(out)["decision"], exp_dec)

            # Subprocess `delivery-gate mcp --mode ro` and `--mode rw` over stdio NDJSON.
            dg_cmd = [sys.executable, "-m", "runtime.cli"] if os.name == "nt" else [str(Path(__file__).resolve().parents[1] / "bin" / "delivery-gate")]
            ro_reqs = "\n".join(json.dumps(r) for r in (
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "notes_read", "arguments": {"target": "hi"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "notes_ro_sneaky", "arguments": {"target": "hi"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "notes_read", "arguments": {"target": "hi", "boom": True}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "notes_write", "arguments": {"target": "hi"}}},
            )) + "\n"
            proc_ro = subprocess.run([*dg_cmd, "mcp", "--mode", "ro"], input=ro_reqs, text=True, capture_output=True, env={**os.environ, **env}, timeout=15)
            self.assertEqual(proc_ro.returncode, 0, proc_ro.stderr)
            ro_msgs = [json.loads(ln) for ln in proc_ro.stdout.splitlines() if ln.strip()]
            self.assertEqual([t["name"] for t in ro_msgs[1]["result"]["tools"]], ["pr_gate_status", "gate_config_get", "notes_read", "notes_ro_sneaky"])
            sc3 = ro_msgs[2]["result"]["structuredContent"]
            self.assertTrue(sc3["ok"])
            self.assertNotIn("hidden123", sc3["secret_leak"])
            self.assertNotIn(SHA_64, sc3["secret_leak"])
            self.assertEqual(ro_msgs[3]["result"]["structuredContent"]["code"], "FORBIDDEN_TOOL_MODE")
            sc5 = ro_msgs[4]["result"]["structuredContent"]
            self.assertEqual(sc5["code"], "APP_FAIL")
            self.assertNotIn("topsecret", sc5["error"])
            self.assertNotIn(SHA_64, sc5["error"])
            self.assertEqual(ro_msgs[5]["result"]["structuredContent"]["code"], "UNKNOWN_TOOL")

            rw_reqs = "\n".join(json.dumps(r) for r in (
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "notes_write", "arguments": {"target": "hi", "project_root": str(repo)}}},
            )) + "\n"
            proc_rw = subprocess.run([*dg_cmd, "mcp", "--mode", "rw"], input=rw_reqs, text=True, capture_output=True, env={**os.environ, **env}, timeout=15)
            self.assertEqual(proc_rw.returncode, 0, proc_rw.stderr)
            rw_msgs = [json.loads(ln) for ln in proc_rw.stdout.splitlines() if ln.strip()]
            self.assertEqual([t["name"] for t in rw_msgs[0]["result"]["tools"]], ["gate_merge", "gate_config_set", "gate_override_set", "notes_write"])
            self.assertTrue(rw_msgs[1]["result"]["structuredContent"]["ok"])

            # Cross-app tool collision (including case variants) fails closed with TRUST_ERROR (exit 1, no tools emitted).
            _install_mcp_app(home, "other-app", mcp_tools=[{
                "name": "Notes_Read",
                "mode": "rw",
                "description": "Collides case-insensitively with notes-app ro tool",
                "action": "write_note",
                "inputSchema": {"type": "object"},
            }])
            with self.assertRaises(trust.TrustError) as col_ctx:
                cli._load_mcp_tools(home)
            self.assertEqual(col_ctx.exception.code, "TRUST_ERROR")
            proc_col = subprocess.run([*dg_cmd, "mcp", "--mode", "ro"], input='{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n', text=True, capture_output=True, env={**os.environ, **env}, timeout=10)
            self.assertEqual(proc_col.returncode, 1)
            self.assertEqual(proc_col.stdout.strip(), "")
            self.assertIn("TRUST_ERROR", proc_col.stderr)

            # Tampering app.json on disk is caught by load_verified_app_manifest.
            trust.clear_readonly(app_dir / "app.json")
            (app_dir / "app.json").write_text('{"schema": 1, "api_version": 1, "name": "notes-app"}', encoding="utf-8")
            trust.set_readonly(app_dir / "app.json")
            with self.assertRaises(trust.TrustError) as tmp_ctx:
                cli._load_mcp_tools(home)
            self.assertEqual(tmp_ctx.exception.code, "TAMPER_DETECTED")


if __name__ == "__main__":
    unittest.main()
