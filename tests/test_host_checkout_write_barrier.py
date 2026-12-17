"""Black-box unit tests for host-checkout write barrier and workspace rule hints (issue #87)."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from core import guard_engine as ge
from core.models import AppBinding, GateOverride, GatePolicy, ProjectConfig
from runtime import cli, cli_env, trust
from tests._helpers import _jb, _sha, install_fake_app


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _future_iso(hours: int = 2) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat().replace("+00:00", "Z")


def _past_iso(hours: int = 2) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat().replace("+00:00", "Z")


def _make_config(
    root: Path,
    *,
    pr_gate_required: bool = True,
    overrides: tuple[GateOverride, ...] = (),
    workspace_app: str = "local-worktree",
    workspace_options: dict[str, str] | None = None,
) -> ProjectConfig:
    return ProjectConfig(
        version=3,
        kind="repo",
        project_root=root,
        repo="acme/example",
        default_branch="main",
        gates=GatePolicy(pr_gate_required=pr_gate_required),
        apps=(
            AppBinding("ws", workspace_app, provides=("workspace", "guard"), options=workspace_options or {}),
            AppBinding("forge", "github", provides=("forge", "guard")),
        ),
        overrides=overrides,
    )


def _run_cli(argv: list[str], *, env: dict[str, str], stdin_text: str = "") -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with (
        mock.patch.dict(os.environ, env, clear=False),
        mock.patch("sys.stdin", io.StringIO(stdin_text)),
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(err),
    ):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


class HostCheckoutWriteBarrierTests(unittest.TestCase):
    def _worker_ctx(
        self,
        root: Path,
        *,
        state_dir: Path | None = None,
        cwd: Path | None = None,
        session_id: str = "worker-1",
        root_session_id: str = "",
        writable_roots: tuple[str, ...] = (),
        workspace_rule_hint: str = "",
    ) -> ge.GuardContext:
        kwargs: dict[str, object] = {
            "session_id": session_id,
            "root_session_id": root_session_id,
            "is_coordinator": False,
            "project_root": root,
            "state_dir": state_dir,
            "cwd": cwd if cwd is not None else root,
            "mutating_tools": (
                "write_file",
                "edit_file",
                "write_to_file",
                "replace_file_content",
                "slot_write",
                "slot_edit",
                "slot_put",
            ),
            "mcp_tool_suffixes": ("slot_write", "slot_edit", "slot_put"),
            "writable_roots": writable_roots,
        }
        if workspace_rule_hint:
            kwargs["workspace_rule_hint"] = workspace_rule_hint
        return ge.GuardContext(**kwargs)  # type: ignore[arg-type]

    def test_non_coordinator_mutating_tools_denied_in_project_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            wt_dir = Path(tmp) / "worktrees"
            root.mkdir(parents=True)
            cfg_locked = _make_config(root, pr_gate_required=True)
            ctx = self._worker_ctx(root, writable_roots=(str(wt_dir),))

            denied_calls = (
                ("write_file", {"TargetFile": str(root / "core" / "app.py")}),
                ("write_file", {"Path": str(root / "core" / "app.py")}),
                ("write_file", {"path": "core/app.py"}),
                ("edit_file", {"TargetFile": str(root / "README.md")}),
                ("edit_file", {"Path": str(root / "README.md")}),
                ("run_command", {"CommandLine": "touch README.md"}),
                ("run_command", {"CommandLine": 'git commit -m "direct edit"'}),
            )
            for tool, args in denied_calls:
                with self.subTest(tool=tool, args=args):
                    dec = ge.evaluate_pre_tool(
                        tool,
                        args,
                        ctx,
                        config_loader=lambda _r: cfg_locked,
                        enforce_layer_b=True,
                    )
                    self.assertEqual(dec.action, "deny")
                    self.assertTrue(dec.reason.strip())
                    self.assertNotEqual(dec.reason, "coordinator barrier")

            for ro_tool in ("read_file", "view_file"):
                with self.subTest(ro_tool=ro_tool):
                    dec = ge.evaluate_pre_tool(
                        ro_tool,
                        {"Path": str(root / "core" / "app.py")},
                        ctx,
                        config_loader=lambda _r: cfg_locked,
                        enforce_layer_b=True,
                    )
                    self.assertEqual(dec.action, "allow")

    def test_non_coordinator_mcp_workspace_tools_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir(parents=True)
            cfg_locked = _make_config(root, pr_gate_required=True)
            ctx = self._worker_ctx(root, cwd=root)

            mcp_calls = (
                ("slot_write", {"target": "slot-1", "path": "core/app.py", "content": "x"}),
                ("slot_edit", {"target": "slot-1", "path": "core/app.py", "old_text": "a", "new_text": "b"}),
                ("slot_put", {"target": "slot-1", "path": "core/app.py"}),
                ("mcp_agent-devcontainers-orchestrator_mcp_slot_write", {"target": "slot-1", "path": "core/app.py", "content": "x"}),
                ("mcp_agent-devcontainers-orchestrator_mcp_slot_edit", {"target": "slot-1", "path": "core/app.py"}),
                ("mcp_agent-devcontainers-orchestrator_mcp_slot_put", {"target": "slot-1", "path": "core/app.py"}),
                (
                    "call_mcp_tool",
                    {"ToolName": "slot_write", "Arguments": {"target": "slot-1", "path": "core/app.py", "content": "x"}},
                ),
                (
                    "call_mcp_tool",
                    {"ToolName": "slot_edit", "Arguments": {"target": "slot-1", "path": "core/app.py"}},
                ),
                (
                    "call_mcp_tool",
                    {"ToolName": "slot_put", "Arguments": {"target": "slot-1", "path": "core/app.py"}},
                ),
            )
            for tool, args in mcp_calls:
                with self.subTest(tool=tool, args=args):
                    dec = ge.evaluate_pre_tool(
                        tool,
                        args,
                        ctx,
                        config_loader=lambda _r: cfg_locked,
                        enforce_layer_b=True,
                    )
                    self.assertEqual(dec.action, "allow")

    def test_non_coordinator_writable_roots_and_relative_worktrees_dir_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            wt_abs = Path(tmp) / "worktrees"
            root.mkdir(parents=True)
            wt_abs.mkdir(parents=True)
            cfg_locked = _make_config(root, pr_gate_required=True)

            ctx_abs = self._worker_ctx(root, writable_roots=(str(wt_abs),))
            for tool, args in (
                ("write_file", {"TargetFile": str(wt_abs / "wt-1" / "core" / "app.py")}),
                ("edit_file", {"Path": str(wt_abs / "wt-1" / "core" / "app.py")}),
                ("run_command", {"CommandLine": f"touch {wt_abs / 'wt-1' / 'a.txt'}"}),
            ):
                with self.subTest(abs_wt=(tool, args)):
                    dec = ge.evaluate_pre_tool(tool, args, ctx_abs, config_loader=lambda _r: cfg_locked)
                    self.assertEqual(dec.action, "allow")

            for rel_wt in (".worktrees", "./.worktrees"):
                ctx_rel = self._worker_ctx(root, cwd=root, writable_roots=(rel_wt,))
                for tool, args in (
                    ("write_file", {"TargetFile": str(root / ".worktrees" / "wt-1" / "core" / "app.py")}),
                    ("edit_file", {"Path": ".worktrees/wt-1/core/app.py"}),
                ):
                    with self.subTest(rel_wt=rel_wt, tool=tool, args=args):
                        dec = ge.evaluate_pre_tool(tool, args, ctx_rel, config_loader=lambda _r: cfg_locked)
                        self.assertEqual(dec.action, "allow")

                dec_host = ge.evaluate_pre_tool(
                    "write_file",
                    {"TargetFile": str(root / "core" / "app.py")},
                    ctx_rel,
                    config_loader=lambda _r: cfg_locked,
                )
                self.assertEqual(dec_host.action, "deny")

    def test_non_coordinator_outside_project_root_or_non_governed_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            outside = Path(tmp) / "outside"
            root.mkdir(parents=True)
            outside.mkdir(parents=True)
            cfg_locked = _make_config(root, pr_gate_required=True)
            cfg_open = _make_config(root, pr_gate_required=False)
            ctx = self._worker_ctx(root)

            for tool, args in (
                ("write_file", {"TargetFile": str(outside / "notes.txt")}),
                ("edit_file", {"Path": str(outside / "notes.txt")}),
                ("run_command", {"CommandLine": f"touch {outside / 'notes.txt'}"}),
            ):
                with self.subTest(outside=(tool, args)):
                    dec = ge.evaluate_pre_tool(
                        tool,
                        args,
                        ctx,
                        config_loader=lambda _r: cfg_locked,
                        enforce_layer_b=True,
                    )
                    self.assertEqual(dec.action, "allow")

            for tool, args in (
                ("write_file", {"TargetFile": str(root / "core" / "app.py")}),
                ("edit_file", {"Path": str(root / "core" / "app.py")}),
            ):
                with self.subTest(non_governed=(tool, args)):
                    dec = ge.evaluate_pre_tool(
                        tool,
                        args,
                        ctx,
                        config_loader=lambda _r: cfg_locked,
                        enforce_layer_b=False,
                    )
                    self.assertEqual(dec.action, "allow")

            dec_open = ge.evaluate_pre_tool(
                "write_file",
                {"TargetFile": str(root / "core" / "app.py")},
                ctx,
                config_loader=lambda _r: cfg_open,
                enforce_layer_b=True,
            )
            self.assertEqual(dec_open.action, "allow")

    def test_non_coordinator_active_session_override_allows_host_checkout_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir(parents=True)

            ovr_worker = GateOverride(
                id="ovr-worker",
                scope={"session": "worker-1"},
                pr_gate_required=False,
                reason="owner approved direct edit",
                expires_at=_future_iso(),
                session_sha256=_sha256("worker-1"),
            )
            ovr_root = GateOverride(
                id="ovr-root",
                scope={"session": "root-1"},
                pr_gate_required=False,
                reason="owner approved root session",
                expires_at=_future_iso(),
                session_sha256=_sha256("root-1"),
            )
            ovr_expired = GateOverride(
                id="ovr-expired",
                scope={"session": "worker-1"},
                pr_gate_required=False,
                reason="expired",
                expires_at=_past_iso(),
                session_sha256=_sha256("worker-1"),
            )
            ovr_other = GateOverride(
                id="ovr-other",
                scope={"session": "other-sess"},
                pr_gate_required=False,
                reason="other session",
                expires_at=_future_iso(),
                session_sha256=_sha256("other-sess"),
            )

            ctx_direct = self._worker_ctx(root, session_id="worker-1", root_session_id="")
            ctx_subagent = self._worker_ctx(root, session_id="worker-1", root_session_id="root-1")
            write_args = {"TargetFile": str(root / "core" / "app.py")}

            self.assertEqual(
                ge.evaluate_pre_tool(
                    "write_file",
                    write_args,
                    ctx_direct,
                    config_loader=lambda _r: _make_config(root, overrides=(ovr_worker,)),
                ).action,
                "allow",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "write_file",
                    write_args,
                    ctx_subagent,
                    config_loader=lambda _r: _make_config(root, overrides=(ovr_root,)),
                ).action,
                "allow",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "write_file",
                    write_args,
                    ctx_subagent,
                    config_loader=lambda _r: _make_config(root, overrides=(ovr_worker,)),
                ).action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "write_file",
                    write_args,
                    ctx_direct,
                    config_loader=lambda _r: _make_config(root, overrides=(ovr_expired,)),
                ).action,
                "deny",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "write_file",
                    write_args,
                    ctx_direct,
                    config_loader=lambda _r: _make_config(root, overrides=(ovr_other,)),
                ).action,
                "deny",
            )

    def test_powershell_write_cmdlets_denied_in_project_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            outside = Path(tmp) / "outside"
            root.mkdir(parents=True)
            outside.mkdir(parents=True)
            cfg_locked = _make_config(root, pr_gate_required=True)
            ctx = self._worker_ctx(root, cwd=root)

            ps_write_cmds = (
                "Set-Content -Path core/app.py -Value 'x'",
                "set-content core/app.py 'x'",
                "Out-File -FilePath core/app.py -InputObject 'x'",
                "Add-Content core/app.py 'line'",
                "New-Item -ItemType File -Path core/new.py",
                "Remove-Item core/app.py",
                "Move-Item core/a.py core/b.py",
                f"Copy-Item {outside / 'src.py'} core/dest.py",
                "pwsh -NoProfile -Command \"Set-Content -Path core/app.py -Value 'x'\"",
                "powershell -Command \"Remove-Item core/app.py\"",
            )
            for cmd in ps_write_cmds:
                with self.subTest(cmd=cmd):
                    dec = ge.evaluate_pre_tool(
                        "run_command",
                        {"CommandLine": cmd},
                        ctx,
                        config_loader=lambda _r: cfg_locked,
                    )
                    self.assertEqual(dec.action, "deny")

            outside_cmd = f"Set-Content -Path {outside / 'out.txt'} -Value 'x'"
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "run_command",
                    {"CommandLine": outside_cmd},
                    ctx,
                    config_loader=lambda _r: cfg_locked,
                ).action,
                "allow",
            )
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "run_command",
                    {"CommandLine": "Get-Content core/app.py"},
                    ctx,
                    config_loader=lambda _r: cfg_locked,
                ).action,
                "allow",
            )

    def test_multi_segment_bypass_denied_per_segment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            outside = Path(tmp) / "outside"
            wt_dir = Path(tmp) / "worktrees" / "wt-1"
            root.mkdir(parents=True)
            outside.mkdir(parents=True)
            wt_dir.mkdir(parents=True)
            outside_file = outside / "info.txt"
            cfg_locked = _make_config(root, pr_gate_required=True)
            ctx = self._worker_ctx(root, cwd=root, writable_roots=(str(wt_dir),))

            for cmd in (
                'cat README.md && git commit -m "x"',
                f'cat {outside_file} && git commit -m "x"',
                f"cat {outside_file}; git add -A",
            ):
                with self.subTest(deny_cmd=cmd):
                    dec = ge.evaluate_pre_tool(
                        "run_command",
                        {"CommandLine": cmd},
                        ctx,
                        config_loader=lambda _r: cfg_locked,
                    )
                    self.assertEqual(dec.action, "deny")

            allow_cmd = f'cat {outside_file} && git -C {wt_dir} commit -m "x"'
            self.assertEqual(
                ge.evaluate_pre_tool(
                    "run_command",
                    {"CommandLine": allow_cmd},
                    ctx,
                    config_loader=lambda _r: cfg_locked,
                ).action,
                "allow",
            )

    def test_read_with_external_redirect_not_falsely_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            outside = Path(tmp) / "outside"
            root.mkdir(parents=True)
            outside.mkdir(parents=True)
            outside_out = outside / "out.txt"
            outside_in = outside / "in.txt"
            cfg_locked = _make_config(root, pr_gate_required=True)
            ctx = self._worker_ctx(root, cwd=root)

            for cmd in (
                f"cat README.md > {outside_out}",
                f"cat {root / 'README.md'} >> {outside_out}",
            ):
                with self.subTest(allow_redir=cmd):
                    dec = ge.evaluate_pre_tool(
                        "run_command",
                        {"CommandLine": cmd},
                        ctx,
                        config_loader=lambda _r: cfg_locked,
                    )
                    self.assertEqual(dec.action, "allow")

            for cmd in (
                "echo hi > README.md",
                f"cat {outside_in} > {root / 'README.md'}",
            ):
                with self.subTest(deny_redir=cmd):
                    dec = ge.evaluate_pre_tool(
                        "run_command",
                        {"CommandLine": cmd},
                        ctx,
                        config_loader=lambda _r: cfg_locked,
                    )
                    self.assertEqual(dec.action, "deny")

    def test_workspace_rule_hint_in_guard_context_and_cli_run_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            root.mkdir(parents=True)
            cfg_locked = _make_config(root, pr_gate_required=True)

            hint_path = ".agents/rules/dg-ws.md"
            ctx_hint = self._worker_ctx(root, workspace_rule_hint=hint_path)
            dec = ge.evaluate_pre_tool(
                "write_file",
                {"TargetFile": str(root / "core" / "app.py")},
                ctx_hint,
                config_loader=lambda _r: cfg_locked,
            )
            self.assertEqual(dec.action, "deny")
            self.assertIn(hint_path, dec.reason)
            reason_lo = dec.reason.lower()
            self.assertTrue(
                any(tok in reason_lo for tok in ("fail-fast", "fail fast", "stop", "report", "do not", "blocked")),
                f"expected fail-fast guidance in reason, got: {dec.reason!r}",
            )
            self.assertTrue(
                any(tok in reason_lo for tok in ("read", "rule", "workspace", "isolated", "slot", "worktree")),
                f"expected workspace rule reference in reason, got: {dec.reason!r}",
            )

            ctx_no_hint = self._worker_ctx(root)
            dec_no_hint = ge.evaluate_pre_tool(
                "write_file",
                {"TargetFile": str(root / "core" / "app.py")},
                ctx_no_hint,
                config_loader=lambda _r: cfg_locked,
            )
            self.assertEqual(dec_no_hint.action, "deny")
            self.assertNotIn("None", dec_no_hint.reason)
            self.assertNotIn("()", dec_no_hint.reason)

            # End-to-end _run_guard wiring via CLI: populates workspace_rule_hint from _rule_hint_path.
            home = base / "home"
            st_dir = base / "state"
            wt_path = base / "slots" / "slot-1"
            (root / ".delivery-gate").mkdir(parents=True, exist_ok=True)
            wt_path.mkdir(parents=True, exist_ok=True)
            ws_app = "agent-devcontainers-orchestrator"
            install_fake_app(home, ws_app, ["workspace", "guard"])
            install_fake_app(home, "github", ["forge", "guard"])
            install_fake_app(
                home,
                "harness-x",
                ["harness"],
                guard={
                    "mutating_tools": ["write_file", "edit_file"],
                    "protected_paths": [".agents/rules/dg-*.md"],
                },
            )
            (root / ".delivery-gate" / "config.json").write_text(
                json.dumps(
                    {
                        "version": 3,
                        "kind": "repo",
                        "repo": "acme/example",
                        "default_branch": "main",
                        "pr_gate_required": True,
                        "apps": {
                            "ws": {"app": ws_app},
                            "forge": {"app": "github"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir)}

            fake_ws = mock.MagicMock()
            fake_ws.writable_roots.return_value = (wt_path,)
            fake_ws.guard_rules.return_value = ()
            fake_fg = mock.MagicMock()
            fake_fg.guard_rules.return_value = ()
            fake_reg = cli_env.RuntimeAdapters(workspace=fake_ws, forge=fake_fg)

            proj_rule = root / ".agents" / "rules" / f"dg-{ws_app}.md"
            proj_rule.parent.mkdir(parents=True, exist_ok=True)
            proj_rule.write_text("# workspace rule\n", encoding="utf-8")

            with mock.patch("runtime.cli_env.build_runtime_adapters", return_value=fake_reg):
                rc, out, _ = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "project_root": str(root),
                            "session_id": "worker-cli",
                            "is_coordinator": False,
                            "tool_name": "write_file",
                            "args": {"TargetFile": str(root / "core" / "app.py")},
                        }
                    ),
                )
                self.assertEqual(rc, 0, out)
                res = json.loads(out)
                self.assertEqual(res["decision"], "deny")
                self.assertIn(f".agents/rules/dg-{ws_app}.md", res["reason"])

                # Writing inside writable_roots via CLI is allowed for non-coordinator.
                rc_wt, out_wt, _ = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "project_root": str(root),
                            "session_id": "worker-cli",
                            "is_coordinator": False,
                            "tool_name": "write_file",
                            "args": {"TargetFile": str(wt_path / "core" / "app.py")},
                        }
                    ),
                )
                self.assertEqual(rc_wt, 0, out_wt)
                self.assertEqual(json.loads(out_wt)["decision"], "allow")

                # When project rule file is removed, falls back to $DELIVERY_GATE_HOME/apps/<ws>/AGENTS.md.
                proj_rule.unlink()
                ws_dir = home / "apps" / ws_app
                agents_doc = ws_dir / "AGENTS.md"
                ab = b"# workspace AGENTS\n"
                agents_doc.write_bytes(ab)
                trust.set_readonly(agents_doc)
                gjp = ws_dir / "app.json"
                man = json.loads(gjp.read_text(encoding="utf-8"))
                man["files"]["AGENTS.md"] = _sha(ab)
                mb = _jb(man)
                trust.clear_readonly(gjp)
                gjp.write_bytes(mb)
                trust.set_readonly(gjp)
                main_sha = _sha((ws_dir / "main.py").read_bytes())
                trust.update_apps_lock(
                    home,
                    lambda d: d["apps"][ws_app].__setitem__(
                        "files",
                        {"app.json": _sha(mb), "main.py": main_sha, "AGENTS.md": _sha(ab)},
                    ),
                )

                rc_fb, out_fb, _ = _run_cli(
                    ["guard", "check", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=json.dumps(
                        {
                            "project_root": str(root),
                            "session_id": "worker-cli",
                            "is_coordinator": False,
                            "tool_name": "write_file",
                            "args": {"TargetFile": str(root / "core" / "app.py")},
                        }
                    ),
                )
                self.assertEqual(rc_fb, 0, out_fb)
                res_fb = json.loads(out_fb)
                self.assertEqual(res_fb["decision"], "deny")
                self.assertIn(str(agents_doc), res_fb["reason"])


if __name__ == "__main__":
    unittest.main()
