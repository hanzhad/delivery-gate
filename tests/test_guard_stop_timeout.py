"""Black-box unit tests for guard stop timeout and workspace-only loading (#86)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from core.models import WorkspaceLease
from runtime import app_host as ah, cli, cli_env, marketplace as mkt, trust
from tests._helpers import _jb, _sha, install_fake_app


SLOW_WORKSPACE_APP_PY = r"""import json, sys, time
for line in sys.stdin:
  line = line.strip()
  if not line:
    continue
  req = json.loads(line)
  rid, m, p = req["id"], req["method"], req.get("params") or {}
  if m == "initialize":
    res = {"name": "slow-ws", "version": "1.0.0", "provides": ["workspace"], "actions": {}}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True)
    break
  elif m == "workspace.status":
    time.sleep(7.5)
    res = {
        "workspaces": [{
            "workspace_id": "slot-slow",
            "kind": "slow-ws",
            "project_root": p["project_root"],
            "branch": "feat/slow",
            "holder": "sess-1",
            "state": "active",
            "created_at": "2026-01-01T00:00:00Z",
            "session_sha256": "a" * 64,
        }]
    }
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
"""


def _install_slow_workspace_app(home: Path, name: str = "slow-ws") -> None:
    """Install a locked fake workspace app whose status RPC sleeps 7.5s."""
    app_dir = home / "apps" / name
    app_dir.mkdir(parents=True, exist_ok=True)
    script = SLOW_WORKSPACE_APP_PY.encode("utf-8")
    manifest = _jb({
        "schema": 1,
        "api_version": 1,
        "name": name,
        "version": "1.0.0",
        "provides": ["workspace"],
        "summary": "Slow workspace app for timeout testing",
        "entrypoint": "main.py",
        "files": {"main.py": _sha(script)},
        "actions": {},
    })
    (app_dir / "main.py").write_bytes(script)
    (app_dir / "app.json").write_bytes(manifest)
    trust.set_readonly(app_dir / "main.py", executable=True)
    trust.set_readonly(app_dir / "app.json")
    fmap = {"app.json": _sha(manifest), "main.py": _sha(script)}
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


def _write_repo_config(repo: Path, *, apps: dict[str, dict[str, object]]) -> None:
    """Write a minimal v3 delivery-gate config inside repo."""
    cfg_dir = repo / ".delivery-gate"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.json").write_text(
        json.dumps({
            "version": 3,
            "kind": "repo",
            "repo": "acme/example",
            "default_branch": "main",
            "apps": apps,
        }),
        encoding="utf-8",
    )


def _run_cli(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    stdin_text: str = "",
) -> tuple[int, str, str]:
    """Run runtime.cli.main in-process with captured stdio."""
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


class GuardStopTimeoutTests(unittest.TestCase):
    """Verify fast, fail-open guard stop behavior and workspace-only adapter loading."""

    def test_guard_stop_with_events_skips_build_runtime_adapters(self) -> None:
        """Skip adapter initialization when stdin payload provides an events list."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, st_dir, repo = root / "home", root / "state", root / "repo"
            install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
            install_fake_app(home, "github", ["forge", "guard"])
            _write_repo_config(
                repo,
                apps={
                    "ws": {"app": "agent-devcontainers-orchestrator"},
                    "forge": {"app": "github"},
                },
            )
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir)}

            cases = [
                ("empty_events", [], "allow"),
                (
                    "active_event",
                    [{"workspace_id": "slot-1", "action": "acquire", "stop_status": ""}],
                    "deny",
                ),
            ]
            for label, events, expected_action in cases:
                with self.subTest(case=label):
                    payload = json.dumps({
                        "project_root": str(repo),
                        "session_id": f"sess-{label}",
                        "head_sha": "sha1",
                        "events": events,
                    })
                    with mock.patch(
                        "runtime.cli_env.build_runtime_adapters",
                        side_effect=AssertionError("build_runtime_adapters must not be called"),
                    ) as mock_build:
                        rc, out, err = _run_cli(
                            ["guard", "stop", "--stdin-json", "--json"],
                            env=env,
                            stdin_text=payload,
                        )
                    self.assertEqual(rc, 0, f"stderr={err} stdout={out}")
                    data = json.loads(out)
                    self.assertTrue(data["ok"])
                    self.assertEqual(data["action"], expected_action)
                    mock_build.assert_not_called()

    def test_guard_stop_without_events_uses_workspace_only_adapters(self) -> None:
        """Pass workspace_only=True to build_runtime_adapters when events are omitted."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, st_dir, repo = root / "home", root / "state", root / "repo"
            install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
            install_fake_app(home, "github", ["forge", "guard"])
            _write_repo_config(
                repo,
                apps={
                    "ws": {"app": "agent-devcontainers-orchestrator"},
                    "forge": {"app": "github"},
                },
            )
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir)}

            class _FakeWorkspace:
                def status(self, *_args: object, **_kwargs: object) -> list[WorkspaceLease]:
                    return [
                        WorkspaceLease(
                            workspace_id="slot-1",
                            project_root=repo,
                            holder="sess-1",
                            branch="feat/t1",
                            state="active",
                        )
                    ]

            fake_adapters = cli_env.RuntimeAdapters(
                workspace=_FakeWorkspace(),
                forge=None,
                trackers=(),
                reviewers=(),
                protected_path_globs=(),
                action_resolver=lambda *_a, **_k: None,
                app_host=None,
            )
            payload = json.dumps({
                "project_root": str(repo),
                "session_id": "sess-1",
                "head_sha": "sha1",
            })
            with mock.patch("runtime.cli_env.build_runtime_adapters", return_value=fake_adapters) as mock_build:
                rc, out, err = _run_cli(
                    ["guard", "stop", "--stdin-json", "--json"],
                    env=env,
                    stdin_text=payload,
                )

            self.assertEqual(rc, 0, f"stderr={err} stdout={out}")
            data = json.loads(out)
            self.assertTrue(data["ok"])
            self.assertEqual(data["action"], "deny")
            mock_build.assert_called_once()
            self.assertIs(mock_build.call_args.kwargs.get("workspace_only"), True)

    def test_build_runtime_adapters_workspace_only_skips_forge_and_guard(self) -> None:
        """Load only workspace adapter when workspace_only=True in build_runtime_adapters."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, st_dir, repo = root / "home", root / "state", root / "repo"
            install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace", "guard"])
            install_fake_app(home, "github", ["forge", "guard"])
            install_fake_app(home, "extra-guard", ["guard"])
            _write_repo_config(
                repo,
                apps={
                    "ws": {"app": "agent-devcontainers-orchestrator"},
                    "forge": {"app": "github"},
                    "guard": {"app": "extra-guard"},
                },
            )
            ce = cli_env.CliEnv(st_dir, home, home / "apps", home / "presets")
            cfg = cli_env.load_project_config(repo, ce)
            host = ah.AppHost(
                ce.home_dir,
                project_root=cfg.project_root,
                repo=cfg.repo,
                default_branch=cfg.default_branch,
                state_dir=ce.state_dir,
            )

            with (
                mock.patch.object(host, "workspace_adapter", wraps=host.workspace_adapter) as ws_spy,
                mock.patch.object(
                    host,
                    "forge_adapter",
                    side_effect=AssertionError("forge_adapter must not be called"),
                ) as fg_mock,
                mock.patch.object(
                    host,
                    "collect_guard_rules",
                    side_effect=AssertionError("collect_guard_rules must not be called"),
                ) as guard_mock,
            ):
                adapters = cli_env.build_runtime_adapters(
                    cfg,
                    ce,
                    app_host=host,
                    offline=True,
                    workspace_only=True,
                )
            try:
                self.assertIsNotNone(adapters.workspace)
                self.assertIsNone(adapters.forge)
                self.assertEqual(adapters.guard_rules, ())
                ws_spy.assert_called_once()
                fg_mock.assert_not_called()
                guard_mock.assert_not_called()
            finally:
                adapters.close()

    def test_guard_stop_fails_open_on_workspace_status_errors(self) -> None:
        """Fail open with allow and warning reason on AppHostError or TimeoutError."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, st_dir, repo = root / "home", root / "state", root / "repo"
            install_fake_app(home, "agent-devcontainers-orchestrator", ["workspace"])
            install_fake_app(home, "github", ["forge"])
            _write_repo_config(
                repo,
                apps={
                    "ws": {"app": "agent-devcontainers-orchestrator"},
                    "forge": {"app": "github"},
                },
            )
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir)}
            payload = json.dumps({
                "project_root": str(repo),
                "session_id": "sess-1",
                "head_sha": "sha1",
            })

            errors: list[tuple[str, Exception]] = [
                ("app_host_error", ah.AppHostError("timeout:ws:workspace.status")),
                ("timeout_error", TimeoutError("workspace status timed out")),
            ]
            for label, exc in errors:
                with self.subTest(error=label):
                    class _FailingWorkspace:
                        def status(self, *_args: object, **_kwargs: object) -> list[WorkspaceLease]:
                            raise exc

                    fake_adapters = cli_env.RuntimeAdapters(
                        workspace=_FailingWorkspace(),
                        forge=None,
                        trackers=(),
                        reviewers=(),
                        protected_path_globs=(),
                        action_resolver=lambda *_a, **_k: None,
                        app_host=None,
                    )
                    with mock.patch("runtime.cli_env.build_runtime_adapters", return_value=fake_adapters):
                        rc, out, err = _run_cli(
                            ["guard", "stop", "--stdin-json", "--json"],
                            env=env,
                            stdin_text=payload,
                        )
                    self.assertEqual(rc, 0, f"stderr={err} stdout={out}")
                    data = json.loads(out)
                    self.assertTrue(data["ok"])
                    self.assertEqual(data["action"], "allow")
                    self.assertEqual(data["decision"], "allow")
                    reason = str(data.get("reason") or "")
                    self.assertTrue(reason.strip(), "expected non-empty warning reason")
                    self.assertNotEqual(reason.strip().lower(), "no open leases")
                    self.assertRegex(
                        reason.lower(),
                        r"warn|timeout|timed out|unavailable|error|fail",
                    )

    def test_guard_stop_bounds_workspace_status_timeout_under_5s(self) -> None:
        """Abort slow workspace.status within a bounded <= 5s timeout and fail open."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, st_dir, repo = root / "home", root / "state", root / "repo"
            _install_slow_workspace_app(home, "slow-ws")
            install_fake_app(home, "github", ["forge"])
            _write_repo_config(
                repo,
                apps={
                    "ws": {"app": "slow-ws"},
                    "forge": {"app": "github"},
                },
            )
            env = {"DELIVERY_GATE_HOME": str(home), "PR_GATE_STATE_DIR": str(st_dir)}
            payload = json.dumps({
                "project_root": str(repo),
                "session_id": "sess-1",
                "head_sha": "sha1",
            })

            t0 = time.monotonic()
            rc, out, err = _run_cli(
                ["guard", "stop", "--stdin-json", "--json"],
                env=env,
                stdin_text=payload,
            )
            elapsed = time.monotonic() - t0

            self.assertEqual(rc, 0, f"stderr={err} stdout={out}")
            data = json.loads(out)
            self.assertTrue(data["ok"])
            self.assertEqual(data["action"], "allow")
            self.assertEqual(data["decision"], "allow")
            reason = str(data.get("reason") or "")
            self.assertNotEqual(reason.strip().lower(), "no open leases")
            self.assertRegex(
                reason.lower(),
                r"warn|timeout|timed out|unavailable|error|fail",
            )
            self.assertLess(
                elapsed,
                6.5,
                f"guard stop took {elapsed:.2f}s; expected bounded <= 5s workspace status timeout",
            )


if __name__ == "__main__":
    unittest.main()
