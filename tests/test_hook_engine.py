# Tests for stage hook dispatcher, async reaping, and hook action execution.
from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import hashlib
from runtime import cli_env, trust
from core import hook_engine as he
from runtime import cli
from core.models import AppBinding, ChangedFile, GatePolicy, GateVerdict, HookSpec, PRSnapshot, ProjectConfig


class _ROWorkspace:
    def __init__(self, diff_text: str) -> None:
        self.diff_text = diff_text
        self.calls: list[str] = []

    def fs_diff(self, project_root: Path, workspace_id: str, *, base_ref: str | None = None) -> dict[str, object]:
        self.calls.append(f'fs_diff:{workspace_id}:{base_ref}')
        return {'ok': True, 'diff': self.diff_text, 'truncated': False}

    def fs_write(self, *args, **kwargs): raise AssertionError('self-review must never write')
    def fs_edit(self, *args, **kwargs): raise AssertionError('self-review must never edit')
    def exec(self, *args, **kwargs): raise AssertionError('self-review must never exec')
    def park(self, *args, **kwargs): raise AssertionError('self-review must never park')
    def release(self, *args, **kwargs): raise AssertionError('self-review must never release')


class HookEngineTests(unittest.TestCase):
    def test_sync_timeout_exception_and_outcome_coercion(self) -> None:
        h_slow = HookSpec('slow', 'implement', 'before', 'sync', 'ext', 'slow', timeout_sec=0.05)  # type: ignore[arg-type]
        ev = he.StageHookEvent(stage='implement', when='before', repo='acme/api')
        res_to = he.dispatch_hooks((h_slow,), ev, action_resolver=lambda _a, _act: (lambda _e: time.sleep(0.3)))
        self.assertFalse(res_to.ok)
        self.assertIn('timed out', res_to.error)

        h_err = HookSpec('err', 'implement', 'before', 'sync', 'ext', 'boom')
        res_err = he.dispatch_hooks((h_err,), ev, action_resolver=lambda _a, _act: (lambda _e: (_ for _ in ()).throw(RuntimeError('kaboom'))))
        self.assertFalse(res_err.ok)
        self.assertIn('kaboom', res_err.error)

        h_miss = HookSpec('miss', 'implement', 'before', 'sync', 'ext', 'missing')
        res_miss = he.dispatch_hooks((h_miss,), ev, action_resolver=lambda _a, _act: (_ for _ in ()).throw(KeyError('missing')))
        self.assertFalse(res_miss.ok)
        self.assertIn('resolve failed', res_miss.error)

        h_ok = HookSpec('ok', 'implement', 'before', 'sync', 'ext', 'ok')
        res_none = he.dispatch_hooks((h_ok,), ev, action_resolver=lambda _a, _act: (lambda: None))
        self.assertTrue(res_none.ok)
        self.assertEqual(res_none.outcome.decision, 'continue')

        res_no_ar = he.dispatch_hooks((h_ok,), ev, action_resolver=None)
        self.assertFalse(res_no_ar.ok)
        self.assertIn('missing action_resolver', res_no_ar.error)

    def test_async_bounded_timeout_and_subprocess_reaping(self) -> None:
        procs: list[subprocess.Popen[bytes]] = []

        def spawn_sleep(_ev: he.StageHookEvent) -> subprocess.Popen[bytes]:
            p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
            procs.append(p)
            return p

        h_async = HookSpec('bg', 'merge', 'after', 'async', 'ext', 'bg', timeout_sec=0.1)  # type: ignore[arg-type]
        ev = he.StageHookEvent(stage='merge', when='after', repo='acme/api', read_only=False)
        t0 = time.monotonic()
        res = he.dispatch_hooks((h_async,), ev, action_resolver=lambda _a, _act: spawn_sleep)
        elapsed = time.monotonic() - t0
        self.assertTrue(res.ok)
        self.assertLess(elapsed, 0.25)
        self.assertEqual(len(res.async_handles), 1)
        he.reap_async_hooks(res.async_handles, timeout=1.0)
        self.assertTrue(res.async_handles[0].done.is_set())
        self.assertEqual(len(procs), 1)
        self.assertIsNotNone(procs[0].poll())

    def test_readonly_suppresses_async_and_mutating_hooks(self) -> None:
        calls: list[str] = []

        def mut_fn(_ev: he.StageHookEvent) -> he.HookOutcome:
            calls.append('mut_fn')
            return he.HookOutcome('continue')
        mut_fn.mutating = True  # type: ignore[attr-defined]

        def ro_fn(_ev: he.StageHookEvent) -> he.HookOutcome:
            calls.append('ro_fn')
            return he.HookOutcome('continue')
        ro_fn.read_only = True  # type: ignore[attr-defined]

        def async_fn(_ev: he.StageHookEvent) -> None:
            calls.append('async_fn')

        hooks = (
            HookSpec('h1', 'gate_evaluate', 'after', 'async', 'ext', 'bg'),
            HookSpec('h2', 'gate_evaluate', 'after', 'sync', 'ext', 'mut'),
            HookSpec('h3', 'gate_evaluate', 'after', 'sync', 'ext', 'opt_mut', options={'mutating': True}),
            HookSpec('h4', 'gate_evaluate', 'after', 'sync', 'ext', 'ro'),
        )
        mapping = {'bg': async_fn, 'mut': mut_fn, 'opt_mut': ro_fn, 'ro': ro_fn}
        ev = he.StageHookEvent(stage='gate_evaluate', when='after', repo='acme/api', read_only=True)
        res = he.dispatch_hooks(hooks, ev, action_resolver=lambda _a, act: mapping[act])
        self.assertTrue(res.ok)
        self.assertEqual(res.executed, ('h4',))
        self.assertEqual(res.suppressed, ('h1', 'h2', 'h3'))
        self.assertEqual(calls, ['ro_fn'])

    def test_self_review_action_and_cli_app_list_registration(self) -> None:
        from tests._helpers import install_fake_app as _install_fake_app
        sr_py = """import json, sys
for line in sys.stdin:
  if not line.strip(): continue
  req = json.loads(line)
  rid, m, p = req["id"], req["method"], req.get("params") or {}
  if m == "initialize":
    res = {"name": "self-review", "version": "1.0.0", "provides": ["hooks"], "actions": {"run": {"read_only": True, "mutating": False, "description": "check"}}}
  elif m == "shutdown":
    print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}), flush=True); break
  elif m == "action.describe":
    res = {"actions": {"run": {"read_only": True, "mutating": False, "description": "check"}}}
  elif m == "action.run":
    ev = p.get("event") or {}
    opts = ev.get("options") or {}
    diff = str(p.get("diff_text") or "")
    pr = ev.get("pr") or {}
    findings = []
    if "breakpoint()" in diff: findings.append("breakpoint() left in diff")
    if isinstance(pr, dict):
      cf = pr.get("changed_files") or []
      if opts.get("max_files") and len(cf) > int(opts["max_files"]): findings.append(f"max_files={opts['max_files']}")
      if any("assert True" in str(f.get("patch") or "") for f in cf): findings.append("empty assertion")
    if findings and opts.get("require_clean", True):
      res = {"decision": "tighten", "verdict": {"exit_code": 3, "status": "FIX_FINDINGS", "reason": "; ".join(findings)}}
    else:
      res = {"decision": "continue"}
  else:
    res = {"ok": True}
  print(json.dumps({"api_version": 1, "id": rid, "ok": True, "result": res}), flush=True)
"""
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _install_fake_app(home, "local-worktree", ["workspace"])
            _install_fake_app(home, "github", ["forge"])
            _install_fake_app(home, "self-review", ["hooks"])
            app_dir = home / "apps" / "self-review"
            main_p = app_dir / "main.py"
            man_p = app_dir / "app.json"
            trust.clear_readonly(main_p)
            trust.clear_readonly(man_p)
            sb = sr_py.encode("utf-8")
            main_p.write_bytes(sb)
            man = json.loads(man_p.read_text(encoding="utf-8"))
            man["files"]["main.py"] = hashlib.sha256(sb).hexdigest()
            mb = json.dumps(man, sort_keys=True).encode("utf-8")
            man_p.write_bytes(mb)
            trust.set_readonly(main_p, executable=True)
            trust.set_readonly(man_p)
            trust.update_apps_lock(home, lambda d: d["apps"]["self-review"].__setitem__("files", {"app.json": hashlib.sha256(mb).hexdigest(), "main.py": hashlib.sha256(sb).hexdigest()}))

            out = io.StringIO()
            with mock.patch.dict("os.environ", {"DELIVERY_GATE_HOME": tmp}, clear=False):
                with contextlib.redirect_stdout(out):
                    rc = cli.main(["app", "list", "--format", "json"])
            self.assertEqual(rc, 0)
            apps = {a["name"]: a for a in json.loads(out.getvalue())["apps"]}
            self.assertIn("self-review", apps)
            self.assertEqual(apps["self-review"]["actions"], ["run"])
            self.assertEqual(apps["self-review"]["roles"], ["hooks"])
            cfg_obj = ProjectConfig(
                version=3, kind="repo", project_root=home, repo="a/b", default_branch="main",
                gates=GatePolicy(pr_gate_required=True),
                apps=(
                    AppBinding("ws", "local-worktree", provides=("workspace",)),
                    AppBinding("forge", "github", provides=("forge",)),
                    AppBinding("sr", "self-review", provides=("hooks",)),
                ),
            )
            reg = cli_env.build_runtime_adapters(cfg_obj, cli_env.CliEnv(home / "st", home, home / "apps", home / "presets"))
            try:
                assert reg.action_resolver is not None
                sr_fn = reg.action_resolver("self-review", "run")
                self.assertTrue(getattr(sr_fn, "read_only", False))
                ws_clean = _ROWorkspace("diff --git a/src/app.py b/src/app.py\n@@ -1 +1,2 @@\n def f():\n+    return 1\n")
                out_clean = sr_fn(he.StageHookEvent(stage="open_pr", when="before", project_root=home, workspace_id="slot-1", base_branch="main", workspace=ws_clean, options={"require_clean": True, "max_files": 3}))
                self.assertEqual(out_clean.decision, "continue")
                self.assertEqual(ws_clean.calls, ["fs_diff:slot-1:main"])
                ws_dirty = _ROWorkspace("diff --git a/src/app.py b/src/app.py\n@@ -1 +1,2 @@\n def f():\n+    breakpoint()\n")
                self.assertEqual(sr_fn(he.StageHookEvent(stage="open_pr", when="before", project_root=home, workspace_id="slot-1", base_branch="main", workspace=ws_dirty, options={"require_clean": False})).decision, "continue")
                out_strict = sr_fn(he.StageHookEvent(stage="open_pr", when="before", project_root=home, workspace_id="slot-1", base_branch="main", workspace=ws_dirty, options={"require_clean": True}))
                self.assertEqual(out_strict.decision, "tighten")
                assert out_strict.verdict is not None
                self.assertEqual((out_strict.verdict.exit_code, out_strict.verdict.status), (3, "FIX_FINDINGS"))
                pr = PRSnapshot("acme/api", 1, "OPEN", False, "MERGEABLE", "feat/x", "a" * 40, "main", "b" * 40, "t", "", "u", changed_files=(ChangedFile("tests/t.py", 1, 0, patch="@@ -0,0 +1 @@\n+assert True"), ChangedFile("src/b.py", 1, 0, patch="@@ -0,0 +1 @@\n+x = 1")))
                out_pr = sr_fn(he.StageHookEvent(stage="gate_evaluate", when="after", pr=pr, read_only=True, options={"require_clean": True, "max_files": 1}))
                self.assertEqual(out_pr.decision, "tighten")
                assert out_pr.verdict is not None
                self.assertIn("max_files=1", out_pr.verdict.reason)
                self.assertIn("empty assertion", out_pr.verdict.reason)
            finally:
                reg.close()


    def test_mcp_pr_gate_status_runs_self_review_hook(self) -> None:
        from core import mcp_engine as mcp
        from core.models import CheckResult
        from core.state_store import StateStore
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            cfg = ProjectConfig(
                version=3, kind='repo', project_root=root, repo='acme/api', default_branch='main',
                gates=GatePolicy(pr_gate_required=True),
                apps=(
                    AppBinding('ws', 'local-worktree', provides=('workspace',)),
                    AppBinding('forge', 'github', provides=('forge',)),
                    AppBinding(
                        'sr', 'self-review', provides=('hooks',),
                        hooks=(HookSpec('sr', 'gate_evaluate', 'after', 'sync', 'self-review', 'run', options={'require_clean': True}),),
                    ),
                ),
            )
            pr = PRSnapshot('acme/api', 7, 'OPEN', False, 'MERGEABLE', 'feat/x', 'a' * 40, 'main', 'b' * 40, 't', '', 'u', changed_files=(
                ChangedFile('core/x.py', 1, 0, patch='@@ -1 +1,2 @@\n x = 1\n+breakpoint()'),
            ), checks=(CheckResult('ci', 'completed', 'success'),))
            fake_fg = mock.MagicMock()
            fake_fg.fetch_pr_snapshot.return_value = pr
            fake_fg.protected_path_globs = ()
            srv = mcp.McpServer(mode='ro', project_root=root, config=cfg, forge=fake_fg, state=StateStore(Path(tmp) / 'st'), action_resolver=lambda a, act: (lambda ev: he.HookOutcome('tighten', verdict=he.GateVerdict(3, 'FIX_FINDINGS', False, 'breakpoint()')) if any('breakpoint()' in (f.patch or '') for f in (ev.pr.changed_files if ev.pr else ())) else he.HookOutcome('continue')) if (a, act) == ('self-review', 'run') else None)
            res = srv.call_tool('pr_gate_status', {'pr': 7})
            self.assertEqual((res['exit_code'], res['status']), (3, 'FIX_FINDINGS'))

    def test_enforce_monotonic_verdict_protects_protected_path_needs_owner(self) -> None:
        cand_err = GateVerdict(1, 'ERROR', False, 'hook error')
        v_causes = GateVerdict(5, 'NEEDS_OWNER', False, 'protected_paths', {'owner_causes': ['protected_paths']})
        v_reason = GateVerdict(5, 'NEEDS_OWNER', False, 'protected:.github/workflows/ci.yml')
        for base in (v_causes, v_reason):
            with self.assertRaises(he.HookLatticeError):
                he.enforce_monotonic_verdict(base, cand_err)
        v_human = GateVerdict(5, 'NEEDS_OWNER', False, 'reviewer_owner', {'owner_causes': ['reviewer_owner'], 'receipt_eligible': True})
        tightened = he.enforce_monotonic_verdict(v_human, cand_err)
        self.assertEqual((tightened.exit_code, tightened.status), (1, 'ERROR'))
        self.assertEqual(tightened.details['owner_causes'], ['reviewer_owner'])

    def test_stage_hook_event_pruned_fields_absent(self) -> None:
        field_names = {f.name for f in dataclasses.fields(he.StageHookEvent)}
        ev = he.StageHookEvent(stage='open_pr', when='before', repo='acme/api')
        for removed in ('task', 'subagent_runner', 'implementer_session'):
            self.assertNotIn(removed, field_names)
            self.assertFalse(hasattr(ev, removed), f'unexpected field {removed}')

    def test_dispatch_hooks_merges_binding_options_underneath_hook_options(self) -> None:
        cfg = ProjectConfig(
            version=3,
            kind='repo',
            project_root=Path('.'),
            repo='acme/api',
            default_branch='main',
            gates=GatePolicy(pr_gate_required=True),
            apps=(
                AppBinding(
                    'sr',
                    'self-review',
                    provides=('hooks',),
                    options={'require_clean': True, 'max_files': 5},
                    hooks=(
                        HookSpec(
                            'sr-open',
                            'open_pr',
                            'before',
                            'sync',
                            'self-review',
                            'run',
                            options={'max_files': 2, 'extra': 'hook'},
                        ),
                    ),
                ),
            ),
        )
        seen_options: list[dict[str, object]] = []

        def _hook_fn(ev: he.StageHookEvent) -> he.HookOutcome:
            seen_options.append(dict(ev.options))
            return he.HookOutcome('continue')

        res = he.dispatch_hooks(
            cfg.hooks,
            he.StageHookEvent(stage='open_pr', when='before', repo='acme/api'),
            action_resolver=lambda _app, _act: _hook_fn,
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.executed, ('sr-open',))
        self.assertEqual(seen_options, [{'require_clean': True, 'max_files': 2, 'extra': 'hook'}])
        self.assertEqual(dict(cfg.apps[0].hooks[0].options), {'max_files': 2, 'extra': 'hook'})


if __name__ == '__main__':
    unittest.main()
