# Tests for stage hook dispatcher, async reaping, and built-in self-review app.
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from adapters import cli_env
from adapters.apps import self_review
from core import hook_engine as he
from runtime import cli
from core.models import ChangedFile, GateVerdict, HookSpec, PRSnapshot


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
        clean_diff = 'diff --git a/src/app.py b/src/app.py\n@@ -1 +1,2 @@\n def f():\n+    return 1\n'
        ws_clean = _ROWorkspace(clean_diff)
        ev_clean = he.StageHookEvent(stage='open_pr', when='before', project_root=Path('.'), workspace_id='slot-1', base_branch='main', workspace=ws_clean, options={'require_clean': True, 'max_files': 3})
        out_clean = self_review.run(ev_clean)
        self.assertEqual(out_clean.decision, 'continue')
        self.assertEqual(ws_clean.calls, ['fs_diff:slot-1:origin/main'])

        dirty_diff = 'diff --git a/src/app.py b/src/app.py\n@@ -1 +1,2 @@\n def f():\n+    breakpoint()\n'
        ws_dirty = _ROWorkspace(dirty_diff)
        ev_warn = he.StageHookEvent(stage='open_pr', when='before', project_root=Path('.'), workspace_id='slot-1', base_branch='main', workspace=ws_dirty, options={'require_clean': False})
        self.assertEqual(self_review.run(ev_warn).decision, 'continue')

        ev_strict = he.StageHookEvent(stage='open_pr', when='before', project_root=Path('.'), workspace_id='slot-1', base_branch='main', workspace=ws_dirty, options={'require_clean': True})
        out_strict = self_review.run(ev_strict)
        self.assertEqual(out_strict.decision, 'tighten')
        assert out_strict.verdict is not None
        self.assertEqual((out_strict.verdict.exit_code, out_strict.verdict.status), (3, 'FIX_FINDINGS'))

        pr = PRSnapshot('acme/api', 1, 'OPEN', False, 'MERGEABLE', 'feat/x', 'a' * 40, 'main', 'b' * 40, 't', '', 'u', changed_files=(
            ChangedFile('tests/t.py', 1, 0, patch='@@ -0,0 +1 @@\n+assert True'),
            ChangedFile('src/b.py', 1, 0, patch='@@ -0,0 +1 @@\n+x = 1'),
        ))
        ev_pr = he.StageHookEvent(stage='gate_evaluate', when='after', pr=pr, read_only=True, options={'require_clean': True, 'max_files': 1})
        out_pr = self_review.run(ev_pr)
        self.assertEqual(out_pr.decision, 'tighten')
        assert out_pr.verdict is not None
        self.assertIn('max_files=1', out_pr.verdict.reason)
        self.assertIn('empty assertion', out_pr.verdict.reason)

        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with mock.patch.dict('os.environ', {'DELIVERY_GATE_HOME': tmp}, clear=False):
                with contextlib.redirect_stdout(out):
                    rc = cli.main(['app', 'list', '--format', 'json'])
            self.assertEqual(rc, 0)
            apps = {a['name']: a for a in json.loads(out.getvalue())['apps']}
            self.assertIn('self-review', apps)
            self.assertEqual(apps['self-review']['actions'], ['run'])
            self.assertEqual(apps['self-review']['roles'], ['hooks'])
            reg = cli_env.build_adapters(mock.MagicMock(project_root=Path(tmp), workspace=mock.MagicMock(kind='local-worktree', options={}), forge=mock.MagicMock(kind='github', repo='a/b', default_branch='main', options={}), trackers=(), gates=mock.MagicMock(reviewers=())))
            assert reg.action_resolver is not None
            self.assertIs(reg.action_resolver('self-review', 'run'), self_review.run)


    def test_mcp_pr_gate_status_runs_self_review_hook(self) -> None:
        from core import mcp_engine as mcp
        from core.models import CheckResult, ForgeConfig, GatePolicy, ProjectConfig, WorkspaceConfig
        from core.state_store import StateStore
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            cfg = ProjectConfig(
                version=2, kind='repo', project_root=root,
                workspace=WorkspaceConfig('local-worktree'),
                forge=ForgeConfig('github', 'acme/api', 'main'),
                gates=GatePolicy(ci_required=False, linter_required=False),
                hooks=(HookSpec('sr', 'gate_evaluate', 'after', 'sync', 'self-review', 'run', options={'require_clean': True}),),
            )
            pr = PRSnapshot('acme/api', 7, 'OPEN', False, 'MERGEABLE', 'feat/x', 'a' * 40, 'main', 'b' * 40, 't', '<!-- EXECUTORS:START -->\n- a\n<!-- EXECUTORS:END -->', 'u', changed_files=(
                ChangedFile('core/x.py', 1, 0, patch='@@ -1 +1,2 @@\n x = 1\n+breakpoint()'),
            ), checks=(CheckResult('ci', 'completed', 'success'),))
            fake_fg = mock.MagicMock()
            fake_fg.fetch_pr_snapshot.return_value = pr
            fake_fg.protected_path_globs = ()
            srv = mcp.McpServer(mode='ro', project_root=root, config=cfg, forge=fake_fg, state=StateStore(Path(tmp) / 'st'), action_resolver=lambda a, act: self_review.run if (a, act) == ('self-review', 'run') else None)
            res = srv.call_tool('pr_gate_status', {'pr': 7})
            self.assertEqual((res['exit_code'], res['status']), (3, 'FIX_FINDINGS'))

    def test_enforce_monotonic_verdict_protects_protected_path_needs_owner(self) -> None:
        cand_err = GateVerdict(1, 'ERROR', False, 'hook error')
        v_causes = GateVerdict(5, 'NEEDS_OWNER', False, 'workflows', {'owner_causes': ['workflows']})
        v_reason = GateVerdict(5, 'NEEDS_OWNER', False, 'protected:.github/workflows/ci.yml')
        for base in (v_causes, v_reason):
            with self.assertRaises(he.HookLatticeError):
                he.enforce_monotonic_verdict(base, cand_err)
        v_human = GateVerdict(5, 'NEEDS_OWNER', False, 'human_approval', {'owner_causes': ['human_approval'], 'receipt_eligible': True})
        tightened = he.enforce_monotonic_verdict(v_human, cand_err)
        self.assertEqual((tightened.exit_code, tightened.status), (1, 'ERROR'))
        self.assertEqual(tightened.details['owner_causes'], ['human_approval'])


if __name__ == '__main__':
    unittest.main()
