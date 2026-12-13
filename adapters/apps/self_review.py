from __future__ import annotations

import re
from typing import Sequence
from core.diff_policy import parse_unified_diff
from core.hook_engine import HookOutcome, StageHookEvent
from core.models import ChangedFile, GateVerdict

_DBG = re.compile(r'(?:\bbreakpoint\s*\(|\bi?pdb\.set_trace\b|\bconsole\.(?:log|debug)\s*\(|\bdebugger\s*;)')
_EMP = re.compile(r'(?:^\s*assert\s+(?:True|1\s*==\s*1|0\s*==\s*0)\s*(?:#.*)?$|\bself\.assertTrue\(\s*True\s*\))')


def run(event: StageHookEvent) -> HookOutcome:
    opts = dict(event.options or {})
    diff_ref = str(opts.get('diff_ref') or f'origin/{event.base_branch or chr(109)+chr(97)+chr(105)+chr(110)}')
    req_clean = bool(opts.get('require_clean', False))
    max_files = None if opts.get('max_files') is None else int(opts['max_files'])
    files: Sequence[ChangedFile] = ()
    if event.workspace is not None and event.project_root is not None and event.workspace_id:
        files = parse_unified_diff(str(event.workspace.fs_diff(event.project_root, event.workspace_id, base_ref=diff_ref).get('diff') or ''))
    elif event.pr is not None and getattr(event.pr, 'changed_files', ()): files = event.pr.changed_files
    elif event.forge is not None and event.repo and event.pr_number is not None: files = event.forge.fetch_pr_snapshot(event.repo, event.pr_number).changed_files
    out = [f'changed files {len(files)} exceeds max_files={max_files}'] if max_files is not None and len(files) > max_files else []
    for cf in files:
        for ln in (cf.patch or '').splitlines():
            if ln.startswith('+') and not ln.startswith('+++'):
                if _DBG.search(ln[1:]): out.append(f'{cf.path}: debug leftover')
                elif _EMP.search(ln[1:]): out.append(f'{cf.path}: empty assertion')
    rsn = '; '.join(out[:5])
    if out and req_clean: return HookOutcome('tighten', GateVerdict(3, 'FIX_FINDINGS', False, rsn, {'self_review_findings': out}), rsn)
    return HookOutcome('continue', reason=rsn or 'clean')


run.read_only = True  # type: ignore[attr-defined]
run.mutating = False  # type: ignore[attr-defined]
