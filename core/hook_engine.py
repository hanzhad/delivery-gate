from __future__ import annotations

import atexit, inspect, threading, time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence
from core.models import GateVerdict, HookSpec

_PROTECTED = frozenset({'CIRCUIT_BREAKER', 'PR_TOO_LARGE', 'HEAD_DRIFTED', 'MERGED'})
_PROTECTED_KEYS = frozenset({'receipt_eligible', 'owner_causes', 'override_id', 'override_session_sha256', 'weakening_overrides', 'circuit_breaker'})
_LOCK, _ACTIVE = threading.Lock(), []


class HookLatticeError(ValueError):
    pass


@dataclass(frozen=True)
class StageHookEvent:
    stage: str; when: Literal['before', 'after']; repo: str = ''; project_root: Path | None = None
    workspace_id: str = ''; branch: str = ''; base_branch: str = ''; pr_number: int | None = None
    head_sha: str = ''; task_id: str = ''; session_id: str = ''; read_only: bool = False
    verdict: GateVerdict | None = None; workspace: Any = None; forge: Any = None; pr: Any = None
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class HookOutcome:
    decision: Literal['continue', 'tighten'] = 'continue'
    verdict: GateVerdict | None = None
    reason: str = ''


@dataclass
class AsyncHookHandle:
    hook_id: str; thread: threading.Thread; timeout_sec: float; done: threading.Event
    error: str | None = None; process: Any = None

    def wait_or_reap(self, timeout: float | None = None) -> None:
        self.done.wait(timeout=self.timeout_sec if timeout is None else max(0.0, float(timeout)))
        proc = self.process
        if proc is None or not callable(getattr(proc, 'poll', None)): return
        if proc.poll() is None:
            for nm, wt_s in (('terminate', 0.2), ('kill', 0.5)):
                if proc.poll() is not None: break
                if callable(fn := getattr(proc, nm, None)):
                    try: fn()
                    except OSError: pass
                if callable(wt := getattr(proc, 'wait', None)):
                    try: wt(timeout=wt_s)
                    except Exception: pass
        elif callable(wt := getattr(proc, 'wait', None)):
            try: wt(timeout=0.05)
            except Exception: pass


@dataclass(frozen=True)
class HookDispatchResult:
    ok: bool; outcome: HookOutcome; executed: tuple[str, ...] = ()
    suppressed: tuple[str, ...] = (); rejected: tuple[str, ...] = ()
    async_handles: tuple[AsyncHookHandle, ...] = (); error: str = ''


def reap_async_hooks(handles: Sequence[AsyncHookHandle], *, timeout: float | None = None) -> None:
    for h in handles: h.wait_or_reap(timeout=timeout)


def reap_all_async_hooks(*, timeout: float = 0.1) -> None:
    with _LOCK: handles = list(_ACTIVE); _ACTIVE.clear()
    reap_async_hooks(handles, timeout=timeout)


atexit.register(reap_all_async_hooks)


def _rank(v: GateVerdict) -> int:
    if v.exit_code == 0: return 1 if v.status == 'READY_NO_MERGE' else 0
    if v.status == 'PR_TOO_LARGE': return 6
    if v.status == 'CIRCUIT_BREAKER': return 7
    return {2: 2, 3: 3, 5: 5, 6: 8, 7: 9, 1: 10}.get(v.exit_code, 10)


def _is_protected_owner(v: GateVerdict) -> bool:
    causes = v.details.get('owner_causes', ()) if isinstance(v.details, Mapping) else ()
    return v.status == 'NEEDS_OWNER' and ('protected_paths' in causes or 'protected:' in (v.reason or ''))


def enforce_monotonic_verdict(base: GateVerdict, candidate: GateVerdict) -> GateVerdict:
    if base.status in _PROTECTED or _is_protected_owner(base): raise HookLatticeError(f'protected verdict {base.status} cannot be overridden')
    if base.exit_code != 0 and candidate.exit_code == 0: raise HookLatticeError(f'cannot lower exit_code {base.exit_code} to 0')
    if base.status == 'READY_NO_MERGE' and candidate.exit_code == 0 and candidate.status == 'OK': raise HookLatticeError('cannot replace READY_NO_MERGE with OK')
    if not base.allow_admin and candidate.allow_admin: raise HookLatticeError('cannot escalate allow_admin')
    if _rank(candidate) < _rank(base): raise HookLatticeError(f'cannot downgrade {base.exit_code}|{base.status} to {candidate.exit_code}|{candidate.status}')
    if base.details.get('receipt_eligible') is False and candidate.details.get('receipt_eligible') is True: raise HookLatticeError('cannot enable receipt_eligible')
    safe_d = {**{k: v for k, v in candidate.details.items() if k not in _PROTECTED_KEYS}, **base.details}
    return replace(candidate, details=safe_d)


def _is_mutating(h: HookSpec, fn: Any) -> bool:
    return bool(h.options.get('mutating') is True or h.options.get('read_only') is False or getattr(fn, 'mutating', False) is True or getattr(fn, 'read_only', None) is False)


def _invoke(fn: Any, ev: StageHookEvent) -> Any:
    try: ps = list(inspect.signature(fn).parameters.values())
    except (TypeError, ValueError): return fn(ev)
    pos = sum(1 for p in ps if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD))
    if pos >= 2: return fn(ev, dict(ev.options))
    return fn(ev) if pos == 1 or any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in ps) else fn()


def _coerce(raw: Any) -> HookOutcome:
    if raw is None or raw is True: return HookOutcome('continue')
    if isinstance(raw, HookOutcome):
        if raw.decision not in ('continue', 'tighten'): raise ValueError(f'invalid hook decision: {raw.decision!r}')
        if raw.decision == 'tighten' and raw.verdict is None: return HookOutcome('tighten', GateVerdict(3, 'FIX_FINDINGS', False, raw.reason or 'hook tightened'), raw.reason)
        return raw
    if isinstance(raw, GateVerdict): return HookOutcome('tighten', raw, raw.reason) if (raw.exit_code != 0 or raw.status != 'OK') else HookOutcome('continue', reason=raw.reason)
    if isinstance(raw, Mapping) and 'decision' in raw:
        if (v := raw.get('verdict')) is not None and not isinstance(v, GateVerdict): raise TypeError('hook verdict must be GateVerdict')
        return _coerce(HookOutcome(str(raw['decision']), v, str(raw.get('reason') or '')))  # type: ignore[arg-type]
    raise TypeError(f'unsupported hook outcome: {type(raw).__name__}')


def _spawn_async(label: str, fn: Any, ev: StageHookEvent, timeout_sec: float) -> AsyncHookHandle:
    done = threading.Event()
    handle = AsyncHookHandle(label, threading.current_thread(), max(0.001, float(timeout_sec)), done)
    def _wd() -> None:
        res_b, err_b, dl = [], [], time.monotonic() + handle.timeout_sec
        def _in() -> None:
            try: res_b.append(_invoke(fn, ev))
            except Exception as exc: err_b.append(str(exc))
        t = threading.Thread(target=_in, daemon=True); t.start(); t.join(timeout=handle.timeout_sec)
        if res_b and res_b[0] is not None and callable(getattr(res_b[0], 'poll', None)):
            handle.process = res_b[0]
            if callable(wt := getattr(handle.process, 'wait', None)):
                try: wt(timeout=max(0.0, dl - time.monotonic()))
                except Exception: pass
        if t.is_alive() or (handle.process is not None and handle.process.poll() is None):
            handle.error = f'async hook {label} timed out'; handle.wait_or_reap(timeout=0.0)
        elif err_b: handle.error = err_b[0]
        done.set()
    wd = threading.Thread(target=_wd, daemon=True); handle.thread = wd
    with _LOCK: _ACTIVE[:] = [h for h in _ACTIVE if not h.done.is_set()][-63:]; _ACTIVE.append(handle)
    wd.start(); return handle


def _run_sync(label: str, fn: Any, ev: StageHookEvent, timeout_sec: float) -> tuple[bool, HookOutcome | None, str]:
    res_b, err_b = [], []
    def _in() -> None:
        try: res_b.append(_coerce(_invoke(fn, ev)))
        except Exception as exc: err_b.append(str(exc))
    t = threading.Thread(target=_in, daemon=True); t.start(); t.join(timeout=max(0.001, float(timeout_sec)))
    if t.is_alive(): return False, None, f'hook {label} timed out after {timeout_sec}s'
    if err_b: return False, None, f'hook {label} failed: {err_b[0]}'
    return True, res_b[0], ''


def dispatch_hooks(hooks: Sequence[HookSpec], event: StageHookEvent, *, action_resolver: Callable[[str, str], Any] | None = None, base_verdict: GateVerdict | None = None, binding_options: Mapping[str, Mapping[str, Any]] | None = None) -> HookDispatchResult:
    matching = [h for h in hooks if h.enabled and h.stage == event.stage and h.when == event.when]
    if not matching: return HookDispatchResult(True, HookOutcome('continue'))
    ex, sup, rej, hdls, cur, final = [], [], [], [], base_verdict, HookOutcome('continue')
    for h in matching:
        lbl = h.id or f'{h.app}:{h.action}'
        b_opts = binding_options.get(h.app, {}) if binding_options else {}
        merged_opts = {**dict(event.options), **dict(b_opts), **dict(h.options)}
        mh = replace(h, options=merged_opts)
        if event.read_only and (h.mode == 'async' or merged_opts.get('mutating') is True or merged_opts.get('read_only') is False): sup.append(lbl); continue
        if action_resolver is None: return HookDispatchResult(False, final, tuple(ex), tuple(sup), tuple(rej), tuple(hdls), f'hook {lbl} missing action_resolver')
        try: fn = action_resolver(h.app, h.action)
        except Exception as exc:
            if h.mode == 'async': sup.append(lbl); continue
            return HookDispatchResult(False, final, tuple(ex), tuple(sup), tuple(rej), tuple(hdls), f'hook {lbl} resolve failed: {exc}')
        if event.read_only and _is_mutating(mh, fn): sup.append(lbl); continue
        ev = replace(event, options=merged_opts, verdict=cur or event.verdict)
        if h.mode == 'async': hdls.append(_spawn_async(lbl, fn, ev, float(h.timeout_sec))); ex.append(lbl); continue
        ok, out, err = _run_sync(lbl, fn, ev, float(h.timeout_sec))
        if not ok or out is None: return HookDispatchResult(False, final, tuple(ex), tuple(sup), tuple(rej), tuple(hdls), err)
        ex.append(lbl)
        if out.decision == 'tighten' and out.verdict is not None:
            if cur is None:
                if (out.verdict.exit_code == 0 and out.verdict.status == 'OK') or out.verdict.allow_admin:
                    rej.append(lbl); return HookDispatchResult(False, final, tuple(ex), tuple(sup), tuple(rej), tuple(hdls), f'hook {lbl} lattice violation: tighten cannot emit 0|OK')
                tv = replace(out.verdict, details={k: v for k, v in out.verdict.details.items() if k not in _PROTECTED_KEYS})
                return HookDispatchResult(True, HookOutcome('tighten', tv, out.reason or tv.reason), tuple(ex), tuple(sup), tuple(rej), tuple(hdls))
            try: cur = enforce_monotonic_verdict(cur, out.verdict); final = HookOutcome('tighten', cur, out.reason or cur.reason)
            except HookLatticeError: rej.append(lbl)
    return HookDispatchResult(True, final, tuple(ex), tuple(sup), tuple(rej), tuple(hdls))
