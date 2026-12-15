#!/usr/bin/env python3
"""Antigravity run_workflow bridge to core.delivery_engine.DeliveryEngine."""
from __future__ import annotations
import asyncio, importlib.util, inspect, json, os, sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Mapping
sys.dont_write_bytecode = True

def _resolve_root() -> Path:
    cands: list[Path] = []
    if f := globals().get("__file__"): cands.extend(Path(f).resolve().parents)
    for key in ("DELIVERY_GATE_PLUGIN_DIR", "DELIVERY_GATE_HOME"):
        if v := os.environ.get(key, "").strip(): cands.append(Path(v).expanduser().resolve())
    cands.append((Path.home() / ".gemini" / "config" / "plugins" / "delivery-gate").resolve())
    cwd = Path.cwd().resolve(); cands.extend((cwd, *cwd.parents))
    for p in cands:
        if (p / "core").is_dir(): return p
    raise RuntimeError("delivery-gate root not found")

_ROOT = _resolve_root()
if str(_ROOT) not in sys.path: sys.path.insert(0, str(_ROOT))
from adapters.cli_env import build_adapters, resolve_cli_env
from adapters.local_sync import sync_local_checkout
from adapters.registry import ExtensionRegistry
from core import config as cfg_mod; from core.delivery_engine import DeliveryEngine, sanitize_prompt_text
from core.models import TaskNode; from core.ports import SubagentRunner; from core.state_store import StateStore

def _load_resolve_session_lineage():
    cands = [_ROOT / "hooks" / "guard.py", _ROOT / "adapters" / "harnesses" / "antigravity" / "hooks" / "guard.py"]
    gp = next((p for p in cands if p.is_file()), None)
    if gp is None: raise FileNotFoundError("guard.py not found")
    spec = importlib.util.spec_from_file_location("delivery_gate_ag_guard", gp)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod.resolve_session_lineage

resolve_session_lineage = _load_resolve_session_lineage()

class AntigravitySubagentRunner:
    def __init__(self, agent_fn: Callable[..., Any], *, loop: asyncio.AbstractEventLoop | None = None, model: str = "inherit") -> None: self._agent, self._loop, self._model = agent_fn, loop, model
    def _kw(self, role: str, prompt: str, read_only: bool, context: Mapping[str, Any] | None) -> dict[str, Any]:
        ctx = {str(k): sanitize_prompt_text(v) if isinstance(v, str) else v for k, v in (context or {}).items() if str(k).lower() != "lease_token"}
        kw: dict[str, Any] = {"prompt": sanitize_prompt_text(prompt if not ctx else f"{prompt}\n\nContext: {json.dumps(ctx, sort_keys=True)}"), "role": role, "type_name": "self", "model": self._model, "schema": {"type": "string"}}
        if not read_only: return kw
        try: ps = inspect.signature(self._agent).parameters
        except (TypeError, ValueError): ps = {}
        if "read_only" not in ps and not any(p.kind == inspect.Parameter.VAR_KEYWORD for p in ps.values()): raise RuntimeError("read_only subagent restriction unsupported")
        return {**kw, "read_only": True}
    def run_agent(self, role: str, prompt: str, *, read_only: bool = False, context: Mapping[str, Any] | None = None) -> str:
        kw = self._kw(role, prompt, read_only, context)
        async def _call() -> Any: r = self._agent(**kw); return await r if inspect.isawaitable(r) else r
        res = asyncio.run_coroutine_threadsafe(_call(), self._loop).result() if self._loop and self._loop.is_running() else (asyncio.run(r) if inspect.isawaitable(r := self._agent(**kw)) else r)
        return res if isinstance(res, str) else json.dumps(res)

_task = lambda raw, dc="": TaskNode(str(raw.get("task_id") or raw.get("branch") or "task-1").strip(), str(raw.get("title") or raw.get("branch") or "Task").strip(), str(raw.get("branch") or "").strip(), tuple(str(x) for x in (raw.get("depends_on") or ())), str(raw.get("problem") or "").strip(), tuple(str(x) for x in (raw.get("boundaries") or ())), tuple(str(x) for x in (raw.get("acceptance_criteria") or ())), str(raw.get("test_command") or dc).strip(), bool(raw.get("skip_test_writer", False)))

def _default_pr_opener(forge: Any, repo: str, holder: str) -> Callable[[TaskNode, str, str], int] | None:
    create_pr = getattr(forge, "create_pr", None)
    if not callable(create_pr): return None
    def _open(task: TaskNode, head: str, base: str) -> int:
        parts = [sanitize_prompt_text(task.problem).strip()] if task.problem.strip() else []
        if task.acceptance_criteria: parts.append("Acceptance criteria:\n" + "\n".join(f"- {sanitize_prompt_text(c)}" for c in task.acceptance_criteria))
        parts.append(f"<!-- EXECUTORS:START -->\n- {sanitize_prompt_text(holder)}\n<!-- EXECUTORS:END -->")
        return int(create_pr(repo, title=sanitize_prompt_text(task.title or head), head=head, base=base, body="\n\n".join(p for p in parts if p)))
    return _open

def run_delivery(raw_args: Mapping[str, Any], *, agent_fn: Callable[..., Any] | None = None, session_id: str = "", transcript_path: str | Path | None = None, loop: asyncio.AbstractEventLoop | None = None, runner_override: SubagentRunner | None = None, pr_opener: Callable[[TaskNode, str, str], int] | None = None, post_merge_sync: Callable[[Path, str], str | None] | None = None) -> dict[str, Any]:
    env = resolve_cli_env(); rt = Path(str(raw_args["project_root"])) if raw_args.get("project_root") else cfg_mod.discover_project_root_by_repo(env.projects_root, str(raw_args["repo"])); ext_reg = ExtensionRegistry.from_env(env, project_root=rt); cfg = cfg_mod.load_config(rt, preset_loader=ext_reg.load_preset); reg = build_adapters(cfg, env, registry=ext_reg)
    if not reg.workspace or not reg.forge: raise RuntimeError("workspace and forge adapters required")
    tp = transcript_path
    eff_sid = resolve_session_lineage(tp, session_id, state_dir=env.state_dir)[0] if session_id else ""
    holder = str(raw_args.get("holder") or "delivery-engine")
    opener = pr_opener if pr_opener is not None else _default_pr_opener(reg.forge, cfg.forge.repo, holder)
    sync_fn = post_merge_sync if post_merge_sync is not None else sync_local_checkout
    eng = DeliveryEngine(cfg, workspace=reg.workspace, forge=reg.forge, state=StateStore(env.state_dir), runner=runner_override or AntigravitySubagentRunner(agent_fn, loop=loop), trackers=reg.trackers, reviewers=reg.reviewers, holder=holder, session_id=eff_sid or None, pr_opener=opener, max_fix_rounds=int(raw_args.get("max_fix_rounds", 3)), action_resolver=reg.action_resolver, post_merge_sync=sync_fn)  # type: ignore[arg-type]
    base, stg = raw_args.get("base_branch"), bool(raw_args.get("staging_merge", False))
    if isinstance(raw_args.get("tasks"), list):
        rep = eng.deliver_plan([_task(t, str(raw_args.get("test_command") or "")) for t in raw_args["tasks"]], base_branch=base, staging_merge=stg, max_parallel=int(raw_args.get("max_parallel", 1)))
        out: dict[str, Any] = {"ok": rep.ok, "waves": [list(w) for w in rep.waves], "results": [asdict(r) for r in rep.results]}
        warns = [sanitize_prompt_text(str(r.verdict.details["sync_warning"])) for r in rep.results if r.verdict and r.verdict.details.get("sync_warning")]
        if warns: out["sync_warning"] = "; ".join(warns)
        return out
    res = eng.deliver_task(_task(raw_args), base_branch=base, staging_merge=stg, workspace_id=raw_args.get("workspace_id") or raw_args.get("slot"), pr_number=raw_args.get("pr_number"))
    out = {"ok": res.released and res.status in ("MERGED", "READY_NO_MERGE", "NEEDS_OWNER"), "result": asdict(res)}
    if res.verdict and (warn := res.verdict.details.get("sync_warning")): out["sync_warning"] = sanitize_prompt_text(str(warn))
    return out

async def run_delivery_workflow() -> dict[str, Any]:
    return await asyncio.to_thread(run_delivery, globals().get("args") or {}, agent_fn=globals()["agent"], session_id=str(globals().get("CONVERSATION_ID") or ""), transcript_path=globals().get("TRANSCRIPT_PATH") or globals().get("transcript_path"), loop=asyncio.get_running_loop())

if "agent" in globals():
    try: asyncio.get_running_loop(); asyncio.ensure_future(run_delivery_workflow())
    except RuntimeError: print(json.dumps(asyncio.run(run_delivery_workflow()), ensure_ascii=False, indent=2))
