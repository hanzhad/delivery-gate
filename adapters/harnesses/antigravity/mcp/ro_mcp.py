#!/usr/bin/env python3
from __future__ import annotations
import sys; from pathlib import Path
sys.dont_write_bytecode = True
if (_r := next((p for p in Path(__file__).resolve().parents if (p / "core").is_dir()), None)) and str(_r) not in sys.path: sys.path.insert(0, str(_r))
from adapters.cli_env import build_adapters, resolve_cli_env
from adapters.local_sync import sync_local_checkout
from adapters.registry import ExtensionRegistry
from core.mcp_engine import McpServer, serve_stdio
from core.state_store import StateStore
def main() -> int:
    env = resolve_cli_env()
    reg = ExtensionRegistry.from_env(env)
    srv = McpServer(mode="ro", projects_root=env.projects_root, state=StateStore(env.state_dir), preset_loader=reg.load_preset, adapter_factory=lambda c: build_adapters(c, env, registry=reg), post_merge_sync=sync_local_checkout)
    return serve_stdio("ro", server=srv)
if __name__ == "__main__": raise SystemExit(main())
