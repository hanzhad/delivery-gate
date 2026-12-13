#!/usr/bin/env python3
from __future__ import annotations
import sys; from pathlib import Path
sys.dont_write_bytecode = True
if (_r := next((p for p in Path(__file__).resolve().parents if (p / "core").is_dir()), None)) and str(_r) not in sys.path: sys.path.insert(0, str(_r))
from core.mcp_engine import serve_stdio
if __name__ == "__main__": raise SystemExit(serve_stdio("ro"))
