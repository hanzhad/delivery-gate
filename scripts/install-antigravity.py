#!/usr/bin/env python3
"""Idempotent installer for the Antigravity delivery-gate plugin with dual-hook barrier."""
from __future__ import annotations
import argparse, json, os, shutil, sys
from pathlib import Path
sys.dont_write_bytecode = True

REPO_ROOT, TEXT_EXTS = Path(__file__).resolve().parents[1], frozenset({".py", ".json", ".md", ".sh", ".svg", ".txt", ".yml", ".yaml"})

def default_python_command(*, os_name: str | None = None, executable: str | None = None) -> str:
    return (executable or sys.executable) if (os_name or os.name) == "nt" and (executable or sys.executable) else "python3"

def render_mcp_config(raw_json: str, python_cmd: str) -> str:
    data = json.loads(raw_json)
    for srv in (data.get("mcpServers") or {}).values():
        if isinstance(srv, dict) and "command" in srv: srv["command"] = python_cmd
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"

def check_dual_hook_barrier(target_dir: Path) -> str | None:
    plugins = target_dir / "config" / "plugins"
    return next((f"Dual-hook barrier: remove legacy {p}; upgrade {leg} first." for leg in ("handbook", "pr-gate") for n in ("hooks.json", "mcp_config.json") if (p := plugins / leg / n).exists() or p.is_symlink()), None)

def _read_norm(path: Path) -> bytes:
    raw = path.read_bytes()
    if path.suffix in TEXT_EXTS:
        try: return raw.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
        except UnicodeDecodeError: pass
    return raw

def collect_expected_files(repo_root: Path, python_cmd: str) -> dict[str, bytes]:
    ag = repo_root / "adapters" / "harnesses" / "antigravity"
    if not (ag / "plugin.json").is_file(): raise FileNotFoundError(f"Missing {ag / 'plugin.json'}")
    exp: dict[str, bytes] = {}
    for src, pfx, skip_ag in ((ag, "", False), (repo_root / "core", "core/", False), (repo_root / "adapters", "adapters/", True)):
        for p in sorted(src.rglob("*")):
            if p.is_symlink(): raise RuntimeError(f"Symlink forbidden: {p}")
            if p.is_dir() or "__pycache__" in p.parts or p.suffix == ".pyc": continue
            rel = p.relative_to(src).as_posix()
            if skip_ag and (rel == "harnesses/antigravity" or rel.startswith("harnesses/antigravity/")): continue
            dr = f"{pfx}{rel}"; exp[dr] = render_mcp_config(p.read_text(encoding="utf-8"), python_cmd).encode("utf-8") if dr == "mcp_config.json" else _read_norm(p)
    return exp

def sync_plugin(*, repo_root: Path, target_dir: Path, python_cmd: str, mode: str = "install") -> tuple[int, list[str]]:
    if bar := check_dual_hook_barrier(target_dir): return 1, [bar]
    dest = target_dir / "config" / "plugins" / "delivery-gate"
    if any(c.is_symlink() for c in (target_dir, target_dir / "config", target_dir / "config" / "plugins", dest)): return 1, ["Symlink forbidden in install path"]
    exp, notes, drifted, cur = collect_expected_files(repo_root, python_cmd), [], False, set()
    if dest.is_dir():
        for p in sorted(dest.rglob("*")):
            if p.is_symlink(): return 1, [f"Symlink forbidden: {p}"]
            if not p.is_dir() and "__pycache__" not in p.parts and p.suffix != ".pyc": cur.add(p.relative_to(dest).as_posix())
    for rel, want in exp.items():
        if not (dst := dest / rel).is_file() or _read_norm(dst) != want:
            drifted = True; notes.append(f"{'update' if dst.is_file() else 'add'} {rel}")
            if mode == "install": dst.parent.mkdir(parents=True, exist_ok=True); dst.write_bytes(want)
    for rel in sorted(cur - set(exp)):
        drifted = True; notes.append(f"remove {rel}")
        if mode == "install": (dest / rel).unlink(missing_ok=True)
    if mode == "install" and dest.is_dir():
        for sub in sorted(dest.rglob("*"), reverse=True):
            if sub.is_dir() and sub.name == "__pycache__": shutil.rmtree(sub, ignore_errors=True)
            elif sub.is_dir():
                try: sub.rmdir()
                except OSError: pass
    return (1 if drifted else 0) if mode == "check" else 0, notes

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Install or verify Antigravity delivery-gate plugin.")
    ap.add_argument("--target", default=""); ap.add_argument("--python-cmd", default=""); ap.add_argument("--check", action="store_true"); ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if args.check and args.dry_run: sys.stderr.write("ERROR: cannot combine --check and --dry-run\n"); return 2
    tgt = Path(args.target).expanduser().resolve() if args.target else (Path.home() / ".gemini")
    rc, notes = sync_plugin(repo_root=REPO_ROOT, target_dir=tgt, python_cmd=args.python_cmd.strip() or default_python_command(), mode="check" if args.check else ("dry-run" if args.dry_run else "install"))
    bad = rc and notes and notes[0].startswith(("Dual-hook", "Symlink"))
    (sys.stderr if bad else sys.stdout).write((notes[0] if bad else f"delivery-gate plugin ({tgt / 'config' / 'plugins' / 'delivery-gate'}): {', '.join(notes) or 'up to date'}") + "\n")
    return rc

if __name__ == "__main__": raise SystemExit(main())
