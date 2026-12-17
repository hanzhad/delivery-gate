#!/usr/bin/env python3
"""Build cross-platform Nuitka --standalone release archives for delivery-gate."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from collections.abc import Iterator
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SUPPORTED_PLATFORMS = ("windows-amd64", "linux-amd64", "darwin-arm64")
_VERSION_RE = re.compile(r'^__version__\s*=\s*["\']([^"\']*)["\']', re.MULTILINE)


@contextlib.contextmanager
def _injected_version(version: str) -> Iterator[str]:
    clean = version.strip().lstrip("v")
    if not clean or any(ord(ch) < 32 for ch in clean):
        raise ValueError(f"invalid release version: {version!r}")
    init_path = REPO_ROOT / "core" / "__init__.py"
    original = init_path.read_bytes()
    text = original.decode("utf-8")
    updated, count = _VERSION_RE.subn(f"__version__ = {json.dumps(clean)}", text, count=1)
    if count != 1:
        raise RuntimeError(f"missing __version__ assignment in {init_path}")
    try:
        init_path.write_text(updated, encoding="utf-8")
        yield clean
    finally:
        init_path.write_bytes(original)


def _default_version() -> str:
    text = (REPO_ROOT / "core" / "__init__.py").read_text(encoding="utf-8")
    match = _VERSION_RE.search(text)
    if not match or not match.group(1):
        raise RuntimeError("missing __version__ assignment in core/__init__.py")
    return match.group(1)


def detect_platform() -> str:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    if sys_name == "windows":
        return "windows-amd64"
    if sys_name == "linux":
        return "linux-amd64"
    if sys_name == "darwin":
        if machine not in ("arm64", "aarch64"):
            raise RuntimeError(f"expected arm64 macOS runner, got {machine!r}")
        return "darwin-arm64"
    raise RuntimeError(f"unsupported platform: {sys_name}/{machine}")


def exe_name(plat: str) -> str:
    return "delivery-gate.exe" if plat.startswith("windows") else "delivery-gate"


def archive_filename(plat: str) -> str:
    if plat not in SUPPORTED_PLATFORMS:
        raise ValueError(f"unsupported platform: {plat!r}")
    ext = "zip" if plat.startswith("windows") else "tar.gz"
    return f"delivery-gate-{plat}.{ext}"


def _run_nuitka(entry: Path, out_dir: Path, plat: str) -> Path:
    exe = exe_name(plat)
    cmd = [
        sys.executable,
        "-m",
        "nuitka",
        "--standalone",
        "--assume-yes-for-downloads",
        "--remove-output",
        f"--output-dir={out_dir}",
        f"--output-filename={exe}",
        "--include-package=core",
        "--include-package=runtime",
        str(entry),
    ]
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(REPO_ROOT)
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"nuitka failed for {entry} (exit {proc.returncode})")
    dist_dir = out_dir / f"{entry.stem}.dist"
    if not dist_dir.is_dir():
        candidates = [p for p in out_dir.glob("*.dist") if p.is_dir()]
        if not candidates:
            raise FileNotFoundError(f"missing .dist directory in {out_dir}")
        dist_dir = candidates[0]
    return dist_dir


def smoke_test_binary(dist_dir: Path, plat: str, expected_version: str | None = None) -> None:
    exe_path = dist_dir / exe_name(plat)
    if not exe_path.is_file():
        raise FileNotFoundError(f"built binary missing: {exe_path}")
    for argv in (["--version"], ["--help"], ["doctor", "--help"]):
        proc = subprocess.run([str(exe_path), *argv], cwd=str(dist_dir), capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            raise RuntimeError(f"smoke check {argv} failed ({proc.returncode}): {proc.stderr or proc.stdout}")
    jp = subprocess.run([str(exe_path), "--json", "--version"], cwd=str(dist_dir), capture_output=True, text=True, timeout=30)
    if jp.returncode != 0:
        raise RuntimeError(f"smoke check ['--json', '--version'] failed ({jp.returncode}): {jp.stderr or jp.stdout}")
    payload = json.loads(jp.stdout)
    if not isinstance(payload, dict) or not payload.get("ok"):
        raise RuntimeError(f"unexpected --json --version output: {jp.stdout!r}")
    if expected_version and payload.get("version") != expected_version:
        raise RuntimeError(
            f"built binary version mismatch: expected {expected_version!r}, got {payload.get('version')!r}"
        )


def package_archive(stage_dir: Path, archive_path: Path, plat: str) -> str:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    items = sorted(stage_dir.rglob("*"))
    for item in items:
        if item.is_symlink():
            raise RuntimeError(f"refusing symlink in build output: {item}")
    if plat.startswith("windows"):
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in items:
                if item.is_file():
                    zf.write(item, item.relative_to(stage_dir).as_posix())
    else:
        with tarfile.open(archive_path, "w:gz") as tf:
            for item in items:
                rel = item.relative_to(stage_dir).as_posix()
                tf.add(item, arcname=rel, recursive=False)
    return hashlib.sha256(archive_path.read_bytes()).hexdigest()


def build_standalone(version: str, plat: str, out_dir: Path, *, skip_smoke: bool = False) -> tuple[Path, str]:
    if plat not in SUPPORTED_PLATFORMS:
        raise ValueError(f"unsupported platform: {plat!r}")
    entry = REPO_ROOT / "runtime" / "cli.py"
    with tempfile.TemporaryDirectory(prefix="dg-nuitka-") as tmp:
        with _injected_version(version) as clean_version:
            dist_dir = _run_nuitka(entry, Path(tmp) / "build", plat)
        if not skip_smoke and plat == detect_platform():
            smoke_test_binary(dist_dir, plat, expected_version=clean_version)
        archive_path = out_dir / archive_filename(plat)
        digest = package_archive(dist_dir, archive_path, plat)
    sums_file = out_dir / f"SHA256SUMS-{plat}.txt"
    sums_file.write_text(f"{digest}  {archive_path.name}\n", encoding="utf-8")
    return archive_path, digest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="", help="Release version without leading v (defaults to core.__version__).")
    parser.add_argument("--platform", default="", help="Target platform (windows-amd64, linux-amd64, darwin-arm64).")
    parser.add_argument("--out-dir", default="dist", help="Output directory for release archive and SHA256SUMS.")
    parser.add_argument("--skip-smoke", action="store_true", help="Skip smoke execution of built binary.")
    args = parser.parse_args(argv)

    version = args.version or _default_version()
    plat = args.platform or detect_platform()
    out_dir = (REPO_ROOT / args.out_dir).resolve() if not Path(args.out_dir).is_absolute() else Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_path, digest = build_standalone(version, plat, out_dir, skip_smoke=args.skip_smoke)
    print(f"built {archive_path.name}: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
