"""Best-effort post-merge local checkout synchronization."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Callable, Sequence

DEFAULT_SYNC_TIMEOUT = 10.0
_H64 = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _redact(text: str, sensitive_keys: Sequence[str] = ()) -> str:
    out = text
    keys = [re.escape(str(k).strip()) for k in sensitive_keys if str(k).strip()]
    if keys:
        pat = re.compile(r'(["\']?(?:' + "|".join(keys) + r')["\']?\s*[:=]\s*["\']?)([^\s"\',}]+)(["\']?)', re.I)
        out = pat.sub(r"\1[REDACTED]\3", out)
    return _H64.sub("[REDACTED]", out)


def _run_git(
    project_root: Path,
    args: Sequence[str],
    *,
    timeout: float,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    return runner(
        ["git", "-C", str(project_root), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
        check=False,
    )


def sync_local_checkout(
    project_root: Path | str,
    default_branch: str,
    *,
    timeout: float = DEFAULT_SYNC_TIMEOUT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    sensitive_keys: Sequence[str] = (),
) -> str | None:
    """Fast-forward a clean local checkout on default_branch after merge.

    Return None on success, or a warning string on skip or failure.
    Never raise so a completed merge never fails.
    """
    try:
        root = Path(project_root)
        branch_target = str(default_branch or "").strip()
        if not branch_target:
            return "skipped local sync: default_branch is empty"
        if not root.is_dir():
            return f"skipped local sync: checkout directory not found ({root})"
        if not (root / ".git").exists():
            return f"skipped local sync: not a git checkout ({root})"

        br = _run_git(root, ("symbolic-ref", "--quiet", "--short", "HEAD"), timeout=timeout, runner=runner)
        if br.returncode != 0:
            err = (br.stderr or br.stdout).strip() or "detached HEAD"
            return _redact(f"skipped local sync: cannot resolve branch ({err})", sensitive_keys)
        current_branch = br.stdout.strip()
        if current_branch != branch_target:
            return f"skipped local sync: branch '{current_branch}' does not match '{branch_target}'"

        st = _run_git(root, ("status", "--porcelain"), timeout=timeout, runner=runner)
        if st.returncode != 0:
            err = (st.stderr or st.stdout).strip() or f"exit {st.returncode}"
            return _redact(f"skipped local sync: git status failed ({err})", sensitive_keys)
        if st.stdout.strip():
            return "skipped local sync: working tree is dirty"

        pull = _run_git(root, ("pull", "--ff-only"), timeout=timeout, runner=runner)
        if pull.returncode != 0:
            err = (pull.stderr or pull.stdout).strip() or f"exit {pull.returncode}"
            return _redact(f"local sync failed: {err}", sensitive_keys)
        return None
    except subprocess.TimeoutExpired:
        return f"local sync timed out after {timeout:g}s"
    except Exception as exc:  # noqa: BLE001
        return _redact(f"local sync failed: {exc}", sensitive_keys)
