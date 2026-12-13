"""Command-line entrypoint and subcommand dispatcher for pr-gate."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Callable, Sequence

from core import __version__
from core.diff_policy import evaluate_diff_budget, find_test_writer_commit, parse_unified_diff, validate_test_writer
from core.models import CommitInfo, SizePolicy

SubcommandHandler = Callable[[argparse.Namespace], int]

FORMAT_CHOICES = ("text", "json", "ndjson")
SUBCOMMANDS = (
    "config",
    "diff-check",
    "override",
    "breaker",
    "staging",
    "receipt",
    "workspace",
)


def _extract_trailing_format(rest: Sequence[str], inherited: str | None) -> tuple[str, list[str]]:
    """Parse --format anywhere before `--` in trailing subcommand arguments."""
    before_sep = list(rest)
    after_sep: list[str] = []
    if "--" in before_sep:
        idx = before_sep.index("--")
        after_sep = before_sep[idx:]
        before_sep = before_sep[:idx]

    fmt_parser = argparse.ArgumentParser(prog="pr-gate", add_help=False)
    fmt_parser.add_argument("--format", choices=FORMAT_CHOICES, default=None)
    parsed, remaining = fmt_parser.parse_known_args(before_sep)
    resolved = parsed.format or inherited or "text"
    return resolved, remaining + after_sep


def _not_wired(name: str) -> SubcommandHandler:
    def _handler(args: argparse.Namespace) -> int:
        fmt, _ = _extract_trailing_format(getattr(args, "rest", ()), getattr(args, "format", None))
        payload = {
            "ok": False,
            "code": "NOT_IMPLEMENTED",
            "command": name,
            "error": f"Command '{name}' is not wired in this build.",
        }
        if fmt in ("json", "ndjson"):
            print(json.dumps(payload, sort_keys=True))
        else:
            print(f"1|ERROR|0|{payload['error']}", file=sys.stderr)
        return 1

    return _handler


def _git_out(cwd: str, *git_args: str) -> str:
    proc = subprocess.run(["git", "-C", cwd, *git_args], capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace").strip() or f"git {git_args[0]} failed")
    return proc.stdout.decode("utf-8", errors="replace")

def _load_size_policy(args: argparse.Namespace) -> SizePolicy:
    base, raw = SizePolicy(), {}
    if args.config:
        loaded = json.loads(Path(args.config).read_text(encoding="utf-8"))
        raw = loaded["gates"].get("size", loaded) if isinstance(loaded, dict) and isinstance(loaded.get("gates"), dict) else loaded
        if not isinstance(raw, dict):
            raise ValueError("size policy config must be a JSON object")
    ints = {k: getattr(args, k) if getattr(args, k) is not None else int(raw.get(k, getattr(base, k))) for k in ("max_prod_lines", "max_prod_bytes", "max_test_lines", "max_test_bytes", "max_zero_bucket_bytes")}
    if any(v < 0 for v in ints.values()):
        raise ValueError("size limits must be >= 0")
    globs: dict[str, tuple[str, ...]] = {}
    for k in ("test_globs", "generated_globs", "fixture_globs"):
        vals = raw.get(k, [])
        if not isinstance(vals, list) or not all(isinstance(x, str) for x in vals):
            raise ValueError(f"config field '{k}' must be a list of strings")
        globs[k] = tuple(vals) + tuple(getattr(args, k))
    return SizePolicy(**ints, **globs)

def _handle_diff_check(args: argparse.Namespace) -> int:
    fmt = getattr(args, "format", None) or "text"
    try:
        policy = _load_size_policy(args)
        diff_text = _git_out(args.cwd, "diff", "-M", args.range) if args.range else (sys.stdin.buffer.read().decode("utf-8", errors="replace") if hasattr(sys.stdin, "buffer") else sys.stdin.read())
        summary = evaluate_diff_budget(parse_unified_diff(diff_text), policy)
        tw = None
        if args.check_test_writer:
            if not args.range or ".." not in args.range:
                raise ValueError("--check-test-writer requires --range <base>..<head> or <base>...<head>")
            sep = "..." if "..." in args.range else ".."
            base_ref, head_ref = args.range.split(sep, 1)
            head_ref = head_ref or "HEAD"
            base_sha = _git_out(args.cwd, "merge-base", base_ref, head_ref).strip() if sep == "..." else base_ref
            log = _git_out(args.cwd, "log", "--reverse", "--format=%H%x1f%P%x1f%B%x1e", f"{base_sha}..{head_ref}")
            commits = [CommitInfo(p[0], p[2].strip(), tuple(p[1].split())) for rec in log.split("\x1e") if rec.strip() and len(p := rec.strip("\n").split("\x1f", 2)) == 3]
            t_c = find_test_writer_commit(commits)
            tw = validate_test_writer(commits, parse_unified_diff(_git_out(args.cwd, "diff", "-M", f"{base_sha}..{t_c.sha}")) if t_c else (), parse_unified_diff(_git_out(args.cwd, "diff", "-M", f"{t_c.sha}..{head_ref}")) if t_c else (), policy)
    except (OSError, ValueError, TypeError, RuntimeError) as err:
        print(json.dumps({"ok": False, "code": "ERROR", "error": str(err)}, sort_keys=True) if fmt in ("json", "ndjson") else f"1|ERROR|0|{err}", file=sys.stdout if fmt in ("json", "ndjson") else sys.stderr)
        return 1
    code, status, reason = (3, "FIX_CONTRACT", tw.reason) if tw and not tw.valid else (5, "PR_TOO_LARGE", f"bucket '{summary.exceeded_bucket}' exceeded limit") if summary.exceeded_bucket else (0, "OK", f"prod={summary.prod_lines}L/{summary.prod_bytes}B test={summary.test_lines}L/{summary.test_bytes}B zero={summary.zero_bytes}B")
    payload: dict[str, object] = {"ok": code == 0, "status": status, "reason": reason, "exceeded_bucket": summary.exceeded_bucket, "buckets": {"zero": {"lines": summary.zero_lines, "bytes": summary.zero_bytes}, "test": {"lines": summary.test_lines, "bytes": summary.test_bytes}, "prod": {"lines": summary.prod_lines, "bytes": summary.prod_bytes}}, "top_files": list(summary.top_files)}
    if tw is not None:
        payload["test_writer"] = {"valid": tw.valid, "commit_sha": tw.commit_sha, "reason": tw.reason, "test_files": list(tw.test_files), "added_assertions": tw.added_assertions}
    print(json.dumps(payload, sort_keys=True) if fmt in ("json", "ndjson") else f"{code}|{status}|0|{reason}")
    return code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pr-gate",
        description="Ports-and-adapters pull request merge gate and workspace delivery CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"pr-gate {__version__}",
    )
    parser.add_argument(
        "--format",
        choices=FORMAT_CHOICES,
        default=None,
        help="Output format (default: text).",
    )
    subparsers = parser.add_subparsers(dest="command")
    for name in SUBCOMMANDS:
        sub = subparsers.add_parser(name, help=f"Run {name} operations.")
        sub.add_argument(
            "--format",
            choices=FORMAT_CHOICES,
            default=argparse.SUPPRESS,
            help="Output format (default: text).",
        )
        if name == "diff-check":
            for opt, kw in (("--range", {"default": None}), ("--cwd", {"default": "."}), ("--config", {"default": None}), ("--check-test-writer", {"action": "store_true"})):
                sub.add_argument(opt, **kw)
            for flag in ("max-prod-lines", "max-prod-bytes", "max-test-lines", "max-test-bytes", "max-zero-bucket-bytes"):
                sub.add_argument(f"--{flag}", type=int, default=None)
            for flag, dest in (("test-glob", "test_globs"), ("generated-glob", "generated_globs"), ("fixture-glob", "fixture_globs")):
                sub.add_argument(f"--{flag}", dest=dest, action="append", default=[])
            sub.set_defaults(handler=_handle_diff_check)
        else:
            sub.add_argument("rest", nargs=argparse.REMAINDER)
            sub.set_defaults(handler=_not_wired(name))
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler: SubcommandHandler | None = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 0
    return handler(args)


if __name__ == "__main__":
    sys.exit(main())
