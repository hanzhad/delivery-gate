"""Command-line entrypoint and subcommand dispatcher for pr-gate."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Callable, Sequence

from core import __version__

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
