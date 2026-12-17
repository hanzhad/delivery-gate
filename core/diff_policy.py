"""Unified diff parser and path glob matcher."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

from core.models import ChangedFile

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
GIT_HDR_RE = re.compile(r'^diff --git (?:"([^"]+)"|(a/.+?)) (?:"([^"]+)"|(b/.+))$')


def _split_lines(text: str) -> list[str]:
    return (text[:-1] if text.endswith("\n") else text).split("\n") if text else []


def _norm_path(path: str) -> str:
    return re.sub(r"^(?:\./)+", "", path.replace("\\", "/").strip()).lstrip("/")


@lru_cache(maxsize=512)
def _glob_re(pat: str) -> re.Pattern[str]:
    tok = {"**/": "(?:.+/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
    return re.compile("^" + re.sub(r"\*\*/|\*\*|\*|\?|.", lambda m: tok.get(m.group(0), re.escape(m.group(0))), pat) + "$")


def match_glob(path: str, pattern: str) -> bool:
    norm, pat = _norm_path(path), _norm_path(pattern)
    return bool(_glob_re(pat).match(norm if "/" in pat else norm.rsplit("/", 1)[-1]))


def _unquote_git_path(raw: str, strip_ab: bool = True) -> str:
    text = raw.strip().split("\t", 1)[0]
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        esc = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"\\": b"\\", b'"': b'"'}
        text = re.sub(
            rb'\\([0-7]{3}|[nrt"\\])',
            lambda m: bytes([int(m.group(1), 8)]) if m.group(1)[:1].isdigit() else esc[m.group(1)],
            text[1:-1].encode("utf-8"),
        ).decode("utf-8", errors="replace")
    return text[2:] if strip_ab and text.startswith(("a/", "b/")) else text


def parse_unified_diff(diff_text: str) -> tuple[ChangedFile, ...]:
    files: list[ChangedFile] = []
    cur: dict[str, Any] | None = None
    in_hunk, old_rem, new_rem = False, 0, 0

    def push(ho: str = "", hn: str = "") -> dict[str, Any]:
        nonlocal cur, in_hunk, old_rem, new_rem
        if cur and (path := cur["new"] or cur["old"] or cur["hn"] or cur["ho"]):
            files.append(
                ChangedFile(
                    _norm_path(path),
                    cur["add"],
                    cur["del"],
                    cur["bytes"],
                    cur["st"],
                    _norm_path(cur["prev"]) if cur["prev"] else None,
                    "\n".join(cur["lines"]),
                )
            )
        in_hunk, old_rem, new_rem = False, 0, 0
        cur = {"ho": ho, "hn": hn, "old": "", "new": "", "prev": None, "st": "modified", "add": 0, "del": 0, "bytes": 0, "lines": []}
        return cur

    for line in _split_lines(diff_text):
        if line.startswith("diff --git "):
            m = GIT_HDR_RE.match(line)
            push(_unquote_git_path(m.group(1) or m.group(2)) if m else "", _unquote_git_path(m.group(3) or m.group(4)) if m else "")["lines"].append(line)
        elif line.startswith("@@ ") and cur is not None:
            hm = HUNK_RE.match(line)
            old_rem = int(hm.group(2)) if hm and hm.group(2) is not None else 1
            new_rem = int(hm.group(4)) if hm and hm.group(4) is not None else 1
            in_hunk = True
            cur["lines"].append(line)
        elif in_hunk and cur is not None:
            cur["lines"].append(line)
            if line.startswith("+"):
                cur["add"], cur["bytes"], new_rem = cur["add"] + 1, cur["bytes"] + len(line[1:].encode("utf-8")), new_rem - 1
            elif line.startswith("-"):
                cur["del"], old_rem = cur["del"] + 1, old_rem - 1
            elif line.startswith(" ") or line == "":
                old_rem, new_rem = old_rem - 1, new_rem - 1
            in_hunk = old_rem > 0 or new_rem > 0
        elif line.startswith("--- "):
            rec = push() if (cur is None or any(l.startswith(("@@ ", "--- ")) for l in cur["lines"])) else cur
            raw = line[4:].strip()
            rec["old"] = "" if raw.startswith("/dev/null") else _unquote_git_path(raw)
            rec["lines"].append(line)
        elif cur is not None:
            cur["lines"].append(line)
            if line.startswith("+++ "):
                raw = line[4:].strip()
                cur["st" if raw.startswith("/dev/null") else "new"] = "removed" if raw.startswith("/dev/null") else _unquote_git_path(raw)
            elif line.startswith(("new file mode ", "deleted file mode ")):
                cur["st"] = "added" if line.startswith("new") else "removed"
            elif line.startswith(("rename from ", "copy from ", "rename to ", "copy to ")):
                kind, direction, rest = line.split(" ", 2)
                cur["st"] = "renamed" if kind == "rename" else "copied"
                cur["prev" if direction == "from" else "new"] = _unquote_git_path(rest, False)
    push()
    return tuple(files)
