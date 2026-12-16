"""Diff budget classification and unified diff parsing."""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Literal, Sequence

from core.models import ChangedFile, DiffBudgetSummary, SizePolicy

Bucket = Literal["zero", "test", "prod"]
ZERO_LOCKFILES = frozenset("package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml Cargo.lock poetry.lock Pipfile.lock uv.lock pdm.lock go.sum Gemfile.lock composer.lock flake.lock bun.lock bun.lockb mix.lock pubspec.lock Podfile.lock packages.lock.json gradle.lockfile".split())
DEFAULT_ZERO_GLOBS = tuple("docs/** **/*.md **/*.mdx LICENSE* CHANGELOG* **/fixtures/** **/testdata/** **/__fixtures__/** **/__snapshots__/** **/*.snap **/*.golden".split())
DEFAULT_TEST_GLOBS = tuple("**/test/** **/tests/** **/__tests__/** **/__mocks__/** **/spec/** **/specs/** **/e2e/** test_* test-* *_test.* *.test.* *.spec.* *_spec.*".split())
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

def classify_path(path: str, policy: SizePolicy | None = None) -> Bucket:
    cfg, norm = policy or SizePolicy(), _norm_path(path)
    if norm.rsplit("/", 1)[-1] in ZERO_LOCKFILES or any(match_glob(norm, p) for p in (*DEFAULT_ZERO_GLOBS, *cfg.fixture_globs, *cfg.generated_globs)):
        return "zero"
    return "test" if any(match_glob(norm, p) for p in (*DEFAULT_TEST_GLOBS, *cfg.test_globs)) else "prod"

def _unquote_git_path(raw: str, strip_ab: bool = True) -> str:
    text = raw.strip().split("\t", 1)[0]
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        esc = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"\\": b"\\", b'"': b'"'}
        text = re.sub(rb'\\([0-7]{3}|[nrt"\\])', lambda m: bytes([int(m.group(1), 8)]) if m.group(1)[:1].isdigit() else esc[m.group(1)], text[1:-1].encode("utf-8")).decode("utf-8", errors="replace")
    return text[2:] if strip_ab and text.startswith(("a/", "b/")) else text

def parse_unified_diff(diff_text: str) -> tuple[ChangedFile, ...]:
    files, cur, in_hunk, old_rem, new_rem = [], None, False, 0, 0
    def push(ho: str = "", hn: str = "") -> dict[str, Any]:
        nonlocal cur, in_hunk, old_rem, new_rem
        if cur and (path := cur["new"] or cur["old"] or cur["hn"] or cur["ho"]):
            files.append(ChangedFile(_norm_path(path), cur["add"], cur["del"], cur["bytes"], cur["st"], _norm_path(cur["prev"]) if cur["prev"] else None, "\n".join(cur["lines"])))
        in_hunk, old_rem, new_rem = False, 0, 0
        cur = {"ho": ho, "hn": hn, "old": "", "new": "", "prev": None, "st": "modified", "add": 0, "del": 0, "bytes": 0, "lines": []}
        return cur
    for line in _split_lines(diff_text):
        if line.startswith("diff --git "):
            m = GIT_HDR_RE.match(line)
            push(_unquote_git_path(m.group(1) or m.group(2)) if m else "", _unquote_git_path(m.group(3) or m.group(4)) if m else "")["lines"].append(line)
        elif line.startswith("@@ ") and cur is not None:
            hm = HUNK_RE.match(line)
            old_rem, new_rem, in_hunk = (int(hm.group(2)) if hm and hm.group(2) is not None else 1), (int(hm.group(4)) if hm and hm.group(4) is not None else 1), True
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
                cur["st"], cur["prev" if direction == "from" else "new"] = ("renamed" if kind == "rename" else "copied"), _unquote_git_path(rest, False)
    push()
    return tuple(files)

def evaluate_diff_budget(files: Sequence[ChangedFile], policy: SizePolicy | None = None) -> DiffBudgetSummary:
    cfg, totals, entries = policy or SizePolicy(), {"zero": [0, 0], "test": [0, 0], "prod": [0, 0]}, []
    for cf in files:
        bucket, add_l, add_b = classify_path(cf.path, cfg), max(0, cf.additions), max(0, cf.added_bytes)
        if add_b == 0 and add_l > 0 and "@@ " in cf.patch:
            add_b = sum(len(l[1:].encode("utf-8")) for l in _split_lines(("\n" + cf.patch).split("\n@@ ", 1)[1]) if l.startswith("+"))
        totals[bucket][0], totals[bucket][1] = totals[bucket][0] + add_l, totals[bucket][1] + add_b
        if add_l > 0 or add_b > 0:
            entries.append({"path": _norm_path(cf.path), "bucket": bucket, "additions": add_l, "deletions": max(0, cf.deletions), "added_bytes": add_b})
    exceeded = "prod" if totals["prod"][0] > cfg.max_prod_lines or totals["prod"][1] > cfg.max_prod_bytes else "test" if totals["test"][0] > cfg.max_test_lines or totals["test"][1] > cfg.max_test_bytes else "zero" if totals["zero"][1] > cfg.max_zero_bucket_bytes else None
    entries.sort(key=lambda e: (0 if e["bucket"] == exceeded else 1, -e["added_bytes"] if exceeded == "zero" else -e["additions"], -e["added_bytes"], e["path"]))
    return DiffBudgetSummary(totals["zero"][0], totals["zero"][1], totals["test"][0], totals["test"][1], totals["prod"][0], totals["prod"][1], exceeded, tuple(entries[:10]))
