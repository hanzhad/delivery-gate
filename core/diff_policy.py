"""Diff budget classification, unified diff parsing, and [test-writer] validation."""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Any, Literal, Sequence

from core.models import ChangedFile, CommitInfo, DiffBudgetSummary, SizePolicy

Bucket = Literal["zero", "test", "prod"]
ZERO_LOCKFILES = frozenset("package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml Cargo.lock poetry.lock Pipfile.lock uv.lock pdm.lock go.sum Gemfile.lock composer.lock flake.lock bun.lock bun.lockb mix.lock pubspec.lock Podfile.lock packages.lock.json gradle.lockfile".split())
DEFAULT_ZERO_GLOBS = tuple("docs/** **/*.md **/*.mdx LICENSE* CHANGELOG* **/fixtures/** **/testdata/** **/__fixtures__/** **/__snapshots__/** **/*.snap **/*.golden".split())
DEFAULT_TEST_GLOBS = tuple("**/test/** **/tests/** **/__tests__/** **/__mocks__/** **/spec/** **/specs/** **/e2e/** test_* test-* *_test.* *.test.* *.spec.* *_spec.*".split())
HASH_EXTS = frozenset(".py .sh .bash .zsh .bats .rb .pl .r".split())
SLASH_EXTS = frozenset(".js .jsx .ts .tsx .mjs .cjs .rs .go .java .kt .c .h .cc .cpp .cs .swift .dart .php .scala .groovy".split())
EXECUTABLE_TEST_EXTS = (HASH_EXTS | SLASH_EXTS | {".ex", ".exs", ".lua"}) - {".h"}
ASSERTION_RE = re.compile(r"(?:\bassert(?:_[A-Za-z0-9_]+|[A-Z][A-Za-z0-9_]*)?\b|\bexpect\s*\(|pytest\.raises\b|\bt\.(?:Fatal|Error)f?\b|\bshould(?:Be|Equal|Have|Match|Throw)\b|\.to(?:Be|Equal|Have|Match|Throw)\b)")
SKIP_MARKER_RE = re.compile(r"(?:#\s*\[\s*ignore\b|\bpytest\.(?:mark\.)?skip(?:if)?\b|\bunittest\.skip(?:If|Unless)?\b|\bskipTest\s*\(|\bt\.Skip(?:f|Now)?\b|\b(?:xit|xdescribe|xtest)\b|(?:@|\.)skip(?:If|Unless)?\b|\bskip\s*\(|(?:^|[;&|]\s*)skip(?:\s|$))")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
GIT_HDR_RE = re.compile(r'^diff --git (?:"([^"]+)"|(a/.+?)) (?:"([^"]+)"|(b/.+))$')
PY_TOK_RE = re.compile(r'(""".*?"""|\'\'\'.*?\'\'\'|""".*$|\'\'\'.*$|#.*$)|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
HASH_TOK_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|(#.*)$')
SLASH_TOK_RE = re.compile(r'"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`|\'(?:\\.|[^\'\\])*\'|(//.*|/\*.*?\*/|/\*.*)$')
RUST_TOK_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'|(//.*|/\*.*?\*/|/\*.*)$')
MIXED_TOK_RE = re.compile(r'"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`|\'(?:\\.|[^\'\\])*\'|(//.*|/\*.*?\*/|/\*.*|#(?!\[).*)$')
TEST_WRITER_PREFIX = "[test-writer] "

@dataclass(frozen=True)
class TestWriterValidation:
    valid: bool
    commit_sha: str | None = None
    reason: str = ""
    test_files: tuple[str, ...] = ()
    added_assertions: int = 0

def _split_lines(text: str) -> list[str]:
    return [l[:-1] if l.endswith("\r") else l for l in (text[:-1] if text.endswith("\n") else text).split("\n")] if text else []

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

def _strip_comments(line: str, ext: str, state: list[str | None]) -> str:
    if state[0] is not None:
        close = "*/" if state[0] == "/*" else state[0]
        if (end := line.find(close)) < 0:
            return ""
        state[0], line = None, line[end + len(close) :]
    if ext in SLASH_EXTS and re.match(r"^\s*\*(?:\s|$)", line):
        return ""
    tok_re = PY_TOK_RE if ext == ".py" else RUST_TOK_RE if ext == ".rs" else SLASH_TOK_RE if ext in SLASH_EXTS else HASH_TOK_RE if ext in HASH_EXTS else MIXED_TOK_RE
    def _repl(m: re.Match[str]) -> str:
        c = m.group(1)
        if c is None:
            return m.group(0)
        if c.startswith("/*") and not c.endswith("*/"):
            state[0] = "/*"
        elif c[:3] in ('"""', "'''") and (len(c) < 6 or not c.endswith(c[:3])):
            state[0] = c[:3]
        return ""
    return tok_re.sub(_repl, line)

def _analyze_patch(patch: str, path: str) -> tuple[int, int, int, bool]:
    ext, old_st, new_st, old_a, new_a, skips, shebang, in_hunk = PurePosixPath(path).suffix.lower(), [None], [None], 0, 0, 0, False, False
    for line in _split_lines(patch):
        if line.startswith("@@ "):
            in_hunk, old_st[0], new_st[0] = True, None, None
        elif in_hunk and line[:1] in ("+", "-", " "):
            tag, raw = line[0], line[1:]
            if tag != "-":
                shebang = shebang or (tag == "+" and raw.startswith("#!"))
                code = _strip_comments(raw, ext, new_st)
                new_a, skips = new_a + bool(ASSERTION_RE.search(code)), skips + (tag == "+" and bool(SKIP_MARKER_RE.search(code)))
            if tag != "+":
                old_a += bool(ASSERTION_RE.search(_strip_comments(raw, ext, old_st)))
    return new_a, old_a, skips, shebang

def find_test_writer_commit(commits: Sequence[CommitInfo]) -> CommitInfo | None:
    return next((c for c in commits if c.message.startswith(TEST_WRITER_PREFIX)), None)

def validate_test_writer(commits: Sequence[CommitInfo], base_to_t_files: Sequence[ChangedFile], t_to_head_files: Sequence[ChangedFile] = (), policy: SizePolicy | None = None) -> TestWriterValidation:
    cfg, commit = policy or SizePolicy(), find_test_writer_commit(commits)
    if commit is None:
        return TestWriterValidation(False, None, "missing [test-writer] commit")
    fail = lambda msg: TestWriterValidation(False, commit.sha, msg)
    t_tests, exec_tests, added_asserts = [], 0, 0
    for cf in base_to_t_files:
        path, bucket = _norm_path(cf.path), classify_path(cf.path, cfg)
        if bucket == "prod" or (cf.previous_path and classify_path(cf.previous_path, cfg) == "prod"):
            return fail(f"[test-writer] touched prod file '{path}'")
        if bucket == "test":
            new_a, old_a, skips, shebang = _analyze_patch(cf.patch, path)
            if skips:
                return fail(f"[test-writer] added skip marker in '{path}'")
            if cf.status != "removed":
                t_tests.append(path)
                ext = PurePosixPath(path).suffix.lower()
                exec_tests += (ext in EXECUTABLE_TEST_EXTS or (not ext and shebang)) and (cf.additions > 0 or new_a > 0)
            added_asserts += new_a - old_a
    if exec_tests < 1 or added_asserts < 1:
        return fail("[test-writer] must touch >= 1 executable test file" if exec_tests < 1 else "[test-writer] must add >= 1 non-commented assertion")
    t_set = set(t_tests)
    for cf in t_to_head_files:
        path, prev = _norm_path(cf.path), (_norm_path(cf.previous_path) if cf.previous_path else None)
        if (cf.status == "removed" and path in t_set) or (cf.status == "renamed" and prev in t_set and classify_path(path, cfg) != "test"):
            return fail(f"post-[test-writer] {'deleted' if cf.status == 'removed' else 'moved'} test file '{prev or path}'")
        if path in t_set or prev in t_set:
            new_a, old_a, skips, _ = _analyze_patch(cf.patch, path)
            if skips or new_a < old_a:
                return fail(f"post-[test-writer] {'added skip marker' if skips else 'decreased assertions'} in '{path}'")
    return TestWriterValidation(True, commit.sha, "ok", tuple(dict.fromkeys(t_tests)), added_asserts)
