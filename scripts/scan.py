#!/usr/bin/env python3
"""Scan a tree or git history for content that must not be published.

    scan.py --tree PATH [--deny-file FILE] [--own-repo OWNER/REPO]
    scan.py --history [--range A..B | --all] [--deny-file FILE] [--own-repo OWNER/REPO]

Exit code 0 means zero findings; exit code 1 means one or more findings;
exit code 2 means usage or git failure. Standard library only.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

MAX_PUBLIC_ISSUE = 99
OWN_REPO = "hanzhad/delivery-gate"
SYNTHETIC_TEST_OWNERS = {
    "acme", "other", "external", "org", "o", "example", "owner", "old", "test",
}
GENERIC_HOME_NAMES = {"node", "user", "runner"}
ALLOWED_EMAILS = {"noreply@github.com", "noreply@anthropic.com", "git@github.com"}
ALLOWED_EMAIL_DOMAINS = {
    "users.noreply.github.com",
    "example.com",
    "example.org",
    "example.net",
}

NAME = r"[A-Za-z0-9_.-]+"
TOKEN_RES = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
]
UNIX_HOME_RE = re.compile(r"/(?:" + "ho" + "me|" + "Us" + "ers)/(" + NAME + r")/")
WIN_HOME_RE = re.compile(r"[A-Za-z]:[\\/]+" + "Us" + r"ers[\\/]+(" + NAME + ")")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
REPO_REF_RE = re.compile(r"(?<![\w.-])(" + NAME + ")/(" + NAME + r")#\d+\b")
URL_REF_RE = re.compile(
    r"github\.com/(" + NAME + ")/(" + NAME + r")/(?:issues|pull)/\d+"
)
BARE_REF_RE = re.compile(r"(?<![\w/&#.-])#(\d+)(?![\w-])")
ADR_RE = re.compile(r"\bADR-\d+")
DOCS_RE = re.compile(r"\bdocs/00\d+")
SEPARATORS_RE = re.compile(r"[-_.\s]+")
TRAILER_RE = re.compile(r"^[A-Za-z][A-Za-z-]*:\s")


def squash(text: str) -> str:
    return SEPARATORS_RE.sub("", text.lower())


def load_deny(path: str) -> list[tuple[int, str]]:
    terms: list[tuple[int, str]] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for number, raw in enumerate(fh, 1):
            term = squash(raw)
            if term:
                terms.append((number, term))
    return terms


def email_allowed(addr: str) -> bool:
    addr = addr.lower()
    return addr in ALLOWED_EMAILS or addr.split("@", 1)[1] in ALLOWED_EMAIL_DOMAINS


def categories(line: str, deny: list[tuple[int, str]], *, own_repo: str = OWN_REPO) -> list[str]:
    found: list[str] = []
    if any(rx.search(line) for rx in TOKEN_RES):
        found.append("token")
    homes = list(UNIX_HOME_RE.finditer(line)) + list(WIN_HOME_RE.finditer(line))
    if any(m.group(1) not in GENERIC_HOME_NAMES for m in homes):
        found.append("home path")
    if any(not email_allowed(m.group(0)) for m in EMAIL_RE.finditer(line)):
        found.append("email")
    refs = list(REPO_REF_RE.finditer(line)) + list(URL_REF_RE.finditer(line))
    bad_ref = any(
        (m.group(1) + "/" + m.group(2)).lower() != own_repo
        and m.group(1).lower() not in SYNTHETIC_TEST_OWNERS
        for m in refs
    )
    for m in BARE_REF_RE.finditer(line):
        digits = m.group(1)
        if len(digits) not in (6, 8) and int(digits) > MAX_PUBLIC_ISSUE:
            bad_ref = True
    if bad_ref or ADR_RE.search(line) or DOCS_RE.search(line):
        found.append("issue reference")
    squashed = squash(line)
    for number, term in deny:
        if term in squashed:
            found.append(f"deny-list entry {number}")
    return found


def drop_allowed_emails(line: str) -> str:
    return EMAIL_RE.sub(
        lambda m: "" if email_allowed(m.group(0)) else m.group(0), line
    )


def scan_text(where: str, text: str, deny: list[tuple[int, str]], start: int = 1, exempt=None, *, own_repo: str = OWN_REPO) -> list[str]:
    findings: list[str] = []
    for offset, line in enumerate(text.splitlines()):
        if exempt and exempt(line):
            line = drop_allowed_emails(line)
        for cat in categories(line, deny, own_repo=own_repo):
            findings.append(f"{where}:{start + offset}: {cat}")
    return findings


def scan_name(where: str, path: str, deny: list[tuple[int, str]], *, own_repo: str = OWN_REPO) -> list[str]:
    return [
        f"{where}:0: {cat}"
        for cat in categories("/" + path, deny, own_repo=own_repo)
        if cat in ("home path", "email") or cat.startswith("deny-list")
    ]


def scan_tree(root: str, deny: list[tuple[int, str]], *, own_repo: str = OWN_REPO) -> list[str]:
    findings: list[str] = []
    if os.path.isfile(root):
        files = [(root, root)]
    else:
        files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in (".git", "__pycache__"))
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                files.append((full, os.path.relpath(full, root).replace(os.sep, "/")))
    named = not os.path.isfile(root)
    for index, (full, label) in enumerate(files, 1):
        if named:
            findings += scan_name(f"[file name {index}]", label, deny, own_repo=own_repo)
        if os.path.islink(full):
            continue
        with open(full, "rb") as fh:
            data = fh.read()
        if b"\0" in data[:8000]:
            findings.append(f"{label}:0: binary file")
            continue
        findings += scan_text(label, data.decode("utf-8", errors="replace"), deny, own_repo=own_repo)
    return findings


def git(*args: str) -> str:
    proc = subprocess.run(["git", *args], capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed")
    return proc.stdout.decode("utf-8", errors="replace")


def added_lines(sha: str):
    out = git("show", "--format=", "--root", "-m", "-U0", "--no-color", "--no-ext-diff", sha)
    in_hunk = False
    number = 0
    for line in out.splitlines():
        if line.startswith("diff --git"):
            in_hunk = False
        elif line.startswith("@@"):
            match = re.match(r"@@ -\S+ \+(\d+)", line)
            number = int(match.group(1)) if match else 0
            in_hunk = True
        elif in_hunk and line.startswith("+"):
            yield number, line[1:]
            number += 1


def scan_history(rev_args: list[str], deny: list[tuple[int, str]], *, own_repo: str = OWN_REPO) -> list[str]:
    findings: list[str] = []
    log = git("log", "--format=%H%x1f%ae%x1f%ce%x1f%B%x1e", *rev_args)
    for record in log.split("\x1e"):
        record = record.strip("\n")
        if not record:
            continue
        sha, author, committer, message = record.split("\x1f", 3)
        short = sha[:12]
        always = lambda _line: True
        findings += scan_text(f"{short}[author]", author, deny, exempt=always, own_repo=own_repo)
        findings += scan_text(f"{short}[committer]", committer, deny, exempt=always, own_repo=own_repo)
        findings += scan_text(f"{short}[message]", message, deny, exempt=TRAILER_RE.match, own_repo=own_repo)
        paths = git("show", "--format=", "--root", "-m", "--name-only", "--diff-filter=AR", "-z", "--no-color", sha)
        for name in (p for p in paths.split("\0") if p):
            findings += scan_name(f"{short}[path]", name, deny, own_repo=own_repo)
        numstat = git("-c", "core.quotepath=off", "show", "--format=", "--root", "-m", "--numstat", "--diff-filter=AR", "--no-color", sha)
        for line in numstat.splitlines():
            if line.startswith("-\t-\t"):
                findings.append(f"{short}[path]:0: binary file")
        for number, text in added_lines(sha):
            findings += scan_text(f"{short}[diff]", text, deny, start=number, own_repo=own_repo)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tree", metavar="PATH")
    parser.add_argument("--history", action="store_true")
    parser.add_argument("--range", metavar="A..B")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--deny-file", metavar="PATH")
    parser.add_argument("--own-repo", metavar="OWNER/REPO")
    args = parser.parse_args(argv)
    if bool(args.tree) == args.history:
        parser.error("give exactly one of --tree and --history")
    if args.range and not args.history:
        parser.error("--range goes with --history")
    if args.all and not args.history:
        parser.error("--all goes with --history")
    if args.all and args.range:
        parser.error("--all cannot be combined with --range")
    deny: list[tuple[int, str]] = []
    deny_path = args.deny_file or os.environ.get("SCAN_DENY_FILE")
    if deny_path:
        try:
            deny = load_deny(deny_path)
        except OSError:
            print("cannot read the deny file", file=sys.stderr)
            return 2
    own_repo = (args.own_repo if args.own_repo is not None else os.environ.get("SCAN_OWN_REPO") or OWN_REPO).strip().lower()
    if not own_repo or "/" not in own_repo:
        parser.error("--own-repo must be OWNER/REPO")
    try:
        rev_args = [args.range] if args.range else (["--all"] if args.all else ["HEAD"])
        findings = scan_tree(args.tree, deny, own_repo=own_repo) if args.tree else scan_history(
            rev_args, deny, own_repo=own_repo
        )
    except (OSError, RuntimeError) as err:
        print(f"scan failed: {err}", file=sys.stderr)
        return 2
    for finding in findings:
        print(finding)
    print(f"findings: {len(findings)}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
