#!/usr/bin/env python3
"""Check tracked files, commit messages, and PR/issue text for private terms.

Terms are read from PRIVATE_TERMS (newline-separated, # comments ignored).
Never prints a matched term or the offending text so CI logs stay clean.
"""
import os
import pathlib
import re
import subprocess
import sys

ENV_FIELDS = [
    ("CHECK_PR_TITLE", "PR title"),
    ("CHECK_PR_BODY", "PR body"),
    ("CHECK_ISSUE_TITLE", "Issue title"),
    ("CHECK_ISSUE_BODY", "Issue body"),
    ("CHECK_COMMENT_BODY", "Comment body"),
]


def compile_pattern(raw: str) -> re.Pattern[str] | None:
    terms = [line.strip() for line in raw.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not terms:
        return None
    escaped = "|".join(re.escape(t) for t in terms)
    return re.compile(rf"(?<![A-Za-z0-9])(?:{escaped})(?![A-Za-z0-9])", re.IGNORECASE)


def check_files(pat: re.Pattern[str]) -> list[str]:
    out = subprocess.check_output(["git", "ls-files", "-z"])
    hits = []
    for raw_path in out.split(b"\0"):
        if not raw_path:
            continue
        path = pathlib.Path(raw_path.decode("utf-8", errors="surrogateescape"))
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data[:8192]:
            continue
        for lineno, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            if pat.search(line):
                safe_path = pat.sub("[redacted]", str(path))
                hits.append(f"{safe_path}:{lineno}: contains a private term")
    return hits


def check_commits(pat: re.Pattern[str], rev_range: str) -> list[str]:
    out = subprocess.check_output(["git", "log", "--format=%h%x00%B%x1e", rev_range])
    hits = []
    for entry in out.decode("utf-8", errors="replace").split("\x1e"):
        entry = entry.strip("\n")
        if not entry or "\x00" not in entry:
            continue
        sha, body = entry.split("\x00", 1)
        if pat.search(body):
            hits.append(f"commit {sha.strip()}: message contains a private term")
    return hits


def check_env(pat: re.Pattern[str], environ: dict[str, str]) -> list[str]:
    hits = []
    for var, label in ENV_FIELDS:
        val = environ.get(var, "")
        if val and pat.search(val):
            hits.append(f"{label}: contains a private term")
    return hits


def self_test() -> None:
    pat = compile_pattern("# comment\n\nsecret-host\n192.0.2.99\n")
    assert pat is not None
    assert pat.search("deploy to `SECRET-HOST` please")
    assert pat.search("ping 192.0.2.99/status")
    assert not pat.search("secret-hostx")
    assert compile_pattern("# only comment\n  \n") is None
    hits = check_env(pat, {"CHECK_PR_BODY": "test on secret-host", "CHECK_PR_TITLE": "clean title"})
    assert hits == ["PR body: contains a private term"], hits
    assert all("secret-host" not in h.lower() for h in hits)
    print("self-test ok")


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        self_test()
        return 0

    pat = compile_pattern(os.environ.get("PRIVATE_TERMS", ""))
    if pat is None:
        print("PRIVATE_TERMS not set: skipped")
        return 0

    args = argv[1:]
    do_files = "--files" in args or not args
    do_env = "--env" in args or not args
    commit_range = None
    if "--commits" in args:
        idx = args.index("--commits")
        if idx + 1 >= len(args):
            print("--commits requires a git revision range", file=sys.stderr)
            return 2
        commit_range = args[idx + 1]

    hits = []
    if do_files:
        hits.extend(check_files(pat))
    if commit_range:
        hits.extend(check_commits(pat, commit_range))
    if do_env:
        hits.extend(check_env(pat, dict(os.environ)))

    if hits:
        print("\n".join(hits))
        return 1
    print("ok (no private terms found)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
