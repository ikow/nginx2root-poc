#!/usr/bin/env python3
"""Fail if the public index or worktree crosses the publication boundary."""

import argparse
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


ALLOWLIST = "tools/public-files.txt"
FORBIDDEN_PARTS = {
    "private", "paid", "runs", "evidence", "exploit", "sctphantom",
    "expl.sh", "exp.sh", "nginx2root.sh", "chain_server.py", "poc_root.c",
    "exploit_status.md", "payload", "proof.json", "events.jsonl", "verify.log",
}
FORBIDDEN_SUFFIXES = {".pem", ".key", ".pcap", ".pcapng", ".core", ".zip", ".tgz"}
SECRET_PATTERNS = (
    ("private key", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("Google OAuth token", re.compile(rb"\bya29\.[A-Za-z0-9_-]{30,}\b")),
    ("AWS access key", re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("callback token", re.compile(rb"(?i)\b(?:callback_token|chain_token|NGINX2ROOT_TOKEN)\s*[=:]\s*[\"']?[a-f0-9]{32,}\b")),
)


def git(root, *arguments):
    return subprocess.run(["git", "-C", str(root), *arguments], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def safe_relative(name):
    path = PurePosixPath(name)
    return (bool(name) and not path.is_absolute() and "\\" not in name
            and "\x00" not in name and path.as_posix() == name
            and not any(part in (".", "..") for part in path.parts))


def private_path(name):
    path = PurePosixPath(name.lower())
    return (bool(FORBIDDEN_PARTS.intersection(path.parts))
            or path.suffix in FORBIDDEN_SUFFIXES
            or name.lower().endswith((".tar", ".tar.gz")))


def read_allowlist(root):
    entries = (root / ALLOWLIST).read_text(encoding="utf-8").splitlines()
    names = [entry for entry in entries if entry and not entry.startswith("#")]
    if len(names) != len(set(names)) or names != sorted(names):
        raise ValueError("public-files.txt must be sorted and contain no duplicates")
    if ALLOWLIST not in names or not all(safe_relative(name) for name in names):
        raise ValueError("invalid public file allowlist")
    return set(names)


def content_errors(label, content):
    return [f"{label}: possible {description}"
            for description, pattern in SECRET_PATTERNS if pattern.search(content)]


def inspect_tree(root):
    root = root.resolve()
    top = Path(git(root, "rev-parse", "--show-toplevel").decode().strip()).resolve()
    if top != root:
        raise ValueError("--root must be the root of the public Git repository")
    allowed = read_allowlist(root)
    names = {name.decode("utf-8") for name in
             git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").split(b"\x00")
             if name}
    errors = [f"not allowlisted: {name}" for name in sorted(names - allowed)]
    errors.extend(f"missing public file: {name}" for name in sorted(allowed - names))
    for name in sorted(names | allowed):
        if not safe_relative(name) or private_path(name):
            errors.append(f"forbidden path: {name}")
            continue
        candidate = root / name
        components = [root.joinpath(*PurePosixPath(name).parts[:length])
                      for length in range(1, len(PurePosixPath(name).parts) + 1)]
        if any(component.is_symlink() for component in components):
            errors.append(f"symlink not permitted: {name}")
            continue
        if not candidate.is_file():
            errors.append(f"not a regular file: {name}")
            continue
        errors.extend(content_errors(name, candidate.read_bytes()))
    for record in git(root, "ls-files", "--stage", "-z").split(b"\x00"):
        if not record:
            continue
        metadata, encoded_name = record.split(b"\t", 1)
        mode, object_id, stage = metadata.split()
        name = encoded_name.decode("utf-8")
        if mode not in (b"100644", b"100755") or stage != b"0":
            errors.append(f"non-regular or unresolved index entry: {name}")
            continue
        errors.extend(content_errors(f"index:{name}",
                                     git(root, "cat-file", "blob", object_id.decode())))
    return errors, len(names)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    arguments = parser.parse_args(argv)
    try:
        errors, count = inspect_tree(arguments.root)
    except (OSError, UnicodeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Public release check failed: {error}", file=sys.stderr)
        return 2
    if errors:
        print("Public release check failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print(f"Public release check passed: {count} allowlisted files; index and worktree checked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
