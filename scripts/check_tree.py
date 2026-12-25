#!/usr/bin/env python3
"""Refuses files that must not be in the public repository.

usage: check_tree.py [git revision]

Without a revision the index is checked. Only names of files and kinds of problems are printed,
never the text that was found.
"""
import re
import subprocess
import sys

MAX_SIZE = 2 * 1024 * 1024
NAMES = [
    (r"(^|/)\.env($|\.)|\.env$", "file with environment values"),
    (r"^(target|gui/target|fuzz/target|docs-archive|references)/", "build output or local record"),
    (r"\.(pem|key|p12|pfx|kdbx)$", "key file"),
    (r"\.(pcap|pcapng|dmp|exe|dll|sys|msi)$", "capture or program of another project"),
    (r"\.(deb|rpm|pkg\.tar\.\w+|log|vdi|qcow2)$", "package, log or disk image"),
    (r"(^|/)(identity|identidade\.txt|credentials\.[\w.]+)$", "device identity or credentials"),
    (r"(^|/)official_", "test of the official service"),
]
TEXTS = [
    (rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key"),
    (rb"/home/(?!builder\b|user\b|you\b)[a-z][\w-]*", "path of a home directory"),
    (rb"\bC:\\+Users\\+(?!Public\b)\w+", "path of a Windows user"),
    (rb"\b192\.168\.(?![01]\.)\d{1,3}\.\d{1,3}\b", "address of a real home network"),
    (rb"\bgh[pousr]_[A-Za-z0-9]{30,}|\bAKIA[0-9A-Z]{16}\b", "access token"),
]


def git(*arguments, data=None):
    return subprocess.run(["git", *arguments], input=data, stdout=subprocess.PIPE, check=True).stdout


def listed(revision):
    if revision:
        lines = git("ls-tree", "-r", "-z", revision)
        pattern = re.compile(rb"\d+ blob (\w+)\t(.*)", re.S)
    else:
        lines = git("ls-files", "-s", "-z")
        pattern = re.compile(rb"\d+ (\w+) \d\t(.*)", re.S)
    for line in filter(None, lines.split(b"\0")):
        if found := pattern.fullmatch(line):
            yield found[1].decode(), found[2].decode(errors="replace")


def main():
    files = list(listed(sys.argv[1] if len(sys.argv) > 1 else None))
    problems = [
        (path, problem) for _, path in files for name, problem in NAMES if re.search(name, path)
    ]
    checker = "scripts/check_tree.py"
    for blob, path in files:
        if path.startswith("target/") or path == checker:
            continue
        content = git("cat-file", "blob", blob)
        if len(content) > MAX_SIZE:
            problems.append((path, "larger than 2 MiB"))
        problems += [(path, problem) for text, problem in TEXTS if re.search(text, content)]
    for path, problem in problems[:40]:
        print(f"{path}: {problem}")
    print(f"{len(files)} files, {len(problems)} problems")
    return bool(problems) or not files


sys.exit(main())
