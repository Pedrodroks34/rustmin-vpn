#!/usr/bin/env python3
"""Write the notices of the third-party code inside the two programs: name, version, licence, authors and licence texts.
usage: generate_notices.py <output>     It needs the crates that `cargo fetch` puts on this computer."""
import collections
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGET = re.search(r"^host: (\S+)", subprocess.run(["rustc", "-vV"], check=True, capture_output=True, text=True).stdout, re.M)[1]
NAMES = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)", re.IGNORECASE)
HEAD = """Third-party code in Rustmin VPN

Rustmin VPN is distributed under the GPL-3.0-only. The programs contain the Rust crates in this list.
Where a crate offers a choice of licences that includes GPL-3.0-only, this project uses it under GPL-3.0-only.
The Rust standard library is also part of the programs (MIT OR Apache-2.0, https://www.rust-lang.org).
The list can name a crate that Cargo selects but does not compile.
OpenSSL, fontconfig and the other system libraries are not included. The system provides them.
"""


def shipped(manifest):
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1", "--filter-platform", TARGET,
         "--manifest-path", str(manifest)], check=True, capture_output=True, text=True).stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    seen, pending = set(), [meta["resolve"]["root"]]
    while pending:
        node = pending.pop()
        if node in seen:
            continue
        seen.add(node)
        pending.extend(d["pkg"] for d in nodes[node]["deps"] if any(k["kind"] in (None, "build") for k in d["dep_kinds"]))
    return [packages[i] for i in seen if packages[i]["source"]]


def texts(package):
    folder = pathlib.Path(package["manifest_path"]).parent
    found = [f for f in folder.iterdir() if NAMES.match(f.name)]
    files = [f for f in found if f.is_file()] + [g for f in found if f.is_dir() for g in f.rglob("*") if g.is_file()]
    if package["license_file"]:
        files.append(folder / package["license_file"])
    return {f.resolve().read_text("utf-8", "replace").strip() for f in files if f.is_file() and f.suffix not in (".rs", ".toml")}


def standard(without, groups):
    """The usual text for crates that are published without a licence file. The list above names their authors, if they say so."""
    mit = (ROOT / "NOTICE").read_text("utf-8")
    # What follows the terms can name the owner of another crate.
    end = "END OF TERMS AND CONDITIONS"
    apache = min((t[:t.index(end) + len(end)] for t in groups if t.startswith("Apache License") and end in t), key=len)
    lines = []
    for name, text in (("MIT", mit[mit.index("Permission is hereby granted"):].strip()), ("Apache-2.0", apache)):
        users = [label for label, licence in without if name in licence and (name == "MIT" or "MIT" not in licence or " AND " in licence)]
        if users:
            lines += ["", "=" * 100, f"{name}, for crates that came without a licence file: " + ", ".join(users), "=" * 100, "", text]
    other = [label for label, licence in without if "MIT" not in licence and "Apache-2.0" not in licence]
    if other:
        sys.exit(f"no licence text for {', '.join(other)}")
    return lines


def main(output):
    crates = {(p["name"], p["version"]): p for m in ("Cargo.toml", "gui/Cargo.toml") for p in shipped(ROOT / m)}
    groups, lines, without = collections.defaultdict(list), [HEAD], []
    for key in sorted(crates):
        package = crates[key]
        if not package["license"] and not package["license_file"]:
            sys.exit(f"{key[0]} {key[1]} has no licence")
        label = f"{key[0]} {key[1]}"
        lines.append(f"{label}: {package['license'] or 'see the text below'}")
        if package["authors"]:
            lines.append(f"    authors: {', '.join(re.sub(r' *<[^>]*>', '', a) for a in package['authors'])}")
        if package["repository"]:
            lines.append(f"    source: {package['repository']}")
        found = texts(package)
        for text in found:
            groups[text].append(label)
        if not found:
            without.append((label, package["license"]))
    for text, users in sorted(groups.items(), key=lambda g: (g[1], g[0])):
        lines += ["", "=" * 100, "Text supplied with: " + ", ".join(sorted(users)), "=" * 100, "", text]
    lines += standard(without, groups)
    pathlib.Path(output).write_text("\n".join(lines) + "\n", "utf-8")
    print(f"{output}: {len(crates)} crates, {len(groups)} different texts")


if __name__ == "__main__":
    main(sys.argv[1])
