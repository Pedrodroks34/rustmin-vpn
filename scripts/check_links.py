#!/usr/bin/env python3
"""Checks internal links, anchors and images. Usage: check_links.py REPOSITORY [FILE...]"""
import html, os, re, sys, urllib.parse, xml.etree.ElementTree as ET

ACTIVE = ["README.md", "README.pt-BR.md", "AGENTS.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "SECURITY.md",
          "SUPPORT.md", "CHANGELOG.md", ".github/PULL_REQUEST_TEMPLATE.md"]

def strip_code(text):
    text = re.sub(r"^( *)(```|~~~).*?^ *\2 *$", "", text, flags=re.M | re.S)
    return re.sub(r"`[^`\n]*`", "", text)

def anchors(text):
    found, count = set(), {}
    text = re.sub(r"^( *)(```|~~~).*?^ *\2 *$", "", text, flags=re.M | re.S)
    for title in re.findall(r"^#{1,6} +(.+?) *#* *$", text, flags=re.M):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title).replace("`", "").replace("*", "")
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        n = count.get(slug, 0)
        count[slug] = n + 1
        found.add(slug if n == 0 else f"{slug}-{n}")
    return found | set(re.findall(r'(?:id|name)="([^"]+)"', text))

def links(text):
    text = strip_code(text)
    for m in re.finditer(r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)", text):
        yield m[1]
    # A reference definition; a wrapped URL line in brackets is not one.
    for m in re.finditer(r"^ {0,3}\[[^\]]+\]:\s+(\S+)", text, flags=re.M):
        yield m[1]
    for m in re.finditer(r'(?:src|href|srcset)="([^"]+)"', text):
        yield html.unescape(m[1].split()[0])

def main():
    root = os.path.realpath(sys.argv[1])
    files = sys.argv[2:]
    if not files:
        files = [f for f in ACTIVE]
        files += sorted("docs/" + f for f in os.listdir(root + "/docs") if f.endswith(".md"))
    internal = external = 0
    bad = []
    for name in files:
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            bad.append((name, "-", "file missing")); continue
        text = open(path, encoding="utf-8").read()
        for target in links(text):
            if re.match(r"[a-z][a-z0-9+.-]*:", target, flags=re.I):
                external += 1; continue
            internal += 1
            part, _, anchor = target.partition("#")
            if part.startswith("/"):
                bad.append((name, target, "absolute path")); continue
            real = os.path.realpath(os.path.join(os.path.dirname(path), urllib.parse.unquote(part))) if part else path
            if real != root and not real.startswith(root + os.sep):
                bad.append((name, target, "outside the repository")); continue
            if not os.path.exists(real):
                bad.append((name, target, "target missing")); continue
            if anchor and real.endswith(".md") and anchor not in anchors(open(real, encoding="utf-8").read()):
                bad.append((name, target, "anchor missing"))
            if real.endswith(".svg"):
                ET.parse(real)
    print(f"files={len(files)} internal={internal} external_not_checked={external} broken={len(bad)}")
    for row in bad:
        print("BROKEN", *row, sep=" | ")
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
