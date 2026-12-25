#!/usr/bin/env python3
"""Write a CycloneDX 1.5 SBOM from `cargo metadata` for the shipped (normal and build) dependencies."""
import json
import re
import subprocess
import sys


def main(manifest, output):
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform",
             "x86_64-unknown-linux-gnu", "--manifest-path", manifest],
            check=True, capture_output=True, text=True,
        ).stdout
    )
    lock = open(manifest.replace("Cargo.toml", "Cargo.lock")).read()
    checksums = {
        (name, version): checksum
        for name, version, checksum in re.findall(
            r'name = "([^"]+)"\nversion = "([^"]+)"\nsource = "[^"]+"\nchecksum = "([0-9a-f]+)"', lock
        )
    }
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]
    shipped, pending = set(), [root]
    edges = {}
    while pending:
        node_id = pending.pop()
        if node_id in shipped:
            continue
        shipped.add(node_id)
        edges[node_id] = [
            d["pkg"] for d in nodes[node_id]["deps"]
            if any(k["kind"] in (None, "build") for k in d["dep_kinds"])
        ]
        pending.extend(edges[node_id])

    def purl(p):
        return f'pkg:cargo/{p["name"]}@{p["version"]}'

    components = []
    for node_id in sorted(shipped - {root}):
        p = packages[node_id]
        component = {"type": "library", "bom-ref": purl(p), "name": p["name"], "version": p["version"],
                     "purl": purl(p)}
        if p.get("license"):
            component["licenses"] = [{"expression": p["license"].replace("/", " OR ")}]
        checksum = checksums.get((p["name"], p["version"]))
        if checksum:
            component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        components.append(component)
    r = packages[root]
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": purl(r), "name": r["name"],
                                   "version": r["version"], "purl": purl(r),
                                   "licenses": [{"expression": r["license"]}]}},
        "components": components,
        "dependencies": [
            {"ref": purl(packages[i]), "dependsOn": sorted({purl(packages[d]) for d in edges[i]})}
            for i in sorted(shipped)
        ],
    }
    with open(output, "w") as handle:
        json.dump(bom, handle, indent=2)
        handle.write("\n")
    print(output, len(components), "components")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
