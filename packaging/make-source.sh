#!/usr/bin/env bash
# Packs the source of the packages: the files of this clone with its local changes. The same tree gives the same archive.
# It stops if git does not know one of the files, so that a forgotten file does not get into a package.
# usage: make-source.sh [directory]     ALLOW_UNTRACKED=1 packs such files too, for a test build
set -euo pipefail
repo=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)
out=${1:-$repo/target/dist}
mkdir -p "$out"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -1)
name=rustmin-vpn-$version
list=$(mktemp)
trap 'rm -f "$list"' EXIT
paths=(
    Cargo.toml Cargo.lock LICENSE NOTICE README.md README.pt-BR.md CHANGELOG.md CONTRIBUTING.md CODE_OF_CONDUCT.md SECURITY.md SUPPORT.md AGENTS.md
    src gui/Cargo.toml gui/Cargo.lock gui/build.rs gui/src gui/ui gui/lang docs packaging
    assets/png assets/svg scripts/generate_notices.py
)
unknown=$(git -C "$repo" ls-files --others --exclude-standard -- "${paths[@]}")
if [ -n "$unknown" ] && [ "${ALLOW_UNTRACKED:-}" != 1 ]; then
  echo "make-source.sh: git does not know these files. Add them, delete them, or set ALLOW_UNTRACKED=1 for a test build:" >&2
  echo "$unknown" >&2
  exit 1
fi
git -C "$repo" ls-files --cached --others --exclude-standard -z -- "${paths[@]}" \
  | tr '\0' '\n' \
  | grep -v -E '(^|/)\.env|\.pcap$|\.exe$|\.dll$|\.sys$|\.tar\.|\.deb$|\.rpm$|(^|/)docs-secret/|(^|/)target/' \
  | while read -r f; do if [ -f "$repo/$f" ]; then printf '%s\0' "$f"; fi; done > "$list"
tar --create --file - --directory "$repo" \
    --transform "s,^,$name/," --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
    --mtime="@$(git -C "$repo" log -1 --format=%ct)" --sort=name --null --files-from "$list" \
  | gzip --no-name --best > "$out/$name.tar.gz"
(cd "$out" && sha256sum "$name.tar.gz")
