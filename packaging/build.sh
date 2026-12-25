#!/usr/bin/env bash
# Builds and checks the packages. The steps are in docs/DEVELOPMENT.md. The result goes to target/dist, or to $DIST.
#   build.sh version              all package files name the same version and revision
#   build.sh source               source archive
#   build.sh arch | deb | rpm     native package. Run it on that distribution
#   build.sh archive              portable archive. Run it on the oldest distribution that it must support
#   build.sh verify [file...]     content, owners, modes, libraries, and nothing private inside
#   build.sh checksums            checks the files in target/dist and writes SHA256SUMS
#   build.sh sign <key id>        signs SHA256SUMS with a key of your own GnuPG keyring
set -euo pipefail
export LC_ALL=C.UTF-8
umask 022
here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
name=rustmin-vpn
dist=${DIST:-$repo/target/dist}
fail() { echo "build.sh: $*" >&2; exit 1; }

version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -1)
revision=$(sed -n 's/^pkgrel=//p' "$here/arch/PKGBUILD")
full=$version-$revision

check_version() {
  local found
  found=$(
    echo "gui/Cargo.toml $(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/gui/Cargo.toml" | head -1)-$revision"
    echo "packaging/arch/PKGBUILD $(sed -n 's/^pkgver=//p' "$here/arch/PKGBUILD")-$revision"
    echo "packaging/debian/changelog $(sed -n '1s/.*(\(.*\)).*/\1/p' "$here/debian/changelog")"
    echo "packaging/rpm/$name.spec $(sed -n 's/^Version: *//p' "$here/rpm/$name.spec")-$(sed -n 's/^Release: *\([0-9]*\).*/\1/p' "$here/rpm/$name.spec")"
  )
  if grep -vq " $full$" <<< "$found"; then
    echo "$found" >&2
    fail "all of these must say $full"
  fi
}

# Every build starts from the packed source, never from the working tree, in a directory that ends with the build.
prepare() {
  check_version
  mkdir -p "$dist"
  work=$(mktemp -d "${TMPDIR:-/var/tmp}/rustmin-build.XXXXXXXX")
  trap 'rm -rf -- "${work:?}"' EXIT
  source=$dist/$name-$version.tar.gz
  if git -C "$repo" rev-parse --show-toplevel >/dev/null 2>&1; then
    "$here/make-source.sh" "$dist"
  fi
  [ -f "$source" ] || fail "$source is missing. Run build.sh source in the clone first"
  # The same source gives the same times in the package.
  tar -xzf "$source" -C "$work"
  SOURCE_DATE_EPOCH=$(stat -c %Y "$work/$name-$version/Cargo.toml")
  export SOURCE_DATE_EPOCH
}

build_arch() {
  prepare
  [ "$(id -u)" != 0 ] || fail "makepkg does not run as root"
  cp "$source" "$here/arch/PKGBUILD" "$here/arch/$name.install" "$work/"
  (cd "$work" && PKGDEST=$dist PACKAGER="Rustmin VPN project <packages@rustmin-vpn.invalid>" makepkg --clean --force --noconfirm)
}

build_deb() {
  prepare
  cd "$work/$name-$version"
  cp -R packaging/debian debian
  dpkg-buildpackage --build=binary --unsigned-changes --unsigned-source --unsigned-buildinfo
  cp "$work/${name}_${full}_amd64.deb" "$dist/"
}

build_rpm() {
  prepare
  mkdir -p "$work/rpm/SOURCES"
  cp "$source" "$work/rpm/SOURCES/"
  rpmbuild -bb --define "_topdir $work/rpm" --define 'use_source_date_epoch_as_buildtime 1' --define '_buildhost localhost' "$here/rpm/$name.spec"
  cp "$work"/rpm/RPMS/x86_64/*.rpm "$dist/"
}

build_archive() {
  prepare
  local top=$name-$full-linux-x86_64
  export CARGO_TARGET_DIR=$work/target
  cd "$work/$name-$version"
  packaging/compile.sh fetch
  packaging/compile.sh build
  packaging/install-files.sh "$CARGO_TARGET_DIR/release" "$work/root" /usr/local
  mkdir "$work/$top"
  mv "$work/root/usr/local" "$work/$top/files"
  install -m 0755 packaging/archive/install.sh packaging/archive/uninstall.sh "$work/$top/"
  install -m 0644 LICENSE "$work/$top/"
  # The other documents are in another directory of the archive.
  sed 's#](\([A-Z_]*\.md\)#](files/share/doc/rustmin-vpn/docs/\1#g' docs/INSTALLATION.md > "$work/$top/INSTALLATION.md"
  chmod 0644 "$work/$top/INSTALLATION.md"
  (cd "$work/$top/files" && find . -type f -print0 | sort -z | xargs -0 sha256sum > ../SHA256SUMS)
  tar --create --file - --directory "$work" --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" --sort=name "$top" \
    | gzip --no-name --best > "$dist/$top.tar.gz"
}

# The source and the packages of this version. Files of another revision in the directory are an error.
current_files() {
  mapfile -t files < <(find "$dist" -maxdepth 1 -type f -name "$name*" | sort)
  [ "${#files[@]}" -gt 0 ] || fail "no package in $dist"
  local file
  for file in "${files[@]}"; do
    case ${file##*/} in
      "$name-$version.tar.gz" | *"$full"*) ;;
      *) fail "$file is not of $full. Move it away" ;;
    esac
  done
}

# Only files that pass the check get into the list.
checksums() {
  current_files
  python3 "$here/verify.py" "${files[@]}"
  list | tee "$dist/SHA256SUMS"
}

list() {
  (cd "$dist" && { printf '%s\n' "${files[@]##*/}"; find . -maxdepth 1 -name '*.cdx.json' -printf '%f\n'; } | sort | xargs -d '\n' sha256sum)
}

# --test signs a build of a tree that is not committed. Such a signature is not for publishing.
sign() {
  [ $# = 1 ] || [ "${2:-}" = --test ] || fail "usage: build.sh sign <key id> [--test]"
  [ -f "$dist/SHA256SUMS" ] || fail "run build.sh checksums first"
  current_files
  cmp <(list) "$dist/SHA256SUMS" || fail "SHA256SUMS is not the list of these files. Run build.sh checksums again"
  python3 "$here/verify.py" "${files[@]}"
  # The source must be exactly what this tree gives, and what git has.
  local again file committed
  again=$(mktemp -d)
  if [ "${2:-}" = --test ]; then ALLOW_UNTRACKED=1 "$here/make-source.sh" "$again" >/dev/null
  else
    git -C "$here/.." diff --quiet HEAD -- || fail "the repository has changes that are not committed"
    ALLOW_UNTRACKED=0 "$here/make-source.sh" "$again" >/dev/null
    committed=$(git -C "$here/.." log -1 --format=%ct)
    for file in "${files[@]}"; do
      [ "$(stat -c %Y "$file")" -ge "$committed" ] || fail "${file##*/} is older than the last commit. Build it again"
    done
  fi
  cmp "$again/$name-$version.tar.gz" "$dist/$name-$version.tar.gz" || fail "the source archive is not of this tree"
  rm -r "${again:?}"
  gpg --batch --yes --armor --local-user "$1" --output "$dist/SHA256SUMS.asc" --detach-sign "$dist/SHA256SUMS"
  gpg --batch --verify "$dist/SHA256SUMS.asc" "$dist/SHA256SUMS"
}

command=${1:-}
[ $# = 0 ] || shift
case $command in
  version) check_version; echo "$full" ;;
  source) check_version; "$here/make-source.sh" "$dist" ;;
  arch | deb | rpm | archive) "build_$command" ;;
  verify)
    if [ $# = 0 ]; then
      current_files
      set -- "${files[@]}"
    fi
    python3 "$here/verify.py" "$@"
    ;;
  checksums) checksums ;;
  sign) sign "$@" ;;
  *) sed -n '2,10p' "$0" >&2; exit 2 ;;
esac
