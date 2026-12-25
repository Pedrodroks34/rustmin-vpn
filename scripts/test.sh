#!/usr/bin/env bash
# Runs one group of the public tests. None of them contacts the official service.
# usage: test.sh backend|unit|integration|security|gui|network|packaging|all
set -euo pipefail
cd "$(dirname "$0")/.."

names() { for file in tests/*.rs; do file=${file##*/}; echo "${file%.rs}"; done; }
selected() { names | grep -E "$1" | sed 's/^/--test=/'; }

unit() { cargo test --all-features --locked --lib --bins; }
integration() { cargo test --all-features --locked --test '*'; }
security() {
  local targets
  mapfile -t targets < <(selected '^(security|authorization|protocol|session|ipc|membership)_')
  cargo test --all-features --locked "${targets[@]}"
}
gui() { (cd gui && cargo test --locked); }
packaging() {
  packaging/build.sh version
  scripts/test-package-migration.sh
}

case ${1:-all} in
  unit | integration | security | gui | packaging) "$1" ;;
  backend) unit; integration ;;
  network) scripts/test-network.sh ;;
  all) unit; integration; gui; scripts/test-network.sh; packaging ;;
  *) sed -n '3s/^# //p' "$0" >&2; exit 2 ;;
esac
