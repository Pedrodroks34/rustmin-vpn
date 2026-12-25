#!/usr/bin/env bash
# Builds the two programs for a package. Every package format uses this script.
# usage: compile.sh fetch | build       CARGO_TARGET_DIR says where the result goes: $CARGO_TARGET_DIR/release
set -euo pipefail
cd "$(dirname "$0")/.."
: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR}"
host=$(rustc -vV | sed -n 's/^host: //p')
case ${1:-} in
  fetch)
    cargo fetch --locked --target "$host"
    (cd gui && cargo fetch --locked --target "$host")
    ;;
  build)
    # No path of the computer that builds may end up in the programs.
    RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$PWD=/build"
    RUSTFLAGS+=" --remap-path-prefix=$(realpath -m "$CARGO_TARGET_DIR")=/target"
    export RUSTFLAGS
    cargo build --frozen --release --bin rustmin
    (cd gui && cargo build --frozen --release --bin rustmin-gui)
    python3 scripts/generate_notices.py "$CARGO_TARGET_DIR/THIRD_PARTY_LICENSES.txt"
    ;;
  *) echo "usage: compile.sh fetch | build" >&2; exit 2 ;;
esac
