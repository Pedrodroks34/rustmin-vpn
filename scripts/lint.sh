#!/usr/bin/env bash
# Lint checks that must pass. usage: lint.sh [daemon|gui]
# A warning is an error. The exceptions are about size and shape, not about defects.
set -euo pipefail
cd "$(dirname "$0")/.."
part=${1:-all}
if [ "$part" != gui ]; then
  cargo clippy --all-targets --all-features --locked -- -D warnings \
    -A clippy::too_many_arguments -A clippy::type_complexity
fi
if [ "$part" != daemon ]; then
  (cd gui && cargo clippy --all-targets --locked -- -D warnings -A clippy::large_enum_variant)
fi
