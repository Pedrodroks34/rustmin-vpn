#!/usr/bin/env bash
# The checks to run before a pull request. TAP and NAT tests are separate: scripts/test-network.sh
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
(cd gui && cargo fmt -- --check)
scripts/lint.sh
scripts/test.sh backend
scripts/test.sh gui
(cd fuzz && cargo check --locked)
python3 scripts/check_links.py .
python3 scripts/check_tree.py
