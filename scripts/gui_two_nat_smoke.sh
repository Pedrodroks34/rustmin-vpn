#!/usr/bin/env bash
set -euo pipefail
root="$PWD"
out="$root/target/test-output/gui-two-nat"
# build.jsonl: cargo test --no-run --message-format=json --test nat_two_production --test daemon_inbound
mkdir -p "$out/$1"
run="$out/$1"
mapfile -t bins < <(python3 - "$out/build.jsonl" <<'PY'
import json,sys
rows=[json.loads(s) for s in open(sys.argv[1])]
for name in ('nat_two_production','daemon_inbound'):
    print(next(r['executable'] for r in rows if r.get('executable') and r['target']['name']==name))
PY
)
[[ ${#bins[@]} == 2 && -x ${bins[0]} && -x ${bins[1]} ]]
export GUI_NAT_TEST_BIN="${bins[1]}" GUI_SMOKE_OUTBOUND=1
export GUI_SMOKE_DIR
GUI_SMOKE_DIR=$(mktemp -d /tmp/gui-nat-XXXXXX)
export GUI_SMOKE_EXTERNAL_LOG="$run/target/test-output/two_nat/output_cli_a"
unset RADMIN_TEST_NETWORK RADMIN_TEST_PASSWORD TWO_NAT_CONTROL TWO_NAT_CLI_TEST_BIN
cleanup() {
    rm -f "$GUI_SMOKE_DIR"/{d.sock,release-presence,release-offer,release-punch,release-shutdown}
    rmdir "$GUI_SMOKE_DIR"
}
trap cleanup EXIT
timeout 85s unshare -Urn bash -c '
    cd "$1"
    "$2" --exact two_nats_production_crosses_and_delivers_to_tap --nocapture >nat.log 2>&1 &
    bench=$!
    if ! xvfb-run -a -s "-screen 0 1440x1000x24" bash "$3/scripts/gui_enet_smoke.sh" "$4" "$1/gui" >gui-smoke.log 2>&1; then
        mkdir -p target/test-output/two_nat
        touch target/test-output/two_nat/end
        wait "$bench" || true
        exit 1
    fi
    wait "$bench"
' sh "$run" "${bins[0]}" "$root" "${bins[1]}"
