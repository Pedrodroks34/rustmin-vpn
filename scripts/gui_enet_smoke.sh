#!/usr/bin/env bash
# gui_enet_smoke.sh <daemon_inbound test program> <directory for logs>
# The real window and the production daemon inside the test, with a local broker and a local peer.
# The window may say "connected" only after the peer is authenticated. Run it inside Xvfb.
# GUI_SMOKE_OUTBOUND=1 starts the connection with a click. GUI_SMOKE_EXTERNAL_LOG uses a daemon that
# another program started.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# -eq 2 ]] || exit 2
test_program=$(realpath "$1")
logs=$(realpath -m "$2")
mkdir -p "$logs"
external=${GUI_SMOKE_EXTERNAL_LOG:-}
source scripts/gui_smoke_lib.sh
private_home
export GUI_SMOKE_DIR=${GUI_SMOKE_DIR:-$XDG_RUNTIME_DIR}
export RUSTMIN_SOCKET="$GUI_SMOKE_DIR/d.sock"
trap end_all EXIT
release() { touch "$GUI_SMOKE_DIR/$1"; }
connected='Direct (ENET|TCP)|Relay'

if [[ -z "$external" ]]; then
    env -u RADMIN_TEST_NETWORK -u RADMIN_TEST_PASSWORD "$test_program" \
        --exact inbound_acceptor_with_candidates_in_production_daemon --nocapture \
        >"$logs/daemon-enet.log" 2>&1 &
    test_pid=$!
    pids+=("$test_pid")
    wait_for_socket "$test_pid"
else
    wait_for_socket $$
fi
start_gui
see listed 'Unknown' "$connected"
release release-presence
see online 'Not connected' "$connected"
if [[ ${GUI_SMOKE_OUTBOUND:-} == 1 ]]; then
    # `! grep` would not stop the script, because `set -e` ignores a negated command.
    if grep -E 'OUTBOUND_LOGIN|connecting to the peer|BROKER_OFFER' "${external:-$logs/daemon-enet.log}"; then
        echo "a connection started before the click"; exit 1
    fi
    xdotool key --window "$window" ctrl+f Escape Down Down Return
    # The options of the connection type name every transport, so nothing is excluded here.
    see selected 'Connection type'
    # "Connect" is the first action in the menu of the selected member.
    xdotool key --window "$window" shift+F10
    see menu 'Show in activity'
    # The first line of the menu is its title.
    xdotool key --window "$window" Down Down Return
else
    release release-offer
fi
see negotiating 'Connecting' 'Direct (ENET|TCP)|[^y] relay$'
release release-punch
see authenticated 'Direct ENET' 'Not connected|Connecting'
if [[ -z "$external" && ${GUI_SMOKE_OUTBOUND:-} == 1 ]]; then
    # What the broker of the test received because of the choice in the menu.
    grep -q 'OUTBOUND_LOGIN purpose=5 rid=5860002' "$logs/daemon-enet.log"
    grep -q 'OUTBOUND_OP29 ' "$logs/daemon-enet.log"
    grep -q 'OUTBOUND_PEER_SH_OK' "$logs/daemon-enet.log"
fi
release release-shutdown
[[ -z "$external" ]] || exit 0
wait "$test_pid"
# The history may still name the old connection. The list with its columns must be gone.
see lost 'VPN service is stopped' 'Virtual IP'
start_daemon second
see after 'The VPN is off' 'Signed in|(ENET|TCP) for'
