#!/usr/bin/env bash
# The real window and the real daemon with the VPN off: start, loss of the daemon, return.
# No network is used. RUSTMIN_BIN and RUSTMIN_GUI_BIN select other programs.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != --inside-xvfb ]]; then
    exec xvfb-run -a -s '-screen 0 1440x1000x24' bash "$0" --inside-xvfb
fi
logs="${GUI_SMOKE_LOGS:-$PWD/target/gui-smoke}"
mkdir -p "$logs"
source scripts/gui_smoke_lib.sh
private_home
trap end_all EXIT
export RUSTMIN_SOCKET="$XDG_RUNTIME_DIR/daemon.sock"

start_daemon first
start_gui
see before 'VPN is off' 'Service not available|Online'
kill -INT "$daemon_pid"
wait "$daemon_pid"
see lost 'service' 'VPN is off'
start_daemon second
see after 'VPN is off' 'Service not available|Online'
