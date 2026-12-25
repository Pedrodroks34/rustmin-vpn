# shellcheck shell=bash disable=SC2154
# Shared by the GUI smoke tests, which set `logs`. The window gets a private home, runtime directory and display.
# Needs Xvfb, xdotool, ImageMagick and tesseract with English.

daemon=$(realpath "${RUSTMIN_BIN:-target/debug/rustmin}")
gui=$(realpath "${RUSTMIN_GUI_BIN:-gui/target/debug/rustmin-gui}")
pids=()

private_home() {
    home=$(mktemp -d)
    mkdir -p "$home"/{config/rustmin-gui,data,cache,state} "$home/run"
    chmod 700 "$home/run"
    printf '%s' '{"idioma":"en","tema":"graphite","esquema":"claro","modo":"completo"}' \
        >"$home/config/rustmin-gui/settings.json"
    export HOME="$home" XDG_CONFIG_HOME="$home/config" XDG_DATA_HOME="$home/data"
    export XDG_CACHE_HOME="$home/cache" XDG_STATE_HOME="$home/state" XDG_RUNTIME_DIR="$home/run"
    export SLINT_BACKEND=winit-software OMP_THREAD_LIMIT=1
    unset WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS
}

end_all() {
    local pid
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    [[ -z ${home:-} ]] || rm -r -- "$home"
}

start_daemon() {
    "$daemon" start >"$logs/daemon-$1.log" 2>&1 &
    daemon_pid=$!
    pids+=("$daemon_pid")
    wait_for_socket "$daemon_pid"
}

wait_for_socket() {
    for _ in {1..80}; do
        [[ -S "$RUSTMIN_SOCKET" ]] && return
        kill -0 "$1"
        sleep 0.1
    done
    return 1
}

start_gui() {
    "$gui" >"$logs/gui.log" 2>&1 &
    gui_pid=$!
    pids+=("$gui_pid")
    window=$(timeout 10 xdotool search --sync --onlyvisible --name 'Rustmin VPN' | head -1)
    xdotool windowfocus "$window"
}

# see <step> <expected text> [text that must not be there]
see() {
    for _ in {1..25}; do
        kill -0 "$gui_pid"
        import -window "$window" "$logs/$1.png"
        magick "$logs/$1.png" -colorspace gray -resize 220% png:- |
            tesseract stdin stdout --psm 11 2>/dev/null >"$logs/$1.txt"
        if grep -Eiq "$2" "$logs/$1.txt" && { [[ -z ${3:-} ]] || ! grep -Eiq "$3" "$logs/$1.txt"; }; then
            printf '%s: %s\n' "$1" "$(grep -Ei "$2" "$logs/$1.txt" | head -1)"
            return
        fi
        sleep 0.2
    done
    printf 'Failed: %s. Expected: %s. Not allowed: %s\n' "$1" "$2" "${3:-nothing}" >&2
    cat "$logs/$1.txt" "$logs/gui.log" >&2
    return 1
}
