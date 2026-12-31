#!/usr/bin/env bash
# Runs the tests that need virtual interfaces, NAT or several local addresses.
# Each target gets its own user, network and mount namespace. No root is needed, and
# the network of this computer does not change.
# usage: test-network.sh [target...]
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  targets=(
    nat_direct_udp nat_enet_tap nat_mapped_path nat_symmetric_setup nat_two_mapped nat_two_production nat_udp_punch nat_ues_announcement
    firewall_interface tap_interface tap_three_peers tap_two_namespaces
    daemon_broker_recovery daemon_enet_failure daemon_inbound daemon_mixed_transports daemon_outbound daemon_peer_scale daemon_relay_failure daemon_transport_faults
    membership_network_isolation peer_broker_material peer_two_processes
    security_hardening
    transport_enet_liveness transport_enet_negotiation transport_enet_payloads transport_enet_two_peers transport_race
  )
fi
unshare -Urnm --pid --fork --mount-proc true || { echo "this system does not allow unprivileged namespaces" >&2; exit 2; }
export LC_ALL=C
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export TMPDIR=$work
# Some tests write logs to target/test-output. The directory is hidden so that it starts empty.
mkdir -p target/test-output
names=(); for t in "${targets[@]}"; do names+=(--test "$t"); done
cargo test --locked --all-features --no-run "${names[@]}" || exit 1
failed=0
for t in "${targets[@]}"; do
  # The process numbers repeat in each run, and some tests name their files after them.
  TMPDIR=$(mktemp -d -p "$work") timeout -k 10 420 unshare -Urnm --pid --fork --kill-child --mount-proc sh -c '
    ip link set lo up && ip link add test0 type dummy &&
    ip addr add 172.29.77.1/24 dev test0 && ip addr add 172.29.77.2/24 dev test0 && ip link set test0 up || exit 97
    mount -t tmpfs -o size=256m tmpfs target/test-output || exit 98
    exec cargo test --locked --offline --all-features --test "$1" -- --nocapture' sh "$t" > "$work/log" 2>&1
  code=$?
  skipped=$(grep -ac 'SKIPPED: ' "$work/log")
  echo "$t exit=$code skipped=$skipped $(grep -a '^test result' "$work/log" | tail -1)"
  if [ $code -ne 0 ] || [ "$skipped" -ne 0 ]; then failed=1; tail -n 40 "$work/log"; fi
done
if [ $# -eq 0 ]; then
  # The only unit test that opens a real interface.
  test=tunnel::tap::abi_tests::open_tap_device_with_privileges
  unshare -Urn cargo test --locked --offline --all-features --lib -- --ignored --exact "$test" > "$work/log" 2>&1
  code=$?
  echo "$test exit=$code $(grep -a '^test result' "$work/log" | tail -1)"
  if [ $code -ne 0 ] || ! grep -q '^test result: ok. 1 passed' "$work/log"; then failed=1; tail -n 40 "$work/log"; fi
fi
exit $failed
