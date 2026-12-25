#!/usr/bin/env bash
# Removes Rustmin VPN that install.sh installed. The device identity and the configuration stay.
# usage: sudo uninstall.sh [--purge]     --purge also deletes the identity, the configuration and the account.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
manifest=/usr/local/share/rustmin-vpn/manifest
fail() { echo "uninstall.sh: $*" >&2; exit 1; }

purge=no
case ${1:-} in
  '') ;;
  --purge) purge=yes ;;
  *) fail "unknown option $1. Usage: sudo uninstall.sh [--purge]" ;;
esac
[ $# -le 1 ] || fail "too many options"
[ "$(id -u)" = 0 ] || fail "run it as root, for example with sudo"

# Only one installation or removal at a time. Only root can open the file, so nobody else can hold the lock.
(umask 077 && : >> /run/rustmin-install.lock) && chmod 600 /run/rustmin-install.lock
exec 9> /run/rustmin-install.lock
flock -w 10 9 || fail "another installation or removal is running"

remove_programs() {
  local file dir
  # Only relative names without "..": the list can never point outside /usr/local.
  if grep -qE '^/|(^|/)\.{1,2}(/|$)|//|^$' "$manifest"; then fail "the list of files is damaged: $manifest"; fi
  systemctl disable --now rustmin-vpn.service 2>/dev/null || true
  while read -r file; do
    rm -f -- "/usr/local/${file:?}" "/usr/local/${file:?}.rustmin-new"
  done < "$manifest"
  rm -f -- /usr/local/share/rustmin-vpn/manifest /usr/local/share/rustmin-vpn/manifest.new
  # The copy of an installation that was killed.
  find /var/tmp -maxdepth 1 -type d -user root -name 'rustmin-install.????????' -exec rm -rf -- {} + || true
  # rmdir removes empty directories only.
  for dir in doc/rustmin-vpn/docs/images doc/rustmin-vpn/docs doc/rustmin-vpn licenses/rustmin-vpn rustmin-vpn; do
    rmdir -- "/usr/local/share/$dir" 2>/dev/null || true
  done
  systemctl daemon-reload || true
  systemctl reset-failed rustmin-vpn.service 2>/dev/null || true
  if command -v update-desktop-database >/dev/null; then update-desktop-database -q /usr/local/share/applications 2>/dev/null || true; fi
  echo "Rustmin VPN was removed from /usr/local."
  if [ -e /usr/bin/rustmin ]; then
    echo "The package of your distribution has the same service, and this stopped it. Start it again:"
    echo "  sudo systemctl start rustmin-vpn.service      (and enable, to start it at every boot)"
  fi
}

remove_data() {
  [ ! -e /usr/bin/rustmin ] || fail "the data was kept: a package of your distribution uses it"
  rm -rf -- /var/lib/rustmin-vpn
  rm -f -- /etc/rustmin-vpn/config.toml
  rmdir /etc/rustmin-vpn 2>/dev/null || true
  if getent passwd rustmin-vpn >/dev/null; then userdel rustmin-vpn || true; fi
  if getent group rustmin-vpn >/dev/null; then groupdel rustmin-vpn || true; fi
  echo "The identity, the configuration and the account were deleted."
  echo "The settings of the window stay in ~/.config/rustmin-gui of each user."
}

# This script deletes its own file, and bash reads a script while it runs. The braces make bash read the rest first.
{
  if [ -f "$manifest" ]; then
    remove_programs
  elif [ "$purge" = no ]; then
    fail "nothing to remove: $manifest does not exist"
  fi
  if [ "$purge" = yes ]; then
    remove_data
  else
    echo "Kept: /var/lib/rustmin-vpn (device identity), /etc/rustmin-vpn, the account rustmin-vpn,"
    echo "and ~/.config/rustmin-gui of each user."
  fi
  exit 0
}
