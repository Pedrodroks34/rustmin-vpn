#!/usr/bin/env bash
# Installs Rustmin VPN from the portable archive on a Linux system with systemd. Run it again to update or repair.
# Everything goes below /usr/local, where the packages of the distribution never write.
# usage: sudo ./install.sh
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
manifest=/usr/local/share/rustmin-vpn/manifest
fail() { echo "install.sh: $*" >&2; exit 1; }

[ $# = 0 ] || fail "it takes no options. Usage: sudo ./install.sh"
[ "$(id -u)" = 0 ] || fail "run it as root, for example with sudo"
# The processor of the archive is in the header of its programs.
case $(uname -m) in x86_64) machine=003e ;; aarch64) machine=00b7 ;; *) machine=none ;; esac
[ "$(od -An -tx2 -j18 -N2 "$here/files/bin/rustmin" | tr -d ' ')" = "$machine" ] || fail "this archive is for another processor than $(uname -m)"
[ -d /run/systemd/system ] || fail "this system does not run systemd"
command -v systemd-sysusers >/dev/null || fail "systemd-sysusers is missing"
for file in /usr/bin/rustmin /usr/lib/systemd/system/rustmin-vpn.service /lib/systemd/system/rustmin-vpn.service; do
  [ ! -e "$file" ] || fail "$file exists: a package of your distribution installed Rustmin VPN. Remove that package first. Your data stays."
done

# Every check comes before the first change. An ordinary user can own the archive, so a private copy is checked and installed.
# Only one installation or removal at a time. Only root can open the file, so nobody else can hold the lock.
(umask 077 && : >> /run/rustmin-install.lock) && chmod 600 /run/rustmin-install.lock
exec 9> /run/rustmin-install.lock
flock -w 10 9 || fail "another installation or removal is running"
# A run that was killed leaves its copy.
find /var/tmp -maxdepth 1 -type d -user root -name 'rustmin-install.????????' -exec rm -rf -- {} +
copy=$(mktemp -d /var/tmp/rustmin-install.XXXXXXXX)
trap 'rm -rf -- "${copy:?}"' EXIT
cp -R --no-preserve=ownership "$here/files" "$here/SHA256SUMS" "$here/uninstall.sh" "$copy/"
here=$copy
[ -z "$(find "$here" -type l)" ] || fail "the archive has links"
(cd "$here/files" && sha256sum --quiet --check ../SHA256SUMS) || fail "the archive is damaged"
[ "$(cd "$here/files" && find . ! -type d -print | sort)" = "$(sed 's/^[0-9a-f]*  //' "$here/SHA256SUMS" | sort)" ] ||
  fail "the archive has files that are not in SHA256SUMS"
install -d /usr/local/bin
for program in rustmin rustmin-gui; do
  # ldd needs a file that can run, and the copy may be on a file system that forbids it.
  trial=/usr/local/bin/$program.rustmin-new
  install -m 0755 "$here/files/bin/$program" "$trial"
  libraries=$(ldd "$trial" 2>&1) || libraries="$libraries
not found: the program cannot run here"
  rm -f -- "${trial:?}"
  ! grep -q 'not found' <<< "$libraries" || fail "libraries are missing or too old. Nothing was installed.
$(grep 'not found' <<< "$libraries" | sort -u)"
done
# The window loads these when it starts.
libraries=$(ldconfig -p)
for library in libEGL.so.1 libGL.so.1 libxkbcommon.so.0 libwayland-client.so.0 libwayland-egl.so.1 libXrender.so.1 libX11.so.6 libX11-xcb.so.1 libxcb.so.1 libXcursor.so.1 libXi.so.6 libxkbcommon-x11.so.0; do
  grep -qF "$library " <<< "$libraries" || echo "WARNING: $library was not found. The window may not open. The service does not need it."
done
if ! command -v fc-list >/dev/null || [ -z "$(fc-list 2>/dev/null | head -n 1)" ]; then
  echo "WARNING: no font was found. The window would show no text. Install one, for example DejaVu."
fi

old=$(cat "$manifest" 2>/dev/null || true)
# Only relative names without "..", because old files are deleted below.
if grep -qE '^/|(^|/)\.{1,2}(/|$)|//' <<< "$old"; then fail "the list of installed files is damaged: $manifest"; fi
new=$(cd "$here/files" && find . -type f -printf '%P\n'; echo share/rustmin-vpn/uninstall.sh)
new=$(sort -u <<< "$new")
write_manifest() {
  sed '/^$/d' | sort -u > "$manifest.new"
  mv -f "$manifest.new" "$manifest"
}
place() { # source, name below /usr/local, mode. The file appears complete or not at all.
  install -D -m "$3" "$1" "/usr/local/${2:?}.rustmin-new"
  mv -f "/usr/local/${2:?}.rustmin-new" "/usr/local/${2:?}"
}

# The first list also holds the old files, so an interrupted run can be repeated or removed.
install -d "$(dirname "$manifest")"
printf '%s\n' "$old" "$new" | write_manifest
place "$here/uninstall.sh" share/rustmin-vpn/uninstall.sh 0755
while read -r file; do
  # By name: on a file system mounted with noexec nothing looks executable.
  case $file in bin/*) mode=0755 ;; *) mode=0644 ;; esac
  [ "$file" = share/rustmin-vpn/uninstall.sh ] || place "$here/files/$file" "$file" "$mode"
done <<< "$new"
# Files that an older version had and this one does not.
while read -r file; do
  [ -z "$file" ] || rm -f -- "/usr/local/${file:?}"
done < <(comm -23 <(sort -u <<< "$old") <(printf '%s\n' "$new"))
write_manifest <<< "$new"

systemd-sysusers /usr/local/lib/sysusers.d/rustmin-vpn.conf
systemctl daemon-reload
# An update restarts a running service. The VPN returns to the state that the user chose.
systemctl try-restart rustmin-vpn.service
if command -v update-desktop-database >/dev/null; then update-desktop-database -q /usr/local/share/applications || true; fi

echo "Rustmin VPN is installed in /usr/local."
echo "Give your user access to the VPN:  sudo usermod -aG rustmin-vpn <user>"
echo "Start the service:                 sudo systemctl start rustmin-vpn.service"
echo "Start it at every boot:            sudo systemctl enable rustmin-vpn.service"
echo "Remove it:                         sudo /usr/local/share/rustmin-vpn/uninstall.sh"
