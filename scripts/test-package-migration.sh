#!/usr/bin/env bash
# Tests the change from the package radmin-vpn-linux to rustmin-vpn. It runs the package script as root
# of a user namespace, on private copies of /etc and /var/lib. The real system does not change.
set -euo pipefail
script=$(realpath "$(dirname "$0")/../packaging/arch/rustmin-vpn.install")
dir=$(mktemp -d); trap 'rmdir "$dir"' EXIT
unshare -Um --map-root-user --map-auto bash -c '
set -eu; T=$2; mount -t tmpfs none "$T"; mkdir "$T/etc" "$T/lib"
cp /etc/nsswitch.conf "$T/etc/"
mount --bind "$T/lib" /var/lib; mount --bind "$T/etc" /etc
o=/var/lib/radmin-vpn n=/var/lib/rustmin-vpn failed=0 accounts=yes
systemctl() { :; }
systemd-sysusers() {
  [ "$accounts" = yes ] || return 1
  grep -q ^rustmin-vpn: /etc/group && return 0
  echo "rustmin-vpn:x:902:902::/:/bin/false" >> /etc/passwd; echo "rustmin-vpn:x:902:" >> /etc/group
}
. "$1"
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; failed=1; fi; }
member() { getent group rustmin-vpn | cut -d: -f4 | tr , "\n" | grep -qx alice; }
fresh() {
  rm -rf $o $n /etc/radmin-vpn /etc/rustmin-vpn; accounts=yes
  printf "root:x:0:0::/root:/bin/sh\nalice:x:1001:1001::/:/bin/sh\nradmin-vpn:x:901:901::/:/bin/false\n" > /etc/passwd
  printf "root:x:0:\nradmin-vpn:x:901:alice\n" > /etc/group; : > /etc/gshadow; : > /etc/shadow
  install -d -m700 -o radmin-vpn -g radmin-vpn $o; mkdir -p /etc/radmin-vpn
}
identity() { echo "$2" > "$o/$1"; chown radmin-vpn: "$o/$1"; chmod 600 "$o/$1"; }

fresh; identity identidade.txt rid=1; echo a=1 > /etc/radmin-vpn/config.toml; chmod 644 /etc/radmin-vpn/config.toml
out=$(post_install)
check "identity moved" "[ \"\$(cat $n/identity)\" = rid=1 ] && [ ! -e $o/identidade.txt ]"
check "identity owner and mode" "[ \"\$(stat -c %U:%a $n/identity)\" = rustmin-vpn:600 ] && [ \"\$(stat -c %U:%a $n)\" = rustmin-vpn:700 ]"
check "no warning after a migration" "! grep -q WARNING <<< \"\$out\""
check "configuration copied" "cmp -s /etc/radmin-vpn/config.toml /etc/rustmin-vpn/config.toml"
check "only root and the service read the configuration" "[ \"\$(stat -c %U:%G:%a /etc/rustmin-vpn/config.toml)\" = root:rustmin-vpn:640 ]"
check "group members kept" member
identity identity rid=2; post_install >/dev/null
check "an existing identity is not replaced" "[ \"\$(cat $n/identity)\" = rid=1 ]"
gpasswd -d alice rustmin-vpn >/dev/null; rm /etc/rustmin-vpn/config.toml; post_install >/dev/null; post_upgrade >/dev/null
check "a removed member stays removed" "! member"
check "a removed configuration stays removed" "[ ! -e /etc/rustmin-vpn/config.toml ]"

fresh; ln -s /etc/shadow $o/identidade.txt; chown -h radmin-vpn: $o/identidade.txt; out=$(post_install)
check "a symbolic link is refused with a warning" "[ ! -e $n/identity ] && [ ! -L $n/identity ] && grep -q WARNING <<< \"\$out\""
fresh; echo x > $o/identity; out=$(post_install)
check "a file of another owner is refused with a warning" "[ ! -e $n/identity ] && grep -q WARNING <<< \"\$out\""
fresh; identity identity x; : > $o/identity; out=$(post_install)
check "an empty file is refused with a warning" "[ ! -e $n/identity ] && grep -q WARNING <<< \"\$out\""

fresh; identity identidade.txt rid=3; accounts=no; out=$(post_install)
check "without the account nothing moves and there is a warning" "[ -e $o/identidade.txt ] && grep -q \"old group: alice\" <<< \"\$out\""
accounts=yes; post_upgrade >/dev/null
check "a later upgrade completes the migration" "[ \"\$(cat $n/identity)\" = rid=3 ] && member"

fresh; rm -rf $o; out=$(post_install)
check "clean installation" "[ -d $n ] && [ ! -e $n/identity ] && ! grep -q WARNING <<< \"\$out\""
exit $failed
' migration "$script" "$dir"
