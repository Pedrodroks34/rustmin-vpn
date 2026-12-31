#!/usr/bin/env bash
# Puts every file of the program below a directory. All package formats and the archive use this list,
# so they have the same content, names and modes. It starts nothing and creates no account.
# usage: install-files.sh <directory with the built files> <destination root> [prefix]
# LICENSE_DIR: other directory for the licences, below the prefix.
set -euo pipefail
built=$(realpath "$1") dest=$2 prefix=${3:-/usr}
cd "$(dirname "$0")/.."
name=rustmin-vpn
root=$dest$prefix
doc=$root/share/doc/$name
licenses=$root/${LICENSE_DIR:-share/licenses/$name}
unit=$root/lib/systemd/system/$name.service

put() { install -D -m "$1" -- "$2" "$3"; }

put 0755 "$built/rustmin" "$root/bin/rustmin"
put 0755 "$built/rustmin-gui" "$root/bin/rustmin-gui"

put 0644 packaging/systemd/$name.service "$unit"
if [ "$prefix" != /usr ]; then
  sed -i "s,/usr/bin/,$prefix/bin/,g; s,/usr/share/,$prefix/share/,g" "$unit"
fi
put 0644 packaging/systemd/$name.sysusers "$root/lib/sysusers.d/$name.conf"

put 0644 packaging/desktop/$name.desktop "$root/share/applications/$name.desktop"
for size in 16 22 24 32 48 64 128 256 512; do
  put 0644 assets/png/$name-$size.png "$root/share/icons/hicolor/${size}x$size/apps/$name.png"
done
put 0644 assets/svg/$name.svg "$root/share/icons/hicolor/scalable/apps/$name.svg"

put 0644 LICENSE "$licenses/LICENSE"
put 0644 NOTICE "$licenses/NOTICE"
put 0644 "$built/../THIRD_PARTY_LICENSES.txt" "$licenses/THIRD_PARTY_LICENSES.txt"
# The logo of the README is not installed.
for file in README.md README.pt-BR.md; do
  sed '1,/^<\/p>$/d' $file | sed '1{/^$/d}' > "$built/../$file"
  put 0644 "$built/../$file" "$doc/$file"
done
for file in CHANGELOG CONTRIBUTING CODE_OF_CONDUCT SECURITY SUPPORT; do
  put 0644 $file.md "$doc/$file.md"
done
for file in docs/*.md docs/images/*.png; do
  put 0644 "$file" "$doc/$file"
done
