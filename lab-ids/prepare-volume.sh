#!/usr/bin/env bash
set -euo pipefail
root=${1:-/var/www/html}
[[ $# -le 1 ]] || { echo 'Usage: bash prepare-volume.sh [nginx-document-root]' >&2; exit 2; }
[[ -d "$root" ]] || { echo "Directory not found: $root" >&2; exit 1; }
file="$root/zeek-volume-test.bin"
if [[ -e "$file" || -L "$file" ]]; then
  echo "Refusing to overwrite: $file. Check its size and remove it manually if appropriate." >&2
  exit 1
fi
(umask 022; set -o noclobber; head -c 2097152 /dev/urandom > "$file")
chmod 644 "$file"
stat -c '%n: %s bytes' "$file"
echo 'Expected size: 2097152 bytes. No nginx configuration was changed.'
