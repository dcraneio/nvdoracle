#!/bin/bash
# Cached multi-frame zstd copy of a gzip input (derived inputs kept as cache items,
# updated/replaced as needed). Prints the cached path. Rebuilt when the source path, size or mtime differs from the .src record;
# built under a temporary name, tested, then renamed, so an interrupted build never leaves a half file in place.
# Usage: harness/refs/cache_zst.sh SRC.gz [CACHE_DIR]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); DATA=${NVDORACLE_DATA:-$ROOT/data}
S=$(readlink -f "$1"); C=${2:-$DATA/cache}; mkdir -p "$C"
O="$C/$(basename "$S" .gz).zst"; I="$O.src"; NOW="$S $(stat -c "%s %Y" "$S")"
if [ -s "$O" ] && [ -f "$I" ] && [ "$(cat "$I")" = "$NOW" ]; then echo "$O"; exit 0; fi
T="$O.tmp.$$"; trap 'rm -f "$T"' EXIT INT TERM
pigz -dc "$S" | pzstd -q -p "$(nproc)" -6 -c > "$T"
pzstd -q -t "$T" >&2
mv -f "$T" "$O"; echo "$NOW" > "$I"; echo "$O"
