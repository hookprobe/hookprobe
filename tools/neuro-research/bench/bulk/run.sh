#!/bin/bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 115: rules 117 and 118 over the listed captures. Each file is read once; the same bytes go to the tool and the hash.
# LIST, one line per file: <sha256> <label> <path, or path.zip::member>. The hash is of the capture, not of the zip.
# `crc` in place of the hash, for a zip member only: unzip checks its CRC-32, and score.py checks the packet count.
# Usage: run.sh <LIST> <bulk> <new output folder>. Prints labels only. One file at a time: the drive is slow.
set -u -o pipefail
umask 077
list=$1; tool=$2; out=$3
mkdir "$out" || { echo "the output folder must be new"; exit 1; }
date -u +"start %FT%TZ"
while read -r want l path || [ -n "$want" ]; do
  mkfifo "$out/a" || exit 1
  "$tool" "$l" < "$out/a" > "$out/$l.tsv" 2> "$out/$l.err" & p=$!
  if [[ $path == *::* ]]; then got=$(unzip -p "${path%%::*}" "${path##*::}" | tee "$out/a" | shasum -a 256 | cut -d' ' -f1); r=$?
  else got=$(tee "$out/a" < "$path" | shasum -a 256 | cut -d' ' -f1); r=$?; fi
  wait $p; ps=$?
  rm "$out/a"
  [[ $want == crc && $path == *::* ]] && want=$got
  if [ "$got" != "$want" ] || [ "$r $ps" != "0 0" ]; then echo "STOP $l: hash ok=$([ "$got" = "$want" ] && echo yes || echo no) read=$r tool=$ps"; exit 1; fi
  echo "$l read, hash ok"
done < "$list"
date -u +"end %FT%TZ"
touch "$out/COMPLETE"
(cd "$out" && shasum -a 256 ./*.tsv) > "$out/HASHES"
shasum -a 256 "$out/HASHES" | cut -d' ' -f1
