#!/bin/bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 112: both scanners over the listed captures, one file at a time. Each file is read ONCE: the same bytes go to
# slowscan, dropscan and the hash. The scores are printed by score.py, and only if every hash matched.
# Usage: run.sh <SHA256SUMS> <capture folder, read-only> <slowscan> <dropscan> <new output folder>
set -u -o pipefail
sums=$1; src=$2; slow=$3; drop=$4; out=$5
mkdir "$out" || { echo "the output folder must be new"; exit 1; }
date -u +"start %FT%TZ"
while read -r want name; do
  day=${name%%-*}
  mkfifo "$out/a" "$out/b" || exit 1
  "$slow" "$day" < "$out/a" > "$out/slow-$day.tsv" 2> "$out/slow-$day.err" & p=$!
  "$drop" "$day" < "$out/b" > "$out/drop-$day.tsv" 2> "$out/drop-$day.err" & q=$!
  got=$(tee "$out/a" "$out/b" < "$src/$name" | shasum -a 256 | cut -d' ' -f1); r=$?
  wait $p; ps=$?; wait $q; qs=$?
  rm "$out/a" "$out/b"
  if [ "$got" != "$want" ] || [ $r$ps$qs != 000 ]; then echo "STOP $day: hash ok=$([ "$got" = "$want" ] && echo yes || echo no) read=$r slowscan=$ps dropscan=$qs"; exit 1; fi
  echo "$day read, hash ok"
done < "$sums"
date -u +"end %FT%TZ"
touch "$out/COMPLETE"
