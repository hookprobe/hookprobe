#!/bin/bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 114: four tools over the listed captures, one file at a time. Each file is read ONCE: the same bytes go to
# slowscan, dropscan, ctlscan, phone and the hash. Nothing but file labels is printed; the outputs hold addresses.
# LIST, one line per file: <sha256> <label, android-NN or iphone-NN> <file name> <the phone's private IPv4 address>
# Usage: run.sh <LIST> <capture folder, read-only> <slowscan> <dropscan> <ctlscan> <phone> <new output folder>
set -u -o pipefail
umask 077
list=$1; src=$2; slow=$3; drop=$4; ctl=$5; phone=$6; out=$7
mkdir "$out" || { echo "the output folder must be new"; exit 1; }
date -u +"start %FT%TZ"
while read -r want l name ip || [ -n "$want" ]; do
  mkfifo "$out/a" "$out/b" "$out/c" "$out/d" || exit 1
  "$slow" "$l" < "$out/a" > "$out/slow-$l.tsv" 2> "$out/slow-$l.err" & p=$!
  "$drop" "$l" < "$out/b" > "$out/drop-$l.tsv" 2> "$out/drop-$l.err" & q=$!
  "$ctl" "$l" < "$out/c" > "$out/ctl-$l.tsv" 2> "$out/ctl-$l.err" & o=$!
  "$phone" "$l" "$ip" < "$out/d" > "$out/phone-$l.tsv" 2> "$out/phone-$l.err" & n=$!
  got=$(tee "$out/a" "$out/b" "$out/c" "$out/d" < "$src/$name" | shasum -a 256 | cut -d' ' -f1); r=$?
  wait $p; ps=$?; wait $q; qs=$?; wait $o; os=$?; wait $n; ns=$?
  rm "$out/a" "$out/b" "$out/c" "$out/d"
  if [ "$got" != "$want" ] || [ "$r $ps $qs $os $ns" != "0 0 0 0 0" ]; then
    echo "STOP $l: hash ok=$([ "$got" = "$want" ] && echo yes || echo no) read=$r slowscan=$ps dropscan=$qs ctlscan=$os phone=$ns (phone 3: a link type or block the scanners do not read)"; exit 1
  fi
  echo "$l read, hash ok"
done < "$list"
date -u +"end %FT%TZ"
touch "$out/COMPLETE"
(cd "$out" && shasum -a 256 ./*.tsv) > "$out/HASHES"
shasum -a 256 "$out/HASHES" | cut -d' ' -f1
