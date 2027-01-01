#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# A data disk for the tests (ADR 0097 A1), made by sgdisk and small. A real one is laid out by heqk, hal::gpt::Layout; cert-gate.sh
# has sgdisk check that one. The types are the 16 bytes "HEQK-ROOT-SECRET", "HEQK-PROGRAMS--1" and "HEQK-RECORDS---1" as a GUID;
# the fourth is the tests' own, "HEQK-SCSI-GATE-1" (kernel/src/clouddisk.rs).
# Usage: mkdata.sh <out.img> [MiB for programs, 4]
set -euo pipefail
IMG=${1:?usage: mkdata.sh <out.img> [MiB for programs]}; PROGRAMS=${2:-4}
rm -f "$IMG"; truncate -s "$(( 12 + PROGRAMS ))M" "$IMG"
sgdisk -o -n 1:2048:+1M -t 1:4B514548-522D-4F4F-542D-534543524554 -c 1:"heqk root secret" \
  -n "2:0:+${PROGRAMS}M" -t 2:4B514548-502D-4F52-4752-414D532D2D31 -c 2:"heqk programs" \
  -n 3:0:+4M -t 3:4B514548-522D-4345-4F52-44532D2D2D31 -c 3:"heqk records" \
  -n 4:0:+2M -t 4:4B514548-532D-5343-492D-474154452D31 -c 4:"heqk disk test" "$IMG" >/dev/null 2>&1
for n in 1 2 3 4; do sgdisk -i $n "$IMG" | grep -q 'First sector' || { echo "mkdata: partition $n not created" >&2; exit 1; }; done
