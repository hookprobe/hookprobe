#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 57 §4: Neuro M8 end to end on QEMU — incident -> proposal -> owner approval -> TTL action -> expiry.
# No kernel source change: the kernel is built exactly as os/kernel/tools/mc-e2e.sh builds it (private target dir).
# One NIC, joined to a QEMU hub with user networking (the browser/API side, 10.0.2.2) and a UDP socket on which
# m8_frames.py injects a second host (10.0.2.77) that scans without ever establishing.
#
#   tools/neuro_policy/m8_e2e.sh            API leg (+ the browser leg when node + Playwright are found)
#   HEQK_UI_DIST=<dist> ...                 embed a given Mission Control build (default: os/mission-control/dist)
#   M8_PW=<playwright node_modules> ...     run the browser leg (tests/ui/specs/m8) with that Playwright
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
K="$ROOT/os/kernel"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
export PATH="/opt/homebrew/opt/util-linux/sbin:$PATH"     # sfdisk on macOS (keg-only util-linux)
RUN=${M8_RUN:-$(mktemp -d "${TMPDIR:-/tmp}/m8-e2e.XXXX")}
mkdir -p "$RUN"
echo "  (run dir $RUN)"
for t in qemu-system-aarch64 sfdisk mkfs.vfat mcopy cargo python3; do command -v $t >/dev/null || { echo "missing tool: $t"; exit 2; }; done

free_port() { python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
free_udp() { python3 -I -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
HTTP=$(free_port); P4444=$(free_port); UQ=$(free_udp); UI_=$(free_udp)
B="http://127.0.0.1:$HTTP"

echo "[1] build the heqk mcserve kernel (as mc-e2e.sh; private target dir)"
UI_DIST=${HEQK_UI_DIST:-$ROOT/os/mission-control/dist}
[ -f "$UI_DIST/index.html" ] || { echo "  no Mission Control dist at $UI_DIST (build it: cd os/mission-control && npm ci && PUBLIC_API_BASE='' npm run build)"; exit 2; }
echo "  UI dist: $UI_DIST"
(cd "$K" && HEQK_UI_DIST="$UI_DIST" HEQK_BUILD_ID=m8-e2e CARGO_TARGET_DIR=target/m8 \
  cargo build -p kernel --features plainmc,mcserve,wpa3,hsh >"$RUN/build.log" 2>&1) || { tail -20 "$RUN/build.log"; exit 2; }
KERNEL="$K/target/m8/aarch64-unknown-none-softfloat/debug/kernel"

echo "[2] boot disk with an owner key (salted verifier only, as mc-e2e.sh)"
TOKEN="M8E2E$(python3 -I -c 'import secrets;print(secrets.token_hex(12))')"
DISK="$RUN/disk.img"; PART="$RUN/part.img"
truncate -s 64M "$DISK"; printf 'start=2048, size=129024, type=c\n' | sfdisk --quiet --label dos "$DISK"
truncate -s $((129024*512)) "$PART"; mkfs.vfat -F 32 -s 1 "$PART" >/dev/null
python3 -I - "$RUN/OWNER.TXT" "$TOKEN" <<'PY'
import sys, os, hashlib
salt = os.urandom(16)
open(sys.argv[1], "w").write(f"HQOWN1 {salt.hex()} {hashlib.sha256(salt + sys.argv[2].encode()).hexdigest()}".ljust(127) + "\n")
PY
mcopy -i "$PART" "$RUN/OWNER.TXT" ::OWNER.TXT && dd if="$PART" of="$DISK" bs=512 seek=2048 conv=notrunc status=none
rm -f "$PART" "$RUN/OWNER.TXT"
printf '%s\n' "$TOKEN" > "$RUN/token"; chmod 600 "$RUN/token"

echo "[3] boot heqk in QEMU: one NIC on a hub (user net :$HTTP->80, :$P4444->4444; UDP frames $UI_<->$UQ)"
LOG="$RUN/qemu.log"
qemu-system-aarch64 -M virt -cpu cortex-a72 -m 512M -nographic -serial mon:stdio -semihosting \
  -global virtio-mmio.force-legacy=false \
  -netdev user,id=u0,hostfwd=tcp:127.0.0.1:$HTTP-:80,hostfwd=tcp:127.0.0.1:$P4444-:4444 \
  -netdev socket,id=s0,udp=127.0.0.1:$UI_,localaddr=127.0.0.1:$UQ \
  -netdev hubport,id=hu,hubid=0,netdev=u0 -netdev hubport,id=hs,hubid=0,netdev=s0 -netdev hubport,id=hn,hubid=0 \
  -device virtio-net-device,netdev=hn \
  -drive file="$DISK",format=raw,if=none,id=hd0 -device virtio-blk-device,drive=hd0 -kernel "$KERNEL" >"$LOG" 2>&1 &
QPID=$!
trap '[ "${M8_KEEP:-0}" = 1 ] || kill $QPID 2>/dev/null' EXIT
for _ in $(seq 1 120); do grep -qa "\[MC\] heqk Mission Control serving on http://10.0.2.15" "$LOG" && break; sleep 1; done
grep -qa "serving on http://10.0.2.15" "$LOG" || { echo "  FAIL  no DHCP lease / Mission Control did not start (see $LOG)"; exit 1; }
grep -qa "owner: CLAIMED" "$LOG" && echo "  PASS  device claimed by the test owner key" || { echo "  FAIL  owner verifier not loaded"; exit 1; }

echo "[4] API leg (doc 57 E1-E7)"
python3 -I "$ROOT/tools/neuro_policy/m8_e2e.py" "$B" "$TOKEN" "$UI_" "$UQ" "$P4444" "$RUN"
API=$?

BR=skipped
if [ -n "${M8_PW:-}" ]; then
  echo "[5] browser leg (Mission Control, tests/ui/specs/m8)"
  (cd "$ROOT/os/mission-control/tests/ui" && UI_SPEC_DIR=specs/m8 UI_LIVE_TOKEN="$TOKEN" UI_SHOTS="$RUN" M8_SYNTH="$( [ $API = 0 ] && echo 0 || echo 1 )" node run.mjs "$M8_PW" "$B") && BR=PASS || BR=FAIL
else
  echo "[5] browser leg: skipped (set M8_PW to a Playwright node_modules)"
fi
echo "M8 E2E: API $([ $API = 0 ] && echo PASS || echo FAIL), browser $BR (run dir $RUN)"
[ $API = 0 ] && [ "$BR" != FAIL ]
