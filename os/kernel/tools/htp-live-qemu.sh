#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# The live HTP v2 node (bench feature `htplive`, QEMU only) with a real UDP peer: tools/build/htp-probe plays the
# user device against the Mission Control QEMU flavour, and curl plays the owner.
#
# Host udp :$HTP_LIVE_UDP -> guest :7654 and host tcp :$HTP_LIVE_HTTP -> guest :80 through QEMU's user-mode network
# and the kernel's real NIC driver; every frame passes the IPS gate both ways. The row: "Add a device" gives an
# invite; the probe gets the node's keys (they hash to the invite), opens a session with the code and is told WAIT;
# the device is listed pending under its name; the spent code gets a second device nothing; the owner confirms; a
# storage command is answered; the owner removes
# the device while it holds a session: CLOSE reason 1; its key opens no session afterwards.
#   tools/htp-live-qemu.sh          (from os/kernel; exit 0 = PASS)
# Step 4b runs the Conductor's storage client (os/conductor/hsp-measure) through the session: 1 MiB stored, read back,
# compared, deleted. HTP_LIVE_HSP_MIB sets the size, HTP_LIVE_NO_HSP=1 leaves the step out.
# The mcserve flavour embeds the Mission Control UI: build it first, or point HEQK_UI_DIST at a built dist.
set -u
cd "$(dirname "$0")/.." || exit 2
ROOT="$(cd ../.. && pwd)"
UDP="${HTP_LIVE_UDP:-17654}"; HTTP="${HTP_LIVE_HTTP:-18654}"; B="http://127.0.0.1:$HTTP"
RUN="$(mktemp -d)"; LOG="$RUN/qemu.log"; JAR="$RUN/jar"; KEY="$RUN/phone.key"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target/htplive}"
KERNEL="$CARGO_TARGET_DIR/aarch64-unknown-none-softfloat/debug/kernel"
N=0; BAD=0
ok() { N=$((N+1)); echo "    ok   $1"; }
bad() { N=$((N+1)); BAD=$((BAD+1)); echo "    FAIL $1"; }
jget() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }
echo "[1] build (mcserve + htpstor + htplive; htp-probe)"
cargo build -p kernel --features plainmc,mcserve,htpstor,htplive >"$RUN/build.log" 2>&1 || { tail -20 "$RUN/build.log"; exit 2; }
PROBE_T="${HTP_PROBE_TARGET_DIR:-$PWD/$CARGO_TARGET_DIR/htp-probe}"
(cd "$ROOT/tools/build/htp-probe" && CARGO_TARGET_DIR="$PROBE_T" cargo +stable build --release -q) >"$RUN/probe.log" 2>&1 || { tail -20 "$RUN/probe.log"; exit 2; }
P="$PROBE_T/release/htp-probe"
# The Conductor's own client for the storage transport (os/conductor/hsp-measure), by path and unchanged: one
# object stored through the session, read back and compared. HTP_LIVE_NO_HSP=1 leaves this step out.
M=""; if [ "${HTP_LIVE_NO_HSP:-0}" != 1 ]; then
  MEAS_T="${HSP_MEASURE_TARGET_DIR:-$PWD/$CARGO_TARGET_DIR/hsp-measure}"
  (cd "$ROOT/os/conductor" && CARGO_TARGET_DIR="$MEAS_T" cargo +stable build --release --locked -q -p hsp-measure) >"$RUN/meas.log" 2>&1 || { tail -20 "$RUN/meas.log"; exit 2; }
  M="$MEAS_T/release/hsp-measure"
fi
echo "[2] a boot disk with an owner key, then QEMU (host udp :$UDP -> guest :7654, tcp :$HTTP -> :80)"
TOKEN="E2E$(python3 -I -c 'import secrets;print(secrets.token_hex(12))')"
DISK="$RUN/disk.img"; PART="$RUN/part.img"
truncate -s 64M "$DISK"; printf 'start=2048, size=129024, type=c\n' | sfdisk --quiet --label dos "$DISK"
truncate -s $((129024*512)) "$PART"; mkfs.vfat -F 32 -s 1 "$PART" >/dev/null
python3 -I - "$RUN/owner.txt" "$TOKEN" <<'PY'
import sys, os, hashlib
salt = os.urandom(16)
line = f"HQOWN1 {salt.hex()} {hashlib.sha256(salt + sys.argv[2].encode()).hexdigest()}"
open(sys.argv[1], "w").write(line.ljust(127) + "\n")
PY
mcopy -i "$PART" "$RUN/owner.txt" ::OWNER.TXT && dd if="$PART" of="$DISK" bs=512 seek=2048 conv=notrunc status=none
qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 2 -m 512M -nographic -serial mon:stdio -semihosting \
  -global virtio-mmio.force-legacy=false \
  -netdev "user,id=n0,hostfwd=udp:127.0.0.1:$UDP-:7654,hostfwd=tcp:127.0.0.1:$HTTP-:80" -device virtio-net-device,netdev=n0 \
  -drive file="$DISK",format=raw,if=none,id=hd0 -device virtio-blk-device,drive=hd0 -kernel "$KERNEL" >"$LOG" 2>&1 </dev/null &
QPID=$!
cleanup() { kill "$QPID" 2>/dev/null; [ "${HTP_LIVE_KEEP:-0}" = 1 ] || rm -rf "$RUN"; }
trap cleanup EXIT
for _ in $(seq 1 300); do grep -qa "serving on http://10.0.2.15" "$LOG" && break; sleep 1; done
grep -qa "serving on http://10.0.2.15" "$LOG" || { echo "FAIL: no DHCP lease"; tail -5 "$LOG" | cut -c1-200; exit 1; }
grep -qa "\[HTP-LIVE\] HTP v2 node on UDP 7654.*: up" "$LOG" && ok "the node is up on UDP 7654" || bad "the node is not up: $(grep -a 'HTP-LIVE' "$LOG" | head -1)"
curl -s -o /dev/null -m 10 -d "token=$TOKEN" "$B/api/login" -c "$JAR"; C="-b $JAR"
CSRF=$(curl -s -m 10 $C "$B/api/session" | jget "d['csrf']")
post() { curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data '' "$B$1"; }
devices() { curl -s -m 10 $C "$B/api/htp/devices"; }
echo "[3] pairing"
INV=$(post /api/htp/pair | jget "d['invite']")
[ "${#INV}" -ge 98 ] && ok "POST /api/htp/pair gives an invite (${#INV} hex digits)" || bad "no invite: $INV"
"$P" pair --node "127.0.0.1:$UDP" --invite "$INV" --name "Bench phone" --key-file "$KEY" --wait 8 >"$RUN/pair.out" 2>&1; RC=$?
sed 's/^/      /' "$RUN/pair.out"
ID=$(sed -n 's/^KEY new \([0-9a-f]\{16\}\) .*/\1/p' "$RUN/pair.out")
[ -n "$ID" ] && [ "$(stat -c %a "$KEY")" = 600 ] && ok "the probe made its key (device $ID), key file mode 600" || bad "key file: id=$ID mode=$(stat -c %a "$KEY" 2>/dev/null)"
grep -q "^KEYS ok" "$RUN/pair.out" && ok "the node's keys answer the request and hash to the invite" || bad "no keys"
grep -q "^SESSION open" "$RUN/pair.out" && grep -q "^WAIT owner" "$RUN/pair.out" && grep -q "^RESULT pending" "$RUN/pair.out" && [ "$RC" = 0 ] \
  && ok "the code opens a session and the node says WAIT (pending)" || bad "pairing did not end pending (rc $RC)"
devices | jget "[(x['id'], x['name'], x['suite']) for x in d['pending']]==[('$ID','Bench phone','ed25519')] and d['confirmed']==[]" | grep -q True \
  && ok "GET /api/htp/devices lists it pending under its name" || bad "pending list: $(devices)"
"$P" ping --node "127.0.0.1:$UDP" --key-file "$KEY" --wait 8 >"$RUN/ping1.out" 2>&1; RC=$?
grep -q "^WAIT owner" "$RUN/ping1.out" && grep -q "^RESULT pending" "$RUN/ping1.out" && [ "$RC" = 0 ] && ok "a later session of the pending device: WAIT" || { bad "ping while pending (rc $RC)"; sed 's/^/      /' "$RUN/ping1.out"; }
"$P" pair --node "127.0.0.1:$UDP" --invite "$INV" --name "Second" --key-file "$RUN/second.key" --wait 3 >"$RUN/pair2.out" 2>&1
grep -q "^RESULT no-keys" "$RUN/pair2.out" && devices | jget "len(d['pending'])==1 and d['window_open'] is False" | grep -q True \
  && ok "the code is spent and the window shut: a second device gets no keys" || { bad "the code worked twice"; sed 's/^/      /' "$RUN/pair2.out"; }
echo "[4] the owner confirms"
[ "$(post "/api/htp/devices/$ID/confirm")" = '{"ok":true}' ] && ok "POST /api/htp/devices/$ID/confirm" || bad "confirm"
devices | jget "[(x['id'], x['name']) for x in d['confirmed']]==[('$ID','Bench phone')] and d['pending']==[]" | grep -q True && ok "listed confirmed" || bad "confirmed list: $(devices)"
devices | jget "d['storage'] is True" | grep -q True && [ "$(curl -s -m 10 $C "$B/api/htp/storage")" = '{"volume":true,"open":true}' ] && ok "GET /api/htp/storage: storage frames are taken (QEMU's RAM volume)" || bad "storage: $(curl -s -m 10 $C "$B/api/htp/storage")"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data '' "$B/api/htp/storage/format")" = 409 ] && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C --data '' "$B/api/htp/storage/format")" = 403 ] \
  && ok "POST /api/htp/storage/format: refused here (no volume the owner formats), and 403 without the CSRF header" || bad "format: $(post /api/htp/storage/format)"
"$P" ping --node "127.0.0.1:$UDP" --key-file "$KEY" --wait 15 --command >"$RUN/ping2.out" 2>&1; RC=$?
grep -q "^ANSWER [0-9]* bytes" "$RUN/ping2.out" && grep -q "^RESULT open" "$RUN/ping2.out" && ! grep -q "^WAIT" "$RUN/ping2.out" && [ "$RC" = 0 ] \
  && ok "the confirmed device: session open, no WAIT, a storage command answered ($(grep '^ANSWER' "$RUN/ping2.out"))" || { bad "ping after confirm (rc $RC)"; sed 's/^/      /' "$RUN/ping2.out"; }
if [ -n "$M" ]; then
  echo "[4b] one object through the session with the Conductor's client (hsp-measure, ${HTP_LIVE_HSP_MIB:-1} MiB)"
  "$M" --node "127.0.0.1:$UDP" --key-file "$KEY" --mib "${HTP_LIVE_HSP_MIB:-1}" --wait 60 >"$RUN/meas.out" 2>&1; RC=$?
  sed 's/^/      /' "$RUN/meas.out" | cut -c1-200
  [ "$RC" = 0 ] && ok "hsp-measure stored the object, read every byte back and deleted it" || bad "hsp-measure (rc $RC)"
  devices | jget "len(d['confirmed'])==1" | grep -q True && ok "the device is still confirmed after the transfer" || bad "list after the transfer: $(devices)"
fi
echo "[5] the owner removes it while it holds a session"
"$P" ping --node "127.0.0.1:$UDP" --key-file "$KEY" --wait 12 --stay >"$RUN/ping3.out" 2>&1 &
PP=$!
sleep 4
[ "$(post "/api/htp/devices/$ID/remove")" = '{"ok":true}' ] && ok "POST /api/htp/devices/$ID/remove" || bad "remove"
wait "$PP"; RC=$?
grep -q "^CLOSE reason 1 (revoked)" "$RUN/ping3.out" && grep -q "^RESULT revoked" "$RUN/ping3.out" && [ "$RC" = 1 ] && ok "the device is told CLOSE reason 1 and stops" || { bad "no CLOSE 1 (rc $RC)"; sed 's/^/      /' "$RUN/ping3.out"; }
devices | jget "d['confirmed']==[] and d['pending']==[]" | grep -q True && ok "the list is empty again" || bad "list after remove: $(devices)"
"$P" ping --node "127.0.0.1:$UDP" --key-file "$KEY" --wait 4 >"$RUN/ping4.out" 2>&1
grep -q "^RESULT no-session" "$RUN/ping4.out" && ok "the removed key opens no session" || { bad "the removed key still works"; sed 's/^/      /' "$RUN/ping4.out"; }
echo "[htp-live] $([ "$BAD" = 0 ] && echo PASS || echo "FAIL ($BAD)") ($N checks)"
grep -a "HTP-LIVE" "$LOG" | tail -1 | cut -c1-220 | sed 's/^/    /'
[ "$BAD" = 0 ]
