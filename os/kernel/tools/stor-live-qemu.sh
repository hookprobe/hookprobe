#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Storage step 5 (bench feature `storsvc`, QEMU only): the storage service's UDP port, live.
#
# Boots the Mission Control QEMU flavour with `storsvc`. A host UDP client reaches the kernel through QEMU's
# user-mode network and the kernel's real NIC driver; every frame passes the IPS gate both ways. The client drives
# the exerciser (echo, call counter) and the storage engine in it (format, put, get, commit) and checks each answer.
#   tools/stor-live-qemu.sh          (from os/kernel; exit 0 = PASS)
# The mcserve flavour embeds the Mission Control UI: build it first, or point HEQK_UI_DIST at a built dist.
set -u
cd "$(dirname "$0")/.." || exit 2
PORT="${STOR_LIVE_PORT:-17443}"
RUN="$(mktemp -d)"; LOG="$RUN/qemu.log"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target/storlive}"
KERNEL="$CARGO_TARGET_DIR/aarch64-unknown-none-softfloat/debug/kernel"
echo "[1] build (mcserve + storsvc)"
cargo build -p kernel --features plainmc,mcserve,storsvc >"$RUN/build.log" 2>&1 || { tail -20 "$RUN/build.log"; exit 2; }
echo "[2] boot in QEMU (host udp :$PORT -> guest :7443)"
qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 2 -m 512M -nographic -serial mon:stdio -semihosting \
  -global virtio-mmio.force-legacy=false \
  -netdev "user,id=n0,hostfwd=udp:127.0.0.1:$PORT-:7443" -device virtio-net-device,netdev=n0 \
  -kernel "$KERNEL" >"$LOG" 2>&1 </dev/null &
QPID=$!
cleanup() { kill "$QPID" 2>/dev/null; [ "${STOR_LIVE_KEEP:-0}" = 1 ] || rm -rf "$RUN"; }
trap cleanup EXIT
for _ in $(seq 1 300); do grep -qa "serving on http://10.0.2.15" "$LOG" && break; sleep 1; done
grep -qa "serving on http://10.0.2.15" "$LOG" || { echo "FAIL: no DHCP lease"; tail -5 "$LOG" | cut -c1-200; exit 1; }
echo "[3] host client"
python3 -I - "$PORT" <<'PY'
import socket, struct, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(20)
def ask(pl):
    s.sendto(pl, ("127.0.0.1", port))
    return s.recvfrom(2048)[0]
def eng(pl):
    r = ask(pl)
    n = (len(r) - 5) // 8
    return chr(r[0]), struct.unpack_from("<I", r, 1)[0], list(struct.unpack_from("<%dQ" % n, r, 5))
bad = []
def check(name, got, want):
    print("    %-58s %s" % (name, "ok" if got == want else "FAIL: got %r, want %r" % (got, want)))
    if got != want:
        bad.append(name)
check("a datagram is answered to its sender (echo)", ask(b"Ehello over a real NIC"), b"Ehello over a real NIC")
n1 = ask(b"N"); n2 = ask(b"N")
check("the service keeps its state between calls", struct.unpack_from("<I", n2, 1)[0] - struct.unpack_from("<I", n1, 1)[0], 1)
check("format + open", eng(b"f"), ("f", 0, [1, 0, 0]))
key = lambda t, k, fill=0: t + struct.pack("<QB", k, fill)
check("put key 5", eng(key(b"p", 5, 0x5A))[:2], ("p", 0))
check("put key 9", eng(key(b"p", 9, 0xC3))[:2], ("p", 0))
check("get key 5 before the commit", eng(key(b"g", 5)), ("g", 0, [1, 0x5A, 1]))
check("commit, answered when the device confirmed it", eng(b"c"), ("c", 0, [2, 2]))
check("get key 9 after the commit", eng(key(b"g", 9)), ("g", 0, [1, 0xC3, 1]))
check("get a key that was never stored", eng(key(b"g", 77))[:3], ("g", 0, [0, 0, 1]))
q = eng(b"q")
check("generation and confirmed generation", q[2][:2], [2, 2])
big = b"E" + bytes(range(256)) * 5 + b"tail"
check("a 1285-byte datagram comes back whole", ask(big), big)
print("[stor-live] %s (%d checks)" % ("PASS" if not bad else "FAIL: " + ", ".join(bad), 11))
sys.exit(1 if bad else 0)
PY
RC=$?
grep -a "STORSVC\|\[MC hb\]" "$LOG" | tail -2 | cut -c1-220 | sed 's/^/    /'
exit $RC
