#!/usr/bin/env bash
# mc-e2e.sh — END-TO-END proof that heqk alone runs the SOC and serves Mission Control
# (ADR 0047): real attack traffic → heqk IPS (packet::verdict) → SOAR event → device evidence
# state → heqk's own HTTP API → the unchanged Mission Control UI in a real browser.
# No Linux anywhere in the device path (QEMU emulates the hardware only).
#
#   tools/mc-e2e.sh            build + boot + API assertions (+ browser assertions if available)
#   MC_E2E_KEEP=1 tools/...    leave the VM running afterwards (the URL is printed)
#
# Browser leg: needs node (~/.local/node/bin) + Playwright Chromium (tools/mc-e2e/). Without them
# the script says so and reports the API leg only — never a silent pass.
set -u
cd "$(dirname "$0")/.."
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
export PATH="$HOME/.local/node/bin:$PATH"

# Per-run host ports + temp files: several sessions/CI jobs run this concurrently on one machine.
# MC_E2E_PORT_BASE pins them (default: the first base in 18000..19900 with all four ports free).
port_free() { ! ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$"; }
if [ -z "${MC_E2E_PORT_BASE:-}" ]; then
  for b in $(seq 18000 100 19900); do
    if port_free $((b+80)) && port_free $((b+444)) && port_free $((b+323)) && port_free $((b+443)); then MC_E2E_PORT_BASE=$b; break; fi
  done
fi
PB=${MC_E2E_PORT_BASE:-18000}
HOST=127.0.0.1; HTTP=$((PB+80)); P4444=$((PB+444)); P23=$((PB+323)); HTTPS_PORT=$((PB+443))
RUN=$(mktemp -d /tmp/mc-e2e-run.XXXX)
echo "  (host ports ${HTTP}/${HTTPS_PORT}/${P4444}/${P23}, run dir ${RUN})"
B="http://$HOST:$HTTP"
LOG=$(mktemp /tmp/mc-e2e-qemu.XXXX.log)
echo "  (QEMU console: $LOG)"
FAILS=0
ok()   { echo "  PASS  $*"; }
bad()  { echo "  FAIL  $*"; FAILS=$((FAILS+1)); }
jget() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }

echo "[1] build the Mission Control UI (same-origin API) + the heqk mcserve kernel"
UI=../mission-control
# Gap-fix E4: the dist must come from THIS checkout's UI sources, not from whatever an earlier run left behind. The
# run records the source state the dist was built from (target/mc-ui-dist.src: the committed tree of os/mission-control plus a hash of
# any uncommitted change there); a missing or different stamp rebuilds it. HEQK_UI_DIST (an explicit dist the caller
# chose) is used as given.
UI_SRC=$( { git rev-parse HEAD:os/mission-control 2>/dev/null; git status --porcelain -- "$UI" ':!'"$UI/dist" 2>/dev/null; git diff -- "$UI" ':!'"$UI/dist" 2>/dev/null; } | sha256sum | cut -c1-16)
if [ -n "${HEQK_UI_DIST:-}" ]; then
  echo "  UI dist: HEQK_UI_DIST=$HEQK_UI_DIST (as given)"
elif [ ! -f "$UI/dist/index.html" ] || [ "$(cat target/mc-ui-dist.src 2>/dev/null)" != "$UI_SRC" ]; then
  command -v npm >/dev/null || { echo "  npm not found and os/mission-control/dist missing or stale — cannot embed the UI"; exit 2; }
  echo "  UI dist missing or built from other sources: rebuilding ($UI_SRC)"
  (cd "$UI" && npm ci --no-audit --no-fund >/dev/null && PUBLIC_API_BASE='' npm run build >/dev/null) || { echo "  UI build failed"; exit 2; }
  mkdir -p target && echo "$UI_SRC" > target/mc-ui-dist.src
else
  echo "  UI dist current ($UI_SRC)"
fi
# Private target dir: never overwrite the shared target/ other builders/sessions flash from.
export CARGO_TARGET_DIR=target/mc
# wpa3: the SAE station-frame walk in el0-lansvc ([P-lansvc-sae], ADR 0050 D4 step 5c) needs the sae crate
# hsh: the shell's web carrier POST /api/hsh + [P-hsh-web] (R6 = D, owner-signed HQMGMT1 envelopes)
# GET /api/system reports the build id; pin one so the assertion checks it is THIS build's
export HEQK_BUILD_ID="${HEQK_BUILD_ID:-mc-e2e}"
# HEQK_MCE2E_FEATX=a,b: extra BENCH features for this build; rows that only exist with one are checked below.
FEATX="${HEQK_MCE2E_FEATX:-}"
case ",$FEATX," in *,graphsrv,*) ;; *) FEATX="graphsrv${FEATX:+,$FEATX}" ;; esac  # the evidence graph ships, so its rows always run
cargo build -p kernel --features plainmc,mcserve,wpa3,hsh,smplend-gate${FEATX:+,$FEATX} >"$RUN/build.log" 2>&1 || { tail -20 "$RUN/build.log"; exit 2; }
KERNEL=target/mc/aarch64-unknown-none-softfloat/debug/kernel

echo "[1b] boot disk with an owner key (ADR 0037 D3 (retired 2026-11-12; see in part 0051 / 0054 / 0058 / 0059): the device stores only a salted verifier)"
TOKEN="E2E$(python3 -I -c 'import secrets;print(secrets.token_hex(12))')"
DISK=$(mktemp /tmp/mc-e2e-disk.XXXX.img); PART=$(mktemp)
truncate -s 64M "$DISK"; printf 'start=2048, size=129024, type=c\n' | sfdisk --quiet --label dos "$DISK"
truncate -s $((129024*512)) "$PART"; mkfs.vfat -F 32 -s 1 "$PART" >/dev/null
python3 -I - "$PART.owner" "$TOKEN" <<'PY'
import sys, os, hashlib
salt = os.urandom(16)
line = f"HQOWN1 {salt.hex()} {hashlib.sha256(salt + sys.argv[2].encode()).hexdigest()}"
open(sys.argv[1], "w").write(line.ljust(127) + "\n")
PY
# R6 = D: a TEST owner key K_own (seed 0x6b x 32, the same test key [P-hsh-web] uses). QEMU has no DataVolume to
# enroll into, so the public half goes on the test disk (MGMTPK.TXT, read only by the QEMU build); the private half
# stays here and signs HQMGMT1 envelopes with tools/policy-sign.py (mgmt-sign), as an owner's machine would.
KOWN="$RUN/kown.pem"
python3 -I - "$KOWN" "$PART.mgmtpk" <<'PY'
import sys, os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser
k = Ed25519PrivateKey.from_private_bytes(bytes([0x6b]) * 32)
old = os.umask(0o077)
open(sys.argv[1], "wb").write(k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
os.umask(old)
open(sys.argv[2], "w").write(k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex() + "\n")
PY
TEST_KOWN_PK=$(cat "$PART.mgmtpk" | tr -d '\n')
mcopy -i "$PART" "$PART.owner" ::OWNER.TXT && mcopy -i "$PART" "$PART.mgmtpk" ::MGMTPK.TXT && dd if="$PART" of="$DISK" bs=512 seek=2048 conv=notrunc status=none
rm -f "$PART" "$PART.owner" "$PART.mgmtpk"
# SIGN <confirm|rollback> [KEYFILE]: an HQMGMT1 envelope (312 hex) bound to what GET /api/config "envelope" reports now
SIGN() { curl -s -m 10 $C "$B/api/config" | python3 -I -c "
import sys, json, importlib.util
spec = importlib.util.spec_from_file_location('ps', sys.argv[3]); ps = importlib.util.module_from_spec(spec); spec.loader.exec_module(ps)
e = json.load(sys.stdin)['envelope']
print(ps.mgmt_envelope(ps.load(sys.argv[2]), bytes.fromhex(e['device_id']), bytes.fromhex(e['epoch']), int(e['next_seq']), sys.argv[1], 0, int(e['generation']), bytes.fromhex(e['digest'])).hex())" "$1" "${2:-$KOWN}" "$PWD/tools/policy-sign.py"; }
# SIGNX <msg> <arg> <generation> <digest hex | -> [KEYFILE]: an envelope for Mission Control's owner endpoints (R6 = D); SIGNX_DEV=<32 hex> names another device
SIGNX() { curl -s -m 10 $C "$B/api/config" | python3 -I -c "
import sys, json, importlib.util
spec = importlib.util.spec_from_file_location('ps', sys.argv[6]); ps = importlib.util.module_from_spec(spec); spec.loader.exec_module(ps)
e = json.load(sys.stdin)['envelope']
dg = bytes(32) if sys.argv[4] == '-' else bytes.fromhex(sys.argv[4])
print(ps.mgmt_envelope(ps.load(sys.argv[5]), bytes.fromhex(sys.argv[7] or e['device_id']), bytes.fromhex(e['epoch']), int(e['next_seq']), sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), dg).hex())" "$1" "$2" "$3" "$4" "${5:-$KOWN}" "$PWD/tools/policy-sign.py" "${SIGNX_DEV:-}"; }
JAR=$(mktemp)

echo "[2] boot heqk in QEMU (host :$HTTP→80, :$P4444→4444, :$P23→23)"
qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 2 -m 512M -nographic -serial mon:stdio -semihosting \
  -global virtio-mmio.force-legacy=false \
  -netdev user,id=n0,hostfwd=tcp:$HOST:$HTTP-:80,hostfwd=tcp:$HOST:$P4444-:4444,hostfwd=tcp:$HOST:$P23-:23 \
  -device virtio-net-device,netdev=n0 \
  -drive file="$DISK",format=raw,if=none,id=hd0 -device virtio-blk-device,drive=hd0 -kernel "$KERNEL" >"$LOG" 2>&1 &
QPID=$!
cleanup() { [ "${MC_E2E_KEEP:-0}" = 1 ] || { kill "$QPID" 2>/dev/null; rm -f "$DISK" "$JAR" "${JARH:-}"; }; }
trap cleanup EXIT
# Wait for the LEASE line itself (QEMU user-net serves 10.0.2.15). A "serving ... (link-local fallback)" line comes
# first: smoltcp's DHCP socket reports Deconfigured on its first poll, so the node announces the fallback before the
# lease. Breaking on any "serving" line raced that on slow CI runners (#1218: the lease landed a moment later and every
# API check then passed through the 10.0.2.15 port forward).
# 180 s: the boot self-tests before the node comes up take about 90 s under TCG on a slow host (the K1 key scan
# walks all kernel memory); the loop ends at the lease line, so a fast host waits no longer than before.
# 400 s since 2026-12-29: with other builds on the host the lease came at 190 s, and the first rows then asked nobody.
for _ in $(seq 1 400); do grep -qa "\[MC\] heqk Mission Control serving on http://10.0.2.15" "$LOG" && break; sleep 1; done
grep -a "\[MC\]" "$LOG" | sed 's/^/        /'
grep -qa "serving on http://10.0.2.15:80 (DHCP lease)" "$LOG" && ok "address obtained by DHCP (10.0.2.15)" || bad "no DHCP lease (expected 10.0.2.15)"

echo "[3a] owner authentication: nothing protected without the owner key"
grep -qa "owner: CLAIMED" "$LOG" && ok "device loaded the owner verifier from its boot disk" || bad "owner verifier not loaded"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/detections")" = 401 ] && ok "API refuses without a session (401)" || bad "API reachable without a session"
[ "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -m 10 "$B/detect/feed")" = "302 $B/login" ] && ok "UI pages redirect to /login without a session" || bad "UI page reachable without a session"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 -d 'token=WRONG-KEY-0000000' "$B/api/login" -c "$JAR")" = 303 ] && ! grep -q hq_session "$JAR" && ok "a wrong owner key gets no session" || bad "wrong key handling"
curl -s -o /dev/null -m 10 -d "token=$TOKEN" "$B/api/login" -c "$JAR"
grep -q hq_session "$JAR" && ok "the owner key yields an HttpOnly session cookie" || bad "login with the owner key failed"
C="-b $JAR"

echo "[3] device health: served by heqk, rule plane armed"
H=$(curl -s -m 10 $C "$B/api/health")
[ "$(echo "$H" | jget "d['substrate']")" = heqk ] && ok "API answered by heqk ($H)" || bad "health: $H"
[ "$(echo "$H" | jget "d['rules_active']")" -gt 0 ] 2>/dev/null && ok "rule plane armed" || bad "rule plane NOT armed (IPS would pass everything)"
echo "$H" | jget "all(k in d['lan_relay'] for k in ('arp_proxied','relayed','refused_policy','refused_not_leased','discovery_copies','discovery_rate_limited'))" | grep -q True && ok "/api/health reports the Wi-Fi station relay counters" || bad "health: no lan_relay counters"
# UI contract (2026-11-10): the capability manifest + the planner's honest not-configured answers
CAP=$(curl -s -m 10 $C "$B/api/capabilities")
echo "$CAP" | jget "d['source']=='manifest' and d['schema']==2 and 'ids' in d['granted'] and all(isinstance(v,str) and v for v in d['denied'].values()) and not set(d['granted']) & set(d['denied'])" | grep -q True && ok "/api/capabilities: manifest schema 2, granted ids, every denial carries a reason, no id in both" || bad "capabilities: $CAP"
echo "$H" | jget "d['capabilities']==$(echo "$CAP" | jget "d['granted']" | tr "'" '"')" | grep -q True && ok "/api/health echoes the granted capabilities" || bad "health capabilities echo"
echo "$(curl -s -m 10 $C "$B/api/planner/status")" | jget "d['configured'] is False and d['endpoint'] is None" | grep -q True && ok "/api/planner/status: honestly not configured" || bad "planner status"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C -X POST -H "Origin: $B" --data 'intent=x' "$B/api/planner/propose")" = 503 ] && ok "POST /api/planner/propose: 503 not_configured (no mock proposal)" || bad "planner propose"
# ADR 0050 D4 step 1: every request is parsed in the EL0 server; a malformed one is refused there (400), no fault
BADR=$(python3 -I -c "import socket,sys,urllib.parse as u; p=u.urlparse(sys.argv[1]); s=socket.create_connection((p.hostname,p.port),5); s.sendall(b'GARBAGE \\x01 / HTTP/9\\r\\n\\r\\n'); print(s.recv(64)[:12].decode(errors='replace'))" "$B" 2>&1)
grep -q " 400" <<<"$BADR" && ok "a malformed request line is refused by the EL0 parser (400)" || bad "malformed request: $BADR"
# ADR 0050 D4 step 2: Shield's DNS parsing runs in the EL0 LAN-services server (boot self-test + health)
grep -qa "\[P-lansvc\] PASS" "$LOG" && ok "Shield DNS parsing in the EL0 LAN-services server: same facts as in-kernel, fault contained ([P-lansvc])" || bad "lansvc: $(grep -a 'P-lansvc\|LANSVC' "$LOG" | head -3)"
case ",$FEATX," in
  *,svcdeps,*)
    grep -qa "\[P-wandns\] PASS" "$LOG" && ok "ADR 0089 D3 dns.resolver probe: the root-NS query and its acceptance rule ([P-wandns], bench)" || bad "wandns: $(grep -a 'P-wandns' "$LOG" | head -2)"
    grep -qa "\[P-svcdeps\] PASS" "$LOG" && ok "ADR 0089 D3 needs between probes on the real EL0 servers: Blocked spends no rung ([P-svcdeps], bench) — $(grep -a '\[svcdeps\] probe cost' "$LOG" | head -1 | sed 's/^ *//')" || bad "svcdeps: $(grep -a 'P-svcdeps' "$LOG" | head -2)"
    grep -qa "\[P-svcdeps-live\] PASS" "$LOG" && ok "ADR 0089 D3 live resolver, shadow: reply consumed, stale answer / WAN down / lansvc failing move the cause, a busy TLS slot is skipped ([P-svcdeps-live], bench)" || bad "svcdeps-live: $(grep -a 'P-svcdeps-live' "$LOG" | head -2)" 
    SD=$(curl -s -m 10 $C "$B/api/svcdeps")
    echo "$SD" | jget "d['mode']=='shadow' and len(d['nodes'])==9 and [n['name'] for n in d['nodes']][:4]==['lansvc.call','wan.link','dns.resolver','dns.upstream'] and d['nodes'][3]['needs']==['lansvc.call','dns.resolver'] and d['nodes'][3]['owner']=='el0-lansvc' and d['nodes'][8]['owner'] is None and all(n['state'] in ('unresolved','healthy','blocked','act') and isinstance(n['cost_max_us'],int) for n in d['nodes'])" | grep -q True && ok "GET /api/svcdeps: the nine probes, their owners, needs and worst cost each, shadow mode (bench)" || bad "/api/svcdeps: $SD"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/svcdeps")" = 401 ] && ok "/api/svcdeps needs the owner session" || bad "/api/svcdeps reachable without a session" ;;
esac
case ",$FEATX," in *,graphsrv,*)
    grep -qa "\[P-graph\] PASS" "$LOG" && ok "ADR 0089 D4 el0-graph hosted: INFO, events, paged walk, bad record counted, fault and timeout reset to an empty table, sweep, RESET ([P-graph], bench)" || bad "graph: $(grep -a 'P-graph\]' "$LOG" | head -2)"
    grep -qa "\[P-graphfeed\] PASS" "$LOG" && ok "ADR 0089 KN-6 the graph's feed: frames become asked / connected events and a name said by the connection (TLS, an HTTP Host, and QUIC with quictap) or joined from an answer (format 0.4), the server stores them, bounded memories and slots ([P-graphfeed], bench)" || bad "graphfeed: $(grep -a 'P-graphfeed\]' "$LOG" | head -2)"
    GR=$(curl -s -m 30 $C "$B/api/graph")
    echo "$GR" | jget "d['loaded'] and d['info']['edge_slots']==40960 and d['info']['abi'].startswith('0.') and d['stats'] is not None and d['faults']>=1 and d['timeouts']>=1 and d['feed']['delivered']==0 and d['feed']['dropped']==0" | grep -q True && ok "GET /api/graph: the server loaded, A2's table, its fault and timeout counted (bench)" || bad "/api/graph: $GR"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/graph")" = 401 ] && ok "/api/graph needs the owner session" || bad "/api/graph reachable without a session"
    echo "$GR" | jget "set(d['feed']['tap'])=={'from_station','to_station'} and set(d['feed']['tap']['from_station'])=={'calls','avg_ns','worst_ns'}" | grep -q True && ok "GET /api/graph: the tap's own time is served (calls, average and worst ns, each way)" || bad "/api/graph tap: $(echo "$GR" | cut -c1-300)"
    echo "$GR" | jget "d['feed']['since_s']>=0 and isinstance(d['feed']['per_device'],list) and all(set(e)=={'dev','said_same','said_other'} for e in d['feed']['per_device'])" | grep -q True && ok "GET /api/graph: since when the feed counts, and said_same / said_other per device" || bad "/api/graph feed since_s / per_device"
    GW=$(curl -s -m 30 $C "$B/api/graph/walk?dev=1")
    echo "$GW" | jget "d['device']==1 and d['complete'] is True and d['served']==len(d['edges']) and d['total']>=d['served'] and all(e['class'] in ('declared','observed','verified','inferred','unset') and 0<e['confidence_permille']<=1000 for e in d['edges'])" | grep -q True && ok "GET /api/graph/walk?dev=1 (ADR 0089 KN-5): the walk as JSON, every edge with class and confidence ($(echo "$GW" | jget "len(d['edges'])") edges)" || bad "/api/graph/walk: $(echo "$GW" | cut -c1-300)"
    curl -s -m 30 $C "$B/api/graph/walk?dev=1&from=100000" | jget "d['from']==100000 and d['edges']==[] and d['served']==0 and d['next'] is None and d['complete'] is True" | grep -q True && ok "GET /api/graph/walk?dev=1&from=K: a part of the walk from record K, next null at the end" || bad "/api/graph/walk from="
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/graph/walk?dev=1")" = 401 ] && ok "/api/graph/walk needs the owner session" || bad "/api/graph/walk reachable without a session" ;;
esac
case ",$FEATX," in *,graphtab,*)
    GC=$(curl -s -m 60 $C "$B/api/graphcost")
    echo "$GC" | jget "d['bytes']>800000 and d['new_edge']['ops']==20000 and d['normal']['edges']==23000 and d['normal']['names']==1500 and d['normal']['refused']==0 and d['touch_added']==0 and d['scanner_refused']>0 and d['counters']['node_quota_drop']>0 and d['counters']['folded_ports']>0 and d['counters']['cap_drop']==0 and d['after_sweep']==0 and d['new_edge']['avg_ns']>0 and d['walk_device']['ops']==8 and d['walk_seen']['own']==717 and d['walk_seen']['named']==150" | grep -q True && ok "GET /api/graphcost: A2 graphtab built in .bss, 23,000 edges (20,000 connections + 1,500 asked + 1,500 answered) and 1,500 names stored with no refusal, touches add none, a scanner meets its own quota (not the caps) and its ports fold, the two-hop walk from a device sees its 717 own edges and 150 answered names, a sweep empties it (bench; QEMU times are not metal)" || bad "/api/graphcost: $GC"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/graphcost")" = 401 ] && ok "/api/graphcost needs the owner session" || bad "/api/graphcost reachable without a session" ;;
esac
case ",$FEATX," in
  *,quictap,*)
    grep -qa "\[P-quictap\] PASS" "$LOG" && ok "ADR 0089 D7 / KN-7: a LAN client's QUIC Initials recorded as a q ClientHello, split and tampered first flights ([P-quictap], bench)" || bad "quictap: $(grep -a 'P-quictap' "$LOG" | head -2)" 
    QT=$(curl -s -m 10 $C "$B/api/quictap")
    echo "$QT" | jget "d['mode']=='observe' and d['slots']==4 and d['hellos']>=2 and d['refused']>=1 and d['later']>=1 and d['unopened']>=2 and d['last_refusal'] is not None and d['datagrams']>=4 and 0<d['state_bytes']<40000 and d['would_block_126']==0" | grep -q True && ok "GET /api/quictap: the tap's counters include the self-test's ClientHellos, refusals, later packets and unopened Initials apart; state size reported; no rule-126 shadow block left from the self-test (bench)" || bad "/api/quictap: $QT"
    grep -qa "\[P-quictap-load\] PASS" "$LOG" && ok "quictap under load: interleaved flights, retransmit, eviction, stale expiry, isolation; rule 126 shadow agrees with TCP enforcement per device ([P-quictap-load], bench)" || bad "quictap-load: $(grep -a 'P-quictap-load' "$LOG" | head -1)"
    curl -s -m 10 $C "$B/api/tls" | jget "any(c['ja4'].startswith('q') and c['sni']=='example.com' for c in d['clients'])" | grep -q False && ok "/api/tls shows no self-test QUIC client (the self-test leaves the live ring clean)" || bad "/api/tls holds a self-test q ClientHello" ;;
esac
grep -qa "\[P-lansvc-sae\] PASS" "$LOG" && ok "ADR 0050 D4 step 5c: the WPA3-SAE station-frame walk in el0-lansvc — same PMK as in-kernel, malformed / oversized refused, fault rejects + forgets, no SAE material on the IO page ([P-lansvc-sae])" || bad "lansvc-sae: $(grep -a 'P-lansvc-sae' "$LOG" | head -2 | cut -c1-400)"
grep -qa "\[P-el0srv\] PASS" "$LOG" && ok "ADR 0065 step 2: the resident EL0 driver substrate — device grant, RX/TX rings re-checked by the kernel, resident state, fault reset + backoff ([P-el0srv])" || bad "el0srv: $(grep -a 'P-el0srv' "$LOG" | head -2 | cut -c1-400)"
grep -qa "\[P-el0srv-regs\] PASS" "$LOG" && ok "the Wi-Fi server reads its device page and cannot write it; the kernel passes the bus writes and refuses DMA, clock, power and reset ([P-el0srv-regs])" || bad "el0srv-regs: $(grep -a 'P-el0srv-regs' "$LOG" | head -1)"
grep -qa "\[P-el0srv-keyer\] PASS" "$LOG" && ok "ADR 0065 step 3b: the WPA 4-way authenticator in el0-wifi — full handshake vs a simulated station, no key left on the shared page, a fault forgets the handshake ([P-el0srv-keyer])" || bad "el0srv-keyer: $(grep -a 'P-el0srv-keyer' "$LOG" | head -2 | cut -c1-400)"
grep -qa "\[P-el0srv-sae\] PASS" "$LOG" && ok "ADR 0065 steps 3c/3d: WPA3-SAE + PMKSA in el0-wifi vs a real SAE station — 4-way keyed from the server's own PMK, the kernel never holds it ([P-el0srv-sae])" || bad "el0srv-sae: $(grep -a 'P-el0srv-sae' "$LOG" | head -2 | cut -c1-500)"
grep -qa "\[P-relogin\] PASS" "$LOG" && ok "after a Wi-Fi firmware reload the radio is told only about logins el0-wpa still holds; a copied MAC + PMKID without the key gets no M3 and no keys; revoked and expired logins are gone ([P-relogin])" || bad "relogin: $(grep -a 'P-relogin' "$LOG" | head -1)"
grep -qa "\[P-el0-as\] PASS" "$LOG" && ok "ADR 0065 S0: every resident EL0 server (el0-wifi, el0-hsh, el0-lansvc, el0-tlshost) in its own address space — no server can read another's pages, none is in the kernel's EL0 table ([P-el0-as])" || bad "el0-as: $(grep -a 'P-el0-as' "$LOG" | head -3 | cut -c1-400)"
grep -qa "\[P-el0srv-stream\] PASS" "$LOG" && ok "M3.5c: el0-wifi as a stream on a worker core (QEMU -smp 2): frames both ways through the two rings with both cores running, commands served by the loop, a faulting command and a command that never answers each reset and restarted on the same core, the core handed back ([P-el0srv-stream])" || bad "el0srv-stream: $(grep -a 'P-el0srv-stream' "$LOG" | head -1)"
grep -qa "\[P-el0srv-lend\] PASS" "$LOG" && ok "M3.5e: a job ran on the stream's core while frames crossed both ways, interrupted for the server ([P-el0srv-lend])" || bad "el0srv-lend: $(grep -a 'P-el0srv-lend' "$LOG" | head -1)"
grep -qa "\[P-el0srv-split\] PASS" "$LOG" && ok "ADR 0065 step 4g S1: the Wi-Fi bus server (el0-wifi) and the WPA security server (el0-wpa) are supervised apart — a bus fault never resets el0-wpa or touches its persistent state, the state survives el0-wpa's own restart, a full wipe zeroes it, the key-transfer page is RW in el0-wpa and read-only in el0-wifi ([P-el0srv-split])" || bad "el0srv-split: $(grep -a 'P-el0srv-split' "$LOG" | head -2 | cut -c1-500)"
grep -qa "\[P-el0wpa-contain\] PASS" "$LOG" && ok "ADR 0065 step 4g S2: per-station fault containment in el0-wpa — a fault in one station's call forgets only that station (another station's handshake and the PMKSA cache survive the restart), a second fault in a row drops only its PMKSA entry, a fault outside any station call full-wipes ([P-el0wpa-contain])" || bad "el0wpa-contain: $(grep -a 'P-el0wpa-contain' "$LOG" | head -2 | cut -c1-600)"
grep -qa "\[P-el0wpa-k1\] PASS" "$LOG" && ok "ADR 0065 step 4g S3d K1: after SAE + WPA2 joins and new group keys, the kernel's rodata/data/bss/heap hold none of the keys el0-wpa made (SAE PMK, TK, PSK PMK, GTK, IGTK) ([P-el0wpa-k1])" || bad "el0wpa-k1: $(grep -a 'P-el0wpa-k1' "$LOG" | head -2 | cut -c1-600)"
grep -qa "\[P-hsh\] PASS" "$LOG" && ok "ADR 0059 step 4a: the EL0 shell — parser limits, read commands via the management ABI, role enforced by the kernel, fault contained ([P-hsh])" || bad "hsh: $(grep -a 'P-hsh\|\[HSH\]' "$LOG" | head -3 | cut -c1-400)"
grep -qa "\[P-mgmtabi\] PASS" "$LOG" && ok "ADR 0059 D9: management ABI read messages answer from the /api producers ([P-mgmtabi])" || bad "mgmtabi: $(grep -a 'P-mgmtabi' "$LOG" | head -2 | cut -c1-300)"
grep -qa "\[P-hsh-web\] PASS" "$LOG" && ok "R6 = D: owner-signed HQMGMT1 envelopes on the web carrier — view on the session alone; session-only / wrong key / other device / other boot / replay / gen N while N+1 on trial / other operation / tampered refused; valid accepted; each journaled ([P-hsh-web])" || bad "hsh-web: $(grep -a 'P-hsh-web' "$LOG" | head -2 | cut -c1-600)"
# POST /api/hsh is an owner write: the session seq rides in ?seq= (/api/session next_seq) and it counts against the
# 20-writes-a-minute limit, so the console runs in its own session (JARH) and keeps the main session's seq / budget.
JARH=$(mktemp); curl -s -o /dev/null -m 10 -d "token=$TOKEN" "$B/api/login" -c "$JARH"
HCS=$(curl -s -m 10 -b "$JARH" "$B/api/session" | jget "d['csrf']")
HSQ() { curl -s -m 10 -b "$1" "$B/api/session" | jget "d['next_seq']"; }
HSH() { curl -s -m 10 -b "$JARH" -H "Origin: $B" -H "X-HQ-CSRF: $HCS" -H 'Content-Type: text/plain' --data-binary "$1" "$B/api/hsh?seq=${2:-$(HSQ "$JARH")}"; }
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 --data-binary 'info' "$B/api/hsh")" = 401 ] && ok "POST /api/hsh requires the owner session" || bad "/api/hsh reachable without a session"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 -b "$JARH" -H 'Origin: https://evil.example' -H "X-HQ-CSRF: $HCS" --data-binary 'info' "$B/api/hsh")" = 403 ] && ok "POST /api/hsh refuses a foreign Origin" || bad "/api/hsh foreign origin"
HSH info | grep -q "HEQK Management Environment" && ok "web console: a view command answers on the session" || bad "web console info: $(HSH info | head -3)"
HSH "config confirm" | grep -q "needs an owner-signed envelope" && ok "web console: config confirm on the session alone is refused (R6 = D)" || bad "web console confirm: $(HSH 'config confirm' | head -3)"
AS=$(curl -s -m 10 -b "$JARH" "$B/api/access" | jget "[(r['what'], r['why'], r['user'], r['count']) for r in d['rows'] if r['op']=='hsh config confirm']")
grep -q "^\[('denied', 'needs an owner-signed envelope', 'owner', 1)\]" <<<"$AS" && ok "the access record names the refused shell command, its reason and who ran it" || bad "access record of the shell: $AS"
# the session seq: a replayed / stale / missing ?seq= is refused (409) before the line runs, like every other write
HQ=$(HSQ "$JARH"); HSH info "$HQ" | grep -q "HEQK Management Environment" && [ "$(HSH info "$HQ")" = '{"ok":false,"refused":"replay"}' ] \
  && [ "$(HSH info $((HQ-1)))" = '{"ok":false,"refused":"replay"}' ] && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 -b "$JARH" -H "Origin: $B" -H "X-HQ-CSRF: $HCS" --data-binary info "$B/api/hsh")" = 409 ] \
  && ok "POST /api/hsh: a replayed, stale or missing session seq is refused (409 replay)" || bad "/api/hsh seq: $(HSH info "$HQ")"
# the write rate limit: 20 writes a minute per session, shared with the other owner writes (a fresh session JARR)
JARR=$(mktemp); curl -s -o /dev/null -m 10 -d "token=$TOKEN" "$B/api/login" -c "$JARR"
RCS=$(curl -s -m 10 -b "$JARR" "$B/api/session" | jget "d['csrf']"); RQ=$(HSQ "$JARR"); RN=0
for k in $(seq 0 19); do curl -s -m 10 -b "$JARR" -H "Origin: $B" -H "X-HQ-CSRF: $RCS" --data-binary info "$B/api/hsh?seq=$((RQ+k))" | grep -q "HEQK Management Environment" && RN=$((RN+1)); done
RL1=$(curl -s -w ' %{http_code}' -m 10 -b "$JARR" -H "Origin: $B" -H "X-HQ-CSRF: $RCS" --data-binary info "$B/api/hsh?seq=$((RQ+20))")
RL2=$(curl -s -m 10 -b "$JARR" -H "Origin: $B" -H "X-HQ-CSRF: $RCS" --data "kind=ack&target=10.0.2.2&reason=rate+test&seq=$((RQ+21))" "$B/api/actions")
[ "$RN" = 20 ] && grep -q '"refused":"rate limited: at most 20 writes a minute per session"} 400' <<<"$RL1" && grep -q 'rate limited' <<<"$RL2" \
  && ok "POST /api/hsh is rate limited like every owner write: 20 a minute accepted, the 21st refused (400), and the same budget then refuses /api/actions" || bad "/api/hsh rate: accepted=$RN 21st=$RL1 actions=$RL2"
curl -s -o /dev/null -m 10 -b "$JARR" -X POST "$B/api/logout"; rm -f "$JARR"
# the owner CLI's console (hq-upload.py --hsh) sends the session seq the same way
OKF=$(mktemp); printf '%s\n' "$TOKEN" >"$OKF"
python3 -I tools/hq-upload.py --mc "$B" --owner-key-file "$OKF" --hsh info 2>&1 | grep -q "HEQK Management Environment" \
  && python3 -I tools/hq-upload.py --mc "$B" --owner-key-file "$OKF" --sign-key "$KOWN" --hsh "config confirm" 2>&1 | grep -q "no configuration on trial" \
  && ok "hq-upload.py --hsh (view, and config confirm + envelope) passes the seq / rate guards" || bad "hq-upload.py --hsh: $(python3 -I tools/hq-upload.py --mc "$B" --owner-key-file "$OKF" --hsh info 2>&1 | head -3)"
rm -f "$OKF"
HP=$(curl -s -m 10 $C "$B/api/health")
echo "$HP" | jget "d['http_parser']['where']=='el0' and d['http_parser']['requests']>5 and d['http_parser']['parser_faults']==0 and d['http_parser']['server_faults']==0" | grep -q True && ok "Mission Control requests are parsed in the EL0 server (ADR 0050 D4 step 1), no faults: $(echo "$HP" | jget "d['http_parser']")" || bad "http parser placement: $(echo "$HP" | jget "d.get('http_parser')")"
echo "$HP" | jget "d['dns_parser']['where']=='el0' and d['dns_parser']['el0_messages']>0" | grep -q True && ok "/api/health dns_parser: el0 $(echo "$HP" | jget "d['dns_parser']")" || bad "dns_parser: $(echo "$HP" | jget "d.get('dns_parser')")"
D0=$(curl -s -m 10 $C "$B/api/detections" | jget "d['count']")
# A baseline that could not be read must FAIL the run, never default to 0 (a vacuous pass).
[[ "$D0" =~ ^[0-9]+$ ]] || { bad "could not read the baseline detection count ($D0)"; D0=999999; }

echo "[4] real attack traffic at the device: C2 port 4444 ×3, telnet 23 ×2"
for p in $P4444 $P4444 $P23 $P4444 $P23; do curl -s -m 2 "http://$HOST:$p/" >/dev/null 2>&1; done
sleep 3

echo "[5] the attack was enforced and is visible through heqk's own API"
H=$(curl -s -m 10 $C "$B/api/health")
DR=$(echo "$H" | jget "d['dropped']")
[ "$DR" -ge 5 ] 2>/dev/null && ok "heqk dropped the attack frames on the wire (dropped=$DR)" || bad "attack frames not dropped (dropped=$DR)"
DETS=$(curl -s -m 10 $C "$B/api/detections?limit=50")
N=$(echo "$DETS" | jget "d['count']")
# five attack connections from one source on two rules: every frame dropped, ONE event per (rule, source) per
# minute (alert de-duplication, detection benchmark 2026-11-09) -> exactly two new detections
[ "$N" -ge $((D0 + 2)) ] 2>/dev/null && ok "detections recorded ($D0 → $N)" || bad "expected ≥2 new detections, got $D0 → $N"
[ "$N" -le $((D0 + 2)) ] 2>/dev/null && [ "$DR" -ge 5 ] 2>/dev/null && ok "repeats collapse to one event per rule and source while every frame is dropped (dropped=$DR, events +$((N - D0)))" || bad "alert de-duplication: dropped=$DR, events $D0 → $N"
echo "$DETS" | jget "any(x['rule_id']==1200001 and 'C2 port 4444' in x['rule_msg'] and x['severity']==2 for x in d['detections'])" | grep -q True \
  && ok "C2-4444 detection: rule 1200001, HIGH, with verdict class" || bad "no C2-4444 detection in $DETS"
echo "$DETS" | jget "any(x['rule_id']==1200002 for x in d['detections'])" | grep -q True && ok "telnet-23 detection present" || bad "no telnet-23 detection"
echo "$DETS" | jget "all(x['src_ip']=='10.0.2.2' for x in d['detections'])" | grep -q True && ok "attributed to the attacking source 10.0.2.2" || bad "attribution wrong: $(echo "$DETS" | jget "[(x['rule_id'],x['src_ip'],x['rule_msg']) for x in d['detections']]")"
INC=$(curl -s -m 10 $C "$B/api/incidents")
echo "$INC" | jget "d['count']>=1 and d['incidents'][0]['device_ip']=='10.0.2.2' and d['incidents'][0]['priority']=='High'" | grep -q True \
  && ok "correlated into a High incident for 10.0.2.2" || bad "incident correlation: $INC"
IID=$(echo "$INC" | jget "d['incidents'][0]['id']")
ID=$(curl -s -m 10 $C "$B/api/incidents/$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$IID")")
echo "$ID" | jget "d['explanation']['model'] is None and d['explanation']['evidence']>=2 and d['attack_path']['node_count']>=2" | grep -q True \
  && ok "incident drill-down: deterministic explanation (no AI model claimed) + attack path" || bad "incident detail: $ID"
TL=$(curl -s -m 10 $C "$B/api/incidents/$IID/timeline")
echo "$TL" | jget "d['found'] and d['count']>=2 and all(e['kind'] in ('detection','flow') for e in d['events'])" | grep -q True \
  && ok "incident timeline served by heqk" || bad "timeline: $TL"
DNS=$(curl -s -m 10 $C "$B/api/dns")
echo "$DNS" | jget "'lists' in d and 'counters' in d and isinstance(d['recent'],list) and d['policy']['encrypted_dns'] in ('block','allow') and d['policy']['level'] in ('relaxed','balanced','strict') and 'level-allowed' in d['counters']" | grep -q True \
  && ok "Shield v2 /api/dns answers (lists, counters, policy incl. the ADR 0057 level, query log)" || bad "/api/dns: $DNS"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/dns")" = 401 ] && ok "/api/dns requires the owner session" || bad "/api/dns reachable without a session"
OR=$(curl -s -m 10 $C "$B/api/owner-rules")
echo "$OR" | jget "d['persistent'] is False and isinstance(d['rules'],list) and 'journal' in d" | grep -q True && ok "ADR 0055 /api/owner-rules answers (RAM journal in QEMU: persistent=false)" || bad "/api/owner-rules: $OR"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/owner-rules")" = 401 ] && ok "/api/owner-rules requires the owner session" || bad "/api/owner-rules reachable without a session"
# G47 device label (ADR 0058): an owner rename is a journal kind; the GET lists it (value = the label)
CSRF=$(curl -s -m 10 $C "$B/api/session" | jget "d['csrf']"); SQN=$(curl -s -m 10 $C "$B/api/session" | jget "d['next_seq']")
LR=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "op=set&kind=device_label&target=02:00:00:00:00:47&value=Mia%27s+iPad&reason=rename+test&permanent=true&seq=$SQN" --data-urlencode "owner_key=$TOKEN" "$B/api/owner-rules")
curl -s -m 10 $C "$B/api/owner-rules" | jget "any(r['kind']=='device_label' and r['target']=='02:00:00:00:00:47' and r['value']==\"Mia's iPad\" for r in d['rules'])" | grep -q True && ok "G47: an owner rename is stored and listed (device_label)" || bad "device_label: $LR"
BLR=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "op=set&kind=device_label&target=02:00:00:00:00:48&value=bad%22quote&reason=rename+test&permanent=true&seq=$((SQN+1))" --data-urlencode "owner_key=$TOKEN" "$B/api/owner-rules")
grep -q '"refused":"value' <<<"$BLR" && ok "G47: a label outside the grammar is refused" || bad "bad label accepted: $BLR"
# Bench `htplive`: the HTP v2 node's "Add a device" API (owner session; writes need this Origin + the session CSRF). Its [P-htp-live] row runs under validate.sh, not in the mcserve boot.
case ",$FEATX," in *,htplive,*)
    grep -qa "\[HTP-LIVE\] HTP v2 node on UDP 7654.*: up" "$LOG" && ok "the HTP v2 node is up on UDP 7654 in the serving loop" || bad "htp-live node: $(grep -a 'HTP-LIVE' "$LOG" | head -1)"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/htp/devices")" = 401 ] && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 --data '' "$B/api/htp/pair")" = 401 ] && ok "/api/htp/devices and /api/htp/pair need the owner session" || bad "/api/htp reachable without a session"
    curl -s -m 10 $C "$B/api/htp/devices" | jget "d['port']==7654 and d['window_open'] is False and d['expires_ms'] is None and d['pending']==[] and d['confirmed']==[] and d['sessions']==0" | grep -q True && ok "GET /api/htp/devices: no window, no devices" || bad "htp devices: $(curl -s -m 10 $C "$B/api/htp/devices")"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C -H 'Origin: https://evil.example' -H "X-HQ-CSRF: $CSRF" --data '' "$B/api/htp/pair")" = 403 ] && ok "POST /api/htp/pair refuses a foreign Origin" || bad "/api/htp/pair foreign origin"
    HP=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data '' "$B/api/htp/pair")
    echo "$HP" | jget "d['port']==7654 and d['expires_ms']>0 and len(d['invite'])>=2*(1+32+16) and all(c in '0123456789abcdef' for c in d['invite'])" | grep -q True && ok "POST /api/htp/pair opens the window and answers the invite" || bad "htp pair: $HP"
    curl -s -m 10 $C "$B/api/htp/devices" | jget "d['window_open'] is True and d['expires_ms']>0" | grep -q True && ok "GET /api/htp/devices: the window is open" || bad "htp window: $(curl -s -m 10 $C "$B/api/htp/devices")"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data '' "$B/api/htp/devices/0123456789abcdef/confirm")" = 404 ] \
      && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data '' "$B/api/htp/devices/0123456789abcdef/remove")" = 404 ] \
      && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data '' "$B/api/htp/devices/nothex/confirm")" = 404 ] && ok "confirm / remove of an unknown device id: 404" || bad "htp unknown id" ;;
esac
# G49 reboot: refused without re-authentication (the QEMU run must not actually restart here)
RB=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "reason=apply+now&permanent=true&seq=$((SQN+2))&owner_key=wrong-key-000000000" "$B/api/reboot")
grep -q 're-authentication failed' <<<"$RB" && ok "G49: /api/reboot refuses without owner re-authentication" || bad "reboot guard: $RB"
# ADR 0058: the full trust-anchor key is exposed (null on an image without an operator key)
curl -s -m 10 $C "$B/api/network" | jget "(lambda k: k is None or (len(k)==64 and all(c in '0123456789abcdef' for c in k)))(d['trust_anchor']['public_key'])" | grep -q True && ok "ADR 0058: /api/network trust_anchor carries public_key" || bad "trust_anchor public_key missing"
# ADR 0058 D3: owner configuration key — the state is reported; enrollment needs re-auth and (QEMU) has no DataVolume
AN=$(curl -s -m 10 $C "$B/api/anchor")
echo "$AN" | jget "d['owner_enrolled'] is True and d['owner_key']=='$TEST_KOWN_PK' and d['can']=='rotate' and d['config_files_verified_by']=='owner' and d['config_protected'] is True and 'wan' in d['floors']" | grep -q True && ok "ADR 0058 D3: /api/anchor reports the (QEMU test) owner key as enrolled — it verifies configuration and envelopes" || bad "/api/anchor: $AN"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/anchor")" = 401 ] && ok "/api/anchor requires the owner session" || bad "/api/anchor reachable without a session"
PK=$(printf '%064d' 7); PF=$(printf '%0128d' 7)
AE=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "public_key=$PK&proof=$PF&seq=$((SQN+3))&owner_key=wrong-key-000000000" "$B/api/anchor/enroll")
grep -q 're-authentication failed' <<<"$AE" && ok "ADR 0058 D3: owner-key enrollment refuses without re-authentication" || bad "enroll guard: $AE"
AE2=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "public_key=$PK&proof=$PF&seq=$((SQN+4))" --data-urlencode "owner_key=$TOKEN" "$B/api/anchor/enroll")
grep -q '"refused":"no DataVolume' <<<"$AE2" && ok "ADR 0058 D3: enrollment with no DataVolume is refused honestly (QEMU)" || bad "enroll without DataVolume: $AE2"
# ADR 0059 step 3 + R6 = D (hard switch): the configuration lifecycle is reported; confirm / rollback are authorised
# ONLY by an owner-signed HQMGMT1 envelope (the owner token no longer authorises a change); QEMU refuses honestly after
CF=$(curl -s -m 10 $C "$B/api/config")
echo "$CF" | jget "d['state']=='none' and d['on_trial'] is False and d['window_s']==300 and d['auto_rollback'] is True" | grep -q True && ok "ADR 0059: /api/config reports the cfgd lifecycle (no bundle in QEMU)" || bad "/api/config: $CF"
echo "$CF" | jget "d['live']['phase']=='idle' and d['live']['changes']==[] and d['live']['remaining_s']==0 and d['live']['last']['result']=='none' and isinstance(d['live']['policy_generation'], int) and d['needs_confirm'] is False" | grep -q True && ok "sealed-config live apply: /api/config carries the live engine's phase / changes / remaining_s / last outcome (idle in QEMU)" || bad "/api/config live: $CF"
echo "$CF" | jget "d['live']['mgmt_ok'] is None and d['live']['mgmt_probe'] is None and d['at_rest']['volatile_ram_only'] is False and d['at_rest']['persisted'] is True" | grep -q True && ok "live-apply follow-up: /api/config carries the management re-probe (live.mgmt_ok, null outside a trial) and whether the configuration in force is RAM-only (at_rest.volatile_ram_only, false in QEMU)" || bad "/api/config follow-up fields: $CF"
# UI 2026-11-12: what the bundle in force holds. QEMU has no artifact store, so this is the per-file-only device:
# every section absent, no policy text, no keys; the bundle-present half (digests = sha256(section), policy text,
# whitelisted keys, secrets only as *_set) is [P-cfgview] in validate.sh's boot
echo "$CF" | jget "all(d['sections'][k]=={'present':False,'digest':None} for k in ('wan','wifi','policy')) and d['policy_text'] is None and d['wan_keys'] is None and d['wifi_keys'] is None" | grep -q True && ok "/api/config sections: a per-file-only device reports wan / wifi / policy present=false, digest / policy_text / wan_keys / wifi_keys null" || bad "/api/config sections: $CF"
! grep -qE '"(psk|pppoe_pass|passphrase)"|'"$TOKEN" <<<"$CF" && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/config")" = 401 ] && ok "/api/config: owner session only (401 without), and no secret key or the owner token in the response" || bad "/api/config secret / auth: $CF"
# UI 2026-11-13: GET /api/system — owner session only; the build id under test; QEMU has no HBoot (no A/B slot, no
# SVN), no release version and no DataVolume, so those are null (never invented)
SY=$(curl -s -m 10 $C "$B/api/system")
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/system")" = 401 ] && ok "/api/system: owner session only (401 without)" || bad "/api/system without a session is not 401"
echo "$SY" | HB="$HEQK_BUILD_ID" jget "set(d)=={'version','codename','build','slot','trial','svn','boot_loader','storage'} and d['boot_loader'] is None and set(d['storage'])=={'used','total','retention_days'} and d['build']==__import__('os').environ['HB'] and isinstance(d['version'],str) and d['version'] and isinstance(d['codename'],str) and d['codename'] and d['slot'] is None and d['trial'] is None and d['svn'] is None and all(v is None for v in d['storage'].values())" | grep -q True && ok "/api/system: version + codename (the release) / build / slot / trial / svn / storage present, build = this build ($HEQK_BUILD_ID), nulls where QEMU has no A/B, SVN or DataVolume" || bad "/api/system: $SY"
# [P-cfgd-pppoe] / [P-cfgd-mgmt] / [P-cfgd-volatile] / [P-cfgd-wifi-after] run in validate.sh's boot (rows Pcfgdpppoe ...), not in this mcserve boot
CFR=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "reason=confirm+test&permanent=true&seq=$((SQN+5))" --data-urlencode "owner_key=$TOKEN" "$B/api/config/confirm")
grep -q '"refused":"refused: needs an owner-signed envelope"' <<<"$CFR" && ok "R6 = D: a token-only /api/config/confirm (session + owner_key, no envelope) is refused" || bad "token-only confirm: $CFR"
echo "$CF" | jget "d['envelope']['format']=='HQMGMT1' and len(d['envelope']['epoch'])==16 and d['envelope']['next_seq']>=1 and d['envelope']['generation']==0 and d['envelope']['digest']=='00'*32 and d['envelope']['owner_enrolled'] is True" | grep -q True && ok "R6 = D: /api/config reports what an envelope binds (device, boot epoch, next sequence, the bundle in force)" || bad "/api/config envelope: $CF"
ENV1=$(SIGN confirm)
CFE=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "reason=confirm+test&permanent=true&seq=$((SQN+6))&envelope=$ENV1" "$B/api/config/confirm")
grep -q '"refused":"no configuration on trial"' <<<"$CFE" && ok "R6 = D: an owner-signed envelope (policy-sign.py mgmt-sign, no owner token) is accepted and reaches cfgd — honestly nothing on trial in QEMU" || bad "signed confirm: $CFE"
CFP=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "reason=confirm+test&permanent=true&seq=$((SQN+7))&envelope=$ENV1" "$B/api/config/confirm")
grep -q '"refused":"refused: replayed or stale sequence"' <<<"$CFP" && ok "R6 = D: the same envelope replayed is refused (403)" || bad "replayed envelope: $CFP"
CRB=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "reason=rollback+test&permanent=true&seq=$((SQN+8))&envelope=$(SIGN rollback)" "$B/api/config/rollback")
grep -q '"refused":"no configuration store on this device"' <<<"$CRB" && ok "R6 = D: an owner-signed rollback envelope reaches cfgd — honestly no configuration store in QEMU" || bad "signed rollback: $CRB"
HSH "config confirm
$(SIGN confirm)" | grep -q "no configuration on trial" && ok "R6 = D: web console config confirm + envelope line verifies in EL1 and reaches cfgd (same decision as Mission Control)" || bad "web console signed confirm"
UPS=$(curl -s -m 10 $C "$B/api/upload")
echo "$UPS" | jget "d['store'] is False and [t['type'] for t in d['types']]==['shield_block','shield_allow','ioc','rules','oui','devices','wan','wifi','policy','config'] and all(t['source']=='boot' and t['rollback_to'] is None for t in d['types']) and [t['applies'] for t in d['types']]==['now']*6+['next_boot']*4 and d['in_flight'] is None" | grep -q True && ok "ADR 0056 /api/upload answers (no artifact store in QEMU: every pack from the boot copy, rollback_to null)" || bad "/api/upload: $UPS"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 -X POST --data 'type=devices&size=600' "$B/api/upload/begin")" = 401 ] && ok "/api/upload/begin requires the owner session" || bad "/api/upload/begin reachable without a session"
# ADR 0058 rollback: owner re-authentication first; with no artifact store in QEMU nothing can be rolled back
# R6 = D (operator 2026-11-12): pack rollback, factory reset and owner-key rotation are authorised only by an
# owner-signed envelope too; the owner token alone is refused. A second session keeps these writes out of the first
# session's 20-writes-a-minute budget.
RBK=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "type=wan&seq=$((SQN+9))" --data-urlencode "owner_key=$TOKEN" "$B/api/upload/rollback")
grep -q '"refused":"refused: needs an owner-signed envelope"' <<<"$RBK" && ok "R6 = D: a token-only /api/upload/rollback is refused (needs an owner-signed envelope)" || bad "token-only pack rollback: $RBK"
RBN=$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CSRF" --data "type=wan&seq=$((SQN+9+1))&envelope=$(SIGNX pack-rollback 6 1 -)" "$B/api/upload/rollback")
grep -q '"refused":"no artifact store"' <<<"$RBN" && ok "R6 = D: an owner-signed pack-rollback envelope verifies; QEMU then refuses honestly (no artifact store)" || bad "signed pack rollback: $RBN"
JAR2=$(mktemp); curl -s -o /dev/null -m 10 -d "token=$TOKEN" "$B/api/login" -c "$JAR2"
C2="-b $JAR2"; S2=$(curl -s -m 10 $C2 "$B/api/session"); CS2=$(echo "$S2" | jget "d['csrf']"); Q2=$(echo "$S2" | jget "d['next_seq']")
FR=$(curl -s -m 10 $C2 -H "Origin: $B" -H "X-HQ-CSRF: $CS2" --data "confirm=ERASE&reason=e2e+reset&permanent=true&seq=$Q2" --data-urlencode "owner_key=$TOKEN" "$B/api/factory-reset")
grep -q '"refused":"refused: needs an owner-signed envelope"' <<<"$FR" && ok "R6 = D: a token-only /api/factory-reset is refused" || bad "token-only factory reset: $FR"
FR2=$(curl -s -m 10 $C2 -H "Origin: $B" -H "X-HQ-CSRF: $CS2" --data "confirm=ERASE&reason=e2e+reset&permanent=true&seq=$((Q2+1))&envelope=$(SIGNX factory-reset 0 0 -)" "$B/api/factory-reset")
grep -q '"refused":"no persistent journal' <<<"$FR2" && ok "R6 = D: an owner-signed factory-reset envelope verifies; QEMU then refuses honestly (RAM journal: nothing durable to erase)" || bad "signed factory reset: $FR2"
RPK=$(printf '%064d' 9); RSG=$(printf '%0128d' 9)
CURFP=$(python3 -I -c "import hashlib,struct,sys; print(struct.unpack('<Q', hashlib.sha256(bytes.fromhex(sys.argv[1])).digest()[:8])[0])" "$TEST_KOWN_PK")
NEWDG=$(python3 -I -c "import hashlib,sys; print(hashlib.sha256(bytes.fromhex(sys.argv[1])).hexdigest())" "$RPK")
RT=$(curl -s -m 10 $C2 -H "Origin: $B" -H "X-HQ-CSRF: $CS2" --data "public_key=$RPK&proof=$PF&generation=2&signature=$RSG&seq=$((Q2+2))&envelope=$(SIGNX rotate $CURFP 2 $(printf '%064d' 1))" "$B/api/anchor/rotate")
grep -q '"refused":"refused: envelope binds another target"' <<<"$RT" && ok "R6 = D: a rotate envelope signed for another new key is refused" || bad "rotate wrong target: $RT"
RT3=$(curl -s -m 10 $C2 -H "Origin: $B" -H "X-HQ-CSRF: $CS2" --data "public_key=$RPK&proof=$PF&generation=2&signature=$RSG&seq=$((Q2+3))&envelope=$(SIGNX_DEV=$(printf '%032d' 7) SIGNX rotate $CURFP 2 $NEWDG)" "$B/api/anchor/rotate")
grep -q '"refused":"refused: envelope is for another device"' <<<"$RT3" && ok "R6 = D: a rotate envelope for another device is refused, with the right keys and generation" || bad "rotate for another device: $RT3"
RT2=$(curl -s -m 10 $C2 -H "Origin: $B" -H "X-HQ-CSRF: $CS2" --data "public_key=$RPK&proof=$PF&generation=2&signature=$RSG&seq=$((Q2+4))&envelope=$(SIGNX rotate $CURFP 2 $NEWDG)" "$B/api/anchor/rotate")
grep -q '"refused":"no DataVolume' <<<"$RT2" && ok "R6 = D: a rotate envelope bound to the current + new key verifies; QEMU then refuses honestly (no DataVolume)" || bad "signed rotate: $RT2"
rm -f "$JAR2"
EN=$(curl -s -m 10 $C "$B/api/engines")
echo "$EN" | jget "len(d['engines'])>=6 and all(e['source']=='real' for e in d['engines']) and any(e['kind']=='signature' and e['hits']>=2 for e in d['engines'])" | grep -q True \
  && ok "/api/engines: the device's real detection tiers, signature hits counted" || bad "/api/engines: $EN"
ES=$(curl -s -m 10 $C "$B/api/evidence/stats")
echo "$ES" | jget "d['nodes']['detections']>=2 and d['nodes']['incidents']>=1 and d['last_prune'] is None" | grep -q True \
  && ok "/api/evidence/stats from live evidence (no prune fabricated)" || bad "/api/evidence/stats: $ES"
EG=$(curl -s -m 10 $C "$B/api/evidence/graph?node=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$IID")")
echo "$EG" | jget "d['node_count']>=2 and any(n['type']=='Threat' for n in d['nodes'])" | grep -q True \
  && ok "/api/evidence/graph drills from the incident to its rules and targets" || bad "/api/evidence/graph: $EG"
# Audit A8: the Get Online read side requires the session; under QEMU there is no AP, so it must say so
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/network")" = 401 ] && ok "/api/network requires the owner session" || bad "/api/network reachable without a session"
NW=$(curl -s -m 10 $C "$B/api/network")
grep -q '"available":false' <<<"$NW" && ok "/api/network answers honestly without an AP (available:false, no invented values)" || bad "/api/network: $NW"
IN=$(curl -s -m 10 $C "$B/api/intel")
echo "$IN" | jget "d['ioc']['mode']=='detect-only' and 'devices' in d and d['ioc']['file'] in ('none','loaded','refused')" | grep -q True \
  && ok "/api/intel reports the IOC pack (detect-only) and the device-policy file" || bad "/api/intel: $IN"
EF=$(curl -s -m 10 $C "$B/api/enforcement")
echo "$EF" | jget "'policy' in d and isinstance(d['sources'],list) and d['count']==len(d['sources'])" | grep -q True \
  && ok "/api/enforcement lists live enforcement (self-reverting, read-only)" || bad "/api/enforcement: $EF"
RL=$(curl -s -m 10 $C "$B/api/reports")
RID=$(echo "$RL" | jget "d['reports'][0]['id']")
RD=$(curl -s -m 10 $C "$B/api/reports/$RID")
echo "$RD" | jget "d['report']['device_ip']=='10.0.2.2' and len(d['report']['evidence_node_ids'])>=2 and len(d['report']['response_taken'])>=1" | grep -q True \
  && ok "/api/reports/:id: a deterministic incident report with evidence ids and the actions taken" || bad "report: $RD"
# ADR 0053 operator actions over real HTTP: session bootstrap, guards, audit, revoke.
SS=$(curl -s -m 10 $C "$B/api/session"); CS=$(echo "$SS" | jget "d['csrf']"); SQ=$(echo "$SS" | jget "d['next_seq']")
ACT() { curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $1" -o /dev/null -w '%{http_code}' --data "$2" "$B/api/actions"; }
[ "$(ACT "$CS" "kind=hold_ip&target=203.0.113.9&ttl=600&reason=e2e+scanner&seq=$SQ")" = 200 ] && ok "action accepted: hold_ip with TTL + reason (origin, CSRF, sequence verified)" || bad "hold_ip refused"
[ "$(ACT "$CS" "kind=hold_ip&target=203.0.113.10&ttl=600&reason=e2e+again&seq=$SQ")" = 409 ] && ok "a replayed sequence number is refused (409)" || bad "replay not refused"
[ "$(curl -s -m 10 $C -H 'Origin: https://evil.example' -H "X-HQ-CSRF: $CS" -o /dev/null -w '%{http_code}' --data "kind=ack&target=10.0.2.2&reason=x+y+z&seq=$((SQ+1))" "$B/api/actions")" = 403 ] && ok "a foreign Origin is refused (403)" || bad "foreign origin accepted"
[ "$(ACT "" "kind=ack&target=10.0.2.2&reason=x+y+z&seq=$((SQ+2))")" = 403 ] && ok "a missing CSRF token is refused (403)" || bad "missing csrf accepted"
[ "$(ACT "$CS" "kind=hold_ip&target=203.0.113.11&ttl=999999&reason=too+long&seq=$((SQ+3))")" = 400 ] && ok "a TTL above 24 h is refused by the kernel (400)" || bad "over-long TTL accepted"
AL=$(curl -s -m 10 $C "$B/api/actions")
echo "$AL" | jget "any(a['kind']=='hold_ip' and a['target']=='203.0.113.9' and 0 < a['expires_in_s'] <= 600 for a in d['active']) and sum(1 for x in d['audit'] if not x['ok']) >= 4 and any(x['reason']=='e2e scanner' for x in d['audit'])" | grep -q True \
  && ok "active actions show time left; the audit log records accepted AND refused attempts with reasons" || bad "actions/audit: $AL"
AID=$(echo "$AL" | jget "[a['id'] for a in d['active'] if a['target']=='203.0.113.9'][0]")
[ "$(curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CS" -o /dev/null -w '%{http_code}' --data "id=$AID&seq=$((SQ+4))" "$B/api/actions/revoke")" = 200 ] \
  && [ "$(curl -s -m 10 $C "$B/api/actions" | jget "len(d['active'])")" = 0 ] && ok "revoke ends the action at once" || bad "revoke"
# ADR 0089 D6 (bench graphsrv): the owner's label route, with the session and token of the actions above.
case ",$FEATX," in *,graphsrv,*)
    grep -qa "\[P-graphkeep\] PASS" "$LOG" && ok "K-NIR #2664: the owner's newest 64 answers are owner journal records; the graph server has them again after a restart and after a reset; damaged ones are skipped and a rule always comes first" || bad "graphkeep"
    grep -qa "\[P-graphlabel\] PASS" "$LOG" && ok "ADR 0089 D6 the owner's label route: id = epoch << 48 | sequence, closed lists, no session refused, CMD_LABEL stored / replaced / refused, a stored label read back once, the label's time source, an incident's sequence number kept over a ring wrap ([P-graphlabel], bench)" || bad "graphlabel: $(grep -a 'P-graphlabel' "$LOG" | head -1 | cut -c1-400)"
    grep -qa "\[P-graphaccess\] PASS" "$LOG" && ok "ADR 0089 A5 people in the graph: sign-ins, sources, refusals and actions as relations, and one question that shows a device's detections beside its sign-ins ([P-graphaccess], bench)" || bad "graphaccess: $(grep -a 'P-graphaccess' "$LOG" | head -1 | cut -c1-400)"
    GA=$(curl -s -m 10 $C "$B/api/graph/access?target=203.0.113.9")
    echo "$GA" | jget "len(d['sessions'])==1 and d['sessions'][0]['user']=='owner' and any((a['action'],a['target'],a['result'])==('block','203.0.113.9','done') for a in d['sessions'][0]['did']) and d['feed']['refused']==0" | grep -q True \
      && ok "GET /api/graph/access?target=: the session that blocked an address, and who it is" || bad "/api/graph/access: $GA"
    [ "$(curl -s -m 10 -o /dev/null -w '%{http_code}' "$B/api/graph/access")" = 401 ] && ok "/api/graph/access needs the owner session (401)" || bad "/api/graph/access open"
    LBL() { curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CS" --data "$1" "$B/api/graph/label"; }
    LBLC() { curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $CS" -o /dev/null -w '%{http_code}' --data "$1" "$B/api/graph/label"; }
    DID=$(curl -s -m 10 $C "$B/api/detections?limit=1" | jget "d['detections'][0]['id']")
    IID=$(curl -s -m 10 $C "$B/api/incidents?limit=1" | jget "d['incidents'][0]['id']")
    L0=$(curl -s -m 30 $C "$B/api/graph" | jget "d['labels']['total']")
    LR=$(LBL "target=$DID&verdict=wrong&reason=test_traffic")
    echo "$LR" | jget "d['ok'] and d['kind']=='detection' and int(d['target'])==(d['epoch']<<48 | d['sequence']) and 'det:heqk:%d' % d['sequence']=='$DID' and d['kept']=='until restart'" | grep -q True \
      && ok "POST /api/graph/label: a detection labelled; the id is epoch << 48 | sequence and the answer says the label is kept until restart" || bad "label detection ($DID): $LR"
    LI=$(LBL "target=$IID&verdict=right&reason=real_attack")
    echo "$LI" | jget "d['ok'] and d['kind']=='incident' and int(d['target'])==(d['epoch']<<48 | d['sequence'])" | grep -q True \
      && ok "POST /api/graph/label: an incident labelled by its first detection's id, sent as an incident" || bad "label incident ($IID): $LI"
    [ "$(LBL "target=$DID&verdict=right&reason=own_device" | jget "d['ok']")" = True ] \
      && curl -s -m 30 $C "$B/api/graph" | jget "d['labels']['total']==$L0+2 and d['labels']['replaced']>=1 and d['labels']['kept']=='until restart'" | grep -q True \
      && ok "GET /api/graph: two labels stored, the relabel replaced the first (not a third record)" || bad "label counts: $(curl -s -m 30 $C "$B/api/graph" | jget "d['labels']")"
    # the label's time: `clock` says whether it is wall-clock seconds (1767225600 = 2026-01-01, the kernel's floor)
    echo "$LR" | jget "isinstance(d['clock'], bool)" | grep -q True && echo "$LI" | jget "isinstance(d['clock'], bool)" | grep -q True \
      && ok "POST /api/graph/label: the answer says whether the label's time is wall-clock seconds (clock=$(echo "$LR" | jget "d['clock']"))" || bad "label clock: $LR"
    # a stored label is shown on its detection and its incident (list row and the incident's own answer), and on no other row
    DL=$(curl -s -m 30 $C "$B/api/detections?limit=500")
    echo "$DL" | jget "[(x['label']['verdict'], x['label']['reason'], isinstance(x['label']['clock'], bool), (x['label']['at']>=1767225600)==x['label']['clock']) for x in d['detections'] if x['id']=='$DID']==[('right','own_device',True,True)] and sum('label' in x for x in d['detections'])==1" | grep -q True \
      && ok "GET /api/detections: the labelled detection carries its label (the relabel's verdict and reason, its time), no other row does" || bad "label on detection $DID: $(echo "$DL" | jget "[x for x in d['detections'] if 'label' in x or x['id']=='$DID']" | cut -c1-400)"
    IL=$(curl -s -m 30 $C "$B/api/incidents?limit=500"); I1=$(curl -s -m 30 $C "$B/api/incidents/$IID")
    echo "$IL" | jget "[(x['label']['verdict'], x['label']['reason']) for x in d['incidents'] if x['id']=='$IID']==[('right','real_attack')] and sum('label' in x for x in d['incidents'])==1" | grep -q True \
      && echo "$I1" | jget "d['id']=='$IID' and d['label']['verdict']=='right' and d['label']['reason']=='real_attack' and isinstance(d['label']['at'], int) and isinstance(d['label']['clock'], bool)" | grep -q True \
      && ok "GET /api/incidents and /api/incidents/<id>: the labelled incident carries its label" || bad "label on incident $IID: $(echo "$I1" | cut -c1-300)"
    # the kept answers as a list (this machine keeps none across a restart, so the list is empty and says so)
    curl -s -m 10 $C "$B/api/graph/answers" | jget "d['answers']==[] and d['kept']=='until restart'" | grep -q True && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/graph/answers")" = 401 ] \
      && ok "GET /api/graph/answers: the answers kept across restarts, for the owner session only" || bad "/api/graph/answers"
    echo "$CAP" | jget "d.get('graph_labels') is True" | grep -q True && ok "/api/capabilities: graph_labels is true in a build with the label route" || bad "capabilities graph_labels: $CAP"
    echo "$CAP" | jget "d.get('graph_explain') is True" | grep -q True && ok "/api/capabilities: graph_explain is true in a build with the explain route" || bad "capabilities graph_explain: $CAP"
    [ "$(LBLC "target=det:heqk:99999999&verdict=right&reason=other")" = 404 ] && [ "$(LBLC "target=$DID&verdict=right&reason=because")" = 400 ] && [ "$(LBLC "target=$DID&verdict=maybe&reason=other")" = 400 ] \
      && ok "a target this boot does not show is 404; a reason or verdict off the closed lists is 400" || bad "label refusals"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 -H "Origin: $B" --data "target=$DID&verdict=right&reason=other" "$B/api/graph/label")" = 401 ] \
      && [ "$(curl -s -m 10 $C -H 'Origin: https://evil.example' -H "X-HQ-CSRF: $CS" -o /dev/null -w '%{http_code}' --data "target=$DID&verdict=right&reason=other" "$B/api/graph/label")" = 403 ] \
      && [ "$(curl -s -m 10 $C -H "Origin: $B" -H 'X-HQ-CSRF: 00' -o /dev/null -w '%{http_code}' --data "target=$DID&verdict=right&reason=other" "$B/api/graph/label")" = 403 ] \
      && ok "/api/graph/label needs the owner session (401), its origin and its token (403)" || bad "label route guards"
    # ADR 0089 (bench graphsrv): the incident view's join, GET /api/graph/explain?det=<sequence>. The graph may hold nothing
    # for the test detection (QEMU has no AP loop to feed it): `total` 0 with the note is a good answer.
    grep -qa "\[P-graphexplain\] PASS" "$LOG" && ok "GET /api/graph/explain: a detection's destination gives the feed's address id (not in the other byte order), a slot is found by MAC, the answer lists the connection, the asked name and the said name ([P-graphexplain], bench)" || bad "graph explain: $(grep -a 'P-graphexplain' "$LOG" | head -1)"
    DSEQ=${DID##*:}
    EX=$(curl -s -m 30 $C "$B/api/graph/explain?det=$DSEQ")
    echo "$EX" | jget "d['det']==$DSEQ and set(d)>={'det','now_s','device','mac','address','total','others','connections','asked','names','served','complete'} and isinstance(d['total'],int) and isinstance(d['now_s'],int) and (d['mac'] is None or len(d['mac'])==17) and (d['device'] is None or d['mac'] is not None) and (isinstance(d['others'],int) or (d['others'] is None and d['total']==0 and (d['device'] is None or d['address'] is None))) and d['served']==len(d['connections'])+len(d['asked'])+len(d['names']) and d['served']<=d['total'] and (d['total']>0 or (d['served']==0 and d.get('note') in ('no network history kept for this period','this detection has no IPv4 destination','this detection names no device of this network'))) and all(isinstance(x['asked'],bool) and x['class'] in ('declared','observed','verified','inferred','unset') for x in d['names'])" | grep -q True \
      && ok "GET /api/graph/explain?det=$DSEQ: the detection's sequence number is echoed, device, address, total, others and the three lists are there (total=$(echo "$EX" | jget "d['total']"))" || bad "explain ($DID): $(echo "$EX" | cut -c1-400)"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C "$B/api/graph/explain?det=99999999")" = 404 ] && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C "$B/api/graph/explain")" = 400 ] && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C "$B/api/graph/explain?det=$DID")" = 400 ] \
      && ok "/api/graph/explain: a sequence number the ring does not hold is 404; no det, or one that is not a number, is 400" || bad "explain refusals"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/graph/explain?det=$DSEQ")" = 401 ] && ok "/api/graph/explain needs the owner session" || bad "/api/graph/explain reachable without a session"
    # ADR 0089 A6.3c: the owner erases one device from the graph. QEMU has no AP loop, so the feed knows none: 404 is the good answer
    grep -qa "\[P-graphforget\] PASS" "$LOG" && ok "erase one device from the evidence graph: nothing of it is left, the other device's history is the same ([P-graphforget])" || bad "[P-graphforget] row"
    echo "$CAP" | jget "d.get('graph_forget') is True" | grep -q True && ok "/api/capabilities: graph_forget is true" || bad "capabilities graph_forget: $CAP"
    FGT() { curl -s -m 10 -o /dev/null -w '%{http_code}' "$@" --data "mac=02:00:00:00:00:77" "$B/api/graph/forget"; }
    [ "$(FGT -H "Origin: $B")" = 401 ] && [ "$(FGT $C -H 'Origin: https://evil.example' -H "X-HQ-CSRF: $CS")" = 403 ] && [ "$(FGT $C -H "Origin: $B" -H 'X-HQ-CSRF: 00')" = 403 ] && [ "$(FGT $C -H "Origin: $B" -H "X-HQ-CSRF: $CS")" = 404 ] \
      && [ "$(curl -s -m 10 -o /dev/null -w '%{http_code}' $C -H "Origin: $B" -H "X-HQ-CSRF: $CS" --data 'mac=no' "$B/api/graph/forget")" = 400 ] \
      && ok "/api/graph/forget: 401 without a session, 403 from elsewhere or without the token, 404 for a device the graph does not know, 400 for no MAC" || bad "graph/forget refusals"
    grep -qa "\[P-graphusers\] PASS" "$LOG" && ok "who else used an address or its name: devices that connected and devices that only asked, cut lists say so ([P-graphusers])" || bad "[P-graphusers] row"
    echo "$CAP" | jget "d.get('graph_users') is True" | grep -q True && ok "/api/capabilities: graph_users is true" || bad "capabilities graph_users: $CAP"
    USR() { curl -s -m 30 "$@"; }; UC=(-o /dev/null -w '%{http_code}')
    GU=$(USR $C "$B/api/graph/users?address=198.51.100.200")
    echo "$GU" | jget "d['users']==[] and d['users_total']==0 and d['names']==[] and d['complete'] is True and isinstance(d['now_s'],int)" | grep -q True && [ "$(USR $C "${UC[@]}" "$B/api/graph/users?address=2001:db8::1")" = 200 ] \
      && [ "$(USR $C "${UC[@]}" "$B/api/graph/users?address=example.org")" = 400 ] && [ "$(USR $C "${UC[@]}" "$B/api/graph/users")" = 400 ] && [ "$(USR "${UC[@]}" "$B/api/graph/users?address=198.51.100.200")" = 401 ] \
      && ok "/api/graph/users: an address nobody used is an empty, complete answer (IPv4 and IPv6); 400 without an address, 401 without a session" || bad "graph/users: $(echo "$GU" | cut -c1-300)" ;;
  *) echo "$CAP" | jget "'graph_labels' not in d" | grep -q True && ok "/api/capabilities: no graph_labels in a build without the label route" || bad "capabilities graph_labels without graphsrv: $CAP" ;;
esac
case ",$FEATX," in *,graphsrv,*) case ",$FEATX," in *,graphtab,*)
    # K-NIR row 2: explain on a full table. It empties the live graph, so it runs after every other graph row.
    FC=$(curl -s -m 120 $C "$B/api/graph/fullcost")
    echo "$FC" | jget "d['filled'] is True and d['edges']>40900 and d['largest']['total']==2004 and d['largest']['served']==2004 and d['largest']['others']==63 and d['largest']['complete'] is True and d['other_device']['total']==1004 and d['other_device']['others']==63 and d['not_held']['answered'] is True and d['not_held']['total']==0 and d['emptied'] is True" | grep -q True && ok "GET /api/graph/fullcost: explain on a full table ($(echo "$FC" | jget "d['edges']") of 40960 places), the largest answer whole in 2004 records, the table emptied after (times are a path check on QEMU)" || bad "/api/graph/fullcost: $(echo "$FC" | cut -c1-600)"
    echo "$FC" | jget "(lambda s: s['time']=='moved' and s['nothing_old']['ok'] is True and s['nothing_old']['edges_left']==d['edges'] and s['part']['ok'] is True and 0<s['part']['edges_left']<d['edges'] and s['rest']['ok'] is True and s['rest']['edges_left']==0)(d['sweep'])" | grep -q True && ok "/api/graph/fullcost: the sweep on a full table keeps what is inside the 7-day window and removes what is past it (time moved, not waited for)" || bad "graph sweep on a full table: $FC"
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/api/graph/fullcost")" = 401 ] && ok "/api/graph/fullcost needs the owner session" || bad "/api/graph/fullcost reachable without a session" ;;
  esac ;;
esac
# G28 logout: a second session ends only itself; the cookie is expired and refused afterwards.
JAR3=$(mktemp); curl -s -o /dev/null -m 10 -d "token=$TOKEN" "$B/api/login" -c "$JAR3"
LO=$(curl -s -m 10 -b "$JAR3" -c "$JAR3" -X POST -D - "$B/api/logout")
echo "$LO" | grep -qi "Max-Age=0" && echo "$LO" | grep -q '"logged_out":true' && ok "logout ends the session and expires the cookie" || bad "logout: $LO"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 -b "$JAR3" "$B/api/detections")" = 401 ] && [ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C "$B/api/detections")" = 200 ] \
  && ok "after logout that session is refused; the other session still works" || bad "post-logout session state"
rm -f "$JAR3"
sleep 2
Q=$(curl -s -m 10 $C "$B/api/qsecbit")
echo "$Q" | jget "d['latest'] is not None and d['latest']['score']>0" | grep -q True && ok "QSecBit-lite risk rose under attack ($(echo "$Q" | jget "d['latest']"))" || bad "qsecbit: $Q"
# ADR 0073 (ARI): honest on a device whose adaptive radio is not running (QEMU has no Wi-Fi AP): the calibration log
# says so, "check now" is refused (never a fake success), the manifest claims no radio facts while the AP is down,
# and /api/network reports the regulatory country in force (the image default, applied)
CAL=$(curl -s -m 10 $C "$B/api/wifi/calibration")
echo "$CAL" | jget "d['enabled'] is False and 'not running' in d['reason']" | grep -q True && ok "ADR 0073: /api/wifi/calibration says the adaptive radio is not running" || bad "calibration: $CAL"
ACS=$(curl -s -m 10 $C "$B/api/session" | jget "d['csrf']"); ASQ=$(curl -s -m 10 $C "$B/api/session" | jget "d['next_seq']")
CALIB() { curl -s -m 10 $C -H "Origin: $B" -H "X-HQ-CSRF: $ACS" --data "reason=e2e+check&seq=$ASQ" "$B/api/wifi/calibrate"; }
CR=$(CALIB)
# the rows above used up this session's 20 writes of the minute: wait for the next one
grep -q "rate limited" <<<"$CR" && { sleep 61; CR=$(CALIB); }
grep -q '"refused":"adaptive radio is not running on this device"' <<<"$CR" && ok "ADR 0073: POST /api/wifi/calibrate refused honestly (no driver)" || bad "calibrate: $CR"
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 10 $C -H 'Origin: https://evil.example' -H "X-HQ-CSRF: $ACS" --data "reason=e2e+check&seq=$((ASQ+1))" "$B/api/wifi/calibrate")" = 403 ] && ok "ADR 0073: /api/wifi/calibrate refuses a foreign Origin" || bad "calibrate origin guard"
echo "$CAP" | jget "not any(k.startswith('wifi_') and k!='wifi_ap' for k in list(d['granted'])+list(d['denied']))" | grep -q True && ok "ADR 0073: no radio facts in the manifest while the AP is down" || bad "radio facts with no AP: $CAP"
curl -s -m 10 $C "$B/api/network" | jget "d.get('regulatory') is None or (d['regulatory']['country']=='RO' and d['regulatory']['applied'] is True)" | grep -q True && ok "ADR 0073 G50: /api/network regulatory = the image default, applied" || bad "regulatory"

echo "[6] the unchanged Mission Control UI, loaded FROM the device, shows the live attack"
BROWSER=skipped
if [ -d tools/mc-e2e/node_modules/playwright ] && command -v node >/dev/null; then
  BROWSER=ran
  (cd tools/mc-e2e && MC_E2E_SHOTS="$RUN" node ui-check.mjs "$B" "$TOKEN") && ok "browser: UI rendered live heqk data (screenshots in $RUN)" || bad "browser assertions failed"
  # Mission Control's own live specs (os/mission-control/tests/ui/specs/live, read-only): every route
  # without the sample banner, device-reported values on setup / feedback / administration.
  (cd tools/mc-e2e && UI_LIVE_TOKEN="$TOKEN" node ../../../mission-control/tests/ui/run.mjs "$PWD/node_modules" "$B") \
    && ok "browser: Mission Control live specs pass against heqk" || bad "Mission Control live specs failed"
else
  echo "  SKIP  browser leg — Playwright not installed (cd tools/mc-e2e && npm i && npx playwright install chromium)"
fi

echo "[7] HTTPS (ADR 0051): the EL0 TLS server, a key the device derives, a certificate from a name-constrained owner CA"
PUB=$(tr -d '\r' < "$LOG" | grep -ao 'pub=04[0-9a-f]\{128\}' | head -1 | cut -d= -f2)
grep -qa "HTTPS OFF — no certificate provisioned" "$LOG" && [ ${#PUB} = 130 ] && ok "unprovisioned: HTTPS stays off and the device publishes its TLS public key" || bad "no TLS public key / unexpected HTTPS state"
TLSD=$(mktemp -d)
if python3 tools/mctls-provision.py --ca-dir "$TLSD/ca" --pub "$PUB" --name heqk.local --ip 127.0.0.1 \
     --permit-dns heqk.local --permit-ip 127.0.0.0/255.0.0.0 --permit-ip 10.0.0.0/255.0.0.0 --out "$TLSD/MCTLS.CRT" >/dev/null; then
  ok "owner CA certified the device key (CA is name-constrained; its private key never touches the device)"
else bad "provisioning failed"; fi
# The CA cannot certify other names: a leaf for evil.example signed by it must fail verification.
openssl ecparam -name prime256v1 -genkey -noout -out "$TLSD/evil.key" 2>/dev/null
openssl req -new -key "$TLSD/evil.key" -subj /CN=evil.example -out "$TLSD/evil.csr" 2>/dev/null
printf 'subjectAltName=DNS:evil.example\n' > "$TLSD/evil.ext"
openssl x509 -req -in "$TLSD/evil.csr" -CA "$TLSD/ca/ca.pem" -CAkey "$TLSD/ca/ca.key" -CAcreateserial -days 2 -extfile "$TLSD/evil.ext" -out "$TLSD/evil.pem" 2>/dev/null
openssl verify -CAfile "$TLSD/ca/ca.pem" "$TLSD/evil.pem" 2>&1 | grep -q "permitted subtree violation" && ok "name constraints: the owner CA cannot mint a certificate for another site" || bad "name constraints not enforced"
kill "$QPID" 2>/dev/null; wait "$QPID" 2>/dev/null
# second boot: same image, the boot disk now carries MCTLS.CRT
PART=$(mktemp); dd if="$DISK" of="$PART" bs=512 skip=2048 count=129024 status=none
mcopy -i "$PART" "$TLSD/MCTLS.CRT" ::MCTLS.CRT && dd if="$PART" of="$DISK" bs=512 seek=2048 conv=notrunc status=none; rm -f "$PART"
LOG2=$(mktemp /tmp/mc-e2e-qemu-tls.XXXX.log); HTTPS=$HTTPS_PORT; BS="https://heqk.local:$HTTPS"
qemu-system-aarch64 -M virt -cpu cortex-a76 -smp 2 -m 512M -nographic -serial mon:stdio -semihosting \
  -global virtio-mmio.force-legacy=false \
  -netdev user,id=n0,hostfwd=tcp:$HOST:$HTTP-:80,hostfwd=tcp:$HOST:$HTTPS-:443,hostfwd=tcp:$HOST:$P4444-:4444 \
  -device virtio-net-device,netdev=n0 \
  -drive file="$DISK",format=raw,if=none,id=hd0 -device virtio-blk-device,drive=hd0 -kernel "$KERNEL" >"$LOG2" 2>&1 &
QPID=$!
for _ in $(seq 1 180); do grep -qa "\[MC\] heqk Mission Control serving on http://10.0.2.15" "$LOG2" && break; sleep 1; done
C=(--cacert "$TLSD/ca/ca.pem" --resolve "heqk.local:$HTTPS:$HOST" -sS -m 30)
grep -qa "HTTPS ready on :443" "$LOG2" && ok "device loaded MCTLS.CRT: HTTPS ready on :443 (EL0 TLS server)" || bad "HTTPS not ready after provisioning"
HS=$(curl "${C[@]}" "$BS/api/health")
[ "$(echo "$HS" | jget "d['substrate']")" = heqk ] && ok "https://heqk.local/api/health answered with the certificate verified against the owner CA" || bad "https health: $HS"
SC=$(echo | timeout 30 openssl s_client -connect "$HOST:$HTTPS" -servername heqk.local -CAfile "$TLSD/ca/ca.pem" 2>/dev/null)
echo "$SC" | grep -q "TLSv1.3, Cipher is TLS_CHACHA20_POLY1305_SHA256" && echo "$SC" | grep -q "Server Temp Key: X25519" \
  && echo "$SC" | grep -q "Verify return code: 0" && ok "negotiated TLS 1.3 / CHACHA20_POLY1305 / X25519 / ECDSA, chain verified" || bad "unexpected TLS parameters"
RD=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -m 10 -H "Host: heqk.local:$HTTP" "$B/detect/feed?x=1")
PR=$(curl -s -m 5 -o /dev/null -w '%{http_code} %{redirect_url}' --data "token=not-the-key" "$B/api/login"); [ "$PR" = "403 " ] && ok "plain :80 refuses a sign-in form (403, no redirect that would send it on)" || bad "POST on plain :80: $PR"
[ "$RD" = "308 https://heqk.local/detect/feed?x=1" ] && ok "plain :80 now only redirects to https (308, path + query kept)" || bad "redirect: $RD"
JAR2=$(mktemp)
curl "${C[@]}" -o /dev/null -D "$TLSD/h" --data-urlencode "token=$TOKEN" "$BS/api/login" -c "$JAR2"
grep -qi '^set-cookie: hq_session=.*HttpOnly.*Secure' "$TLSD/h" && ok "owner sign-in over https; the session cookie is HttpOnly + Secure" || bad "https login / Secure cookie"
for _ in 1 2 3; do curl -s -m 3 -o /dev/null "http://$HOST:$P4444/" 2>/dev/null; done
sleep 3
DT=$(curl "${C[@]}" -b "$JAR2" "$BS/api/detections?limit=20")
echo "$DT" | jget "any(x['rule_id']==1200001 for x in d['detections'])" | grep -q True && ok "attack during TLS service still dropped + detected, visible over https" || bad "detections over https: $DT"
echo | timeout 20 openssl s_client -connect "$HOST:$HTTPS" -servername heqk.local -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 2>&1 | grep -q "Cipher is (NONE)" \
  && ok "a client offering only AES-GCM is refused (one-suite policy)" || bad "AES-GCM-only client was not refused"
# A handshake flood is rate-limited (ADR 0051): 80 new sessions as fast as possible — some refused, none crash it.
FP=(); for _ in $(seq 1 80); do curl "${C[@]}" -o /dev/null -m 5 "$BS/api/health" 2>/dev/null & FP+=($!); done; wait "${FP[@]}" 2>/dev/null
# the device sheds the abandoned handshakes on its own timer: allow up to ~10 s, a hang is still a FAIL
for _ in 1 2 3 4 5; do sleep 2; HSF=$(curl "${C[@]}" "$BS/api/health"); [ -n "$HSF" ] && break; done
[ "$(echo "$HSF" | jget "d['substrate']")" = heqk ] && ok "after 80 simultaneous connections (most abandoned) HTTPS still serves — no slot left pinned" || bad "https after connection flood: $HSF"
KA=$(curl "${C[@]}" -v -o /dev/null -o /dev/null "$BS/api/health" "$BS/api/health" 2>&1)
echo "$KA" | grep -qi "Re-using existing connection" && ok "keep-alive: two https requests share one connection (one TLS handshake)" || bad "https keep-alive not reused"
head -c 3000 /dev/urandom | timeout 10 nc -q 2 "$HOST" "$HTTPS" >/dev/null 2>&1
HS2=$(curl "${C[@]}" "$BS/api/health")
[ "$(echo "$HS2" | jget "d['substrate']")" = heqk ] && ok "garbage on :443 fails that connection only — HTTPS keeps serving" || bad "https after garbage: $HS2"
# Every slot held by an idle keep-alive session: a 9th client is SERVED (the least recently used idle session gets
# close_notify + FIN for it), never refused — a RST there failed a browser's subresource (CI g3 2026-11-12).
SLOTX=$(python3 -I - "$HTTPS" "$TLSD/ca/ca.pem" <<'PY' 2>&1
import socket, ssl, sys, time
ctx = ssl.create_default_context(cafile=sys.argv[2])
def get():
    t = ctx.wrap_socket(socket.create_connection(("127.0.0.1", int(sys.argv[1])), 20), server_hostname="heqk.local")
    t.settimeout(20)
    t.sendall(b"GET /api/health HTTP/1.1\r\nHost: heqk.local\r\n\r\n")
    d = b""
    while b"\r\n\r\n" not in d:
        d += t.recv(4096)
    h, b = d.split(b"\r\n\r\n", 1)
    n = int([l.split(b":")[1] for l in h.split(b"\r\n") if l.lower().startswith(b"content-length")][0])
    while len(b) < n:
        b += t.recv(4096)
    assert h.startswith(b"HTTP/1.1 200") and b"keep-alive" in h.lower(), h[:80]
    return t
idle = [get() for _ in range(8)]
time.sleep(1.5)
t0 = time.time(); get(); dt = time.time() - t0
eof = 0
for t in idle:
    t.settimeout(0.5)
    try:
        eof += t.recv(1) == b""  # close_notify + FIN: a clean end, not a reset
    except socket.timeout:
        pass
print(f"ninth={dt:.2f}s idle_closed_cleanly={eof}")
PY
)
grep -Eq "^ninth=[0-4]\.[0-9]+s idle_closed_cleanly=[1-8]$" <<<"$SLOTX" && ok "all 8 HTTPS slots idle on keep-alive: a 9th client is served, not refused — an idle session ended cleanly for it (close_notify + FIN): $SLOTX" || bad "9th https client with every slot idle: $SLOTX"
if [ "$BROWSER" = ran ]; then
  SPKI=$(openssl x509 -in <(dd if="$TLSD/MCTLS.CRT" bs=1 skip=12 count=$(python3 -I -c "import struct,sys;print(struct.unpack('<H',open(sys.argv[1],'rb').read()[10:12])[0])" "$TLSD/MCTLS.CRT") status=none) -inform DER -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64)
  # Regression (CI g3 2026-11-12): right after the stress above, signed-in browsers go Home (SSE open) -> Detect
  # and every Detect API call must answer within 5 s, 6 times over. The device used to answer a SYN with RST
  # while its 8 HTTPS slots were still draining Home's cancelled connections; Chromium failed that module
  # script and the Detect page never made its API calls (60 s "no response"). tools/mc-e2e-tls-soak.sh loops it.
  TSO=$(cd tools/mc-e2e && REPS=3 INNER=2 STALL_MS=5000 MC_E2E_SPKI="$SPKI" node tls-stall.mjs "https://heqk.local:$HTTPS" "$TOKEN" 2>&1)
  grep -a "rep \|requests failed" <<<"$TSO" | sed 's/^/  /'
  grep -aq '^TLS-STALL .* stalls=0 ' <<<"$TSO" && ok "after the TLS stress a signed-in browser's Home -> Detect API calls answer within 5 s, every time: $(grep -a '^TLS-STALL' <<<"$TSO")" || bad "https keep-alive stall: $(grep -a '^TLS-STALL' <<<"$TSO" || tail -3 <<<"$TSO")"
  (cd tools/mc-e2e && MC_E2E_SHOTS="$RUN" MC_E2E_SPKI="$SPKI" node ui-check.mjs "https://heqk.local:$HTTPS" "$TOKEN") && ok "browser: the UI over https (pinned to the device key) rendered live heqk data" || bad "browser over https failed"
  # ADR 0095 (bench `apps`): a program that the owner installs, and its page in a real browser
  case ",$FEATX," in *,apps,*)
    APK=$(ls -t target/mc/aarch64-unknown-none-softfloat/debug/build/kernel-*/out/app/keep.hqw 2>/dev/null | head -1)
    if [ -s "${APK:-/nonexistent}" ]; then
      (cd tools/mc-e2e && MC_E2E_SHOTS="$RUN" MC_E2E_SPKI="$SPKI" node apps-check.mjs "https://heqk.local:$HTTPS" "$TOKEN" "$OLDPWD/$APK") && ok "browser: an installed program shows its page inside Mission Control and is a stranger there (ADR 0095)" || bad "installed program in the browser"
    else bad "installed programs: no signed test package in this build (HEQK_KEYDIR)"; fi ;;
  esac
fi
# ADR 0092 step 1, last because the guesser shares this test's address (its own sign-ins are slowed for a minute).
R152="sum(1 for x in d['detections'] if x['rule_id']==1200152)"
N0=$(curl "${C[@]}" -b "$JAR2" "$BS/api/detections?limit=256" | jget "$R152")
for _ in $(seq 1 14); do curl "${C[@]}" -o /dev/null -d 'token=WRONG-KEY-0000000' "$BS/api/login"; done
sleep 1
N1=$(curl "${C[@]}" -b "$JAR2" "$BS/api/detections?limit=256" | jget "$R152")
[ "$N0/$N1" = 0/1 ] && ok "all the use before raised no owner-key finding; 14 wrong keys raised exactly one (rule 152)" || bad "owner-key findings before/after guessing: $N0/$N1 (expected 0/1)"
AC=$(curl "${C[@]}" -b "$JAR2" "$BS/api/access?limit=128")
# (five a minute, and the minute began with the last sign-in of this address: if it ends between two of the 14, up to four come on top)
[ "$(echo "$AC" | jget "(lambda r, s: 5 <= r <= 9 and r + s == 14 and d['findings'] == 1)(d['totals']['key_refused'], d['totals']['slowed_down'])")" = True ] \
  && [ "$(echo "$AC" | jget "any(r['what']=='signed_in' and r['user']=='owner' and r['src_ip'] and r['first']>1.7e9 and r['count']>=1 for r in d['rows']) and any(s['reads']>0 for s in d['sessions'])")" = True ] \
  && ! grep -q "$TOKEN\|WRONG-KEY" <<<"$AC" && ok "GET /api/access: 14 wrong keys, at most five a minute looked at ($(echo "$AC" | jget "(d['totals']['key_refused'], d['totals']['slowed_down'])")); who, from where, when and how many; never a key" || bad "access record: $(head -c 700 <<<"$AC")"
sleep 11
TH=$(tr -d '\r' < "$LOG2" | grep -a "MC-TLS hb" | tail -1)
echo "        $TH"
echo "$TH" | grep -q "timeouts=0 faults=0" && echo "$TH" | grep -Eq "handshakes=[1-9]" && ok "TLS server: handshakes counted, no watchdog timeout, no EL0 fault" || bad "TLS server counters: $TH"
TS=$(tr -d '\r' < "$LOG2" | grep -a "MC-TLS slots" | tail -1)
echo "        $TS"
echo "$TS" | grep -Eq "slots\] (L ){8}" && ok "every HTTPS slot back in Listen after the flood" || bad "HTTPS slots not recycled: $TS"
if [ "$BROWSER" = ran ]; then
  echo "$TH" | grep -Eq "pq_hybrid=[1-9]" && ok "the browser negotiated hybrid post-quantum X25519MLKEM768 with the device" || bad "no X25519MLKEM768 handshake from the browser: $TH"
fi
LOG="$LOG2"; rm -rf "$TLSD" "$JAR2"

echo
if [ "$FAILS" != 0 ]; then echo "MC-E2E: FAIL ($FAILS)"
elif [ "$BROWSER" = ran ]; then echo "MC-E2E: PASS — attack → heqk IPS → evidence → heqk API → Mission Control UI in a real browser, no Linux in the device path"
else echo "MC-E2E: API LEG PASS, BROWSER LEG SKIPPED — the UI rendering was NOT verified"; fi
if [ "${MC_E2E_KEEP:-0}" = 1 ]; then
  ( umask 077; echo "$TOKEN" > /tmp/mc-e2e-owner-key )
  echo "VM left running (pid $QPID): open $B — owner key in /tmp/mc-e2e-owner-key (mode 600)"
fi
exit "$FAILS"
