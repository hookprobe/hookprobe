#!/usr/bin/env bash
# cm5-det02-check — release item DET-02 on metal: rule-pack reloads do not grow the kernel heap (a bump allocator
# that never frees, so any per-reload allocation would be a leak), and the active rule set stays the same.
# Re-uploads the bench image's own rules (docs/design/bench-task26/rules-bench.txt) at increasing generations,
# signed with the bench operator key, so detection is unchanged before and after. Reads `heap_used` and
# `rules_active` from /api/health (heap_used: kernel field added with this check).
#   tools/diagnostics/cm5-det02-check.sh <owner-key-file> [reloads] [mc]
set -u -o pipefail
KEY="${1:?owner key file}"; N="${2:-20}"; MC="${3:-https://192.168.200.146}"
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
UP="python3 -I $ROOT/os/kernel/tools/hq-upload.py"
SIGN_KEY="${SIGN_KEY:-$HOME/heqk-owner-ca/bench-owner.key}"; POLICY_KEY="${POLICY_KEY:-$HOME/heqk-owner-ca/policy.key}"
RULES="$ROOT/docs/design/bench-task26/rules-bench.txt"
ok=0; n=0
chk() { n=$((n + 1)); if [ "$1" = 0 ]; then echo "ok  $2"; ok=$((ok + 1)); else echo "BAD $2"; fi; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
J="$T/jar"; curl -sk -o /dev/null -m 10 --data-urlencode "token=$(cat "$KEY")" "$MC/api/login" -c "$J"
# a fresh session per read: every upload opens its own session and the oldest ones are evicted
health() { curl -sk -o /dev/null -m 10 --data-urlencode "token=$(cat "$KEY")" "$MC/api/login" -c "$J"; curl -sk -m 10 -b "$J" "$MC/api/health" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("heap_used","NA"), d.get("rules_active","NA"))'; }
gen() { $UP --mc "$MC" --owner-key-file "$KEY" --insecure --status 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print([t["generation"] for t in d["types"] if t["type"]=="rules"][0])'; }
python3 -I "$ROOT/os/kernel/tools/rulepack.py" compile "$RULES" "$T/RULES.BIN" >/dev/null || { echo "rulepack compile failed — stop"; exit 1; }
read H0 R0 < <(health); G0=$(gen)
[ "$H0" != NA ] || { echo "this image has no heap_used in /api/health — stop"; exit 1; }
echo "     before: heap_used=$H0 rules_active=$R0 rules generation=$G0"
# one warm-up reload (first-time paths may allocate once), then N measured reloads
fails=0; Hw=""
for k in $(seq 0 "$N"); do
  g=$((G0 + 1 + k))
  python3 -I "$ROOT/os/kernel/tools/policy-sign.py" sign-rules "$POLICY_KEY" "$T/RULES.BIN" "$g" "$T/RULES.SIG" >/dev/null
  r=$($UP --mc "$MC" --owner-key-file "$KEY" --insecure --sign-key "$SIGN_KEY" --type rules --sig "$T/RULES.SIG" --file "$T/RULES.BIN" 2>&1 | tail -1)
  echo "$r" | grep -q '"activated": true' || { fails=$((fails + 1)); echo "     reload gen $g: $(echo "$r" | cut -c1-120)"; }
  [ "$k" = 0 ] && read Hw Rw < <(health)
done
read H1 R1 < <(health); G1=$(gen)
echo "     after warm-up: heap_used=$Hw; after $N more reloads: heap_used=$H1 rules_active=$R1 generation=$G1"
chk $([ "$fails" = 0 ] && echo 0 || echo 1) "D1 all $((N + 1)) signed rule packs activated ($fails refused)"
chk $([ "$G1" = $((G0 + N + 1)) ] && echo 0 || echo 1) "D2 the rules generation advanced $G0 -> $G1"
chk $([ "$R1" = "$R0" ] && echo 0 || echo 1) "D3 the active rule set is unchanged ($R0 -> $R1 rules)"
chk $([ "$H1" = "$Hw" ] && echo 0 || echo 1) "D4 the kernel heap did not grow over $N reloads ($Hw -> $H1 bytes)"
echo "DET02: $([ $ok = $n ] && echo PASS || echo FAIL) ($ok/$n)"
