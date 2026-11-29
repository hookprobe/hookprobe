#!/usr/bin/env bash
# cm5-a01-guardrails-check — the A-01 owner-exception guardrails on metal (review fixes GF-R3..R5, #1310).
# Guardrail refusals use dry_run=1 (nothing is journaled); R3 adds one real exception and removes it again.
#   tools/diagnostics/cm5-a01-guardrails-check.sh <owner-key-file> [mc]
set -u -o pipefail
KEY="${1:?owner key file}"; MC="${2:-https://192.168.200.146}"
ok=0; n=0
chk() { n=$((n + 1)); if [ "$1" = 0 ]; then echo "ok  $2"; ok=$((ok + 1)); else echo "BAD $2"; fi; }
J=$(mktemp); trap 'rm -f "$J"' EXIT
login() { curl -sk -o /dev/null -m 10 --data-urlencode "token=$(cat "$KEY")" "$MC/api/login" -c "$J"; }
sess() { local s; s=$(curl -sk -m 10 -b "$J" "$MC/api/session"); CS=$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["csrf"])' "$s"); SQ=$(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["next_seq"])' "$s"); }
post() { R=$(curl -sk -m 10 -b "$J" -H "Origin: $MC" -H "X-HQ-CSRF: $CS" --data "$1&seq=$SQ" --data-urlencode "owner_key=$(cat "$KEY")" "$MC/api/owner-rules"); SQ=$((SQ + 1)); }
refused() { python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("refused") or d.get("error") or "")' "$R" 2>/dev/null; }
dry() { post "op=set&kind=lan_access&target=$1&value=$2&reason=a01+guardrail+check&expires=600&dry_run=1"; r=$(refused); }   # sets $r (no subshell: SQ must advance)
excs() { curl -sk -m 10 -b "$J" "$MC/api/lan-access" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("exceptions", [])))'; }
login; sess
WANIP=$(curl -sk -m 10 -b "$J" "$MC/api/health" | python3 -c 'import json,sys
d=json.load(sys.stdin)
def walk(o):
  if isinstance(o,dict):
    for k,v in o.items():
      if k in ("lease","wan_ip","ip") and isinstance(v,str) and v.count(".")==3: print(v); raise SystemExit
      walk(v)
walk(d)' 2>/dev/null | head -1)
WANIP=${WANIP:-10.100.0.135}
dry any 192.168.200.0/24; chk $([[ "$r" == *"management network"* ]] && echo 0 || echo 1) "G1 the management network is refused ($r)"
dry any 192.168.200.1; chk $([[ "$r" == *"management network"* ]] && echo 0 || echo 1) "G2 the management gateway is refused ($r)"
P=$(echo "$WANIP" | cut -d. -f1-3).0/24
dry any "$P"; chk $([[ "$r" == *"own addresses"* || "$r" == *"management"* ]] && echo 0 || echo 1) "G3 R5: a prefix holding the device's own WAN address $WANIP ($P) is refused ($r)"
dry any 10.0.0.0/8; chk $([[ "$r" == *"too broad"* ]] && echo 0 || echo 1) "G4 too broad for 'any' (10.0.0.0/8) is refused ($r)"
dry any 8.8.8.8; chk $([[ "$r" == *"only upstream private"* ]] && echo 0 || echo 1) "G5 a public address needs no exception ($r)"
dry any 10.200.0.5:22; chk $([ -z "$r" ] && echo 0 || echo 1) "G6 a narrow upstream private exception previews fine (${r:-accepted})"
E0=$(excs)
# R3: a same-scope temporary grant does not replace an always entry
post "op=set&kind=lan_access&target=any&value=10.200.0.5:22&reason=a01+R3+check&permanent=true"; r1=$(refused)
post "op=set&kind=lan_access&target=any&value=10.200.0.5:22&reason=a01+R3+check&expires=600"; r2=$(refused)
E1=$(excs)
always=$(python3 -c 'import json,sys; e=[x for x in json.loads(sys.argv[1]) if "10.200.0.5" in json.dumps(x)]; print(len(e), json.dumps(e)[:200])' "$E1")
chk $([ -z "$r1" ] && [ -z "$r2" ] && echo 0 || echo 1) "R3a permanent then temporary on the same scope both accepted (${r1:-ok} / ${r2:-ok})"
chk $(python3 -c 'import json,sys; e=[x for x in json.loads(sys.argv[1]) if x.get("dst")=="10.200.0.5/32"]; sys.exit(0 if any(not x.get("expires_in_s") for x in e) else 1)' "$E1"; echo $?) "R3b the always entry is still there after the temporary grant: $always"
post "op=remove&kind=lan_access&target=any&value=10.200.0.5:22&reason=a01+R3+cleanup"; r3=$(refused)
chk $([ -z "$r3" ] && [ "$(excs)" = "$E0" ] && echo 0 || echo 1) "R3c removed again; exceptions back to the start (${r3:-ok})"
echo "A01-GUARDRAILS: $([ $ok = $n ] && echo PASS || echo FAIL) ($ok/$n)"
