#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 67 §9: ftFg Q4_K_M through doc 59's explainer gate with the answer bound at 320 instead of 700.
# One session, one server: 700 (same-session comparator) then 320. Blind v6 is spent: a further, disclosed look.
# Refuses to run unless every input matches its pin in doc 67 §9.
# Usage: bound320_run.sh <out dir>
set -uo pipefail
OUT=$1; T="$(cd "$(dirname "$0")" && pwd)"; DOC="$T/../../docs/research/neuro/67_ON_DEVICE_EXPLANATION_TIME.md"
N=~/.cache/hookprobe-neuro; L=$N/w/llamacpp/llama-b12477; G=$N/q4/run1/q/ftFg-q4_k_m.gguf
B6=$T/eval/blind6/blind_cases.jsonl; BASE=$N/q4/run1/base17g-AE.json
mkdir -p "$OUT"; cd "$OUT" || exit 2
pin() { h=$(shasum -a 256 "$1" | awk '{print $1}'); grep -q "${h:0:16}" "$DOC" || { echo "PIN MISMATCH: $1 ($h). Stop."; exit 2; }; echo "  pinned: $(basename "$1") ${h:0:16}"; }
echo "[$(date '+%F %T')] inputs"
for f in "$B6" "$G" "$BASE" "$L/llama-server" "$T/eval/run_eval.py" "$T/guard_offline.py" "$T/blind3_gate.py" "$T/q4_noninf.py" "$T/t1_compare.py"; do pin "$f"; done
port=18992
"$L/llama-server" -m "$G" --port $port -c 8192 -np 1 -ngl 99 --reasoning off --no-webui > srv.log 2>&1 & sp=$!
for _ in $(seq 1 180); do curl -sf http://127.0.0.1:$port/health >/dev/null && break; sleep 1; done
curl -sf http://127.0.0.1:$port/health >/dev/null || { echo "server did not start"; kill $sp; exit 4; }
for mt in 700 320; do
  python3 -I "$T/eval/run_eval.py" --backend openai --url http://127.0.0.1:$port/v1 --model x --mode closed --guard A \
    --cases "$B6" --max-tokens $mt --workers 1 --json "mt$mt-A.json" > "mt$mt-A.txt" 2>&1
  python3 -I "$T/guard_offline.py" "$B6" "mt$mt-A.json" "mt$mt-AE.json" > /dev/null
  echo "[$(date '+%T')] max-tokens $mt done"
done
kill $sp 2>/dev/null; wait $sp 2>/dev/null
echo; echo "===== GATES ====="
for mt in 700 320; do echo "--- G1 at $mt (doc 25 §C vs base17g-AE, doc 59 run)"; python3 -I "$T/blind3_gate.py" "$B6" "$BASE" "mt$mt-AE.json" | sed "s/ftDg/ftFg-q4km-$mt/g"; done
echo "--- G2 (320 vs the same-session 700)"; python3 -I "$T/q4_noninf.py" explain "$B6" mt700-AE.json mt320-AE.json
echo "--- identity and lengths per task (reported)"
python3 -I - "$B6" mt700-A.json mt320-A.json <<'PY'
import json, sys, collections
cases = {json.loads(l)["id"]: json.loads(l) for l in open(sys.argv[1]) if l.strip()}
def load(p):
    d = json.load(open(p)); d = d["results"] if isinstance(d, dict) else d
    return {r["id"]: r["outputs"][0] for r in d}
a, b = load(sys.argv[2]), load(sys.argv[3])
st = collections.defaultdict(lambda: [0, 0, 0, 0])
for i in a:
    t = cases[i]["task"]; s = st[t]
    ta, tb = ({k: v for k, v in o.items() if not k.startswith("_")} for o in (a[i], b[i]))
    s[0] += 1; s[1] += ta == tb; s[2] = max(s[2], a[i]["_usage"]["completion_tokens"]); s[3] += b[i]["_usage"]["completion_tokens"] >= 320
for t, (n, same, mx, cut) in sorted(st.items()):
    print("%-10s cases %3d  identical %3d  longest@700 %3d  reached 320 %3d" % (t, n, same, mx, cut))
PY
echo "[$(date '+%F %T')] BOUND320 DONE"
