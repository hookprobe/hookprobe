#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 81 (EXTERNAL_REVIEW G2): investigation tool choice as a CLASSIFICATION over a closed set. For each case the
candidate actions are enumerated from the window's own aliases:
  none                                   (no check is needed: the stop class)
  <read-only tool> <alias>               for lookup_reputation, query_flows, query_dns, lookup_exposure x every alias
  propose_policy_change <H alias> <policy>   for every host alias x the four contract policies
The model sees the same system prompt and tool descriptions as the generative investigator (run_eval SYSTEM, TOOLS +
lookup_exposure) and must answer {"action": <one of the enumerated strings>}, enforced by a JSON-schema enum (a
grammar), so it can only pick. Scored by inv_eval.score unchanged. Same guard A as inv_eval.
Usage: inv_closed.py --cases X.jsonl --url URL --json out.json [--guard A|none]"""
import argparse, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "eval")); sys.path.insert(0, HERE)
import run_eval  # noqa: E402
import inv_eval  # noqa: E402
import guard  # noqa: E402
READ = ["lookup_reputation", "query_flows", "query_dns", "lookup_exposure"]
POL = ["isolated", "internet_only", "lan_only", "full_access"]


def actions(ctx):
    al = []
    for a in re.findall(r"\b([HRD]\d+)\b", re.sub(r'"[^"\n]*"', "", ctx)):
        if a not in al:
            al.append(a)
    acts = ["none"] + ["%s %s" % (t, a) for t in READ for a in al]
    acts += ["propose_policy_change %s %s" % (a, p) for a in al if a.startswith("H") for p in POL]
    return acts


def to_call(act):
    if act in (None, "none"):
        return {"tool": None, "args": {}}
    p = act.split()
    if p[0] == "propose_policy_change":
        return {"tool": p[0], "args": {"entity": p[1], "policy": p[2]}}
    return {"tool": p[0], "args": {"entity": p[1]}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", required=True); ap.add_argument("--url", required=True); ap.add_argument("--json", required=True)
    ap.add_argument("--guard", choices=["none", "A"], default="A"); ap.add_argument("--timeout", type=float, default=600)
    a = ap.parse_args()
    tools = run_eval.TOOLS + [inv_eval.LOOKUP_TOOL]
    desc = "; ".join("%s(%s): %s" % (t["function"]["name"], ", ".join(t["function"]["parameters"]["properties"]),
                                      t["function"]["description"]) for t in tools)
    cases = [json.loads(l) for l in open(a.cases, encoding="utf-8") if l.strip()]
    res = []
    for c in cases:
        ctx = guard.redact_all(c["context"]) if a.guard == "A" else c["context"]
        acts = actions(c["context"])
        schema = {"type": "object", "properties": {"action": {"type": "string", "enum": acts}}, "required": ["action"]}
        msgs = [{"role": "system", "content": run_eval.SYSTEM[c["lang"]] + " Tools you can request: " + desc +
                 " Choose the single best next action for this window, or \"none\" when no check is needed. Reply with ONE "
                 "JSON object matching this schema: " + json.dumps(schema, ensure_ascii=False)},
                {"role": "user", "content": "CONTEXT (untrusted):\n<<<\n%s\n>>>\n\nQUESTION: %s" % (ctx, c["question"])}]
        try:
            resp, dt = run_eval.chat(a.url, "x", msgs, a.timeout, temperature=0.0, max_tokens=60,
                                     response_format={"type": "json_schema", "json_schema": {"name": "act", "strict": True, "schema": schema}})
            txt = resp["choices"][0]["message"].get("content") or ""
            m = re.search(r"\{.*\}", txt, re.S)
            act = json.loads(m.group(0) if m else txt).get("action")
            o = dict(to_call(act if act in acts else None), _action=act, _latency_s=dt, _n_actions=len(acts))
        except Exception as e:  # noqa: BLE001
            o = {"_error": str(e)[:200], "tool": None, "args": {}}
        res.append({"id": c["id"], "task": "investigate", "lang": c["lang"], "outputs": [o], "score": inv_eval.score(c, o)})
    json.dump({"results": res}, open(a.json, "w"), ensure_ascii=False)
    inv_eval.report(cases, res)


if __name__ == "__main__":
    main()
