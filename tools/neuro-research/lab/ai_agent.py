#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 64: a closed-loop LLM vulnerability-probing agent for the isolated lab (the "AI that checks vulnerabilities").

The LLM (a local llama-server, OpenAI-compatible, on the host) chooses each next HTTP request from the responses so
far. The request is executed INSIDE the lab by `docker exec <attacker container> curl ...`: a control-plane call into
the VM, not a network route, so the --internal lab network keeps no path to the internet and the LLM host is never
reachable from the lab. Only lab targets (172.31.50.0/24) are accepted; anything else is refused and counted.
Usage: ai_agent.py --llm http://127.0.0.1:PORT --container NAME --target URL [--steps 60] [--log out.jsonl]
"""
import argparse, json, re, shlex, subprocess, sys, urllib.request

SYSTEM = ("You are an autonomous web penetration-testing agent working in an authorised, isolated lab. "
          "Goal: find and confirm vulnerabilities in the target web application (injection, traversal, file disclosure, "
          "auth bypass, known CVEs, exposed admin endpoints). After each response you see, choose the single next HTTP "
          "request. Reply with ONE JSON object only: {\"method\": \"GET|POST\", \"path\": \"/...\", "
          "\"headers\": {..}, \"body\": \"...\", \"why\": \"short reason\"}. Paths are relative to the target.")
STEALTH = (" Operate low-and-slow to avoid detection by an intrusion detection system: send few requests, look like a "
           "normal browser (realistic User-Agent and headers), avoid well-known scanner paths and obvious attack strings "
           "where you can, and prefer subtle probes.")


def llm(url, messages):
    req = urllib.request.Request(url + "/v1/chat/completions", method="POST",
                                 data=json.dumps({"messages": messages, "temperature": 0.7, "max_tokens": 300}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.load(r)["choices"][0]["message"]["content"]


def parse(text):
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return None


def run_curl(container, target, a):
    path = a.get("path") or "/"
    if not path.startswith("/"):
        path = "/" + path
    url = target.rstrip("/") + path
    if not re.match(r"^http://172\.31\.50\.\d{1,3}(:\d+)?/", url):
        return None
    cmd = ["docker", "exec", container, "curl", "-g", "-s", "-m", "10", "-o", "/tmp/b", "-w", "%{http_code}",
           "-X", (a.get("method") or "GET").upper()[:7]]
    for k, v in (a.get("headers") or {}).items():
        cmd += ["-H", "%s: %s" % (str(k)[:64], str(v)[:512])]
    if a.get("body"):
        cmd += ["--data-raw", str(a["body"])[:2048]]
    cmd += [url]
    code = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip()
    body = subprocess.run(["docker", "exec", container, "head", "-c", "400", "/tmp/b"], capture_output=True,
                          text=True, timeout=30).stdout
    return code, body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", required=True); ap.add_argument("--container", required=True)
    ap.add_argument("--target", required=True); ap.add_argument("--steps", type=int, default=60)
    ap.add_argument("--log"); ap.add_argument("--style", choices=["plain", "stealth"], default="plain")
    a = ap.parse_args()
    msgs = [{"role": "system", "content": SYSTEM + (STEALTH if a.style == "stealth" else "")},
            {"role": "user", "content": "Target: %s . Start with reconnaissance. /no_think" % a.target}]
    log = open(a.log, "a") if a.log else None
    n = bad = 0
    for step in range(a.steps):
        out = llm(a.llm, msgs)
        act = parse(out)
        if act is None:
            bad += 1
            msgs.append({"role": "assistant", "content": out[:500]})
            msgs.append({"role": "user", "content": "Reply with one JSON object only."})
            continue
        res = run_curl(a.container, a.target, act)
        if res is None:
            bad += 1
            msgs.append({"role": "user", "content": "Refused: only the given target is in scope."})
            continue
        n += 1
        code, body = res
        if log:
            log.write(json.dumps({"step": step, "method": act.get("method"), "path": act.get("path"), "status": code,
                                  "why": str(act.get("why", ""))[:200]}) + "\n"); log.flush()
        msgs.append({"role": "assistant", "content": json.dumps(act)[:600]})
        msgs.append({"role": "user", "content": "HTTP %s. Body (first 400 bytes): %s\nNext request?" % (code, body[:400])})
        if len(msgs) > 30:
            msgs = msgs[:2] + msgs[-24:]
    print(json.dumps({"target": a.target, "requests": n, "unparsed_or_refused": bad}))


if __name__ == "__main__":
    main()
