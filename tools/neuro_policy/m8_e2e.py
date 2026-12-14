#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 57 §4, API leg: the M8 journey against a booted heqk (m8_e2e.sh starts QEMU). The same compiler as Mission
Control (the doc 29 reference; the TS port equals it on the golden vectors) runs on the device's live rows; the
approval goes through the device's own ADR 0053 action path, signed in as the browser is.

  m8_e2e.py <base url> <owner token> <inject bind port> <qemu udp port> <host port for :4444> <run dir>
Prints one PASS/FAIL line per check and a final verdict line. Exit 0 only on PASS.
"""
import http.cookiejar, json, os, subprocess, sys, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from neuro_policy import hqprop as hq  # noqa: E402

B, TOKEN, BIND, QPORT, P4444, RUN = sys.argv[1:7]
R2 = hq.load_rules(os.path.join(HERE, "rules_v2.toml"))
SCANNER = "10.0.2.77"
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
fails, log = [], []


def ok(cond, name, detail=""):
    print("  %s  %s%s" % ("PASS" if cond else "FAIL", name, (": " + detail) if detail and not cond else ""))
    log.append({"check": name, "pass": bool(cond), "detail": detail})
    if not cond:
        fails.append(name)


def get(path):
    with op.open(B + path, timeout=10) as r:
        return json.load(r)


def post(path, fields):
    s = get("/api/session")
    body = urllib.parse.urlencode({**fields, "seq": str(s["next_seq"])}).encode()
    req = urllib.request.Request(B + path, data=body, headers={"Origin": B, "X-HQ-CSRF": s["csrf"]})
    try:
        with op.open(req, timeout=10) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return json.load(e)
        except Exception:
            return {"ok": False, "refused": "HTTP %d" % e.code}


def save(name, obj):
    json.dump(obj, open(os.path.join(RUN, name), "w"), indent=1)


def rows():
    d = get("/api/detections?limit=500")["detections"]
    v = get("/api/devices?limit=256")["devices"]
    return d, v


# sign in as the browser does (form POST, HttpOnly session cookie)
op.open(urllib.request.Request(B + "/api/login", data=urllib.parse.urlencode({"token": TOKEN}).encode()), timeout=10)
ok(any(c.name == "hq_session" for c in jar), "signed in with the owner key")
gw = get("/api/config").get("envelope", {}).get("device_id", "")
ok(len(gw) == 32, "device id read from /api/config", gw)

# E3 evidence: a signature hit from the management client (observe-only for the compiler)
for _ in range(3):
    try:
        urllib.request.urlopen("http://127.0.0.1:%s/" % P4444, timeout=2)
    except Exception:
        pass

# E1: a confirmed scan from a second host that never establishes
# two bursts a minute apart, timed so the second window is confirmed when the kernel's alert dedup re-arms
# (doc 57 §4a, run 3)
inj = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "m8_frames.py"), "scan2", BIND, QPORT, "0", SCANNER],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
meter, t0 = [], time.time()
while inj.poll() is None:                            # the kernel's own scan-meter view (read-only), for the record
    try:
        meter.append({"t": round(time.time() - t0, 1), "enforcement": get("/api/enforcement")})
    except Exception as e:
        meter.append({"t": round(time.time() - t0, 1), "error": str(e)})
    time.sleep(1)
save("enforcement-during-scan.json", meter)
print("  (injector: %s)" % inj.stdout.read().strip())
conf = []
for _ in range(20):
    d, v = rows()
    conf = [x for x in d if x.get("src_ip") == SCANNER and x.get("category") == "port_scan" and hq.det_class(x.get("rule_msg")) == "quarantine"]
    if conf:
        break
    time.sleep(1)
save("detections.json", d); save("devices.json", v)
ok(bool(conf), "E1 a port_scan detection from %s with class quarantine" % SCANNER,
   json.dumps([(x.get("category"), x.get("rule_msg")) for x in d if x.get("src_ip") == SCANNER]))

# E2 / E3: the compiler on live rows
props = hq.proposals_from_device(d, v, gw, R2)
save("proposals.json", props)
p = props.get(SCANNER)
ok(p is not None and (p["action"], p["target"], p["ttl_s"], p["reason_code"], p["rules_ver"]) ==
   ("hold_ip", "ip:" + SCANNER, 3600, "scan.confirmed.ip", 2), "E2 exactly the pre-registered proposal for the scanner",
   json.dumps(p))
ok(set(props) == {SCANNER}, "E2 no other proposal", json.dumps(sorted(props)))
sig = [x for x in d if x.get("src_ip") == "10.0.2.2" and x.get("category") == "signature"]
ok(bool(sig) and "10.0.2.2" not in props, "E3 the C2-4444 signature from 10.0.2.2 gives no proposal", "signature rows: %d" % len(sig))
PRE = list(fails)                                     # the pre-registered verdict is decided by E1-E3 + E4-E7 below
SUPP = False
if p is None:
    # Supplementary leg (doc 57 §4b, NOT the pre-registered test): today's kernel records no confirmed-scan
    # detection for this traffic (§4a), so add ONE synthetic confirmed row to the live rows and run the device half
    # (approval -> kernel checks -> TTL -> expiry -> audit) against the real device. Reported separately.
    SUPP = True
    synth = {"id": "det:synthetic:1", "ts": "%d.000" % int(time.time()), "category": "port_scan",
             "rule_msg": "Port scan (DROP, quarantine)", "src_ip": SCANNER}
    props = hq.proposals_from_device(d + [synth], v, gw, R2)
    save("proposals-supplementary.json", props)
    p = props.get(SCANNER)
    print("  --- supplementary leg (one synthetic confirmed detection; the device half is real) ---")
    ok(p is not None and p["action"] == "hold_ip" and p["reason_code"] == "scan.confirmed.ip", "S2 the compiler proposes hold_ip for the synthetic confirmed row", json.dumps(p))
    if p is None:
        save("checks.json", log)
        print("VERDICT: FAIL (pre-registered: %s; supplementary: no proposal)" % ", ".join(PRE))
        sys.exit(1)

# E7 guards (before approving)
for bad, name in ((lambda: hq.approval(p, 60, p["expires_at"] + 1), "E7 an approval after expires_at is refused"),
                  (lambda: hq.approval(p, p["ttl_s"] + 1, p["issued_at"]), "E7 a TTL longer than the rule's is refused")):
    try:
        bad()
        ok(False, name)
    except ValueError:
        ok(True, name)
mg = post("/api/actions", {"kind": "hold_ip", "target": "10.200.0.1", "ttl": "60", "reason": "m8 e2e management path"})
ok(not mg.get("ok") and "management" in str(mg.get("refused", "")), "E7 the kernel refuses a hold on the management path", json.dumps(mg))

# E4: the owner approves with the shortest TTL
body = hq.approval(p, 60, int(time.time()))
r = post("/api/actions", body)
t_ok = time.time()
a1 = get("/api/actions")
save("actions-after-approve.json", a1)
act = [x for x in a1["active"] if x["kind"] == "hold_ip" and x["target"] == SCANNER]
aud = [x for x in a1["audit"] if x.get("ok") and x.get("target") == SCANNER and str(x.get("reason", "")).startswith("hqprop1 %s r2" % p["prop_id"][:12])]
ok(r.get("ok") is True, "E4 the device accepted the approval", json.dumps(r))
ok(len(act) == 1 and 0 < act[0]["expires_in_s"] <= 60, "E4 an active hold_ip for %s, at most 60 s" % SCANNER, json.dumps(act))
ok(len(aud) == 1, "E4 the audit row carries the provenance '%s'" % body["reason"], json.dumps(a1["audit"][:3]))

# E5: in force, counting down
time.sleep(5)
a2 = [x for x in get("/api/actions")["active"] if x["kind"] == "hold_ip" and x["target"] == SCANNER]
ok(bool(act) and len(a2) == 1 and a2[0]["expires_in_s"] < act[0]["expires_in_s"], "E5 the hold is in force and counting down",
   json.dumps([act, a2]))

# E6: it ends by itself
time.sleep(max(0, 70 - (time.time() - t_ok)))
a3 = get("/api/actions")
save("actions-after-expiry.json", a3)
ok(not any(x["target"] == SCANNER for x in a3["active"]), "E6 no active action for %s after 70 s" % SCANNER, json.dumps(a3["active"]))
ok(any(x.get("target") == SCANNER and str(x.get("reason", "")).startswith("hqprop1") for x in a3["audit"]), "E6 the audit row remains")

save("checks.json", log)
if SUPP:
    rest = [f for f in fails if f not in PRE]
    print("VERDICT: FAIL (pre-registered: %s)" % ", ".join(PRE))
    print("SUPPLEMENTARY (device half, synthetic evidence): %s" % ("PASS" if not rest else "FAIL (" + ", ".join(rest) + ")"))
    sys.exit(1)
print("VERDICT: %s" % ("PASS" if not fails else "FAIL (" + ", ".join(fails) + ")"))
sys.exit(0 if not fails else 1)
