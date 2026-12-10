#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 100 collector (bench HTTP lens): store each closed UTC day's full line UNREAD, and its commitment.

Usage: httplens-doc100-collect.py <mc url> <owner key file> <store dir>

- GET /api/httplens/days: each kept day's volume part and the sha256 of its full line.
- For a closed day not yet stored: GET /api/httplens/day?d=YYYY-MM-DD (the full line, both parts), check that its
  sha256 equals the device's, append it to <store>/days.jsonl (mode 600) and "day<TAB>sha256" to
  <store>/commitments.tsv.
- Prints the volume part and the hash only. The alert fields are never parsed, printed or summarised (doc 100 §4.2):
  the line is handled as bytes, and the volume part shown is the device's own volume view.
Run it at least daily (the device keeps the last 8 closed days in memory).
"""
import hashlib, http.client, json, os, ssl, sys, urllib.parse

mc, keyf, store = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
u = urllib.parse.urlparse(mc)
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
jar = {}


def req(path, data=None):
    c = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=30)
    h = {"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())} if jar else {}
    c.request("POST" if data is not None else "GET", path, body=data, headers=h)
    r = c.getresponse(); b = r.read()
    for sc in r.headers.get_all("Set-Cookie") or []:
        kv = sc.split(";", 1)[0]
        if "=" in kv:
            k, v = kv.split("=", 1); jar[k.strip()] = v.strip()
    c.close()
    return r.status, b


os.makedirs(store, mode=0o700, exist_ok=True)
days_f, com_f = os.path.join(store, "days.jsonl"), os.path.join(store, "commitments.tsv")
done = set()
if os.path.exists(com_f):
    done = {ln.split("\t")[0] for ln in open(com_f) if "\t" in ln}
req("/api/login", urllib.parse.urlencode({"token": open(keyf).read().strip()}).encode())
st, b = req("/api/httplens/days")
if st != 200:
    sys.exit(f"days: HTTP {st}")
view = json.loads(b)
for d in view.get("days", []):
    vol, sha = d["volume"], d["sha256"]
    day = vol["day"]
    if day in done:
        continue
    st, line = req(f"/api/httplens/day?d={day}")
    if st != 200:
        print(f"{day}: full line HTTP {st} (not stored)"); continue
    line = line.rstrip(b"\n")
    got = hashlib.sha256(line).hexdigest()
    if got != sha:
        print(f"{day}: STOP the full line's sha256 {got} is not the device's {sha} (not stored)"); continue
    fd = os.open(days_f, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.write(fd, line + b"\n"); os.close(fd)
    with open(com_f, "a") as f:
        f.write(f"{day}\t{sha}\n")
    print(f"stored {day}\t{sha}\tvolume {json.dumps(vol, sort_keys=True)}")
t = view.get("today")
print("today so far (volume):", json.dumps(t, sort_keys=True) if t else "no UTC day yet (wall clock not set)")
