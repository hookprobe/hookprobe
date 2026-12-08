# The planner route on the CM5: the incident view's explanation by the device's own model (G3), 2026-12-08

**Asked by:** the Conductor's planner contract (sync note 2026-12-08 05:17Z) and the explain card in mission-control
(#2170: the page sends `X-HQ-CSRF` with the session cookie; only `"error": "not_configured"` takes the button away).

**What the image does (bench feature `planner` = `apmodel` + the route):**
- The access point image loads the device's model in place on worker core 1 and runs the KR-11 job at boot. Then it
  keeps the harness and the node, and the AP loop goes IDLE instead of OVER.
- `GET /api/planner/status` returns `configured: true` once the model is ready. Before that it is `false`, with a
  message.
- `POST /api/planner/incidents/:id/explain` needs the page's origin and `X-HQ-CSRF` (else 403) and passes the action
  rate limit (else 429). It takes the incident's newest detection and answers in one of four ways:
  - a new incident with the model free: one Conductor job (`jobissue::issue`, the explainer gate, the incident's rule,
    up to 64 live flows from NAT, a fresh 32-byte session binding), answered with `{"pending":true}`;
  - an incident already explained in this boot: its object again, with no second job;
  - another incident while a job runs: 503 `busy`;
  - an unknown incident: 404.
- `GET` on the same path returns the object, `{"pending":true}`, 503 with a code, or 404.
- The 503 codes are `busy`, `loading` (model not in place yet), `not_configured` (no model in this boot) and `failed`
  (the job ended without an object).
- The fixed table has four slots; the oldest finished slot takes a new incident.
- Every job runs inside `heap::job_scope` (the 256 KiB job arena of #2164). The bump heap does not grow job after job.

**Image:** `pln3` = `wpa3,emmchs,gem-async-tx,smp,conring,idle-deep,ctl-kick-fast,planner`, 5,237,592 B
(HBoot slot 5,242,880 B). It is a bench image: it never commits, stays up 1,200 s after the model is ready, then goes
back to the previous slot.

## Metal (pln3, 16:53–16:55 local; client on the build host over the management VLAN)

```
status: 200 {"configured": true, "endpoint": "device", "model": "the device's own model", "message": null}
POST without origin/CSRF: 403 {"error": "refused", ...}
POST 1 (inc:heqk:10.99.0.10): 200 {"pending": true}
POST 2 (inc:heqk:100.64.0.77) while 1 runs: 503 {"error": "busy", ...}
GET inc:heqk:10.99.0.10 after 50 s: 200 {"answer": "This is likely a malicious activity involving a backdoor port (31337) ...",
    "explanation": {"why": "Verdict: suspicious (decided by the device's rule; the model said malicious). Severity: high.
    Next step: isolate_review. Evidence: F1. Concerns: H1, R1.", "confidence": 95, "model": "heqk-engine::00b1d48869710cab"}, ...}
POST 1 again (done): 200, the same object, no job
POST 2 after 1 ended: 200 {"pending": true}
GET inc:heqk:100.64.0.77 after 60 s: 200 {"answer": "This is likely a broadcast storm attack ...", ...}
GET unknown incident: 404 {"error": "not_found", ...}
```
Serial, the three jobs of the boot (the boot job, then the two presses):
```
[PLANNER] job at boot ended; the job arena: 0 B in use, 0 live, the most it held 30994 B, started again 1 times; the bump heap 0 B
[PLANNER] a job for inc:heqk:10.99.0.10 (rule 3, 3 live flows seen): 343 B, the node on worker core 1
[AP-JOIN] PASS ... Finished Some((1, 4, 2, 2)) ...
[PLANNER] job for an incident ended; the job arena: 0 B in use, 0 live, the most it held 30994 B, started again 2 times; the bump heap 0 B
[PLANNER] a job for inc:heqk:100.64.0.77 (rule 112, 3 live flows seen): 323 B, the node on worker core 1
[PLANNER] job for an incident ended; the job arena: 0 B in use, 0 live, the most it held 30994 B, started again 3 times; the bump heap 0 B
```
Each job's signed FINAL was verified by the harness; the node's replay record went up by one per job.

## Defects found on the way (both fixed on this branch)
1. **The hold.** In `pln2`, the first incident job's end set the bench hold to "over", and the image rebooted right
   after answering (`[OTA] this bench image never commits (bench-nocommit): its hold is over`). Now, once the owner's
   hold has begun, a job's end leaves it alone.
2. **The `busy` code.** It was `unavailable`; the page treats only `not_configured` as "no model" (#2170).

**Not reproduced:** in `pln1` and `pln2` the build host lost its route to the device (`EHOSTUNREACH`, about 53 s to
115 s into the job). The device's management counters kept rising, but its ARP answers did not. In `pln3` the client
logged the neighbour entry on every poll: it stayed REACHABLE for the whole run and no request failed. On main
(`band1`) the device answers a unicast ARP probe (STALE → REACHABLE). This is open: watch the next planner runs.

**Model quality (for the Conductor, not the kernel):** the second answer says port 0 traffic "is commonly associated
with NTP", which is wrong. The verdict line is the device rule's, as designed.

**Logs:** `~/heqk-metal-logs/20261208-planner/` (`planner-client.txt`, `serial.txt`).
