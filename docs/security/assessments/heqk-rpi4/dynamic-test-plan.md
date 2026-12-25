# Proposed dynamic test plan (needs approval)

**Nothing on this page has run.** Each row needs the operator's approval, and CM5 rows also need a
window agreed with the kernel session. No CM5 row may run during the REL-06 thermal run
(until about 2026-12-25 21:45Z).

**Rules for every row:**
- Low rate; no stress, fuzzing, crash induction or exhaustion against the live target.
- No 802.11 transmission beyond normal association.
- No relay, rpiboot, flash or reboot by this assessment.
- Captures are bounded and filtered to the target.
- Results are recorded as PASS / FAIL / INCONCLUSIVE / NOT TESTED, each with its origin (QEMU or metal).

## Stage A — QEMU on the dev host (no hardware)

Runs outside 20:30–21:45Z, under `flock /run/user/1000/heqk-heavy.lock`.

| Test | Finding | Hypothesis | Input | Expected safe behaviour |
|---|---|---|---|---|
| QA-1 | F-03 | A quarantined MAC still forwards IPv6 | P-apcore-style case: quarantine MAC M, IPv6 TCP SYN from M to a WAN address | Dropped (expected FAIL today) |
| QA-2 | F-04 | A quarantined MAC reaches outside UDP/53 | From M: non-DNS UDP to 203.0.113.1:53, then a well-formed query to it | Both dropped; DNS to the AP answered |
| QA-3 | F-05 | Probe length is attacker-controlled | Host unit test inserting the offline key set (`nat_cluster.py`) into `nat.rs` | Longest run bounded (expected FAIL today) |
| QA-4 | F-06 | Owner lockout | mc-e2e: 60 bad tokens from 12 source addresses, then the owner token | Owner logs in |
| QA-5 | H-05 | ARP from a non-leased sender changes the Mission Control node's cache | Feed ARP sender=a leased client's IP with the attacker's MAC | No change to replies |
| QA-6 | H-07 | `SYS_TASK_EXIT` from an excursion corrupts the scheduler | EL0 fixture issuing the syscall inside a bounded excursion | Refused or contained; next excursion OK |
| QA-7 | F-08 | smoltcp state recoverable from real captures | Two Mission Control SYN-ACKs from QEMU, offline brute force (`pcg_recover.c`, sweep gaps 1–16) | State not recoverable (expected FAIL) |

## Stage B — passive, from the Pi 4 (after REL-06)

| Test | Purpose | Limits |
|---|---|---|
| PB-1 | Repeat RC-01 on a quiet bench: the target's own broadcasts (RA, DHCP, ARP, mDNS) and listeners seen from the LAN | 120 s, filter = target MAC, snaplen 256 |
| PB-2 | Build kind: read the unauthenticated `/api/health` and the TLS certificate (`openssl s_client`, one handshake) | One request each |

## Stage C — low-rate active, from the Pi 4 (after REL-06, per-row approval)

| Test | Finding | Input | Rate | Expected |
|---|---|---|---|---|
| AC-1 | F-03 | Owner isolates the Pi 4's MAC in Mission Control; then `curl -6` and `curl -4` to the bench test server | 1 request each | Both refused (IPv6 expected to pass today = FAIL) |
| AC-2 | F-04 | While isolated: `dig @<outside-resolver>` and a non-DNS UDP/53 datagram (`nc -u`) | 3 packets | Refused |
| AC-3 | TCP/UDP conformance | `nmap -sS -p 1-1024,5353,7443,7654 --max-rate 20 <target-lan-ip>` (IPv4 and IPv6) | 20 pps | Only the expected listeners |
| AC-4 | Rule 126 (N6) | TLS to a Shield-blocked test name with (a) a 70-character prefix label and (b) a ClientHello split into two segments | 1 connection each | Blocked, or recorded as an evasion |
| AC-5 | Shield (N7) | A query with a compression pointer in the question, and one IP-fragmented query, for a blocked test name | 1 each | Answered as blocked, or recorded as fail-open |

**Not proposed:** NAT flooding (F-05) and login lockout (F-06) on metal. Both are exhaustion tests and
stay in QEMU unless the operator explicitly asks for them.
