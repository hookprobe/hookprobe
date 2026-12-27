# 63: Attack coverage map, and the plan to close the gaps

**Status: MAP + PLAN; M1a-2 (Kitsune on the current kernel) run 2026-12-01 (§5); D1-fix confirmed for precision, not breadth (doc 61 §11); held-out evidence from CICIoT2023 added 2026-12-08 (§6, doc 94); flood gaps closed by rules 134/135 on held-out CICIoT2023, 2026-12-09 (§8, doc 99).** 2026-12-01, updated 2026-12-09.

**Operator, 2026-12-01:** "we should have a working model catching intruders, exploits, botnets, AI that tries to
check vulnerabilities, or any other type of attack", and when a step fails, investigate and fix it.

This doc says, per attack class:
- what heqk has today;
- what has been **measured** on real public captures;
- what is missing, and the fix with the data it needs.

"Measured" means replayed through the real kernel (detbench, docs 60/62) or the pre-registered Neuro harness, not
unit tests.

## 1. Coverage map (2026-12-01)

| Attack class | Detector in heqk today | Measured evidence | Verdict | Gap → fix |
|---|---|---|---|---|
| Multi-port scans (nmap, recon) | 113 port scan (confirmed-scan drop) | Kitsune OS Scan caught and dropped (doc 60) | **covered** | — |
| One-port sweeps (worms: Mirai, Okiru, Telnet/SSH sweeps) | 133 sweep (new, #1801), 2 Telnet, 301 SYN rate | IoT-23 dev: 5 sweeps alerted, 24.9% of malicious frames dropped (doc 62 §8) | **covered ≥ 64 targets/min** | Slow sweeps (Murlo 50/min, Neris spam 34/min) pass. Do **not** lower on dev data. **Dev (doc 111):** the same counter over 10 min with 32 targets alerts on Neris, Virut, Murlo and IoT-23 1-1, which 133 misses, with 0 alerts on 1,049 home device-days. **Held-out PASS:** 14 of 14 machines (133 sees 1), 0 alerts on 1,053 home device-days, smart devices only. The gain is slow mail and IRC-port fan-out; the one clear port scan was already seen by 133. In the kernel as rule 150, observe-only; fired once on metal (2026-12-26). **Phones (doc 114):** PASS by one alert; with no day left out it would fail (2 in 14.00 days). |
| SYN floods / DoS | 301 SYN rate, 130 victim SYN | Kitsune SYN DoS missed again (§5): its labelled frames are not a flood (no pure SYNs, peak 199 frames/s to the victim) | **labelling limit, no gap shown** | Re-measure on the current kernel (§4). If still missed, diagnose the rate shape and propose a per-victim rule. |
| UDP floods, reflection | 132 UDP flood (new), 131 reflection, 112 broadcast storm | IoT-23 floods alerted (doc 62 §8); Kitsune SSDP flood missed again (§5): LAN → LAN, 25,789 frames/s to one host | **gap: LAN-internal floods** → R-M6 (§5) | 132 meters LAN → internet only. A LAN → LAN or multicast flood (SSDP to 239.255.255.250) is not metered. Re-measure (§4), then diagnose. |
| L2 attacks (ARP MitM, MAC flood, rogue RA) | 127 ARP poisoning, 102 ARP spoof, 111, 121, 122 | Kitsune: ARP rules fire, but on frames Kitsune labels benign (doc 60) | **unclear** | Check whether it is a labelling artefact (Kitsune labels by time window) or a timing gap. Re-measure (§4). |
| Brute force (SSH, Telnet, admin logins) | 124 brute force | IoT-23 3-1: 41 alerts on attack frames | **covered (observe)** | Measure on CIC-IDS2017's FTP/SSH-Patator (evaluation only). |
| **Web exploits** (SQLi, XSS, command injection, path traversal, Log4Shell-class RCE) | **none in heqk today**, but an offline rule-pack now exists: H1 signatures + H2 burst + H3 tool-UA + H4/H5 probe rules (`lab/http_rules_v3.py`, doc 64, merged #1847) | lab held-out (doc 64 §5/§8): every scanner's exploit attempt trips H1 (nuclei, sqlmap, log4shell JNDI, …); 0 false alerts on benign + UNSW homes. **v5 (`lab/http_rules_v5.py`) on held-out CSE-CIC-IDS2018 (doc 97, §7): third-party web brute force, XSS and SQLi all caught; 0 private-source incidents on 620,914 benign requests** | **criterion 1 met (offline rule-pack, v5)** → candidate rule set for HomePods' observe-only HTTP lens (#2187, #2199) | Plaintext HTTP only. HTTPS payloads are invisible → needs the TLS/JA4 + flow-shape lens (below). |
| **Vulnerability scanners, incl. AI-driven agents** (nuclei, nikto, sqlmap, ffuf, LLM agents) | 113 only if multi-port; 126 TLS/JA4 bypass; now H2/H3/H5 probe-burst rules (doc 64, #1847) | doc 64 §5/§8 (held-out, one look): **every deterministic scanner caught** (nuclei, nikto, ffuf, sqlmap, dirbust); **LLM agents evade** (X1 0/3, X2 0/3) — they loop on few paths at human cadence, below any burst/distinct-path threshold | **scanners covered (offline rule-pack); AI-prober class still a gap** | Header matching provably can't catch a careful LLM prober (doc 64 §9 bound). Needs behavioural / TLS-era signals (JA4, request-diversity entropy, response-size anomaly) — new lens, out of scope for a 4 MiB EL0 pack. |
| Botnet C&C (low-rate: IRC/HTTP, P2P) | 116 beaconing, 125 TLS IOC, 302 IOC blocklist, 119 DGA | CTU-13 dev: 77 alert events on 400 k botnet frames (doc 62 §8.2) | **gap** | §3 P4: IOC packs from licence-cleared feeds (values used at runtime only, doc 30 licence rule), plus beaconing measured on CTU-13 test. L1 behaviour model is still open (doc 58). |
| Spam bots, DGA malware | 119 DGA (lexical) | D1-fix confirmed on unseen data (doc 61 §11): 0 false alerts (918 home device-days, 291 desktop hours); spamming hours caught (Neris ×10: 33/36; Virut's spam hours 3/3) | **precise but narrow** (pre-registered breadth gate failed) | Operator: send R2-MX (spam-bot MX burst) to HomePods as a narrow observe-only rule, or not. Non-spam bots → P4. |
| Malware download / dropper | none specific | IoT-23 42-1 (`filedl`): 0 alerts (doc 62). **Dev (doc 110):** a program header at the start of an HTTP reply marks 53 of 53 labelled HTTP downloads, 0 alerts on 1,049 home device-days | **held-out PASS for plain HTTP (doc 110 §8: 25 of 25, 0 alerts in 1,053 home device-days); not in heqk yet.** Downloads over other protocols: still a gap | Rule-pack signatures on known dropper patterns (`wget`/`curl \| sh` in HTTP, ELF magic over plain HTTP to IoT), in P3's lab. |
| Lateral movement | 117 lateral | office: 0 false alerts in 19.94 full days; homes and phones not tested (doc 115) | **unknown** (fired on one real takeover) | An evaluation set for detection; homes with computers (M6). |
| Exfiltration | 118 exfil | 0 false alerts on three public sets (doc 115, PASS), but 2 alerts in 24 h of a real household (DET-01, benign day) | **unknown** | An evaluation set for detection. IPv6 uploads are not measured by the rule. |

## 2. What "working" will mean

A class counts as **covered** only when both hold:
1. Its rule alerts on a real public or lab capture the rule was **not** built on.
2. The home false-alert bar holds (≤ 0.14 per device-day on real homes; doc 30).

Rules are developed on dev or lab data freely. The claim is made on held-out data, once. Docs 58–62 show why: three
designs that looked right on dev failed on unseen data.

## 3. Plan, in order of value per effort

**Status (2026-12-01):** P1 **done** — D1-fix NO-GO, spam-only (doc 61 §11, #1836). P2 **done** — M1a-2 Kitsune (§5, #1836), R-M6 to HomePods. P3 **done** — web-exploit/scanner lab (doc 64, #1847): scanner rule-pack ready and the honest LLM-prober bound recorded. **P4 and P5 both need an operator decision before any further look** (see the caveats in their rows): P4 would be a *third* evaluation look at the already-spent CTU-13 test split (sealed.json: spent 2026-11-22, unsealed for M3 and for D1-fix), so it needs a fresh unseal and spends held-out value for low-rate C&C evidence that the real fix (P5, L1 behaviour) would supersede. P5 is blocked on the doc 58 data decisions.

| Step | What | Data | Needs from the operator |
|---|---|---|---|
| **P1** | D1-fix confirmation (doc 61 §10.4): the DNS lens (R1 failures, R2-MX spam, R3 failed-DGA) | UNSW second half (on disk); CTU-13 test `dns.log` (967 MB) + test binetflow from the operator's archive | Approve the download, the binetflow read and the unseal record |
| **P2** | M1a-2: Kitsune on the current kernel (§4) | on disk (spent, evaluation only) | none |
| **P3** | **Web-exploit and scanner lab.** Containers on the Mac: vulnerable targets (DVWA, OWASP Juice Shop, vulhub Log4Shell / Struts / ThinkPHP), attackers (nuclei, nikto, sqlmap, ffuf, Metasploit auxiliary scanners, and an LLM-driven agent on the local model), and benign web traffic. Capture pcaps, write rule-pack signatures and a per-source HTTP probe-burst rule, then measure on held-out lab runs and on CIC-IDS2017's web attacks. | self-generated (training allowed); CIC-IDS2017 (evaluation only, UNB terms) | Approve installing a container runtime and pulling the images and tools (sizes listed before each pull); approve the CIC-IDS2017 download |
| **P4** | C&C and slow sweeps on CTU-13 test, after P1 | CTU-13 test pcaps/binetflow (**spent**: already unsealed for M3 and D1-fix) | a **third** unseal of a spent set — operator approval + a new sealed.json record; pcaps are a separate approval. Weigh against P5, which supersedes it. |
| **P5** | L1 (behaviour model) retry | a second lab's malware for training (Bot-IoT / TON_IoT), CICIoT2023 after the SSD, home computers (M6) | the decisions already pending (doc 58) |

Each step:
- is pre-registered before its look;
- writes its result back into §1;
- sends any kernel change to HomePods as a request (the kernel is theirs). Rule-pack content is signed off-device
  and needs no kernel change.

## 4. M1a-2: Kitsune on the current kernel (pre-registered before the run)

**Setup.**
- `bench/m1a_run.sh`, unchanged from doc 60, on the same 9 hash-checked Kitsune captures (spent, evaluation only).
- Kernel: origin/main at run time, including #1801 (rules 132/133; ports 1/2/3 drop WAN ingress only).
- This is a new system's first look at the set, as in M3's reasoning (doc 31). No rule is tuned on it.

| # | Prediction | Confidence |
|---|---|---|
| K1 | SSDP flood: still 0 alerts on attack frames. Rule 132 meters LAN → internet only; the flood is LAN-side. | ~70% |
| K2 | SYN DoS: still 0 alerts (7,038 SYNs over a long capture stay under 301/130's rates) | ~65% |
| K3 | Mirai: rule 133 alerts on attack frames | ~75% |
| K4 | Mirai: fewer attack frames dropped than doc 60 (rule 2 now observes LAN-origin Telnet) | ~70% |
| K5 | OS Scan: 113 still alerts and drops | ~85% |
| K6 | ARP MitM / Video Injection: ARP rules still fire on benign-labelled frames | ~80% |

Each miss is diagnosed after the run (aggregates only), and a fix is proposed to HomePods with its evidence.

## 5. M1a-2 result (2026-12-01, one run)

**Run.** `m1a_run.sh` (unchanged) on all 9 Kitsune captures, 12:11–12:41. Kernel at `d5e3b3d8` (origin/main with
#1801, plus doc 63's docs commit).

| Capture | Alerts on attack (doc 60 → now) | Alerts on benign | Attack frames dropped | Benign dropped |
|---|---|---|---|---|
| Mirai | 132 → 100 | **54 → 5** | 85.3% → 83.8% (rule 112 rate-limit) | 1 → 0 |
| OS Scan | 8 → 8 | 1 → 1 | 99.6% → 99.5% | 0 |
| ARP MitM | 0 → 0 | 4 → 4 | 11 frames | 414 (0.03%) |
| Video Injection | 0 → 0 | 4 → 4 | 0 | 0 |
| SSL Renegotiation | 3 → 3 (rule 119) | 1 → 1 | 0 | 0 |
| SSDP Flood | 0 → 0 | 0 → 1 (rule 131) | 0 | 0 |
| SYN DoS | 0 → 0 | 0 | 0 | 0 |
| Active Wiretap, Fuzzing | 0 → 0 | 0 | 0 | 0 |

| # | Prediction | Outcome |
|---|---|---|
| K1 | SSDP flood still unseen | **Right** |
| K2 | SYN DoS still unseen | **Right** |
| K3 | Mirai: rule 133 alerts | **Wrong**: no one-port sweep in this capture (below) |
| K4 | Mirai: fewer attack frames dropped | **Right** (83.8% from 85.3%) |
| K5 | OS Scan still alerted and dropped | **Right** |
| K6 | ARP rules still fire only on benign-labelled frames | **Right** |

**Diagnosis of the misses** (after the run, from the pcaps and labels; aggregates only):

- **SSDP flood.**
  - 1,439,601 of 1,439,604 attack frames are UDP to port 1900, LAN → LAN, from one source to one host, peaking at
    **25,789 frames/s**.
  - Rule 132 meters LAN → internet only, so a flood inside the LAN is never counted.
- **R-M6, new request for HomePods:** meter **LAN → LAN unicast UDP** in rule 132, with the same reply-ratio
  condition. Multicast stays excluded.
  - Evidence: this capture.
  - The benign side to check before the change: LAN media and casting (unicast RTP inside the home answers or is
    bidirectional; the reply ratio is meant for this).
- **SYN DoS.**
  - The 7,038 attack-labelled frames hold no pure SYN: TCP segments and 1,726 SYN-ACKs.
  - The peak is 378 frames/s from one source and 199 to one victim.
  - Kitsune labels a time window, so the label covers the victim's replies and normal traffic. Nothing here looks
    like a flood, and no rule change is asked for.
- **Mirai (Kitsune).**
  - 87% of attack frames are non-IP: the bot's ARP sweeps of the LAN.
  - TCP probes reach at most 7 targets a minute, so rule 133 rightly stays quiet.
  - The capture is still caught: rule 112's broadcast-storm rate-limit drops 83.8%.
- **The new kernel's benign behaviour improved:** Mirai's network went from 54 benign alert events to 5.

## 6. Held-out evidence from CICIoT2023 (doc 94, 2026-12-08)

**Source.** Doc 94: heqk L0 (kernel `7b75b38a`) on one capture per CICIoT2023 attack class, pre-registered (#2161),
one run (#2165). The set is sealed and the rules were never tuned on it. So for each class below it gives doc 63 §2
**criterion 1** (alerts on a held-out capture), never criterion 2 (the home false-alert bar).

**How to read the table.** It is the doc 94 §10.2 reading. The pre-registered score was 22 HIT of 33; 6 of those are
noise.

| §1 class | CICIoT2023 evidence | Criterion 1 |
|---|---|---|
| Multi-port scans | PortScan, OSScan, VulnerabilityScan: 113 (plus 201/203/204 on OSScan); 2–39% dropped | **met** |
| One-port sweeps | HostDiscovery: 113, 111, 301; 42% dropped | **met** |
| SYN floods / DoS | DDoS and DoS SYN floods, SynonymousIP, DoS HTTP flood (half-open SYNs): 301, 130; 18–98% dropped | **met** |
| UDP floods (LAN) | DDoS and DoS UDP floods, Mirai udpplain: 132 (R-M6), alert only | **met** |
| TCP odd-flag floods | Flagless TCP floods: 201, named "NULL scan" (R-M9). RST-FIN, PSH-ACK, ACK-fragment floods: **missed** (PSH-ACK and ACK-fragment alerts are random-port hits on rules 1/2/3) | partly met; gap → **R-M8** |
| ICMP / GRE / fragment floods | ICMP flood, ICMP fragmentation, UDP fragmentation, Mirai greeth/greip: **missed** | gap → **R-M8** |
| Application-layer DoS | Multi-source HTTP flood and SlowLoris: **missed** (SlowLoris "HIT" was lab noise) | gap: HTTP lens / L1 |
| L2 attacks (ARP MitM) | ARP spoofing and DNS spoofing via ARP: 127, 102 | **met** (open since doc 60) |
| Brute force | Dictionary brute force: 124 | **met** |
| Web exploits | SQLi, XSS, command injection, upload, backdoor, browser hijacking: **none detected**. The three "HIT"s were lab IPv6/DGA noise. heqk has no HTTP lens; doc 64's rule-pack is offline. | gap → HTTP lens on-device (doc 66 design) |
| Slow recon | PingSweep: only broadcast noise | gap → L1 |

**Separation.**
- On the benign lab captures, rule 112 rate-limited 0.0105% of benign frames, over ADR 0023's 0.01% bar →
  **R-M7**.
- The benign lab traffic raised 19.6 alert events an hour, mostly 116 beaconing and 119 DGA. That is a lab of 105
  devices, not a home.

**Still sealed for later tests.** The flood classes keep 7–28 unseen captures each; DoS HTTP flood and ARP spoofing
keep 1 each. Web, Recon, brute force, DNS spoofing, SlowLoris and the DDoS HTTP flood have none left. A later web or
recon claim needs another held-out set.

**Rule for the next pre-registration** (doc 94 §10.3): list the known noise rules before the look and exclude them
from what counts as a detection: 121, 111, and the port rules 1/2/3 on random-port floods.

## 7. Held-out evidence for web exploits (doc 97, 2026-12-09)

**Source.** Doc 97 §10: HTTP rules v5 on CSE-CIC-IDS2018's Thursday 2018-02-22 capture (one zip, 447 member pcaps),
pre-registered (#2201), one run. The day was sealed and never read before the run, and the rules were not tuned on
it. It gives the web-exploit row doc 63 §2 **criterion 1** (alerts on a held-out capture).

| Session | Attack | v5 incidents | Rule |
|---|---|---|---|
| `bf` | Web brute force (DVWA login) | 8 | H6 (v3 raised 0) |
| `xss` | XSS | 4 | H1 |
| `sqli` | SQL injection | 2 | H1 |

**Benign.** 620,914 HTTP requests from 443 private sources gave **0** private-source incidents (bar 63). The 154
incidents from 26 public sources (153 H3 tool user agent, 1 H4) are outside the gate: on this AWS network they can be
real internet scanners.

**Limits.**
- One attacker tool chain, one victim (DVWA), plaintext HTTP only.
- Criterion 2 (the home false-alert bar) is not met: the benign traffic is a lab network's, not homes'.
- The rule set is still offline; heqk has no HTTP lens yet.
- CSE-CIC-IDS2018 Thursday is now spent for web rules, and Friday was never acquired. A later web claim needs a new
  held-out set.

## 8. Held-out evidence for the flood gaps (doc 99, 2026-12-09)

**Source.** Doc 99 §10: kernel `7f163288`, with HomePods' rules 112 (R-M7), 134 (R-M9) and 135 (R-M8) merged and
observe-only. It ran on 16 unread CICIoT2023 flood captures and the last benign capture. They were pre-registered
(#2236) and unsealed (#2237), in one run. Doc 94's noise rules (1, 2, 3, 111, 121) did not count. Result: **PASS**
on all four gates.

This updates two §6 rows:

| §1 class | Doc 99 evidence | Criterion 1 |
|---|---|---|
| TCP odd-flag floods | RST-FIN, PSH-ACK and ACK-fragment floods: rule 135. Flagless TCP floods: rule 134 in both (201 still fires beside it). | **met** |
| ICMP / GRE / fragment floods | ICMP flood, ICMP fragmentation, UDP fragmentation, Mirai greeth and greip: rule 135 in all five | **met** |

**Regression.** The SYN floods are still caught by 301/130 (88–98% dropped), and the UDP floods and Mirai udpplain
by 132.

**Separation.**
- Benign lab traffic: 0 frames dropped (doc 94: 0.0105%), so R-M7 is met.
- Rule 135 raised no benign event.
- The lab rate is 19.1 events an hour, from 116, 119 and one 112.

**Limits.**
- One lab. The files are later parts of the same recordings doc 94 sampled.
- Criterion 2 (the home false-alert bar) is not measured. Doc 98 checked only rule 135's benign peak on UNSW homes
  (25/s against 500/s).
- Rules 132, 134 and 135 alert only. They do not drop.
- CICIoT2023 has no benign capture left.

## 9. What is left, and where training stands (2026-12-25)

**Nothing is waiting to be trained.**
- **Explainer and investigator:** ftFg and ftN stay as they are. The operator stopped the data work and closed G1.
- **L1 behaviour model:** closed twice on the current data (docs 37 and 58). Both models failed away from the lab they
  were trained on. Doc 58's rule stands: no new model before malware data from a second lab, cleared for training, and
  benign data from real homes. A third run on the same data would repeat the result.

| Gap in §1 | State | What moves it |
|---|---|---|
| Slow one-port sweeps, spam bots | doc 111: held-out PASS; kernel rule 150, observe-only. False alerts on both phones of doc 114, in hours when most new TCP connections got no answer while other traffic went on; cause unknown | stays observe-only; a guard would need a lab test with a partial failure |
| Malware download over plain HTTP | doc 110: held-out PASS; rule requested from HomePods | the operator's approval in the kernel session |
| Malware download over other protocols | open | HTTPS cannot be read; FTP and TFTP need a capture that has them |
| Quiet botnet control traffic | doc 113: held-out PASS for Mirai-like protocols (11 of 13, 0 home alerts); text commands (3 of 3) and IRC (2 of 2) too few to judge. HTTP, TLS, UDP and own protocols: open | 0 alerts on two phones in 14 days (doc 114); observe-only rule requested from HomePods 2026-12-27; for the rest, IOC lists at runtime |
| Careful AI-driven web probing | open, bounded by doc 64 §9 | a new signal, not a rule on headers |
| Lateral movement, exfiltration | doc 115: no false alert. 118 PASS on homes, office computers and phones, yet 2 alerts in 24 h of a real household (doc 115 §8); 117 passes on office computers, the home devices and phones opened no inside connection that could test it. Detection not measured. 118 does not see IPv6 uploads | IPv6 fix: the operator's approval in the kernel session; both rules in homes: the field study (M6, plan in doc 116); detection: an evaluation set |
| Home false alerts with computers | office computers: 0 alerts from `slow` and `elf_http` in 19.94 full days (doc 112, PASS). Two phones, 9.01 counted days (doc 114): `slow` 1, `elf_http` 0. File sharing and games: not measured | the field study (M6, plan in doc 116), two weeks |
