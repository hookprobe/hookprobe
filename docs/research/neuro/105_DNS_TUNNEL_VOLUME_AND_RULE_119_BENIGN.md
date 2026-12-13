# 105: DNS tunnelling by volume, DNS over TCP, and rule 119 on benign IoT (audit E7, 2026-12-13)

**Asked by:** HomePods, through the Conductor. This is item E7 of the kernel audit (`#1815`, 2026-12-09 table; L7):
"DNS over TCP/53 is not analysed. Tunnelling is judged per name only (no query rate or unique-subdomain volume).
Shield's DNS checks are IPv4 only."

**Go for this measurement:** 2026-12-13, in the Neuro session. The operator merged doc 103 and said "continue with
the next steps".

**Kind:** a measurement on dev data only (the UNSW dev half, as in docs 98 and 101–104), not a held-out test. No
sealed or spent set was read.

## 1. Answer

**1. Rule 119 already raises false alerts on normal IoT traffic.**
- It fired **1,292 events over 962 device-days** (1.34 per device-day), on 2 of 27 devices.
- Every one of them comes from a **fixed name repeated**, not from a stream of new names:
  - the August doorbell asks for one 73-byte CDN host name, whose first label is a 53-character hash. That is
    3,425 queries, over the 50-byte label limit, and gives **1,217 events, every one of its 54 days**;
  - the Nest smoke alarm asks for 3 fixed 32-character device-ID names, which the DGA test flags: **75 events**.
- In any 10 minutes, neither device sent more than **1 distinct** flagged name.

**2. The fix is to count distinct names.** A tunnel or a DGA bot sends a new name on almost every query. A device
that keeps asking for its own CDN or device-ID name sends the same one. **Proposed:** rule 119 fires when one source
sends **≥ 4 distinct flagged names in 10 minutes**. Benign peak: 1.

**3. Volume detectors (new, event-only) have a large margin:**

| Meter (per client, sliding window) | Benign peak (27 devices, 454,221 queries) | Proposed level |
|---|---|---|
| Distinct names under one registered domain, 10 min | **10** (Netatmo camera, `netatmo.net`) | ≥ 64 |
| TXT / NULL / ANY queries, 10 min | **0** (none at all) | ≥ 32 |
| TCP/53 connections, 1 h | **0** (none at all) | ≥ 10 |

**4. The IPv6 gap is real.** 115,277 queries (25% of all; 53% of the doorbell's) went over IPv6. From reading the
code (not run): `rules::dns_verdict` takes the source from `net::eth_ipv4_src` (net.rs:48), which gives 0 for IPv6. So every IPv6 client
shares one source key, and one cooldown, for rule 119.

## 2. Method

- **Per device (the client), on its dev half.** The meters count queries the device sends: UDP or TCP to port 53, IPv4
  and IPv6, uncompressed question names.
- **Windows** are exact sliding maxima over each key's sorted times, so file time order does not matter.
- **Registered domain:** `unsw_to_d1.registered_domain`, as in D1.

**Rule 119 is copied line for line from `behavioral::dns_qname_anomaly`** (main 59222c85):
- the label walk stops at a compression pointer, after at most 64 labels;
- TUNNEL when the total name is over 100 bytes or the longest label is over 50;
- DGA when the longest label is ≥ 12 bytes, its distinct bytes × 4 ≥ length × 3, and its digits × 4 ≥ length.

It is called on UDP frames to port 53 (`packet.rs`). One event per source per 300 s (`refire_ok`,
`BEHAVIORAL_COOLDOWN_SECS`). The copy gives the expected result on 7 hand-built names, including the label limit one byte
either side (50 passes, 51 fires).

**Synthetic check (volume meter, before the real data).** The synthetic capture held:
- 10 normal queries;
- a 200-name TXT tunnel under one domain, at 4 queries/s;
- 3 TCP/53 connections;
- 5 IPv6 queries.

The meter read: 218 queries; 200 distinct names under the tunnel's domain in 10 min; 3,800 name bytes; 200 TXT;
3 TCP connections and 3 TCP queries; IPv6 share 5/218. **All as built.**

**Runs.** 2026-12-13, 11:53 EET, on the Mac.
- Scripts: `tools/neuro-research/lab/e7_benign.py` (sha `9b7b40f1…8ab3`) and `tools/neuro-research/lab/r119_unsw.py`
  (sha `d70846d6…e51b`).
- Outputs: `data/e7/volume_dev.jsonl` and `data/e7/r119_dev.jsonl`. They hold aggregates and registered domains
  only, no addresses.

## 3. Benign peaks in detail

**Distinct names under one registered domain, 10 min**, the top six:

| Device | Peak | Domain |
|---|---|---|
| NetatmoWelcome | 10 | netatmo.net |
| AmazonEcho | 7 | amazon.com |
| AugustDoorBell | 5 | video-cloud.net |
| CanaryCamera | 5 | canaryis.com |
| PhilipsHue | 4 | pool.ntp.org |
| SamsungSmartThings | 2 | smartthings.com |

**Other figures.**
- Queries per minute: at most 126 (the doorbell). Under one registered domain: at most 57 (SmartThings to
  `pool.ntp.org`). Query rate alone is a poor tunnel signal: chatty IoT repeats the same names.
- Name bytes under one domain, 10 min: at most 6,360 (SmartThings, `pool.ntp.org`, repeated names). Not proposed as a
  level for the same reason.
- Longest name 73 bytes and longest label 53 (the doorbell's CDN name). The total-name test (> 100) never fired.

## 4. Proposed changes (for HomePods; event-only, as the invariants require)

| Change | What | Benign effect on this data |
|---|---|---|
| **R-119a** | Rule 119 fires on **≥ 4 distinct flagged names from one source in 10 min**, not on any single flagged name. A small per-source set of recent flagged-name hashes is enough. | 1,292 → **0** events |
| **R-119b** | Key rule 119 on the device (MAC or IPv6 source), not `eth_ipv4_src`, so IPv6 queries are attributed. | IPv6 events get a real source |
| **E7-vol** | New: ≥ 64 distinct names under one registered domain from one client, 10 min | 0 (peak 10) |
| **E7-rr** | New: ≥ 32 TXT / NULL / ANY queries from one client, 10 min | 0 (peak 0) |
| **E7-tcp** | New: parse DNS over TCP/53 (2-byte length prefix) with the same tests, plus ≥ 10 TCP/53 connections from one client, 1 h | 0 (peak 0) |

**What R-119a costs.**
- A malware that uses **one** fixed odd-looking domain is no longer flagged by 119 alone. IOC packs (rule 302) and
  beaconing (116) are the right detectors for that.
- DGA bots try many domains, and tunnels encode data in ever-new names, so both still reach 4 quickly. Whether doc 62.s Neris
  and Virut 119 hits still reach 4 is not checked here.
- This has **not** been re-measured. It is a step before the go (§5).

## 5. What is still needed before an operator go

1. **Detection check, pre-registered:** R-119a and E7-vol/rr/tcp against real tunnel tools (iodine, dnscat2,
   `dns2tcp`) through the bench, and the doc 62 DGA cases. Any further look at doc 62's spent dev data is disclosed.
2. **A second site:** HomePods' bench. Phones and browsers resolve many CDN and tracker subdomains, and they use DoH,
   TXT (some apps) and DNS over TCP (large DNSSEC answers). None of that is in this IoT lab.
3. **The operator's go.**

## 6. Limits

- **One lab, IoT devices only.** No phones, laptops or browsers.
- **Uncompressed question names only.** Real queries are not compressed, so nothing is lost there.
- **Read, not run.** The IPv6 attribution (§1.4) comes from reading `rules.rs` (`dns_verdict`), `net.rs` and `packet.rs`, not from a QEMU run. `net::parse` does parse IPv6. Whether an IPv6 DNS frame reaches `dns_verdict` on the live path is for HomePods to confirm (pointer corrected by the Conductor, 2026-12-13).
- **Rule 119 has two entry points.** §§1–4 replay `dns_qname_anomaly` (the packet path). The Shield's `dga::score` (`shield_dga_verdict`) is measured in §7.
- **A meter, not a kernel.** Table sizes, eviction and the CPU-pressure pause (ADR 0067 D8) are not modelled.

## 7. Addendum (2026-12-13): rule 119's Shield entry point on the same data

**Why.** The Conductor pointed out that rule 119 has a second entry point: the Shield scores every name it resolves
with `dga::score` and raises 119 (`shield_dga_verdict`) at a score of 600 or more. §§1–4 measured only the packet path.
The operator merged this doc and said "continue with next steps".

**Method.**
- **The kernel's own scorer, unchanged.** `os/kernel/kernel/src/dga.rs` at main 40f34d24 (sha `f1e202b4…b78e`):
  everything above `selftest`, compiled for the Mac with a stdin `main` (`rustc -O`, the private nightly-2026-07-20
  toolchain).
- **Spot checks** agree with the kernel's self-test lists:
  - `xjw3kq9vzt2lmpr8.com` 630, `goog1e.com` 650, the base64 tunnel name 650;
  - `google.com`, the CloudFront and googlevideo names 0.
- **The same queries as §2.** Only IPv4 queries count, because `shield.rs` reads the client from the IPv4 header. The
  measurement assumes every name is Allowed and the AP is the resolver.
- **Events.** One per client per 300 s. The Shield and the packet path share a cooldown slot (same rule id, same
  source key).
- **Script:** `tools/neuro-research/lab/shield_dga_unsw.py` (sha `b262479a…2278`). **Output:** `data/e7/shield_dev.jsonl`.

**Result.** Of the 212 distinct names the 27 devices looked up, **one** scores ≥ 600: the doorbell's CDN name again,
at exactly 600.
- The registrable label `rackcdn` scores 350 by itself: a vowel ratio of 14% gives +150, and the consonant run `ckcdn`
  gives +200.
- The 53-character hex label adds +250. It is long, and its entropy is 3.78 bits, below the 4.1-bit tunnel level, so
  the scorer's "hex CDN hash" exemption works as designed.
- Together they reach the threshold exactly.

| | Packet path (§1) | Shield | Both, shared cooldown (IPv4) |
|---|---|---|---|
| Flagged queries | 3,505 (IPv4 and IPv6) | 1,173 (IPv4) | — |
| Distinct flagged names | 4 | 1 | — |
| Events | 1,292 | **809**, on 53 of the doorbell's 54 days | 884 |

All the other names score 0–399 (201 score 0–99).

**Change.** R-119a's distinct-names condition also fixes the Shield path. So apply it to the shared rule 119 event:
**≥ 4 distinct flagged names from one source in 10 min, from either entry point.** Benign on this data: 0 events (at
most 1 distinct flagged name).

A narrower alternative is to fix the scorer: don't let a long low-entropy subdomain label (+250) add to a short
registrable label's lexical score. But that changes `dga.rs`'s calibration for every name, which the distinct-names
gate does not.

**Limits.** These are the same as §6. The scorer's lookalike and suspicious-TLD terms never fired here: this IoT lab
resolves few, mostly vendor, domains. Phones and browsers are the real test (§5, second site).
