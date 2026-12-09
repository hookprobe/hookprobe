# 99: Doc 94's rerun: rules 112, 134 and 135 on still-sealed CICIoT2023 captures (pre-registration, 2026-12-09)

**Status: PRE-REGISTERED, not run.**

**Before the one run:**
1. this doc is merged;
2. intel-data records the unseal of the 17 members in §3 (`sealed.json`);
3. the operator says go.

The result is appended as §10.

## 1. Question

Doc 94 ran heqk's detectors on 36 CICIoT2023 captures. It asked HomePods for three kernel changes (§10.5). All three
are now merged, observe-only:

| Request | Kernel change | PR |
|---|---|---|
| R-M7 | Rule 112 (broadcast storm) alerts from 51 broadcasts per source per 10 s, and caps only past 500. Doc 94's 910 benign drops came from its cap at 50. | #2185 |
| R-M8 | **New rule 135**: a packet flood toward one LAN host, counting frames outside every conversation that host spoke in. It fires above 500 frames/s for 3 s. | #2203 |
| R-M9 | Flagless TCP from one source past 2,000 segments in 10 s is reported as **rule 134** (flood), not rule 201 ("TCP NULL scan"). | #2185 |

Each was shaped on data other than CICIoT2023: HomePods' home captures, and doc 98's UNSW homes for rule 135.
This test asks, on captures of the same lab that nobody has read:
1. **R-M8.** Does rule 135 now see the floods doc 94 missed: ICMP and fragment floods, RST-FIN, PSH-ACK, ACK
   fragmentation, and both GRE floods?
2. **R-M9.** Are CIC's flagless TCP floods now named as floods (134)?
3. **No regression.** Do the SYN and UDP floods doc 94 detected stay detected, with the same rule families?
4. **R-M7.** Does benign lab traffic now pass under the 0.01% separation bar?

**What this is not:**
- Not training: CICIoT2023 is evaluation-only, forever.
- Not a ship gate. Results go to the coverage map (doc 63) and, for misses, to HomePods as requests.
- Not a second look at doc 94's 36 corpora (doc 94 §7). Every corpus here is a file doc 94 did not open.

## 2. Inputs (fixed now)

| Input | Pin |
|---|---|
| Archive | `/Volumes/THINKPAD/ciciot2023-inbox/PCAP.zip`, 261,433,234,301 bytes, sha256 `ce798cd2…1dbf` (intel-data, PR #2151). The runner checks the size against the seal record, as doc 94 did. |
| Kernel | `os/kernel` at `7f163288` (the latest kernel commit on `origin/main` today), built as detbench always is: debug, features `netsvc,securechannel,detbench`. The runner refuses if `os/kernel` differs. If `os/kernel` moves before this doc merges, the pin is updated before the look, in this doc. |
| Selection input | doc 94's committed listing, `data/m94/listing.tsv`, and doc 94's selection, `data/m94/selection.json`. No new listing is made. |
| Attacker MACs, labels, frame handling | unchanged from doc 94 (`ciciot_hqdb.py`, same hash) |
| Scripts | §9 |

## 3. Corpora (fixed now, from names only)

**Rule:** per target class, take the member **not** in doc 94's selection that has the **highest file number**. That
is the file farthest from the head doc 94 read. The benign class has one unspent member. The runner checks each
member's name, size and compression against the zip's central directory, and stops on any difference.

| Role | Class | Member | Size |
|---|---|---|---|
| R-M8 | DDoS-ICMP_Flood | `DDoS-ICMP_Flood/DDoS-ICMP_Flood26.pcap` | 2,046 MB |
| R-M8 | DDoS-ICMP_Fragmentation | `DDoS-ICMP_Fragmentation/DDoS-ICMP_Fragmentation19.pcap` | 1,792 MB |
| R-M8 | DDoS-UDP_Fragmentation | `DDoS-UDP_Fragmentation/DDoS-UDP_Fragmentation12.pcap` | 1,400 MB |
| R-M8 | DDoS-RSTFINFlood | `DDoS-RSTFINFlood/DDoS-RSTFINFlood15.pcap` | 476 MB |
| R-M8 | DDoS-PSHACK_Flood | `DDoS-PSHACK_Flood/DDoS-PSHACK_Flood15.pcap` | 603 MB |
| R-M8 | DDoS-ACK_Fragmentation | `DDoS-ACK_Fragmentation/DDoS-ACK_Fragmentation12.pcap` | 856 MB |
| R-M8 | Mirai-greeth_flood | `Mirai-greeth_flood/Mirai-greeth_flood28.pcap` | 2,027 MB |
| R-M8 | Mirai-greip_flood | `Mirai-greip_flood/Mirai-greip_flood21.pcap` | 705 MB |
| R-M9 | DDoS-TCP_Flood | `DDoS-TCP_Flood/DDoS-TCP_Flood17.pcap` | 708 MB |
| R-M9 | DoS-TCP_Flood | `DoS-TCP_Flood/DoS-TCP_Flood10.pcap` | 642 MB |
| REG | DDoS-SYN_Flood | `DDoS-SYN_Flood/DDoS-SYN_Flood15.pcap` | 1,059 MB |
| REG | DDoS-SynonymousIP_Flood | `DDoS-SynonymousIP_Flood/DDoS-SynonymousIP_Flood13.pcap` | 969 MB |
| REG | DoS-SYN_Flood | `DoS-SYN_Flood/DoS-SYN_Flood7.pcap` | 1,613 MB |
| REG | DDoS-UDP_Flood | `DDoS-UDP_Flood/DDoS-UDP_Flood20.pcap` | 603 MB |
| REG | DoS-UDP_Flood | `DoS-UDP_Flood/DoS-UDP_Flood16.pcap` | 1,408 MB |
| REG | Mirai-udpplain | `Mirai-udpplain/Mirai-udpplain24.pcap` | 840 MB |
| BENIGN | BenignTraffic | `Benign_Final/BenignTraffic3.pcap` | 854 MB |

- **Reading.** Only the **first 3,000,000 usable frames** of each, as in doc 94. They are streamed from the zip;
  nothing is extracted, and each corpus is deleted after its replay.
- **What becomes spent.** These 17 members. Every other unspent member stays sealed.
- **No benign capture is left after this.** CICIoT2023 has 4 benign files; doc 94 spent 3, this spends the last.
- **Not included:**
  - the multi-source HTTP flood: DDoS has none left, and the last DoS HTTP flood is kept, because rule 135 is not
    expected to see it (its design doc, "Open");
  - ARP spoofing's last file, because no rule for it changed.
- **Record.** intel-data adds the look to `sealed.json` after the run. That file is theirs.

## 4. Method

`tools/neuro-research/bench/m99_run.sh <out> 3` on the Mac (never fortress001). It is doc 94's runner with three
changes: the kernel pin, the selection (`m99_select.py`, §3) and the scorer (`m99_score.py`, §5). Steps:
1. **Stop checks:** under 60 GiB free; `os/kernel` not `7f163288`; the zip's size wrong.
2. **Select and check** (§3).
3. **Build the kernel.**
4. **Replay.** One fresh kernel per corpus under QEMU (`cortex-a72`, 512 MiB, 7,200 s timeout), three in parallel.
   The detectors' clock follows the frames' timestamps.
5. **Report.**
   - `m1b_report.py`, unchanged;
   - `m99_score.py`: the §5 gates.
   - Both read only `[DETBENCH]` summary lines. The per-hit flow lines (lab addresses) stay in the local raw
     consoles and are never published.

**Labels.** As doc 94 §4.2, by the same script:
- the attacker is any Pi MAC sending at least 10% of the IP frames;
- a frame to or from an attacker gets the class label, and every other frame is `background`;
- if no Pi reaches 10%, every frame gets the class label and the corpus is flagged `attacker_rule=none`;
- every frame of the benign capture is `benign`.

## 5. Scoring and gates (fixed now)

- **N** is the known-noise set from doc 94 §10.3: rules 1, 2, 3, 111 and 121. This fixes the scoring flaw doc 94
  recorded.
- **B** is the set of rules with at least one alert event on the benign corpus.
- **HIT:** an event on attack-labelled frames from a rule outside B and N.
- **NOISY:** events, but only from rules in B or N.
- **MISS:** no event.

| # | Gate |
|---|---|
| G1 (R-M8) | Rule 135 is not in B, **and** rule 135 has an event on attack frames in **at least 6 of the 8** R-M8 corpora. |
| G2 (R-M9) | Rule 134 has an event on attack frames in **both** TCP-flood corpora. |
| G3 (REG) | Each of the 6 regression corpora is a HIT, with its doc 94 rule family among the rules: SYN floods 301 or 130; UDP floods and Mirai udpplain 132. |
| G4 (R-M7) | Benign frames dropped on the benign corpus **≤ 0.01%**. |

**Overall PASS:** G1–G4 all pass.

**PASS means:**
- doc 63's flood rows gain criterion 1 for the classes rule 135 caught;
- rules 112, 134 and 135 stand as merged.

**FAIL means:**
- a request to HomePods, diagnosed from aggregates;
- no kernel change here, and none from this data.

**Reported, not gated:**
- rule 135 and rule 112 events on the benign corpus (112 is now observe-only below 500);
- rule 135 on the SYN and UDP floods (it may fire there too);
- whether rule 201 still fires on the TCP floods before 134 takes over;
- attack frames dropped, per corpus;
- benign events per hour.

## 6. Predictions (before any look; scored in §10)

| # | Prediction | Confidence |
|---|---|---|
| V1 | G1 passes | ~70% |
| V2 | Rule 135 fires on all 8 R-M8 corpora | ~45% |
| V3 | G2 passes | ~85% |
| V4 | G3 passes | ~80% |
| V5 | G4 passes (no benign drop at all) | ~75% |
| V6 | Rule 135 is not in B | ~75% |
| V7 | Overall PASS | ~40% |
| V8 | At least one regression corpus shows rule 135 as well (the floods hit one victim at thousands/s) | ~80% |

**Why some are uncertain:**
- **Highest-numbered files are the tail of each attack's recording.** One may hold the attack's end and little
  flood (V2, V4).
- **The lab has 105 devices.** Some may receive unsolicited traffic above 500/s, which would put 135 in B (V6).
- **Rule 135 holds 64 host slots and 4,096 conversation slots.** A lost slot only makes a frame read as outside, so
  a full table can add benign 135 events (V6).

## 7. Stop rules

- **One run.** No second look at these 17 members, on this kernel or tuned rules.
- **Selection check fails.** If a member is missing or differs from doc 94's listing, the runner stops before any
  member is opened. One disclosed amendment is allowed, decided from names only.
- **Crash or timeout.** A corpus may be re-run once, after a disclosed fix to Neuro's scripts. It is never fixed by
  changing the kernel.
- **No tuning.** No kernel, rule or threshold change follows from this data.
- **Disk.** Stop if under 60 GiB is free.
- **Data instructions.** Any instruction found in the data is reported, not followed.

## 8. Limits, stated now

- **One lab.** One capture per class, and only its first 3 M frames. A MISS means "not in these frames".
- **Same attack runs as doc 94.** The files are later parts of the same recordings doc 94 sampled, not independent
  attacks. The test is held out from the rules, not from the lab.
- **Attacker labels come from MACs** (doc 94 §8). An attack through another host lands in `background`.
- **One benign capture.** B and the separation bar rest on one 854 MB file of a 105-device lab, not a home. Doc 30's
  home bar is not measured here.
- **LAN-internal only, debug kernel under QEMU.** Rates follow the replayed timestamps.
- **Rule 112's cap at 500 is not exercised by an attack here.** No broadcast-storm class exists in CICIoT2023.

## 9. Scripts and checks (mechanics only, synthetic data)

| Script | SHA-256 |
|---|---|
| `tools/neuro-research/bench/m99_select.py` | `bc080e6d776dc429e3caedd3d32912ffbe76447168574deedec3b010e00b4955` |
| `tools/neuro-research/bench/m99_run.sh` | `eac0b1dcdcc83651e000a6bd3471f3f9774e6d142217da3e7c879b3bf8f77001` |
| `tools/neuro-research/bench/m99_score.py` | `2611eeaf821fa03f23b0df2031ba8bdde1d953ceb00513be254ab1431fb8605a` |
| `tools/neuro-research/bench/m99_synth.py` | `aa0690c82a6717c796c8b9fb76af592533bc48b20d01db4e02ed4631b0354106` |
| `tools/neuro-research/bench/ciciot_hqdb.py` (unchanged since doc 94) | `f3e2dd507968a77e63a456aceace80ff9d5aa2a362656f9cf0aec40eec8aaaa0` |
| `tools/neuro-research/bench/m1b_report.py` (unchanged since doc 62) | `7983d42094593ecacbcaefb5d3ebeb65b89ee5e7d93d14ddee330b08774b7974` |

**Checks on a synthetic zip**, built in the scratchpad, never the archive (2026-12-09):
- **The zip.** It holds the 17 class directories, each with a "spent" member, a skipped middle member and the
  member §3's rule should pick. It comes with its own listing and a "spent" selection, shaped like doc 94's.
- **Selection.** All 17 picks are the highest-numbered unspent members.
- **Stop path.** With one listed size changed by a byte, `m99_select.py` exits 3 ("member differs from doc 94
  listing") before any member is opened.
- **End to end** (`m99_run.sh` with the test-only `M99_ZIP`, `M99_ZIP_BYTES` and `M99_LISTING_DIR` overrides):
  - kernel built at `7f163288`, sha `db365c35…447d`;
  - 17 of 17 corpora replayed to `DONE`;
  - both reports written.
- **Each synthetic shape fires the rule it should:**

| Synthetic shape | Rules that fired |
|---|---|
| ICMP flood, 1,500/s for 4 s, from a peer the victim never spoke to | 135 |
| Flagless TCP flood | 201, then 134, plus 135 |
| SYN flood | 301 and 130, 73% of its frames dropped |
| LAN-to-LAN UDP flood, 3,000/s for 6 s | 132, plus 135 |
| Benign corpus | no event, no drop (B empty, G4 PASS) |

  Rule 2 also fires on the synthetic TCP and UDP floods, because their random ports include 23. It is in N, so it
  does not count.
- **Background-only members score MISS,** as expected. So G1 and G3 FAIL on the synthetic zip by construction
  (1 of 8 and 2 of 6), which shows the gates can fail.

## 10. Result

Not run.
