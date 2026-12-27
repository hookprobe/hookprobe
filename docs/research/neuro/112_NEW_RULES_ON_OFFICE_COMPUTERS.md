# 112: Do the two new rules stay quiet on computers? (2026-12-26)

**Status: RUN ONCE, both gates PASS (§6): 0 alerts from either rule in about 20 full days of office-computer use.**
Sections 1 to 5 are the pre-registration as merged in hookprobe/hookprobe#2937, unchanged.

## 1. Question

Neuro has asked HomePods for two observe-only rules: `elf_http` (doc 110) and `slow` (doc 111). Both passed held-out
tests with 0 home alerts, but those homes held **smart devices only**. Docs 110 and 111 both name computers as the open
question. **How often do the two rules alert on ordinary computers with no attacker in control?**

## 2. Data, and what has been seen of it

**CIC-IDS2017**, the five daily captures (UNB CIC, July 2017; 52.4 GB, pcapng), sealed by intel-data and now on the
THINKPAD drive. Evaluation only, never training. Citation: Sharafaldin, Habibi Lashkari, Ghorbani, ICISSP 2018.

By the publisher's page (read 2026-12-26): 12 machines (5 Windows, 1 Mac, 4 Ubuntu desktops, 2 Ubuntu servers) and a
domain and DNS server, 9:00 to 17:00, Monday to Friday, taken at a mirror port. Monday has no attack.

**Already read, disclosed:** docs 95 and 96 read all five days in full for web rules, and are spent for those. Neuro
knows their web-rule counts. Nobody has looked at unanswered connections or program downloads in them, and neither
rule was built or tuned on them. So they are not unseen, but they are unused for this question.

## 3. What is counted

- **Rules:** exactly as in docs 110 §2 and 111 §2, with the unchanged scanners.
- **Machines:** the 13 addresses on the publisher's list, five days each.
- **Left out of C1 and C2, reported apart (C4):** the machines an attacker controlled that day. Thursday .8 and .25;
  Friday .5, .8, .9, .14 and .15. That leaves 58 machine-days. The two servers stay in: they were attacked, not taken over.
- **.25 on Friday is counted.** An attacker controlled this Mac on Thursday from 14:53 to 15:00, and the page does not
  say it was cleaned. Counting it is the strict choice; any Friday alert from it is also named on its own line.
- **One alert** is one machine on one day, and for `slow` also one port.
- **Rate:** per 24 hours in which the machine was present, not per working day. `presence.rs` counts, for each machine
  and day, the 10-minute slots in which it sent anything. A machine that sent nothing that day is left out. If all 58
  machine-days are present for about 8 hours, that is about 19 full days, and the bar allows 2 alerts per rule.

| Gate | Pass when |
|---|---|
| **C1** | `slow`: at most 0.14 false alerts per machine per 24 h |
| **C2** | `elf_http`: at most 0.14 false alerts per machine per 24 h |
| C3 (reported) | highest readings per meter, and what rule 133 does |
| C4 (reported) | alerts on the machines under attack, and from addresses not on the list |

The two gates are separate: one rule can pass and the other fail.

**Prediction:** C1 passes (about 85% sure), C2 passes (about 85%). The likeliest `elf_http` alert is an Ubuntu machine
fetching a bare program over HTTP; packages are archives and do not match. The likeliest `slow` alert is a browser or
mail client meeting many dead servers.

## 4. What a result would mean

- **PASS:** the rule may be proposed for office-like computers in observe-only mode. The two requests to HomePods stay as
  they are, with this result added.
- **FAIL:** the request is changed to say so before anything is built. The likeliest cause is reported. **No threshold
  is changed on this data.**
- **Not shown either way:**
  - **File sharing, games and network tools.** The publisher simulated 25 users with HTTP, HTTPS, FTP, SSH and email
    only. File sharing is the main worry for `slow` (doc 111 §5) and stays open.
  - Software from after 2017, and phones.
  - A true rate. With 0 alerts in about 19 days the 95% upper limit is about 0.16 per day, slightly above the bar.
    A PASS with 1 or 2 alerts is weaker still.
  - The field study (M6) is still needed before any rule alerts an owner.

## 5. The run

`tools/neuro-research/bench/officepc/run.sh` reads each file once. The same bytes go to both scanners, to
`presence` and to the hash, so nothing is copied off the drive. It stops at the first wrong hash or crash. `score.py`
prints counts and the last part of the lab addresses only. It refuses to score an incomplete run, or one where any tool's
packet count for a day differs from the count docs 95 and 96 found (`FRAMES`): the hash proves the file, this proves the
tools read to its end. All three tools count enhanced packet blocks; `presence` reports any other kind, and one is
enough to refuse the score.

| File | SHA-256 |
|---|---|
| `officepc/run.sh` | `9505d5517c948715eabe028bfd053d80f1ffd5f687158a1c3cf0ebaa9799c3c1` |
| `officepc/score.py` | `227ab34c1269fe0e3177b8d13404022bbcec5480a86ed55247b3da6862e134d3` |
| `officepc/presence.rs` | `a6888531ac2dc1656aa219105148cf0da84d61fd5040c24924380a1c2dd569dd` |
| `officepc/FRAMES` | `ae89a6ed1d5f403f45fee99d981cd957d43ad83e5f270e16f2381f601071d037` |
| `officepc/SHA256SUMS` (the registry's hashes) | `90009c43d07a063820c7e7163be72aedf570aaa998702546931c5ee816ae073c` |
| `slowscan/slowscan.rs` (as in doc 111) | `37563a0e382a35910e0609acd29117d6a6524116ca8838055460678bdde5683f` |
| `dropscan/dropscan.rs` (as in doc 110) | `a246ea4f892492dab522733b0b964b7de2066392cb73f0df43e3b398e04a684f` |

- **Checked on made-up captures only:** planted alerts of every kind land in the right row, an absent machine
  leaves the rate, and a wrong hash or packet count gives no score. intel-data repeated the check on its own captures
  with the first version of the scripts, and asked for the presence and packet-count checks.
- **One run.** If the drive drops out or a tool crashes before a score is printed, the run is repeated from the start
  and that is disclosed. After a score is printed there is no second run.
- Listing the drive's folder is not needed: the five names are fixed in `SHA256SUMS`.
- The scanners' output holds lab addresses only and stays outside the tree.

## 6. Result (one run, 2026-12-26)

On the operator's go ("Yes, run it"), after both the plan and the registry entry were merged. Read 06:03:39Z to
06:24:40Z, scored once at 06:24:46Z. No crash and no drive drop. All five hashes matched, and every tool's packet count
equalled `FRAMES`.

| Gate | Result | |
|---|---|---|
| **C1** `slow` | **0 false alerts** | **PASS** |
| **C2** `elf_http` | **0 false alerts** | **PASS** |

- **Base:** all 58 machine-days present, 5.7 to 8.7 hours each, 19.94 full days in all. 56,370,702 packets, 510,721
  outgoing connection attempts, 536,453 HTTP replies (these three totals cover every machine in the captures).
- **C3:** the highest `slow` reading on a counted machine was **10** unanswered addresses on one port in 10 minutes; the
  limit is 32. The homes' highest was 7 (doc 111 §8). Rule 133's meter reached 9 of 64 and never alerted.
- One meter that is **not** proposed as a rule, failed calls to a single address in an hour, reached 93 on a counted
  machine. A rule on that meter would have to deal with ordinary computers first.
- **C4:** no alert on the machines under attack, and none from addresses off the list. So these captures say nothing
  about detection by either rule; that rests on docs 110 and 111.
- **Prediction:** both gates were expected to pass, and did.

**What it means.** The two rules may be proposed for office-like computers, observe-only. The requests to HomePods stay
as they are, with this result added. Three limits:

1. **It is not a measured rate.** With 0 alerts in 19.94 days the 95% upper limit is 0.150 per day, still just above the
   bar of 0.14. (§4 said about 0.16, for 19 days.)
2. **C2 never met its hardest case.** The scanner saw no Linux program at the start of any HTTP reply, in either
   direction, so as far as it can see no machine fetched one that way. C2 shows that `elf_http` does not misfire on ordinary replies. It does
   **not** show that it stays quiet when someone downloads a tool, which §3 predicted as the likeliest false alert. By its
   definition the rule would alert on that.
3. **Simulated users of 2017,** with no file sharing, games or phones (§4). The field study (M6) is still needed.

**No blind spot of a known kind** (counted afterwards, 2026-12-26): the scanners cannot see a client with a public IPv6
address, a frame with IP length 0 or odd VLAN tags. None of the 56,370,702 frames is one, and none was cut short.

**Recount.** intel-data recounted from the output files, not from the captures: 0 alerts of any rule on any day, 58
machine-days, 19.94 days, and every packet count equal to `FRAMES`. They also raised limit 2.

The five captures are now **spent for these two rules**. SHA-256 of the list of output hashes, made before scoring:
`2191aa6649bcb3ead33537c4e35a5ea3e47f3a82ee8e8e8f6a499088829a0dff`.
