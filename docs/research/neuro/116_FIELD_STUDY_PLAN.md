# 116: Field study in a lived-in home (M6): plan (2026-12-27)

**Status: SHELVED by the operator on 2026-12-27, before any start.** Nothing ran, and no household traffic was read for it. intel-data had passed the plan and the tools of commit
63b8cfd36 with the hashes of §10, tested on made-up traffic only, on macOS and 64-bit ARM Linux (§10.2). The tools stay in the tree. Taking it up again needs a new decision by the
operator and every open point of §9, consent included. **Until it has run, no text may say that these rules are proven quiet in a lived-in home.**

## 1. Why

Four open questions of doc 63 §9 wait for the same thing: ordinary traffic of a home with computers, phones and newer devices.

| Question | What is known | What is missing |
|---|---|---|
| Rule 118, bulk upload | quiet on three public sets; 2 alerts in 24 h of a real household (doc 115 §8) | a rate per device; uploads over IPv6 |
| Rule 117, lateral movement | quiet on office computers (doc 115) | homes where devices connect to each other |
| Rule 150 (`slow`) | 0 on smart devices and office computers, 1 in 9 phone days (docs 111, 112, 114) | file sharing, games, phones for longer |
| `elf_http` and the Mirai control protocol, not in the kernel yet | 0 on homes, office and phones (docs 110, 112 to 114) | games, updaters and tools of a current home |

**The question:** how often does each of the five alert in one real home in 14 days, and does the owner recognise the cause?

## 2. What exists

- **DET-01:** 24 hours of a household's LAN mirror, captured on 2026-11-12, headers only, by the operator's decision; kept on the capture
  host and never uploaded. HomePods replay them through the kernel. It counted alerts for the whole home, not per device.
- **The counters** `slowscan`, `dropscan`, `ctlscan` and `bulk` read a capture on standard input, so `tcpdump -w -` can feed them live.
- **heqk itself** keeps detections sealed on the device (`evlog.rs`, about 82,000), but does not record for how long each device was present,
  which a rate needs. Two of the five rules are not in it.

## 3. Method

**Count live and store no traffic.** `tcpdump` hands each frame of the LAN mirror to one runner in memory. Only the files of §4 are written.
A stored capture would not do: `elf_http` and the Mirai protocol need the first bytes of a connection, which DET-01 zeroes for good reason.

**What is a device.** A hardware address is not enough here: in DET-01 the home router forwards for four of its Wi-Fi clients, so their frames carry its
address, and phones change theirs.
- The operator writes a **device list** before the start: number, type, IPv4 address (reserved on the home's router for the 14 days) and hardware address.
  **Only listed devices get days and alerts.** New private addresses fall out this way.
- **A frame is kept when a listed device is at either end,** and dropped at once otherwise. Rule 117 needs unlisted neighbours as targets, and `slow` needs the
  answers from outside. So a guest's frame to a listed device is seen in memory; nothing of it is written, except as one neighbour in a count.
- **A frame belongs to a device when the IPv4 address is the device's and the hardware address is the device's own or the router's.** With any other
  hardware address it is dropped and counted: another device may have taken the address. IPv6 is placed by the hardware address, and only if it is the device's own. IPv6 behind
  the router's address cannot be placed: its bytes are one total, and those devices are named as "IPv6 not measured".
- **An identity check of one hour comes first,** with its own yes. It reports only counts: listed devices seen, listed devices whose IPv4 and hardware
  address do not match, frames not placed. The study does not start until every listed device is placed or taken off the list.

**What each counter sees** (tried on made-up packets on 2026-12-27, the second copy with the same TTL and with one lower; `bulk` as in doc 115):

| Rule | IPv6 today | A packet delivered twice | Lost at the daily restart |
|---|---|---|---|
| 118 | no, like the kernel; the shadow meter below | counts once | up to 15 minutes |
| 117 | yes, if the hardware address is known | counts once | up to 5 minutes |
| `slow` | no, like the kernel | no second alert | up to 10 minutes |
| `elf_http` | yes, but a device with a public IPv6 address is not marked as inside | no second event | a download in progress |
| Mirai protocol | **misses devices with a public IPv6 address** | no second event | the open connections |

**New work, all in `tools/neuro-research`:**
1. **The runner:** takes frames, applies the device list, and starts the counters afresh each day at 04:00 local time. The counters print addresses and times today,
   so their raw output goes through memory only; no core dumps, no error text on disk.
2. "Inside" for `elf_http` and the Mirai protocol comes from the device list, so public IPv6 addresses count.
3. A **shadow meter for IPv6:** what rule 118 would say if it counted IPv6 bytes. Reported, no gate.
4. Presence in 10-minute slots, held in memory; only the day's total is written, since slots would show when people are at home.
5. A count of frames lost by `tcpdump`; days with more than 1% lost are handled as in §6.
6. **Two counters side by side.** Each kept frame goes to Neuro's counters and to counters written apart by intel-data, both in memory. Written per day: for each rule,
   equal or not, and how many alerts differ. For `bulk` the second one exists; for the others it is checked or written. The shared filter has its own check: a second count
   of kept and dropped frames, by separate code.
7. **A live test each day at 04:00,** before counting starts: a short made-up capture with one known alert per rule goes through the same path under a test number.
   Written: how many of 5 were seen. A zero after 14 days then means quiet, not a dead counter. A day whose test fails is not counted, and is named.
8. **How much there was to be wrong about,** per day: plain HTTP answers, new connections to the outside, connections on the six ports of 117.
9. **Tests on made-up traffic:** no address, name or payload in any written file, also after a crash; twice-delivered packets; a load test on the Mac at the line rate
   with both sets of counters.

## 4. What is written, who sees it, when it goes

| File, on the capture host only | Holds | Who opens it | Deleted |
|---|---|---|---|
| Device list | number, type, addresses | the runner and the operator | at the end |
| Alert questions | rule, device number, 10-minute slot, port, size | **the operator only** | at the end |
| Day counts | per rule and device number: alerts, full hours present, highest reading, what §3.8 lists; whether the two counters agree | nobody before day 14 | after the recount |
| Health | running, daily live test, frames lost, frames dropped, disk | Neuro, daily | at the end |

- **Neuro sees only health until day 14.** This is an **agreement, not a barrier**: a session with root on that host
  could open the other files. They belong to another account so that nobody opens them by accident.
- **Consent:** every adult who lives there agrees before the start. For a child's device a parent agrees, and the child is told; the operator may also leave it off the list.
- **Never written:** payload, DNS names, web addresses, outside addresses.
- **In the tree:** counts per rule and type. Types with fewer than 3 devices are joined, so that no line describes one person. If the joined group itself has fewer than 3 devices, no type is shown at all.
- **Stop at any time.** Anyone in the home can end it; the counts of their devices are then deleted. How is in §10.3. The result says how many devices were taken out, and below the
  minimum of §6 there is no verdict.
- Numbered devices are still personal data. intel-data's registry gets an own entry before the start: sensitivity high, evaluation only, never training, no copy
  elsewhere, the consent (who and when, without names), the legal basis, where it runs, the deletion date, the tool hashes and this plan's commit.

## 5. What counts

One alert is one device on one local day, for each rule. **Every alert counts against the rule,** whatever the operator thinks of it. The one exception is a
confirmed compromise, shown by something other than the alert; it is named apart, and the study ends for that device, since help comes before measurement.

Within a day the operator answers each alert question: **expected**, **unknown** or **unwanted**. No answer counts as unknown. The answers are reported beside the
gates and change none. A port and a size may not be enough to recognise a cause, so "unknown" is no sign of an attack.

**Test traffic of our own is not household traffic.** The Mac that runs these sessions, the bench CM5, the Pi and the router's own polls stay off the device list.
DET-01 already met this: a bench script's SSH polls set off a rule.

## 6. Gates

| Gate | Pass when |
|---|---|
| **F1 to F5** | for each of the five rules: at most 0.14 alerts per device and 24 h |
| F6 (reported) | the 95% upper limit of each rate, how many different devices alerted, the operator's answers |
| F7 (reported) | IPv6: what the shadow meter would have alerted, the share of upload bytes over IPv6, and the part that could not be placed |

- **Enough data:** at least 100 full device-days, at least 3 computers or consoles and 3 phones. Otherwise the result is reported without a verdict.
- **What it can show:**

| Full device-days | Alerts the bar allows | Alerts up to which the 95% upper limit is also below the bar |
|---|---|---|
| 140 (10 devices, all day, 14 days) | 19 | 12 |
| 100 (the minimum) | 14 | 7 |

- **Days with more than 1% of frames lost** are left out of the days, but a large upload is just what makes `tcpdump` lose frames. So their alerts are counted and
  shown, and **a gate passes only if it also passes with those days and alerts put back.** With more than 2 such days there is no verdict for rule 118.
- **Failed days** (the live test missed a rule, a counter died, or a segment was cut off by a crash or a reboot) give no device-days, but their alerts are shown, and
  **a gate passes only if it also passes with those alerts put back,** without time for them. More than 2 lost-frame and failed days together: no verdict for rule 118.
- **Our own checks must agree.** If the second counters differ on any counted day, or the filter check on any day, no gate passes until the difference is explained; it is reported as open.
- Alerts cluster on one device or one evening, so these limits are the best case.
- **Rule 117 is tested** only if listed devices connect to each other on its six ports and the mirror shows it. Traffic between two Wi-Fi devices may stay inside the access
  point, unseen. Before the start the operator makes one harmless connection for each pair of paths (cable to cable, cable to Wi-Fi, Wi-Fi to Wi-Fi), and the runner says
  which it saw. Paths it does not see are named in the result. During the 14 days nobody creates such connections for the study.
- **One look:** totals are opened once, after day 14. No limit of any rule is changed on this data.
- A pass reads "quiet **in this home**". One household is not a rate for homes.

## 7. After day 14

The runner stops and the day counts are hashed. Neuro scores once. The recount uses the day counts, on the capture host. It checks the scoring.
No traffic is kept, so **the counting cannot be repeated**; the second counters of §3 stand in for that. If the two disagree, the difference is reported and decides
nothing by itself.

## 8. Prediction

Rule 118 is the one most likely to fail (about 50%), through photo backups and camera uploads. `slow` passes (75%), unless somebody shares files.
117 is most likely not tested (60%). `elf_http` and the Mirai protocol pass (90% each).

## 9. Decisions for the operator

1. **Whose home, and who agrees.** Decided 2026-12-27: the operator's own ("My home"). **Open:** the consent of every other adult who lives there. The plan assumes that this
   is the household of DET-01, where a mirror exists.
2. **Where it runs.** The mirror is on fortress001, HomePods' box and the home's router. A program there needs the operator's yes and HomePods'
   agreement on load and time; two sets of counters need about twice the computing time. **The fixed addresses are a change on that router,** so they need both as well.
   Without it: a second small computer on a mirror port.
   **Memory:** the machine needs about 1.5 GB free for the study. The counters together used about 1.1 GB on a deliberately extreme made-up day (§10.1); a home should need far less, but that is not measured.
   **Linux settings:** no program that receives crash dumps, and no swap on disk unless it is encrypted.
3. **An optional first step without new capture:** one count of uploads on the stored DET-01 day. It would show how many devices that home has, whether they can be told
   apart, and whether the two uploads came from one device. It is household data, so it needs its own yes, and the runner's filter first. Output: numbers only.
4. **When.** After HomePods' 24-hour run, and not while the network is being rebuilt.

Each of these is asked for separately: the identity check, the study, and the optional step. Before a start the tools are written and tested on made-up traffic, intel-data
passes the plan, and the hashes are recorded here.

## 10. The tools (2026-12-27)

`tools/neuro-research/bench/homestudy/`. The runner starts the capture command, applies the device list, and **replaces every home address by a number
before any counter sees the frame**. The four counters of docs 110, 111, 113 and 115 are used unchanged, and their output stays in memory.

| Point of §3 | How it is done |
|---|---|
| "Inside" for public IPv6 addresses | a listed device has the same private number in both, so every counter takes it as inside |
| Rule 117 over IPv6 | the attempt is given to `bulk` as IPv4 between the same two numbers, as the kernel names both ends by their IPv4 address |
| Shadow meter for 118 | a second `bulk` also gets IPv6 traffic to and from outside, as IPv4 packets of the same length |
| No address in a file | the files hold numbers only; core dumps are off; a fault prints a line number, never its message |
| Carrier addresses, 100.64.0.0/10 | not given to `slowscan`, which takes them for the internet; the kernel's rule 150 does not (found by intel-data) |
| Second counters, filter check | two optional programs, compared per rule and per day |

**Tested on made-up traffic (`test_homestudy.py`, `test_score.py`):** each rule alerts on the right device, over IPv4, over IPv6 and behind the router's hardware address;
guests and taken-over addresses do not; on 40 random homes the runner gives the alerts that the counters give without it; no address, name or payload is in any file or
message, also after a crash, a damaged capture or a wrong list. Of 32 mistakes planted in the runner and the scorer, 31 are noticed; the other one changes no result.

**The second counter** (`side.rs`) and **the filter check** (`keepcheck.rs`) are intel-data's. The counter covers all five rules and is written from the kernel and from docs 110 and 113; its
signs for `elf_http` and Mirai were taken from our scanners, so those two are a second implementation, not a second reading of the idea. The filter check is written from the rule in words.
- On 100 random homes with IPv6 the first version of the counter differed once: it counted a neighbour seen over IPv4 and IPv6 twice, because the runner's address scheme had not
  been explained. The version recorded here is equal on all 100 (232 alerts).
- The filter check is equal on 60 random captures: 8,049 frames kept, 15,951 dropped, with tags, cut-off frames, strange hardware addresses and both address families.
- **Made to disagree on purpose:** a counter that does not see port 445 differs in rule 117 only; a filter check that does not know the router differs only where a device is behind the
  router. The scorer reports both kinds. The first version of the scorer would not have reported the filter's; found by this test, before any data.
- Speed and memory over a full day are not tested for any of the programs.

### 10.1 After intel-data's review (2026-12-27)

intel-data compared the address replacement with its own on 150 random homes: no difference. It found seven faults, all mended before any data:

| Fault | Now |
|---|---|
| A limit of 0 does not stop crash dumps on Linux when the kernel hands them to a program (shown in a test machine) | the runner does not start on such a host; the same for swap on disk |
| A capture that ignores the stop signal hung the study in silence | after about 14 s the day is written; if the capture still runs, the runner stops with a message. A counter that hangs stops it too |
| With captures ending before 04:00 the study ran past the agreed days | the day is checked before a frame is counted; the scorer refuses a day above 14 |
| No way to go on after a reboot | `--resume`, same folder: first day, agreed end and time zone come from the first start; devices may be taken out, none added |
| The scorer said nothing when the checks differed | such a gate is open, not passed |
| Alerts on failed days vanished | §6 |
| A joined group could be one device | §4 |

Also: the live test covers IPv6 for rule 117 and Mirai; frames from outside the listed IPv6 prefixes are counted; one question per alert and day.
**A second round, same day:** without its start file a study cannot be resumed (before, it began again at day 1, past the agreed end); the file is written whole or not at all.
The closing row of a segment is written last, after the disk has its counts; a segment without whole counts makes a failed day, and a line cut by a power loss does not stop the scorer.
If the capture gives no figure for lost frames, `check` says "do not start" and a study stops after its first segment, because rule 118 could get no verdict.

What a crash loses: the counts and alerts since the last 04:00 are in memory only, and are gone. The day is marked as failed.

**On Linux** (a throwaway virtual machine): `test_linux.py` and `test_homestudy.py` pass, and the identity check works with the real `tcpdump` on an isolated made-up network.
**`test_linux.py` must never run on the machine of the study:** it changes how that machine handles crashes and swap. It asks for `--throwaway`.
**The first version of the crash test proved nothing.** It sent one SIGSEGV, which does not end a Rust program, and the shell allowed no core file anyway, so it passed without a crash. intel-data
found this when it repeated the Linux tests on 79e73b6e8, repaired the test, and ran it with the protection (no core file) and without (a core file from all seven programs).
The version recorded here allows core files first, shows that an unprotected program leaves one, checks that each program really ended, and judges each by its own file. Neuro ran it both ways with
the same result, and intel-data repeated this version on Linux with its own builds: all seven programs crashed and left no core file, the control left one.
Of 29 mistakes planted in the new code of both rounds, 28 are noticed; the other one changes no result.

**A full made-up day, on the Mac:** 40,000,000 frames (about 40 GB) with the second counter and the filter check in 58 s; all agree. Memory: runner 13 MB, `side` 102 MB, **`bulk` up to 491 MB,
and two of them run.** That day had 1,000,000 pairs of device and outside address, far more than a home should have; the need grows with the pairs. intel-data's smaller day (4,000,000 frames,
50,000 outside addresses, also on the Mac) needed 15 MB for `bulk`, 27 for `slowscan`, 6 for `dropscan`, 6 for `ctlscan` and 9 for `side`. **A small router may not have that
memory. Its own load and memory are not tested.**

**Load, on the Mac (M5 Pro):** 1,000,000 full-size frames in 1.2 s, 2,000,000 small ones in 1.1 s; with the second counter beside it 1.4 s and 1.3 s. A line of 1 Gbit/s carries about 81,000 full-size frames a
second. The machine that would run it is not tested.

**Limits found while building:**
- **Memory can be swapped to disk.** The runner cannot prevent that for the counters. It does not start with swap on disk, unless the operator says that it is encrypted.
- The device list itself holds addresses, in one file on the capture host (§4).
- If the capture program gives no figure for lost frames, the day counts as one with lost frames.
- An alert question can name only what the counters know: port, size, and a 10-minute slot.

### 10.2 What the pass covers

- **These hashes only:** `homestudy.rs`, `score.py`, `side.rs`, `keepcheck.rs` and the four counters, as in the table. A change to any of them needs a new pass.
- **macOS and 64-bit ARM Linux. Not x86_64:** if the place is an N100 (fortress001 is one) or another PC, the programs are built for it and `test_homestudy.py` runs there on made-up
  traffic first, never `test_linux.py`; intel-data repeats it.
- **Made-up traffic only.** Load and memory of the real machine are untested. The one-hour identity check is the first time that any of this meets real traffic.
- **It is a pass of the tools, not permission to start.** Consent, place, reserved addresses, identity check and start are asked of the operator one by one. intel-data sees each question and
  answer word for word, and writes the registry entry when consent, place and dates are there, before the first frame.

`second/` holds intel-data's two programs, copied unchanged.

| File | SHA-256 |
|---|---|
| `homestudy/homestudy.rs` | `98072e613d3035e820284f9dea9e0a0b1ca656c3707f384531ccfbf7d293e2bc` |
| `homestudy/score.py` | `a39e6767caaa0fefdd2db9d27a679ebe7da39a64b8edd770fd7704a4b514c049` |
| `homestudy/test_homestudy.py` | `70936b32b4b00cb7bee030b0fea7b5143e4fa0685422d863d730d2e7a7c3daea` |
| `homestudy/test_score.py` | `8c22e00169fb44d30b0c156af75433831945c64fefe586558c196af190efca51` |
| `homestudy/test_linux.py` | `d287d00114f2d1512f5a02723c055c8551c516744012bb801aab171a08ab5295` |
| `homestudy/genday.rs` | `d2f11da9a37f1926ff1d3166461b4eeb706278041aac0063a09ab640707560a1` |
| `homestudy/second/side.rs` | `06ffbc72e786f982baded4435fe2ab43b65d96c255b377dd217a6ed55a61a55e` |
| `homestudy/second/keepcheck.rs` | `a8d8ef8b8315c3f948e77cf9412f3ab56ce048579e00df35860f24ff37583501` |
| `bulk/bulk.rs` | `e5bc96f9b19bc73fe54f09edc22ccd664a31d89203f06aee913e5c1726b4500e` |
| `slowscan/slowscan.rs` | `37563a0e382a35910e0609acd29117d6a6524116ca8838055460678bdde5683f` |
| `dropscan/dropscan.rs` | `a246ea4f892492dab522733b0b964b7de2066392cb73f0df43e3b398e04a684f` |
| `ctlscan/ctlscan.rs` | `9fb0f3813cdafea7a7ab7cd85f0054150ee7086a94c79173a374b2d7c04dfe9d` |

### 10.3 Taking a device out

`takeout.py <device list> <output folder> <device number>` keeps the promise of §4. It is a separate program, so the files that intel-data passed are unchanged. **intel-data has
not tested it yet; that is needed before a start.**

1. Create the stop file of the capture command and end the capture, so that the runner closes the day so far. The program refuses while a runner is running.
2. Run it once for each device of the person who stops.
3. Start again with `--resume` and the shortened list. The runner refuses a list that names the device again.

| What | What happens |
|---|---|
| the device's line in the list, with its addresses | deleted |
| its rows in `counts.tsv` (C, A, V), `questions.tsv` and `start.tsv` | deleted |
| unfinished rows of `counts.tsv` and `questions.tsv` | deleted, because they could be its own |
| T and X rows, `health.tsv` | kept: totals of the whole home, without a device number, that cannot be split. People are told this before they agree |
| `taken-out.tsv` | one line for each device taken out, without its number, for the result |

Deleting here means that the rows are gone from the files. It does not wipe the disk, and copies made elsewhere (backups, snapshots) are not reached.

Tested with the real runner on made-up traffic (`test_takeout.py`, 19 checks): no row of the device is left, every other row is unchanged, the scorer runs before and after, the
study goes on without the device, and a power cut between two files is repaired by running it again.
