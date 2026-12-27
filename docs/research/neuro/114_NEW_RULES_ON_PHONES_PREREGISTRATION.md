# 114: Do the new rules stay quiet on phones? (pre-registration, 2026-12-26)

**Status: run and scored once, 2026-12-27 (§6). All seven rules PASS on the counted days, but the Android counted only 2
of its 7 days, and `slow` passes by one alert. With no day left out it would have failed.** §7
describes the hours of the false alerts. §1 to §5 are the plan as merged before the data was opened.

## 1. Question

Three pieces of work gave signs that stay quiet in homes with smart devices: `elf_http` (doc 110), `slow` (doc 111) and
the five bot-control signs (doc 113). `elf_http` and `slow` were also quiet on simulated office computers (doc 112). None
has met a phone used by a person. **How often do they alert on two phones in daily use?**

This look comes before a rule request for the doc 113 signs, and adds to the two requests already with HomePods.

## 2. Data, and what is known of it

**CTU-SME-11** (Stratosphere Laboratory, CTU Prague, 20 to 26 February 2023, CC BY 4.0): the archives of one Android
phone (Nokia) and one iPhone (Xs), each sealed by intel-data before download.

- **Known to Neuro:** the public registry entry (device names, archive sizes, seven days, labels exist). Nothing else.
- **Known to intel-data:** the README and the per-device totals, which it has not passed on. From the README it told Neuro
  only the layout (one folder per day with tcpdump captures, one private IP per device) and that devices were "infected
  with malware or exposed to Internet attacks, and factory reset to restore benign behavior".
- **People:** volunteers used the phones. The publisher states their consent, and that they were told not to use personal
  accounts. **Counts only.** No content, address, name or destination in this file, in a message or on the screen, and no
  attempt to learn who they are or what they did.
- **Same lab** as CTU-13 and IoT-23. That matters less here, because the question is about harmless traffic.
- **The MacBook of the same set stays sealed.** It is the held-out computer for whatever is changed after this look.

## 3. What is counted

- **Rules and scanners, unchanged:**

| Rules | Scanner | SHA-256 |
|---|---|---|
| `slow` | `slowscan/slowscan.rs` | `37563a0e382a35910e0609acd29117d6a6524116ca8838055460678bdde5683f` |
| `elf_http` | `dropscan/dropscan.rs` | `a246ea4f892492dab522733b0b964b7de2066392cb73f0df43e3b398e04a684f` |
| `irc`, `mirai_hello`, `mirai_ping`, `gafgyt`, `text_ping` | `ctlscan/ctlscan.rs` | `9fb0f3813cdafea7a7ab7cd85f0054150ee7086a94c79173a374b2d7c04dfe9d` |

- **The phone, not the capture.** A capture may hold other devices, and a phone changes its addresses, a reset even its
  hardware address. `phones/phone.rs` starts, in each file, from the publisher's private IP, takes every hardware address
  that sends from it, and then every IP those send from. If one of them also sends from another private IPv4 in the same
  10 minutes, more than once in the file, it is a router or the like, and only the publisher's IP counts. (Once is a phone
  changing its address.) The same holds where a capture has no hardware addresses.
- **Alerts of any other client** are reported apart, as a number. If the publisher's IP never sends in a file, that file
  gives no time and no alert to the gates. The number of such files is printed beside every verdict, and an alert of
  "other clients" in one of them may be the phone's.
- **One alert:** for `slow`, one phone, one UTC day and one port; for `elf_http`, one phone and one UTC day (both as in
  doc 112), also when the day is spread over two files. For the five signs, one event, which is one connection (as in
  doc 113). `slowscan` names only the first day of an alert that repeats within a file; each further day is counted, and
  is never left out.
- **Rate:** alerts of both phones together per 24 hours in which they were present, from the 10-minute slots in which a
  phone sent anything (as in doc 112). Each phone is printed too.

**What the scanners cannot see.** They are frozen, so this is measured, not changed:

- **Payload frames** between the phone and public servers are hidden from `elf_http` and the five signs when the phone uses a
  public IPv6 address (the scanners take only private clients as local), when the IP length is 0 (the network card
  joined segments), under more than one VLAN tag or a tag other than 8100, and when the capture kept only part of the frame.
- **Connection attempts** are hidden from `slow` when they use IPv6, which that rule does not read, or such tags.
- `phone` counts all and hidden, sent and received. Where the phone cannot be told apart by hardware address, all IPv6 in
  the capture counts as hidden.
- **More than 20% hidden on either phone: the gate is "not tested",** unless it already fails. For `slow` the connection
  attempts decide; for the others the payload frames, sent or received, whichever share is worse. **A smaller share can
  still hide an alert,** so a PASS is about the visible part, and the shares are printed beside it.
- Frames of the phone that no tool reads (neither IPv4, IPv6 nor ARP, or IPv6 with an extension header) are counted.
- The scanners silently skip link types other than Ethernet, raw IP and Linux cooked v1, and old pcapng packet blocks.
  `phone` stops the run on those.

**Days left out of the gates, reported apart: two rules.**

- **Gate rule:** a phone-day with a flow that the publisher labels malicious **and that the phone started** (`id.orig_h` is
  an address of the phone). Being scanned or attacked does not take a day out.
- **Seal rule:** a phone-day with any flow labelled malicious. This is the sentence registered before the download. The
  gate rule is narrower and was chosen on 2026-12-26, before anything was listed, because an attacked phone is still a
  phone in normal use.
- The verdicts come from the gate rule. The same table is printed under the seal rule, and the result says so if any
  verdict differs.
- intel-data makes both lists from the labels and gives their hash before the run. Two limits: Zeek can swap the two
  sides when it misses the start of a connection, and an infected phone can be silent for a day, which then stays in.

| Gate | Pass when |
|---|---|
| **P1** | `slow`: at most 0.14 alerts per 24 h of phone time |
| **P2** | `elf_http`: the same |
| **P3** | each of the five signs: the same, and all five together at most 0.14 |
| P4 (reported) | highest `slow` readings, rule 133, the days left out, alerts by phone |

- **Each gate stands alone.** In P3 a sign above the bar is dropped from any rule request. If the five together are above
  it, the one with the most events is dropped, and so on until they fit (doc 113 §6.3).
- **Too little time:** one alert is allowed from 7.15 counted full days on, below that none. Under 3 days the result is "not
  tested", unless it already fails.

**Prediction:** P1 passes (about 85% sure): a phone meeting 32 silent addresses on one port in ten minutes would be a
call or file-sharing app. P2 passes (90%): app packages are archives and do not match. P3 passes (85%): `text_ping` is
the likeliest alert, from an app with a simple keep-alive of its own.

## 4. What a result would mean

- **PASS** means "quiet on two phones for a week", no more. Two phones for seven days are at most 14 days. Even with 0
  alerts the 95% upper limit is then about 0.21 per day, **above the bar**. This look can find a noisy rule. It cannot
  prove a quiet one; the field study (M6) does that.
- **FAIL:** the request to HomePods for that rule is changed to say so, before anything is built. The sign, the port and
  the count are reported; the destination is not looked up. **No threshold or sign is changed on this data.**
- **Silence is weak where the case never came up.** The scanners' own totals are reported: HTTP replies, connection
  attempts, messages to and from public servers.
- **Not shown:** computers, file sharing, games, other phones, software after 2023.
- After the score both phones are spent for all seven rules. As agreed with intel-data before the download, they may then
  serve as practice data for bot-control signs.

## 5. The run

1. After this plan and its registry entry are merged and the operator agrees, intel-data lists and unpacks the two phone
   archives and reads the labels for the lists of days; it records that as its look. It gives a folder with the captures
   only, the list for `run.sh` (hash, label, file name, IP), frame counts and link types from its own reader, and the hash
   of the lists of days.
2. The operator's go, in the Neuro session. One run; every file is read once, and all four tools get the same bytes.
3. The hash of the outputs goes to intel-data before it opens the lists of days.
4. Scored once. The run stops at the first wrong hash, crash or unknown link type. The scorer refuses an incomplete run, a
   missing file, or a frame count that differs in any tool. It prints counts, rule names and ports, never an address.
   intel-data recounts with its own script.

| File in `tools/neuro-research/bench/phones/` | SHA-256 |
|---|---|
| `phone.rs` | `4e459ff2d908c3e807897f8a96d10afc906cd8679783755b4e302f09dbf5e190` |
| `run.sh` | `d01fcb63e247c1ab528188d5809aa557203360e3cf2a50e02bae3982ce10b00b` |
| `score.py` | `b6a9f4ef49a2f7ad2b0946d1cb2a03f1df43919bcddd050bc73fc8948f164b14` |
| `test_phones.py` | `08fa2c4bd7faefefdfa4245db5f2a42734ed4b373588b1bc8cc5adfd3f5f6391` |

- **Checked on made-up captures only** (`test_phones.py`): each rule's alerts, a phone changing its IP or hardware address,
  a router, a file without the phone, two files for one day, an alert that repeats after midnight, each kind of hidden
  traffic in both directions, days left out, too little time, a cut last packet, wrong hash, wrong count, unknown link
  type. 38 mistakes planted in the tools were all noticed by the test.
- **intel-data's own made-up captures** gave three false PASS results on the first version (IP length 0, a second hardware
  address, double VLAN tags). They no longer do.
- If a tool crashes or stops before a score is printed, the run is repeated from the start and that is disclosed. After a
  score there is no second run.
- `slow` forgets its counters at the start of each file, so a ten-minute window across a cut can be missed. The number of
  files is reported.
- The outputs hold addresses. They stay outside the tree, readable by this user only, and are deleted when the recount is
  done and the operator agrees. Their hashes stay.

## 6. Result (one run, 2026-12-27)

intel-data unpacked the two archives with the operator's yes in its session. The operator's go for the run: "Yes, run it".
One run, 07:54:22 to 07:55:23 UTC: 14 captures (one per phone and day), 29,925,187 frames, every hash and frame count
equal, no error. The output hash went to intel-data before it opened the lists of days. Scored once.

| Gate | Rule | Alerts | Per 24 h, gate rule (9.01 days) | Seal rule (8.01 days) | Verdict |
|---|---|---|---|---|---|
| **P1** | `slow` | 1 (iPhone, port 443) | 0.111 | 0.125 | **PASS**, by one alert |
| **P2** | `elf_http` | 0 | 0 | 0 | **PASS** |
| **P3** | `irc`, `mirai_hello`, `mirai_ping`, `gafgyt`, `text_ping` | 0 each | 0 | 0 | **PASS**, each and together |

- **Counted days:** iPhone 7.01, Android **2.00**. Five Android days are left out, because the phone started a flow that the
  publisher labels malicious. The seal rule also takes out one iPhone day. No verdict differs between the two rules.
- **The days left out:** one `slow` alert on the Android (port 443, 23 February). Rule 133 alerted there too, its only
  alert. `elf_http` and the five signs stayed silent on all 14 days.
- **That alert was not the malware.** intel-data compared it with the labels after the score: in the 10 minutes before it,
  all 140 uncompleted connections on that port are labelled benign. Before the rule 133 alert, 413 are benign, 10 unknown
  and none malicious. By these labels it is a false alert of ordinary use, on a day
  the plan leaves out.
- **If no day were left out, `slow` would FAIL:** 2 alerts in 14.00 days are 0.143 per 24 h, and the bar is 0.14.
- **Hidden traffic:** 0.0% on both phones in every direction, no frame nobody reads, no cut file, no alert of another
  client.
- **Was the case ever met?** Over all 14 days: 3,957 HTTP replies, 152,186 outgoing connection attempts, 5,103,247 payload
  messages to and 10,264,524 from public servers. No reply carried a Linux program.
- **Highest `slow` readings** in 10 minutes: Android 144 addresses, iPhone 49, both on 23 February. On every other day the
  highest was 15; the limit is 32.
- **Prediction:** all three gates were expected to pass, and did.

**The cause of the two alerts is not known.** They fall on the same morning (08:55 and 09:28 UTC) and the same port, on two
different phones. That day the scanner counted 3,715 failed calls on the Android and 1,132 on the iPhone, against at most
173 on any other day. An outage of the lab's internet line would look like that. **This is a guess after the fact, not
checked,** and the captures were not opened again for it. **Added later:** they were, for §7. The line was not silent.

**What it means**

1. **`slow` can alert on ordinary phones.** It did so once on each. Rule 150 is in the kernel, observe-only, so it blocks
   nothing, and nothing here supports letting it block. By its design it counts addresses that do not answer, so an
   outage could give one alert per device in a home. Docs 111 and 112 did not show or test that.
2. **A guard is worth testing:** hold the alert back while almost nobody on the internet answers *any* device. It needs its
   own plan and other data, first to show that outages cause such alerts. **No threshold is changed here.**
3. **`elf_http` and the five signs** may go forward as observe-only. The request must say "quiet on two phones", most of it
   on one iPhone.
4. **It is not a measured rate.** With 1 alert in 9.01 days the 95% upper limit is 0.53 per day; with 0 alerts it is 0.33.
   Both are far above the bar. The field study (M6) is still needed.

**The infected days are no detection test.** The publisher's labels for the five days name one Android malware family and its
control traffic over HTTP. None of the seven rules is made for that, and no alert was tied to it (doc 113 lists HTTP as open).

**Limits.** In one Android file (`android-02`) the gateway's hardware address sent a few frames with the phone's IP, so one
more private address counts as the phone's that day. It could add an alert, not hide one; that file has none. Known before
the run, and the tool was left as frozen. `slow` starts anew at each of the 14 files.

**Recount.** intel-data recounted with its own script, fixed before the outputs existed: every figure of both tables is
equal, and its own count of the phones' activity from the captures equals that of `phone.rs` in all 14 files.

Both phones are now **spent for these seven rules**, and for an outage guard built from this result. SHA-256 of the list
of output hashes, made before scoring: `5d39983aa4ae04fa7f4a7761ad5e15a1ae65c5680b64ecd697c8f98b2b50d5db`; of the scorer's
output: `a03f3ff2b4a3298a3642d4fba800315f16eac35652b650111c76c9bff849fec3`.

## 7. What still answered when `slow` alerted? (a description, fixed before the look; run 2026-12-27)

**What this is.** `slow` counts addresses that do not answer. This look prints, for the two phones, how many connections were
tried and answered around its alerts. **It has no reading, no limit and no verdict,** and changes nothing in §6.

**Why no verdict.** Two versions had one: "outage-like" or "some servers answer", from limits fixed beforehand. intel-data
broke both on made-up captures: a live line read as an outage, a dead line as a live one, and a gateway that
answers DNS itself read as a sign of life. Each repair needed another special case. Two phones on one morning do not
carry a rule that fine.

- **What the counts may be used for:** to say in words what was seen, and to size a lab test (how many addresses a phone
  tries, how fast).
- **What they may not:** claim a cause, change `slow`, or count as evidence for or against an outage guard. Whether a guard
  gets a lab test (step B) is decided on its own merits.

**Known before this was written**
- To Neuro: §6; the first alerts, Android 08:55:13 and iPhone 09:28:20 UTC on 23 February 2023; that the scanner counted 9
  alert windows on the Android and 2 on the iPhone that day; the unanswered flows by day in the publisher's records
  (6,741 and 3,063, at most 351 on other days); and that all uncompleted connections before the Android's alert are
  labelled benign.
- To intel-data: also the connection states of all port-443 flows in the 10 minutes before each alert, so roughly what
  share was answered there. It said so and passed on no figure. It gave advice once where it could not claim to be blind
  (the sign of life); that count is still in, but decides nothing.

**What is counted,** per phone and 10-second step, by `phones/answered.rs`. No address is written.
- **Attempt:** a SYN to a public address. A repeat (same address, ports and sequence number) within 3 minutes counts
  once, at the first.
- **Answered:** its SYN-ACK came within 10 s of the first SYN. **Refused:** RST or ICMP unreachable instead.
  An attempt ends with the first of the three, so it is never counted twice.
- **UDP flow:** the first packet to a public address and port after 120 s of silence. **Replied:** a packet came back within
  10 s. Flows that a server starts do not count.
- **DNS** queries to any server, and answers within 10 s, apart: a gateway can answer in a public server's name.
- **Sign of life:** a packet from a public address that needs a working line: TCP with payload or SYN-ACK, or UDP other
  than DNS, on however old a connection. Not RST, ICMP, a bare ACK or FIN.

**What is printed,** both phones side by side: the time of every alert; the 10 s steps of the first alert's window on each
phone and one minute more; the minutes from an hour before to an hour after; every hour of every day; and for each day how
the share of answered attempts is spread over ten-minute slots with 20 or more attempts. The write-up quotes from these tables
only, and says which.

**Limits**
- Malware flows stay in, because the rule sees them too. intel-data counts the same without the flows labelled malicious,
  and the write-up gives both where they differ.
- An outage of the lab's line, its gateway failing or its firewall failing look the same, to the rule and here.
- **One morning in one lab is one case,** however many alerts it has. It does not show how often this happens.
- IPv6 is not read; intel-data found none from either phone. A tunnel or a proxy could hide traffic.

**The look.** The two phones are spent (§6), so this uses no held-out data. It is still a new look at volunteers' traffic:
counts only, no address, name or destination. Needed first: intel-data's review of the tools on made-up captures, and the
operator's go. One run over the 14 captures; each file's hash and frame count must match. The hash of the outputs goes to
intel-data before anything is printed. intel-data records the look and recounts with its own reader.

| File in `tools/neuro-research/bench/phones/` | SHA-256 |
|---|---|
| `answered.rs` | `fbb2ec5eafe71fe3428eb0762350d8536a7400371eae3ad2b764e22bd2451e89` |
| `answered.py` | `942beda15aaf8b1d4dd8fcaeb5779957d95fb3ec83981a11c2f21fd98d23520c` |
| `test_answered.py` | `9116ec01c8a88899ef7901e2c3fabb1fa0421d5ab7d9776c33be1bac943e545b` |

Checked on made-up captures only (`test_answered.py`): 42 mistakes planted in the two tools were all noticed by the test.

### 7.1 What was seen (one run, 2026-12-27, 09:52:31 to 09:52:48 UTC)

The operator's go: "Yes, counts only". The plan was pushed before the run (`59c0dd428`), and the output hash went to
intel-data before anything was printed. All 14 hashes and frame counts equal. The 11 alerts are the 9 and 2 known from §6.

**The line was not dead.** On 23 February, from about 08:50 to 15:40 UTC, most new TCP connections of both phones got no
answer at all, while DNS and most UDP flows were answered and open connections still received data.

| By hour table, 23 February (UTC) | TCP attempts answered | Refused | UDP flows replied | DNS answered |
|---|---|---|---|---|
| Android, 00 to 08 | 851 of 852 | 0 | 227 of 227 | 11 of 11 |
| **Android, 09 to 16** | **605 of 4,176 (14%)** | 0 | 177 of 181 | 303 of 303 |
| Android, 16 to 24 | 969 of 1,011 (96%) | 0 | 190 of 190 | 20 of 20 |
| iPhone, 00 to 08 | 2,292 of 2,384 (96%) | 0 | 1,102 of 3,135 (35%) | 128 of 129 |
| **iPhone, 09 to 16** | **649 of 1,804 (36%)** | 0 | 396 of 581 (68%) | 163 of 164 |
| iPhone, 16 to 24 | 290 of 353 (82%) | 0 | 172 of 173 | 149 of 150 |

- **All 11 alerts fall between 08:55 and 15:13,** inside that period. On the other days 501 of 507 ten-minute slots with 20
  or more attempts had over 80% answered.
- **In the window of the Android's first alert** 23 of 165 attempts were answered and all 7 UDP flows replied. The iPhone
  got 6 of its 7 attempts answered in the same two minutes.
- **In the window of the iPhone's first alert** 26 of 111 attempts were answered. 71 of the 111 came in one 10 s step. The
  Android got 6 of 14.
- **Signs of life:** in the 400 minutes from 08:50 to 15:30 (limits chosen by intel-data after seeing the table) the
  Android had one in every minute, the iPhone in 308.
- The iPhone's low UDP share is not special to those hours; it was lower in the night before.

**In words:** for about seven hours most new TCP connections of both phones got no answer, while other traffic went on, and
`slow` alerted again and again. §6 had guessed an outage; the line was not down. The counts do not name a cause.

**What follows.** By the rule set above, this counts neither for nor against an outage guard, and `slow` stays as it is,
observe-only. It does say what a lab test would have to imitate: a long partial failure, not only a cable pull. The
Android made up to 135 attempts in 10 seconds that day, and up to 99 in its first alert's window.

**Recount.** intel-data counted the captures again with its own program (`steps.py`, SHA-256 `16735369…`), written from the
text of §7 after reading the code. 54,140 steps compared: no difference in any of the nine counts, and the same 11 alerts.
- **Without the flows labelled malicious:** the same 11 alerts. The iPhone's counts do not change. The Android's 23 February
  goes from 6,358 attempts, 2,545 answered, to 6,233 and 2,446.
- **Order of events:** this recount finished at 09:52:51 UTC, before the operator had agreed to it; messages between the sessions
  had crossed, and "Yes, counts only" was given for Neuro's run. Nobody opened its figures until the operator was told and
  answered "Yes, use it", in both sessions.

SHA-256 of the list of output hashes: `259f0b5d038c5100e93896be68fb5510fb4e6281bd9fe2dbd93619f1a3e70a3f`; of the printed
tables: `4a071216e7b2d0d3c7c90dc97c118d6da50bc4ed9f574b6a8025f1e1a74b213d`.
