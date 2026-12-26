# 114: Do the new rules stay quiet on phones? (pre-registration, 2026-12-26)

**Status: pre-registration, reviewed by intel-data. Nothing of the data has been listed, unpacked or read.**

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
