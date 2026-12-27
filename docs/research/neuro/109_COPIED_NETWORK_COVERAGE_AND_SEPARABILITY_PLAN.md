# 109. Can the device notice a copy of its own Wi-Fi network? (plan)

Status: **plan, 2026-12-25; the harmless count (P2) ran once on 2026-12-27 and gives no verdict: 7 names where 20
are needed (§9.1); the fixed rules exist as a tested module that nothing calls (§10). Nothing here authorises a kernel change, a capture or a
transmission.** The operator held the RF thread "until doc 108 is scored" (2026-12-24). Doc 108 is scored and G1 is
closed. The operator then wrote "continue with the next step after and enhance" (2026-12-25).

**In one paragraph.** Someone can set up an access point that shows the owner's network name, so that phones and
laptops join it by mistake ("evil twin"). The scan results heqk keeps today cannot show this: the live scan does not
store the network name, never visits its own channel block, and runs at most once a week. So coverage comes first.
Separating a harmful copy from the owner's own second access point is a second question, and only for the cases
that simple rules leave open.

## 1. Scope

- **Defensive and receive-only.** The question is only about copies of the owner's **own** network. A neighbour's
  network with another name is never a finding.
- **Observe only.** Nothing is blocked, and nothing is ever transmitted against another access point (ADR 0023;
  ADR 0042 D5 gives the reasons, although that ADR was retired on 2026-11-12).
- **No direct alert from a radio feature.** An observation can support a hypothesis or a deterministic, authorised rule
  (`RF_EVIDENCE_AND_ALERT_SCHEMA.md`, a proposal). It does not alert on its own.
- **Privacy.** Another access point's address is a device identifier and possibly personal data. It is kept only as a
  keyed hash, and only when it shows the owner's network name. All others are counted, not stored. No client is
  recorded and no payload is read.
- **Out of scope:** deauthentication floods and jamming on the CM5. Its radio reports networks, not frames. The Pi 4
  sensor models deauthentication frames but has never seen one live (`docs/security/pi4-detection-coverage.md`).

## 2. What the device keeps today (read from the source at `origin/main`, 2026-12-25)

| Fact | Boot scan (`cyw43.rs`, `ApInfo`) | Live scan (`ScanBss`, `escan_event`) |
|---|---|---|
| Access point address (BSSID) | kept | kept |
| Channel, signal strength | kept | kept |
| Network name (SSID) | kept | **dropped** |
| Security and other beacon elements | **dropped** | **dropped** |
| Same address heard on a second channel | **dropped** (first sighting wins) | kept |
| Networks stored | up to the caller's table | 32, later ones only counted |
| When it runs | once, when the access point starts | in the calibration window (weekly), or when the owner asks |
| Channels | the boot scan's list | at most 8, **never its own channel block** (`hal::ari::scan_plan`) |

Also:

- The live scan sits behind the `ari` feature: not a default feature of the kernel crate, but in the shipping list
  (`tools/ci/shipping-features.txt`). Its weekly window is **skipped, not run late, when clients are active** (ADR 0073).
- The live scan's consumer removes entries with our own address, because they made our own block look busy
  (`main.rs`, metal M8). A copy using our address would be removed with them. M8 also shows that the firmware can
  report our **own** network in a scan. So "our address was heard" proves nothing by itself; the channel must differ
  too.
- The hardware assessment says scan results carry beacon elements. The only element read-back in the code
  (`wpa3_read_beacon_ies`) asks for our own network and got none on metal (batch 45). Whether **scan** results from
  this firmware carry them has to be shown on metal.

## 3. Coverage comes first

A weekly scan can only find a copy that is on the air when it runs. Upper bound for a copy that stays up T hours:
`min(1, T / scan interval)`. Real figures are lower: the weekly window is skipped
when clients are active, a 110 ms dwell holds about one beacon (they are normally sent every
102.4 ms), and the copy must be on one of the scanned channels.

| Copy on the air for | Weekly | Daily | Hourly |
|---|---:|---:|---:|
| 1 hour | 0.6% | 4.2% | 100% |
| 8 hours | 4.8% | 33% | 100% |
| 24 hours | 14% | 100% | 100% |

Cost: 8 dwells take about 0.9 s off channel (114 ms each, measured in the ADR 0073 audit). Daily is 0.9 s a day.
Hourly is about 22 s a day in 24 short gaps, with a client gap of up to 0.6 s seen at each. Whether that is acceptable
is the kernel owner's and the operator's call. A copy on our own channel needs no off-channel time, but the current
plan excludes that block; whether the radio reports others there while it serves is not known.

**Consequence.** With today's weekly window, even a perfect classifier would miss almost every short attack. A
separability study alone would improve nothing.

## 4. The cases, and what each one needs

A "case" is a network heard with our name, or with our address, that our own radio is not sending.

| Case | Rule | Needs learning? | Harmless explanation |
|---|---|---|---|
| R1. Our **address** on a channel we are not using | deterministic | no | stale entry just after our own channel change: ignore for a settle time |
| R2. Our name, another address, **weaker security** than ours (open, WPA2 against WPA3-only) | deterministic | no | the owner's old router left on with the same name |
| R3. Our name, another address, **same security** | none that is safe | **yes: the open question** | the owner's second access point, mesh unit or repeater |

- For R3 the simplest answer may be the best one: ask the owner once, "Is this yours?", and remember the answer by keyed
  hash. This is the baseline any learned signal must beat.
- **Limit that no test removes:** name, address, security and elements are all chosen by the attacker. A careful copy
  repeats them exactly. Facts from beacons can catch careless copies only; signal strength and timing are harder to
  choose, but move with doors, people and channel. A PASS would therefore read "separates copies made with these
  tools", never "detects evil twins".

## 5. Stages

Each stage stops the work if it fails. A stage that produces figures gets its own pre-registration first.

| Stage | Question | Work | Who | Stop if |
|---|---|---|---|---|
| P0 | Do scan results carry the elements, and does the radio report others on our own channel while serving? | one bench check on the CM5, listening only | kernel owner | no elements: R2 and R3 end on the CM5; R1 is left |
| P1 | Keep what is needed: name match (yes/no), security summary, element digest, keyed hash | small kernel change, plus a scan interval | kernel owner, **with the operator's approval typed in that session** | cost to clients too high |
| P2 | How often does R1, R2 or R3 occur harmlessly? | count on the operator's own networks, aggregates only | Neuro reads aggregates | R1 or R2 fires on a harmless home: fix before anything else |
| P3 | Does any fact separate harmful from harmless in R3? | labelled lab set, §6 | Neuro, board session, operator | no fact passes: keep the question to the owner |

R1 and R2 are useful after P1 and P2 without any learned part. P3 may turn out not to be needed.

## 6. Outline for P3 (to be fixed in its own pre-registration)

- **Facts:** A = differences in security and elements from our own beacon; B = relation of the two addresses (same
  maker, locally administered); C = signal level and its spread; D = time since first heard.
- **Sides:** harmless = real second access points, mesh units and repeaters set to the same name; harmful = copies made
  with common tools on the operator's own equipment and name.
- **Bars, as in doc 108:** at least 30 cases a side from at least 3 devices in both stages; precision ≥ 0.80; recall
  ≥ 0.60; false rate ≤ 0.10; balanced accuracy at least 0.10 above the baseline. The baseline here is "every R3 case is
  harmful until the owner answers".
- **Lessons from doc 108:** thresholds are fixed on one stage and judged on another; the two sides must match in
  whatever drives the fact. For C that is distance and transmit power: harmful and harmless devices take turns in the
  same places. Otherwise the test measures the room.
- **Transmitting.** The harmful side needs an access point that sends our name. The product and the board session are
  receive-only, so whether such a test runs at all is the operator's decision.
- **Public data.** AWID3 (University of the Aegean) has labelled evil twin captures in pcap form. It is in
  the intel-data registry as `awid3`, class RESTRICTED: access is by request with manual approval, and commercial use,
  training and redistribution are unclear. **Not usable now**; a request would be the operator's to make. Its evil twin part appears to be one scenario in one lab, so it could
  test a parser but not meet the case counts above. Not requested, not downloaded.

## 7. The Pi 4 sensor

`tools/pi4-wsensor` already records name, address, security, protected-management flags, channel and signal for every
beacon, passively. It can answer P2 for its own channel without a kernel change. It listens on one fixed channel, part
of the time, and shares its radio with the heqk bench. It belongs to another session, and its events include neighbours'
networks, so it is used only for counts produced on the Pi itself. On 2026-12-25 it was recording, and also taking part
in the CM5's 24 h thermal run, so nothing is run on it before that ends.

## 8. Open for the operator

1. **P0 and P1** touch `os/kernel`, which Neuro does not change. They need the operator's approval in the session that
   does the work.
2. **P3** needs a test transmitter on the operator's own equipment, or it does not run.

Recommendation: P0 first. It is one bench check, and its answer decides whether R2 and R3 are possible on the CM5.

## 9. P2, the harmless count: fixed before any event is read (2026-12-25)

**Question.** If a network heard near the bench were the owner's, how often would R2 or R3 fire on it with no attacker
involved? Every name heard is treated in turn as the owner's. That needs no knowledge of whose network it is.

- **Data:** the beacon events already stored by the Pi 4 sensor (`/var/lib/pi4-wsensor/events`, at most 7 days or 500 MB
  by its own retention). **Seen so far:** the health file, the file count (1,257) and total size (647 MB), and the
  names of two files. No event has been opened.
- **Script:** `tools/neuro-research/ownnet_count.py`, SHA-256
  `254165f72e650fc621db8ffc14b8e8967a50406dc1653ad5671bc7be9b16878e`, self-test PASS. It runs on the Pi and prints counts
  only: no name, address or hash.
- **Unit:** a name on a day (UTC). An address counts if at least 10 beacons with that name were heard that day.
- **R3 would fire** when a second address shows the name; **R2** when one of the addresses is weaker than another, in the
  order used by the module (§10). An unknown security is never compared.
- **Rule for R2:** usable as a fixed rule if at most **5% of the names** have a weaker second address. At least **20
  names** are needed; fewer gives no verdict.
- **R3** has no bar: its share says how often owners would be asked "Is this yours?". How many of those look like one
  unit with several radios (addresses equal but for the first or last octet) is reported too.
- **Not answered:** R1, since the sensor stays on one channel; other channels; other places. Neighbours of one bench are
  one sample, so a PASS allows the next step and is not a false-alarm rate.
- **Before the run:** intel-data registers the source, because the stored events hold neighbours' names and addresses.
  They stay on the Pi.
- **When:** after the thermal run (about 03:45 UTC on 2026-12-26), if the Pi has no other job; once, at the lowest
  priority. A script change after the first run is disclosed as a second look.

**Changed before the run (2026-12-27, no event opened).** The sensor had been converting its old captures again and again.
HomePods fixed that on the sensor today (#2983) and gave the slot for the count.
- **Script:** now SHA-256 `afbeff975553a2858273d42eb81024b05f7b37c76191f7af0ff48f8e0e126036`. The sensor's size limit still
  removes the oldest result about once a minute, so a file that is gone when its turn comes is skipped and counted. Also
  printed: the number of names per day. Nothing else changed: on 30 made-up folders both versions give the same counts.
- **The days are not the last seven.** Because of the loop, results from 14 November on are still there, and most of the
  management files (1,057 of 1,458) are from one day, 2 December. That is known from the file names. The plan
  said "at most 7 days", and the operator's go of 25 December was given for that. **Counting the older days needs a new go.**
  The result states the days.
- **Limits that go with any result** (from intel-data's review):
  - The verdict is mostly about 2 December at this one bench, not about a week. "R2 usable" is only said with that.
  - The share is over names, all days together. A name heard on more days has more chances to show a weaker second
    address, so more days can only raise it for that name. The name-day figures are quoted beside it.
  - Our own bench networks are in it. One that changed its security, or a name used by two of our access points, counts
    like a neighbour's. The script cannot tell and prints no name; HomePods are asked whether test networks ran on
    those days.
- **HomePods keep an archive** of the older results on the sensor. It is not used.

### 9.1 Result (one run, 2026-12-27, 11:34:20 to 11:35:02 UTC): no verdict

The operator's go: "Yes, all days", to "Run the Pi count once on all stored Wi-Fi results back to 14 November, not just the
last 7 days?". intel-data had checked the script before.

| Counted | |
|---|---|
| Files read; gone meanwhile | 1,507, of which only about 400 held anything; 0 |
| Beacons; of these without a name; unreadable lines | 749,370; 27,253; 0 |
| Days with a counted name; hours with beacons | 6; 13 |
| **Names** | **7** (20 needed) |
| Names on a day (name-days) | 38 |
| Names with a second address (R3) | 0 of 7; 0 of 38 name-days |
| Names with a weaker second address (R2) | 0 of 7; 0 of 38 name-days |
| Addresses with two names, or with a changed security, on a day | 0 |

- **No verdict, by the rule fixed before.** The zeros are not a pass: with 7 names, even a true share of a third could give
  zero by chance about one time in twenty.
- **The days:** 14 November; 19, 20, 21, 23 and 27 December; 6 or 7 names on each.
- **Correction to the limits above:** 2 December does not dominate. All its 1,057 files, and the 50 of 3 December, are
  empty (0 bytes; sizes looked at after the run). Two days expected from the file names, 15 and 18 November, were no longer
  in the folder.
- **More days are unlikely to help.** On each of the six days this sensor heard the same number of names, 6 or 7, on its one
  channel. The bar of 20
  names stays, and the count is not repeated here.
- **Still a limit:** our own bench networks may be among the 7.

**What follows.** P2 cannot be answered from this sensor as it stands. R2 and R3 therefore have no harmless rate, and
neither may be more than a note to the owner. It would take scans over all channels, from the device itself (P1) or from
another place. R1 does not depend on this count: it asks for our own address on a channel we do not use. It waits for the
check of the scan's own-address counter (P0).

SHA-256 of the output: `6db699c0be33a36f1d34f3dd20a1f52101e09dd0e067dd1474d723e9a34b34c2`. Nothing but the counts left the
sensor, and the script was removed from it.

## 10. The fixed rules as code

[`os/neuro/neuro-ownnet`](../../../os/neuro/neuro-ownnet) decides one heard network: ours, another, R1, R2 or R3. It is
`no_std`, without allocation, `unsafe` or dependencies, and **the kernel does not call it**. It takes the output of the
existing scan-result parser (`os/rf/rid-ingest`), which a test exercises from raw bytes.

- **Checked on the host only:** 11 tests, among them every cut of an element list and 400,000 damaged lists. It compiles
  for heqk's target. All beacons were built from the standard's layouts; none came from a radio.
- **What cannot be read is never called weaker.** A cut list, a repeated or malformed security element, or a network that
  needs a key without saying which kind ends as R3 with security unknown.
- **R1 works with what the live scan keeps today** (address and channel). R2 and R3 need P0 and P1.
- **Our own changes:** for 30 s after we change channel or settings, our address proves nothing.
- **The owner's answer is tied to the security seen.** A known second access point that turns weaker is asked about again.
- **It cannot see** a copy that uses our address, name and security on our own channel, or a look-alike name. Tests state
  the first limit explicitly.
