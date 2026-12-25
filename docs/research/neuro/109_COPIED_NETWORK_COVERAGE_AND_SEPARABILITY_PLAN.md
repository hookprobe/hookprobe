# 109. Can the device notice a copy of its own Wi-Fi network? (plan)

Status: **plan, 2026-12-25. Nothing is measured or scored, and nothing here authorises a kernel change, a capture or a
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
- **Public data.** AWID3 (University of the Aegean) has labelled evil twin captures in pcap form. Access is by
  registration and its terms have not been read. Its evil twin part appears to be one scenario in one lab, so it could
  test a parser but not meet the case counts above. Not requested and not downloaded.

## 7. The Pi 4 sensor

`tools/pi4-wsensor` already records name, address, security, protected-management flags, channel and signal for every
beacon, passively. It can answer P2 for its own channel without a kernel change. It listens on one fixed channel, part
of the time, and shares its radio with the heqk bench. It belongs to another session, and its events include neighbours'
networks, so it is used only for counts produced on the Pi itself. It could not be reached from the Mac on 2026-12-25
("no route to host").

## 8. Open for the operator

1. **P0 and P1** touch `os/kernel`, which Neuro does not change. They need the operator's approval in the session that
   does the work.
2. **P3** needs a test transmitter on the operator's own equipment, or it does not run.

Recommendation: P0 first. It is one bench check, and its answer decides whether R2 and R3 are possible on the CM5.
