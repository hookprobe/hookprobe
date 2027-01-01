<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The scenario pool

Forty-three stories for the three slots of [the five acts](template.md). Each stands on an approved claim, names the place in the code, and has one picture that is the method itself. Scenarios 1 to 14 are on this page, 15 to 28 in [part two](scenarios-2.md), and 29 to 43 in [part three](scenarios-3.md). All forty-three are worked out shot by shot: [1](worked-the-door-gets-narrow.md), [2](worked-what-a-look-costs.md), [3](worked-one-number-for-tonight.md), [4](worked-the-clock-in-the-dark.md), [5](worked-an-answer-nobody-asked-for.md), [6](worked-one-door-twenty-keys.md), [7](worked-the-printer-goes-visiting.md), [8](worked-the-camera-learns-a-new-word.md), [9](worked-closed-letters.md), [10](worked-names-that-are-not-names.md), [11](worked-the-light-goes-out.md), [12](worked-the-cable-is-pulled.md), [13](worked-you-decide.md), [14](worked-a-new-question-arrives.md), [15](worked-the-busy-guest.md), [16](worked-every-dot-gets-a-name.md), [17](worked-names-no-person-would-type.md), [18](worked-the-side-door.md), [19](worked-two-routers-in-one-house.md), [20](worked-knocks-that-nobody-makes.md), [21](worked-the-update-that-went-back.md), [22](worked-the-setting-that-undid-itself.md), [23](worked-four-kinds-of-welcome.md), [24](worked-the-reading-room.md), [25](worked-agreed-twice.md), [26](worked-only-where-you-send-it.md), [27](worked-the-device-with-no-old-address.md), [28](worked-between-two-of-your-own.md), [29](worked-the-rule-that-was-refused.md), [30](worked-one-line-changed.md), [31](worked-the-card-in-another-computer.md), [32](worked-who-asked-for-that.md), [33](worked-the-same-name-two-answers.md), [34](worked-fifty-megabytes-in-a-minute.md), [35](worked-short-of-breath.md), [36](worked-every-ring-has-a-clock.md), [37](worked-the-only-way-in-and-out.md) and [38](worked-only-your-hand.md), [39](worked-the-patient-one.md), [40](worked-the-answer-that-points-home.md), [41](worked-the-plan-comes-first.md), [42](worked-where-else-did-it-go.md), [43](worked-who-was-here.md).

**State: all are ideas, proposed on 2026-12-30.** None has a rough film, and none is approved. The claims and the numbers were read on that day: read them again before you start
([how](README.md#use-it)).

## The pool

| # | Scenario | The audience discovers | The device | Claim, and its status | From the brief |
|---|---|---|---|---|---|
| 0 | [Follow the Dot](../films/follow-the-dot/README.md) | A hundred tries are one event | limits, then blocks | `port-scan-detection`, proven on hardware | **Made.** The reference. Do not make it again |
| 1 | [The door gets narrow](#1--the-door-gets-narrow) | A flood is slowed for one source only, and the limit ends by itself | limits | `new-connections-limited-in-a-flood`, tested in QEMU | Plug-in A |
| 2 | [What a look costs](#2--what-a-look-costs) | Looking at every packet has a price, and it was measured | observes | `inspection-cost`, proven on hardware | Plug-in B |
| 3 | [One number for tonight](#3--one-number-for-tonight) | The score rises with what happens, and falls back afterwards | observes | `health-score`, tested in QEMU | Plug-in C |
| 4 | [The clock in the dark](#4--the-clock-in-the-dark) | A rhythm that is too even gives a device away | observes | `beaconing-and-generated-names`, proven on hardware | New |
| 5 | [An answer nobody asked for](#5--an-answer-nobody-asked-for) | Somebody inside claims an address unasked, and gets a name | observes | `arp-spoofing-detection`, proven on hardware | New |
| 6 | [One door, twenty keys](#6--one-door-twenty-keys) | Trying one door again and again is not a visit | observes | `brute-force-detection`, proven on hardware | New |
| 7 | [The printer goes visiting](#7--the-printer-goes-visiting) | A device of the house that calls on all the others | observes | `lateral-movement-detection`, tested in QEMU | New |
| 8 | [The camera learns a new word](#8--the-camera-learns-a-new-word) | A thing with one job that starts a second one | observes | `behaviour-change-detection`, tested in QEMU | New |
| 9 | [Closed letters](#9--closed-letters) | The device knows a knock without opening the letter | observes | `signed-threat-lists`, proven on hardware | The encrypted traffic of section 1 |
| 10 | [Names that are not names](#10--names-that-are-not-names) | Data can hide in the names a device asks for | observes | `bulk-uploads-and-dns-tunnels`, tested in QEMU | The crafted payload of act 2, as far as it is true |
| 11 | [The light goes out](#11--the-light-goes-out) | The record is still there after a power cut, and the start is checked twice | — | `alerts-survive-power-cut`, `signed-start`, proven on hardware | The microblocks of section 1, as far as it is true |
| 12 | [The cable is pulled](#12--the-cable-is-pulled) | It works with no internet, no account and no cloud | — | `works-without-internet`, `no-account-no-cloud`, proven on hardware | New |
| 13 | [You decide](#13--you-decide) | The device saw it. A person holds the device, for a time | a person | `hold-a-device`, proven on hardware | New |
| 14 | [A new question arrives](#14--a-new-question-arrives) | A new rule comes signed, and nothing stops while it goes in | — | `signed-rule-packs`, proven on hardware | The hook of section 1 |
| 15 | [The busy guest](scenarios-2.md#15--the-busy-guest) | It counts knocks that nobody answers, not how busy somebody is | observes | `observe-by-default`, proven on hardware | New |
| 16 | [Every dot gets a name](scenarios-2.md#16--every-dot-gets-a-name) | A list of numbers becomes my television and my printer | observes | `device-names`, proven on hardware | New |
| 17 | [Names no person would type](scenarios-2.md#17--names-no-person-would-type) | A made-up name shows in its letters | observes | `beaconing-and-generated-names`, proven on hardware | New |
| 18 | [The side door](scenarios-2.md#18--the-side-door) | A device that goes around the DNS filter is seen, and its connection is refused | observes, and blocks | `dns-filter-bypass-refused`, proven on hardware | New |
| 19 | [Two routers in one house](scenarios-2.md#19--two-routers-in-one-house) | Somebody answers a newcomer in place of the router | observes | `fake-network-services-detection`, tested in QEMU | New |
| 20 | [Knocks that nobody makes](scenarios-2.md#20--knocks-that-nobody-makes) | A connection that does not begin like the others | observes | `port-scan-detection`, proven on hardware | New |
| 21 | [The update that went back](scenarios-2.md#21--the-update-that-went-back) | A new version gets one try, and the old one returns by itself | — | `update-goes-back`, proven on hardware | New |
| 22 | [The setting that undid itself](scenarios-2.md#22--the-setting-that-undid-itself) | A change that cuts the connection goes back in two minutes | — | `signed-settings`, proven on hardware | New |
| 23 | [Four kinds of welcome](scenarios-2.md#23--four-kinds-of-welcome) | Each device gets as much of the house as it needs | a person | `device-access-rules`, `new-devices-wait`, tested in QEMU | New |
| 24 | [The reading room](scenarios-2.md#24--the-reading-room) | The part that reads strangers' messages sits alone | — | `message-readers-without-kernel-rights`, proven on hardware | The kernel layers of section 1 |
| 25 | [Agreed twice](scenarios-2.md#25--agreed-twice) | The page is sealed in two different ways | — | `post-quantum-https`, proven on hardware | New |
| 26 | [Only where you send it](scenarios-2.md#26--only-where-you-send-it) | An alert goes only to the place you name | a person | `alert-export`, proven on hardware | New |
| 27 | [The device with no old address](scenarios-2.md#27--the-device-with-no-old-address) | The alert names the device, not a number that changes | observes | `ipv6-alerts-name-the-device`, proven on hardware | New |
| 28 | [Between two of your own](scenarios-2.md#28--between-two-of-your-own) | What two Wi-Fi devices say to each other is asked the same questions | observes | `wifi-to-wifi-traffic`, proven on hardware | New |
| 29 | [The rule that was refused](scenarios-3.md#29--the-rule-that-was-refused) | A signed rule must still prove that it is safe to run | — | `rules-in-standard-bpf`, proven on hardware | The hook of section 1 |
| 30 | [One line changed](scenarios-3.md#30--one-line-changed) | A list with one changed line is refused whole | — | `signed-threat-lists`, proven on hardware | New |
| 31 | [The card in another computer](scenarios-3.md#31--the-card-in-another-computer) | Away from their device, the settings are noise | — | `settings-encrypted`, proven on hardware | New |
| 32 | [Who asked for that?](scenarios-3.md#32--who-asked-for-that) | Each question for a name keeps its sender | observes | `names-by-device`, proven on hardware | New |
| 33 | [The same name, two answers](scenarios-3.md#33--the-same-name-two-answers) | The filter has a level for each device | a person | `dns-filter-levels`, proven on hardware | New |
| 34 | [Fifty megabytes in a minute](scenarios-3.md#34--fifty-megabytes-in-a-minute) | A device that pours data out of the house is written down | observes | `bulk-uploads-and-dns-tunnels`, tested in QEMU | New |
| 35 | [Short of breath](scenarios-3.md#35--short-of-breath) | Under load it slows the one who takes most, and lets go again | limits | On hold: no claim covers it | Plug-in A, second half |
| 36 | [Every ring has a clock](scenarios-3.md#36--every-ring-has-a-clock) | Everything that is held is on one list, and runs out | a person | `holds-with-time-left`, tested in QEMU | New |
| 37 | [The only way in and out](scenarios-3.md#37--the-only-way-in-and-out) | It is the router, so everything passes it | observes | `router-and-access-point`, proven on hardware | The perimeter of act 1 |
| 38 | [Only your hand](scenarios-3.md#38--only-your-hand) | Once a key is enrolled, a setting needs its signature | — | `signed-settings`, proven on hardware | New |
| 39 | [The patient one](scenarios-3.md#39--the-patient-one) | Going slowly does not hide a device: unanswered knocks are counted for ten minutes | observes | `slow-scan-detection`, tested in QEMU | New |
| 40 | [The answer that points home](scenarios-3.md#40--the-answer-that-points-home) | An answer to a public name that points into the house is written down | observes | `private-answers-in-dns`, tested in QEMU | New |
| 41 | [The plan comes first](scenarios-3.md#41--the-plan-comes-first) | A permanent rule is shown as a plan first, and nothing changes until it is approved | a person | `rule-shown-as-plan`, tested in QEMU | New |
| 42 | [Where else did it go](scenarios-3.md#42--where-else-did-it-go) | For the device behind an alert, a week of names and connections can be read | — | `device-history`, tested in QEMU | New |
| 43 | [Who was here](scenarios-3.md#43--who-was-here) | Who signed in, from which device, and what they did, can be looked up for a week | a person | `who-signed-in`, tested in QEMU | New |

**How to read a scenario.** *Before* and *after* are what the audience believes at the start and knows at the end. *Slot A, B and C* go into the shots `arrival`, `method` and `decision`. *Words* are a
first draft: every line has nine words at most. *Never* comes from the claim's own record.

---

## 1 · The door gets narrow

**Stands on:** `new-connections-limited-in-a-flood`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** more than 400 new connections a second from one source are limited, and the limit ends with the next window (`ratelimit.rs:DEFAULT_NEW_CONN_PPS`, `rules.rs:verdict_flow`, `rules.rs:conn_rate_shed_verdict`).
**Before:** a flood can only be stopped by shutting the door for everybody. **After:** the door gets narrow for the one who floods, and wide again when it is over.
**The idea:** a ring is a door that can be narrow. Nobody is locked out, and nobody has to come and open it.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A crowd of points from one place in the field. They come faster than a row can carry, and the white visitors among them slow down | Pushes in from the side of the crowd. `run`, faster and faster |
| B `method` | The floor that counts new connections, as a plan: a row of doors, and one source in front of it. A large number counts its new connections in one second and passes 400 | Square, at rest. A tick for each ten, higher and higher |
| C `decision` | **Limits.** A ring grows in front of that one source. In each second its first 400 points pass, and the rest stay at the ring. Beside them the white points of all others pass as before. Then the crowd thins, and the ring opens by itself | `knock`, low. When it opens: `latch`, backwards and soft |

**Words:** "Tonight, one visitor brings a crowd." · "More than 400 new connections a second." · "Held back. Only this one." · "And let go again."
**Techniques:** [`particle`](../records/techniques/particle.json), [`detection-layers`](../records/techniques/detection-layers.json). **Ending:** A.
**Never:** "DDoS protection", "stops every flood".
**Take care:** this is a flood of new connections from a source. A flood larger than the line into the house cannot be answered by a device at the end of that line, so do not draw one. A full
table of connections is recorded as an event and limits nobody: do not show it as the reason. A request beyond the limit is refused, not kept for later: no point at the ring passes afterwards.
[Worked out](worked-the-door-gets-narrow.md).

## 2 · What a look costs

**Stands on:** `inspection-cost`, and `runs-without-linux` for the device.
**In the code:** all detection tiers took about 0.3 µs for a packet on one core of a Compute Module 5 (276 ns, `docs/design/metal-evidence/20261121-metal-timing-am30s.md`).
**Before:** whoever looks at everything must slow everything down. **After:** each look has a price, somebody measured it, and here is the number.
**The idea:** the stream does not change its pace on the floors. Then time is stretched until one single look can be seen.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | No enemy. The white stream gets denser: an evening in a house, with films, calls and games | Drifts. `stream`, fuller |
| B `method` | First at the pace of life: the stream falls through four floors and no point slows down. Then everything but one point stands still. It passes the four questions, one "No" after the other, and a clock beside it counts in units that nobody has seen before | Falls with the point. One low step for each floor. Then the held silence |
| C `decision` | **Observes.** Nothing was wrong, and nothing was held. The point goes on, and the stream moves again | `node`, small |

**Words:** "Every packet is asked." · "Four questions. Four times no." · "About 0.3 µs for each packet." Foot: "Measured on one core of a Compute Module 5."
**Techniques:** [`detection-layers`](../records/techniques/detection-layers.json), notes over the scene; [`data-moves-it`](../records/techniques/data-moves-it.json) if it is approved by then. **Ending:** A.
**Never:** "no performance impact", "faster than other products", "wire speed".
**Take care:** this is the brief's plug-in B without the rival. We show no other product, no machine that overheats and no comparison. Do not turn the number into packets a second: that is another
measurement, and nobody made it. This film has no attack, so its `arrival` is quiet and the shot `record` is left out. [Worked out](worked-what-a-look-costs.md).

## 3 · One number for tonight

**Stands on:** `health-score`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** each detection adds points by its severity. The risk falls back with a half-life, and has three bands (`mcstate.rs:sample_qsecbit`, `mcstate.rs:band`). Mission Control shows it as a
score out of 100.
**Before:** a security device is silent or it screams. **After:** one number says how tonight is going, and it comes down again when the night is quiet.
**The idea:** records are weights. Each one that arrives presses the number, and each one that gets old lets go of it.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Three small events in a row, each from another scenario and each only seen: a ring closes three times in the field | Stays wide. `latch`, three times, each a little lower |
| B `method` | The records lie down in a row, newest in front. Above the row stands the number. Each record that lands moves it. Then nothing arrives, the old records fade towards the back, and the number comes back | Square, at rest. A soft step for each record; then `bed` alone |
| C `decision` | **Observes.** Nothing is stopped by the score. The real page shows the same number in its ring, with "Sample data" | Cut to the page |

**Words:** "Three things happened tonight." · "Each one counts." · "A quiet hour counts too." · "One number. Yours to read."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json), [`remembered-state`](../records/techniques/remembered-state.json) (tested). **Ending:** A.
**Never:** "measures how secure you are", "predicts attacks".
**Take care:** the bands have colours on the real page, and there they stay. In the drawn field no dot and no ground takes the colour of a band: Sunlit Clay and Raspberry mean something else in a
film. If the operator wants the bands in the drawing, that is a new meaning and needs a yes. [Worked out](worked-one-number-for-tonight.md).

## 4 · The clock in the dark

**Stands on:** `beaconing-and-generated-names`.
**In the code:** six or more connections to the same place whose distances in time differ by no more than 15 %, at least 8 seconds apart. The time service is left out
(`behavioral.rs:BEACON_MIN_CONNECTIONS`, `BEACON_MAX_MAD_PCT`, `BEACON_MIN_MEAN_INTERVAL`, `BEACON_NTP_PORT`). It only observes.
**Before:** an infected device does something loud. **After:** it does something small and exact, again and again, and the exactness is what gives it away.
**The idea:** time becomes a row of dots. People make uneven rows. A program that calls home makes a ruler.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Night. The field is almost still. One white dot of the house lights up for a moment, and again, and again. Nothing else moves, and nothing looks wrong | Very slow drift. One soft `step` each time, and it is always the same distance apart |
| B `method` | Each connection of a device becomes a dot on a line of time. Three devices, three lines: a phone, a television, and the one of this story. Two lines are uneven. On the third the dots stand like the marks of a ruler, and a number counts them to six | Square, at rest. The three rhythms are heard one after the other, then together |
| C `decision` | **Observes.** An amber ring closes around the even row. The connections go on: the device does not stop them | `latch`, `node` |

**Words:** "Nobody is awake. One device is." · "People are never this punctual." · "Six times, to the second." · "Seen. Now you know which one."
**Techniques:** notes over the scene; [`climbing-notes`](../records/techniques/climbing-notes.json) is not for bad news, so use plain steps. **Ending:** A, or lead into scenario 13.
**Never:** "finds all malware", "detects every infected device".
**Take care:** one line may be the clock of the house, which asks for the time on the dot and is allowed to. It makes a good last beat: "The clock may. Nothing else has a reason."

## 5 · An answer nobody asked for

**Stands on:** `arp-spoofing-detection`, with `device-names` for the name.
**In the code:** the device remembers which network card held an address. When another card claims that address within 10 minutes, and nobody had asked, that is an event
(`rules.rs:arp_binding_conflict`, `rules.rs:RULE_ARP_POISON`). An answer to a question of the last two seconds is not counted: a range extender does that honestly. It only observes.
**Before:** inside my own network everybody tells the truth. **After:** a device can announce that it is the router now, and HookProbe OS notices it and says which device it is.
**The idea:** nobody asked, and somebody answers. The device has a note of who stood in that place a moment ago.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Inside the field, at night. Nobody asks anything. A white dot gets bright and sends an announcement along its row to all the others: the router is here now | Close and low. One `step`, without the question that should come before it |
| B `method` | The first floor as a plan: two dots, and one address written between them. Beside the first dot stands a note: this address, this card, four minutes ago. Beside the second: the same address, another card, now. A third line stays empty: "Asked by: nobody" | Square, at rest. `dull` |
| C `decision` | **Observes, and names.** An amber ring closes around the dot that announced itself, and its name appears beside it, as the device knows it | `latch`, `node` |

**Words:** "Nobody asked." · "One device says: I am the router now." · "Four minutes ago, another one was." · "Seen, and named."
**Techniques:** [`words-in-space`](../records/techniques/words-in-space.json) (tested) for the address and the name. **Ending:** A.
**Never:** "prevents ARP spoofing". Write "on-path attacker", never the older term.
**A second film in the same form:** a device that answers for the router or the DHCP server: [scenario 19](scenarios-2.md#19--two-routers-in-one-house).
**Take care:** an address that changes hands after more than 10 minutes is learned without an event, because a new device may get an old address. An answer to a real question is not an event
either. Show neither as a lie. [Worked out](worked-an-answer-nobody-asked-for.md).

## 6 · One door, twenty keys

**Stands on:** `brute-force-detection`.
**In the code:** 20 new connections from one device to one service within 60 seconds, on ports where people sign in, and only if that service answered at least once
(`behavioral.rs:BRUTE_THRESHOLD`, `BRUTE_PORTS`, `behavioral.rs:brute_attempt_at`). The device cannot see whether a password was wrong: it counts the tries. One burst is one alert. It only
observes.
**Before:** a wrong password is a slip. **After:** twenty in a minute at the same door is somebody with a list.
**The idea:** the opposite of Follow the Dot. There: a hundred doors, one try each. Here: one door, and the row of tries grows in front of it.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A point leaves one device of the house, touches one dot at the edge of the field and comes back. It goes again, to the same dot | Close. `run`, dry, at an even pace |
| B `method` | One door, seen from the front. Each try leaves a small dot in a row before it. A number counts, and a thin line shows the minute running out. The row reaches twenty before the minute ends | Square, at rest. A tick for each try |
| C `decision` | **Observes.** An amber ring closes around the row of twenty. The door is not shut by the device | `latch`, `node` |

**Words:** "One of your devices tries a door." · "It cannot see the password. It can count the tries." · "Twenty in under a minute." · "It stopped nothing. You decide."
**Techniques:** [`particle`](../records/techniques/particle.json), notes over the scene. **Ending:** A, or lead into scenario 13.
**Never:** "stops every brute-force attack", "protects weak passwords".
**Take care:** it resembles the hundred doors of Follow the Dot. Make it only as its counterpart, and run `library.py repeats`. On hardware it was proven with a device of the house
that tried a door outside it, so the film shows that direction. [Worked out](worked-one-door-twenty-keys.md).

## 7 · The printer goes visiting

**Stands on:** `lateral-movement-detection`. Status to show: "Works in QEMU. Not yet run on hardware." With `wifi-to-wifi-traffic` for why the device can see it.
**In the code:** one device of the house that tries more than five others within five minutes, on ports for remote access and shared files (`behavioral.rs:LATERAL_THRESHOLD`,
`LATERAL_PORTS`). Each other device is counted once, however often it is tried, so the sixth raises it. It only observes.
**Before:** danger comes from outside. **After:** it can start at a device I own, which begins to call on all my other ones.
**The idea:** the dots are the things in a house. One of them reaches for its neighbours, and where it reaches, they get dark for a moment.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | No point comes in. One white dot of the field gets a little darker than the others, and nobody notices | From above, then sinking. `shadow`, very low |
| B `method` | A point goes from that dot to a neighbour and comes back. A row beside the dot counts the neighbours it has tried: going to the same one again adds nothing. Then the next one, and the next, and the count goes on to six | Square, from above. A tick for each new neighbour |
| C `decision` | **Observes.** At six an amber ring closes around the dot that went visiting, and the dark patch lifts | `latch`, `node` |

**Words:** "A printer talks to one computer." · "Tonight it looks for others." · "Six others in five minutes." · "Seen, from the inside."
**Techniques:** `shadow.pass`. **Ending:** A, or lead into scenario 13.
**Never:** "stops attackers from moving through your network".
**Take care:** this must not look like a wave through the field, which means "this one tells the next". Here one point goes out and comes back, to one neighbour after the other. Only the
dot that went visiting is dark: a neighbour that is reached keeps its light. [Worked out](worked-the-printer-goes-visiting.md).

## 8 · The camera learns a new word

**Stands on:** `behaviour-change-detection`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** a device with one purpose is watched for 24 hours. After that, a new kind of service is an event (`devbase.rs:LEARN_SECS`, `devbase.rs:observe`). It notes the kind of
service, not the place it goes to. It only observes.
**Before:** a camera is a camera. **After:** a camera is a small computer, and one day it can start to do something that no camera does.
**The idea:** a habit is a worn path. A day of traffic wears it into the picture, and then one point leaves the path.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | One dot of the field with its name: a camera. Its points leave at an even pace | Slow drift. `stream`, thin and regular |
| B `method` | A day passes in a few seconds. The points go three ways, and each way stays in the picture as a faint track: three kinds of service. Then one point leaves the tracks | Square, at rest. The stream, and one tick that is out of place |
| C `decision` | **Observes.** An amber ring closes around the point that left the path | `latch`, `node` |

**Words:** "This camera does one thing." · "For one day its habits are noted." · "Now it does a fourth thing." · "Seen. Nothing was stopped."
**Techniques:** [`remembered-state`](../records/techniques/remembered-state.json) (tested). **Ending:** A.
**Never:** "detects every compromised camera".
**Take care:** the track is a memory of light, and not a line between dots of the grid. A track is a way of talking, never a place: a camera that sends to a new place in the old way
raises nothing. [Worked out](worked-the-camera-learns-a-new-word.md).

## 9 · Closed letters

**Stands on:** `signed-threat-lists`, with `names-by-device`.
**In the code:** the device reads the first message of a TLS connection, which is sent in the open, makes a fingerprint of it (JA4), and compares it and the address with a signed list
(`ja4.rs:observe`, `ioc.rs:ja4_listed`). A match is rule 125 and is written down (`rules.rs:tls_ioc_verdict`). It decrypts nothing and stops nothing.
**Before:** to find anything in encrypted traffic, somebody must open it. **After:** the device never opens it. It knows the handwriting on the envelope.
**The idea:** every closed point has a dark middle. What can be read is on its rim: who, to whom, which name, and the way it knocks.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The stream of the evening. Almost every point has a dark middle. One of them is the one of this story, and it looks like all the others | Drifts with the stream. `stream` |
| B `method` | A floor as a plan. Each closed point that passes shows a short pattern on its rim: the way it opens a connection. On the floor lies a list of patterns, which was asked "Signed?" and answered "Yes". One pattern on the list is the pattern of our point. Its middle stays dark | Square, at rest. A soft tick for each point that passes; a lower one for the match |
| C `decision` | **Observes.** An amber ring closes around the point. A note names what was read: the name it asked for, and "fingerprint on the list". Nothing was opened, and the point goes on with its ring | `latch`, `node` |

**Words:** "Most traffic is sealed. Good." · "The device opens nothing." · "It reads how each one knocks." · "Seen, without reading a word."
**Techniques:** notes over the scene. The point with a dark middle and the question "Signed?" are new pictures of the [lexicon](lexicon.md#traffic) and need a yes first. **Ending:** A.
**Never:** "knows every threat", "live threat feed", "inspects encrypted content".
**Take care:** the lists are signed and loaded. They are not a feed from outside that runs all the time: `planned-outside-sources` is planned. A fingerprint names a kind of program, not a
person and not one device: never "malware found". [Worked out](worked-closed-letters.md).

## 10 · Names that are not names

**Stands on:** `bulk-uploads-and-dns-tunnels`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** a name of 100 characters or more, or one part of it of more than 50, has the shape of a tunnel (`behavioral.rs:DNS_TUNNEL_QNAME_LEN`, `DNS_TUNNEL_LABEL_LEN`). Apart from that, 50 MB
from one device to the outside within a minute is an event (`behavioral.rs:EXFIL_BYTES_THRESH`). Both only observe.
**Before:** asking for a name is harmless: it is how every visit begins. **After:** a question can carry something out of the house, if the name is long enough.
**The idea:** a name is a short row of dots, one for each letter. One device asks for names that do not end.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Devices ask for names: short rows of white dots rise from the field and go out. One device asks more often than the others | From above, sinking. `stream`, as single plucks |
| B `method` | The names side by side, as rows of dots with the name written under each in the code face: `example.org`, `printer.example.net`. They are 11 and 19 dots long. Then a row that runs out of the picture. A number counts its dots past 100 | Square, then following the long row to the side. A tick for each ten |
| C `decision` | **Observes.** An amber ring closes around the long row, and the device that asked is named | `latch`, `node` |

**Words:** "Every visit begins with a name." · "A name is short." · "This one has 140 letters." · "Something is in it. Seen."
**Techniques:** notes over the scene, [`words-in-space`](../records/techniques/words-in-space.json) (tested). **Ending:** A.
**Never:** "prevents data theft", "stops data leaks".
**Take care:** use only names reserved for examples. The room of scenario 24 stands for the questions that Shield decides on, so it is not in this film.
Only questions asked in the open are read. [Worked out](worked-names-that-are-not-names.md).

## 11 · The light goes out

**Stands on:** `alerts-survive-power-cut` and `signed-start`, with `update-goes-back`.
**In the code:** the alert log is sealed and kept on storage (`seal.rs`, `evlog.rs`). At every start the image is checked against two signatures, Ed25519 and SLH-DSA (`os/kernel/boot-abi/src/verify.rs`).
**Before:** pull the plug, and a small box forgets everything. **After:** what it saw is still there, and before it does anything again it checks twice that it is itself.
**The idea:** the dark is in the film. For three seconds there is no picture and no sound. The row of records is the first thing that comes back.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The row of records of an evening, the newest in front. The lit dot above it. Then everything is gone at once: no dot, no ring, no ground light | At rest. All sound stops in the middle of a note. This is the held silence of the film |
| B `method` | Dark. Two questions appear, one under the other, each with its answer: "Signed?" "Yes." "Signed, in a second way?" "Yes." Only then does the dot light up again | At rest. One low step for each answer, then `node` |
| C `decision` | **No decision about traffic.** The light comes back over the row, and the records lie where they lay. The newest one may be missing | `bed` returns |

**Words:** "Somebody pulls the plug." · "First it checks itself. Twice." · "Then it remembers." · "The last minute may be missing."
**Techniques:** [`held-silence`](../records/techniques/held-silence.json) (proposed, needs a person who listens), `node.activate`. **Ending:** A, with the approved line "Read every line. Verify every boot."
**Never:** "keeps everything forever", "unlimited history", "no data is ever lost", "hardware secure boot", "tamper-proof", "certified".
**Take care:** alerts are written to storage once a minute at the latest (`evlog.rs:FLUSH_S`), so an alert of the last minute can be gone: show that, do not hide it.
[Worked out](worked-the-light-goes-out.md). A dark picture of three seconds will fail the check for black pictures. Say so in the project, with the reason. This film has no `device` dive and no floors: it is short, 30 to 45 seconds.

## 12 · The cable is pulled

**Stands on:** `works-without-internet`, `no-account-no-cloud`, `console-on-the-device`.
**In the code:** Mission Control is served by the device (`http.rs`, `mcserve.rs`). Nothing in the detection asks a service outside.
**Before:** a security product is a subscription to somebody's cloud. **After:** it is a thing in my house that goes on working when the world outside is gone.
**The idea:** the field has an edge. Beyond it is the rest of the world, and it goes dark. Nothing inside the edge changes.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The field with its lit dot. The rows that lead out of the picture go dark, from the edge inwards, and stop one step before the house | Pulls back to show the edge. `stream` thins out and ends |
| B `method` | Inside, everything is as before: the lit dot, its ring, the white dots of the house. A point from a dot of the house goes to the lit dot and comes back: somebody opens the page. Then the real page, with the alert of the evening on it | Pushes in again. `step` there, `step` back |
| C `decision` | **Observes, as before.** A small event inside the house, and the ring closes as it always does | `latch`, `node` |

**Words:** "The internet is gone tonight." · "Your network is not." · "No account. No cloud. Still watching."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json). **Ending:** A.
**Never:** "never connects to the internet", "backup internet", "never goes down", "manage it from anywhere", "mobile app".
**Take care:** the page is opened from inside the house. Do not show a phone on the road. Not everything works without the internet: say "your network", never "everything".
[Worked out](worked-the-cable-is-pulled.md).

## 13 · You decide

**Stands on:** `hold-a-device`, with `holds-with-time-left` (tested in QEMU) for the time that is left.
**In the code:** the hold is an action with an end, listed in Mission Control with its time left (`actions.rs`, `devpolicy.rs`).
**Before:** either the machine decides for me, or I have to be an expert. **After:** the device shows me what it saw, and one press holds that device for a time I choose.
**The idea:** the same amber ring, closed by a hand this time. A number beside it counts down, and the ring opens when it reaches zero, or sooner.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The end of scenario 4, 6 or 7: a ring has closed around a device of the house, and its traffic goes on | Close on the ring. `bed` |
| B `method` | The real page: the alert, the device, and the button. The pointer presses it. Back in the field, a second ring closes around the dot of that device, and its points to the outside stop at it | Square in front of the page, then back to the field. `latch` |
| C `decision` | **A person decides.** Beside the ring the time left counts down. Then the person ends it, and the ring opens at once | `latch`, backwards. `node` |

**Words:** "It saw. It did not decide for you." · "Hold this device for an hour?" · "One press." · "And one press to let go."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json). **Ending:** A.
**Never:** "isolates infected devices automatically", "blocks forever".
**Take care:** a ring for a person's decision is still proposed in [Motion](../10-motion.md#what-is-proposed). This film waits for that yes. Read the page for the real words of the button before
the storyboard is final. A hold stops what goes between that address and the outside; what goes between two devices of the house goes on. Show only points that leave the held device:
on a connection that was open before the hold, what comes from outside still arrives until a repair is on `main` (the kernel side, 2026-12-31).
[Worked out](worked-you-decide.md).

## 14 · A new question arrives

**Stands on:** `signed-rule-packs`, with `rules-in-standard-bpf`.
**In the code:** a pack of rules is checked and loaded while the device runs (`rulepack.rs:load_body`). The signature is checked before one byte is read. The rules are in the standard BPF
instruction set, and a verifier checks each one before it runs (`bpf.rs:verify_prevail`). The rules of a pack are asked after the device's own.
**Before:** to teach a security device something new, it must be stopped and started. **After:** a new question comes with a signature, is checked, and takes its place while the traffic keeps falling.
**The idea:** a rule is a floor. A new floor arrives closed, answers a question about itself, and slides in between the others.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | No enemy. Something larger than a point comes along the row to the lit dot: a flat pack, closed | Follows it. `air`, `knock` when it arrives |
| B `method` | Inside: three floors, and the white stream falling through them. The pack stands beside them. It is asked "Signed?" and answers "Yes". It is asked "Safe to run?" and answers "Yes". It opens into a floor of dots and slides in under the third. The stream keeps falling | From the side, at rest. One low step for each answer; `stream` all the time |
| C `decision` | **No decision about traffic.** The next point that falls is asked one question more | A fourth step in the rhythm of the floors |

**Words:** "A new question for every packet." · "Nothing unsigned gets in." · "Each rule must show it is safe." · "No restart. The device stays on."
**Techniques:** [`detection-layers`](../records/techniques/detection-layers.json). **Ending:** A, with the approved line "Read every line. Verify every boot."
**Never:** "updates its rules automatically", "uses Linux eBPF", "runs any eBPF program".
**Take care:** a pack is loaded by the owner. The film must not show it arriving on its own from a service outside. How long traffic waits while a pack is checked was not measured: say
"No restart", never "no packet waited". [Worked out](worked-a-new-question-arrives.md).

---

## Films that belong together

| Series | Scenarios | What joins them |
|---|---|---|
| **From the inside** | 4, 7, 8 | The danger is a device of the house. Each ends with "Seen", and scenario 13 can close the series |
| **What it will not do** | 9, 12, 2 | It opens nothing, needs nobody outside, and costs little. Three films about restraint |
| **Trust nothing unsigned** | 11, 14 | The same question, "Signed?", asked of the image and of a rule |
| **Counting** | 0, 1, 6 | A hundred doors, 400 a second, twenty keys. The number is the picture |

## Parked

Asked for in the brief, and not drawn, because no claim covers it. Each comes back when the claim exists.

| The brief asked for | Why it waits | What brings it back |
|---|---|---|
| Threat intelligence that travels from one city to another in 30 seconds and protects other devices | Sharing between devices is planned. No place and no time is measured | A claim that replaces `planned-several-devices`, with a measured time. Until then: ending B |
| An AI engine that reads what a payload means | No model is in the detection path, and the planner that is planned will never enforce | It does not come back in this form. A film about the planner waits for `planned-ai-planner` to be built |
| A "zero-day" attack by path traversal that the device finds | No claim says so | A claim with a test |
| A packet that shatters at the driver | The picture says more than "a frame is not passed on" | It does not come back. See the [lexicon](lexicon.md#traffic) |
| Cryptographic microblocks | Not in the product | A claim |
| A legacy product that chokes beside ours | We do not show others, and no comparison was measured | A comparison measured by us and approved by the operator, of mechanisms and never of names |
| The board as a beautiful object | [`hardware-reveal`](../records/techniques/hardware-reveal.json) waits until there is a board that somebody can buy | The product |
| A device that tells its neighbours | [`network-awakens`](../records/techniques/network-awakens.json) is tested and not proposed, for the same reason as the first row | The same claim |
