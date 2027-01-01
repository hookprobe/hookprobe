<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The scenario pool, part two

Scenarios 15 to 28, for the three slots of [the five acts](template.md). The first fourteen, the table of all of them and how to read a scenario are in [`scenarios.md`](scenarios.md); scenarios 29 to 38 are in [part three](scenarios-3.md).

**State: all are ideas, proposed on 2026-12-30.** None has a rough film, and none is approved. The claims and the numbers were read on that day: read them again before you start
([how](README.md#use-it)).

These stories are quieter than the first fourteen. Seven of them have no attack at all: they show what the device knows, what it refuses to do, and how it is looked after. In such a film the shot
`arrival` is calm, and `record` is left out where nothing is recorded.

---

## 15 · The busy guest

**Stands on:** `observe-by-default`.
**In the code:** a scan is counted in doors that nobody answered. Doors that answered, and where a real connection followed, hold the count back (`ratelimit.rs:SCAN_EST_RATIO`). A burst of about
100 new connections a second is far below the limit of 400 (`ratelimit.rs:DEFAULT_NEW_CONN_PPS`).
**Before:** a device that holds back strangers will one day hold me back. **After:** it does not count how busy somebody is. It counts knocks that nobody answers.
**The idea:** the same square of doors as in Follow the Dot, and a visitor who is just as fast. Every door opens, and the number stays at zero.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A white point comes along the row, fast, and more follow it. It looks like the beginning of an attack, and the film lets the audience think so | Pushes in, as for an attack. `step`, quick and light |
| B `method` | The square of doors, as a plan. The visitor tries one after the other. Each door answers: its dot turns white and stays lit. Two numbers stand beside the square. "Visits" runs up to 60. "No answer" stays at 0 | Square, at rest. A soft pluck for each door that opens |
| C `decision` | **Observes, and finds nothing.** No ring closes. The visitor goes on with its work | `bed` alone. The latch that the audience waits for does not come |

**Words:** "A backup starts. Sixty doors at once." · "Every one of them answers." · "Knocks without an answer: none." · "So nobody is held back."
**Techniques:** [`detection-layers`](../records/techniques/detection-layers.json), notes over the scene. **Ending:** A.
**Never:** "never blocks legitimate traffic", "zero false positives", "autonomous protection".
**Take care:** the film says how the device counts. It does not say that the device is never wrong. It is the counterpart of Follow the Dot and uses its square on purpose: say so in the project,
because `library.py repeats` will report it. [Worked out](worked-the-busy-guest.md).

## 16 · Every dot gets a name

**Stands on:** `device-names`.
**In the code:** the device listens to what others announce about themselves, and asks nothing (`discovery.rs`). Where a device says nothing, the maker is read from the address of its network
card (`oui.rs`).
**Before:** my network is a list of numbers. **After:** it is my television, my printer, and one thing I cannot place.
**The idea:** the grid wakes, and each dot says its own name. One stays silent.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The field wakes. Beside each dot of the house stands an address in the code face, such as `192.0.2.14`. Nobody could say which is which | Slow drift over the field. Tiny ticks |
| B `method` | One dot after the other gets brighter for a moment: it announces itself. Its address gives way to a name. A few say nothing, and get the name of the maker of their network card. One has neither, and keeps its number | From above, at rest over each name while it is read. `step` for each name |
| C `decision` | **Observes.** Nothing is wrong, and no ring closes. The camera rests on the one without a name | `bed` |

**Words:** "Your network, as numbers." · "Most devices say who they are." · "HookProbe listens. It asks nothing." · "One says nothing. Now you know which."
**Techniques:** `grid.reveal`, [`words-in-space`](../records/techniques/words-in-space.json) (tested), [`mission-control-reveal`](../records/techniques/mission-control-reveal.json) for the real list. **Ending:** A.
**Never:** "identifies every device".
**Take care:** the names in the picture are made up, so "Sample data" stands beside them. Use addresses reserved for examples. A name is also read from what a device says when it
asks for its address (`devid.rs:classify`). [Worked out](worked-every-dot-gets-a-name.md).

## 17 · Names no person would type

**Stands on:** `beaconing-and-generated-names`.
**In the code:** a name is scored by how it is built: how mixed its letters are, how few vowels it has, how long its rows of consonants are, how many digits. From 600 of 1,000 points it is an
event (`dga.rs:score`, `dga.rs:DGA_THRESHOLD`). It never blocks. A second check in the packet path looks at long parts with many different characters and many digits
(`behavioral.rs:DNS_DGA_MIN_LABEL`).
**Before:** a strange name is a strange website. **After:** people choose names that they can say. A program that makes up a new name every hour does not care, and the letters show it.
**The idea:** under each letter stands a dot. A vowel is bright, a consonant dim. A name that people chose has a rhythm. A made-up one is a long dim row.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Night. One device asks for a name, then for another, then for a third. Each is different, and none looks like a word | Low and close. A dry `step` for each question |
| B `method` | Names one under the other in the code face, with the row of dots under each: `weather.example`, `printer.example`, and then `xkqzvwplhtrbnmdg.example`. The first two flicker bright and dim. The third is dim from end to end, and a number counts its letters and finds no vowel | Square, at rest. The rhythm of each row is heard as it is read |
| C `decision` | **Observes.** An amber ring closes around the dim row, and the device that asked is named. The question is answered as before | `latch`, `node` |

**Words:** "People pick names they can say." · "A program does not care." · "Sixteen letters. No vowel." · "Seen. Not blocked: it could be a mistake."
**Techniques:** notes over the scene. **Ending:** A.
**Never:** "finds all malware", "detects every infected device".
**Take care:** count the letters of the name that the picture really shows. Use only names under a domain reserved for examples. With the arithmetic of the code this name gets 830 of 1,000 points; one of thirteen letters gets exactly 600, which is too close to the line for a film.
[Worked out](worked-names-no-person-would-type.md).

## 18 · The side door

**Stands on:** `dns-filter-bypass-refused`, with `dns-filter-bypass-detection` for the alert and `dns-filter-levels` for the filter.
**In the code:** Shield answers a blocked name with "no such name". When a device then opens a TLS connection to that very name, it found the address without Shield. The name is
read from the opening of the connection, and nothing is decrypted (`tlshello.rs:client_hello`). Two things follow in the same moment (`ja4.rs:record`). An alert names the device:
rule 126 (`rules.rs:tls_bypass_verdict`), which only observes. And if the filter of that very device blocks the name, the opening is not passed on, so the connection never comes
about. That stands in the log of the filter (`shield.rs:record_tls_block`). A connection over HTTP/3 is not refused, and neither is one that hides its name.
**Before:** a DNS filter is a wall, and a device can walk around it. **After:** HookProbe OS reads the name on the connection too, and refuses the one that the filter blocks.
**The idea:** the same name twice: once in a question, and once on the outside of a closed connection.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A device asks for a name: a short row of dots rises to the lit dot. The answer comes back dark: no such name. The name stays beside the lit dot. The device waits a moment | Close on the device. `step` up, `dull` back |
| B `method` | A point with a dark middle leaves the device all the same, towards the lit dot. A note opens over it, with what can be read: one line, the name. Under it a dark bar, which stays dark. The name in the note and the name beside the lit dot are the same | Close, moving with the point, then at rest. `stream` |
| C `decision` | **Observes, and blocks.** An amber ring closes in front of the point. The point stops, gets small and dark, and is gone. Nothing goes back to the device. The device is named. Then, on the row beside the ring, two more points pass: one with the note "HTTP/3", one whose note has no name | `latch`, `knock`, `node` |

**Words:** "A device asks for a blocked name." · "The answer is no." · "It has the address from somewhere else." · "The name can be read. Nothing inside is." ·
"The connection is refused." · "Seen: this device tried another way." · "HTTP/3, or a hidden name, still gets through."
**Techniques:** [`signal-journey`](../records/techniques/signal-journey.json), notes over the scene, [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
**Ending:** A.
**Never:** "cannot be bypassed", "blocks every way around", "blocks all ads", "keeps children safe".
**Take care:** "tried to reach", never "went to": the connection did not come about. Show no answer that goes back to the device, because none is sent. The film has no graph and so
no line. The limit is part of the claim, and the film shows it. Use the sentence of the page as it stands in My Network, and read it there before the storyboard is final.
[Worked out](worked-the-side-door.md).

## 19 · Two routers in one house

**Stands on:** `fake-network-services-detection`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** the device is the only one that gives out addresses and the only router. One reply of that kind from any other device of the house is an event (rule 141 in `dhcpwatch.rs`, rule 143
in `ndwatch.rs`). These rules only write an event.
**Before:** a new device asks who gives it an address, and the router answers. **After:** anybody in the house can answer, and whoever is believed becomes the way out for that device.
**The idea:** a newcomer asks the whole room. One voice is expected. Tonight there are two.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A new dot wakes at the edge of the field. It has no address yet. Its question lights the whole row for a moment | From above. `node`, small, for the new dot |
| B `method` | An answer comes back from the lit dot, as it should. A second answer leaves a white dot that has never answered such a question. A note counts "Answers: 2", and a line under it names the card of the second one | Square, from above. The same `step` twice, the second a half step off |
| C `decision` | **Observes, and names.** An amber ring closes around the second one, at its first answer | `latch`, `node` |

**Words:** "A new device asks for an address." · "Only one may answer." · "Tonight two do." · "Seen, at the first answer."
**Techniques:** [`words-in-space`](../records/techniques/words-in-space.json) (tested). **Ending:** A.
**Never:** "blocks every on-path attack".
**Take care:** this is the sister of [scenario 5](scenarios.md#5--an-answer-nobody-asked-for). There nobody asked. Here somebody asked, and the wrong one answered. Make them a pair that shows the difference.
The code does not count answers: one reply of that kind from any other device is the event, and the number is a picture of the film. The device that sends it is often a second router that
was plugged in the wrong way round, so never call it an attacker. [Worked out](worked-two-routers-in-one-house.md).

## 20 · Knocks that nobody makes

**Stands on:** `port-scan-detection`.
**In the code:** four rules look at the flags of a TCP packet. None set, only "end", three that never go together, or "begin" and "end" at once (rules 201 to 204, `rules.rs:verdict_tcp`,
`bpf.rs:TCP_NULL_SCAN`, `bpf.rs:TCP_XMAS_SCAN`). One such packet alone is written down and passed on.
**Before:** a knock is a knock. **After:** every connection begins in the same way, and somebody who knocks in another way wants to see how the door reacts.
**The idea:** a point carries six small lights. A normal beginning lights one. The picture of the wrong ones needs no words.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | White points arrive at a door. As each comes close, six small lights can be seen on it, and exactly one is lit. Then one arrives with all six dark | Very close on the door. A soft tick for each, and none for the dark one |
| B `method` | Five points side by side, each with its six lights and a short label. The normal one: one light. Then none. Then "end" alone. Then three at once. Then the last two together: hello and goodbye in one breath | Square, at rest. A soft `step` for the normal one, nothing for the one without a light, `dull` for the others |
| C `decision` | **Observes.** An amber ring closes around the four wrong ones together, in the drawing. At the door, the normal ones go in as before | `latch`, `node` |

**Words:** "Every connection begins the same way." · "One light: may I come in?" · "This one says hello and goodbye at once." · "Nobody knocks like that. Seen."
**Techniques:** notes over the scene. Six lights on a point are a new picture and need a yes, as the point with a dark middle does. **Ending:** A.
**Never:** "stops every scan", "no scan goes unseen".
**Take care:** six lights, in the order of the header: "begin" and "end" are the last two. Do not light a combination that the four rules do not name. Show no point that is stopped at the
door: one such packet is noticed, not stopped. [Worked out](worked-knocks-that-nobody-makes.md).

## 21 · The update that went back

**Stands on:** `update-goes-back`, with `signed-start`.
**In the code:** the device has two places for its software. A new version goes into the one that is not running and gets one trial start. If it does not report in time that it runs well, the next start is the old
version again (`abboot.rs`, `ota.rs:confirm`). No person has to confirm anything.
**Before:** an update can turn a small box into a brick. **After:** the new version gets one try. If it fails, the old one is back, and nobody had to come.
**The idea:** the lit dot has a dark twin beside it. The light moves over for one try, and comes home.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The lit dot, and close beside it a second dot that is dark. A flat pack arrives and goes into the dark one | Close, at rest. `knock` when it lands |
| B `method` | Two questions about the pack: "Signed?" "Yes." "Signed, in a second way?" "Yes." Then the light leaves the first dot and goes over to the twin. Its ring stays thin: this is a try. A third question appears: "Does it work?" No answer comes | At rest. One low step for each answer. Then the held silence |
| C `decision` | **No decision about traffic.** The light goes back to the first dot, and its ring is as it was. The twin is dark again | `dull`, then `node` |

**Words:** "A new version arrives." · "It gets one try." · "It does not pass." · "The old one is back. Nobody came."
**Techniques:** `node.activate`. **Ending:** A, with the approved line "Read every line. Verify every boot."
**Never:** "updates never fail", "updates itself", "tamper-proof".
**Take care:** the owner starts an update. Do not show it arriving by itself. A short film, 30 to 45 seconds, without the dive and the floors. [Worked out](worked-the-update-that-went-back.md).

## 22 · The setting that undid itself

**Stands on:** `signed-settings`.
**In the code:** a change to the internet settings is applied without a restart, as a trial. If the internet does not work within 120 seconds, the device goes back to the last settings
that worked (`cfgd.rs:TRIAL_AUTO_S`, `cfgd.rs:tick`). A change that touches how the owner reaches the device waits 300 seconds for the owner to keep it (`cfgd.rs:WINDOW_S`). Once the owner has enrolled a key, such a change must carry its signature (`policysig.rs`).
**Before:** one wrong number in the internet settings, and I am locked out of my own network. **After:** a change that cuts the connection undoes itself in two minutes.
**The idea:** the row that leads out of the house. It goes dark, a clock runs, and it lights up again without a hand.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The field, and the row that leads from the lit dot to the edge. On the real page a person changes one setting and saves | Square in front of the page, then back to the field. `step` |
| B `method` | The row to the edge goes dark, dot by dot. The house inside stays lit. A time beside the lit dot counts down from two minutes, and the film lets it run fast. Nobody presses anything | At rest. A slow tick, and `bed` thin |
| C `decision` | **The device decides, as it was told.** At zero the row lights up again from the lit dot outwards. The page says what happened | `node` |

**Words:** "You change a setting." · "The internet is gone." · "Two minutes. Nobody has to act." · "The old setting is back."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json). **Ending:** A.
**Never:** "nobody can ever change your settings".
**Take care:** read on the real page what it says after a setting went back, and use those words. Do not mix the two minutes with the five. [Worked out](worked-the-setting-that-undid-itself.md).

## 23 · Four kinds of welcome

**Stands on:** `device-access-rules`, with `new-devices-wait` for the device that is new. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** each device has one of four kinds of access: everything, the internet only, the house only, or nothing but getting an address and asking for names (`devpolicy.rs:Pol`). The owner
sets it. It is not a suspicion. A device without a rule of its own gets everything, unless the owner set that such devices get the internet only, or wait in Quarantine, until they are
approved (`devpolicy.rs:policy_basis`).
**Before:** on my Wi-Fi everything may talk to everything. **After:** each device gets as much of the house as it needs, and I choose.
**The idea:** four dots, and the points that leave each of them. Where a point may go shows the rule, without a word.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Four dots of the house in a row, each with a name: a laptop, a guest's phone, a printer, and a new device. Points leave all four in every direction | From above. `stream` |
| B `method` | One after the other. The laptop's points go to the edge and to its neighbours. The phone's points go to the edge only: one towards a neighbour reaches the lit dot and is not passed on. The printer's points go to neighbours only. The new device gets an address, and its points reach the lit dot and no further: it waits | Square, at rest on each. `step` for a point that arrives, a soft `knock` for one that is not passed on |
| C `decision` | **A person decides.** On the real page the four devices stand with their four kinds of access, and the card "New devices" says what the owner chose and who waits | Cut to the page |

**Words:** "The laptop: full access." · "The guest's phone: the internet only." · "The printer: the house only." · "A new device: waiting, until you approve it." · "New devices wait
only if you say so."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json). **Ending:** A.
**Never:** "protects devices that cannot protect themselves", "isolates infected devices automatically", "on by default", "no unknown device gets in", "no device gets in without your
approval", "a device in quarantine is completely cut off", "every new device gets full access to your network".
**Take care:** no ring closes in the drawing: a rule is not an event. The words for the four kinds are those of the real page. That new devices wait is a choice of the owner, and
the film says so in a headline: it shows a house where the owner chose Quarantine for them, with HookProbe OS as the router. Waiting is not being cut off: the device gets an address
and answers for names. [Worked out](worked-four-kinds-of-welcome.md).

## 24 · The reading room

**Stands on:** `message-readers-without-kernel-rights`.
**In the code:** DNS queries for Shield and DHCP requests are read in a process of its own, without kernel rights (`lansvc.rs`). If it faults, its memory is reset, the restart is counted, and the next call waits
a little longer each time (`el0srv.rs`).
**Before:** the part of a security device that reads what strangers send is its strongest part. **After:** it is the part most likely to be fooled, so it sits alone in a room, without the rights of the kernel.
**The idea:** beside the floors there is a small room with one door. A crooked message knocks the room over. Only the room falls.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Messages of a special kind come in with the stream: a little larger than a point, with a shape of their own. They do not fall through the floors. They go through a door at the side | Follows one of them. `stream` |
| B `method` | The room from outside: a message goes in, and a short note comes out and goes to the floors. Then a crooked one goes in. The room goes dark at once. Beside it the stream keeps falling, and no floor flickers. The room lights up again, empty, and a small number beside its door goes from 0 to 1 | From the side, at rest, the room and the floors in one picture. `dull` when it falls, `node` when it is back |
| C `decision` | **No decision about traffic.** The next message goes in, and its note comes out | `step` |

**Words:** "Somebody has to read what strangers send." · "That reader sits alone." · "A bad message can knock it over." · "Only the room falls. It stands up again."
**Techniques:** [`detection-layers`](../records/techniques/detection-layers.json), notes over the scene. The side room is a new picture of the [lexicon](lexicon.md#the-device-and-its-layers) and needs a yes first. **Ending:** A.
**Never:** "all drivers are isolated", "cannot be exploited".
**Take care:** the film shows what happens when the reader faults. It does not say that a certain attack fails, and no word says that the room
has nothing in it. The Wi-Fi password is checked in a second process, which this film does not show. No word says that all DNS goes in at this door. [Worked out](worked-the-reading-room.md).

## 25 · Agreed twice

**Stands on:** `post-quantum-https`.
**In the code:** Mission Control accepts HTTPS with a key exchange made of two parts, X25519 and ML-KEM-768 (`os/kernel/tlsprov/src/lib.rs`).
**Before:** a sealed connection is sealed. **After:** the seal rests on a hard problem, and this one rests on two different ones. Both must give way before anybody reads along.
**The idea:** our grid is a lattice, and the newer of the two methods is built on one. So the second line between browser and device is a small grid of dots.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Two things in a graph: a browser on the left, the device on the right. A person opens Mission Control | Square, at rest. `step` |
| B `method` | A first line grows from one to the other, plain, with the words "agreed". Under it a second one grows, made of a narrow band of grid dots, with the words "agreed again". The two meet in one point between them, and only then does the page open | At rest. `step` for each line, the second lower, then `node` when they meet |
| C `decision` | **No decision about traffic.** The real page stands open | Cut to the page |

**Words:** "Your browser and your device agree on a secret." · "Once, in the way everyone uses." · "Once more, in a newer way." · "Both must fail before anyone reads along."
**Techniques:** [`evidence-graph`](../records/techniques/evidence-graph.json) for the two lines, `network.connect`. **Ending:** A.
**Never:** "quantum-proof", "quantum-safe".
**Take care:** no padlock and no key. A line made of dots is a new use of `network.connect`: ask before it is drawn. A short film, 30 seconds. The second way is used when the browser
offers it: the label "if the browser can" stands under the band. [Worked out](worked-agreed-twice.md).

## 26 · Only where you send it

**Stands on:** `alert-export`, and `alerts-as-ocsf` for the format (tested in QEMU).
**In the code:** nothing is sent until the owner names a place. To a syslog server each new detection goes once, without a signature (`siem.rs`). A webhook is signed with a key made from the owner's
secret, and one rule sends at most one alert an hour for one device (`alerthook.rs`). A webhook reaches a server in the house or on the management network, by plain HTTP.
**Before:** a security product reports to its maker. **After:** an alert leaves the house only to the place I name, and it carries my signature.
**The idea:** the records lie in a row, and no line leads away from them. The owner lights one, to one dot of the house.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The rows of records of an evening, beside the lit dot. The camera pulls back to the edge of the field: no line leads from the rows to any dot, and none crosses the edge | Pulls back. `bed` |
| B `method` | On the real page the owner names one place. In the field one line lights up from the lit dot to a single dot of the house. The newest record sends a copy of itself along that line, with the word "signed" beside it. A second record about the same thing sends none: it is counted, and the next copy says so | Square above the field, at rest. `step` for each copy that arrives |
| C `decision` | **A person decides where.** The record stays in its row at home. Only the copy travelled | `node` |

**Words:** "By default, none is sent anywhere." · "You name one place." · "Each alert carries your signature." · "The record stays on the device."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json), [`signal-journey`](../records/techniques/signal-journey.json). **Ending:** A.
**Never:** "integrates with every SIEM".
**Take care:** the place is the owner's own server. Do not draw a cloud, and do not draw our logo there. Signed is not encrypted: never "secure delivery". Whether the server checks the signature is its
owner's work, so no question is asked there. A syslog server may stand outside the house, if the owner says so. [Worked out](worked-only-where-you-send-it.md).

## 27 · The device with no old address

**Stands on:** `ipv6-alerts-name-the-device`.
**In the code:** an alert about the IPv6 traffic of a device without an IPv4 address carries the hardware address of its network card (`srckey.rs`,
`docs/design/metal-evidence/20261110-batch52-53.md`).
**Before:** every device in my house has a short address, and an alert names that address. **After:** some newer devices only have the long kind, which changes. The alert still says which device it was.
**The idea:** an address is a label that can fall off. The dot stays the dot.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Dots of the house with short addresses beside them. One has only a long one, from the range reserved for examples, and it changes while we look | Close on that dot. `step`, soft, when the label changes |
| B `method` | Something leaves that dot that the device takes note of. The long address changes once more. The note that appears does not point at the label: it points at the dot | Low, beside the dot, at rest |
| C `decision` | **Observes, and names.** An amber ring closes around the dot itself. Under it stand the word "Device" and the hardware address, as the page writes them | `latch`, `node` |

**Words:** "Some devices only speak the new way." · "Their addresses are long, and they change." · "The alert names the device, not the number."
**Techniques:** [`words-in-space`](../records/techniques/words-in-space.json) (tested). **Ending:** A.
**Never:** "identifies the person".
**Take care:** a small job: 15 to 30 seconds, as a moving picture for a page. Use the address ranges reserved for documentation. The alert names a network card, not a name the owner gave. A phone that
changes its hardware address is a new device to it. [Worked out](worked-the-device-with-no-old-address.md).

## 28 · Between two of your own

**Stands on:** `wifi-to-wifi-traffic`, with `router-and-access-point`.
**In the code:** the Wi-Fi chip never passes a frame from one device to another by itself. heqk passes it on, so it goes through the same checks as everything else (`lanrelay.rs`).
**Before:** what my devices say to each other never touches the router. **After:** on this Wi-Fi it does. Every word between two of my devices is asked the same questions.
**The idea:** two neighbours in the field. The point between them does not take the short way.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Two white dots of the house, side by side: a phone and a television. One wants to send something to the other | Close, both in the picture. `step` |
| B `method` | The point leaves the phone. It does not cross to its neighbour. It runs down the row to the lit dot, falls through the floors there, and comes back up the row to the television | Follows the point all the way. One low step for each floor |
| C `decision` | **Observes.** Nothing is wrong, and no ring closes. The television answers, by the same way | `step`, twice |

**Words:** "Your phone talks to your TV." · "Not directly. Through here." · "So it is asked the same questions."
**Techniques:** [`signal-journey`](../records/techniques/signal-journey.json), [`detection-layers`](../records/techniques/detection-layers.json). **Ending:** A.
**Never:** "sees traffic that does not cross the device", "replaces every router", "faster Wi-Fi".
**Take care:** this holds for devices on the Wi-Fi of the device. Two devices on a cable behind another switch talk without passing it: do not show those. This film opens scenario 7 well.
[Worked out](worked-between-two-of-your-own.md).

---

## More films that belong together

| Series | Scenarios | What joins them |
|---|---|---|
| **It also knows when not to** | 15, 17, 2 | The busy guest who passes, the name that is seen and not blocked, the look that costs little |
| **Your house, as it is** | 16, 27, 28, 23 | Names, addresses, who talks to whom, and who may |
| **Lies about the network** | 5, 19, 18 | Somebody claims an address, answers for the router, or goes around the filter |
| **It looks after itself** | 21, 22, 24, 11 | The update that goes back, the setting that undoes itself, the room that falls alone, the record after the dark |
| **Yours, and nobody else's** | 26, 25, 12 | Alerts go where you send them, the page is sealed twice, and it works with nobody outside |
