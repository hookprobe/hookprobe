<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The scenario pool, part three

Scenarios 29 to 43, for the three slots of [the five acts](template.md). The table of all scenarios and how to read one are in [`scenarios.md`](scenarios.md); scenarios 15 to 28 are in
[part two](scenarios-2.md).

**State: all are ideas, proposed on 2026-12-30.** None has a rough film, and none is approved. The claims and the numbers were read on that day: read them again before you start
([how](README.md#use-it)). Scenarios 39 and 40 were added on 2026-12-31, when their claims were approved. Scenarios 41 to 43 were added on 2027-01-01, on the three approved claims
that no scenario stood on yet.

Most of these are about trust: who may change what, what the device refuses, and what stays readable only where it belongs. Three questions return in them, each as a label on a floor: "Signed?",
"Safe to run?" and "Who asked?".

---

## 29 · The rule that was refused

**Stands on:** `rules-in-standard-bpf`, with `signed-rule-packs`.
**In the code:** every rule of a pack is checked by a verifier before it may run. A rule that fails is left out and counted, and the others are loaded (`rulepack.rs:load_body`,
`bpf.rs:verify_prevail`).
**Before:** a signed rule is a safe rule. **After:** a signature says who wrote it. Whether it is safe to run is a second question, and the device answers it itself, for every rule.
**The idea:** a rule is a row of dots. Before it goes in, a small point follows every way through it. One row has a way that leads out over its end.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A flat pack arrives at the lit dot. It is asked "Signed?" and answers "Yes". It opens into five rows, which wait beside the stream | Follows the pack. `knock`, then a low step for the answer |
| B `method` | One row after the other is followed. A small white point takes every way there is and comes to the end. In the fourth row one way leads out over the end: the point stops there. That row gets dark. A number beside it says "left out: 1" | From the side, at rest. A low step for each row that passes. `dull` for the fourth |
| C `decision` | **No decision about traffic.** The four rows become one floor, which slides in under the others, and the stream never stops. The dark row stays outside | A low step for each floor. `stream` all the time |

**Words:** "Five new rules, all signed." · "Each rule is checked before it runs." · "One has a step that leads outside." · "Four go in. One stays out."
**Techniques:** [`detection-layers`](../records/techniques/detection-layers.json). The question "Signed?" is a new picture of the [lexicon](lexicon.md#the-questions-the-score-and-the-record) and needs a yes. **Ending:** A.
**Never:** "uses Linux eBPF", "runs any eBPF program", "updates its rules automatically".
**Take care:** a rule is a row here and the pack becomes one floor, as in its sister film, so no more than four floors are shown. The rule is not run to check it: the point is not a packet. The
point is white, because grey stands for what is planned. It is the sister of [scenario 14](scenarios.md#14--a-new-question-arrives): make one of them, or a pair.
[Worked out](worked-the-rule-that-was-refused.md).

## 30 · One line changed

**Stands on:** `signed-threat-lists`.
**In the code:** the list of known bad addresses and names comes with the owner's signature. A list whose signature does not fit is refused, and none of it is used (`ioc.rs`). A match on the
list is an alert and stops nothing.
**Before:** a blocklist is a file, and whoever can write the file decides who is an enemy. **After:** the list counts only with the owner's signature. Change one line, and the device takes none of it.
**The idea:** the same block of dots twice. In the second one a single dot has moved, and that is enough.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A block of many short rows of dots arrives: a list. It is asked "Signed?" and answers "Yes", and lies down on its floor | Follows the block. A low step for the answer |
| B `method` | The same block arrives again. One dot in one row is not where it was: the camera finds it, and a small mark shows the place. The question is the same: "Signed?" The answer is "No." The whole block stays outside, not only the row | Close on the one dot, then back until the block is whole. `dull` |
| C `decision` | **No decision about traffic.** A note beside the floor says that the list was refused. The stream goes on | `bed` |

**Words:** "A list of known bad addresses." · "Signed? Yes." · "Somebody changes one line." · "Signed? No. None of it is used."
**Techniques:** notes over the scene. **Ending:** A, with the approved line "Read every line. Verify every boot."
**Never:** "knows every threat", "live threat feed", "inspects encrypted content".
**Take care:** the list is made away from the device and brought to it. It is not a feed that runs all the time. Do not show the old list coming back: the code refuses, and says so. [Worked out](worked-one-line-changed.md).

## 31 · The card in another computer

**Stands on:** `settings-encrypted`.
**In the code:** the settings are sealed with a key that the device derives for itself, from a secret in its processor (`seal.rs`). The key is not stored with them.
**Before:** whoever reads the storage of a router has the Wi-Fi password and the settings. **After:** the settings are stored sealed. A copy of them, away from their device, is noise.
**The idea:** the same dots, in order and out of order. Nothing is lost when they scatter, and nothing can be read.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The board on its table, and beside the processor a short tidy row of white dots: the settings. A second row rises from the board and leaves it: a copy | Close on the board. `air` as the camera follows the copy |
| B `method` | The copy lies somewhere else, on plain ground. Its dots are all there, but scattered without any order, and they do not hold still. Beside a second device of the same kind they stay scattered. On the first board the row never changed | At rest on each place. Quiet noise while they are scattered; `dull` at the second device |
| C `decision` | **No decision about traffic.** The device restarts: the lit dot goes dark and lights again, and the row is in order as before | `node` |

**Words:** "Your settings live inside the device." · "Somebody copies what is stored." · "The copy is noise." · "In its own device, they read again."
**Techniques:** [`quiet-noise`](../records/techniques/quiet-noise.json) (tested), [`macro-dive`](../records/techniques/macro-dive.json). **Ending:** A.
**Never:** "all data is encrypted", "cannot be read by anyone".
**Take care:** the claim is about the settings, not about everything that is stored. On the Compute Module 5 the storage is a chip beside the processor, and no card slides out: the film shows a copy.
The key is bound to the device, and not to which software was started: never "only our software can read it". No hand and no thief in the picture. "Illustration" stands beside the board.
[Worked out](worked-the-card-in-another-computer.md).

## 32 · Who asked for that?

**Stands on:** `names-by-device`.
**In the code:** each question for a name is kept together with the device that asked (`dnslog.rs`). The name in the opening of a TLS connection is read too (`tlshello.rs`). Nothing inside a
connection is read.
**Before:** a router knows that somebody in the house went somewhere. **After:** this one knows which device asked for which name.
**The idea:** every name that rises from the field keeps the place of the dot it came from. So the names sort themselves under their devices.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Names rise from the house as short rows of dots and gather at the lit dot in one heap. One of them is a name that nobody in the house expected | From above, sinking. `stream`, as single plucks |
| B `method` | The heap as a plan. The names of four devices stand as headings. Each name of the heap goes to its heading, and under each device a short list grows, in the code face. The unexpected name goes to the television | Square, at rest. A soft `step` for each name that finds its place |
| C `decision` | **Observes.** Nothing is wrong, and no ring closes. The real page shows the same list | Cut to the page |

**Words:** "Somebody in this house asked for that." · "Each question keeps its sender." · "The television. Not the laptop." · "Only the name. Never what was sent."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json), notes over the scene. **Ending:** A.
**Never:** "reads what you send", "identifies the person".
**Take care:** a device, never a person: the heading is "television", not a name of somebody. Names under a domain reserved for examples, and "Sample data" beside them. [Worked out](worked-who-asked-for-that.md).

## 33 · The same name, two answers

**Stands on:** `dns-filter-levels`.
**In the code:** Shield, the DNS filter, has three levels. Names known for malware and phishing are refused at every level, and ads and trackers from the middle one on (`shield.rs:Level`). A
device can have its own setting (`devpolicy.rs:ShieldProfile`).
**Before:** a filter is on or off, for the whole house. **After:** the same question gets a different answer for different devices, and I choose which.
**The idea:** a small table of dots. A lit dot is an answer, a dark one is "no such name". One part of the table is dark in every column.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | Two devices of the house ask for the same name at the same moment: two short rows of dots rise to the lit dot. One answer comes back lit. The other comes back dark | Close, both devices in the picture. `step` twice up; `step` and `dull` back |
| B `method` | A table: three columns for the three levels, four rows for four kinds of names, with a label of one word each. A dot is lit where a name of that kind is answered. Two rows are dark in every column. Two more are lit in the first column only | Square, at rest. `step`, soft, as each row appears |
| C `decision` | **A person decides.** On the real page the two devices stand with their levels | Cut to the page |

**Words:** "Two devices ask for the same name." · "One gets an answer. One does not." · "You chose that, device by device." · "Some names nobody gets."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json), notes over the scene. **Ending:** A.
**Never:** "blocks all ads", "keeps children safe", "cannot be bypassed".
**Take care:** kinds of names, never the name of a company. No child and no family in the picture: the film is about devices. The levels are "Relaxed", "Balanced" and "Strict". "Known" means on a
signed list: never "all malware". [Scenario 18](scenarios-2.md#18--the-side-door) follows this one well. [Worked out](worked-the-same-name-two-answers.md).

## 34 · Fifty megabytes in a minute

**Stands on:** `bulk-uploads-and-dns-tunnels`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** more than 50 MB from one device to the outside within 60 seconds is an event (`behavioral.rs:EXFIL_BYTES_THRESH`). It counts what goes out, to all places together, and it only
observes.
**Before:** an upload is the internet being used. **After:** when one device pours that much out of the house in a minute, it is written down, and I can say whether it was my backup.
**The idea:** a measure beside a dot. Every point that leaves the house adds to it, and a minute is a hand that goes round once.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The edge of the field. Now and then a point leaves the house. Then one device begins to send, and its points go out one close behind the other | From above, at the edge. `stream`, thin, then dense on one side |
| B `method` | Beside that device stands a column, with a mark near its top and the label "50 MB". Each point that crosses the edge adds a dot to the column. A thin line under it gets shorter and is gone after a minute. The column passes the mark before the line is gone | Square, at rest. A tick for each ten dots, higher and higher |
| C `decision` | **Observes.** An amber ring closes around the column. The points keep leaving: nothing is stopped | `latch`, `node` |

**Words:** "Most of the time, little leaves." · "Tonight one device pours." · "More than 50 MB in a minute." · "Seen. Was that your backup?"
**Techniques:** notes over the scene. **Ending:** A, or lead into [scenario 13](scenarios.md#13--you-decide).
**Never:** "prevents data theft", "stops data leaks".
**Take care:** the minute is a thin line that gets shorter, as in [scenario 6](scenarios.md#6--one-door-twenty-keys), and not a ring: a second kind of ring beside the amber one would be taken for a
decision. The film ends with a question on purpose. It may have been a backup. [Worked out](worked-fifty-megabytes-in-a-minute.md).

## 35 · Short of breath

**Stands on:** no claim yet, so it is on hold since 2027-01-01. `new-connections-limited-in-a-flood` speaks of a flood only.
**In the code:** when the device itself is under load, it holds back only the one source that sends most, and only if that one has sent 100 frames or more in the last ten seconds. It stops as soon as the load falls
(`rules.rs:resource_shed_verdict`, `ratelimit.rs:PSI_SHED_PCT`, `ratelimit.rs:SHED_TOPTALKER_MIN_FLOWS`).
**Before:** a small box that is overloaded drops whatever comes next. **After:** it slows the one who takes most, whoever that is, and lets go when it can breathe again.
**The idea:** the sources stand as columns of dots. One towers over the rest. The door gets narrow for that one only.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A busy evening: many white points from many places. A short measure beside the lit dot shows how much work waits in the device, and it climbs | Slow drift. `stream`, full |
| B `method` | Each source is a column of dots for what it has sent in ten seconds. Many are short. One is far higher than a mark. A measure beside the lit dot passes its own mark | Square, at rest. A low step when the number passes the mark |
| C `decision` | **Limits.** A ring grows in front of the high column only, and its points stay at the ring. The short ones pass as before. The measure falls, and the ring opens by itself | `knock`, low. Later `latch`, backwards and soft |

**Words:** "Tonight the device itself is busy." · "It does not shut the door for all." · "It slows the one who sends most." · "And stops when it can breathe."
**Techniques:** notes over the scene. **Ending:** A.
**Never:** "DDoS protection", "stops every flood".
**Take care:** the reason is the load on the processor. A full table of connections is recorded and limits nobody: do not show it as the reason. It is the sister of
[scenario 1](scenarios.md#1--the-door-gets-narrow): there the limit follows what one source does, here it follows how the device is. The load is how much work waits for the processor, not a share
of it in use: never write "40 % CPU". The one that is slowed is the busiest, not the guilty. [Worked out](worked-short-of-breath.md).

## 36 · Every ring has a clock

**Stands on:** `holds-with-time-left`. Status to show: "Works in QEMU. Not yet run on hardware." With `hold-a-device`.
**In the code:** Mission Control lists every device you isolate and every address you hold, with the time that is left. An action lasts from one minute to one day, and the device itself counts
(`actions.rs`, `os/mission-control/src/components/App.tsx`).
**Before:** what a security box blocks stays blocked, and months later nobody knows why something does not work. **After:** everything that is held is on one list, each with a clock, and each runs out.
**The idea:** three closed rings in the field, and beside each the time it has left. All three run down together.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The field from above. Around three dots of the house a ring is closed. Nothing else happens | Slow drift. `bed` |
| B `method` | Beside each ring stands the time that is left, in the code face. The three numbers run. The real page shows the same three, in one list, with the same times | Square over the field, then square in front of the page |
| C `decision` | **A person decided, and the clock ends it.** The first number reaches zero, and its ring opens. The entry leaves the list | `latch`, `node` |

**Words:** "Three devices are held tonight." · "Each has a clock." · "No hold lasts longer than a day." · "One runs out, and opens."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json). **Ending:** A.
**Never:** "blocks forever", "isolates infected devices automatically".
**Take care:** a ring for a person's decision is still proposed in [Motion](../10-motion.md#what-is-proposed). The film lets time run fast: say so with a note, so nobody thinks a hold lasts seconds.
A rule that the owner made to last has no clock and is not on this list: never say that nothing is refused for good. A restart ends every hold. [Worked out](worked-every-ring-has-a-clock.md).

## 37 · The only way in and out

**Stands on:** `router-and-access-point`.
**In the code:** the device is the router and the Wi-Fi access point of the house (`docs/design/metal-evidence/20261124-presoak-e2e-cand-e478bca62.md`).
**Before:** security is a second box beside the router, and it sees what somebody sends to it. **After:** this one is the router. Whatever goes in or out goes through it.
**The idea:** the field has an edge, and the edge has one opening. The lit dot stands in it.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The house from above: white dots, and points that leave them in all directions | High above the field. `stream`, from all sides |
| B `method` | The camera rises until the edge of the field is seen. Every point that leaves the house, wherever it began, turns towards one place on the edge and goes out there. Every point that comes in, comes in there. The lit dot stands at that place | Rises slowly, and rests. The stream draws together to one side |
| C `decision` | **Observes.** No ring closes: nothing happened. A point falls through the floors on its way out, as every point does | One low step for each floor |

**Words:** "Every device in the house has one way out." · "It goes through here." · "So it sees without being shown."
**Techniques:** [`signal-journey`](../records/techniques/signal-journey.json). **Ending:** A.
**Never:** "replaces every router", "faster Wi-Fi", "works beside your network today".
**Take care:** watching a copy of the traffic beside another router is planned (`planned-traffic-copy`). Do not show the device beside a router. A good first film of a series: it explains why
the others can see what they see. [Scenario 28](scenarios-2.md#28--between-two-of-your-own) is its second half. [Worked out](worked-the-only-way-in-and-out.md).

## 38 · Only your hand

**Stands on:** `signed-settings`.
**In the code:** once the owner's key is enrolled (`anchor.rs`), the settings must carry a signature of that key, and the signature is checked before the settings are read (`policysig.rs`). The
device keeps only the public half of the key.
**Before:** whoever gets to the settings can change them. **After:** once I have enrolled my key, a change without my signature is not taken.
**The idea:** the question "Signed?" once more. This time it is asked of a change, and it is my signature that counts.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The row of settings beside the lit dot, tidy and at rest. A change comes along the row: one new dot that wants a place in it | Close. `step` |
| B `method` | The change stops before the row and is asked "Signed?" It has no answer, and stays outside: the row is as it was. A second change comes, is asked the same, and answers "Yes". It takes its place, and the row is one dot different | Square, at rest. `dull` for the first, a low step and `node` for the second |
| C `decision` | **The device decides, as it was told.** The row lies at rest with its one new dot, and the connection runs with the new setting | `stream`, soft |

**Words:** "You enrol your key, once." · "After that, settings need your signature." · "Without it: not taken." · "With it: done."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json). **Ending:** A.
**Never:** "nobody can ever change your settings", "the key cannot be lost".
**Take care:** do not show how the key is made. That part is built and not yet tested end to end (`signing-key-in-your-browser`). The film begins with the enrolment, and says nothing about the time before it: only a debug image has no key at all and takes unsigned settings (the kernel side, 2026-12-31). This film is the first half of [scenario 22](scenarios-2.md#22--the-setting-that-undid-itself): a signed change can still be a wrong one, and then it
goes back. [Worked out](worked-only-your-hand.md).

## 39 · The patient one

**Stands on:** `slow-scan-detection`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** a device of the house begins a connection to one internet address after another, always on the same port, and nobody answers. Each address is counted, and an address that
answers is taken out again (`ratelimit.rs:slow_syn_at`, `ratelimit.rs:sweep_answer`). Thirty-two unanswered addresses within ten minutes raise one event (`ratelimit.rs:SLOW_DISTINCT`,
`ratelimit.rs:SLOW_WINDOW_SECS`). The quick count beside it needs sixty-four within one minute (`ratelimit.rs:SWEEP_DISTINCT`).
**Before:** an alarm hears what is loud and fast. Whoever takes their time stays under it. **After:** the device also counts slowly. Thirty-two addresses that never answered, within ten
minutes, are written down.
**The idea:** a number beside one dot of the house, and a clock that runs to ten minutes. The number goes up by one with every point that leaves, and down by one with every answer.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | The house from above, calm. One white dot sends a single point out to a grey dot far away. Nothing comes back. Twelve seconds later it sends one more, to another grey dot. It looks like nothing | High above the field, a slow drift. `bed`. `step`, soft and far apart |
| B `method` | Close on that dot. Beside it stand a clock and a number, "no answer". A point leaves every twelve seconds, each to a different far dot, and the number goes up. One far dot answers: it turns white, a point comes back, and the number goes down by one. The others stay grey | Square, at rest. `step` for each point. A mark says that time runs faster here |
| C `decision` | **Observes.** The number reaches 32 inside the ten minutes, and an amber ring closes around the dot of the house. The next point leaves as before: nothing is stopped | `latch`, `node` |

**Words:** "A quiet evening. One device knocks somewhere." · "Twelve seconds later, somewhere else." · "An answer takes one off again." · "Five a minute. Far too slow to stand out." · "Thirty-two
without an answer. Seen."
**Techniques:** [`signal-journey`](../records/techniques/signal-journey.json), [`particle`](../records/techniques/particle.json), notes over the scene. **Ending:** A.
**Never:** "no scan goes unseen", "stops slow scans".
**Take care:** it is an event and nothing else. No limit and no hold can follow from it (`rules.rs:slow_sweep_observe`), so no point stops at a ring. Only a device of the house that tries
addresses on the internet is counted, and only on one port: somebody outside who tries the house slowly is another rule and another film. The count has 256 places for all devices and ports
together, and a place can be taken: that is why the claim never says that nothing goes unseen. The code does not say why a device does this, so the film names no purpose. It is the slow
sister of [Follow the Dot](../films/follow-the-dot/README.md) and the other half of [scenario 15](scenarios-2.md#15--the-busy-guest): there every door answers and the number stays at zero.
[Worked out](worked-the-patient-one.md).

## 40 · The answer that points home

**Stands on:** `private-answers-in-dns`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** an answer to a question for a name passes the device on its way back to the one who asked (`dnswatch.rs:reply`). If the name is a public one and the answer holds a private
address, such as those in a home network, one low event names the device that asked and carries the address (`dnswatch.rs:private_answer`, `rules.rs:dns_private_verdict`). The answer is
passed on as it came.
**Before:** an answer to a name is an address, and nobody looks at it. **After:** a name from the internet whose answer points into my own house is odd, and the device writes it down.
**The idea:** every answer lights the place it names. All of them light a dot far away. One lights a dot of the house.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A laptop asks for a name, and the answer comes back. As it passes the lit dot, a grey dot far away lights for a moment: there the name lives. A second and a third answer light other far dots | Low above the field, a slow drift. `bed`. `step`, soft |
| B `method` | The fourth answer comes back like the others. The dot that lights is not far away: it is the printer, two dots from the laptop. Then two notes side by side, each with a name and an address. In the second, the first numbers of the address are lit: they are the numbers of a home network | Stops. Then square, at rest. `dull` |
| C `decision` | **Observes.** An amber ring closes around the answer, and the answer goes on to the laptop as it came. A note says who asked and which address was given | `latch`, `node` |

**Words:** "Every answer says where a name lives." · "This answer points into your house." · "A public name. A private address." · "Seen: who asked, and which address." · "It goes on unchanged.
Nothing is stopped." · "Some software does this on purpose."
**Techniques:** [`signal-journey`](../records/techniques/signal-journey.json), notes over the scene. **Ending:** A.
**Never:** "stops DNS rebinding", "proves an attack".
**Take care:** media servers and routers give such names on purpose, which is why the event is low and nothing is blocked. The film makes no dot a victim and no name an attacker, and it has
no Raspberry. The device knows a private address by its first numbers. It does not look up which device of the house has that address: the printer lights to show what the address means, not
what the device knows. A name that is local by its form (`.local`, `.lan`, `home.arpa`, a name of one word) raises nothing. An answer of `0.0.0.0`, which a filtering DNS service gives for a
blocked name, is reported once per device and day at most. It belongs to the series about names, after [scenario 32](#32--who-asked-for-that). [Worked out](worked-the-answer-that-points-home.md).

## 41 · The plan comes first

**Stands on:** `rule-shown-as-plan`. Status to show: "Works in QEMU. Not yet run on hardware." With `device-access-rules` for what the rule of the film does.
**In the code:** a permanent rule that the owner makes in Mission Control is sent to the device first with the word that nothing is to be written. The device answers what
is so now, what would be so then, and whether something else would win (`ownerapi.rs:submit`). The page shows that as a plan (`OwnerChangePlan.tsx`). Only "Approve plan", with a reason and the
device password, writes the rule.
**Before:** I change a setting and find out afterwards what it did. **After:** the device tells me first what would change, and it is a rule only when I say so.
**The idea:** a note at the lit dot, with "now" and "then". While the note is open, the points of the phone go where they always went.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A guest's phone and a printer. The phone's points pass the lit dot and go on to the edge, and to the printer | From above. `stream` |
| B `method` | A note opens at the lit dot: "now · Full access", "then · Internet only". Under it the phone's points still reach the printer, three times | Square, at rest. `step` for each point that arrives |
| C `decision` | **A person decides.** The real page, with the plan and its two buttons. Then the note has one line, and the next point for the printer is not passed on | Cut to the page, and back. A soft `knock` |

**Words:** "First the device says what would change." · "Nothing is written. Nothing has changed." · "You read it before it is a rule." · "Only your approval makes it a rule." · "Approved. Now
the printer is out of reach."
**Techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json), notes over the scene. **Ending:** A.
**Never:** "every change is shown as a plan", "nothing changes without your approval", "a plan before an update, a restart or a hold", "a plan for a signed file".
**Take care:** the claim is about permanent rules that a person makes in Mission Control. An action for a time, an update, a restart and a signed file have no plan, so the film says "a rule"
and never "every change". A plan can also say that a rule would change nothing; the film does not show that. It follows [scenario 23](scenarios-2.md#23--four-kinds-of-welcome), which shows the
four kinds of access. [Worked out](worked-the-plan-comes-first.md).

## 42 · Where else did it go

**Stands on:** `device-history`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** for seven days the device keeps, for a device of the house, the names it asked for and the addresses it started a connection to (`graphfeed.rs:tap`). A connection counts
when its first packet is sent. Nothing of the content is kept. Under the network history of an incident, Mission Control asks for it when a person presses "Where else did this device try to go?"
(`DeviceReach.tsx`).
**Before:** an alert is one line about one moment, and I cannot tell what it belongs to. **After:** I see where else that device went this week, and I can judge.
**The idea:** the one connection of the alert is a line in a graph. Three more lines grow beside it.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A point of the camera passes the lit dot. An amber ring closes around it, and it goes on | Low above the field. `latch`, `node` |
| B `method` | The graph: the camera, the address of the alert, and between them a line "connected". Three names become white, and a line grows to each: "asked" and "connected", "connected", "asked" | From the side to square above. `step` for each |
| C `decision` | **No decision.** The real page with its three lists. Then, in the graph, the line that nobody used for seven days goes out | Cut to the page, and back |

**Words:** "An alert names one device." · "What else did it do?" · "The device holds the others too." · "Names it asked for. Places it tried." · "Where it went. Not what it sent." · "Seven days
unseen, and the line is gone."
**Techniques:** [`evidence-graph`](../records/techniques/evidence-graph.json), [`mission-control-reveal`](../records/techniques/mission-control-reveal.json). **Ending:** A.
**Never:** "shows every connection a device ever made", "shows what was sent", "the history survives a restart".
**Take care:** lines stand in the graph only, never on the field. The history is kept in memory: a restart empties it, and its tables have a fixed size. It says where a device went, and not
whether it was answered or blocked there. As I read the code, only devices on the device's own Wi-Fi are in it; that is asked of the kernel side. A line that goes out is a new picture and needs a yes. It follows the films that end in an alert, such as
[scenario 4](scenarios.md#4--the-clock-in-the-dark). [Worked out](worked-where-else-did-it-go.md).

## 43 · Who was here

**Stands on:** `who-signed-in`. Status to show: "Works in QEMU. Not yet run on hardware."
**In the code:** what the device notes about a sign-in to Mission Control goes into its graph as relations: this session signed in, was used from this device, did this (`graphaccess.rs:saw`).
They are kept for seven days, in memory. It only observes: nothing is allowed or refused because of it. The page lists them under "Who signed in" (`SignIns.tsx`).
**Before:** something on the box is different, and nobody remembers having changed it. **After:** I can look up who signed in, from which device, and what they did.
**The idea:** a sign-in is a record in a graph. Lines lead from it to the one who signed in, to the device it came from, and to what was done.

| Slot | We see | Camera and sound |
|---|---|---|
| A `arrival` | A point goes from the laptop to the lit dot and stays there: somebody signs in | Low above the field. `step` |
| B `method` | The graph: the record of the sign-in, and three lines that grow from it: "signed in" to "Owner", "used from" to "laptop", "blocked" to an address | From the side to square above. `step` for each |
| C `decision` | **A person decides.** The real page with the same sign-in. Then a second line "used from" grows, to a phone. Nothing closes | Cut to the page, and back |

**Words:** "Somebody signs in to Mission Control." · "Later you ask: who was that?" · "Each sign-in is a record." · "It knows where it was used from." · "And what was done with it." · "Seven days
back. A view, not an archive." · "One sign-in, two places. You decide."
**Techniques:** [`evidence-graph`](../records/techniques/evidence-graph.json), [`mission-control-reveal`](../records/techniques/mission-control-reveal.json). **Ending:** A.
**Never:** "a complete audit log", "the record survives a restart".
**Take care:** the list is a view of seven days, kept in memory, and can be incomplete. It reads only. "Owner" is whoever has the device password, so the film shows no face and no name. Two
places can be one person whose device changed its address, so the film gives no verdict. The page is not drawn in sample mode, so it is photographed against a simulated device.
[Worked out](worked-who-was-here.md).

---

## More films that belong together

| Series | Scenarios | What joins them |
|---|---|---|
| **Signed?** | 30, 38, 29, 14, 11 | One question, asked of a list, a setting, a rule and the software itself |
| **When it limits, and whom** | 1, 35, 15 | A source that floods, a device that is busy, and a guest who is only busy |
| **Names** | 32, 33, 18, 17, 10, 40 | Who asked, who gets an answer, who goes around, names that are not names, and an answer that points home |
| **Counted, fast and slow** | 0, 15, 39 | A hundred doors in a moment, sixty doors that all answer, and thirty-two that never do, one every twelve seconds |
| **Why it can see** | 37, 28, 16 | It is the router, it passes on what two devices say, and it listens to what they announce |
| **Held, and let go** | 13, 36, 23 | A person holds a device, every hold has a clock, and each device has its kind of access |
| **Read before, and read afterwards** | 41, 42, 43 | A rule is read before it is made, a device's week after an alert, and the sign-ins when somebody asks who it was |

## Not yet: claims that wait

These claims are approved, and no scenario is built on them, because their status says that nobody may plan around them yet.

| Claim | Status | A scenario comes when |
|---|---|---|
| `connections-to-the-internet` | Built, not proven | it is tested end to end |
| `kept-detections-in-view` | Built, not proven | it is tested end to end |
| `signing-key-in-your-browser` | Built, not proven | it is tested end to end. Until then scenario 38 does not show how the key is made |
| `planned-ai-planner`, `planned-other-hardware`, `planned-outside-sources`, `planned-several-devices`, `planned-traffic-copy` | Planned | the thing is built. Until then: ending B, or the word "Planned" in the scene |
