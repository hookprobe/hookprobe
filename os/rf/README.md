<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# os/rf — receive-only RF sensing: decision cores

Drone detection in three layers, joined by one evidence record. Written for heqk: thirty-four
`no_std` Rust crates with no dependencies, no allocation and no `unsafe`. No Linux, no host
daemon, no vendor SDK. Nothing here transmits.

**In no shipping image.** This workspace holds no kernel code, no EL0 server and no driver
change. It is the part that can be built and tested before the radio hardware exists. The
kernel calls some of the crates, and only with bench features that the shipping image
refuses: `ridtap` runs `rid-ingest`, `radio-environment`, the ship, aircraft and
light-aircraft decoders and `navigation-health`; `evtime` runs `evidence-time`; `sensorsvc`
runs `sensor-ingest`. Outside the kernel, the skeleton of a sensor unit's firmware
(`tools/build/htp-probe/unit-firmware`) runs `sensor-unit`, `unit-link`, `evidence-time`,
`image-fetch` and `sensor-update` on an emulated Cortex-A9. All of that has run in QEMU on made-up input and on no device (backlog
R0-1, R0-3, T-1, I-1, B-2 and B-3).

| Crate | Layer | What it does | Protocol knowledge |
|---|---|---|---|
| [`remoteid-decoder/`](remoteid-decoder/) | 1 | Decodes ASTM F3411 / EN 4709-002 Remote ID messages and lifts them out of Bluetooth, Wi-Fi beacon and Wi-Fi NAN framing | Open standard and its reference library |
| [`dji-droneid-decoder/`](dji-droneid-decoder/) | 2 | Parses the DJI DroneID v2 payload | Reverse-engineered by others; no official specification |
| [`dji-droneid-signal/`](dji-droneid-signal/) | 2 | Finds a DroneID burst in I and Q samples of its band and gives the bytes of its frame, whose 24-bit check holds: tuning error, path, scrambling and the error-correcting code, in whole numbers. Read 15 frames from three published recordings of real aircraft | A published paper, an MIT-licensed project and two ETSI standards; no official specification |
| [`elrs-detector/`](elrs-detector/) | 3 | Decides whether a list of observed bursts is an ExpressLRS link: channel plan, packet interval, hop cadence | Channel plans and packet timing read from the firmware's source (GPL-3.0); no code from it |
| [`hop-detector/`](hop-detector/) | 3 | Decides whether a list of observed bursts is one emitter hopping in frequency on a steady clock, with no protocol knowledge; tries the ExpressLRS detector first | None needed |
| [`steady-detector/`](steady-detector/) | 3 | Finds emitters that stay on one frequency, such as a video downlink: occupied spans per window, each one's share of time on air, a rule for the ones that never pause and a rule for the ones that switch on and off at a fixed period; a follower that applies the same rules to spans measured elsewhere | None needed; channel plans are supplied by the caller |
| [`burst-sorter/`](burst-sorter/) | 3 | Splits a mixed burst list into one group per emitter, by band, by a regular train on one frequency and by packet timing, so the two detectors above each see one emitter | None needed |
| [`burst-extract/`](burst-extract/) | 3 | Finds bursts of energy in a stream of power spectra and reports each one's start time, centre frequency, duration and width; the software half of the Layer-3 front end | None needed |
| [`iq-spectrum/`](iq-spectrum/) | 3 | Turns complex baseband samples into power spectra with an integer FFT: a software model of the step that feeds `burst-extract`. `channel` cuts one channel out of a band of samples, for a reader of one service | None needed |
| [`capture-replay/`](capture-replay/) | 3 | A recording of complex baseband samples through `iq-spectrum` and `spectrum-ingest` on a host: raw I/Q bytes in four stated formats in, the pipeline's events out, with what the samples show (offset, level, clipping, I against Q), a correction of offset and unequal branches for a second run, and a score against what was said to be on air. `broadcasts` reads the positions of ships, aircraft, light aircraft and DJI drones out of the same bytes, and has read four published recordings, none of them of light aircraft; the pipeline has read twelve | None needed |
| [`band-plan/`](band-plan/) | — | The bands of the use-case matrix as data: edges, what each is for, where the figure was read; says which published band a span or a noise floor lies in. A label, never evidence. The reference page [`RF_FREQUENCY_COVERAGE.md`](../../docs/hardware/RF_FREQUENCY_COVERAGE.md) is printed from it | Band plans read at their publishers; gaps named |
| [`slice-airtime/`](slice-airtime/) | 3 | Adds up, for each alarm slice of the 863 to 870 MHz band, the time something was on air there within one hour, counted so that it is never too high, and reports when that is more than a set number of times what the plan allows one device. The time comes from the spans a detector follows and from a meter that counts a slice's own bins frame by frame, so short transmissions far apart are counted too. It names no device and no cause; several devices that each keep their limit can be over it together |
| [`channel-occupancy/`](channel-occupancy/) | — | Adds up, window after window, the energy readings a radio took on one 802.15.4 channel at a time, and says of each of the sixteen channels at 2.4 GHz what share of the samples were at or above a set level, with the mean, the highest and the floor. A channel listened to too little gets no figure, and a reading whose own figures do not fit each other is refused. `change` says when a channel that was quiet has been occupied for longer than a set time, and the other way round; it names nothing that was on the channel. No frame is read, so there is no address to keep (backlog U-8) | The channel plan, from the frequency page. The form of a reading is a proposal: the firmware and the board do not exist |
| [`navigation-health/`](navigation-health/) | — | Reads three messages of a u-blox M8 or F10 navigation module and says when its gain and its carrier to noise have left their usual range, telling a fall of both from a fall of the gain with a rise of the carrier; when a fix is lost; and when the antenna is shorted or open. No position is read (backlog U-5) | u-blox's receiver description for the M8 (UBX-13003221) and interface description for the F10 (UBX-23002975) |
| [`emitter-position/`](emitter-position/) | — | The area an emitter lies in, from the times several receivers heard one burst. The area holds the emitter if the stated bounds on times and antenna places hold; when no such area can be given, none is. Needs clocks good to nanoseconds, which no node or unit has been shown to have. Levels are not used. `pair` says which arrivals at several receivers can be one burst and gives only the groups that leave no choice |
| [`ais-decoder/`](ais-decoder/) | 1 | Reads the position reports ships broadcast (large vessels and small craft) from the lines of text a receiver hands over, or with `signal` from I and Q samples of one channel, where the check sequence decides, with every "not available" value kept apart from a measurement, and hands two reports of one sender to `track-check`. Layout read at the United States Coast Guard's pages and the gpsd project's document, the signal in one thesis; no receiver was connected |
| [`adsb-decoder/`](adsb-decoder/) | 1 | Reads the position and velocity reports aircraft broadcast on 1090 MHz from the 14 bytes of a frame: the parity, the altitude, velocity east and north, and the place from an even and an odd report or from one report beside a place known to be near, in whole numbers. `places` keeps each sender's last even and odd report, pairs the frames of several aircraft by sender and hands the places to `track-check`'s tracker; no address leaves it. `pulses` finds the frames in I and Q samples of the band, by the power in half microseconds, and lets the parity decide. The identification message is not read. Layout read in copies of Annex 10 and an open-access book; the documents that define the current format were not read; no receiver was connected |
| [`adsl-decoder/`](adsl-decoder/) | 1 | Reads the position reports light aircraft, gliders and some drones broadcast near 868 MHz, from the bytes of a packet, or with `signal` from I and Q samples of one channel: the check sequence, the published scrambling, the place, height, speed and rate of climb, and whether the sender says it is a drone. Hands the places to `track-check`. No packet of a real device has been read | The specification EASA publishes, Issues 1 and 2 |
| [`track-check/`](track-check/) | 1 | Whether two position reports of one sender can both be true: a distance they are at least apart, every rounding toward the smaller, the least speed that joins them, and over the caller's limit an "implausible track", never more. `several` pairs the reports of each sender, holds a key and a last place no longer than a set time, and counts how many senders had an implausible step within a set time; the count is never above that number, and no key leaves |
| [`rf-evidence/`](rf-evidence/) | — | Maps every layer's output into one `RfEvidence` value | — |
| [`rid-ingest/`](rid-ingest/) | 1, front end | Reads Bluetooth LE advertising reports, Broadcom Wi-Fi scan results and Wi-Fi NAN action frames, extracts Remote ID, joins fragmented Bluetooth 5 reports under limits no sender can push back, and joins one transmitter's frames and authentication pages into a track | Linux and Zephyr headers, cross-checked against heqk's own CYW43455 drivers |
| [`spectrum-ingest/`](spectrum-ingest/) | 3 | The Layer-3 crates as one pipeline, with one path for bursts and one for what stays on air: spectra in; per-window measurements, occupied spans, rule firings and reception-quality facts out | None needed |
| [`rf-fuzz/`](rf-fuzz/) | 1, 2 | Checks for the code that reads bytes from the air, for the sorter and the hop detectors on any list of bursts, for the path from spectra to events on any frames, for the correlator on any order of inputs at any times, for the reader of a recording of samples on any bytes, for the position arithmetic on any scene, for the update rules with their store on any life of a unit, for the track check on any two reports, for the clock that evidence is timed by on any life of it, for the tally of time on air in a slice on any readings, for the meter that counts that time from any spectra, for the model of the evidence graph's tables on any records, for the band plan's lookups on any span, and for two nodes that exchange records over any link: what must hold for any input, run by this workspace's tests with a fixed seed and by libFuzzer (`tools/fuzz/heqk-rf`) | — |
| [`radio-environment/`](radio-environment/) | — | Counts what the Bluetooth and Wi-Fi scans see, by kind of address and by band, keeps no address, and reports a change once it has held for several scan passes (backlog R0-4). `own_name` says when one of the node's own network names is seen from an address outside its own set over several passes, and keeps no foreign address (backlog U-6, host tests). `own_clients` says when our own clients keep leaving and coming back far more often than usual, and names no cause (matrix H-2, host tests) | Address kinds and the chanspec band field |
| [`evidence-time/`](evidence-time/) | — | A sensor's time as an estimate of common time with a bound that widens until the clock is set again; puts two events in order only when their bounds allow it and says what may rely on a time: only a confirmed one has a bound or lets anything expire (backlog T-1, to ADR 0101) | None needed |
| [`rf-graph-cost/`](rf-graph-cost/) | — | A host model of what RF records would cost the evidence graph: the writes a record causes, and a ledger under ADR 0089 Amendment A2's rules that counts what is held and what is refused (backlog G-2; adds no kind to the graph) | None needed |
| [`sensor-ingest/`](sensor-ingest/) | — | The decision core of the sensor-ingest service: reads one record a sensor unit sent and takes it, or refuses it as malformed, replayed, out of quota or naming another sensor; keeps the operational conditions those facts show (backlog I-1, to ADR 0099; the record layout is a proposal) | An Ethernet sensor unit, which does not exist |
| [`sensor-unit/`](sensor-unit/) | — | The telemetry side of a sensor unit's firmware, the part with no hardware in it: a fixed buffer that drops its oldest observation and counts it, record numbering, heartbeat and health cadence, the unit's own rate limit, bursts that wait sent together as one record with a list, and the checks before a command from the node is handed to the firmware, the node's time among them; tested end to end against `sensor-ingest` (backlog B-2, the part before the handshake and sealing; not firmware) | An Ethernet sensor unit, which does not exist |
| [`unit-link/`](unit-link/) | — | When a sensor unit's firmware calls its node, how long it waits before it calls again, when it takes an open channel for lost, and whether its watchdog may be fed (backlog B-2) | None needed |
| [`image-fetch/`](image-fetch/) | — | How the bytes of an update image its node offered reach a sensor unit: the unit asks for one block at a time, again if it does not come, and the node answers (backlog B-3; the layout is a proposal) | None needed |
| [`sensor-command/`](sensor-command/) | — | The six commands a node may send a sensor unit, as bytes: the unit's strict reader, the node's writer and its numbering (the layout is a proposal) | An Ethernet sensor unit, which does not exist |
| [`sensor-update/`](sensor-update/) | — | Which image a sensor unit starts: two slots, a trial that must be confirmed, a version floor that only rises, a recovery image when neither slot can run (backlog B-3, the part with no cryptography in it; the signature check is the caller's). `store` keeps that state in two copies, so a write cut short by a power loss is not read as a whole one | An Ethernet sensor unit, which does not exist |
| [`node-exchange/`](node-exchange/) | — | What two enrolled nodes tell each other about what their receivers measured: a band's occupancy, a noise floor or an occupied span over one window, and nothing that names a device. A buffer that keeps records through a break in the link and says what it had to overwrite; a table that takes each once, in order, as declared by the peer and never as observed; and for how long a span of each node was surely on air at once, with both nodes' time uncertainty against it, which proposes that both heard one transmission and joins nothing; and how the two nodes' clocks lie to each other, measured over their channel with no source of common time; and one node's whole side, which asks for the clocks, keeps a span until its place is known and needs neither node to have been told the time; and what a node keeps across a restart, as bytes for two copies of a store it does not have, with one life of a node that sends only what that store lets it, and places for the records it took that give one up only when both copies stand past it, all three as one value that names the one thing to write next (backlog M-1, listed after the sealed export, which waits on ratification; the record layout is a proposal) | None needed |
| [`sensor-detect/`](sensor-detect/) | — | What a node does with an observation it has taken from a sensor unit: bursts, one to a record or in lists, into windows and the hopping detectors, broadcast messages into the Remote ID and DroneID decoders, spans that stay on air followed across windows and through the two rules for them, each result with the time the unit stated and its bound, and with what is known not to have arrived (record numbers passed over, observations the unit says it dropped); a watch that says when a band's noise floor, as the unit reports it, has been outside its calibrated range for longer than a set time (the fact behind OP-12, with no cause named); a watch that says when a band that was quiet has been occupied for longer than a set time, and the other way round, naming nothing that was on air; a comparison that lays the firings of several sensors of a site side by side in common time and says, for each, which other sensors fired the same and which listened and did not, with every reason a sensor's silence says nothing told apart; with a test that runs the whole chain from synthetic spectra through a simulated unit and a link to a hypothesis (the part of backlog I-1 after a record is taken; not the service). `place` names the published band an event lies in: a label, which no rule reads | An Ethernet sensor unit, which does not exist |
| [`rf-correlate/`](rf-correlate/) | all | Connects rule firings, steady and periodic emitters and location broadcasts into hypotheses, each with the alternatives it could not rule out; takes firings and broadcasts from several receivers, each placed on one timeline with a bound, and says two things overlapped only for the time they surely did; takes a steady or periodic emitter a sensor unit measured, and pairs it only if the unit was seen to have been watching before it came on air; proposes, and joins nothing, that matching firings at two receivers are one transmitter; a hypothesis never opens an alert | None needed |

```
cargo test --workspace --release --locked      # 1140 tests, on the host
```

## Verification status — read before relying on it

| Claim | Status | Evidence |
|---|---|---|
| The code matches the references it was written from | **unit-tested on the host** | 1140 tests. Inputs are built from the same layouts the code implements; Layer 3 is tested against bursts from a stand-in transmitter on the same channel plans and timing, not from a real link's hop sequence |
| Bytes a sender chose cannot break the parsers' stated properties | **fuzzed on the host**; twelve defects found and fixed | [`rf-fuzz`](rf-fuzz/): fixed-seed mutation tests in `cargo test`, and thirty-seven libFuzzer targets on them, each run for 300 s on a development machine without the address sanitizer. Three more, for `adsl-decoder` and `own_clients`, hold their checks in the target itself (`docs/design/fuzz-evidence.md`) and have not run in CI yet. The thirty-seven also run in CI every night with it, 60 s each; the run of 2026-12-30 found no crash (the slowest, `droneid_samples` and `spectra`, tried only about 500 inputs in that time). The twenty-one from `burst_list` to `tracks_several` and `channel_cut` are not parsers of bytes from the air: they hold the sorter with the hop detectors to a well-formed result on any list of bursts, the path from spectra to events to its own books on any frames at any times, the correlator to well-formed hypotheses that rest on what they name, whatever the times and bounds, the reader of a recording with the transform behind it to a report whose books add up and levels that stay in range, whatever the file holds, the position arithmetic to its two promises on scenes where their conditions hold, the update rules with their store to what they promise through any life of one unit, power lost in any write, the track check to a distance never above a way between two places, a sensor's clock to stamps that hold their moment while the drift and the readings are what they were stated to be, the tally of time on air to a sum never above what was truly on air within one hour, the meter to a share never above it in one window, the graph model's ledger to its quotas and to a second account of who is charged for what, the band plan's lookups to what exact arithmetic gives, the exchange between nodes to a second account of what became of every record, and what two nodes are said to have measured at once to made-up air of which every moment is known, and what one node says of another's clock to two oscillators whose every moment is known, and two whole nodes to a second account of what became of every span and proposal, a node whose power goes at any moment to epochs never used twice and answers that never run ahead of its store, a node with three peers to one thing written at a time and no record taken before both copies of its store name its peers, the meter of the 802.15.4 channels to a second account of every window worked out from the readings, and the follower of those channels, with the watch `sensor-detect` has for any band beside it, to a change said exactly when the list of shares shows one, and the pairing of several senders' position reports to a second account kept for every sender, with a count that is never above the senders that had an implausible step). Seeds are made up. A pass is not a proof |
| It builds for heqk's target | **compile check only**, by gate g1 on every change to `os/rf` | `python3 -I tools/ci/heqk_target.py os/rf` |
| It decodes a real signal | **five published recordings, by hand** | 141 aircraft frames, 11 ship reports and 15 DroneID frames, each with a check sequence that held ([`capture-replay`](capture-replay/) says from which). How many were on air is not known. Nothing was received by a receiver of our own |
| It detects a real hopping emitter | **twelve published recordings, by hand** | The unknown-hopper rule fired for 7 of the 9 that hop, and for none of the 3 that do not; each drone was alone on air in a chamber ([`capture-replay`](capture-replay/) has the table). No detection rate, false-alarm rate or range follows from it |
| It detects a real steady emitter | **32 published recordings of analog video, by hand** | The steady rule fired on 31 of them, at 1240 and 5840 MHz, and there in none of five with no transmitter on; at a third frequency something else was on air and nothing can be said. Each was 33 or 65 ms long and repeated to fill the rule's windows ([`capture-replay`](capture-replay/) has the table). No detection rate, false-alarm rate or range follows from it |
| It detects a real ExpressLRS link, or a real periodic emitter | **not tested** | No recording of one has been read; none of the first was found published (searched 2027-01-02) |
| It runs on a device | **not tested** | `rid-ingest` runs in QEMU behind the bench feature `ridtap`, on made-up events; the unit-side crates run in QEMU in the firmware skeleton, with made-up measurements; the other crates are in no kernel build. No hardware run of any kind |

## What is missing before any of it works on a device

Each layer has a front end (radio → bytes or bursts) and a decision stage (bytes or bursts →
meaning). The decision stages are here, and the parts of the front ends that need no radio.

| Layer | Front end still to build |
|---|---|
| 1 | The parsing is built (`rid-ingest`), and the kernel hand-off is built **as the bench feature `ridtap` only**: `bt.rs` and `cyw43.rs` queue each scan event for `os/kernel/el0-ridtap`, which answers with counts. The lines in the two drivers have not run on a CM5, and whether the firmware passes a Remote ID element whole is not known. Scans are rare: Bluetooth once at boot in a bench image, Wi-Fi when a scan runs anyway. Also open: `bt.rs` enables legacy scanning only, so Bluetooth 5 long-range Remote ID is not received; Wi-Fi NAN Remote ID does not arrive in a scan result: reading its action frame is built, receiving one is not. `rid-ingest`'s `replay` feature gives a fixed event sequence with expected results for a bench row |
| 2 | From samples to payload bytes is built (`dji-droneid-signal`) and has read three published recordings. Still to build: a receiver of 15.36 million samples a second, and the choice of channels |
| 3 | Finding bursts in power spectra is built (`burst-extract`), and so is the pipeline from spectra to events (`spectrum-ingest`); both are tested on synthetic spectra only. The transform from samples to spectra exists as a software model (`iq-spectrum`), tested on synthetic samples and never timed on a device. Still to build: the tuner and sampler that deliver I/Q, and a transform fast enough to give a frame well under 100 µs at the bandwidth wanted (2.4 GHz needs about 80 MHz): SDR and FPGA |

## Relation to the RF evidence schema

[`docs/architecture/RF_EVIDENCE_AND_ALERT_SCHEMA.md`](../../docs/architecture/RF_EVIDENCE_AND_ALERT_SCHEMA.md)
is a proposal, and the kernel owner fixes the record formats (ADR 0089 D4). `RfEvidence` is an
in-memory hand-off type that follows the schema's rules; it is **not** the section 8 record.

- A decoded Remote ID or DroneID frame maps to an **Observation** of kind "protocol message".
- An ExpressLRS, unknown-hopper, steady-emitter or periodic-emitter match is the output of a deterministic rule. Of the six
  conditions section 5 sets for an authorised rule, the detectors meet the ones code can
  meet alone: a name and version carried on every record, fixed integer arithmetic, a
  declared maximum confidence and declared false positives, and replay vectors that
  `cargo test` runs (`tests/rule_vectors.rs`). The other two — a signed rule set and a place
  in the deployment-profile manifest — do not exist, so no rule here is authorised.
- Neither can raise a threat alert alone, and neither creates, selects or merges a device
  identity (section 7). A channel plan and a packet timing are signal features, not a device key.
- `rid-ingest` groups one transmitter's frames by its address to reassemble them, as the
  standard intends. That address is a short-lived reassembly key: it is not copied into the
  evidence and is not a device identity.
- Carried: sensor, receive time and its uncertainty, privacy class, and for a detection the
  rule name and version and a 0–100 confidence capped by the rule's declared maximum.
- Not carried yet: an assigned schema version, a record identifier, a wall-clock estimate
  and synchronisation source, hardware state, and references from a detection to the
  observation records it fired on. `spectrum-ingest` names the window a detection fired
  on; a reference to a record needs record identifiers, which do not exist.
- `rf-correlate` produces the schema's third stage, the hypothesis: a candidate, the
  alternatives considered, what it rests on, the method and its version, and its own
  confidence. It would be an `Inferred` record, which never opens an alert. The stages
  after it (assessment, alert) are the kernel's rule path and the owner's, and are not
  here.
- `spectrum-ingest` also reports two facts the schema's operational conditions rest on:
  bursts lost to a full table (OP-08) and a noise floor outside its calibrated range
  (OP-12, worded as the schema fixes it: reception degraded, never a cause). It raises no
  alert; that is the kernel's. `sensor-detect` reports the second fact for a sensor
  unit's bands, from the noise floors the unit sends.

## Known gaps, by crate

- `remoteid-decoder`: multi-byte endianness is assumed little-endian; authentication pages
  are joined but never verified (no signature is checked, no key is held).
- `rid-ingest`: authentication pages that arrive before any identifier or position are kept
  for four transmitters at once, a chosen number, and a fifth costs one of them its pages;
  the limits of the fragment joiner (200 ms between fragments,
  1 s in all, 32 fragments, 512 bytes, four at once) are chosen values; a sender using
  another's address can spoil that one's fragmented advertisements, and a flood from many
  addresses costs other senders theirs, counted; no time per event has been measured on the
  CM5; Wi-Fi NAN needs action frames, which a scan does not deliver and no heqk driver
  receives; the NAN reader accepts one service-control value only; the replay sequence is
  made-up bytes.
- `rf-evidence`: where one Remote ID payload carries two values of one kind (two
  identifiers, two positions), the first is kept and the other is counted and not read:
  a record has one place for each kind, and whether a second identifier is of another
  type than the first is not looked at. `rid-ingest` adds the count up for each
  transmitter; nothing uses it.
- `radio-environment`: counts addresses, not devices, and anyone in range can inflate a
  count; counts are estimates (512 places per class); the sets of places it holds in memory
  let someone with the key test one known address; thresholds are starting values, chosen
  with no real scan; called only by the self-test of the kernel's bench feature `ridtap`,
  with made-up passes. Its `own_name` watch says "outside our
  set" and no more: an extender the owner did not enter is outside, and a network that
  copies our address as well as our name is taken for ours.
  `own_clients` says when our own Wi-Fi clients keep leaving and coming back far more often
  than usual (matrix H-2), and names no cause; a watch that starts again can be told who is
  connected and what the last one had learned. Only the self-test of `ridtap` hands it joins
  and leaves, made-up ones, and no house was measured for its numbers.
- `adsl-decoder`: no packet of a real device has been read, and the document contradicts
  itself on the length of the scrambled block; the layout's own rule is followed. Older
  formats on the same frequencies are not read.
- `evidence-time`: a model of ADR 0101; its bounds rest on a drift
  figure nobody has measured and on readings the caller vouches for (until 2026-12-28 the
  bound of an event timed early was short by the drift over the timing error; `rf-fuzz`
  found it and it is fixed); `sensor-detect` puts a
  stamp on what a sensor's records give and compares several sensors' firings within the
  bounds, and `rf-correlate` takes a time with its bound from the caller; in the kernel only
  the self-test of the bench feature `evtime` runs it.
- `rf-graph-cost`: a model of the graph table's rules, not the table; its node and edge
  kinds are a reading of ADR 0089 Amendment A9, and none is built; its scenes are stated, not
  observed, so its figures say what the rules do with a load, not what load a site has; not
  run under QEMU or on a CM5.
- `sensor-ingest`: the reader and the table only, with no service, channel or supervisor row
  of a product around them; its record layout is a proposal and no unit firmware writes it, so it is
  tested against a simulated unit that uses the crate's own writer; a record with a list of
  bursts and an observation for a band's noise floor are the newest parts of that proposal; its limits are made up
  (the contract leaves them to bench measurement); that the service cannot stall forwarding
  is backlog I-2 and is shown in QEMU alone, for the bench feature `sensorsvc`, which runs
  the crate behind a channel with test keys.
- `navigation-health`: no module has been connected; every range and time is the caller's to
  set, and none has been measured; it is for the u-blox M8 and F10 only; the
  tool that records a module on the bench was tried on a stand-in only; it raises nothing.
- `channel-occupancy`: no radio, no firmware and no recording; the form of a reading is a
  proposal, and every level and minimum is the caller's to state; it says that there was
  energy on a channel and not what it was; it raises nothing; a level that rises over the
  level its samples are counted from shows as sixteen busy channels, and leaves the
  reception watch with no reading.
- `node-exchange`: no service, channel or storage around it, and no two nodes have exchanged
  anything; what it keeps across a restart, and the records it took, have been written to arrays only, never to a store; the link in its tests is made up, and so are the
  air on which it says what two nodes measured at once and the oscillators whose difference it
  measures; a whole node has been run only against another of itself; its layout is a proposal and what a peer is in
  the evidence graph is not decided; not called by the kernel.
- `sensor-unit`: not firmware (no processor chosen, no start-up code, driver, channel,
  watchdog or update verifier); B-2's own acceptance, the handshake and sealing on the
  unit's processor with code and stack size recorded, is not met by it; checked to build
  for a 32-bit RISC-V target, and run on an emulated Cortex-A9 only; tested only against `sensor-ingest`,
  which is this workspace's code too.
- `unit-link`: when to call, when to give a channel up and when to stop feeding a watchdog,
  and no more; every time is the caller's to state and none is measured; run on an emulated
  Cortex-A9 in `tools/build/htp-probe/unit-firmware`, where no watchdog restarts the board.
- `image-fetch`: the layout is a proposal; checks no byte it carries; one block in flight; no fuzz
  target; run on the host and on an emulated Cortex-A9 by the firmware skeleton only.
- `sensor-command`: the layout is a proposal (the contract names the commands and fixes no
  bytes); no service sends a command, and only the firmware skeleton reads one, in
  emulation; an update offer names an
  image, and `image-fetch` proposes how it reaches the unit. The unit's time from its node
  is shown in a simulation with a made-up oscillator and link, and its bound rests on a
  drift figure nobody has measured.
- `sensor-update`: the decision only. It checks no signature and touches no key; the
  verifier in its tests is a stand-in. The signing identity for sensor firmware is not
  decided, the recovery image is not designed, and B-3's own acceptance is not met by it.
  Its two-copy store was cut at every byte on arrays in a test; no storage part was
  written, and the checksum is against accidents, not against a writer. An image that
  was offered and never kept is not started off trial, on the condition that the caller
  stores the mark before it writes the image; nothing here can see that order.
- `sensor-detect`: one sensor's path, tested behind a simulated unit on spectra with no
  noise and one stand-in transmitter; with one burst a record, a unit allowed fewer records
  a second than a link sends packets still makes the rule fire, with a packet interval that
  is not the link's; with lists of sixteen the same link needs 17 records a second instead
  of 260, measured on that one link only, and a record lost on the way is then a run of
  bursts lost; a firing on a thinned list is marked as one, from record numbers passed over
  and from the unit's count of dropped observations, but the mark is wide (it also falls on
  right firings), it counts records and not the bursts they held, it rests on the unit
  sending its oldest observation first, which the contract does not fix, and what a marked
  firing is worth is not decided; it follows no
  transmitter (a broadcast record names no sender) and has no path for what stays on air;
  its occupancy watch has no share or time from a receiver, follows a band by where it is
  and not by the unit's gain, and says that a share rose, never what was on air;
  its reception watch has no range or time from a receiver, was run against one floor
  estimator (`burst-extract`'s) on levels that step, is one sensor's, and goes blind when
  the unit is behind, since a reading of the floor is dropped like a burst; a burst that arrives for a
  window already ended is not used; its comparison of several sensors believes every
  clock's stated bound (one that is further off than it says gives a wrong answer, pinned
  as a test), takes what each sensor receives from the set-up, calls a match what is only
  the same rule, a like packet interval, bands that meet and windows that may have shared
  time, knows nothing of where a sensor stands or what it could have heard, compares
  firings and the spans beside them only, and was run on hand-written records of one link
  and, for what stays on air, on three simulated units whose clocks agree exactly; not
  called by the kernel.
- `rf-fuzz`: checks only the properties it states, on made-up seeds; covers the code that
  reads bytes from the air (Layers 1 and 2), the count of the scans, the sensor unit's records and commands, the lines from a receiver of ships' broadcasts and the frames aircraft broadcast, with the samples both are found in; of the Layer-3 crates the sorter and the hop detectors on a list of bursts, where it says a result is well formed and not that it is right (31 of 57 faults put into the sorter pass it), the path from spectra to events on frames built from four rectangular emitters over a flat floor, the correlator on made-up firings, where it says a hypothesis is well formed and not that it is true, the reader of a recording with `iq-spectrum` on a recording's bytes, where it says the report's books add up and levels are in range and not that a level is right, and the position arithmetic on scenes worked out from one place, a straight path and clocks inside their bounds, where it says the crate's two promises hold and nothing about a reflection or a bound stated too small, the update rules with their store on the life of one careful unit whose verifier is a flag in the input, the track check against a way between two places worked out on the same low sphere, the clock in one made-up world where the oscillator's rate changes only between steps, the tally of time on air on three of the plan's slices with one repeating pattern truly on air, the meter on four sets of spectra with at most one loud bin in a slice and no detector beside it, and the graph model's ledger on tables of 16 and 64 places with time that never runs backwards; the libFuzzer runs
  recorded there by hand had no address sanitizer. The nightly run in CI has it; a pull
  request that changes `os/rf` alone does not start the fuzz job.
- `dji-droneid-decoder`: unit scaling of height, altitude and velocity is unknown; only the
  v2 position frame is handled, and one other type is known to be on air.
- `dji-droneid-signal`: one sample rate, the burst whole in the band (five that a published
  recording cuts off were not read), and the channel known.
- `elrs-detector`: it does not reproduce a link's hop sequence, so it cannot confirm one
  particular link and its highest result is `Medium`; any emitter on the same channel plan
  and packet timing matches. An earlier version held a port of the firmware's hop-sequence
  build and seed derivation and called the firmware MIT-licensed; the firmware is GPL-3.0,
  and both functions were removed (rule version 2). The `BR915` domain (excluded channels)
  and the LR1121 / LR2021 dual-band rates are not included; confidence thresholds are
  heuristics.
- `steady-detector`: every continuous transmitter matches (declared false positives), so it
  says that something stays on air and never what; real analog video passed the
  time-on-air limit on published recordings too short to show how still it holds over
  seconds, and no digital video link has been used; one floor for the whole band; no channel plan is built in; thresholds are
  starting values. Its second rule matches every transmitter with a fixed frame timing;
  no real video link's timing has been measured or used; it cannot resolve a period under
  four frames or over an eighth of a window. Any emitter it can fire on is also a train
  of bursts for the path that looks for hoppers; `burst-sorter` takes such a train out
  first, and with timing alone a fast one hid the link beside it from its rule in one
  synthetic scene (both pinned in `rf-correlate/tests/pipeline.rs`).
  Spans a sensor unit measured are ruled on at the node (`sensor-detect`): a lost record
  costs the rule its count. The firings of both rules can be handed to `rf-correlate` with since
  when the unit's records are whole, so that a count begun again after a loss is not taken
  for something that came on air. The comparison of several sensors says, for each such
  firing, whether another sensor fired there, measured a span there, or looked and found
  nothing; the last rests on that sensor having measured every window, which no record
  states.
- `hop-detector`: Bluetooth and every other legitimate frequency hopper match (declared
  false positives); one emitter per burst list is assumed; closely spaced channels merge;
  thresholds are heuristics. Closed links such as TBS Crossfire or ImmersionRC Ghost would
  surface here only if a front end delivers their bursts, which has not been tried.
- `burst-sorter`: groups are mostly, not purely, one emitter (a stray burst can land on a
  lattice by chance); dense irregular traffic forms lattices of its own; an emitter much
  quieter than the rest of its band is missed; two hoppers of the same interval and phase
  cannot be split, nor a hopper and a train on one frequency of the hopper's own interval
  that falls exactly between its packets; a hopper that stays on one channel for more
  than two thirds of the list is split; the thresholds that tell a train from a hopper's
  channel were chosen by hand.
- `iq-spectrum`: a software model, not timed on any device; a real receiver's DC offset,
  I/Q imbalance, spurs and filter slopes are not modelled; levels are on an arbitrary
  reference; an input of only a count or two gives coarse decibel steps.
- `capture-replay`: its pipeline has read twelve published recordings, each of one drone
  alone on air, 32 of analog video repeated to fill a window, and one of a band in use (863 to 870 MHz, 51 s), on which noise that lifts
  the whole band at a steady interval fired the hop rule up to 131 times; passing such frames
  over left 20, is off by default, and can lose a drone beside the antenna. On 45 s of
  recorded 2.4 GHz traffic no rule fired, but beside indoor Wi-Fi a made-up link was never
  found either, not even 18 dB above it, until each bin was also held against what is beside it
  (`narrow_hz`, off by default); nothing is read from a
  file but samples, so the format, rate, tuned frequency and start are the caller's word;
  it measures a DC offset, unequal branches and clipping. On its made-up recordings,
  branches that differ by half a decibel give a strong link a mirror image that fires as
  a second link; a second run with the correction the first works out shows it once, and
  that correction is wrong, with nothing to show it, if what was on air favoured a
  branch. A recording with a quarter of its samples at full scale loses the ExpressLRS
  rule, and nothing corrects that; the score takes the caller's word for what was
  on air and cannot tell a transmitter that was off from a rule that failed.
- `burst-extract`: `min_frames` counts frames, so the shortest burst it accepts changes with
  the frame period: at 32 µs frames the default of three let noise chains through (26 stray
  bursts in 20.8 million readings of the `iq-spectrum` test), six did not (none). A shortest
  time, `min_duration_us`, means the same at every frame period, but it is off by default
  and only `capture-replay` sets it (192 µs): what the right time is for a given receiver
  has not been measured; start times are good to one frame, two when a noise spike directly
  precedes a burst; overlapping transmissions within the merge margin are one burst, so a
  burst that close to a continuous carrier is taken for part of it; a carrier holds one of
  the sixteen burst slots for as long as it stays; the thresholds are starting points, not
  measured operating points.
- `spectrum-ingest`: a hopping emitter that stays on air fires once per window, with
  nothing linking the firings; a reception event lags a sudden change by a window or more;
  a burst within the merge margin of a steady emitter, or under it, is not seen by the
  hopping path; on a model of noisy spectra (figures in its README, the model's and no
  receiver's) the ExpressLRS rule goes from never to always between 12 and 13 dB with the
  link found as an unknown hopper for four decibels below that. A burst far wider than
  its group's others is set aside before the rules see the group, which on that model
  gives the ExpressLRS rule back beside a 20 MHz emitter on air up to four tenths of the
  time; the factor (4) is chosen by hand, the sorter and the list still see every burst,
  and a wide emitter on air six tenths of the time fills the list of 256 before a window
  is over.
- `rf-correlate`: a steady or periodic emitter beside a control link is paired with it on times alone,
  and most such pairs are unrelated transmitters; one that was on air when watching began
  is never paired, so the caller must tick it from the start; a control transmitter is
  often on well before its aircraft, so links of one system need not start together;
  confidences and thresholds are hand-chosen placeholders; two
  transmitters with the same settings cannot be told apart; "no broadcast received" does
  not mean none was sent; it believes the bound it is given for each time, and a clock
  further off than its bound gives a wrong pairing; two receivers that hear one link give
  two hypotheses that nothing joins, and the count of receivers each states is the count
  when it was formed; that the two are one transmitter is a third hypothesis, made from
  settings and times alone, which two transmitters alike, one beside each receiver,
  would also give; a steady emitter another receiver measured is paired only on the
  caller's statement of since when that receiver's reports are whole, which rests on the
  receiver having measured every window;
  the comparison of several sensors in `sensor-detect` is not an input to it.
- Floating point: the default build of every crate has none. The two decoders offer `f64`
  and `f32` convenience accessors (degrees, metres, m/s) behind a `float` feature that is
  off by default; every such value also has an integer accessor (1e-7 degree, decimetres,
  cm/s). This is checked at source level, not by disassembling a build.

## Boundaries

- **Detect, classify, locate — never decode a link's content.** Remote ID and DJI DroneID are
  location broadcasts, and decoding them is in scope. The control or video payload of a
  two-party link is not, and nothing here demodulates one. This is a design boundary, not
  legal advice.
- **Evidence, not identity.** See the schema section above.
- **Personal data.** Operator and home positions and claimed identifiers are personal data.
  `RfEvidence::minimised()` drops them; keyed-hash pseudonymisation belongs to the node that
  holds the key.
