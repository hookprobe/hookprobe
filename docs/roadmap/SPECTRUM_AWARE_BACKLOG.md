<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Spectrum-aware platform: backlog and validation plan

**Status:** proposal for review, 2026-12-24. Nothing here is scheduled. Baseline: `main` at `dbe43b8`.

## 1. Validation levels

Every item is closed three times, and the three are never merged into one claim (ADR 0084):

| Level | Meaning | Evidence |
|---|---|---|
| V1 | Static analysis and unit tests | Host tests, fuzz targets, the g0/g1 gates |
| V2 | Emulated | `os/kernel/validate.sh` markers under QEMU, or a simulated sensor |
| V3 | Physical hardware | A dated record under `docs/design/metal-evidence/` |

An item with V1 and V2 only is reported as "not validated on hardware".

## 2. Backlog

"Start" is **now** when the item needs no hardware change and no pending decision other than the one named.

| ID | Item | Depends on | Acceptance (measurable) | V1 | V2 | V3 | Start |
|---|---|---|---|---|---|---|---|
| P-1 | `heqk-only` feature list, manifest and CI build (first local result: [`PROFILE_CAPABILITY_MATRIX.md`](../architecture/PROFILE_CAPABILITY_MATRIX.md) section 8) | ADR 0102 | Image builds with no RF, graph, conductor or mesh crate linked; symbol check in CI | Build check | Boots to the core marker set | Core image passes the CM5 metal gate | now |
| P-2 | Measure the `heqk-only` profile's RAM and image size | P-1 | Figures recorded with method | — | QEMU figure | CM5 figure | now |
| R0-1 | Keep Bluetooth advertising payload in the scan path (bench feature `ridtap`, forbidden in the shipping image; see the note under this table) | — | Payload bytes delivered to an EL0 consumer; bounded ring; loss counter | Unit test on recorded HCI events | QEMU with injected events | CM5 scan shows payloads | now |
| R0-2 | Remote ID message parser (isolated, no allocation) | R0-1; counsel for storage of fields | Parses valid messages; rejects invalid, truncated and malformed without panic | Unit tests + fuzz target with a seed corpus | QEMU injection | CM5 with a compliant test source | now (parse only) |
| R0-3 | Wi-Fi scan-result element tap for Remote ID beacons (bench feature `ridtap`, see the note under this table) | Confirmation that the vendor element is present in firmware scan results | Element extracted when present; absent case counted | Unit test on recorded scan replies | QEMU | CM5 with a test beacon | now |
| R0-4 | Radio-environment change records (counts by type, no addresses) | — | Record emitted on change beyond a set threshold; no hardware address stored | Unit test | QEMU | CM5 | now |
| G-1 | RF vocabulary amendment to ADR 0089 | Operator | Amendment accepted; node and edge types listed; quota set from G-2 | — | — | — | accepted 2027-01-02 (ADR 0089 Amendment A9); the quota in A9.3 is a starting figure from the host model |
| G-2 | Measure graph cost of RF aggregates | G-1 | Nodes and edges per hour for a stated scenario; refusals counted | Host model: done (`os/rf/rf-graph-cost`), run again 2027-01-02 with detections in the kernel | QEMU bench feature | CM5 | now |
| T-1 | Time service: uncertainty and source attached to every evidence timestamp | ADR 0101 | Uncertainty field present; value widens when unsynchronised | Unit test | QEMU with a skewed clock | CM5 against a reference | now (design) |
| S-1 | Journal `Blocked` and `cause` (KN-3) | HomePods | Withheld recovery is journaled with its cause | Existing probe tests | QEMU fault injection | CM5 fault injection | now |
| S-2 | Ship the frame allocator with free | HomePods | A restarted EL0 service returns its frames; no growth over 1,000 restarts | Unit test | QEMU soak | CM5 soak | now |
| I-1 | Sensor-ingest service (EL0) against a simulated unit | ADR 0099 | Accepts authentic records; rejects replayed, out-of-quota and malformed ones; never blocks the packet path | Unit tests + fuzz | QEMU with a host-side simulator | CM5 with an evaluation board | now |
| I-2 | Ingest failure isolation | I-1 | Killing or flooding the service changes no forwarding counter and causes no reboot | — | QEMU fault injection | CM5 | after I-1 |
| E-1 | Wire sealed evidence export (ADR 0066) | Operator ratification; kernel hooks | Evidence delivered after a link outage with cumulative acknowledgement; nothing deleted | Library tests exist | QEMU with `responder-sim` | CM5 | after ratification |
| M-1 | Two-node exchange of aggregate observations | E-1 | A peer's record enters as declared-by-peer; replays rejected; partition recovery | Unit tests + fuzz: done on the host 2026-12-28 for radio aggregates, without a channel or signature, up to two whole nodes that find what both heard on a made-up link, and what a node keeps across a restart with the records it took, in the order it has to be written, with three peers in the same places, written to no store yet (`os/rf/node-exchange`) | Two QEMU nodes | Two CM5 units | after E-1 |
| B-1 | Receiver bench, architectures A and B | Phase 0 sign-off; evaluation boards | The seven measurements in the RF document, with setups | — | — | Bench record | after sign-off |
| B-2 | Unit firmware skeleton (bare-metal Rust, shared `htp-noise`) | ADR 0099 | Handshake and record sealing on the chosen core; code and stack size recorded | Host tests: done 2027-01-02 | Emulated core: done 2027-01-02 on a Cortex-A9, which is not a choice of processor (see the note under this table) | Evaluation board | V3 waits for a processor and a board |
| B-3 | Bitstream and firmware signing with recovery image | Key decision | Tampered image refused; recovery image boots; rollback refused | Verifier tests: done 2027-01-02 with TEST keys | Simulation: the choice of image, 2027-01-02, on an emulated core; no image is run (see the note on B-2) | Evaluation board | waits for the key decision and a board |
| B-4 | Trial: heqk itself on the unit's own processor (owner's decision 2026-12-27; ADR 0099 D4a) | The board chosen; the architecture work in `os/kernel` (a third architecture if the board's cores are 32-bit Arm), which is the kernel owner's | heqk starts on the board's processor without another operating system, completes the `htp-noise` handshake with a node over the board's Ethernet, and sends one record `sensor-ingest` takes; image size, memory and handshake time recorded. A stated result that ends the trial either way | `os/rf` unit-side crates build for `armv7a-none-eabi` (done, build only) | Emulated board, if one models it | The board | kernel owner |
| H-1 | Rev A schematic edits U1 to U5 | Operator; hardware lead | `validate.py` and `allocation_check.py` still pass | Design checks | — | Gate H4 | after approval |

**P-1 and P-2, 2027-01-01: the part that needs no decision, QEMU only.** `os/kernel/profiles/heqk-only.txt` and
`os/kernel/tools/profile-check.py` build the list, refuse an image with an RF, graph or conductor crate in the kernel or in an
embedded EL0 server, and boot it to the core markers. There is no crate named mesh; a source folder the check does not know
is refused as well. Figures and method: [`PROFILE_CAPABILITY_MATRIX.md`](../architecture/PROFILE_CAPABILITY_MATRIX.md)
section 8.1. The shipped-flavour step of `build-heqk.yml` runs it. **Open:** the manifest in the
signed image (ADR 0102 D3, accepted 2027-01-02, not built), the detection rules out of the list (D8), and the CM5.

**T-1, 2027-01-01: V2 (QEMU) with made-up figures, as the bench feature `evtime`; not validated on hardware.** `[P-evtime]`
runs the host model `os/rf/evidence-time` in the kernel against clocks that are made to drift. It is a self-test and
nothing else: the kernel's time service, its evidence records and their format are unchanged, no record carries an
uncertainty yet, and the shipping guard refuses the feature.

- **Shown:** true time is inside the bound in each of 5,989 stamps of two clocks that wander within the stated 50 ppm, and on
  the machine's own counter made to run 1,000 ppm slow. Without a setting the bound never shrinks. Only a setting with a
  right HMAC over a number asked for once narrows it; 5,986 forged or old ones change nothing. Two sensors' events are
  never put in the wrong order. A clock told a tenth of its drift is found outside, so the bounds are not just wide.
- **Found:** the HMAC alone is not enough. A genuine answer held back for 30 ms would give a bound that misses the true
  time. And the way of the answer, and the microsecond lost when a counter is read, belong in the uncertainty.
- **Not shown:** the drift of any real oscillator (50 ppm is made up), a real time source, a protocol, or any cost on a CM5.
- **Accepted since** (ADR 0101, 2027-01-02): the estimator's place (the kernel, if HomePods agrees), and that an SNTP answer alone gives no bound. **Open:** the
  drift figure (a run on a CM5), the second source, and the record format that carries the bound and the trust.
- **Built since, host tests only** (`os/rf`, 2027-01-02): what counts as confirmed and what may expire by it (D5, D6), and a node that hands its sensors its
  own clock when it has no date. Two sensors with made-up oscillators were never put in the wrong order, over a restart of the node too.
  The kernel does not use either.

**R0-1 and R0-3, 2026-12-29: built as the bench feature `ridtap`; not validated on hardware.** `bt.rs` and `cyw43.rs`
copy each scan event into a bounded ring (8 KiB Bluetooth, 16 KiB Wi-Fi; an event that does not fit is dropped whole and
counted). `os/kernel/el0-ridtap` runs `os/rf/rid-ingest` on one event per call in its own address space and answers with
counts only.

- **V1:** host tests of the rings, the slice rules and the element walk (`hal::ridtap`). The events are **made up**: no
  recording exists yet, so "recorded" in the V1 column is still open for both rows.
- **V2:** `[P-ridtap]` (`HEQK_VALIDATE_FEATX=ridtap ./validate.sh`): made-up events go through the calls the drivers
  make, the rings and the EL0 service, and give exactly the expected tracks. The drivers are CM5 code: QEMU runs none of
  it, so the lines that make those calls are type-checked only.
- **V3, open:** that the lines in the drivers deliver events at run time; the time per call and the effect on throughput;
  **whether the firmware passes a Remote ID vendor element whole in a scan result, which nobody has confirmed** (the
  service counts results with no elements, with no vendor element, with another vendor element and with Remote ID apart).
- **Limits:** Bluetooth is one scan at boot, in a `p10bt` bench image, at most 10 seconds long, and asks for legacy reports only. Wi-Fi is read
  when a scan runs anyway; no scan was added.
- **Cost with the feature on:** 32,752 bytes of image payload, 55,472 bytes of `.bss`, and about 22 frames (88 KiB) for
  the service. Off: the image has the same size as before, and only source line numbers in panic messages differ.

**I-1 and I-2, 2027-01-01: V1 (host tests) and V2 (QEMU) against a simulated unit, in the bench feature `sensorsvc`; not
validated on hardware.** The feature is not on the shipping list, and the shipping check refuses it. The operator
allowed this bench before accepting ADR 0099 (2027-01-02), and nothing here decides what it leaves open.

- **What runs:** the simulated unit (`tools/build/htp-probe`, program `sensor-sim`, on `os/rf/sensor-unit`) opens an
  `htp-noise` channel with a TEST key and sends records over UDP. The kernel's loop puts each datagram that passed the IPS
  gate into a ring of 16 and hands over at most one a pass. The service is a second instance of `el0-ridtap` in its own
  address space: it ends the channel and judges the records with `os/rf/sensor-ingest`. Only counts leave it, and the only
  thing it sends is the handshake's answer.
- **How to run it:** build the kernel with `plainmc,mcserve,sensorsvc`, then
  `python3 tools/build/htp-probe/sensor-ingest-qemu.py KERNEL SENSOR_SIM`. It is not part of `validate.sh`.
- **I-1:** records of the unit are taken whole. Repeated datagrams, repeated record numbers, an earlier boot, nine malformed
  records, one too long, one that names another sensor, forged and stray datagrams and a key that is not enrolled are each
  refused and counted as what they are. Of 400 good records sent at once, those above the rate are refused.
- **I-2:** while the service faults, hangs or is flooded (3,000 forged datagrams a second), every datagram of other traffic
  passes the gate, none is dropped, no web request waits half a second, and the machine boots once. The waiting time has a
  row of its own because the counters cannot show a loop that stands still: with the call's bound raised to 4 s on purpose
  no frame was lost either, and only the waiting time gave it away. A recorded exchange that is sent
  to the restarted service is refused: each start draws a new secret.
- **Limits of that:** the counters are those of the Mission Control loop's gate. The access point's forwarding path is CM5
  code and does not run in QEMU. A hang holds the loop for the length of one call's bound (0.1 s here), then the service
  rests for a second: no frame was lost, and a web request took up to 0.1 s longer. During a flood the unit's own records
  compete for the same ring, so a flood can silence the unit; that shows as OP-01.
- **V3, open:** everything on a CM5: the time of a call, its bound, and the access point's loop.
- **Open for the operator:** whether the service gets a crate of its own (that needs a line in the kernel's protected
  `build.rs`); whether the kernel or the service ends the channel; how a unit learns that the service started again; where the
  highest boot number of a unit is kept across a restart; the limits, all made up; and the port and stream number, which are
  bench values.

**B-2, 2027-01-02: V1 (host tests) and V2 (emulated core); not validated on hardware.** The operator accepted ADR
0099 on that day.

- **What exists:** [`unit-firmware`](../../tools/build/htp-probe/unit-firmware/README.md), a main loop that joins
  `sensor-unit`, `evidence-time`, `htp-noise` and the new `os/rf/unit-link` (when to call the node, when a channel is lost,
  whether the watchdog may be fed), and a bare-metal program that runs it in QEMU on a Cortex-A9 against a node on the host.
- **Shown there:** handshake, sealed records and sealed commands; back-off without an answer; forged answers and datagrams
  refused with the channel kept; a silent node called again; a hang and a commanded restart, each with its reason in the
  next boot report.
- **Recorded:** code and stack size and the cost of handshake and sealing, in section 5.1 of
  [`RF_RECEIVER_FPGA_EXPANSION.md`](../hardware/RF_RECEIVER_FPGA_EXPANSION.md).
- **Open:** the acceptance says "on the chosen core", and none is chosen. There is no Ethernet, receiver, hardware watchdog,
  source of random numbers, lasting boot counter or update in it. CI does not build it.
- **For B-3, measured the same day on the same emulated core:** heqk's signature check, with TEST keys. SLH-DSA is
  affordable there, and hashing the image costs more from about 330 KiB on. A skeleton of the
  first stage refuses changed images and rollbacks there and falls back to recovery; it runs no image and CI does not build
  it. The firmware fetches an offered image from its node over the channel and tries it, in host tests and
  on the emulated core (`os/rf/image-fetch`; the layout is a proposal). B-3 itself waits for the key decision.

**R0-4, U-6, U-3, U-4 and U-5, 2026-12-31: V2 (QEMU) with made-up input, inside the same bench feature; not validated on
hardware, and nothing live feeds any of them.** `el0-ridtap` runs the `os/rf` libraries and answers with counts.
`[P-ridtap]` passes only if both parts below pass.

- **R0-4 and U-6 (`[P-ridtap-env]`):** made-up scan events go through the drivers' calls, the rings and the service, and the
  end of a scan pass travels in the ring behind its events. A change in the counts is said once, in the third pass it has
  held; an empty pass, passers-by and an unfinished pass change nothing. Our network name on an address outside our own set
  is said once, after three of the last four passes, and taken back after four without it. A pass that lost an event or met
  a fault of the service is given up, not read as senders having vanished.
  - **Open before it can run live:** no driver reports the end of a pass yet, and today's scans cannot be compared: Bluetooth
    scans once at boot, and the Wi-Fi scans of ARI look at up to 8 channels chosen anew each time. It needs a scan that repeats
    over the same channels, which costs the access point air time: the owner's decision. The key then comes from the hardware
    generator; the self-test's is made up.
  - No change *record* is written: its format is the owner's (ADR 0089 D4).
- **U-3, U-4 and U-5 (`[P-ridtap-recv]`):** made-up ship reports, aircraft frames and navigation-module bytes go **straight to
  the service: there is no driver, port or ring in front.** Implausible tracks are counted; cut and changed input is refused
  without a fault; both figures of the module fallen is told apart from the gain fallen with the carrier risen. The limits
  are made up. U-5 raises neither OP-11 nor the OP-12 wording, and the serial driver is open.
- **Cost of the whole feature now, when on:** 86,016 bytes of image payload (32,752 before these rows). Off: the shipping
  image is byte for byte the one of `main`.

### 2.1 Use cases beyond drones (added 2026-12-27, proposal)

From [`PERIMETER_USE_CASE_MATRIX.md`](PERIMETER_USE_CASE_MATRIX.md), whose row numbers (V, H, B, A) are given
under "Serves". U-1 is built and host-tested (`os/rf/band-plan`, 2026-12-27). Of U-2 the part a host can do exists: the narrow set-up of `steady-detector` on made-up spectra, and the time on air in an alarm slice over one hour beside one device's limit (`os/rf/slice-airtime`, 2026-12-27), from the spans the detector follows and from a meter over each slice's own bins, which also counts short transmissions far apart; the thresholds, and how many times the limit is worth reporting, wait for recordings of our own; on one published recording of the band in use (51 s, 2027-01-02) noise that lifts the whole band put two slices at nine times one device's limit and fired the hop rule, and an option that passes such frames over, off by default, takes out most of both (`os/rf/capture-replay` and `os/rf/slice-airtime`, their READMEs); holding each bin against what is beside it, also off by default, left no firing of that rule, and on recorded 2.4 GHz traffic it finds a strong made-up link beside Wi-Fi that was never found without it. Of U-9 the arithmetic for arrival times exists and is host-tested (`os/rf/emitter-position`, 2026-12-27); levels are not used, and it needs clocks good to nanoseconds, which no node or unit has been shown to have. Its `pair` module says which arrivals at several receivers can be one burst and gives only the groups that leave no choice; nothing feeds it yet. Of U-6 the comparison exists and is host-tested (`os/rf/radio-environment`, module `own_name`, 2026-12-27): it keeps no foreign address, and waits on the kernel handing scan results over. U-3 is built at its first level (`os/rf/ais-decoder`, 2026-12-27): the two position reports from a receiver's lines of text, and the check on a pair of reports, with unit tests and a fuzz target; no receiver was connected; since 2026-12-29 it also reads the messages out of raw samples of one channel, made up by its tests. U-4 is built at the same level (`os/rf/adsb-decoder`, 2026-12-27): the parity, the airborne position and velocity reports, and the place from two reports or from one beside a known place; the documents that define the current format were not read, and no receiver was connected; since 2026-12-29 it also finds the frames in raw samples of the band, made up by its tests, and `os/rf/capture-replay` reads both services out of a recording. The check on a pair of places is one crate for both (`os/rf/track-check`). Since 2026-12-29 the same crate pairs the reports of each sender and counts how many senders had an implausible step within a set time (`several`), the second half of B-2, with unit tests and a fuzz target; the ship decoder hands its reports to it, and the aircraft decoder the places it makes from each sender's pairs of frames (`places`), no limit in it was measured, and nothing raises a condition from the count. Of U-8 the arithmetic exists and is host-tested (`os/rf/channel-occupancy`, 2026-12-28): the share of each channel's energy readings at or above a set level, window after window, with no frame read, and a follower that says when a channel that was quiet has been occupied for longer than a set time, naming nothing that was on it; a test runs both and the reception watch behind a simulated unit, and shows that a level which rises over the counting level looks like sixteen busy channels and leaves the watch with no reading. The same rule follows any band a sensor unit reports an aggregate of (`os/rf/sensor-detect`, `occupancy`), which is the "occupancy; change" the matrix lists for H-5, B-4 and others; no share or time for it has been measured. The form of a reading is a proposal, and the firmware and the board it would run on do not exist. Of U-5 the reader and the rule exist and are host-tested (`os/rf/navigation-health`, 2026-12-29), for the u-blox M8 and F10: the owner has a SAM-M8Q on a Matek M8Q-5883 board. A fall of both figures is told from a fall of the gain with a rise of the carrier. A tool for the bench records the module without writing a position and tries limits out on a recording, tried on a stand-in only. The ranges and times wait for the module to be watched, and the serial driver is the kernel owner's. U-7 is not started. Each obeys that document's section 1: receive-only, broadcasts of position
only, no identifier of somebody else's device kept, and the fixed wording for a raised noise floor.

**Rows A-2 and H-2 of the matrix, 2027-01-01: V1 (host tests) and V2 (QEMU, made-up input); they have no row below.** `os/rf/adsl-decoder`
reads the position reports of light aircraft, gliders and some drones in the format EASA publishes; every packet was made
up. `radio-environment`'s `own_clients` says when our own Wi-Fi clients keep leaving and coming back far more often than
usual, and names no cause. In QEMU both run inside `el0-ridtap` (bench feature
`ridtap`, `[P-ridtap-recv]`), fed by the self-test alone: a relayed place is not held against its sender, every cut or
changed packet is refused, a spell far above usual is said once and its end once, and returns after the node's own reset
say nothing while the same returns without it do. Since 2027-01-02 `capture-replay` also reads the
first out of a recording of its band, and a watch of the second that starts again can be told who is connected and what the
last one had learned (host tests; the kernel's feature does not use it yet). **Open:** a receiver and a recording for the first; the driver's
hand-over of joins, leaves and the node's own resets for the second, which is the kernel owner's. All limits are made up.

| ID | Item | Depends on | Acceptance (measurable) | V1 | V2 | V3 | Start |
|---|---|---|---|---|---|---|---|
| U-1 | Band table: the matrix's band list as data, each entry with its source, so a span or a floor is labelled with the band it lies in | — | Every tier 1 band present with its edges and source; a frequency outside every band is labelled as none | Unit tests | — | — | now |
| U-2 | Narrow-band operating point below 1 GHz: spans narrower than 1 MHz, and time on air against a slice's duty-cycle limit (V-1, H-3) | Recordings from a receiver | Thresholds chosen on recordings with their false-alarm count stated; no "jamming" wording anywhere | Host tests on made-up spectra (shows the arithmetic only) | Simulated unit | Bench record | made-up spectra now; thresholds after B-1 |
| U-3 | Ship position broadcast decoder with track plausibility (B-1, B-2) | Message layout from a fetched source; licence of any reference looked up | Parses valid messages; rejects truncated and malformed without panic; "implausible track", never "spoofing" | Unit tests + fuzz | Injection | Receiver on a coast | now (parse only): built 2026-12-27, V1 done on the host |
| U-4 | Aircraft position broadcast decoder, 1090 MHz (A-1) | Same | Same | Unit tests + fuzz | Injection | Receiver | now (parse only): built 2026-12-27, V1 done on the host |
| U-5 | Navigation-module health reader: gain control and carrier-to-noise from the module's own reports, raising OP-11 and the OP-12 wording (V-5, V-6, B-3, A-4) | Module chosen; its message layout from the maker; a serial driver (kernel owner) | Both figures read; a fall of both together and a fall of one with a rise of the other told apart | Unit tests on recorded messages | Injection | Module on CM5 | module chosen 2026-12-29 (u-blox SAM-M8Q); reader and rule built on made-up messages, recorded ones wait for the module |
| U-6 | Our network name on an address outside our own set (H-1) | R0-3 | Reported after it holds for several scan passes; no foreign address stored | Unit test | QEMU | CM5 with a test access point | after R0-3 |
| U-7 | A separated-mode tag advertisement present across a stated time (V-7) | R0-1; counsel | Counted without an address kept; nothing reported for a tag near its owner | Unit test on recorded advertising reports | QEMU injection | CM5 with a test tag | after counsel |
| U-8 | Per-channel occupancy from the board's own 802.15.4 radio (H-4) | Step R1 | Occupancy for channels 11 to 26; no device address stored | Unit tests + fuzz: done on the host 2026-12-28 on made-up readings (`os/rf/channel-occupancy`); the radio's firmware is not written | — | HookProbe board | the arithmetic now; the radio after H4 |
| U-9 | Position of an emitter from several receivers' times and levels, with its bound | T-1; M-1 for more than one node | The stated bound contains the true position in a simulated scene; no position is given when the bound cannot be | Host tests | Simulated receivers | Surveyed receivers and a lawful test emitter | now (host arithmetic) |

## 3. Fault and abuse cases to cover

| Case | Where it is exercised | Status today |
|---|---|---|
| Service fault injection | Supervisor | Exists: 1,000 injections on CM5 |
| Power interruption | Storage and update | Exists: power-loss torture on CM5. For a node's place in the two-node exchange, on the host only: power lost at any byte of a write to a made-up store of two copies (`os/rf/node-exchange`) |
| Firmware rollback | OTA | Exists on CM5 |
| Driver restart | Wi-Fi heal ladder | Exists on CM5 |
| Malformed event inputs | New parsers and ingest | On the host: thirty-seven fuzz checks in `os/rf/rf-fuzz` and three in their own targets (`docs/design/fuzz-evidence.md`). On a device: to add |
| Memory exhaustion | Fixed tables refuse and count | Exists for the graph; to add per new ring |
| Network partition | Sealed export, two-node exchange | On the host: records kept through a break and what was overwritten counted, and two whole nodes that lose no match and no order to a break (`os/rf/node-exchange`). Sealed export, a real link and two devices: to add |
| Clock drift | Time service | On the host: stated bounds held against a drifting oscillator (`os/rf/evidence-time`), and times that repeat, go back or stand at the end of the counter through the path from spectra to events and through the correlator (`os/rf/rf-fuzz`); the bound between two nodes' clocks held against two drifting oscillators (`os/rf/node-exchange`). In the kernel's time service and on a device: to add |
| Sensor disconnection | Ingest: absence of health records is an event | On the host: a sensor silent past its limit is a condition, cleared by its next record (`os/rf/sensor-ingest`). With a real unit and link: to add |
| FPGA configuration failure | Unit recovery image | To add (unit) |
| DMA corruption | No new DMA device is added to heqk; applies inside the unit | To add (unit) |

## 4. Hardware compatibility and validation matrix

To be maintained as a table with one row per capability and one column per platform, each cell holding the
highest of V1, V2, V3 with a link to its evidence. The current content is the two capability matrices in
[`../hardware/HARDWARE_CAPABILITY_ASSESSMENT.md`](../hardware/HARDWARE_CAPABILITY_ASSESSMENT.md); the existing
feature matrix in `os/kernel/README.md` should remain the single source for shipped features.
