<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Use-case matrix and band list: vehicle, home, boat, airfield

**Status:** proposal for review, 2026-12-27. Nothing here is decided or scheduled. Baseline: `main` at `2e24689`.

This is the "use-case matrix" that two documents wait for: the open decision "which bands must be covered" in
[`RF_RECEIVER_FPGA_EXPANSION.md`](../hardware/RF_RECEIVER_FPGA_EXPANSION.md) section 7, and the phase 0 exit
criterion "band list from a use-case matrix; privacy screening" in
[`HOOKPROBE_2027_2028_HARDWARE_ROADMAP.md`](HOOKPROBE_2027_2028_HARDWARE_ROADMAP.md). It takes the owner's
research notes of 2026-12-27 (a HookProbe node in every car, home and boat, each a receive-only sensor of its
own surroundings), checks their figures against sources that were opened, and says for each idea what a
receiver can honestly report, which receiver could see it, and what in [`os/rf`](../../os/rf/README.md)
already serves it.

**How far to trust it.** Every frequency below was read in the source named beside it on 2026-12-27, unless the
row says "not opened". Nothing was measured. No receiver exists, and nothing in `os/rf` has been run on a
device or on a recording from one. A row that says a thing "can be reported" means the arithmetic and the
published signal description allow it, not that it has been shown.

## 1. Rules every row obeys

These are the existing boundaries, restated because each row below is screened against them.

| Rule | Source in this repository |
|---|---|
| Receive-only. No transmission, no jamming, no reply to anything heard | `RF_RECEIVER_FPGA_EXPANSION.md`, boundary paragraph |
| A **broadcast of position or presence** meant for anyone (Remote ID, AIS, ADS-B) may be decoded. The **content of a link between two parties** (a key fob and its car, a phone and its network, a camera and its recorder) is never decoded; only that energy was there, where, and for how long | ADR draft `rf-sensing`; `os/rf/README.md` |
| No cellular subscriber or equipment identity is collected, and no parser for one exists in the tree | `DISTRIBUTED_RF_NETWORK_INTELLIGENCE.md` section 6 |
| A hardware address or any fixed identifier of somebody else's device is counted, never stored | same; `os/rf/radio-environment` |
| An observation never raises a threat alert alone. A firing of one rule is a detection at Low or Medium and opens nothing by itself | `RF_EVIDENCE_AND_ALERT_SCHEMA.md` |
| A raised noise floor is worded "reception degraded in band X" (OP-12). It is never called jamming, and no source is named | same, OP-12 |
| The list of operating conditions and the graph vocabulary are closed. This document proposes no addition to either | ADR 0089 |

## 2. Receiver classes

| Class | What it is | State |
|---|---|---|
| **C0** | The radios the CM5 already has: Wi-Fi scan results and Bluetooth legacy advertising reports | Scan runs on hardware. Advertising payload is discarded today (backlog R0-1). No raw frame capture (ADR 0042) |
| **C1** | A small fixed-purpose radio chip on a spare bus: 2.4 GHz 802.15.4 and Bluetooth, or sub-GHz 150 to 960 MHz | None fitted. No driver. The board's own 802.15.4 radio is step R1 |
| **C2** | The Ethernet-attached wideband receiver unit of ADR draft `rf-sensing` D3, 70 MHz to 6 GHz | None exists. `os/rf` is written for it and is unvalidated |
| **C3** | A receiver made for one service that reports its own measurements: a satellite-navigation module, an AIS receiver | None fitted. No driver |
| **out** | Out of reach of every class above | See section 5 |

Class C1 parts checked on their makers' product pages (datasheets not opened): one 2.4 GHz system-on-chip with
Wi-Fi 6, Bluetooth 5 LE and 802.15.4; one 2.4 GHz multiprotocol chip; one sub-GHz chip with continuous coverage
from 150 to 960 MHz. All three are transceivers; using one as a listener is a configuration, not a property of
the part, and falls under the same open counsel question as any transceiver.

## 3. The matrix

"Most" is the highest evidence stage the row can reach alone, in the terms of the evidence schema.
"Built" names what exists in `os/rf` at validation level V1 (host tests) and nothing higher.

### 3.1 Vehicle

| # | What happens | Band (source) | What a receiver can honestly report | Class | Most | Built | Screen |
|---|---|---|---|---|---|---|---|
| V-1 | Somebody holds a transmitter on the remote-key channel so that the lock command is not heard | 433.05 to 434.79 MHz, 10 mW; 868.0 to 868.6 MHz, 25 mW [E1]. Europe 433 or 868 MHz, North America 315 MHz [G] | Reception degraded in the band, or a span that stays on air there, for longer than a set time. **Not** that a lock press failed, and not who caused it | C1 or C2 | Observation (OP-12) or a Low detection | Noise-floor watch (`sensor_detect::reception`); `steady-detector`, whose default narrowest span is 1 MHz and would need a narrow-band operating point | These bands are shared by weather stations, doorbells, meters and tyre sensors. **No published study of an outside monitor for this was found, and the false-alarm rate is unknown** |
| V-2 | Relay of a keyless-entry system | Car to key 120 to 135 kHz, reaching 1 to 2 m; key to car on UHF, 10 to 100 m [F] | **Nothing.** Only the low-frequency side is relayed. The key's reply is a genuine frame on its normal channel, indistinguishable from an ordinary unlock. No peer-reviewed detection by a third receiver was found | out | — | — | To be stated plainly in any product text: this is not detected |
| V-3 | Recording and replay of a key's code | as V-1 | **Nothing.** A recording makes no emission, and a replay is one more frame on the channel | — | — | — | Decoding the frame to compare codes would be reading a two-party link: out of scope |
| V-4 | Tyre-pressure sensors | 315 or 433 MHz, a packet every 60 to 90 s, a fixed 28- or 32-bit identifier, no encryption, read at 40 m with an amplifier [R] | Occupancy of the band only | C1 or C2 | Observation | Aggregates | **The identifier tracks a vehicle and so a person. It is never decoded or stored.** No parser for it is to exist in the tree |
| V-5 | A transmitter near the vehicle that degrades satellite navigation | L1 1575.42 MHz: all 18 devices tested emitted at or near it, most as a linear sweep of about 9 µs [M] | From a navigation module: its gain control and its carrier-to-noise figures falling together. From a wideband unit: reception degraded at 1575.42 MHz, or a wide span that stays on air there | C3, or C2 | Observation (OP-11, OP-12) | Noise-floor watch; `steady-detector` | None for the band. The vehicle's own position is the owner's data |
| V-6 | Navigation signals that are false | L1, E1, B1C at 1575.42 MHz [N] | From a navigation module only: gain control falling while carrier-to-noise rises, and its time departing from another clock's [A] | C3 | Observation | `evidence-time` carries a time's bound and source | Needs a module that reports both figures. A wideband unit alone cannot tell |
| V-7 | A tag that travels with the vehicle and is not the owner's | Bluetooth advertising channels 2402, 2426, 2480 MHz [B]; the draft's advertisement with service 0xFCB2 and its "near owner" bit [D] | The same advertisement, in separated mode, present across a journey. The address changes every 24 hours when separated | C0 after R0-1 | Detection, Low | `radio-environment` counts by class and stores no address | The work is an Internet-Draft, not a standard, and its section on what a detector must do is unwritten [D]. Following one tag over a day is following a device: counsel before any storage |
| V-8 | Vehicle-to-vehicle messages | 5855 to 5875 MHz non-safety [E5]; 5875 to 5935 MHz safety, urban rail only in its top 10 MHz [C2]; awareness messages every 100 to 1000 ms [C] | Occupancy. They are broadcasts of position, but of other people's vehicles | C2 | Observation | Aggregates | Not decoded: no use case here needs another driver's track |
| V-9 | Digital key by ultra-wideband | Channel 9, 7.7 to 8.3 GHz, with Bluetooth; channel 5 a former alternate [U] | Nothing | out | — | — | Above the unit's 6 GHz |
| V-10 | Radar | 24.05 to 24.25, 76 to 77, 77 to 81 GHz [E5] | Nothing | out | — | — | — |

### 3.2 Home and small office

| # | What happens | Band (source) | What a receiver can honestly report | Class | Most | Built | Screen |
|---|---|---|---|---|---|---|---|
| H-1 | A network with our name on an address that is not ours | 2400 to 2483.5 MHz; 5150 to 5350 and 5470 to 5725 MHz; 5945 to 6425 MHz [E3] [W] | Our own network name seen in a scan on an address outside our own set, held over several passes | C0 | Detection, Low | `radio-environment` (change records); the name comparison is written and host-tested (`own_name`, 2026-12-27), and has run in QEMU on made-up scans (bench feature `ridtap`); no repeated scan feeds it yet | Compared against the node's own set only. Other networks' addresses are counted, not kept |
| H-2 | A burst of forged disconnections | same | As the access point: its own clients leaving and rejoining far above their usual rate. The frames themselves are not captured: the onboard radio cannot monitor (ADR 0042) | C0 | Observation | The decision is written and host-tested (`radio-environment`'s `own_clients`, 2027-01-01); it has run in QEMU on made-up joins and leaves (bench feature `ridtap`), and no driver hands it a real one yet | A burst of session terminations is a recognised denial-of-service indicator [S] |
| H-3 | A transmitter on the alarm channels | Alarm-only slices 868.6 to 868.7, 869.25 to 869.3, 869.3 to 869.4, 869.65 to 869.7 MHz; social alarms 869.2 to 869.25 MHz; duty cycles 0.1 to 10 % [E7] | A span in a slice whose time on air is far above the slice's duty-cycle limit, or reception degraded there | C1 or C2 | Detection, Low | `steady-detector` measures time on air per span in its narrow set-up; `slice-airtime` adds it up over one hour beside one device's limit (host tests on made-up spectra, and one published recording of 51 s on which noise over the whole band alone came to several times the limit in two slices; no threshold chosen; a meter over each slice's own bins counts short transmissions too) | The alarm standard has its own clause on detecting interference; its thresholds are paywalled and were not read [X] |
| H-4 | 802.15.4 networks (Zigbee, Thread) | Channels 11 to 26, 2405 to 2480 MHz, 5 MHz apart [Z] | Occupancy per channel; a new network; reception degraded | C1 (the board's radio, step R1), or C2 | Observation | Aggregates; `burst-extract` | Device addresses counted, not kept. Matter is an application layer over Wi-Fi, Thread and Ethernet, not a radio [T] |
| H-5 | Long-range sub-GHz networks | 868.10, 868.30, 868.50 MHz and 869.525 MHz [L]; wider 863 to 870 MHz plan [E1] | Occupancy per channel; change | C1 or C2 | Observation | Aggregates | None beyond the general rules |
| H-6 | Cordless telephones | 1880 to 1900 MHz, ten carriers [K] | Occupancy only | C2 | Observation | Aggregates | Voice: content is never decoded |
| H-7 | Cellular downlink | Bands awarded in Romania: 700, 800, 900, 1500, 1800, 2100, 2600 MHz and 3400 to 3800 MHz; 26 GHz not awarded [O]. Band edges per 3GPP [P] | Reception degraded in a downlink band | C2; better from the modem's own signal reports where one is fitted | Observation (OP-12) | Noise-floor watch | Power only. **No identity, no cell parameters, no parser** |
| H-8 | A drone over the property | 2400 to 2483.5 MHz; 5725 to 5875 MHz [E1]; control links in 863 to 870 MHz and, outside Europe, 902 to 928 MHz (the plans `os/rf` already carries) | Remote ID and DroneID position broadcasts; hop cadence of a control link | C0 after R0-1 and R0-3; C2 | Detection, Medium at most | `remoteid-decoder`, `dji-droneid-decoder`, `elrs-detector`, `hop-detector`, `rf-correlate` | Operator position and serial are person-related: keyed hash by default |

### 3.3 Boat

| # | What happens | Band (source) | What a receiver can honestly report | Class | Most | Built | Screen |
|---|---|---|---|---|---|---|---|
| B-1 | Ships near us | AIS 1 161.975 MHz, AIS 2 162.025 MHz, 25 kHz each, a broadcast service [I] | Decoded position reports: a traffic picture | C3, or C2 | Observation | `ais-decoder` reads the two position reports from a receiver's lines of text; host tests only, no receiver | A broadcast of position, in the same lane as Remote ID. A vessel's identity is not a person's, but a small craft's can be: screen as for Remote ID |
| B-2 | Position reports that cannot be true | same | A track that jumps impossibly; several vessels jumping together. The published methods say this does not prove falsification [J] | C3 or C2 | Detection, Low | `ais-decoder`'s check on one pair of reports; `track-check`'s `several` pairs each sender's reports and counts the senders with an implausible step within a set time, from the decoder's lines of text (host tests, no receiver; no rule uses the count) | Worded as "implausible track", never as spoofing |
| B-3 | Navigation reception degraded or false | as V-5, V-6 | as V-5, V-6 | C3, or C2 | Observation | as V-5 | — |
| B-4 | Distress and calling channel busy or blocked | Channel 70, 156.525 MHz, digital selective calling only [I2] | Occupancy; reception degraded | C2 | Observation | Aggregates; noise-floor watch | Calls are addressed between stations: not decoded |
| B-5 | A distress beacon nearby | 406.0 to 406.1 MHz, with a 121.5 MHz homing signal [I3] | Energy on either frequency | C2 | Observation | `burst-extract`, `steady-detector` | — |
| B-6 | Radar | 2900 to 3100 MHz and 9300 to 9500 MHz [I4] | The lower band: a pulse train is seen as bursts. The upper band: nothing | C2 for the lower; out for the upper | Observation | `burst-extract` | — |
| B-7 | The instrument network | A wired bus, not a radio [Q] | Out of scope for `os/rf`. It would be a wired driver in the kernel, which is the kernel owner's | — | — | — | — |

### 3.4 Airfield and light aircraft

| # | What happens | Band (source) | What a receiver can honestly report | Class | Most | Built | Screen |
|---|---|---|---|---|---|---|---|
| A-1 | Aircraft near us | 1090 MHz extended squitter; 978 MHz in the United States [Y] | Decoded position broadcasts | C2, or C3 | Observation | `adsb-decoder` reads the 1090 MHz position and velocity reports from a receiver's frames, and pairs the frames of several aircraft by sender into places; host tests only, no receiver; 978 MHz is not read | A broadcast of position. A private aircraft's address can identify its owner: screen as for Remote ID |
| A-2 | Light aircraft and gliders | 868.2 to 868.4 MHz; the European low-power broadcast scheme on 868.2 and 868.4 MHz, also 869.525 MHz [V] | Occupancy; decoding only where the format is published and its licence has been looked up | C1 or C2 | Observation | `adsl-decoder` reads the position reports in the format EASA publishes, and hands them to `track-check`; host tests and QEMU on made-up packets only, no receiver; `capture-replay` reads them out of a recording, made-up ones so far. Older formats on these frequencies are not read | Same |
| A-3 | Voice | 118 to 136.975 MHz; 121.5 MHz emergency [Y2] | Occupancy only | C2 | Observation | Aggregates | Voice: content is never decoded |
| A-4 | Navigation reception | as V-5, V-6 | as V-5, V-6 | C3, or C2 | Observation | as V-5 | — |

## 4. The band list

Tier 1 is what the ideas above need first and what a single 70 MHz to 6 GHz receiver, or a small sub-GHz radio,
reaches. Tier 2 is useful and waits. This is the proposed answer to "which bands must be covered".
The same list with exact edges, and what code and which receiver exist for each band today, is the reference
page [`RF_FREQUENCY_COVERAGE.md`](../hardware/RF_FREQUENCY_COVERAGE.md).

| Tier | Band | Width to cover | Serves | Class |
|---|---|---|---|---|
| 1 | 433.05 to 434.79 MHz | 1.74 MHz | V-1, V-4 | C1, C2 |
| 1 | 863 to 870 MHz | 7 MHz | V-1, H-3, H-5, H-8, A-2 | C1, C2 |
| 1 | 1575.42 MHz | Not settled: the devices measured in [M] sweep across the frequency, and how wide a receiver must be to see them is for recordings to say | V-5, B-3, A-4 | C2; C3 for V-6 |
| 1 | 2400 to 2483.5 MHz | 83.5 MHz, in steps where the receiver is narrower | V-7, H-1, H-4, H-8 | C0, C1, C2 |
| 1 | 5725 to 5875 MHz | 150 MHz, in steps | H-8 | C2 |
| 1 | 161.975 and 162.025 MHz | 75 kHz covers both channels | B-1, B-2 | C3, C2 |
| 1 | 1090 MHz | One channel; width not sourced here | A-1 | C2, C3 |
| 2 | 902 to 928 MHz | 26 MHz | Drone control links outside Europe | C1, C2 |
| 2 | 156.525 MHz; 406.0 to 406.1 MHz; 121.5 MHz | 100 kHz or less each | B-4, B-5 | C2 |
| 2 | 5150 to 5350, 5470 to 5725, 5945 to 6425 MHz | steps | H-1 | C0, C2 |
| 2 | Cellular downlinks 758 to 3800 MHz | steps | H-7 | C2 |
| 2 | 1880 to 1900 MHz | 20 MHz | H-6 | C2 |
| 2 | 2900 to 3100 MHz | steps | B-6 | C2 |
| 2 | 5855 to 5935 MHz | 80 MHz | V-8 | C2 |
| 2 | 1176.45, 1207.14, 1227.60 MHz | As 1575.42 MHz | Second navigation frequencies [N] | C2, C3 |

Two consequences for the receiver:

1. **Nothing in tier 1 lies outside 70 MHz to 6 GHz**, so the range already named for the unit is enough, and a
   receiver that stops at 3.8 GHz is not: it loses 5.8 GHz.
2. **Tier 1 below 1 GHz needs a narrow-band operating point.** The steady path's defaults look at spans 1 to
   40 MHz wide. An alarm slice is 50 to 100 kHz wide [E7]. That is a set of thresholds to choose on recordings,
   not new code, and it is the main thing the first recordings should settle.

## 5. What is out of reach, and what is not detectable at all

| Thing | Why |
|---|---|
| Low-frequency side of keyless entry, 120 to 135 kHz | Below every receiver class; reaches 1 to 2 m. A wake-up receiver chip covering 15 to 150 kHz exists [AS] and could say "a low-frequency field is present here", which near a parked car is its ordinary state |
| Ultra-wideband, 6.2 to 8.3 GHz [U] | Above the unit's range. The one chip looked at for it is a transceiver (its maker's page could not be reached) |
| Radar at 9.3 GHz, 24 GHz, 77 GHz; cellular above 24.25 GHz [P] | Above the unit's range |
| Relay of a keyless-entry system (V-2) | Leaves nothing a third receiver can tell from normal use |
| Replay of a recorded code (V-3) | Same |
| Who is transmitting, and why | A receiver measures energy. Intent is an assessment, and an assessment needs at least two independent supports and belongs to the rule path, not to a detector |
| Direction or position of an emitter from one node | Needs several calibrated receivers with known positions and times with bounds. One chip's two receive channels are not a direction finder; chips of this family align their sample clocks between chips but not the phase of their radio oscillators, which needs an external reference or a correction measured after every retune [MS] |

## 6. Where the research notes and the sources differ

| The notes said | The source says |
|---|---|
| Vehicle-to-vehicle band 5855 to 5925 MHz | 5855 to 5875 MHz non-safety [E5] and 5875 to 5935 MHz safety [C2] |
| Keyless entry also at 134.2 kHz | 120 to 135 kHz with a 125 kHz wake-up receiver [F]; no source for 134.2 kHz was found |
| Digital key on ultra-wideband "6 to 8.5 GHz, channels 5 and 9" | Channel 9 in use, channel 5 a former alternate [U] |
| 868.0 to 868.6 MHz is an alarm band | It is general-purpose. Alarms have five narrow slices between 868.6 and 869.7 MHz [E7] |
| A long-range variant of one home-automation radio at 864.4 MHz in Europe | Not supported by anything opened. Every figure for that radio stays unverified |
| Car-key relay and jamming "awareness" as one feature | Two different things: reception degraded in the band can be reported (V-1); a relay cannot (V-2) |
| A low-cost board's 70 MHz to 6 GHz, 56 MHz receiver | Correct for the two wider parts of that chip family; the third covers 325 MHz to 3.8 GHz at 20 MHz and loses 5.8 GHz [H1] |
| A raw sample stream over gigabit Ethernet | Not possible: two channels at 61.44 million complex 16-bit samples a second are 3.93 Gbit/s (arithmetic). This is why the unit sends records, not samples (ADR draft `rf-sensing`) |

Not verified at a primary source, and so not used above: exact carriers of three home-automation and metering
radios in the 868 MHz band; the Bluetooth band edges; the regional split of tyre-sensor frequencies; the centre
frequencies of the ultra-wideband channels; the wide-band receive-only chip's figures in the receiver document
(its maker's site could not be reached).

## 7. Conflicts with decisions already made

Flagged for the owner. The first row was decided by the owner on 2026-12-27; the others are open.

| Idea in the notes | Decision it meets | What follows |
|---|---|---|
| Port heqk to the processor of a low-cost receiver board (two 32-bit Arm cores beside the logic [H2]) | **Not a conflict: decided by the owner on 2026-12-27, to be tried** (ADR draft `rf-sensing` D4a). D4 permits bare-metal firmware on the unit and does not require it. heqk is a 64-bit Arm and x86-64 kernel; 32-bit Arm cores are a third architecture in `os/kernel`, which is the kernel owner's work; the same maker's larger family has 64-bit cores | A trial, backlog B-4. The `os/rf` crates a unit carries build for that core whichever software runs them: `sensor-unit`, `sensor-command`, `sensor-update`, `sensor-ingest`, `iq-spectrum`, `burst-extract`, `steady-detector`, `evidence-time` and the rest of the workspace's libraries were checked for `armv7a-none-eabi` on 2026-12-27 (a build check; no hardware, and no part of the kernel). The family with 64-bit cores [H3] matches the architecture heqk already has. Bare-metal firmware under D4 stays the other path until the trial reports |
| Run the board under its maker's Linux image with the usual sample-streaming libraries | ADR 0047: no Linux in the product | Acceptable only as a bench instrument that writes recordings to a file, like a signal generator. `os/rf/capture-replay` reads such a file. Never part of a product image |
| A board built round a transceiver chip | The open counsel question in the receiver document, section 7: whether a transceiver with its transmit side unconnected is receive-only by design | For the bench, the existing rule holds: conducted work, transmit ports terminated, no antenna on a transmit-capable board. For a product, counsel decides |
| New crates for geolocation, direction and tracking, and a "mesh" set | Backlog M-1 (two-node exchange) depends on E-1, sealed export, which waits on ratification and kernel hooks. `rf-correlate` already holds several receivers and times with bounds | Position estimation is arithmetic that can be written and tested on a host (row U-9): `os/rf/emitter-position` does it for arrival times, with a bound that holds or no answer. Exchange between nodes is not `os/rf` work |
| Protocol crates for home-automation stacks | Decoding a network's own traffic is reading two-party links | Occupancy and change only (H-4, H-5) |

## 8. What can be built now, and what waits for a receiver

Added to [`SPECTRUM_AWARE_BACKLOG.md`](SPECTRUM_AWARE_BACKLOG.md) as items U-1 to U-9.

| ID | Item | Needs | Serves |
|---|---|---|---|
| U-1 | A table of the bands in section 4, each with its source, as data the chain can label a span with | Nothing | Every row: a span "in the alarm slice 869.65 to 869.7 MHz" instead of a bare frequency |
| U-2 | A narrow-band operating point for the sub-GHz bands: thresholds for spans narrower than 1 MHz, and time on air against a slice's duty-cycle limit | Recordings to choose the thresholds on | V-1, H-3 |
| U-3 | A decoder for ship position broadcasts, with the plausibility checks of [J] | The message layout from a fetched source; its licence looked up | B-1, B-2 |
| U-4 | A decoder for aircraft position broadcasts on 1090 MHz | Same | A-1 |
| U-5 | A reader for a navigation module's own gain-control and carrier-to-noise reports, raising OP-11 and the OP-12 wording | The module's message layout from its maker; a kernel serial driver (kernel owner) for metal | V-5, V-6, B-3, A-4 |
| U-6 | Our network name on an address outside our own set | R0-3 | H-1 |
| U-7 | Presence of a separated-mode tag advertisement across a stated time, with no address kept | R0-1; counsel | V-7 |
| U-8 | Per-channel occupancy from the board's own 802.15.4 radio | Step R1 | H-4 |
| U-9 | Position of an emitter from several receivers' times and levels, with the bound it is good to | T-1 for metal; M-1 for more than one node | Section 5, last row |

What only a receiver can settle, in the order the first recordings should take them: whether a held sub-GHz
channel stands out from ordinary traffic in the band at all (V-1, H-3, and the false-alarm rate nobody has
published); the narrow-band thresholds (U-2); how wide a receiver must be to see a sweeping transmitter near
1575.42 MHz (V-5).

## Sources

Opened on 2026-12-27 unless marked. A paper is named by its authors and venue.

| Key | Source |
|---|---|
| A | Android developer documentation, "GNSS spoofing and jamming"; Kriezis, Chen, Akos, Lo and Walter, 2025, arXiv 2509.13600 |
| AS | ScioSense, AS3933 low-frequency receiver product page |
| B | Nordic Semiconductor, "Bluetooth 5's advertising extensions" (a maker's page; the core specification was not opened) |
| C | ETSI EN 302 637-2 (cooperative awareness messages) |
| C2 | Commission Implementing Decision (EU) 2020/1426, Article 3 (the Publications Office copy of the Official Journal text) |
| D | IETF Internet-Drafts `draft-ietf-dult-accessory-protocol-01` and `draft-ietf-dult-threat-model-04` |
| E1, E3, E5, E7 | CEPT ERC Recommendation 70-03, Annexes 1, 3, 5 and 7, <https://docdb.cept.org/download/4635> and the EFIS annex pages |
| F | Francillon, Danev and Capkun, "Relay attacks on passive keyless entry and start systems in modern cars", NDSS 2011 |
| G | Garcia, Oswald, Kasper and Pavlidès, "Lock it and still lose it", USENIX Security 2016 |
| H1 | Analog Devices reference-design documentation for the AD9361, AD9363 and AD9364 (the datasheets were not opened) |
| H2, H3 | AMD product pages for the Zynq-7000 and Zynq UltraScale+ families; that the 32-bit cores are Armv7-A rests on a search extract of the data sheet |
| I, I2, I3, I4 | United States 47 CFR 80.393, 80.1077 and 80.373, 80.1061, 80.375 (standing in for the ITU and IMO texts, which were not opened) |
| J | Winkel et al., 2026, arXiv 2602.16257; Park, Cho and Son, 2026, arXiv 2603.11055 |
| K | ETSI EN 300 175-2 section 4.1 (2001 edition) |
| L | LoRa Alliance RP002-1.0.3 section 2.4.2 |
| M | Mitch et al., "Signal characteristics of civil GPS jammers", ION GNSS 2011 |
| MS | Analog Devices, AD-FMCOMMS5-EBZ multi-chip synchronisation guide |
| N | ESA Navipedia signal plans for GPS, Galileo and BeiDou (the interface documents were not opened) |
| O | ANCOM press releases on the 2021 and 2022 auctions, the 2025 licence changes and the 2026 consultation on 26 GHz |
| P | 3GPP TS 38.104, Tables 5.1-1 and 5.2-1 |
| Q | NMEA, NMEA 2000 overview |
| R | Rouf et al., "Security and privacy vulnerabilities of in-car wireless networks: a tire pressure monitoring system case study", USENIX Security 2010 |
| S | NIST SP 800-153 section 3.3 |
| T | Connectivity Standards Alliance, Matter 1.0 announcement, 2022 |
| U | Car Connectivity Consortium, ultra-wideband spectrum position, 2025 revision 2 |
| V | FLARM frequently asked questions; EASA frequently asked question 141893. The format itself: EASA, ADS-L 4 SRD860, Issue 2 (2025) and Issue 1 (2022), read 2027-01-01 |
| W | EU Decisions 2022/179 and 2021/1067, read at a third-party mirror; the 5 and 6 GHz figures have no second source |
| X | EN 50131-5-3:2017, table of contents only (clause 4.6.4) |
| Y, Y2 | United States 14 CFR 91.225; 47 CFR 87.173 |
| Z | An IEEE 802.15.4b draft clause (the published standard is paywalled); Connectivity Standards Alliance and Thread Group pages |
