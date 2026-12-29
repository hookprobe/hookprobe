<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Design audit: streaming the event database over HTP, the relay and the mesh (2026-12-29)

**For:** the operator, the Conductor (HSDE), HomePods (kernel). **By:** K-NIR, at the operator's request.

**What this is.** The database (HSDE) is a proposal with no code (#1815, 2026-12-29). So this is a threat model of the
design, checked against what exists: the HTP v2 specification, `htp-wire`, the kernel's HTP node and export code, and
ADRs 0004, 0066, 0083 and 0093. **Nothing was run, and no attack was tried.** Each finding says whether it was read in
code or follows from the design.

## The three ways out of the device

| Way | State today | Verdict |
|---|---|---|
| 1. Device to its own control plane, a node stream inside the one HTP v2 session | Built for detections (`0x10`, `0x11`, `0x12`) | Usable, after findings 1, 2 and 4 |
| 2. The same, through a mesh relay | Specified, not built | Usable: the relay holds no key. Finding 5 applies |
| 3. Device to device, and DSM (agreement among many devices) | Not built. ADR 0004 calls V1's signatures unsound | **Not for events.** Finding 3 |

## Findings

| # | Finding | Weight | Basis |
|---|---|---|---|
| 1 | **Today's live export sends internal addresses off the device.** `export_src` returns the source unchanged for the IPv4 rules, and its self-test expects that. ADR 0066 named it on 2026-11-17; it is open | High | Code: `os/kernel/kernel/src/export.rs`, `export_src` |
| 2 | **HSDE would hold who visited what, by device.** Detections name an attacker; these events name the household. A stream of them is the home's browsing history leaving the home | High | Design |
| 3 | **DSM and device-to-device mesh replicate; they do not keep secrets.** Every peer that votes can read. Anyone can set up a hundred devices (ADR 0093 refused other homes as witnesses for that reason). A peer can also send false events | High | Design; ADR 0004, ADR 0093 |
| 4 | **The session ends at the control plane, which reads everything.** With an MSSP that is the provider, not the customer. Files in storage are sealed by the app first (ADR 0076); events are not | High | Spec sections 6 and 11 |
| 5 | **Size and timing tell the story.** The stream type is hidden inside the record, which is good. But a stream sent as events happen shows a watcher, or the relay, when the home is awake | Medium | Spec sections 5, 6, 9 |
| 6 | **A flood on the LAN can push out history.** One port scan made 26,800 graph events in a minute on the recording. If the queue drops what was not yet sent, an attacker scans to erase the hour before | Medium | Measured: `knir-graph-refill-results-2026-12-29.json` |
| 7 | **Questions from outside are a remote read of the home.** A query language over the wire adds injection and queries that cost too much. One stolen operator login then reads every home | Medium | Design |
| 8 | **A taken-over database server must not be able to send.** If HSDE holds the session key or builds the frames, one fault in a parser sends everything out | Medium | Design; ADR 0066 D5 is the pattern |
| 9 | **What was sent cannot be called back.** "Forget this device" and the 30-day deletion rule (factory session, #1815) end at the device's edge unless the receiver obeys too | Medium | Design |
| 10 | **The handshake has had no outside review.** The specification requires one before release (section 12, item 6). Any new stream rests on it | Medium | Spec |
| 11 | Device signatures are Ed25519 and P-256, not post-quantum. The key agreement is (ML-KEM-768 with X25519), so recorded traffic stays closed. A forged device needs a quantum computer at that moment | Low | Spec section 2 |

**What holds today** (read in code): a user device that sends a node stream loses its session (`htpnode.rs`); a record
of one stream cannot be opened as another; replay is refused; the relay never holds a session key; a standalone device
has no session and sends nothing.

## What I recommend

1. **Fix finding 1 first.** It is a fault of today and small: `export.rs` only.
2. **Three classes of data, decided by the codec and not by a setting:**
   - *Leaves by default when enrolled:* detections and day totals. No names, no internal addresses, no device addresses.
   - *Leaves only when the owner turns it on, per kind:* single events, sealed to a key the owner holds, so the
     carrying server cannot read them.
   - *Never leaves:* the one-year record of who did what, keys, the owner's labels as text.

   The record type has no field for what must not leave, and the reader refuses it too (ADR 0066 D3).
3. **No events over device-to-device mesh or DSM.** If the fleet is to share anything, it is signed indicators (an
   attacker's address or name), and that needs its own ADR. Nothing a peer says may enforce (ADR 0023).
4. **One new node stream, built like the evidence stream:** numbered without gaps, losses reported, acknowledged, the
   device asks and nobody pushes. Fixed frame size and fixed times, so size and timing say little.
5. **The kernel seals and sends; HSDE only fills a buffer.** The codec of point 2 runs in the kernel, after HSDE.
6. **No query language over the wire.** A short fixed list of questions, each with a cost limit. Off by default. Every
   question from outside is written to the record of who did what, and the owner sees it.
7. **A flood drops the flood.** Quota per device, as the graph has; what is unsent is kept before what is new; every
   loss is counted and sent as a count.
8. **Deletion is part of the format:** one key per device or person, so forgetting is destroying a key, on both ends.
9. **Before release:** every new parser fuzzed, and the outside review of the handshake done.

## Finding 6 measured on the first code of HSDE (2026-12-29, later the same day)

`hsde-store::intake` is on `main` now: a lane for each kind of event, none for each device. We sent the 20-day recording (886,290
events, 30 devices) through it, as recorded and with one device that scans for an hour, at 6 hours of day 16. Lanes of 1,024; the
disk is a **model**: 27 blocks and one page for 50 events a save, 4 ms each. Tool: `tools/neuro-research/bench/hsdedoor/hsdedoor.rs`.

| Scan, connections a second | Events of the others lost | Pages written in the hour | That is so many days of the home |
|---|---|---|---|
| none | 0 | 65 | |
| 100 | 0 | 7,747 | 4.7 |
| **400: what heqk lets one device open over IPv4/TCP** | 0 | 30,944 | **19** |
| 1,000 | 0 | 77,352 | 47 |
| 5,000 | 10 % | 260,524 | 158 |
| 10,000 | 22 % | 260,524 | 158 |
| **any of these, at most 256 places of a lane for one device** | **0** | **363** | 0.2 |

- **The door holds up to 3,000 a second. The disk does not:** in a ring of fixed size, one hour of scanning at 1,000 a second pushes
  out what the home did in 47 days, and writes about 1.1 GB. A year of history is gone in under 8 hours. This is an estimate from pages,
  for the temporary layout.
- **A limit for each device closes both.** On the recording as it was, 256 places cost the other devices 2,289 events (0.26 %), all from
  phones and computers, none from a camera, plug or sensor. The scanner in the recording (a laptop's port scan) lost 69,567.
- **It is not the whole answer.** A device that scans all day still writes about 5 times what the home does. What a device brings above its limit
  should become one line "many addresses" with a count, as K-NIR does, and the ring needs a share for each device.
- **How much of this passes heqk today** (the kernel session's answer from the code, 2026-12-29, not measured): over IPv4/TCP at most 400 new
  connections a second for each device (rule 114). **At that rate a year of history lasts about 20 hours.** UDP to the internet is limited from
  12,000 packets a second only (rule 132), and **for IPv6 there is no such limit at all.** So the limit at the door is needed.
- **Not shown:** the real time of a save on a CM5, and scans by several devices.

**Built, and measured again the same day.** The Conductor's limit is on `main` (`Intake::SHARE`, a quarter of a lane, 256 of 1,024). Same recording, same model
of the disk, a scan at 400, 1,000 and 10,000 a second:

- **Events of the others lost during the scan: 0.** The scan writes about 300 pages an hour at each of the three rates, 0.2 days of the home in place of 19 to 158.
- **What is left out is named and counted right:** in `hsdeask.rs` (lanes of 4,096) all 65,466 events above the share belong to the laptop that scans, an answer
  says how many are missing, and 40 of 40 questions equal a plain map of what was kept.
- **Still open:** a share of the ring for each device, for one that scans all day.

## Not covered

Of HSDE only the way in and the saving of the newest events exist; the audit above was written before them. The relay and the app are not built. Nothing here was tested on a device or in QEMU.
The legal side (household members, staff in a company) needs counsel, not an engineer.
