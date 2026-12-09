# 98: Kernel rule 135's benign peak on a second site (UNSW IoT homes, dev half), 2026-12-09

**Asked by:** HomePods, via the Conductor (issue #1815). Rule 135 is merged in #2203, observe-only. Its open item
(`docs/design/heqk-rule135-victim-flood.md`, "Open") is that one home LAN is the whole benign evidence for the
500 frames/s level. **Operator go for this measurement:** 2026-12-09, in the Neuro session: "Yes, measure it".

**What this is:** a measurement on development data that this project has used before, not a held-out look. No rule
or threshold was changed, and none is proposed from it. `os/kernel/**` was read only.

## 1. Method (fixed before the run)

**Rule 135, as designed.** Per LAN host and per second, the rule counts frames sent to the host that are outside
every conversation the host spoke in during the last 30 s. A host send marks two things:
- **the flow** (peer, protocol, host port, peer port): any send that is not a reaction;
- **the pair** (peer, protocol): only what the host initiates. That means a TCP SYN without ACK, a UDP send, or an
  ICMP echo request.

A reaction (TCP RST, any ICMP except an echo request) marks nothing. The rule fires above 500 frames/s for 3
consecutive seconds.

**Two readings, both reported:**
- **kernel:** a frame is outside if it matches neither the flow nor the pair, as the design text says;
- **rm8:** `tools/detbench/rm8-measure.py`'s literal check. It uses the flow key if the frame has ports, else the
  pair key, so it counts at least as many frames as outside. HomePods' 209/s comes from this tool.

**Data.** UNSW IoT traffic: 27 device captures, each filtered to one device's MAC.
- **Host:** the device, keyed by its MAC.
- **Frames:** only those before each device's cut day, the dev half used by docs 61–97. The held-out halves were not
  read for this.

**Script:** `tools/neuro-research/lab/r135_unsw.py`, SHA-256 `79593e923a787d7a…`. It reads frames with
`unsw_to_d1.packets`, SHA-256 `aedf7aeec8406300…`.

**Synthetic check before the run**, on a capture built in scratch. Both readings gave the expected result:

| Synthetic traffic | Expected | Result |
|---|---|---|
| A UDP conversation with 600 replies/s for 4 s | inside | 0 outside |
| An ICMP flood at 600/s from a peer never spoken to | one trip at 500/s, 3 s | 1 trip |
| An echo flood the host answers with echo replies (reactions mark nothing) | one trip | 1 trip |
| 400/s outside | no trip | no trip |
| Frames after the cut day | ignored | ignored |

## 2. Result

Run on 2026-12-09 at 02:04 on the Mac (never fortress001). Aggregates are in [`data/r135/`](data/r135/); device
names are kept, MAC suffixes removed.

**All 27 files were read to the end.** An independent block count on the largest dev capture equals the script's
frame count: 23,497,598 records, ending at the file's last byte.

| | |
|---|---|
| Devices | 27 |
| Frames read | 95,543,405, of which 43,337,531 were after the cut and skipped |
| IPv4 frames before the cut: to a device / from a device | 21,640,412 / 25,851,762 |
| Device-seconds with frames to the device | 10,013,074 (about 116 device-days of active seconds) |
| **Peak frames/s outside a conversation, one device (kernel reading)** | **25** (a camera) |
| Peak, rm8 reading | 36 (the same camera) |
| Trips at > 50, 100, 200 or 500/s, for 1 s or 3 s, either reading | **0** |
| Peak of all frames to one device in one second (for scale) | 1,881 |

**Highest per-device peaks** (kernel / rm8, frames/s outside a conversation):

| Device | kernel | rm8 |
|---|---|---|
| Samsung camera | 25 | 36 |
| HP printer | 19 | 23 |
| Belkin Wemo switch | 14 | 27 |
| Belkin Wemo motion sensor | 12 | 22 |
| Philips Hue | 11 | 11 |

Every other device peaked at 10/s or below.

## 3. Reading

- **On this second site, the benign peak is 25/s (36/s under rm8's stricter reading), 20× below rule 135's 500/s.**
  Nothing tripped even at 50/s for 1 s.
- **It supports 500/s; it does not tighten it.** HomePods' home peak was 209/s, and that came from the router's own
  address. This site has no router host in the data (§4), so it is the lower of the two. A lower threshold should not
  be set from it.
- **Both readings agree at every threshold.** The rm8 tool's stricter check raised peaks on some devices (the
  Wemo switch, 14 → 27) but changed no trip count.

## 4. Limits

- **IoT devices only.** There are no laptops, phones or servers, and no router or gateway host. Those are the hosts
  most likely to receive unsolicited traffic (HomePods' peak was the router).
- **One lab, 2016.** One network, its own traffic mix.
- **Per-device captures.** Frames are attributed by MAC; a device that changed IP is still one host.
- **Dev data.** Used by docs 61–97, never held out. This is a benign-rate measurement, not a detection test.
- **Not measured:** a busy many-host LAN. The design's other open item still stands.

## 5. What follows

- **For HomePods:** the 500/s, 3 s level stands, with a second site's benign peak at 25–36/s and 0 trips.
- **No rule change.**
- **The doc 94 rerun on sealed CICIoT2023** (R-M7, R-M8 / rule 135, R-M9) still needs its own pre-registration and
  the operator's go.
