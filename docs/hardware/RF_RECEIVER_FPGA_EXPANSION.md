<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Receive-only RF receiver and FPGA expansion

**Status:** proposal for review, 2026-12-24. Nothing here is decided. Baseline: `main` at `dbe43b8`.
Proof levels P0 to P4 are defined in [`HARDWARE_CAPABILITY_ASSESSMENT.md`](HARDWARE_CAPABILITY_ASSESSMENT.md).

**Boundary.** Everything here is receive-only. No jamming, no interference generation, no interception of
communications content, no cellular subscriber or equipment identity collection, no profiling of persons. An
active RF programme would be a separate, government-authorised effort with its own legal and safety case, and is
not prepared for by anything below.

"Receive-only" describes the **sensing subsystem**. The appliance itself contains licensed transmitters (Wi-Fi,
Bluetooth, and on the HookProbe board 5G and Thread), so the product as a whole must not be described as
non-emitting.

## 1. Three steps, each smaller than the next

| Step | What | New hardware | Platform |
|---|---|---|---|
| R0 | Sense with the radios already present: Bluetooth advertising, Wi-Fi scan results | None | CM5 now |
| R1 | Repurpose the 802.15.4 / Bluetooth LE radio already in the HookProbe board design as a receive-only sensor | None on the board | HookProbe board, after it exists |
| R2 | A separate wideband receiver with an FPGA, attached by Ethernet ("RF Scout") | A new unit, not a new motherboard | Any platform with a working Ethernet port; CM5 first |

R0 is detailed in the assessment (section 5). The rest of this document is about R2, and why it is not a card.

## 2. Where the FPGA should be

| Option | Finding | Verdict |
|---|---|---|
| Inside an existing programmable subsystem | Neither board has an FPGA or CPLD. The ESP32-H2 is a microcontroller; the NPU is not programmable logic | Not available |
| M.2 card in slot J2 of the HookProbe board | The only candidate slot: PCIe Gen3 ×1, about 10 W, 3.3 V rail shared with the NVMe drive. Costs the AI accelerator. Sits beside the board's own 5G and Wi-Fi 7 transmitters. Needs a PCIe root-complex driver that does not exist, a new DMA driver, and the RK3588 port (gates H1, H2). Not possible on the CM5 at all (its one lane feeds the LAN port) | Possible later; not first |
| External FPGA over USB | heqk has no USB host stack | Rejected for now |
| **External unit over Ethernet** | No new bus driver and no new DMA device in heqk; works on the CM5 today; places the antenna away from the appliance's transmitters; fault-isolated by construction | **Recommended** |

The owner chose the Ethernet unit on 2026-12-24, and chose bare-metal firmware (not heqk) for the unit's own
processor in the first prototype. Both are recorded in ADR 0099, which the
operator approved on 2027-01-02.

On 2026-12-27 the owner decided that heqk itself is also to be tried on the unit's processor, on a board with
processor cores beside its logic (ADR 0099 D4a, backlog B-4). The Ethernet boundary, the receive-only
rule and everything in section 3 below hold either way; what changes if the trial succeeds is that the unit is
one more heqk platform and not a second firmware base. Section 5.1's figures were measured for the bare-metal
path and say nothing about heqk on such a board.

## 3. Definition of the Ethernet-attached unit

| Topic | Definition | Status |
|---|---|---|
| Hardware interface | One Ethernet port to the appliance. Records travel inside the existing post-quantum secure channel (`htp-noise`) | Channel is P2 in heqk; measured on a bare 32-bit core below |
| DMA architecture | In the unit: receiver → FPGA → a fixed ring the firmware drains. In heqk: none added; frames arrive through the Ethernet driver that already exists | Proposed |
| Buffer ownership | FPGA owns sample buffers; firmware owns the record ring; heqk's ingest service owns a fixed ring of received records. Nothing is shared across the cable but authenticated records | Proposed |
| Data throughput | Features and events only. Gigabit Ethernet could carry about 25 million 16-bit I/Q samples per second raw, so raw capture exists only as a bounded, off-by-default diagnostic | Arithmetic, not a measurement |
| Clock synchronisation | The unit timestamps at its sample clock. Transfer to the appliance needs a time service heqk does not have (SNTP only today). The CM5's Ethernet controller exposes hardware timestamp fields (`gem.rs:142`); the HookProbe board wires no 1588 or PPS pin | Gap; ADR draft `evidence-time` |
| Timestamping | Every record carries sensor time, wall-clock estimate, uncertainty and synchronisation source | Proposed |
| Calibration | Per-unit record: front-end identity, gain table, temperature, calibration date; referenced by every record | Proposed |
| Power | 802.3at PoE at the unit (25.5 W). Neither board can source PoE, so an injector or PoE switch is required | Constraint |
| Thermal | Unknown until a receiver and FPGA are chosen and measured | Open |
| FPGA firmware signing | Bitstream and firmware signed with the same hybrid scheme as heqk images or a dedicated key (open decision); the unit reports their measurement at enrolment; a recovery image is kept | Proposed |
| Driver architecture | One EL0 ingest service: terminates the channel, checks signature, sequence and replay, quarantines malformed records, aggregates, and writes to the evidence graph. No kernel driver | Proposed |
| Failure isolation | A dead or hostile unit can at worst fill its own quota. The ingest service is not critical in the supervisor table; its failure removes the capability and nothing else | Proposed; to be proven by fault injection |

## 4. Receiver and FPGA candidates

Figures are second-hand (search summaries of maker and distributor pages on 2026-12-24); no datasheet was opened.

| Receiver | Receive-only | Range | Max bandwidth | Link to FPGA |
|---|---|---|---|---|
| ADI ADRV9008-1 | Yes | 75 MHz to 6 GHz | 200 MHz | JESD204B, up to 12.288 Gbit/s per lane |
| ADI ADRV9006 | **Sources conflict**; settle in the datasheet | 30 MHz to 6 GHz | 40 MHz | LVDS or CMOS |
| ADI AD9364 / AD9361 | No (transceivers; usable only with the transmit side unconnected, if counsel accepts that as receive-only by design) | 70 MHz to 6 GHz | 56 MHz | LVDS or CMOS |

| FPGA | Logic | Fast serial | Processor | Open toolchain |
|---|---|---|---|---|
| Lattice ECP5-5G (85F) | About 84,000 LUTs | 4 × 5 Gbit/s | Soft core | Yes |
| Cologne Chip GateMate CCGM1A1 | 20,480 cells | 1 × 5 Gbit/s | Soft core | Yes; made in Dresden |
| Lattice CertusPro-NX (100) | About 96,000 | Up to 8 × 10.3 Gbit/s | Soft core | Early |
| Microchip PolarFire SoC (250T) | 250,000 | 4 × 12.7 Gbit/s | Five RISC-V cores | No |
| AMD Zynq UltraScale+ | Not checked | Yes | 64-bit Arm | No |

Checked on 2026-12-27 at the maker's reference-design pages (datasheets still not opened): AD9361 70 MHz to
6.0 GHz, 200 kHz to 56 MHz, two receive and two transmit channels; AD9364 the same with one of each; AD9363
325 MHz to 3.8 GHz and 20 MHz, which would lose the 5.8 GHz band. The ADRV9008-1 row is still second-hand: its
maker's site could not be reached. The Zynq UltraScale+ family's application cores are 64-bit Cortex-A53; the
older Zynq-7000 family's are 32-bit Cortex-A9, a different architecture from heqk's. Aligning two chips of the
AD9361 family aligns their sample clocks, not the phase of their radio oscillators.

Two architectures go to the bench: **A**, an LVDS receiver with an open-toolchain FPGA; **B**, the ADRV9008-1 with
a larger FPGA that has hard processor cores.

## 5. First measurements (2026-12-24)

These were run on a development machine. **They are emulation and tool results, not hardware measurements**, and
they do not count as physical validation of anything.

### 5.1 Firmware fit: the secure channel on a bare 32-bit processor

Method: `os/kernel/htp-noise` (features `noise`, `test-seeds`) built without an operating system and without
`alloc`, linked into a minimal program that runs one full handshake between its own initiator and responder and
seals and opens one 256-byte record. Run under QEMU 11.1.4 (`virt`, `-icount shift=0`), counting retired
instructions. The handshake completed and both sides derived the same transcript hash in every run.

| Target | Optimisation | Code size (both roles + test vectors) | Sensor-side handshake (two steps) | Seal one 256-byte record | Peak stack |
|---|---|---|---|---|---|
| RV32IMAC | size (`z`) | 175 KiB | 17.4 M instructions | 36,855 | 88 KiB |
| RV32IMAC | speed (`2`) | 1,266 KiB | 13.5 M instructions | 20,336 | 83 KiB |
| RV32I (no multiplier) | `s` | 1,690 KiB | 375 M instructions | 232,987 | 83 KiB |
| Arm Cortex-M4 class (`thumbv7em`) | `s` | 444 KiB | not run | not run | not run |

Reading:

- **It fits.** The post-quantum channel runs unchanged on a small 32-bit core with about 175 KiB of code and
  under 100 KiB of stack. That answers the open question of whether a soft core or microcontroller can carry it.
- **A hardware multiplier is required.** Without one the handshake costs over 20 times more instructions.
- Instruction counts are not seconds. As an illustration only: at 50 MHz and two cycles per instruction, 17.4 M
  instructions is about 0.7 s. Real timing needs a real core.
- The size-optimised build is seven times smaller for about 30 % more instructions. The large builds are
  dominated by inlined Ed25519 code.
- Not measured: per-record signing, entropy generation on the unit, and side-channel behaviour.

**The unit's side alone, as a whole program (2027-01-02, emulation only).** The firmware skeleton
[`unit-firmware`](../../tools/build/htp-probe/unit-firmware/README.md) on QEMU 11.1.4's `xilinx-zynq-a9` (one Cortex-A9,
`-icount shift=0`), against a node on the host. It holds the initiator only, and with it the telemetry, the clock, the link
supervision, a buffer of 64 observations and the bench's own prints. That core was taken because QEMU has the machine;
**no processor is chosen.**

| Optimisation | Code | Constants | Fixed state | First message | Check of the answer | Seal one 256-byte record | Peak stack, start-up | Peak stack, running |
|---|---|---|---|---|---|---|---|---|
| size (`z`) | 128 KiB | 43 KiB | 32 KiB | 9.0 M instructions | 4.3 M | 35,120 | 107 KiB | 73 KiB |
| `s` | 227 KiB | 38 KiB | 32 KiB | 7.2 M | 3.5 M | 20,060 | 107 KiB | 72 KiB |
| speed (`2`) | 267 KiB | 36 KiB | 32 KiB | 6.3 M | 2.9 M | 17,690 | 84 KiB | 84 KiB |

- A handshake costs the unit 13.3 M instructions in the small build, in two pieces. Nothing else runs during either, so the
  receiver's ring has to hold for the longer one.
- The start-up peak is the 30 KiB of state being built on the stack before it goes to its fixed place. It is no property of
  the cryptography, and building the state in place would avoid it.
- The timer counts tens of instructions, and a figure includes reading it twice. The stack figures are from painting it.

**heqk's hybrid signature check on the same emulated core (2027-01-02, emulation only).** The libraries, the signed message
and the context of `boot_abi::verify`, on four made-up images signed with TEST keys whose private halves were not kept
(`unit-firmware/bench-sign.sh`). Each genuine pair was taken, and the signatures of one image on another were refused.

| Optimisation | SLH-DSA-SHA2-128s, one check | Its stack | Ed25519, one check | Its stack | SHA-256 over 64 KiB |
|---|---|---|---|---|---|
| size (`z`) | 20.0 to 22.1 M instructions | 24 KiB | 1.8 M | 8.4 KiB | 4.1 M |
| `s` | 16.7 to 18.5 M | 19 KiB | 1.5 M | 5.7 KiB | 3.9 M |
| speed (`2`) | 12.0 to 13.3 M | 19 KiB | 1.5 M | 6.1 KiB | 3.8 M |

- **SLH-DSA is not what a 32-bit core of this class cannot afford.** In the small build a check costs about 1.6 times the
  unit's side of a handshake and a third of its stack, once at each start and each update. As an illustration only, with
  the assumption used above (50 MHz, two cycles per instruction): 22 M instructions are about 0.9 s.
- **Hashing the image costs more than checking it** once the image is larger than about 330 KiB (63 instructions a byte in
  the small build). One MiB is about 66 M instructions. A bitstream is part of the signed image, so its size matters more
  for the start-up time than the choice of signature.
- In the small build SLH-DSA adds about 11 KiB of code and a signature is 7,856 bytes. Ed25519 adds 67 KiB, part of which the
  channel's own Ed25519 would share; how much was not measured.
- The cost of an SLH-DSA check varies with the message: the range is over eight checks, four of them refusals, and is not
  a bound.
- **A start checks one image, not two.** The first stage's skeleton (`unit-firmware/src/first.rs`, small build) asks about the
  second slot only when the first may not start. A normal start is 21.8 M instructions; checking both slots every time, as it
  did at first, was 44.7 M. Images here are 100 bytes, so this is without the hashing, of which the same share is saved. A
  start after a refused image still checks both. 28 KiB of stack; 129 KiB of code and constants, 31 KiB of that the
  signed test values.
- **With updates built in the firmware is half as large again.** Small build of `unit-firmware`: 173 KiB of code and constants
  without, 263 KiB with the fetch, the first stage and both verifiers, 31 KiB of that the signed test values. The stack does
  not grow (74 KiB running, 107 KiB at start-up): the handshake stays the deepest path. In one program, as here; a first
  stage in its own immutable memory would carry the verifiers and not the channel.
- Not measured: any real core, reading the image from flash, a RISC-V core, and a hash unit in hardware.

### 5.2 Logic fit: a representative receive channel

Method: one channel = numerically controlled oscillator, complex mixer, four-stage decimating filter and a power
detector with threshold trigger, for 12-bit I/Q input. This is a sizing model written for this test, **not a
product design and not verified by simulation**. Synthesised with Yosys 0.72 and placed and routed with nextpnr.

| Device | Channels | Logic used | Multipliers | Block RAM | Timing after routing |
|---|---|---|---|---|---|
| ECP5-5G 85F | 8 | 9,581 of 83,640 LUTs (11 %); 12,338 flip-flops (14 %) | 48 of 156 (30 %) | 8 of 208 | 139 MHz |
| GateMate CCGM1A1 | 1 | 3,918 of 40,960 logic halves (9 %) | built from logic | 1 of 64 halves | 48 MHz |
| GateMate CCGM1A1 | 8 | 30,802 of 40,960 logic halves (75 %) after placement | built from logic | 8 of 64 halves | **No result**: the router (WebAssembly build of nextpnr) crashed after 40 iterations with one net still unrouted |

Reading:

- **ECP5-5G has ample room**: eight channels use about a tenth of the device and run at 139 MHz, above the
  61.44 MHz sample rate of the LVDS receivers. It does not reach 245.76 MHz, the sample rate of the wide receiver's
  default profile, without pipelining work.
- **GateMate is marginal**: a single channel reached 48 MHz, below 61.44 MHz, with no timing effort, and eight
  channels fill three quarters of the device with routing unproven. It has no hard multipliers, so each channel is
  expensive. It remains a stretch goal, not a baseline.
- Hardware multipliers, not logic, are the scarce resource on the ECP5: 30 % for eight channels.

The test sources are kept outside this repository for now; they can be added under `tools/` if wanted.

## 6. Performance requirements still to be measured on hardware

No number is proposed for any of these; each needs a bench measurement on a chosen receiver.

| Requirement | Test |
|---|---|
| Noise figure and sensitivity per band | Conducted, signal generator and noise source |
| Behaviour beside a strong signal (the appliance's own radios) | Two-tone and blocker test |
| Spurious and image responses | Swept generator |
| Leakage from the receiver's oscillator at the antenna port | Spectrum analyser; evidence for the receive-only claim |
| Sample loss under sustained load | Counter pattern through the FPGA |
| Timestamp repeatability | Against a pulse-per-second reference |
| Power and temperature at steady load | PoE meter, thermocouples |

All bench work is conducted over cable with transmit ports terminated; no antenna is fitted to any
transmit-capable evaluation board.

## 7. Open decisions

| Decision | Owner |
|---|---|
| Which bands must be covered | Drafted 2026-12-27 for the owner's review: [`PERIMETER_USE_CASE_MATRIX.md`](../roadmap/PERIMETER_USE_CASE_MATRIX.md) section 4. Nothing in its first tier lies outside 70 MHz to 6 GHz |
| Whether a transceiver chip with its transmit side unconnected counts as receive-only by design | Counsel |
| ~~Purpose of slot J2 on the HookProbe board~~ | **Decided 2026-12-24 (DEC-03): AI acceleration; RF uses its own path** |
| Which processor runs the unit's firmware | Operator; see [`RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`](RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md) |
| Key used to sign unit firmware and bitstreams | Operator and security role |
| Export classification of a 6 GHz, 200 MHz receiver | Dual-use review |
