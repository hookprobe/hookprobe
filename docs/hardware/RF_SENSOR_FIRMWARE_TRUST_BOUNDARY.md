<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Ethernet RF sensor unit: firmware trust boundary

**Status:** proposal for review, 2026-12-24, first version of the documents that the operator's decision DEC-04
requires (see [`../architecture/adr-proposals/RATIFICATION_2026-12-24.md`](../architecture/adr-proposals/RATIFICATION_2026-12-24.md)).
**No sensor hardware exists.** Nothing here is validated on hardware; the only measurements are emulation and
tool results, marked as such in section 9.

## 1. What the firmware is, and is not

Permitted functions, a closed list from DEC-04:

| # | Function |
|---|---|
| 1 | Acquisition: configure the receiver and the FPGA from a fixed table, move samples |
| 2 | Filtering: fixed-function down-conversion, channelisation, decimation |
| 3 | Timestamping |
| 4 | Bounded buffering |
| 5 | Metadata extraction: per-band and per-burst measurements, decoding of public broadcast messages such as Remote ID |
| 6 | Authenticated telemetry to one enrolled heqk node |
| 7 | Watchdog supervision |
| 8 | Secure firmware update |

Not permitted: a second operating system; loading or running code that did not arrive in a signed firmware image;
scripting, plug-ins or a command shell; policy decisions; detection, correlation or alerting; any statement about
who or what a transmitter is; storage of observations beyond the bounded buffer; any transmission of RF energy.

Authority stays where DEC-04 puts it: heqk coordinates and verifies; HookProbe services detect, correlate, decide
policy and alert.

## 2. Zones and what crosses between them

| Zone | Trust | Contains |
|---|---|---|
| A. Antenna and receiver front end | Untrusted input | Anything on the air, including signals crafted to break a decoder |
| B. FPGA logic | Fixed function, measured | Bitstream covered by the firmware signature |
| C. Firmware on the unit's processor | Small trusted base **of the unit**, untrusted by heqk until enrolled and measured | The eight functions above |
| D. Ethernet link | Untrusted | Anything on the cable or switch |
| E. heqk ingest service (EL0) | Unprivileged | Parser and validator of sensor records |
| F. heqk kernel | Trusted | Secure channel, evidence-class writer, supervisor |

| Crossing | Rule |
|---|---|
| A to B | Analogue only. The FPGA takes no configuration from the signal |
| B to C | Fixed-size sample or measurement blocks into a fixed ring. The FPGA never writes outside that ring |
| C to D to F | One authenticated, encrypted channel per enrolled sensor (heqk's existing hybrid Noise channel). Nothing else is accepted from the unit |
| F to E | The kernel hands decrypted records to the EL0 ingest service; the service returns validated fields; the kernel writes the `Observed` record. The service cannot write evidence |
| F to C | A closed command list (section 5). No command carries code |

## 3. Threat model (version 0)

| ID | Threat | Mitigation | What remains |
|---|---|---|---|
| T1 | A crafted signal exploits a decoder in the firmware | Decoders in safe Rust, fixed-size buffers, fuzzing; decoders run with no access to keys where the processor has memory protection | A logic bug that produces false observations. heqk treats observations as evidence, never as commands |
| T2 | A compromised unit sends false observations | Every record names its sensor; rules need two independent supports for an assessment; heqk takes no policy, code or configuration from a sensor | One sensor can still raise provisional alerts until it is withdrawn |
| T3 | Someone on the network impersonates a sensor, or replays records | Mutual authentication with enrolled static keys; boot counter and sequence number; replay refused (condition OP-02) | Loss of availability |
| T4 | Someone on the network impersonates the heqk node to the unit | The unit pins its enrolled node's key; commands only inside the channel | Re-enrolment needs physical presence (to be designed) |
| T5 | Malicious or downgraded firmware | Signature verified on the unit before the image runs; version counter that only increases; two slots with fallback | Depends on the signing key's custody (section 4) |
| T6 | A modified bitstream adds an emission or a hidden channel | Bitstream inside the signed image; the board has no transmit path to drive (hardware rule, ADR 0099 D1) | Depends on the hardware rule being true on the built board |
| T7 | Physical access: debug port, flash readout, key extraction | Debug locked in production; keys in one-time-programmable storage or a secure element; tamper input reported (OP-10) | A capable attacker with the unit in hand. Enrolment can be revoked on heqk |
| T8 | Flooding heqk with records | Rate and size limits per sensor on heqk; fixed quota in the graph; refusal counters (ADR 0089 D5) | Dropped records, reported as OP-08 |
| T9 | The unit as a foothold into the LAN | The unit has no general IP stack services: no shell, no web server, no outbound connections except to its node | A firmware bug in the network code |
| T10 | False time | Time fields carry uncertainty and source; unsynchronised time is reported (OP-04); correlation rules take uncertainty into account | Wrong correlation inside the stated uncertainty |
| T11 | Supply-chain change to a component or the toolchain | Software bill of materials for firmware; reproducible build as a goal; FPGA toolchain choice recorded | Not addressed for silicon |

Out of scope for version 0: side channels on the cryptography, and emissions security of the unit itself.

## 4. Update-signature requirements

1. One signed image holds the firmware and the FPGA bitstream. Neither is accepted alone.
2. The signature scheme matches heqk's image signing: a classical and a post-quantum signature, both required
   (heqk uses Ed25519 with SLH-DSA-SHA2-128s). The time and stack that SLH-DSA verification needs are
   measured on an emulated core only (section 9). They must be measured on the unit's processor before the scheme is
   fixed.
3. The unit verifies the image itself, before execution, in an immutable first stage. heqk carries the image; heqk
   is not trusted to approve it.
4. A version counter that cannot decrease prevents downgrade.
5. Two slots. A new image runs on trial; it is kept only after it completes a handshake with its node and passes
   self-test, otherwise the unit returns to the previous slot.
6. The boot report sent to heqk states the image version and a measurement of what is running.
7. **Signing identity: not defined here.** Creating or changing a signing identity is a human decision
   (ADR 0084 D5). Proposed for discussion only: a sensor-firmware key separate from the heqk image key, so that
   one does not sign for the other.

## 5. Telemetry contract (version 0)

| Item | Proposal |
|---|---|
| Transport | UDP on the wired link, inside heqk's hybrid Noise channel; one channel per enrolled sensor |
| Direction of connection | The unit calls its node; the unit accepts nothing unsolicited |
| Record types, unit to node | Boot report, heartbeat, health, observation, update status |
| Command types, node to unit | Select a band plan by index into a table inside the signed image; select a gain mode; request self-test; offer an update image; restart; time synchronisation |
| Update image | Not fixed here. `os/rf/image-fetch` proposes: in a stream of its own, the unit asks for one block at a time and compares the hash with the offer; the first stage checks the signatures. Host tests and emulation only |
| Identification | Sensor key reference, boot counter, sequence number on every record |
| Time | Monotonic counter, wall-clock estimate, uncertainty, synchronisation source. A node without a date hands out its own monotonic clock, for one channel (ADR 0101 D6) |
| Size and rate limits | A maximum record size and a maximum rate per sensor, enforced on both sides; values to be set from bench measurements |
| Back-pressure | The unit drops the oldest observations when its buffer is full and reports how many (never blocks acquisition, never grows a buffer) |
| Heartbeat | Fixed period; silence beyond the limit is condition OP-01 |
| Versioning | A schema version in every record; heqk refuses a major version it does not know |
| Privacy | Raw samples are not a record type in version 0. Identifying fields of decoded broadcasts are hashed with a key on heqk unless the site has a documented legal basis |

Commands are bounded values or indexes. There is no command that writes memory, sets an arbitrary register or
supplies logic.

## 6. Memory and DMA constraints

On the unit:

| Constraint | Reason |
|---|---|
| No heap after start-up; every buffer has a fixed size known at build time | Bounded behaviour; no exhaustion over time |
| A measured stack bound with margin, checked by painting the stack | The handshake is the deepest path (section 9) |
| The FPGA-to-processor path writes only into one fixed ring; the processor's memory protection, where it has one, places keys and the update verifier outside anything a peripheral can reach | A logic fault must not reach keys |
| The Ethernet controller's transfer descriptors are static and point only into fixed packet buffers | Same |
| Decoders read from the ring by copy into fixed buffers; lengths come from the firmware, never from the signal | T1 |
| `unsafe` Rust only in named driver modules, each with its invariant written down | Review surface |

On heqk: the sensor adds **no** DMA device and no privileged driver. Records arrive as Ethernet frames through
the existing network driver, are decrypted by the existing channel code, and are parsed in an EL0 service with a
fixed memory budget in the supervisor table. This is the main reason the Ethernet unit was preferred to a card.

## 7. Recovery behaviour

| Failure | On the unit | On heqk |
|---|---|---|
| Firmware hang | Watchdog restart; reason in the next boot report | OP-14 |
| Link or node lost | Keep acquiring into the bounded buffer, drop oldest, retry the handshake with back-off | OP-01; RF capability shown as degraded; nothing else changes |
| Channel authentication fails | Stop sending; retry the handshake | OP-02; records refused |
| Buffer overrun | Drop oldest, count | OP-08 |
| Over-temperature | Reduce duty or stop acquisition, keep telemetry | OP-06 |
| Clock reference lost | Continue with free-running time and growing uncertainty | OP-04 |
| FPGA configuration fault | Reload from the signed image; if it fails again, stay in a telemetry-only state | OP-09 |
| Update fails verification or trial | Stay on or return to the previous slot | Update status record; OP-03 if the running measurement is unexpected |
| Ingest service on heqk crashes | Unit unaffected | Supervisor restarts it; exhausted restarts degrade the RF capability only. No sensor fault may restart the gateway |

**Emulated so far** (2027-01-02, `unit-firmware`): the first two rows, except that the emulated board has no watchdog that
restarts it and the program starts itself again. On the third row the skeleton does **not** do what the table says: a datagram
that fails authentication is counted and the channel is kept, because anybody on the wire can send one, and closing on it
would let one forged datagram silence the unit. A node that really lost the channel shows as silence, which does close it.
Proposed wording for the unit's side of that row: "Count it and keep the channel; nothing authentic for a set time closes
the channel and the handshake is retried". For the operator to accept or refuse.

The unit never reboots or reconfigures heqk, and a failed sensor never stops packet forwarding.

## 8. Physical hardware validation still required

DEC-04 makes the exception conditional on physical validation. None exists. Before the unit may be described as
validated, these need results on real hardware, each kept as evidence with the build identifier:

| Area | To be shown |
|---|---|
| Receive-only | No transmit path populated; conducted and radiated emissions of the unit within limits, measured in a laboratory |
| Boot and update | Refusal of an unsigned image, a wrongly signed image and an older version; fallback after a failed trial; power loss during update |
| Memory | Stack high-water mark and buffer bounds on the real processor under worst-case load |
| Telemetry | Record loss and latency at maximum rate; behaviour under link loss and flooding |
| Time | Measured timestamp error and stated uncertainty against a reference |
| Recovery | Each row of section 7 provoked on the bench |
| Decoders | Fuzzing on the host, then replay of recorded signals through a cable into the real receiver |
| Thermal and power | Steady-state temperature and consumption |
| Debug lock | Debug access refused on a production-configured unit |

Emulation and static analysis may support these and never replace them (ADR 0084 D5).

## 9. What has been measured so far (emulation and tools only)

From [`RF_RECEIVER_FPGA_EXPANSION.md`](RF_RECEIVER_FPGA_EXPANSION.md), section 5: heqk's handshake code built
for a 32-bit RISC-V core with multiply needs about 175 KiB of code and 17.4 million instructions per handshake,
with about 88 KiB of stack, in QEMU. Without a hardware multiplier it needs over 20 times more instructions. These
are not hardware results.

The unit's side alone, as a whole program on an emulated Cortex-A9 (2027-01-02): 171 KiB of code and constants, 32 KiB of
fixed state, 73 KiB of stack while running and 107 KiB while starting, and 13.3 million instructions for a handshake. The
table and its limits are in the same section.

heqk's signature check on that core: 20 to 22 million instructions and 24 KiB of stack for SLH-DSA-SHA2-128s, 1.8 million
for Ed25519, in the small build. Hashing an image costs more than that from about 330 KiB on. Same section.

A skeleton of the first stage (requirements 2 to 5 of section 4) chose the right image in seventeen scenes on that core, with
TEST keys: changed images and rollbacks refused, a failed trial returned, recovery when nothing else may start. It runs no
image, and neither its immutability nor the place of the version counter exists: those are properties of a board.

## 10. Status of DEC-04's conditions

| Condition | Status |
|---|---|
| Documented threat model | Version 0, this document, unreviewed |
| Memory and DMA constraints | Stated; no heap, and a stack figure from emulation; not measured on hardware |
| Update-signature requirements | Stated; signing identity undecided; a first stage with TEST keys and the cost of the check tried in emulation only |
| Telemetry contract | Version 0; limits unset |
| Recovery behaviour | Stated; hang, lost node, forged datagrams and the choice of an image tried in emulation; otherwise untested |
| Physical hardware validation | **Not done. No hardware.** |

## 11. Open decisions

1. Which processor runs the firmware (a soft core in the FPGA, a hard core in an FPGA system-on-chip, or a
   separate microcontroller). It decides whether memory protection exists.
2. Signing identity for sensor firmware, and where its private key is kept.
3. How a sensor is enrolled and re-enrolled (physical presence, a one-time code, or the owner's key).
4. Whether SLH-DSA verification on the unit is affordable; if not, what the operator accepts instead. In emulation it is
   (section 9); the chosen processor has to confirm it.
