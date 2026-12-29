<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Two hardware models, one software: business and military

**Status:** proposal for review, 2026-12-24. One line is decided, by the operator on 2026-12-24: `heqk-only` is
addressed to both military and business customers, and **the difference is in the hardware**
([`../architecture/adr-proposals/RATIFICATION_2026-12-24.md`](../architecture/adr-proposals/RATIFICATION_2026-12-24.md),
section 3). Everything else here is a proposal. **Neither model exists as hardware**: the only platform proven on
metal is the CM5 on a Waveshare carrier, and the HookProbe board (rev A) is an unrouted design
([`HARDWARE_CAPABILITY_ASSESSMENT.md`](HARDWARE_CAPABILITY_ASSESSMENT.md)).

## 1. What is the same on both models

| Item | Rule |
|---|---|
| Software | HookProbe OS, deployment profile `heqk-only`, from one source tree, one build and one release number |
| How software sees the model | One hardware profile per model in `appliance/`, and capability grants from the Platform Manifest (ADR 0003). No code asks which model it is |
| Boot trust | The same verified boot and hybrid image signature |
| RF sensing | Receive-only on both. The military model adds no transmitter, jammer or countermeasure. Any active RF work is a separate, separately authorised programme and is not part of this product |
| Privacy rules | No subscriber or equipment identity collection, no profiling of persons, on both |
| Licence | Commercial licence for both customer groups (ADR 0086) |
| Claims | Nothing is claimed for either model before its hardware gate (ADR 0064 D7) |

The design test of the project guide applies unchanged: adding a hardware model is one profile in `appliance/`,
with no change to the interface, the installer or the API.

## 2. Where the two models could differ (proposals, each to decide)

Every row is a hardware difference that the software would see only as a capability that is granted or absent.
"Needs" says what must exist before the row can be claimed.

| Area | Business model | Military model | Needs |
|---|---|---|---|
| Radios that transmit (Wi-Fi, Bluetooth, Thread, cellular) | Fitted | Option to leave them unfitted, so the unit emits nothing by construction; wired only | A board variant; the capability simply reads "absent" |
| Tamper response | Case-open input reported as an event | Case-open input plus a response decided by the customer (for example key erasure) | A tamper input on the board (not in rev A; edit U3 of the assessment) and a design for the response |
| Hardware trust anchor | TPM 2.0, as in rev A | TPM plus a secure element; secure-boot key fused for the customer | A human decision on key custody (ADR 0084 D5); nothing here defines it |
| Who holds the signing root | HookProbe's release key | Possibly the customer's own root, so the customer signs what runs | The same human decision; it also touches the manifest question of draft `two-profiles` |
| Enclosure, temperature range, shock and vibration, ingress | Commercial indoor | Rugged | Qualification tests on built units. No standard is claimed until a test report exists |
| Power input | 12 to 19 V jack or USB-C, as in rev A | Wider range, protected, locking connector | A new power stage; not in rev A |
| Connectors | Commercial | Locking | Board and enclosure change |
| Emissions and immunity | Commercial limits | Stricter limits, shielding | Laboratory measurement |
| Time source | Network time | Input for an external reference (pulse per second), optional satellite receiver with the antenna disconnectable | A pulse input (edit U2 of the assessment); draft `evidence-time` |
| RF sensor unit | Optional accessory | Optional accessory, same unit and same firmware rules | The unit does not exist yet |
| Debug access | Locked in production | Locked and physically removed | Production procedure |
| Component provenance | Bill of materials | Bill of materials with origin records | A supply process, not a design change |
| Design publication | Published, as rev A is (ADR 0064 D2, D6) | To decide: ADR 0064 D6 as amended allows a later design to use a proprietary licence | Operator decision |

## 3. What the models must not do to the software

| # | Rule |
|---|---|
| M1 | No build flag, feature or source branch is named after a customer group |
| M2 | A capability absent on one model is reported as absent with its reason by `/api/capabilities`, as any absent hardware is |
| M3 | A release is the same binary lineage for both; a model-specific image differs only by drivers for hardware that model has |
| M4 | Evidence from one model is never presented as validation of the other. Each passes its own hardware gate |

## 4. Which board each model is

Not decided. What the existing decisions allow:

| Option | Business model | Military model | Remark |
|---|---|---|---|
| A | CM5 on a carrier now; the HookProbe board later | A variant of the HookProbe board | The business model can use the only metal-proven platform. The CM5 has no TPM |
| B | The HookProbe board | A variant of the same board with the rows of section 2 | One design family; both wait for gates H0 to H4 |
| C | The HookProbe board | A separate design | Most work; allowed by ADR 0064 D6 as amended |

ADR 0064 D1 holds in every option: no hardware spend and no new board work before the CM5 is validated (gate H0).

## 5. Open decisions (for the operator)

1. Which rows of section 2 define the military model, and which board option of section 4.
2. Whether the military model's design files are published.
3. Key custody for the military model: HookProbe's root, the customer's, or both. A human decision; no key or
   identity is created by this proposal.
4. Export-control classification of each model, and of the RF sensor unit (counsel).
5. Who `hookprobe-full` is addressed to, and on which hardware.
