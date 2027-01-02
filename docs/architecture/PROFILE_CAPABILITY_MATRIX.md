<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Deployment profiles `heqk-only` and `hookprobe-full`: dependency and capability matrix

**Status:** proposal for review, 2026-12-24. It implements the operator's decision DEC-01 of 2026-12-24 (see
[`adr-proposals/RATIFICATION_2026-12-24.md`](adr-proposals/RATIFICATION_2026-12-24.md)). Baseline: `main` at
`dbe43b8`. The profile names are the operator's. The line between the two is
[ADR 0102](../adr/0102-two-deployment-profiles.md) D2 (accepted 2027-01-02); where this document says more than the ADR, it is a proposal.

## 1. Definitions

- **Deployment profile:** a named set of optional service planes that a signed manifest allows the supervisor to
  start. It is not the hardware profile of ADR 0003 (`platform.profile`), which keeps its meaning.
- **`heqk-only`:** HookProbe OS with no HookProbe service plane: the microkernel, its drivers, its EL0 platform
  servers, networking, storage, secure update, self-healing and a management interface. A complete operating
  environment that boots, runs, heals and updates alone, and on which an operator can run signed workloads of
  their own (not possible yet: only HookProbe signs programs, ADR 0095 D7).
- **`hookprobe-full`:** everything in `heqk-only`, plus the HookProbe service planes: detection, evidence graph,
  score, explanation, radio and RF sensing, mesh intelligence, and the security-operations workspaces.
- Both are the same source tree, the same build pipeline and the same release number.

## 2. Who it is for (operator, 2026-12-24)

The operator confirmed on 2026-12-24: **`heqk-only` is addressed to both military and business customers, and the
difference between the two is in the hardware.** There are therefore two hardware models, one for businesses and
one for the military, and one software profile on both.

| | Business model | Military model |
|---|---|---|
| Software | HookProbe OS, `heqk-only` | The same |
| Source, build, release number | One lineage | The same |
| What differs | Hardware | Hardware |
| How the software sees the difference | A hardware profile in `appliance/` and the capability grants of ADR 0003 | The same mechanism |

This matches the project's rule that hardware only unlocks capabilities: no code asks which model it runs on.
The proposed hardware differences are in
[`../hardware/HARDWARE_MODELS_BUSINESS_AND_MILITARY.md`](../hardware/HARDWARE_MODELS_BUSINESS_AND_MILITARY.md).

What `heqk-only` gives either customer: a small, signed, inspectable operating base that needs no vendor service,
runs air-gapped, and is meant to host the customer's own signed
workloads, which needs a decision of its own first (ADR 0095 D7: today only HookProbe signs).

Limits that apply to both: a commercial licence (ADR 0086 lists businesses and governments); no certification or
military-standard claim exists or is implied; export-control classification is not assessed (counsel); RF sensing
is receive-only on both models, and the hardware split adds no transmit or countermeasure function.

**`hookprobe-full`** is the default, for homes and businesses, and no customer group is shut out of either profile (operator, 2027-01-02, ADR 0102 D6).

## 3. Capability matrix

"Today" is the state at the baseline: **ships** (in `tools/ci/shipping-features.txt`, proven on the CM5),
**bench** (built and tested, not shipped), **QEMU** (emulation gate only), **none** (no code).

| Capability | `heqk-only` | `hookprobe-full` | Today | Where it lives |
|---|---|---|---|---|
| Verified boot, A/B trial boot, resident watchdog | Yes | Yes | ships | HBoot (`hboot`) |
| Kernel: memory, scheduler, IPC, capabilities, EL0 isolation | Yes | Yes | ships | `os/kernel/kernel` |
| Drivers: Ethernet, eMMC, Wi-Fi and Bluetooth chip, UART | Yes | Yes | ships (Bluetooth scan is bench, `p10bt`) | kernel and `el0-wifi`, `el0-wpa` |
| Supervisor: restart, back-off, degrade, recovery journal | Yes | Yes | ships | `superv.rs`, `hal::superv::TABLE` |
| IP stack, routing, address translation, DHCP and DNS for the LAN | Yes | Yes | ships | kernel (`netsvc`), `el0-lansvc` |
| Wi-Fi access point with WPA2/WPA3 | Yes, where the hardware has the radio | Yes | ships | `apmode`, `wpa3` |
| Secure channel (hybrid Noise), TLS for management | Yes | Yes | ships | `securechannel`, `el0-tlshost` |
| Signed update and owner-signed configuration | Yes | Yes | ships | `p15-write`, `appersist` |
| Owner journal | Yes | Yes | ships | ADR 0055 |
| Management shell and management API | Yes | Yes | ships | `hsh`, `mgmtabi` |
| Management web interface | A reduced administration bundle (to build) | Full Mission Control | ships as one bundle only | `mcserve` embeds `os/mission-control/dist` |
| Wasm host for signed modules | Yes | Yes | QEMU | `wasmhost`, `el0-wasmhost` |
| Signed workload store | Yes | Yes | QEMU and bench | `kr2` |
| Time: clock, SNTP | Yes | Yes | ships | kernel |
| Packet filter by owner policy and the allow-list floor | Yes (ADR 0102 D2) | Yes | ships | `verdict.rs`, `packet.rs` |
| Malformed-frame and flood protection of the device itself | Yes (ADR 0102 D2) | Yes | ships | `verdict.rs` (ADR 0023 D2, D3) |
| Intrusion detection rules, incidents, QSecBit score | No | Yes | ships, **compiled into the kernel, not separable today** | kernel |
| Neuro data plane and local explanation | No | Yes | ships (`neuro`) | `neuro-dp`, `el0-neuro` |
| Conductor: model engine and signed-model load path | **Decided by ADR 0102 D2:** a signed package for both profiles where the memory is enough, built into neither. Before that: first proposal here: no. The Conductor session's view (2026-12-24, its view, not a decision): yes, gated by capability such as RAM, not by profile name, since nothing in it needs anything but heqk | Yes | bench | `os/conductor`, `planner` features |
| Conductor: harness, ledger, HP-EXEC | To sort from `os/conductor/STATUS.md` with its owner | Yes | bench / tested libraries | `os/conductor` |
| Evidence graph server | No | Yes | QEMU (`graphsrv`) | `neuro-core`, ADR 0089 |
| HTTP lens, service-dependency probes | No | Yes | QEMU (`httplens`, `svcdeps`) | EL0 servers |
| Adaptive radio intelligence | Yes (ADR 0102 D2) | Yes | ships (`ari`) | ADR 0073 |
| Storage service (encrypted volume, HSP) | Optional in both, gated by capability (a disk); the Conductor session holds the same view | Optional | QEMU and bench (`storsvc`) | ADR 0075 to 0078 |
| RF sensing: Remote ID on existing radios | No | Yes | none | proposal R0 |
| RF sensing: Ethernet sensor ingest | No | Yes | none | proposal R2 |
| Mesh intelligence between nodes | No | Yes | none (ADR 0004 consensus is design only) | — |
| Sealed evidence export | No | Yes | none in the kernel (ADR 0066 proposed) | — |
| Local AI accelerator in the M.2 slot | No | Yes, when hardware and software exist | none | DEC-03; no consumer exists. The Conductor's engine is CPU-only today, with no decision either way on an accelerator (Conductor session, 2026-12-24) |

## 4. Dependency matrix

Computed from `os/kernel/kernel/Cargo.toml` at the baseline by following each feature's dependencies.

| Shipping feature today | Pulls in (features) | Optional crates linked | Proposed profile |
|---|---|---|---|
| `hboot` | `cm5` | — | both |
| `emmchs`, `gem-async-tx`, `conring`, `idle-deep`, `cleanroom-drivers` | `cm5` | — | both |
| `smp` | `el0stream` | — | both |
| `apmc` | `apmode`, `mcserve`, `mctls`, `netsvc`, `hsh` | `smoltcp` | both, once the web bundle is split (gap G1) |
| `wifi-bigtx`, `ctl-kick-fast`, `credit-probe`, `eth1-rx-ack` | `apmode`, `wifi-bigrx`, or `apmc` | — | both |
| `appersist` | `apmc`, `p15-write`, `securechannel` | `chacha20poly1305`, `ml-kem`, `x25519-dalek` | both |
| `wpa3` | `wifi-pmkid-fix` | `sae` | both |
| `neuro` | `mcserve`, `mctls`, `netsvc` | `neuro-dp` | `hookprobe-full` |
| `ari` | `apmode` | — | both (ADR 0102 D2) |

| Optional crate | Linked by | In `heqk-only`? |
|---|---|---|
| `smoltcp`, `chacha20poly1305`, `ml-kem`, `x25519-dalek`, `sae` | networking, channel, WPA3 | Yes |
| `neuro-dp`, `neuro-core`, `neuro-contract`, `neuro-hnx` | `neuro`, `graphsrv`, `planner` features | No |
| `conductor-core`, `conductor-worker`, `conductor-engine-entry` | `kr3`, `planner` features | Not built in; as a signed package (ADR 0102 D2) |
| `hsp-link`, `hsp-wire`, `htp-wire` | `storsvc`, `htplive` | Only with the storage option |

Supervised components (`hal::superv::TABLE`, eight rows): `el0-wifi`, `el0-wpa`, `el0-tlshost`, `el0-lansvc`,
`el0-hsh` and the critical `wifi` link belong to both profiles; `el0-neuro` and `el0-harness` belong to
`hookprobe-full`. Both of those are already non-critical with exhaustion policy "degrade", which is what DEC-01
needs.

## 5. Gaps between today's code and DEC-01

| # | Gap | Why it matters | Owner |
|---|---|---|---|
| G1 | `hsh` and `apmc` depend on `mcserve`, which embeds the whole Mission Control bundle | `heqk-only` cannot have a management interface without carrying the HookProbe workspaces | kernel and Mission Control owners |
| G2 | Detection rules, incidents and the score are compiled into the kernel with no feature gate | The line between "HEQK" and "HookProbe services" does not exist in the build; `heqk-only` would still contain them | kernel owner; needs an operator decision on where the line is |
| G3 | No deployment-profile manifest exists; optional parts are chosen at build time only | DEC-01 asks for signed, versioned capability manifests | ADR 0102 D3: built into the signed image; not built yet |
| G4 | The shipping image had 167,256 B of room in HBoot's window on 2026-12-29, with the evidence graph in it (about 34 KiB at the baseline) | One image carrying every optional plane may not fit | measure; kernel owner |
| G5 | Narrowed 2027-01-01: the shipped-flavour step of `build-heqk.yml` builds, checks and boots the `heqk-only` list in QEMU (section 8.1). No metal gate does | On a CM5 the isolation is not shown | verification |
| G6 | `/api/capabilities` reports grants from build and run-time facts, not from a signed profile | The interface cannot yet say "not in this profile" with a reason | kernel owner |

## 6. The manifest (ADR 0102 D3: part of the signed image)

| Field | Content |
|---|---|
| `schema` | Integer |
| `deployment_profile` | `heqk-only` or `hookprobe-full` |
| `manifest_version` | The format and content version; the image's security version stops an older one |
| `release` | The release and image digest it applies to |
| `planes` | The optional planes allowed to start, each with its memory and CPU budget and what it requires |
| `rules` | The RF and other rule sets authorised in this profile |
| Signature | The image's own two; no separate file or key |

Rules: a missing, invalid or older manifest gives `heqk-only`, never a failed boot. A plane starts only if the
manifest names it **and** the hardware grant of ADR 0003 holds. A plane not in the manifest is reported by
`/api/capabilities` as denied with the reason "not in this deployment profile". The signed workload store (`kr2`,
ADR 0074) already verifies signed packages and reports why one was not loaded; reusing it for planes is the
proposed mechanism, to be confirmed with the kernel owner.

## 7. Isolation rules (testable)

| # | Rule |
|---|---|
| I1 | A `heqk-only` build links no crate of section 4 marked "No" |
| I2 | `heqk-only` boots, serves management, forwards packets, heals and updates with no optional plane present |
| I3 | Killing or removing any `hookprobe-full` plane never restarts the device and never changes forwarding |
| I4 | No code in the packet path, in `decide()` or in the supervisor reads the graph, a model or an RF record (ADR 0089 D4, extended) |
| I5 | No optional plane is marked critical in the supervisor table |
| I6 | The same release number and source revision produce both profiles |

## 8. What was built and booted (emulation only)

This is a first independent check of DEC-01, run on a development machine on 2026-12-24 from the baseline source
with no source change. **It is emulation and symbol inspection only. It is not hardware validation, and it is not
the repository's own gate** (`os/kernel/validate.sh` was not run).

How it differs from the repository's gate, so the result is read correctly:

| Item | Repository gate | This check |
|---|---|---|
| Compiler | Pinned `nightly-2026-07-20` | Stable rustc 1.100 with the nightly switch (`RUSTC_BOOTSTRAP=1`), the pinned toolchain not being installed |
| Linker | `rust-lld` | LLD from another distribution, through a wrapper |
| Build | As the gate | Debug build |
| Mission Control bundle | Built from `os/mission-control` | A one-file placeholder passed in `HEQK_UI_DIST` |
| Platform | QEMU `virt`, 4 cores, 6 GiB | The same QEMU command line as `validate.sh` (QEMU 11.1.4) |
| Features `hboot`, `cm5` and the CM5 drivers | Metal only | Not built: they cannot run under QEMU `virt` |

| Build | Features | Result under QEMU |
|---|---|---|
| A. Kernel alone | none | Booted, printed 106 `PASS` lines and no `FAIL`, ended with the kernel's own `[ALL] … GREEN` line and exited by itself |
| B. `heqk-only` candidate | `mcserve,securechannel,securechannel-selftest` | Booted; 11 `PASS`, no `FAIL`; 7 resident EL0 servers each in their own address space; management interface serving on the emulated network with a DHCP lease; 41 heartbeats until stopped by the 420 s limit |
| C. `hookprobe-full` candidate | B plus `neuro,graphsrv,svcdeps,httplens` | Booted; 25 `PASS`, no `FAIL`; 9 resident EL0 servers; the Neuro, graph and service-dependency markers passed (`[P-neuro]`, `[P-graph]`, `[P-graphfeed]`, `[P-svcdeps]`); 41 heartbeats until stopped by the limit |

Symbols in each image whose names contain the crate name (`nm`), as a check of rule I1:

| Image | `neuro_dp` | `neuro_core` | `httplens` | `svcprobe` | `conductor` | `smoltcp` |
|---|---|---|---|---|---|---|
| A | 0 | 0 | 0 | 0 | 0 | 0 |
| B | 0 | 0 | 0 | 0 | 0 | 1,651 |
| C | 225 | 120 | 51 | 70 | 0 | 1,640 |

What this shows, and what it does not:

- The kernel boots and passes its self-tests with every optional feature absent, and B boots and serves with no
  Neuro, graph or lens code linked. heqk does not need those HookProbe services to boot (rules I1 and I2, in
  emulation, for these feature lists).
- **Gap G2 is visible in B:** its log reports "rule plane armed: 11 rules verified" and a QSecBit value. Detection
  and the score are in the kernel whether or not any HookProbe plane is built.
- **Gap G1 is visible in B:** it had to embed a Mission Control bundle to have a management interface.
- In B and C the management TLS host reported `ready=false` for the whole run. The cause was not investigated;
  the plain-HTTP interface served.
- Not tested: rule I3 (removing a plane at run time), the manifest (it does not exist), forwarding under load,
  update, the real Mission Control bundle, the pinned toolchain, release builds, image size, and anything on a
  CM5.

To repeat with the repository's toolchain: `cd os/kernel && cargo build -p kernel --features <list>` with
`HEQK_UI_DIST` pointing at a built bundle, then the `qemu-system-aarch64` line from `validate.sh`.

### 8.1 Second check, 2027-01-01, with the pinned toolchain (backlog P-1 and P-2, QEMU only)

The feature list is now in the tree: `os/kernel/profiles/heqk-only.txt` = `mcserve,securechannel`. The seeded test entropy of
list B (`securechannel-selftest`) is not needed to boot and is left out. `os/kernel/tools/profile-check.py` builds the list
and fails when the active kernel features, the source files or the embedded EL0 servers are not the ones it names, or when
the kernel has a symbol of a crate of `os/rf`, `os/neuro` or `os/conductor`. The table of symbols above did not see the EL0
servers: they are embedded without symbols, so `el0-neuro` would have passed a symbol check.

- **Rule I1 holds for this list** (release and debug build). Five lists with one or more planes fail it: `neuro`,
  `ridtap`, `kr3` and `httplens` each alone, and list C. That `kr3` fails follows today's table in section 4; it is not
  an answer to open decision 5.
- **It boots to 11 core markers** and serves on a DHCP lease, when started as the gate starts it (with `-semihosting`). On a busy machine
  `[P-el0srv-keyer]` can fail: see the limits below. "Serves" means that the port answers: without
  an HTTPS certificate on the device it refuses every request, and this is also why list B reported `ready=false`.

| Release build, QEMU `virt`, 512 MiB | `heqk-only` | List C (`neuro,graphsrv,svcdeps,httplens` added) | Difference |
|---|---|---|---|
| Image payload | 1,025,720 B | 2,192,480 B | 1,166,760 B |
| Loaded image with `.bss`, stack guard and boot stack | 18,350,080 B | 20,447,232 B | 2,097,152 B |
| Page frames in use | 2,895,872 B | 4,087,808 B | 1,191,936 B |
| **Memory in use** (the last two rows) | **21,245,952 B** | **24,535,040 B** | **3,289,088 B** |

Method: payload = the loadable bytes of the ELF (the same number as `objcopy -O binary`). Memory = the kernel's own counters
(`FRAME_NEXT`, `FRAMES_FREED`, the heap offset), read out of the guest through QEMU 20 s after it serves; the same after
60 s. 2 MiB of it is the boot stack of the QEMU build (512 KiB on the CM5), and 2 MiB is the unmapped guard under that stack,
which starts on a 2 MiB boundary: the loaded image grows in steps of 2 MiB, so its difference is rounded. The kernel heap is
inside `.bss`. The figures are of main at f1165fcbb; the day before, without the guard, memory in use was 17,812,896 B and 20,774,160 B.

What the figures do not show:

- **Not the CM5 and not the shipping image.** Neither list has a CM5 driver, Wi-Fi firmware or HBoot, so neither number may be
  set beside the shipping image or HBoot's window (gap G4).
- **Not the Mission Control bundle:** a one-file placeholder was embedded in both.
- **Not under load:** idle, no client, no forwarding, no update. Rules I2 (forwarding, healing, updating) and I3 are not tested.
- **Not free of HookProbe functions:** gaps G1 and G2 are unchanged. The detection rules and the score are in the kernel.
- On 2026-12-31 one of eight release boots of list C failed `[P-graph]` (its timeout and sweep steps) while the development
  machine was heavily overloaded; the seven others passed. The cause was not established. The marker is not part of `heqk-only`.
- `[P-el0srv-keyer]`, which is part of it, expects a refused call within 50 ms of real time after a fault. On an overloaded
  machine it fails for that reason alone: 11 of 36 debug and 1 of 36 release boots with six at once, none of 30 release
  boots one after the other. The check does not repeat a failed boot.

## 9. Decisions that were open

All five were answered by [ADR 0102](../adr/0102-two-deployment-profiles.md) on 2027-01-02. The questions stay here as they were asked.

1. Who `hookprobe-full` is addressed to (section 2). The addressing of `heqk-only` is settled.
2. Where the line of G2 is: are the packet filter and self-protection part of heqk (proposed) and detection a
   HookProbe service?
3. One image with planes switched by manifest, or two feature lists of one lineage (depends on G4).
4. Who signs a deployment-profile manifest: the release key, or the owner's key as well.
5. Is the Conductor engine a `hookprobe-full` plane only, or part of plain heqk in both profiles and gated by
   capability? The Conductor session argues for the second. It changes rule I1's crate list and the image-size
   question of gap G4, and it fits a `heqk-only` customer who wants to run signed models of their own.
