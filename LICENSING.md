# HookProbe — Licensing

> **Source visible, not free for commercial use.** Read and audit everything. Home users and university research
> run it free. Everyone else needs a commercial licence.

**Applies to:** this whole repository. This file is the licensing policy of record; every other licensing
statement in the repository points here. Decision: [ADR 0086](docs/adr/0086-source-available-licensing.md).

> **Status: DRAFT pending legal review.** The operator chose this model on 2026-12-14. The licence text in
> [`LICENSE`](LICENSE) has not yet been approved by counsel, and its wording may change before the first
> release under it.

**Copyright holder:** FORENSICS SRL, owner of the HookProbe brand. All first-party code in this repository was
written by FORENSICS SRL staff.

| What | Licence |
|---|---|
| **All HookProbe software**: the heqk kernel, Mission Control, detection modules, Neuro, Conductor, intelligence tooling, build and signing tools, tests, docs and the frozen `legacy/` trees | **HookProbe Home and Research License 1.0** (`LicenseRef-HookProbe-HRL-1.0`), or a **commercial licence** |
| **HookProbe hardware designs published so far** (`hardware/`, incl. RK3588 rev A) | **CERN-OHL-S-2.0**, or a **commercial hardware licence** (unchanged; see below) |
| **Third-party components** (below) | Their own licences, unchanged |
| **The "HookProbe" name, logos and any "HookProbe Certified" mark** | Not licensed by any of the above |

---

## Software: who may use it

| You are… | Licence | Cost |
|---|---|---|
| Anyone reading or auditing the source, or reporting a vulnerability | HRL §5.1 (inspection) | Free |
| An individual protecting your own household network, including modifying and building it for that household | HRL §4.1 (home use) | Free |
| A university or public research institute doing non-commercial research or teaching | HRL §4.2 (academic research) | Free |
| A business, including protecting your own office (internal use) | Commercial | Contact |
| A government body, charity, hospital or other organisation | Commercial | Contact |
| An MSSP, SaaS, OEM, white-label or hosting provider, or anyone distributing it | Commercial | Contact |
| Building or offering a competing product | Not licensed (HRL §6) | — |

Under the free licence you may not distribute the software. Home users may modify and build it only for their own
household (HRL §4.1). Universities may modify it for research inside the institution and publish their results
(HRL §5.2). Governing law: Romania (HRL §13).

## Earlier versions stay HRL

Every revision of this repository FORENSICS SRL published under the **HookProbe Home and Research License remains available under
the HRL-1.0** to anyone who received it. The last such revision is commit `24307749e` (14 December 2026), which
includes release v0.0-26 "Zamolxis". This change does not and cannot revoke those rights. Commit `f94a797d1`
applied the HRL, and it governs that revision and every later one (LICENSE §10).

## Hardware: CERN-OHL-S-2.0 or commercial

The board designs already published in [`hardware/`](hardware/) keep **CERN-OHL-S-2.0** (ADR 0064 D6): anyone may
build and sell them, and modified designs must be published under the same licence. They are also available under
a **commercial hardware licence**. The CERN notice, Source Location and full text are in
[`hardware/README.md`](hardware/README.md). The licence for future, independently developed designs is decided per
design (ADR 0086 D4).

## Contributions

Every contribution must be licensable by FORENSICS SRL under both the HRL and the commercial licence. FORENSICS SRL
staff contribute as employees. Everyone else grants FORENSICS SRL an inbound licence by contributing (see
[`CONTRIBUTING.md`](CONTRIBUTING.md#licensing-of-contributions)). Until counsel approves the full Contributor
Licence Agreement, outside contributions are merged only after the contributor confirms that grant in writing.

---

## Third-party components

These are not HookProbe's to relicense. They keep their own terms:

| Component | Where | Licence |
|---|---|---|
| Rust crates and npm packages pulled as dependencies | `Cargo.lock`, `package-lock.json` files | Their own; `tools/ci/deny.toml` allows only permissive licences (no copyleft), checked by gate g4 |
| CYW43455 Wi-Fi firmware (CLM blob, NVRAM, staged `.bin`) | `os/drivers/firmware/brcm-firmware-rpt/` | Cypress binary-redistribution licence; NVRAM files GPL-2 ([details](os/drivers/firmware/brcm-firmware-rpt/LICENSE.md)) |
| Raspberry Pi `usbboot` (vendored tool) | `os/kernel/tools/usbboot/` | Apache-2.0 ([LICENSE](os/kernel/tools/usbboot/LICENSE)) |
| Realtek USB Wi-Fi drivers (Linux tier, frozen) | `legacy/linux-tier/base/drivers/rtl*` | GPL-2.0 |
| HookProbe's own Linux eBPF programs (Linux tier, frozen) | `legacy/linux-tier/modules/*/bpf/*.bpf.c`, `legacy/v1/core/napse/kernel/` | **GPL-2.0**, the one exception for HookProbe code: the Linux kernel only lets GPL-declared BPF programs use its GPL-only helpers |
| Component symbols and footprints in the board design | `hardware/hookprobe-sbc/vendor/` | Their owners' terms (LCSC/EasyEDA library) |
| V1 third-party notices | [`legacy/v1/3rd-party-licenses.md`](legacy/v1/3rd-party-licenses.md) | As listed there |

Component datasheets and the Radxa ROCK 5B reference schematic are not redistributed here.

---

## Contact

Commercial licences, the CLA, compliance questions: **qsecbit@hookprobe.com**
