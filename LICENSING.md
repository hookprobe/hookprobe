# HookProbe OS — Licensing

> **Transparent licensing for transparent technology.**
> Personal and business self-protection: free, forever. Offering HookProbe OS
> as a service to others: commercial license required. Audit the code: always.

**Applies to:** the whole HookProbe OS monorepo (this repository).
**Model:** dual-license — **HookProbe Home and Research License** (open / source-available) **+ Commercial**.

---

## The short version

- **Run it yourself — personal or business — free.** Deploy HookProbe OS on your
  own hardware/infrastructure to protect yourself or your own organization at no
  cost, under the HRL-1.0.
- **Offer it as a service to third parties — commercial license.** The HRL
  network-copyleft clause treats "running modified software as a network
  service" as distribution; offering HookProbe OS (or a derivative) as a managed
  service, SaaS, or OEM/embedded product requires either full HRL source
  disclosure of your service **or** a commercial license.
- **Some core innovations are proprietary** and require a commercial license
  regardless — they are fully documented so you always understand what they do.

This is the deliberate open-core moat behind HookProbe OS's business model:
**the standalone SOC is free; the cloud/account/service layer is commercial.**

---

## Why dual licensing

1. **Community trust** — HRL-1.0 is OSI-approved; the base OS is genuinely
   open and auditable.
2. **Protection against cloud exploitation** — network copyleft prevents a
   competitor from reselling HookProbe-as-a-service without contributing back.
3. **Sustainable development** — commercial licenses fund continued work.
4. **Innovation protection** — the core AI/ML detection algorithms stay a
   competitive advantage.
5. **Transparency maintained** — even proprietary components are documented.

---

## What is HRL-1.0 (open) vs Commercial (proprietary)

The **open, HRL-1.0** surface is the base operating system and standalone SOC:
the substrate/image build, the module framework and detection modules, the
supervisor/reconciler, Mission Control, deployment scripts, and public docs.
The full HRL-1.0 text is in [`LICENSE`](LICENSE).

The **proprietary / commercial** surface is the set of core innovations —
the QSECBIT AI scoring models and trained weights, the dnsXai ML classifier and
federated learning, the Neural Resonance / keyless-HTP schemes, the DSM
consensus/ledger, premium threat intelligence, the cloud management plane, and
white-label capabilities — plus **any offering-as-a-service** of the whole.

For the detailed, component-by-component breakdown of exactly which files fall
under each category, the usage scenarios (home / self-hosted business / SaaS /
OEM / academic), the commercial license tiers, and the FAQ, see the canonical
source, which the whole project follows:

- **[`os/kernel/LICENSING.md`](os/kernel/LICENSING.md)** — the detailed
  HookProbe licensing policy (v5.0 "Cortex"). It is component-scoped in its file
  paths but is the project-wide policy of record; this root document promotes it
  to the repo front door. Where the two ever diverge, this root document governs
  repo scope and `os/kernel/LICENSING.md` governs the HEQK component.

---

## Usage scenarios (summary)

| You want to… | License | Cost |
|---|---|---|
| Protect your own home network | HRL-1.0 | Free |
| Protect your own business (internal use only) | HRL-1.0 | Free |
| Offer HookProbe-based security as a managed service | Commercial | Contact |
| Embed / OEM / white-label HookProbe into a product | Commercial | Contact |
| Academic / non-commercial research | Research license | Free (qualifying) |

Modifications to HRL components must be shared if you distribute them or offer
them as a network service. Proprietary components cannot be used or modified
without a commercial license.

## Hardware (HookProbe boards)

HookProbe's own board designs follow the same dual model (ADR 0064 D6):
**CERN-OHL-S-2.0** (anyone may build and sell; modified designs must be published
under the same licence) **or a commercial hardware licence** (closed derivatives,
white-label). The "HookProbe" name and any "HookProbe Certified" mark are not
licensed by either. Designs are published in [`hardware/`](hardware/) as work in
progress, each with its real status; the licence notice and full text are in
[`hardware/README.md`](hardware/README.md). Hardware contributions need the
contributor agreement (Contact below), so both licences stay possible.

---

## Contact

Licensing, compliance, contributor agreements (CLA), and commercial terms:
**qsecbit@hookprobe.com**

For third-party component licenses, see the project's third-party license
documentation referenced from `os/kernel/LICENSING.md`.
